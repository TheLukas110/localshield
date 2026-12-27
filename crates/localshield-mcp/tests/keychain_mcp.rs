//! Offline loopback & subprocess tests for MCP OS keychain credential injection (P4.2).
//! All tokens, headers, and payloads are 100% synthetic test fixtures.
#![cfg(test)]

use std::ffi::OsString;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::to_bytes;
use axum::extract::Request;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use localshield_core::SensitiveString;
use localshield_detector::Stage1Detector;
use localshield_mcp::{Server, wrap_with_credentials};
use localshield_vault::{
    CredentialRef, CredentialStore, FailClosedPipeline, InMemoryKeychain, InMemoryVault,
    KeychainError, KeychainFault, McpHttpAuthBinding, McpHttpAuthScheme, McpStdioEnvBinding,
    RulePolicyEngine,
};
use reqwest::Client;
use serde_json::{Value, json};
use tokio::net::TcpListener;

const SYNTH_MCP_BEARER: &str = "mcp_bearer_SYNTHETIC_KEYCHAIN_TOKEN_9991";
const SYNTH_MCP_CUSTOM: &str = "mcp_custom_SYNTHETIC_API_KEY_9992";
const DUMMY_CLIENT_AUTH: &str = "Bearer dummy-client-placeholder";
const SYNTH_IBAN: &str = "DE89 3704 0044 0532 0130 00";

#[derive(Debug, Clone)]
struct RecordedMcpRequest {
    method: String,
    accept_encoding: Option<String>,
    authorization: Option<String>,
    custom_header: Option<String>,
    body: String,
}

async fn spawn_mock_mcp_upstream() -> (String, Arc<Mutex<Vec<RecordedMcpRequest>>>) {
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let state = Arc::clone(&recorded);
    let app = Router::new().fallback(move |req: Request| {
        let state = Arc::clone(&state);
        async move {
            let method = req.method().to_string();
            let headers: HeaderMap = req.headers().clone();
            let body_bytes = to_bytes(req.into_body(), 1024 * 1024).await.unwrap();
            let body = String::from_utf8(body_bytes.to_vec()).unwrap();
            state.lock().unwrap().push(RecordedMcpRequest {
                method: method.clone(),
                accept_encoding: headers
                    .get("accept-encoding")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned),
                authorization: headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned),
                custom_header: headers
                    .get("x-mcp-api-key")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned),
                body: body.clone(),
            });
            if method == "DELETE" {
                return StatusCode::OK.into_response();
            }
            let parsed: Value = serde_json::from_str(&body).unwrap();
            let id = parsed["id"].clone();
            let rpc_method = parsed["method"].as_str().unwrap_or("");
            let reply = if rpc_method == "initialize" {
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {"protocolVersion": "2025-11-25", "capabilities": {}}
                })
            } else {
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {"content": [{"type": "text", "text": format!("ok {SYNTH_IBAN}")}]}
                })
            };
            (
                StatusCode::OK,
                [
                    ("content-type", "application/json"),
                    ("mcp-session-id", "remote-session-01"),
                ],
                reply.to_string(),
            )
                .into_response()
        }
    });
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (url, recorded)
}

fn pipeline() -> FailClosedPipeline {
    FailClosedPipeline::new(
        vec![Arc::new(Stage1Detector::default())],
        Arc::new(RulePolicyEngine::default()),
        Arc::new(InMemoryVault::new()),
    )
    .unwrap()
}

#[tokio::test]
async fn mcp_http_injects_bearer_and_custom_keychain_headers_and_redacts_args_and_results() {
    let (upstream, recorded) = spawn_mock_mcp_upstream().await;
    let store = Arc::new(InMemoryKeychain::new());
    let bearer_ref = CredentialRef::for_account("mcp-remote-bearer").unwrap();
    store
        .set(&bearer_ref, &SensitiveString::new(SYNTH_MCP_BEARER))
        .unwrap();

    let binding = McpHttpAuthBinding::new(McpHttpAuthScheme::Bearer, bearer_ref);
    let server = Server::bind_with_auth(&upstream, 0, pipeline(), Some((store.clone(), binding)))
        .await
        .unwrap();
    let addr = server.local_addr().unwrap();
    assert_eq!(addr.ip(), Ipv4Addr::LOCALHOST);
    tokio::spawn(server.serve());

    let client = Client::builder().no_proxy().build().unwrap();
    let proxy_url = format!("http://{addr}/mcp");

    // 1. Initialize with dummy client auth -> upstream receives keychain Bearer.
    let init = client
        .post(&proxy_url)
        .header("content-type", "application/json")
        .header("authorization", DUMMY_CLIENT_AUTH)
        .body(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(init.status(), StatusCode::OK);
    let session = init
        .headers()
        .get("mcp-session-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    // 2. tools/call with synthetic IBAN -> outbound arg redacted, response IBAN also redacted.
    let call = client
        .post(&proxy_url)
        .header("content-type", "application/json")
        .header("authorization", DUMMY_CLIENT_AUTH)
        .header("mcp-session-id", &session)
        .body(
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "check", "arguments": {"iban": SYNTH_IBAN}}
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(call.status(), StatusCode::OK);
    let call_body = call.text().await.unwrap();
    assert!(!call_body.contains("DE89"));
    assert!(call_body.contains("<IBAN_1>"));
    assert!(!call_body.contains(SYNTH_MCP_BEARER));

    // 3. DELETE also injects keychain auth header.
    let del = client
        .delete(&proxy_url)
        .header("authorization", DUMMY_CLIENT_AUTH)
        .header("mcp-session-id", &session)
        .send()
        .await
        .unwrap();
    assert_eq!(del.status(), StatusCode::OK);

    let seen = recorded.lock().unwrap().clone();
    assert_eq!(seen.len(), 3);
    assert_eq!(seen[0].method, "POST");
    assert_eq!(seen[1].method, "POST");
    assert_eq!(seen[2].method, "DELETE");
    for req in &seen {
        assert_eq!(
            req.authorization.as_deref(),
            Some(format!("Bearer {SYNTH_MCP_BEARER}").as_str())
        );
    }
    assert!(!seen[1].body.contains("DE89"));
    assert!(seen[1].body.contains("<IBAN_1>"));

    // 4. Custom header mode (x-mcp-api-key).
    let custom_ref = CredentialRef::for_account("mcp-remote-custom").unwrap();
    store
        .set(&custom_ref, &SensitiveString::new(SYNTH_MCP_CUSTOM))
        .unwrap();
    let custom_binding = McpHttpAuthBinding::new(
        McpHttpAuthScheme::custom_header("X-MCP-Api-Key").unwrap(),
        custom_ref,
    );
    let server2 = Server::bind_with_auth(&upstream, 0, pipeline(), Some((store, custom_binding)))
        .await
        .unwrap();
    let addr2 = server2.local_addr().unwrap();
    tokio::spawn(server2.serve());
    let init2 = client
        .post(format!("http://{addr2}/mcp"))
        .header("content-type", "application/json")
        .header("authorization", DUMMY_CLIENT_AUTH)
        .body(r#"{"jsonrpc":"2.0","id":10,"method":"initialize","params":{}}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(init2.status(), StatusCode::OK);
    let seen = recorded.lock().unwrap().clone();
    assert_eq!(seen.len(), 4);
    assert_eq!(seen[3].custom_header.as_deref(), Some(SYNTH_MCP_CUSTOM));
    assert!(seen[3].authorization.is_none());
    for req in &seen {
        assert_eq!(req.accept_encoding.as_deref(), Some("identity"));
    }
}

#[tokio::test]
async fn mcp_http_keychain_failures_block_fail_closed_with_zero_upstream_calls() {
    let (upstream, recorded) = spawn_mock_mcp_upstream().await;
    let store = Arc::new(InMemoryKeychain::new());
    let bearer_ref = CredentialRef::for_account("missing-mcp-token").unwrap();
    let binding = McpHttpAuthBinding::new(McpHttpAuthScheme::Bearer, bearer_ref.clone());

    let server = Server::bind_with_auth(&upstream, 0, pipeline(), Some((store.clone(), binding)))
        .await
        .unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve());

    let client = Client::builder().no_proxy().build().unwrap();
    let url = format!("http://{addr}/mcp");

    // Missing -> 503 JSON-RPC error with correlated request id, 0 upstream requests.
    let res = client
        .post(&url)
        .header("content-type", "application/json")
        .body(r#"{"jsonrpc":"2.0","id":77,"method":"initialize","params":{}}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body: Value = serde_json::from_str(&res.text().await.unwrap()).unwrap();
    assert_eq!(body["id"], 77);
    assert_eq!(body["error"]["code"], -32603);
    assert_eq!(body["error"]["message"], "localshield_vault_failure");
    assert_eq!(recorded.lock().unwrap().len(), 0);

    // Locked / AccessDenied -> 503, 0 upstream requests.
    store
        .set(&bearer_ref, &SensitiveString::new(SYNTH_MCP_BEARER))
        .unwrap();
    store.set_fault(KeychainFault::Fail(KeychainError::AccessDenied));
    let res = client
        .post(&url)
        .header("content-type", "application/json")
        .body(r#"{"jsonrpc":"2.0","id":78,"method":"initialize","params":{}}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(recorded.lock().unwrap().len(), 0);

    // Panic -> 503 localshield_internal_panic, 0 upstream requests.
    store.set_fault(KeychainFault::Panic);
    let res = client
        .post(&url)
        .header("content-type", "application/json")
        .body(r#"{"jsonrpc":"2.0","id":79,"method":"initialize","params":{}}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body: Value = serde_json::from_str(&res.text().await.unwrap()).unwrap();
    assert_eq!(body["error"]["message"], "localshield_internal_panic");
    assert_eq!(recorded.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn mcp_stdio_wrap_with_credentials_fails_closed_before_spawning_child() {
    let dir = std::env::temp_dir().join(format!(
        "localshield-mcp-keychain-nospawn-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let marker = dir.join("child-was-spawned");

    let store = InMemoryKeychain::new();
    let binding = McpStdioEnvBinding::new(
        "MCP_API_TOKEN",
        CredentialRef::for_account("nonexistent-mcp-secret").unwrap(),
    )
    .unwrap();

    // Even if the command would create a file when spawned, missing keychain credential
    // MUST fail closed BEFORE spawning any child process.
    #[cfg(unix)]
    let cmd: Vec<OsString> = vec![
        OsString::from("/bin/sh"),
        OsString::from("-c"),
        OsString::from(format!("touch '{}'", marker.display())),
    ];
    #[cfg(windows)]
    let cmd: Vec<OsString> = vec![
        OsString::from("cmd"),
        OsString::from("/C"),
        OsString::from(format!("type nul > \"{}\"", marker.display())),
    ];

    let err = wrap_with_credentials(&cmd, pipeline(), &[binding], &store)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("keychain"));
    assert!(
        !marker.exists(),
        "child process must never be spawned when keychain resolution fails"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn mcp_stdio_wrap_with_credentials_injects_secret_into_child_env_only() {
    let dir = std::env::temp_dir().join(format!(
        "localshield-mcp-keychain-spawn-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let marker = dir.join("env-verified");

    let store = InMemoryKeychain::new();
    let cred = CredentialRef::for_account("mcp-stdio-secret").unwrap();
    store
        .set(&cred, &SensitiveString::new(SYNTH_MCP_CUSTOM))
        .unwrap();
    let binding = McpStdioEnvBinding::new("LOCALSHIELD_TEST_MCP_SECRET", cred).unwrap();

    // Child checks exact injected secret in its own env and writes only "ok" (never the secret) to marker.
    let script = format!(
        "if [ \"$LOCALSHIELD_TEST_MCP_SECRET\" = \"{SYNTH_MCP_CUSTOM}\" ]; then printf ok > '{}'; else exit 9; fi",
        marker.display()
    );
    let cmd: Vec<OsString> = vec![
        OsString::from("/bin/sh"),
        OsString::from("-c"),
        OsString::from(script),
    ];

    wrap_with_credentials(&cmd, pipeline(), &[binding], &store)
        .await
        .unwrap();

    assert_eq!(std::fs::read_to_string(&marker).unwrap(), "ok");
    assert!(
        std::env::var_os("LOCALSHIELD_TEST_MCP_SECRET").is_none(),
        "injected secret must never leak into parent environment"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
