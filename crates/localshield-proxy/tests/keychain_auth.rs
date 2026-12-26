//! Offline loopback E2E & fail-closed chaos tests for OS keychain upstream API key
//! injection in `localshield-proxy` (P4.2).
//! All API keys and payloads are 100% synthetic test fixtures.
#![cfg(test)]

use std::borrow::Cow;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::to_bytes;
use axum::extract::Request;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use localshield_core::{AuditError, AuditEvent, AuditSink, SensitiveString, SessionId};
use localshield_detector::Stage1Detector;
use localshield_proxy::Proxy;
use localshield_vault::{
    CredentialRef, CredentialStore, FailClosedPipeline, InMemoryKeychain, InMemoryVault,
    KeychainBackendKind, KeychainError, KeychainFault, RulePolicyEngine, UpstreamAuthConfig,
};
use reqwest::Client;
use serde_json::{Value, json};
use tokio::net::TcpListener;

const SYNTH_ANTHROPIC_KEY: &str = "sk-ant-api03-SYNTHETIC-PROXY-KEYCHAIN-1111";
const SYNTH_OPENAI_KEY: &str = "sk-proj-SYNTHETIC-PROXY-KEYCHAIN-2222";
const DUMMY_CLIENT_KEY: &str = "localshield-dummy-client-placeholder";
const SYNTH_IBAN: &str = "DE89 3704 0044 0532 0130 00";

#[derive(Debug, Default)]
struct RecordingAudit(Mutex<Vec<AuditEvent>>);

impl AuditSink for RecordingAudit {
    fn record(&self, event: &AuditEvent) -> Result<(), AuditError> {
        self.0.lock().unwrap().push(event.clone());
        Ok(())
    }

    fn flush(&self) -> Result<(), AuditError> {
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct CapturedUpstream {
    path: String,
    x_api_key: Option<String>,
    authorization: Option<String>,
    body: String,
}

async fn spawn_mock_upstream() -> (String, Arc<Mutex<Vec<CapturedUpstream>>>) {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let state = Arc::clone(&captured);
    let app = Router::new().fallback(move |req: Request| {
        let state = Arc::clone(&state);
        async move {
            let path = req.uri().path().to_owned();
            let headers: HeaderMap = req.headers().clone();
            let body_bytes = to_bytes(req.into_body(), 1024 * 1024).await.unwrap();
            let body = String::from_utf8(body_bytes.to_vec()).unwrap();
            let x_api_key = headers
                .get("x-api-key")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let authorization = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            state.lock().unwrap().push(CapturedUpstream {
                path: path.clone(),
                x_api_key,
                authorization,
                body,
            });
            let reply = match path.as_str() {
                "/v1/messages" => json!({
                    "id": "msg_keychain_test",
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "text", "text": "Confirmed <IBAN_1>."}]
                }),
                "/v1/chat/completions" => json!({
                    "id": "chatcmpl_keychain_test",
                    "object": "chat.completion",
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": "Chat <IBAN_1>."}}]
                }),
                "/v1/responses" => json!({
                    "id": "resp_keychain_test",
                    "object": "response",
                    "output": [{
                        "type": "message",
                        "role": "assistant",
                        "content": [{"type": "output_text", "text": "Resp <IBAN_1>."}]
                    }]
                }),
                _ => json!({"ok": true}),
            };
            (
                StatusCode::OK,
                [("content-type", "application/json")],
                reply.to_string(),
            )
                .into_response()
        }
    });
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (origin, captured)
}

async fn start_proxy_with_keychain(
    upstream: &str,
    store: Arc<InMemoryKeychain>,
    auth: UpstreamAuthConfig,
) -> (String, Arc<RecordingAudit>) {
    let audit = Arc::new(RecordingAudit::default());
    let pipeline = FailClosedPipeline::new(
        vec![Arc::new(Stage1Detector::default())],
        Arc::new(RulePolicyEngine::default()),
        Arc::new(InMemoryVault::new()),
    )
    .unwrap()
    .with_audit(audit.clone());
    let proxy = Proxy::with_pipeline(
        upstream,
        upstream,
        SessionId::new("keychain-proxy-test").unwrap(),
        pipeline,
    )
    .unwrap()
    .with_upstream_auth(store, auth);
    let server = proxy.bind(0).await.unwrap();
    let addr = server.local_addr().unwrap();
    assert_eq!(addr.ip(), Ipv4Addr::LOCALHOST);
    tokio::spawn(server.serve());
    (format!("http://{addr}"), audit)
}

#[tokio::test]
async fn injects_anthropic_and_openai_keys_strips_dummy_headers_and_redacts_all_gates() {
    let (upstream, captured) = spawn_mock_upstream().await;
    let store = Arc::new(InMemoryKeychain::new());
    let anth_ref = CredentialRef::for_account("anthropic-api-key").unwrap();
    let oai_ref = CredentialRef::for_account("openai-api-key").unwrap();
    store
        .set(&anth_ref, &SensitiveString::new(SYNTH_ANTHROPIC_KEY))
        .unwrap();
    store
        .set(&oai_ref, &SensitiveString::new(SYNTH_OPENAI_KEY))
        .unwrap();

    let (proxy_origin, audit) = start_proxy_with_keychain(
        &upstream,
        store,
        UpstreamAuthConfig {
            anthropic: Some(anth_ref),
            openai: Some(oai_ref),
        },
    )
    .await;

    let client = Client::builder().no_proxy().build().unwrap();

    // 1. Anthropic /v1/messages (PII in system prompt = Gate 2!)
    let anth_body = json!({
        "model": "claude-synthetic",
        "max_tokens": 64,
        "stream": false,
        "system": format!("Customer IBAN is {SYNTH_IBAN}"),
        "messages": [{"role": "user", "content": "Confirm IBAN."}]
    });
    let res = client
        .post(format!("{proxy_origin}/v1/messages"))
        .header("content-type", "application/json")
        .header("x-api-key", DUMMY_CLIENT_KEY)
        .header("authorization", format!("Bearer {DUMMY_CLIENT_KEY}"))
        .header("anthropic-version", "2023-06-01")
        .body(anth_body.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let reply_text = res.text().await.unwrap();
    assert!(reply_text.contains(SYNTH_IBAN));
    assert!(!reply_text.contains(SYNTH_ANTHROPIC_KEY));

    // 2. OpenAI /v1/chat/completions
    let chat_body = json!({
        "model": "gpt-synthetic",
        "stream": false,
        "messages": [{"role": "user", "content": format!("Check {SYNTH_IBAN}")}]
    });
    let res = client
        .post(format!("{proxy_origin}/v1/chat/completions"))
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {DUMMY_CLIENT_KEY}"))
        .body(chat_body.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let reply_text = res.text().await.unwrap();
    assert!(reply_text.contains(SYNTH_IBAN));
    assert!(!reply_text.contains(SYNTH_OPENAI_KEY));

    // 3. OpenAI /v1/responses
    let resp_body = json!({
        "model": "gpt-synthetic",
        "stream": false,
        "input": format!("Echo {SYNTH_IBAN}")
    });
    let res = client
        .post(format!("{proxy_origin}/v1/responses"))
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {DUMMY_CLIENT_KEY}"))
        .body(resp_body.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(res.text().await.unwrap().contains(SYNTH_IBAN));

    // Verify exact upstream headers and redacted bodies.
    let recorded = captured.lock().unwrap().clone();
    assert_eq!(recorded.len(), 3);

    // Anthropic: injected x-api-key, stripped dummy Authorization, redacted IBAN in system.
    assert_eq!(recorded[0].path, "/v1/messages");
    assert_eq!(recorded[0].x_api_key.as_deref(), Some(SYNTH_ANTHROPIC_KEY));
    assert_eq!(recorded[0].authorization, None);
    assert!(!recorded[0].body.contains("DE89"));
    assert!(recorded[0].body.contains("<IBAN_1>"));

    // OpenAI Chat & Responses: injected Bearer key, stripped dummy Authorization, redacted IBAN.
    for req in &recorded[1..] {
        assert_eq!(
            req.authorization.as_deref(),
            Some(format!("Bearer {SYNTH_OPENAI_KEY}").as_str())
        );
        assert!(!req.body.contains("DE89"));
        assert!(req.body.contains("<IBAN_1>"));
    }

    // Zero plaintext in recorded audit events.
    let audit_json = serde_json::to_string(&*audit.0.lock().unwrap()).unwrap();
    for secret in [
        SYNTH_ANTHROPIC_KEY,
        SYNTH_OPENAI_KEY,
        SYNTH_IBAN,
        "DE89370400440532013000",
    ] {
        assert!(!audit_json.contains(secret), "audit leaked `{secret}`");
    }
}

#[tokio::test]
async fn keychain_failures_revocation_timeout_and_panic_all_fail_closed_with_zero_upstream_calls() {
    let (upstream, captured) = spawn_mock_upstream().await;
    let store = Arc::new(InMemoryKeychain::new());
    let anth_ref = CredentialRef::for_account("anthropic-api-key").unwrap();

    let (proxy_origin, _) = start_proxy_with_keychain(
        &upstream,
        store.clone(),
        UpstreamAuthConfig {
            anthropic: Some(anth_ref.clone()),
            openai: None,
        },
    )
    .await;

    let client = Client::builder().no_proxy().build().unwrap();
    let valid_body = json!({
        "model": "claude-synthetic",
        "max_tokens": 32,
        "stream": false,
        "messages": [{"role": "user", "content": "hello"}]
    })
    .to_string();

    // 1. Missing credential -> 503 localshield_vault_failure, 0 upstream calls.
    let res = client
        .post(format!("{proxy_origin}/v1/messages"))
        .header("content-type", "application/json")
        .header("x-api-key", DUMMY_CLIENT_KEY)
        .body(valid_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    let err_json: Value = serde_json::from_str(&res.text().await.unwrap()).unwrap();
    assert_eq!(err_json["error"]["code"], "localshield_vault_failure");
    assert_eq!(captured.lock().unwrap().len(), 0);

    // 2. Locked keychain (AccessDenied) -> 503, 0 upstream calls.
    store
        .set(&anth_ref, &SensitiveString::new(SYNTH_ANTHROPIC_KEY))
        .unwrap();
    store.set_fault(KeychainFault::Fail(KeychainError::AccessDenied));
    let res = client
        .post(format!("{proxy_origin}/v1/messages"))
        .header("content-type", "application/json")
        .body(valid_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(captured.lock().unwrap().len(), 0);

    // 3. Unavailable OS daemon -> 503, 0 upstream calls.
    store.set_fault(KeychainFault::Fail(KeychainError::Unavailable {
        backend: KeychainBackendKind::LinuxSecretService,
        reason: Cow::Borrowed("daemon unreachable"),
    }));
    let res = client
        .post(format!("{proxy_origin}/v1/messages"))
        .header("content-type", "application/json")
        .body(valid_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(captured.lock().unwrap().len(), 0);

    // 4. Panic in keychain store -> 503 localshield_internal_panic, 0 upstream calls.
    store.set_fault(KeychainFault::Panic);
    let res = client
        .post(format!("{proxy_origin}/v1/messages"))
        .header("content-type", "application/json")
        .body(valid_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    let err_json: Value = serde_json::from_str(&res.text().await.unwrap()).unwrap();
    assert_eq!(err_json["error"]["code"], "localshield_internal_panic");
    assert_eq!(captured.lock().unwrap().len(), 0);

    // 5. Hanging keychain (> 2s worker budget) -> 503 localshield_timeout, 0 upstream calls.
    store.set_fault(KeychainFault::Delay(Duration::from_millis(2400)));
    let res = client
        .post(format!("{proxy_origin}/v1/messages"))
        .header("content-type", "application/json")
        .body(valid_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    let err_json: Value = serde_json::from_str(&res.text().await.unwrap()).unwrap();
    assert_eq!(err_json["error"]["code"], "localshield_timeout");
    assert_eq!(captured.lock().unwrap().len(), 0);

    // 6. Clear fault: normal request succeeds (1 upstream call), then body secret still blocks (422),
    //    then deleting key from keychain immediately revokes access (503, still 1 upstream call).
    store.clear_fault();
    let ok = client
        .post(format!("{proxy_origin}/v1/messages"))
        .header("content-type", "application/json")
        .body(valid_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
    assert_eq!(captured.lock().unwrap().len(), 1);

    let secret_body = json!({
        "model": "claude-synthetic",
        "max_tokens": 32,
        "stream": false,
        "messages": [{"role": "user", "content": "KEY=sk-ant-api03-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]
    })
    .to_string();
    let blocked = client
        .post(format!("{proxy_origin}/v1/messages"))
        .header("content-type", "application/json")
        .body(secret_body)
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(captured.lock().unwrap().len(), 1);

    // Revoke key mid-session.
    assert!(store.delete(&anth_ref).unwrap());
    let revoked = client
        .post(format!("{proxy_origin}/v1/messages"))
        .header("content-type", "application/json")
        .body(valid_body)
        .send()
        .await
        .unwrap();
    assert_eq!(revoked.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(captured.lock().unwrap().len(), 1);
}
