//! Offline MCP wire tests. All payloads and tool credentials are synthetic fixtures.
#![cfg(test)]
use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    extract::Request,
    http::{Method, StatusCode},
    response::IntoResponse,
};
use localshield_core::{
    Action, AuditError, AuditEvent, AuditSink, Detector, DetectorError, DetectorStage, Finding,
    Gate, PolicyEngine, PolicyError, ScanInput,
};
use localshield_detector::Stage1Detector;
use localshield_mcp::Server;
use localshield_vault::{FailClosedPipeline, InMemoryVault, RulePolicyEngine, VaultConfig};
use reqwest::Client;
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::net::TcpListener;

const EMAIL: &str = "synthetic@fixture.example";
const CALL: &str = r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"lookup","arguments":{"value":"synthetic@fixture.example"}}}"#;
const REPLY: &str = r#"{"jsonrpc":"2.0","id":9,"result":{"content":[{"type":"text","text":"DE89 3704 0044 0532 0130 00"}]}}"#;
const INIT: &str = r#"{"jsonrpc":"2.0","method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}},"id":1}"#;
const SESSION: &str = "mcp-session-id";

fn pipeline(detector: impl Detector + 'static) -> FailClosedPipeline {
    FailClosedPipeline::new(
        vec![Arc::new(detector)],
        Arc::new(RulePolicyEngine::default()),
        Arc::new(InMemoryVault::new()),
    )
    .unwrap()
}

async fn start(listener: &TcpListener, pipeline: FailClosedPipeline) -> String {
    let server = Server::bind(
        &format!("http://{}/upstream", listener.local_addr().unwrap()),
        0,
        pipeline,
    )
    .await
    .unwrap();
    let addr = server.local_addr().unwrap();
    assert!(addr.ip().is_loopback());
    tokio::spawn(server.serve());
    format!("http://{addr}/mcp")
}
fn client() -> Client {
    Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(8))
        .build()
        .unwrap()
}
fn post(url: &str, input: &str) -> reqwest::RequestBuilder {
    client()
        .post(url)
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .body(input.to_owned())
}

async fn mock(req: Request, log: Arc<Mutex<Vec<String>>>) -> axum::response::Response {
    let (parts, body) = req.into_parts();
    assert_eq!(parts.uri.path(), "/upstream");
    let body = String::from_utf8(to_bytes(body, 1024).await.unwrap().to_vec()).unwrap();
    log.lock().unwrap().push(body.clone());
    if body == INIT {
        assert!(!parts.headers.contains_key(SESSION));
        let reply = r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25","capabilities":{}}}"#;
        return (
            [
                ("content-type", "application/json"),
                (SESSION, "fixture-remote-id"),
            ],
            reply,
        )
            .into_response();
    }
    assert_eq!(parts.headers[SESSION], "fixture-remote-id");
    assert!(!parts.headers.contains_key("cookie"));
    if parts.method == Method::DELETE {
        return StatusCode::NO_CONTENT.into_response();
    }
    if body.contains("notifications/initialized") {
        return StatusCode::ACCEPTED.into_response();
    }
    if parts.method == Method::GET {
        assert_eq!(parts.headers["last-event-id"], "evt-2");
        let event = "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{\"data\":\"synthetic@fixture.example\"}}\n\n";
        return ([("content-type", "text/event-stream")], event).into_response();
    }
    assert_eq!(parts.headers["mcp-protocol-version"], "2025-11-25");
    if body.contains("tools/list") {
        let raw = "id: evt-2\ndata: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[{\"name\":\"z\"},{\"name\":\"a\",\"description\":\"synthetic@fixture.example\"}]}}\n\n";
        let stream = futures_util::stream::iter(
            raw.as_bytes()
                .chunks(1)
                .map(|part| Ok::<_, std::io::Error>(Bytes::from_static(part))),
        );
        return (
            [("content-type", "text/event-stream")],
            Body::from_stream(stream),
        )
            .into_response();
    }
    ([("content-type", "application/json")], REPLY).into_response()
}

#[tokio::test]
async fn identity_is_accepted_but_compression_and_ambiguous_headers_stay_blocked() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = start(&listener, pipeline(Stage1Detector::default())).await;
    let app = Router::new().fallback(|req: Request| async move {
        assert_eq!(req.headers()["accept-encoding"], "identity");
        assert_eq!(req.headers()["authorization"], "Bearer synthetic");
        (
            [
                ("content-type", "application/json"),
                ("content-encoding", "identity"),
            ],
            REPLY,
        )
    });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    for encodings in [
        vec!["gzip"],
        vec!["identity", "identity"],
        vec!["br, identity"],
    ] {
        let mut req = post(&url, CALL);
        for encoding in encodings {
            req = req.header("content-encoding", encoding);
        }
        assert_eq!(req.send().await.unwrap().status(), 422);
    }
    let reply = post(&url, CALL)
        .header("content-encoding", "Identity")
        .header("authorization", "Bearer synthetic")
        .send()
        .await
        .unwrap();
    assert_eq!(reply.status(), 200);
    assert!(!reply.text().await.unwrap().contains("DE89"));
}

#[tokio::test]
async fn malformed_method_http_error_uses_the_validated_id() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = start(&listener, pipeline(Stage1Detector::default())).await;
    let reply = post(&url, r#"{"jsonrpc":"2.0","method":[],"id":7}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(reply.status(), 422);
    let data: serde_json::Value = serde_json::from_str(&reply.text().await.unwrap()).unwrap();
    assert_eq!(data["id"], 7);
}

#[tokio::test]
async fn initialize_json_sse_get_notifications_and_delete() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = start(&listener, pipeline(Stage1Detector::default())).await;
    let sent = Arc::new(Mutex::new(Vec::new()));
    let log = sent.clone();
    let app = Router::new().fallback(move |req| mock(req, log));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let init = post(&url, INIT).send().await.unwrap();
    assert_eq!(init.status(), 200);
    let id = init.headers()[SESSION].clone();
    assert_ne!(id, "fixture-remote-id");
    let send = |body: &str| {
        post(&url, body)
            .header(SESSION, id.clone())
            .header("cookie", "local=ignored")
            .header("mcp-protocol-version", "2025-11-25")
    };
    let notify = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    assert_eq!(send(notify).send().await.unwrap().status(), 202);
    let result = send(CALL).send().await.unwrap();
    assert_eq!(result.status(), 200);
    assert_eq!(
        result.text().await.unwrap(),
        REPLY.replace("DE89 3704 0044 0532 0130 00", "<IBAN_1>")
    );
    let again = CALL.replace(EMAIL, "<IBAN_1>");
    assert_eq!(send(&again).send().await.unwrap().status(), 200);
    let list = send(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(
        list,
        "id: evt-2\ndata: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[{\"name\":\"a\",\"description\":\"<EMAIL_1>\"},{\"name\":\"z\"}]}}\n\n"
    );
    let events = client()
        .get(&url)
        .header(SESSION, id.clone())
        .header("last-event-id", "evt-2")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(events.contains("<EMAIL_1>") && !events.contains(EMAIL));
    assert_eq!(
        client()
            .delete(&url)
            .header(SESSION, id.clone())
            .send()
            .await
            .unwrap()
            .status(),
        204
    );
    assert_eq!(send(CALL).send().await.unwrap().status(), 404);
    let sent = sent.lock().unwrap();
    assert_eq!(sent.len(), 7);
    assert_eq!(sent[2], CALL.replace(EMAIL, "<EMAIL_1>"));
    assert_eq!(sent[3], again);
    assert!(
        sent.iter()
            .all(|body| !body.contains(EMAIL) && !body.contains("DE89"))
    );
}

struct Fault(&'static str);
impl Detector for Fault {
    fn id(&self) -> &str {
        "fixture"
    }
    fn stage(&self) -> DetectorStage {
        DetectorStage::Deterministic
    }
    fn detect(&self, _: &ScanInput<'_>) -> Result<Vec<Finding>, DetectorError> {
        match self.0 {
            "panic" => panic!("synthetic panic"),
            "timeout" => {
                std::thread::sleep(Duration::from_millis(2100));
                Err(DetectorError::Unavailable {
                    detector: "fixture".into(),
                    reason: "late".into(),
                })
            }
            _ => Err(DetectorError::Unavailable {
                detector: "fixture".into(),
                reason: "synthetic missing ONNX file".into(),
            }),
        }
    }
}
impl PolicyEngine for Fault {
    fn decide(&self, _: &Finding, _: Gate) -> Result<Action, PolicyError> {
        Err(PolicyError::Evaluation {
            reason: "synthetic".into(),
        })
    }
}
impl AuditSink for Fault {
    fn record(&self, _: &AuditEvent) -> Result<(), AuditError> {
        Err(AuditError::Io {
            reason: "synthetic".into(),
        })
    }
    fn flush(&self) -> Result<(), AuditError> {
        Ok(())
    }
}

#[tokio::test]
async fn chaos_blocks_before_a_single_upstream_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let real = || pipeline(Stage1Detector::default());
    let policy = FailClosedPipeline::new(
        vec![Arc::new(Stage1Detector::default())],
        Arc::new(Fault("policy")),
        Arc::new(InMemoryVault::new()),
    )
    .unwrap();
    let vault = InMemoryVault::with_config(VaultConfig {
        max_value_bytes: 1,
        ..Default::default()
    })
    .unwrap();
    let capacity = FailClosedPipeline::new(
        vec![Arc::new(Stage1Detector::default())],
        Arc::new(RulePolicyEngine::default()),
        Arc::new(vault),
    )
    .unwrap();
    for (pipeline, code) in [
        (pipeline(Fault("panic")), "localshield_internal_panic"),
        (pipeline(Fault("missing")), "localshield_detector_failure"),
        (pipeline(Fault("timeout")), "localshield_timeout"),
        (policy, "localshield_policy_failure"),
        (capacity, "localshield_vault_failure"),
        (
            real().with_audit(Arc::new(Fault("audit"))),
            "localshield_audit_failure",
        ),
    ] {
        let url = start(&listener, pipeline).await;
        let reply = post(&url, CALL).send().await.unwrap();
        assert_eq!(reply.status(), 503);
        let text = reply.text().await.unwrap();
        assert!(text.contains(code) && !text.contains(EMAIL));
    }
    let url = start(&listener, real()).await;
    for invalid in [
        "{".into(),
        CALL.replace(EMAIL, "sk-proj-0000000000000000"),
        CALL.replace("\"id\":9", "\"id\":9,\"id\":8"),
    ] {
        let reply = post(&url, &invalid).send().await.unwrap();
        assert_eq!(reply.status(), 422);
        assert!(!reply.text().await.unwrap().contains("sk-proj"));
    }
    assert_eq!(
        post(&url, CALL)
            .header("origin", "https://untrusted.example")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(300), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn rejects_untrusted_endpoints() {
    for target in [
        "http://example.test/mcp",
        "https://user:pass@example.test",
        "https://example.test/mcp?token=fixture",
        "file:///tmp",
    ] {
        assert!(
            Server::bind(target, 0, pipeline(Stage1Detector::default()))
                .await
                .is_err()
        );
    }
}
