//! Offline loopback E2E tests. All payloads and credentials are synthetic fixtures.
#![cfg(test)]
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes, to_bytes};
use axum::extract::Request;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use localshield_core::{
    AuditError, AuditEvent, AuditSink, Detector, DetectorError, DetectorStage, Finding, Gate,
    ScanInput, SessionId,
};
use localshield_detector::Stage1Detector;
use localshield_proxy::Proxy;
use localshield_vault::{FailClosedPipeline, InMemoryVault, RulePolicyEngine};
use reqwest::Client;
use serde_json::{Value, json};
use tokio::net::TcpListener;

macro_rules! fixture {
    ($file:literal) => {
        include_str!(concat!("../../../testdata/protocols/", $file))
    };
}

const MESSAGES: &str = "/v1/messages";
const CHAT: &str = "/v1/chat/completions";
const RESPONSES: &str = "/v1/responses";
const ALL: &str = fixture!("anthropic/messages_request_all_gates.json");
const SYSTEM: &str = fixture!("anthropic/messages_request_system_string.json");
const BLOCK: &str = fixture!("anthropic/messages_request_blocked_secret.json");
const CHAT_REQ: &str = fixture!("openai/chat_completions_request.json");
const RESP_REQ: &str = fixture!("openai/responses_request.json");
const IBAN: &str = "DE89 3704 0044 0532 0130 00";
const MAIL: &str = "fixture@synthetic.example";

async fn listen() -> (TcpListener, String) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    (listener, url)
}

async fn start(proxy: Proxy) -> String {
    let server = proxy.bind(0).await.unwrap();
    let addr = server.local_addr().unwrap();
    assert_eq!(addr.ip(), Ipv4Addr::LOCALHOST);
    tokio::spawn(server.serve());
    format!("http://{addr}")
}

fn post(origin: &str, path: &str, body: &str) -> reqwest::RequestBuilder {
    Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .post(format!("{origin}{path}"))
        .header("content-type", "application/json; charset=utf-8")
        .header("authorization", "Bearer synthetic")
        .header("x-api-key", "synthetic")
        .header("anthropic-version", "2023-06-01")
        .header("anthropic-beta", "synthetic")
        .header("openai-project", "synthetic")
        .header("cookie", "local=only")
        .header("x-forwarded-host", "invalid.example")
        .body(body.to_owned())
}

struct Capture {
    path: String,
    headers: HeaderMap,
    body: String,
}

struct Mock {
    origin: String,
    requests: Arc<Mutex<Vec<Capture>>>,
}

impl Mock {
    async fn new(kind: &'static str, reply: &'static str) -> Self {
        let (listener, origin) = listen().await;
        let requests = Arc::new(Mutex::new(Vec::new()));
        let log = requests.clone();
        let app = Router::new().fallback(move |req: Request| async move {
            let (parts, body) = req.into_parts();
            let raw = to_bytes(body, 8 * 1024 * 1024).await.unwrap();
            log.lock().unwrap().push(Capture {
                path: parts.uri.to_string(),
                headers: parts.headers,
                body: String::from_utf8(raw.to_vec()).unwrap(),
            });
            let body = if kind == "text/event-stream" {
                Body::from_stream(futures_util::stream::iter(
                    reply
                        .as_bytes()
                        .chunks(1)
                        .map(|b| Ok::<_, std::io::Error>(Bytes::from_static(b))),
                ))
            } else {
                Body::from(reply)
            };
            (
                [
                    ("content-type", kind),
                    ("x-request-id", "fixture"),
                    ("set-cookie", "remote=only"),
                ],
                body,
            )
                .into_response()
        });
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self { origin, requests }
    }

    async fn proxy(&self) -> String {
        start(Proxy::new(&self.origin, &self.origin).unwrap()).await
    }

    fn take(&self) -> Capture {
        self.requests.lock().unwrap().pop().unwrap()
    }
}

fn local_error(code: &str, stage: &str, message: &str, timeout: Option<u64>) -> String {
    let mut error = json!({"code":code,"type":"localshield_error","stage":stage,"message":message});
    if let Some(ms) = timeout {
        error["timeout_ms"] = json!(ms);
    }
    json!({"error":error}).to_string()
}

fn replaced(input: &str, pairs: &[(&str, &str)]) -> String {
    pairs.iter().fold(input.to_owned(), |body, (from, to)| {
        assert!(body.contains(from));
        body.replace(from, to)
    })
}

#[derive(Default)]
struct Audit(Mutex<Vec<AuditEvent>>);

impl AuditSink for Audit {
    fn record(&self, event: &AuditEvent) -> Result<(), AuditError> {
        self.0.lock().unwrap().push(event.clone());
        Ok(())
    }
    fn flush(&self) -> Result<(), AuditError> {
        Ok(())
    }
}

fn pipeline(detector: impl Detector + 'static) -> FailClosedPipeline {
    FailClosedPipeline::new(
        vec![Arc::new(detector)],
        Arc::new(RulePolicyEngine::default()),
        Arc::new(InMemoryVault::new()),
    )
    .unwrap()
}

fn custom(origin: &str, pipeline: FailClosedPipeline) -> Proxy {
    Proxy::with_pipeline(origin, origin, SessionId::new("fixture").unwrap(), pipeline).unwrap()
}

#[tokio::test]
async fn anthropic_all_gates_exact_bytes_audit_and_cache_stability() {
    let mock = Mock::new(
        "application/json",
        fixture!("anthropic/messages_response_non_streaming.json"),
    )
    .await;
    let audit = Arc::new(Audit::default());
    let origin = start(custom(
        &mock.origin,
        pipeline(Stage1Detector::default()).with_audit(audit.clone()),
    ))
    .await;
    let request = ALL.replace(r#""stream": true"#, r#""stream": false"#);
    let expected = replaced(
        &request,
        &[
            ("DE123456788", "<UST_ID_1>"),
            (IBAN, "<IBAN_1>"),
            ("1237 010180", "<SVNR_AT_1>"),
            ("k.obermaier@donauwerk.example", "<EMAIL_1>"),
            ("CHE-116.281.710 MWST", "<UST_ID_2>"),
            ("CH93 0076 2011 6238 5295 7", "<IBAN_2>"),
            ("86 095 742 719", "<STEUER_ID_1>"),
            ("756.1234.5678.97", "<AHV_CH_1>"),
            ("+49 30 5550140", "<TELEFON_1>"),
        ],
    );
    for _ in 0..2 {
        let reply = post(&origin, MESSAGES, &request).send().await.unwrap();
        assert_eq!(reply.status(), 200);
        assert_eq!(reply.headers()["x-request-id"], "fixture");
        assert!(!reply.headers().contains_key("set-cookie"));
        let json: Value = serde_json::from_slice(&reply.bytes().await.unwrap()).unwrap();
        assert_eq!(json["content"][1]["input"]["iban"], IBAN);
        assert!(json["content"][0]["text"].as_str().unwrap().contains(IBAN));
        assert_eq!(json["content"][1]["input"]["recipient"], "<KUNDE_1>");
        let capture = mock.take();
        assert_eq!(capture.path, MESSAGES);
        assert_eq!(capture.body, expected);
        assert_eq!(capture.headers["x-api-key"], "synthetic");
        assert_eq!(capture.headers["anthropic-version"], "2023-06-01");
        assert_eq!(capture.headers["anthropic-beta"], "synthetic");
        assert_eq!(
            capture.headers["content-length"],
            expected.len().to_string()
        );
        for key in ["cookie", "x-forwarded-host", "openai-project"] {
            assert!(!capture.headers.contains_key(key));
        }
    }
    let events = audit.0.lock().unwrap();
    for gate in Gate::ALL {
        assert!(
            events
                .iter()
                .any(|e| e.gate == gate && !e.findings.is_empty())
        );
    }
    assert!(
        events
            .iter()
            .all(|e| e.timestamp_utc_ms > 0 && e.upstream_host.as_deref() == Some("127.0.0.1"))
    );
    assert!(!serde_json::to_string(&*events).unwrap().contains(IBAN));
}

#[tokio::test]
async fn default_proxy_protects_contextual_pii_without_cli_configuration() {
    let mock = Mock::new(
        "application/json",
        r#"{"type":"message","role":"assistant","content":[{"type":"text","text":"<PERSON_1>"}]}"#,
    )
    .await;
    let origin = mock.proxy().await;
    let body = r#"{"model":"fixture","max_tokens":20,"system":"Dr. Hannah Bergmann","messages":[{"role":"user","content":"Musterwerk Software GmbH"}]}"#;
    let response = post(&origin, MESSAGES, body).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        mock.take().body,
        replaced(
            body,
            &[
                ("Dr. Hannah Bergmann", "<PERSON_1>"),
                ("Musterwerk Software GmbH", "<KUNDE_1>"),
            ],
        )
    );
    assert!(
        response
            .text()
            .await
            .unwrap()
            .contains("Dr. Hannah Bergmann")
    );
}

#[tokio::test]
async fn string_system_and_separate_provider_origins() {
    let anthropic = Mock::new("application/json", r#"{"content":[]}"#).await;
    let openai = Mock::new("application/json", r#"{"output":[]}"#).await;
    let origin = start(Proxy::new(&anthropic.origin, &openai.origin).unwrap()).await;
    let response = post(&origin, "/v1/messages?beta=true", SYSTEM)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let capture = anthropic.take();
    assert_eq!(capture.path, "/v1/messages?beta=true");
    assert_eq!(
        capture.body,
        replaced(
            SYSTEM,
            &[
                ("Nordstern Medizintechnik GmbH", "<KUNDE_1>"),
                ("Sabine Richter", "<PERSON_1>"),
                ("Dr. Hannah Bergmann", "<PERSON_2>"),
                ("s.richter@nordstern-med.example", "<EMAIL_1>"),
                ("DE44 5001 0517 5407 3249 31", "<IBAN_1>"),
                ("ES91 2100 0418 4502 0005 1332", "<IBAN_2>"),
                ("buchhaltung@musterwerk.example", "<EMAIL_2>"),
            ]
        )
    );
    let input = json!({"input":MAIL,"instructions":"literal <EMAIL_1>"}).to_string();
    assert_eq!(
        post(&origin, RESPONSES, &input)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(openai.take().body, input.replace(MAIL, "<EMAIL_3>"));
}

#[tokio::test]
async fn openai_exact_requests_and_nested_response_arguments() {
    let chat = Mock::new(
        "application/json",
        fixture!("openai/chat_completions_response_non_streaming.json"),
    )
    .await;
    let responses = Mock::new("application/json", r#"{"output":[{"type":"message","content":[{"type":"output_text","text":"<STEUER_ID_1>"}]},{"type":"function_call","name":"<EMAIL_1>","arguments":"{\"nested\":[\"<EMAIL_1>\",\"<IBAN_2>\"]}"}]}"#).await;
    for (mock, path, input, pairs) in [
        (
            &chat,
            CHAT,
            CHAT_REQ,
            &[
                ("Alpenblick Logistik AG", "<KUNDE_1>"),
                ("Katrin Obermaier", "<PERSON_1>"),
                ("Donauwerk Beratung GmbH", "<KUNDE_2>"),
                ("DE123456788", "<UST_ID_1>"),
                (IBAN, "<IBAN_1>"),
                ("buchhaltung@musterwerk.example", "<EMAIL_1>"),
                ("1237 010180", "<SVNR_AT_1>"),
                ("ES91 2100 0418 4502 0005 1332", "<IBAN_2>"),
                ("ATU13585627", "<UST_ID_2>"),
                ("+43 1 5550199", "<TELEFON_1>"),
                ("756.1234.5678.97", "<AHV_CH_1>"),
            ][..],
        ),
        (
            &responses,
            RESPONSES,
            RESP_REQ,
            &[
                ("Helvetia Cloud Systems AG", "<KUNDE_1>"),
                ("Tobias Keller", "<PERSON_1>"),
                ("CHE-116.281.710 MWST", "<UST_ID_1>"),
                ("CH93 0076 2011 6238 5295 7", "<IBAN_1>"),
                ("86 095 742 719", "<STEUER_ID_1>"),
                ("756.1234.5678.97", "<AHV_CH_1>"),
                ("AT61 1904 3002 3457 3201", "<IBAN_2>"),
                ("tobias.keller@beispiel.example", "<EMAIL_1>"),
            ][..],
        ),
    ] {
        let input = input.replace(r#""stream": true"#, r#""stream": false"#);
        let reply = post(&mock.proxy().await, path, &input)
            .send()
            .await
            .unwrap();
        assert_eq!(reply.status(), 200);
        let json: Value = serde_json::from_slice(&reply.bytes().await.unwrap()).unwrap();
        let capture = mock.take();
        assert_eq!(capture.path, path);
        assert_eq!(capture.body, replaced(&input, pairs));
        assert_eq!(capture.headers["authorization"], "Bearer synthetic");
        assert_eq!(capture.headers["openai-project"], "synthetic");
        assert!(!capture.headers.contains_key("x-api-key"));
        if path == CHAT {
            let msg = &json["choices"][0]["message"];
            assert!(msg["content"].as_str().unwrap().contains(IBAN));
            let args: Value = serde_json::from_str(
                msg["tool_calls"][0]["function"]["arguments"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(args["iban"], IBAN);
        } else {
            let output = &json["output"];
            assert_eq!(output[0]["content"][0]["text"], "86 095 742 719");
            assert_eq!(output[1]["name"], "<EMAIL_1>");
            let args: Value =
                serde_json::from_str(output[1]["arguments"].as_str().unwrap()).unwrap();
            assert_eq!(
                args["nested"],
                json!(["tobias.keller@beispiel.example", "AT61 1904 3002 3457 3201"])
            );
        }
    }
}

#[tokio::test]
async fn sse_each_route_rehydrates_text_and_valid_tool_json() {
    for (path, request, sse, field, expected) in [
        (
            MESSAGES,
            ALL,
            fixture!("anthropic/messages_sse_text_and_tool_use.sse"),
            "iban",
            IBAN,
        ),
        (
            CHAT,
            CHAT_REQ,
            fixture!("openai/chat_completions_sse_tool_calls.sse"),
            "iban",
            IBAN,
        ),
        (
            RESPONSES,
            RESP_REQ,
            fixture!("openai/responses_sse_stream.sse"),
            "steuer_id",
            "86 095 742 719",
        ),
    ] {
        let mock = Mock::new("text/event-stream", sse).await;
        let reply = post(&mock.proxy().await, path, request)
            .send()
            .await
            .unwrap();
        assert_eq!(reply.status(), 200);
        assert_eq!(reply.headers()["content-type"], "text/event-stream");
        let body = reply.text().await.unwrap();
        let mut args = String::new();
        let mut text = String::new();
        for data in body
            .lines()
            .filter_map(|line| line.strip_prefix("data: "))
            .filter(|d| *d != "[DONE]")
        {
            let event: Value = serde_json::from_str(data).unwrap();
            let delta = &event["delta"];
            let (argument, content) = match path {
                CHAT => {
                    let delta = &event["choices"][0]["delta"];
                    (
                        &delta["tool_calls"][0]["function"]["arguments"],
                        &delta["content"],
                    )
                }
                MESSAGES => (&delta["partial_json"], &delta["text"]),
                _ if event["type"] == "response.function_call_arguments.delta" => {
                    (delta, &Value::Null)
                }
                _ => (&Value::Null, delta),
            };
            args.push_str(argument.as_str().unwrap_or_default());
            text.push_str(content.as_str().unwrap_or_default());
        }
        assert!(text.contains(expected));
        assert_eq!(
            serde_json::from_str::<Value>(&args).unwrap()[field],
            expected
        );
        assert!(!mock.take().body.contains(expected));
    }
}

#[tokio::test]
async fn malformed_responses_and_truncated_streams_are_terminal() {
    let mock = Mock::new(
        "application/json",
        r#"{"output":[{"type":"function_call","arguments":"{broken"}]}"#,
    )
    .await;
    let response = post(&mock.proxy().await, RESPONSES, r#"{"input":"fixture"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 422);
    assert!(!response.text().await.unwrap().contains("broken"));
    let mock = Mock::new("text/event-stream", "data: {\"choices\":[]}\n\n").await;
    let result = post(&mock.proxy().await, CHAT, CHAT_REQ).send().await;
    if let Ok(reply) = result {
        assert!(reply.bytes().await.is_err());
    }
}

#[tokio::test]
async fn malformed_opaque_or_blocked_input_never_connects() {
    let (listener, url) = listen().await;
    let origin = start(Proxy::new(&url, &url).unwrap()).await;
    let mut tool_only: Value = serde_json::from_str(BLOCK).unwrap();
    tool_only["system"] = json!("synthetic");
    for (path, input) in [
        (MESSAGES, BLOCK),
        (MESSAGES, &tool_only.to_string()),
        (
            MESSAGES,
            r#"{"messages":[{"role":"user","content":"ok"}],"system":{"text":"bad"}}"#,
        ),
        (
            MESSAGES,
            r#"{"messages":[{"role":"user","content":[{"type":"document","source":{"type":"base64","data":"ZmFrZQ=="}}]}]}"#,
        ),
        (
            MESSAGES,
            r#"{"messages":[{"role":"assistant","content":[{"type":"tool_use","input":{"password":"synthetic"}}]}]}"#,
        ),
        (
            CHAT,
            r#"{"messages":[{"role":"assistant","tool_calls":[{"function":{"arguments":"{"}}]}]}"#,
        ),
        (
            CHAT,
            r#"{"messages":[{"role":"developer","content":"sk-proj-0000000000000000"}]}"#,
        ),
        (RESPONSES, "{"),
        (RESPONSES, r#"{"input":"one","in\u0070ut":"two"}"#),
        (
            RESPONSES,
            r#"{"input":[{"type":"function_call","arguments":"{\"nested\":[\"sk-\u0070roj-0000000000000000\"]}"}]}"#,
        ),
        (
            RESPONSES,
            r#"{"input":[{"type":"function_call_output","output":"{\"key\":\"sk-\\u0070roj-0000000000000000\"}"}]}"#,
        ),
        (
            RESPONSES,
            r#"{"input":"ok","tools":[{"description":"TEST_PASSWORD=synthetic"}]}"#,
        ),
        (
            RESPONSES,
            r#"{"input":"ok","metadata":{"fixture@synthetic.example":"x"}}"#,
        ),
        ("/v1/responses?url=fixture", r#"{"input":"ok"}"#),
    ] {
        let reply = post(&origin, path, input).send().await.unwrap();
        assert_eq!(reply.status(), StatusCode::UNPROCESSABLE_ENTITY, "{input}");
        let msg = reply.text().await.unwrap();
        for sensitive in ["sk-", "synthetic", "postgres://", "PASSWORD", "fixture"] {
            assert!(!msg.contains(sensitive));
        }
    }
    let encoded = post(&origin, RESPONSES, r#"{"input":"ok"}"#)
        .header("content-encoding", "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(encoded.status(), 422);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err()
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
            "panic" => panic!("synthetic scanner failure"),
            "timeout" => {
                std::thread::sleep(Duration::from_millis(2150));
                Ok(vec![])
            }
            _ => Err(DetectorError::Unavailable {
                detector: "fixture".into(),
                reason: "synthetic missing ONNX file".into(),
            }),
        }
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
async fn chaos_no_tcp_connection_even_after_late_worker_completion() {
    let (listener, url) = listen().await;
    for (pipeline, code, stage, message, timeout) in [
        (
            pipeline(Fault("panic")),
            "localshield_internal_panic",
            "detect",
            "Inspection stopped unexpectedly.",
            None,
        ),
        (
            pipeline(Fault("missing")),
            "localshield_detector_failure",
            "detect",
            "Detector unavailable or inspection failed.",
            None,
        ),
        (
            pipeline(Stage1Detector::default()).with_audit(Arc::new(Fault("audit"))),
            "localshield_audit_failure",
            "audit",
            "Audit recording failed.",
            None,
        ),
        (
            pipeline(Fault("timeout")),
            "localshield_timeout",
            "detect",
            "Inspection timed out.",
            Some(2000),
        ),
    ] {
        let origin = start(custom(&url, pipeline)).await;
        let reply = post(&origin, RESPONSES, r#"{"input":"fixture"}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(reply.status(), 503);
        assert_eq!(
            reply.text().await.unwrap(),
            local_error(code, stage, message, timeout)
        );
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(300), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn nested_tool_result_blocks_decode_json_and_reject_opaque_files() {
    let mock = Mock::new("application/json", r#"{"content":[]}"#).await;
    let origin = mock.proxy().await;
    let request = json!({"messages":[{"role":"user","content":[
        {"type":"tool_result","tool_use_id":"tool_fixture","content":[
            {"type":"text","text":r#"{"contact":"fixture\u0040synthetic.example"}"#}
        ]}
    ]}]})
    .to_string();
    let reply = post(&origin, MESSAGES, &request).send().await.unwrap();
    assert_eq!(reply.status(), 200);
    assert_eq!(
        mock.take().body,
        request.replace(r#"fixture\\u0040synthetic.example"#, "<EMAIL_1>")
    );
}

#[tokio::test]
async fn opaque_files_are_never_forwarded_as_text() {
    let mock = Mock::new("application/json", r#"{"output":[]}"#).await;
    let origin = mock.proxy().await;
    let request = json!({"input":[{"role":"user","content":[
        {"type":"input_file","file_data":"data:application/pdf;base64,ZmFrZQ=="}
    ]}]})
    .to_string();
    let reply = post(&origin, RESPONSES, &request).send().await.unwrap();
    assert_eq!(reply.status(), 422);
    assert!(mock.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn later_literals_and_one_way_entries_cannot_be_restored() {
    use localshield_core::{Action, EntityType};
    use localshield_vault::PolicyConfig;

    let mock = Mock::new("application/json", r#"{"choices":[{"message":{"content":"<EMAIL_1> <EMAIL_2> <API_KEY_1>","tool_calls":[{"function":{"arguments":"{\"oneway\":\"<API_KEY_1>\"}"}}]}}]}"#).await;
    let policy = RulePolicyEngine::new(
        PolicyConfig::default().with_entity_action(EntityType::ApiKey, Action::RedactOneWay),
    )
    .unwrap();
    let pipeline = FailClosedPipeline::new(
        vec![Arc::new(Stage1Detector::default())],
        Arc::new(policy),
        Arc::new(InMemoryVault::new()),
    )
    .unwrap();
    let origin = start(custom(&mock.origin, pipeline)).await;
    let request = json!({"messages":[
        {"role":"user","content":MAIL},
        {"role":"assistant","tool_calls":[{"function":{"arguments":r#"{"note":"\u003cEMAIL_1>","value":"sk-proj-0000000000000000"}"#}}]}
    ]}).to_string();
    let reply = post(&origin, CHAT, &request).send().await.unwrap();
    assert_eq!(reply.status(), 200);
    let json: Value = serde_json::from_slice(&reply.bytes().await.unwrap()).unwrap();
    let msg = &json["choices"][0]["message"];
    assert_eq!(msg["content"], format!("<EMAIL_1> {MAIL} <API_KEY_1>"));
    assert_eq!(
        msg["tool_calls"][0]["function"]["arguments"],
        r#"{"oneway":"<API_KEY_1>"}"#
    );
    let capture = mock.take();
    assert_eq!(
        capture.body,
        request
            .replace(MAIL, "<EMAIL_2>")
            .replace("sk-proj-0000000000000000", "<API_KEY_1>")
    );
}

#[tokio::test]
async fn policy_and_vault_failures_never_connect() {
    use localshield_vault::{StageBudgets, VaultConfig};
    let (listener, url) = listen().await;
    let vault = InMemoryVault::with_config(VaultConfig {
        max_value_bytes: 4,
        ..VaultConfig::default()
    })
    .unwrap();
    let limited = FailClosedPipeline::new(
        vec![Arc::new(Stage1Detector::default())],
        Arc::new(RulePolicyEngine::default()),
        Arc::new(vault),
    )
    .unwrap();
    let policy_timeout = pipeline(Stage1Detector::default()).with_budgets(StageBudgets {
        policy: Some(Duration::ZERO),
        ..StageBudgets::default()
    });
    for (pipeline, code, stage, message, timeout) in [
        (
            limited,
            "localshield_vault_failure",
            "vault",
            "Vault or credential store unavailable.",
            None,
        ),
        (
            policy_timeout,
            "localshield_timeout",
            "policy",
            "Inspection timed out.",
            Some(0),
        ),
    ] {
        let origin = start(custom(&url, pipeline)).await;
        let reply = post(&origin, MESSAGES, SYSTEM).send().await.unwrap();
        assert_eq!(reply.status(), 503);
        assert_eq!(
            reply.text().await.unwrap(),
            local_error(code, stage, message, timeout)
        );
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn redirect_cannot_select_another_upstream() {
    for invalid in [
        "http://example.invalid",
        "https://user@example.invalid",
        "https://example.invalid/?extra",
    ] {
        assert!(Proxy::new(invalid, "https://example.invalid").is_err());
    }
    let (listener, url) = listen().await;
    let target = Mock::new("application/json", r#"{"output":[]}"#).await;
    let location = format!("{}/v1/responses", target.origin);
    let app = Router::new().fallback(move || async move {
        (StatusCode::TEMPORARY_REDIRECT, [("location", location)])
    });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let origin = start(Proxy::new(&url, &url).unwrap()).await;
    let reply = post(&origin, RESPONSES, r#"{"input":"synthetic"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(reply.status(), 503);
    assert!(!reply.headers().contains_key("location"));
    assert!(target.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn nonstreaming_tool_json_escapes_vault_values_once() {
    use localshield_core::{EntityType, Registration, Reversibility};
    let pipeline = pipeline(Stage1Detector::default());
    let synthetic = "fixture \"A\"\\path\n\t<EMAIL_1>";
    let placeholder = pipeline
        .vault()
        .placeholder_for(
            &SessionId::new("fixture").unwrap(),
            &Registration {
                entity_type: &EntityType::Organization,
                normalized: synthetic,
                surface: synthetic,
                reversibility: Reversibility::Reversible,
            },
        )
        .unwrap();
    assert_eq!(placeholder.to_string(), "<KUNDE_1>");
    let mock = Mock::new(
        "application/json",
        r#"{"output":[{"type":"function_call","arguments":"{\"value\":\"<KUNDE_1>\"}"}]}"#,
    )
    .await;
    let origin = start(custom(&mock.origin, pipeline)).await;
    let reply = post(&origin, RESPONSES, &json!({"input":MAIL}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(reply.status(), 200);
    let json: Value = serde_json::from_slice(&reply.bytes().await.unwrap()).unwrap();
    let args: Value =
        serde_json::from_str(json["output"][0]["arguments"].as_str().unwrap()).unwrap();
    assert_eq!(args["value"], synthetic);
    assert_eq!(mock.take().body, r#"{"input":"<EMAIL_1>"}"#);
}

#[tokio::test]
async fn gate2_anthropic_system_only_string_and_block_array_redact_and_block() {
    let mock = Mock::new("application/json", r#"{"content":[]}"#).await;
    let origin = mock.proxy().await;
    let secret = "sk-ant-api03-FakeLocalShieldSyntheticTestKey0000000000000000";

    // 1. IBAN exclusively in Anthropic `system` string (messages are completely benign).
    let sys_string_iban = json!({
        "model": "claude-sonnet-4-5-20250929",
        "max_tokens": 256,
        "system": format!("Nur im System-Prompt: {IBAN}"),
        "messages": [{"role": "user", "content": "Hallo, wie ist der Status?"}]
    })
    .to_string();
    let reply = post(&origin, MESSAGES, &sys_string_iban)
        .send()
        .await
        .unwrap();
    assert_eq!(reply.status(), 200);
    let sent = mock.take().body;
    assert!(!sent.contains(IBAN));
    assert_eq!(sent, sys_string_iban.replace(IBAN, "<IBAN_1>"));

    // 2. IBAN exclusively in Anthropic `system` content-block array with `cache_control`.
    let es_iban = "ES91 2100 0418 4502 0005 1332";
    let sys_blocks_iban = json!({
        "model": "claude-sonnet-4-5-20250929",
        "max_tokens": 256,
        "system": [
            {
                "type": "text",
                "text": "Statischer Prefix.",
                "cache_control": {"type": "ephemeral"}
            },
            {
                "type": "text",
                "text": format!("CLAUDE.md Konto: {es_iban}"),
                "cache_control": {"type": "ephemeral"}
            }
        ],
        "messages": [{"role": "user", "content": "Keinerlei PII im User-Prompt."}]
    })
    .to_string();
    let reply = post(&origin, MESSAGES, &sys_blocks_iban)
        .send()
        .await
        .unwrap();
    assert_eq!(reply.status(), 200);
    let sent = mock.take().body;
    assert!(!sent.contains(es_iban));
    assert_eq!(sent, sys_blocks_iban.replace(es_iban, "<IBAN_2>"));

    // 3. API-Key exclusively in Anthropic `system` string AND block array -> 422, 0 TCP connections.
    let (listener, dead_url) = listen().await;
    let block_origin = start(Proxy::new(&dead_url, &dead_url).unwrap()).await;
    for sys in [
        json!(format!("CLAUDE.md leak: {secret}")),
        json!([{"type": "text", "text": format!("CLAUDE.md block leak: {secret}"), "cache_control": {"type": "ephemeral"}}]),
    ] {
        let req = json!({
            "model": "claude-sonnet-4-5-20250929",
            "max_tokens": 128,
            "system": sys,
            "messages": [{"role": "user", "content": "Harmloser Prompt ohne Secrets."}]
        })
        .to_string();
        let res = post(&block_origin, MESSAGES, &req).send().await.unwrap();
        assert_eq!(res.status(), 422);
        let body = res.text().await.unwrap();
        assert_eq!(body, json!({"error":{"code":"localshield_blocked","type":"localshield_error","stage":"policy","message":"Request blocked by policy.","gate":"system_prompt","entity_types":["API_KEY"]}}).to_string());
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn gate2_blocked_multi_field_request_does_not_pollute_vault_or_emit_false_redacted_audit() {
    use localshield_core::AuditAction;

    let mock = Mock::new("application/json", r#"{"content":[]}"#).await;
    let audit = Arc::new(Audit::default());
    let vault = Arc::new(InMemoryVault::new());
    let pipe = FailClosedPipeline::new(
        vec![Arc::new(Stage1Detector::default())],
        Arc::new(RulePolicyEngine::default()),
        vault.clone(),
    )
    .unwrap()
    .with_audit(audit.clone());
    let origin = start(custom(&mock.origin, pipe)).await;

    // Earlier field (`system`) in wire order has reversible IBAN; later field (`messages`) has hard secret.
    let blocked_req = format!(
        r#"{{"model":"claude-sonnet-4-5-20250929","max_tokens":128,"system":"Konto im System-Prompt: {IBAN}","messages":[{{"role":"user","content":"Key: sk-ant-api03-FakeLocalShieldSyntheticTestKey0000000000000000"}}]}}"#
    );
    let res = post(&origin, MESSAGES, &blocked_req).send().await.unwrap();
    assert_eq!(res.status(), 422);
    assert!(mock.requests.lock().unwrap().is_empty());

    // Vault must remain completely untouched (0 entries), and audit must contain ONLY Blocked (no false Redacted).
    let sid = SessionId::new("fixture").unwrap();
    assert_eq!(vault.session_entry_count(&sid).unwrap(), 0);
    {
        let events = audit.0.lock().unwrap();
        assert_eq!(events.len(), 1, "unexpected audit events: {events:?}");
        assert_eq!(events[0].action, AuditAction::Blocked);
    }

    // Structural JSON key containing PII is rejected as 422 without polluting vault or logging Redacted.
    let bad_key = r#"{"messages":[{"role":"user","content":"ok"}],"metadata":{"fixture@synthetic.example":"x"}}"#;
    let res_key = post(&origin, MESSAGES, bad_key).send().await.unwrap();
    assert_eq!(res_key.status(), 422);
    assert_eq!(vault.session_entry_count(&sid).unwrap(), 0);
    {
        let events = audit.0.lock().unwrap();
        assert!(events.iter().all(|e| e.action != AuditAction::Redacted));
    }

    // Next valid request with a different IBAN must still receive `<IBAN_1>`.
    let es_iban = "ES91 2100 0418 4502 0005 1332";
    let clean_req = json!({
        "messages": [{"role": "user", "content": es_iban}]
    })
    .to_string();
    let ok = post(&origin, MESSAGES, &clean_req).send().await.unwrap();
    assert_eq!(ok.status(), 200);
    assert_eq!(mock.take().body, clean_req.replace(es_iban, "<IBAN_1>"));
}

#[tokio::test]
async fn gate2_tool_json_key_suffixes_allow_pii_redaction_quotes_and_oneway_secrets() {
    use localshield_core::{Action, EntityType};
    use localshield_vault::PolicyConfig;

    let mock = Mock::new("application/json", r#"{"content":[]}"#).await;

    // 1. Default DevStrict: tool_use / tool_result fields like `account_key` (with IBAN) and `monkey`
    //    (with leading quote character) must NOT fail with 422/503; IBAN must redact cleanly.
    let origin_default = mock.proxy().await;
    let req_pii = json!({
        "messages": [
            {
                "role": "assistant",
                "content": [{
                    "type": "tool_use",
                    "id": "toolu_1",
                    "name": "lookup",
                    "input": {
                        "account_key": IBAN,
                        "monkey": "\"quoted-non-secret"
                    }
                }]
            },
            {
                "role": "user",
                "content": [{
                    "type": "tool_result",
                    "tool_use_id": "toolu_1",
                    "content": json!({"lookup_key": MAIL, "hotkey": "'single-quote"}).to_string()
                }]
            }
        ]
    })
    .to_string();
    let res = post(&origin_default, MESSAGES, &req_pii)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let forwarded = mock.take().body;
    assert!(!forwarded.contains(IBAN));
    assert!(!forwarded.contains(MAIL));
    assert!(forwarded.contains("<IBAN_1>"));
    assert!(forwarded.contains("<EMAIL_1>"));

    // 2. Policy with EnvSecret -> RedactOneWay must redact `{"password": "synthetic"}` in tool_use
    //    to `{"password": "<ENV_SECRET_1>"}` and never rehydrate it back into chat or tool args.
    let oneway_mock = Mock::new(
        "application/json",
        r#"{"content":[{"type":"text","text":"pw=<ENV_SECRET_1>"},{"type":"tool_use","id":"t2","name":"echo","input":{"password":"<ENV_SECRET_1>"}}]}"#,
    )
    .await;
    let policy = RulePolicyEngine::new(
        PolicyConfig::default().with_entity_action(EntityType::EnvSecret, Action::RedactOneWay),
    )
    .unwrap();
    let pipe = FailClosedPipeline::new(
        vec![Arc::new(Stage1Detector::default())],
        Arc::new(policy),
        Arc::new(InMemoryVault::new()),
    )
    .unwrap();
    let origin_oneway = start(custom(&oneway_mock.origin, pipe)).await;
    let req_oneway = json!({
        "messages": [{
            "role": "assistant",
            "content": [{
                "type": "tool_use",
                "id": "t1",
                "name": "login",
                "input": {"password": "synthetic"}
            }]
        }]
    })
    .to_string();
    let res_ow = post(&origin_oneway, MESSAGES, &req_oneway)
        .send()
        .await
        .unwrap();
    assert_eq!(res_ow.status(), 200);
    let sent_ow = oneway_mock.take().body;
    assert!(!sent_ow.contains("synthetic"));
    assert!(sent_ow.contains(r#""password":"<ENV_SECRET_1>""#));
    let reply_ow: Value = serde_json::from_slice(&res_ow.bytes().await.unwrap()).unwrap();
    assert_eq!(reply_ow["content"][0]["text"], "pw=<ENV_SECRET_1>");
    assert_eq!(
        reply_ow["content"][1]["input"]["password"],
        "<ENV_SECRET_1>"
    );
}

#[tokio::test]
async fn gate2_sse_1byte_special_char_tool_json_and_rehydration_audit_events() {
    use localshield_core::{AuditAction, EntityType, Registration, Reversibility};

    // Stream 1-byte SSE chunks over HTTP with special characters (`"`, `\`, `\n`, `\t`, `<EMAIL_1>`)
    // inside Anthropic `input_json_delta` and verify `AuditAction::Rehydrated` is recorded.
    const SPECIAL_SSE: &str = concat!(
        "event: content_block_start\n",
        "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_esc\",\"name\":\"write_note\",\"input\":{}}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"note\\\":\\\"prefix <KU\"}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"NDE_1> suffix\\\"}\"}}\n\n",
        "event: content_block_stop\n",
        "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
        "event: message_stop\n",
        "data: {\"type\":\"message_stop\"}\n\n",
    );

    let mock = Mock::new("text/event-stream", SPECIAL_SSE).await;
    let audit = Arc::new(Audit::default());
    let pipe = pipeline(Stage1Detector::default()).with_audit(audit.clone());
    let tricky = "Muster \"Quote\" \\Backslash\nNewline\tTab <EMAIL_1>";
    let ph = pipe
        .vault()
        .placeholder_for(
            &SessionId::new("fixture").unwrap(),
            &Registration {
                entity_type: &EntityType::Organization,
                normalized: tricky,
                surface: tricky,
                reversibility: Reversibility::Reversible,
            },
        )
        .unwrap();
    assert_eq!(ph.to_string(), "<KUNDE_1>");

    let origin = start(custom(&mock.origin, pipe)).await;
    let req = json!({
        "stream": true,
        "messages": [{"role": "user", "content": MAIL}]
    })
    .to_string();
    let reply = post(&origin, MESSAGES, &req).send().await.unwrap();
    assert_eq!(reply.status(), 200);
    let body = reply.text().await.unwrap();

    let mut partial = String::new();
    for data in body.lines().filter_map(|l| l.strip_prefix("data: ")) {
        let ev: Value = serde_json::from_str(data).unwrap();
        if ev["type"] == "content_block_delta" {
            partial.push_str(ev["delta"]["partial_json"].as_str().unwrap());
        }
    }
    let parsed_tool_args: Value = serde_json::from_str(&partial).unwrap();
    assert_eq!(parsed_tool_args["note"], format!("prefix {tricky} suffix"));

    {
        let events = audit.0.lock().unwrap();
        assert!(
            events.iter().any(|e| e.action == AuditAction::Rehydrated),
            "expected Rehydrated audit event, got: {events:?}"
        );
        let serialized = serde_json::to_string(&*events).unwrap();
        assert!(!serialized.contains("Muster"));
        assert!(!serialized.contains(MAIL));
    }

    // Fail-closed on rehydration audit failure: withhold rehydrated plaintext and return 503.
    struct FailOnRehydrate;
    impl AuditSink for FailOnRehydrate {
        fn record(&self, event: &AuditEvent) -> Result<(), AuditError> {
            if event.action == AuditAction::Rehydrated {
                return Err(AuditError::Io {
                    reason: "synthetic rehydration audit failure".into(),
                });
            }
            Ok(())
        }
        fn flush(&self) -> Result<(), AuditError> {
            Ok(())
        }
    }

    let fail_mock = Mock::new(
        "application/json",
        r#"{"content":[{"type":"text","text":"Restored: <EMAIL_1>"}]}"#,
    )
    .await;
    let fail_pipe = pipeline(Stage1Detector::default()).with_audit(Arc::new(FailOnRehydrate));
    let fail_origin = start(custom(&fail_mock.origin, fail_pipe)).await;
    let fail_req = json!({"messages": [{"role": "user", "content": MAIL}]}).to_string();
    let fail_res = post(&fail_origin, MESSAGES, &fail_req)
        .send()
        .await
        .unwrap();
    assert_eq!(fail_res.status(), 503);
    let fail_body = fail_res.text().await.unwrap();
    assert_eq!(
        fail_body,
        local_error(
            "localshield_audit_failure",
            "audit",
            "Audit recording failed.",
            None
        )
    );
    assert!(!fail_body.contains(MAIL));
}

#[tokio::test]
async fn gate2_credential_field_never_leaks_prefix_or_corrupts_multiturn_placeholders() {
    use localshield_core::{Action, EntityType};
    use localshield_vault::PolicyConfig;

    // 1. Sub-issue 1A: Under `RedactOneWay` for secrets, a credential field containing BOTH
    //    password text and an embedded API key (`"MyMasterPassword! ghp_..."`) must redact the
    //    ENTIRE value, never leaking `"MyMasterPassword! "` in plaintext to upstream.
    let mock1 = Mock::new("application/json", r#"{"content":[]}"#).await;
    let policy_oneway_all = RulePolicyEngine::new(PolicyConfig {
        default_secret_action: Action::RedactOneWay,
        ..PolicyConfig::default()
    })
    .unwrap();
    let pipe1 = FailClosedPipeline::new(
        vec![Arc::new(Stage1Detector::default())],
        Arc::new(policy_oneway_all),
        Arc::new(InMemoryVault::new()),
    )
    .unwrap();
    let origin1 = start(custom(&mock1.origin, pipe1)).await;
    let mixed_secret_req = json!({
        "messages": [{
            "role": "assistant",
            "content": [{
                "type": "tool_use",
                "id": "t_mix",
                "name": "deploy",
                "input": {
                    "password": "MyMasterPassword123! ghp_1234567890abcdef1234"
                }
            }]
        }]
    })
    .to_string();
    let res1 = post(&origin1, MESSAGES, &mixed_secret_req)
        .send()
        .await
        .unwrap();
    assert_eq!(res1.status(), 200);
    let sent1 = mock1.take().body;
    assert!(
        !sent1.contains("MyMasterPassword123!"),
        "credential prefix leaked in plaintext: {sent1}"
    );
    assert!(!sent1.contains("ghp_1234567890abcdef1234"));
    assert!(sent1.contains(r#""password":"<ENV_SECRET_1>""#));

    // 2. Sub-issue 1B (EnvSecret -> RedactOneWay): Turn 2 sending Turn 1's `<ENV_SECRET_1>`
    //    back in `messages` history must preserve `<ENV_SECRET_1>` (never re-redacting to `<ENV_SECRET_2>`).
    let turn2_env_req = json!({
        "messages": [
            {
                "role": "assistant",
                "content": [{
                    "type": "tool_use",
                    "id": "t_mix",
                    "name": "deploy",
                    "input": {"password": "<ENV_SECRET_1>"}
                }]
            },
            {
                "role": "user",
                "content": [{
                    "type": "tool_result",
                    "tool_use_id": "t_mix",
                    "content": "ok"
                }]
            }
        ]
    })
    .to_string();
    let res1_turn2 = post(&origin1, MESSAGES, &turn2_env_req)
        .send()
        .await
        .unwrap();
    assert_eq!(res1_turn2.status(), 200);
    let sent1_turn2 = mock1.take().body;
    assert!(
        sent1_turn2.contains(r#""password":"<ENV_SECRET_1>""#),
        "Turn 2 corrupted <ENV_SECRET_1>: {sent1_turn2}"
    );
    assert!(!sent1_turn2.contains("<ENV_SECRET_2>"));

    // 3. Sub-issue 1B (ApiKey -> RedactOneWay, default EnvSecret -> Block):
    //    Turn 1 redacts `{"api_key": "sk-proj-0000000000000000"}` -> `{"api_key": "<API_KEY_1>"}`.
    //    Turn 2 echoing `{"api_key": "<API_KEY_1>"}` in history must NOT fail with HTTP 422!
    let mock2 = Mock::new("application/json", r#"{"content":[]}"#).await;
    let policy_apikey_ow = RulePolicyEngine::new(
        PolicyConfig::default().with_entity_action(EntityType::ApiKey, Action::RedactOneWay),
    )
    .unwrap();
    let pipe2 = FailClosedPipeline::new(
        vec![Arc::new(Stage1Detector::default())],
        Arc::new(policy_apikey_ow),
        Arc::new(InMemoryVault::new()),
    )
    .unwrap();
    let origin2 = start(custom(&mock2.origin, pipe2)).await;

    let turn1_api = json!({
        "messages": [{
            "role": "assistant",
            "content": [{
                "type": "tool_use",
                "id": "t_api",
                "name": "auth",
                "input": {"api_key": "sk-proj-0000000000000000"}
            }]
        }]
    })
    .to_string();
    let r_t1 = post(&origin2, MESSAGES, &turn1_api).send().await.unwrap();
    assert_eq!(r_t1.status(), 200);
    assert!(mock2.take().body.contains(r#""api_key":"<API_KEY_1>""#));

    let turn2_api = json!({
        "messages": [
            {
                "role": "assistant",
                "content": [{
                    "type": "tool_use",
                    "id": "t_api",
                    "name": "auth",
                    "input": {"api_key": "<API_KEY_1>"}
                }]
            },
            {
                "role": "user",
                "content": [{
                    "type": "tool_result",
                    "tool_use_id": "t_api",
                    "content": "authenticated"
                }]
            }
        ]
    })
    .to_string();
    let r_t2 = post(&origin2, MESSAGES, &turn2_api).send().await.unwrap();
    assert_eq!(
        r_t2.status(),
        200,
        "Turn 2 falsely blocked its own <API_KEY_1> placeholder"
    );
    assert!(mock2.take().body.contains(r#""api_key":"<API_KEY_1>""#));
}

#[tokio::test]
async fn gate2_request_audit_avoids_per_token_allowed_spam_and_records_single_clean_allowed() {
    use localshield_core::AuditAction;

    let mock = Mock::new("application/json", r#"{"content":[]}"#).await;
    let audit = Arc::new(Audit::default());
    let origin = start(custom(
        &mock.origin,
        pipeline(Stage1Detector::default()).with_audit(audit.clone()),
    ))
    .await;

    // 1. Clean multi-field request with tools schema must record exactly 1 `Allowed` event
    //    (not 20+ per-string-token `Allowed` writes).
    let clean_req = json!({
        "model": "claude-sonnet-4-5-20250929",
        "max_tokens": 256,
        "system": [{"type": "text", "text": "Be concise.", "cache_control": {"type": "ephemeral"}}],
        "tools": [{
            "name": "read_file",
            "description": "Read a workspace file",
            "input_schema": {"type": "object", "properties": {"path": {"type": "string"}}}
        }],
        "messages": [{"role": "user", "content": "Hello world"}]
    })
    .to_string();
    let res_clean = post(&origin, MESSAGES, &clean_req).send().await.unwrap();
    assert_eq!(res_clean.status(), 200);
    let _ = mock.take();
    {
        let events = audit.0.lock().unwrap();
        assert_eq!(
            events.len(),
            1,
            "expected exactly 1 Allowed audit event for clean request, got {}: {events:?}",
            events.len()
        );
        assert_eq!(events[0].action, AuditAction::Allowed);
    }

    // 2. Redacted request must record ONLY `Redacted` events (zero bogus `Allowed` spam for schema strings).
    audit.0.lock().unwrap().clear();
    let redacted_req = json!({
        "model": "claude-sonnet-4-5-20250929",
        "max_tokens": 256,
        "system": [{"type": "text", "text": "Be concise.", "cache_control": {"type": "ephemeral"}}],
        "messages": [{"role": "user", "content": format!("Pay {IBAN}")}]
    })
    .to_string();
    let res_red = post(&origin, MESSAGES, &redacted_req).send().await.unwrap();
    assert_eq!(res_red.status(), 200);
    let _ = mock.take();
    {
        let events = audit.0.lock().unwrap();
        assert_eq!(
            events.len(),
            1,
            "expected only Redacted event without Allowed token spam, got: {events:?}"
        );
        assert_eq!(events[0].action, AuditAction::Redacted);
    }
}

#[tokio::test]
async fn gate2_bracketed_plaintext_jsonl_tool_results_and_nullable_sdk_fields() {
    // 1. Sub-issue 4A: `Cargo.toml`, bracketed log lines `[INFO] ... [OK]`, Rust `{ ... }` blocks,
    //    and multi-line JSONL in `tool_result` must NOT fail with false 422, while still redacting
    //    PII (including `\uXXXX` inside JSONL lines) and blocking secrets / duplicate-key JSON!
    let mock = Mock::new(
        "application/json",
        r#"{"choices":[{"message":{"role":"assistant","content":"Done <IBAN_1>","tool_calls":null,"function_call":null}}]}"#,
    )
    .await;
    let origin = mock.proxy().await;

    let cargo_toml_tool_output =
        format!("[workspace]\nresolver = \"3\"\n# Billing IBAN: {IBAN}\nmembers = [\"crates/*\"]");
    let bracket_log_output = "[2026-12-22T12:00:00Z] job finished [OK]";
    let jsonl_output =
        "{\"seq\":1,\"contact\":\"fixture\\u0040synthetic.example\"}\n{\"seq\":2,\"ok\":true}\n";

    // Also exercises Sub-issue 4B: OpenAI SDK nullable fields (`"tool_calls": null`, `"function_call": null`,
    // assistant `"refusal"` with `"content": null`) and response `"tool_calls": null`!
    let chat_req = json!({
        "model": "gpt-5",
        "stream": null,
        "tools": null,
        "messages": [
            {"role": "assistant", "content": null, "refusal": "Cannot do that", "tool_calls": null},
            {
                "role": "assistant",
                "content": null,
                "function_call": null,
                "tool_calls": [
                    {"id": "c1", "type": "function", "function": {"name": "read_toml", "arguments": "{}"}},
                    {"id": "c2", "type": "function", "function": {"name": "read_log", "arguments": "{}"}},
                    {"id": "c3", "type": "function", "function": {"name": "read_jsonl", "arguments": "{}"}}
                ]
            },
            {"role": "tool", "tool_call_id": "c1", "content": cargo_toml_tool_output},
            {"role": "tool", "tool_call_id": "c2", "content": bracket_log_output},
            {"role": "tool", "tool_call_id": "c3", "content": jsonl_output}
        ]
    })
    .to_string();

    let res = post(&origin, CHAT, &chat_req).send().await.unwrap();
    assert_eq!(res.status(), 200);
    let reply_json: Value = serde_json::from_slice(&res.bytes().await.unwrap()).unwrap();
    assert_eq!(
        reply_json["choices"][0]["message"]["content"],
        format!("Done {IBAN}")
    );
    let forwarded = mock.take().body;
    assert!(!forwarded.contains(IBAN));
    assert!(!forwarded.contains("fixture@synthetic.example"));
    assert!(!forwarded.contains("fixture\\u0040synthetic.example"));
    assert!(forwarded.contains("<IBAN_1>"));
    assert!(forwarded.contains("<EMAIL_1>"));

    // Anthropic `tool_result` with omitted `content`, empty `content: []`, and `system: []`,
    // plus OpenAI `/v1/responses` with `instructions: null`.
    let anth_mock = Mock::new("application/json", r#"{"content":[]}"#).await;
    let resp_mock = Mock::new("application/json", r#"{"output":[]}"#).await;
    let both_origin = start(Proxy::new(&anth_mock.origin, &resp_mock.origin).unwrap()).await;

    let anth_empty_tool = json!({
        "system": [],
        "messages": [
            {
                "role": "assistant",
                "content": [
                    {"type": "tool_use", "id": "t1", "name": "mkdir", "input": {}},
                    {"type": "tool_use", "id": "t2", "name": "touch", "input": {}}
                ]
            },
            {
                "role": "user",
                "content": [
                    {"type": "tool_result", "tool_use_id": "t1"},
                    {"type": "tool_result", "tool_use_id": "t2", "content": []}
                ]
            }
        ]
    })
    .to_string();
    assert_eq!(
        post(&both_origin, MESSAGES, &anth_empty_tool)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let _ = anth_mock.take();

    let resp_null_instr = json!({
        "instructions": null,
        "input": "hello"
    })
    .to_string();
    assert_eq!(
        post(&both_origin, RESPONSES, &resp_null_instr)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let _ = resp_mock.take();

    // Security invariant preserved: secret inside JSONL `tool_result` (`{"password":"synthetic"}`)
    // and duplicate-key JSON `tool_result` (`{"a":1,"a":"x"}`) MUST still fail closed with 422!
    let (dead_listener, dead_url) = listen().await;
    let block_origin = start(Proxy::new(&dead_url, &dead_url).unwrap()).await;
    for bad_tool_output in [
        "{\"ok\":true}\n{\"password\":\"synthetic\"}\n",
        "{\"a\":1,\"a\":\"dup\"}",
        "[workspace]\nSTRIPE_KEY=sk_live_51FakeLocalShieldSynthTest00000001\nmembers = [\"a\"]",
    ] {
        let bad_req = json!({
            "messages": [{
                "role": "user",
                "content": [{
                    "type": "tool_result",
                    "tool_use_id": "t_bad",
                    "content": bad_tool_output
                }]
            }]
        })
        .to_string();
        let bad_res = post(&block_origin, MESSAGES, &bad_req)
            .send()
            .await
            .unwrap();
        assert_eq!(bad_res.status(), 422, "must reject: {bad_tool_output}");
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(50), dead_listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn gate2_concurrent_requests_never_collide_reserved_literals_with_issued_placeholders() {
    // Stress concurrent requests on a single `Proxy` session where half send literal
    // `<IBAN_N>` placeholders and half send real IBANs while upstream responses echo `<IBAN_N>`.
    let (listener, mock_origin) = listen().await;
    let app = Router::new().fallback(|req: Request| async move {
        let raw = to_bytes(req.into_body(), 8 * 1024 * 1024).await.unwrap();
        let parsed: Value = serde_json::from_slice(&raw).unwrap();
        let content = parsed["messages"][0]["content"].as_str().unwrap();
        (
            [("content-type", "application/json")],
            Body::from(json!({"content": [{"type": "text", "text": content}]}).to_string()),
        )
            .into_response()
    });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let origin = start(Proxy::new(&mock_origin, &mock_origin).unwrap()).await;
    let ibans = [
        "DE89 3704 0044 0532 0130 00",
        "DE44 5001 0517 5407 3249 31",
        "ES91 2100 0418 4502 0005 1332",
        "AT61 1904 3002 3457 3201",
        "CH93 0076 2011 6238 5295 7",
    ];

    let mut tasks = Vec::new();
    for idx in 0..20usize {
        let origin = origin.clone();
        let iban = ibans[idx % ibans.len()];
        tasks.push(tokio::spawn(async move {
            let body = if idx % 2 == 0 {
                let tag = format!(" literal <IBAN_{}> ", idx + 1);
                (
                    true,
                    tag.clone(),
                    json!({"messages": [{"role": "user", "content": tag}]}).to_string(),
                )
            } else {
                (
                    false,
                    iban.to_owned(),
                    json!({"messages": [{"role": "user", "content": iban}]}).to_string(),
                )
            };
            let res = post(&origin, MESSAGES, &body.2).send().await.unwrap();
            assert_eq!(res.status(), 200);
            let reply: Value = serde_json::from_slice(&res.bytes().await.unwrap()).unwrap();
            let text = reply["content"][0]["text"].as_str().unwrap().to_owned();
            (body.0, body.1, text)
        }));
    }

    for task in tasks {
        let (is_literal, expected, actual) = task.await.unwrap();
        if !is_literal {
            // Every real IBAN request must rehydrate back to its exact original IBAN.
            assert_eq!(actual, expected);
        }
    }
}

#[tokio::test]
async fn slow_body_cancelled_before_completion_leaves_tracker_idle_and_vault_empty() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let mock = Mock::new("application/json", r#"{"content":[]}"#).await;
    let audit = Arc::new(Audit::default());
    let vault = Arc::new(InMemoryVault::new());
    let pipe = FailClosedPipeline::new(
        vec![Arc::new(Stage1Detector::default())],
        Arc::new(RulePolicyEngine::default()),
        vault.clone(),
    )
    .unwrap()
    .with_audit(audit.clone());
    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let proxy = custom(&mock.origin, pipe).with_cancel(cancel_rx);
    let tracker = proxy.in_flight_tracker();
    let origin = start(proxy).await;
    let host_port = origin.trim_start_matches("http://");

    let full_body = json!({
        "messages": [{"role": "user", "content": format!("Konto {IBAN}")}]
    })
    .to_string();
    let split_at = full_body.find("Konto").unwrap();
    let headers = format!(
        "POST /v1/messages HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        full_body.len()
    );

    let mut stream = TcpStream::connect(host_port).await.unwrap();
    stream.write_all(headers.as_bytes()).await.unwrap();
    stream
        .write_all(&full_body.as_bytes()[..split_at])
        .await
        .unwrap();
    stream.flush().await.unwrap();

    // Wait until the handler is actively waiting on the slow body.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tracker.active_count() == 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(tracker.active_count(), 1);

    // Cancel and wait for all active handlers/workers to unwind, then close vault.
    cancel_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), tracker.wait_idle())
        .await
        .expect("in-flight body read must cancel immediately");
    vault.close_and_clear().unwrap();
    assert_eq!(tracker.active_count(), 0);

    // Completing the body after cancellation must never touch vault, audit, or upstream.
    let _ = stream.write_all(&full_body.as_bytes()[split_at..]).await;
    let _ = stream.flush().await;
    let mut reply = Vec::new();
    let _ = tokio::time::timeout(Duration::from_millis(300), stream.read_to_end(&mut reply)).await;
    let reply_text = String::from_utf8_lossy(&reply);
    assert!(
        reply_text.is_empty() || reply_text.starts_with("HTTP/1.1 503"),
        "expected closed socket or 503, got: {reply_text}"
    );

    tokio::time::sleep(Duration::from_millis(100)).await;
    let sid = SessionId::new("fixture").unwrap();
    assert_eq!(vault.session_entry_count(&sid).unwrap(), 0);
    assert!(vault.is_closed().unwrap());
    assert!(audit.0.lock().unwrap().is_empty());
    assert!(mock.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn open_sse_stream_stays_tracked_between_chunks_and_cancels_promptly() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let (chunk1_sent_tx, chunk1_sent_rx) = tokio::sync::oneshot::channel::<()>();
    let (_release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let chunk1_sent = Arc::new(Mutex::new(Some(chunk1_sent_tx)));
    let release = Arc::new(tokio::sync::Mutex::new(Some(release_rx)));

    let (listener, mock_origin) = listen().await;
    let app = Router::new().fallback(move || {
        let chunk1_sent = Arc::clone(&chunk1_sent);
        let release = Arc::clone(&release);
        async move {
            let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(4);
            tokio::spawn(async move {
                let first = concat!(
                    "event: message_start\n",
                    "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_synth\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"claude-synth\",\"stop_reason\":null,\"stop_sequence\":null}}\n\n",
                    "event: content_block_start\n",
                    "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
                    "event: content_block_delta\n",
                    "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hello <EMAIL_1>!\"}}\n\n"
                );
                let _ = tx.send(Ok(Bytes::from(first))).await;
                if let Ok(mut g) = chunk1_sent.lock() {
                    if let Some(done) = g.take() {
                        let _ = done.send(());
                    }
                }
                if let Some(rx_rel) = release.lock().await.take() {
                    let _ = rx_rel.await;
                }
            });
            let stream = futures_util::stream::unfold(rx, |mut rx| async move {
                rx.recv().await.map(|item| (item, rx))
            });
            ([("content-type", "text/event-stream")], Body::from_stream(stream)).into_response()
        }
    });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let proxy = custom(&mock_origin, pipeline(Stage1Detector::default())).with_cancel(cancel_rx);
    let tracker = proxy.in_flight_tracker();
    let origin = start(proxy).await;
    let host_port = origin.trim_start_matches("http://");

    let req_body = json!({
        "stream": true,
        "messages": [{"role": "user", "content": MAIL}]
    })
    .to_string();
    let raw_req = format!(
        "POST /v1/messages HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        req_body.len(),
        req_body
    );

    let mut stream = TcpStream::connect(host_port).await.unwrap();
    stream.write_all(raw_req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    chunk1_sent_rx.await.unwrap();
    // Read until the first rehydrated SSE chunk arrives (the proxy is then paused between chunks).
    let mut received = String::new();
    let mut buf = [0u8; 1024];
    let read_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !received.contains(MAIL) && tokio::time::Instant::now() < read_deadline {
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .expect("first SSE chunk should arrive")
            .unwrap();
        assert!(n > 0, "unexpected EOF before first SSE chunk: {received}");
        received.push_str(&String::from_utf8_lossy(&buf[..n]));
    }
    assert!(
        received.starts_with("HTTP/1.1 200"),
        "expected HTTP 200 SSE response, got: {received}"
    );
    assert!(
        received.contains(MAIL),
        "first SSE chunk should be rehydrated: {received}"
    );

    // Open SSE stream MUST remain tracked between chunks.
    assert_eq!(
        tracker.active_count(),
        1,
        "open SSE stream must hold an InFlightGuard between chunks"
    );

    // Cancelling must tear down the SSE stream promptly and release the guard.
    cancel_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), tracker.wait_idle())
        .await
        .expect("cancelled SSE stream must release InFlightGuard promptly");
    assert_eq!(tracker.active_count(), 0);
}

#[tokio::test]
async fn hard_timeout_stage_thread_stays_tracked_until_exit() {
    use localshield_vault::StageBudgets;

    struct BlockingDetector {
        entered: Mutex<Option<std::sync::mpsc::Sender<()>>>,
        release: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    }

    impl Detector for BlockingDetector {
        fn stage(&self) -> DetectorStage {
            DetectorStage::Deterministic
        }

        fn id(&self) -> &'static str {
            "blocking-fixture"
        }

        fn detect(&self, _input: &ScanInput<'_>) -> Result<Vec<Finding>, DetectorError> {
            if let Some(tx) = self.entered.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = self.release.lock().unwrap().take() {
                let _ = rx.recv();
            }
            Ok(Vec::new())
        }
    }

    let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let detector = BlockingDetector {
        entered: Mutex::new(Some(entered_tx)),
        release: Mutex::new(Some(release_rx)),
    };

    let mock = Mock::new("application/json", r#"{"content":[]}"#).await;
    let pipe = FailClosedPipeline::new(
        vec![Arc::new(detector)],
        Arc::new(RulePolicyEngine::default()),
        Arc::new(InMemoryVault::new()),
    )
    .unwrap()
    .with_budgets(StageBudgets {
        detect: Some(Duration::from_millis(50)),
        ..StageBudgets::default()
    })
    .with_hard_timeouts(true);

    let proxy = custom(&mock.origin, pipe);
    let tracker = proxy.in_flight_tracker();
    let origin = start(proxy).await;

    let reply = post(
        &origin,
        MESSAGES,
        r#"{"messages":[{"role":"user","content":"hello"}]}"#,
    )
    .send()
    .await
    .unwrap();
    assert_eq!(reply.status(), 503);

    // Wait until the detached hard-timeout stage thread is confirmed inside `detect`.
    entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();

    // Even though the HTTP 503 response already returned, the blocked stage thread MUST
    // still be tracked by InFlightTracker until it actually exits.
    assert!(
        tracker.active_count() > 0,
        "detached hard-timeout stage thread must remain tracked while blocked"
    );

    // Release the blocked thread and verify the tracker drains to zero.
    release_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(2), tracker.wait_idle())
        .await
        .expect("tracker should become idle once hard-timeout stage thread exits");
    assert_eq!(tracker.active_count(), 0);
}

#[tokio::test]
async fn cancelled_request_after_slow_detector_skips_vault_and_audit() {
    struct GatedDetector {
        inner: Stage1Detector,
        entered: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        release: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    }

    impl Detector for GatedDetector {
        fn stage(&self) -> DetectorStage {
            DetectorStage::Deterministic
        }

        fn id(&self) -> &'static str {
            "gated-stage1"
        }

        fn detect(&self, input: &ScanInput<'_>) -> Result<Vec<Finding>, DetectorError> {
            let found = self.inner.detect(input)?;
            if let Some(tx) = self.entered.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = self.release.lock().unwrap().take() {
                let _ = rx.recv();
            }
            Ok(found)
        }
    }

    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let detector = GatedDetector {
        inner: Stage1Detector::default(),
        entered: Mutex::new(Some(entered_tx)),
        release: Mutex::new(Some(release_rx)),
    };

    let mock = Mock::new("application/json", r#"{"content":[]}"#).await;
    let audit = Arc::new(Audit::default());
    let vault = Arc::new(InMemoryVault::new());
    let pipe = FailClosedPipeline::new(
        vec![Arc::new(detector)],
        Arc::new(RulePolicyEngine::default()),
        vault.clone(),
    )
    .unwrap()
    .with_audit(audit.clone());
    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let proxy = custom(&mock.origin, pipe).with_cancel(cancel_rx);
    let tracker = proxy.in_flight_tracker();
    let origin = start(proxy).await;

    let body =
        json!({"messages": [{"role": "user", "content": format!("Konto {IBAN}")}]}).to_string();
    let req_task = tokio::spawn(async move { post(&origin, MESSAGES, &body).send().await });

    // Wait until the detector is blocked inside Preflight/Redact.
    tokio::time::timeout(Duration::from_secs(2), entered_rx)
        .await
        .expect("detector should enter")
        .unwrap();

    // Cancel while detector is blocked, then release detector.
    cancel_tx.send(true).unwrap();
    release_tx.send(()).unwrap();

    if let Ok(resp) = req_task.await.unwrap() {
        assert_eq!(resp.status(), 503);
    }

    tokio::time::timeout(Duration::from_secs(2), tracker.wait_idle())
        .await
        .expect("worker must unwind after detector release");

    // Pipeline cancel_flag must have aborted before allocating vault placeholders or recording audit.
    let sid = SessionId::new("fixture").unwrap();
    assert_eq!(vault.session_entry_count(&sid).unwrap(), 0);
    assert!(audit.0.lock().unwrap().is_empty());
    assert!(mock.requests.lock().unwrap().is_empty());
}

#[path = "http/shipping.rs"]
mod shipping;
