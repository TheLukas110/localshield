//! Loopback wire regressions. All data and upstream replies are synthetic fixtures.
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::{Router, body::Bytes, http::Uri};
use localshield_audit::{JsonlAuditSink, read_records, verify_file};
use localshield_core::{Gate, SessionId};
use localshield_detector::{Stage1Detector, Stage2NerDetector};
use localshield_proxy::Proxy;
use localshield_vault::{FailClosedPipeline, InMemoryVault, RulePolicyEngine};
use reqwest::Client;
use serde_json::json;
use tokio::net::TcpListener;

use super::{Project, reproductions};

const ROUTES: [&str; 3] = ["/v1/messages", "/v1/chat/completions", "/v1/responses"];
const KEY: &str = "sk_live_SyntheticFixture00001234";
const IBAN: &str = "DE89 3704 0044 0532 0130 00";
const EMAIL: &str = "fixture@example.test";
const PERSON: &str = "Dr. Hannah Bergmann";
const CODE: &str = "use serde::de::{self, Error};\nkey: Option<KeyOrIdx<'de>>,\ncrate::kind::TOKEN => Ok(Kind::Token),\n/// This is safe.\nfn new(o1: u8, o2: u8) {}\nbuf.put_int(0x0504010203, 3);";

struct Wire {
    client: Client,
    origin: String,
    sent: Arc<Mutex<Vec<(String, Bytes)>>>,
    project: Project,
}

impl Wire {
    async fn start(mcp_reply: Option<String>) -> Self {
        Self::with_policy(mcp_reply, RulePolicyEngine::default()).await
    }

    async fn one_way(mcp_reply: Option<String>) -> Self {
        let policy = RulePolicyEngine::new(localshield_vault::PolicyConfig {
            default_secret_action: localshield_core::Action::RedactOneWay,
            ..Default::default()
        })
        .unwrap();
        Self::with_policy(mcp_reply, policy).await
    }

    async fn with_policy(mcp_reply: Option<String>, policy: RulePolicyEngine) -> Self {
        Self::with_replies(mcp_reply, "<IBAN_1>", policy).await
    }

    async fn with_replies(
        mcp_reply: Option<String>,
        http_reply: &'static str,
        policy: RulePolicyEngine,
    ) -> Self {
        let project = Project::new();
        let log = JsonlAuditSink::open(project.path("audit.jsonl")).unwrap();
        let pipeline = FailClosedPipeline::new(
            vec![
                Arc::new(Stage1Detector::default()),
                Arc::new(Stage2NerDetector::bundled().unwrap()),
            ],
            Arc::new(policy),
            Arc::new(InMemoryVault::new()),
        )
        .unwrap()
        .with_audit(Arc::new(log));
        let sent = Arc::new(Mutex::new(Vec::new()));
        let requests = sent.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = format!("http://{}", listener.local_addr().unwrap());
        let is_mcp = mcp_reply.is_some();
        let app = Router::new().fallback(move |uri: Uri, body: Bytes| {
            let requests = requests.clone();
            let mcp_reply = mcp_reply.clone();
            async move {
                let route = uri.path();
                requests.lock().unwrap().push((route.to_owned(),body));
                let reply = match route {
                    "/v1/messages" => json!({"content":[{"type":"text","text":http_reply}]}),
                    "/v1/chat/completions" => json!({"choices":[{"message":{"content":http_reply}}]}),
                    "/v1/responses" => json!({"output":[{"type":"message","content":[{"type":"output_text","text":http_reply}]}]}),
                    "/mcp" => json!({"jsonrpc":"2.0","id":9,"result":{"content":[{"type":"text","text":mcp_reply.unwrap()}]}}),
                    _ => panic!("unexpected local route"),
                };
                ([("content-type","application/json")],reply.to_string())
            }
        });
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let addr = if is_mcp {
            let server = localshield_mcp::Server::bind(&format!("{upstream}/mcp"), 0, pipeline)
                .await
                .unwrap();
            let addr = server.local_addr().unwrap();
            tokio::spawn(server.serve());
            addr
        } else {
            let server = Proxy::with_pipeline(
                &upstream,
                &upstream,
                SessionId::new("fixture").unwrap(),
                pipeline,
            )
            .unwrap()
            .bind(0)
            .await
            .unwrap();
            let addr = server.local_addr().unwrap();
            tokio::spawn(server.serve());
            addr
        };
        assert!(addr.ip().is_loopback());
        Self {
            origin: format!("http://{addr}"),
            project,
            sent,
            client: Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(8))
                .build()
                .unwrap(),
        }
    }

    async fn post(&self, route: &str, body: &str) -> (u16, String) {
        let reply = self
            .client
            .post(format!("{}{route}", self.origin))
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .body(body.to_owned())
            .send()
            .await
            .unwrap();
        (reply.status().as_u16(), reply.text().await.unwrap())
    }

    fn exact_request(&self, route: &str, expected: &str) -> bool {
        let mut sent = self.sent.lock().unwrap();
        let exact = matches!(sent.as_slice(), [(path, body)] if path == route && body.as_ref() == expected.as_bytes());
        sent.clear();
        exact
    }

    fn check_audit(&self) {
        let path = self.project.path("audit.jsonl");
        assert!(verify_file(&path).unwrap().record_count > 0);
        let audit = std::fs::read_to_string(path).unwrap();
        for forbidden in [IBAN, EMAIL, KEY, PERSON, "FixturePwd", "KeyOrIdx"] {
            assert!(!audit.contains(forbidden));
        }
    }
}

fn tool_result(route: &str, text: &str) -> String {
    match route {
        "/v1/messages" => json!({"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"tool_1","content":text}]}]}),
        "/v1/chat/completions" => json!({"messages":[{"role":"tool","tool_call_id":"tool_1","content":text}]}),
        "/v1/responses" => json!({"input":[{"type":"function_call_output","call_id":"tool_1","output":text}]}),
        _ => panic!("unexpected route"),
    }.to_string()
}

#[tokio::test]
async fn gate4_tool_results_reach_each_route_byte_for_byte() {
    let wire = Wire::start(None).await;
    let mut failed = vec![];
    let mut count = 0;
    for (id, code) in reproductions() {
        for route in ROUTES {
            let body = tool_result(route, &code);
            let (status, _) = wire.post(route, &body).await;
            let exact = wire.exact_request(route, &body);
            if status != 200 || !exact {
                failed.push((id.clone(), route, status));
            }
            count += 1;
        }
    }
    wire.check_audit();
    eprintln!(
        "Gate 4 tool results: {count} checks, {} failures",
        failed.len()
    );
    assert!(
        failed.is_empty(),
        "unexpected block or byte changes: {failed:?}"
    );
}

#[tokio::test]
async fn code_and_sensitive_neighbors_round_trip_without_changing_other_bytes() {
    let wire = Wire::start(None).await;
    for route in ROUTES {
        for turn in 0..10 {
            let value =
                format!("{CODE}\r\n// {IBAN}\n// Kontakt: {PERSON}\nlet mail = \"{EMAIL}\";");
            let text = match turn % 3 {
                0 => value,
                1 => json!({"source":value}).to_string(),
                _ => format!("{{\"ok\":true}}\n{}\n", json!({"source":value})),
            };
            let body = tool_result(route, &text);
            let expected = body
                .replace(IBAN, "<IBAN_1>")
                .replace(EMAIL, "<EMAIL_1>")
                .replace(PERSON, "<PERSON_1>");
            let (status, reply) = wire.post(route, &body).await;
            assert_eq!(status, 200, "{route}/{turn}");
            assert!(wire.exact_request(route, &expected), "{route}/{turn}");
            assert!(reply.contains(IBAN));
        }
    }
    wire.check_audit();
}

fn gates(code: &str) -> [String; 5] {
    [
        json!({"messages":[{"role":"user","content":code}]}).to_string(),
        json!({"system":[{"type":"text","text":format!("CLAUDE.md\n{code}"),"cache_control":{"type":"ephemeral"}}],"messages":[{"role":"user","content":"ok"}]}).to_string(),
        json!({"messages":[{"role":"user","content":[{"type":"document","source":{"type":"text","data":code}}]}]}).to_string(),
        json!({"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"tool_1","name":"read","input":{"source":code}}]}]}).to_string(),
        tool_result(ROUTES[0],code),
    ]
}

#[tokio::test]
async fn five_gates_distinguish_clean_redacted_and_blocked_in_one_session() {
    let wire = Wire::start(None).await;
    let route = ROUTES[0];
    for (suffix, status) in [
        ("", 200),
        (IBAN, 200),
        (KEY, 422),
        ("APP_PASSWORD=FixturePwd!42", 422),
        ("APP_TOKEN=\"FixturePwd", 503),
        (EMAIL, 200),
        ("", 200),
    ] {
        for (gate, body) in Gate::ALL
            .into_iter()
            .zip(gates(&format!("{CODE}\n// {suffix}")))
        {
            let (actual, reply) = wire.post(route, &body).await;
            assert_eq!(actual, status, "{gate}");
            if status == 200 {
                let expected = body.replace(IBAN, "<IBAN_1>").replace(EMAIL, "<EMAIL_1>");
                assert!(wire.exact_request(route, &expected), "{gate}");
            } else {
                assert!(wire.sent.lock().unwrap().is_empty());
                assert!(!reply.contains("Fixture"));
                if status == 422 {
                    assert!(reply.contains("localshield_blocked"));
                }
            }
        }
    }
    wire.check_audit();
    let events = read_records(&wire.project.path("audit.jsonl")).unwrap();
    for gate in Gate::ALL {
        for action in [
            localshield_core::AuditAction::Redacted,
            localshield_core::AuditAction::Blocked,
        ] {
            assert!(
                events
                    .iter()
                    .any(|r| r.event.gate == gate && r.event.action == action)
            );
        }
    }
}

#[tokio::test]
async fn real_credentials_do_not_get_a_code_exception_on_any_route() {
    let wire = Wire::start(None).await;
    for route in ROUTES {
        for (i, value) in [
            format!("TOKEN => Ok(\"{KEY}\"),"),
            "let password = \"FixturePwd!42\";".to_owned(),
            "APP_PASSWORD=>FixturePwd!42".to_owned(),
            "const API_KEY: &str = \"FixturePwd!42\";".to_owned(),
            "const token = process.env.TOKEN || \"FixturePwd!42\";".to_owned(),
            r#"{"password":"FixturePwd!42"}"#.to_owned(),
            r#"{"accessToken":"FixturePwd!42"}"#.to_owned(),
            r#"{"token":"$VARIABLE"}"#.to_owned(),
            r#"{"password":"Option<KeyOrIdx<'de>>,"}"#.to_owned(),
            "Authorization: Bearer aBcd0123!Efgh4567-Ijkl890".to_owned(),
        ]
        .iter()
        .enumerate()
        {
            let (status, reply) = wire.post(route, &tool_result(route, value)).await;
            assert_eq!(status, 422, "{route}/{i}");
            assert!(reply.contains("localshield_blocked"));
            assert!(!reply.contains("Fixture"));
            assert!(wire.sent.lock().unwrap().is_empty());
        }
    }
    wire.check_audit();
}

fn mcp_call(text: &str) -> String {
    json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"read","arguments":{"source":text}}}).to_string()
}

#[tokio::test]
async fn mcp_arguments_and_results_keep_syntax_but_protect_data() {
    let wire = Wire::start(Some(format!("{CODE}\n// {IBAN}"))).await;
    for value in [CODE.to_owned(), format!("{CODE}\n// {EMAIL}")] {
        let body = mcp_call(&value);
        let (status, reply) = wire.post("/mcp", &body).await;
        assert_eq!(status, 200);
        assert!(wire.exact_request("/mcp", &body.replace(EMAIL, "<EMAIL_1>")));
        let json: serde_json::Value = serde_json::from_str(&reply).unwrap();
        assert_eq!(
            json["result"]["content"][0]["text"],
            format!("{CODE}\n// <IBAN_1>")
        );
    }
    let (status, _) = wire
        .post("/mcp", &mcp_call(&format!("{CODE}\n// {KEY}")))
        .await;
    assert_eq!(status, 422);
    assert!(wire.sent.lock().unwrap().is_empty());
    wire.check_audit();

    let blocked = Wire::start(Some(format!("{CODE}\n// {KEY}"))).await;
    let body = mcp_call(CODE);
    let (status, reply) = blocked.post("/mcp", &body).await;
    assert_eq!(status, 422);
    assert!(blocked.exact_request("/mcp", &body));
    assert!(!reply.contains(KEY));
    assert!(reply.contains("localshield_blocked"));
    blocked.check_audit();
}

#[tokio::test]
async fn split_json_credentials_are_blocked_in_raw_objects_and_serialized_tool_output() {
    let wire = Wire::start(None).await;
    let mut failures = vec![];
    for (i, (name, value)) in [
        ("apiKey", "FixturePwd!42"),
        ("apikey", "FixturePwd!42"),
        ("API-KEY", "FixturePwd!42"),
        ("databaseUrl", "FixturePwd!42"),
        ("client_secret", "FixturePwd!42"),
        ("Authorization", "Bearer FixturePwd!42"),
        ("proxy-authorization", "Basic Rml4dHVyZQ=="),
        ("Authorization", "Bearer ${SYNTHETIC}"),
        ("PASSWORD", "process.env.PASSWORD"),
        ("secret", "env!(\"SERVICE_KEY\")"),
        ("token", "$format::private::Token"),
        ("api_key", "Option<KeyOrIdx<'de>>,"),
    ]
    .into_iter()
    .enumerate()
    {
        let data = json!({name:value, "source":"let key = credentials.lookup();"});
        let mut bodies = vec![(ROUTES[0], json!({"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"tool_1","name":"read","input":data}]}]}).to_string())];
        for route in ROUTES {
            bodies.push((route, tool_result(route, &data.to_string())));
        }
        for (j, (route, body)) in bodies.into_iter().enumerate() {
            let (status, reply) = wire.post(route, &body).await;
            let sent = !wire.sent.lock().unwrap().is_empty();
            if status != 422
                || !reply.contains("localshield_blocked")
                || sent
                || reply.contains(value)
            {
                failures.push((i, j, status, sent));
            }
            wire.sent.lock().unwrap().clear();
        }
    }
    wire.check_audit();
    assert!(
        failures.is_empty(),
        "split credential coverage: {failures:?}"
    );
}

fn tool_payloads(data: &serde_json::Value) -> Vec<(&'static str, String)> {
    let mut cases = vec![
        (ROUTES[0], json!({"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"tool_1","name":"read","input":data}]}]}).to_string()),
        ("/mcp", json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"read","arguments":data}}).to_string()),
    ];
    for route in ROUTES {
        cases.push((route, tool_result(route, &data.to_string())));
    }
    cases
}

#[tokio::test]
async fn structured_lists_and_labeled_values_keep_context_across_the_wire() {
    let mcp = Wire::start(Some(CODE.to_owned())).await;
    let http = Wire::start(None).await;
    let fixture = "FixturePwd!42";
    let mut failures = vec![];
    let mut count = 0;
    for (i, data) in [
        json!({"password":[fixture]}),
        json!({"password":[null,"",fixture]}),
        json!({"token":[[fixture]]}),
        json!({"API_KEY":{"value":fixture}}),
        json!({"credentials":{"password":{"literal":fixture}}}),
        json!({"entries":[{"client_secret":[{"value":fixture}]}]}),
        json!({"Authorization":["Bearer FixturePwd!42"]}),
        json!({"password":{"value":[fixture]}}),
        json!({"private_key":fixture}),
        json!({"password":142573}),
        json!({"token":[142573]}),
        json!({"client_secret":{"value":142573}}),
        json!({"databaseUrl":{"value":fixture}}),
        json!({"password":{"raw":fixture}}),
        json!({"apiKey":{"data":[{"value":fixture}]}}),
        json!({"sessionToken":{"bytes":[1,2,3,4]}}),
        json!({"client_secret":{"default":fixture}}),
        json!({"password":{"data":[fixture]}}),
        json!({"secret":{"content":fixture}}),
        json!({"clientSecret":{"literal":{"text":fixture}}}),
        json!({"access_token":[{"raw":[{"value":fixture}]}]}),
        json!({"PASSWORD":"\"FixturePwd!42\""}),
    ]
    .iter()
    .enumerate()
    {
        for (j, (route, body)) in tool_payloads(data).into_iter().enumerate() {
            let wire = if route == "/mcp" { &mcp } else { &http };
            count += 1;
            let (status, reply) = wire.post(route, &body).await;
            let sent = !wire.sent.lock().unwrap().is_empty();
            if status != 422
                || !reply.contains("localshield_blocked")
                || sent
                || reply.contains(fixture)
            {
                failures.push((i, j, status, sent));
            }
            wire.sent.lock().unwrap().clear();
        }
    }
    for (i, data) in [
        json!({"properties":{"password":{"type":"string"},"token":{"type":"string"}}}),
        json!({"password":[],"token":[null,""],"secret":null}),
        json!({"token":false, "password":null, "key":1234}),
        json!({"password":{"type":"string","description":"Optional text"}}),
        json!({"password":{"default":null,"data":null},"secret":{"bytes":[]}}),
        json!({"password":{"type":"string","format":"password","description":"Optional text"}}),
        json!({"name":"File Handler","data":"let password = std::env::var(\"DB_PASSWORD\")?;"}),
    ]
    .iter()
    .enumerate()
    {
        for (j, (route, body)) in tool_payloads(data).into_iter().enumerate() {
            let wire = if route == "/mcp" { &mcp } else { &http };
            count += 1;
            let (status, _) = wire.post(route, &body).await;
            let exact = wire.exact_request(route, &body);
            if status != 200 || !exact {
                failures.push((100 + i, j, status, exact));
            }
        }
    }
    http.check_audit();
    mcp.check_audit();
    eprintln!(
        "Split credential arrays and objects: {count} checks, {} failures",
        failures.len()
    );
    assert!(failures.is_empty(), "compound credentials: {failures:?}");
}

#[tokio::test]
async fn structured_contact_fields_are_redacted_even_when_their_name_needs_a_label() {
    let mcp = Wire::start(Some(CODE.to_owned())).await;
    let http = Wire::start(None).await;
    let mut failures = vec![];
    let mut count = 0;
    for (i, (field, value, placeholder)) in [
        ("Kontakt", "Emil Steinbach", "<PERSON_1>"),
        ("name", "Emil Steinbach", "<PERSON_1>"),
        ("Contact", "Emil Steinbach", "<PERSON_1>"),
        ("address", "42 Fictional Road", "<ADRESSE_1>"),
        ("Firma", "File Handler AG", "<KUNDE_1>"),
    ]
    .into_iter()
    .enumerate()
    {
        for (j, (route, body)) in tool_payloads(&json!({field:value})).into_iter().enumerate() {
            let wire = if route == "/mcp" { &mcp } else { &http };
            count += 1;
            let (status, _) = wire.post(route, &body).await;
            let exact = wire.exact_request(route, &body.replace(value, placeholder));
            if status != 200 || !exact {
                failures.push((i, j, status, exact));
            }
        }
    }
    http.check_audit();
    mcp.check_audit();
    eprintln!(
        "Labeled contacts across protocols: {count} checks, {} failures",
        failures.len()
    );
    assert!(failures.is_empty(), "labeled contacts: {failures:?}");
}

// Split labels may also occur in message metadata, attachment data or
// default values inside a tool schema. Each entry must retain the gate
// assigned by the actual protocol adapter.
fn field_gates(data: &serde_json::Value) -> [(Gate, String); 5] {
    [
        (Gate::UserPrompt,json!({"messages":[{"role":"user","content":"ok","metadata":data}]}).to_string()),
        (Gate::SystemPrompt,json!({"messages":[{"role":"user","content":"ok"}],"tools":[{"name":"read","input_schema":{"type":"object","properties":data}}]}).to_string()),
        (Gate::RagChunk,json!({"messages":[{"role":"user","content":"ok"}],"documents":[{"data":data}]}).to_string()),
        (Gate::McpToolArgs,json!({"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"tool_1","name":"read","input":data}]}]}).to_string()),
        (Gate::ToolResult,json!({"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"tool_1","content":"done","details":data}]}]}).to_string()),
    ]
}

#[tokio::test]
async fn decoded_credentials_and_default_values_keep_their_label_across_all_five_gates() {
    let wire = Wire::start(None).await;
    let route = ROUTES[0];
    let mut failures = Vec::new();
    let mut count = 0;
    for (i,data) in [
        json!({"password":"FixturePwd!42"}),
        json!({"client_secret":{"value":"FixturePwd!42"}}),
        json!({"password":{"type":"string","description":"Optional text","default":"FixturePwd!42"}}),
        json!({"Authorization":"Basic Rml4dHVyZQ=="}),
        json!({"sessionToken":[null,"FixturePwd!42"]}),
        json!({"api_key":["FixturePwd!42"]}),
        json!({"password":142573}),
    ].iter().enumerate() {
        for (gate,plain) in field_gates(data) {
            for (p,body) in [plain.clone(),plain.replace("password",r#"pa\u0073sword"#).replace("Fixture",r#"Fixt\u0075re"#)].iter().enumerate() {
                let (status,reply)=wire.post(route,body).await;
                let sent=!wire.sent.lock().unwrap().is_empty();
                count+=1;
                if status!=422 || !reply.contains("localshield_blocked") || sent || reply.contains("FixturePwd") {
                    failures.push((i,gate,p,status,sent));
                }
                wire.sent.lock().unwrap().clear();
            }
        }
    }
    for (i, data) in [
        json!({"password":{"type":"string","description":"Optional text","format":"password"}}),
        json!({"password":null,"token":false}),
        json!({"password":{"type":"string","default":""}}),
        json!({"token_count":142573,"api_key_file":"settings.toml","has_password":false}),
        json!({"name":"Project Settings","source":CODE}),
    ]
    .iter()
    .enumerate()
    {
        for (gate, body) in field_gates(data) {
            let (status, _) = wire.post(route, &body).await;
            let same = wire.exact_request(route, &body);
            count += 1;
            if status != 200 || !same {
                failures.push((100 + i, gate, 0, status, same));
            }
        }
    }
    wire.check_audit();
    eprintln!(
        "Decoded fields in five gates: {count} checks, {} failures",
        failures.len()
    );
    assert!(failures.is_empty(), "field context: {failures:?}");
    let records = read_records(&wire.project.path("audit.jsonl")).unwrap();
    for gate in Gate::ALL {
        assert!(
            records.iter().any(|r| r.event.gate == gate
                && r.event.action == localshield_core::AuditAction::Blocked),
            "{gate}"
        );
    }
}

#[tokio::test]
async fn explicit_person_fields_keep_their_context_in_metadata_and_documents() {
    let wire = Wire::start(None).await;
    let route = ROUTES[0];
    let mut failures = Vec::new();
    let mut count = 0;
    for (i, key) in [
        "fullName",
        "full_name",
        "contact",
        "Kontakt",
        "Ansprechpartnerin",
    ]
    .iter()
    .enumerate()
    {
        let data = json!({*key:"Mila McDonald","source":CODE});
        for (gate, body) in field_gates(&data) {
            let (status, _) = wire.post(route, &body).await;
            let same = wire.exact_request(route, &body.replace("Mila McDonald", "<PERSON_1>"));
            if status != 200 || !same {
                failures.push((i, gate, status, same));
            }
            count += 1;
        }
    }
    wire.check_audit();
    eprintln!(
        "Explicit contact labels across gates: {count} checks, {} failures",
        failures.len()
    );
    assert!(failures.is_empty(), "explicit contact labels: {failures:?}");
}

// Every new snippet in the shared fixture automatically exercises the five
// gates, all three HTTP tool-result formats, and a real MCP arguments request.
fn transports(code: &str) -> Vec<(&'static str, String)> {
    let mut messages: Vec<_> = gates(code)
        .into_iter()
        .map(|body| (ROUTES[0], body))
        .collect();
    for route in &ROUTES[1..] {
        messages.push((*route, tool_result(route, code)));
    }
    messages.push(("/mcp", mcp_call(code)));
    messages
}

#[derive(serde::Deserialize)]
struct Snippets {
    fixture: String,
    clean: std::collections::BTreeMap<String, String>,
    protected: Vec<Annotated>,
}

#[derive(serde::Deserialize)]
struct Annotated {
    id: String,
    text: String,
    expected: Vec<(String, String)>,
}

// The expected action and source offsets come from the annotations. Do not
// derive either from the running detector, its policy, or its report.
impl Annotated {
    fn expected_output(&self) -> Option<String> {
        let mut counts = std::collections::BTreeMap::<&str, usize>::new();
        let mut cleaned = String::new();
        let mut rest = self.text.as_str();
        for (tag, value) in &self.expected {
            if matches!(
                tag.as_str(),
                "ENV_SECRET"
                    | "API_KEY"
                    | "SECRET"
                    | "JWT"
                    | "PRIVATE_KEY"
                    | "DB_URI"
                    | "BASIC_AUTH_URL"
            ) {
                return None;
            }
            let (before, after) = rest.split_once(value).unwrap();
            let counter = counts.entry(tag.as_str()).or_default();
            *counter += 1;
            cleaned.push_str(before);
            cleaned.push_str(&format!("<{tag}_{counter}>"));
            rest = after;
        }
        cleaned.push_str(rest);
        Some(cleaned)
    }
}

fn snippets() -> Snippets {
    let data: Snippets = serde_json::from_str(include_str!(
        "../../../../testdata/code-safety/snippets.json"
    ))
    .unwrap();
    assert!(data.fixture.contains("Synthetic"));
    data
}

#[tokio::test]
async fn every_clean_fixture_crosses_the_five_gates_and_each_transport_unchanged() {
    let http = Wire::start(None).await;
    let mcp = Wire::start(Some("ok".into())).await;
    let mut count = 0;
    let mut failures = Vec::new();
    for (id, code) in snippets().clean {
        for (i, (route, body)) in transports(&code).into_iter().enumerate() {
            let wire = if route == "/mcp" { &mcp } else { &http };
            let (status, _) = wire.post(route, &body).await;
            let exact = wire.exact_request(route, &body);
            if status != 200 || !exact {
                failures.push((id.clone(), i, status));
            }
            count += 1;
        }
    }
    http.check_audit();
    mcp.check_audit();
    eprintln!(
        "Clean source transport checks: {count} checks, {} failures",
        failures.len()
    );
    assert!(count >= 168 * 8);
    assert!(failures.is_empty(), "clean fixture changes {failures:?}");
}

#[tokio::test]
async fn every_annotated_fixture_is_blocked_or_redacted_exactly_as_labeled() {
    let mut count = 0;
    let mut failures = Vec::new();
    for case in snippets().protected {
        // Each annotation starts at placeholder 1, then reuses that session
        // for every route to exercise stable mappings across calls.
        let http = Wire::start(None).await;
        let mcp = Wire::start(Some("ok".into())).await;
        let clean = case.expected_output().map(|text| transports(&text));
        for (i, (route, body)) in transports(&case.text).into_iter().enumerate() {
            let wire = if route == "/mcp" { &mcp } else { &http };
            let (status, response) = wire.post(route, &body).await;
            let ok = if let Some(expected) = &clean {
                let exact = wire.exact_request(route, &expected[i].1);
                status == 200 && exact
            } else {
                let empty = wire.sent.lock().unwrap().is_empty();
                status == 422
                    && empty
                    && response.contains("localshield_blocked")
                    && case.expected.iter().all(|(_, raw)| !response.contains(raw))
            };
            if !ok {
                failures.push((case.id.clone(), i, status));
            }
            count += 1;
        }
        for wire in [&http, &mcp] {
            wire.check_audit();
            let log = std::fs::read_to_string(wire.project.path("audit.jsonl")).unwrap();
            assert!(
                case.expected.iter().all(|(_, raw)| !log.contains(raw)),
                "audit leak in {}",
                case.id
            );
        }
    }
    eprintln!(
        "Protected source transport checks: {count} checks, {} failures",
        failures.len()
    );
    assert!(count >= 102 * 8);
    assert!(
        failures.is_empty(),
        "protected fixture discrepancies {failures:?}"
    );
}

#[tokio::test]
async fn case_variants_and_escaped_wrapper_labels_retain_the_credential_context() {
    let mcp = Wire::start(Some(CODE.to_owned())).await;
    let http = Wire::start(None).await;
    let mut failures = Vec::new();
    let mut count = 0;
    for (i, wrapper) in [
        "Value",
        "DEFAULT",
        "Values",
        "defaultValue",
        "default_value",
        "RAW",
        "Data",
        "Text",
        "Bytes",
        "Content",
        "Literal",
        "plainText",
        "SecretString",
    ]
    .iter()
    .enumerate()
    {
        for (j, data) in [
            json!({"password":{*wrapper:"FixturePwd!42"}}),
            json!({"client_secret":{*wrapper:142573}}),
            json!({"apiKey":[{*wrapper:{"Value":["FixturePwd!42"]}}]}),
            json!({"token":{*wrapper:null,"description":"Optional text","type":"string"}}),
            json!({"password":{*wrapper:[null,""],"format":"password"}}),
            json!({"password":{format!("{wrapper}File"):"settings.toml"}}),
        ]
        .iter()
        .enumerate()
        {
            for (p, (route, body)) in tool_payloads(data).into_iter().enumerate() {
                let wire = if route == "/mcp" { &mcp } else { &http };
                let body = if p < 2 {
                    body.replace("Value", r#"\u0056alue"#)
                } else {
                    body
                };
                let (status, response) = wire.post(route, &body).await;
                let valid = if j < 3 {
                    status == 422
                        && response.contains("localshield_blocked")
                        && wire.sent.lock().unwrap().is_empty()
                        && !response.contains("FixturePwd")
                } else {
                    status == 200 && wire.exact_request(route, &body)
                };
                if !valid {
                    failures.push((i, j, p, status));
                }
                count += 1;
                wire.sent.lock().unwrap().clear();
            }
        }
    }
    http.check_audit();
    mcp.check_audit();
    eprintln!(
        "Credential wrapper variants on the wire: {count} checks, {} failures",
        failures.len()
    );
    assert!(failures.is_empty(), "nested wrapper failures: {failures:?}");
}

// Repeat each case in the same session. A one-way placeholder must not
// restore any bytes even when returned by the mock in a later response.
#[tokio::test]
async fn one_way_masking_covers_every_scalar_line_and_preserves_surrounding_source() {
    let mut failures = Vec::new();
    let mut count = 0;
    for (i, field) in [
        "password: |\n    FixturePwd\n    tail",
        "apiKey: |-\n    FixturePwd\n    tail",
        "access_token: >\r\n    FixturePwd\r\n    tail",
        "APP_TOKEN: >-2\n    FixturePwd\n\n    tail",
        "apiKey:\n    FixturePwd!42",
        "APP_PASSWORD=FixturePwd!42",
        "APP_PASSWORD='FixturePwd!42'",
        "Authorization: Bearer FixturePwd!42",
    ]
    .iter()
    .enumerate()
    {
        let http = Wire::one_way(None).await;
        let mcp = Wire::one_way(Some("<ENV_SECRET_1>".to_owned())).await;
        let code = format!("{CODE}\nenv:\n  {field}\n  public: ok\n// done");
        let target = transports(&code.replace(field, "<ENV_SECRET_1>"));
        for turn in 0..2 {
            for (p, (route, body)) in transports(&code).into_iter().enumerate() {
                let wire = if route == "/mcp" { &mcp } else { &http };
                let (status, response) = wire.post(route, &body).await;
                let exact = wire.exact_request(route, &target[p].1);
                if status != 200
                    || !exact
                    || response.contains("FixturePwd")
                    || response.contains("tail")
                {
                    failures.push((i, p, turn, status, exact));
                }
                count += 1;
            }
        }
        http.check_audit();
        mcp.check_audit();
    }
    eprintln!(
        "One-way scalar transport and replay: {count} checks, {} failures",
        failures.len()
    );
    assert!(failures.is_empty(), "scalar masking {failures:?}");
}

#[tokio::test]
async fn one_way_structured_values_never_expose_prefixes_and_keep_placeholders_stable() {
    let mut failures = Vec::new();
    let mut count = 0;
    for (i, value) in [
        "FixturePwd!42",
        &format!("FixturePwd {KEY}"),
        &format!("{KEY} FixturePwd"),
        "FixturePwd 🦖\nFixturePwd",
        "FixturePwd \"quoted\"",
    ]
    .iter()
    .enumerate()
    {
        let http = Wire::one_way(None).await;
        let mcp = Wire::one_way(Some("<ENV_SECRET_1>".to_owned())).await;
        for (j, key) in ["password", "APP_TOKEN", "apiKey"].iter().enumerate() {
            let shape = |v: &str| json!({"config":{*key:{"Value":[v]}},"source":CODE});
            let goal = shape("<ENV_SECRET_1>");
            let expected = tool_payloads(&goal);
            for turn in 0..2 {
                let payload = if turn == 0 {
                    shape(value)
                } else {
                    goal.clone()
                };
                for (p, (route, body)) in tool_payloads(&payload).into_iter().enumerate() {
                    let wire = if route == "/mcp" { &mcp } else { &http };
                    let (status, response) = wire.post(route, &body).await;
                    let exact = wire.exact_request(route, &expected[p].1);
                    if status != 200
                        || !exact
                        || response.contains("FixturePwd")
                        || response.contains(KEY)
                    {
                        failures.push((i, j, p, turn, status, exact));
                    }
                    count += 1;
                }
            }
        }
        http.check_audit();
        mcp.check_audit();
    }
    eprintln!(
        "One-way structured transport and replay: {count} checks, {} failures",
        failures.len()
    );
    assert!(failures.is_empty(), "structured masking {failures:?}");
}

#[tokio::test]
async fn split_contact_labels_preserve_individual_spans_without_waiving_mixed_secrets() {
    let mut failures = Vec::new();
    let mut count = 0;
    for (i, (field, value, expected)) in [
        ("address", "Fichtenring 53", "<ADRESSE_1>"),
        ("Adresse", "Fichtenring 53", "<ADRESSE_1>"),
        ("street", "Fichtenring 53", "<ADRESSE_1>"),
        ("address", "Wiesenstr. 12", "<ADRESSE_1>"),
        ("address", "Berggasse 11/3", "<ADRESSE_1>"),
        (
            "contact",
            "Mila McDonald; Mail: fixture@example.test",
            "<PERSON_1>; Mail: <EMAIL_1>",
        ),
        (
            "full_name",
            "Mila McDonald, Role: dev",
            "<PERSON_1>, Role: dev",
        ),
        (
            "Kontakt",
            "Vera O’Neill | Mail: fixture@example.test",
            "<PERSON_1> | Mail: <EMAIL_1>",
        ),
        (
            "Ansprechpartnerin",
            "Maja Mu\u{308}ller; Team: dev",
            "<PERSON_1>; Team: dev",
        ),
        ("fullName", "Elias Jose\u{301}", "<PERSON_1>"),
        ("fullName", "Maja Andre\u{301}", "<PERSON_1>"),
        (
            "Kontakt",
            "Mila McDonald, IBAN: DE89 3704 0044 0532 0130 00",
            "<PERSON_1>, IBAN: <IBAN_1>",
        ),
        (
            "Anschrift",
            "Waldstraße 32, 54321 Musterstadt, Team: dev",
            "<ADRESSE_1>, Team: dev",
        ),
        (
            "address",
            "Fichtenring 53; Mail: fixture@example.test",
            "<ADRESSE_1>; Mail: <EMAIL_1>",
        ),
        (
            "contact",
            "File Handler GmbH, Team: dev",
            "<KUNDE_1>, Team: dev",
        ),
        ("fullName", "Project Settings", "Project Settings"),
        ("address", "String 1", "String 1"),
        ("address", "Rendering 12345", "Rendering 12345"),
        (
            "contact",
            "File Handler | Type: Data Source",
            "File Handler | Type: Data Source",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let http = Wire::start(None).await;
        let mcp = Wire::start(Some("ok".to_owned())).await;
        let build = |s: &str| json!({field:s, "source":CODE});
        let wanted = tool_payloads(&build(expected));
        for (p, (route, body)) in tool_payloads(&build(value)).into_iter().enumerate() {
            let wire = if route == "/mcp" { &mcp } else { &http };
            let (status, _) = wire.post(route, &body).await;
            let exact = wire.exact_request(route, &wanted[p].1);
            if status != 200 || !exact {
                failures.push((i, p, status, exact));
            }
            count += 1;
        }
        let mixed = format!("{value}; {KEY}");
        for (p, (route, body)) in tool_payloads(&build(&mixed)).into_iter().enumerate() {
            let wire = if route == "/mcp" { &mcp } else { &http };
            let (status, response) = wire.post(route, &body).await;
            let sent = !wire.sent.lock().unwrap().is_empty();
            if status != 422
                || !response.contains("localshield_blocked")
                || sent
                || response.contains(KEY)
            {
                failures.push((i, p + 5, status, sent));
            }
            count += 1;
            wire.sent.lock().unwrap().clear();
        }
        http.check_audit();
        mcp.check_audit();
    }
    eprintln!(
        "Mixed contacts and address labels over HTTP and MCP: {count} checks, {} failures",
        failures.len()
    );
    assert!(failures.is_empty(), "contact boundaries: {failures:?}");
}

#[tokio::test]
async fn labeled_contacts_keep_stricter_one_way_neighbors_and_do_not_reveal_them_in_replies() {
    let mut count = 0;
    let mut failures = Vec::new();
    for (i, (field, value, goal, reply)) in [
        (
            "contact",
            format!("Mila McDonald; Mail: {EMAIL}"),
            "<PERSON_1>; Mail: <EMAIL_1>",
            "<EMAIL_1>",
        ),
        (
            "full_name",
            format!("Mila McDonald; ID: {KEY}"),
            "<PERSON_1>; ID: <API_KEY_1>",
            "<API_KEY_1>",
        ),
        (
            "Adresse",
            format!("Fichtenring 53; Mail: {EMAIL}"),
            "<ADRESSE_1>; Mail: <EMAIL_1>",
            "<EMAIL_1>",
        ),
        (
            "Anschrift",
            format!("Fichtenring 53; ID: {KEY}"),
            "<ADRESSE_1>; ID: <API_KEY_1>",
            "<API_KEY_1>",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let make_policy = || {
            RulePolicyEngine::new(
                localshield_vault::PolicyConfig {
                    default_secret_action: localshield_core::Action::RedactOneWay,
                    ..Default::default()
                }
                .with_entity_action(
                    localshield_core::EntityType::Email,
                    localshield_core::Action::RedactOneWay,
                ),
            )
            .unwrap()
        };
        let http = Wire::with_policy(None, make_policy()).await;
        let mcp = Wire::with_policy(Some(reply.to_owned()), make_policy()).await;
        let target = tool_payloads(&json!({field:goal}));
        for (p, (route, body)) in tool_payloads(&json!({field:value})).into_iter().enumerate() {
            let wire = if route == "/mcp" { &mcp } else { &http };
            let (status, response) = wire.post(route, &body).await;
            let requests = wire.sent.lock().unwrap().len();
            let exact = wire.exact_request(route, &target[p].1);
            if status != 200 || !exact || response.contains(KEY) || response.contains(EMAIL) {
                // Capture only known static codes, never a body or upstream data.
                let code = [
                    "localshield_timeout",
                    "localshield_detector_failure",
                    "localshield_internal_panic",
                    "localshield_policy_failure",
                    "localshield_vault_failure",
                    "localshield_audit_failure",
                    "localshield_malformed_payload",
                    "localshield_blocked",
                ]
                .into_iter()
                .find(|code| response.contains(code));
                failures.push((i, p, status, code, requests, exact));
            }
            count += 1;
        }
        http.check_audit();
        mcp.check_audit();
    }
    eprintln!(
        "Contacts with one-way neighbors: {count} checks, {} failures",
        failures.len()
    );
    assert!(
        failures.is_empty(),
        "combined one-way contact coverage {failures:?}"
    );
}

#[tokio::test]
async fn decoded_credentials_keep_the_strictest_action_for_embedded_data() {
    use localshield_core::{Action, EntityType};
    use localshield_vault::PolicyConfig;

    let mut failures = Vec::new();
    let mut count = 0;
    for (i, value) in [
        format!("FixturePwd {IBAN}"),
        format!("FixturePwd\n{IBAN}"),
        format!("FixturePwd\r\n{IBAN}"),
        format!("FixturePwd\t{IBAN}"),
        format!("FixturePwd\"{IBAN}"),
        format!("FixturePwd {}", IBAN.replace(' ', "\t")),
    ]
    .iter()
    .enumerate()
    {
        let policy = RulePolicyEngine::new(
            PolicyConfig {
                default_secret_action: Action::RedactReversible,
                ..Default::default()
            }
            .with_entity_action(EntityType::Iban, Action::RedactOneWay),
        )
        .unwrap();
        let placeholder = "<ENV_SECRET_1>";
        let http = Wire::with_replies(None, placeholder, policy.clone()).await;
        let mcp = Wire::with_policy(Some(placeholder.to_owned()), policy).await;
        let goal = tool_payloads(&json!({"password":placeholder}));
        for turn in 0..2 {
            let cases = tool_payloads(&json!({"password":value}));
            for ((route, body), (_, expected)) in cases.iter().zip(&goal) {
                let wire = if *route == "/mcp" { &mcp } else { &http };
                let (status, reply) = wire.post(route, body).await;
                let exact = wire.exact_request(route, expected);
                if status != 200
                    || !exact
                    || !reply.contains(placeholder)
                    || reply.contains("FixturePwd")
                    || reply.contains(IBAN)
                {
                    failures.push((i, turn, route.to_string(), status, exact));
                }
                count += 1;
            }
        }
        http.check_audit();
        mcp.check_audit();
    }
    eprintln!(
        "Embedded one-way fields: {count} checks, {} failures",
        failures.len()
    );
    assert!(failures.is_empty(), "mixed credential policy {failures:?}");
}

#[tokio::test]
async fn named_entries_in_environment_and_header_lists_are_protected_only_in_their_own_object() {
    let http = Wire::start(None).await;
    let mcp = Wire::start(Some(CODE.to_owned())).await;
    let mut failures = Vec::new();
    let mut count = 0;
    for (i, key) in [
        "APP_TOKEN",
        "apiKey",
        "client-secret",
        "Authorization",
        "privateKey",
    ]
    .iter()
    .enumerate()
    {
        for (j, (block, data)) in [
            (true, json!({"name":key,"value":"FixturePwd!42"})),
            (true, json!({"key":key,"Value":"FixturePwd!42"})),
            (true, json!({"Key":key,"values":["FixturePwd!42"]})),
            (true, json!({"Name":key,"VALUE":{"Text":"FixturePwd!42"}})),
            (
                true,
                json!({"name":key,"type":"string","default":"FixturePwd!42"}),
            ),
            (true, json!({"name":key,"defaultValue":142573})),
            (
                true,
                json!({"env":[{"name":"MODE","value":"dev"},{"name":key,"value":"FixturePwd!42"}]}),
            ),
            (
                true,
                json!({"headers":[{"name":key,"value":"Bearer FixturePwd!42"}]}),
            ),
            (false, json!({"name":key,"value":null})),
            (
                false,
                json!({"name":key,"valueFrom":{"secretKeyRef":{"name":"app","key":"foo"}}}),
            ),
            (
                false,
                json!({"name":key,"type":"string","default":"","description":"Optional text"}),
            ),
            (
                false,
                json!({"env":[{"name":key},{"name":"MODE","value":"test"}]}),
            ),
            (
                false,
                json!({"key":key,"other":{"value":"not a credential"}}),
            ),
            (
                false,
                json!({"name":key,"text":"Optional text","content":"Documentation"}),
            ),
            (
                false,
                json!({"headers":[{"name":"Content-Type","value":"application/json"}]}),
            ),
        ]
        .into_iter()
        .enumerate()
        {
            for (p, (route, body)) in tool_payloads(&data).into_iter().enumerate() {
                let wire = if route == "/mcp" { &mcp } else { &http };
                let (status, response) = wire.post(route, &body).await;
                let ok = if block {
                    status == 422
                        && response.contains("localshield_blocked")
                        && !response.contains("FixturePwd")
                        && wire.sent.lock().unwrap().is_empty()
                } else {
                    status == 200 && wire.exact_request(route, &body)
                };
                if !ok {
                    failures.push((i, j, p, status));
                }
                count += 1;
                wire.sent.lock().unwrap().clear();
            }
        }
    }
    http.check_audit();
    mcp.check_audit();
    eprintln!(
        "Environment and header pairs over HTTP and MCP: {count} checks, {} failures",
        failures.len()
    );
    assert!(failures.is_empty(), "pair context {failures:?}");
}

#[path = "cross_protocol.rs"]
mod cross_protocol;
#[path = "review.rs"]
mod review;

// Additional synthetic controls for decoded fields and pair collections.
#[tokio::test]
async fn credential_pairs_and_qualified_keys_cover_only_the_bound_value() {
    for (i, input) in [
        json!({"headers":[["Accept","application/json"],["X-Api-Key","FixturePwd!42"]]}),
        json!({"params":[["db.password","FixturePwd!42"]],"name":"option"}),
        json!({"headers":[{"name":"Accept","value":"application/json"},["Authorization","FixturePwd!42"]]}),
        json!({"db.password":"FixturePwd!42", "other":"ok"}),
        json!({"Db:Password":"FixturePwd!42", "other":"ok"}),
    ].iter().enumerate() {
        let expected = tool_payloads(&serde_json::from_str(&input.to_string().replace("FixturePwd!42","<ENV_SECRET_1>")).unwrap());
        for one_way in [false,true] {
            let (http, mcp) = if one_way {
                (Wire::one_way(None).await, Wire::one_way(Some("ok".into())).await)
            } else {
                (Wire::start(None).await, Wire::start(Some("ok".into())).await)
            };
            for (p,(route,body)) in tool_payloads(input).into_iter().enumerate() {
                let wire = if route == "/mcp" { &mcp } else { &http };
                let (status,reply) = wire.post(route,&body).await;
                assert!(!reply.contains("FixturePwd"), "{i}/{p}");
                if one_way {
                    assert_eq!(status,200,"{i}/{p}");
                    assert!(wire.exact_request(route,&expected[p].1),"{i}/{p}");
                } else {
                    assert_eq!(status,422,"{i}/{p}");
                    assert!(wire.sent.lock().unwrap().is_empty() && reply.contains("localshield_blocked"));
                }
            }
            http.check_audit();
            mcp.check_audit();
        }
    }
}

#[tokio::test]
async fn astra_gate_consistency_over_http_and_mcp() {
    let http = Wire::start(None).await;
    let mcp = Wire::start(Some("ok".into())).await;

    // 1. Blocked credentials across HTTP tool JSON & MCP (header selector, CLI array, auth.pwd, SSE data:).
    for (i, data) in [
        json!({"headers":[{"header":"Authorization","value":"Bearer AstraFake!72z"}]}),
        json!({"args":["--password","AstraFake!72z"]}),
        json!({"auth":{"username":"qa","pwd":"AstraFake!72z"}}),
        json!({"credentials":{"user":"qa","pass":"AstraFake!72z"}}),
        json!({"sse":"data: password=AstraFake!72z"}),
        json!({"source":"\"args\":\n  - --password\n  - \"AstraFake!72z\""}),
        json!({"source":"command:\n  - --password # flag\n  - '#AstraFake!72z'"}),
        json!({"source":"- 'run': docker login -u qa -p AstraFake!72z registry.example.test"}),
    ]
    .iter()
    .enumerate()
    {
        for (p, (route, body)) in tool_payloads(data).into_iter().enumerate() {
            let wire = if route == "/mcp" { &mcp } else { &http };
            let (status, reply) = wire.post(route, &body).await;
            assert_eq!(status, 422, "expected block for case {i}/{p}: {reply}");
            assert!(reply.contains("localshield_blocked"), "{i}/{p}");
            assert!(!reply.contains("AstraFake"), "{i}/{p}");
            assert!(wire.sent.lock().unwrap().is_empty(), "{i}/{p}");
        }
    }

    // 2. Clean structured controls across HTTP & MCP (SSE JSON `data:`, ADR-003 placeholder,
    //    multi-sentinel tokenizer config, UI menu label).
    for (i, data) in [
        json!({"sse":"data: {\"ok\":true}"}),
        json!({"password":"<ENV_SECRET_7>"}),
        json!({"bos_token":"<s>","eos_token":"</s>","pad_token":"[PAD]"}),
        json!({"kind":"menu","name":"Export Report"}),
        json!({"source":"args:\n  - --password # flag\nother:\n  - harmless"}),
    ]
    .iter()
    .enumerate()
    {
        for (p, (route, body)) in tool_payloads(data).into_iter().enumerate() {
            let wire = if route == "/mcp" { &mcp } else { &http };
            let (status, reply) = wire.post(route, &body).await;
            assert_eq!(status, 200, "expected clean 200 for case {i}/{p}: {reply}");
            assert!(wire.exact_request(route, &body), "{i}/{p}");
            wire.sent.lock().unwrap().clear();
        }
    }

    // 3. Expanded structured NER contact keys (`contactName`, `billing_name`) redact cleanly over HTTP & MCP.
    for (i, data) in [
        json!({"contactName":"Liora Fiktiva"}),
        json!({"billing_name":"Liora Fiktiva"}),
    ]
    .iter()
    .enumerate()
    {
        for (p, (route, body)) in tool_payloads(data).into_iter().enumerate() {
            let wire = if route == "/mcp" { &mcp } else { &http };
            let (status, reply) = wire.post(route, &body).await;
            assert_eq!(
                status, 200,
                "expected redacted 200 for NER case {i}/{p}: {reply}"
            );
            let sent: String = wire
                .sent
                .lock()
                .unwrap()
                .iter()
                .map(|(_, bytes)| String::from_utf8_lossy(bytes).into_owned())
                .collect::<Vec<_>>()
                .join("\n");
            assert!(
                !sent.contains("Liora Fiktiva"),
                "plaintext leaked upstream {i}/{p}"
            );
            assert!(
                sent.contains("<PERSON_"),
                "missing placeholder upstream {i}/{p}"
            );
            wire.sent.lock().unwrap().clear();
        }
    }

    http.check_audit();
    mcp.check_audit();
}

#[tokio::test]
async fn recheck_json_scalar_context_is_local_to_one_value() {
    let http = Wire::start(None).await;
    let mcp = Wire::start(Some("ok".into())).await;
    let log = json!({"timestamp":1767657600,"size":1073741824,"assemblyVersion":"4.2.3.0"});
    let lines = format!("{log}\n{log}\n");
    let mut cases = tool_payloads(&log);
    cases.extend(ROUTES.map(|route| (route, tool_result(route, &lines))));
    for (route, body) in cases {
        let wire = if route == "/mcp" { &mcp } else { &http };
        assert_eq!(wire.post(route, &body).await.0, 200);
        assert!(wire.exact_request(route, &body));
    }
    for data in [
        json!({"timestamp":1767657600, "other":1767657600}),
        json!({"size":[1073741824]}),
        json!({"timestamp":4111111111111111u64}),
        json!({"password":1767657600}),
        json!({"size":1073741824, "token":"AstraFake!72z"}),
        json!({"credential":{"host":"local","pwd":"FixturePwd!42"}}),
    ] {
        for (route, body) in tool_payloads(&data) {
            let wire = if route == "/mcp" { &mcp } else { &http };
            assert_eq!(wire.post(route, &body).await.0, 422);
            assert!(wire.sent.lock().unwrap().is_empty());
        }
    }
    for data in [
        json!({"assemblyVersion":"4.2.3.0","peer":"4.2.3.0"}),
        json!({"assemblyVersion":"4.2.3.0:1234"}),
        json!({"assemblyVersion":["4.2.3.0"]}),
        json!({"conversion":"4.2.3.0"}),
    ] {
        for (route, body) in tool_payloads(&data) {
            let wire = if route == "/mcp" { &mcp } else { &http };
            assert_eq!(wire.post(route, &body).await.0, 200);
            let mut sent = wire.sent.lock().unwrap();
            assert_eq!(sent.len(), 1);
            assert!(String::from_utf8_lossy(&sent[0].1).contains("<IP_"));
            sent.clear();
        }
    }
    http.check_audit();
    mcp.check_audit();
}

#[tokio::test]
async fn recheck_formatted_dsns_replace_only_the_password_argument() {
    let standard = Wire::start(None).await;
    let redact = Wire::one_way(None).await;
    let mcp = Wire::one_way(Some("ok".into())).await;
    for code in [
        r#"let url = format!("postgres://{}:{}@{}/db", user, "FixturePwd!42", host);"#,
        r#"let url = format!("postgres://{0}:{1}@db", "qa", "FixturePwd!42");"#,
        r#"let url = format!("postgres://{user}:{pw}@db", pw = "FixturePwd!42");"#,
        r#"dsn := fmt.Sprintf("%s:%s@tcp(%s:3306)/%s", user, "FixturePwd!42", host, db)"#,
        r#"let url = format!("postgres://{}:{}@db.example.test/app", user, "FixturePwd!42");"#,
        r#"url := fmt.Sprintf("https://%s:%s@svc.example.test", user, "FixturePwd!42")"#,
        r#"let url = format!("postgres://{user}:{pw}@db/app", pw /* source */ = "FixturePwd!42");"#,
        r#"dsn := fmt.Sprintf(/* template */ "%s:%s@tcp(%s)/db", user, "FixturePwd!42", host)"#,
        "let site = \"http://docs.example.test\"; let url = format!( // note\n  \"postgres://{}:{}@db/app\", user, \"FixturePwd!42\");",
        "dsn := fmt.Sprintf( /* see\n http://docs.example.test */\n \"%s:%s@tcp(%s)/db\", user, \"FixturePwd!42\", host)",
    ] {
        let expected = if code.contains("https://") {
            "<BASIC_AUTH_URL_1>"
        } else {
            "<DB_URI_1>"
        };
        for (route, body) in tool_payloads(&json!({"source":code})) {
            let wire = if route == "/mcp" {
                &mcp
            } else {
                assert_eq!(standard.post(route, &body).await.0, 422);
                assert!(standard.sent.lock().unwrap().is_empty());
                &redact
            };
            let (status, reply) = wire.post(route, &body).await;
            assert_eq!(status, 200);
            assert!(!reply.contains("FixturePwd"));
            assert!(wire.exact_request(route, &body.replace("FixturePwd!42", expected)));
        }
    }
    for wire in [standard, redact, mcp] {
        wire.check_audit();
    }
}
