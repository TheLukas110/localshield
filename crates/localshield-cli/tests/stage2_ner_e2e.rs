//! End-to-end CLI, HTTP/SSE proxy, MCP proxy, `scan`, and Fail-Closed chaos tests for P2.2
//! Stage 2 CPU ONNX NER (`HANDOFF.md` §2, §4.3 Stufe 2, §6 P2.2, §7).
//! All test fixtures are 100% synthetic and run 100% offline on CPU.
#![cfg(test)]

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::post;
use localshield_audit::{read_records, verify_file};
use localshield_core::{DetectorStage, Gate};
use localshield_detector::BUNDLED_NER_MODEL_SHA256;
use reqwest::Client;
use serde_json::{Value, json};
use tokio::net::TcpListener;

const BIN: &str = env!("CARGO_BIN_EXE_localshield");

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct WorkspaceFixture {
    root: PathBuf,
}

impl WorkspaceFixture {
    fn new(label: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "localshield-p22-e2e-{}-{id}-{label}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("config/localshield")).unwrap();
        fs::create_dir_all(root.join("project")).unwrap();
        Self { root }
    }

    fn global_toml(&self) -> PathBuf {
        self.root.join("config/localshield/policy.toml")
    }

    fn project_dir(&self) -> PathBuf {
        self.root.join("project")
    }

    fn project_toml(&self) -> PathBuf {
        self.project_dir().join(".localshield.toml")
    }

    fn cmd(&self) -> Command {
        let mut cmd = Command::new(BIN);
        cmd.env("XDG_CONFIG_HOME", self.root.join("config"))
            .current_dir(self.project_dir());
        cmd
    }
}

impl Drop for WorkspaceFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn detector_assets_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../localshield-detector/assets")
}

async fn spawn_cli_daemon(
    fixture: &WorkspaceFixture,
    args: &[&str],
    audit_path: &Path,
    stderr_name: &str,
) -> (ChildGuard, SocketAddr, PathBuf) {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);

    let stderr_path = fixture.root.join(stderr_name);
    let stderr_file = fs::File::create(&stderr_path).unwrap();
    let mut guard = ChildGuard(
        fixture
            .cmd()
            .args(args)
            .args(["--port", &addr.port().to_string(), "--audit-log"])
            .arg(audit_path)
            .stdout(Stdio::null())
            .stderr(stderr_file)
            .spawn()
            .unwrap(),
    );

    for _ in 0..250 {
        if let Some(status) = guard.0.try_wait().unwrap() {
            let err_log = fs::read_to_string(&stderr_path).unwrap_or_default();
            panic!("daemon exited unexpectedly ({status}): {err_log}");
        }
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            return (guard, addr, stderr_path);
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("daemon did not bind {addr} in time");
}

fn run_expecting_exit_2(mut cmd: Command) -> std::process::Output {
    let mut guard = ChildGuard(
        cmd.stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    for _ in 0..250 {
        if guard.0.try_wait().unwrap().is_some() {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            std::io::Read::read_to_end(&mut guard.0.stdout.take().unwrap(), &mut stdout).unwrap();
            std::io::Read::read_to_end(&mut guard.0.stderr.take().unwrap(), &mut stderr).unwrap();
            let status = guard.0.wait().unwrap();
            return std::process::Output {
                status,
                stdout,
                stderr,
            };
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("expected CLI command to fail closed with exit code 2, but it kept running");
}

#[tokio::test]
async fn http_proxy_stage2_ner_redacts_all_five_gates_preserves_code_and_rehydrates_sse() {
    let fixture = WorkspaceFixture::new("http-ner");
    let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_ref = Arc::clone(&captured);

    // SSE stream splitting `<PERSON_1>`, `<KUNDE_1>`, `<KUNDE_2>`, `<ADRESSE_1>` across deltas
    let sse_payload: &'static str = concat!(
        "event: message_start\n",
        "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_ner_01\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"claude-sonnet-4-5-20250929\",\"stop_reason\":null,\"stop_sequence\":null,\"usage\":{\"input_tokens\":64,\"output_tokens\":1}}}\n\n",
        "event: content_block_start\n",
        "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Freigabe für <PER\"}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"SON_1> bei <KUN\"}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"DE_1>.\"}}\n\n",
        "event: content_block_stop\n",
        "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
        "event: content_block_start\n",
        "data: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_ner_01\",\"name\":\"ship_contract\",\"input\":{}}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"customer\\\":\\\"<KUN\"}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"DE_2>\\\",\\\"address\\\":\\\"<ADRES\"}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"SE_1>\\\"}\"}}\n\n",
        "event: content_block_stop\n",
        "data: {\"type\":\"content_block_stop\",\"index\":1}\n\n",
        "event: message_delta\n",
        "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\",\"stop_sequence\":null},\"usage\":{\"output_tokens\":42}}\n\n",
        "event: message_stop\n",
        "data: {\"type\":\"message_stop\"}\n\n",
    );

    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_origin = format!("http://{}", mock_listener.local_addr().unwrap());
    let app = Router::new().route(
        "/v1/messages",
        post(move |body: Bytes| {
            let cap = Arc::clone(&cap_ref);
            async move {
                cap.lock()
                    .unwrap()
                    .push(String::from_utf8(body.to_vec()).unwrap());
                (
                    StatusCode::OK,
                    [("content-type", "text/event-stream")],
                    Body::from(sse_payload),
                )
                    .into_response()
            }
        }),
    );
    let mock_task = tokio::spawn(async move { axum::serve(mock_listener, app).await.unwrap() });

    let audit_path = fixture.root.join("ner-http-audit.jsonl");
    let (proxy_guard, proxy_addr, stderr_path) = spawn_cli_daemon(
        &fixture,
        &["start", "--anthropic-upstream", &mock_origin],
        &audit_path,
        "http-ner.stderr",
    )
    .await;

    let user_prompt_with_code = "\
Bitte prüfe für Sabine Richter bei der Schwarzwälder Feinmechanik GmbH folgenden Rust-Handler mit PostgreSQL und OpenAI Codex:\n\
```rust\n\
pub fn sync_order(pool: PostgresPool, hannah_bergmann_idx: usize) -> Result<HashMap<String, u64>, ShieldError> {\n\
    Ok(HashMap::new())\n\
}\n\
```\n\
Nutze dabei `Result<T, E>` und Anthropic Claude Code.";

    // Serialize with `"system"` before `"messages"` (avoiding `serde_json::json!` alphabetical BTreeMap reordering)
    let req_body = format!(
        r#"{{"model":"claude-sonnet-4-5-20250929","max_tokens":512,"stream":true,"system":[{{"type":"text","text":"CLAUDE.md: Mandant Kronenberg Maschinenbau AG, Ansprechpartnerin: Dr. Florian Zimmermann.","cache_control":{{"type":"ephemeral"}}}}],"messages":[{{"role":"user","content":[{{"type":"text","text":{}}},{{"type":"document","source":{{"type":"text","media_type":"text/plain","data":"Lieferadresse: Schwarzwälder Feinmechanik GmbH, Kurfürstendamm 215, 10719 Berlin."}}}}]}},{{"role":"assistant","content":[{{"type":"tool_use","id":"toolu_in_01","name":"lookup_crm","input":{{"customer":"Kronenberg Maschinenbau AG","contact":"Dr. Florian Zimmermann"}}}}]}},{{"role":"user","content":[{{"type":"tool_result","tool_use_id":"toolu_in_01","content":"{{\"verified_contact\":\"Claudia Silberberger\",\"hq\":\"Kärntner Ring 12, 1010 Wien\"}}"}}]}} ]}}"#,
        serde_json::to_string(user_prompt_with_code).unwrap()
    );

    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let resp = client
        .post(format!("http://{proxy_addr}/v1/messages"))
        .header("content-type", "application/json")
        .body(req_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let sse_out = resp.text().await.unwrap();

    // 1. Verify upstream received ZERO contextual NER plaintext across all 5 gates
    let sent = captured.lock().unwrap().pop().unwrap();
    let expected = req_body
        .replace("Kronenberg Maschinenbau AG", "<KUNDE_1>")
        .replace("Dr. Florian Zimmermann", "<PERSON_1>")
        .replace("Sabine Richter", "<PERSON_2>")
        .replace("Schwarzwälder Feinmechanik GmbH", "<KUNDE_2>")
        .replace("Kurfürstendamm 215, 10719 Berlin", "<ADRESSE_1>")
        .replace("Claudia Silberberger", "<PERSON_3>")
        .replace("Kärntner Ring 12, 1010 Wien", "<ADRESSE_2>");
    assert_eq!(sent, expected);
    let forbidden_ner_plaintexts = [
        "Kronenberg Maschinenbau AG",
        "Dr. Florian Zimmermann",
        "Florian Zimmermann",
        "Sabine Richter",
        "Schwarzwälder Feinmechanik GmbH",
        "Kurfürstendamm 215, 10719 Berlin",
        "Claudia Silberberger",
        "Kärntner Ring 12, 1010 Wien",
    ];
    for pii in forbidden_ner_plaintexts {
        assert!(
            !sent.contains(pii),
            "Stage 2 NER plaintext `{pii}` leaked to upstream: {sent}"
        );
    }

    // 2. Verify Code-Awareness: Rust identifiers, generics, and tech terms are preserved untouched!
    for preserved_code in [
        "PostgresPool",
        "hannah_bergmann_idx",
        "HashMap<String, u64>",
        "ShieldError",
        "Result<T, E>",
        "PostgreSQL",
        "OpenAI Codex",
        "Anthropic",
        "Claude Code",
    ] {
        assert!(
            sent.contains(preserved_code),
            "Code-Awareness falsely redacted `{preserved_code}` in upstream payload: {sent}"
        );
    }

    // 3. Verify deterministic placeholder reuse across Gate 2 (`system`) and Gate 4 (`tool_use`)
    assert!(sent.matches("<KUNDE_1>").count() >= 2);
    assert!(sent.matches("<PERSON_1>").count() >= 2);
    assert!(sent.contains(r#""cache_control":{"type":"ephemeral"}"#));

    // 4. Verify SSE streaming rehydration (both text_delta and input_json_delta)
    let mut text_joined = String::new();
    let mut json_joined = String::new();
    for line in sse_out.lines() {
        let Some(raw) = line.strip_prefix("data: ") else {
            continue;
        };
        let v: Value = serde_json::from_str(raw).unwrap();
        if v.get("type").and_then(Value::as_str) == Some("content_block_delta") {
            if let Some(t) = v.pointer("/delta/text").and_then(Value::as_str) {
                text_joined.push_str(t);
            }
            if let Some(pj) = v.pointer("/delta/partial_json").and_then(Value::as_str) {
                json_joined.push_str(pj);
            }
        }
    }
    assert_eq!(
        text_joined,
        "Freigabe für Dr. Florian Zimmermann bei Kronenberg Maschinenbau AG."
    );
    let tool_args: Value = serde_json::from_str(&json_joined).unwrap();
    assert_eq!(tool_args["customer"], "Schwarzwälder Feinmechanik GmbH");
    assert_eq!(tool_args["address"], "Kurfürstendamm 215, 10719 Berlin");

    // 5. Verify hash-chained audit log records Stage 2 NER across all 5 gates with 0 plaintext
    assert!(verify_file(&audit_path).is_ok());
    let records = read_records(&audit_path).unwrap();
    for gate in Gate::ALL {
        assert!(
            records.iter().any(|r| {
                r.event.gate == gate
                    && r.event
                        .findings
                        .iter()
                        .any(|f| f.detector_stage == DetectorStage::Ner)
            }),
            "missing Stage 2 NER audit record for gate {gate}"
        );
    }

    drop(proxy_guard);
    let audit_disk = fs::read_to_string(&audit_path).unwrap();
    let stderr_disk = fs::read_to_string(&stderr_path).unwrap();
    assert!(stderr_disk.contains("stage2 ner: enabled (CPU ONNX)"));
    for pii in forbidden_ner_plaintexts {
        assert!(!audit_disk.contains(pii));
        assert!(!stderr_disk.contains(pii));
    }
    mock_task.abort();
}

#[tokio::test]
async fn no_ner_flag_and_toml_toggle_enable_ultra_low_latency_stage1_only_mode() {
    let fixture = WorkspaceFixture::new("no-ner");

    // 1. `localshield start --no-ner`: Stage 1 IBAN/Email redacted, Stage 2 NER disabled
    let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_ref = Arc::clone(&captured);
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_origin = format!("http://{}", mock_listener.local_addr().unwrap());
    let app = Router::new().route(
        "/v1/messages",
        post(move |body: Bytes| {
            let cap = Arc::clone(&cap_ref);
            async move {
                cap.lock()
                    .unwrap()
                    .push(String::from_utf8(body.to_vec()).unwrap());
                (
                    [("content-type", "application/json")],
                    json!({
                        "id": "msg_noner",
                        "type": "message",
                        "role": "assistant",
                        "content": [{ "type": "text", "text": "Geprüft: <IBAN_1>" }]
                    })
                    .to_string(),
                )
            }
        }),
    );
    let mock_task = tokio::spawn(async move { axum::serve(mock_listener, app).await.unwrap() });

    let audit_path = fixture.root.join("no-ner-audit.jsonl");
    let (proxy_guard, proxy_addr, stderr_path) = spawn_cli_daemon(
        &fixture,
        &["start", "--no-ner", "--anthropic-upstream", &mock_origin],
        &audit_path,
        "no-ner.stderr",
    )
    .await;

    let req = json!({
        "model": "claude-sonnet-4-5-20250929",
        "max_tokens": 128,
        "messages": [
            {
                "role": "user",
                "content": "Kontakt Sabine Richter (s.richter@nordstern-med.example), IBAN DE89 3704 0044 0532 0130 00."
            }
        ]
    });
    let client = Client::builder().no_proxy().build().unwrap();
    let resp = client
        .post(format!("http://{proxy_addr}/v1/messages"))
        .header("content-type", "application/json")
        .body(req.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let sent = captured.lock().unwrap().pop().unwrap();
    assert!(sent.contains("<IBAN_1>"));
    assert!(sent.contains("<EMAIL_1>"));
    assert!(!sent.contains("DE89 3704 0044 0532 0130 00"));
    assert!(!sent.contains("s.richter@nordstern-med.example"));
    // Under `--no-ner`, Stage 2 NER is off so prose name is untouched and 0 NER events exist
    assert!(sent.contains("Sabine Richter"));
    let records = read_records(&audit_path).unwrap();
    assert!(
        !records.iter().any(|r| {
            r.event
                .findings
                .iter()
                .any(|f| f.detector_stage == DetectorStage::Ner)
        }),
        "expected 0 Stage 2 NER findings under --no-ner"
    );
    drop(proxy_guard);
    let stderr_text = fs::read_to_string(&stderr_path).unwrap();
    assert!(stderr_text.contains("stage2 ner: disabled"));
    mock_task.abort();

    // 2. `localshield scan` with code-awareness, dictionary precedence (no duplicate counts),
    //    `[ner] enabled = false` in `.localshield.toml`, and `--ner` CLI override!
    let scan_dir = fixture.project_dir().join("repo");
    fs::create_dir_all(&scan_dir).unwrap();
    fs::write(
        scan_dir.join("handler.rs"),
        "\
use std::collections::HashMap;\n\
pub struct InvoiceProcessor {\n\
    pub max_retries: usize,\n\
}\n\
// Staging contact: Dr. Hannah Bergmann at Musterwerk Software GmbH\n\
pub fn run_job(client_idx: usize) -> HashMap<String, u64> {\n\
    let _ = client_idx;\n\
    HashMap::new()\n\
}\n",
    )
    .unwrap();
    fs::write(
        fixture.project_toml(),
        "dictionary = [\"Musterwerk Software GmbH\"]\n",
    )
    .unwrap();

    // Default scan (NER enabled + Dictionary):
    // - `Musterwerk Software GmbH` reported ONCE via `dictionary.customer` (not duplicated by `ner.organization`)
    // - `Dr. Hannah Bergmann` reported via `ner.person`
    // - `InvoiceProcessor`, `HashMap`, `run_job` -> 0 false positives!
    let scan_default = fixture
        .cmd()
        .args(["scan", scan_dir.to_str().unwrap(), "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(scan_default.status.code(), Some(1));
    let out_str = String::from_utf8(scan_default.stdout).unwrap();
    assert!(!out_str.contains("Musterwerk Software GmbH"));
    assert!(!out_str.contains("Hannah Bergmann"));
    let report_default: Value = serde_json::from_str(&out_str).unwrap();
    assert_eq!(report_default["total_findings"], 2, "{report_default}");
    assert_eq!(report_default["by_entity_type"]["KUNDE"], 1);
    assert_eq!(report_default["by_entity_type"]["PERSON"], 1);
    let rules: Vec<&str> = report_default["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule_id"].as_str().unwrap())
        .collect();
    assert!(rules.contains(&"dictionary.customer"), "{rules:?}");
    assert!(rules.contains(&"ner.person"), "{rules:?}");
    assert!(!rules.contains(&"ner.organization"), "{rules:?}");

    // `scan --no-ner`: only the 1 dictionary match remains
    let scan_noner = fixture
        .cmd()
        .args([
            "scan",
            scan_dir.to_str().unwrap(),
            "--no-ner",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(scan_noner.status.code(), Some(1));
    let report_noner: Value = serde_json::from_slice(&scan_noner.stdout).unwrap();
    assert_eq!(report_noner["total_findings"], 1);
    assert_eq!(
        report_noner["findings"][0]["rule_id"],
        "dictionary.customer"
    );

    // Disable NER via `.localshield.toml` `[ner] enabled = false`, then override with `--ner`
    fs::write(
        fixture.project_toml(),
        "dictionary = [\"Musterwerk Software GmbH\"]\n\n[ner]\nenabled = false\n",
    )
    .unwrap();
    let scan_toml_off = fixture
        .cmd()
        .args(["scan", scan_dir.to_str().unwrap(), "--format", "json"])
        .output()
        .unwrap();
    let report_toml_off: Value = serde_json::from_slice(&scan_toml_off.stdout).unwrap();
    assert_eq!(report_toml_off["total_findings"], 1);

    let scan_cli_on = fixture
        .cmd()
        .args([
            "scan",
            scan_dir.to_str().unwrap(),
            "--ner",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    let report_cli_on: Value = serde_json::from_slice(&scan_cli_on.stdout).unwrap();
    assert_eq!(report_cli_on["total_findings"], 2);
}

#[tokio::test]
async fn mcp_http_proxy_applies_stage2_ner_and_supports_no_ner_flag() {
    let fixture = WorkspaceFixture::new("mcp-ner");
    let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_ref = Arc::clone(&captured);

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_url = format!("http://{}/mcp", upstream_listener.local_addr().unwrap());
    let app = Router::new().route(
        "/mcp",
        post(move |body: Bytes| {
            let cap = Arc::clone(&cap_ref);
            async move {
                cap.lock()
                    .unwrap()
                    .push(String::from_utf8(body.to_vec()).unwrap());
                (
                    [("content-type", "application/json")],
                    json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "content": [{
                                "type": "text",
                                "text": "Lieferkontakt: Claudia Silberberger, Kärntner Ring 12, 1010 Wien."
                            }]
                        }
                    })
                    .to_string(),
                )
            }
        }),
    );
    let mock_task = tokio::spawn(async move { axum::serve(upstream_listener, app).await.unwrap() });

    let audit_on = fixture.root.join("mcp-ner-on.jsonl");
    let (mcp_on, addr_on, _) = spawn_cli_daemon(
        &fixture,
        &["mcp-proxy", "--upstream", &upstream_url],
        &audit_on,
        "mcp-on.stderr",
    )
    .await;

    let call_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "crm_lookup",
            "arguments": {
                "customer": "Schwarzwälder Feinmechanik GmbH",
                "contact": "Dr. Florian Zimmermann"
            }
        }
    })
    .to_string();

    let client = Client::builder().no_proxy().build().unwrap();
    let res_on = client
        .post(format!("http://{addr_on}/mcp"))
        .header("content-type", "application/json")
        .body(call_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(res_on.status(), StatusCode::OK);
    let reply_on: Value = serde_json::from_slice(&res_on.bytes().await.unwrap()).unwrap();
    let reply_text = reply_on["result"]["content"][0]["text"].as_str().unwrap();
    assert!(!reply_text.contains("Claudia Silberberger"), "{reply_text}");
    assert!(
        !reply_text.contains("Kärntner Ring 12, 1010 Wien"),
        "{reply_text}"
    );
    assert!(reply_text.contains("<PERSON_2>"), "{reply_text}");
    assert!(reply_text.contains("<ADRESSE_1>"), "{reply_text}");

    let sent_on = captured.lock().unwrap().pop().unwrap();
    assert!(!sent_on.contains("Schwarzwälder Feinmechanik GmbH"));
    assert!(!sent_on.contains("Florian Zimmermann"));
    assert!(sent_on.contains("<KUNDE_1>"));
    assert!(sent_on.contains("<PERSON_1>"));
    drop(mcp_on);

    // Same MCP call with `--no-ner`: no Stage 2 NER redaction
    let audit_off = fixture.root.join("mcp-ner-off.jsonl");
    let (mcp_off, addr_off, _) = spawn_cli_daemon(
        &fixture,
        &["mcp-proxy", "--no-ner", "--upstream", &upstream_url],
        &audit_off,
        "mcp-off.stderr",
    )
    .await;
    let res_off = client
        .post(format!("http://{addr_off}/mcp"))
        .header("content-type", "application/json")
        .body(call_body)
        .send()
        .await
        .unwrap();
    assert_eq!(res_off.status(), StatusCode::OK);
    let sent_off = captured.lock().unwrap().pop().unwrap();
    assert!(sent_off.contains("Schwarzwälder Feinmechanik GmbH"));
    drop(mcp_off);
    mock_task.abort();
}

#[tokio::test]
async fn fail_closed_chaos_missing_or_tampered_onnx_model_blocks_before_bind_with_zero_leaks() {
    let fixture = WorkspaceFixture::new("chaos-onnx");

    // Count any upstream TCP hits (must remain strictly 0 across all chaos failures)
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let hits_ref = Arc::clone(&upstream_hits);
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_origin = format!("http://{}", mock_listener.local_addr().unwrap());
    let app = Router::new().fallback(move || {
        let hits = Arc::clone(&hits_ref);
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            StatusCode::OK
        }
    });
    let mock_task = tokio::spawn(async move { axum::serve(mock_listener, app).await.unwrap() });

    let assets = detector_assets_dir();
    let model_bytes = fs::read(assets.join("multilingual_ner_int8.pb")).unwrap();
    let tok_bytes = fs::read(assets.join("multilingual_ner_tokenizer.json")).unwrap();

    let models_dir = fixture.project_dir().join("models");
    fs::create_dir_all(&models_dir).unwrap();
    let valid_model = models_dir.join("custom_ner.onnx");
    let valid_tok = models_dir.join("tokenizer.json");
    fs::write(&valid_model, &model_bytes).unwrap();
    fs::write(&valid_tok, &tok_bytes).unwrap();

    let mut tampered_bytes = model_bytes.clone();
    let flip_idx = tampered_bytes.len() / 2;
    tampered_bytes[flip_idx] ^= 0x80;
    let tampered_model = models_dir.join("tampered_ner.onnx");
    fs::write(&tampered_model, &tampered_bytes).unwrap();

    // 1. Valid custom ONNX model + SHA-256 via relative `.localshield.toml` `[ner]` works!
    fs::write(
        fixture.project_toml(),
        format!(
            "[ner]\nmodel_path = \"models/custom_ner.onnx\"\ntokenizer_path = \"models/tokenizer.json\"\nexpected_sha256 = \"{BUNDLED_NER_MODEL_SHA256}\"\n"
        ),
    )
    .unwrap();
    let sample_doc = fixture.project_dir().join("letter.txt");
    fs::write(
        &sample_doc,
        "Vertragspartner: Musterwerk Software GmbH, Ansprechpartnerin Dr. Hannah Bergmann.\n",
    )
    .unwrap();
    let ok_scan = fixture
        .cmd()
        .args(["scan", sample_doc.to_str().unwrap(), "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(ok_scan.status.code(), Some(1));
    let ok_json: Value = serde_json::from_slice(&ok_scan.stdout).unwrap();
    assert_eq!(ok_json["total_findings"], 2);
    fs::remove_file(fixture.project_toml()).unwrap();

    // 2. A missing ONNX file stops every entry point before opening the audit log.
    let missing_model = models_dir.join("missing_ner.onnx");
    for (idx, sub_args) in [
        vec![
            "start",
            "--port",
            "0",
            "--anthropic-upstream",
            &mock_origin,
            "--ner-model",
            missing_model.to_str().unwrap(),
            "--ner-tokenizer",
            valid_tok.to_str().unwrap(),
            "--ner-sha256",
            BUNDLED_NER_MODEL_SHA256,
        ],
        vec![
            "scan",
            sample_doc.to_str().unwrap(),
            "--ner-model",
            missing_model.to_str().unwrap(),
            "--ner-tokenizer",
            valid_tok.to_str().unwrap(),
            "--ner-sha256",
            BUNDLED_NER_MODEL_SHA256,
        ],
        vec![
            "mcp-wrap",
            "--ner-model",
            missing_model.to_str().unwrap(),
            "--ner-tokenizer",
            valid_tok.to_str().unwrap(),
            "--ner-sha256",
            BUNDLED_NER_MODEL_SHA256,
        ],
        vec![
            "mcp-proxy",
            "--port",
            "0",
            "--upstream",
            &format!("{mock_origin}/mcp"),
            "--ner-model",
            missing_model.to_str().unwrap(),
            "--ner-tokenizer",
            valid_tok.to_str().unwrap(),
            "--ner-sha256",
            BUNDLED_NER_MODEL_SHA256,
        ],
    ]
    .into_iter()
    .enumerate()
    {
        let audit = fixture.root.join(format!("chaos-missing-{idx}.jsonl"));
        let mut cmd = fixture.cmd();
        cmd.args(&sub_args).arg("--audit-log").arg(&audit);
        if sub_args[0] == "mcp-wrap" {
            cmd.args(["--", BIN, "--help"]);
        }
        let out = run_expecting_exit_2(cmd);
        assert_eq!(out.status.code(), Some(2), "idx={idx}");
        assert!(
            !audit.exists(),
            "audit log must not be created on startup failure"
        );
    }

    // 3. Chaos: 1-bit tampered ONNX model (SHA-256 mismatch) -> Exit 2 before listener binds!
    let tamper_audit = fixture.root.join("chaos-tamper.jsonl");
    let mut tamper_cmd = fixture.cmd();
    tamper_cmd
        .args([
            "start",
            "--port",
            "0",
            "--anthropic-upstream",
            &mock_origin,
            "--ner-model",
            tampered_model.to_str().unwrap(),
            "--ner-tokenizer",
            valid_tok.to_str().unwrap(),
            "--ner-sha256",
            BUNDLED_NER_MODEL_SHA256,
            "--audit-log",
        ])
        .arg(&tamper_audit);
    let tamper_out = run_expecting_exit_2(tamper_cmd);
    assert_eq!(tamper_out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&tamper_out.stderr).contains("SHA-256"),
        "stderr={}",
        String::from_utf8_lossy(&tamper_out.stderr)
    );
    assert!(!tamper_audit.exists());

    // 4. Chaos: Incomplete custom model CLI flags, conflicting `--ner` + `--no-ner`, and bad SHA-256
    let secret_marker = "NeverEchoThisInvalidShaMarker";
    let bad_cli_cases: Vec<Vec<&str>> = vec![
        vec!["start", "--ner", "--no-ner"],
        vec![
            "start",
            "--no-ner",
            "--ner-model",
            valid_model.to_str().unwrap(),
            "--ner-tokenizer",
            valid_tok.to_str().unwrap(),
            "--ner-sha256",
            BUNDLED_NER_MODEL_SHA256,
        ],
        vec![
            "scan",
            sample_doc.to_str().unwrap(),
            "--ner-model",
            valid_model.to_str().unwrap(),
        ],
        vec![
            "scan",
            sample_doc.to_str().unwrap(),
            "--ner-model",
            valid_model.to_str().unwrap(),
            "--ner-tokenizer",
            valid_tok.to_str().unwrap(),
            "--ner-sha256",
            secret_marker,
        ],
    ];
    for cli_args in bad_cli_cases {
        let mut cmd = fixture.cmd();
        cmd.args(&cli_args);
        let out = run_expecting_exit_2(cmd);
        assert_eq!(out.status.code(), Some(2), "args={cli_args:?}");
        assert!(
            !String::from_utf8_lossy(&out.stderr).contains(secret_marker),
            "CLI error echoed raw user argument!"
        );
    }

    // 5. Chaos: Invalid `[ner]` in global `policy.toml` cannot be masked by valid `.localshield.toml`
    for bad_global_ner in [
        "[ner]\nmax_seq_len = 8\n",
        "[ner]\nmodel_path = \"only_model.onnx\"\n",
        "[ner]\nunknown_ner_field = true\n",
    ] {
        fs::write(fixture.global_toml(), bad_global_ner).unwrap();
        fs::write(fixture.project_toml(), "[ner]\nenabled = false\n").unwrap();
        let mut cmd = fixture.cmd();
        cmd.args(["scan", sample_doc.to_str().unwrap()]);
        let out = run_expecting_exit_2(cmd);
        assert_eq!(out.status.code(), Some(2), "toml={bad_global_ner}");
    }
    fs::remove_file(fixture.global_toml()).unwrap();
    fs::remove_file(fixture.project_toml()).unwrap();

    assert_eq!(
        upstream_hits.load(Ordering::SeqCst),
        0,
        "0 upstream requests allowed across all ONNX Fail-Closed chaos tests"
    );
    mock_task.abort();

    // 6. `localshield doctor` verifies bundled Stage 2 ONNX NER SHA-256 health
    let doc_out = fixture
        .cmd()
        .args(["doctor", "--no-probe", "--format", "json"])
        .env("ANTHROPIC_BASE_URL", "http://127.0.0.1:8080")
        .env("OPENAI_BASE_URL", "http://127.0.0.1:8080/v1")
        .output()
        .unwrap();
    assert_eq!(doc_out.status.code(), Some(0));
    let doc_json: Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    let ner_check = doc_json["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "stage2_ner")
        .expect("doctor must include stage2_ner check");
    assert_eq!(ner_check["status"], "ok");
}

#[test]
fn scan_cannot_hide_a_ner_block_behind_a_dictionary_entry() {
    let fixture = WorkspaceFixture::new("ner-block");
    fs::write(fixture.project_toml(), "dictionary = [\"Musterwerk Software GmbH\"]\n[policy.rule_actions]\n\"ner.organization\" = \"BLOCK\"\n").unwrap();
    fs::write(
        fixture.project_dir().join("client.txt"),
        "Musterwerk Software GmbH",
    )
    .unwrap();
    let result = fixture
        .cmd()
        .args(["scan", "client.txt", "--format", "json"])
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["blocked_count"], 1, "{report}");
}

#[tokio::test]
async fn dictionary_short_names_are_fully_covered_in_scan_and_http() {
    let fixture = WorkspaceFixture::new("ner-contained");
    fs::write(
        fixture.project_toml(),
        "dictionary = [\"Hannah\", \"Musterwerk\"]\n",
    )
    .unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let log = captured.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new().fallback(move |body: Bytes| async move {
        log.lock()
            .unwrap()
            .push(serde_json::from_slice::<Value>(&body).unwrap());
        ([("content-type", "application/json")], r#"{"content":[]}"#)
    });
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let (_daemon, addr, _) = spawn_cli_daemon(
        &fixture,
        &["start", "--anthropic-upstream", &origin],
        &fixture.root.join("nested.jsonl"),
        "nested.stderr",
    )
    .await;
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(8))
        .build()
        .unwrap();
    for (text, expected) in [
        ("Dr. Hannah Bergmann", "<PERSON_1>"),
        (
            "Aussteller: Musterwerk Software GmbH",
            "Aussteller: <KUNDE_1>",
        ),
    ] {
        let body = json!({"messages":[{"role":"user","content":text}]}).to_string();
        let reply = client
            .post(format!("http://{addr}/v1/messages"))
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(reply.status(), 200);
        assert_eq!(
            captured.lock().unwrap().pop().unwrap()["messages"][0]["content"],
            expected
        );
        fs::write(fixture.project_dir().join("client.txt"), text).unwrap();
        let scan = fixture
            .cmd()
            .args(["scan", "client.txt", "--format", "json"])
            .output()
            .unwrap();
        assert_eq!(scan.status.code(), Some(1));
        let report: Value = serde_json::from_slice(&scan.stdout).unwrap();
        assert_eq!(report["total_findings"], 1, "{report}");
        assert_eq!(report["findings"][0]["end_byte"], text.len());
    }
    server.abort();
}

#[tokio::test]
async fn incomplete_ner_redaction_blocks_before_upstream_connect() {
    let fixture = WorkspaceFixture::new("ner-overlap");
    // Extends beyond the NER name. Neither finding fully covers the other.
    fs::write(
        fixture.project_toml(),
        "dictionary = [\"Bergmann (synthetic)\"]\n",
    )
    .unwrap();
    let mock = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", mock.local_addr().unwrap());
    let (_daemon, addr, _) = spawn_cli_daemon(
        &fixture,
        &["start", "--anthropic-upstream", &origin],
        &fixture.root.join("blocked.jsonl"),
        "blocked.stderr",
    )
    .await;
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(8))
        .build()
        .unwrap();
    let small = json!({
        "model":"fixture", "max_tokens":20,
        "messages":[{"role":"user","content":"Dr. Hannah Bergmann (synthetic)"}]
    });
    // At the HTTP body limit, force a long single-line scan *before* the
    // dictionary conflict. Array order is stable across JSON serializers.
    let limit = 8 * 1024 * 1024;
    let mut large = small.clone();
    large["messages"][0]["content"] = json!([
        {"type":"text", "text":""},
        {"type":"text", "text":"Dr. Hannah Bergmann (synthetic)"}
    ]);
    let length = limit - large.to_string().len();
    // Lowercase filler contains no NER candidates. Keep the synthetic
    // names and varying task numbers together in each model window so
    // this still exercises the detector deadline with the scan cache.
    use std::fmt::Write as _;
    let mut line = String::with_capacity(length + 80);
    for i in 0.. {
        write!(
            line,
            "please ask Hannah Bergmann {i} or Tobias Lindner {i} to review the code. "
        )
        .unwrap();
        if line.len() >= length {
            break;
        }
    }
    line.truncate(length);
    large["messages"][0]["content"][0]["text"] = Value::String(line);
    let large = large.to_string();
    assert_eq!(large.len(), limit);
    for (body, code) in [
        (small.to_string(), "localshield_detector_failure"),
        (large, "localshield_timeout"),
    ] {
        let request = client
            .post(format!("http://{addr}/v1/messages"))
            .header("content-type", "application/json")
            .body(body)
            .send();
        let response = tokio::select! {
            _ = mock.accept() => panic!("partial NER coverage reached the upstream"),
            response = request => response.unwrap(),
        };
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let error: Value = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
        assert_eq!(error["error"]["code"], code);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), mock.accept())
                .await
                .is_err()
        );
    }
}

#[test]
fn explicit_policy_replaces_builtin_tech_terms_and_sets_detector_confidence() {
    use localshield_core::{Detector, ScanInput};
    let fixture = WorkspaceFixture::new("ner-policy");
    let project = fixture.project_dir();
    let load = |rules: &str| {
        fs::write(fixture.project_toml(), format!("[policy]\n{rules}")).unwrap();
        localshield_cli::config::load_from(None, &project, None)
            .unwrap()
            .ner
    };
    let tech = ScanInput::new("Google Cloud", Gate::SystemPrompt);
    assert!(load("").detect(&tech).unwrap().is_empty());
    assert_eq!(load("tech_terms=[]").detect(&tech).unwrap().len(), 1);
    let name = ScanInput::new("Alfred Silberstern", Gate::McpToolArgs);
    assert_eq!(
        load("min_ner_confidence_bp=0").detect(&name).unwrap().len(),
        1
    );
    assert!(
        load("min_ner_confidence_bp=10000")
            .detect(&name)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn scan_keeps_order_and_offsets_across_waves_and_binary_files() {
    let fixture = WorkspaceFixture::new("scan-waves");
    let dir = fixture.project_dir();
    let mut expected = Vec::new();
    for index in 0..260 {
        let path = dir.join(format!("{index:03}.txt"));
        if matches!(index, 0 | 127 | 128 | 259) {
            fs::write(path, b"\0binary").unwrap();
            continue;
        }
        let prefix = "ü\n".repeat(index % 7);
        let text = format!("{prefix}Kontakt: Hannah Bergmann\n");
        fs::write(&path, text).unwrap();
        expected.push((path, prefix.len() + "Kontakt: ".len(), index % 7 + 1));
    }
    let result = fixture
        .cmd()
        .arg("scan")
        .arg(&dir)
        .args(["--format", "json"])
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["files_scanned"], expected.len());
    assert_eq!(report["skipped_binary"], 4);
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(findings.len(), expected.len());
    for (finding, (file, offset, line)) in findings.iter().zip(expected) {
        assert_eq!(finding["file"], file.to_str().unwrap());
        assert_eq!(finding["start_byte"], offset);
        assert_eq!(finding["end_byte"], offset + "Hannah Bergmann".len());
        assert_eq!(finding["line"], line);
        assert_eq!(finding["entity_type"], "PERSON");
    }
}
