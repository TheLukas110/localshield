//! P2.3 offline tests using synthetic dictionary values and loopback mock upstreams.
#![cfg(test)]

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::{Router, body::Bytes, routing::post};
use localshield_cli::config::load_from;
use localshield_core::SessionId;
use localshield_core::{
    Action, Detector, DetectorStage, EntityType, Gate, PolicyEngine, ScanInput,
};
use localshield_vault::{FailClosedPipeline, InMemoryVault, PipelineRequest, PolicyPreset};
use reqwest::Client;
use tokio::net::TcpListener;

const BIN: &str = env!("CARGO_BIN_EXE_localshield");
const GLOBAL_TERM: &str = "SynthÜbungsfirma";
const PROJECT_TERM: &str = "SynthCodenameOmega";

struct Fixture(PathBuf);
impl Fixture {
    fn new(label: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("localshield-policy-{}-{label}", std::process::id()));
        fs::create_dir_all(root.join("config/localshield")).unwrap();
        fs::create_dir_all(root.join("project/nested")).unwrap();
        Self(root)
    }
    fn global(&self) -> PathBuf {
        self.0.join("config/localshield/policy.toml")
    }
    fn project(&self) -> PathBuf {
        self.0.join("project")
    }
    fn command(&self) -> Command {
        let mut cmd = Command::new(BIN);
        cmd.env("XDG_CONFIG_HOME", self.0.join("config"))
            .current_dir(self.project().join("nested"));
        cmd
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn layers_presets_and_exact_dictionary_matches() {
    let fixture = Fixture::new("merge");
    let global = fixture.global();
    fs::write(
        &global,
        format!(
            r#"preset = "kanzlei-203-stgb"
dictionary = ["{GLOBAL_TERM}"]
[policy.entity_actions]
EMAIL = "BLOCK"
IBAN = "REDACT_ONEWAY"
[policy.gate_entity_actions.system_prompt]
KUNDE = "BLOCK"
"#
        ),
    )
    .unwrap();
    fs::write(
        fixture.project().join(".localshield.toml"),
        format!(
            r#"dictionary = ["{PROJECT_TERM}", "{GLOBAL_TERM}"]
[policy.entity_actions]
EMAIL = "REDACT_REVERSIBLE"
"#
        ),
    )
    .unwrap();
    let loaded = load_from(Some(&global), &fixture.project().join("nested"), None).unwrap();
    assert_eq!(loaded.preset, PolicyPreset::Kanzlei203Stgb);
    assert_eq!(
        loaded.policy.config().entity_actions[&EntityType::CreditCard],
        Action::Block
    );
    assert_eq!(
        loaded.policy.config().entity_actions[&EntityType::Email],
        Action::RedactReversible
    );
    assert_eq!(
        loaded.policy.config().entity_actions[&EntityType::Iban],
        Action::RedactOneWay
    );
    let text = format!("prefix{GLOBAL_TERM}/{PROJECT_TERM} suffix {GLOBAL_TERM}");
    for gate in Gate::ALL {
        let findings = loaded
            .dictionary
            .detect(&ScanInput::new(&text, gate))
            .unwrap();
        assert_eq!(findings.len(), 3);
        for finding in findings {
            assert_eq!(finding.entity_type, EntityType::Organization);
            assert_eq!(
                &text[finding.span.start()..finding.span.end()],
                finding.normalized.expose()
            );
            assert_eq!(
                loaded.policy.decide(&finding, gate).unwrap(),
                if gate == Gate::SystemPrompt {
                    Action::Block
                } else {
                    Action::RedactReversible
                }
            );
        }
    }
    assert!(!format!("{loaded:?}").contains(GLOBAL_TERM));
    assert!(!format!("{loaded:?}").contains(PROJECT_TERM));
    for preset in [
        PolicyPreset::DevStrict,
        PolicyPreset::DachKmuDsgvo,
        PolicyPreset::Kanzlei203Stgb,
    ] {
        let loaded = load_from(Some(&global), &fixture.project(), Some(preset)).unwrap();
        assert_eq!(loaded.preset, preset);
    }
    fs::write(
        fixture.project().join(".localshield.toml"),
        "preset = 'dach-kmu-dsgvo'",
    )
    .unwrap();
    let loaded = load_from(Some(&global), &fixture.project(), None).unwrap();
    assert_eq!(loaded.preset, PolicyPreset::DachKmuDsgvo);
    assert!(
        !loaded
            .policy
            .config()
            .entity_actions
            .contains_key(&EntityType::CreditCard)
    );
    assert_eq!(
        loaded.policy.config().entity_actions[&EntityType::Email],
        Action::Block
    );
}

#[test]
fn default_config_and_private_ip_override() {
    let fixture = Fixture::new("defaults");
    let loaded = load_from(Some(&fixture.global()), &fixture.project(), None).unwrap();
    assert_eq!(loaded.preset, PolicyPreset::DevStrict);
    assert!(loaded.dictionary.is_empty());
    fs::write(fixture.global(), "[policy]\nallowlist_private_ips = false").unwrap();
    let (detectors, policy) = load_from(Some(&fixture.global()), &fixture.project(), None)
        .unwrap()
        .detectors();
    let input = ScanInput::new("127.0.0.1", Gate::UserPrompt);
    let findings = detectors[0].detect(&input).unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(
        policy.decide(&findings[0], input.gate).unwrap(),
        Action::RedactReversible
    );
}

#[test]
fn overlapping_dictionary_cannot_leak_uncovered_bytes() {
    let fixture = Fixture::new("overlap");
    fs::write(
        fixture.global(),
        "dictionary = ['SynthAlphaBeta', 'BetaGammaSynth']",
    )
    .unwrap();
    let (detectors, policy) = load_from(Some(&fixture.global()), &fixture.project(), None)
        .unwrap()
        .detectors();
    let pipeline =
        FailClosedPipeline::new(detectors, Arc::new(policy), Arc::new(InMemoryVault::new()))
            .unwrap();
    let session = SessionId::new("synthetic").unwrap();
    let request = PipelineRequest::new(
        &session,
        ScanInput::new("SynthAlphaBetaGammaSynth", Gate::SystemPrompt),
    );
    assert!(pipeline.inspect(&request).is_err());
}

#[test]
fn invalid_configs_fail_before_start_and_never_echo_values() {
    let fixture = Fixture::new("invalid");
    let invalid = [
        format!("dictionary = ['{PROJECT_TERM}'"),
        "dictionary = ['   ']".into(),
        "preset = 'unknown'".into(),
        "[policy]\nmin_ner_confidence_bp = 10001".into(),
        "[policy]\nskip_system = true".into(),
        "[policy.entity_actions]\nEMAIL = 'UNKNOWN'".into(),
        "[policy.allowlist_values]\nAPI_KEY = ['SyntheticKey']".into(),
        "dictionary = ['a']\ndictionary = ['b']".into(),
    ];
    for raw in invalid {
        fs::write(fixture.global(), raw).unwrap();
        let output = invalid_start(&fixture);
        assert_eq!(output.status.code(), Some(2));
        assert!(!fixture.0.join("audit.jsonl").exists());
        assert!(!String::from_utf8_lossy(&output.stderr).contains(PROJECT_TERM));
        assert!(output.stdout.is_empty());
    }
    fs::remove_file(fixture.global()).unwrap();
    fs::write(fixture.project().join(".localshield.toml"), "preset = 42").unwrap();
    assert_eq!(invalid_start(&fixture).status.code(), Some(2));
}

fn invalid_start(fixture: &Fixture) -> std::process::Output {
    let mut child = RunningProxy(
        fixture
            .command()
            .args(["start", "--port", "0", "--audit-log"])
            .arg(fixture.0.join("audit.jsonl"))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    for _ in 0..200 {
        if child.0.try_wait().unwrap().is_some() {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            std::io::Read::read_to_end(&mut child.0.stdout.take().unwrap(), &mut stdout).unwrap();
            std::io::Read::read_to_end(&mut child.0.stderr.take().unwrap(), &mut stderr).unwrap();
            return std::process::Output {
                status: child.0.wait().unwrap(),
                stdout,
                stderr,
            };
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("invalid configuration did not terminate startup");
}

#[test]
fn scan_uses_target_project_and_reports_configured_actions() {
    let fixture = Fixture::new("scan");
    fs::write(fixture.global(), format!("dictionary = ['{GLOBAL_TERM}']")).unwrap();
    fs::write(fixture.project().join(".localshield.toml"), format!("dictionary = ['{PROJECT_TERM}']\n[policy.gate_entity_actions.system_prompt]\nKUNDE = 'BLOCK'")).unwrap();
    let dir = fixture.project().join(PROJECT_TERM);
    fs::create_dir(&dir).unwrap();
    let target = dir.join("CLAUDE.md");
    fs::write(&target, format!("{GLOBAL_TERM} {PROJECT_TERM}")).unwrap();
    let output = fixture
        .command()
        .current_dir(&fixture.0)
        .arg("scan")
        .arg(target)
        .args(["--format", "json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["blocked_count"], 2);
    assert_eq!(json["by_entity_type"]["KUNDE"], 2);
    assert!(!String::from_utf8_lossy(&output.stdout).contains(GLOBAL_TERM));
    assert!(!String::from_utf8_lossy(&output.stdout).contains(PROJECT_TERM));
}

struct RunningProxy(Child);
impl Drop for RunningProxy {
    fn drop(&mut self) {
        self.0.kill().ok();
        self.0.wait().ok();
    }
}

#[tokio::test]
async fn proxy_dictionary_all_gates_stable_placeholders_and_secret_block() {
    let fixture = Fixture::new("proxy");
    fs::write(fixture.global(), format!("dictionary = ['{GLOBAL_TERM}', 'SynthAlphaBeta', 'BetaGammaSynth', 'sk-ant-api03-FakeLocalShieldSyntheticTestKey']")).unwrap();
    fs::write(
        fixture.project().join(".localshield.toml"),
        format!("dictionary = ['{PROJECT_TERM}', '1767657600', '1073741824', '4.2.3.0']"),
    )
    .unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let capture = Arc::clone(&captured);
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", upstream.local_addr().unwrap());
    let app = Router::new().route("/v1/messages", post(move |body: Bytes| {
        let capture = Arc::clone(&capture);
        async move {
            capture.lock().unwrap().push(body.to_vec());
            ([("content-type", "application/json")], serde_json::json!({"id":"msg_synth","type":"message","role":"assistant","content":[{"type":"text","text":"<KUNDE_1>"}]}).to_string())
        }
    }));
    let server = tokio::spawn(async move { axum::serve(upstream, app).await.unwrap() });
    let audit = fixture.0.join(format!("{PROJECT_TERM}.audit.jsonl"));
    let (proxy, addr) = spawn_proxy(
        &fixture,
        &["start", "--anthropic-upstream", &origin],
        &audit,
    )
    .await;
    let request = serde_json::json!({
        "model":"synthetic", "max_tokens":100,
        "system":[{"type":"text","text":GLOBAL_TERM,"cache_control":{"type":"ephemeral"}}],
        "messages":[
            {"role":"user","content":[{"type":"text","text":GLOBAL_TERM},{"type":"document","source":{"type":"text","media_type":"text/plain","data":PROJECT_TERM}}]},
            {"role":"assistant","content":[{"type":"tool_use","id":"tool_synth","name":"lookup","input":{"customer":GLOBAL_TERM}}]},
            {"role":"user","content":[{"type":"tool_result","tool_use_id":"tool_synth","content":PROJECT_TERM}]}
        ]
    });
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let url = format!("http://{addr}/v1/messages");
    let raw = request.to_string();
    let mut previous = None;
    for _ in 0..2 {
        let response = client
            .post(&url)
            .header("content-type", "application/json")
            .body(raw.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let response_body: serde_json::Value =
            serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
        assert_eq!(response_body["content"][0]["text"], GLOBAL_TERM);
        let sent = captured.lock().unwrap().pop().unwrap();
        let sent_text = std::str::from_utf8(&sent).unwrap();
        assert!(!sent_text.contains(GLOBAL_TERM));
        assert!(!sent_text.contains(PROJECT_TERM));
        assert_eq!(sent_text.matches("<KUNDE_1>").count(), 3);
        assert_eq!(sent_text.matches("<KUNDE_2>").count(), 2);
        let expected = raw
            .replace(GLOBAL_TERM, "<KUNDE_1>")
            .replace(PROJECT_TERM, "<KUNDE_2>");
        assert_eq!(sent_text, expected);
        if let Some(previous) = previous {
            assert_eq!(previous, sent);
        }
        previous = Some(sent);
    }
    let secret = "sk-ant-api03-FakeLocalShieldSyntheticTestKey";
    let blocked = raw.replace(PROJECT_TERM, secret);
    let response = client
        .post(&url)
        .header("content-type", "application/json")
        .body(blocked)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 422);
    assert!(captured.lock().unwrap().is_empty());
    let overlap = raw.replace(PROJECT_TERM, "SynthAlphaBetaGammaSynth");
    let response = client
        .post(&url)
        .header("content-type", "application/json")
        .body(overlap)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 503);
    assert!(captured.lock().unwrap().is_empty());

    // Technical field context may disambiguate a Stage 1 checksum or IP.
    // An independent project dictionary must still see the entire scalar.
    for (field, value) in [
        ("timestamp", serde_json::json!(1767657600)),
        ("size", serde_json::json!(1073741824)),
        ("assemblyVersion", serde_json::json!("4.2.3.0")),
    ] {
        let body = serde_json::json!({
            "messages":[{"role":"assistant","content":[
                {"type":"tool_use","id":"tool_synth","name":"lookup","input":{(field):value}}
            ]}]
        })
        .to_string();
        let response = client
            .post(&url)
            .header("content-type", "application/json")
            .body(body.clone())
            .send()
            .await
            .unwrap();
        if value.is_string() {
            assert_eq!(response.status(), 200);
            let sent = captured.lock().unwrap().pop().unwrap();
            assert_eq!(sent, body.replace("4.2.3.0", "<KUNDE_3>").as_bytes());
        } else {
            assert_eq!(response.status(), 422);
        }
        assert!(captured.lock().unwrap().is_empty());
    }
    let on_disk = fs::read_to_string(&audit).unwrap();
    let protected = [
        GLOBAL_TERM,
        PROJECT_TERM,
        secret,
        "1767657600",
        "1073741824",
        "4.2.3.0",
    ];
    for value in protected {
        assert!(!on_disk.contains(value));
    }
    assert!(localshield_audit::verify_file(&audit).is_ok());
    let records = localshield_audit::read_records(&audit).unwrap();
    for gate in Gate::ALL {
        assert!(records.iter().any(|record| {
            record.event.gate == gate
                && record
                    .event
                    .findings
                    .iter()
                    .any(|finding| finding.detector_stage == DetectorStage::Dictionary)
        }));
    }
    drop(proxy);
    let logs = fs::read_to_string(fixture.0.join("proxy.stderr")).unwrap();
    for value in protected {
        assert!(!logs.contains(value));
    }
    server.abort();
}

async fn spawn_proxy(fixture: &Fixture, args: &[&str], audit: &Path) -> (RunningProxy, SocketAddr) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let stderr = fs::File::create(fixture.0.join("proxy.stderr")).unwrap();
    let mut proxy = RunningProxy(
        fixture
            .command()
            .args(args)
            .args(["--port", &addr.port().to_string(), "--audit-log"])
            .arg(audit)
            .stdout(Stdio::null())
            .stderr(stderr)
            .spawn()
            .unwrap(),
    );
    for _ in 0..200 {
        assert!(proxy.0.try_wait().unwrap().is_none());
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            return (proxy, addr);
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("proxy did not start");
}

#[tokio::test]
async fn mcp_http_uses_same_policy_for_tool_arguments_and_results() {
    let fixture = Fixture::new("mcp");
    fs::write(fixture.global(), format!("dictionary = ['{GLOBAL_TERM}']")).unwrap();
    fs::write(
        fixture.project().join(".localshield.toml"),
        format!("dictionary = ['{PROJECT_TERM}']"),
    )
    .unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let capture = Arc::clone(&captured);
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}/mcp", upstream.local_addr().unwrap());
    let app = Router::new().route("/mcp", post(move |body: Bytes| {
        let capture = Arc::clone(&capture);
        async move {
            capture.lock().unwrap().push(body.to_vec());
            ([("content-type", "application/json")], serde_json::json!({"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":GLOBAL_TERM}]}}).to_string())
        }
    }));
    let server = tokio::spawn(async move { axum::serve(upstream, app).await.unwrap() });
    let audit = fixture.0.join("audit.jsonl");
    let (proxy, addr) = spawn_proxy(&fixture, &["mcp-proxy", "--upstream", &origin], &audit).await;
    let request = serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup","arguments":{"customer":PROJECT_TERM}}}).to_string();
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let response = client
        .post(format!("http://{addr}/mcp"))
        .header("content-type", "application/json")
        .body(request.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let body: serde_json::Value = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
    assert_eq!(body["result"]["content"][0]["text"], "<KUNDE_2>");
    let sent = captured.lock().unwrap().pop().unwrap();
    assert_eq!(
        std::str::from_utf8(&sent).unwrap(),
        request.replace(PROJECT_TERM, "<KUNDE_1>")
    );
    let on_disk = fs::read_to_string(&audit).unwrap();
    assert!(!on_disk.contains(GLOBAL_TERM));
    assert!(!on_disk.contains(PROJECT_TERM));
    assert!(localshield_audit::verify_file(&audit).is_ok());
    drop(proxy);
    server.abort();
}

#[path = "project_policy/team.rs"]
mod team;
