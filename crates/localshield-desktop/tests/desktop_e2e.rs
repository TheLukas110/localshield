//! Offline CPU-only end-to-end and security-invariant tests for `localshield-desktop` (P3.1a).
//!
//! All test data is 100% synthetic (no real secrets or PII, no live API calls).

use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::IntoResponse;
use axum::{Router, routing::post};
use localshield_cli::config::NerCliOverrides;
use localshield_core::{Action, EntityType};
use localshield_desktop::{
    AuditExportRequest, ClientKind, DesktopConfig, DesktopController, DesktopResponse, PolicyDraft,
    PolicyScope, ShellKind, TrayStatus, dispatch_json,
};
use localshield_vault::PolicyPreset;
use reqwest::Client;
use tokio::net::TcpListener;

const SYNTH_IBAN: &str = "DE89 3704 0044 0532 0130 00";
const SYNTH_API_KEY: &str = "sk-ant-api03-SYNTHETICTESTKEY000000000000000000000000000000000000000000000000000000000000000000000000000000000AA";
const SYNTH_TENANT: &str = "SynthMandant Alpha GmbH";

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "localshield-desktop-test-{label}-{}-{seq}",
        std::process::id()
    ));
    assert!(
        fs::create_dir_all(&dir).is_ok(),
        "failed to create temp test dir"
    );
    dir
}

struct MockUpstream {
    origin: String,
    received_bodies: Arc<Mutex<Vec<String>>>,
    _handle: tokio::task::JoinHandle<()>,
}

async fn start_mock_upstream() -> MockUpstream {
    let received: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let state = Arc::clone(&received);

    let app = Router::new()
        .route(
            "/v1/messages",
            post(
                |State(log): State<Arc<Mutex<Vec<String>>>>, body: Bytes| async move {
                    let body_str = String::from_utf8_lossy(&body).into_owned();
                    if let Ok(mut guard) = log.lock() {
                        guard.push(body_str.clone());
                    }
                    // Echo back whatever placeholders arrived so the proxy can rehydrate them.
                    let reply = serde_json::json!({
                        "id": "msg_synth_01",
                        "type": "message",
                        "role": "assistant",
                        "model": "claude-synth-test",
                        "content": [{
                            "type": "text",
                            "text": format!("Echoed placeholder payload: {body_str}")
                        }],
                        "stop_reason": "end_turn"
                    });
                    (
                        StatusCode::OK,
                        [(
                            header::CONTENT_TYPE,
                            HeaderValue::from_static("application/json"),
                        )],
                        reply.to_string(),
                    )
                        .into_response()
                },
            ),
        )
        .with_state(state);

    let listener = match TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await {
        Ok(l) => l,
        Err(err) => panic!("failed to bind mock upstream: {err}"),
    };
    let addr = match listener.local_addr() {
        Ok(a) => a,
        Err(err) => panic!("failed to read mock upstream addr: {err}"),
    };
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    MockUpstream {
        origin: format!("http://{addr}"),
        received_bodies: received,
        _handle: handle,
    }
}

fn test_config(dir: &Path, upstream_origin: &str) -> DesktopConfig {
    DesktopConfig {
        bind: "127.0.0.1".to_owned(),
        port: 0,
        anthropic_upstream: upstream_origin.to_owned(),
        openai_upstream: upstream_origin.to_owned(),
        session_id: "desktop-test".to_owned(),
        project_dir: dir.to_path_buf(),
        global_policy_path: Some(dir.join("global-policy.toml")),
        audit_log: dir.join("audit.jsonl"),
        preset_override: None,
        ner_overrides: NerCliOverrides {
            enabled: Some(false),
            ..NerCliOverrides::default()
        },
        feed_capacity: 64,
    }
}

#[tokio::test]
async fn loopback_only_rejects_wildcard_and_external_binds() {
    let dir = temp_dir("loopback");
    for bad_bind in ["0.0.0.0", "192.168.1.5", "::"] {
        let mut cfg = test_config(&dir, "http://127.0.0.1:9");
        cfg.bind = bad_bind.to_owned();
        let ctrl = DesktopController::new(cfg);

        let err = ctrl.start().await.expect_err("non-loopback bind must fail");
        assert!(
            err.contains("127.0.0.1"),
            "unexpected error for {bad_bind}: {err}"
        );
        let snap = ctrl.snapshot();
        assert_eq!(snap.status, TrayStatus::Error);
        assert!(snap.bind_addr.is_none());
        assert!(snap.last_error.is_some());
    }
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn lifecycle_active_blocked_acknowledge_and_fail_closed_pause() {
    let dir = temp_dir("lifecycle");
    let mock = start_mock_upstream().await;
    let ctrl = DesktopController::new(test_config(&dir, &mock.origin));

    // Initial state is Paused (fail-closed: no listener bound).
    assert_eq!(ctrl.snapshot().status, TrayStatus::Paused);
    assert!(ctrl.snapshot().bind_addr.is_none());

    let mut rx = ctrl.subscribe_events();
    let started = ctrl.start().await.expect("desktop proxy should start");
    assert_eq!(started.status, TrayStatus::Active);
    let proxy_url = started.bind_addr.clone().expect("bound addr");
    assert!(proxy_url.starts_with("http://127.0.0.1:"));

    let client = Client::builder().no_proxy().build().unwrap();

    // 1. Send PII IBAN exclusively inside Gate 2 (`system` prompt) -> must redact & rehydrate.
    let pii_req = serde_json::json!({
        "model": "claude-synth-test",
        "max_tokens": 64,
        "system": format!("Kundenkonto {SYNTH_IBAN} im Systemkontext."),
        "messages": [{"role": "user", "content": "Bitte bestaetigen."}]
    });
    let resp = client
        .post(format!("{proxy_url}/v1/messages"))
        .header("content-type", "application/json")
        .body(pii_req.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let reply_text = resp.text().await.unwrap();
    assert!(
        reply_text.contains(SYNTH_IBAN),
        "client response should be rehydrated"
    );

    // Upstream must NEVER see plaintext IBAN.
    {
        let bodies = mock.received_bodies.lock().unwrap();
        assert_eq!(bodies.len(), 1);
        assert!(!bodies[0].contains(SYNTH_IBAN));
        assert!(bodies[0].contains("<IBAN_1>"));
    }

    // Live broadcast and ring buffer must carry zero plaintext.
    let first_ev = rx.recv().await.expect("live feed event");
    let first_json = serde_json::to_string(&first_ev).unwrap();
    assert!(!first_json.contains(SYNTH_IBAN));
    let recent_json = serde_json::to_string(&ctrl.recent_events(20)).unwrap();
    assert!(!recent_json.contains(SYNTH_IBAN));
    assert!(recent_json.contains("<IBAN_1>"));

    // 2. Send synthetic API key -> must fail closed (HTTP 422), 0 upstream calls, TrayStatus::Blocked.
    let secret_req = serde_json::json!({
        "model": "claude-synth-test",
        "max_tokens": 64,
        "messages": [{"role": "user", "content": format!("API key: {SYNTH_API_KEY}")}]
    });
    let blocked_resp = client
        .post(format!("{proxy_url}/v1/messages"))
        .header("content-type", "application/json")
        .body(secret_req.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(blocked_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // Upstream request count MUST remain 1 (0 bytes forwarded for blocked request).
    assert_eq!(mock.received_bodies.lock().unwrap().len(), 1);

    let blocked_snap = ctrl.snapshot();
    assert_eq!(blocked_snap.status, TrayStatus::Blocked);
    assert_eq!(blocked_snap.unacknowledged_blocks, 1);
    assert!(blocked_snap.counters.blocked >= 1);
    let snap_json = serde_json::to_string(&blocked_snap).unwrap();
    assert!(!snap_json.contains(SYNTH_API_KEY));
    assert!(!snap_json.contains(SYNTH_IBAN));

    let feed_after_block = serde_json::to_string(&ctrl.recent_events(50)).unwrap();
    assert!(!feed_after_block.contains(SYNTH_API_KEY));
    assert!(!feed_after_block.contains(SYNTH_IBAN));

    // 3. Acknowledge block alert -> returns to Active while still running.
    let ack_snap = ctrl.acknowledge_blocks();
    assert_eq!(ack_snap.status, TrayStatus::Active);
    assert_eq!(ack_snap.unacknowledged_blocks, 0);

    // 4. Pause -> cleanly unbinds loopback listener (fail-closed: zero uninspected passthrough!).
    let paused = ctrl.pause().await;
    assert_eq!(paused.status, TrayStatus::Paused);
    assert!(paused.bind_addr.is_none());

    let connect_after_pause = client
        .post(format!("{proxy_url}/v1/messages"))
        .header("content-type", "application/json")
        .body(r#"{"model":"x","max_tokens":1,"messages":[{"role":"user","content":"hi"}]}"#)
        .send()
        .await;
    assert!(
        connect_after_pause.is_err(),
        "paused proxy must not accept or forward requests"
    );
    assert_eq!(mock.received_bodies.lock().unwrap().len(), 1);

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn policy_editor_validation_0600_save_zero_plaintext_debug_and_hot_reload() {
    let dir = temp_dir("policy-editor");
    let mock = start_mock_upstream().await;
    let ctrl = DesktopController::new(test_config(&dir, &mock.origin));

    let started = ctrl.start().await.unwrap();
    assert_eq!(started.preset, Some(PolicyPreset::DevStrict));

    // Load default project draft.
    let mut draft = ctrl.load_policy_draft(PolicyScope::Project).unwrap();
    draft.preset = PolicyPreset::DachKmuDsgvo;
    draft.dictionary = vec![SYNTH_TENANT.to_owned(), SYNTH_TENANT.to_owned()];

    // Custom Debug must NEVER leak dictionary terms (Invariant 4).
    let debug_text = format!("{draft:?}");
    assert!(
        !debug_text.contains(SYNTH_TENANT),
        "PolicyDraft Debug leaked dictionary term: {debug_text}"
    );

    // Reject invalid drafts fail-closed without writing any file.
    let mut bad_dict = draft.clone();
    bad_dict.dictionary.push("   ".to_owned());
    assert!(ctrl.validate_policy_draft(&bad_dict).is_err());
    assert!(
        ctrl.save_policy_draft(PolicyScope::Project, &bad_dict, true)
            .await
            .is_err()
    );
    assert!(!dir.join(".localshield.toml").exists());

    let mut bad_secret_allow = draft.clone();
    bad_secret_allow
        .allowlist_values
        .entry(EntityType::ApiKey)
        .or_default()
        .insert("fake".to_owned());
    bad_secret_allow.allow_secret_allowlisting = false;
    assert!(ctrl.validate_policy_draft(&bad_secret_allow).is_err());

    let mut bad_seq = draft.clone();
    bad_seq.ner.max_seq_len = 4;
    assert!(ctrl.validate_policy_draft(&bad_seq).is_err());

    // Save valid draft & hot-reload active proxy.
    let saved = ctrl
        .save_policy_draft(PolicyScope::Project, &draft, true)
        .await
        .expect("valid policy draft should save and reload");
    assert_eq!(saved.saved_scope, PolicyScope::Project);
    assert_eq!(saved.dictionary_count, 1); // deduplicated
    assert!(saved.reloaded);
    assert_eq!(saved.snapshot.status, TrayStatus::Active);
    assert_eq!(saved.snapshot.preset, Some(PolicyPreset::DachKmuDsgvo));

    let project_policy_path = dir.join(".localshield.toml");
    assert!(project_policy_path.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&project_policy_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "policy file must have 0600 permissions");
    }

    // Verify reloaded proxy enforces the newly saved tenant dictionary entry as <KUNDE_1>.
    let proxy_url = saved.snapshot.bind_addr.expect("reloaded bind addr");
    let client = Client::builder().no_proxy().build().unwrap();
    let req = serde_json::json!({
        "model": "claude-synth-test",
        "max_tokens": 64,
        "messages": [{"role": "user", "content": format!("Mandant: {SYNTH_TENANT}")}]
    });
    let resp = client
        .post(format!("{proxy_url}/v1/messages"))
        .header("content-type", "application/json")
        .body(req.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let reply = resp.text().await.unwrap();
    assert!(reply.contains(SYNTH_TENANT));

    {
        let bodies = mock.received_bodies.lock().unwrap();
        assert_eq!(bodies.len(), 1);
        assert!(!bodies[0].contains(SYNTH_TENANT));
        assert!(bodies[0].contains("<KUNDE_1>"));
    }

    // Reload draft back from disk and verify round-trip fidelity.
    let reloaded_draft = ctrl.load_policy_draft(PolicyScope::Project).unwrap();
    assert_eq!(reloaded_draft.preset, PolicyPreset::DachKmuDsgvo);
    assert_eq!(reloaded_draft.dictionary, vec![SYNTH_TENANT.to_owned()]);

    let _ = ctrl.pause().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn integration_assistant_enforces_loopback_and_writes_0600_scripts() {
    let dir = temp_dir("setup");
    let ctrl = DesktopController::new(test_config(&dir, "http://127.0.0.1:9"));

    let report = ctrl.integration_report();
    assert_eq!(report.clients.len(), 3);
    assert_eq!(report.clients[0].client, ClientKind::ClaudeCode);
    assert_eq!(report.clients[1].client, ClientKind::OpenAiCodex);
    assert_eq!(report.clients[2].client, ClientKind::Cursor);
    for card in &report.clients {
        assert!(card.expected_url.starts_with("http://127.0.0.1:"));
        assert!(!card.expected_url.contains("0.0.0.0"));
        assert!(card.posix_snippet.contains("NO_PROXY"));
        assert!(card.powershell_snippet.contains("NO_PROXY"));
    }

    let sh_path = dir.join("env.sh");
    ctrl.write_env_script(&sh_path, ShellKind::PosixSh).unwrap();
    let sh_body = fs::read_to_string(&sh_path).unwrap();
    assert!(sh_body.contains("export ANTHROPIC_BASE_URL=\"http://127.0.0.1:"));
    assert!(sh_body.contains("export OPENAI_BASE_URL=\"http://127.0.0.1:"));
    assert!(sh_body.contains("export NO_PROXY=\"127.0.0.1,localhost\""));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&sh_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let ps1_path = dir.join("env.ps1");
    ctrl.write_env_script(&ps1_path, ShellKind::PowerShell)
        .unwrap();
    let ps1_body = fs::read_to_string(&ps1_path).unwrap();
    assert!(ps1_body.contains("$env:ANTHROPIC_BASE_URL = \"http://127.0.0.1:"));

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn audit_verify_export_zero_plaintext_and_tamper_fail_closed() {
    let dir = temp_dir("audit");
    let mock = start_mock_upstream().await;
    let ctrl = DesktopController::new(test_config(&dir, &mock.origin));

    let started = ctrl.start().await.unwrap();
    let proxy_url = started.bind_addr.unwrap();
    let client = Client::builder().no_proxy().build().unwrap();

    // Trigger both PII redaction and Secret block.
    let _ = client
        .post(format!("{proxy_url}/v1/messages"))
        .header("content-type", "application/json")
        .body(
            serde_json::json!({
                "model": "claude-synth-test",
                "max_tokens": 64,
                "messages": [{"role": "user", "content": format!("IBAN {SYNTH_IBAN}")}]
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    let _ = client
        .post(format!("{proxy_url}/v1/messages"))
        .header("content-type", "application/json")
        .body(
            serde_json::json!({
                "model": "claude-synth-test",
                "max_tokens": 64,
                "messages": [{"role": "user", "content": format!("Secret {SYNTH_API_KEY}")}]
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();

    let verified = ctrl.verify_audit().expect("hash chain should verify");
    assert!(verified.ok);
    assert!(verified.record_count >= 2);
    assert_eq!(verified.head_hash.len(), 64);

    // Export in all 4 formats and verify zero plaintext + 0600 file permissions.
    for fmt in ["json", "csv", "markdown", "html"] {
        let mem = ctrl
            .export_audit(&AuditExportRequest {
                format: fmt.to_owned(),
                ..AuditExportRequest::default()
            })
            .unwrap();
        let body = mem.content.expect("in-memory export content");
        assert!(!body.contains(SYNTH_IBAN), "{fmt} leaked IBAN");
        assert!(!body.contains(SYNTH_API_KEY), "{fmt} leaked API key");

        let out_file = dir.join(format!("receipt.{fmt}"));
        let disk = ctrl
            .export_audit(&AuditExportRequest {
                format: fmt.to_owned(),
                output_path: Some(out_file.clone()),
                ..AuditExportRequest::default()
            })
            .unwrap();
        assert!(disk.written_to_file);
        assert!(disk.content.is_none());
        let file_body = fs::read_to_string(&out_file).unwrap();
        assert!(!file_body.contains(SYNTH_IBAN));
        assert!(!file_body.contains(SYNTH_API_KEY));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&out_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "exported {fmt} receipt must be 0600");
        }
    }

    let _ = ctrl.pause().await;

    // Tamper with the audit log -> verify, export, and restart MUST all fail closed.
    let audit_path = dir.join("audit.jsonl");
    let tampered = fs::read_to_string(&audit_path)
        .unwrap()
        .replace("\"blocked\"", "\"allowed\"");
    fs::write(&audit_path, tampered).unwrap();

    assert!(ctrl.verify_audit().is_err());
    let tampered_export_path = dir.join("must-not-exist.html");
    assert!(
        ctrl.export_audit(&AuditExportRequest {
            format: "html".to_owned(),
            output_path: Some(tampered_export_path.clone()),
            ..AuditExportRequest::default()
        })
        .is_err()
    );
    assert!(
        !tampered_export_path.exists(),
        "tampered audit log must not produce an export file"
    );
    assert!(
        ctrl.start().await.is_err(),
        "proxy must refuse to start on a tampered audit hash chain"
    );
    assert_eq!(ctrl.snapshot().status, TrayStatus::Error);

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn ipc_json_dispatch_covers_full_desktop_contract() {
    let dir = temp_dir("ipc");
    let mock = start_mock_upstream().await;
    let ctrl = DesktopController::new(test_config(&dir, &mock.origin));

    // Invalid JSON fails safely.
    let bad: DesktopResponse =
        serde_json::from_str(&dispatch_json(&ctrl, "{not-valid-json").await).unwrap();
    assert!(!bad.ok);
    assert!(bad.error.is_some());

    // Start via IPC.
    let started: DesktopResponse =
        serde_json::from_str(&dispatch_json(&ctrl, r#"{"cmd":"start_proxy"}"#).await).unwrap();
    assert!(started.ok);
    assert_eq!(started.data.as_ref().unwrap()["status"], "active");

    // Get integration report via IPC.
    let setup: DesktopResponse =
        serde_json::from_str(&dispatch_json(&ctrl, r#"{"cmd":"get_integration_report"}"#).await)
            .unwrap();
    assert!(setup.ok);
    assert_eq!(
        setup.data.as_ref().unwrap()["clients"]
            .as_array()
            .unwrap()
            .len(),
        3
    );

    // Validate & save policy draft via IPC.
    let mut draft = PolicyDraft::from_preset(PolicyPreset::Kanzlei203Stgb);
    draft.dictionary.push(SYNTH_TENANT.to_owned());
    draft
        .entity_actions
        .insert(EntityType::Email, Action::Block);
    let save_cmd = serde_json::json!({
        "cmd": "save_policy_draft",
        "scope": "project",
        "draft": draft,
        "reload_if_active": true
    })
    .to_string();
    let saved: DesktopResponse =
        serde_json::from_str(&dispatch_json(&ctrl, &save_cmd).await).unwrap();
    assert!(saved.ok);
    assert_eq!(saved.data.as_ref().unwrap()["reloaded"], true);
    assert_eq!(
        saved.data.as_ref().unwrap()["snapshot"]["preset"],
        "kanzlei-203-stgb"
    );

    // Get activity feed & pause via IPC.
    let feed: DesktopResponse = serde_json::from_str(
        &dispatch_json(&ctrl, r#"{"cmd":"get_activity_feed","limit":10}"#).await,
    )
    .unwrap();
    assert!(feed.ok);

    let paused: DesktopResponse =
        serde_json::from_str(&dispatch_json(&ctrl, r#"{"cmd":"pause_proxy"}"#).await).unwrap();
    assert!(paused.ok);
    assert_eq!(paused.data.as_ref().unwrap()["status"], "paused");

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn audit_log_label_masks_tenant_dictionary_terms() {
    let dir = temp_dir("mask-label");
    let tenant_dir = dir.join(SYNTH_TENANT);
    fs::create_dir_all(&tenant_dir).unwrap();
    let mut cfg = test_config(&dir, "http://127.0.0.1:9");
    cfg.audit_log = tenant_dir.join("audit.jsonl");

    let ctrl = DesktopController::new(cfg);

    // Before start (before policy load), full unmasked tenant directory path must NOT appear
    // in initial snapshot or integration report.
    assert!(!ctrl.snapshot().audit_log_label.contains(SYNTH_TENANT));
    let pre_report_json = serde_json::to_string(&ctrl.integration_report()).unwrap();
    assert!(!pre_report_json.contains(SYNTH_TENANT));

    let mut draft = PolicyDraft::default();
    draft.dictionary.push(SYNTH_TENANT.to_owned());
    ctrl.save_policy_draft(PolicyScope::Project, &draft, false)
        .await
        .unwrap();

    let snap = ctrl.start().await.unwrap();
    assert!(
        !snap.audit_log_label.contains(SYNTH_TENANT),
        "audit_log_label leaked tenant term: {}",
        snap.audit_log_label
    );
    assert!(snap.audit_log_label.contains("[redacted]"));
    let post_report_json = serde_json::to_string(&ctrl.integration_report()).unwrap();
    assert!(!post_report_json.contains(SYNTH_TENANT));

    let _ = ctrl.pause().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn policy_save_rolls_back_when_combined_validation_fails() {
    let dir = temp_dir("policy-rollback");
    let mock = start_mock_upstream().await;
    let mut cfg = test_config(&dir, &mock.origin);
    // Enable NER so a missing custom NER model path fails combined load_from_with_ner validation.
    cfg.ner_overrides.enabled = None;
    let ctrl = DesktopController::new(cfg);

    let mut initial = PolicyDraft::from_preset(PolicyPreset::DachKmuDsgvo);
    initial.ner.enabled = false;
    ctrl.save_policy_draft(PolicyScope::Project, &initial, false)
        .await
        .unwrap();
    let original_bytes = fs::read(dir.join(".localshield.toml")).unwrap();

    let mut broken = initial.clone();
    broken.ner.enabled = true;
    broken.ner.model_path = Some(dir.join("missing-model.onnx"));
    broken.ner.tokenizer_path = Some(dir.join("missing-tokenizer.json"));
    broken.ner.expected_sha256 = Some("0".repeat(64));

    let err = ctrl
        .save_policy_draft(PolicyScope::Project, &broken, true)
        .await
        .expect_err("missing custom NER model must fail combined validation");
    assert!(err.contains("reverted"), "expected rollback message: {err}");
    assert_eq!(
        fs::read(dir.join(".localshield.toml")).unwrap(),
        original_bytes,
        "policy file must be rolled back on failed combined validation"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn static_desktop_ui_enforces_csp_legal_notice_and_xss_safe_dom() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let ui_dir = manifest_dir.join("../../apps/desktop/ui");

    let html = fs::read_to_string(ui_dir.join("index.html")).unwrap();
    let css = fs::read_to_string(ui_dir.join("styles.css")).unwrap();
    let js = fs::read_to_string(ui_dir.join("app.js")).unwrap();

    // Strict offline CSP and zero external assets (Invariant 6: Zero Unsolicited Egress).
    assert!(html.contains("Content-Security-Policy"));
    assert!(html.contains("connect-src 'none'"));
    assert!(html.contains("default-src 'self'"));
    assert!(html.contains("object-src 'none'"));
    assert!(!html.contains("http://"));
    assert!(!html.contains("https://"));
    assert!(!css.contains("http://"));
    assert!(!css.contains("https://"));

    // Mandatory DSGVO Art. 25/32 legal realism notice (HANDOFF.md §1.3).
    assert!(html.contains("AVV"));
    assert!(html.contains("DSGVO"));

    // XSS-safe DOM updates: no innerHTML usage in app.js.
    assert!(!js.contains("innerHTML"));

    // Verify key IPC command payloads referenced by app.js deserialize cleanly.
    for cmd_json in [
        r#"{"cmd":"get_snapshot"}"#,
        r#"{"cmd":"start_proxy"}"#,
        r#"{"cmd":"pause_proxy"}"#,
        r#"{"cmd":"reload_proxy"}"#,
        r#"{"cmd":"acknowledge_blocks"}"#,
        r#"{"cmd":"get_activity_feed","limit":100}"#,
        r#"{"cmd":"get_integration_report"}"#,
        r#"{"cmd":"load_policy_draft","scope":"global"}"#,
        r#"{"cmd":"verify_audit"}"#,
        r#"{"cmd":"export_audit","request":{"format":"html","gate":null,"action":null}}"#,
    ] {
        let parsed: Result<localshield_desktop::DesktopCommand, _> = serde_json::from_str(cmd_json);
        assert!(parsed.is_ok(), "IPC payload failed to parse: {cmd_json}");
    }
}

#[tokio::test]
async fn pause_cancels_hanging_in_flight_request_and_notifies_status_stream() {
    let dir = temp_dir("pause-inflight");
    let (arrived_tx, arrived_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let arrived = Arc::new(Mutex::new(Some(arrived_tx)));
    let release = Arc::new(tokio::sync::Mutex::new(Some(release_rx)));

    let app = Router::new().route(
        "/v1/messages",
        post(move |body: Bytes| {
            let arrived = Arc::clone(&arrived);
            let release = Arc::clone(&release);
            async move {
                if let Ok(mut g) = arrived.lock() {
                    if let Some(tx) = g.take() {
                        let _ = tx.send(());
                    }
                }
                if let Some(rx) = release.lock().await.take() {
                    let _ = rx.await;
                }
                let body_str = String::from_utf8_lossy(&body).into_owned();
                let reply = serde_json::json!({
                    "id": "msg_late",
                    "type": "message",
                    "role": "assistant",
                    "model": "claude-synth-test",
                    "content": [{ "type": "text", "text": format!("Late reply: {body_str}") }],
                    "stop_reason": "end_turn"
                });
                (
                    StatusCode::OK,
                    [(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/json"),
                    )],
                    reply.to_string(),
                )
                    .into_response()
            }
        }),
    );

    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let upstream_addr = listener.local_addr().unwrap();
    let _upstream_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let ctrl = DesktopController::new(test_config(&dir, &format!("http://{upstream_addr}")));
    let mut status_rx = ctrl.subscribe_status();
    let started = ctrl.start().await.unwrap();
    let proxy_url = started.bind_addr.clone().unwrap();
    let first_status = status_rx.recv().await.unwrap();
    assert_eq!(first_status.status, TrayStatus::Active);

    // Issue a request that blocks at the upstream mock.
    let client = Client::builder().no_proxy().build().unwrap();
    let req_task = tokio::spawn(async move {
        client
            .post(format!("{proxy_url}/v1/messages"))
            .header("content-type", "application/json")
            .body(
                serde_json::json!({
                    "model": "claude-synth-test",
                    "max_tokens": 32,
                    "messages": [{"role": "user", "content": format!("Konto {SYNTH_IBAN}")}]
                })
                .to_string(),
            )
            .send()
            .await
    });

    // Wait until the request is definitely held in-flight at the upstream.
    arrived_rx.await.unwrap();

    // Pause the desktop proxy: after the 3s drain timeout it MUST hard-cancel the in-flight
    // request and zeroize the RAM vault.
    let paused = ctrl.pause().await;
    assert_eq!(paused.status, TrayStatus::Paused);
    assert!(paused.bind_addr.is_none());

    let paused_status = status_rx.recv().await.unwrap();
    assert_eq!(paused_status.status, TrayStatus::Paused);

    // Release the delayed upstream response AFTER `pause()` returned.
    let _ = release_tx.send(());

    // The client MUST NOT receive HTTP 200 or rehydrated plaintext.
    match req_task.await.unwrap() {
        Ok(resp) => {
            assert_eq!(
                resp.status(),
                StatusCode::SERVICE_UNAVAILABLE,
                "cancelled in-flight request must fail closed with 503, never 200"
            );
            let body = resp.text().await.unwrap();
            assert!(!body.contains(SYNTH_IBAN));
        }
        Err(_) => {
            // Transport drop on abort is also fail-closed.
        }
    }

    let _ = fs::remove_dir_all(&dir);
}
