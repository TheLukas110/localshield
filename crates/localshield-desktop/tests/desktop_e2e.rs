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
        project_dir: Some(dir.to_path_buf()),
        settings_path: None,
        startup_error: None,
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

#[tokio::test]
async fn sparse_project_policy_noop_save_preserves_global_settings() {
    use localshield_cli::config::load_from_with_ner;
    use localshield_core::{Detector, Gate, ScanInput};

    let dir = temp_dir("sparse-project-noop");
    let global_path = dir.join("global-policy.toml");
    let project_path = dir.join(".localshield.toml");

    fs::write(
        &global_path,
        "[ner]\nenabled = false\n\n[policy]\ndefault_pii_action = \"BLOCK\"\nallowlist_private_ips = false\n",
    )
    .unwrap();
    fs::write(&project_path, "dictionary = [\"SyntheticTenant\"]\n").unwrap();

    let mut cfg = test_config(&dir, "http://127.0.0.1:9");
    cfg.ner_overrides.enabled = None;
    let ctrl = DesktopController::new(cfg);

    let before = load_from_with_ner(Some(&global_path), &dir, None, &NerCliOverrides::default())
        .expect("effective policy before save");
    assert!(!before.ner_enabled());
    assert_eq!(before.policy.config().default_pii_action, Action::Block);
    assert!(!before.policy.config().allowlist_private_ips);
    assert!(
        !before
            .dictionary
            .detect(&ScanInput::new("Hello SyntheticTenant", Gate::UserPrompt))
            .unwrap()
            .is_empty()
    );

    // Load project policy and save without modifying anything.
    let draft = ctrl.load_policy_draft(PolicyScope::Project).unwrap();
    ctrl.save_policy_draft(PolicyScope::Project, &draft, false)
        .await
        .expect("no-op project policy save should succeed");

    let after = load_from_with_ner(Some(&global_path), &dir, None, &NerCliOverrides::default())
        .expect("effective policy after save");
    assert_eq!(after.ner_enabled(), before.ner_enabled());
    assert_eq!(
        after.policy.config().default_pii_action,
        before.policy.config().default_pii_action
    );
    assert_eq!(
        after.policy.config().allowlist_private_ips,
        before.policy.config().allowlist_private_ips
    );
    assert!(
        !after
            .dictionary
            .detect(&ScanInput::new("Hello SyntheticTenant", Gate::UserPrompt))
            .unwrap()
            .is_empty()
    );

    let saved_toml = fs::read_to_string(&project_path).unwrap();
    assert!(
        !saved_toml.contains("[ner]"),
        "sparse project policy must not materialize [ner]: {saved_toml}"
    );
    assert!(
        !saved_toml.contains("default_pii_action"),
        "sparse project policy must not materialize default_pii_action: {saved_toml}"
    );
    assert!(
        !saved_toml.contains("allowlist_private_ips"),
        "sparse project policy must not materialize allowlist_private_ips: {saved_toml}"
    );
    assert!(
        !saved_toml.contains("tech_terms"),
        "sparse project policy must not materialize tech_terms: {saved_toml}"
    );

    // Standalone load_draft + save_draft_to_path round-trip must also remain sparse.
    let standalone = localshield_desktop::policy_editor::load_draft(&project_path).unwrap();
    localshield_desktop::policy_editor::save_draft_to_path(&project_path, &standalone).unwrap();
    let after_standalone =
        load_from_with_ner(Some(&global_path), &dir, None, &NerCliOverrides::default()).unwrap();
    assert!(!after_standalone.ner_enabled());
    assert_eq!(
        after_standalone.policy.config().default_pii_action,
        Action::Block
    );
    assert!(!after_standalone.policy.config().allowlist_private_ips);

    // Adding a second dictionary term and explicitly enabling NER in project scope must
    // override only `ner.enabled`, while keeping global `default_pii_action` and
    // `allowlist_private_ips` inherited.
    let mut edited = ctrl.load_policy_draft(PolicyScope::Project).unwrap();
    assert!(
        !edited.ner.enabled,
        "project editor should display inherited global ner.enabled=false"
    );
    assert_eq!(edited.default_pii_action, Action::Block);
    assert!(!edited.allowlist_private_ips);
    edited.dictionary.push("SecondSyntheticTenant".to_owned());
    edited.ner.enabled = true;
    ctrl.save_policy_draft(PolicyScope::Project, &edited, false)
        .await
        .unwrap();

    let after_override =
        load_from_with_ner(Some(&global_path), &dir, None, &NerCliOverrides::default()).unwrap();
    assert!(after_override.ner_enabled());
    assert_eq!(
        after_override.policy.config().default_pii_action,
        Action::Block
    );
    assert!(!after_override.policy.config().allowlist_private_ips);
    assert!(
        !after_override
            .dictionary
            .detect(&ScanInput::new("SecondSyntheticTenant", Gate::UserPrompt))
            .unwrap()
            .is_empty()
    );

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn preset_switch_both_directions_updates_preset_defaults_and_preserves_custom_overrides() {
    use localshield_cli::config::load_from_with_ner;

    let dir = temp_dir("preset-switch");
    let global_path = dir.join("global-policy.toml");
    let mut cfg = test_config(&dir, "http://127.0.0.1:9");
    cfg.ner_overrides.enabled = None;
    let ctrl = DesktopController::new(cfg);

    // Start on dev-strict with a tenant dictionary entry and an explicit custom email override.
    let mut initial = PolicyDraft::from_preset(PolicyPreset::DevStrict);
    initial.dictionary.push(SYNTH_TENANT.to_owned());
    initial
        .entity_actions
        .insert(EntityType::Email, Action::Block);
    ctrl.save_policy_draft(PolicyScope::Global, &initial, false)
        .await
        .unwrap();

    // Direction 1: dev-strict -> kanzlei-203-stgb
    let mut loaded = ctrl.load_policy_draft(PolicyScope::Global).unwrap();
    assert_eq!(loaded.preset, PolicyPreset::DevStrict);
    assert!(!loaded.entity_actions.contains_key(&EntityType::CreditCard));
    loaded.preset = PolicyPreset::Kanzlei203Stgb;
    ctrl.save_policy_draft(PolicyScope::Global, &loaded, false)
        .await
        .unwrap();

    let reloaded_kanzlei = ctrl.load_policy_draft(PolicyScope::Global).unwrap();
    assert_eq!(reloaded_kanzlei.preset, PolicyPreset::Kanzlei203Stgb);
    assert_eq!(
        reloaded_kanzlei.entity_actions.get(&EntityType::CreditCard),
        Some(&Action::Block)
    );
    assert_eq!(
        reloaded_kanzlei.entity_actions.get(&EntityType::Email),
        Some(&Action::Block)
    );
    assert_eq!(reloaded_kanzlei.dictionary, vec![SYNTH_TENANT.to_owned()]);

    let eff_kanzlei =
        load_from_with_ner(Some(&global_path), &dir, None, &NerCliOverrides::default()).unwrap();
    assert_eq!(eff_kanzlei.preset, PolicyPreset::Kanzlei203Stgb);
    assert_eq!(
        eff_kanzlei
            .policy
            .config()
            .entity_actions
            .get(&EntityType::CreditCard),
        Some(&Action::Block)
    );

    // Direction 2: kanzlei-203-stgb -> dev-strict
    let mut downgraded = reloaded_kanzlei;
    downgraded.preset = PolicyPreset::DevStrict;
    ctrl.save_policy_draft(PolicyScope::Global, &downgraded, false)
        .await
        .unwrap();

    let reloaded_dev = ctrl.load_policy_draft(PolicyScope::Global).unwrap();
    assert_eq!(reloaded_dev.preset, PolicyPreset::DevStrict);
    assert!(
        !reloaded_dev
            .entity_actions
            .contains_key(&EntityType::CreditCard),
        "switching away from kanzlei-203-stgb must not leave credit_card=BLOCK active: {:?}",
        reloaded_dev.entity_actions
    );
    assert_eq!(
        reloaded_dev.entity_actions.get(&EntityType::Email),
        Some(&Action::Block),
        "independent custom entity override must be preserved across preset switches"
    );
    assert_eq!(reloaded_dev.dictionary, vec![SYNTH_TENANT.to_owned()]);

    let eff_dev =
        load_from_with_ner(Some(&global_path), &dir, None, &NerCliOverrides::default()).unwrap();
    assert_eq!(eff_dev.preset, PolicyPreset::DevStrict);
    assert!(
        !eff_dev
            .policy
            .config()
            .entity_actions
            .contains_key(&EntityType::CreditCard),
        "effective dev-strict policy must not retain credit_card=BLOCK"
    );
    assert_eq!(
        eff_dev
            .policy
            .config()
            .entity_actions
            .get(&EntityType::Email),
        Some(&Action::Block)
    );

    // Verify IPC `apply_policy_preset` in both directions AND genuine legacy materialized files
    // produced by the pre-sparse desktop editor (which always wrote `[ner]`, all 5 scalar
    // `[policy]` defaults, and `[policy.entity_actions] KREDITKARTE = "BLOCK"`).
    fs::write(
        &global_path,
        format!(
            concat!(
                "preset = \"kanzlei-203-stgb\"\n",
                "dictionary = [\"{tenant}\"]\n\n",
                "[ner]\n",
                "enabled = true\n",
                "code_awareness = true\n",
                "max_seq_len = 192\n\n",
                "[policy]\n",
                "default_secret_action = \"BLOCK\"\n",
                "default_pii_action = \"REDACT_REVERSIBLE\"\n",
                "allowlist_private_ips = true\n",
                "allowlist_tech_terms = true\n",
                "allow_secret_allowlisting = false\n\n",
                "[policy.entity_actions]\n",
                "KREDITKARTE = \"BLOCK\"\n",
                "EMAIL = \"BLOCK\"\n"
            ),
            tenant = SYNTH_TENANT
        ),
    )
    .unwrap();
    let legacy_loaded = ctrl.load_policy_draft(PolicyScope::Global).unwrap();
    let ipc_cmd = serde_json::json!({
        "cmd": "apply_policy_preset",
        "draft": legacy_loaded,
        "preset": "dev-strict"
    })
    .to_string();
    let ipc_resp: DesktopResponse =
        serde_json::from_str(&dispatch_json(&ctrl, &ipc_cmd).await).unwrap();
    assert!(ipc_resp.ok);
    let switched_draft: PolicyDraft = serde_json::from_value(ipc_resp.data.unwrap()).unwrap();
    assert_eq!(switched_draft.preset, PolicyPreset::DevStrict);
    assert!(
        !switched_draft
            .entity_actions
            .contains_key(&EntityType::CreditCard),
        "apply_policy_preset must clear preset-derived credit_card=BLOCK from legacy kanzlei file"
    );
    assert_eq!(
        switched_draft.entity_actions.get(&EntityType::Email),
        Some(&Action::Block)
    );
    assert_eq!(switched_draft.dictionary, vec![SYNTH_TENANT.to_owned()]);

    // Switch back dev-strict -> kanzlei-203-stgb via IPC.
    let ipc_up_cmd = serde_json::json!({
        "cmd": "apply_policy_preset",
        "draft": switched_draft,
        "preset": "kanzlei-203-stgb"
    })
    .to_string();
    let ipc_up_resp: DesktopResponse =
        serde_json::from_str(&dispatch_json(&ctrl, &ipc_up_cmd).await).unwrap();
    assert!(ipc_up_resp.ok);
    let up_draft: PolicyDraft = serde_json::from_value(ipc_up_resp.data.unwrap()).unwrap();
    assert_eq!(up_draft.preset, PolicyPreset::Kanzlei203Stgb);
    assert_eq!(
        up_draft.entity_actions.get(&EntityType::CreditCard),
        Some(&Action::Block)
    );
    assert_eq!(
        up_draft.entity_actions.get(&EntityType::Email),
        Some(&Action::Block)
    );
    assert_eq!(up_draft.dictionary, vec![SYNTH_TENANT.to_owned()]);

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn pause_cancels_slow_request_body_without_post_pause_redaction() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let dir = temp_dir("pause-slow-body");
    let mock = start_mock_upstream().await;
    let ctrl = DesktopController::new(test_config(&dir, &mock.origin));

    let started = ctrl.start().await.unwrap();
    let bind_addr = started.bind_addr.expect("bound addr");
    let host_port = bind_addr.trim_start_matches("http://");

    let full_body = serde_json::json!({
        "model": "claude-synth-test",
        "max_tokens": 32,
        "messages": [{"role": "user", "content": format!("Kundenkonto {SYNTH_IBAN}")}]
    })
    .to_string();
    let split_at = full_body.find("Kundenkonto").unwrap();
    let first_part = &full_body[..split_at];
    let second_part = &full_body[split_at..];

    let headers = format!(
        "POST /v1/messages HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        full_body.len()
    );

    let mut stream = TcpStream::connect(host_port).await.unwrap();
    stream.write_all(headers.as_bytes()).await.unwrap();
    stream.write_all(first_part.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    // Give the proxy time to enter `to_bytes` waiting for the remaining body.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let paused = ctrl.pause().await;
    assert_eq!(paused.status, TrayStatus::Paused);
    assert_eq!(paused.counters.redacted, 0);

    // Complete the body AFTER pause() has already returned.
    let _ = stream.write_all(second_part.as_bytes()).await;
    let _ = stream.flush().await;

    let mut response_buf = Vec::new();
    let _ = tokio::time::timeout(
        std::time::Duration::from_millis(500),
        stream.read_to_end(&mut response_buf),
    )
    .await;
    let response_str = String::from_utf8_lossy(&response_buf);
    assert!(
        response_str.is_empty() || response_str.starts_with("HTTP/1.1 503"),
        "expected closed connection or HTTP 503 after pause, got: {response_str}"
    );
    assert!(!response_str.contains(SYNTH_IBAN));

    // Allow any errant detached work a brief window so a regression would surface.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;

    let snap = ctrl.snapshot();
    assert_eq!(snap.status, TrayStatus::Paused);
    assert_eq!(
        snap.counters.redacted, 0,
        "no redaction may occur after pause()"
    );
    assert_eq!(
        snap.counters.allowed, 0,
        "no allow audit may occur after pause()"
    );
    assert_eq!(
        snap.counters.blocked, 0,
        "no block audit may occur after pause()"
    );
    assert!(
        mock.received_bodies.lock().unwrap().is_empty(),
        "upstream must receive zero requests"
    );

    let verified = ctrl.verify_audit().unwrap();
    assert_eq!(
        verified.record_count, 0,
        "audit log must record zero post-pause events"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn empty_allowlist_values_override_survives_project_noop_save() {
    use localshield_cli::config::load_from_with_ner;

    let dir = temp_dir("empty-allowlist-override");
    let global_path = dir.join("global-policy.toml");
    let project_path = dir.join(".localshield.toml");

    fs::write(
        &global_path,
        concat!(
            "[policy]\n",
            "allow_secret_allowlisting = true\n\n",
            "[policy.allowlist_values]\n",
            "EMAIL = [\"alice@example.test\"]\n",
            "API_KEY = [\"sk-proj-0000000000000000\"]\n",
        ),
    )
    .unwrap();
    fs::write(
        &project_path,
        "[policy.allowlist_values]\nEMAIL = []\nAPI_KEY = []\n",
    )
    .unwrap();

    let mut cfg = test_config(&dir, "http://127.0.0.1:9");
    cfg.ner_overrides.enabled = None;
    let ctrl = DesktopController::new(cfg);

    let before = load_from_with_ner(Some(&global_path), &dir, None, &NerCliOverrides::default())
        .expect("effective policy before save");
    assert!(
        before
            .policy
            .config()
            .allowlist_values
            .get(&EntityType::Email)
            .is_some_and(std::collections::BTreeSet::is_empty)
    );
    assert!(
        before
            .policy
            .config()
            .allowlist_values
            .get(&EntityType::ApiKey)
            .is_some_and(std::collections::BTreeSet::is_empty)
    );

    // No-op load + save must preserve explicit empty allowlist_values sets.
    let draft = ctrl.load_policy_draft(PolicyScope::Project).unwrap();
    ctrl.save_policy_draft(PolicyScope::Project, &draft, false)
        .await
        .expect("no-op save with empty allowlist overrides should succeed");

    let saved = fs::read_to_string(&project_path).unwrap();
    assert!(
        saved.contains("EMAIL = []"),
        "saved project policy dropped EMAIL = []: {saved}"
    );
    assert!(
        saved.contains("API_KEY = []"),
        "saved project policy dropped API_KEY = []: {saved}"
    );

    let after = load_from_with_ner(Some(&global_path), &dir, None, &NerCliOverrides::default())
        .expect("effective policy after save");
    assert!(
        after
            .policy
            .config()
            .allowlist_values
            .get(&EntityType::Email)
            .is_some_and(std::collections::BTreeSet::is_empty),
        "global EMAIL allowlist must remain cleared by project override"
    );
    assert!(
        after
            .policy
            .config()
            .allowlist_values
            .get(&EntityType::ApiKey)
            .is_some_and(std::collections::BTreeSet::is_empty),
        "global API_KEY allowlist must remain cleared by project override"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn project_policy_editor_discovers_ancestor_localshield_toml() {
    let dir = temp_dir("ancestor-project-policy");
    let ancestor_policy = dir.join(".localshield.toml");
    let nested_dir = dir.join("packages").join("subapp");
    fs::create_dir_all(&nested_dir).unwrap();
    fs::write(&ancestor_policy, "dictionary = [\"AncestorTenant\"]\n").unwrap();

    let mut cfg = test_config(&dir, "http://127.0.0.1:9");
    cfg.project_dir = Some(nested_dir.clone());
    let ctrl = DesktopController::new(cfg);

    let mut draft = ctrl
        .load_policy_draft(PolicyScope::Project)
        .expect("should discover ancestor .localshield.toml");
    assert_eq!(draft.dictionary, vec!["AncestorTenant".to_owned()]);

    draft.dictionary.push("ChildTenant".to_owned());
    ctrl.save_policy_draft(PolicyScope::Project, &draft, false)
        .await
        .expect("saving should update discovered ancestor file");

    assert!(
        !nested_dir.join(".localshield.toml").exists(),
        "editor must not create a shadowing child .localshield.toml"
    );
    let updated = fs::read_to_string(&ancestor_policy).unwrap();
    assert!(updated.contains("AncestorTenant"));
    assert!(updated.contains("ChildTenant"));

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn project_policy_validates_inherited_secret_allowlist_and_rejects_malformed_global() {
    let dir = temp_dir("inherited-validation");
    let global_path = dir.join("global-policy.toml");
    let project_path = dir.join(".localshield.toml");

    // Case A: Global enables allow_secret_allowlisting, project defines secret allowlist_values.
    fs::write(&global_path, "[policy]\nallow_secret_allowlisting = true\n").unwrap();
    fs::write(
        &project_path,
        "[policy.allowlist_values]\nAPI_KEY = [\"sk-proj-0000000000000000\"]\n",
    )
    .unwrap();

    let mut cfg = test_config(&dir, "http://127.0.0.1:9");
    cfg.ner_overrides.enabled = None;
    let ctrl = DesktopController::new(cfg);

    let draft = ctrl
        .load_policy_draft(PolicyScope::Project)
        .expect("valid inherited secret allowlist should load");
    assert!(draft.allow_secret_allowlisting);
    assert!(
        ctrl.validate_policy_draft(&draft).is_ok(),
        "valid inherited secret allowlist must validate"
    );
    ctrl.save_policy_draft(PolicyScope::Project, &draft, false)
        .await
        .expect("no-op save with inherited allow_secret_allowlisting should succeed");
    let saved = fs::read_to_string(&project_path).unwrap();
    assert!(
        !saved.contains("allow_secret_allowlisting"),
        "project layer must not materialize inherited allow_secret_allowlisting: {saved}"
    );

    // Case B: Global has secret allowlist_values + allow_secret_allowlisting = true;
    // project disabling allow_secret_allowlisting without clearing API_KEY must fail closed.
    fs::write(
        &global_path,
        "[policy]\nallow_secret_allowlisting = true\n\n[policy.allowlist_values]\nAPI_KEY = [\"sk-proj-0000000000000000\"]\n",
    )
    .unwrap();
    fs::write(&project_path, "dictionary = [\"SyntheticTenant\"]\n").unwrap();

    let mut disabling = ctrl
        .load_policy_draft(PolicyScope::Project)
        .expect("valid global secret allowlist + sparse project should load");
    disabling.allow_secret_allowlisting = false;
    assert!(
        ctrl.validate_policy_draft(&disabling).is_err(),
        "disabling allow_secret_allowlisting while global has secret allowlist_values must fail closed"
    );
    assert!(
        ctrl.save_policy_draft(PolicyScope::Project, &disabling, false)
            .await
            .is_err()
    );

    // Writing the invalid combination directly to disk must also fail closed on load.
    fs::write(
        &project_path,
        "[policy]\nallow_secret_allowlisting = false\n",
    )
    .unwrap();
    assert!(ctrl.load_policy_draft(PolicyScope::Project).is_err());

    // Case C: Malformed inherited global [ner] (incomplete custom model triple) must fail closed on load.
    fs::write(&project_path, "dictionary = [\"SyntheticTenant\"]\n").unwrap();
    fs::write(
        &global_path,
        "[ner]\nmodel_path = \"/tmp/incomplete.onnx\"\n",
    )
    .unwrap();
    assert!(
        ctrl.load_policy_draft(PolicyScope::Project).is_err(),
        "incomplete global [ner] model must fail closed when loading project draft"
    );

    // Case D: Blank dictionary entry in global policy must fail closed on load.
    fs::write(&global_path, "dictionary = [\"   \"]\n").unwrap();
    assert!(
        ctrl.load_policy_draft(PolicyScope::Project).is_err(),
        "blank global dictionary entry must fail closed when loading project draft"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn preset_switch_migration_matrix_preserves_deliberate_override_and_migrates_legacy() {
    use localshield_cli::config::load_from_with_ner;

    let dir = temp_dir("preset-migration-matrix");
    let global_path = dir.join("global-policy.toml");
    let project_path = dir.join(".localshield.toml");

    // Reproduction A: Global sets KREDITKARTE = ALLOW; legacy-materialized project file
    // has preset = kanzlei-203-stgb with materialized KREDITKARTE = BLOCK + custom EMAIL = BLOCK.
    fs::write(
        &global_path,
        "[policy.entity_actions]\nKREDITKARTE = \"ALLOW\"\n",
    )
    .unwrap();
    fs::write(
        &project_path,
        concat!(
            "preset = \"kanzlei-203-stgb\"\n",
            "dictionary = [\"SyntheticTenant\"]\n\n",
            "[ner]\n",
            "enabled = true\n",
            "code_awareness = true\n",
            "max_seq_len = 192\n\n",
            "[policy]\n",
            "default_secret_action = \"BLOCK\"\n",
            "default_pii_action = \"REDACT_REVERSIBLE\"\n",
            "allowlist_private_ips = true\n",
            "allowlist_tech_terms = true\n",
            "allow_secret_allowlisting = false\n\n",
            "[policy.entity_actions]\n",
            "KREDITKARTE = \"BLOCK\"\n",
            "EMAIL = \"BLOCK\"\n"
        ),
    )
    .unwrap();

    let mut cfg = test_config(&dir, "http://127.0.0.1:9");
    cfg.ner_overrides.enabled = None;
    let ctrl = DesktopController::new(cfg);

    // 1. No-op save of legacy-materialized project file must preserve effective KREDITKARTE = BLOCK.
    let noop_draft = ctrl.load_policy_draft(PolicyScope::Project).unwrap();
    ctrl.save_policy_draft(PolicyScope::Project, &noop_draft, false)
        .await
        .unwrap();
    let eff_noop =
        load_from_with_ner(Some(&global_path), &dir, None, &NerCliOverrides::default()).unwrap();
    assert_eq!(
        eff_noop
            .policy
            .config()
            .entity_actions
            .get(&EntityType::CreditCard),
        Some(&Action::Block)
    );

    // 2. Switching preset to dev-strict must strip legacy preset-derived KREDITKARTE = BLOCK
    //    and restore inherited global KREDITKARTE = ALLOW, while keeping custom EMAIL = BLOCK.
    let loaded = ctrl.load_policy_draft(PolicyScope::Project).unwrap();
    let switched = ctrl.apply_policy_preset(loaded, PolicyPreset::DevStrict);
    assert_eq!(
        switched.entity_actions.get(&EntityType::CreditCard),
        Some(&Action::Allow),
        "legacy kanzlei downgrade must restore inherited global KREDITKARTE=ALLOW"
    );
    assert_eq!(
        switched.entity_actions.get(&EntityType::Email),
        Some(&Action::Block),
        "custom EMAIL=BLOCK must survive preset switch"
    );
    ctrl.save_policy_draft(PolicyScope::Project, &switched, false)
        .await
        .unwrap();
    let eff_after_downgrade =
        load_from_with_ner(Some(&global_path), &dir, None, &NerCliOverrides::default()).unwrap();
    assert_eq!(eff_after_downgrade.preset, PolicyPreset::DevStrict);
    assert_eq!(
        eff_after_downgrade
            .policy
            .config()
            .entity_actions
            .get(&EntityType::CreditCard),
        Some(&Action::Allow)
    );
    assert_eq!(
        eff_after_downgrade
            .policy
            .config()
            .entity_actions
            .get(&EntityType::Email),
        Some(&Action::Block)
    );

    // Reproduction B: Hand-authored sparse file with deliberate KREDITKARTE = BLOCK alongside
    // preset = kanzlei-203-stgb must NOT silently drop KREDITKARTE = BLOCK when switching to dev-strict.
    fs::write(&global_path, "").unwrap();
    fs::write(
        &project_path,
        "preset = \"kanzlei-203-stgb\"\n\n[policy.entity_actions]\nKREDITKARTE = \"BLOCK\"\n",
    )
    .unwrap();
    let deliberate = ctrl.load_policy_draft(PolicyScope::Project).unwrap();
    let after_switch = ctrl.apply_policy_preset(deliberate, PolicyPreset::DevStrict);
    assert_eq!(
        after_switch.entity_actions.get(&EntityType::CreditCard),
        Some(&Action::Block),
        "deliberate sparse KREDITKARTE=BLOCK override must never be silently weakened"
    );
    ctrl.save_policy_draft(PolicyScope::Project, &after_switch, false)
        .await
        .unwrap();
    let eff_deliberate =
        load_from_with_ner(Some(&global_path), &dir, None, &NerCliOverrides::default()).unwrap();
    assert_eq!(eff_deliberate.preset, PolicyPreset::DevStrict);
    assert_eq!(
        eff_deliberate
            .policy
            .config()
            .entity_actions
            .get(&EntityType::CreditCard),
        Some(&Action::Block)
    );

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn dictionary_validation_matches_runtime_raw_and_aggregate_limits_pre_write() {
    let dir = temp_dir("dict-raw-aggregate");
    let global_path = dir.join("global-policy.toml");
    let project_path = dir.join(".localshield.toml");

    // Reproduction A: 10,001 duplicate entries in global policy must fail closed on load
    // (matching runtime DictionaryDetector::new which checks MAX_ENTRIES before dedup).
    let mut dup_global = String::from("dictionary = [\n");
    for _ in 0..10_001 {
        dup_global.push_str("  \"Dup\",\n");
    }
    dup_global.push_str("]\n");
    fs::write(&global_path, &dup_global).unwrap();
    fs::write(&project_path, "dictionary = [\"SafeProject\"]\n").unwrap();

    let ctrl = DesktopController::new(test_config(&dir, "http://127.0.0.1:9"));
    assert!(
        ctrl.load_policy_draft(PolicyScope::Global).is_err(),
        "10,001 raw duplicate entries in global policy must fail closed on load"
    );
    assert!(
        ctrl.load_policy_draft(PolicyScope::Project).is_err(),
        "project load must fail closed when global dictionary exceeds raw MAX_ENTRIES"
    );

    // A draft with 10,001 duplicate entries must also fail validate_policy_draft.
    let mut dup_draft = PolicyDraft::default();
    dup_draft.dictionary = vec!["Dup".to_owned(); 10_001];
    assert!(ctrl.validate_policy_draft(&dup_draft).is_err());

    // Reproduction B: Global has 6,000 entries and project tries to save 5,000 entries
    // (11,000 combined > 10,000 runtime limit). Must fail BEFORE touching `.localshield.toml`.
    let mut big_global = String::from("dictionary = [\n");
    for i in 0..6_000 {
        big_global.push_str(&format!("  \"g{i}\",\n"));
    }
    big_global.push_str("]\n");
    fs::write(&global_path, &big_global).unwrap();
    let initial_project = "dictionary = [\"InitialSafe\"]\n";
    fs::write(&project_path, initial_project).unwrap();

    let mut project_draft = ctrl
        .load_policy_draft(PolicyScope::Project)
        .expect("6,000 global + 1 project entry should load");
    project_draft.dictionary = (0..5_000).map(|i| format!("p{i}")).collect();

    assert!(
        ctrl.validate_policy_draft(&project_draft).is_err(),
        "validate_policy_draft must reject combined 11,000 dictionary entries"
    );
    let err = ctrl
        .save_policy_draft(PolicyScope::Project, &project_draft, false)
        .await
        .expect_err(
            "save_policy_draft must fail closed before writing invalid aggregate dictionary",
        );
    assert!(
        !err.contains("reverted"),
        "pre-write aggregate validation should reject before touching disk: {err}"
    );
    assert_eq!(
        fs::read_to_string(&project_path).unwrap(),
        initial_project,
        "target file must remain untouched"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn large_nonstreaming_json_slow_reader_cancels_on_pause_without_post_pause_plaintext() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let dir = temp_dir("pause-slow-reader-json");
    let (served_tx, served_rx) = tokio::sync::oneshot::channel::<()>();
    let served = Arc::new(Mutex::new(Some(served_tx)));

    // Upstream returns a ~4 MiB non-streaming JSON body where `<IBAN_1>` sits at the very end
    // after 4 MiB of benign padding so a stalled client leaves rehydrated plaintext unsent.
    let app = Router::new().route(
        "/v1/messages",
        post(move |body: Bytes| {
            let served = Arc::clone(&served);
            async move {
                let body_str = String::from_utf8_lossy(&body);
                assert!(
                    body_str.contains("<IBAN_1>"),
                    "expected redacted <IBAN_1> upstream"
                );
                let padding = "A".repeat(4 * 1024 * 1024);
                let reply = serde_json::json!({
                    "id": "msg_large",
                    "type": "message",
                    "role": "assistant",
                    "model": "claude-synth-test",
                    "content": [{ "type": "text", "text": format!("{padding} TAIL=<IBAN_1>") }],
                    "stop_reason": "end_turn"
                })
                .to_string();
                if let Ok(mut g) = served.lock() {
                    if let Some(tx) = g.take() {
                        let _ = tx.send(());
                    }
                }
                (
                    StatusCode::OK,
                    [(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/json"),
                    )],
                    reply,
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
    let started = ctrl.start().await.unwrap();
    let bind_addr = started.bind_addr.expect("bound addr");
    let host_port = bind_addr.trim_start_matches("http://");

    let req_body = serde_json::json!({
        "model": "claude-synth-test",
        "max_tokens": 32,
        "messages": [{"role": "user", "content": format!("Konto {SYNTH_IBAN}")}]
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

    // Wait until upstream served the 4 MiB response, then read only the initial 512 bytes
    // and stop reading so the kernel socket buffer fills while `json_body` still owns the tail.
    served_rx.await.unwrap();
    let mut head = [0u8; 512];
    let n = tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut head))
        .await
        .expect("initial HTTP headers/prefix should arrive")
        .unwrap();
    assert!(n > 0);
    let head_str = String::from_utf8_lossy(&head[..n]);
    assert!(head_str.starts_with("HTTP/1.1 200"));
    assert!(!head_str.contains(SYNTH_IBAN));

    // Pause while the slow reader is stalled mid-body: must abort the connection cleanly
    // and transition to `Paused` without delivering the unsent rehydrated tail.
    let paused = ctrl.pause().await;
    assert_eq!(paused.status, TrayStatus::Paused);
    assert!(paused.bind_addr.is_none());

    // Resume reading after Pause returns: connection must be truncated/closed before TAIL=<IBAN>.
    let mut tail = Vec::new();
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        stream.read_to_end(&mut tail),
    )
    .await;
    let tail_str = String::from_utf8_lossy(&tail);
    assert!(
        !tail_str.contains(SYNTH_IBAN),
        "rehydrated plaintext IBAN must NOT be delivered after Pause"
    );
    assert!(
        n + tail.len() < 4 * 1024 * 1024,
        "non-streaming body must be aborted before full 4 MiB transmission completes (got {} bytes)",
        n + tail.len()
    );

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn pause_aborts_slow_loris_partial_headers_connection_cleanly() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let dir = temp_dir("pause-slow-loris-headers");
    let mock = start_mock_upstream().await;
    let ctrl = DesktopController::new(test_config(&dir, &mock.origin));

    let started = ctrl.start().await.unwrap();
    let bind_addr = started.bind_addr.expect("bound addr");
    let host_port = bind_addr.trim_start_matches("http://");

    // Send ONLY partial HTTP headers (no `\r\n\r\n`) so `forward()` has not entered yet
    // (`tracker.active_count() == 0`), while hyper's connection task is parked on `poll_read`.
    let mut stream = TcpStream::connect(host_port).await.unwrap();
    stream
        .write_all(format!("POST /v1/messages HTTP/1.1\r\nHost: {host_port}\r\n").as_bytes())
        .await
        .unwrap();
    stream.flush().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let paused = ctrl.pause().await;
    assert_eq!(paused.status, TrayStatus::Paused);
    assert!(paused.bind_addr.is_none());

    // Completing the request after Pause must fail / close without hitting upstream or audit.
    let body = serde_json::json!({
        "model": "claude-synth-test",
        "max_tokens": 16,
        "messages": [{"role": "user", "content": format!("Konto {SYNTH_IBAN}")}]
    })
    .to_string();
    let rest = format!(
        "Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(rest.as_bytes()).await;
    let _ = stream.flush().await;

    let mut resp = Vec::new();
    let _ = tokio::time::timeout(
        std::time::Duration::from_millis(500),
        stream.read_to_end(&mut resp),
    )
    .await;
    let resp_str = String::from_utf8_lossy(&resp);
    assert!(
        !resp_str.starts_with("HTTP/1.1 200"),
        "slow-loris connection must be aborted on Pause, got: {resp_str}"
    );
    assert!(mock.received_bodies.lock().unwrap().is_empty());
    assert_eq!(ctrl.verify_audit().unwrap().record_count, 0);

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn validate_policy_draft_handles_extreme_inherited_dictionary_counts_without_overflow() {
    let dir = temp_dir("dict-overflow-guard");
    let ctrl = DesktopController::new(test_config(&dir, "http://127.0.0.1:9"));

    let mut draft = ctrl.load_policy_draft(PolicyScope::Project).unwrap();
    draft.dictionary.push(SYNTH_TENANT.to_owned());
    let mut draft_val = serde_json::to_value(&draft).unwrap();
    draft_val["layer"]["inherited"]["dictionary_entry_count"] = serde_json::json!(usize::MAX);
    draft_val["layer"]["inherited"]["dictionary_total_bytes"] = serde_json::json!(usize::MAX);

    let cmd = serde_json::json!({
        "cmd": "validate_policy_draft",
        "draft": draft_val
    })
    .to_string();
    let resp: DesktopResponse = serde_json::from_str(&dispatch_json(&ctrl, &cmd).await).unwrap();
    assert!(
        !resp.ok,
        "extreme inherited dictionary counts must fail closed without overflow or wraparound"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn desktop_settings_project_dir_validation_port_conflict_recovery_and_persistence() {
    use localshield_desktop::{
        DesktopSettingsUpdateResult, load_desktop_settings, validate_project_dir,
    };

    // BS-15: DesktopConfig::default() must never inherit launcher CWD as project_dir.
    let default_cfg = DesktopConfig::default();
    assert!(default_cfg.project_dir.is_none());

    let dir = temp_dir("bs15-settings");
    let project_sub = dir.join("workspace-alpha");
    fs::create_dir_all(&project_sub).unwrap();
    let settings_path = dir.join("desktop.toml");

    // Occupy an ephemeral loopback port to simulate a port-8080 conflict on startup.
    let occupied = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let busy_port = occupied.local_addr().unwrap().port();

    // Pick a currently free port (drop listener immediately after finding one).
    let free_port = {
        let probe = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        probe.local_addr().unwrap().port()
    };

    let cfg = DesktopConfig {
        port: busy_port,
        project_dir: None,
        global_policy_path: Some(dir.join("global-policy.toml")),
        settings_path: Some(settings_path.clone()),
        audit_log: dir.join("audit.jsonl"),
        ..test_config(&dir, "http://127.0.0.1:9")
    };
    let ctrl = DesktopController::new(cfg);

    // Without an explicit project_dir, project scope editing must fail closed.
    assert!(!ctrl.snapshot().project_dir_configured);
    assert!(ctrl.load_policy_draft(PolicyScope::Project).is_err());

    // Starting on the occupied port transitions to TrayStatus::Error (fail-closed).
    assert!(ctrl.start().await.is_err());
    assert_eq!(ctrl.snapshot().status, TrayStatus::Error);

    // Unsafe project directories (filesystem root, $HOME, relative, missing) must be rejected.
    #[cfg(unix)]
    assert!(validate_project_dir(Path::new("/")).is_err());
    if let Some(home) = localshield_cli::config::user_home_dir() {
        assert!(validate_project_dir(&home).is_err());
    }
    assert!(validate_project_dir(Path::new("relative/dir")).is_err());
    assert!(validate_project_dir(&dir.join("does-not-exist")).is_err());

    // Port 0 via update_settings IPC must fail closed.
    let bad_port_resp: DesktopResponse = serde_json::from_str(
        &dispatch_json(
            &ctrl,
            &serde_json::json!({
                "cmd": "update_desktop_settings",
                "port": 0,
                "project_dir": project_sub
            })
            .to_string(),
        )
        .await,
    )
    .unwrap();
    assert!(!bad_port_resp.ok);

    // Recover from TrayStatus::Error via IPC update_desktop_settings with free_port + valid project_dir.
    let ok_resp: DesktopResponse = serde_json::from_str(
        &dispatch_json(
            &ctrl,
            &serde_json::json!({
                "cmd": "update_desktop_settings",
                "port": free_port,
                "project_dir": project_sub,
                "restart_if_active": true
            })
            .to_string(),
        )
        .await,
    )
    .unwrap();
    assert!(ok_resp.ok, "update_desktop_settings failed: {ok_resp:?}");
    let updated: DesktopSettingsUpdateResult =
        serde_json::from_value(ok_resp.data.unwrap()).unwrap();
    assert!(updated.restarted);
    assert_eq!(updated.snapshot.status, TrayStatus::Active);
    assert_eq!(updated.snapshot.port, free_port);
    assert!(updated.snapshot.project_dir_configured);
    assert_eq!(
        updated.snapshot.project_dir_label.as_deref(),
        Some("workspace-alpha")
    );

    // Persisted desktop.toml must exist with restricted 0600 permissions and match updated values.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&settings_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    let persisted = load_desktop_settings(&settings_path)
        .unwrap()
        .expect("desktop.toml must be written");
    assert_eq!(persisted.port, free_port);
    assert_eq!(
        persisted.project_dir,
        Some(fs::canonicalize(&project_sub).unwrap())
    );

    // Project scope editing now works cleanly against the chosen project_dir.
    assert!(ctrl.load_policy_draft(PolicyScope::Project).is_ok());

    // Attempting to switch back to the occupied port while active must fail closed,
    // revert desktop.toml, and restore the previous running proxy on free_port.
    assert!(
        ctrl.update_settings(busy_port, Some(project_sub.clone()), true)
            .await
            .is_err()
    );
    let after_rollback = ctrl.snapshot();
    assert_eq!(after_rollback.status, TrayStatus::Active);
    assert_eq!(after_rollback.port, free_port);
    let persisted_after = load_desktop_settings(&settings_path).unwrap().unwrap();
    assert_eq!(persisted_after.port, free_port);

    let _ = ctrl.pause().await;
    drop(occupied);
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn managed_team_policy_enforced_readonly_without_temp_conflict_files() {
    use localshield_detector::ner::sha256::sha256_hex;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    let dir = temp_dir("bs16-team-policy");
    let config_dir = dir.join("config");
    let team_dir = config_dir.join("team");
    let project_dir = dir.join("project");
    fs::create_dir_all(&team_dir).unwrap();
    fs::create_dir_all(&project_dir).unwrap();

    // Provision a genuine Ed25519-signed P4.1 team policy (kanzlei-203-stgb, ner disabled).
    let key = Ed25519KeyPair::from_seed_unchecked(&[41; 32]).unwrap();
    let public: String = key
        .public_key()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    fs::write(
        team_dir.join("trust.toml"),
        format!(
            "team = 'desktop-fixture'\npublic_key = '{public}'\nminimum_version = 1\n[source]\ngit_dir = '/tmp/unused-git-dir'\n"
        ),
    )
    .unwrap();
    let team_policy_toml = concat!(
        "preset = 'kanzlei-203-stgb'\n",
        "dictionary = ['SynthTeamSecretClient']\n",
        "[ner]\n",
        "enabled = false\n",
        "max_seq_len = 256\n",
        "[policy]\n",
        "default_pii_action = 'BLOCK'\n"
    );
    let msg = format!("localshield-team-v1\ndesktop-fixture\n1\n4102444800\n{team_policy_toml}");
    let bundle = [key.sign(msg.as_bytes()).as_ref(), msg.as_bytes()].concat();
    let digest = sha256_hex(&bundle);
    fs::write(team_dir.join("a"), &bundle).unwrap();
    fs::write(team_dir.join("current"), format!("1 a {digest}\n")).unwrap();

    let global_path = config_dir.join("policy.toml");
    let project_policy_path = project_dir.join(".localshield.toml");
    let cfg = DesktopConfig {
        project_dir: Some(project_dir.clone()),
        global_policy_path: Some(global_path.clone()),
        audit_log: dir.join("audit.jsonl"),
        ..test_config(&dir, "http://127.0.0.1:9")
    };
    let ctrl = DesktopController::new(cfg);

    // Snapshot flags managed team policy mode.
    assert!(ctrl.snapshot().team_policy_managed);

    // load_policy_draft returns the REAL active signed team policy in read-only mode
    // (never fake dev-strict defaults, never exposing dictionary plaintext).
    for scope in [PolicyScope::Global, PolicyScope::Project] {
        let draft = ctrl
            .load_policy_draft(scope)
            .expect("managed load_policy_draft should return read-only team policy");
        assert!(draft.managed_by_team_policy);
        assert_eq!(draft.preset, PolicyPreset::Kanzlei203Stgb);
        assert!(!draft.ner.enabled);
        assert_eq!(draft.ner.max_seq_len, 256);
        assert_eq!(draft.default_pii_action, Action::Block);
        assert!(
            draft.dictionary.is_empty(),
            "read-only team view must not expose dictionary plaintext"
        );
    }

    // validate_policy_draft and save_policy_draft MUST fail closed BEFORE touching disk.
    let candidate = PolicyDraft::default();
    assert!(ctrl.validate_policy_draft(&candidate).is_err());
    assert!(
        ctrl.save_policy_draft(PolicyScope::Global, &candidate, false)
            .await
            .is_err()
    );
    assert!(
        ctrl.save_policy_draft(PolicyScope::Project, &candidate, false)
            .await
            .is_err()
    );
    assert!(
        !global_path.exists(),
        "must not write temporary unsigned policy.toml in managed team mode"
    );
    assert!(
        !project_policy_path.exists(),
        "must not write temporary unsigned .localshield.toml in managed team mode"
    );

    // Tampered team policy fails closed on load_policy_draft (no fallback to fake defaults).
    fs::write(team_dir.join("a"), b"tampered-bundle").unwrap();
    assert!(ctrl.load_policy_draft(PolicyScope::Global).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn audit_first_start_not_found_vs_symlink_and_managed_file_export() {
    use localshield_desktop::AuditExportResult;

    let dir = temp_dir("bs17-audit");
    let audit_path = dir.join("audit.jsonl");
    let cfg = DesktopConfig {
        audit_log: audit_path.clone(),
        ..test_config(&dir, "http://127.0.0.1:9")
    };
    let ctrl = DesktopController::new(cfg);

    // First-start before proxy has ever started: audit.jsonl does not exist yet.
    // verify_audit returns exists=false, ok=true instead of a scary FAIL-CLOSED I/O error.
    let initial = ctrl
        .verify_audit()
        .expect("absent audit log is clean first-start state");
    assert!(!initial.exists);
    assert!(initial.ok);
    assert_eq!(initial.record_count, 0);

    // Start & pause to create a real audit log, then export via IPC with save_to_exports_dir=true.
    let _ = ctrl.start().await.unwrap();
    let _ = ctrl.pause().await;
    let after_start = ctrl.verify_audit().unwrap();
    assert!(after_start.exists);
    assert!(after_start.ok);

    for (fmt, ext) in [
        ("html", ".html"),
        ("markdown", ".md"),
        ("json", ".json"),
        ("csv", ".csv"),
    ] {
        let resp: DesktopResponse = serde_json::from_str(
            &dispatch_json(
                &ctrl,
                &serde_json::json!({
                    "cmd": "export_audit",
                    "request": {
                        "format": fmt,
                        "save_to_exports_dir": true
                    }
                })
                .to_string(),
            )
            .await,
        )
        .unwrap();
        assert!(resp.ok, "managed export failed for {fmt}: {resp:?}");
        let result: AuditExportResult = serde_json::from_value(resp.data.unwrap()).unwrap();
        assert!(result.written_to_file);
        assert!(
            result
                .suggested_filename
                .as_deref()
                .expect("suggested_filename expected")
                .ends_with(ext)
        );
        let rel = result
            .saved_path_label
            .as_deref()
            .expect("saved_path_label expected");
        assert!(rel.starts_with("exports/"));
        let saved_file = dir.join(rel);
        assert!(saved_file.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&saved_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert!(result.content.is_some());
    }

    // Broken symlink at audit.jsonl must STILL fail closed (never treated as benign NotFound).
    #[cfg(unix)]
    {
        let broken_dir = temp_dir("bs17-broken-symlink");
        let broken_audit = broken_dir.join("audit.jsonl");
        std::os::unix::fs::symlink(broken_dir.join("nonexistent-target.jsonl"), &broken_audit)
            .unwrap();
        let broken_ctrl = DesktopController::new(DesktopConfig {
            audit_log: broken_audit,
            ..test_config(&broken_dir, "http://127.0.0.1:9")
        });
        assert!(
            broken_ctrl.verify_audit().is_err(),
            "broken symlink at audit.jsonl must fail closed"
        );
        let _ = fs::remove_dir_all(&broken_dir);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn policy_editor_roundtrips_all_four_actions_and_integration_reports_process_scope() {
    let dir = temp_dir("bs30-bs31");
    let global_path = dir.join("global-policy.toml");
    fs::write(
        &global_path,
        concat!(
            "preset = \"dev-strict\"\n",
            "[policy]\n",
            "default_secret_action = \"ALLOW\"\n",
            "default_pii_action = \"ALLOW\"\n"
        ),
    )
    .unwrap();

    let ctrl = DesktopController::new(test_config(&dir, "http://127.0.0.1:9"));

    // BS-31: valid CLI policy with ALLOW / REDACT_REVERSIBLE must load, validate, and save cleanly.
    let mut draft = ctrl.load_policy_draft(PolicyScope::Global).unwrap();
    assert_eq!(draft.default_secret_action, Action::Allow);
    assert_eq!(draft.default_pii_action, Action::Allow);
    assert!(ctrl.validate_policy_draft(&draft).is_ok());

    draft.default_secret_action = Action::RedactReversible;
    draft.dictionary.push(SYNTH_TENANT.to_owned());
    ctrl.save_policy_draft(PolicyScope::Global, &draft, false)
        .await
        .expect("saving REDACT_REVERSIBLE secret action + dictionary should succeed");
    let reloaded = ctrl.load_policy_draft(PolicyScope::Global).unwrap();
    assert_eq!(reloaded.default_secret_action, Action::RedactReversible);
    assert_eq!(reloaded.default_pii_action, Action::Allow);

    // Out-of-range max_seq_len fails closed via IPC.
    draft.ner.max_seq_len = 15;
    let bad_seq: DesktopResponse = serde_json::from_str(
        &dispatch_json(
            &ctrl,
            &serde_json::json!({
                "cmd": "validate_policy_draft",
                "draft": draft
            })
            .to_string(),
        )
        .await,
    )
    .unwrap();
    assert!(!bad_seq.ok);

    // BS-30: IntegrationReport explicitly exposes process-env scope & PowerShell snippets.
    let report = ctrl.integration_report();
    assert!(
        report.env_check_scope.contains("process environment"),
        "unexpected env_check_scope: {}",
        report.env_check_scope
    );
    assert_eq!(report.clients.len(), 3);
    for client in &report.clients {
        assert!(client.posix_snippet.contains("127.0.0.1:"));
        assert!(client.powershell_snippet.contains("127.0.0.1:"));
        assert!(client.powershell_snippet.contains("$env:"));
    }

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn ipc_path_gating_symlink_rejection_and_redacted_debug_outputs() {
    use localshield_desktop::{DesktopCommand, NerEditorSettings, PersistedDesktopSettings};

    let dir = temp_dir("bs32-hardening");
    let sentinel = "SecretMandantFolderXYZ987";
    let secret_sub = dir.join(sentinel);
    fs::create_dir_all(&secret_sub).unwrap();

    // 1. Redacted Debug implementations must NEVER leak local filesystem paths.
    let cfg = DesktopConfig {
        project_dir: Some(secret_sub.clone()),
        global_policy_path: Some(secret_sub.join("policy.toml")),
        settings_path: Some(secret_sub.join("desktop.toml")),
        audit_log: secret_sub.join("audit.jsonl"),
        ..test_config(&dir, "http://127.0.0.1:9")
    };
    let cfg_dbg = format!("{cfg:?}");
    assert!(
        !cfg_dbg.contains(sentinel),
        "DesktopConfig Debug leaked path: {cfg_dbg}"
    );

    let ner = NerEditorSettings {
        enabled: true,
        code_awareness: true,
        max_seq_len: 192,
        model_path: Some(secret_sub.join("model.onnx")),
        tokenizer_path: Some(secret_sub.join("tokenizer.json")),
        expected_sha256: Some("a".repeat(64)),
    };
    let ner_dbg = format!("{ner:?}");
    assert!(
        !ner_dbg.contains(sentinel),
        "NerEditorSettings Debug leaked path: {ner_dbg}"
    );

    let export_req = AuditExportRequest {
        format: "json".to_owned(),
        output_path: Some(secret_sub.join("export.json")),
        ..AuditExportRequest::default()
    };
    let export_dbg = format!("{export_req:?}");
    assert!(
        !export_dbg.contains(sentinel),
        "AuditExportRequest Debug leaked path: {export_dbg}"
    );

    let persisted = PersistedDesktopSettings {
        port: 18080,
        project_dir: Some(secret_sub.clone()),
    };
    let persisted_dbg = format!("{persisted:?}");
    assert!(
        !persisted_dbg.contains(sentinel),
        "PersistedDesktopSettings Debug leaked path: {persisted_dbg}"
    );

    let update_cmd = DesktopCommand::UpdateDesktopSettings {
        port: 18080,
        project_dir: Some(secret_sub.clone()),
        restart_if_active: true,
    };
    let cmd_dbg = format!("{update_cmd:?}");
    assert!(
        !cmd_dbg.contains(sentinel),
        "DesktopCommand Debug leaked path: {cmd_dbg}"
    );

    // 2. WebView IPC rejects arbitrary file write paths fail-closed.
    let ctrl = DesktopController::new(test_config(&dir, "http://127.0.0.1:9"));
    let target_env = dir.join("arbitrary.sh");
    let env_resp: DesktopResponse = serde_json::from_str(
        &dispatch_json(
            &ctrl,
            &serde_json::json!({
                "cmd": "write_env_script",
                "path": target_env,
                "shell": "posix_sh"
            })
            .to_string(),
        )
        .await,
    )
    .unwrap();
    assert!(!env_resp.ok);
    assert!(!target_env.exists());

    let target_export = dir.join("arbitrary-export.json");
    let exp_resp: DesktopResponse = serde_json::from_str(
        &dispatch_json(
            &ctrl,
            &serde_json::json!({
                "cmd": "export_audit",
                "request": {
                    "format": "json",
                    "output_path": target_export
                }
            })
            .to_string(),
        )
        .await,
    )
    .unwrap();
    assert!(!exp_resp.ok);
    assert!(!target_export.exists());

    // 3. write_restricted_file rejects symlink targets without modifying the target file.
    #[cfg(unix)]
    {
        let victim = dir.join("victim.txt");
        fs::write(&victim, b"do-not-overwrite").unwrap();
        let link = dir.join("link.toml");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        assert!(
            localshield_cli::audit_cmd::write_restricted_file(&link, b"overwritten").is_err(),
            "write_restricted_file must reject symlink target"
        );
        assert_eq!(fs::read(&victim).unwrap(), b"do-not-overwrite");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn deleted_persisted_project_dir_opens_in_recovery_mode_and_stays_fail_closed() {
    use localshield_desktop::{
        PersistedDesktopSettings, load_desktop_settings, load_desktop_settings_for_startup,
        save_desktop_settings,
    };

    let dir = temp_dir("deleted-project-recovery");
    let project = dir.join("deleted-workspace");
    fs::create_dir_all(&project).unwrap();
    let settings_path = dir.join("desktop.toml");

    // Pick a free loopback port so recovery can bind cleanly.
    let free_port = {
        let probe = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        probe.local_addr().unwrap().port()
    };

    save_desktop_settings(
        &settings_path,
        &PersistedDesktopSettings {
            port: free_port,
            project_dir: Some(project.clone()),
        },
    )
    .unwrap();

    // User deletes the previously configured project directory before restarting the app.
    fs::remove_dir_all(&project).unwrap();

    // Strict loader still rejects the missing directory, while startup recovery loader
    // keeps the GUI launchable with a clear diagnostic and the stale path preserved.
    assert!(load_desktop_settings(&settings_path).is_err());
    let loaded = load_desktop_settings_for_startup(&settings_path)
        .expect("startup loader must allow GUI recovery for deleted project_dir")
        .expect("settings file exists");
    assert_eq!(loaded.settings.port, free_port);
    assert!(loaded.settings.project_dir.is_some());
    let startup_err = loaded
        .project_dir_error
        .expect("missing project_dir must produce startup_error");

    let ctrl = DesktopController::new(DesktopConfig {
        port: loaded.settings.port,
        project_dir: loaded.settings.project_dir,
        settings_path: Some(settings_path.clone()),
        startup_error: Some(startup_err),
        global_policy_path: Some(dir.join("global-policy.toml")),
        audit_log: dir.join("audit.jsonl"),
        ..test_config(&dir, "http://127.0.0.1:9")
    });

    // Controller starts fail-closed in Error with no listener bound and refuses start()/reload()
    // so it NEVER silently runs without the deleted project's potential .localshield.toml.
    let initial = ctrl.snapshot();
    assert_eq!(initial.status, TrayStatus::Error);
    assert!(initial.bind_addr.is_none());
    assert!(initial.last_error.is_some());
    assert!(ctrl.start().await.is_err());
    assert!(ctrl.reload().await.is_err());
    assert!(ctrl.load_policy_draft(PolicyScope::Project).is_err());

    // Clearing the deleted project directory in Settings recovers cleanly and starts the proxy.
    let recovered = ctrl
        .update_settings(free_port, None, true)
        .await
        .expect("clearing missing project_dir via Settings must recover");
    assert!(recovered.restarted);
    assert_eq!(recovered.snapshot.status, TrayStatus::Active);
    assert!(recovered.snapshot.bind_addr.is_some());
    assert!(!recovered.snapshot.project_dir_configured);

    let persisted = load_desktop_settings(&settings_path).unwrap().unwrap();
    assert!(persisted.project_dir.is_none());

    let _ = ctrl.pause().await;
    let _ = fs::remove_dir_all(&dir);
}
