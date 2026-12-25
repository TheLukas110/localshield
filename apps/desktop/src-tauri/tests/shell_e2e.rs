//! Offline, CPU-only, headless integration tests for the Tauri v2 desktop tray shell (P3.1b).
//!
//! Runs completely without X11/Wayland, GPU, or live API calls using `tauri::test::mock_builder`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use localshield_cli::config::NerCliOverrides;
use localshield_desktop::{
    CounterSnapshot, DesktopConfig, DesktopController, DesktopResponse, TrayStateSnapshot,
    TrayStatus,
};
use localshield_desktop_app_lib::config::parse_shell_config;
use localshield_desktop_app_lib::icons::{TRAY_ICON_SIZE, tray_icon_image, tray_icon_rgba};
use localshield_desktop_app_lib::tray::TrayViewModel;
use localshield_desktop_app_lib::{ACTIVITY_EVENT_NAME, configure_builder, spawn_activity_bridge};
use localshield_vault::PolicyPreset;
use tauri::Listener;

const SYNTH_API_KEY: &str = "sk-ant-api03-SYNTHETICTESTKEY000000000000000000000000000000000000000000000000000000000000000000000000000000000AA";

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "localshield-tauri-shell-{label}-{}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn isolated_desktop_config(dir: &Path, bind: &str) -> DesktopConfig {
    DesktopConfig {
        bind: bind.to_owned(),
        port: 0,
        anthropic_upstream: "http://127.0.0.1:9".to_owned(),
        openai_upstream: "http://127.0.0.1:9".to_owned(),
        session_id: "tauri-shell-test".to_owned(),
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

fn local_tauri_origin() -> &'static str {
    if cfg!(windows) {
        "http://tauri.localhost"
    } else {
        "tauri://localhost"
    }
}

fn invoke_ipc(
    webview: &tauri::WebviewWindow<tauri::test::MockRuntime>,
    payload: &str,
) -> DesktopResponse {
    let raw = tauri::test::get_ipc_response(
        webview,
        tauri::webview::InvokeRequest {
            cmd: "localshield_ipc".into(),
            callback: tauri::ipc::CallbackFn(0),
            error: tauri::ipc::CallbackFn(1),
            url: local_tauri_origin().parse().unwrap(),
            body: tauri::ipc::InvokeBody::Json(serde_json::json!({ "payload": payload })),
            headers: Default::default(),
            invoke_key: tauri::test::INVOKE_KEY.to_owned(),
        },
    )
    .expect("localshield_ipc command should succeed")
    .deserialize::<String>()
    .expect("localshield_ipc should return JSON string");

    serde_json::from_str(&raw).expect("valid DesktopResponse JSON")
}

#[test]
fn config_parser_enforces_loopback_and_rejects_invalid_env_fail_closed() {
    let default_cfg = parse_shell_config(|_| None).unwrap();
    assert_eq!(default_cfg.desktop.bind, "127.0.0.1");
    assert_eq!(default_cfg.desktop.port, 8080);
    assert!(default_cfg.autostart);
    assert!(default_cfg.desktop.preset_override.is_none());

    let overrides = HashMap::from([
        ("LOCALSHIELD_DESKTOP_PORT", "18080"),
        ("LOCALSHIELD_PROJECT_DIR", "/tmp/synth-project"),
        ("LOCALSHIELD_AUDIT_LOG", "/tmp/synth-audit.jsonl"),
        ("LOCALSHIELD_PRESET", "kanzlei-203-stgb"),
        ("LOCALSHIELD_NO_NER", "true"),
        ("LOCALSHIELD_START_PAUSED", "1"),
    ]);
    let parsed = parse_shell_config(|k| overrides.get(k).map(|v| (*v).to_owned())).unwrap();
    assert_eq!(parsed.desktop.bind, "127.0.0.1");
    assert_eq!(parsed.desktop.port, 18080);
    assert_eq!(
        parsed.desktop.project_dir,
        PathBuf::from("/tmp/synth-project")
    );
    assert_eq!(
        parsed.desktop.audit_log,
        PathBuf::from("/tmp/synth-audit.jsonl")
    );
    assert_eq!(
        parsed.desktop.preset_override,
        Some(PolicyPreset::Kanzlei203Stgb)
    );
    assert_eq!(parsed.desktop.ner_overrides.enabled, Some(false));
    assert!(!parsed.autostart);

    // Invalid port / preset / boolean must fail closed.
    assert!(
        parse_shell_config(|k| (k == "LOCALSHIELD_DESKTOP_PORT").then(|| "99999".into())).is_err()
    );
    assert!(parse_shell_config(|k| (k == "LOCALSHIELD_PRESET").then(|| "unknown".into())).is_err());
    assert!(parse_shell_config(|k| (k == "LOCALSHIELD_NO_NER").then(|| "maybe".into())).is_err());
    assert!(
        parse_shell_config(|k| (k == "LOCALSHIELD_START_PAUSED").then(|| "invalid".into()))
            .is_err()
    );
}

#[test]
fn tray_icons_are_valid_32x32_rgba_with_distinct_traffic_light_colors() {
    let expected_len = (TRAY_ICON_SIZE * TRAY_ICON_SIZE * 4) as usize;
    let statuses = [
        TrayStatus::Active,
        TrayStatus::Blocked,
        TrayStatus::Paused,
        TrayStatus::Error,
    ];
    let mut unique_buffers = HashSet::new();

    for status in statuses {
        let rgba = tray_icon_rgba(status);
        assert_eq!(rgba.len(), expected_len);
        let opaque_pixels = rgba.chunks_exact(4).filter(|px| px[3] == 255).count();
        assert!(
            opaque_pixels > 200,
            "icon for {status:?} should draw a visible shield silhouette"
        );
        assert!(
            unique_buffers.insert(rgba),
            "each TrayStatus must produce a distinct traffic-light icon"
        );

        let image = tray_icon_image(status);
        assert_eq!(image.width(), TRAY_ICON_SIZE);
        assert_eq!(image.height(), TRAY_ICON_SIZE);
    }
}

#[test]
fn tray_view_model_projects_all_four_statuses_without_plaintext() {
    let base = TrayStateSnapshot {
        status: TrayStatus::Paused,
        bind_addr: None,
        port: 8080,
        preset: Some(PolicyPreset::DevStrict),
        ner_enabled: Some(true),
        counters: CounterSnapshot::default(),
        unacknowledged_blocks: 0,
        last_error: None,
        audit_log_label: "audit.jsonl".to_owned(),
    };

    let paused = TrayViewModel::from_snapshot(&base);
    assert!(paused.start_enabled);
    assert!(!paused.pause_enabled);
    assert!(!paused.ack_enabled);
    assert!(paused.tooltip.contains("Paused"));

    let active = TrayViewModel::from_snapshot(&TrayStateSnapshot {
        status: TrayStatus::Active,
        bind_addr: Some("http://127.0.0.1:8080".to_owned()),
        ..base.clone()
    });
    assert!(!active.start_enabled);
    assert!(active.pause_enabled);
    assert!(!active.ack_enabled);
    assert!(active.tooltip.contains("127.0.0.1:8080"));

    let blocked = TrayViewModel::from_snapshot(&TrayStateSnapshot {
        status: TrayStatus::Blocked,
        bind_addr: Some("http://127.0.0.1:8080".to_owned()),
        unacknowledged_blocks: 3,
        ..base.clone()
    });
    assert!(!blocked.start_enabled);
    assert!(blocked.pause_enabled);
    assert!(blocked.ack_enabled);
    assert!(blocked.ack_label.contains("3"));
    assert!(blocked.tooltip.contains("Blocked"));

    let error = TrayViewModel::from_snapshot(&TrayStateSnapshot {
        status: TrayStatus::Error,
        last_error: Some("internal diagnostic detail".to_owned()),
        ..base
    });
    assert!(error.start_enabled);
    assert!(!error.pause_enabled);
    assert!(error.tooltip.contains("Error"));
    assert!(!error.tooltip.contains("internal diagnostic detail"));
}

#[test]
fn tauri_config_capabilities_and_icons_satisfy_security_invariants() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));

    let conf: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(root.join("tauri.conf.json")).unwrap()).unwrap();
    assert_eq!(conf["build"]["frontendDist"], "../ui");
    assert_eq!(conf["app"]["withGlobalTauri"], true);

    let csp = conf["app"]["security"]["csp"].as_str().unwrap();
    assert!(csp.contains("default-src 'self'"));
    assert!(csp.contains("connect-src 'none'"));
    assert!(csp.contains("object-src 'none'"));
    assert!(!csp.contains("http://"));
    assert!(!csp.contains("https://"));

    let cap: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(root.join("capabilities/default.json")).unwrap())
            .unwrap();
    assert_eq!(cap["windows"], serde_json::json!(["main"]));
    let perms: Vec<&str> = cap["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(
        perms,
        vec!["core:event:allow-listen", "core:event:allow-unlisten"]
    );

    // Verify all bundled icons exist and have valid PNG/ICO headers.
    for png_rel in [
        "icons/32x32.png",
        "icons/128x128.png",
        "icons/128x128@2x.png",
        "icons/icon.png",
    ] {
        let bytes = fs::read(root.join(png_rel)).unwrap();
        assert!(
            bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
            "{png_rel} must be a valid PNG"
        );
    }
    let ico_bytes = fs::read(root.join("icons/icon.ico")).unwrap();
    assert!(
        ico_bytes.starts_with(&[0x00, 0x00, 0x01, 0x00]),
        "icons/icon.ico must be a valid ICO container"
    );

    // Verify the referenced frontendDist directory actually contains the offline UI assets.
    let ui_dir = root.join("../ui");
    assert!(ui_dir.join("index.html").is_file());
    assert!(ui_dir.join("app.js").is_file());
    assert!(ui_dir.join("styles.css").is_file());
}

#[test]
fn mock_tauri_app_ipc_lifecycle_and_fail_closed_loopback() {
    let dir = temp_dir("mock-ipc");
    let controller = DesktopController::new(isolated_desktop_config(&dir, "127.0.0.1"));

    let app = configure_builder(tauri::test::mock_builder(), controller.clone())
        .build(tauri::generate_context!())
        .expect("mock Tauri app should build cleanly");

    let emitted_events: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&emitted_events);
    let _listener_id = app.listen(ACTIVITY_EVENT_NAME, move |ev| {
        if let Ok(mut guard) = captured.lock() {
            guard.push(ev.payload().to_owned());
        }
    });

    spawn_activity_bridge(app.handle().clone(), controller);
    assert_eq!(ACTIVITY_EVENT_NAME, "localshield://activity");

    let webview = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
        .data_directory(dir.join("webview-data"))
        .build()
        .expect("mock main webview");

    // 1. Initial snapshot is paused (fail-closed: no listener bound yet).
    let snap = invoke_ipc(&webview, r#"{"cmd":"get_snapshot"}"#);
    assert!(snap.ok);
    assert_eq!(snap.data.as_ref().unwrap()["status"], "paused");
    assert!(snap.data.as_ref().unwrap()["bind_addr"].is_null());

    // 2. Start proxy via real Tauri IPC command handler -> active on 127.0.0.1.
    let started = invoke_ipc(&webview, r#"{"cmd":"start_proxy"}"#);
    assert!(started.ok, "start_proxy failed: {started:?}");
    assert_eq!(started.data.as_ref().unwrap()["status"], "active");
    let bind_addr = started.data.as_ref().unwrap()["bind_addr"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(bind_addr.starts_with("http://127.0.0.1:"));
    let host_port = bind_addr.trim_start_matches("http://");

    // 3. Send a synthetic secret over loopback HTTP -> must fail closed (HTTP 422),
    //    emit a plaintext-free `localshield://activity` event, and switch status to `blocked`.
    let body = serde_json::json!({
        "model": "claude-synth-test",
        "max_tokens": 32,
        "messages": [{"role": "user", "content": format!("Secret: {SYNTH_API_KEY}")}]
    })
    .to_string();
    let http_req = format!(
        "POST /v1/messages HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut stream = TcpStream::connect(host_port).expect("connect to loopback proxy");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(http_req.as_bytes()).unwrap();
    let mut raw_resp = String::new();
    let _ = stream.read_to_string(&mut raw_resp);
    assert!(
        raw_resp.starts_with("HTTP/1.1 422"),
        "expected HTTP 422 fail-closed block, got: {raw_resp}"
    );
    assert!(!raw_resp.contains(SYNTH_API_KEY));

    // Wait briefly for the async activity bridge to emit `localshield://activity`.
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let count = emitted_events.lock().unwrap().len();
        if count > 0 || Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    {
        let events = emitted_events.lock().unwrap();
        assert!(
            !events.is_empty(),
            "activity bridge should emit localshield://activity on blocked request"
        );
        for payload in events.iter() {
            assert!(
                !payload.contains(SYNTH_API_KEY),
                "emitted Tauri event leaked plaintext secret"
            );
        }
    }

    let blocked = invoke_ipc(&webview, r#"{"cmd":"get_snapshot"}"#);
    assert!(blocked.ok);
    assert_eq!(blocked.data.as_ref().unwrap()["status"], "blocked");
    assert_eq!(blocked.data.as_ref().unwrap()["unacknowledged_blocks"], 1);

    let acked = invoke_ipc(&webview, r#"{"cmd":"acknowledge_blocks"}"#);
    assert!(acked.ok);
    assert_eq!(acked.data.as_ref().unwrap()["status"], "active");
    assert_eq!(acked.data.as_ref().unwrap()["unacknowledged_blocks"], 0);

    // 4. Setup assistant & policy draft & audit verification work over Tauri IPC.
    let setup = invoke_ipc(&webview, r#"{"cmd":"get_integration_report"}"#);
    assert!(setup.ok);
    assert_eq!(
        setup.data.as_ref().unwrap()["clients"]
            .as_array()
            .unwrap()
            .len(),
        3
    );

    let draft = invoke_ipc(&webview, r#"{"cmd":"load_policy_draft","scope":"project"}"#);
    assert!(draft.ok);

    let audit = invoke_ipc(&webview, r#"{"cmd":"verify_audit"}"#);
    assert!(audit.ok);
    assert_eq!(audit.data.as_ref().unwrap()["ok"], true);

    // 5. Invalid IPC payload fails safely without panicking.
    let invalid = invoke_ipc(&webview, "{malformed");
    assert!(!invalid.ok);
    assert!(invalid.error.is_some());

    // 6. Pause cleanly unbinds the loopback listener (fail-closed: zero silent passthrough).
    let paused = invoke_ipc(&webview, r#"{"cmd":"pause_proxy"}"#);
    assert!(paused.ok);
    assert_eq!(paused.data.as_ref().unwrap()["status"], "paused");
    assert!(paused.data.as_ref().unwrap()["bind_addr"].is_null());
    assert!(
        TcpStream::connect(host_port).is_err(),
        "paused proxy must unbind loopback socket"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn mock_tauri_app_rejects_wildcard_bind_fail_closed() {
    let dir = temp_dir("mock-wildcard");
    let controller = DesktopController::new(isolated_desktop_config(&dir, "0.0.0.0"));

    let app = configure_builder(tauri::test::mock_builder(), controller)
        .build(tauri::generate_context!())
        .expect("mock Tauri app should build cleanly");

    let webview = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
        .data_directory(dir.join("webview-data"))
        .build()
        .expect("mock main webview");

    let res = invoke_ipc(&webview, r#"{"cmd":"start_proxy"}"#);
    assert!(!res.ok);
    assert!(res.error.as_deref().unwrap_or("").contains("127.0.0.1"));

    let snap = invoke_ipc(&webview, r#"{"cmd":"get_snapshot"}"#);
    assert!(snap.ok);
    assert_eq!(snap.data.as_ref().unwrap()["status"], "error");
    assert!(snap.data.as_ref().unwrap()["bind_addr"].is_null());

    // Remote origins must never be allowed to invoke `localshield_ipc`.
    let remote_res = tauri::test::get_ipc_response(
        &webview,
        tauri::webview::InvokeRequest {
            cmd: "localshield_ipc".into(),
            callback: tauri::ipc::CallbackFn(0),
            error: tauri::ipc::CallbackFn(1),
            url: "https://untrusted.example".parse().unwrap(),
            body: tauri::ipc::InvokeBody::Json(
                serde_json::json!({ "payload": r#"{"cmd":"get_snapshot"}"# }),
            ),
            headers: Default::default(),
            invoke_key: tauri::test::INVOKE_KEY.to_owned(),
        },
    );
    assert!(
        remote_res.is_err(),
        "remote origin must be denied IPC access"
    );

    let _ = fs::remove_dir_all(&dir);
}
