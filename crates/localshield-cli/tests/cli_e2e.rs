//! End-to-end tests for the `localshield` CLI (`start`, `scan`, `audit`, `doctor`).
//! All fixtures and credentials are 100% synthetic.
#![cfg(test)]

use std::fs;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::response::IntoResponse;
use localshield_audit::verify_file;
use localshield_cli::args::StartOptions;
use localshield_cli::start::start_bound;
use localshield_vault::PolicyPreset;
use reqwest::Client;
use serde_json::Value;
use tokio::net::TcpListener;

const BIN: &str = env!("CARGO_BIN_EXE_localshield");

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "localshield-cli-e2e-{}-{id}-{label}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn samples_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/dach-corpus/samples")
}

#[test]
fn help_version_and_unimplemented_mcp_wrap() {
    let help = Command::new(BIN).arg("--help").output().unwrap();
    assert!(help.status.success());
    let stdout = String::from_utf8(help.stdout).unwrap();
    for cmd in ["start", "scan", "audit", "doctor", "mcp-wrap"] {
        assert!(stdout.contains(cmd), "missing {cmd} in help");
    }
    assert!(stdout.contains("127.0.0.1"));
    assert!(!stdout.contains("0.0.0.0"));

    let ver = Command::new(BIN).arg("--version").output().unwrap();
    assert!(ver.status.success());
    assert!(
        String::from_utf8(ver.stdout)
            .unwrap()
            .contains(env!("CARGO_PKG_VERSION"))
    );

    let mcp = Command::new(BIN).arg("mcp-wrap").output().unwrap();
    assert_eq!(mcp.status.code(), Some(2));
}

#[test]
fn start_rejects_non_loopback_bind_and_tampered_audit_log() {
    for bad_bind in ["0.0.0.0", "192.168.1.10", "::"] {
        let out = Command::new(BIN)
            .args(["start", "--bind", bad_bind, "--port", "0"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "bind={bad_bind}");
        assert!(String::from_utf8(out.stderr).unwrap().contains("127.0.0.1"));
    }

    let dir = temp_dir("tampered-start");
    let log = dir.join("audit.jsonl");
    fs::write(&log, "{corrupted-chain\n").unwrap();
    let out = Command::new(BIN)
        .args(["start", "--port", "0", "--audit-log", log.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8(out.stderr)
            .unwrap()
            .contains("audit log error")
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scan_detects_samples_without_leaking_plaintext_and_handles_edge_cases() {
    let dir = temp_dir("scan");
    let audit_log = dir.join("scan-audit.jsonl");

    // 1. Scan gold sample directory (text)
    let out = Command::new(BIN)
        .args([
            "scan",
            samples_dir().to_str().unwrap(),
            "--audit-log",
            audit_log.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "expected findings exit code 1");
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    // Strict zero-plaintext check against known values from testdata/dach-corpus/samples/*
    for secret in [
        "sk-ant-api03-FakeLocalShieldSyntheticTestKey",
        "SynthEnvPass42!",
        "synth_hmac_k9QmP4zX8vL2nR7wT5yB1cF6jH3dG0",
        "SynthMailPass!2026",
        "DE89 3704 0044 0532 0130 00",
        "DE44 5001 0517 5407 3249 31",
        "s.richter@nordstern-med.example",
        "buchhaltung@musterwerk.example",
        "+49 30 5550140",
        "DE123456788",
        "DE811907980",
    ] {
        assert!(!combined.contains(secret), "plaintext leaked: {secret}");
    }
    assert!(combined.contains("summary:"));
    assert!(verify_file(&audit_log).unwrap().record_count >= 3);

    // 2. Scan gold sample directory (json)
    let json_out = Command::new(BIN)
        .args(["scan", samples_dir().to_str().unwrap(), "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(json_out.status.code(), Some(1));
    let json_str = String::from_utf8(json_out.stdout).unwrap();
    assert!(!json_str.contains("SynthEnvPass42!"));
    assert!(!json_str.contains("DE89 3704 0044 0532 0130 00"));
    let report: Value = serde_json::from_str(&json_str).unwrap();
    assert!(report["blocked_count"].as_u64().unwrap() > 0);
    assert!(report["redacted_count"].as_u64().unwrap() > 0);

    // 3. Clean file exits 0
    let clean = dir.join("clean.rs");
    fs::write(&clean, "fn add(a: i32, b: i32) -> i32 { a + b }\n").unwrap();
    let clean_out = Command::new(BIN)
        .args(["scan", clean.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(clean_out.status.code(), Some(0));

    // 4. CLAUDE.md classified as system_prompt gate
    let claude = dir.join("CLAUDE.md");
    fs::write(&claude, "Contact: s.richter@nordstern-med.example\n").unwrap();
    let claude_out = Command::new(BIN)
        .args(["scan", claude.to_str().unwrap(), "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(claude_out.status.code(), Some(1));
    let claude_json: Value = serde_json::from_slice(&claude_out.stdout).unwrap();
    assert_eq!(claude_json["findings"][0]["gate"], "system_prompt");

    // 5. Binary file explicitly reported as skipped
    let bin_file = dir.join("blob.bin");
    fs::write(&bin_file, [0x00, 0x01, 0x02, 0xff]).unwrap();
    let bin_out = Command::new(BIN)
        .args(["scan", bin_file.to_str().unwrap(), "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(bin_out.status.code(), Some(0));
    let bin_json: Value = serde_json::from_slice(&bin_out.stdout).unwrap();
    assert_eq!(bin_json["skipped_binary"], 1);
    assert_eq!(bin_json["files_scanned"], 0);

    // 6. Missing path exits 2 (fail-closed)
    let missing = Command::new(BIN)
        .args(["scan", dir.join("does-not-exist").to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(2));

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn start_proxy_e2e_writes_hash_chained_audit_and_cli_verifies_exports_and_detects_tamper() {
    let dir = temp_dir("e2e-proxy-audit");
    let audit_log = dir.join("audit.jsonl");

    // Start local mock upstream
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mock_origin = format!("http://{}", listener.local_addr().unwrap());
    let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = Arc::clone(&captured);
    let reply_body: &'static str =
        include_str!("../../../testdata/protocols/anthropic/messages_response_non_streaming.json");
    let app = Router::new().fallback(move |req: Request| {
        let cap = Arc::clone(&cap_clone);
        async move {
            let raw = to_bytes(req.into_body(), 8 * 1024 * 1024).await.unwrap();
            cap.lock()
                .unwrap()
                .push(String::from_utf8(raw.to_vec()).unwrap());
            (
                [("content-type", "application/json")],
                Body::from(reply_body),
            )
                .into_response()
        }
    });
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let bound = start_bound(&StartOptions {
        port: 0,
        bind: "127.0.0.1".to_owned(),
        anthropic_upstream: mock_origin.clone(),
        openai_upstream: mock_origin,
        preset: Some(PolicyPreset::DevStrict),
        audit_log: Some(audit_log.clone()),
        session_id: "e2e-session".to_owned(),
        quiet: true,
        ..StartOptions::default()
    })
    .await
    .unwrap();
    let proxy_addr = bound.addr;
    assert_eq!(proxy_addr.ip(), Ipv4Addr::LOCALHOST);
    tokio::spawn(bound.server.serve());

    let client = Client::builder().no_proxy().build().unwrap();
    let all_gates =
        include_str!("../../../testdata/protocols/anthropic/messages_request_all_gates.json")
            .replace(r#""stream": true"#, r#""stream": false"#);

    // 1. Allowed+redacted request through all 5 gates
    let res = client
        .post(format!("http://{proxy_addr}/v1/messages"))
        .header("content-type", "application/json")
        .body(all_gates)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let body_json: Value = serde_json::from_slice(&res.bytes().await.unwrap()).unwrap();
    assert_eq!(
        body_json["content"][1]["input"]["iban"],
        "DE89 3704 0044 0532 0130 00"
    );
    let sent = captured.lock().unwrap().pop().unwrap();
    assert!(!sent.contains("DE89 3704 0044 0532 0130 00"));
    assert!(!sent.contains("k.obermaier@donauwerk.example"));

    // 2. Blocked secret request must never reach mock upstream
    let blocked_req =
        include_str!("../../../testdata/protocols/anthropic/messages_request_blocked_secret.json");
    let blocked_res = client
        .post(format!("http://{proxy_addr}/v1/messages"))
        .header("content-type", "application/json")
        .body(blocked_req)
        .send()
        .await
        .unwrap();
    assert_eq!(blocked_res.status(), 422);
    assert!(captured.lock().unwrap().is_empty());

    assert!(bound.counters.redacted.load(Ordering::Relaxed) >= 1);
    assert!(bound.counters.blocked.load(Ordering::Relaxed) >= 1);
    assert!(bound.counters.rehydrated.load(Ordering::Relaxed) >= 1);

    // Gate 2 Check: raw audit.jsonl on disk must contain ZERO plaintext from any request!
    let raw_audit_on_disk = fs::read_to_string(&audit_log).unwrap();
    let forbidden_values = [
        "DE123456788",
        "DE89 3704 0044 0532 0130 00",
        "DE89370400440532013000",
        "1237 010180",
        "1237010180",
        "k.obermaier@donauwerk.example",
        "CHE-116.281.710",
        "CHE116281710",
        "CH93 0076 2011 6238 5295 7",
        "CH9300762011623852957",
        "86 095 742 719",
        "86095742719",
        "756.1234.5678.97",
        "7561234567897",
        "+49 30 5550140",
        "+49305550140",
        "sk-ant-api03-FakeLocalShieldSyntheticTestKey",
        "SynthEnvPass42!",
        "pg.internal.example",
        "sk_live_51FakeLocalShieldSynthTest00000001",
    ];
    for forbidden in forbidden_values {
        assert!(
            !raw_audit_on_disk.contains(forbidden),
            "raw audit.jsonl leaked plaintext `{forbidden}`"
        );
    }

    // 3. CLI `audit verify`, `audit show`, `audit export`
    let verify_out = Command::new(BIN)
        .args(["audit", "verify", "--log", audit_log.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(verify_out.status.code(), Some(0));
    assert!(
        String::from_utf8(verify_out.stdout)
            .unwrap()
            .contains("audit verify: OK")
    );

    let show_out = Command::new(BIN)
        .args(["audit", "show", "--log", audit_log.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(show_out.status.code(), Some(0));
    let show_text = String::from_utf8(show_out.stdout).unwrap();
    assert!(show_text.contains("blocked"));
    assert!(!show_text.contains("DE89 3704 0044 0532 0130 00"));

    for fmt in ["json", "csv", "markdown", "html"] {
        let exp = Command::new(BIN)
            .args([
                "audit",
                "export",
                "--log",
                audit_log.to_str().unwrap(),
                "--format",
                fmt,
            ])
            .output()
            .unwrap();
        assert_eq!(exp.status.code(), Some(0), "format={fmt}");
        let text = String::from_utf8(exp.stdout).unwrap();
        for forbidden in forbidden_values {
            assert!(!text.contains(forbidden), "{fmt} leaked plaintext");
        }
        assert!(!text.contains("DE89 3704 0044 0532 0130 00"));
        assert!(!text.contains("sk-ant-"));
        if fmt == "markdown" {
            assert!(text.contains("Art. 25 & Art. 32 DSGVO"));
        }
        if fmt == "html" {
            assert!(text.starts_with("<!DOCTYPE html>"));
            assert!(text.contains("Art. 25 &amp; Art. 32 DSGVO"));
            assert!(text.contains("&lt;IBAN_1&gt;"));
        }
    }

    // Export to `--output` file must restrict permissions to 0o600 on Unix (matching audit.jsonl).
    for fmt in ["json", "csv", "markdown", "html"] {
        let receipt_path = dir.join(format!("receipt.{fmt}"));
        let exp_file = Command::new(BIN)
            .args([
                "audit",
                "export",
                "--log",
                audit_log.to_str().unwrap(),
                "--format",
                fmt,
                "--output",
                receipt_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert_eq!(exp_file.status.code(), Some(0));
        assert!(exp_file.stdout.is_empty());
        let text = fs::read_to_string(&receipt_path).unwrap();
        for forbidden in forbidden_values {
            assert!(!text.contains(forbidden), "{fmt} file leaked plaintext");
        }
        assert!(!text.contains("DE89 3704 0044 0532 0130 00"));
        assert!(!text.contains("sk-ant-"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&receipt_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode, 0o600,
                "exported receipt must be owner-only 0o600, got {mode:#o}"
            );
        }
    }

    // 4. Tamper 1 byte -> verify, show and export MUST all fail closed
    let mut raw = fs::read_to_string(&audit_log).unwrap();
    raw = raw.replacen("blocked", "allowed", 1);
    fs::write(&audit_log, raw).unwrap();
    for sub in ["verify", "show", "export"] {
        let fail = Command::new(BIN)
            .args(["audit", sub, "--log", audit_log.to_str().unwrap()])
            .output()
            .unwrap();
        assert_eq!(
            fail.status.code(),
            Some(1),
            "audit {sub} must fail on tamper"
        );
    }

    // Every format must verify even records excluded by the export filter.
    for fmt in ["json", "csv", "markdown", "html"] {
        let output = dir.join(format!("tampered.{fmt}"));
        let fail = Command::new(BIN)
            .args([
                "audit",
                "export",
                "--log",
                audit_log.to_str().unwrap(),
                "--action",
                "redacted",
                "--format",
                fmt,
                "--output",
                output.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert_eq!(fail.status.code(), Some(1), "format={fmt}");
        assert!(fail.stdout.is_empty());
        assert!(!output.exists());
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn doctor_checks_loopback_audit_and_never_leaks_secrets() {
    let dir = temp_dir("doctor");
    let log = dir.join("audit.jsonl");
    let fake_anthropic_key = "sk-ant-api03-DoctorNeverLeakThisKey111111111111";
    let fake_openai_key = "sk-proj-DoctorNeverLeakThisOpenAiKey2222222222";
    let fake_proxy = "http://user:SecretProxyPass99@proxy.invalid:3128";

    // 1. Valid loopback configuration + secret redaction check (text & json)
    for fmt in ["text", "json"] {
        let out = Command::new(BIN)
            .args([
                "doctor",
                "--port",
                "8080",
                "--audit-log",
                log.to_str().unwrap(),
                "--no-probe",
                "--format",
                fmt,
            ])
            .env("ANTHROPIC_BASE_URL", "http://127.0.0.1:8080")
            .env("OPENAI_BASE_URL", "http://127.0.0.1:8080/v1")
            .env("ANTHROPIC_API_KEY", fake_anthropic_key)
            .env("OPENAI_API_KEY", fake_openai_key)
            .env("HTTP_PROXY", fake_proxy)
            .env("NO_PROXY", "127.0.0.1,localhost")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "format={fmt}");
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!combined.contains(fake_anthropic_key));
        assert!(!combined.contains(fake_openai_key));
        assert!(!combined.contains("SecretProxyPass99"));
        assert!(!combined.contains("proxy.invalid"));
    }

    // 2. 0.0.0.0 base URL fails
    let bad_url = Command::new(BIN)
        .args([
            "doctor",
            "--port",
            "8080",
            "--audit-log",
            log.to_str().unwrap(),
            "--no-probe",
        ])
        .env("ANTHROPIC_BASE_URL", "http://0.0.0.0:8080")
        .output()
        .unwrap();
    assert_eq!(bad_url.status.code(), Some(1));

    // 3. Broken audit log fails
    fs::write(&log, "corrupted\n").unwrap();
    let bad_log = Command::new(BIN)
        .args([
            "doctor",
            "--port",
            "8080",
            "--audit-log",
            log.to_str().unwrap(),
            "--no-probe",
        ])
        .env("ANTHROPIC_BASE_URL", "http://127.0.0.1:8080")
        .env("OPENAI_BASE_URL", "http://127.0.0.1:8080/v1")
        .output()
        .unwrap();
    assert_eq!(bad_log.status.code(), Some(1));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn env_and_run_cli_ergonomics_and_silent_bypass_warning() {
    // 1. `localshield env` renders loopback-only exports across shells and clients.
    let sh_out = Command::new(BIN)
        .args(["env", "-p", "9191"])
        .output()
        .unwrap();
    assert_eq!(sh_out.status.code(), Some(0));
    let sh_text = String::from_utf8(sh_out.stdout).unwrap();
    assert!(sh_text.contains("export ANTHROPIC_BASE_URL=\"http://127.0.0.1:9191\""));
    assert!(sh_text.contains("export OPENAI_BASE_URL=\"http://127.0.0.1:9191/v1\""));
    assert!(sh_text.contains("NO_PROXY"));

    let oc_out = Command::new(BIN)
        .args(["env", "--port=9191", "--client=opencode", "--shell=fish"])
        .output()
        .unwrap();
    assert_eq!(oc_out.status.code(), Some(0));
    let oc_text = String::from_utf8(oc_out.stdout).unwrap();
    assert!(oc_text.contains("set -gx OPENCODE_CONFIG_CONTENT '"));
    assert!(oc_text.contains("http://127.0.0.1:9191/v1"));
    assert!(oc_text.contains("opencode-go"));

    let ps_out = Command::new(BIN)
        .args(["env", "--shell", "powershell", "--client", "claude"])
        .output()
        .unwrap();
    assert_eq!(ps_out.status.code(), Some(0));
    let ps_text = String::from_utf8(ps_out.stdout).unwrap();
    assert!(ps_text.contains("$env:ANTHROPIC_BASE_URL = \"http://127.0.0.1:8080\""));
    assert!(!ps_text.contains("OPENAI_BASE_URL"));

    // BS-28: unknown flags with inline secret values must never echo the value.
    let bad_env = Command::new(BIN)
        .args(["env", "--mystery=NeverEchoSecret123"])
        .output()
        .unwrap();
    assert_eq!(bad_env.status.code(), Some(2));
    assert!(
        !String::from_utf8_lossy(&bad_env.stderr).contains("NeverEchoSecret123"),
        "unknown flag value leaked to stderr"
    );

    // 2. `localshield run` wrapping a command that sends 0 LLM requests must emit
    // a loud silent-bypass warning on stderr and propagate exit code 0.
    let dir = temp_dir("run-bypass-warn");
    let audit_log = dir.join("audit.jsonl");
    let run_out = Command::new(BIN)
        .args([
            "run",
            "--no-ner",
            "--secrets",
            "redact",
            "--audit-log",
            audit_log.to_str().unwrap(),
            "--",
            BIN,
            "--version",
        ])
        .output()
        .unwrap();
    assert_eq!(run_out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&run_out.stdout);
    let stderr = String::from_utf8_lossy(&run_out.stderr);
    assert!(stdout.contains("localshield "));
    assert!(
        stderr.contains("WARNING: 0 LLM requests passed through localshield"),
        "expected silent-bypass warning on stderr, got: {stderr}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn secrets_redact_mode_replaces_env_secret_one_way_over_prefixed_upstream() {
    let dir = temp_dir("secrets-redact");
    let audit_log = dir.join("audit.jsonl");

    // Mock upstream mounted under a path prefix (like https://opencode.ai/zen/go/v1)
    // that echoes whatever placeholder it receives back in the assistant message.
    let captured_bodies: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let bodies_clone = Arc::clone(&captured_bodies);
    let paths_clone = Arc::clone(&captured_paths);
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();

    let mock_app = Router::new().fallback(move |req: axum::extract::Request| {
        let bodies = Arc::clone(&bodies_clone);
        let paths = Arc::clone(&paths_clone);
        async move {
            let (parts, body) = req.into_parts();
            let raw = axum::body::to_bytes(body, 2 * 1024 * 1024).await.unwrap();
            let text = String::from_utf8(raw.to_vec()).unwrap();
            paths.lock().unwrap().push(parts.uri.to_string());
            bodies.lock().unwrap().push(text);
            (
                [("content-type", "application/json")],
                r#"{"output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"DB_PASSWORD is <ENV_SECRET_1>"}]}]}"#,
            )
        }
    });
    tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_app).await;
    });

    let upstream_prefixed = format!("http://{mock_addr}/zen/go/v1");
    let opts = StartOptions {
        port: 0,
        bind: "127.0.0.1".to_owned(),
        anthropic_upstream: upstream_prefixed.clone(),
        openai_upstream: upstream_prefixed,
        preset: Some(localshield_vault::PolicyPreset::DevStrict),
        secret_action: Some(localshield_core::Action::RedactOneWay),
        audit_log: Some(audit_log.clone()),
        session_id: "redact-test".to_owned(),
        quiet: true,
        anthropic_keychain: None,
        openai_keychain: None,
        keychain_service: localshield_vault::DEFAULT_KEYCHAIN_SERVICE.to_owned(),
    };
    let bound = start_bound(&opts)
        .await
        .expect("bind proxy with redact mode");
    let proxy_addr = bound.addr;
    tokio::spawn(async move {
        let _ = bound.server.serve().await;
    });

    let synthetic_secret = "Fixture-5afd79917657a453ee462cfda5708e7f";
    let request_body = serde_json::json!({
        "model": "gpt-5.6-luna",
        "prompt_cache_key": "ses_synthetic_e2e_0001",
        "input": [
            {
                "type": "function_call_output",
                "call_id": "call_read_env",
                "output": format!("# Password\nDB_PASSWORD={synthetic_secret}\n")
            }
        ]
    })
    .to_string();

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let res = client
        .post(format!("http://{proxy_addr}/v1/responses"))
        .header("content-type", "application/json")
        .header("x-opencode-session", "ses_synthetic_e2e_0001")
        .body(request_body)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let reply_text = res.text().await.unwrap();

    // 1. Upstream received ONLY the placeholder on `/zen/go/v1/responses`, NEVER the plaintext.
    let sent_path = captured_paths.lock().unwrap().pop().unwrap();
    let sent_body = captured_bodies.lock().unwrap().pop().unwrap();
    assert_eq!(sent_path, "/zen/go/v1/responses");
    assert!(
        sent_body.contains("<ENV_SECRET_1>"),
        "expected <ENV_SECRET_1> upstream, got: {sent_body}"
    );
    assert!(
        !sent_body.contains(synthetic_secret),
        "plaintext secret leaked upstream!"
    );

    // 2. Because secrets use RedactOneWay, the assistant reply MUST stay `<ENV_SECRET_1>`
    // and MUST NOT rehydrate the secret back into chat output!
    assert!(reply_text.contains("<ENV_SECRET_1>"));
    assert!(
        !reply_text.contains(synthetic_secret),
        "one-way secret must never be rehydrated into chat text!"
    );

    // 3. Audit log on disk has zero plaintext and valid hash chain.
    let raw_audit = fs::read_to_string(&audit_log).unwrap();
    assert!(!raw_audit.contains(synthetic_secret));
    assert!(raw_audit.contains("<ENV_SECRET_1>"));
    let verify = Command::new(BIN)
        .args(["audit", "verify", "--log", audit_log.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(verify.status.code(), Some(0));

    let _ = fs::remove_dir_all(&dir);
}
