//! Offline CLI & integration tests for P4.2 OS keychain subcommands, proxy/MCP flags,
//! doctor reporting, and zero-plaintext guarantees.
//! All credentials and payloads are 100% synthetic test fixtures.
#![cfg(test)]

use std::ffi::OsString;
use std::io::Cursor;
use std::net::Ipv4Addr;
use std::process::{Command as StdCommand, ExitCode};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use localshield_cli::args::{
    Command, DoctorOptions, KeychainSubcommand, OutputFormat, StartOptions, parse_args,
};
use localshield_cli::config::NerCliOverrides;
use localshield_cli::doctor::run_doctor;
use localshield_cli::keychain_cmd::run_with_store;
use localshield_cli::start::start_bound_with_keychain;
use localshield_core::SensitiveString;
use localshield_vault::{
    CredentialRef, CredentialStore, DEFAULT_KEYCHAIN_SERVICE, InMemoryKeychain, PolicyPreset,
};
use reqwest::Client;
use serde_json::{Value, json};
use tokio::net::TcpListener;

const BIN: &str = env!("CARGO_BIN_EXE_localshield");
const SYNTH_ANTHROPIC: &str = "sk-ant-api03-SYNTHETIC-CLI-KEYCHAIN-5551";
const SYNTH_OPENAI: &str = "sk-proj-SYNTHETIC-CLI-KEYCHAIN-5552";

fn os_args(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

#[test]
fn cli_parses_keychain_subcommands_and_rejects_bad_flags_and_refs() {
    assert_eq!(
        parse_args(&os_args(&["keychain", "set", "anthropic-api-key"])).unwrap(),
        Command::Keychain(KeychainSubcommand::Set {
            account: "anthropic-api-key".into(),
            service: DEFAULT_KEYCHAIN_SERVICE.into(),
        })
    );
    assert_eq!(
        parse_args(&os_args(&[
            "keychain",
            "status",
            "openai-api-key",
            "--service",
            "team.prod",
            "--format",
            "json"
        ]))
        .unwrap(),
        Command::Keychain(KeychainSubcommand::Status {
            account: "openai-api-key".into(),
            service: "team.prod".into(),
            format: OutputFormat::Json,
        })
    );
    assert_eq!(
        parse_args(&os_args(&["keychain", "delete", "keychain://svc/acc"])).unwrap(),
        Command::Keychain(KeychainSubcommand::Delete {
            account: "keychain://svc/acc".into(),
            service: DEFAULT_KEYCHAIN_SERVICE.into(),
        })
    );
    assert_eq!(
        parse_args(&os_args(&["keychain", "backend", "--format", "json"])).unwrap(),
        Command::Keychain(KeychainSubcommand::Backend {
            format: OutputFormat::Json,
        })
    );

    // Secrets are NEVER accepted as a CLI flag.
    assert!(parse_args(&os_args(&["keychain", "set", "acc", "--secret", "foo"])).is_err());
    assert!(parse_args(&os_args(&["keychain", "set", "-bad"])).is_err());
    assert!(parse_args(&os_args(&["keychain", "set", "file:///etc/passwd"])).is_err());
    assert!(parse_args(&os_args(&["keychain", "unknown"])).is_err());

    // `start` keychain flags.
    let parsed = parse_args(&os_args(&[
        "start",
        "--anthropic-keychain",
        "anthropic-api-key",
        "--openai-keychain",
        "keychain://team/openai",
        "--keychain-service",
        "localshield",
    ]))
    .unwrap();
    match parsed {
        Command::Start(opts, _) => {
            assert_eq!(
                opts.anthropic_keychain.as_deref(),
                Some("anthropic-api-key")
            );
            assert_eq!(
                opts.openai_keychain.as_deref(),
                Some("keychain://team/openai")
            );
            assert_eq!(opts.keychain_service, "localshield");
        }
        other => panic!("unexpected parsed command: {other:?}"),
    }

    // `mcp-wrap` and `mcp-proxy` keychain flags + validation.
    assert!(
        parse_args(&os_args(&[
            "mcp-wrap",
            "--keychain-env",
            "GITHUB_TOKEN=mcp-github",
            "--",
            "my-server"
        ]))
        .is_ok()
    );
    assert!(
        parse_args(&os_args(&[
            "mcp-wrap",
            "--keychain-env",
            "LD_PRELOAD=mcp-github",
            "--",
            "my-server"
        ]))
        .is_err()
    );
    assert!(
        parse_args(&os_args(&[
            "mcp-proxy",
            "--upstream",
            "https://mcp.example/mcp",
            "--upstream-auth-keychain",
            "mcp-remote",
            "--upstream-auth-header",
            "x-api-key"
        ]))
        .is_ok()
    );
    assert!(
        parse_args(&os_args(&[
            "mcp-proxy",
            "--upstream",
            "https://mcp.example/mcp",
            "--upstream-auth-header",
            "x-api-key"
        ]))
        .is_err()
    );
    assert!(
        parse_args(&os_args(&[
            "mcp-proxy",
            "--upstream",
            "https://mcp.example/mcp",
            "--upstream-auth-keychain",
            "mcp-remote",
            "--upstream-auth-header",
            "x-api-key",
            "--upstream-auth-raw"
        ]))
        .is_err()
    );
}

#[test]
fn keychain_subcommands_roundtrip_via_stdin_and_never_print_plaintext() {
    let store = InMemoryKeychain::new();

    // 1. Set from stdin (with trailing newline).
    let mut out = Vec::new();
    let code = run_with_store(
        &KeychainSubcommand::Set {
            account: "anthropic-api-key".into(),
            service: DEFAULT_KEYCHAIN_SERVICE.into(),
        },
        &store,
        Cursor::new(format!("{SYNTH_ANTHROPIC}\n")),
        &mut out,
    )
    .unwrap();
    assert_eq!(code, ExitCode::SUCCESS);
    let out_str = String::from_utf8(out).unwrap();
    assert!(out_str.contains("stored keychain://localshield/anthropic-api-key"));
    assert!(!out_str.contains(SYNTH_ANTHROPIC));

    // Verify stored value directly in store.
    let stored = store
        .get(&CredentialRef::for_account("anthropic-api-key").unwrap())
        .unwrap();
    assert_eq!(stored.expose(), SYNTH_ANTHROPIC);

    // 2. Status text & JSON (exit 0, no plaintext).
    let mut out = Vec::new();
    let code = run_with_store(
        &KeychainSubcommand::Status {
            account: "anthropic-api-key".into(),
            service: DEFAULT_KEYCHAIN_SERVICE.into(),
            format: OutputFormat::Text,
        },
        &store,
        Cursor::new(Vec::<u8>::new()),
        &mut out,
    )
    .unwrap();
    assert_eq!(code, ExitCode::SUCCESS);
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("present:"));
    assert!(!text.contains(SYNTH_ANTHROPIC));

    let mut out = Vec::new();
    let code = run_with_store(
        &KeychainSubcommand::Status {
            account: "anthropic-api-key".into(),
            service: DEFAULT_KEYCHAIN_SERVICE.into(),
            format: OutputFormat::Json,
        },
        &store,
        Cursor::new(Vec::<u8>::new()),
        &mut out,
    )
    .unwrap();
    assert_eq!(code, ExitCode::SUCCESS);
    let json_text = String::from_utf8(out).unwrap();
    assert!(!json_text.contains(SYNTH_ANTHROPIC));
    let parsed: Value = serde_json::from_str(&json_text).unwrap();
    assert_eq!(parsed["present"], true);
    assert_eq!(parsed["backend"], "in-memory");

    // 3. Delete (exit 0), then status (exit 1), then delete again (exit 1).
    let mut out = Vec::new();
    assert_eq!(
        run_with_store(
            &KeychainSubcommand::Delete {
                account: "anthropic-api-key".into(),
                service: DEFAULT_KEYCHAIN_SERVICE.into(),
            },
            &store,
            Cursor::new(Vec::<u8>::new()),
            &mut out,
        )
        .unwrap(),
        ExitCode::SUCCESS
    );

    let mut out = Vec::new();
    assert_eq!(
        run_with_store(
            &KeychainSubcommand::Status {
                account: "anthropic-api-key".into(),
                service: DEFAULT_KEYCHAIN_SERVICE.into(),
                format: OutputFormat::Text,
            },
            &store,
            Cursor::new(Vec::<u8>::new()),
            &mut out,
        )
        .unwrap(),
        ExitCode::from(1)
    );

    let mut out = Vec::new();
    assert_eq!(
        run_with_store(
            &KeychainSubcommand::Delete {
                account: "anthropic-api-key".into(),
                service: DEFAULT_KEYCHAIN_SERVICE.into(),
            },
            &store,
            Cursor::new(Vec::<u8>::new()),
            &mut out,
        )
        .unwrap(),
        ExitCode::from(1)
    );

    // 4. Reject empty / CRLF stdin fail-closed.
    let mut out = Vec::new();
    assert!(
        run_with_store(
            &KeychainSubcommand::Set {
                account: "bad".into(),
                service: DEFAULT_KEYCHAIN_SERVICE.into(),
            },
            &store,
            Cursor::new(b""),
            &mut out,
        )
        .is_err()
    );
    assert!(
        run_with_store(
            &KeychainSubcommand::Set {
                account: "bad".into(),
                service: DEFAULT_KEYCHAIN_SERVICE.into(),
            },
            &store,
            Cursor::new(b"line1\nline2\n"),
            &mut out,
        )
        .is_err()
    );

    // 5. Backend health report (JSON).
    let mut out = Vec::new();
    let code = run_with_store(
        &KeychainSubcommand::Backend {
            format: OutputFormat::Json,
        },
        &store,
        Cursor::new(Vec::<u8>::new()),
        &mut out,
    )
    .unwrap();
    assert_eq!(code, ExitCode::SUCCESS);
    let parsed: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(parsed["backend"], "in-memory");
    assert_eq!(parsed["available"], true);
}

#[tokio::test]
async fn start_bound_with_keychain_preflights_fail_closed_and_injects_keys() {
    let dir = std::env::temp_dir().join(format!(
        "localshield-cli-keychain-e2e-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let audit_log = dir.join("audit.jsonl");

    type CapturedHeaders = Arc<Mutex<Vec<(Option<String>, Option<String>)>>>;
    let captured_headers: CapturedHeaders = Arc::new(Mutex::new(Vec::new()));
    let state = Arc::clone(&captured_headers);
    let app = Router::new().fallback(move |req: Request| {
        let state = Arc::clone(&state);
        async move {
            let x_api_key = req
                .headers()
                .get("x-api-key")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let auth = req
                .headers()
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            state.lock().unwrap().push((x_api_key, auth));
            let body = if req.uri().path() == "/v1/messages" {
                json!({"id": "m1", "type": "message", "role": "assistant", "content": [{"type": "text", "text": "ok"}]})
            } else {
                json!({"id": "r1", "object": "response", "output": [{"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "ok"}]}]})
            };
            (
                StatusCode::OK,
                [("content-type", "application/json")],
                body.to_string(),
            )
                .into_response()
        }
    });
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mock_origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let store = Arc::new(InMemoryKeychain::new());
    let opts = StartOptions {
        port: 0,
        bind: "127.0.0.1".into(),
        anthropic_upstream: mock_origin.clone(),
        openai_upstream: mock_origin,
        preset: Some(PolicyPreset::DevStrict),
        audit_log: Some(audit_log.clone()),
        session_id: "cli-keychain-sess".into(),
        quiet: true,
        anthropic_keychain: Some("anthropic-api-key".into()),
        openai_keychain: Some("openai-api-key".into()),
        keychain_service: DEFAULT_KEYCHAIN_SERVICE.into(),
        ..StartOptions::default()
    };
    let ner_off = NerCliOverrides {
        enabled: Some(false),
        ..NerCliOverrides::default()
    };

    // 1. Missing credentials -> fails closed BEFORE binding socket!
    let err = start_bound_with_keychain(&opts, &ner_off, store.clone())
        .await
        .unwrap_err();
    assert!(err.contains("keychain preflight failed"), "{err}");

    // 2. Populate keychain -> binds cleanly on 127.0.0.1 and injects keys.
    store
        .set(
            &CredentialRef::for_account("anthropic-api-key").unwrap(),
            &SensitiveString::new(SYNTH_ANTHROPIC),
        )
        .unwrap();
    store
        .set(
            &CredentialRef::for_account("openai-api-key").unwrap(),
            &SensitiveString::new(SYNTH_OPENAI),
        )
        .unwrap();

    let bound = start_bound_with_keychain(&opts, &ner_off, store)
        .await
        .unwrap();
    assert_eq!(bound.addr.ip(), Ipv4Addr::LOCALHOST);
    let proxy_origin = format!("http://{}", bound.addr);
    tokio::spawn(bound.server.serve());

    let client = Client::builder().no_proxy().build().unwrap();
    let r1 = client
        .post(format!("{proxy_origin}/v1/messages"))
        .header("content-type", "application/json")
        .header("x-api-key", "dummy-placeholder")
        .body(r#"{"model":"claude-test","max_tokens":16,"stream":false,"messages":[{"role":"user","content":"hi"}]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);

    let r2 = client
        .post(format!("{proxy_origin}/v1/responses"))
        .header("content-type", "application/json")
        .header("authorization", "Bearer dummy-placeholder")
        .body(r#"{"model":"gpt-test","stream":false,"input":"hi"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);

    let seen = captured_headers.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].0.as_deref(), Some(SYNTH_ANTHROPIC));
    assert_eq!(seen[0].1, None);
    assert_eq!(
        seen[1].1.as_deref(),
        Some(format!("Bearer {SYNTH_OPENAI}").as_str())
    );

    let audit_content = std::fs::read_to_string(&audit_log).unwrap();
    assert!(!audit_content.contains(SYNTH_ANTHROPIC));
    assert!(!audit_content.contains(SYNTH_OPENAI));
    localshield_audit::verify_file(&audit_log).unwrap();

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn doctor_and_cli_binary_report_keychain_check_without_plaintext() {
    let report = run_doctor(&DoctorOptions {
        no_probe: true,
        ..DoctorOptions::default()
    });
    assert!(
        report.checks.iter().any(|c| c.name == "os_keychain"),
        "doctor must include os_keychain check"
    );

    let help = StdCommand::new(BIN)
        .args(["keychain", "--help"])
        .output()
        .unwrap();
    assert!(help.status.success());
    let stdout = String::from_utf8(help.stdout).unwrap();
    assert!(stdout.contains("localshield keychain"));
    assert!(stdout.contains("never via argv"));
}
