//! Pre-ship regression tests for the bundled CLI package:
//! BS-12 (`keychain set` TTY), BS-14 (`scan` oversized binaries), BS-27 (`doctor`
//! strict URL/proxy/policy checks), BS-28 (`--flag=value`, flag diagnostics,
//! incompatible-flag rejection), BS-36 (whitespace home variables, Windows help).
//! All fixtures are 100% synthetic and run 100% offline on CPU.
#![cfg(test)]

use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;
use std::process::Command as StdCommand;
#[cfg(target_os = "linux")]
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(unix)]
use std::time::Duration;

use localshield_audit::ExportFormat;
use localshield_cli::args::{
    AuditSubcommand, Command, KeychainSubcommand, OutputFormat, parse_args,
};
use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_localshield");

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(1);

fn temp_root(label: &str) -> PathBuf {
    let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "localshield-pre-ship-{}-{id}-{nonce}-{label}",
        std::process::id()
    ));
    fs::create_dir(&dir).unwrap();
    dir
}

fn os_args(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

fn combined(out: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[test]
#[cfg(target_os = "linux")]
fn linux_can_delete_an_entry_larger_than_the_helper_output_limit() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp_root("corrupt-secret-service");
    let tool = dir.join("secret-tool");
    fs::write(
        &tool,
        r#"#!/bin/sh
case "$1" in
    lookup) /usr/bin/head -c 70000 /dev/zero ;;
    clear) : > cleared ;;
    *) exit 2 ;;
esac
"#,
    )
    .unwrap();
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o700)).unwrap();
    for (action, expected) in [("status", 2), ("delete", 0)] {
        let out = StdCommand::new(BIN)
            .current_dir(&dir)
            .env("PATH", &dir)
            .env("DBUS_SESSION_BUS_ADDRESS", "synthetic")
            .args(["keychain", action, "synthetic"])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(expected),
            "{action}: {}",
            combined(&out)
        );
        assert_eq!(dir.join("cleared").exists(), action == "delete");
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn expired_audit_stage_cannot_append_after_another_writer_unlocks() {
    use localshield_audit::{JsonlAuditSink, verify_file};
    use localshield_cli::start::{LiveAuditSink, LiveCounters};
    use localshield_core::{AuditSink, Gate, PipelineStage, ScanInput, SessionId, ShieldError};
    use localshield_detector::Stage1Detector;
    use localshield_vault::{
        FailClosedPipeline, InMemoryVault, PipelineRequest, RulePolicyEngine, StageBudgets,
    };
    use std::sync::Arc;
    use std::time::Duration;

    let dir = temp_root("audit-timeout");
    let path = dir.join("synthetic.jsonl");
    let counters = Arc::new(LiveCounters::default());
    let sink = Arc::new(LiveAuditSink::new(
        Arc::new(JsonlAuditSink::open(&path).unwrap()),
        counters.clone(),
        true,
    ));
    let session = SessionId::new("synthetic").unwrap();
    let request = PipelineRequest::new(&session, ScanInput::new("ok", Gate::UserPrompt));
    let pipeline = FailClosedPipeline::new(
        vec![Arc::new(Stage1Detector::default())],
        Arc::new(RulePolicyEngine::default()),
        Arc::new(InMemoryVault::new()),
    )
    .unwrap()
    .with_audit(sink.clone())
    .with_budgets(StageBudgets::uniform(Duration::from_millis(100)))
    .with_hard_timeouts(true);
    let writer = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    fs2::FileExt::lock_exclusive(&writer).unwrap();
    let result = pipeline.record_allowed(&request, 0);
    assert!(matches!(
        result,
        Err(ShieldError::Timeout {
            stage: PipelineStage::Audit,
            ..
        })
    ));
    fs2::FileExt::unlock(&writer).unwrap();
    // Flush must wait for the pending append's mutex. A cancelled event
    // must not reach either durable storage or the live counter.
    sink.flush().unwrap();
    assert_eq!(verify_file(&path).unwrap().record_count, 0);
    assert_eq!(counters.allowed.load(Ordering::Acquire), 0);
    // The short deadline only forces cancellation while the writer holds the lock.
    let pipeline = pipeline.with_budgets(StageBudgets::default());
    pipeline.record_allowed(&request, 0).unwrap();
    assert_eq!(counters.allowed.load(Ordering::Acquire), 1);
    assert_eq!(verify_file(&path).unwrap().record_count, 1);
    drop((writer, pipeline, sink));
    fs::remove_dir_all(dir).unwrap();
}

// ---------------------------------------------------------------------------
// BS-12 — `localshield keychain set` must never hang on an interactive TTY.
// ---------------------------------------------------------------------------

/// `script` runs the CLI with a real PTY (so `is_terminal()` is `true`); `timeout`
/// bounds the run so the unfixed hanging behaviour fails the test instead of
/// blocking it. Stdin is `/dev/null` so no secret is ever typed or echoed.
#[test]
#[cfg(target_os = "linux")]
fn bs_12_keychain_set_exits_immediately_on_tty_with_pipe_hint() {
    let out = StdCommand::new("timeout")
        .args(["5", "script", "-qec"])
        .env("SHIELD_FIXTURE_BIN", BIN)
        .arg(r#""$SHIELD_FIXTURE_BIN" keychain set synth-tty-probe-account"#)
        .arg("/dev/null")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let text = combined(&out);
    assert_eq!(
        out.status.code(),
        Some(2),
        "`keychain set` on a TTY must exit immediately with code 2; output: {text}"
    );
    assert!(
        text.contains("printf '%s'") && text.contains("localshield keychain set"),
        "TTY rejection must print a pipe hint instead of waiting for input; output: {text}"
    );
    assert!(
        !text.contains("sk-ant-"),
        "no secret plaintext may appear on the terminal; output: {text}"
    );
}

// ---------------------------------------------------------------------------
// BS-14 — `localshield scan <dir>` must skip oversized binaries fail-safe.
// ---------------------------------------------------------------------------

#[test]
fn bs_14_scan_skips_oversized_binaries_but_fails_closed_on_oversized_text() {
    let root = temp_root("bs14");
    let config = root.join("config");
    fs::create_dir_all(&config).unwrap();

    let project = root.join("project");
    fs::create_dir_all(&project).unwrap();
    fs::write(
        project.join("clean.txt"),
        "fn add(a: i32, b: i32) -> i32 { a + b }\n",
    )
    .unwrap();
    // Oversized binary assets (NUL byte / invalid UTF-8, each > 4 MiB default limit).
    let mut nul_blob = vec![0x41u8; 5 * 1024 * 1024 + 7];
    nul_blob[0] = 0;
    fs::write(project.join("blob.bin"), &nul_blob).unwrap();
    fs::write(
        project.join("invalid.utf8"),
        vec![0xffu8; 5 * 1024 * 1024 + 3],
    )
    .unwrap();

    let scan = |target: &str, extra: &[&str]| {
        let mut args = vec!["scan".to_owned(), target.to_owned()];
        args.extend(extra.iter().map(|s| (*s).to_owned()));
        StdCommand::new(BIN)
            .env("XDG_CONFIG_HOME", &config)
            .env("HOME", &root)
            .current_dir(&project)
            .args(&args)
            .output()
            .unwrap()
    };

    // 1. Directory scan: oversized binaries are counted as skipped, clean text is
    //    scanned, and the whole run succeeds instead of aborting with exit 2.
    let out = scan(project.to_str().unwrap(), &["--no-ner", "--format", "json"]);
    let text = combined(&out);
    assert_eq!(
        out.status.code(),
        Some(0),
        "oversized binaries must not abort the scan; output: {text}"
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["skipped_binary"], 2);
    assert_eq!(report["files_scanned"], 1);
    assert_eq!(report["total_findings"], 0);

    // 2. Oversized text files still fail closed on the size limit.
    let big_text = root.join("big.txt");
    fs::write(&big_text, "a".repeat(5 * 1024 * 1024 + 5)).unwrap();
    let out = scan(big_text.to_str().unwrap(), &["--no-ner"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--max-file-bytes"),
        "oversized text must fail closed with the size limit; output: {}",
        combined(&out)
    );

    // 3. A file cut mid-UTF-8-character at the read boundary must not be
    //    misclassified as binary: the size guard still fails closed.
    let boundary = root.join("boundary.txt");
    fs::write(&boundary, [b'a', b'a', b'a', b'a', 0xc3, b'x']).unwrap();
    let out = scan(
        boundary.to_str().unwrap(),
        &["--no-ner", "--max-file-bytes", "4"],
    );
    assert_eq!(
        out.status.code(),
        Some(2),
        "truncated UTF-8 tail must stay fail-closed on size; output: {}",
        combined(&out)
    );
    fs::write(&boundary, "aaaaé").unwrap();
    let out = scan(
        boundary.to_str().unwrap(),
        &["--no-ner", "--max-file-bytes", "4"],
    );
    assert_eq!(out.status.code(), Some(2), "valid UTF-8 is oversized text");

    // 4. Small files ending mid-UTF-8-character remain skipped as binary.
    let invalid_tail = root.join("invalid-tail.txt");
    fs::write(&invalid_tail, [b'a', b'b', b'c', 0xc3]).unwrap();
    let out = scan(
        invalid_tail.to_str().unwrap(),
        &["--no-ner", "--format", "json"],
    );
    assert_eq!(out.status.code(), Some(0));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["skipped_binary"], 1);
    assert_eq!(report["files_scanned"], 0);

    let _ = fs::remove_dir_all(&root);
}

// ---------------------------------------------------------------------------
// BS-27 — `localshield doctor` strict base URL, NO_PROXY and policy checks.
// ---------------------------------------------------------------------------

fn doctor_check_status(report: &Value, name: &str) -> String {
    report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .map(|c| c["status"].as_str().unwrap().to_owned())
        .unwrap_or_else(|| panic!("doctor report is missing the `{name}` check"))
}

#[test]
fn bs_27_doctor_fails_on_hostile_urls_wrong_paths_and_broken_policies() {
    let root = temp_root("bs27");
    let config = root.join("config");
    let home = root.join("home");
    let project = root.join("project");
    fs::create_dir_all(config.join("localshield")).unwrap();
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&project).unwrap();
    let audit_log = root.join("audit.jsonl");
    let policy_toml = config.join("localshield").join("policy.toml");

    let doctor = |envs: &[(&str, &str)]| {
        let mut cmd = StdCommand::new(BIN);
        cmd.env("XDG_CONFIG_HOME", &config)
            .env("HOME", &home)
            .env_remove("USERPROFILE")
            .env_remove("LOCALAPPDATA")
            .env_remove("XDG_DATA_HOME")
            .env_remove("LOCALSHIELD_AUDIT_LOG")
            .env_remove("LOCALSHIELD_REQUIRE_TEAM")
            .env_remove("ANTHROPIC_BASE_URL")
            .env_remove("OPENAI_BASE_URL")
            .env_remove("HTTP_PROXY")
            .env_remove("HTTPS_PROXY")
            .env_remove("ALL_PROXY")
            .env_remove("http_proxy")
            .env_remove("https_proxy")
            .env_remove("all_proxy")
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .current_dir(&project)
            .args([
                "doctor",
                "--no-probe",
                "--port",
                "8080",
                "--format",
                "json",
                "--audit-log",
            ])
            .arg(&audit_log);
        for (key, value) in envs {
            cmd.env(key, value);
        }
        cmd.output().unwrap()
    };

    // 1. BS-27 repro environment must not pass: userinfo trick, missing `/v1`
    //    and `NO_PROXY=localhost` (which does not bypass the IP literal).
    let out = doctor(&[
        (
            "ANTHROPIC_BASE_URL",
            "http://127.0.0.1:8080@attacker.invalid",
        ),
        ("OPENAI_BASE_URL", "http://127.0.0.1:8080"),
        ("HTTP_PROXY", "http://proxy.invalid:3128"),
        ("NO_PROXY", "localhost"),
    ]);
    assert_ne!(
        out.status.code(),
        Some(0),
        "doctor must not give a green light for the BS-27 repro env; output: {}",
        combined(&out)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doctor_check_status(&report, "ANTHROPIC_BASE_URL"), "fail");
    assert_eq!(doctor_check_status(&report, "OPENAI_BASE_URL"), "fail");
    assert_ne!(doctor_check_status(&report, "proxy_env"), "ok");

    // 2. Correct loopback configuration still passes.
    let out = doctor(&[
        ("ANTHROPIC_BASE_URL", "http://127.0.0.1:8080"),
        ("OPENAI_BASE_URL", "http://127.0.0.1:8080/v1"),
        ("HTTP_PROXY", "http://proxy.invalid:3128"),
        ("NO_PROXY", "127.0.0.1"),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "valid loopback setup must pass; output: {}",
        combined(&out)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doctor_check_status(&report, "ANTHROPIC_BASE_URL"), "ok");
    assert_eq!(doctor_check_status(&report, "OPENAI_BASE_URL"), "ok");
    assert_eq!(doctor_check_status(&report, "proxy_env"), "ok");

    for wrong in [
        "http://localhost:8080/v1",
        "http://127.0.0.1:8081/v1",
        "http://127.0.0.1:8080/SYNTH-PRIVATE/../v1",
        "http://127.0.0.1:8080/v1?query=SYNTH-PRIVATE",
        "http://127.0.0.1:8080/v1#SYNTH-PRIVATE",
        "http://@127.0.0.1:8080/v1",
        "http://127.1:8080/v1",
    ] {
        let out = doctor(&[("OPENAI_BASE_URL", wrong)]);
        assert!(!combined(&out).contains("SYNTH-PRIVATE"));
        assert_eq!(out.status.code(), Some(1), "accepted {wrong}");
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(doctor_check_status(&report, "OPENAI_BASE_URL"), "fail");
    }

    #[cfg(unix)]
    for bypass in ["127.0.0.0/8", "*", "localhost, 127.0.0.1"] {
        let out = doctor(&[
            ("HTTP_PROXY", "http://proxy.invalid:3128"),
            ("NO_PROXY", "  "),
            ("no_proxy", bypass),
        ]);
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(doctor_check_status(&report, "proxy_env"), "ok");
    }

    // 3. Invalid global policy.toml must fail the checkup (`start` would exit 2).
    fs::write(&policy_toml, "preset = [[[").unwrap();
    let out = doctor(&[]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "invalid global policy must fail doctor; output: {}",
        combined(&out)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doctor_check_status(&report, "policy_config"), "fail");

    // 4. Required but missing team policy must fail the checkup.
    fs::remove_file(&policy_toml).unwrap();
    let out = doctor(&[("LOCALSHIELD_REQUIRE_TEAM", "1")]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "missing required team policy must fail doctor; output: {}",
        combined(&out)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doctor_check_status(&report, "policy_config"), "fail");

    // 5. A clean policy loads through the same path as `start`.
    fs::write(&policy_toml, "preset = \"dach-kmu-dsgvo\"\n").unwrap();
    let out = doctor(&[]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "clean policy must pass doctor; output: {}",
        combined(&out)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doctor_check_status(&report, "policy_config"), "ok");

    let _ = fs::remove_dir_all(&root);
}

// ---------------------------------------------------------------------------
// BS-28 — `--flag=value` syntax, flag-name diagnostics, incompatible flags.
// ---------------------------------------------------------------------------

#[test]
fn bs_28_cli_supports_flag_value_syntax_across_all_subcommands() {
    // `start --port=8080 --quiet`
    match parse_args(&os_args(&["start", "--port=8080", "--quiet"])).unwrap() {
        Command::Start(opts, _) => {
            assert_eq!(opts.port, 8080);
            assert!(opts.quiet);
        }
        other => panic!("unexpected command: {other:?}"),
    }
    // Separate-value form keeps working.
    match parse_args(&os_args(&["start", "--port", "8081"])).unwrap() {
        Command::Start(opts, _) => assert_eq!(opts.port, 8081),
        other => panic!("unexpected command: {other:?}"),
    }

    // `scan - --format=json --no-ner`
    match parse_args(&os_args(&["scan", "-", "--format=json", "--no-ner"])).unwrap() {
        Command::Scan(opts) => {
            assert_eq!(opts.format, OutputFormat::Json);
            assert_eq!(opts.ner.enabled, Some(false));
        }
        other => panic!("unexpected command: {other:?}"),
    }

    // `doctor --port=9090 --no-probe`
    match parse_args(&os_args(&["doctor", "--port=9090", "--no-probe"])).unwrap() {
        Command::Doctor(opts) => {
            assert_eq!(opts.port, 9090);
            assert!(opts.no_probe);
        }
        other => panic!("unexpected command: {other:?}"),
    }

    // `keychain status <account> --service=... --format=json`
    match parse_args(&os_args(&[
        "keychain",
        "status",
        "synth-account",
        "--service=team.prod",
        "--format=json",
    ]))
    .unwrap()
    {
        Command::Keychain(KeychainSubcommand::Status {
            service, format, ..
        }) => {
            assert_eq!(service, "team.prod");
            assert_eq!(format, OutputFormat::Json);
        }
        other => panic!("unexpected command: {other:?}"),
    }

    // `audit export --log=... --format=html --output=...`
    match parse_args(&os_args(&[
        "audit",
        "export",
        "--log=scan.jsonl",
        "--format=html",
        "--output=receipt.html",
    ]))
    .unwrap()
    {
        Command::Audit(AuditSubcommand::Export {
            log,
            format,
            output,
            ..
        }) => {
            assert_eq!(log, Some(PathBuf::from("scan.jsonl")));
            assert_eq!(format, ExportFormat::Html);
            assert_eq!(output, Some(PathBuf::from("receipt.html")));
        }
        other => panic!("unexpected command: {other:?}"),
    }

    // `mcp-proxy --upstream=... --port=9099`
    assert!(
        parse_args(&os_args(&[
            "mcp-proxy",
            "--upstream=https://mcp.invalid/mcp",
            "--port=9099"
        ]))
        .is_ok()
    );

    // Value flags accept values that themselves contain `=` (split at first `=` only).
    assert!(
        parse_args(&os_args(&[
            "mcp-wrap",
            "--keychain-env=SYNTH_TOKEN=synthetic-ref",
            "--",
            "synth-server"
        ]))
        .is_ok()
    );
}

#[test]
fn bs_28_unknown_flags_are_named_without_leaking_values() {
    for args in [
        &["audit", "verify", "SYNTH-PRIVATE"][..],
        &["audit", "show", "-x=SYNTH-PRIVATE"],
        &["audit", "verify", "--bad\nSYNTH-PRIVATE"],
        &["mcp-wrap", "SYNTH-PRIVATE"],
        &["mcp-proxy", "SYNTH-PRIVATE"],
    ] {
        let err = parse_args(&os_args(args)).unwrap_err();
        assert!(!err.contains("SYNTH-PRIVATE"), "echoed an unexpected value");
    }
    let err = parse_args(&os_args(&["start", "--portt=9999"])).unwrap_err();
    assert!(err.contains("--portt"), "error must name the flag: {err}");
    assert!(
        !err.contains("9999"),
        "error must not leak the value: {err}"
    );

    let err = parse_args(&os_args(&["scan", "x", "--synthflag=SYNTH-SECRET-VALUE"])).unwrap_err();
    assert!(
        err.contains("--synthflag"),
        "error must name the flag: {err}"
    );
    assert!(
        !err.contains("SYNTH-SECRET-VALUE"),
        "error must not leak the value: {err}"
    );

    let err = parse_args(&os_args(&["doctor", "--synthopt=SYNTH-VALUE"])).unwrap_err();
    assert!(
        err.contains("--synthopt"),
        "error must name the flag: {err}"
    );
    assert!(
        !err.contains("SYNTH-VALUE"),
        "error must not leak the value: {err}"
    );

    let err = parse_args(&os_args(&[
        "keychain",
        "set",
        "synth-account",
        "--synthflag=SYNTH-VALUE",
    ]))
    .unwrap_err();
    assert!(
        err.contains("--synthflag"),
        "error must name the flag: {err}"
    );
    assert!(
        !err.contains("SYNTH-VALUE"),
        "error must not leak the value: {err}"
    );

    // Mirrors the mcp_e2e zero-echo guarantee: unknown MCP args are sanitized to
    // the flag-name characters only.
    let err = parse_args(&os_args(&["mcp-wrap", "--synthetic@fixture.example"])).unwrap_err();
    assert!(
        err.contains("--synthetic"),
        "error must name the flag: {err}"
    );
    assert!(
        !err.contains("fixture.example"),
        "error must not echo arbitrary argument bytes: {err}"
    );
}

#[test]
fn bs_28_boolean_flags_reject_inline_values() {
    for bad in [
        &["start", "--quiet=1"][..],
        &["scan", "-", "--no-ner=true"][..],
        &["doctor", "--no-probe=x"][..],
        &[
            "mcp-proxy",
            "--upstream=https://mcp.invalid/mcp",
            "--upstream-auth-raw=1",
        ][..],
        &["mcp-wrap", "--quiet=yes", "--", "synth-server"][..],
    ] {
        let err = parse_args(&os_args(bad)).unwrap_err();
        assert!(
            err.contains("does not take a value"),
            "boolean flags must reject `=value`: {err}"
        );
    }
}

#[test]
fn bs_28_incompatible_flags_fail_closed_per_subcommand() {
    // `audit verify` supports neither export nor filter flags.
    for bad in [
        &["audit", "verify", "--format", "html"][..],
        &["audit", "verify", "--log", "x.jsonl", "--limit", "5"][..],
        &["audit", "verify", "--log=x.jsonl", "--output=o.html"][..],
        &["audit", "verify", "--gate", "user_prompt"][..],
        &["audit", "show", "--format", "json"][..],
        &["audit", "show", "--output", "o.html"][..],
        &["audit", "--format", "html", "--output", "o.html"][..],
    ] {
        let err = parse_args(&os_args(bad)).unwrap_err();
        assert!(
            err.contains("--format")
                || err.contains("--output")
                || err.contains("--limit")
                || err.contains("--gate"),
            "incompatible flags must be rejected by name: {err}"
        );
    }

    // `keychain backend` has no service namespace.
    let err = parse_args(&os_args(&["keychain", "backend", "--service", "foo"])).unwrap_err();
    assert!(
        err.contains("--service"),
        "`keychain backend --service` must be rejected: {err}"
    );
    let err = parse_args(&os_args(&["keychain", "backend", "--service=foo"])).unwrap_err();
    assert!(
        err.contains("--service"),
        "`keychain backend --service=foo` must be rejected: {err}"
    );

    // Mode-specific MCP flags.
    let err = parse_args(&os_args(&[
        "mcp-proxy",
        "--keychain-env=X=y",
        "--upstream",
        "https://mcp.invalid/mcp",
    ]))
    .unwrap_err();
    assert!(
        err.contains("--keychain-env"),
        "mcp-proxy must reject wrap-only flags: {err}"
    );
    let err = parse_args(&os_args(&["mcp-wrap", "--port=9099", "--", "x"])).unwrap_err();
    assert!(
        err.contains("--port"),
        "mcp-wrap must reject proxy-only flags: {err}"
    );
}

#[test]
fn bs_28_audit_verify_binary_rejects_export_flags_instead_of_ignoring_them() {
    let root = temp_root("bs28-audit");
    let log = root.join("empty.jsonl");
    let receipt = root.join("receipt.html");
    fs::write(&log, "").unwrap();

    let out = StdCommand::new(BIN)
        .args(["audit", "verify", "--log"])
        .arg(&log)
        .args(["--format", "html", "--output"])
        .arg(&receipt)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(2),
        "audit verify must reject export-only flags with exit 2; output: {}",
        combined(&out)
    );
    assert!(
        !receipt.exists(),
        "rejected flags must not silently produce export files"
    );
    let _ = fs::remove_dir_all(&root);
}

/// `--flag=value` must be split before the `--` separator, while the child argv
/// after `--` stays verbatim (no splitting, no flag interpretation).
#[test]
#[cfg(unix)]
fn bs_28_mcp_wrap_splits_flags_but_keeps_child_argv_verbatim() {
    let root = temp_root("bs28-mcp");
    fs::create_dir_all(root.join("config")).unwrap();
    let args_file = root.join("child-args.txt");
    let audit = root.join("audit.jsonl");
    let recorder = format!("printf '%s\\n' \"$@\" > '{}'", args_file.display());

    let out = StdCommand::new(BIN)
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("HOME", &root)
        .current_dir(&root)
        .args([
            "mcp-wrap",
            "--quiet",
            &format!("--audit-log={}", audit.display()),
            "--",
        ])
        .args(["/bin/sh", "-c", &recorder, "sh", "--flag=value", "plain"])
        .output()
        .unwrap();

    // The child is not an MCP server, so the wrapper exit code is irrelevant;
    // what matters is the verbatim child argv recorded by the child itself.
    let mut recorded = String::new();
    for _ in 0..500 {
        if let Ok(text) = fs::read_to_string(&args_file) {
            recorded = text;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        recorded,
        "--flag=value\nplain\n",
        "child argv after `--` must stay verbatim; wrapper output: {}",
        combined(&out)
    );
    let _ = fs::remove_dir_all(&root);
}

// ---------------------------------------------------------------------------
// BS-36 — whitespace-only home variables and documented Windows policy path.
// ---------------------------------------------------------------------------

#[test]
fn bs_36_whitespace_only_xdg_config_home_falls_back_to_home() {
    let root = temp_root("bs36");
    let config = root.join("config");
    let home = root.join("home");
    let project = root.join("project");
    fs::create_dir_all(&config).unwrap();
    fs::create_dir_all(home.join(".config/localshield")).unwrap();
    fs::create_dir_all(&project).unwrap();
    fs::write(project.join("clean.txt"), "fn main() {}\n").unwrap();
    // Invalid global policy under HOME must be honored once XDG is whitespace-only.
    fs::write(home.join(".config/localshield/policy.toml"), "preset = [[[").unwrap();

    let out = StdCommand::new(BIN)
        .env("XDG_CONFIG_HOME", "   ")
        .env("HOME", &home)
        .env_remove("USERPROFILE")
        .env_remove("LOCALAPPDATA")
        .current_dir(&project)
        .args(["scan", "clean.txt", "--no-ner"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(2),
        "whitespace-only XDG_CONFIG_HOME must not shadow HOME; output: {}",
        combined(&out)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("global policy"),
        "the HOME policy.toml must be the one loaded; output: {}",
        combined(&out)
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn bs_36_help_documents_windows_policy_path() {
    for cmd in ["start", "scan"] {
        let out = StdCommand::new(BIN).args([cmd, "--help"]).output().unwrap();
        assert!(out.status.success());
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(
            stdout.contains("%USERPROFILE%"),
            "{cmd} --help must document the Windows policy.toml path (BS-36)"
        );
    }
}

#[test]
fn bs_35_unsupported_loopback_addresses_are_explained_accurately() {
    for raw in ["::1", "[::1]", "127.0.0.2"] {
        let error = localshield_cli::start::validate_bind_addr(raw).unwrap_err();
        assert!(
            error.contains("only 127.0.0.1 is supported"),
            "{raw}: {error}"
        );
        assert!(!error.contains("non-loopback"));
    }
    assert!(
        localshield_cli::start::validate_bind_addr("0.0.0.0")
            .unwrap_err()
            .contains("non-loopback")
    );
}

#[test]
fn bs_36_userprofile_resolves_audit_log_when_data_home_variables_are_blank() {
    let dir = temp_root("bs36-audit");
    let log = dir
        .join(".local")
        .join("share")
        .join("localshield")
        .join("audit.jsonl");
    fs::create_dir_all(log.parent().unwrap()).unwrap();
    fs::write(&log, "").unwrap();
    let out = StdCommand::new(BIN)
        .env("XDG_DATA_HOME", "   ")
        .env("LOCALSHIELD_AUDIT_LOG", "")
        .env("LOCALAPPDATA", "   ")
        .env("HOME", "   ")
        .env("USERPROFILE", &dir)
        .current_dir(&dir)
        .args(["audit", "verify"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", combined(&out));
    assert!(combined(&out).contains(&log.display().to_string()));
    fs::remove_dir_all(dir).unwrap();
}
