//! Synthetic MCP subprocess and audit tests, offline on CPU.
use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
const BIN: &str = env!("CARGO_BIN_EXE_localshield");

#[test]
fn mcp_cli_validation_and_help_never_echo_arguments() {
    for mode in ["mcp-wrap", "mcp-proxy"] {
        let help = Command::new(BIN).args([mode, "--help"]).output().unwrap();
        assert!(help.status.success());
        assert!(String::from_utf8(help.stdout).unwrap().contains(mode));
        for options in [vec![], vec!["--synthetic@fixture.example"]] {
            let bad = Command::new(BIN).arg(mode).args(options).output().unwrap();
            assert_eq!(bad.status.code(), Some(2));
            assert!(bad.stdout.is_empty());
            assert!(
                !String::from_utf8(bad.stderr)
                    .unwrap()
                    .contains("fixture.example")
            );
        }
    }
}

#[test]
fn stdio_real_child_receives_restored_iban_and_no_blocked_request() {
    let dir = std::env::temp_dir().join(format!("localshield-mcp-fixture-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let tool = dir.join(format!("synthetic_server{}", std::env::consts::EXE_SUFFIX));
    let audit = dir.join("audit.jsonl");
    let compiled = Command::new("rustc")
        .args(["--edition=2024", "tests/fixtures/mcp_server.rs", "-o"])
        .arg(&tool)
        .status()
        .unwrap();
    assert!(compiled.success());
    let mut child = Command::new(BIN)
        .current_dir(&dir)
        .env("XDG_CONFIG_HOME", dir.join("config"))
        .args(["mcp-wrap", "--audit-log"])
        .arg(&audit)
        .arg("--")
        .arg(tool)
        .arg("--child-flag")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut call = |msg: &str| -> Value {
        writeln!(input, "{msg}").unwrap();
        let reply = output.next().unwrap().unwrap();
        assert!(!reply.contains("DE89") && !reply.contains("postgres"));
        serde_json::from_str(&reply).unwrap()
    };
    let first = call(r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read"}}"#);
    assert_eq!(first["result"]["content"][0]["text"], "<IBAN_1>");
    let second = call(
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"lookup","arguments":{"iban":"<IBAN_1>"}}}"#,
    );
    assert_eq!(second["id"], 2);
    assert_eq!(second["error"]["message"], "localshield_blocked");
    let blocked = call(
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"lookup","arguments":{"secret":"sk-proj-0000000000000000"}}}"#,
    );
    assert_eq!(blocked["id"], 3);
    assert_eq!(blocked["error"]["message"], "localshield_blocked");
    let list = call(r#"{"jsonrpc":"2.0","id":4,"method":"tools/list"}"#);
    assert_eq!(list["result"]["tools"][0]["name"], "a");
    drop(input);
    let status = child.wait_with_output().unwrap();
    assert!(status.status.success());
    assert!(output.next().is_none());
    let receipt = localshield_audit::verify_file(&audit).unwrap();
    assert!(receipt.rehydrated >= 1 && receipt.redacted >= 1 && receipt.blocked >= 2);
    for text in [
        String::from_utf8(status.stderr).unwrap(),
        std::fs::read_to_string(&audit).unwrap(),
    ] {
        for sensitive in [
            "DE89",
            "sk-proj",
            "postgres",
            "synthetic-child",
            "db.example",
        ] {
            assert!(!text.contains(sensitive));
        }
    }
    std::fs::remove_dir_all(dir).unwrap();
}
