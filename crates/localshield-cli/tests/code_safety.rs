//! Offline CLI checks. All snippets and data are synthetic fixtures.
#![cfg(test)]

use std::io::Write;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::{fs, path::PathBuf};

use localshield_audit::verify_file;
use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_localshield");

struct Project(PathBuf);

impl Project {
    fn new() -> Self {
        static ID: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "localshield-code-{}-{}",
            std::process::id(),
            ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn scan(&self, path: &str, input: &[u8], args: &[&str]) -> Output {
        let mut child = Command::new(BIN)
            .current_dir(&self.0)
            .env("XDG_CONFIG_HOME", self.0.join("config"))
            .args(["scan", path, "--format", "json"])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        child.wait_with_output().unwrap()
    }

    fn stdin(&self, input: &[u8], args: &[&str]) -> Output {
        self.scan("-", input, args)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn stdin_scans_the_whole_snippet_with_exact_offsets_and_no_plaintext() {
    let dir = Project::new();
    let prefix = "let x = 1;\r\n// 🧪 ";
    let email = "fixture@example.test";
    let key = "sk_live_SyntheticFixture00001234";
    let text = format!("{prefix}{email}\nlet s = \"{key}\";");
    let output = dir.stdin(
        text.as_bytes(),
        &[
            "--gate",
            "tool_result",
            "--hint",
            "code",
            "--audit-log",
            "scan.jsonl",
        ],
    );
    assert_eq!(output.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["files_scanned"], 1);
    assert_eq!(report["blocked_count"], 1);
    assert_eq!(report["redacted_count"], 1);
    let first = &report["findings"][0];
    assert_eq!(first["file"], "<stdin>");
    assert_eq!(first["gate"], "tool_result");
    assert_eq!(first["line"], 2);
    assert_eq!(first["column"], 6);
    assert_eq!(first["start_byte"], prefix.len());
    assert_eq!(first["end_byte"], prefix.len() + email.len());
    assert_eq!(first["rule_id"], "contact.email");
    assert_eq!(report["findings"][1]["action"], "block");
    let log = dir.path("scan.jsonl");
    assert_eq!(verify_file(&log).unwrap().record_count, 1);
    for bytes in [output.stdout, output.stderr, fs::read(log).unwrap()] {
        for forbidden in [email, key, "let x"] {
            assert!(!String::from_utf8_lossy(&bytes).contains(forbidden));
        }
    }
}

#[test]
fn stdin_uses_project_policy_and_same_detectors_as_files() {
    let dir = Project::new();
    fs::write(
        dir.path(".localshield.toml"),
        "dictionary = [\"FixtureAlias\"]\n",
    )
    .unwrap();
    let source = b"let x = \"FixtureAlias\";";
    fs::write(dir.path("source.rs"), source).unwrap();
    let from_file = dir.scan("source.rs", b"", &[]);
    assert_eq!(from_file.status.code(), Some(1));
    let mut expected: Value = serde_json::from_slice(&from_file.stdout).unwrap();
    assert_eq!(expected["total_findings"], 1);
    assert_eq!(expected["findings"][0]["rule_id"], "dictionary.customer");
    expected["findings"][0]["file"] = "<stdin>".into();
    for hint in ["code", "prose", "structured", "unknown"] {
        let out = dir.stdin(source, &["--hint", hint]);
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stdout).unwrap(),
            expected
        );
    }
}

#[test]
fn stdin_limit_encoding_and_detector_failures_cannot_report_clean() {
    let dir = Project::new();
    for (input, extra) in [
        (b"12345".as_slice(), &["--max-file-bytes", "4"][..]),
        (b"\x00", &[][..]),
        (b"\xff", &[][..]),
        (b"APP_SECRET=\"SyntheticFixture", &[][..]),
        (b"ok", &["--hint", "unsupported"][..]),
        (b"ok", &["-"][..]),
    ] {
        let out = dir.stdin(input, extra);
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&out.stderr).contains("SyntheticFixture"));
    }
    for input in [b"1234".as_slice(), b"", "🧪".as_bytes()] {
        let out = dir.stdin(input, &["--max-file-bytes", "4"]);
        assert_eq!(out.status.code(), Some(0));
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stdout).unwrap()["files_scanned"],
            1
        );
    }
}

#[path = "code_safety/wire.rs"]
mod wire;

const GATE4: &str = include_str!("../../../testdata/code-safety/gate4.json");

fn reproductions() -> Vec<(String, String)> {
    let source: Value = serde_json::from_str(GATE4).unwrap();
    let mut cases = vec![];
    for group in ["blocked", "modified"] {
        for (id, value) in source[group].as_object().unwrap() {
            cases.push((id.to_owned(), value.as_str().unwrap().to_owned()));
        }
    }
    assert!(cases.len() >= 32);
    cases
}

#[test]
fn gate4_cli_checks_files_and_piped_tool_output_with_and_without_ner() {
    let dir = Project::new();
    let mut text = String::new();
    let cases = reproductions();
    fs::create_dir(dir.path("src")).unwrap();
    for (i, (_, snippet)) in cases.iter().enumerate() {
        fs::write(dir.path(&format!("src/item{i}.rs")), snippet).unwrap();
        text.push_str(snippet);
        text.push_str("\r\n");
    }
    fs::write(dir.path("src/CLAUDE.md"), format!("```rust\n{text}```")).unwrap();
    let mut failed = vec![];
    for toggle in ["--ner", "--no-ner"] {
        for (label, out, expected_files) in [
            ("files", dir.scan("src", b"", &[toggle]), cases.len() + 1),
            (
                "stdin",
                dir.stdin(text.as_bytes(), &[toggle, "--gate", "tool_result"]),
                1,
            ),
        ] {
            let report: Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(report["files_scanned"], expected_files);
            assert_eq!(report["skipped_binary"], 0);
            if !out.status.success()
                || report["total_findings"] != 0
                || !report["findings"].as_array().unwrap().is_empty()
            {
                failed.push((toggle, label, report["by_entity_type"].clone()));
            }
        }
    }
    assert!(failed.is_empty(), "unexpected findings {failed:?}");
}
