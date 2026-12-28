//! `localshield` command-line interface library.
//!
//! Subcommands implemented in work package **P1.5**:
//! * `start` — loopback-only HTTP privacy proxy (`127.0.0.1`) with live plaintext-free audit summary.
//! * `scan` — offline dry-run audit of files or directories.
//! * `audit` — `show`, `verify` and `export` (JSON/CSV/Markdown) of hash-chained JSONL logs.
//! * `doctor` — offline check of client environment configuration, local listener and audit log.

pub mod args;
pub mod audit_cmd;
pub mod config;
pub mod doctor;
pub mod env_cmd;
pub mod keychain_cmd;
pub mod mcp;
pub mod run_cmd;
pub mod scan;
mod shutdown;
pub mod start;
mod team;
mod up;

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use localshield_core::{Action, AuditAction, Gate};
use localshield_vault::PolicyPreset;

use crate::args::{Command, parse_args};

/// Runs the `localshield` CLI with the provided argv iterator.
pub fn run<I, S>(args: I) -> ExitCode
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    let raw: Vec<OsString> = args.into_iter().map(Into::into).collect();
    let tail = if raw.is_empty() { &[] } else { &raw[1..] };

    match parse_args(tail) {
        Ok(Command::Help(text)) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Ok(Command::Version) => {
            println!("localshield {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Ok(Command::PolicyPull) => team::execute(),
        Ok(Command::Start(opts, ner)) => start::execute_with_ner(opts, ner),
        Ok(Command::Up(opts, ner)) => up::execute(opts, ner),
        Ok(Command::Run(opts, ner)) => run_cmd::execute(opts, ner),
        Ok(Command::Env(opts)) => env_cmd::execute(opts),
        Ok(Command::Scan(opts)) => scan::execute(opts),
        Ok(Command::Audit(opts)) => audit_cmd::execute(opts),
        Ok(Command::Doctor(opts)) => doctor::execute(opts),
        Ok(Command::Keychain(sub)) => keychain_cmd::execute(sub),
        Ok(Command::Mcp(opts)) => mcp::execute(opts),
        Err(msg) => {
            eprintln!("localshield: {msg}");
            ExitCode::from(2)
        }
    }
}

/// Resolves the default audit log file path without creating any directories.
///
/// Precedence:
/// 1. `LOCALSHIELD_AUDIT_LOG`
/// 2. `XDG_DATA_HOME/localshield/audit.jsonl`
/// 3. `LOCALAPPDATA/localshield/audit.jsonl`
/// 4. `HOME/.local/share/localshield/audit.jsonl`
/// 5. `USERPROFILE/.local/share/localshield/audit.jsonl`
/// 6. `./.localshield-audit.jsonl`
pub fn default_audit_log_path() -> PathBuf {
    if let Some(path) = env_path("LOCALSHIELD_AUDIT_LOG") {
        return path;
    }
    env_path("XDG_DATA_HOME")
        .or_else(|| env_path("LOCALAPPDATA"))
        .or_else(|| home_path().map(|home| home.join(".local").join("share")))
        .map(|dir| dir.join("localshield").join("audit.jsonl"))
        .unwrap_or_else(|| PathBuf::from(".localshield-audit.jsonl"))
}

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|v| !v.to_string_lossy().trim().is_empty())
        .map(PathBuf::from)
}

fn home_path() -> Option<PathBuf> {
    env_path("HOME").or_else(|| env_path("USERPROFILE"))
}

/// Parses `--secrets <block|redact>` into a secret [`Action`].
pub fn parse_secret_mode(raw: &str) -> Result<Action, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "block" => Ok(Action::Block),
        "redact" | "redact-oneway" | "redact_oneway" | "placeholder" => Ok(Action::RedactOneWay),
        _ => Err("invalid --secrets mode (expected block or redact)".into()),
    }
}

/// Parses a built-in [`PolicyPreset`] name.
pub fn parse_preset(raw: &str) -> Result<PolicyPreset, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "dev-strict" => Ok(PolicyPreset::DevStrict),
        "dach-kmu-dsgvo" => Ok(PolicyPreset::DachKmuDsgvo),
        "kanzlei-203-stgb" => Ok(PolicyPreset::Kanzlei203Stgb),
        _ => Err("invalid preset (expected dev-strict, dach-kmu-dsgvo or kanzlei-203-stgb)".into()),
    }
}

/// Parses a [`Gate`] name (`user_prompt`, `system_prompt`, `rag_chunk`, `mcp_tool_args`, `tool_result`).
pub fn parse_gate(raw: &str) -> Result<Gate, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "user_prompt" | "user-prompt" | "user" => Ok(Gate::UserPrompt),
        "system_prompt" | "system-prompt" | "system" => Ok(Gate::SystemPrompt),
        "rag_chunk" | "rag-chunk" | "rag" => Ok(Gate::RagChunk),
        "mcp_tool_args" | "mcp-tool-args" | "tool_args" => Ok(Gate::McpToolArgs),
        "tool_result" | "tool-result" => Ok(Gate::ToolResult),
        _ => Err(
            "invalid gate (expected user_prompt, system_prompt, rag_chunk, mcp_tool_args or tool_result)"
                .into(),
        ),
    }
}

/// Parses an [`AuditAction`] name (`redacted`, `blocked`, `rehydrated`, `allowed`).
pub fn parse_action(raw: &str) -> Result<AuditAction, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "redacted" => Ok(AuditAction::Redacted),
        "blocked" => Ok(AuditAction::Blocked),
        "rehydrated" => Ok(AuditAction::Rehydrated),
        "allowed" => Ok(AuditAction::Allowed),
        _ => Err("invalid action (expected redacted, blocked, rehydrated or allowed)".into()),
    }
}

/// Returns current Unix epoch time in milliseconds, or `0` if the system clock precedes the epoch.
pub(crate) fn now_utc_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}
