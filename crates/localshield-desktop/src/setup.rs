//! One-click client integration assistant for Claude Code, OpenAI Codex, and Cursor.
//!
//! Zero Plaintext Guarantee (Invariant 4):
//! * Reuses [`localshield_cli::doctor::run_doctor`], which never exposes API keys or
//!   upstream proxy credential URLs.
//! * Generated shell snippets strictly target `127.0.0.1:<port>` (Invariant 1).

use std::path::Path;

use localshield_cli::args::{DoctorOptions, OutputFormat};
use localshield_cli::audit_cmd::write_restricted_file;
use localshield_cli::doctor::{CheckItem, CheckStatus, DoctorReport, run_doctor};
use serde::{Deserialize, Serialize};

/// Target shell syntax for generated environment configuration snippets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShellKind {
    /// POSIX `sh` / `bash` / `zsh` (`export VAR=...`).
    PosixSh,
    /// Windows PowerShell (`$env:VAR = "..."`).
    PowerShell,
}

/// Supported coding-agent clients in the one-click integration assistant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientKind {
    /// Anthropic Claude Code CLI (`ANTHROPIC_BASE_URL`).
    ClaudeCode,
    /// OpenAI Codex CLI (`OPENAI_BASE_URL`).
    OpenAiCodex,
    /// Cursor IDE (`OPENAI_BASE_URL` / OpenAI Base URL override).
    Cursor,
}

/// Per-client configuration check and copy-pasteable setup instructions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ClientIntegration {
    /// Client identifier.
    pub client: ClientKind,
    /// Human-readable display name.
    pub display_name: String,
    /// Current environment readiness status.
    pub status: CheckStatus,
    /// Plaintext-free status explanation.
    pub summary: String,
    /// Primary environment variable used by this client.
    pub env_var: String,
    /// Expected loopback URL (`http://127.0.0.1:<port>` or `/v1`).
    pub expected_url: String,
    /// Ready-to-copy POSIX shell snippet.
    pub posix_snippet: String,
    /// Ready-to-copy PowerShell snippet.
    pub powershell_snippet: String,
    /// Additional client-specific notes (e.g. Cursor settings UI).
    pub notes: String,
}

/// Complete setup assistant report combining [`DoctorReport`] and client cards.
#[derive(Debug, Clone, Serialize)]
pub struct IntegrationReport {
    /// Overall doctor pass/fail (`false` if any critical check failed).
    pub ok: bool,
    /// Target loopback port.
    pub port: u16,
    /// Canonical loopback base URL (`http://127.0.0.1:<port>`).
    pub loopback_url: String,
    /// Per-client integration status and snippets (Claude Code, Codex, Cursor).
    pub clients: Vec<ClientIntegration>,
    /// Underlying offline `localshield doctor` diagnostic report.
    pub doctor: DoctorReport,
    /// Combined POSIX shell export snippet for all clients + `NO_PROXY`.
    pub combined_posix_script: String,
    /// Combined PowerShell snippet for all clients + `NO_PROXY`.
    pub combined_powershell_script: String,
    /// Plaintext-free explanation of the environment check scope (desktop app process env only).
    pub env_check_scope: String,
}

fn find_check<'a>(checks: &'a [CheckItem], name: &str) -> Option<&'a CheckItem> {
    checks.iter().find(|c| c.name == name)
}

/// Renders a standalone loopback-only environment script for the given `port` and `shell`.
///
/// Never reads or embeds API keys or external URLs.
pub fn render_env_script(port: u16, shell: ShellKind) -> String {
    match shell {
        ShellKind::PosixSh => format!(
            "# localshield loopback-only client environment (127.0.0.1)\n\
             export ANTHROPIC_BASE_URL=\"http://127.0.0.1:{port}\"\n\
             export OPENAI_BASE_URL=\"http://127.0.0.1:{port}/v1\"\n\
             export NO_PROXY=\"127.0.0.1,localhost\"\n"
        ),
        ShellKind::PowerShell => format!(
            "# localshield loopback-only client environment (127.0.0.1)\n\
             $env:ANTHROPIC_BASE_URL = \"http://127.0.0.1:{port}\"\n\
             $env:OPENAI_BASE_URL = \"http://127.0.0.1:{port}/v1\"\n\
             $env:NO_PROXY = \"127.0.0.1,localhost\"\n"
        ),
    }
}

/// Writes a loopback-only client environment script to `path` with restricted (`0600`) permissions.
pub fn write_env_script(path: &Path, port: u16, shell: ShellKind) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err("output path must not be empty".into());
    }
    let script = render_env_script(port, shell);
    write_restricted_file(path, script.as_bytes())
        .map_err(|_| "failed to write client environment script".to_owned())
}

/// Builds a complete offline integration report for Claude Code, OpenAI Codex, and Cursor.
pub fn build_integration_report(
    port: u16,
    audit_log: Option<&Path>,
    probe_listener: bool,
) -> IntegrationReport {
    let opts = DoctorOptions {
        port,
        audit_log: audit_log.map(Path::to_path_buf),
        format: OutputFormat::Json,
        no_probe: !probe_listener,
    };
    let doctor = run_doctor(&opts);

    let anthropic_url = format!("http://127.0.0.1:{port}");
    let openai_url = format!("http://127.0.0.1:{port}/v1");

    let anthropic_check = find_check(&doctor.checks, "ANTHROPIC_BASE_URL");
    let openai_check = find_check(&doctor.checks, "OPENAI_BASE_URL");

    let claude = ClientIntegration {
        client: ClientKind::ClaudeCode,
        display_name: "Claude Code".to_owned(),
        status: anthropic_check.map_or(CheckStatus::Warn, |c| c.status),
        summary: anthropic_check.map_or_else(
            || format!("ANTHROPIC_BASE_URL not configured (expected {anthropic_url})"),
            |c| c.message.clone(),
        ),
        env_var: "ANTHROPIC_BASE_URL".to_owned(),
        expected_url: anthropic_url.clone(),
        posix_snippet: format!(
            "export ANTHROPIC_BASE_URL=\"{anthropic_url}\"\nexport NO_PROXY=\"127.0.0.1,localhost\""
        ),
        powershell_snippet: format!(
            "$env:ANTHROPIC_BASE_URL = \"{anthropic_url}\"\n$env:NO_PROXY = \"127.0.0.1,localhost\""
        ),
        notes:
            "Protects /v1/messages including system prompts, CLAUDE.md, tool_use and tool_result."
                .to_owned(),
    };

    let codex = ClientIntegration {
        client: ClientKind::OpenAiCodex,
        display_name: "OpenAI Codex".to_owned(),
        status: openai_check.map_or(CheckStatus::Warn, |c| c.status),
        summary: openai_check.map_or_else(
            || format!("OPENAI_BASE_URL not configured (expected {openai_url})"),
            |c| c.message.clone(),
        ),
        env_var: "OPENAI_BASE_URL".to_owned(),
        expected_url: openai_url.clone(),
        posix_snippet: format!(
            "export OPENAI_BASE_URL=\"{openai_url}\"\nexport NO_PROXY=\"127.0.0.1,localhost\""
        ),
        powershell_snippet: format!(
            "$env:OPENAI_BASE_URL = \"{openai_url}\"\n$env:NO_PROXY = \"127.0.0.1,localhost\""
        ),
        notes: "Protects /v1/responses and /v1/chat/completions including streaming tool calls."
            .to_owned(),
    };

    let cursor = ClientIntegration {
        client: ClientKind::Cursor,
        display_name: "Cursor".to_owned(),
        status: openai_check.map_or(CheckStatus::Warn, |c| c.status),
        summary: openai_check.map_or_else(
            || format!("Configure OpenAI Base URL override to {openai_url}"),
            |c| {
                format!(
                    "Env check: {} (also verify Cursor Models -> Override OpenAI Base URL)",
                    c.message
                )
            },
        ),
        env_var: "OPENAI_BASE_URL".to_owned(),
        expected_url: openai_url.clone(),
        posix_snippet: format!(
            "export OPENAI_BASE_URL=\"{openai_url}\"\nexport NO_PROXY=\"127.0.0.1,localhost\""
        ),
        powershell_snippet: format!(
            "$env:OPENAI_BASE_URL = \"{openai_url}\"\n$env:NO_PROXY = \"127.0.0.1,localhost\""
        ),
        notes: format!(
            "In Cursor Settings -> Models -> Override OpenAI Base URL, enter {openai_url} (loopback only)."
        ),
    };

    IntegrationReport {
        ok: doctor.ok,
        port,
        loopback_url: anthropic_url,
        clients: vec![claude, codex, cursor],
        doctor,
        combined_posix_script: render_env_script(port, ShellKind::PosixSh),
        combined_powershell_script: render_env_script(port, ShellKind::PowerShell),
        env_check_scope: "Environment checks inspect only the desktop app's own process environment (interactive terminal exports do not propagate into GUI apps; run `localshield doctor` in your terminal to verify shell variables).".to_owned(),
    }
}
