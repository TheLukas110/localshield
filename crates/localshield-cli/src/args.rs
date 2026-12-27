//! Zero-dependency CLI argument parser for `localshield`.

use std::ffi::OsString;
use std::path::PathBuf;

use localshield_audit::{AuditFilter, ExportFormat};
use localshield_core::{ContentHint, Gate};
use localshield_vault::{
    CredentialRef, DEFAULT_KEYCHAIN_SERVICE, McpHttpAuthScheme, McpStdioEnvBinding, PolicyPreset,
};

use crate::config::NerCliOverrides;
use crate::{parse_action, parse_gate, parse_preset};

/// Default loopback port for `localshield start` and `localshield doctor`.
pub const DEFAULT_PORT: u16 = 8080;
/// Default loopback bind address (Invariant 1: loopback-only).
pub const DEFAULT_BIND: &str = "127.0.0.1";
/// Default Anthropic Messages API origin.
pub const DEFAULT_ANTHROPIC_UPSTREAM: &str = "https://api.anthropic.com";
/// Default OpenAI API origin.
pub const DEFAULT_OPENAI_UPSTREAM: &str = "https://api.openai.com";
/// Default session identifier for single-session proxy instances.
pub const DEFAULT_SESSION_ID: &str = "localshield";
/// Default per-file size limit for `localshield scan` (4 MiB).
pub const DEFAULT_MAX_FILE_BYTES: usize = 4 * 1024 * 1024;

/// Output format for `scan` and `doctor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    /// Human-readable terminal output.
    Text,
    /// Structured JSON output.
    Json,
}

impl OutputFormat {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "text" => Ok(OutputFormat::Text),
            "json" => Ok(OutputFormat::Json),
            _ => Err("invalid format (expected text or json)".into()),
        }
    }
}

/// Options for `localshield start`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartOptions {
    /// Loopback TCP port (0 selects an ephemeral port).
    pub port: u16,
    /// Bind address (must be `127.0.0.1`).
    pub bind: String,
    /// Fixed Anthropic API origin.
    pub anthropic_upstream: String,
    /// Fixed OpenAI API origin.
    pub openai_upstream: String,
    /// Explicit preset override; `None` uses the configured preset or dev-strict.
    pub preset: Option<PolicyPreset>,
    /// Optional explicit audit log path.
    pub audit_log: Option<PathBuf>,
    /// Vault session id.
    pub session_id: String,
    /// Suppress per-event live summary lines on stderr.
    pub quiet: bool,
    /// Optional OS keychain reference for Anthropic `x-api-key` injection.
    pub anthropic_keychain: Option<String>,
    /// Optional OS keychain reference for OpenAI `Authorization: Bearer` injection.
    pub openai_keychain: Option<String>,
    /// Default OS keychain service namespace (default: `localshield`).
    pub keychain_service: String,
}

impl Default for StartOptions {
    fn default() -> Self {
        Self {
            port: DEFAULT_PORT,
            bind: DEFAULT_BIND.to_owned(),
            anthropic_upstream: DEFAULT_ANTHROPIC_UPSTREAM.to_owned(),
            openai_upstream: DEFAULT_OPENAI_UPSTREAM.to_owned(),
            preset: None,
            audit_log: None,
            session_id: DEFAULT_SESSION_ID.to_owned(),
            quiet: false,
            anthropic_keychain: None,
            openai_keychain: None,
            keychain_service: DEFAULT_KEYCHAIN_SERVICE.to_owned(),
        }
    }
}

/// Options for `localshield scan <path>` or `localshield scan -`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanOptions {
    /// Target file or directory.
    pub path: PathBuf,
    /// Explicit preset override; `None` uses the configured preset or dev-strict.
    pub preset: Option<PolicyPreset>,
    /// Output format (`text` or `json`).
    pub format: OutputFormat,
    /// Optional explicit gate override for all scanned files.
    pub gate: Option<Gate>,
    /// Optional content hint override for files or stdin.
    pub hint: Option<ContentHint>,
    /// Optional audit log to append scan metadata events to.
    pub audit_log: Option<PathBuf>,
    /// Maximum readable bytes per file (fail-closed above limit).
    pub max_file_bytes: usize,
    /// Optional CLI overrides for Stage 2 CPU ONNX NER.
    pub ner: NerCliOverrides,
}

/// Sub-action for `localshield audit`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditSubcommand {
    /// Show verified audit records.
    Show {
        /// Optional audit log path.
        log: Option<PathBuf>,
        /// Filter criteria.
        filter: AuditFilter,
    },
    /// Verify the SHA-256 hash chain of the audit log.
    Verify {
        /// Optional audit log path.
        log: Option<PathBuf>,
    },
    /// Export verified audit records as JSON, CSV or Markdown receipt.
    Export {
        /// Optional audit log path.
        log: Option<PathBuf>,
        /// Filter criteria.
        filter: AuditFilter,
        /// Output receipt format.
        format: ExportFormat,
        /// Optional output file (stdout when `None`).
        output: Option<PathBuf>,
    },
}

/// Options for `localshield doctor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorOptions {
    /// Expected local proxy port on `127.0.0.1`.
    pub port: u16,
    /// Optional explicit audit log path.
    pub audit_log: Option<PathBuf>,
    /// Output format (`text` or `json`).
    pub format: OutputFormat,
    /// Skip the local loopback TCP listener probe.
    pub no_probe: bool,
}

impl Default for DoctorOptions {
    fn default() -> Self {
        Self {
            port: DEFAULT_PORT,
            audit_log: None,
            format: OutputFormat::Text,
            no_probe: false,
        }
    }
}

/// Sub-action for `localshield keychain`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeychainSubcommand {
    /// Store or overwrite a credential read from stdin (never via CLI argv).
    Set {
        /// Account name or `keychain://...` reference.
        account: String,
        /// Default service namespace.
        service: String,
    },
    /// Check whether a credential exists (redacted; never prints value).
    Status {
        /// Account name or `keychain://...` reference.
        account: String,
        /// Default service namespace.
        service: String,
        /// Output format (`text` or `json`).
        format: OutputFormat,
    },
    /// Delete a credential from the OS keychain.
    Delete {
        /// Account name or `keychain://...` reference.
        account: String,
        /// Default service namespace.
        service: String,
    },
    /// Report active OS keychain backend and non-interactive availability.
    Backend {
        /// Output format (`text` or `json`).
        format: OutputFormat,
    },
}

/// Parsed top-level CLI command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Print help text.
    Help(String),
    /// Print version string.
    Version,
    /// Explicitly fetch and verify the configured team policy.
    PolicyPull,
    /// Start the loopback HTTP privacy proxy.
    Start(StartOptions, NerCliOverrides),
    /// Dry-run audit of files or directories.
    Scan(ScanOptions),
    /// Show, verify or export hash-chained audit logs.
    Audit(AuditSubcommand),
    /// Check client environment configuration.
    Doctor(DoctorOptions),
    /// Manage upstream API keys and MCP credentials in the OS keychain.
    Keychain(KeychainSubcommand),
    /// Run a local wrapper or a fixed-upstream MCP proxy.
    Mcp(crate::mcp::Options),
}

/// Formats top-level CLI help text.
pub fn main_help() -> String {
    format!(
        "localshield {}\n\
         Local, reversible PII & secret firewall proxy for coding agents.\n\n\
         USAGE:\n\
             localshield <COMMAND> [OPTIONS]\n\n\
         COMMANDS:\n\
             policy pull  Fetch and verify the signed team policy (team/trust.toml)\n\
             start      Start the loopback proxy (127.0.0.1)\n\
             scan       Dry-run audit of files, repositories or stdin\n\
             audit      Show, verify and export audit receipts\n\
             doctor     Check client environment configuration\n\
             keychain   Manage upstream & MCP credentials in the OS keychain\n\
             mcp-wrap   Wrap a local stdio MCP server\n\
             mcp-proxy  Proxy a Streamable HTTP MCP server\n\n\
         OPTIONS:\n\
             -h, --help       Print help\n\
             -V, --version    Print version\n",
        env!("CARGO_PKG_VERSION")
    )
}

fn start_help() -> String {
    format!(
        "USAGE:\n    localshield start [OPTIONS]\n\n\
         OPTIONS:\n\
             --port <PORT>                 Loopback port (default: {DEFAULT_PORT})\n\
             --bind <ADDR>                 Bind address (only {DEFAULT_BIND} is supported)\n\
             --anthropic-upstream <URL>    Anthropic API origin (default: {DEFAULT_ANTHROPIC_UPSTREAM})\n\
             --openai-upstream <URL>       OpenAI API origin (default: {DEFAULT_OPENAI_UPSTREAM})\n\
             --preset <PRESET>             dev-strict | dach-kmu-dsgvo | kanzlei-203-stgb\n\
             --no-ner                      Disable Stage 2 CPU ONNX NER (ultra-low-latency mode)\n\
             --ner                         Force-enable Stage 2 CPU ONNX NER\n\
             --ner-model <PATH>            Custom local ONNX NER model (requires tokenizer + sha256)\n\
             --ner-tokenizer <PATH>        WordPiece tokenizer.json for --ner-model\n\
             --ner-sha256 <SHA256>         Expected 64-char hex SHA-256 of --ner-model\n\
             Policy config: ~/.config/localshield/policy.toml (Windows: %USERPROFILE%\\.config\\localshield\\policy.toml) and .localshield.toml\n\
             --audit-log <PATH>            Hash-chained JSONL audit log path\n\
             --session <ID>                Vault session identifier (default: {DEFAULT_SESSION_ID})\n\
             --anthropic-keychain <REF>    Inject Anthropic x-api-key from OS keychain\n\
             --openai-keychain <REF>       Inject OpenAI Bearer token from OS keychain\n\
             --keychain-service <SVC>      OS keychain service namespace (default: {DEFAULT_KEYCHAIN_SERVICE})\n\
             --quiet                       Suppress live per-event stderr summaries\n\
             -h, --help                    Print help\n"
    )
}

fn scan_help() -> String {
    format!(
        "USAGE:\n    localshield scan <PATH|-> [OPTIONS]\n\n\
         Use - for one UTF-8 snippet on stdin (default: rag_chunk, unknown).\n\n\
         OPTIONS:\n\
             --preset <PRESET>             dev-strict | dach-kmu-dsgvo | kanzlei-203-stgb\n\
             --no-ner                      Disable Stage 2 CPU ONNX NER (ultra-low-latency mode)\n\
             --ner                         Force-enable Stage 2 CPU ONNX NER\n\
             --ner-model <PATH>            Custom local ONNX NER model (requires tokenizer + sha256)\n\
             --ner-tokenizer <PATH>        WordPiece tokenizer.json for --ner-model\n\
             --ner-sha256 <SHA256>         Expected 64-char hex SHA-256 of --ner-model\n\
             Policy config: ~/.config/localshield/policy.toml (Windows: %USERPROFILE%\\.config\\localshield\\policy.toml) and .localshield.toml\n\
             --format <FORMAT>             text | json (default: text)\n\
             --gate <GATE>                 Override data gate for all files\n\
             --hint <HINT>                 code | prose | structured | unknown (default: infer from path)\n\
             --audit-log <PATH>            Append scan events to hash-chained audit log\n\
             --max-file-bytes <BYTES>      Max file size in bytes (default: {DEFAULT_MAX_FILE_BYTES})\n\
             -h, --help                    Print help\n"
    )
}

fn audit_help() -> String {
    "USAGE:\n    localshield audit [show|verify|export] [OPTIONS]\n\n\
     OPTIONS:\n\
         --log <PATH>                  Audit log path (alias: --audit-log)\n\
         --gate <GATE>                 Filter by gate\n\
         --action <ACTION>             Filter by action (redacted|blocked|rehydrated|allowed)\n\
         --session <ID>                Filter by session id\n\
         --limit <N>                   Show/export only the latest N matching records\n\
         --format <FORMAT>             Export format: json | csv | markdown | html (default: json)\n\
         --output <PATH>               Write export to file instead of stdout\n\
         -h, --help                    Print help\n"
        .to_owned()
}

fn doctor_help() -> String {
    format!(
        "USAGE:\n    localshield doctor [OPTIONS]\n\n\
         OPTIONS:\n\
             --port <PORT>                 Expected local proxy port (default: {DEFAULT_PORT})\n\
             --audit-log <PATH>            Audit log path (alias: --log)\n\
             --format <FORMAT>             text | json (default: text)\n\
             --no-probe                    Skip local 127.0.0.1 TCP probe\n\
             -h, --help                    Print help\n"
    )
}

fn keychain_help() -> String {
    format!(
        "USAGE:\n    localshield keychain <set|status|delete|backend> [OPTIONS]\n\n\
         SUBCOMMANDS:\n\
             set <ACCOUNT>       Read secret from piped or redirected stdin (TTY rejected, never via argv)\n\
             status <ACCOUNT>    Check whether credential exists (value redacted)\n\
             delete <ACCOUNT>    Remove credential from OS keychain\n\
             backend             Show active OS keychain backend and availability\n\n\
         OPTIONS:\n\
             --service <SVC>     OS keychain service namespace (default: {DEFAULT_KEYCHAIN_SERVICE})\n\
             --format <FORMAT>   text | json (for status and backend; default: text)\n\
             -h, --help          Print help\n"
    )
}

/// Parses CLI arguments (excluding `argv[0]`).
pub fn parse_args(args: &[OsString]) -> Result<Command, String> {
    let Some(first) = args.first() else {
        return Ok(Command::Help(main_help()));
    };
    let cmd = first
        .to_str()
        .ok_or_else(|| "invalid UTF-8 command argument".to_owned())?;
    let rest = &args[1..];
    match cmd {
        "-h" | "--help" | "help" => Ok(Command::Help(main_help())),
        "-V" | "--version" => Ok(Command::Version),
        "policy" if rest == ["pull"] => Ok(Command::PolicyPull),
        "policy"
            if matches!(rest, [flag] if flag == "-h" || flag == "--help")
                || matches!(rest, [sub, flag] if sub == "pull" && (flag == "-h" || flag == "--help")) =>
        {
            Ok(Command::Help(
                "Usage: localshield policy pull\nLoad team/trust.toml from the global config directory and activate a signed policy.\n".into(),
            ))
        }
        "policy" => Err("expected: localshield policy pull".into()),
        "start" => parse_start(rest),
        "scan" => parse_scan(rest),
        "audit" => parse_audit(rest),
        "doctor" => parse_doctor(rest),
        "keychain" => parse_keychain(rest),
        "mcp-wrap" | "mcp-proxy" => parse_mcp(rest, cmd == "mcp-proxy"),
        _ => Err("unknown command (try `localshield --help`)".into()),
    }
}

fn try_parse_ner_flag(
    flag: &str,
    inline: Option<&str>,
    args: &[OsString],
    idx: &mut usize,
    ner: &mut NerCliOverrides,
) -> Result<bool, String> {
    match flag {
        "--no-ner" => {
            reject_inline_value(inline, flag)?;
            if ner.enabled == Some(true) {
                return Err("cannot combine --ner and --no-ner".into());
            }
            ner.enabled = Some(false);
            *idx += 1;
            Ok(true)
        }
        "--ner" => {
            reject_inline_value(inline, flag)?;
            if ner.enabled == Some(false) {
                return Err("cannot combine --ner and --no-ner".into());
            }
            ner.enabled = Some(true);
            *idx += 1;
            Ok(true)
        }
        "--ner-model" => {
            ner.model_path = Some(take_path(args, idx, inline, flag)?);
            Ok(true)
        }
        "--ner-tokenizer" => {
            ner.tokenizer_path = Some(take_path(args, idx, inline, flag)?);
            Ok(true)
        }
        "--ner-sha256" => {
            ner.expected_sha256 = Some(take_str(args, idx, inline, flag)?.to_owned());
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn parse_start(args: &[OsString]) -> Result<Command, String> {
    let mut opts = StartOptions::default();
    let mut ner = NerCliOverrides::default();
    let mut i = 0;
    while i < args.len() {
        let tok = token(os_str(&args[i])?);
        let flag = tok.name;
        if try_parse_ner_flag(flag, tok.inline, args, &mut i, &mut ner)? {
            continue;
        }
        match flag {
            "-h" | "--help" => {
                reject_inline_value(tok.inline, flag)?;
                return Ok(Command::Help(start_help()));
            }
            "--quiet" => {
                reject_inline_value(tok.inline, flag)?;
                opts.quiet = true;
                i += 1;
            }
            "--port" => {
                let val = take_str(args, &mut i, tok.inline, flag)?;
                opts.port = val
                    .parse::<u16>()
                    .map_err(|_| "invalid value for --port (expected 0..=65535)".to_owned())?;
            }
            "--bind" => opts.bind = take_str(args, &mut i, tok.inline, flag)?.to_owned(),
            "--anthropic-upstream" => {
                opts.anthropic_upstream = take_str(args, &mut i, tok.inline, flag)?.to_owned()
            }
            "--openai-upstream" => {
                opts.openai_upstream = take_str(args, &mut i, tok.inline, flag)?.to_owned()
            }
            "--preset" => {
                opts.preset = Some(parse_preset(take_str(args, &mut i, tok.inline, flag)?)?)
            }
            "--audit-log" => opts.audit_log = Some(take_path(args, &mut i, tok.inline, flag)?),
            "--session" => opts.session_id = take_str(args, &mut i, tok.inline, flag)?.to_owned(),
            "--anthropic-keychain" => {
                opts.anthropic_keychain = Some(take_str(args, &mut i, tok.inline, flag)?.to_owned())
            }
            "--openai-keychain" => {
                opts.openai_keychain = Some(take_str(args, &mut i, tok.inline, flag)?.to_owned())
            }
            "--keychain-service" => {
                opts.keychain_service = take_str(args, &mut i, tok.inline, flag)?.to_owned()
            }
            other if other.starts_with('-') => {
                return Err(format!(
                    "unknown option `{}` for `start` (try `localshield start --help`)",
                    flag_label(other)
                ));
            }
            _ => {
                return Err(
                    "unexpected argument for `start` (try `localshield start --help`)".into(),
                );
            }
        }
    }
    crate::config::validate_ner_cli(&ner)?;
    if let Some(ref raw) = opts.anthropic_keychain {
        CredentialRef::parse(raw, &opts.keychain_service).map_err(|e| e.to_string())?;
    }
    if let Some(ref raw) = opts.openai_keychain {
        CredentialRef::parse(raw, &opts.keychain_service).map_err(|e| e.to_string())?;
    }
    Ok(Command::Start(opts, ner))
}

fn parse_scan(args: &[OsString]) -> Result<Command, String> {
    let mut path: Option<PathBuf> = None;
    let mut preset = None;
    let mut format = OutputFormat::Text;
    let mut gate = None;
    let mut hint = None;
    let mut audit_log = None;
    let mut max_file_bytes = DEFAULT_MAX_FILE_BYTES;
    let mut ner = NerCliOverrides::default();
    let mut i = 0;
    while i < args.len() {
        let tok = token(os_str(&args[i])?);
        let flag = tok.name;
        if try_parse_ner_flag(flag, tok.inline, args, &mut i, &mut ner)? {
            continue;
        }
        match flag {
            "-h" | "--help" => {
                reject_inline_value(tok.inline, flag)?;
                return Ok(Command::Help(scan_help()));
            }
            "--preset" => preset = Some(parse_preset(take_str(args, &mut i, tok.inline, flag)?)?),
            "--format" => format = OutputFormat::parse(take_str(args, &mut i, tok.inline, flag)?)?,
            "--gate" => gate = Some(parse_gate(take_str(args, &mut i, tok.inline, flag)?)?),
            "--hint" => {
                hint = Some(match take_str(args, &mut i, tok.inline, flag)? {
                    "code" => ContentHint::Code,
                    "prose" => ContentHint::Prose,
                    "structured" => ContentHint::Structured,
                    "unknown" => ContentHint::Unknown,
                    _ => {
                        return Err(
                            "invalid --hint (expected code, prose, structured or unknown)".into(),
                        );
                    }
                });
            }
            "--audit-log" => audit_log = Some(take_path(args, &mut i, tok.inline, flag)?),
            "--max-file-bytes" => {
                let val = take_str(args, &mut i, tok.inline, flag)?;
                max_file_bytes = val.parse::<usize>().map_err(|_| {
                    "invalid value for --max-file-bytes (expected positive integer)".to_owned()
                })?;
                if max_file_bytes == 0 {
                    return Err("--max-file-bytes must be greater than 0".into());
                }
            }
            other if other != "-" && other.starts_with('-') => {
                return Err(format!(
                    "unknown option `{}` for `scan` (try `localshield scan --help`)",
                    flag_label(other)
                ));
            }
            _ => {
                if path.is_some() {
                    return Err("`scan` accepts a single <PATH> argument".into());
                }
                path = Some(PathBuf::from(&args[i]));
                i += 1;
            }
        }
    }
    crate::config::validate_ner_cli(&ner)?;
    let Some(path) = path else {
        return Err("`scan` requires a <PATH> argument (try `localshield scan --help`)".into());
    };
    Ok(Command::Scan(ScanOptions {
        path,
        preset,
        format,
        gate,
        hint,
        audit_log,
        max_file_bytes,
        ner,
    }))
}

fn parse_audit(args: &[OsString]) -> Result<Command, String> {
    let mut i = 0;
    let action_name = match args.first().and_then(|a| a.to_str()) {
        Some("-h" | "--help") => return Ok(Command::Help(audit_help())),
        Some("show") => {
            i = 1;
            "show"
        }
        Some("verify") => {
            i = 1;
            "verify"
        }
        Some("export") => {
            i = 1;
            "export"
        }
        Some(other) if !other.starts_with('-') => {
            return Err("unknown `audit` subcommand (expected show, verify or export)".into());
        }
        _ => "show",
    };

    let mut log = None;
    let mut filter = AuditFilter::default();
    let mut format = ExportFormat::Json;
    let mut output = None;

    while i < args.len() {
        let tok = token(os_str(&args[i])?);
        let flag = tok.name;
        if !flag.starts_with('-') {
            return Err(format!("unexpected argument for `audit {action_name}`"));
        }
        // BS-28: options the selected `audit` subcommand would silently discard
        // are rejected loudly instead (exit 2, flag named, value never echoed).
        let supported = match action_name {
            "verify" => matches!(flag, "--log" | "--audit-log" | "-h" | "--help"),
            "export" => true,
            _ => matches!(
                flag,
                "--log"
                    | "--audit-log"
                    | "--gate"
                    | "--action"
                    | "--session"
                    | "--limit"
                    | "-h"
                    | "--help"
            ),
        };
        if !supported {
            return Err(format!(
                "option `{}` is not supported by `audit {action_name}` (try `localshield audit --help`)",
                flag_label(flag)
            ));
        }
        match flag {
            "-h" | "--help" => {
                reject_inline_value(tok.inline, flag)?;
                return Ok(Command::Help(audit_help()));
            }
            "--log" | "--audit-log" => log = Some(take_path(args, &mut i, tok.inline, flag)?),
            "--gate" => filter.gate = Some(parse_gate(take_str(args, &mut i, tok.inline, flag)?)?),
            "--action" => {
                filter.action = Some(parse_action(take_str(args, &mut i, tok.inline, flag)?)?)
            }
            "--session" => {
                filter.session_id = Some(take_str(args, &mut i, tok.inline, flag)?.to_owned())
            }
            "--limit" => {
                let val = take_str(args, &mut i, tok.inline, flag)?;
                filter.limit = Some(
                    val.parse::<usize>()
                        .map_err(|_| "invalid value for --limit (expected integer)".to_owned())?,
                );
            }
            "--format" => {
                format = take_str(args, &mut i, tok.inline, flag)?
                    .parse::<ExportFormat>()
                    .map_err(|_| {
                        "invalid value for --format (expected json, csv, markdown or html)"
                            .to_owned()
                    })?;
            }
            "--output" => output = Some(take_path(args, &mut i, tok.inline, flag)?),
            other if other.starts_with('-') => {
                return Err(format!(
                    "unknown option `{}` for `audit` (try `localshield audit --help`)",
                    flag_label(other)
                ));
            }
            _ => {
                return Err(
                    "unexpected argument for `audit` (try `localshield audit --help`)".into(),
                );
            }
        }
    }

    let sub = match action_name {
        "verify" => AuditSubcommand::Verify { log },
        "export" => AuditSubcommand::Export {
            log,
            filter,
            format,
            output,
        },
        _ => AuditSubcommand::Show { log, filter },
    };
    Ok(Command::Audit(sub))
}

fn parse_doctor(args: &[OsString]) -> Result<Command, String> {
    let mut opts = DoctorOptions::default();
    let mut i = 0;
    while i < args.len() {
        let tok = token(os_str(&args[i])?);
        let flag = tok.name;
        match flag {
            "-h" | "--help" => {
                reject_inline_value(tok.inline, flag)?;
                return Ok(Command::Help(doctor_help()));
            }
            "--no-probe" => {
                reject_inline_value(tok.inline, flag)?;
                opts.no_probe = true;
                i += 1;
            }
            "--port" => {
                let val = take_str(args, &mut i, tok.inline, flag)?;
                opts.port = val
                    .parse::<u16>()
                    .map_err(|_| "invalid value for --port (expected 0..=65535)".to_owned())?;
            }
            "--audit-log" | "--log" => {
                opts.audit_log = Some(take_path(args, &mut i, tok.inline, flag)?)
            }
            "--format" => {
                opts.format = OutputFormat::parse(take_str(args, &mut i, tok.inline, flag)?)?
            }
            other if other.starts_with('-') => {
                return Err(format!(
                    "unknown option `{}` for `doctor` (try `localshield doctor --help`)",
                    flag_label(other)
                ));
            }
            _ => {
                return Err(
                    "unexpected argument for `doctor` (try `localshield doctor --help`)".into(),
                );
            }
        }
    }
    Ok(Command::Doctor(opts))
}

fn os_str(arg: &OsString) -> Result<&str, String> {
    arg.to_str()
        .ok_or_else(|| "invalid UTF-8 CLI argument".to_owned())
}

fn next_os<'a>(args: &'a [OsString], idx: &mut usize, flag: &str) -> Result<&'a OsString, String> {
    let value = args
        .get(*idx + 1)
        .ok_or_else(|| format!("missing value for {flag}"))?;
    *idx += 2;
    Ok(value)
}

fn next_str<'a>(args: &'a [OsString], idx: &mut usize, flag: &str) -> Result<&'a str, String> {
    os_str(next_os(args, idx, flag)?)
}

/// One CLI token at a flag position (BS-28).
///
/// `--flag=value` splits at the first `=` so the standard long-option syntax
/// works for every subcommand. The `--` child-command separator and values at
/// value positions are never split. Inline values are consumed by the matching
/// flag handler and are never included in error messages (Zero Plaintext).
#[derive(Clone, Copy)]
struct Token<'a> {
    /// Flag name or positional text (the part before `=` for long flags).
    name: &'a str,
    /// Inline `=value` for long flags (`None` for separate-value tokens).
    inline: Option<&'a str>,
}

/// Splits a `--flag=value` argument at the first `=` (BS-28).
fn token(arg: &str) -> Token<'_> {
    if let Some((name, value)) = arg.split_once('=') {
        if name.starts_with("--") && name != "--" {
            return Token {
                name,
                inline: Some(value),
            };
        }
    }
    Token {
        name: arg,
        inline: None,
    }
}

/// Sanitized flag name for diagnostics: only ASCII letters, digits and `-`.
///
/// Unknown or malformed arguments can carry arbitrary (possibly secret) bytes,
/// so error messages report only the leading option-name characters and never
/// the `=value` part (BS-28, Zero Plaintext Invariant 4).
fn flag_label(name: &str) -> &str {
    let end = name
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .unwrap_or(name.len());
    &name[..end]
}

/// Resolves the value of a value-taking flag: the inline `=value` or the next
/// argv entry (BS-28). Empty inline values are rejected fail-closed.
fn take_str<'a>(
    args: &'a [OsString],
    idx: &mut usize,
    inline: Option<&'a str>,
    flag: &str,
) -> Result<&'a str, String> {
    if let Some(value) = inline {
        *idx += 1;
        if value.is_empty() {
            return Err(format!("missing value for {flag}"));
        }
        return Ok(value);
    }
    next_str(args, idx, flag)
}

/// Path-valued variant of [`take_str`]; separate values stay `OsString`.
fn take_path(
    args: &[OsString],
    idx: &mut usize,
    inline: Option<&str>,
    flag: &str,
) -> Result<PathBuf, String> {
    if let Some(value) = inline {
        *idx += 1;
        if value.is_empty() {
            return Err(format!("missing value for {flag}"));
        }
        return Ok(PathBuf::from(value));
    }
    Ok(PathBuf::from(next_os(args, idx, flag)?))
}

/// Rejects boolean flags that were given an inline `=value` (BS-28).
fn reject_inline_value(inline: Option<&str>, flag: &str) -> Result<(), String> {
    match inline {
        Some(_) => Err(format!("option `{flag}` does not take a value")),
        None => Ok(()),
    }
}

fn parse_keychain(args: &[OsString]) -> Result<Command, String> {
    let Some(first) = args.first() else {
        return Ok(Command::Help(keychain_help()));
    };
    let action = os_str(first)?;
    if matches!(action, "-h" | "--help") {
        return Ok(Command::Help(keychain_help()));
    }
    if !matches!(action, "set" | "status" | "delete" | "backend") {
        return Err(
            "unknown `keychain` subcommand (expected set, status, delete or backend)".into(),
        );
    }

    let mut account: Option<String> = None;
    let mut service = DEFAULT_KEYCHAIN_SERVICE.to_owned();
    let mut format = OutputFormat::Text;
    let mut i = 1;
    while i < args.len() {
        let tok = token(os_str(&args[i])?);
        let flag = tok.name;
        match flag {
            "-h" | "--help" => {
                reject_inline_value(tok.inline, flag)?;
                return Ok(Command::Help(keychain_help()));
            }
            "--service" if action != "backend" => {
                service = take_str(args, &mut i, tok.inline, flag)?.to_owned();
            }
            "--format" if matches!(action, "status" | "backend") => {
                format = OutputFormat::parse(take_str(args, &mut i, tok.inline, flag)?)?;
            }
            // BS-28: flags the selected `keychain` subcommand would silently
            // discard are rejected loudly instead (value never echoed).
            "--service" | "--format" => {
                return Err(format!(
                    "option `{flag}` is not supported by `keychain {action}` (try `localshield keychain --help`)"
                ));
            }
            other if other != "-" && other.starts_with('-') => {
                return Err(format!(
                    "unknown option `{}` for `keychain` (try `localshield keychain --help`)",
                    flag_label(other)
                ));
            }
            val if action != "backend" => {
                if account.is_some() {
                    return Err("`keychain` accepts a single <ACCOUNT> argument".into());
                }
                account = Some(val.to_owned());
                i += 1;
            }
            _ => {
                return Err("`keychain backend` does not accept positional arguments".into());
            }
        }
    }

    match action {
        "backend" => Ok(Command::Keychain(KeychainSubcommand::Backend { format })),
        "set" => {
            let account = account
                .ok_or_else(|| "`keychain set` requires an <ACCOUNT> argument".to_owned())?;
            CredentialRef::parse(&account, &service).map_err(|e| e.to_string())?;
            Ok(Command::Keychain(KeychainSubcommand::Set {
                account,
                service,
            }))
        }
        "status" => {
            let account = account
                .ok_or_else(|| "`keychain status` requires an <ACCOUNT> argument".to_owned())?;
            CredentialRef::parse(&account, &service).map_err(|e| e.to_string())?;
            Ok(Command::Keychain(KeychainSubcommand::Status {
                account,
                service,
                format,
            }))
        }
        "delete" => {
            let account = account
                .ok_or_else(|| "`keychain delete` requires an <ACCOUNT> argument".to_owned())?;
            CredentialRef::parse(&account, &service).map_err(|e| e.to_string())?;
            Ok(Command::Keychain(KeychainSubcommand::Delete {
                account,
                service,
            }))
        }
        _ => Err("unknown `keychain` subcommand".into()),
    }
}

const MCP_HELP: &str = "MCP-Proxy / MCP privacy proxy
  localshield mcp-wrap [OPTIONS] -- <command> [args...]
  localshield mcp-proxy [OPTIONS] --upstream <URL> [--port 8081]

  --preset dev-strict|dach-kmu-dsgvo|kanzlei-203-stgb
  --no-ner             Stufe-2 CPU-NER abschalten / disable Stage 2 CPU ONNX NER
  --ner                Stufe-2 CPU-NER aktivieren / force-enable Stage 2 CPU ONNX NER
  --ner-model <PATH>   Eigenes lokales ONNX-Modell / custom local ONNX model
  --ner-tokenizer <PATH> WordPiece tokenizer.json
  --ner-sha256 <SHA256>  Erwarteter SHA-256-Hash / expected 64-char hex SHA-256
  --keychain-service <SVC>          OS-Keychain-Service (default: localshield)
  --keychain-env <VAR=REF>          (mcp-wrap) Kind-Env-Variable aus OS-Keychain injizieren
  --upstream-auth-keychain <REF>    (mcp-proxy) Upstream-Auth aus OS-Keychain injizieren
  --upstream-auth-header <NAME>     (mcp-proxy) Custom-Auth-Header statt Bearer
  --upstream-auth-raw               (mcp-proxy) Rohen Authorization-Wert ohne Bearer senden
  --audit-log <PATH>   Eigene Datei pro Prozess / separate file per process
  --quiet              Keine Statusausgaben / suppress status output
  HTTP                 127.0.0.1:<port>/mcp
";

fn parse_mcp(args: &[OsString], http: bool) -> Result<Command, String> {
    use crate::mcp::{Mode, Options};
    let mut preset = None;
    let mut audit_log = None;
    let mut quiet = false;
    let mut upstream = None;
    let mut port = 8081;
    let mut ner = NerCliOverrides::default();
    let mut keychain_service = DEFAULT_KEYCHAIN_SERVICE.to_owned();
    let mut stdio_keychain_env = Vec::new();
    let mut http_auth_keychain = None;
    let mut http_auth_header = None;
    let mut http_auth_raw = false;
    let mut i = 0;
    while i < args.len() {
        let tok = token(os_str(&args[i])?);
        let flag = tok.name;
        if try_parse_ner_flag(flag, tok.inline, args, &mut i, &mut ner)? {
            continue;
        }
        match flag {
            "-h" | "--help" => {
                reject_inline_value(tok.inline, flag)?;
                return Ok(Command::Help(MCP_HELP.into()));
            }
            "--quiet" => {
                reject_inline_value(tok.inline, flag)?;
                quiet = true;
                i += 1;
            }
            "--preset" => preset = Some(parse_preset(take_str(args, &mut i, tok.inline, flag)?)?),
            "--audit-log" => audit_log = Some(take_path(args, &mut i, tok.inline, flag)?),
            "--keychain-service" => {
                keychain_service = take_str(args, &mut i, tok.inline, flag)?.to_owned();
            }
            "--keychain-env" if !http => {
                stdio_keychain_env.push(take_str(args, &mut i, tok.inline, flag)?.to_owned())
            }
            "--upstream-auth-keychain" if http => {
                http_auth_keychain = Some(take_str(args, &mut i, tok.inline, flag)?.to_owned())
            }
            "--upstream-auth-header" if http => {
                http_auth_header = Some(take_str(args, &mut i, tok.inline, flag)?.to_owned())
            }
            "--upstream-auth-raw" if http => {
                reject_inline_value(tok.inline, flag)?;
                http_auth_raw = true;
                i += 1;
            }
            "--port" if http => {
                port = take_str(args, &mut i, tok.inline, flag)?
                    .parse()
                    .map_err(|_| "invalid MCP port")?
            }
            "--upstream" if http && upstream.is_none() => {
                upstream = Some(take_str(args, &mut i, tok.inline, flag)?.to_owned())
            }
            "--" if !http && args.get(i + 1).is_some_and(|p| !p.is_empty()) => {
                // Child argv after `--` stays verbatim: no `--flag=value` splitting.
                crate::config::validate_ner_cli(&ner)?;
                let mut seen_vars =
                    std::collections::HashSet::with_capacity(stdio_keychain_env.len());
                for spec in &stdio_keychain_env {
                    let binding = McpStdioEnvBinding::parse(spec, &keychain_service)
                        .map_err(|e| e.to_string())?;
                    if !seen_vars.insert(binding.env_var().to_ascii_uppercase()) {
                        return Err("duplicate --keychain-env variable name".into());
                    }
                }
                return Ok(Command::Mcp(Options {
                    preset,
                    audit_log,
                    quiet,
                    ner,
                    keychain_service,
                    stdio_keychain_env,
                    http_auth_keychain: None,
                    http_auth_header: None,
                    http_auth_raw: false,
                    mode: Mode::Stdio(args[i + 1..].to_vec()),
                }));
            }
            "--" if !http => {
                return Err("`mcp-wrap` requires a non-empty child command after `--`".into());
            }
            "--" => {
                return Err("`--` child command separator requires `mcp-wrap`".into());
            }
            _ => {
                // BS-28: name the offending flag; never echo its value.
                let mode_name = if http { "mcp-proxy" } else { "mcp-wrap" };
                if !flag.starts_with('-') {
                    return Err(format!(
                        "unexpected argument for `{mode_name}` (try --help)"
                    ));
                }
                if http && flag == "--keychain-env" {
                    return Err("option `--keychain-env` requires `mcp-wrap`".into());
                }
                if !http
                    && matches!(
                        flag,
                        "--upstream"
                            | "--port"
                            | "--upstream-auth-keychain"
                            | "--upstream-auth-header"
                            | "--upstream-auth-raw"
                    )
                {
                    return Err(format!("option `{flag}` requires `mcp-proxy`"));
                }
                if http && flag == "--upstream" {
                    return Err("duplicate `--upstream`".into());
                }
                return Err(format!(
                    "unknown option `{}` for `{mode_name}` (try --help)",
                    flag_label(flag)
                ));
            }
        }
    }
    crate::config::validate_ner_cli(&ner)?;
    if (http_auth_header.is_some() || http_auth_raw) && http_auth_keychain.is_none() {
        return Err(
            "--upstream-auth-header and --upstream-auth-raw require --upstream-auth-keychain"
                .into(),
        );
    }
    if http_auth_header.is_some() && http_auth_raw {
        return Err("cannot combine --upstream-auth-header and --upstream-auth-raw".into());
    }
    if let Some(ref raw_ref) = http_auth_keychain {
        CredentialRef::parse(raw_ref, &keychain_service).map_err(|e| e.to_string())?;
    }
    if let Some(ref hdr) = http_auth_header {
        McpHttpAuthScheme::custom_header(hdr).map_err(|e| e.to_string())?;
    }
    let upstream = upstream.ok_or(if http {
        "expected --upstream <URL>"
    } else {
        "expected -- <command> [args...]"
    })?;
    Ok(Command::Mcp(Options {
        preset,
        audit_log,
        quiet,
        ner,
        keychain_service,
        stdio_keychain_env,
        http_auth_keychain,
        http_auth_header,
        http_auth_raw,
        mode: Mode::Http { upstream, port },
    }))
}
