//! Zero-dependency CLI argument parser for `localshield`.

use std::ffi::OsString;
use std::path::PathBuf;

use localshield_audit::{AuditFilter, ExportFormat};
use localshield_core::{ContentHint, Gate};
use localshield_vault::PolicyPreset;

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

/// Parsed top-level CLI command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Print help text.
    Help(String),
    /// Print version string.
    Version,
    /// Start the loopback HTTP privacy proxy.
    Start(StartOptions, NerCliOverrides),
    /// Dry-run audit of files or directories.
    Scan(ScanOptions),
    /// Show, verify or export hash-chained audit logs.
    Audit(AuditSubcommand),
    /// Check client environment configuration.
    Doctor(DoctorOptions),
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
             start      Start the loopback proxy (127.0.0.1)\n\
             scan       Dry-run audit of files, repositories or stdin\n\
             audit      Show, verify and export audit receipts\n\
             doctor     Check client environment configuration\n\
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
             --bind <ADDR>                 Bind address, loopback-only (default: {DEFAULT_BIND})\n\
             --anthropic-upstream <URL>    Anthropic API origin (default: {DEFAULT_ANTHROPIC_UPSTREAM})\n\
             --openai-upstream <URL>       OpenAI API origin (default: {DEFAULT_OPENAI_UPSTREAM})\n\
             --preset <PRESET>             dev-strict | dach-kmu-dsgvo | kanzlei-203-stgb\n\
             --no-ner                      Disable Stage 2 CPU ONNX NER (ultra-low-latency mode)\n\
             --ner                         Force-enable Stage 2 CPU ONNX NER\n\
             --ner-model <PATH>            Custom local ONNX NER model (requires tokenizer + sha256)\n\
             --ner-tokenizer <PATH>        WordPiece tokenizer.json for --ner-model\n\
             --ner-sha256 <SHA256>         Expected 64-char hex SHA-256 of --ner-model\n\
             Policy config: ~/.config/localshield/policy.toml and .localshield.toml\n\
             --audit-log <PATH>            Hash-chained JSONL audit log path\n\
             --session <ID>                Vault session identifier (default: {DEFAULT_SESSION_ID})\n\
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
             Policy config: ~/.config/localshield/policy.toml and .localshield.toml\n\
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
        "start" => parse_start(rest),
        "scan" => parse_scan(rest),
        "audit" => parse_audit(rest),
        "doctor" => parse_doctor(rest),
        "mcp-wrap" | "mcp-proxy" => parse_mcp(rest, cmd == "mcp-proxy"),
        _ => Err("unknown command (try `localshield --help`)".into()),
    }
}

fn try_parse_ner_flag(
    flag: &str,
    args: &[OsString],
    idx: &mut usize,
    ner: &mut NerCliOverrides,
) -> Result<bool, String> {
    match flag {
        "--no-ner" => {
            if ner.enabled == Some(true) {
                return Err("cannot combine --ner and --no-ner".into());
            }
            ner.enabled = Some(false);
            *idx += 1;
            Ok(true)
        }
        "--ner" => {
            if ner.enabled == Some(false) {
                return Err("cannot combine --ner and --no-ner".into());
            }
            ner.enabled = Some(true);
            *idx += 1;
            Ok(true)
        }
        "--ner-model" => {
            ner.model_path = Some(PathBuf::from(next_os(args, idx, "--ner-model")?));
            Ok(true)
        }
        "--ner-tokenizer" => {
            ner.tokenizer_path = Some(PathBuf::from(next_os(args, idx, "--ner-tokenizer")?));
            Ok(true)
        }
        "--ner-sha256" => {
            ner.expected_sha256 = Some(next_str(args, idx, "--ner-sha256")?.to_owned());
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
        let flag = os_str(&args[i])?;
        if try_parse_ner_flag(flag, args, &mut i, &mut ner)? {
            continue;
        }
        match flag {
            "-h" | "--help" => return Ok(Command::Help(start_help())),
            "--quiet" => {
                opts.quiet = true;
                i += 1;
            }
            "--port" => {
                let val = next_str(args, &mut i, "--port")?;
                opts.port = val
                    .parse::<u16>()
                    .map_err(|_| "invalid value for --port (expected 0..=65535)".to_owned())?;
            }
            "--bind" => opts.bind = next_str(args, &mut i, "--bind")?.to_owned(),
            "--anthropic-upstream" => {
                opts.anthropic_upstream = next_str(args, &mut i, "--anthropic-upstream")?.to_owned()
            }
            "--openai-upstream" => {
                opts.openai_upstream = next_str(args, &mut i, "--openai-upstream")?.to_owned()
            }
            "--preset" => opts.preset = Some(parse_preset(next_str(args, &mut i, "--preset")?)?),
            "--audit-log" => {
                opts.audit_log = Some(PathBuf::from(next_os(args, &mut i, "--audit-log")?))
            }
            "--session" => opts.session_id = next_str(args, &mut i, "--session")?.to_owned(),
            _ => return Err("unknown option for `start` (try `localshield start --help`)".into()),
        }
    }
    crate::config::validate_ner_cli(&ner)?;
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
        let flag = os_str(&args[i])?;
        if try_parse_ner_flag(flag, args, &mut i, &mut ner)? {
            continue;
        }
        match flag {
            "-h" | "--help" => return Ok(Command::Help(scan_help())),
            "--preset" => preset = Some(parse_preset(next_str(args, &mut i, "--preset")?)?),
            "--format" => format = OutputFormat::parse(next_str(args, &mut i, "--format")?)?,
            "--gate" => gate = Some(parse_gate(next_str(args, &mut i, "--gate")?)?),
            "--hint" => {
                hint = Some(match next_str(args, &mut i, "--hint")? {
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
            "--audit-log" => audit_log = Some(PathBuf::from(next_os(args, &mut i, "--audit-log")?)),
            "--max-file-bytes" => {
                let val = next_str(args, &mut i, "--max-file-bytes")?;
                max_file_bytes = val.parse::<usize>().map_err(|_| {
                    "invalid value for --max-file-bytes (expected positive integer)".to_owned()
                })?;
                if max_file_bytes == 0 {
                    return Err("--max-file-bytes must be greater than 0".into());
                }
            }
            other if other != "-" && other.starts_with('-') => {
                return Err("unknown option for `scan` (try `localshield scan --help`)".into());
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
        let flag = os_str(&args[i])?;
        match flag {
            "-h" | "--help" => return Ok(Command::Help(audit_help())),
            "--log" | "--audit-log" => log = Some(PathBuf::from(next_os(args, &mut i, flag)?)),
            "--gate" => filter.gate = Some(parse_gate(next_str(args, &mut i, "--gate")?)?),
            "--action" => filter.action = Some(parse_action(next_str(args, &mut i, "--action")?)?),
            "--session" => {
                filter.session_id = Some(next_str(args, &mut i, "--session")?.to_owned())
            }
            "--limit" => {
                let val = next_str(args, &mut i, "--limit")?;
                filter.limit = Some(
                    val.parse::<usize>()
                        .map_err(|_| "invalid value for --limit (expected integer)".to_owned())?,
                );
            }
            "--format" => {
                format = next_str(args, &mut i, "--format")?
                    .parse::<ExportFormat>()
                    .map_err(|_| {
                        "invalid value for --format (expected json, csv, markdown or html)"
                            .to_owned()
                    })?;
            }
            "--output" => output = Some(PathBuf::from(next_os(args, &mut i, "--output")?)),
            _ => return Err("unknown option for `audit` (try `localshield audit --help`)".into()),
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
        let flag = os_str(&args[i])?;
        match flag {
            "-h" | "--help" => return Ok(Command::Help(doctor_help())),
            "--no-probe" => {
                opts.no_probe = true;
                i += 1;
            }
            "--port" => {
                let val = next_str(args, &mut i, "--port")?;
                opts.port = val
                    .parse::<u16>()
                    .map_err(|_| "invalid value for --port (expected 0..=65535)".to_owned())?;
            }
            "--audit-log" | "--log" => {
                opts.audit_log = Some(PathBuf::from(next_os(args, &mut i, flag)?))
            }
            "--format" => opts.format = OutputFormat::parse(next_str(args, &mut i, "--format")?)?,
            _ => {
                return Err("unknown option for `doctor` (try `localshield doctor --help`)".into());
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

const MCP_HELP: &str = "MCP-Proxy / MCP privacy proxy
  localshield mcp-wrap [OPTIONS] -- <command> [args...]
  localshield mcp-proxy [OPTIONS] --upstream <URL> [--port 8081]

  --preset dev-strict|dach-kmu-dsgvo|kanzlei-203-stgb
  --no-ner             Stufe-2 CPU-NER abschalten / disable Stage 2 CPU ONNX NER
  --ner                Stufe-2 CPU-NER aktivieren / force-enable Stage 2 CPU ONNX NER
  --ner-model <PATH>   Eigenes lokales ONNX-Modell / custom local ONNX model
  --ner-tokenizer <PATH> WordPiece tokenizer.json
  --ner-sha256 <SHA256>  Erwarteter SHA-256-Hash / expected 64-char hex SHA-256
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
    let mut i = 0;
    while i < args.len() {
        let flag = os_str(&args[i])?;
        if try_parse_ner_flag(flag, args, &mut i, &mut ner)? {
            continue;
        }
        match flag {
            "-h" | "--help" => return Ok(Command::Help(MCP_HELP.into())),
            "--quiet" => {
                quiet = true;
                i += 1;
            }
            "--preset" => preset = Some(parse_preset(next_str(args, &mut i, flag)?)?),
            "--audit-log" => audit_log = Some(next_os(args, &mut i, flag)?.into()),
            "--port" if http => {
                port = next_str(args, &mut i, flag)?
                    .parse()
                    .map_err(|_| "invalid MCP port")?
            }
            "--upstream" if http && upstream.is_none() => {
                upstream = Some(next_str(args, &mut i, flag)?.to_owned())
            }
            "--" if !http && args.get(i + 1).is_some_and(|p| !p.is_empty()) => {
                crate::config::validate_ner_cli(&ner)?;
                return Ok(Command::Mcp(Options {
                    preset,
                    audit_log,
                    quiet,
                    ner,
                    mode: Mode::Stdio(args[i + 1..].to_vec()),
                }));
            }
            _ => return Err("invalid MCP options (try --help)".into()),
        }
    }
    crate::config::validate_ner_cli(&ner)?;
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
        mode: Mode::Http { upstream, port },
    }))
}
