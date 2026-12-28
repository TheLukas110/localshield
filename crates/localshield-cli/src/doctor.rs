//! `localshield doctor` — offline diagnostic check of client environment, local listener and audit log.
//!
//! Zero Plaintext Guarantee (Invariant 4):
//! * API keys (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`) are reported strictly as `set` / `unset`.
//! * Proxy variables (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`) are reported by variable name only;
//!   their URL values (which may contain credentials) are never printed.

use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use localshield_audit::verify_file;
use localshield_detector::{BUNDLED_NER_MODEL_SHA256, Stage2NerDetector};
use localshield_vault::{CredentialStore, OsKeychain};
use serde::Serialize;

use crate::args::{DoctorOptions, OutputFormat};
use crate::config::NerCliOverrides;
use crate::default_audit_log_path;

/// Status of a single diagnostic check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    /// Check passed.
    Ok,
    /// Informational note.
    Info,
    /// Non-fatal configuration warning.
    Warn,
    /// Critical misconfiguration or integrity failure.
    Fail,
}

impl CheckStatus {
    const fn label(self) -> &'static str {
        match self {
            CheckStatus::Ok => "OK",
            CheckStatus::Info => "INFO",
            CheckStatus::Warn => "WARN",
            CheckStatus::Fail => "FAIL",
        }
    }
}

/// One diagnostic item in the `doctor` report.
#[derive(Debug, Clone, Serialize)]
pub struct CheckItem {
    /// Stable check identifier.
    pub name: String,
    /// Outcome status.
    pub status: CheckStatus,
    /// Plaintext-free explanation.
    pub message: String,
}

/// Complete `doctor` diagnostic report.
#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    /// Overall pass/fail (`false` if any check has status `fail`).
    pub ok: bool,
    /// Ordered diagnostic checks.
    pub checks: Vec<CheckItem>,
    /// Copy-pasteable client setup snippets.
    pub setup_hints: Vec<String>,
}

/// Runs all offline `doctor` checks against the current environment.
pub fn run_doctor(opts: &DoctorOptions) -> DoctorReport {
    let mut checks = Vec::new();

    check_base_url(
        &mut checks,
        "ANTHROPIC_BASE_URL",
        opts.port,
        false,
        &format!("export ANTHROPIC_BASE_URL=http://127.0.0.1:{}", opts.port),
    );
    check_key_presence(&mut checks, "ANTHROPIC_API_KEY");

    check_base_url(
        &mut checks,
        "OPENAI_BASE_URL",
        opts.port,
        true,
        &format!("export OPENAI_BASE_URL=http://127.0.0.1:{}/v1", opts.port),
    );
    check_key_presence(&mut checks, "OPENAI_API_KEY");

    check_proxy_env(&mut checks);
    check_policy_config(&mut checks);

    if !opts.no_probe {
        check_local_listener(&mut checks, opts.port);
    }

    let audit_path = opts
        .audit_log
        .clone()
        .unwrap_or_else(default_audit_log_path);
    check_audit_log(&mut checks, &audit_path);
    check_stage2_ner(&mut checks);
    check_keychain(&mut checks);

    let ok = !checks.iter().any(|c| c.status == CheckStatus::Fail);
    let port = opts.port;
    let setup_hints = vec![
        "One-command : localshield run -- <agent>  (e.g. `localshield run -- claude` or `localshield run --secrets redact -- opencode run ...`)".to_owned(),
        format!("Shell env   : eval \"$(localshield env --port {port})\""),
        format!("Claude Code : export ANTHROPIC_BASE_URL=http://127.0.0.1:{port}"),
        format!("Codex/OpenAI: export OPENAI_BASE_URL=http://127.0.0.1:{port}/v1"),
        "OpenCode    : use `localshield run -- opencode ...` (adds --standalone + OPENCODE_CONFIG_CONTENT)".to_owned(),
        "Proxy Bypass: export NO_PROXY=127.0.0.1,localhost".to_owned(),
    ];
    DoctorReport {
        ok,
        checks,
        setup_hints,
    }
}

fn check_base_url(
    checks: &mut Vec<CheckItem>,
    var_name: &str,
    port: u16,
    expect_v1: bool,
    hint: &str,
) {
    let Ok(val) = std::env::var(var_name) else {
        checks.push(CheckItem {
            name: var_name.to_owned(),
            status: CheckStatus::Warn,
            message: format!("unset (recommended: `{hint}`)"),
        });
        return;
    };
    let trimmed = val.trim();
    if trimmed.is_empty() {
        checks.push(CheckItem {
            name: var_name.to_owned(),
            status: CheckStatus::Warn,
            message: format!("empty (recommended: `{hint}`)"),
        });
        return;
    }

    // URL parsers normalize alternate IPv4 spellings, empty userinfo and
    // dot segments. Require the literal loopback URL the client should use
    // and never print the environment value, even on a successful check.
    let path = if expect_v1 { "/v1" } else { "/" };
    let expected = format!("http://127.0.0.1:{port}{path}");
    let valid_spelling = |base: &str| {
        trimmed.eq_ignore_ascii_case(base)
            || (!expect_v1 && trimmed.eq_ignore_ascii_case(base.trim_end_matches('/')))
    };
    let reason = match reqwest::Url::parse(trimmed) {
        Err(_) => Some("invalid URL"),
        Ok(url) if !url.username().is_empty() || url.password().is_some() => {
            Some("must not contain credentials")
        }
        Ok(url) if url.query().is_some() || url.fragment().is_some() => {
            Some("must not contain a query or fragment")
        }
        Ok(url) if url.scheme() != "http" => Some("must use http"),
        Ok(url) if url.host_str() != Some("127.0.0.1") => Some("must use 127.0.0.1"),
        Ok(url) if url.port_or_known_default() != Some(port) => Some("incorrect proxy port"),
        Ok(url) if url.path() != path => Some("incorrect provider path"),
        Ok(_)
            if !valid_spelling(&expected)
                && !(port == 80 && valid_spelling(&format!("http://127.0.0.1{path}"))) =>
        {
            Some("use the literal loopback URL")
        }
        Ok(_) => None,
    };
    let (status, message) = match reason {
        Some(reason) => (
            CheckStatus::Fail,
            format!("{reason} (recommended: `{hint}`)"),
        ),
        None => (
            CheckStatus::Ok,
            format!("configured for loopback proxy ({expected})"),
        ),
    };
    checks.push(CheckItem {
        name: var_name.to_owned(),
        status,
        message,
    });
}

fn check_key_presence(checks: &mut Vec<CheckItem>, var_name: &str) {
    let is_set = std::env::var(var_name)
        .ok()
        .is_some_and(|v| !v.trim().is_empty());
    checks.push(CheckItem {
        name: var_name.to_owned(),
        status: CheckStatus::Info,
        message: if is_set {
            "set (value redacted)".to_owned()
        } else {
            "unset".to_owned()
        },
    });
}

fn check_proxy_env(checks: &mut Vec<CheckItem>) {
    let proxy_vars = [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ];
    let set_vars: Vec<&str> = proxy_vars
        .iter()
        .copied()
        .filter(|name| {
            std::env::var(name)
                .ok()
                .is_some_and(|v| !v.trim().is_empty())
        })
        .collect();

    if set_vars.is_empty() {
        checks.push(CheckItem {
            name: "proxy_env".to_owned(),
            status: CheckStatus::Ok,
            message: "no global HTTP/HTTPS/ALL_PROXY variables set".to_owned(),
        });
        return;
    }

    let no_proxy = ["NO_PROXY", "no_proxy"]
        .iter()
        .find_map(|name| std::env::var(name).ok().filter(|v| !v.trim().is_empty()));
    // A localhost entry does not cover the IP literal used here.
    let bypasses_loopback = no_proxy.is_some_and(|list| {
        list.split(',')
            .map(str::trim)
            .any(|entry| matches!(entry, "127.0.0.1" | "127.0.0.0/8" | "*"))
    });

    if bypasses_loopback {
        checks.push(CheckItem {
            name: "proxy_env".to_owned(),
            status: CheckStatus::Ok,
            message: format!(
                "proxy env var(s) set ({}) and NO_PROXY bypasses 127.0.0.1 (values redacted)",
                set_vars.join(", ")
            ),
        });
    } else {
        checks.push(CheckItem {
            name: "proxy_env".to_owned(),
            status: CheckStatus::Warn,
            message: format!(
                "proxy env var(s) set ({}) without `127.0.0.1` in NO_PROXY (values redacted)",
                set_vars.join(", ")
            ),
        });
    }
}

/// BS-27: `doctor` must load the effective policy exactly like `localshield start`
/// does, so invalid policy files or a missing required team policy
/// (`LOCALSHIELD_REQUIRE_TEAM`) fail the checkup instead of passing with exit 0.
fn check_policy_config(checks: &mut Vec<CheckItem>) {
    match crate::config::load_with_ner(std::path::Path::new("."), None, &NerCliOverrides::default())
    {
        Ok(loaded) => {
            let detail = if loaded.team_expiry.is_some() {
                "signed team policy active and verified"
            } else {
                "global/project policy valid"
            };
            checks.push(CheckItem {
                name: "policy_config".to_owned(),
                status: CheckStatus::Ok,
                message: format!("{detail} (same load path as `start`)"),
            });
        }
        Err(_) => checks.push(CheckItem {
            name: "policy_config".to_owned(),
            status: CheckStatus::Fail,
            message: "policy configuration rejected, check local rules and signed team policy"
                .to_owned(),
        }),
    }
}

fn check_local_listener(checks: &mut Vec<CheckItem>, port: u16) {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    match TcpStream::connect_timeout(&addr, Duration::from_millis(100)) {
        Ok(_) => checks.push(CheckItem {
            name: "local_listener".to_owned(),
            status: CheckStatus::Ok,
            message: format!("proxy reachable on 127.0.0.1:{port}"),
        }),
        Err(_) => checks.push(CheckItem {
            name: "local_listener".to_owned(),
            status: CheckStatus::Info,
            message: format!("no listener active on 127.0.0.1:{port} (start with `localshield start --port {port}`)"),
        }),
    }
}

fn check_audit_log(checks: &mut Vec<CheckItem>, path: &Path) {
    if path.is_dir() {
        checks.push(CheckItem {
            name: "audit_log".to_owned(),
            status: CheckStatus::Fail,
            message: format!("audit log path `{}` is a directory", path.display()),
        });
        return;
    }
    if path.exists() {
        match verify_file(path) {
            Ok(report) => checks.push(CheckItem {
                name: "audit_log".to_owned(),
                status: CheckStatus::Ok,
                message: format!(
                    "hash chain verified ({} record(s)) at {}",
                    report.record_count,
                    path.display()
                ),
            }),
            Err(err) => checks.push(CheckItem {
                name: "audit_log".to_owned(),
                status: CheckStatus::Fail,
                message: format!("hash chain check failed at {}: {err}", path.display()),
            }),
        }
    } else if let Some(parent) = path.parent() {
        let writable = parent.as_os_str().is_empty() || parent.exists();
        checks.push(CheckItem {
            name: "audit_log".to_owned(),
            status: CheckStatus::Info,
            message: if writable {
                format!("not created yet ({})", path.display())
            } else {
                format!(
                    "parent directory will be created on start ({})",
                    path.display()
                )
            },
        });
    } else {
        checks.push(CheckItem {
            name: "audit_log".to_owned(),
            status: CheckStatus::Info,
            message: format!("not created yet ({})", path.display()),
        });
    }
}

fn check_stage2_ner(checks: &mut Vec<CheckItem>) {
    match Stage2NerDetector::bundled() {
        Ok(_) => checks.push(CheckItem {
            name: "stage2_ner".to_owned(),
            status: CheckStatus::Ok,
            message: format!(
                "bundled CPU ONNX NER verified (sha256: {}…)",
                &BUNDLED_NER_MODEL_SHA256[..12]
            ),
        }),
        Err(err) => checks.push(CheckItem {
            name: "stage2_ner".to_owned(),
            status: CheckStatus::Fail,
            message: format!("bundled ONNX NER check failed: {err}"),
        }),
    }
}

fn check_keychain(checks: &mut Vec<CheckItem>) {
    let health = OsKeychain::new().health_check();
    checks.push(CheckItem {
        name: "os_keychain".to_owned(),
        status: if health.available {
            CheckStatus::Ok
        } else {
            CheckStatus::Info
        },
        message: format!("{} — {}", health.backend, health.detail),
    });
}

fn render_text(report: &DoctorReport) -> String {
    let mut out = String::from("localshield doctor\n");
    for item in &report.checks {
        out.push_str(&format!(
            "  [{:<4}] {:<20} {}\n",
            item.status.label(),
            item.name,
            item.message
        ));
    }
    out.push_str("\nSetup hints:\n");
    for hint in &report.setup_hints {
        out.push_str(&format!("  {hint}\n"));
    }
    out
}

/// Executes `localshield doctor`. Returns exit code `0` if no check failed, `1` otherwise.
pub fn execute(opts: DoctorOptions) -> ExitCode {
    let report = run_doctor(&opts);
    match opts.format {
        OutputFormat::Text => print!("{}", render_text(&report)),
        OutputFormat::Json => match serde_json::to_string_pretty(&report) {
            Ok(json) => println!("{json}"),
            Err(_) => {
                eprintln!("localshield: failed to serialize doctor report");
                return ExitCode::from(2);
            }
        },
    }
    if report.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
