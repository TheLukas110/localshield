//! `localshield audit` — show, verify and export hash-chained JSONL audit receipts.

use std::fs;
use std::process::ExitCode;

use localshield_audit::{export_records, filter_records, format_utc_ms, read_records, verify_file};
use localshield_core::AuditAction;

use crate::args::AuditSubcommand;
use crate::default_audit_log_path;

/// Executes `localshield audit [show|verify|export]`.
///
/// All subcommands verify the entire SHA-256 hash chain first (fail-closed).
pub fn execute(sub: AuditSubcommand) -> ExitCode {
    match sub {
        AuditSubcommand::Verify { log } => {
            let path = log.unwrap_or_else(default_audit_log_path);
            match verify_file(&path) {
                Ok(report) => {
                    println!("audit verify: OK");
                    println!("  log        : {}", path.display());
                    println!("  records    : {}", report.record_count);
                    println!("  head_hash  : {}", report.head_hash);
                    if let (Some(first), Some(last)) =
                        (report.first_timestamp_utc_ms, report.last_timestamp_utc_ms)
                    {
                        println!(
                            "  time_range : {} .. {}",
                            format_utc_ms(first),
                            format_utc_ms(last)
                        );
                    }
                    println!(
                        "  actions    : redacted={} blocked={} rehydrated={} allowed={}",
                        report.redacted, report.blocked, report.rehydrated, report.allowed
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("localshield: audit verify FAILED: {err}");
                    ExitCode::from(1)
                }
            }
        }
        AuditSubcommand::Show { log, filter } => {
            let path = log.unwrap_or_else(default_audit_log_path);
            let records = match read_records(&path) {
                Ok(r) => r,
                Err(err) => {
                    eprintln!("localshield: audit log invalid or unreadable: {err}");
                    return ExitCode::from(1);
                }
            };
            let filtered = filter_records(&records, &filter);
            if filtered.is_empty() {
                println!(
                    "no matching audit records ({} total verified)",
                    records.len()
                );
                return ExitCode::SUCCESS;
            }
            println!(
                "{:<5} {:<24} {:<14} {:<10} {:<10} FINDINGS",
                "SEQ", "TIMESTAMP (UTC)", "GATE", "ACTION", "LATENCY"
            );
            for rec in filtered {
                let ev = &rec.event;
                let findings = if ev.findings.is_empty() {
                    "-".to_owned()
                } else {
                    ev.findings
                        .iter()
                        .map(|f| match &f.placeholder_id {
                            Some(ph) => format!("{}({}:{})", f.entity_type.tag(), f.count, ph),
                            None => format!("{}({})", f.entity_type.tag(), f.count),
                        })
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                println!(
                    "{:<5} {:<24} {:<14} {:<10} {:<10} {}",
                    rec.seq,
                    format_utc_ms(ev.timestamp_utc_ms),
                    ev.gate,
                    action_str(ev.action),
                    format!("{}us", ev.latency_us),
                    findings
                );
            }
            ExitCode::SUCCESS
        }
        AuditSubcommand::Export {
            log,
            filter,
            format,
            output,
        } => {
            let path = log.unwrap_or_else(default_audit_log_path);
            let report = match verify_file(&path) {
                Ok(r) => r,
                Err(err) => {
                    eprintln!("localshield: audit verify FAILED before export: {err}");
                    return ExitCode::from(1);
                }
            };
            let records = match read_records(&path) {
                Ok(r) => r,
                Err(err) => {
                    eprintln!("localshield: audit log invalid or unreadable: {err}");
                    return ExitCode::from(1);
                }
            };
            let filtered = filter_records(&records, &filter);
            let rendered = match export_records(&filtered, format, Some(&report.head_hash)) {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("localshield: audit export failed: {err}");
                    return ExitCode::from(1);
                }
            };
            if let Some(out_path) = output {
                if let Err(err) = write_restricted_file(&out_path, rendered.as_bytes()) {
                    eprintln!(
                        "localshield: failed to write export `{}`: {err}",
                        out_path.display()
                    );
                    return ExitCode::from(1);
                }
                eprintln!(
                    "localshield: exported {} record(s) as {} to {}",
                    filtered.len(),
                    format.as_str(),
                    out_path.display()
                );
            } else {
                print!("{rendered}");
            }
            ExitCode::SUCCESS
        }
    }
}

fn write_restricted_file(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(bytes)?;
    file.sync_data()
}

const fn action_str(action: AuditAction) -> &'static str {
    match action {
        AuditAction::Redacted => "redacted",
        AuditAction::Blocked => "blocked",
        AuditAction::Rehydrated => "rehydrated",
        AuditAction::Allowed => "allowed",
    }
}
