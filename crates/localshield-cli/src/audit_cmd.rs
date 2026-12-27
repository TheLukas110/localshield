//! `localshield audit` — show, verify and export hash-chained JSONL audit receipts.

use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};

use localshield_audit::{
    export_records, filter_records, format_utc_ms, read_records, read_verified_records, verify_file,
};
use localshield_core::AuditAction;

use crate::args::AuditSubcommand;
use crate::default_audit_log_path;

static RESTRICTED_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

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
            let (report, records) = match read_verified_records(&path) {
                Ok(r) => r,
                Err(err) => {
                    eprintln!("localshield: audit verify FAILED before export: {err}");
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

/// Atomically writes `bytes` to `path` using a `create_new` temporary file (`O_NOFOLLOW` and
/// `0600` permissions on Unix), `sync_data()`, and `rename`.
///
/// Fails closed if `path` is empty, is a symlink, or refers to a non-regular file (e.g. directory).
pub fn write_restricted_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if path.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "destination path must not be empty",
        ));
    }

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "refusing to overwrite symlink or non-regular file",
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.exists() {
        fs::create_dir_all(parent)?;
    }

    let seq = RESTRICTED_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(
        ".localshield-write.{}.{seq}.tmp",
        std::process::id()
    ));

    let result = (|| -> io::Result<()> {
        let mut file = create_restricted_temp_file(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_data()?;
        drop(file);
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    result
}

fn create_restricted_temp_file(path: &Path) -> io::Result<fs::File> {
    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags, open};
        use std::os::unix::fs::PermissionsExt;

        let fd = open(
            path,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
        let file = fs::File::from(fd);
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        options.open(path)
    }
}

const fn action_str(action: AuditAction) -> &'static str {
    match action {
        AuditAction::Redacted => "redacted",
        AuditAction::Blocked => "blocked",
        AuditAction::Rehydrated => "rehydrated",
        AuditAction::Allowed => "allowed",
    }
}
