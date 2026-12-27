//! Fail-closed hash-chain verification and one-click compliance receipt export.

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use localshield_audit::{
    AuditFilter, ExportFormat, GENESIS_HASH, export_records, filter_records, format_utc_ms,
    read_verified_records, verify_file,
};
use localshield_cli::audit_cmd::write_restricted_file;
use localshield_core::{AuditAction, Gate};
use serde::{Deserialize, Serialize};

static EXPORT_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

const fn default_true() -> bool {
    true
}

/// Plaintext-free summary of a full SHA-256 audit hash-chain verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditVerifySummary {
    /// Always `true` when returned via `Ok(...)`; failed chains return an error.
    pub ok: bool,
    /// `false` when no audit log file has been created yet (e.g. first start in paused mode).
    #[serde(default = "default_true")]
    pub exists: bool,
    /// Total verified records in the hash chain.
    pub record_count: u64,
    /// SHA-256 hex digest of the final record (or genesis hash if empty).
    pub head_hash: String,
    /// First event timestamp (UTC RFC-3339), if any records exist.
    pub first_timestamp_utc: Option<String>,
    /// Last event timestamp (UTC RFC-3339), if any records exist.
    pub last_timestamp_utc: Option<String>,
    /// Count of redacted events.
    pub redacted: u64,
    /// Count of blocked events.
    pub blocked: u64,
    /// Count of rehydrated events.
    pub rehydrated: u64,
    /// Count of allowed events.
    pub allowed: u64,
}

/// Request payload for one-click audit compliance receipt export.
///
/// [`fmt::Debug`] is redacted to avoid leaking local filesystem paths or session IDs.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AuditExportRequest {
    /// Export format: `json`, `csv`, `markdown`, or `html`.
    pub format: String,
    /// Optional gate filter.
    pub gate: Option<Gate>,
    /// Optional action filter.
    pub action: Option<AuditAction>,
    /// Optional session id filter.
    pub session_id: Option<String>,
    /// Optional inclusive lower UTC millisecond timestamp.
    pub since_utc_ms: Option<u64>,
    /// Optional inclusive upper UTC millisecond timestamp.
    pub until_utc_ms: Option<u64>,
    /// Optional limit to the latest `N` matching records.
    pub limit: Option<usize>,
    /// Optional destination file path (Rust API only; rejected over WebView IPC per BS-32).
    pub output_path: Option<PathBuf>,
    /// When `true`, writes the verified receipt atomically (`0600`, `O_NOFOLLOW`) to a
    /// controller-managed filename inside `<audit_dir>/exports/` (safe for WebView IPC).
    pub save_to_exports_dir: bool,
}

impl fmt::Debug for AuditExportRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditExportRequest")
            .field("format", &self.format)
            .field("gate", &self.gate)
            .field("action", &self.action)
            .field("has_session_id", &self.session_id.is_some())
            .field("since_utc_ms", &self.since_utc_ms)
            .field("until_utc_ms", &self.until_utc_ms)
            .field("limit", &self.limit)
            .field("has_output_path", &self.output_path.is_some())
            .field("save_to_exports_dir", &self.save_to_exports_dir)
            .finish()
    }
}

/// Plaintext-free result of a verified compliance receipt export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditExportResult {
    /// Canonical export format name (`json`, `csv`, `markdown`, `html`).
    pub format: String,
    /// Number of exported (filtered) records.
    pub record_count: usize,
    /// Total records verified across the full chain before filtering.
    pub total_verified_records: u64,
    /// Verified chain head SHA-256 digest.
    pub head_hash: String,
    /// `true` when written to disk with `0600` permissions.
    pub written_to_file: bool,
    /// Suggested or saved basename (e.g. `localshield-audit-20261227-041500-1.html`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suggested_filename: Option<String>,
    /// Safe relative display label when saved to the managed exports directory.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub saved_path_label: Option<String>,
    /// Rendered receipt text when previewable or downloaded in UI.
    pub content: Option<String>,
}

/// Verifies the full SHA-256 hash chain of `audit_path` (fail-closed on any tampering or I/O error).
///
/// Clearly distinguishes a not-yet-created log file (`ErrorKind::NotFound` -> `exists: false`)
/// from a broken symlink, unreadable file, or tampered hash chain (all fail closed with `Err`).
pub fn verify_audit_log(audit_path: &Path) -> Result<AuditVerifySummary, String> {
    match fs::symlink_metadata(audit_path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(AuditVerifySummary {
                ok: true,
                exists: false,
                record_count: 0,
                head_hash: GENESIS_HASH.to_owned(),
                first_timestamp_utc: None,
                last_timestamp_utc: None,
                redacted: 0,
                blocked: 0,
                rehydrated: 0,
                allowed: 0,
            });
        }
        Ok(_) | Err(_) => {}
    }

    let report = verify_file(audit_path).map_err(|e| format!("audit verify failed: {e}"))?;
    Ok(AuditVerifySummary {
        ok: true,
        exists: true,
        record_count: report.record_count,
        head_hash: report.head_hash,
        first_timestamp_utc: report.first_timestamp_utc_ms.map(format_utc_ms),
        last_timestamp_utc: report.last_timestamp_utc_ms.map(format_utc_ms),
        redacted: report.redacted,
        blocked: report.blocked,
        rehydrated: report.rehydrated,
        allowed: report.allowed,
    })
}

fn export_extension(format: ExportFormat) -> &'static str {
    match format {
        ExportFormat::Json => "json",
        ExportFormat::Csv => "csv",
        ExportFormat::Markdown => "md",
        ExportFormat::Html => "html",
    }
}

fn build_export_filename(format: ExportFormat) -> String {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let utc = format_utc_ms(now_ms);
    let compact: String = utc
        .chars()
        .take(19)
        .filter(char::is_ascii_alphanumeric)
        .collect();
    let seq = EXPORT_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    format!(
        "localshield-audit-{compact}-{seq}.{}",
        export_extension(format)
    )
}

/// Verifies the complete SHA-256 hash chain first, filters matching records, renders the
/// compliance receipt (`json`, `csv`, `markdown`, `html`), and optionally writes it to disk
/// atomically with Unix `0600` permissions and `O_NOFOLLOW` protection.
pub fn export_audit_log(
    audit_path: &Path,
    request: &AuditExportRequest,
) -> Result<AuditExportResult, String> {
    let format = ExportFormat::from_str(&request.format).map_err(|_| {
        "unsupported export format (expected json, csv, markdown or html)".to_owned()
    })?;

    if matches!(fs::symlink_metadata(audit_path), Err(e) if e.kind() == io::ErrorKind::NotFound) {
        return Err(
            "no audit log exists yet; start the proxy first to initialize the hash-chained audit log"
                .to_owned(),
        );
    }

    // Verify the complete chain BEFORE filtering or writing any output file (fail-closed).
    let (report, records) = read_verified_records(audit_path)
        .map_err(|e| format!("audit verify failed before export: {e}"))?;

    let filter = AuditFilter {
        gate: request.gate,
        action: request.action,
        session_id: request.session_id.clone(),
        since_utc_ms: request.since_utc_ms,
        until_utc_ms: request.until_utc_ms,
        limit: request.limit,
    };
    let filtered = filter_records(&records, &filter);
    let rendered = export_records(&filtered, format, Some(&report.head_hash))
        .map_err(|e| format!("audit export failed: {e}"))?;
    let filename = build_export_filename(format);

    if let Some(out_path) = &request.output_path {
        if out_path.as_os_str().is_empty() {
            return Err("export output path must not be empty".into());
        }
        write_restricted_file(out_path, rendered.as_bytes())
            .map_err(|_| "failed to write compliance receipt file".to_owned())?;
        return Ok(AuditExportResult {
            format: format.as_str().to_owned(),
            record_count: filtered.len(),
            total_verified_records: report.record_count,
            head_hash: report.head_hash,
            written_to_file: true,
            suggested_filename: Some(filename),
            saved_path_label: None,
            content: None,
        });
    }

    if request.save_to_exports_dir {
        let exports_dir = audit_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .join("exports");
        match fs::symlink_metadata(&exports_dir) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                return Err("managed exports directory is invalid or a symlink".to_owned());
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err("cannot inspect managed exports directory".to_owned()),
        }
        let dest = exports_dir.join(&filename);
        write_restricted_file(&dest, rendered.as_bytes())
            .map_err(|_| "failed to write compliance receipt to exports directory".to_owned())?;
        return Ok(AuditExportResult {
            format: format.as_str().to_owned(),
            record_count: filtered.len(),
            total_verified_records: report.record_count,
            head_hash: report.head_hash,
            written_to_file: true,
            suggested_filename: Some(filename.clone()),
            saved_path_label: Some(format!("exports/{filename}")),
            content: Some(rendered),
        });
    }

    Ok(AuditExportResult {
        format: format.as_str().to_owned(),
        record_count: filtered.len(),
        total_verified_records: report.record_count,
        head_hash: report.head_hash,
        written_to_file: false,
        suggested_filename: Some(filename),
        saved_path_label: None,
        content: Some(rendered),
    })
}
