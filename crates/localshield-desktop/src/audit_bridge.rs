//! Fail-closed hash-chain verification and one-click compliance receipt export.

use std::path::{Path, PathBuf};
use std::str::FromStr;

use localshield_audit::{
    AuditFilter, ExportFormat, export_records, filter_records, format_utc_ms,
    read_verified_records, verify_file,
};
use localshield_cli::audit_cmd::write_restricted_file;
use localshield_core::{AuditAction, Gate};
use serde::{Deserialize, Serialize};

/// Plaintext-free summary of a full SHA-256 audit hash-chain verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditVerifySummary {
    /// Always `true` when returned via `Ok(...)`; failed chains return an error.
    pub ok: bool,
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
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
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
    /// Optional destination file path (written with Unix `0600` permissions).
    pub output_path: Option<PathBuf>,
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
    /// `true` when written to `output_path` with `0600` permissions.
    pub written_to_file: bool,
    /// Rendered receipt text when not written directly to disk (or previewable).
    pub content: Option<String>,
}

/// Verifies the full SHA-256 hash chain of `audit_path` (fail-closed on any tampering).
pub fn verify_audit_log(audit_path: &Path) -> Result<AuditVerifySummary, String> {
    let report = verify_file(audit_path).map_err(|e| format!("audit verify failed: {e}"))?;
    Ok(AuditVerifySummary {
        ok: true,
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

/// Verifies the complete SHA-256 hash chain first, filters matching records, renders the
/// compliance receipt (`json`, `csv`, `markdown`, `html`), and optionally writes it to disk
/// with Unix `0600` permissions.
pub fn export_audit_log(
    audit_path: &Path,
    request: &AuditExportRequest,
) -> Result<AuditExportResult, String> {
    let format = ExportFormat::from_str(&request.format).map_err(|_| {
        "unsupported export format (expected json, csv, markdown or html)".to_owned()
    })?;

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
            content: None,
        });
    }

    Ok(AuditExportResult {
        format: format.as_str().to_owned(),
        record_count: filtered.len(),
        total_verified_records: report.record_count,
        head_hash: report.head_hash,
        written_to_file: false,
        content: Some(rendered),
    })
}
