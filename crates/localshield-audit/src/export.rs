//! Filtering and compliance receipt export (JSON, CSV, Markdown).
//!
//! Exports never contain plaintext secrets or PII — only the metadata stored in
//! [`AuditRecord`]. CSV cells neutralize spreadsheet formula injection, and
//! Markdown cells escape table delimiters and newlines.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::str::FromStr;

use localshield_core::{AuditAction, AuditError, Gate};
use serde::{Deserialize, Serialize};

use crate::chain::AuditRecord;
use crate::time::format_utc_ms;

/// Supported compliance receipt export formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExportFormat {
    /// Structured JSON compliance receipt.
    Json,
    /// RFC 4180 CSV with formula-injection neutralization.
    Csv,
    /// Human-readable DSGVO Art. 25/32 audit receipt in Markdown (DE/EN).
    Markdown,
}

impl ExportFormat {
    /// Canonical lowercase name.
    pub const fn as_str(self) -> &'static str {
        match self {
            ExportFormat::Json => "json",
            ExportFormat::Csv => "csv",
            ExportFormat::Markdown => "markdown",
        }
    }
}

impl FromStr for ExportFormat {
    type Err = AuditError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "json" => Ok(ExportFormat::Json),
            "csv" => Ok(ExportFormat::Csv),
            "markdown" | "md" => Ok(ExportFormat::Markdown),
            _ => Err(AuditError::Serialization {
                reason: Cow::Borrowed("unsupported export format (expected json, csv or markdown)"),
            }),
        }
    }
}

/// Filter predicates for viewing and exporting audit records.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditFilter {
    /// Include only events from this data gate.
    pub gate: Option<Gate>,
    /// Include only events with this action.
    pub action: Option<AuditAction>,
    /// Include only events belonging to this session id.
    pub session_id: Option<String>,
    /// Inclusive lower bound on `timestamp_utc_ms`.
    pub since_utc_ms: Option<u64>,
    /// Inclusive upper bound on `timestamp_utc_ms`.
    pub until_utc_ms: Option<u64>,
    /// Keep at most the latest `N` matching records.
    pub limit: Option<usize>,
}

/// Returns the records matching `filter`, preserving chronological order.
pub fn filter_records(records: &[AuditRecord], filter: &AuditFilter) -> Vec<AuditRecord> {
    let mut matched: Vec<AuditRecord> = records
        .iter()
        .filter(|rec| {
            if let Some(gate) = filter.gate {
                if rec.event.gate != gate {
                    return false;
                }
            }
            if let Some(action) = filter.action {
                if rec.event.action != action {
                    return false;
                }
            }
            if let Some(session_id) = filter.session_id.as_deref() {
                if rec.event.session_id.as_str() != session_id {
                    return false;
                }
            }
            if let Some(since) = filter.since_utc_ms {
                if rec.event.timestamp_utc_ms < since {
                    return false;
                }
            }
            if let Some(until) = filter.until_utc_ms {
                if rec.event.timestamp_utc_ms > until {
                    return false;
                }
            }
            true
        })
        .cloned()
        .collect();

    if let Some(limit) = filter.limit {
        if matched.len() > limit {
            let start = matched.len() - limit;
            matched.drain(..start);
        }
    }
    matched
}

#[derive(Debug, Serialize, Deserialize)]
struct ExportSummary {
    by_action: BTreeMap<String, u64>,
    by_gate: BTreeMap<String, u64>,
    by_entity_type: BTreeMap<String, u64>,
}

impl ExportSummary {
    fn from_records(records: &[AuditRecord]) -> Self {
        let mut by_action: BTreeMap<String, u64> = BTreeMap::new();
        let mut by_gate: BTreeMap<String, u64> = BTreeMap::new();
        let mut by_entity_type: BTreeMap<String, u64> = BTreeMap::new();

        for rec in records {
            let action = match rec.event.action {
                AuditAction::Redacted => "redacted",
                AuditAction::Blocked => "blocked",
                AuditAction::Rehydrated => "rehydrated",
                AuditAction::Allowed => "allowed",
            };
            *by_action.entry(action.to_owned()).or_insert(0) += 1;
            *by_gate
                .entry(rec.event.gate.as_str().to_owned())
                .or_insert(0) += 1;
            for f in &rec.event.findings {
                *by_entity_type
                    .entry(f.entity_type.tag().to_owned())
                    .or_insert(0) += u64::from(f.count);
            }
        }

        Self {
            by_action,
            by_gate,
            by_entity_type,
        }
    }
}

const LEGAL_NOTICE_DE: &str = "Technische Datenminimierungs- und Pseudonymisierungsmaßnahme gemäß Art. 25 & Art. 32 DSGVO. Ersetzt keinen Auftragsverarbeitungsvertrag (AVV). Keine Klartext-Secrets oder -PII enthalten.";
const LEGAL_NOTICE_EN: &str = "Technical data minimization and pseudonymization measure under GDPR Art. 25 & Art. 32. Does not replace a Data Processing Agreement (DPA). Contains zero plaintext secrets or PII.";

#[derive(Serialize)]
struct JsonReceipt<'a> {
    schema_version: &'static str,
    generated_by: &'static str,
    legal_notice: &'static str,
    record_count: usize,
    chain_head_hash: Option<&'a str>,
    summary: ExportSummary,
    records: &'a [AuditRecord],
}

/// Exports `records` in the requested [`ExportFormat`].
pub fn export_records(
    records: &[AuditRecord],
    format: ExportFormat,
    chain_head_hash: Option<&str>,
) -> Result<String, AuditError> {
    match format {
        ExportFormat::Json => export_json(records, chain_head_hash),
        ExportFormat::Csv => Ok(export_csv(records)),
        ExportFormat::Markdown => Ok(export_markdown(records, chain_head_hash)),
    }
}

fn export_json(
    records: &[AuditRecord],
    chain_head_hash: Option<&str>,
) -> Result<String, AuditError> {
    let receipt = JsonReceipt {
        schema_version: "1",
        generated_by: "localshield",
        legal_notice: LEGAL_NOTICE_EN,
        record_count: records.len(),
        chain_head_hash,
        summary: ExportSummary::from_records(records),
        records,
    };
    let mut json =
        serde_json::to_string_pretty(&receipt).map_err(|_| AuditError::Serialization {
            reason: Cow::Borrowed("failed to serialize JSON audit receipt"),
        })?;
    json.push('\n');
    Ok(json)
}

fn export_csv(records: &[AuditRecord]) -> String {
    let mut out = String::from(
        "seq,timestamp_utc,timestamp_utc_ms,event_id,session_id,client_id,upstream_host,gate,action,entity_types,finding_count,placeholders,latency_us,entry_hash\n",
    );
    for rec in records {
        let ev = &rec.event;
        let entity_types: Vec<&str> = ev.findings.iter().map(|f| f.entity_type.tag()).collect();
        let placeholders: Vec<String> = ev
            .findings
            .iter()
            .filter_map(|f| f.placeholder_id.as_ref().map(ToString::to_string))
            .collect();
        let finding_count: u64 = ev.findings.iter().map(|f| u64::from(f.count)).sum();
        let fields = [
            rec.seq.to_string(),
            format_utc_ms(ev.timestamp_utc_ms),
            ev.timestamp_utc_ms.to_string(),
            ev.event_id.as_str().to_owned(),
            ev.session_id.as_str().to_owned(),
            ev.client_id.clone().unwrap_or_default(),
            ev.upstream_host.clone().unwrap_or_default(),
            ev.gate.as_str().to_owned(),
            action_str(ev.action).to_owned(),
            entity_types.join(";"),
            finding_count.to_string(),
            placeholders.join(";"),
            ev.latency_us.to_string(),
            rec.entry_hash.clone(),
        ];
        for (i, field) in fields.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&csv_escape(field));
        }
        out.push('\n');
    }
    out
}

fn export_markdown(records: &[AuditRecord], chain_head_hash: Option<&str>) -> String {
    let summary = ExportSummary::from_records(records);
    let mut out = String::new();
    let _ = writeln!(out, "# localshield Audit-Quittung / Compliance Receipt");
    let _ = writeln!(out);
    let _ = writeln!(out, "> **Hinweis:** {LEGAL_NOTICE_DE}");
    let _ = writeln!(out, ">");
    let _ = writeln!(out, "> **Note:** {LEGAL_NOTICE_EN}");
    let _ = writeln!(out);
    let _ = writeln!(out, "- **Einträge / Records:** {}", records.len());
    if let Some(head) = chain_head_hash {
        let _ = writeln!(out, "- **Chain Head (SHA-256):** `{head}`");
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "## Zusammenfassung / Summary");
    let _ = writeln!(out);
    let _ = writeln!(out, "| Aktion / Action | Anzahl / Count |");
    let _ = writeln!(out, "|---|---:|");
    for action in ["redacted", "blocked", "rehydrated", "allowed"] {
        let count = summary.by_action.get(action).copied().unwrap_or(0);
        let _ = writeln!(out, "| `{action}` | {count} |");
    }
    let _ = writeln!(out);
    if !summary.by_gate.is_empty() {
        let _ = writeln!(out, "| Daten-Tor / Gate | Anzahl / Count |");
        let _ = writeln!(out, "|---|---:|");
        for (gate, count) in &summary.by_gate {
            let _ = writeln!(out, "| `{gate}` | {count} |");
        }
        let _ = writeln!(out);
    }
    if !summary.by_entity_type.is_empty() {
        let _ = writeln!(out, "| Entitätstyp / Entity Type | Funde / Findings |");
        let _ = writeln!(out, "|---|---:|");
        for (entity, count) in &summary.by_entity_type {
            let _ = writeln!(out, "| `{entity}` | {count} |");
        }
        let _ = writeln!(out);
    }
    let _ = writeln!(out, "## Ereignisse / Events");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "| # | Zeit (UTC) | Tor / Gate | Aktion | Funde / Findings | Latenz (µs) | Hash (Prefix) |"
    );
    let _ = writeln!(out, "|---:|---|---|---|---|---:|---|");
    for rec in records {
        let ev = &rec.event;
        let findings_summary = if ev.findings.is_empty() {
            "—".to_owned()
        } else {
            ev.findings
                .iter()
                .map(|f| match &f.placeholder_id {
                    Some(ph) => format!("{}({}) `{}`", f.entity_type.tag(), f.count, ph),
                    None => format!("{}({})", f.entity_type.tag(), f.count),
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        let hash_prefix = &rec.entry_hash[..rec.entry_hash.len().min(12)];
        let _ = writeln!(
            out,
            "| {} | {} | `{}` | `{}` | {} | {} | `{}` |",
            rec.seq,
            md_escape(&format_utc_ms(ev.timestamp_utc_ms)),
            md_escape(ev.gate.as_str()),
            action_str(ev.action),
            md_escape(&findings_summary),
            ev.latency_us,
            md_escape(hash_prefix),
        );
    }
    out
}

const fn action_str(action: AuditAction) -> &'static str {
    match action {
        AuditAction::Redacted => "redacted",
        AuditAction::Blocked => "blocked",
        AuditAction::Rehydrated => "rehydrated",
        AuditAction::Allowed => "allowed",
    }
}

/// Escapes a CSV field per RFC 4180 and neutralizes spreadsheet formula injection.
fn csv_escape(raw: &str) -> String {
    let needs_formula_guard = matches!(
        raw.as_bytes().first(),
        Some(b'=' | b'+' | b'-' | b'@' | b'\t' | b'\r')
    );
    let guarded = if needs_formula_guard {
        let mut s = String::with_capacity(raw.len() + 1);
        s.push('\'');
        s.push_str(raw);
        s
    } else {
        raw.to_owned()
    };

    if guarded.contains([',', '"', '\n', '\r']) {
        let mut quoted = String::with_capacity(guarded.len() + 2);
        quoted.push('"');
        for ch in guarded.chars() {
            if ch == '"' {
                quoted.push('"');
            }
            quoted.push(ch);
        }
        quoted.push('"');
        quoted
    } else {
        guarded
    }
}

fn md_escape(raw: &str) -> String {
    raw.replace('|', "\\|").replace(['\r', '\n'], " ")
}
