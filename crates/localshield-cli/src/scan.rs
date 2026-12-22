//! `localshield scan <path>` — offline, plaintext-free dry-run audit of files or directories.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use localshield_audit::JsonlAuditSink;
use localshield_core::{
    Action, AuditAction, AuditEvent, AuditFinding, AuditSink, Detector, EntityType, EventId, Gate,
    PipelineStage, PolicyEngine, ScanInput, SessionId, ShieldError, validate_findings,
};
use localshield_detector::Stage1Detector;
use localshield_vault::{RulePolicyEngine, guard_stage, resolve_overlaps};
use serde::Serialize;

use crate::args::{OutputFormat, ScanOptions};
use crate::now_utc_ms;

const SKIP_DIRS: &[&str] = &[".git", "target", "node_modules"];

/// Plaintext-free description of one scan finding.
#[derive(Debug, Clone, Serialize)]
pub struct ScanFinding {
    /// Scanned file path.
    pub file: String,
    /// 1-based line number.
    pub line: usize,
    /// 1-based Unicode scalar column number.
    pub column: usize,
    /// Classified data gate.
    pub gate: Gate,
    /// Detected entity type tag.
    pub entity_type: String,
    /// Producing rule identifier.
    pub rule_id: String,
    /// Policy action that would be applied.
    pub action: String,
}

/// Complete plaintext-free dry-run scan report.
#[derive(Debug, Clone, Serialize)]
pub struct ScanReport {
    /// Number of text files scanned.
    pub files_scanned: usize,
    /// Number of binary or non-UTF-8 files explicitly skipped.
    pub skipped_binary: usize,
    /// Paths of skipped binary/non-UTF-8 files.
    pub skipped_binary_files: Vec<String>,
    /// Total actionable findings (`block`, `redact_reversible`, `redact_oneway`).
    pub total_findings: usize,
    /// Number of `block` findings.
    pub blocked_count: usize,
    /// Number of `redact_reversible` / `redact_oneway` findings.
    pub redacted_count: usize,
    /// Counts aggregated by entity type tag.
    pub by_entity_type: BTreeMap<String, usize>,
    /// Individual findings (strictly zero plaintext).
    pub findings: Vec<ScanFinding>,
}

/// Classifies a file's data gate based on its name/path.
pub fn classify_file_gate(path: &Path) -> Gate {
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "claude.md" | "agents.md" | ".cursorrules" | "copilot-instructions.md"
        ) {
            return Gate::SystemPrompt;
        }
    }
    let normalized = path.to_string_lossy().replace('\\', "/").to_lowercase();
    if normalized.contains("/.cursor/rules/") || normalized.starts_with(".cursor/rules/") {
        return Gate::SystemPrompt;
    }
    Gate::RagChunk
}

fn collect_targets(root: &Path) -> Result<Vec<PathBuf>, String> {
    let meta = fs::symlink_metadata(root)
        .map_err(|e| format!("cannot access scan target `{}`: {e}", root.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing to follow symlink scan target `{}`",
            root.display()
        ));
    }
    if meta.is_file() {
        return Ok(vec![root.to_path_buf()]);
    }
    if !meta.is_dir() {
        return Err(format!(
            "scan target `{}` is neither a regular file nor a directory",
            root.display()
        ));
    }

    let mut files = Vec::new();
    walk_dir(root, &mut files)?;
    files.sort();
    Ok(files)
}

fn walk_dir(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let mut entries: Vec<fs::DirEntry> = fs::read_dir(dir)
        .map_err(|e| format!("failed to read directory `{}`: {e}", dir.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("failed to enumerate directory `{}`: {e}", dir.display()))?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let ft = entry
            .file_type()
            .map_err(|e| format!("failed to inspect `{}`: {e}", entry.path().display()))?;
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            let name = entry.file_name();
            if SKIP_DIRS.iter().any(|skip| name.to_str() == Some(*skip)) {
                continue;
            }
            walk_dir(&path, out)?;
        } else if ft.is_file() {
            out.push(path);
        }
    }
    Ok(())
}

/// Runs the dry-run scan and returns a plaintext-free [`ScanReport`].
pub fn run_scan(opts: &ScanOptions) -> Result<ScanReport, String> {
    let targets = collect_targets(&opts.path)?;
    let detector = Stage1Detector::default();
    let policy = RulePolicyEngine::from_preset(opts.preset);
    let audit = match &opts.audit_log {
        Some(path) => {
            Some(JsonlAuditSink::open(path).map_err(|e| format!("failed to open audit log: {e}"))?)
        }
        None => None,
    };
    let session_id =
        SessionId::new("localshield-scan").map_err(|e| format!("invalid scan session id: {e}"))?;

    let mut report = ScanReport {
        files_scanned: 0,
        skipped_binary: 0,
        skipped_binary_files: Vec::new(),
        total_findings: 0,
        blocked_count: 0,
        redacted_count: 0,
        by_entity_type: BTreeMap::new(),
        findings: Vec::new(),
    };

    let mut event_seq: u64 = 0;

    for file_path in targets {
        let display = file_path.display().to_string();
        let meta =
            fs::metadata(&file_path).map_err(|e| format!("failed to inspect `{display}`: {e}"))?;
        let file_len = usize::try_from(meta.len()).unwrap_or(usize::MAX);
        if file_len > opts.max_file_bytes {
            return Err(format!(
                "file `{display}` exceeds --max-file-bytes ({} > {})",
                meta.len(),
                opts.max_file_bytes
            ));
        }

        let raw = fs::read(&file_path).map_err(|e| format!("failed to read `{display}`: {e}"))?;
        if raw.len() > opts.max_file_bytes {
            return Err(format!(
                "file `{display}` exceeds --max-file-bytes ({} > {})",
                raw.len(),
                opts.max_file_bytes
            ));
        }

        if raw.contains(&0) {
            report.skipped_binary += 1;
            report.skipped_binary_files.push(display);
            continue;
        }
        let Ok(text) = std::str::from_utf8(&raw) else {
            report.skipped_binary += 1;
            report.skipped_binary_files.push(display);
            continue;
        };

        report.files_scanned += 1;
        let gate = opts.gate.unwrap_or_else(|| classify_file_gate(&file_path));
        let started = Instant::now();

        let scan_input = ScanInput::new(text, gate);
        let found = guard_stage(PipelineStage::Detect, || -> Result<_, ShieldError> {
            let detected = detector.detect(&scan_input)?;
            validate_findings(&detector, &scan_input, &detected)?;
            Ok(resolve_overlaps(detected))
        })
        .map_err(|e| format!("fail-closed detector error scanning `{display}`: {e}"))?;

        let mut line_starts = vec![0usize];
        for (idx, b) in text.bytes().enumerate() {
            if b == b'\n' {
                line_starts.push(idx + 1);
            }
        }

        let mut file_has_block = false;
        let mut file_has_redact = false;
        let mut audit_findings: Vec<AuditFinding> = Vec::new();

        for finding in found {
            let action = guard_stage(PipelineStage::Policy, || policy.decide(&finding, gate))
                .map_err(|e| format!("fail-closed policy error scanning `{display}`: {e}"))?;
            if action == Action::Allow {
                continue;
            }
            match action {
                Action::Block => {
                    file_has_block = true;
                    report.blocked_count += 1;
                }
                Action::RedactReversible | Action::RedactOneWay => {
                    file_has_redact = true;
                    report.redacted_count += 1;
                }
                Action::Allow => {}
            }
            report.total_findings += 1;
            *report
                .by_entity_type
                .entry(finding.entity_type.tag().to_owned())
                .or_insert(0) += 1;

            let (line, column) = offset_to_line_col(text, &line_starts, finding.span.start());
            report.findings.push(ScanFinding {
                file: display.clone(),
                line,
                column,
                gate,
                entity_type: finding.entity_type.tag().to_owned(),
                rule_id: finding.rule_id.as_str().to_owned(),
                action: action_label(action).to_owned(),
            });

            push_audit_finding(&mut audit_findings, finding.entity_type, finding.stage);
        }

        if let Some(sink) = &audit {
            event_seq += 1;
            let event_id = EventId::new(format!("scan-{event_seq}"))
                .map_err(|e| format!("failed to build scan event id: {e}"))?;
            let audit_action = if file_has_block {
                AuditAction::Blocked
            } else if file_has_redact {
                AuditAction::Redacted
            } else {
                AuditAction::Allowed
            };
            let latency_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
            let event = AuditEvent {
                event_id,
                timestamp_utc_ms: now_utc_ms(),
                session_id: session_id.clone(),
                client_id: Some("localshield-scan".to_owned()),
                upstream_host: None,
                gate,
                action: audit_action,
                findings: audit_findings,
                latency_us,
            };
            sink.record(&event)
                .map_err(|e| format!("fail-closed audit error: {e}"))?;
        }
    }

    if let Some(sink) = &audit {
        sink.flush()
            .map_err(|e| format!("fail-closed audit flush error: {e}"))?;
    }

    Ok(report)
}

fn offset_to_line_col(text: &str, line_starts: &[usize], byte_offset: usize) -> (usize, usize) {
    let line_idx = match line_starts.binary_search(&byte_offset) {
        Ok(i) => i,
        Err(i) => i.saturating_sub(1),
    };
    let start = line_starts[line_idx];
    let col = text
        .get(start..byte_offset)
        .map(|slice| slice.chars().count() + 1)
        .unwrap_or(1);
    (line_idx + 1, col)
}

fn push_audit_finding(
    list: &mut Vec<AuditFinding>,
    entity_type: EntityType,
    detector_stage: localshield_core::DetectorStage,
) {
    if let Some(existing) = list
        .iter_mut()
        .find(|item| item.entity_type == entity_type && item.detector_stage == detector_stage)
    {
        existing.count = existing.count.saturating_add(1);
    } else {
        list.push(AuditFinding {
            entity_type,
            detector_stage,
            count: 1,
            placeholder_id: None,
            sha256_prefix_salted: None,
        });
    }
}

const fn action_label(action: Action) -> &'static str {
    match action {
        Action::Block => "block",
        Action::RedactReversible => "redact_reversible",
        Action::RedactOneWay => "redact_oneway",
        Action::Allow => "allow",
    }
}

fn render_text(report: &ScanReport) -> String {
    let mut out = String::new();
    for f in &report.findings {
        out.push_str(&format!(
            "{}:{}:{}: [{}] {} ({}) -> {}\n",
            f.file, f.line, f.column, f.gate, f.entity_type, f.rule_id, f.action
        ));
    }
    if report.skipped_binary > 0 {
        out.push_str(&format!(
            "skipped binary/non-UTF-8 files ({}):\n",
            report.skipped_binary
        ));
        for path in &report.skipped_binary_files {
            out.push_str(&format!("  - {path}\n"));
        }
    }
    out.push_str(&format!(
        "summary: files_scanned={} skipped_binary={} findings={} (block={} redact={})\n",
        report.files_scanned,
        report.skipped_binary,
        report.total_findings,
        report.blocked_count,
        report.redacted_count
    ));
    out
}

/// Executes `localshield scan`.
///
/// Exit codes: `0` clean, `1` findings detected, `2` error / fail-closed failure.
pub fn execute(opts: ScanOptions) -> ExitCode {
    let report = match run_scan(&opts) {
        Ok(r) => r,
        Err(msg) => {
            eprintln!("localshield: {msg}");
            return ExitCode::from(2);
        }
    };

    match opts.format {
        OutputFormat::Text => print!("{}", render_text(&report)),
        OutputFormat::Json => match serde_json::to_string_pretty(&report) {
            Ok(json) => println!("{json}"),
            Err(_) => {
                eprintln!("localshield: failed to serialize scan report");
                return ExitCode::from(2);
            }
        },
    }

    if report.total_findings > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}
