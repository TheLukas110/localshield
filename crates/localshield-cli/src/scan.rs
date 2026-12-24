//! `localshield scan <path>` or `localshield scan -` — offline dry runs for files and UTF-8 snippets.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use localshield_audit::JsonlAuditSink;
use localshield_core::{
    Action, AuditAction, AuditEvent, AuditFinding, AuditSink, ContentHint, DetectorStage,
    EntityType, EventId, Gate, PipelineStage, PolicyEngine, ScanInput, SensitiveString, SessionId,
    ShieldError, Span, validate_findings,
};
use localshield_vault::guard_stage;
use serde::Serialize;
use zeroize::{Zeroize, Zeroizing};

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
    /// Zero-based UTF-8 byte range, end exclusive.
    pub start_byte: usize,
    pub end_byte: usize,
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

/// Classifies a file's content hint based on its filename or extension.
pub fn classify_file_hint(path: &Path) -> ContentHint {
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "makefile" | "dockerfile" | "vagrantfile" | "justfile"
        ) {
            return ContentHint::Code;
        }
    }
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .as_deref()
    {
        Some(
            "rs" | "py" | "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" | "go" | "java" | "kt"
            | "kts" | "c" | "cc" | "cpp" | "cxx" | "h" | "hpp" | "cs" | "rb" | "php" | "swift"
            | "scala" | "zig" | "lua" | "pl" | "sh" | "bash" | "zsh" | "fish" | "ps1" | "sql"
            | "graphql" | "gql" | "proto" | "cmake" | "mk",
        ) => ContentHint::Code,
        Some("md" | "markdown" | "txt" | "rst" | "adoc") => ContentHint::Prose,
        Some("json" | "jsonl" | "ndjson" | "csv" | "tsv") => ContentHint::Structured,
        _ => ContentHint::Unknown,
    }
}

fn collect_targets(root: &Path) -> Result<Vec<PathBuf>, String> {
    let meta = fs::symlink_metadata(root)
        .map_err(|e| format!("cannot access scan target: {}", e.kind()))?;
    if meta.file_type().is_symlink() {
        return Err("refusing to follow symlink scan target".into());
    }
    if meta.is_file() {
        return Ok(vec![root.to_path_buf()]);
    }
    if !meta.is_dir() {
        return Err("scan target is neither a regular file nor a directory".into());
    }

    let mut files = Vec::new();
    walk_dir(root, &mut files)?;
    files.sort();
    Ok(files)
}

fn walk_dir(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let mut entries: Vec<fs::DirEntry> = fs::read_dir(dir)
        .map_err(|e| format!("failed to read directory: {}", e.kind()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("failed to enumerate directory: {}", e.kind()))?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let ft = entry
            .file_type()
            .map_err(|e| format!("failed to inspect directory entry: {}", e.kind()))?;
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

// The extra byte distinguishes an input exactly at the limit from a truncated
// scan. Never report success for a partial snippet or an unreadable stdin.
fn read_text(
    reader: impl Read,
    label: &str,
    max_bytes: usize,
) -> Result<Option<SensitiveString>, String> {
    let mut raw = Zeroizing::new(Vec::new());
    reader
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| format!("failed to read `{label}`: {}", e.kind()))?;
    if raw.len() > max_bytes {
        return Err(format!(
            "input `{label}` exceeds --max-file-bytes ({max_bytes})"
        ));
    }
    if raw.contains(&0) {
        return Ok(None);
    }
    match String::from_utf8(std::mem::take(&mut *raw)) {
        Ok(text) => Ok(Some(SensitiveString::new(text))),
        Err(e) => {
            e.into_bytes().zeroize();
            Ok(None)
        }
    }
}

/// Runs the dry-run scan and returns a plaintext-free [`ScanReport`].
pub fn run_scan(opts: &ScanOptions) -> Result<ScanReport, String> {
    let stdin = opts.path == Path::new("-");
    let targets = if stdin {
        vec![opts.path.clone()]
    } else {
        collect_targets(&opts.path)?
    };
    let target = if stdin { Path::new(".") } else { &opts.path }
        .canonicalize()
        .map_err(|_| "cannot resolve scan target")?;
    let project_dir = if target.is_dir() {
        target.as_path()
    } else {
        target
            .parent()
            .ok_or("cannot resolve scan project directory")?
    };
    let loaded = crate::config::load_with_ner(project_dir, opts.preset, &opts.ner)?;
    let targets = targets
        .into_iter()
        .map(|path| {
            let label = if stdin {
                "<stdin>".to_owned()
            } else {
                loaded.path_label(&path)?
            };
            Ok((path, label))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let (detectors, policy) = loaded.detectors();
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

    for (file_path, display) in targets {
        let input = if stdin {
            read_text(io::stdin().lock(), &display, opts.max_file_bytes)?
                .ok_or("stdin must be UTF-8 text without NUL bytes")?
        } else {
            let file = fs::File::open(&file_path)
                .map_err(|e| format!("failed to open `{display}`: {}", e.kind()))?;
            let Some(text) = read_text(file, &display, opts.max_file_bytes)? else {
                report.skipped_binary += 1;
                report.skipped_binary_files.push(display);
                continue;
            };
            text
        };
        let text = input.expose();

        report.files_scanned += 1;
        let gate = opts.gate.unwrap_or_else(|| classify_file_gate(&file_path));
        let hint = opts.hint.unwrap_or_else(|| classify_file_hint(&file_path));
        let started = Instant::now();

        let scan_input = ScanInput::new(text, gate).with_hint(hint);
        let found = guard_stage(PipelineStage::Detect, || -> Result<_, ShieldError> {
            let mut found = Vec::new();
            for detector in &detectors {
                let detected = detector.detect(&scan_input)?;
                validate_findings(detector.as_ref(), &scan_input, &detected)?;
                found.extend(detected);
            }
            Ok(found)
        })
        .map_err(|e| format!("fail-closed detector error scanning `{display}`: {e}"))?;

        let mut actionable = Vec::with_capacity(found.len());
        let mut higher_spans: Vec<(Span, Action)> = Vec::new();
        for finding in found {
            let action = guard_stage(PipelineStage::Policy, || policy.decide(&finding, gate))
                .map_err(|e| format!("fail-closed policy error scanning `{display}`: {e}"))?;
            if action == Action::Allow {
                continue;
            }
            if finding.stage != DetectorStage::Ner {
                higher_spans.push((finding.span, action));
            }
            actionable.push((finding, action));
        }

        // Suppress redundant NER redactions only. A stricter rule (especially
        // BLOCK) and any uncovered bytes must remain visible in the dry run.
        actionable.retain(|(finding, action)| {
            finding.stage != DetectorStage::Ner
                || *action == Action::Block
                || !higher_spans
                    .iter()
                    .any(|(higher, other)| higher.contains(&finding.span) && other >= action)
        });
        actionable.sort_by_key(|(finding, _)| (finding.span.start(), finding.span.end()));

        let mut line_starts = vec![0usize];
        for (idx, b) in text.bytes().enumerate() {
            if b == b'\n' {
                line_starts.push(idx + 1);
            }
        }

        let mut file_has_block = false;
        let mut file_has_redact = false;
        let mut audit_findings: Vec<AuditFinding> = Vec::new();

        for (finding, action) in actionable {
            match action {
                Action::Block => {
                    file_has_block = true;
                    report.blocked_count += 1;
                }
                Action::RedactReversible | Action::RedactOneWay => {
                    file_has_redact = true;
                    report.redacted_count += 1;
                }
                Action::Allow => continue,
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
                start_byte: finding.span.start(),
                end_byte: finding.span.end(),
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
