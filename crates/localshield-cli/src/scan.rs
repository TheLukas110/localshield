//! `localshield scan <path>` or `localshield scan -` — offline dry runs for files and UTF-8 snippets.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use localshield_audit::JsonlAuditSink;
use localshield_core::{
    Action, AuditAction, AuditEvent, AuditFinding, AuditSink, ContentHint, Detector, EntityType,
    EventId, Finding, Gate, PipelineStage, PolicyEngine, ScanInput, SensitiveString, SessionId,
    ShieldError, validate_findings,
};
use localshield_detector::{ScanNerCache, Stage2NerDetector};
use localshield_vault::{RulePolicyEngine, coalesce_nested_pii, guard_stage};
use serde::Serialize;
use zeroize::{Zeroize, Zeroizing};

use crate::args::{OutputFormat, ScanOptions};
use crate::now_utc_ms;

const SKIP_DIRS: &[&str] = &[".git", "target", "node_modules"];
const NER_WAVE_SIZE: usize = 128;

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
        if name.eq_ignore_ascii_case("claude.md")
            || name.eq_ignore_ascii_case("agents.md")
            || name.eq_ignore_ascii_case(".cursorrules")
            || name.eq_ignore_ascii_case("copilot-instructions.md")
        {
            return Gate::SystemPrompt;
        }
    }
    let raw = path.to_string_lossy();
    if raw
        .as_bytes()
        .windows(7)
        .any(|w| w.eq_ignore_ascii_case(b".cursor"))
    {
        let normalized = raw.replace('\\', "/").to_lowercase();
        if normalized.contains("/.cursor/rules/") || normalized.starts_with(".cursor/rules/") {
            return Gate::SystemPrompt;
        }
    }
    Gate::RagChunk
}

/// Classifies a file's content hint based on its filename or extension.
pub fn classify_file_hint(path: &Path) -> ContentHint {
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        if name.eq_ignore_ascii_case("makefile")
            || name.eq_ignore_ascii_case("dockerfile")
            || name.eq_ignore_ascii_case("vagrantfile")
            || name.eq_ignore_ascii_case("justfile")
        {
            return ContentHint::Code;
        }
    }
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return ContentHint::Unknown;
    };
    if ext.len() > 12 || !ext.is_ascii() {
        return ContentHint::Unknown;
    }
    let mut buf = [0u8; 12];
    for (dst, &src) in buf.iter_mut().zip(ext.as_bytes()) {
        *dst = src.to_ascii_lowercase();
    }
    match &buf[..ext.len()] {
        b"rs" | b"py" | b"ts" | b"tsx" | b"js" | b"jsx" | b"mjs" | b"cjs" | b"go" | b"java"
        | b"kt" | b"kts" | b"c" | b"cc" | b"cpp" | b"cxx" | b"h" | b"hpp" | b"cs" | b"rb"
        | b"php" | b"swift" | b"scala" | b"zig" | b"lua" | b"pl" | b"sh" | b"bash" | b"zsh"
        | b"fish" | b"ps1" | b"sql" | b"graphql" | b"gql" | b"proto" | b"cmake" | b"mk" => {
            ContentHint::Code
        }
        b"md" | b"markdown" | b"txt" | b"rst" | b"adoc" => ContentHint::Prose,
        b"json" | b"jsonl" | b"ndjson" | b"csv" | b"tsv" => ContentHint::Structured,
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
    size_hint: usize,
) -> Result<Option<SensitiveString>, String> {
    let cap = size_hint.min(max_bytes.saturating_add(1));
    let mut raw = Zeroizing::new(Vec::with_capacity(cap));
    reader
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| format!("failed to read `{label}`: {}", e.kind()))?;
    // At the size boundary an incomplete trailing UTF-8 sequence can be
    // valid text. Only a definite encoding error establishes binary data.
    if memchr::memchr(0, &raw).is_some() {
        return Ok(None);
    }
    if raw.len() > max_bytes {
        if std::str::from_utf8(&raw).is_err_and(|e| e.error_len().is_some()) {
            return Ok(None);
        }
        return Err(format!(
            "input `{label}` exceeds --max-file-bytes ({max_bytes})"
        ));
    }
    match String::from_utf8(std::mem::take(&mut *raw)) {
        Ok(text) => Ok(Some(SensitiveString::new(text))),
        Err(e) => {
            e.into_bytes().zeroize();
            Ok(None)
        }
    }
}

struct ScannedFile {
    gate: Gate,
    blocked_count: usize,
    redacted_count: usize,
    findings: Vec<ScanFinding>,
    audit_findings: Vec<AuditFinding>,
    latency_us: u64,
}

enum FileOutcome {
    SkippedBinary(String),
    Scanned(ScannedFile),
}

struct Stage1File {
    display: String,
    text: SensitiveString,
    gate: Gate,
    hint: ContentHint,
    stage1_findings: Vec<Finding>,
    started: Instant,
}

enum Stage1Outcome {
    SkippedBinary(String),
    Ready(Stage1File),
}

fn finish_file_outcome(
    display: &str,
    text: &str,
    gate: Gate,
    found: Vec<Finding>,
    policy: &RulePolicyEngine,
    collect_audit: bool,
    started: Instant,
) -> Result<FileOutcome, String> {
    let mut actionable = Vec::with_capacity(found.len());
    for finding in found {
        let action = guard_stage(PipelineStage::Policy, || policy.decide(&finding, gate))
            .map_err(|e| format!("fail-closed policy error scanning `{display}`: {e}"))?;
        if action == Action::Allow {
            continue;
        }
        actionable.push((finding, action));
    }

    // Match the protected extent and strength of the HTTP and MCP pipeline.
    // Blocks remain visible even when the same bytes would be redacted.
    let actionable = coalesce_nested_pii(actionable);

    let mut blocked_count = 0usize;
    let mut redacted_count = 0usize;
    let mut findings = Vec::with_capacity(actionable.len());
    let mut audit_findings: Vec<AuditFinding> = Vec::new();

    if !actionable.is_empty() {
        let mut line_starts = vec![0usize];
        for idx in memchr::memchr_iter(b'\n', text.as_bytes()) {
            line_starts.push(idx + 1);
        }
        for (finding, action) in actionable {
            match action {
                Action::Block => blocked_count += 1,
                Action::RedactReversible | Action::RedactOneWay => redacted_count += 1,
                Action::Allow => continue,
            }
            let (line, column) = offset_to_line_col(text, &line_starts, finding.span.start());
            findings.push(ScanFinding {
                file: display.to_owned(),
                line,
                column,
                start_byte: finding.span.start(),
                end_byte: finding.span.end(),
                gate,
                entity_type: finding.entity_type.tag().to_owned(),
                rule_id: finding.rule_id.as_str().to_owned(),
                action: action_label(action).to_owned(),
            });
            if collect_audit {
                push_audit_finding(&mut audit_findings, finding.entity_type, finding.stage);
            }
        }
    }

    let latency_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    Ok(FileOutcome::Scanned(ScannedFile {
        gate,
        blocked_count,
        redacted_count,
        findings,
        audit_findings,
        latency_us,
    }))
}

fn read_and_stage1_one(
    file_path: &Path,
    display: &str,
    opts: &ScanOptions,
    detectors: &[Arc<dyn Detector>],
) -> Result<Stage1Outcome, String> {
    let file = fs::File::open(file_path)
        .map_err(|e| format!("failed to open `{display}`: {}", e.kind()))?;
    let hint_len = file
        .metadata()
        .ok()
        .and_then(|m| usize::try_from(m.len()).ok())
        .unwrap_or(0);
    let Some(input) = read_text(file, display, opts.max_file_bytes, hint_len)? else {
        return Ok(Stage1Outcome::SkippedBinary(display.to_owned()));
    };
    let gate = opts.gate.unwrap_or_else(|| classify_file_gate(file_path));
    let hint = opts.hint.unwrap_or_else(|| classify_file_hint(file_path));
    let started = Instant::now();
    let scan_input = ScanInput::new(input.expose(), gate).with_hint(hint);
    let stage1_findings = guard_stage(PipelineStage::Detect, || -> Result<_, ShieldError> {
        let mut found = Vec::new();
        for detector in detectors {
            let detected = detector.detect(&scan_input)?;
            validate_findings(detector.as_ref(), &scan_input, &detected)?;
            found.extend(detected);
        }
        Ok(found)
    })
    .map_err(|e| format!("fail-closed detector error scanning `{display}`: {e}"))?;
    Ok(Stage1Outcome::Ready(Stage1File {
        display: display.to_owned(),
        text: input,
        gate,
        hint,
        stage1_findings,
        started,
    }))
}

#[allow(clippy::too_many_arguments)]
fn scan_one_file(
    file_path: &Path,
    display: &str,
    stdin: bool,
    opts: &ScanOptions,
    detectors: &[Arc<dyn Detector>],
    ner: Option<&Stage2NerDetector>,
    ner_cache: Option<&ScanNerCache>,
    policy: &RulePolicyEngine,
    collect_audit: bool,
) -> Result<FileOutcome, String> {
    let input = if stdin {
        read_text(io::stdin().lock(), display, opts.max_file_bytes, 0)?
            .ok_or("stdin must be UTF-8 text without NUL bytes")?
    } else {
        let file = fs::File::open(file_path)
            .map_err(|e| format!("failed to open `{display}`: {}", e.kind()))?;
        let hint_len = file
            .metadata()
            .ok()
            .and_then(|m| usize::try_from(m.len()).ok())
            .unwrap_or(0);
        let Some(text) = read_text(file, display, opts.max_file_bytes, hint_len)? else {
            return Ok(FileOutcome::SkippedBinary(display.to_owned()));
        };
        text
    };
    let text = input.expose();

    let gate = opts.gate.unwrap_or_else(|| classify_file_gate(file_path));
    let hint = opts.hint.unwrap_or_else(|| classify_file_hint(file_path));
    let started = Instant::now();

    let scan_input = ScanInput::new(text, gate).with_hint(hint);
    let found = guard_stage(PipelineStage::Detect, || -> Result<_, ShieldError> {
        let mut found = Vec::new();
        for detector in detectors {
            let detected = detector.detect(&scan_input)?;
            validate_findings(detector.as_ref(), &scan_input, &detected)?;
            found.extend(detected);
        }
        if let Some(stage2) = ner {
            let detected = match ner_cache {
                Some(cache) => stage2.detect_with_scan_cache(&scan_input, cache)?,
                None => stage2.detect(&scan_input)?,
            };
            validate_findings(stage2, &scan_input, &detected)?;
            found.extend(detected);
        }
        Ok(found)
    })
    .map_err(|e| format!("fail-closed detector error scanning `{display}`: {e}"))?;

    finish_file_outcome(display, text, gate, found, policy, collect_audit, started)
}

fn apply_outcome(
    outcome: FileOutcome,
    report: &mut ScanReport,
    audit: Option<&JsonlAuditSink>,
    session_id: &SessionId,
    event_seq: &mut u64,
) -> Result<(), String> {
    match outcome {
        FileOutcome::SkippedBinary(display) => {
            report.skipped_binary += 1;
            report.skipped_binary_files.push(display);
        }
        FileOutcome::Scanned(file) => {
            report.files_scanned += 1;
            report.blocked_count += file.blocked_count;
            report.redacted_count += file.redacted_count;
            report.total_findings += file.findings.len();
            for finding in &file.findings {
                *report
                    .by_entity_type
                    .entry(finding.entity_type.clone())
                    .or_insert(0) += 1;
            }
            report.findings.extend(file.findings);

            if let Some(sink) = audit {
                *event_seq += 1;
                let event_id = EventId::new(format!("scan-{event_seq}"))
                    .map_err(|e| format!("failed to build scan event id: {e}"))?;
                let audit_action = if file.blocked_count > 0 {
                    AuditAction::Blocked
                } else if file.redacted_count > 0 {
                    AuditAction::Redacted
                } else {
                    AuditAction::Allowed
                };
                let event = AuditEvent {
                    event_id,
                    timestamp_utc_ms: now_utc_ms(),
                    session_id: session_id.clone(),
                    client_id: Some("localshield-scan".to_owned()),
                    upstream_host: None,
                    gate: file.gate,
                    action: audit_action,
                    findings: file.audit_findings,
                    latency_us: file.latency_us,
                };
                sink.record(&event)
                    .map_err(|e| format!("fail-closed audit error: {e}"))?;
            }
        }
    }
    Ok(())
}

/// Runs the dry-run scan and returns a plaintext-free [`ScanReport`].
pub fn run_scan(opts: &ScanOptions) -> Result<ScanReport, String> {
    let prof = std::env::var_os("LS_PROF").is_some();
    let t_all = Instant::now();
    let stdin = opts.path == Path::new("-");
    let targets = if stdin {
        vec![opts.path.clone()]
    } else {
        collect_targets(&opts.path)?
    };
    let t_collect = t_all.elapsed();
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
    let (detectors, ner, policy) = loaded.detectors_for_scan();
    let t_setup = t_all.elapsed();
    if prof {
        eprintln!(
            "[PROF] collect={:.2}ms setup+load_ner={:.2}ms targets={}",
            t_collect.as_secs_f64() * 1e3,
            (t_setup - t_collect).as_secs_f64() * 1e3,
            targets.len()
        );
    }
    let ner_cache = (ner.is_some() && targets.len() > 1).then(ScanNerCache::new);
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
    let collect_audit = audit.is_some();

    let workers = if stdin || targets.len() <= 1 {
        1
    } else {
        std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1)
            .min(targets.len())
    };

    if workers <= 1 {
        for (file_path, display) in &targets {
            let outcome = scan_one_file(
                file_path,
                display,
                stdin,
                opts,
                &detectors,
                ner.as_ref(),
                ner_cache.as_ref(),
                &policy,
                collect_audit,
            )?;
            apply_outcome(
                outcome,
                &mut report,
                audit.as_ref(),
                &session_id,
                &mut event_seq,
            )?;
        }
    } else if let (Some(stage2), Some(cache)) = (ner.as_ref(), ner_cache.as_ref()) {
        // Wave-batched parallel scan: pools Stage 2 NER windows across bounded file waves
        // to eliminate cross-thread duplicate work and fill SIMD batches cleanly.
        let mut prewarmed = false;
        let mut tot_s1 = 0.0f64;
        let mut tot_s2 = 0.0f64;
        let mut tot_fin = 0.0f64;
        for wave in targets.chunks(NER_WAVE_SIZE) {
            let tw0 = Instant::now();
            let wave_len = wave.len();
            let wave_workers = workers.min(wave_len);
            let next_idx = AtomicUsize::new(0);
            let first_err_idx = AtomicUsize::new(usize::MAX);
            let do_prewarm = !prewarmed && targets.len() >= 4;
            prewarmed = true;

            let (per_thread, prewarm_res) = std::thread::scope(|scope| {
                let prewarm_handle = do_prewarm.then(|| scope.spawn(|| stage2.prewarm_scan_backend()));
                let mut handles = Vec::with_capacity(wave_workers);
                for _ in 0..wave_workers {
                    handles.push(scope.spawn(|| {
                        let mut local = Vec::new();
                        loop {
                            let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                            if idx >= wave_len || idx > first_err_idx.load(Ordering::Relaxed) {
                                break;
                            }
                            let (file_path, display) = &wave[idx];
                            let res = read_and_stage1_one(file_path, display, opts, &detectors);
                            if res.is_err() {
                                first_err_idx.fetch_min(idx, Ordering::Relaxed);
                            }
                            local.push((idx, res));
                        }
                        local
                    }));
                }
                let mut out = Vec::with_capacity(handles.len());
                for handle in handles {
                    match handle.join() {
                        Ok(local) => out.push(local),
                        Err(_) => {
                            out.push(vec![(
                                0,
                                Err("fail-closed worker panic during scan".to_owned()),
                            )]);
                        }
                    }
                }
                let prewarm_res = match prewarm_handle {
                    Some(h) => h
                        .join()
                        .map_err(|_| "fail-closed worker panic during NER prewarm".to_owned())
                        .and_then(|r| {
                            r.map_err(|e| format!("fail-closed NER backend error: {e}"))
                        }),
                    None => Ok(()),
                };
                (out, prewarm_res)
            });
            prewarm_res?;
            let tw1 = Instant::now();
            tot_s1 += (tw1 - tw0).as_secs_f64();

            let mut ordered: Vec<Option<Result<Stage1Outcome, String>>> =
                (0..wave_len).map(|_| None).collect();
            for batch in per_thread {
                for (idx, res) in batch {
                    if let Some(slot) = ordered.get_mut(idx) {
                        if slot.as_ref().is_none_or(Result::is_ok) {
                            *slot = Some(res);
                        }
                    }
                }
            }

            // Preserve exact sequential error priority: process files strictly prior to
            // any Stage 1 failure through Stage 2 before surfacing that error.
            let mut prefix_items: Vec<Stage1Outcome> = Vec::with_capacity(wave_len);
            let mut trailing_err: Option<String> = None;
            for slot in ordered {
                match slot {
                    Some(Ok(item)) => prefix_items.push(item),
                    Some(Err(err)) => {
                        trailing_err = Some(err);
                        break;
                    }
                    None => {
                        trailing_err = Some("fail-closed missing scan result".to_owned());
                        break;
                    }
                }
            }

            let mut ready_indices: Vec<usize> = Vec::with_capacity(prefix_items.len());
            let mut scan_inputs: Vec<ScanInput<'_>> = Vec::with_capacity(prefix_items.len());
            for (i, item) in prefix_items.iter().enumerate() {
                if let Stage1Outcome::Ready(f) = item {
                    ready_indices.push(i);
                    scan_inputs.push(ScanInput::new(f.text.expose(), f.gate).with_hint(f.hint));
                }
            }

            let tw2 = Instant::now();
            let ner_results = if scan_inputs.is_empty() {
                Vec::new()
            } else {
                guard_stage(PipelineStage::Detect, || -> Result<_, ShieldError> {
                    let per_file =
                        stage2.detect_batch_with_scan_cache(&scan_inputs, cache, wave_workers)?;
                    for (inp, detected) in scan_inputs.iter().zip(per_file.iter()) {
                        validate_findings(stage2, inp, detected)?;
                    }
                    Ok(per_file)
                })
                .map_err(|e| format!("fail-closed detector error during wave scan: {e}"))?
            };
            let tw3 = Instant::now();
            tot_s2 += (tw3 - tw2).as_secs_f64();

            let mut ner_iter = ner_results.into_iter();
            let mut ready_cursor = 0usize;
            for (i, item) in prefix_items.into_iter().enumerate() {
                let outcome = match item {
                    Stage1Outcome::SkippedBinary(display) => FileOutcome::SkippedBinary(display),
                    Stage1Outcome::Ready(mut f) => {
                        if ready_indices.get(ready_cursor) == Some(&i) {
                            ready_cursor += 1;
                            if let Some(ner_found) = ner_iter.next() {
                                f.stage1_findings.extend(ner_found);
                            }
                        }
                        finish_file_outcome(
                            &f.display,
                            f.text.expose(),
                            f.gate,
                            f.stage1_findings,
                            &policy,
                            collect_audit,
                            f.started,
                        )?
                    }
                };
                apply_outcome(
                    outcome,
                    &mut report,
                    audit.as_ref(),
                    &session_id,
                    &mut event_seq,
                )?;
            }
            tot_fin += tw3.elapsed().as_secs_f64();

            if let Some(err) = trailing_err {
                return Err(err);
            }
        }
        if prof {
            eprintln!(
                "[PROF] waves: s1+io+prewarm={:.2}ms s2_wave={:.2}ms finish={:.2}ms total={:.2}ms",
                tot_s1 * 1e3,
                tot_s2 * 1e3,
                tot_fin * 1e3,
                t_all.elapsed().as_secs_f64() * 1e3
            );
        }
    } else {
        let next_idx = AtomicUsize::new(0);
        // Track the lowest failing target index so workers stop scanning later files
        // while preserving exact sequential error priority.
        let first_err_idx = AtomicUsize::new(usize::MAX);
        let target_count = targets.len();
        let per_thread: Vec<Vec<(usize, Result<FileOutcome, String>)>> =
            std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(workers);
                for _ in 0..workers {
                    handles.push(scope.spawn(|| {
                        let mut local = Vec::new();
                        loop {
                            let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                            if idx >= target_count || idx > first_err_idx.load(Ordering::Relaxed) {
                                break;
                            }
                            let (file_path, display) = &targets[idx];
                            let res = scan_one_file(
                                file_path,
                                display,
                                false,
                                opts,
                                &detectors,
                                ner.as_ref(),
                                ner_cache.as_ref(),
                                &policy,
                                collect_audit,
                            );
                            if res.is_err() {
                                first_err_idx.fetch_min(idx, Ordering::Relaxed);
                            }
                            local.push((idx, res));
                        }
                        local
                    }));
                }
                let mut out = Vec::with_capacity(handles.len());
                for handle in handles {
                    match handle.join() {
                        Ok(local) => out.push(local),
                        Err(_) => {
                            out.push(vec![(
                                0,
                                Err("fail-closed worker panic during scan".to_owned()),
                            )]);
                        }
                    }
                }
                out
            });

        let mut ordered: Vec<Option<Result<FileOutcome, String>>> =
            (0..target_count).map(|_| None).collect();
        for batch in per_thread {
            for (idx, res) in batch {
                if let Some(slot) = ordered.get_mut(idx) {
                    if slot.as_ref().is_none_or(Result::is_ok) {
                        *slot = Some(res);
                    }
                }
            }
        }

        for slot in ordered {
            let outcome = match slot {
                Some(Ok(outcome)) => outcome,
                Some(Err(err)) => return Err(err),
                None => return Err("fail-closed missing scan result".to_owned()),
            };
            apply_outcome(
                outcome,
                &mut report,
                audit.as_ref(),
                &session_id,
                &mut event_seq,
            )?;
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
