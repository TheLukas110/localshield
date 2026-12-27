//! Integration tests for hash-chained JSONL audit logging, tamper detection,
//! concurrency and compliance receipt exports (ADR-006 / P1.5).
#![cfg(test)]

use std::fs;
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use localshield_audit::{
    AuditFilter, AuditRecord, ExportFormat, GENESIS_HASH, JsonlAuditSink, compute_entry_hash,
    export_records, filter_records, read_records, read_verified_records, verify_bytes, verify_file,
};
use localshield_core::{
    AuditAction, AuditError, AuditEvent, AuditFinding, AuditSink, DetectorStage, EntityType,
    EventId, Gate, HashPrefix, Placeholder, PlaceholderTag, SessionId,
};
use serde_json::Value;

static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(1);

fn temp_log_path(label: &str) -> PathBuf {
    let id = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "localshield-audit-test-{}-{id}-{label}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir.join("audit.jsonl")
}

fn sample_event(seq_label: &str, gate: Gate, action: AuditAction, ts: u64) -> AuditEvent {
    let findings = if action == AuditAction::Allowed {
        vec![]
    } else {
        vec![AuditFinding {
            entity_type: if action == AuditAction::Blocked {
                EntityType::ApiKey
            } else {
                EntityType::Iban
            },
            detector_stage: DetectorStage::Deterministic,
            count: 2,
            placeholder_id: if action == AuditAction::Blocked {
                None
            } else {
                Some(Placeholder::new(
                    PlaceholderTag::new("IBAN").unwrap(),
                    NonZeroU32::new(1).unwrap(),
                ))
            },
            sha256_prefix_salted: Some(HashPrefix::new("9f86d081abcd").unwrap()),
        }]
    };
    AuditEvent {
        event_id: EventId::new(format!("evt-{seq_label}")).unwrap(),
        timestamp_utc_ms: ts,
        session_id: SessionId::new("ws-audit-test").unwrap(),
        client_id: Some("claude-code".into()),
        upstream_host: Some("api.anthropic.com".into()),
        gate,
        action,
        findings,
        latency_us: 420,
    }
}

#[test]
fn lifecycle_open_append_reopen_and_verify() {
    let path = temp_log_path("lifecycle");
    {
        let sink = JsonlAuditSink::open(&path).unwrap();
        sink.record(&sample_event(
            "1",
            Gate::SystemPrompt,
            AuditAction::Redacted,
            1_000,
        ))
        .unwrap();
        sink.record(&sample_event(
            "2",
            Gate::UserPrompt,
            AuditAction::Blocked,
            2_000,
        ))
        .unwrap();
        sink.flush().unwrap();
    }

    // Reopen and continue appending seamlessly to the existing hash chain.
    {
        let sink = JsonlAuditSink::open(&path).unwrap();
        sink.record(&sample_event(
            "3",
            Gate::ToolResult,
            AuditAction::Allowed,
            3_000,
        ))
        .unwrap();
        sink.record(&sample_event(
            "4",
            Gate::McpToolArgs,
            AuditAction::Rehydrated,
            4_000,
        ))
        .unwrap();
    }

    let report = verify_file(&path).unwrap();
    assert_eq!(report.record_count, 4);
    assert_eq!(report.first_timestamp_utc_ms, Some(1_000));
    assert_eq!(report.last_timestamp_utc_ms, Some(4_000));
    assert_eq!(report.redacted, 1);
    assert_eq!(report.blocked, 1);
    assert_eq!(report.allowed, 1);
    assert_eq!(report.rehydrated, 1);
    assert_ne!(report.head_hash, GENESIS_HASH);

    let records = read_records(&path).unwrap();
    assert_eq!(records.len(), 4);
    assert_eq!(records[0].seq, 1);
    assert_eq!(records[0].prev_hash, GENESIS_HASH);
    assert_eq!(records[1].prev_hash, records[0].entry_hash);
    assert_eq!(records[3].entry_hash, report.head_hash);

    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn tamper_matrix_detects_every_mutation_and_refuses_reopen() {
    let path = temp_log_path("tamper");
    let sink = JsonlAuditSink::open(&path).unwrap();
    sink.record(&sample_event(
        "1",
        Gate::UserPrompt,
        AuditAction::Redacted,
        1_000,
    ))
    .unwrap();
    sink.record(&sample_event(
        "2",
        Gate::SystemPrompt,
        AuditAction::Blocked,
        2_000,
    ))
    .unwrap();
    sink.record(&sample_event(
        "3",
        Gate::RagChunk,
        AuditAction::Allowed,
        3_000,
    ))
    .unwrap();
    drop(sink);

    let valid_text = fs::read_to_string(&path).unwrap();
    let lines: Vec<&str> = valid_text.lines().collect();
    assert_eq!(lines.len(), 3);

    // 1. Field mutations (action, count, latency_us, gate, timestamp_utc_ms)
    let mutations = [
        valid_text.replace(r#""action":"redacted""#, r#""action":"allowed""#),
        valid_text.replace(r#""count":2"#, r#""count":1"#),
        valid_text.replace(r#""latency_us":420"#, r#""latency_us":1"#),
        valid_text.replace(r#""gate":"system_prompt""#, r#""gate":"user_prompt""#),
        valid_text.replace(r#""timestamp_utc_ms":1000"#, r#""timestamp_utc_ms":9999"#),
    ];
    for mutated in mutations {
        assert_ne!(mutated, valid_text);
        assert!(matches!(
            verify_bytes(mutated.as_bytes()),
            Err(AuditError::ChainBroken { .. })
        ));
    }

    // 2. prev_hash & entry_hash mutations
    let mut rec0: AuditRecord = serde_json::from_str(lines[0]).unwrap();
    rec0.prev_hash = "f".repeat(64);
    let bad_prev = format!(
        "{}\n{}\n{}\n",
        serde_json::to_string(&rec0).unwrap(),
        lines[1],
        lines[2]
    );
    assert!(matches!(
        verify_bytes(bad_prev.as_bytes()),
        Err(AuditError::ChainBroken { .. })
    ));

    let mut rec0: AuditRecord = serde_json::from_str(lines[0]).unwrap();
    rec0.entry_hash = "e".repeat(64);
    let bad_entry = format!(
        "{}\n{}\n{}\n",
        serde_json::to_string(&rec0).unwrap(),
        lines[1],
        lines[2]
    );
    assert!(matches!(
        verify_bytes(bad_entry.as_bytes()),
        Err(AuditError::ChainBroken { .. })
    ));

    // 3. Deleted line, reordered lines, duplicate line, blank line, truncated line, invalid JSON
    let cases = [
        format!("{}\n{}\n", lines[0], lines[2]), // deleted middle line
        format!("{}\n{}\n{}\n", lines[1], lines[0], lines[2]), // reordered
        format!("{}\n{}\n{}\n", lines[0], lines[0], lines[2]), // duplicated
        format!("{}\n\n{}\n{}\n", lines[0], lines[1], lines[2]), // blank line
        valid_text.trim_end_matches('\n').to_owned(), // truncated (missing trailing LF)
        format!("{valid_text}{{not-json\n"),     // invalid JSON
    ];
    for case in cases {
        assert!(matches!(
            verify_bytes(case.as_bytes()),
            Err(AuditError::ChainBroken { .. })
        ));
    }

    // 4. Opening a tampered file with JsonlAuditSink::open must fail closed without altering it.
    let tampered = format!("{valid_text}partial");
    fs::write(&path, &tampered).unwrap();
    assert!(matches!(
        JsonlAuditSink::open(&path),
        Err(AuditError::ChainBroken { .. })
    ));
    assert_eq!(fs::read_to_string(&path).unwrap(), tampered);

    // 5. compute_entry_hash rejects invalid prev_hash
    assert!(matches!(
        compute_entry_hash(
            1,
            "not-a-hash",
            &sample_event("x", Gate::UserPrompt, AuditAction::Allowed, 0)
        ),
        Err(AuditError::ChainBroken { .. })
    ));

    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn concurrent_appends_produce_contiguous_valid_chain() {
    let path = temp_log_path("concurrent");
    let sink = Arc::new(JsonlAuditSink::open(&path).unwrap());

    let mut handles = Vec::new();
    for t in 0..8u64 {
        let s = Arc::clone(&sink);
        handles.push(thread::spawn(move || {
            for i in 0..20u64 {
                let ev = sample_event(
                    &format!("t{t}-{i}"),
                    Gate::ALL[(i as usize) % Gate::ALL.len()],
                    AuditAction::Redacted,
                    1_700_000_000_000 + t * 100 + i,
                );
                s.record(&ev).unwrap();
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    sink.flush().unwrap();

    let report = verify_file(&path).unwrap();
    assert_eq!(report.record_count, 160);
    assert_eq!(report.redacted, 160);

    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn export_formats_filtering_and_formula_safety() {
    let path = temp_log_path("export");
    let sink = JsonlAuditSink::open(&path).unwrap();
    let mut ev_formula = sample_event("formula", Gate::SystemPrompt, AuditAction::Redacted, 10_000);
    ev_formula.client_id = Some("=CMD|' /C calc'!A0".into());
    sink.record(&ev_formula).unwrap();
    sink.record(&sample_event(
        "blk",
        Gate::ToolResult,
        AuditAction::Blocked,
        20_000,
    ))
    .unwrap();
    sink.record(&sample_event(
        "ok",
        Gate::UserPrompt,
        AuditAction::Allowed,
        30_000,
    ))
    .unwrap();
    let (report, records) = read_verified_records(&path).unwrap();
    assert_eq!(report, verify_file(&path).unwrap());
    assert_eq!(records, read_records(&path).unwrap());

    // Filtering
    let filtered = filter_records(
        &records,
        &AuditFilter {
            action: Some(AuditAction::Blocked),
            ..AuditFilter::default()
        },
    );
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].event.gate, Gate::ToolResult);

    let limited = filter_records(
        &records,
        &AuditFilter {
            limit: Some(2),
            ..AuditFilter::default()
        },
    );
    assert_eq!(limited.len(), 2);
    assert_eq!(limited[0].seq, 2);
    assert_eq!(limited[1].seq, 3);

    // JSON receipt
    let json_text = export_records(&records, ExportFormat::Json, Some(&report.head_hash)).unwrap();
    let json: Value = serde_json::from_str(&json_text).unwrap();
    assert_eq!(json["schema_version"], "1");
    assert_eq!(json["record_count"], 3);
    assert_eq!(json["chain_head_hash"], report.head_hash);
    assert_eq!(json["summary"]["by_action"]["blocked"], 1);
    assert!(
        json["legal_notice"]
            .as_str()
            .unwrap()
            .contains("GDPR Art. 25")
    );

    // CSV formula-injection neutralization (including leading newline/whitespace before formula chars)
    let mut ev_ws_formula =
        sample_event("ws-formula", Gate::UserPrompt, AuditAction::Allowed, 35_000);
    ev_ws_formula.client_id = Some("\n=1+1".into());
    ev_ws_formula.upstream_host = Some("  +2+2".into());
    let mut extra_records = records.clone();
    extra_records.push(AuditRecord {
        seq: 4,
        prev_hash: records[2].entry_hash.clone(),
        entry_hash: compute_entry_hash(4, &records[2].entry_hash, &ev_ws_formula).unwrap(),
        event: ev_ws_formula,
    });
    let csv = export_records(&extra_records, ExportFormat::Csv, Some(&report.head_hash)).unwrap();
    assert!(csv.starts_with("seq,timestamp_utc,"));
    assert!(
        csv.contains("'=CMD|' /C calc'!A0"),
        "formula cell must be neutralized: {csv}"
    );
    assert!(
        csv.contains("\"'\n=1+1\""),
        "leading newline formula cell must be neutralized: {csv}"
    );
    assert!(
        csv.contains("'  +2+2"),
        "leading whitespace formula cell must be neutralized: {csv}"
    );

    // Markdown receipt (DSGVO Art. 25/32 + pipe escaped)
    let md = export_records(&records, ExportFormat::Markdown, Some(&report.head_hash)).unwrap();
    assert!(md.contains("Art. 25 & Art. 32 DSGVO"));
    assert!(md.contains("Auftragsverarbeitungsvertrag"));
    assert!(md.contains(&report.head_hash));
    assert!(md.contains("`system_prompt`"));

    // HTML receipt uses the full source chain head, even for filtered records.
    let html_format: ExportFormat = "html".parse().unwrap();
    assert_eq!(html_format.as_str(), "html");
    let html = export_records(&records, html_format, Some(&report.head_hash)).unwrap();
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains("Art. 25 &amp; Art. 32 DSGVO"));
    assert!(html.contains("Auftragsverarbeitungsvertrag"));
    assert!(html.contains("&lt;IBAN_1&gt;"));
    assert!(!html.contains("<IBAN_1>"));
    assert!(html.contains(&report.head_hash));
    assert!(html.contains("system_prompt"));
    assert!(!html.contains("<script"));

    let html = export_records(&filtered, html_format, Some(&report.head_hash)).unwrap();
    assert!(html.contains(&report.head_hash));
    assert!(html.contains(&filtered[0].entry_hash));
    assert!(!html.contains(&records[0].entry_hash));
    assert!(html.contains("tool_result"));
    assert!(!html.contains("system_prompt"));

    let empty = export_records(&[], html_format, Some(GENESIS_HASH)).unwrap();
    assert!(empty.contains(GENESIS_HASH));
    assert!(empty.contains("</html>"));

    let _ = fs::remove_dir_all(path.parent().unwrap());
}

// Synthetic fixtures. Each process owns an independent sink, as do the CLI and tray.
#[test]
fn independent_processes_share_the_verified_tail() {
    const CHILD_LOG: &str = "LOCALSHIELD_SYNTHETIC_CHILD_LOG";
    if let Some(path) = std::env::var_os(CHILD_LOG) {
        let sink = JsonlAuditSink::open(path).unwrap();
        for n in 0..8 {
            sink.record(&sample_event(
                &format!("child-{n}"),
                Gate::ToolResult,
                AuditAction::Allowed,
                n,
            ))
            .unwrap();
        }
        return;
    }
    let path = temp_log_path("shared-tail");
    let a = JsonlAuditSink::open(&path).unwrap();
    let b = JsonlAuditSink::open(&path).unwrap();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "independent_processes_share_the_verified_tail"])
        .env(CHILD_LOG, &path)
        .spawn()
        .unwrap();
    for n in 0..8 {
        for (writer, label) in [(&a, "a"), (&b, "b")] {
            writer
                .record(&sample_event(
                    &format!("{label}-{n}"),
                    Gate::SystemPrompt,
                    AuditAction::Redacted,
                    n,
                ))
                .unwrap();
        }
    }
    assert!(child.wait().unwrap().success());
    let (report, records) = read_verified_records(&path).unwrap();
    assert_eq!(report.record_count, 24);
    assert_eq!(report.allowed, 8);
    assert_eq!(report.redacted, 16);
    assert_eq!(records.len(), 24);
    assert_eq!(verify_file(&path).unwrap(), report);
    drop((a, b));
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn cancellation_during_sync_rolls_back_before_unlock() {
    let path = temp_log_path("rollback");
    let sink = JsonlAuditSink::open(&path).unwrap();
    let event = sample_event("rollback", Gate::ToolResult, AuditAction::Allowed, 1);
    sink.record(&event).unwrap();
    let original = fs::read(&path).unwrap();
    let check = || {
        if fs::metadata(&path).unwrap().len() > original.len() as u64 {
            return Err(AuditError::Io {
                reason: "synthetic cancellation".into(),
            });
        }
        Ok(())
    };
    assert!(sink.record_guarded(&event, &check).is_err());
    assert_eq!(fs::read(&path).unwrap(), original);
    sink.record(&event).unwrap();
    assert_eq!(verify_file(&path).unwrap().record_count, 2);
    drop(sink);
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn held_os_lock_fails_closed_in_bounded_time() {
    use std::time::Duration;
    let path = temp_log_path("busy");
    let sink = JsonlAuditSink::open(&path).unwrap();
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    fs2::FileExt::lock_exclusive(&file).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let handle = thread::spawn(move || {
        let event = sample_event("busy", Gate::ToolResult, AuditAction::Allowed, 1);
        let _ = tx.send(sink.record(&event));
    });
    let result = rx.recv_timeout(Duration::from_millis(1750));
    fs2::FileExt::unlock(&file).unwrap();
    handle.join().unwrap();
    assert!(matches!(result, Ok(Err(AuditError::Io { .. }))));
    assert_eq!(verify_file(&path).unwrap().record_count, 0);
    drop(file);
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn same_size_replacement_of_the_last_verified_record_prevents_append() {
    let path = temp_log_path("replaced-tail");
    let writer = JsonlAuditSink::open(&path).unwrap();
    let event = sample_event("fixture-a", Gate::ToolResult, AuditAction::Allowed, 12);
    writer.record(&event).unwrap();
    let reopened = JsonlAuditSink::open(&path).unwrap();
    let original = fs::read_to_string(&path).unwrap();
    let replacement = original.replace("fixture-a", "fixture-b");
    assert_ne!(replacement, original);
    assert_eq!(replacement.len(), original.len());
    fs::write(&path, &replacement).unwrap();
    for sink in [&writer, &reopened] {
        assert!(matches!(
            sink.record(&event),
            Err(AuditError::ChainBroken { .. })
        ));
        assert_eq!(fs::read_to_string(&path).unwrap(), replacement);
    }
    drop((writer, reopened));
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn independent_writer_fails_closed_on_bad_or_truncated_tail() {
    use std::io::Write;
    let path = temp_log_path("bad-tail");
    let sink = JsonlAuditSink::open(&path).unwrap();
    let event = sample_event("fixture", Gate::ToolResult, AuditAction::Allowed, 12);
    sink.record(&event).unwrap();
    fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(b"invalid\n")
        .unwrap();
    let bytes = fs::read(&path).unwrap();
    assert!(matches!(
        sink.record(&event),
        Err(AuditError::ChainBroken { .. })
    ));
    assert_eq!(fs::read(&path).unwrap(), bytes);
    fs::write(&path, b"").unwrap();
    assert!(matches!(
        sink.record(&event),
        Err(AuditError::ChainBroken { .. })
    ));
    assert_eq!(fs::metadata(&path).unwrap().len(), 0);
    drop(sink);
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
}
