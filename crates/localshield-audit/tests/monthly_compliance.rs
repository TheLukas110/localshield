//! Integration & security tests for P4.3 signed monthly compliance reports
//! (GDPR Art. 25/32, EU AI Act Art. 50, Ed25519 signing & fail-closed verification).
#![cfg(test)]

use std::fs;
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use localshield_audit::{
    CompliancePeriod, GENESIS_HASH, JsonlAuditSink, MONTHLY_REPORT_SCHEMA_VERSION,
    MonthlyExportFormat, OrganizationMetadata, SigningKey, build_signed_monthly_report,
    export_signed_monthly_report, generate_signed_monthly_report_from_file, read_verified_records,
    verify_monthly_report_against_log, verify_signed_monthly_report,
    verify_signed_monthly_report_json,
};
use localshield_core::{
    AuditAction, AuditError, AuditEvent, AuditFinding, AuditSink, DetectorStage, EntityType,
    EventId, Gate, HashPrefix, Placeholder, PlaceholderTag, SessionId,
};

static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(1);

fn temp_log_path(label: &str) -> PathBuf {
    let id = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "localshield-monthly-test-{}-{id}-{label}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir.join("audit.jsonl")
}

#[allow(clippy::too_many_arguments)]
fn make_event(
    id: &str,
    ts_utc_ms: u64,
    session: &str,
    client: Option<&str>,
    upstream: Option<&str>,
    gate: Gate,
    action: AuditAction,
    findings: Vec<AuditFinding>,
    latency_us: u64,
) -> AuditEvent {
    AuditEvent {
        event_id: EventId::new(id).unwrap(),
        timestamp_utc_ms: ts_utc_ms,
        session_id: SessionId::new(session).unwrap(),
        client_id: client.map(str::to_owned),
        upstream_host: upstream.map(str::to_owned),
        gate,
        action,
        findings,
        latency_us,
    }
}

fn finding(
    entity_type: EntityType,
    detector_stage: DetectorStage,
    count: u32,
    tag: Option<&str>,
) -> AuditFinding {
    AuditFinding {
        entity_type,
        detector_stage,
        count,
        placeholder_id: tag.map(|t| {
            Placeholder::new(PlaceholderTag::new(t).unwrap(), NonZeroU32::new(1).unwrap())
        }),
        sha256_prefix_salted: Some(HashPrefix::new("9f86d081abcd").unwrap()),
    }
}

#[test]
fn monthly_compliance_lifecycle_chaining_and_growing_log_verification() {
    let path = temp_log_path("lifecycle");
    let sink = JsonlAuditSink::open(&path).unwrap();

    let nov_2026 = CompliancePeriod::new(2026, 11).unwrap();
    let dec_2026 = CompliancePeriod::new(2026, 12).unwrap();
    let jan_2027 = CompliancePeriod::new(2027, 1).unwrap();

    let nov_start = nov_2026.start_utc_ms().unwrap();
    let dec_start = dec_2026.start_utc_ms().unwrap();
    let dec_end = dec_2026.end_utc_ms().unwrap();
    let jan_start = jan_2027.start_utc_ms().unwrap();

    // November 2026 record
    sink.record(&make_event(
        "evt-nov-1",
        nov_start + 5_000,
        "sess-nov",
        Some("claude-code"),
        Some("api.anthropic.com"),
        Gate::SystemPrompt,
        AuditAction::Redacted,
        vec![finding(
            EntityType::Iban,
            DetectorStage::Deterministic,
            1,
            Some("IBAN"),
        )],
        950,
    ))
    .unwrap();

    // December 2026 records spanning all 5 gates, 4 actions, and 3 detector stages
    sink.record(&make_event(
        "evt-dec-1",
        dec_start, // exact lower boundary
        "sess-dec-1",
        Some("claude-code"),
        Some("api.anthropic.com"),
        Gate::UserPrompt,
        AuditAction::Redacted,
        vec![
            finding(
                EntityType::Iban,
                DetectorStage::Deterministic,
                2,
                Some("IBAN"),
            ),
            finding(EntityType::Person, DetectorStage::Ner, 1, Some("PERSON")),
        ],
        1_200,
    ))
    .unwrap();
    sink.record(&make_event(
        "evt-dec-2",
        dec_start + 10_000,
        "sess-dec-1",
        Some("claude-code"),
        Some("api.anthropic.com"),
        Gate::SystemPrompt,
        AuditAction::Redacted,
        vec![finding(
            EntityType::Organization,
            DetectorStage::Dictionary,
            3,
            Some("KUNDE"),
        )],
        800,
    ))
    .unwrap();
    sink.record(&make_event(
        "evt-dec-3",
        dec_start + 20_000,
        "sess-dec-2",
        Some("openai-codex"),
        Some("api.openai.com"),
        Gate::RagChunk,
        AuditAction::Blocked,
        vec![finding(
            EntityType::ApiKey,
            DetectorStage::Deterministic,
            1,
            None,
        )],
        450,
    ))
    .unwrap();
    sink.record(&make_event(
        "evt-dec-4",
        dec_start + 30_000,
        "sess-dec-2",
        Some("openai-codex"),
        Some("api.openai.com"),
        Gate::McpToolArgs,
        AuditAction::Rehydrated,
        vec![finding(
            EntityType::Iban,
            DetectorStage::Deterministic,
            1,
            Some("IBAN"),
        )],
        600,
    ))
    .unwrap();
    sink.record(&make_event(
        "evt-dec-5",
        dec_end, // exact upper boundary
        "sess-dec-3",
        Some("claude-code"),
        Some("api.anthropic.com"),
        Gate::ToolResult,
        AuditAction::Allowed,
        vec![],
        2_500,
    ))
    .unwrap();
    sink.flush().unwrap();

    let signing_key = SigningKey::generate().unwrap();
    let verifying_key = signing_key.verifying_key();

    let mut org = OrganizationMetadata::new("Musterkanzlei GmbH").unwrap();
    org.controller_contact = Some("Datenschutzbeauftragter (DSB)".into());
    org.environment = Some("dev-workstations-dach".into());
    org.policy_preset = Some("kanzlei-203-stgb".into());
    org.ai_systems_in_scope = vec!["Claude Code".into(), "OpenAI Codex".into()];

    // Generate & sign November 2026 report
    let nov_signed = generate_signed_monthly_report_from_file(
        &path,
        nov_2026,
        org.clone(),
        dec_start + 1_000,
        None,
        &signing_key,
    )
    .unwrap();
    let nov_summary = verify_signed_monthly_report(&nov_signed, &verifying_key).unwrap();
    assert_eq!(nov_summary.period, nov_2026);
    assert_eq!(nov_summary.period_record_count, 1);

    // Chain December 2026 report to November 2026 report via previous_month_report_hash
    let dec_signed = generate_signed_monthly_report_from_file(
        &path,
        dec_2026,
        org,
        jan_start + 1_000,
        Some(&nov_summary.payload_sha256),
        &signing_key,
    )
    .unwrap();

    assert_eq!(
        dec_signed.report.schema_version,
        MONTHLY_REPORT_SCHEMA_VERSION
    );
    assert_eq!(dec_signed.report.period_label, "2026-12");
    assert_eq!(
        dec_signed.report.period_start_utc,
        "2026-12-01T00:00:00.000Z"
    );
    assert_eq!(dec_signed.report.period_end_utc, "2026-12-31T23:59:59.999Z");
    assert_eq!(dec_signed.report.chain_integrity.source_total_records, 6);
    assert_eq!(dec_signed.report.chain_integrity.period_record_count, 5);
    assert_eq!(dec_signed.report.chain_integrity.period_first_seq, Some(2));
    assert_eq!(dec_signed.report.chain_integrity.period_last_seq, Some(6));
    assert_eq!(
        dec_signed
            .report
            .chain_integrity
            .previous_month_report_hash
            .as_deref(),
        Some(nov_summary.payload_sha256.as_str())
    );

    // GDPR Art. 25/32 metrics
    let gdpr = &dec_signed.report.gdpr_art_25_32;
    assert_eq!(gdpr.total_events, 5);
    assert_eq!(gdpr.secrets_blocked_events, 1);
    assert_eq!(gdpr.pii_redacted_events, 2);
    assert_eq!(gdpr.unique_session_count, 3);
    assert_eq!(gdpr.by_action.get("redacted"), Some(&2));
    assert_eq!(gdpr.by_action.get("blocked"), Some(&1));
    assert_eq!(gdpr.by_action.get("rehydrated"), Some(&1));
    assert_eq!(gdpr.by_action.get("allowed"), Some(&1));
    for gate in Gate::ALL {
        assert_eq!(gdpr.by_gate.get(gate.as_str()), Some(&1));
    }
    assert_eq!(gdpr.by_entity_type.get("IBAN"), Some(&3));
    assert_eq!(gdpr.by_entity_type.get("PERSON"), Some(&1));
    assert_eq!(gdpr.by_entity_type.get("KUNDE"), Some(&3));
    assert_eq!(gdpr.by_entity_type.get("API_KEY"), Some(&1));
    assert_eq!(gdpr.by_detector_stage.get("deterministic"), Some(&4));
    assert_eq!(gdpr.by_detector_stage.get("dictionary"), Some(&3));
    assert_eq!(gdpr.by_detector_stage.get("ner"), Some(&1));
    assert_eq!(gdpr.latency_us_p50, Some(800));
    assert_eq!(gdpr.latency_us_p95, Some(2_500));
    assert_eq!(gdpr.latency_us_max, Some(2_500));

    // EU AI Act Art. 50 metrics
    let ai = &dec_signed.report.eu_ai_act_art_50;
    assert!(!ai.plaintext_stored);
    assert_eq!(ai.gates_monitored.len(), 5);
    assert_eq!(ai.observed_clients.get("claude-code"), Some(&3));
    assert_eq!(ai.observed_clients.get("openai-codex"), Some(&2));
    assert_eq!(
        ai.observed_upstream_hosts.get("api.anthropic.com"),
        Some(&3)
    );
    assert_eq!(ai.observed_upstream_hosts.get("api.openai.com"), Some(&2));

    // Verify JSON roundtrip offline
    let json = export_signed_monthly_report(&dec_signed, &verifying_key, MonthlyExportFormat::Json)
        .unwrap();
    let (parsed, json_summary) =
        verify_signed_monthly_report_json(json.as_bytes(), &verifying_key).unwrap();
    assert_eq!(parsed, dec_signed);
    assert_eq!(
        json_summary.previous_month_report_hash.as_deref(),
        Some(nov_summary.payload_sha256.as_str())
    );

    // Append January 2027 records to the SAME audit log: December report must
    // still verify cleanly against the growing log!
    sink.record(&make_event(
        "evt-jan-1",
        jan_start + 500,
        "sess-jan",
        Some("claude-code"),
        Some("api.anthropic.com"),
        Gate::UserPrompt,
        AuditAction::Allowed,
        vec![],
        300,
    ))
    .unwrap();
    sink.flush().unwrap();

    verify_monthly_report_against_log(&dec_signed, &path, &verifying_key).unwrap();
    verify_monthly_report_against_log(&nov_signed, &path, &verifying_key).unwrap();

    // Now simulate a backdated insertion into December 2026: log verification MUST fail closed!
    sink.record(&make_event(
        "evt-dec-backdated",
        dec_start + 50_000,
        "sess-backdated",
        Some("claude-code"),
        Some("api.anthropic.com"),
        Gate::UserPrompt,
        AuditAction::Allowed,
        vec![],
        100,
    ))
    .unwrap();
    sink.flush().unwrap();

    assert!(matches!(
        verify_monthly_report_against_log(&dec_signed, &path, &verifying_key),
        Err(AuditError::ChainBroken { .. })
    ));

    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn tamper_matrix_and_key_substitution_fail_closed() {
    let path = temp_log_path("tamper");
    let sink = JsonlAuditSink::open(&path).unwrap();
    let dec_2026 = CompliancePeriod::new(2026, 12).unwrap();
    let dec_start = dec_2026.start_utc_ms().unwrap();

    sink.record(&make_event(
        "evt-1",
        dec_start + 1_000,
        "sess-1",
        Some("claude-code"),
        Some("api.anthropic.com"),
        Gate::SystemPrompt,
        AuditAction::Blocked,
        vec![finding(
            EntityType::ApiKey,
            DetectorStage::Deterministic,
            1,
            None,
        )],
        500,
    ))
    .unwrap();
    drop(sink);

    let trusted_signer = SigningKey::generate().unwrap();
    let trusted_verifier = trusted_signer.verifying_key();
    let org = OrganizationMetadata::new("Acme DACH AG").unwrap();

    let signed = generate_signed_monthly_report_from_file(
        &path,
        dec_2026,
        org.clone(),
        dec_start + 90_000,
        None,
        &trusted_signer,
    )
    .unwrap();

    // 1. Mutating any report field breaks verification AND blocks export.
    let mut m_org = signed.clone();
    m_org.report.organization.organization_name = "Other Corp".into();

    let mut m_blocked = signed.clone();
    m_blocked.report.gdpr_art_25_32.secrets_blocked_events = 0;

    let mut m_plaintext = signed.clone();
    m_plaintext.report.eu_ai_act_art_50.plaintext_stored = true;

    let mut m_period = signed.clone();
    m_period.report.period = CompliancePeriod::new(2026, 11).unwrap();

    let mut m_merkle = signed.clone();
    m_merkle.report.chain_integrity.period_records_merkle_root = GENESIS_HASH.to_owned();

    let mut m_algo = signed.clone();
    m_algo.signature.algorithm = "none".into();

    let mut m_key_id = signed.clone();
    m_key_id.signature.key_id = "0000000000000000".into();

    let mut m_digest = signed.clone();
    m_digest.signature.payload_sha256 = "a".repeat(64);

    for tampered in [
        m_org,
        m_blocked,
        m_plaintext,
        m_period,
        m_merkle,
        m_algo,
        m_key_id,
        m_digest,
    ] {
        assert!(matches!(
            verify_signed_monthly_report(&tampered, &trusted_verifier),
            Err(AuditError::ChainBroken { .. })
        ));
        assert!(matches!(
            export_signed_monthly_report(&tampered, &trusted_verifier, MonthlyExportFormat::Html),
            Err(AuditError::ChainBroken { .. })
        ));
    }

    // 2. Key-substitution attack: attacker generates a valid signature with a rogue key.
    let attacker_key = SigningKey::generate().unwrap();
    let forged = generate_signed_monthly_report_from_file(
        &path,
        dec_2026,
        org.clone(),
        dec_start + 90_000,
        None,
        &attacker_key,
    )
    .unwrap();
    assert!(matches!(
        verify_signed_monthly_report(&forged, &trusted_verifier),
        Err(AuditError::ChainBroken { .. })
    ));

    // 3. Tampered audit log (even outside target month) causes report generation to fail closed.
    let mut raw = fs::read_to_string(&path).unwrap();
    raw = raw.replace("\"latency_us\":500", "\"latency_us\":501");
    fs::write(&path, raw).unwrap();
    assert!(matches!(
        generate_signed_monthly_report_from_file(
            &path,
            CompliancePeriod::new(2026, 11).unwrap(), // different month!
            org,
            dec_start + 90_000,
            None,
            &trusted_signer,
        ),
        Err(AuditError::ChainBroken { .. })
    ));

    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn empty_period_exports_bilingual_dpo_certificates_with_escaping_and_disclaimers() {
    let path = temp_log_path("empty-export");
    let sink = JsonlAuditSink::open(&path).unwrap();
    let dec_2026 = CompliancePeriod::new(2026, 12).unwrap();
    let nov_2026 = CompliancePeriod::new(2026, 11).unwrap();
    let dec_start = dec_2026.start_utc_ms().unwrap();

    sink.record(&make_event(
        "evt-dec-only",
        dec_start + 1_000,
        "sess-1",
        Some("claude-code"),
        Some("api.anthropic.com"),
        Gate::UserPrompt,
        AuditAction::Allowed,
        vec![],
        200,
    ))
    .unwrap();
    drop(sink);

    let key = SigningKey::generate().unwrap();
    let verifier = key.verifying_key();

    // Adversarial HTML/Markdown characters in organization metadata must be escaped.
    let mut org = OrganizationMetadata::new("Kanzlei <script>alert(1)</script> | DACH").unwrap();
    org.controller_contact = Some("DPO & Team [link](https://evil.test) \\ `tick`".into());
    org.environment = Some("env`break`<img src=x>|prod".into());

    // Generate report for November 2026 (0 records in period, 1 record in source log).
    let signed = generate_signed_monthly_report_from_file(
        &path,
        nov_2026,
        org,
        dec_start + 5_000,
        None,
        &key,
    )
    .unwrap();

    assert_eq!(signed.report.chain_integrity.source_total_records, 1);
    assert_eq!(signed.report.chain_integrity.period_record_count, 0);
    assert_eq!(signed.report.chain_integrity.period_first_seq, None);
    assert_eq!(
        signed.report.chain_integrity.period_records_merkle_root,
        GENESIS_HASH
    );
    assert_eq!(signed.report.gdpr_art_25_32.latency_us_p50, None);
    verify_monthly_report_against_log(&signed, &path, &verifier).unwrap();

    // Markdown export
    let md_fmt: MonthlyExportFormat = "markdown".parse().unwrap();
    assert_eq!(md_fmt.as_str(), "markdown");
    let md = export_signed_monthly_report(&signed, &verifier, md_fmt).unwrap();
    assert!(md.contains("Art. 25 & Art. 32 DSGVO"));
    assert!(md.contains("Auftragsverarbeitungsvertrag (AVV)"));
    assert!(md.contains("Art. 50 EU AI Act"));
    assert!(md.contains(&signed.signature.signature_hex));
    assert!(md.contains(&signed.signature.payload_sha256));
    assert!(md.contains("\\| DACH"));
    // BS-29: Markdown must neutralize raw HTML, brackets, backslashes, and inline-code backticks.
    assert!(!md.contains("<script>alert(1)</script>"));
    assert!(!md.contains("<img src=x>"));
    assert!(md.contains("\\[link\\]"));
    assert!(md.contains("\\`tick\\`"));
    assert!(md.contains("``env`break`&lt;img src=x&gt;\\|prod``"));

    // HTML export: strict CSP, escaped XSS payload, zero external resources
    let html_fmt: MonthlyExportFormat = "html".parse().unwrap();
    let html = export_signed_monthly_report(&signed, &verifier, html_fmt).unwrap();
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains("default-src 'none'; style-src 'unsafe-inline'"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(!html.contains("<script>alert(1)</script>"));
    assert!(html.contains("Art. 25 &amp; Art. 32 DSGVO"));
    assert!(html.contains("Art. 50 EU AI Act"));
    assert!(html.contains(&signed.signature.signature_hex));
    assert!(html.contains("@media print"));

    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn bs29_html_includes_all_gdpr_kpis_log_cross_check_validates_summary_and_rejects_unknown_fields() {
    let path = temp_log_path("bs29");
    let sink = JsonlAuditSink::open(&path).unwrap();
    let dec_2026 = CompliancePeriod::new(2026, 12).unwrap();
    let dec_start = dec_2026.start_utc_ms().unwrap();

    sink.record(&make_event(
        "evt-1",
        dec_start + 1_000,
        "sess-a",
        Some("claude-code"),
        Some("api.anthropic.com"),
        Gate::SystemPrompt,
        AuditAction::Blocked,
        vec![finding(
            EntityType::ApiKey,
            DetectorStage::Deterministic,
            1,
            None,
        )],
        420,
    ))
    .unwrap();
    sink.record(&make_event(
        "evt-2",
        dec_start + 2_000,
        "sess-b",
        Some("openai-codex"),
        Some("api.openai.com"),
        Gate::UserPrompt,
        AuditAction::Redacted,
        vec![finding(
            EntityType::Iban,
            DetectorStage::Deterministic,
            2,
            Some("IBAN"),
        )],
        1_350,
    ))
    .unwrap();
    sink.flush().unwrap();
    drop(sink);

    let key = SigningKey::generate().unwrap();
    let verifier = key.verifying_key();
    let org = OrganizationMetadata::new("Prüfstelle DACH GmbH").unwrap();

    let signed = generate_signed_monthly_report_from_file(
        &path,
        dec_2026,
        org,
        dec_start + 9_000,
        None,
        &key,
    )
    .unwrap();

    // 1. HTML export must include all 7 GDPR Art. 25/32 header KPIs.
    let html = export_signed_monthly_report(&signed, &verifier, MonthlyExportFormat::Html).unwrap();
    assert!(html.contains("Ereignisse gesamt / Total Events"));
    assert!(html.contains("Blockierte Egress-Requests / Blocked Events"));
    assert!(html.contains("Pseudonymisierte Requests / Redacted Events"));
    assert!(html.contains("Eindeutige Sitzungen / Unique Sessions"));
    assert!(html.contains("420"));
    assert!(html.contains("1350"));

    // 2. JSON verification must reject unsigned unknown extra fields (`deny_unknown_fields`).
    let json_text =
        export_signed_monthly_report(&signed, &verifier, MonthlyExportFormat::Json).unwrap();
    let mut top_extra: serde_json::Value = serde_json::from_str(&json_text).unwrap();
    top_extra["unsigned_extra"] = serde_json::json!("injected");
    assert!(matches!(
        verify_signed_monthly_report_json(
            serde_json::to_vec(&top_extra).unwrap().as_slice(),
            &verifier
        ),
        Err(AuditError::Serialization { .. })
    ));

    let mut nested_extra: serde_json::Value = serde_json::from_str(&json_text).unwrap();
    nested_extra["report"]["extra_claim"] = serde_json::json!(true);
    assert!(matches!(
        verify_signed_monthly_report_json(
            serde_json::to_vec(&nested_extra).unwrap().as_slice(),
            &verifier
        ),
        Err(AuditError::Serialization { .. })
    ));

    // 3. Log cross-check must detect a validly signed report whose summary disagrees with the log.
    let resign = |mut forged: localshield_audit::SignedMonthlyReport| {
        let payload_bytes = serde_json::to_vec(&forged.report).unwrap();
        let mut digest_input = Vec::from(localshield_audit::MONTHLY_REPORT_SIGNING_DOMAIN);
        digest_input.extend_from_slice(&payload_bytes);
        let digest = ring::digest::digest(&ring::digest::SHA256, &digest_input);
        let mut hex = String::with_capacity(64);
        for b in digest.as_ref() {
            use std::fmt::Write as _;
            let _ = write!(hex, "{b:02x}");
        }
        forged.signature.payload_sha256 = hex;
        forged.signature.signature_hex = key
            .sign(
                localshield_audit::MONTHLY_REPORT_SIGNING_DOMAIN,
                &payload_bytes,
            )
            .unwrap();
        forged
    };

    let mut forged_gdpr = signed.clone();
    forged_gdpr.report.gdpr_art_25_32.secrets_blocked_events = 99;
    let forged_gdpr = resign(forged_gdpr);
    // Standalone signature check passes (validly signed), but log cross-check MUST fail closed.
    verify_signed_monthly_report(&forged_gdpr, &verifier).unwrap();
    assert!(matches!(
        verify_monthly_report_against_log(&forged_gdpr, &path, &verifier),
        Err(AuditError::ChainBroken { .. })
    ));

    let mut forged_ai = signed.clone();
    forged_ai
        .report
        .eu_ai_act_art_50
        .observed_clients
        .insert("rogue-client".into(), 5);
    let forged_ai = resign(forged_ai);
    verify_signed_monthly_report(&forged_ai, &verifier).unwrap();
    assert!(matches!(
        verify_monthly_report_against_log(&forged_ai, &path, &verifier),
        Err(AuditError::ChainBroken { .. })
    ));

    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn rejects_invalid_metadata_and_inconsistent_source_report() {
    let path = temp_log_path("inconsistent");
    let sink = JsonlAuditSink::open(&path).unwrap();
    let dec_2026 = CompliancePeriod::new(2026, 12).unwrap();
    sink.record(&make_event(
        "evt-1",
        dec_2026.start_utc_ms().unwrap() + 100,
        "sess-1",
        None,
        None,
        Gate::UserPrompt,
        AuditAction::Allowed,
        vec![],
        100,
    ))
    .unwrap();
    drop(sink);

    let (mut report, records) = read_verified_records(&path).unwrap();
    let key = SigningKey::generate().unwrap();

    // Empty / control-char organization name fails closed
    assert!(OrganizationMetadata::new("   ").is_err());
    assert!(OrganizationMetadata::new("Bad\nOrg").is_err());

    // Invalid previous_month_report_hash fails closed
    let org = OrganizationMetadata::new("Valid GmbH").unwrap();
    assert!(
        build_signed_monthly_report(
            &report,
            &records,
            dec_2026,
            org.clone(),
            dec_2026.end_utc_ms().unwrap(),
            Some("not-a-sha256"),
            &key,
        )
        .is_err()
    );

    // Mismatched source_report record_count fails closed
    report.record_count = 99;
    assert!(matches!(
        build_signed_monthly_report(
            &report,
            &records,
            dec_2026,
            org,
            dec_2026.end_utc_ms().unwrap(),
            None,
            &key,
        ),
        Err(AuditError::ChainBroken { .. })
    ));

    let _ = fs::remove_dir_all(path.parent().unwrap());
}
