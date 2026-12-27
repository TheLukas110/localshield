//! Comprehensive integration, concurrency, gold-corpus policy, and fail-closed
//! chaos tests for `localshield-vault` (work package P1.2).
//!
//! All test values are 100% synthetic fixtures (official ISO IBAN examples, RFC 2606
//! `.test`/`.example` domains, RFC 5737/3849 doc IPs, fake API keys).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use localshield_core::{
    Action, AuditAction, AuditError, AuditEvent, AuditSink, Confidence, Detector, DetectorError,
    DetectorStage, EntityType, Finding, Gate, PipelineStage, Placeholder, PolicyEngine,
    PolicyError, Registration, RehydrationTarget, Reversibility, RuleId, ScanInput,
    SensitiveString, SessionId, SessionVault, ShieldError, Span, VaultEntry, VaultError,
};
use localshield_vault::{
    FailClosedPipeline, InMemoryVault, ManualClock, PipelineRequest, PolicyConfig,
    RulePolicyEngine, StageBudgets, VaultConfig,
};

const SYNTH_IBAN_GROUPED: &str = "DE89 3704 0044 0532 0130 00";
const SYNTH_IBAN_PLAIN: &str = "DE89370400440532013000";
const SYNTH_ES_IBAN: &str = "ES91 2100 0418 4502 0005 1332";
const SYNTH_ES_IBAN_NORM: &str = "ES9121000418450200051332";
const SYNTH_FAKE_KEY: &str = "sk-ant-api03-FAKE0TEST0KEY0000000000";

// ------------------------------------------------------------------ helpers

fn sid(s: &str) -> SessionId {
    SessionId::new(s).unwrap()
}

#[test]
fn cancellation_during_vault_access_prevents_reservation_and_registration() {
    use std::sync::atomic::{AtomicBool, Ordering};

    // Cancel after the worker's pre-check, just before acquiring the write lock.
    #[derive(Debug)]
    struct CancellingClock(Arc<AtomicBool>);

    impl localshield_vault::Clock for CancellingClock {
        fn now(&self) -> Instant {
            self.0.store(true, Ordering::Release);
            Instant::now()
        }
    }

    let session = sid("fixture-cancel");
    let request =
        PipelineRequest::new(&session, ScanInput::new(SYNTH_IBAN_PLAIN, Gate::UserPrompt));
    for hard in [false, true] {
        let cancelled = Arc::new(AtomicBool::new(false));
        let clock = CancellingClock(cancelled.clone());
        let vault = Arc::new(InMemoryVault::with_clock(VaultConfig::default(), clock).unwrap());
        let pipeline = FailClosedPipeline::new(
            vec![standard_detector()],
            Arc::new(RulePolicyEngine::default()),
            vault.clone(),
        )
        .unwrap()
        .with_cancel_flag(cancelled.clone())
        .with_hard_timeouts(hard);
        cancelled.store(false, Ordering::Release);
        let reserve = pipeline.reserve_literal(&session, Placeholder::parse("<IBAN_1>").unwrap());
        assert_eq!(vault.active_sessions().unwrap(), 0);
        assert!(reserve.is_err());
        cancelled.store(false, Ordering::Release);
        let registration = pipeline.redact_whole_value(
            &request,
            EntityType::Iban,
            DetectorStage::Deterministic,
            Reversibility::Reversible,
        );
        assert_eq!(vault.active_sessions().unwrap(), 0);
        assert!(registration.is_err());
    }
}

struct StubDetector {
    id: &'static str,
    stage: DetectorStage,
    needles: Vec<(&'static str, &'static str, EntityType, &'static str)>,
}

impl Detector for StubDetector {
    fn id(&self) -> &str {
        self.id
    }
    fn stage(&self) -> DetectorStage {
        self.stage
    }
    fn detect(&self, input: &ScanInput<'_>) -> Result<Vec<Finding>, DetectorError> {
        let mut out = Vec::new();
        for (needle, normalized, entity, rule) in &self.needles {
            for (start, matched) in input.text.match_indices(needle) {
                out.push(Finding {
                    entity_type: entity.clone(),
                    span: Span::new(start, start + matched.len()).unwrap(),
                    stage: self.stage,
                    confidence: Confidence::CERTAIN,
                    rule_id: RuleId::new(*rule).unwrap(),
                    normalized: SensitiveString::new(*normalized),
                });
            }
        }
        Ok(out)
    }
}

#[derive(Default)]
struct RecordingAudit {
    events: Mutex<Vec<AuditEvent>>,
    lines: Mutex<Vec<String>>,
}

impl RecordingAudit {
    fn events(&self) -> Vec<AuditEvent> {
        self.events.lock().unwrap().clone()
    }
    fn lines(&self) -> Vec<String> {
        self.lines.lock().unwrap().clone()
    }
}

impl AuditSink for RecordingAudit {
    fn record(&self, event: &AuditEvent) -> Result<(), AuditError> {
        let line = serde_json::to_string(event).map_err(|_| AuditError::Serialization {
            reason: Cow::Borrowed("serialization failed"),
        })?;
        self.events.lock().unwrap().push(event.clone());
        self.lines.lock().unwrap().push(line);
        Ok(())
    }
    fn flush(&self) -> Result<(), AuditError> {
        Ok(())
    }
}

fn standard_detector() -> Arc<dyn Detector> {
    Arc::new(StubDetector {
        id: "stub.stage1",
        stage: DetectorStage::Deterministic,
        needles: vec![
            (
                SYNTH_IBAN_GROUPED,
                SYNTH_IBAN_PLAIN,
                EntityType::Iban,
                "dach.iban",
            ),
            (
                SYNTH_IBAN_PLAIN,
                SYNTH_IBAN_PLAIN,
                EntityType::Iban,
                "dach.iban",
            ),
            (
                SYNTH_ES_IBAN,
                SYNTH_ES_IBAN_NORM,
                EntityType::Iban,
                "dach.iban",
            ),
            (
                SYNTH_FAKE_KEY,
                SYNTH_FAKE_KEY,
                EntityType::ApiKey,
                "secret.anthropic_api_key",
            ),
        ],
    })
}

fn workspace_testdata(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("testdata")
        .join(rel)
}

// ------------------------------------------------ end-to-end & all 5 gates

#[test]
fn all_five_gates_redacted_consistently_with_zero_plaintext_in_audit_or_debug() {
    let vault = Arc::new(InMemoryVault::new());
    let policy = Arc::new(RulePolicyEngine::default());
    let audit = Arc::new(RecordingAudit::default());
    let pipeline = FailClosedPipeline::new(vec![standard_detector()], policy, vault.clone())
        .unwrap()
        .with_audit(audit.clone());

    let session = sid("session-gates");
    let mut forwarded_upstream = Vec::new();

    for gate in Gate::ALL {
        let payload = format!(
            "Gate {gate}: {SYNTH_IBAN_GROUPED} und erneut {SYNTH_IBAN_PLAIN} sowie {SYNTH_ES_IBAN}."
        );
        let req = PipelineRequest::new(&session, ScanInput::new(&payload, gate))
            .with_audit_metadata(
                None,
                1_798_000_000_000,
                Some("claude-code"),
                Some("api.anthropic.com"),
            );
        let req_dbg = format!("{req:?}");
        assert!(!req_dbg.contains("3704"), "request Debug leaked: {req_dbg}");

        let outcome = pipeline.process(&req).unwrap();
        assert_eq!(
            outcome.redacted_text,
            format!("Gate {gate}: <IBAN_1> und erneut <IBAN_1> sowie <IBAN_2>.")
        );
        assert_eq!(outcome.action, AuditAction::Redacted);
        assert_eq!(outcome.redactions.len(), 3);
        // Aggregated audit finding counts: 2x <IBAN_1>, 1x <IBAN_2>.
        assert_eq!(outcome.audit_findings.len(), 2);
        assert_eq!(outcome.audit_findings[0].count, 2);
        assert_eq!(outcome.audit_findings[1].count, 1);

        let out_dbg = format!("{outcome:?}");
        assert!(!out_dbg.contains("3704"), "outcome Debug leaked: {out_dbg}");
        assert!(!out_dbg.contains("2100"), "outcome Debug leaked: {out_dbg}");
        assert!(
            !out_dbg.contains("und erneut"),
            "outcome Debug leaked prompt text: {out_dbg}"
        );

        forwarded_upstream.push(outcome.redacted_text);
    }

    assert_eq!(forwarded_upstream.len(), 5);
    for body in &forwarded_upstream {
        assert!(!body.contains("DE89"));
        assert!(!body.contains("3704"));
        assert!(!body.contains("ES91"));
        assert!(!body.contains("2100"));
    }

    // Verify zero plaintext in all recorded JSONL audit lines.
    let lines = audit.lines();
    assert_eq!(lines.len(), 5);
    for (gate, line) in Gate::ALL.into_iter().zip(&lines) {
        assert!(line.contains(&format!("\"{}\"", gate.as_str())));
        assert!(!line.contains("DE89"), "audit leaked IBAN: {line}");
        assert!(!line.contains("3704"), "audit leaked IBAN: {line}");
        assert!(!line.contains("ES91"), "audit leaked IBAN: {line}");
        assert!(!line.contains("2100"), "audit leaked IBAN: {line}");
    }

    // Rehydration restores the first observed surface form.
    let iban1 = Placeholder::parse("<IBAN_1>").unwrap();
    let restored = pipeline
        .resolve_placeholder(&session, &iban1, RehydrationTarget::ChatText)
        .unwrap()
        .unwrap();
    assert_eq!(restored.expose(), SYNTH_IBAN_GROUPED);

    let vault_dbg = format!("{vault:?}");
    let pipe_dbg = format!("{pipeline:?}");
    assert!(!vault_dbg.contains("DE89") && !vault_dbg.contains("ES91"));
    assert!(!pipe_dbg.contains("DE89") && !pipe_dbg.contains("ES91"));
}

#[test]
fn blocked_secret_aborts_whole_request_and_does_not_pollute_vault() {
    let vault = Arc::new(InMemoryVault::new());
    let policy = Arc::new(RulePolicyEngine::default());
    let audit = Arc::new(RecordingAudit::default());
    let pipeline = FailClosedPipeline::new(vec![standard_detector()], policy, vault.clone())
        .unwrap()
        .with_audit(audit.clone());

    let session = sid("session-block");
    let text = format!(
        "IBAN={SYNTH_IBAN_GROUPED}\nANTHROPIC_API_KEY={SYNTH_FAKE_KEY}\nDUP={SYNTH_FAKE_KEY}"
    );
    let mut mock_upstream = Vec::new();

    let res = pipeline.process(&PipelineRequest::new(
        &session,
        ScanInput::new(&text, Gate::SystemPrompt),
    ));
    let err = res.unwrap_err();
    if let Ok(outcome) = pipeline.process(&PipelineRequest::new(
        &session,
        ScanInput::new("harmless prompt without secrets", Gate::UserPrompt),
    )) {
        mock_upstream.push(outcome.redacted_text);
    }

    assert_eq!(err.http_status(), 422);
    assert_eq!(err.code(), "localshield_blocked");
    assert_eq!(
        err,
        ShieldError::Blocked {
            gate: Gate::SystemPrompt,
            entity_types: vec![EntityType::ApiKey],
            rule_ids: vec![RuleId::new("secret.anthropic_api_key").unwrap()],
        }
    );
    assert!(!err.to_string().contains("FAKE0TEST"));
    assert!(!format!("{err:?}").contains("FAKE0TEST"));

    // Vault must NOT contain the IBAN from the blocked request!
    assert_eq!(vault.session_entry_count(&session).unwrap(), 0);

    // First audit event is Blocked (with aggregated count 2), zero plaintext.
    let events = audit.events();
    assert_eq!(events[0].action, AuditAction::Blocked);
    assert_eq!(events[0].gate, Gate::SystemPrompt);
    assert_eq!(events[0].findings.len(), 1);
    assert_eq!(events[0].findings[0].count, 2);
    assert_eq!(events[0].findings[0].placeholder_id, None);
    for line in audit.lines() {
        assert!(!line.contains("FAKE0TEST"), "audit leaked secret: {line}");
        assert!(!line.contains("DE89"), "audit leaked IBAN: {line}");
    }
    assert_eq!(mock_upstream, vec!["harmless prompt without secrets"]);
}

#[test]
fn one_way_secret_redaction_blocks_chat_and_tool_args_rehydration() {
    let vault = Arc::new(InMemoryVault::new());
    let cfg = PolicyConfig::default().with_entity_action(EntityType::ApiKey, Action::RedactOneWay);
    let policy = Arc::new(RulePolicyEngine::new(cfg).unwrap());
    let pipeline = FailClosedPipeline::new(vec![standard_detector()], policy, vault).unwrap();

    let session = sid("session-oneway");
    let text = format!("Authorization: Bearer {SYNTH_FAKE_KEY}");
    let outcome = pipeline
        .process(&PipelineRequest::new(
            &session,
            ScanInput::new(&text, Gate::ToolResult),
        ))
        .unwrap();
    assert_eq!(outcome.redacted_text, "Authorization: Bearer <API_KEY_1>");

    let ph = Placeholder::parse("<API_KEY_1>").unwrap();
    assert_eq!(
        pipeline
            .resolve_placeholder(&session, &ph, RehydrationTarget::ChatText)
            .unwrap(),
        None
    );
    assert_eq!(
        pipeline
            .resolve_placeholder(&session, &ph, RehydrationTarget::ToolArguments)
            .unwrap(),
        None
    );
    let allowed = pipeline
        .resolve_placeholder(&session, &ph, RehydrationTarget::ApprovedLocalTool)
        .unwrap()
        .unwrap();
    assert_eq!(allowed.expose(), SYNTH_FAKE_KEY);
}

#[test]
fn collision_protection_across_multi_turn_session() {
    let vault = Arc::new(InMemoryVault::new());
    let policy = Arc::new(RulePolicyEngine::default());
    let pipeline = FailClosedPipeline::new(vec![standard_detector()], policy, vault).unwrap();
    let session = sid("session-collision");

    // Turn 1: user input already contains literal "<IBAN_1>".
    let turn1 = format!("Template uses <IBAN_1> for account {SYNTH_IBAN_GROUPED}");
    let out1 = pipeline
        .process(&PipelineRequest::new(
            &session,
            ScanInput::new(&turn1, Gate::RagChunk),
        ))
        .unwrap();
    assert_eq!(
        out1.redacted_text,
        "Template uses <IBAN_1> for account <IBAN_2>"
    );

    let literal = Placeholder::parse("<IBAN_1>").unwrap();
    let issued = Placeholder::parse("<IBAN_2>").unwrap();
    assert_eq!(
        pipeline
            .resolve_placeholder(&session, &literal, RehydrationTarget::ChatText)
            .unwrap(),
        None
    );
    assert_eq!(
        pipeline
            .resolve_placeholder(&session, &issued, RehydrationTarget::ChatText)
            .unwrap()
            .unwrap()
            .expose(),
        SYNTH_IBAN_GROUPED
    );

    // Turn 2: conversation history echoes "<IBAN_2>" and adds a second IBAN.
    let turn2 = format!("Previous <IBAN_2>, new {SYNTH_ES_IBAN}");
    let out2 = pipeline
        .process(&PipelineRequest::new(
            &session,
            ScanInput::new(&turn2, Gate::UserPrompt),
        ))
        .unwrap();
    assert_eq!(out2.redacted_text, "Previous <IBAN_2>, new <IBAN_3>");
    // Both issued placeholders remain resolvable.
    assert!(
        pipeline
            .resolve_placeholder(&session, &issued, RehydrationTarget::ChatText)
            .unwrap()
            .is_some()
    );
    assert_eq!(
        pipeline
            .resolve_placeholder(
                &session,
                &Placeholder::parse("<IBAN_3>").unwrap(),
                RehydrationTarget::ChatText
            )
            .unwrap()
            .unwrap()
            .expose(),
        SYNTH_ES_IBAN
    );
}

// ------------------------------------------------ fail-closed chaos tests

#[test]
fn chaos_empty_detectors_rejected_fail_closed() {
    let err = FailClosedPipeline::new(
        Vec::new(),
        Arc::new(RulePolicyEngine::default()),
        Arc::new(InMemoryVault::new()),
    )
    .unwrap_err();
    assert_eq!(err.http_status(), 503);
    assert_eq!(err.stage(), PipelineStage::Detect);
}

#[test]
fn chaos_panicking_components_fail_closed_across_every_stage() {
    struct PanicDetector;
    impl Detector for PanicDetector {
        fn id(&self) -> &str {
            "chaos.panic_detector"
        }
        fn stage(&self) -> DetectorStage {
            DetectorStage::Deterministic
        }
        fn detect(&self, _input: &ScanInput<'_>) -> Result<Vec<Finding>, DetectorError> {
            panic!("detector crash with plaintext {SYNTH_FAKE_KEY}");
        }
    }

    struct PanicPolicy;
    impl PolicyEngine for PanicPolicy {
        fn decide(&self, _finding: &Finding, _gate: Gate) -> Result<Action, PolicyError> {
            panic!("policy crash with plaintext {SYNTH_IBAN_PLAIN}");
        }
    }

    struct PanicVault;
    impl SessionVault for PanicVault {
        fn placeholder_for(
            &self,
            _session: &SessionId,
            _registration: &Registration<'_>,
        ) -> Result<Placeholder, VaultError> {
            panic!("vault placeholder crash");
        }
        fn reserve(
            &self,
            _session: &SessionId,
            _placeholder: &Placeholder,
        ) -> Result<(), VaultError> {
            panic!("vault reserve crash");
        }
        fn resolve(
            &self,
            _session: &SessionId,
            _placeholder: &Placeholder,
        ) -> Result<Option<VaultEntry>, VaultError> {
            panic!("vault resolve crash");
        }
        fn end_session(&self, _session: &SessionId) -> Result<(), VaultError> {
            Ok(())
        }
    }

    struct PanicAudit;
    impl AuditSink for PanicAudit {
        fn record(&self, _event: &AuditEvent) -> Result<(), AuditError> {
            panic!("audit disk panic");
        }
        fn flush(&self) -> Result<(), AuditError> {
            Ok(())
        }
    }

    let s = sid("chaos-panic");

    // 1. Detector panic
    let p_det = FailClosedPipeline::new(
        vec![Arc::new(PanicDetector)],
        Arc::new(RulePolicyEngine::default()),
        Arc::new(InMemoryVault::new()),
    )
    .unwrap();
    let err = p_det
        .process(&PipelineRequest::new(
            &s,
            ScanInput::new("anything", Gate::UserPrompt),
        ))
        .unwrap_err();
    assert_eq!(
        err,
        ShieldError::Panicked {
            stage: PipelineStage::Detect
        }
    );
    assert_eq!(err.http_status(), 503);
    assert!(!err.to_string().contains("FAKE0TEST"));

    // 2. Policy panic
    let p_pol = FailClosedPipeline::new(
        vec![standard_detector()],
        Arc::new(PanicPolicy),
        Arc::new(InMemoryVault::new()),
    )
    .unwrap();
    let err = p_pol
        .process(&PipelineRequest::new(
            &s,
            ScanInput::new(SYNTH_IBAN_PLAIN, Gate::SystemPrompt),
        ))
        .unwrap_err();
    assert_eq!(
        err,
        ShieldError::Panicked {
            stage: PipelineStage::Policy
        }
    );
    assert_eq!(err.http_status(), 503);
    assert!(!err.to_string().contains("DE89"));

    // 3. Vault panic on placeholder_for
    let p_vault = FailClosedPipeline::new(
        vec![standard_detector()],
        Arc::new(RulePolicyEngine::default()),
        Arc::new(PanicVault),
    )
    .unwrap();
    let err = p_vault
        .process(&PipelineRequest::new(
            &s,
            ScanInput::new(SYNTH_IBAN_PLAIN, Gate::RagChunk),
        ))
        .unwrap_err();
    assert_eq!(
        err,
        ShieldError::Panicked {
            stage: PipelineStage::Vault
        }
    );
    assert_eq!(err.http_status(), 503);

    // 4. Vault panic on reserve
    let err = p_vault
        .process(&PipelineRequest::new(
            &s,
            ScanInput::new("literal <IBAN_1>", Gate::UserPrompt),
        ))
        .unwrap_err();
    assert_eq!(
        err,
        ShieldError::Panicked {
            stage: PipelineStage::Vault
        }
    );

    // 5. Vault panic on rehydration
    let err = p_vault
        .resolve_placeholder(
            &s,
            &Placeholder::parse("<IBAN_1>").unwrap(),
            RehydrationTarget::ChatText,
        )
        .unwrap_err();
    assert_eq!(
        err,
        ShieldError::Panicked {
            stage: PipelineStage::Rehydrate
        }
    );
    assert_eq!(err.http_status(), 503);

    // 6. Audit panic
    let p_audit = FailClosedPipeline::new(
        vec![standard_detector()],
        Arc::new(RulePolicyEngine::default()),
        Arc::new(InMemoryVault::new()),
    )
    .unwrap()
    .with_audit(Arc::new(PanicAudit));
    let err = p_audit
        .process(&PipelineRequest::new(
            &s,
            ScanInput::new("clean text", Gate::McpToolArgs),
        ))
        .unwrap_err();
    assert_eq!(
        err,
        ShieldError::Panicked {
            stage: PipelineStage::Audit
        }
    );
    assert_eq!(err.http_status(), 503);
}

#[test]
fn chaos_errors_in_detector_policy_vault_audit_all_fail_closed() {
    struct FailingAudit;
    impl AuditSink for FailingAudit {
        fn record(&self, _event: &AuditEvent) -> Result<(), AuditError> {
            Err(AuditError::Io {
                reason: Cow::Borrowed("disk full"),
            })
        }
        fn flush(&self) -> Result<(), AuditError> {
            Ok(())
        }
    }

    struct FailingPolicy;
    impl PolicyEngine for FailingPolicy {
        fn decide(&self, _finding: &Finding, _gate: Gate) -> Result<Action, PolicyError> {
            Err(PolicyError::Evaluation {
                reason: Cow::Borrowed("rule engine corrupted"),
            })
        }
    }

    struct BadSpanDetector;
    impl Detector for BadSpanDetector {
        fn id(&self) -> &str {
            "chaos.bad_span"
        }
        fn stage(&self) -> DetectorStage {
            DetectorStage::Deterministic
        }
        fn detect(&self, _input: &ScanInput<'_>) -> Result<Vec<Finding>, DetectorError> {
            Ok(vec![Finding {
                entity_type: EntityType::Email,
                // Splits multi-byte UTF-8 character 'ü' in "Grüße" (bytes 2..4).
                span: Span::new(0, 3).unwrap(),
                stage: DetectorStage::Deterministic,
                confidence: Confidence::CERTAIN,
                rule_id: RuleId::new("pii.email").unwrap(),
                normalized: SensitiveString::new("x"),
            }])
        }
    }

    let s = sid("chaos-err");

    // Audit failure blocks forwarding.
    let p = FailClosedPipeline::new(
        vec![standard_detector()],
        Arc::new(RulePolicyEngine::default()),
        Arc::new(InMemoryVault::new()),
    )
    .unwrap()
    .with_audit(Arc::new(FailingAudit));
    let err = p
        .process(&PipelineRequest::new(
            &s,
            ScanInput::new(SYNTH_IBAN_PLAIN, Gate::UserPrompt),
        ))
        .unwrap_err();
    assert_eq!(err.http_status(), 503);
    assert_eq!(err.code(), "localshield_audit_failure");

    // Policy failure blocks forwarding.
    let p = FailClosedPipeline::new(
        vec![standard_detector()],
        Arc::new(FailingPolicy),
        Arc::new(InMemoryVault::new()),
    )
    .unwrap();
    let err = p
        .process(&PipelineRequest::new(
            &s,
            ScanInput::new(SYNTH_IBAN_PLAIN, Gate::ToolResult),
        ))
        .unwrap_err();
    assert_eq!(err.http_status(), 503);
    assert_eq!(err.code(), "localshield_policy_failure");

    // Contract violation (UTF-8 boundary split) blocks forwarding.
    let p = FailClosedPipeline::new(
        vec![Arc::new(BadSpanDetector)],
        Arc::new(RulePolicyEngine::default()),
        Arc::new(InMemoryVault::new()),
    )
    .unwrap();
    let err = p
        .process(&PipelineRequest::new(
            &s,
            ScanInput::new("Grüße", Gate::UserPrompt),
        ))
        .unwrap_err();
    assert_eq!(err.http_status(), 503);
    assert_eq!(err.code(), "localshield_detector_failure");
}

#[test]
fn chaos_hard_timeouts_abort_hung_stages_promptly() {
    struct HangingDetector;
    impl Detector for HangingDetector {
        fn id(&self) -> &str {
            "chaos.hang_detector"
        }
        fn stage(&self) -> DetectorStage {
            DetectorStage::Ner
        }
        fn detect(&self, _input: &ScanInput<'_>) -> Result<Vec<Finding>, DetectorError> {
            thread::sleep(Duration::from_secs(5));
            Ok(Vec::new())
        }
    }

    struct HangingAudit;
    impl AuditSink for HangingAudit {
        fn record(&self, _event: &AuditEvent) -> Result<(), AuditError> {
            thread::sleep(Duration::from_secs(5));
            Ok(())
        }
        fn flush(&self) -> Result<(), AuditError> {
            Ok(())
        }
    }

    let s = sid("chaos-timeout");
    let budgets = StageBudgets::uniform(Duration::from_millis(35));

    // Hung detector times out promptly.
    let p_det = FailClosedPipeline::new(
        vec![Arc::new(HangingDetector)],
        Arc::new(RulePolicyEngine::default()),
        Arc::new(InMemoryVault::new()),
    )
    .unwrap()
    .with_budgets(budgets.clone())
    .with_hard_timeouts(true);
    let t0 = Instant::now();
    let err = p_det
        .process(&PipelineRequest::new(
            &s,
            ScanInput::new("hello", Gate::UserPrompt),
        ))
        .unwrap_err();
    assert!(t0.elapsed() < Duration::from_secs(1));
    assert_eq!(
        err,
        ShieldError::Timeout {
            stage: PipelineStage::Detect,
            timeout_ms: 35,
        }
    );
    assert_eq!(err.http_status(), 503);

    // Hung audit times out promptly.
    let p_aud = FailClosedPipeline::new(
        vec![standard_detector()],
        Arc::new(RulePolicyEngine::default()),
        Arc::new(InMemoryVault::new()),
    )
    .unwrap()
    .with_audit(Arc::new(HangingAudit))
    .with_budgets(budgets)
    .with_hard_timeouts(true);
    let t1 = Instant::now();
    let err = p_aud
        .process(&PipelineRequest::new(
            &s,
            ScanInput::new("hello", Gate::SystemPrompt),
        ))
        .unwrap_err();
    assert!(t1.elapsed() < Duration::from_secs(1));
    assert_eq!(
        err,
        ShieldError::Timeout {
            stage: PipelineStage::Audit,
            timeout_ms: 35,
        }
    );
    assert_eq!(err.http_status(), 503);
}

// ------------------------------------------- gold corpus policy alignment

#[test]
fn policy_aligns_with_gold_corpus_false_positives_and_public_ips() {
    let engine = RulePolicyEngine::default();

    // Load false_positives.json and verify allowlisted IPs + tech terms.
    let fp_path = workspace_testdata("dach-corpus/false_positives.json");
    let fp_raw = std::fs::read_to_string(&fp_path).unwrap();
    let fp_json: serde_json::Value = serde_json::from_str(&fp_raw).unwrap();
    let cases = fp_json["cases"].as_array().unwrap();

    let ip_case = cases
        .iter()
        .find(|c| c["id"] == "fp_rfc1918_loopback_and_doc_ips")
        .unwrap();
    let ip_text = ip_case["text"].as_str().unwrap();
    for ip in [
        "127.0.0.1",
        "::1",
        "10.0.12.34",
        "172.16.5.10",
        "192.168.178.1",
        "fe80::1",
        "192.0.2.10",
        "198.51.100.42",
        "203.0.113.99",
        "2001:db8::42",
    ] {
        assert!(ip_text.contains(ip), "fixture missing {ip}");
        let f = Finding {
            entity_type: EntityType::IpAddress,
            span: Span::new(0, 1).unwrap(),
            stage: DetectorStage::Deterministic,
            confidence: Confidence::CERTAIN,
            rule_id: RuleId::new("pii.ip").unwrap(),
            normalized: SensitiveString::new(ip),
        };
        assert_eq!(
            engine.decide(&f, Gate::UserPrompt).unwrap(),
            Action::Allow,
            "default policy must allowlist non-public IP {ip}"
        );
    }

    let code_case = cases
        .iter()
        .find(|c| c["id"] == "fp_rust_and_ts_code_snippets")
        .unwrap();
    let code_text = code_case["text"].as_str().unwrap();
    for tech in [
        "React",
        "PostgreSQL",
        "Anthropic",
        "OpenAI",
        "GitHub",
        "Tokio",
        "Axum",
        "Kubernetes",
        "TypeScript",
    ] {
        assert!(code_text.contains(tech), "fixture missing {tech}");
        let f = Finding {
            entity_type: EntityType::Organization,
            span: Span::new(0, 1).unwrap(),
            stage: DetectorStage::Ner,
            confidence: Confidence::from_probability(0.9).unwrap(),
            rule_id: RuleId::new("ner.org").unwrap(),
            normalized: SensitiveString::new(tech),
        };
        assert_eq!(
            engine.decide(&f, Gate::RagChunk).unwrap(),
            Action::Allow,
            "default policy must allowlist NER tech term {tech}"
        );
    }

    // Load wavect_regression.json and verify expected default_action matches RulePolicyEngine.
    let wavect_path = workspace_testdata("dach-corpus/wavect_regression.json");
    let wavect_raw = std::fs::read_to_string(&wavect_path).unwrap();
    let wavect_json: serde_json::Value = serde_json::from_str(&wavect_raw).unwrap();
    for case in wavect_json["cases"].as_array().unwrap() {
        let gate: Gate = serde_json::from_value(case["gate"].clone()).unwrap();
        for exp in case["expected"].as_array().unwrap() {
            let entity_type: EntityType =
                serde_json::from_value(exp["entity_type"].clone()).unwrap();
            let stage: DetectorStage = serde_json::from_value(exp["stage"].clone()).unwrap();
            let expected_action: Action =
                serde_json::from_value(exp["default_action"].clone()).unwrap();
            let normalized = exp["normalized"].as_str().unwrap();
            let f = Finding {
                entity_type,
                span: Span::new(0, 1).unwrap(),
                stage,
                confidence: Confidence::CERTAIN,
                rule_id: RuleId::new("corpus.check").unwrap(),
                normalized: SensitiveString::new(normalized),
            };
            assert_eq!(
                engine.decide(&f, gate).unwrap(),
                expected_action,
                "case {} normalized {}",
                case["id"],
                normalized
            );
        }
    }

    // Load secrets.json and verify every expected secret defaults to BLOCK.
    let secrets_path = workspace_testdata("dach-corpus/secrets.json");
    let secrets_raw = std::fs::read_to_string(&secrets_path).unwrap();
    let secrets_json: serde_json::Value = serde_json::from_str(&secrets_raw).unwrap();
    for case in secrets_json["cases"].as_array().unwrap() {
        let gate: Gate = serde_json::from_value(case["gate"].clone()).unwrap();
        for exp in case["expected"].as_array().unwrap() {
            let entity_type: EntityType =
                serde_json::from_value(exp["entity_type"].clone()).unwrap();
            let stage: DetectorStage = serde_json::from_value(exp["stage"].clone()).unwrap();
            let expected_action: Action =
                serde_json::from_value(exp["default_action"].clone()).unwrap();
            let normalized = exp["normalized"].as_str().unwrap();
            let f = Finding {
                entity_type,
                span: Span::new(0, 1).unwrap(),
                stage,
                confidence: Confidence::CERTAIN,
                rule_id: RuleId::new("corpus.secret").unwrap(),
                normalized: SensitiveString::new(normalized),
            };
            assert_eq!(
                engine.decide(&f, gate).unwrap(),
                expected_action,
                "secret case {}",
                case["id"]
            );
        }
    }
}

// --------------------------------------------------- concurrency & TTL

#[test]
fn concurrent_vault_stress_test_is_deterministic_and_bijective() {
    let clock = ManualClock::new();
    let vault = Arc::new(
        InMemoryVault::with_clock(
            VaultConfig {
                session_ttl: Some(Duration::from_secs(300)),
                ..VaultConfig::default()
            },
            clock,
        )
        .unwrap(),
    );
    let session = sid("stress-shared");

    // 16 threads concurrently registering 20 shared values and 5 thread-unique values.
    let handles: Vec<_> = (0..16usize)
        .map(|tid| {
            let vault = Arc::clone(&vault);
            let session = session.clone();
            thread::spawn(move || {
                let mut local_map = HashMap::new();
                for i in 0..20usize {
                    let norm = format!("shared-{i}@example.test");
                    let ph = vault
                        .placeholder_for(
                            &session,
                            &Registration {
                                entity_type: &EntityType::Email,
                                normalized: &norm,
                                surface: &norm,
                                reversibility: Reversibility::Reversible,
                            },
                        )
                        .unwrap();
                    let resolved = vault.resolve(&session, &ph).unwrap().unwrap();
                    assert_eq!(resolved.original.expose(), norm);
                    local_map.insert(norm, ph);
                }
                for j in 0..5usize {
                    let norm = format!("unique-{tid}-{j}@example.test");
                    let ph = vault
                        .placeholder_for(
                            &session,
                            &Registration {
                                entity_type: &EntityType::Email,
                                normalized: &norm,
                                surface: &norm,
                                reversibility: Reversibility::Reversible,
                            },
                        )
                        .unwrap();
                    local_map.insert(norm, ph);
                }
                local_map
            })
        })
        .collect();

    let mut global_val_to_ph: HashMap<String, Placeholder> = HashMap::new();
    let mut global_ph_to_val: HashMap<Placeholder, String> = HashMap::new();
    for handle in handles {
        for (val, ph) in handle.join().unwrap() {
            if let Some(prev_ph) = global_val_to_ph.insert(val.clone(), ph.clone()) {
                assert_eq!(prev_ph, ph, "non-deterministic placeholder for {val}");
            }
            if let Some(prev_val) = global_ph_to_val.insert(ph.clone(), val.clone()) {
                assert_eq!(prev_val, val, "placeholder collision on {ph}");
            }
        }
    }

    // 20 shared + 16*5 unique = 100 distinct entries.
    assert_eq!(global_val_to_ph.len(), 100);
    assert_eq!(global_ph_to_val.len(), 100);
    assert_eq!(vault.session_entry_count(&session).unwrap(), 100);

    // Every index 1..=100 was issued exactly once.
    let indices: HashSet<u32> = global_ph_to_val.keys().map(|ph| ph.index().get()).collect();
    assert_eq!(indices, (1..=100).collect());
}

#[test]
fn gate2_longer_pii_span_never_swallows_overlapping_secret_across_detectors() {
    let secret_detector: Arc<dyn Detector> = Arc::new(StubDetector {
        id: "stub.secret",
        stage: DetectorStage::Deterministic,
        needles: vec![(
            SYNTH_FAKE_KEY,
            SYNTH_FAKE_KEY,
            EntityType::ApiKey,
            "secret.anthropic_api_key",
        )],
    });
    let longer_wrapper = "user+sk-ant-api03-FAKE0TEST0KEY0000000000@example.test";
    let pii_detector: Arc<dyn Detector> = Arc::new(StubDetector {
        id: "stub.longer_pii",
        stage: DetectorStage::Deterministic,
        needles: vec![(
            longer_wrapper,
            longer_wrapper,
            EntityType::Email,
            "pii.email",
        )],
    });

    let vault = Arc::new(InMemoryVault::new());
    let policy = Arc::new(RulePolicyEngine::default());
    let audit = Arc::new(RecordingAudit::default());
    let pipeline =
        FailClosedPipeline::new(vec![pii_detector, secret_detector], policy, vault.clone())
            .unwrap()
            .with_audit(audit.clone());

    let session = sid("session-overlap-secret");
    let err = pipeline
        .process(&PipelineRequest::new(
            &session,
            ScanInput::new(longer_wrapper, Gate::UserPrompt),
        ))
        .unwrap_err();
    assert_eq!(err.http_status(), 422);
    assert_eq!(err.code(), "localshield_blocked");
    assert_eq!(vault.session_entry_count(&session).unwrap(), 0);
    let events = audit.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].action, AuditAction::Blocked);
}

#[test]
fn gate2_allow_or_redact_container_never_swallows_nested_block_redact_or_partial_secret() {
    // 1. An allowlisted outer container span (`Action::Allow`) must NEVER swallow
    //    an inner `Action::RedactReversible` PII finding or `Action::Block` secret.
    let container = "Partner <allow@example.test> DE89 3704 0044 0532 0130 00";
    let outer_det: Arc<dyn Detector> = Arc::new(StubDetector {
        id: "stub.outer_org",
        stage: DetectorStage::Deterministic,
        needles: vec![(container, container, EntityType::Organization, "dict.org")],
    });
    let inner_det: Arc<dyn Detector> = Arc::new(StubDetector {
        id: "stub.inner_iban",
        stage: DetectorStage::Deterministic,
        needles: vec![(
            SYNTH_IBAN_GROUPED,
            SYNTH_IBAN_PLAIN,
            EntityType::Iban,
            "dach.iban",
        )],
    });
    let policy_allow_outer = Arc::new(
        RulePolicyEngine::new(
            PolicyConfig::default().with_allowlist_value(EntityType::Organization, container),
        )
        .unwrap(),
    );
    let pipeline = FailClosedPipeline::new(
        vec![outer_det, inner_det],
        policy_allow_outer,
        Arc::new(InMemoryVault::new()),
    )
    .unwrap();
    let s1 = sid("session-allow-container");
    let out = pipeline
        .process(&PipelineRequest::new(
            &s1,
            ScanInput::new(container, Gate::UserPrompt),
        ))
        .unwrap();
    assert!(
        !out.redacted_text.contains(SYNTH_IBAN_GROUPED),
        "allowlisted outer container leaked inner IBAN: {}",
        out.redacted_text
    );
    assert!(out.redacted_text.contains("<IBAN_1>"));

    // 2. A longer `Secret` configured as `Action::RedactOneWay` must NEVER swallow
    //    an inner `Secret` configured as `Action::Block`.
    let wrapped_secret = format!("ENV_TOKEN=\"{SYNTH_FAKE_KEY}\"");
    let env_det: Arc<dyn Detector> = Arc::new(StubDetector {
        id: "stub.env",
        stage: DetectorStage::Deterministic,
        needles: vec![(
            Box::leak(wrapped_secret.clone().into_boxed_str()),
            Box::leak(wrapped_secret.clone().into_boxed_str()),
            EntityType::EnvSecret,
            "secret.env",
        )],
    });
    let key_det: Arc<dyn Detector> = Arc::new(StubDetector {
        id: "stub.apikey",
        stage: DetectorStage::Deterministic,
        needles: vec![(
            SYNTH_FAKE_KEY,
            SYNTH_FAKE_KEY,
            EntityType::ApiKey,
            "secret.key",
        )],
    });
    let policy_oneway_env = Arc::new(
        RulePolicyEngine::new(
            PolicyConfig::default().with_entity_action(EntityType::EnvSecret, Action::RedactOneWay),
        )
        .unwrap(),
    );
    let vault2 = Arc::new(InMemoryVault::new());
    let pipe2 =
        FailClosedPipeline::new(vec![env_det, key_det], policy_oneway_env, vault2.clone()).unwrap();
    let s2 = sid("session-oneway-vs-block");
    let err = pipe2
        .process(&PipelineRequest::new(
            &s2,
            ScanInput::new(&wrapped_secret, Gate::ToolResult),
        ))
        .unwrap_err();
    assert_eq!(err.http_status(), 422);
    assert_eq!(err.code(), "localshield_blocked");
    assert_eq!(vault2.session_entry_count(&s2).unwrap(), 0);

    // 3. Partially overlapping secrets (neither span contains the other) under RedactOneWay
    //    must fail closed (`503`) rather than dropping one secret and leaking its uncovered tail.
    struct PartialOverlapSecrets;
    impl Detector for PartialOverlapSecrets {
        fn id(&self) -> &str {
            "stub.partial_secret_a"
        }
        fn stage(&self) -> DetectorStage {
            DetectorStage::Deterministic
        }
        fn detect(&self, _input: &ScanInput<'_>) -> Result<Vec<Finding>, DetectorError> {
            Ok(vec![Finding {
                entity_type: EntityType::ApiKey,
                span: Span::new(0, 20).unwrap(),
                stage: DetectorStage::Deterministic,
                confidence: Confidence::CERTAIN,
                rule_id: RuleId::new("secret.a").unwrap(),
                normalized: SensitiveString::new("SECRET_PART_A_012345"),
            }])
        }
    }
    struct PartialOverlapSecretsB;
    impl Detector for PartialOverlapSecretsB {
        fn id(&self) -> &str {
            "stub.partial_secret_b"
        }
        fn stage(&self) -> DetectorStage {
            DetectorStage::Deterministic
        }
        fn detect(&self, _input: &ScanInput<'_>) -> Result<Vec<Finding>, DetectorError> {
            Ok(vec![Finding {
                entity_type: EntityType::HighEntropySecret,
                span: Span::new(10, 32).unwrap(),
                stage: DetectorStage::Deterministic,
                confidence: Confidence::CERTAIN,
                rule_id: RuleId::new("secret.b").unwrap(),
                normalized: SensitiveString::new("T_A_012345_TAIL_LEAKED"),
            }])
        }
    }
    let policy_all_oneway = Arc::new(
        RulePolicyEngine::new(PolicyConfig {
            default_secret_action: Action::RedactOneWay,
            ..PolicyConfig::default()
        })
        .unwrap(),
    );
    let pipe3 = FailClosedPipeline::new(
        vec![
            Arc::new(PartialOverlapSecrets),
            Arc::new(PartialOverlapSecretsB),
        ],
        policy_all_oneway,
        Arc::new(InMemoryVault::new()),
    )
    .unwrap();
    let s3 = sid("session-partial-secret-overlap");
    let err3 = pipe3
        .process(&PipelineRequest::new(
            &s3,
            ScanInput::new("SECRET_PART_A_012345_TAIL_LEAKED", Gate::RagChunk),
        ))
        .unwrap_err();
    assert_eq!(err3.http_status(), 503);
}

#[test]
fn nested_dictionary_and_ner_cover_the_entire_name_at_strictest_strength() {
    let full = "Musterwerk Software GmbH";
    let name: Arc<dyn Detector> = Arc::new(StubDetector {
        id: "stub.ner",
        stage: DetectorStage::Ner,
        needles: vec![(full, full, EntityType::Organization, "ner.organization")],
    });
    let terms: Arc<dyn Detector> = Arc::new(StubDetector {
        id: "stub.dictionary",
        stage: DetectorStage::Dictionary,
        needles: vec![
            (
                "Musterwerk",
                "Musterwerk",
                EntityType::Person,
                "dictionary.name",
            ),
            (
                "Software",
                "Software",
                EntityType::Location,
                "dictionary.label",
            ),
        ],
    });
    for detectors in [vec![name.clone(), terms.clone()], vec![terms, name]] {
        let session = sid("fixture-nested");
        let policy = RulePolicyEngine::new(
            PolicyConfig::default().with_entity_action(EntityType::Person, Action::RedactOneWay),
        )
        .unwrap();
        let pipeline =
            FailClosedPipeline::new(detectors, Arc::new(policy), Arc::new(InMemoryVault::new()))
                .unwrap();
        let input = "Aussteller: Musterwerk Software GmbH.";
        let out = pipeline
            .process(&PipelineRequest::new(
                &session,
                ScanInput::new(input, Gate::ToolResult),
            ))
            .unwrap();
        assert_eq!(out.redacted_text, "Aussteller: <KUNDE_1>.");
        assert_eq!(out.redactions.len(), 1);
        assert_eq!(out.redactions[0].action, Action::RedactOneWay);
        assert!(
            pipeline
                .resolve_placeholder(
                    &session,
                    &out.redactions[0].placeholder,
                    RehydrationTarget::ChatText
                )
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn prepared_redactions_reject_a_different_session_gate_or_value_before_mutation() {
    let detector = Arc::new(StubDetector {
        id: "stub.iban",
        stage: DetectorStage::Deterministic,
        needles: vec![(
            SYNTH_IBAN_PLAIN,
            SYNTH_IBAN_PLAIN,
            EntityType::Iban,
            "pii.iban",
        )],
    });
    let vault = Arc::new(InMemoryVault::new());
    let pipeline = FailClosedPipeline::new(
        vec![detector],
        Arc::new(RulePolicyEngine::default()),
        vault.clone(),
    )
    .unwrap();
    let session = sid("fixture-scope");
    let other = sid("other");
    let req = PipelineRequest::new(&session, ScanInput::new(SYNTH_IBAN_PLAIN, Gate::UserPrompt));
    for (id, value, gate) in [
        (&other, SYNTH_IBAN_PLAIN, Gate::UserPrompt),
        (&session, SYNTH_IBAN_PLAIN, Gate::SystemPrompt),
        (&session, SYNTH_ES_IBAN_NORM, Gate::UserPrompt),
    ] {
        let plan = pipeline.prepare_redaction(&req).unwrap().unwrap();
        assert!(!format!("{plan:?}").contains(SYNTH_IBAN_PLAIN));
        assert!(
            plan.apply(&PipelineRequest::new(id, ScanInput::new(value, gate)))
                .is_err()
        );
    }
    assert_eq!(vault.session_entry_count(&session).unwrap(), 0);
    assert_eq!(vault.session_entry_count(&other).unwrap(), 0);
}
