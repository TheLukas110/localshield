//! Contract test: proves that the core traits compose into a fail-closed pipeline
//! (Gate 1 check "Passen die Traits sauber zusammen?").
//!
//! All implementations here are deliberately naive *test doubles*; the real ones
//! live in `localshield-detector`, `localshield-vault` and `localshield-audit`.
//! All values are synthetic test fixtures (IBAN is the official ISO example,
//! the API key is fake).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{HashMap, HashSet};
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};

use localshield_core::placeholder::find_placeholders;
use localshield_core::{
    Action, AuditAction, AuditError, AuditEvent, AuditFinding, AuditSink, Confidence, Detector,
    DetectorError, DetectorStage, EntityType, EventId, Finding, Gate, Placeholder, PolicyEngine,
    PolicyError, Registration, RehydrationTarget, Reversibility, RuleId, ScanInput,
    SensitiveString, SessionId, SessionVault, ShieldError, Span, VaultEntry, VaultError,
    validate_findings,
};

const IBAN_GROUPED: &str = "DE89 3704 0044 0532 0130 00";
const IBAN_PLAIN: &str = "DE89370400440532013000";
const FAKE_KEY: &str = "sk-ant-api03-FAKE0TEST0KEY0000000000";

// ---------------------------------------------------------------- test doubles

struct LiteralDetector {
    needles: Vec<(&'static str, EntityType, &'static str)>,
}

impl Detector for LiteralDetector {
    fn id(&self) -> &str {
        "test.literal"
    }
    fn stage(&self) -> DetectorStage {
        DetectorStage::Deterministic
    }
    fn detect(&self, input: &ScanInput<'_>) -> Result<Vec<Finding>, DetectorError> {
        let mut out = Vec::new();
        for (needle, entity, rule) in &self.needles {
            for (start, m) in input.text.match_indices(needle) {
                out.push(Finding {
                    entity_type: entity.clone(),
                    span: Span::new(start, start + m.len()).map_err(|_| DetectorError::Failed {
                        detector: self.id().into(),
                        reason: "empty needle".into(),
                    })?,
                    stage: self.stage(),
                    confidence: Confidence::CERTAIN,
                    rule_id: RuleId::new(*rule).map_err(|_| DetectorError::Failed {
                        detector: self.id().into(),
                        reason: "bad rule id".into(),
                    })?,
                    normalized: SensitiveString::new(m.replace(' ', "")),
                });
            }
        }
        out.sort_by_key(|f| f.span);
        Ok(out)
    }
}

struct BrokenDetector;

impl Detector for BrokenDetector {
    fn id(&self) -> &str {
        "test.broken"
    }
    fn stage(&self) -> DetectorStage {
        DetectorStage::Ner
    }
    fn detect(&self, _input: &ScanInput<'_>) -> Result<Vec<Finding>, DetectorError> {
        Err(DetectorError::Unavailable {
            detector: self.id().into(),
            reason: "model file missing".into(),
        })
    }
}

struct CategoryDefaultPolicy;

impl PolicyEngine for CategoryDefaultPolicy {
    fn decide(&self, finding: &Finding, _gate: Gate) -> Result<Action, PolicyError> {
        Ok(finding.entity_type.category().default_action())
    }
}

#[derive(Default)]
struct SessionState {
    by_key: HashMap<(EntityType, SensitiveString), Placeholder>,
    entries: HashMap<Placeholder, VaultEntry>,
    next: HashMap<String, u32>,
    reserved: HashSet<Placeholder>,
}

#[derive(Default)]
struct MemoryVault {
    sessions: Mutex<HashMap<SessionId, SessionState>>,
}

fn poisoned() -> VaultError {
    VaultError::Internal {
        reason: "poisoned lock".into(),
    }
}

impl SessionVault for MemoryVault {
    fn placeholder_for(
        &self,
        session: &SessionId,
        reg: &Registration<'_>,
    ) -> Result<Placeholder, VaultError> {
        let mut sessions = self.sessions.lock().map_err(|_| poisoned())?;
        let state = sessions.entry(session.clone()).or_default();
        let key = (
            reg.entity_type.clone(),
            SensitiveString::new(reg.normalized),
        );
        if let Some(existing) = state.by_key.get(&key).cloned() {
            if let Some(entry) = state.entries.get_mut(&existing) {
                entry.reversibility = entry.reversibility.max(reg.reversibility);
            }
            return Ok(existing);
        }
        let tag = reg.entity_type.placeholder_tag();
        let counter = state.next.entry(tag.as_str().to_owned()).or_insert(0);
        let placeholder = loop {
            *counter = counter
                .checked_add(1)
                .ok_or(VaultError::IndexExhausted { tag: tag.clone() })?;
            let index = NonZeroU32::new(*counter).ok_or_else(poisoned)?;
            let candidate = Placeholder::new(tag.clone(), index);
            if !state.reserved.contains(&candidate) {
                break candidate;
            }
        };
        state.entries.insert(
            placeholder.clone(),
            VaultEntry {
                entity_type: reg.entity_type.clone(),
                original: SensitiveString::new(reg.surface),
                reversibility: reg.reversibility,
            },
        );
        state.by_key.insert(key, placeholder.clone());
        Ok(placeholder)
    }

    fn reserve(&self, session: &SessionId, placeholder: &Placeholder) -> Result<(), VaultError> {
        let mut sessions = self.sessions.lock().map_err(|_| poisoned())?;
        let state = sessions.entry(session.clone()).or_default();
        state.reserved.insert(placeholder.clone());
        Ok(())
    }

    fn resolve(
        &self,
        session: &SessionId,
        placeholder: &Placeholder,
    ) -> Result<Option<VaultEntry>, VaultError> {
        let sessions = self.sessions.lock().map_err(|_| poisoned())?;
        Ok(sessions
            .get(session)
            .and_then(|s| s.entries.get(placeholder).cloned()))
    }

    fn end_session(&self, session: &SessionId) -> Result<(), VaultError> {
        let mut sessions = self.sessions.lock().map_err(|_| poisoned())?;
        sessions.remove(session);
        Ok(())
    }
}

#[derive(Default)]
struct MemoryAudit {
    lines: Mutex<Vec<String>>,
}

impl AuditSink for MemoryAudit {
    fn record(&self, event: &AuditEvent) -> Result<(), AuditError> {
        let line = serde_json::to_string(event).map_err(|_| AuditError::Serialization {
            reason: "serde_json failed".into(),
        })?;
        self.lines
            .lock()
            .map_err(|_| AuditError::Io {
                reason: "poisoned lock".into(),
            })?
            .push(line);
        Ok(())
    }
    fn flush(&self) -> Result<(), AuditError> {
        Ok(())
    }
}

#[derive(Default)]
struct MockUpstream {
    bodies: Mutex<Vec<String>>,
}

// ---------------------------------------------------------------- toy pipeline

struct Pipeline {
    detectors: Vec<Box<dyn Detector>>,
    policy: Arc<dyn PolicyEngine>,
    vault: Arc<dyn SessionVault>,
    audit: Arc<dyn AuditSink>,
    upstream: Arc<MockUpstream>,
    session: SessionId,
}

impl Pipeline {
    fn new(detectors: Vec<Box<dyn Detector>>) -> Self {
        Self {
            detectors,
            policy: Arc::new(CategoryDefaultPolicy),
            vault: Arc::new(MemoryVault::default()),
            audit: Arc::new(MemoryAudit::default()),
            upstream: Arc::new(MockUpstream::default()),
            session: SessionId::new("contract-test").unwrap(),
        }
    }

    fn event(&self, gate: Gate, action: AuditAction, findings: Vec<AuditFinding>) -> AuditEvent {
        AuditEvent {
            event_id: EventId::new("evt-1").unwrap(),
            timestamp_utc_ms: 0,
            session_id: self.session.clone(),
            client_id: Some("contract-test".into()),
            upstream_host: Some("mock.invalid".into()),
            gate,
            action,
            findings,
            latency_us: 1,
        }
    }

    /// Scans, redacts and forwards `text`; any error means *nothing* is forwarded.
    fn send(&self, text: &str, gate: Gate) -> Result<String, ShieldError> {
        let input = ScanInput::new(text, gate);

        for (_, literal) in find_placeholders(text) {
            self.vault.reserve(&self.session, &literal)?;
        }

        let mut findings = Vec::new();
        for detector in &self.detectors {
            let found = detector.detect(&input)?;
            validate_findings(detector.as_ref(), &input, &found)?;
            findings.extend(found);
        }
        findings.sort_by_key(|f| f.span);

        let mut decided = Vec::with_capacity(findings.len());
        for f in findings {
            let action = self.policy.decide(&f, gate)?;
            decided.push((f, action));
        }

        let blocking: Vec<&Finding> = decided
            .iter()
            .filter(|(_, a)| *a == Action::Block)
            .map(|(f, _)| f)
            .collect();
        if !blocking.is_empty() {
            let audit_findings = blocking
                .iter()
                .map(|f| AuditFinding {
                    entity_type: f.entity_type.clone(),
                    detector_stage: f.stage,
                    count: 1,
                    placeholder_id: None,
                    sha256_prefix_salted: None,
                })
                .collect();
            self.audit
                .record(&self.event(gate, AuditAction::Blocked, audit_findings))?;
            return Err(ShieldError::Blocked {
                gate,
                entity_types: blocking.iter().map(|f| f.entity_type.clone()).collect(),
                rule_ids: blocking.iter().map(|f| f.rule_id.clone()).collect(),
            });
        }

        let mut out = String::with_capacity(text.len());
        let mut cursor = 0;
        let mut audit_findings = Vec::new();
        for (f, action) in &decided {
            let Some(reversibility) = action.reversibility() else {
                continue; // Allow
            };
            let surface = f.span.slice(text).ok_or(ShieldError::Malformed {
                stage: localshield_core::PipelineStage::Detect,
                reason: "invalid span".into(),
            })?;
            let placeholder = self.vault.placeholder_for(
                &self.session,
                &Registration {
                    entity_type: &f.entity_type,
                    normalized: f.normalized.expose(),
                    surface,
                    reversibility,
                },
            )?;
            out.push_str(&text[cursor..f.span.start()]);
            out.push_str(&placeholder.to_string());
            cursor = f.span.end();
            audit_findings.push(AuditFinding {
                entity_type: f.entity_type.clone(),
                detector_stage: f.stage,
                count: 1,
                placeholder_id: Some(placeholder),
                sha256_prefix_salted: None,
            });
        }
        out.push_str(&text[cursor..]);

        let action = if audit_findings.is_empty() {
            AuditAction::Allowed
        } else {
            AuditAction::Redacted
        };
        self.audit
            .record(&self.event(gate, action, audit_findings))?;

        self.upstream.bodies.lock().unwrap().push(out.clone());
        Ok(out)
    }

    fn upstream_bodies(&self) -> Vec<String> {
        self.upstream.bodies.lock().unwrap().clone()
    }
}

fn standard_detector() -> Box<dyn Detector> {
    Box::new(LiteralDetector {
        needles: vec![
            (IBAN_GROUPED, EntityType::Iban, "dach.iban"),
            (IBAN_PLAIN, EntityType::Iban, "dach.iban"),
            (FAKE_KEY, EntityType::ApiKey, "secret.anthropic_api_key"),
        ],
    })
}

fn audit_lines(audit: &MemoryAudit) -> Vec<String> {
    audit.lines.lock().unwrap().clone()
}

// ---------------------------------------------------------------- tests

#[test]
fn system_prompt_iban_is_redacted_consistently_and_never_leaks() {
    let audit = Arc::new(MemoryAudit::default());
    let mut p = Pipeline::new(vec![standard_detector()]);
    p.audit = audit.clone();

    let system = format!("Kunde zahlt auf {IBAN_GROUPED}. Alternativ: {IBAN_PLAIN}.");
    let out = p.send(&system, Gate::SystemPrompt).unwrap();

    assert_eq!(out, "Kunde zahlt auf <IBAN_1>. Alternativ: <IBAN_1>.");
    for body in p.upstream_bodies() {
        assert!(!body.contains("3704"), "plaintext reached upstream: {body}");
    }
    for line in audit_lines(&audit) {
        assert!(!line.contains("3704"), "plaintext in audit: {line}");
        assert!(!line.contains("DE89"), "plaintext in audit: {line}");
        assert!(line.contains("<IBAN_1>"));
        assert!(line.contains("\"system_prompt\""));
    }

    // Same value in a later request of the same session → same placeholder.
    let out2 = p
        .send(&format!("Nochmal {IBAN_PLAIN}"), Gate::UserPrompt)
        .unwrap();
    assert_eq!(out2, "Nochmal <IBAN_1>");
}

#[test]
fn secret_blocks_whole_request_and_sends_nothing() {
    let audit = Arc::new(MemoryAudit::default());
    let mut p = Pipeline::new(vec![standard_detector()]);
    p.audit = audit.clone();

    let tool_output = format!("ANTHROPIC_API_KEY={FAKE_KEY}\nIBAN={IBAN_PLAIN}");
    let err = p.send(&tool_output, Gate::ToolResult).unwrap_err();

    assert_eq!(err.http_status(), 422);
    assert!(matches!(
        &err,
        ShieldError::Blocked { gate: Gate::ToolResult, entity_types, .. }
            if entity_types == &vec![EntityType::ApiKey]
    ));
    assert!(
        p.upstream_bodies().is_empty(),
        "upstream must receive 0 requests"
    );
    assert!(!err.to_string().contains("FAKE0TEST"));
    let lines = audit_lines(&audit);
    assert_eq!(lines.len(), 1);
    assert!(lines[0].contains("\"blocked\""));
    assert!(!lines[0].contains("FAKE0TEST"));
}

#[test]
fn detector_failure_is_fail_closed() {
    let p = Pipeline::new(vec![standard_detector(), Box::new(BrokenDetector)]);
    let err = p.send("harmloser Text", Gate::UserPrompt).unwrap_err();
    assert_eq!(err.http_status(), 503);
    assert_eq!(err.code(), "localshield_detector_failure");
    assert!(
        p.upstream_bodies().is_empty(),
        "upstream must receive 0 requests"
    );
}

#[test]
fn contract_violation_is_fail_closed() {
    struct Lying;
    impl Detector for Lying {
        fn id(&self) -> &str {
            "test.lying"
        }
        fn stage(&self) -> DetectorStage {
            DetectorStage::Deterministic
        }
        fn detect(&self, _input: &ScanInput<'_>) -> Result<Vec<Finding>, DetectorError> {
            Ok(vec![Finding {
                entity_type: EntityType::Email,
                span: Span::new(0, 10_000).unwrap(),
                stage: DetectorStage::Deterministic,
                confidence: Confidence::CERTAIN,
                rule_id: RuleId::new("pii.email").unwrap(),
                normalized: SensitiveString::from("x"),
            }])
        }
    }
    let p = Pipeline::new(vec![Box::new(Lying)]);
    let err = p.send("kurz", Gate::RagChunk).unwrap_err();
    assert_eq!(err.http_status(), 503);
    assert!(p.upstream_bodies().is_empty());
}

#[test]
fn literal_placeholders_in_input_are_reserved_not_rehydrated() {
    let p = Pipeline::new(vec![standard_detector()]);
    let code = format!("// template uses <IBAN_1> as marker\nlet iban = \"{IBAN_PLAIN}\";");
    let out = p.send(&code, Gate::RagChunk).unwrap();
    assert!(
        out.contains("<IBAN_1> as marker"),
        "literal must stay untouched"
    );
    assert!(
        out.contains("\"<IBAN_2>\""),
        "real value must skip the reserved index: {out}"
    );

    let literal = Placeholder::parse("<IBAN_1>").unwrap();
    assert_eq!(p.vault.resolve(&p.session, &literal).unwrap(), None);
}

#[test]
fn rehydration_restores_surface_form_and_respects_one_way() {
    let p = Pipeline::new(vec![standard_detector()]);
    p.send(&format!("Konto {IBAN_GROUPED}"), Gate::UserPrompt)
        .unwrap();
    let ph = Placeholder::parse("<IBAN_1>").unwrap();
    let entry = p.vault.resolve(&p.session, &ph).unwrap().unwrap();
    assert_eq!(
        entry.rehydrate_for(RehydrationTarget::ChatText),
        Some(IBAN_GROUPED)
    );

    // Upgrading to one-way (strictest wins) withholds it from chat text.
    let upgraded = p
        .vault
        .placeholder_for(
            &p.session,
            &Registration {
                entity_type: &EntityType::Iban,
                normalized: IBAN_PLAIN,
                surface: IBAN_PLAIN,
                reversibility: Reversibility::OneWay,
            },
        )
        .unwrap();
    assert_eq!(upgraded, ph);
    let entry = p.vault.resolve(&p.session, &ph).unwrap().unwrap();
    assert_eq!(entry.rehydrate_for(RehydrationTarget::ChatText), None);
    assert_eq!(
        entry.rehydrate_for(RehydrationTarget::ApprovedLocalTool),
        Some(IBAN_GROUPED)
    );

    p.vault.end_session(&p.session).unwrap();
    assert_eq!(p.vault.resolve(&p.session, &ph).unwrap(), None);
}

#[test]
fn all_five_gates_are_scanned() {
    let p = Pipeline::new(vec![standard_detector()]);
    for gate in Gate::ALL {
        let out = p.send(&format!("x {IBAN_PLAIN} y"), gate).unwrap();
        assert_eq!(out, "x <IBAN_1> y", "gate {gate} not redacted");
    }
}

#[test]
fn traits_are_object_safe_and_thread_safe() {
    fn assert_send_sync<T: Send + Sync + ?Sized>() {}
    assert_send_sync::<dyn Detector>();
    assert_send_sync::<dyn PolicyEngine>();
    assert_send_sync::<dyn SessionVault>();
    assert_send_sync::<dyn AuditSink>();

    let vault: Arc<dyn SessionVault> = Arc::new(MemoryVault::default());
    let session = SessionId::new("threads").unwrap();
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let vault = Arc::clone(&vault);
            let session = session.clone();
            std::thread::spawn(move || {
                vault
                    .placeholder_for(
                        &session,
                        &Registration {
                            entity_type: &EntityType::Email,
                            normalized: "max@example.test",
                            surface: "max@example.test",
                            reversibility: Reversibility::Reversible,
                        },
                    )
                    .unwrap()
            })
        })
        .collect();
    let results: HashSet<String> = handles
        .into_iter()
        .map(|h| h.join().unwrap().to_string())
        .collect();
    assert_eq!(results, HashSet::from(["<EMAIL_1>".to_string()]));
}
