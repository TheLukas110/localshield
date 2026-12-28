//! Strict fail-closed wrappers around every pipeline stage (HANDOFF.md §2 Invariant 2, §6 P1.2).
//!
//! Any error, contract violation, panic or timeout in any stage (`Parse`, `Detect`,
//! `Policy`, `Vault`, `Audit`, `Rehydrate`) aborts processing and returns a
//! [`ShieldError`] (HTTP `422` for policy blocks / malformed inputs, HTTP `503` for
//! internal failures). Nothing is ever silently skipped or forwarded unscanned.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering as AtomicOrdering};
use std::sync::mpsc::{RecvTimeoutError, sync_channel};
use std::thread;
use std::time::{Duration, Instant};

use localshield_core::placeholder::find_placeholders;
use localshield_core::{
    Action, AuditAction, AuditError, AuditEvent, AuditFinding, AuditSink, Detector, DetectorError,
    DetectorStage, EntityCategory, EntityType, EventId, Finding, Gate, PipelineStage, Placeholder,
    PolicyEngine, PolicyError, Registration, RehydrationTarget, RuleId, ScanInput, SensitiveString,
    SessionId, SessionVault, ShieldError, Span, VaultEntry, VaultError, validate_findings,
};
use serde::{Deserialize, Serialize};

/// Per-stage time budgets enforced by [`FailClosedPipeline`].
///
/// Exceeding a stage's budget yields [`ShieldError::Timeout`] (HTTP `503`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageBudgets {
    /// Budget for protocol parsing / extraction.
    pub parse: Option<Duration>,
    /// Budget per detector invocation.
    pub detect: Option<Duration>,
    /// Budget per policy evaluation.
    pub policy: Option<Duration>,
    /// Budget per vault operation.
    pub vault: Option<Duration>,
    /// Budget per audit write.
    pub audit: Option<Duration>,
    /// Budget per rehydration vault lookup.
    pub rehydrate: Option<Duration>,
}

impl Default for StageBudgets {
    fn default() -> Self {
        Self {
            parse: Some(Duration::from_secs(2)),
            detect: Some(Duration::from_secs(2)),
            policy: Some(Duration::from_millis(500)),
            vault: Some(Duration::from_millis(500)),
            audit: Some(Duration::from_secs(2)),
            rehydrate: Some(Duration::from_millis(500)),
        }
    }
}

impl StageBudgets {
    /// Applies the same budget to every pipeline stage.
    pub const fn uniform(budget: Duration) -> Self {
        Self {
            parse: Some(budget),
            detect: Some(budget),
            policy: Some(budget),
            vault: Some(budget),
            audit: Some(budget),
            rehydrate: Some(budget),
        }
    }

    /// Disables all stage budgets (panics and errors still fail closed).
    pub const fn unlimited() -> Self {
        Self {
            parse: None,
            detect: None,
            policy: None,
            vault: None,
            audit: None,
            rehydrate: None,
        }
    }

    /// Returns the configured budget for `stage`.
    pub const fn for_stage(&self, stage: PipelineStage) -> Option<Duration> {
        match stage {
            PipelineStage::Parse => self.parse,
            PipelineStage::Detect => self.detect,
            PipelineStage::Policy => self.policy,
            PipelineStage::Vault => self.vault,
            PipelineStage::Audit => self.audit,
            PipelineStage::Rehydrate => self.rehydrate,
        }
    }
}

/// Runs a synchronous stage closure with panic isolation (fail-closed).
///
/// * Any panic is caught and converted to [`ShieldError::Panicked`] without leaking
///   the panic payload (which might contain plaintext).
/// * Any `Err(e)` is converted into [`ShieldError`].
pub fn guard_stage<T, E, F>(stage: PipelineStage, f: F) -> Result<T, ShieldError>
where
    E: Into<ShieldError>,
    F: FnOnce() -> Result<T, E>,
{
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(err)) => Err(err.into()),
        Err(_) => Err(ShieldError::Panicked { stage }),
    }
}

/// Runs a synchronous stage closure with panic isolation and an elapsed-time budget check.
///
/// * Zero budget fails closed immediately with [`ShieldError::Timeout`].
/// * If execution exceeds `budget`, returns [`ShieldError::Timeout`] even if `f` returned `Ok`.
pub fn guard_stage_with_budget<T, E, F>(
    stage: PipelineStage,
    budget: Option<Duration>,
    f: F,
) -> Result<T, ShieldError>
where
    E: Into<ShieldError>,
    F: FnOnce() -> Result<T, E>,
{
    if let Some(limit) = budget {
        if limit.is_zero() {
            return Err(ShieldError::Timeout {
                stage,
                timeout_ms: 0,
            });
        }
    }
    let started = Instant::now();
    let result = guard_stage(stage, f)?;
    if let Some(limit) = budget {
        if started.elapsed() > limit {
            return Err(ShieldError::Timeout {
                stage,
                timeout_ms: duration_ms_saturated(limit),
            });
        }
    }
    Ok(result)
}

/// Lifecycle hook invoked whenever a hard-timeout stage thread is spawned, allowing
/// callers (such as `localshield-proxy`) to track detached stage threads during shutdown.
pub trait StageThreadHook: Send + Sync + fmt::Debug {
    /// Called immediately before spawning a hard-timeout stage thread; the returned guard
    /// is moved into the thread and dropped only when the thread exits.
    fn enter_stage_thread(&self) -> Box<dyn Send>;
}

/// Runs a stage closure on a bounded worker thread with an active wall-clock timeout
/// and panic isolation.
///
/// Unlike [`guard_stage_with_budget`], this returns [`ShieldError::Timeout`] promptly
/// even if `f` blocks indefinitely (e.g. hung ONNX runtime or stalled I/O).
pub fn guard_stage_with_timeout<T, E, F>(
    stage: PipelineStage,
    timeout: Duration,
    f: F,
) -> Result<T, ShieldError>
where
    T: Send + 'static,
    E: Into<ShieldError> + Send + 'static,
    F: FnOnce() -> Result<T, E> + Send + 'static,
{
    guard_stage_with_timeout_hook(stage, timeout, None, f)
}

fn guard_stage_with_timeout_hook<T, E, F>(
    stage: PipelineStage,
    timeout: Duration,
    hook: Option<&Arc<dyn StageThreadHook>>,
    f: F,
) -> Result<T, ShieldError>
where
    T: Send + 'static,
    E: Into<ShieldError> + Send + 'static,
    F: FnOnce() -> Result<T, E> + Send + 'static,
{
    let timeout_ms = duration_ms_saturated(timeout);
    if timeout.is_zero() {
        return Err(ShieldError::Timeout { stage, timeout_ms });
    }

    let stage_guard = hook.map(|h| h.enter_stage_thread());
    let (tx, rx) = sync_channel::<Result<T, ShieldError>>(1);
    let spawned = thread::Builder::new()
        .name(format!("localshield-guard-{}", stage.as_str()))
        .spawn(move || {
            let _guard = stage_guard;
            let outcome = guard_stage(stage, f);
            let _ = tx.send(outcome);
        });
    if spawned.is_err() {
        return Err(stage_internal_error(
            stage,
            "failed to spawn fail-closed stage guard thread",
        ));
    }

    match rx.recv_timeout(timeout) {
        Ok(outcome) => outcome,
        Err(RecvTimeoutError::Timeout) => Err(ShieldError::Timeout { stage, timeout_ms }),
        Err(RecvTimeoutError::Disconnected) => Err(ShieldError::Panicked { stage }),
    }
}

fn duration_ms_saturated(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

fn stage_internal_error(stage: PipelineStage, reason: &'static str) -> ShieldError {
    match stage {
        PipelineStage::Detect => DetectorError::Failed {
            detector: "fail_closed_guard".to_owned(),
            reason: Cow::Borrowed(reason),
        }
        .into(),
        PipelineStage::Policy => PolicyError::Evaluation {
            reason: Cow::Borrowed(reason),
        }
        .into(),
        PipelineStage::Vault | PipelineStage::Rehydrate | PipelineStage::Parse => {
            VaultError::Internal {
                reason: Cow::Borrowed(reason),
            }
            .into()
        }
        PipelineStage::Audit => AuditError::Io {
            reason: Cow::Borrowed(reason),
        }
        .into(),
    }
}

/// Deterministic overlap resolution for findings (HANDOFF.md §4.3 Stufe 1, `localshield-core`).
///
/// Precedence order when two spans overlap:
/// 1. Higher [`DetectorStage::precedence`] (`Deterministic` > `Dictionary` > `Ner`).
/// 2. `EntityCategory::Secret` before `EntityCategory::Pii`.
/// 3. Longer span (`Span::byte_len`).
/// 4. Higher [`localshield_core::Confidence`].
/// 5. Earlier start offset (`Span::start`).
/// 6. Lexicographic `EntityType` and `RuleId` (total deterministic tie-breaker).
///
/// Returns non-overlapping winners sorted by `span.start()` ascending.
pub fn resolve_overlaps(mut findings: Vec<Finding>) -> Vec<Finding> {
    if findings
        .windows(2)
        .all(|p| p[0].span.end() <= p[1].span.start())
    {
        return findings;
    }
    findings.sort_by(compare_priority);
    let mut accepted: BTreeMap<usize, Finding> = BTreeMap::new();
    for candidate in findings {
        // Winners are disjoint. Only the last start before the candidate's
        // end can witness an overlap if any winner overlaps at all.
        if !accepted
            .range(..candidate.span.end())
            .next_back()
            .is_some_and(|(_, prev)| prev.span.overlaps(&candidate.span))
        {
            accepted.insert(candidate.span.start(), candidate);
        }
    }
    accepted.into_values().collect()
}

fn compare_priority(a: &Finding, b: &Finding) -> Ordering {
    b.stage
        .precedence()
        .cmp(&a.stage.precedence())
        .then_with(|| {
            category_rank(b.entity_type.category()).cmp(&category_rank(a.entity_type.category()))
        })
        .then_with(|| b.span.byte_len().cmp(&a.span.byte_len()))
        .then_with(|| b.confidence.cmp(&a.confidence))
        .then_with(|| a.span.start().cmp(&b.span.start()))
        .then_with(|| a.entity_type.cmp(&b.entity_type))
        .then_with(|| a.rule_id.cmp(&b.rule_id))
}

/// Keep the entire enclosing PII value and the strongest required action.
/// Equal spans retain the normal detector precedence. Secrets, policy blocks
/// and crossing spans stay independent for fail-closed handling by the caller.
pub fn coalesce_nested_pii(mut findings: Vec<(Finding, Action)>) -> Vec<(Finding, Action)> {
    findings.sort_by(|(a, _), (b, _)| {
        a.span
            .start()
            .cmp(&b.span.start())
            .then_with(|| b.span.end().cmp(&a.span.end()))
            .then_with(|| compare_priority(a, b))
    });
    let mut result: Vec<(Finding, Action)> = Vec::with_capacity(findings.len());
    let mut outer: Option<usize> = None;
    for (finding, action) in findings {
        if finding.entity_type.category() == EntityCategory::Pii && action.reversibility().is_some()
        {
            if let Some(i) = outer {
                let (parent, strength) = &mut result[i];
                if parent.span.contains(&finding.span) {
                    *strength = (*strength).max(action);
                    continue;
                }
            }
            // Sorted starts guarantee this span now reaches furthest to the right.
            outer = Some(result.len());
        }
        result.push((finding, action));
    }
    result
}

const fn category_rank(cat: EntityCategory) -> u8 {
    match cat {
        EntityCategory::Secret => 2,
        EntityCategory::Pii => 1,
    }
}

/// Input bundle for [`FailClosedPipeline::process`]. `Debug` is redacted.
#[derive(Clone, Copy)]
pub struct PipelineRequest<'a> {
    /// Vault session identifier.
    pub session_id: &'a SessionId,
    /// Text fragment and its mandatory data gate.
    pub input: ScanInput<'a>,
    /// Optional caller-provided audit event id; auto-generated if `None`.
    pub event_id: Option<&'a EventId>,
    /// Event timestamp (Unix epoch milliseconds UTC) for audit records.
    pub timestamp_utc_ms: u64,
    /// Optional client identifier (e.g. `claude-code`, never user data).
    pub client_id: Option<&'a str>,
    /// Optional upstream host (e.g. `api.anthropic.com`).
    pub upstream_host: Option<&'a str>,
}

impl<'a> PipelineRequest<'a> {
    /// Creates a minimal request for `session_id` and `input`.
    pub const fn new(session_id: &'a SessionId, input: ScanInput<'a>) -> Self {
        Self {
            session_id,
            input,
            event_id: None,
            timestamp_utc_ms: 0,
            client_id: None,
            upstream_host: None,
        }
    }

    /// Attaches audit metadata.
    pub const fn with_audit_metadata(
        mut self,
        event_id: Option<&'a EventId>,
        timestamp_utc_ms: u64,
        client_id: Option<&'a str>,
        upstream_host: Option<&'a str>,
    ) -> Self {
        self.event_id = event_id;
        self.timestamp_utc_ms = timestamp_utc_ms;
        self.client_id = client_id;
        self.upstream_host = upstream_host;
        self
    }
}

impl fmt::Debug for PipelineRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PipelineRequest")
            .field("session_id", &self.session_id)
            .field("input", &self.input)
            .field("event_id", &self.event_id)
            .field("timestamp_utc_ms", &self.timestamp_utc_ms)
            .field("client_id", &self.client_id)
            .field("upstream_host", &self.upstream_host)
            .finish()
    }
}

/// Plaintext-free metadata describing a single redaction performed by the pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactionRecord {
    /// Detected entity type.
    pub entity_type: EntityType,
    /// Detector stage that produced the finding.
    pub detector_stage: DetectorStage,
    /// Producing rule identifier.
    pub rule_id: RuleId,
    /// Applied redacting action (`RedactReversible` or `RedactOneWay`).
    pub action: Action,
    /// Assigned `<TYPE_N>` placeholder.
    pub placeholder: Placeholder,
    /// Original byte span in the scanned input.
    pub original_span: Span,
}

/// Output of a successful [`FailClosedPipeline::process`] invocation.
///
/// `Debug` redacts `redacted_text` so surrounding prompt content cannot leak into debug logs.
#[derive(Clone, PartialEq, Eq)]
pub struct PipelineOutcome {
    /// Text safe to forward to the upstream API (placeholders substituted).
    pub redacted_text: String,
    /// Audit outcome (`Allowed` or `Redacted`).
    pub action: AuditAction,
    /// Per-replacement metadata (zero plaintext).
    pub redactions: Vec<RedactionRecord>,
    /// Aggregated audit findings (zero plaintext).
    pub audit_findings: Vec<AuditFinding>,
    /// Total pipeline duration in microseconds.
    pub latency_us: u64,
}

impl fmt::Debug for PipelineOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PipelineOutcome")
            .field(
                "redacted_text",
                &format_args!("<redacted_text, {} bytes>", self.redacted_text.len()),
            )
            .field("action", &self.action)
            .field("redactions", &self.redactions)
            .field("audit_findings", &self.audit_findings)
            .field("latency_us", &self.latency_us)
            .finish()
    }
}

/// Single-use decision bound to the exact input, gate, session and pipeline.
/// Only fields with actionable findings require a retained copy of the input.
pub struct PreparedRedaction<'a> {
    pipeline: &'a FailClosedPipeline,
    session: SessionId,
    text: SensitiveString,
    gate: Gate,
    hint: localshield_core::ContentHint,
    scalar: Option<localshield_core::ScalarKind>,
    decided: Vec<(Finding, Action)>,
    started: Instant,
}

impl fmt::Debug for PreparedRedaction<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedRedaction")
            .field("gate", &self.gate)
            .finish_non_exhaustive()
    }
}

impl PreparedRedaction<'_> {
    /// Read-only inspection for combining contextual and standalone findings.
    pub fn decisions(&self) -> &[(Finding, Action)] {
        &self.decided
    }

    /// Apply after reserving all literal placeholders in the containing document.
    pub fn apply(self, request: &PipelineRequest<'_>) -> Result<SensitiveString, ShieldError> {
        if self.session != *request.session_id
            || self.text.expose() != request.input.text
            || self.gate != request.input.gate
            || self.scalar != request.input.scalar
            || self.hint != request.input.hint
        {
            return Err(ShieldError::Malformed {
                stage: PipelineStage::Detect,
                reason: Cow::Borrowed("preflight input mismatch"),
            });
        }
        self.pipeline
            .redact_decided(request, self.decided, self.started)?
            .ok_or_else(|| {
                stage_internal_error(PipelineStage::Policy, "missing preflight redaction")
            })
    }
}

/// End-to-end fail-closed orchestrator wrapping `Detector`, `PolicyEngine`,
/// `SessionVault` and optional `AuditSink`.
#[derive(Clone)]
pub struct FailClosedPipeline {
    detectors: Vec<Arc<dyn Detector>>,
    policy: Arc<dyn PolicyEngine>,
    vault: Arc<dyn SessionVault>,
    audit: Option<Arc<dyn AuditSink>>,
    budgets: StageBudgets,
    default_large_field_budget: bool,
    hard_timeouts: bool,
    stage_hook: Option<Arc<dyn StageThreadHook>>,
    cancel_flags: Vec<Arc<AtomicBool>>,
    next_event_seq: Arc<AtomicU64>,
}

impl FailClosedPipeline {
    /// Constructs a fail-closed pipeline.
    ///
    /// Fails closed (`DetectorError::Unavailable`) if `detectors` is empty, preventing
    /// accidental construction of an unscanned pass-through pipeline.
    pub fn new(
        detectors: Vec<Arc<dyn Detector>>,
        policy: Arc<dyn PolicyEngine>,
        vault: Arc<dyn SessionVault>,
    ) -> Result<Self, ShieldError> {
        if detectors.is_empty() {
            return Err(DetectorError::Unavailable {
                detector: "pipeline".to_owned(),
                reason: Cow::Borrowed("at least one detector must be configured"),
            }
            .into());
        }
        Ok(Self {
            detectors,
            policy,
            vault,
            audit: None,
            budgets: StageBudgets::default(),
            default_large_field_budget: true,
            hard_timeouts: false,
            stage_hook: None,
            cancel_flags: Vec::new(),
            next_event_seq: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Attaches an [`AuditSink`]. Audit failures block the request (fail-closed).
    pub fn with_audit(mut self, audit: Arc<dyn AuditSink>) -> Self {
        self.audit = Some(audit);
        self
    }

    /// Overrides the per-stage [`StageBudgets`] for every input size, including
    /// the default five-second detector allowance for fields of 256 KiB or more.
    pub fn with_budgets(mut self, budgets: StageBudgets) -> Self {
        self.budgets = budgets;
        self.default_large_field_budget = false;
        self
    }

    /// Enables or disables thread-isolated active wall-clock timeouts for every stage
    /// with a configured budget in [`StageBudgets`].
    pub fn with_hard_timeouts(mut self, enabled: bool) -> Self {
        self.hard_timeouts = enabled;
        self
    }

    /// Attaches a [`StageThreadHook`] invoked for every hard-timeout stage thread so
    /// shutdown trackers can observe detached stage threads until exit.
    pub fn with_stage_thread_hook(mut self, hook: Arc<dyn StageThreadHook>) -> Self {
        self.stage_hook = Some(hook);
        self
    }

    /// Adds a shared cancellation flag (in addition to any enclosing flags) checked before and after blocking stages and
    /// immediately before every vault or audit side effect.
    pub fn with_cancel_flag(mut self, flag: Arc<AtomicBool>) -> Self {
        self.cancel_flags.push(flag);
        self
    }

    fn check_cancelled(&self, stage: PipelineStage) -> Result<(), ShieldError> {
        if self
            .cancel_flags
            .iter()
            .any(|flag| flag.load(AtomicOrdering::Acquire))
        {
            return Err(stage_internal_error(stage, "pipeline cancelled"));
        }
        Ok(())
    }

    /// Returns a reference to the backing [`SessionVault`].
    pub fn vault(&self) -> &Arc<dyn SessionVault> {
        &self.vault
    }

    /// Returns a reference to the backing [`PolicyEngine`].
    pub fn policy(&self) -> &Arc<dyn PolicyEngine> {
        &self.policy
    }

    /// Inspects `request` across all configured detectors and the policy engine without
    /// mutating [`SessionVault`] or recording `Allowed`/`Redacted` audit events.
    ///
    /// If any finding resolves to [`Action::Block`], records the `Blocked` audit event
    /// (fail-closed if audit fails) and returns [`ShieldError::Blocked`].
    pub fn inspect(
        &self,
        request: &PipelineRequest<'_>,
    ) -> Result<Vec<(Finding, Action)>, ShieldError> {
        let started = Instant::now();
        let text = request.input.text;
        let gate = request.input.gate;

        // 1. Run every detector + contract validation (fail-closed on any error/panic/timeout).
        let mut all_findings = Vec::new();
        // A single large field can require thousands of model windows. Keep
        // a real wall-clock deadline, even when short fields run inline.
        let large = text.len() >= 256 * 1024;
        let timeout = if large && self.default_large_field_budget {
            Some(Duration::from_secs(5))
        } else {
            self.budgets.detect
        };
        let shared_text = (large || self.hard_timeouts)
            .then_some(timeout)
            .flatten()
            .map(|limit| (Arc::new(SensitiveString::from(text)), limit));
        for detector in &self.detectors {
            self.check_cancelled(PipelineStage::Detect)?;
            let found = self.run_detector(detector, request.input, shared_text.as_ref())?;
            self.check_cancelled(PipelineStage::Detect)?;
            all_findings.extend(found);
        }

        // 2. Policy evaluation BEFORE overlap pruning so:
        //    - no `Action::Allow` container can hide a nested PII/Secret finding, and
        //    - no `Action::Redact*` container can downgrade an overlapping `Action::Block` finding.
        let mut blocking_candidates = Vec::new();
        let mut redact_candidates = Vec::with_capacity(all_findings.len());
        for finding in all_findings {
            self.check_cancelled(PipelineStage::Policy)?;
            let action = self.run_policy(&finding, gate)?;
            self.check_cancelled(PipelineStage::Policy)?;
            match action {
                Action::Block => blocking_candidates.push(finding),
                Action::Allow => {}
                Action::RedactReversible | Action::RedactOneWay => {
                    redact_candidates.push((finding, action));
                }
            }
        }

        // 3. Block check BEFORE touching vault entries for this request.
        if !blocking_candidates.is_empty() {
            let resolved_blocks = resolve_overlaps(blocking_candidates);
            let mut blocking_entities: Vec<EntityType> = Vec::new();
            let mut blocking_rules: Vec<RuleId> = Vec::new();
            let mut blocking_audit = AuditCounts::default();
            for finding in resolved_blocks {
                if !blocking_entities.contains(&finding.entity_type) {
                    blocking_entities.push(finding.entity_type.clone());
                }
                if !blocking_rules.contains(&finding.rule_id) {
                    blocking_rules.push(finding.rule_id.clone());
                }
                blocking_audit.push(finding.entity_type, finding.stage, None);
            }
            let latency_us = elapsed_us_saturated(started);
            self.record_audit(
                request,
                AuditAction::Blocked,
                blocking_audit.items,
                latency_us,
            )?;
            return Err(ShieldError::Blocked {
                gate,
                entity_types: blocking_entities,
                rule_ids: blocking_rules,
            });
        }

        // 4. Deterministic overlap resolution across actionable redaction findings.
        //    Partially covered secrets, dictionary values and NER spans fail closed
        //    (503), and strictest reversibility wins.
        let disjoint = |items: &[(Finding, Action)]| {
            items
                .windows(2)
                .all(|p| p[0].0.span.end() <= p[1].0.span.start())
        };
        if disjoint(&redact_candidates) {
            return Ok(redact_candidates);
        }
        let mut redact_candidates = coalesce_nested_pii(redact_candidates);
        if disjoint(&redact_candidates) {
            return Ok(redact_candidates);
        }
        redact_candidates.sort_by(|(a_f, a_act), (b_f, b_act)| {
            compare_priority(a_f, b_f).then(b_act.cmp(a_act))
        });
        let mut winners: BTreeMap<usize, (Finding, Action)> = BTreeMap::new();
        for (candidate, action) in redact_candidates {
            // A fully contained span overlaps exactly one disjoint winner.
            // A crossing span cannot upgrade a single winner to cover it.
            let overlap = winners
                .range_mut(..candidate.span.end())
                .next_back()
                .map(|(_, item)| item)
                .filter(|(existing, _)| existing.span.overlaps(&candidate.span));
            if let Some((existing, existing_action)) = overlap {
                let requires_full_coverage = candidate.entity_type.category()
                    == EntityCategory::Secret
                    || matches!(
                        candidate.stage,
                        DetectorStage::Dictionary | DetectorStage::Ner
                    )
                    || action == Action::RedactOneWay;
                if requires_full_coverage && !existing.span.contains(&candidate.span) {
                    return Err(DetectorError::Failed {
                        detector: "pipeline".to_owned(),
                        reason: Cow::Borrowed(
                            "partially overlapping protected spans across detectors",
                        ),
                    }
                    .into());
                }
                if action == Action::RedactOneWay {
                    *existing_action = Action::RedactOneWay;
                }
            } else {
                winners.insert(candidate.span.start(), (candidate, action));
            }
        }
        let decided: Vec<_> = winners.into_values().collect();
        for pair in decided.windows(2) {
            if pair[0].0.span.end() > pair[1].0.span.start() {
                return Err(ShieldError::Malformed {
                    stage: PipelineStage::Detect,
                    reason: Cow::Borrowed("overlapping spans remained after overlap resolution"),
                });
            }
        }

        Ok(decided)
    }

    /// Complete detection and policy checks before taking the document mutation lock.
    pub fn prepare_redaction(
        &self,
        request: &PipelineRequest<'_>,
    ) -> Result<Option<PreparedRedaction<'_>>, ShieldError> {
        let started = Instant::now();
        let decided = self.inspect(request)?;
        Ok((!decided.is_empty()).then(|| PreparedRedaction {
            pipeline: self,
            session: request.session_id.clone(),
            text: SensitiveString::from(request.input.text),
            gate: request.input.gate,
            hint: request.input.hint,
            scalar: request.input.scalar,
            decided,
            started,
        }))
    }

    /// Redacts `request` assuming literal placeholders have already been reserved across
    /// the enclosing document, recording an [`AuditAction::Redacted`] event only when
    /// at least one redaction occurred (returning `Ok(None)` for clean fields).
    pub fn redact_if_needed(
        &self,
        request: &PipelineRequest<'_>,
    ) -> Result<Option<SensitiveString>, ShieldError> {
        let started = Instant::now();
        let decided = self.inspect(request)?;
        self.redact_decided(request, decided, started)
    }

    fn redact_decided(
        &self,
        request: &PipelineRequest<'_>,
        decided: Vec<(Finding, Action)>,
        started: Instant,
    ) -> Result<Option<SensitiveString>, ShieldError> {
        let text = request.input.text;
        if decided.is_empty() {
            return Ok(None);
        }

        let mut redacted_text = String::with_capacity(text.len());
        let mut cursor = 0usize;
        let mut audit_findings = AuditCounts::default();
        let mut any_redacted = false;

        for (finding, action) in decided {
            let Some(reversibility) = action.reversibility() else {
                continue;
            };
            any_redacted = true;
            let surface = finding.span.slice(text).ok_or(ShieldError::Malformed {
                stage: PipelineStage::Detect,
                reason: Cow::Borrowed("finding span is not valid for input text"),
            })?;
            let placeholder = self.run_vault_placeholder(
                request.session_id,
                &finding.entity_type,
                finding.normalized.expose(),
                surface,
                reversibility,
            )?;
            let prefix = text
                .get(cursor..finding.span.start())
                .ok_or(ShieldError::Malformed {
                    stage: PipelineStage::Detect,
                    reason: Cow::Borrowed("non-monotonic finding spans during redaction"),
                })?;
            redacted_text.push_str(prefix);
            redacted_text.push_str(&placeholder.to_string());
            cursor = finding.span.end();

            audit_findings.push(finding.entity_type, finding.stage, Some(placeholder));
        }

        if !any_redacted {
            return Ok(None);
        }

        let tail = text.get(cursor..).ok_or(ShieldError::Malformed {
            stage: PipelineStage::Detect,
            reason: Cow::Borrowed("cursor out of bounds at end of redaction"),
        })?;
        redacted_text.push_str(tail);

        let latency_us = elapsed_us_saturated(started);
        self.record_audit(
            request,
            AuditAction::Redacted,
            audit_findings.items,
            latency_us,
        )?;
        Ok(Some(SensitiveString::from(redacted_text)))
    }

    /// Records a single [`AuditAction::Allowed`] event (fail-closed if audit fails).
    pub fn record_allowed(
        &self,
        request: &PipelineRequest<'_>,
        latency_us: u64,
    ) -> Result<(), ShieldError> {
        self.record_audit(request, AuditAction::Allowed, Vec::new(), latency_us)
    }

    /// Runs all pipeline stages in strict fail-closed order for `request`.
    pub fn process(&self, request: &PipelineRequest<'_>) -> Result<PipelineOutcome, ShieldError> {
        let started = Instant::now();
        let text = request.input.text;
        let decided = self.inspect(request)?;

        // Reserve literal placeholder-shaped tokens from the original input (ADR-003)
        // only after `inspect` proved the request is not blocked.
        let literals = find_placeholders(text);
        for (_, literal) in literals {
            self.reserve_literal(request.session_id, literal)?;
        }

        // Redact & register in SessionVault (in ascending span order).
        let mut redacted_text = String::with_capacity(text.len());
        let mut cursor = 0usize;
        let mut redactions = Vec::new();
        let mut audit_findings = AuditCounts::default();

        for (finding, action) in decided {
            let Some(reversibility) = action.reversibility() else {
                continue; // Action::Allow
            };
            let surface = finding.span.slice(text).ok_or(ShieldError::Malformed {
                stage: PipelineStage::Detect,
                reason: Cow::Borrowed("finding span is not valid for input text"),
            })?;
            let placeholder = self.run_vault_placeholder(
                request.session_id,
                &finding.entity_type,
                finding.normalized.expose(),
                surface,
                reversibility,
            )?;
            let prefix = text
                .get(cursor..finding.span.start())
                .ok_or(ShieldError::Malformed {
                    stage: PipelineStage::Detect,
                    reason: Cow::Borrowed("non-monotonic finding spans during redaction"),
                })?;
            redacted_text.push_str(prefix);
            redacted_text.push_str(&placeholder.to_string());
            cursor = finding.span.end();

            audit_findings.push(
                finding.entity_type.clone(),
                finding.stage,
                Some(placeholder.clone()),
            );
            redactions.push(RedactionRecord {
                entity_type: finding.entity_type,
                detector_stage: finding.stage,
                rule_id: finding.rule_id,
                action,
                placeholder,
                original_span: finding.span,
            });
        }

        let tail = text.get(cursor..).ok_or(ShieldError::Malformed {
            stage: PipelineStage::Detect,
            reason: Cow::Borrowed("cursor out of bounds at end of redaction"),
        })?;
        redacted_text.push_str(tail);

        let action = if redactions.is_empty() {
            AuditAction::Allowed
        } else {
            AuditAction::Redacted
        };
        let latency_us = elapsed_us_saturated(started);

        // Record audit event (fail-closed if audit fails).
        let audit_findings = audit_findings.items;
        let for_sink = if self.audit.is_some() {
            audit_findings.clone()
        } else {
            Vec::new()
        };
        self.record_audit(request, action, for_sink, latency_us)?;

        Ok(PipelineOutcome {
            redacted_text,
            action,
            redactions,
            audit_findings,
            latency_us,
        })
    }

    /// Registers a single contextual finding in [`SessionVault`] and records an
    /// [`AuditAction::Redacted`] event in strict fail-closed order.
    pub fn redact_whole_value(
        &self,
        request: &PipelineRequest<'_>,
        entity_type: EntityType,
        stage: DetectorStage,
        reversibility: localshield_core::Reversibility,
    ) -> Result<Placeholder, ShieldError> {
        let started = Instant::now();
        let value = request.input.text;
        let placeholder = self.run_vault_placeholder(
            request.session_id,
            &entity_type,
            value,
            value,
            reversibility,
        )?;
        let findings = vec![AuditFinding {
            entity_type,
            detector_stage: stage,
            count: 1,
            placeholder_id: Some(placeholder.clone()),
            sha256_prefix_salted: None,
        }];
        let latency_us = elapsed_us_saturated(started);
        self.record_audit(request, AuditAction::Redacted, findings, latency_us)?;
        Ok(placeholder)
    }

    /// Fail-closed wrapper around [`SessionVault::resolve`] returning the full [`VaultEntry`]
    /// when `placeholder` was issued in `session` and permits `target`.
    pub fn resolve_placeholder_entry(
        &self,
        session: &SessionId,
        placeholder: &Placeholder,
        target: RehydrationTarget,
    ) -> Result<Option<VaultEntry>, ShieldError> {
        self.check_cancelled(PipelineStage::Rehydrate)?;
        let entry = if self.hard_timeouts {
            if let Some(timeout) = self.budgets.rehydrate {
                let vault = Arc::clone(&self.vault);
                let session = session.clone();
                let placeholder = placeholder.clone();
                guard_stage_with_timeout_hook(
                    PipelineStage::Rehydrate,
                    timeout,
                    self.stage_hook.as_ref(),
                    move || vault.resolve(&session, &placeholder),
                )?
            } else {
                guard_stage(PipelineStage::Rehydrate, || {
                    self.vault.resolve(session, placeholder)
                })?
            }
        } else {
            guard_stage_with_budget(PipelineStage::Rehydrate, self.budgets.rehydrate, || {
                self.vault.resolve(session, placeholder)
            })?
        };

        Ok(entry.filter(|e| e.reversibility.permits(target)))
    }

    /// Fail-closed wrapper around [`SessionVault::resolve`] on the response rehydration path.
    ///
    /// Returns `Ok(Some(plaintext))` only if `placeholder` was issued by this vault in
    /// `session` AND its effective [`localshield_core::Reversibility`] permits `target`.
    pub fn resolve_placeholder(
        &self,
        session: &SessionId,
        placeholder: &Placeholder,
        target: RehydrationTarget,
    ) -> Result<Option<SensitiveString>, ShieldError> {
        Ok(self
            .resolve_placeholder_entry(session, placeholder, target)?
            .map(|e| e.original))
    }

    /// Records a plaintext-free [`AuditAction::Rehydrated`] event (fail-closed if audit fails).
    pub fn record_rehydrated(
        &self,
        request: &PipelineRequest<'_>,
        findings: Vec<AuditFinding>,
        latency_us: u64,
    ) -> Result<(), ShieldError> {
        if findings.is_empty() {
            return Ok(());
        }
        self.record_audit(request, AuditAction::Rehydrated, findings, latency_us)
    }

    fn run_detector(
        &self,
        detector: &Arc<dyn Detector>,
        input: ScanInput<'_>,
        shared_text: Option<&(Arc<SensitiveString>, Duration)>,
    ) -> Result<Vec<Finding>, ShieldError> {
        let started = Instant::now();
        let budget = shared_text.map(|(_, limit)| *limit).or(self.budgets.detect);
        let run = move |det: &dyn Detector, input: &ScanInput<'_>, flags: &[Arc<AtomicBool>]| {
            let check = || {
                if flags.iter().any(|flag| flag.load(AtomicOrdering::Acquire))
                    || budget.is_some_and(|limit| started.elapsed() >= limit)
                {
                    return Err(DetectorError::Failed {
                        detector: "fail_closed_guard".to_owned(),
                        reason: Cow::Borrowed("detector cancelled"),
                    });
                }
                Ok(())
            };
            let found = det.detect_guarded(input, &check)?;
            check()?;
            validate_findings(det, input, &found)?;
            Ok::<_, DetectorError>(found)
        };
        let result = if let Some((text, timeout)) = shared_text {
            let det = Arc::clone(detector);
            let text = Arc::clone(text);
            let flags = self.cancel_flags.clone();
            let gate = input.gate;
            let hint = input.hint;
            let scalar = input.scalar;
            guard_stage_with_timeout_hook(
                PipelineStage::Detect,
                *timeout,
                self.stage_hook.as_ref(),
                move || {
                    let owned_input = ScanInput {
                        text: text.expose(),
                        gate,
                        hint,
                        scalar,
                    };
                    run(det.as_ref(), &owned_input, &flags)
                },
            )
        } else {
            guard_stage_with_budget(PipelineStage::Detect, budget, || {
                run(detector.as_ref(), &input, &self.cancel_flags)
            })
        };
        Self::finish_stage(PipelineStage::Detect, budget, started, result)
    }

    fn run_policy(&self, finding: &Finding, gate: Gate) -> Result<Action, ShieldError> {
        if self.hard_timeouts {
            if let Some(timeout) = self.budgets.policy {
                let policy = Arc::clone(&self.policy);
                let finding = finding.clone();
                return guard_stage_with_timeout_hook(
                    PipelineStage::Policy,
                    timeout,
                    self.stage_hook.as_ref(),
                    move || policy.decide(&finding, gate),
                );
            }
        }
        guard_stage_with_budget(PipelineStage::Policy, self.budgets.policy, || {
            self.policy.decide(finding, gate)
        })
    }

    // Capture only the flags and deadline, never a borrow of the calling worker.
    fn vault_guard(&self, started: Instant) -> impl Fn() -> Result<(), VaultError> + use<> {
        let cancel = self.cancel_flags.clone();
        let budget = self.budgets.vault;
        move || {
            if cancel.iter().any(|flag| flag.load(AtomicOrdering::Acquire))
                || budget.is_some_and(|limit| started.elapsed() >= limit)
            {
                return Err(VaultError::Internal {
                    reason: Cow::Borrowed("vault write cancelled"),
                });
            }
            Ok(())
        }
    }

    /// Reserve a literal placeholder under the vault budget and cancellation guards.
    pub fn reserve_literal(
        &self,
        session: &SessionId,
        placeholder: Placeholder,
    ) -> Result<(), ShieldError> {
        self.check_cancelled(PipelineStage::Vault)?;
        let started = Instant::now();
        let check = self.vault_guard(started);
        let result = match (self.hard_timeouts, self.budgets.vault) {
            (true, Some(timeout)) => {
                let vault = Arc::clone(&self.vault);
                let session = session.clone();
                guard_stage_with_timeout_hook(
                    PipelineStage::Vault,
                    timeout,
                    self.stage_hook.as_ref(),
                    move || vault.reserve_guarded(&session, &placeholder, &check),
                )
            }
            _ => guard_stage_with_budget(PipelineStage::Vault, self.budgets.vault, || {
                self.vault.reserve_guarded(session, &placeholder, &check)
            }),
        };
        Self::finish_stage(PipelineStage::Vault, self.budgets.vault, started, result)
    }

    fn run_vault_placeholder(
        &self,
        session: &SessionId,
        entity_type: &EntityType,
        normalized: &str,
        surface: &str,
        reversibility: localshield_core::Reversibility,
    ) -> Result<Placeholder, ShieldError> {
        self.check_cancelled(PipelineStage::Vault)?;
        let started = Instant::now();
        let check = self.vault_guard(started);
        let result = match (self.hard_timeouts, self.budgets.vault) {
            (true, Some(timeout)) => {
                let vault = Arc::clone(&self.vault);
                let session = session.clone();
                let entity_type = entity_type.clone();
                let normalized = SensitiveString::new(normalized);
                let surface = SensitiveString::new(surface);
                guard_stage_with_timeout_hook(
                    PipelineStage::Vault,
                    timeout,
                    self.stage_hook.as_ref(),
                    move || {
                        vault.placeholder_for_guarded(
                            &session,
                            &Registration {
                                entity_type: &entity_type,
                                normalized: normalized.expose(),
                                surface: surface.expose(),
                                reversibility,
                            },
                            &check,
                        )
                    },
                )
            }
            _ => guard_stage_with_budget(PipelineStage::Vault, self.budgets.vault, || {
                self.vault.placeholder_for_guarded(
                    session,
                    &Registration {
                        entity_type,
                        normalized,
                        surface,
                        reversibility,
                    },
                    &check,
                )
            }),
        };
        Self::finish_stage(PipelineStage::Vault, self.budgets.vault, started, result)
    }

    fn record_audit(
        &self,
        request: &PipelineRequest<'_>,
        action: AuditAction,
        findings: Vec<AuditFinding>,
        latency_us: u64,
    ) -> Result<(), ShieldError> {
        self.check_cancelled(PipelineStage::Audit)?;
        let Some(audit) = &self.audit else {
            return Ok(());
        };
        let event_id = match request.event_id {
            Some(id) => id.clone(),
            None => {
                let seq = self.next_event_seq.fetch_add(1, AtomicOrdering::Relaxed) + 1;
                EventId::new(format!("evt-{seq}")).map_err(|_| AuditError::Serialization {
                    reason: Cow::Borrowed("failed to construct sequence event id"),
                })?
            }
        };
        let event = AuditEvent {
            event_id,
            timestamp_utc_ms: request.timestamp_utc_ms,
            session_id: request.session_id.clone(),
            client_id: request.client_id.map(str::to_owned),
            upstream_host: request.upstream_host.map(str::to_owned),
            gate: request.input.gate,
            action,
            findings,
            latency_us,
        };

        let budget = self.budgets.audit;
        let started = Instant::now();
        let cancel = self.cancel_flags.clone();
        let check = move || {
            if cancel.iter().any(|flag| flag.load(AtomicOrdering::Acquire))
                || budget.is_some_and(|limit| started.elapsed() >= limit)
            {
                return Err(AuditError::Io {
                    reason: Cow::Borrowed("audit append cancelled"),
                });
            }
            Ok(())
        };
        let audit = Arc::clone(audit);
        let write = move || audit.record_guarded(&event, &check);
        let result = match (self.hard_timeouts, budget) {
            (true, Some(timeout)) => guard_stage_with_timeout_hook(
                PipelineStage::Audit,
                timeout,
                self.stage_hook.as_ref(),
                write,
            ),
            _ => guard_stage_with_budget(PipelineStage::Audit, budget, write),
        };
        Self::finish_stage(PipelineStage::Audit, budget, started, result)
    }

    // A cooperative stage can observe the deadline just before recv_timeout.
    fn finish_stage<T>(
        stage: PipelineStage,
        budget: Option<Duration>,
        started: Instant,
        result: Result<T, ShieldError>,
    ) -> Result<T, ShieldError> {
        if let Some(timeout) = budget.filter(|limit| started.elapsed() >= *limit) {
            return Err(ShieldError::Timeout {
                stage,
                timeout_ms: duration_ms_saturated(timeout),
            });
        }
        result
    }
}

impl fmt::Debug for FailClosedPipeline {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let detector_ids: Vec<&str> = self.detectors.iter().map(|d| d.id()).collect();
        f.debug_struct("FailClosedPipeline")
            .field("detectors", &detector_ids)
            .field("has_audit", &self.audit.is_some())
            .field("budgets", &self.budgets)
            .field("hard_timeouts", &self.hard_timeouts)
            .finish()
    }
}

// Keep first-occurrence order for the audit wire format. Small records need
// no index. For large ones, switch to bounded-by-input hash lookups.
#[derive(Default)]
struct AuditCounts {
    items: Vec<AuditFinding>,
    index: HashMap<(EntityType, DetectorStage, Option<Placeholder>), usize>,
}

impl AuditCounts {
    fn push(
        &mut self,
        entity_type: EntityType,
        detector_stage: DetectorStage,
        placeholder_id: Option<Placeholder>,
    ) {
        const THRESHOLD: usize = 8;
        if self.items.len() < THRESHOLD {
            if let Some(existing) = self.items.iter_mut().find(|item| {
                item.entity_type == entity_type
                    && item.detector_stage == detector_stage
                    && item.placeholder_id == placeholder_id
            }) {
                existing.count = existing.count.saturating_add(1);
                return;
            }
        } else {
            if self.index.is_empty() {
                self.index
                    .extend(self.items.iter().enumerate().map(|(i, f)| {
                        (
                            (
                                f.entity_type.clone(),
                                f.detector_stage,
                                f.placeholder_id.clone(),
                            ),
                            i,
                        )
                    }));
            }
            let key = (entity_type.clone(), detector_stage, placeholder_id.clone());
            let i = *self.index.entry(key).or_insert(self.items.len());
            if let Some(existing) = self.items.get_mut(i) {
                existing.count = existing.count.saturating_add(1);
                return;
            }
        }
        self.items.push(AuditFinding {
            entity_type,
            detector_stage,
            count: 1,
            placeholder_id,
            sha256_prefix_salted: None,
        });
    }
}

fn elapsed_us_saturated(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use localshield_core::Confidence;

    fn mk_finding(
        entity: EntityType,
        start: usize,
        end: usize,
        stage: DetectorStage,
        confidence_bp: u16,
        rule: &str,
        normalized: &str,
    ) -> Finding {
        Finding {
            entity_type: entity,
            span: Span::new(start, end).unwrap(),
            stage,
            confidence: Confidence::from_basis_points(confidence_bp).unwrap(),
            rule_id: RuleId::new(rule.to_owned()).unwrap(),
            normalized: SensitiveString::new(normalized),
        }
    }

    #[test]
    fn overlap_resolution_deterministic_beats_ner_and_longer_wins() {
        let ner_longer = mk_finding(
            EntityType::Organization,
            0,
            25,
            DetectorStage::Ner,
            9_900,
            "ner.org",
            "Kunde DE89370400440532013000",
        );
        let det_iban = mk_finding(
            EntityType::Iban,
            6,
            25,
            DetectorStage::Deterministic,
            10_000,
            "dach.iban",
            "DE89370400440532013000",
        );
        let det_db_uri = mk_finding(
            EntityType::DatabaseUri,
            30,
            70,
            DetectorStage::Deterministic,
            10_000,
            "secret.db_uri",
            "postgres://alice@example.test:pw@host/db",
        );
        let det_email_inside_uri = mk_finding(
            EntityType::Email,
            41,
            59,
            DetectorStage::Deterministic,
            10_000,
            "pii.email",
            "alice@example.test",
        );

        let resolved = resolve_overlaps(vec![
            ner_longer,
            det_email_inside_uri,
            det_iban.clone(),
            det_db_uri.clone(),
        ]);
        assert_eq!(resolved, vec![det_iban, det_db_uri]);
    }

    #[test]
    fn mixed_overlaps_match_the_pairwise_reference() {
        for seed in 0..32 {
            let mut input: Vec<_> = (0..200)
                .map(|i| {
                    let start = (i * 193 + seed * 23) % 512;
                    let end = start + 1 + (i * 7 + seed) % 15;
                    let stage = [
                        DetectorStage::Dictionary,
                        DetectorStage::Ner,
                        DetectorStage::Deterministic,
                    ][(i + seed) % 3];
                    let kind = if i % 4 == 0 {
                        EntityType::ApiKey
                    } else {
                        EntityType::Email
                    };
                    mk_finding(kind, start, end, stage, 9000, "fixture", "synthetic")
                })
                .collect();
            input.push(input[0].clone());
            let actual = resolve_overlaps(input.clone());
            input.sort_by(compare_priority);
            let mut expected = Vec::<Finding>::new();
            for f in input {
                if !expected.iter().any(|other| other.span.overlaps(&f.span)) {
                    expected.push(f);
                }
            }
            expected.sort_by_key(|f| f.span.start());
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn audit_counts_keep_insertion_order_and_distinguish_stage_and_placeholder() {
        let mut counts = AuditCounts::default();
        for index in (1..=64).rev().chain(1..=64) {
            let id = Placeholder::parse(&format!("<EMAIL_{index}>")).unwrap();
            counts.push(EntityType::Email, DetectorStage::Deterministic, Some(id));
        }
        counts.push(
            EntityType::Email,
            DetectorStage::Ner,
            Some(Placeholder::parse("<EMAIL_1>").unwrap()),
        );
        assert_eq!(counts.items.len(), 65);
        for (i, item) in counts.items[..64].iter().enumerate() {
            assert_eq!(item.count, 2);
            assert_eq!(
                item.placeholder_id.as_ref().unwrap().index().get() as usize,
                64 - i
            );
        }
        assert_eq!(counts.items[64].count, 1);
    }

    #[test]
    fn guard_stage_catches_panics_without_leaking_payload() {
        let err = guard_stage::<(), VaultError, _>(PipelineStage::Detect, || {
            panic!("secret sk-ant-LEAK-SHOULD-NOT-APPEAR");
        })
        .unwrap_err();
        assert_eq!(
            err,
            ShieldError::Panicked {
                stage: PipelineStage::Detect
            }
        );
        assert_eq!(err.http_status(), 503);
        assert!(!err.to_string().contains("sk-ant"));
    }

    #[test]
    fn guard_stage_with_timeout_aborts_hung_stage_promptly() {
        let started = Instant::now();
        let err = guard_stage_with_timeout::<(), DetectorError, _>(
            PipelineStage::Detect,
            Duration::from_millis(30),
            || {
                thread::sleep(Duration::from_secs(5));
                Ok(())
            },
        )
        .unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "timeout took too long: {:?}",
            started.elapsed()
        );
        assert_eq!(
            err,
            ShieldError::Timeout {
                stage: PipelineStage::Detect,
                timeout_ms: 30,
            }
        );
        assert_eq!(err.http_status(), 503);
    }

    #[test]
    fn zero_budget_fails_closed_immediately() {
        let called = std::sync::atomic::AtomicBool::new(false);
        let err = guard_stage_with_budget::<(), PolicyError, _>(
            PipelineStage::Policy,
            Some(Duration::ZERO),
            || {
                called.store(true, AtomicOrdering::SeqCst);
                Ok(())
            },
        )
        .unwrap_err();
        assert!(!called.load(AtomicOrdering::SeqCst));
        assert_eq!(
            err,
            ShieldError::Timeout {
                stage: PipelineStage::Policy,
                timeout_ms: 0,
            }
        );
    }
}
