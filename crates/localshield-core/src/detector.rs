//! The [`Detector`] trait and its input/contract helpers.

use std::borrow::Cow;
use std::fmt;

use crate::finding::{DetectorStage, Finding};
use crate::gate::Gate;

/// Hint about the nature of the scanned text (used e.g. by NER code-awareness).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ContentHint {
    /// Unknown — detectors must assume the strictest interpretation.
    #[default]
    Unknown,
    /// Natural-language prose.
    Prose,
    /// Source code or code block.
    Code,
    /// Structured data (JSON, YAML, `.env`, CSV, logs).
    Structured,
}

/// Meaning of one complete decoded scalar. Never inherited by nested
/// values. Detectors must still validate the value and scan all its bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScalarKind {
    /// Unix time as an integer.
    Timestamp,
    /// Byte count or capacity as an integer.
    Size,
    /// Four-component software version.
    Version,
}

/// One text fragment to scan, tagged with its data gate.
///
/// `Debug` prints only the length of `text`, never its content.
#[derive(Clone, Copy)]
pub struct ScanInput<'a> {
    /// The text to scan.
    pub text: &'a str,
    /// Gate the text belongs to.
    pub gate: Gate,
    /// Content hint.
    pub hint: ContentHint,
    /// Optional context from the immediate field of a parsed scalar.
    pub scalar: Option<ScalarKind>,
}

impl<'a> ScanInput<'a> {
    /// Creates an input with [`ContentHint::Unknown`].
    pub const fn new(text: &'a str, gate: Gate) -> Self {
        Self {
            text,
            gate,
            hint: ContentHint::Unknown,
            scalar: None,
        }
    }

    /// Returns a copy with the given content hint.
    pub const fn with_hint(mut self, hint: ContentHint) -> Self {
        self.hint = hint;
        self
    }
}

impl fmt::Debug for ScanInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScanInput")
            .field(
                "text",
                &format_args!("<redacted, {} bytes>", self.text.len()),
            )
            .field("gate", &self.gate)
            .field("hint", &self.hint)
            .finish()
    }
}

/// Error raised by a detector. Always fail-closed.
///
/// `reason` must never contain scanned plaintext.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DetectorError {
    /// The detector failed while scanning.
    #[error("detector `{detector}` failed: {reason}")]
    Failed {
        /// Detector id.
        detector: String,
        /// Description (no plaintext).
        reason: Cow<'static, str>,
    },
    /// The detector cannot run (e.g. ONNX model missing or SHA-256 mismatch).
    #[error("detector `{detector}` is unavailable: {reason}")]
    Unavailable {
        /// Detector id.
        detector: String,
        /// Description (no plaintext).
        reason: Cow<'static, str>,
    },
    /// The detector returned findings that violate the contract.
    #[error("detector `{detector}` violated the finding contract: {reason}")]
    ContractViolation {
        /// Detector id.
        detector: String,
        /// Description (no plaintext).
        reason: Cow<'static, str>,
    },
}

/// A synchronous, CPU-bound detector (Stage 1 deterministic, dictionary or Stage 2 NER).
///
/// Contract:
/// * `detect` is deterministic for a fixed configuration/model.
/// * Every returned [`Finding`] has a span that is valid for `input.text`
///   (in bounds, on UTF-8 boundaries), `stage == self.stage()` and a non-empty
///   `normalized` value. Use [`validate_findings`] to enforce this.
/// * Findings may overlap; overlap resolution is a separate, deterministic step
///   (higher [`DetectorStage::precedence`] wins, then longer span).
/// * `Err` ⇒ the request is blocked. Detectors must never "skip" input silently.
/// * Implementations are synchronous; async callers run them via
///   `spawn_blocking` and enforce a timeout (timeout ⇒ [`crate::ShieldError::Timeout`]).
pub trait Detector: Send + Sync {
    /// Stable detector id, e.g. `stage1.secrets` (safe to log).
    fn id(&self) -> &str;
    /// The stage this detector belongs to.
    fn stage(&self) -> DetectorStage;
    /// Scans `input` and returns all findings.
    fn detect(&self, input: &ScanInput<'_>) -> Result<Vec<Finding>, DetectorError>;

    /// Like [`Self::detect`], but long-running implementations can also check
    /// the request's cancellation and deadline between units of work. A check
    /// failure must discard partial results and propagate the error.
    fn detect_guarded(
        &self,
        input: &ScanInput<'_>,
        check: &dyn Fn() -> Result<(), DetectorError>,
    ) -> Result<Vec<Finding>, DetectorError> {
        check()?;
        self.detect(input)
    }
}

/// Verifies the [`Detector`] contract for `findings` produced on `input`.
///
/// Pipelines must call this on every detector result and treat `Err` as fail-closed.
pub fn validate_findings(
    detector: &dyn Detector,
    input: &ScanInput<'_>,
    findings: &[Finding],
) -> Result<(), DetectorError> {
    let violation = |reason: &'static str| DetectorError::ContractViolation {
        detector: detector.id().to_owned(),
        reason: Cow::Borrowed(reason),
    };
    for finding in findings {
        if finding.span.check_against(input.text).is_err() {
            return Err(violation(
                "finding span is out of bounds or splits a UTF-8 character",
            ));
        }
        if finding.stage != detector.stage() {
            return Err(violation("finding stage differs from detector stage"));
        }
        if finding.normalized.is_empty() {
            return Err(violation("finding has an empty normalized value"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entity::EntityType;
    use crate::finding::{Confidence, RuleId};
    use crate::sensitive::SensitiveString;
    use crate::span::Span;

    struct Fixed(Vec<Finding>);

    impl Detector for Fixed {
        fn id(&self) -> &str {
            "test.fixed"
        }
        fn stage(&self) -> DetectorStage {
            DetectorStage::Deterministic
        }
        fn detect(&self, _input: &ScanInput<'_>) -> Result<Vec<Finding>, DetectorError> {
            Ok(self.0.clone())
        }
    }

    fn finding(start: usize, end: usize, stage: DetectorStage, normalized: &str) -> Finding {
        Finding {
            entity_type: EntityType::Email,
            span: Span::new(start, end).unwrap(),
            stage,
            confidence: Confidence::CERTAIN,
            rule_id: RuleId::new("pii.email").unwrap(),
            normalized: SensitiveString::from(normalized),
        }
    }

    #[test]
    fn scan_input_debug_is_redacted() {
        let input = ScanInput::new("max@example.test", Gate::SystemPrompt);
        let dbg = format!("{input:?}");
        assert!(!dbg.contains("example"), "{dbg}");
        assert!(dbg.contains("16 bytes"));
    }

    #[test]
    fn validate_accepts_good_and_rejects_bad_findings() {
        let input = ScanInput::new("Grüße an a@b.test", Gate::UserPrompt);
        let ok = Fixed(vec![finding(
            11,
            19,
            DetectorStage::Deterministic,
            "a@b.test",
        )]);
        let found = ok.detect(&input).unwrap();
        assert!(validate_findings(&ok, &input, &found).is_ok());

        let cases = [
            finding(11, 99, DetectorStage::Deterministic, "x"), // out of bounds
            finding(0, 3, DetectorStage::Deterministic, "x"),   // splits 'ü'
            finding(11, 19, DetectorStage::Ner, "x"),           // wrong stage
            finding(11, 19, DetectorStage::Deterministic, ""),  // empty normalized
        ];
        for bad in cases {
            let det = Fixed(vec![bad]);
            let found = det.detect(&input).unwrap();
            let err = validate_findings(&det, &input, &found).unwrap_err();
            assert!(matches!(err, DetectorError::ContractViolation { .. }));
        }
    }
}
