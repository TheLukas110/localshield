//! Detector output: findings, stages, confidence and rule identifiers.

use std::borrow::Cow;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::InvalidValue;
use crate::entity::EntityType;
use crate::sensitive::SensitiveString;
use crate::span::Span;

/// Pipeline stage that produced a finding (audit field `detector_stage`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectorStage {
    /// Stage 1: deterministic patterns, normalisers and checksum validators.
    Deterministic,
    /// Stage 1b: tenant / project dictionaries (exact matches).
    Dictionary,
    /// Stage 2: statistical CPU NER (ONNX).
    Ner,
}

impl DetectorStage {
    /// Overlap-resolution precedence: higher wins. Deterministic matches always beat
    /// dictionary matches, which always beat NER (HANDOFF.md §4.3 Stufe 1).
    pub const fn precedence(self) -> u8 {
        match self {
            DetectorStage::Deterministic => 3,
            DetectorStage::Dictionary => 2,
            DetectorStage::Ner => 1,
        }
    }
}

/// Detector confidence in basis points (`0..=10_000` ≙ `0.0..=1.0`).
///
/// Integer representation keeps findings `Eq`/`Ord`/`Hash` and makes overlap
/// resolution fully deterministic across platforms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Confidence(u16);

impl Confidence {
    /// Certainty (`1.0`), used by checksum-validated deterministic detectors.
    pub const CERTAIN: Confidence = Confidence(10_000);

    /// Creates a confidence from basis points; fails above `10_000`.
    pub const fn from_basis_points(bp: u16) -> Result<Self, InvalidValue> {
        if bp > 10_000 {
            return Err(InvalidValue::new(
                "confidence",
                "basis points must be <= 10000",
            ));
        }
        Ok(Self(bp))
    }

    /// Creates a confidence from a probability; fails for NaN or values outside `0.0..=1.0`.
    pub fn from_probability(p: f32) -> Result<Self, InvalidValue> {
        if !p.is_finite() || !(0.0..=1.0).contains(&p) {
            return Err(InvalidValue::new(
                "confidence",
                "probability must be finite and within 0.0..=1.0",
            ));
        }
        // In range by the check above, so the cast cannot truncate.
        Ok(Self((p * 10_000.0).round() as u16))
    }

    /// Basis points (`0..=10_000`).
    pub const fn basis_points(self) -> u16 {
        self.0
    }

    /// Probability (`0.0..=1.0`).
    pub fn as_probability(self) -> f32 {
        f32::from(self.0) / 10_000.0
    }
}

/// Stable identifier of the rule that produced a finding, e.g. `secret.anthropic_api_key`
/// or `dach.iban`. Safe to log and to return in error responses.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RuleId(Cow<'static, str>);

impl RuleId {
    /// Validates a rule id: 1..=64 bytes, starts with `a-z`, then `a-z0-9._-`.
    pub fn new(id: impl Into<Cow<'static, str>>) -> Result<Self, InvalidValue> {
        let id = id.into();
        let bytes = id.as_bytes();
        let valid = !bytes.is_empty()
            && bytes.len() <= 64
            && bytes[0].is_ascii_lowercase()
            && bytes
                .iter()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(c));
        if valid {
            Ok(Self(id))
        } else {
            Err(InvalidValue::new(
                "rule id",
                "expected 1..=64 bytes of [a-z0-9._-], starting with a-z",
            ))
        }
    }

    /// The id as string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for RuleId {
    type Error = InvalidValue;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<RuleId> for String {
    fn from(id: RuleId) -> Self {
        id.0.into_owned()
    }
}

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A single detected sensitive value.
///
/// `Debug` is safe: the plaintext lives only in `normalized` ([`SensitiveString`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Finding {
    /// What was found.
    pub entity_type: EntityType,
    /// Byte range in the scanned text (must satisfy [`Span::check_against`]).
    pub span: Span,
    /// Producing stage (must equal the detector's [`crate::Detector::stage`]).
    pub stage: DetectorStage,
    /// Detector confidence.
    pub confidence: Confidence,
    /// Producing rule.
    pub rule_id: RuleId,
    /// Canonical form used as the vault key, so that formatting variants map to the
    /// same placeholder (e.g. `DE89 3704 0044 …` and `DE8937040044…` → `DE8937040044…`).
    pub normalized: SensitiveString,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confidence_bounds() {
        assert!(Confidence::from_basis_points(10_000).is_ok());
        assert!(Confidence::from_basis_points(10_001).is_err());
        assert!(Confidence::from_probability(f32::NAN).is_err());
        assert!(Confidence::from_probability(1.01).is_err());
        assert!(Confidence::from_probability(-0.1).is_err());
        assert_eq!(
            Confidence::from_probability(0.8765).unwrap().basis_points(),
            8765
        );
        assert_eq!(Confidence::CERTAIN.as_probability(), 1.0);
    }

    #[test]
    fn rule_id_validation() {
        assert!(RuleId::new("secret.anthropic_api_key").is_ok());
        assert!(RuleId::new("dach.iban-v2").is_ok());
        assert!(RuleId::new("").is_err());
        assert!(RuleId::new("Secret.key").is_err());
        assert!(RuleId::new("1abc").is_err());
        assert!(RuleId::new("a b").is_err());
        assert!(RuleId::new("a".repeat(65)).is_err());
    }

    #[test]
    fn stage_precedence_is_strict() {
        assert!(DetectorStage::Deterministic.precedence() > DetectorStage::Dictionary.precedence());
        assert!(DetectorStage::Dictionary.precedence() > DetectorStage::Ner.precedence());
    }

    #[test]
    fn finding_debug_is_redacted() {
        let f = Finding {
            entity_type: EntityType::Iban,
            span: Span::new(0, 27).unwrap(),
            stage: DetectorStage::Deterministic,
            confidence: Confidence::CERTAIN,
            rule_id: RuleId::new("dach.iban").unwrap(),
            normalized: SensitiveString::from("DE89370400440532013000"),
        };
        let dbg = format!("{f:?}");
        assert!(!dbg.contains("DE89"), "{dbg}");
    }
}
