//! Exact, case-sensitive project and tenant dictionary matching on every gate.

use std::fmt;

use aho_corasick::AhoCorasick;
use localshield_core::{
    Confidence, Detector, DetectorError, DetectorStage, EntityType, Finding, RuleId, ScanInput,
    SensitiveString, Span, validate_findings,
};

const ID: &str = "dictionary";
const MAX_ENTRIES: usize = 10_000;
const MAX_MATCHES: usize = 8192;
const MAX_ENTRY_BYTES: usize = 4096;
const MAX_DICTIONARY_BYTES: usize = 1024 * 1024;

/// Compiled literal dictionary. Patterns are never exposed via debug or audit.
pub struct DictionaryDetector {
    matcher: Option<AhoCorasick>,
}

impl fmt::Debug for DictionaryDetector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DictionaryDetector").finish_non_exhaustive()
    }
}

impl DictionaryDetector {
    /// Compiles exact UTF-8 literals. Empty dictionaries are valid; empty/blank entries are not.
    pub fn new(mut entries: Vec<SensitiveString>) -> Result<Self, DetectorError> {
        if entries.len() > MAX_ENTRIES
            || entries
                .iter()
                .any(|entry| entry.expose().trim().is_empty() || entry.len() > MAX_ENTRY_BYTES)
            || entries.iter().map(SensitiveString::len).sum::<usize>() > MAX_DICTIONARY_BYTES
        {
            return Err(failure("invalid dictionary size or entry"));
        }
        entries.sort_by(|a, b| a.expose().cmp(b.expose()));
        entries.dedup();
        let matcher = if entries.is_empty() {
            None
        } else {
            Some(
                AhoCorasick::new(entries.iter().map(SensitiveString::expose))
                    .map_err(|_| failure("could not compile dictionary"))?,
            )
        };
        Ok(Self { matcher })
    }

    /// Whether there are no configured dictionary entries.
    pub fn is_empty(&self) -> bool {
        self.matcher.is_none()
    }
}

impl Detector for DictionaryDetector {
    fn id(&self) -> &str {
        ID
    }

    fn stage(&self) -> DetectorStage {
        DetectorStage::Dictionary
    }

    fn detect(&self, input: &ScanInput<'_>) -> Result<Vec<Finding>, DetectorError> {
        let Some(matcher) = &self.matcher else {
            return Ok(Vec::new());
        };
        let mut findings = Vec::new();
        let mut remaining = input.text.len().saturating_mul(8);
        let rule_id = RuleId::new("dictionary.customer").map_err(|_| failure("invalid rule id"))?;
        for matched in matcher.find_overlapping_iter(input.text) {
            if findings.len() == MAX_MATCHES {
                return Err(failure("too many dictionary matches"));
            }
            let span = Span::within(input.text, matched.start(), matched.end())
                .map_err(|_| failure("invalid match span"))?;
            remaining = remaining
                .checked_sub(span.byte_len())
                .ok_or_else(|| failure("excessive overlap between dictionary matches"))?;
            findings.push(Finding {
                entity_type: EntityType::Organization,
                stage: self.stage(),
                span,
                confidence: Confidence::CERTAIN,
                rule_id: rule_id.clone(),
                normalized: SensitiveString::new(&input.text[matched.start()..matched.end()]),
            });
        }
        validate_findings(self, input, &findings)?;
        Ok(findings)
    }
}

fn failure(reason: &'static str) -> DetectorError {
    DetectorError::Failed {
        detector: ID.into(),
        reason: reason.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use localshield_core::Gate;

    #[test]
    fn literal_unicode_matches_and_case_sensitivity() {
        let detector =
            DictionaryDetector::new(vec!["SynthGröße".into(), "SynthGröße".into()]).unwrap();
        let text = "🧪SynthGrößeSynthgröße";
        let found = detector
            .detect(&ScanInput::new(text, Gate::RagChunk))
            .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].span.start(), '🧪'.len_utf8());
        assert_eq!(found[0].normalized.expose(), "SynthGröße");
    }

    #[test]
    fn invalid_entries_and_excessive_matches_are_errors() {
        assert!(DictionaryDetector::new(vec!["".into()]).is_err());
        assert!(DictionaryDetector::new(vec![" \t".into()]).is_err());
        assert!(DictionaryDetector::new(vec!["x".repeat(MAX_ENTRY_BYTES + 1).into()]).is_err());
        let detector = DictionaryDetector::new(vec!["x".into()]).unwrap();
        assert!(
            detector
                .detect(&ScanInput::new(
                    &"x".repeat(MAX_MATCHES + 1),
                    Gate::ToolResult
                ))
                .is_err()
        );
    }
}
