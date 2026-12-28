//! Reuse complete, successful scans within one immutable detector configuration.
//! Only the digest and public finding metadata survive a call. Even a cache hit
//! must reconstruct the sensitive values from the current input.
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use localshield_core::{
    Confidence, ContentHint, Detector, DetectorError, EntityType, Finding, Gate, RuleId, ScanInput,
    SensitiveString, Span, validate_findings,
};

use crate::ner::sha256::sha256_bytes;

const MAX_FIELDS: usize = 2048;
const MAX_FINDINGS: usize = 4096;
const MAX_PER_FIELD: usize = 1024;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    digest: [u8; 32],
    gate: Gate,
    hint: ContentHint,
}

struct Hit {
    span: Span,
    kind: EntityType,
    confidence: Confidence,
    rule: RuleId,
    compact: bool,
}

// Grouped identifiers and many phone numbers can be reconstructed without
// retaining their digits. Only select this transformation after checking the
// *entire* result against the normalizer on the original scan.
fn compact_bytes(surface: &str) -> impl Iterator<Item = u8> + '_ {
    surface
        .bytes()
        .filter(|b| b.is_ascii_alphanumeric() || *b == b'+')
        .map(|b| b.to_ascii_uppercase())
}

#[derive(Default)]
struct Entries {
    fields: HashMap<Key, Arc<[Hit]>>,
    order: VecDeque<Key>,
    findings: usize,
}

#[derive(Default)]
pub(super) struct ScanCache(Mutex<Entries>);

impl std::fmt::Debug for ScanCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScanCache").finish_non_exhaustive()
    }
}

impl ScanCache {
    pub(super) fn detect(
        &self,
        detector: &dyn Detector,
        input: &ScanInput<'_>,
        check: &dyn Fn() -> Result<(), DetectorError>,
        scan: impl FnOnce() -> Result<Vec<Finding>, DetectorError>,
    ) -> Result<Vec<Finding>, DetectorError> {
        check()?;
        // Never share context-dependent scalar exemptions with plain text.
        if input.scalar.is_some() || input.text.is_empty() {
            let result = scan()?;
            check()?;
            return Ok(result);
        }
        let key = Key {
            digest: sha256_bytes(input.text.as_bytes()),
            gate: input.gate,
            hint: input.hint,
        };
        let failed = || DetectorError::Failed {
            detector: detector.id().into(),
            reason: "invalid detector cache state".into(),
        };
        let cached = self
            .0
            .lock()
            .map_err(|_| failed())?
            .fields
            .get(&key)
            .cloned();
        if let Some(hits) = cached {
            let mut found = Vec::with_capacity(hits.len());
            for hit in hits.iter() {
                let surface = hit.span.slice(input.text).ok_or_else(failed)?;
                let normalized = if hit.compact {
                    SensitiveString::new(compact_bytes(surface).map(char::from).collect::<String>())
                } else {
                    SensitiveString::from(surface)
                };
                found.push(Finding {
                    span: hit.span,
                    entity_type: hit.kind.clone(),
                    stage: detector.stage(),
                    rule_id: hit.rule.clone(),
                    confidence: hit.confidence,
                    normalized,
                });
            }
            validate_findings(detector, input, &found)?;
            check()?;
            return Ok(found);
        }

        // Do not hold the lock during detection, inference or cancellation callbacks.
        let found = scan()?;
        check()?;
        // A field is all-or-nothing. On any non-reproducible value the
        // next request must run the full normalizer again.
        if found.len() > MAX_PER_FIELD {
            return Ok(found);
        }
        let mut hits = Vec::with_capacity(found.len());
        for f in &found {
            let surface = f.span.slice(input.text).ok_or_else(failed)?;
            let compact = surface != f.normalized.expose();
            if compact && !compact_bytes(surface).eq(f.normalized.expose().bytes()) {
                return Ok(found);
            }
            hits.push(Hit {
                span: f.span,
                kind: f.entity_type.clone(),
                confidence: f.confidence,
                rule: f.rule_id.clone(),
                compact,
            });
        }
        let hits: Arc<[Hit]> = hits.into();
        check()?;
        let mut entries = self.0.lock().map_err(|_| failed())?;
        if !entries.fields.contains_key(&key) {
            while entries.fields.len() >= MAX_FIELDS || entries.findings + hits.len() > MAX_FINDINGS
            {
                let oldest = entries.order.pop_front().ok_or_else(failed)?;
                let removed = entries.fields.remove(&oldest).ok_or_else(failed)?;
                entries.findings -= removed.len();
            }
            entries.findings += hits.len();
            entries.order.push_back(key);
            entries.fields.insert(key, hits);
        }
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{IpMode, Stage1Detector, Stage2NerDetector, failure};
    use localshield_core::ScalarKind;

    #[test]
    fn only_complete_matching_scans_can_be_reused() {
        let cache = ScanCache::default();
        let det = Stage1Detector::default();
        let input = ScanInput::new("fixture@example.test", Gate::SystemPrompt);
        let fail = || Err(failure("synthetic detector failure"));
        let ok = || Ok(());
        assert!(cache.detect(&det, &input, &ok, fail).is_err());
        let expected = det.detect(&input).unwrap();
        assert_eq!(expected.len(), 1);
        assert!(
            cache
                .detect(&det, &input, &|| Err(failure("cancelled")), || Ok(
                    expected.clone()
                ))
                .is_err()
        );
        assert!(cache.0.lock().unwrap().fields.is_empty());
        cache
            .detect(&det, &input, &ok, || Ok(expected.clone()))
            .unwrap();
        assert_eq!(cache.detect(&det, &input, &ok, fail).unwrap(), expected);
        assert!(
            cache
                .detect(&det, &input, &|| Err(failure("cancelled")), fail)
                .is_err()
        );
        for other in [
            ScanInput {
                text: "fixturE@example.test",
                ..input
            },
            ScanInput {
                gate: Gate::ToolResult,
                ..input
            },
            ScanInput {
                scalar: Some(ScalarKind::Size),
                ..input
            },
            input.with_hint(ContentHint::Code),
        ] {
            assert!(cache.detect(&det, &other, &ok, fail).is_err());
        }
        let grouped = ScanInput::new(
            "fixture@example.test DE89 3704 0044 0532 0130 00",
            Gate::RagChunk,
        );
        let found = cache
            .detect(&det, &grouped, &ok, || det.detect(&grouped))
            .unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(cache.detect(&det, &grouped, &ok, fail).unwrap(), found);
        let mixed = ScanInput::new(
            "fixture@EXAMPLE.test DE89 3704 0044 0532 0130 00",
            Gate::RagChunk,
        );
        let hits = cache
            .detect(&det, &mixed, &ok, || det.detect(&mixed))
            .unwrap();
        assert_eq!(hits.len(), 2);
        assert!(cache.detect(&det, &mixed, &ok, fail).is_err());
    }

    #[test]
    fn changed_configuration_and_changed_tail_are_rescanned() {
        let mut det = Stage1Detector::default();
        let ip = ScanInput::new("127.0.0.1", Gate::UserPrompt);
        assert!(det.detect(&ip).unwrap().is_empty());
        det = det.with_ip_mode(IpMode::All);
        assert_eq!(det.detect(&ip).unwrap().len(), 1);
        det.allow(EntityType::IpAddress, ip.text.into());
        assert!(det.detect(&ip).unwrap().is_empty());
        let ner = Stage2NerDetector::bundled().unwrap();
        let fixture = "Review the changes.\n".repeat(32);
        let clean = ScanInput::new(&fixture, Gate::ToolResult);
        assert!(ner.detect(&clean).unwrap().is_empty());
        let changed = format!("{fixture}Kontakt: Dr. Hannah Bergmann");
        let input = ScanInput::new(&changed, Gate::ToolResult);
        let expected = ner.detect(&input).unwrap();
        assert!(expected.iter().any(|f| f.entity_type == EntityType::Person));
        assert_eq!(ner.detect(&input).unwrap(), expected);
    }

    #[test]
    fn bounds_and_eviction_are_independent_of_plaintext_length() {
        let det = Stage1Detector::default();
        for n in 0..=MAX_FIELDS {
            let text = format!("fixture{n}@example.test");
            det.detect(&ScanInput::new(&text, Gate::RagChunk)).unwrap();
        }
        let entries = det.cache.0.lock().unwrap();
        assert_eq!(entries.fields.len(), MAX_FIELDS);
        assert_eq!(entries.order.len(), MAX_FIELDS);
        assert_eq!(entries.findings, MAX_FIELDS);
        assert!(
            !entries
                .fields
                .keys()
                .any(|k| k.digest == sha256_bytes(b"fixture0@example.test"))
        );
    }
}
