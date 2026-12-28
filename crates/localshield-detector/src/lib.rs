//! Offline deterministic detection for every data gate. Callers must propagate
//! errors and enforce timeouts at the task boundary (see [`Detector`]).

mod cache;
mod contacts;
mod dictionary;
pub mod ner;

pub use dictionary::DictionaryDetector;
pub use ner::{
    BUNDLED_NER_MODEL_SHA256, NerConfig, NerMode, ScanNerCache, Stage2NerDetector, is_address_key,
    is_contact_key, is_ui_kind, is_ui_label,
};
mod identifiers;
mod numbers;
pub use numbers::scalar_kind;
mod secrets;
pub use secrets::{
    cli_flag_key, credential_field, is_auth_container_key, is_credential_key, is_entry_value_key,
    is_login_key, is_pair_collection, is_tokenizer_sentinel, is_value_key, names_credential,
};

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};

use localshield_core::{
    Confidence, Detector, DetectorError, DetectorStage, EntityCategory, EntityType, Finding,
    RuleId, ScanInput, SensitiveString, Span, validate_findings,
};

const ID: &str = "stage1";

/// Default exclusions cover local, private and documentation addresses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IpMode {
    Disabled,
    #[default]
    Public,
    All,
}

/// Immutable during scans. Exact allowlist entries are scoped to one entity type.
#[derive(Debug, Default)]
pub struct Stage1Detector {
    cache: cache::ScanCache,
    ip_mode: IpMode,
    allowed: HashMap<EntityType, HashSet<SensitiveString>>,
}

impl Stage1Detector {
    pub fn with_ip_mode(mut self, mode: IpMode) -> Self {
        self.cache = cache::ScanCache::default();
        self.ip_mode = mode;
        self
    }

    /// Allow a canonical value, including all its formatting variants.
    /// This removes that exact finding before policy evaluation. Only add
    /// trusted exceptions here. Use policy rules for auditable decisions.
    pub fn allow(&mut self, kind: EntityType, normalized: SensitiveString) {
        self.cache = cache::ScanCache::default();
        self.allowed.entry(kind).or_default().insert(normalized);
    }
}

impl Detector for Stage1Detector {
    fn id(&self) -> &str {
        ID
    }

    fn stage(&self) -> DetectorStage {
        DetectorStage::Deterministic
    }

    fn detect(&self, input: &ScanInput<'_>) -> Result<Vec<Finding>, DetectorError> {
        self.detect_guarded(input, &|| Ok(()))
    }

    fn detect_guarded(
        &self,
        input: &ScanInput<'_>,
        check: &dyn Fn() -> Result<(), DetectorError>,
    ) -> Result<Vec<Finding>, DetectorError> {
        self.cache.detect(self, input, check, || self.scan(input))
    }
}

impl Stage1Detector {
    fn scan(&self, input: &ScanInput<'_>) -> Result<Vec<Finding>, DetectorError> {
        let mut scan = Scan {
            text: input.text,
            findings: Vec::new(),
            template_host_separators: HashSet::new(),
            // Bound pre-resolution memory for nested credentials. Allow up
            // to eight full passes' worth of overlapping candidate spans.
            remaining_bytes: input.text.len().saturating_mul(8),
        };
        secrets::scan(&mut scan)?;
        identifiers::scan(&mut scan)?;
        contacts::scan(&mut scan, self.ip_mode)?;
        if !scan.findings.is_empty() {
            numbers::filter_source_literals(&mut scan);
        }
        if let Some(context) = input.scalar {
            scan.findings.retain(|f| {
                f.span.start() != 0
                    || f.span.end() != input.text.len()
                    || !numbers::scalar_matches(context, input.text, &f.entity_type)
            });
        }
        validate_findings(self, input, &scan.findings)?;
        // An allowed container must not hide a different, nested secret.
        scan.findings.retain(|f| {
            !self
                .allowed
                .get(&f.entity_type)
                .is_some_and(|set| set.contains(&f.normalized))
        });
        resolve_overlaps(scan.findings)
    }
}

fn failure(reason: &'static str) -> DetectorError {
    DetectorError::Failed {
        detector: ID.into(),
        reason: reason.into(),
    }
}

struct Scan<'a> {
    text: &'a str,
    findings: Vec<Finding>,
    // Positions of '@' after recognized URL substitutions. Never exclude
    // a mailbox just because its local part looks like a format field.
    template_host_separators: HashSet<usize>,
    remaining_bytes: usize,
}

impl Scan<'_> {
    fn push(
        &mut self,
        kind: EntityType,
        rule: &'static str,
        start: usize,
        end: usize,
        normalized: impl Into<SensitiveString>,
    ) -> Result<(), DetectorError> {
        let normalized = normalized.into();
        let span = Span::within(self.text, start, end).map_err(|_| failure("invalid span"))?;
        self.remaining_bytes = self
            .remaining_bytes
            .checked_sub(span.byte_len())
            .ok_or_else(|| failure("excessive overlap between candidates"))?;
        self.findings.push(Finding {
            span,
            entity_type: kind,
            stage: DetectorStage::Deterministic,
            rule_id: RuleId::new(rule).map_err(|_| failure("invalid rule id"))?,
            confidence: Confidence::CERTAIN,
            normalized,
        });
        Ok(())
    }
}

/// Resolve validated findings in stage order, then by specificity and length.
/// Secrets must never be downgraded to reversible PII or only partly covered.
/// The result is sorted by byte offset, regardless of detector execution order.
pub fn resolve_overlaps(mut findings: Vec<Finding>) -> Result<Vec<Finding>, DetectorError> {
    if findings
        .windows(2)
        .all(|p| p[0].span.end() <= p[1].span.start())
    {
        return Ok(findings);
    }
    findings.sort_unstable_by(|a, b| {
        let rank = |f: &Finding| {
            (
                Reverse(f.stage.precedence()),
                Reverse(f.entity_type.category() == EntityCategory::Secret),
                Reverse(f.span.byte_len()),
                f.span.start(),
                Reverse(f.confidence),
            )
        };
        rank(a)
            .cmp(&rank(b))
            .then_with(|| a.entity_type.cmp(&b.entity_type))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
    let mut accepted: BTreeMap<usize, Finding> = BTreeMap::new();
    for f in findings {
        // Accepted spans are disjoint, so only the last start before end matters.
        let overlap = accepted
            .range(..f.span.end())
            .next_back()
            .map(|(_, prev)| prev)
            .filter(|prev| prev.span.overlaps(&f.span));
        if let Some(prev) = overlap {
            if f.entity_type.category() == EntityCategory::Secret
                && (!prev.span.contains(&f.span)
                    || prev.entity_type.category() != EntityCategory::Secret)
            {
                return Err(failure("conflicting secret spans"));
            }
            if prev.span == f.span
                && prev.entity_type == f.entity_type
                && prev.rule_id == f.rule_id
                && prev.normalized != f.normalized
            {
                return Err(failure("inconsistent normalization"));
            }
        } else {
            accepted.insert(f.span.start(), f);
        }
    }
    Ok(accepted.into_values().collect())
}

#[cfg(test)]
mod tests;
