//! Exact, deterministic offline regression matrix. All secrets and PII are synthetic.
//! Run with cargo test --workspace --test code_safety -- --nocapture.
#![cfg(test)]

use std::collections::{BTreeMap, BTreeSet};

use localshield_core::{
    ContentHint, Detector, DetectorStage, EntityCategory, Finding, Gate, ScanInput, ShieldError,
    validate_findings,
};
use localshield_detector::{IpMode, Stage1Detector, Stage2NerDetector};
use serde::Deserialize;

const GATE4: &str = include_str!("../../../testdata/code-safety/gate4.json");
const SNIPPETS: &str = include_str!("../../../testdata/code-safety/snippets.json");
const HINTS: [ContentHint; 4] = [
    ContentHint::Unknown,
    ContentHint::Code,
    ContentHint::Prose,
    ContentHint::Structured,
];
const KEY: &str = "sk_live_SyntheticFixture00001234";
const EMAIL: &str = "fixture@example.test";
const IBAN: &str = "DE89 3704 0044 0532 0130 00";
const ENTROPY: &str = "aBcd0123!Efgh4567-Ijkl890";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Gate4<'a> {
    fixture: String,
    #[serde(borrow)]
    blocked: BTreeMap<&'a str, String>,
    #[serde(borrow)]
    modified: BTreeMap<&'a str, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Snippets {
    fixture: String,
    clean: BTreeMap<String, String>,
    protected: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    id: String,
    text: String,
    expected: Vec<(String, String)>,
}

// Diagnostics deliberately contain only case IDs, tags, rule names and offsets.
// Collect failures so a single run can identify both directions of error.
struct Matrix {
    stage1: Stage1Detector,
    ner: Stage2NerDetector,
    total: usize,
    failed: usize,
    details: Vec<String>,
}

impl Matrix {
    fn new() -> Self {
        Self {
            stage1: Stage1Detector::default(),
            ner: Stage2NerDetector::bundled().unwrap(),
            total: 0,
            failed: 0,
            details: vec![],
        }
    }

    fn check(
        &mut self,
        id: &str,
        gate: Gate,
        hint: ContentHint,
        text: &str,
        expected: &[(&str, &str)],
    ) {
        self.check_from(id, gate, hint, text, 0, expected);
    }

    // Only expected annotations start at 'pos'. The detector still scans and
    // compares *all* findings from byte zero, including any duplicate decoy.
    fn check_from(
        &mut self,
        id: &str,
        gate: Gate,
        hint: ContentHint,
        text: &str,
        mut pos: usize,
        expected: &[(&str, &str)],
    ) {
        self.total += 1;
        let input = ScanInput::new(text, gate).with_hint(hint);
        let mut findings: Vec<Finding> = Vec::new();
        let detectors: [&dyn Detector; 2] = [&self.stage1, &self.ner];
        for &detector in &detectors {
            let Ok(found) = detector.detect(&input) else {
                self.fail(format!(
                    "{id} {gate}/{hint:?} detector error at {:?}",
                    detector.stage()
                ));
                return;
            };
            validate_findings(detector, &input, &found).unwrap();
            findings.extend(found);
        }
        findings.sort_by_key(|f| f.span);
        let actual: Vec<_> = findings
            .iter()
            .map(|f| (f.entity_type.tag(), f.span.start(), f.span.end(), f.stage))
            .collect();
        let wanted: Vec<_> = expected
            .iter()
            .map(|&(tag, raw)| {
                assert!(!raw.is_empty(), "{id}: empty annotation");
                let start = pos
                    + text[pos..]
                        .find(raw)
                        .unwrap_or_else(|| panic!("{id}: missing annotation {tag}"));
                pos = start + raw.len();
                let stage = match tag {
                    "PERSON" | "ADRESSE" | "KUNDE" => DetectorStage::Ner,
                    _ => DetectorStage::Deterministic,
                };
                (tag, start, pos, stage)
            })
            .collect();
        if wanted != actual {
            let rules: Vec<_> = findings.iter().map(|f| f.rule_id.as_str()).collect();
            self.fail(format!(
                "{id} {gate}/{hint:?} expected {wanted:?}, got {actual:?} {rules:?}"
            ));
        }
    }

    fn fail(&mut self, detail: String) {
        self.failed += 1;
        if self.details.len() < 60 {
            self.details.push(detail);
        }
    }

    fn finish(self, name: &str) {
        eprintln!("{name}: {} checks, {} failures", self.total, self.failed);
        assert!(self.total > 0);
        assert_eq!(self.failed, 0, "{name}\n{}", self.details.join("\n"));
    }
}

#[derive(Default)]
struct Coverage {
    total: usize,
    failures: Vec<String>,
}

impl Coverage {
    fn check(&mut self, id: &str, gate: Gate, text: &str, protected: &[&str]) {
        self.check_from(id, gate, text, 0, protected);
    }

    fn check_from(&mut self, id: &str, gate: Gate, text: &str, at: usize, protected: &[&str]) {
        let stage1 = Stage1Detector::default();
        for hint in HINTS {
            let input = ScanInput::new(text, gate).with_hint(hint);
            let findings = stage1
                .detect(&input)
                .unwrap_or_else(|_| panic!("detector error {id}/{hint:?}"));
            validate_findings(&stage1, &input, &findings).unwrap();
            let mut cursor = at;
            for (k, secret) in protected.iter().enumerate() {
                let start = cursor
                    + text[cursor..]
                        .find(secret)
                        .unwrap_or_else(|| panic!("missing annotation {id}/{k}"));
                cursor = start + secret.len();
                self.total += 1;
                if !findings.iter().any(|f| {
                    f.entity_type.category() == EntityCategory::Secret
                        && f.span.start() <= start
                        && f.span.end() >= cursor
                }) {
                    self.failures
                        .push(format!("{id}/{k} {hint:?} {start}..{cursor}"));
                }
            }
        }
    }

    fn finish(self, title: &str) {
        eprintln!(
            "{title}: {} checks, {} failures",
            self.total,
            self.failures.len()
        );
        assert!(self.total > 0);
        assert!(
            self.failures.is_empty(),
            "{} missing spans\n{}",
            self.failures.len(),
            self.failures[..self.failures.len().min(64)].join("\n")
        );
    }
}

#[test]
fn gate4_original_lines_clean_in_every_gate_and_hint() {
    let cases: Gate4 = serde_json::from_str(GATE4).unwrap();
    assert!(cases.fixture.contains("synthetic"));
    assert_eq!(cases.blocked.len(), 15);
    assert!(cases.modified.len() >= 17);
    let mut m = Matrix::new();
    for (id, text) in cases.blocked.iter().chain(&cases.modified) {
        for gate in Gate::ALL {
            for hint in HINTS {
                m.check(id, gate, hint, text, &[]);
            }
        }
    }
    m.finish("Gate 4 originals");
}

#[test]
fn harmless_multilanguage_snippets_are_untouched() {
    let cases: Snippets = serde_json::from_str(SNIPPETS).unwrap();
    assert!(cases.fixture.contains("Synthetic"));
    assert!(cases.clean.len() >= 168);
    let mut m = Matrix::new();
    for (id, text) in cases.clean {
        for gate in Gate::ALL {
            for hint in HINTS {
                m.check(&id, gate, hint, &text, &[]);
            }
        }
    }
    m.finish("Clean snippets");
}

#[test]
fn mixed_snippets_preserve_all_sensitive_spans_and_only_those() {
    let cases: Snippets = serde_json::from_str(SNIPPETS).unwrap();
    assert!(cases.protected.len() >= 102);
    let mut ids = BTreeSet::new();
    let mut m = Matrix::new();
    for case in cases.protected {
        assert!(ids.insert(case.id.clone()));
        assert!(!case.expected.is_empty(), "{}", case.id);
        let expected: Vec<_> = case
            .expected
            .iter()
            .map(|(tag, value)| (tag.as_str(), value.as_str()))
            .collect();
        for gate in Gate::ALL {
            for hint in HINTS {
                m.check(&case.id, gate, hint, &case.text, &expected);
            }
        }
    }
    m.finish("Annotated mixed snippets");
}

#[test]
fn gate4_does_not_hide_sensitive_neighbors() {
    let cases: Gate4 = serde_json::from_str(GATE4).unwrap();
    let mut m = Matrix::new();
    for (id, code) in cases.blocked.iter().chain(&cases.modified) {
        for (prefix, suffix, expected) in [
            ("// ", "\r\n", ("API_KEY", KEY)),
            ("/* ", " */\n", ("IBAN", IBAN)),
            ("// ", "\n", ("EMAIL", EMAIL)),
            ("// Kontakt: ", "\n", ("PERSON", "Dr. Hannah Bergmann")),
            ("// Firma: ", "\n", ("KUNDE", "Musterwerk Software GmbH")),
        ] {
            let sensitive = format!("{prefix}{}{suffix}", expected.1);
            for (position, text) in [format!("{sensitive}{code}"), format!("{code}\n{sensitive}")]
                .iter()
                .enumerate()
            {
                for hint in [ContentHint::Unknown, ContentHint::Code] {
                    m.check(
                        &format!("{id}/{position}/{}", expected.0),
                        Gate::ToolResult,
                        hint,
                        text,
                        &[expected],
                    );
                }
            }
        }
    }
    m.finish("Gate 4 with sensitive neighbors");
}

#[path = "code_safety/access.rs"]
mod access;
#[path = "code_safety/addresses.rs"]
mod addresses;
#[path = "code_safety/assignments.rs"]
mod assignments;
#[path = "code_safety/astra.rs"]
mod astra;
#[path = "code_safety/coefficients.rs"]
mod coefficients;
#[path = "code_safety/commands.rs"]
mod commands;
#[path = "code_safety/config.rs"]
mod config;
#[path = "code_safety/contexts.rs"]
mod contexts;
#[path = "code_safety/credentials.rs"]
mod credentials;
#[path = "code_safety/fields.rs"]
mod fields;
#[path = "code_safety/generated.rs"]
mod generated;
#[path = "code_safety/ner.rs"]
mod ner;
#[path = "code_safety/numbers.rs"]
mod numbers;
#[path = "code_safety/review.rs"]
mod review;
#[path = "code_safety/robustness.rs"]
mod robustness;
#[path = "code_safety/source.rs"]
mod source;
