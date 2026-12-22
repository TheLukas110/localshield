//! Self-verification of the P0.3 synthetic DACH & secret gold test corpus.
//!
//! Ensures every fixture file under `testdata/dach-corpus/` conforms to `localshield-core`
//! types, has valid UTF-8 byte spans, passes (or for negative checksum cases, intentionally
//! fails) official DACH/EU mathematical checksums, and covers all mandatory Wavect cases,
//! all 5 data gates, and all 20 built-in [`EntityType`] variants.

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use localshield_core::{Action, DetectorStage, EntityType, Gate, Span};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct CorpusSuite {
    schema_version: u32,
    suite: String,
    synthetic_data_disclaimer: String,
    description: String,
    cases: Vec<CorpusCase>,
}

#[derive(Debug, Deserialize)]
struct CorpusCase {
    id: String,
    description: String,
    gate: Gate,
    content_hint: String,
    tags: Vec<String>,
    text: String,
    expected: Vec<ExpectedFinding>,
    #[serde(default)]
    policy_allowlisted_entities: Vec<EntityType>,
    #[serde(default)]
    invalid_checksum_candidates: Vec<InvalidChecksumCandidate>,
}

#[derive(Debug, Deserialize)]
struct ExpectedFinding {
    entity_type: EntityType,
    stage: DetectorStage,
    raw: String,
    normalized: String,
    default_action: Action,
    #[serde(default)]
    occurrence: usize,
}

#[derive(Debug, Deserialize)]
struct InvalidChecksumCandidate {
    kind: String,
    value: String,
}

fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("testdata/dach-corpus")
}

fn load_suite(file_name: &str) -> CorpusSuite {
    let path = corpus_dir().join(file_name);
    let raw = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    let suite: CorpusSuite = serde_json::from_str(&raw)
        .unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()));
    assert_eq!(suite.schema_version, 1, "unexpected schema_version");
    assert!(
        !suite.synthetic_data_disclaimer.is_empty() && !suite.description.is_empty(),
        "suite metadata must be populated in {file_name}"
    );
    assert!(!suite.cases.is_empty(), "suite {file_name} must have cases");
    suite
}

fn resolve_nth_span(text: &str, needle: &str, occurrence: usize) -> Span {
    let matches: Vec<(usize, &str)> = text.match_indices(needle).collect();
    assert!(
        occurrence < matches.len(),
        "needle {needle:?} (occurrence {occurrence}) not found in text {text:?}"
    );
    let start = matches[occurrence].0;
    let end = start + needle.len();
    Span::within(text, start, end)
        .unwrap_or_else(|e| panic!("resolved span must be valid UTF-8: {e}"))
}

// --- Independent mathematical checksum reference validators ---

fn iban_expected_len(country: &str) -> Option<usize> {
    match country {
        "DE" => Some(22),
        "AT" => Some(20),
        "CH" | "LI" => Some(21),
        "ES" => Some(24),
        "FR" | "IT" => Some(27),
        "NL" => Some(18),
        _ => None,
    }
}

fn is_valid_iban(normalized: &str) -> bool {
    if normalized.len() < 5 || !normalized.is_ascii() {
        return false;
    }
    let country = &normalized[..2];
    let Some(expected_len) = iban_expected_len(country) else {
        return false;
    };
    if normalized.len() != expected_len {
        return false;
    }
    if !normalized.as_bytes()[2..4]
        .iter()
        .all(|b| b.is_ascii_digit())
    {
        return false;
    }
    let rearranged = format!("{}{}", &normalized[4..], &normalized[..4]);
    let mut rem: u32 = 0;
    for b in rearranged.bytes() {
        if b.is_ascii_digit() {
            rem = (rem * 10 + u32::from(b - b'0')) % 97;
        } else if b.is_ascii_uppercase() {
            let val = u32::from(b - b'A' + 10);
            rem = (rem * 100 + val) % 97;
        } else {
            return false;
        }
    }
    rem == 1
}

fn iso_7064_mod_11_10(digits: &[u8]) -> u8 {
    let mut product: u8 = 10;
    for &d in digits {
        let mut sum = (d + product) % 10;
        if sum == 0 {
            sum = 10;
        }
        product = (2 * sum) % 11;
    }
    let check = 11 - product;
    if check == 10 { 0 } else { check }
}

fn is_valid_de_steuer_id(normalized: &str) -> bool {
    if normalized.len() != 11 || !normalized.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let digits: Vec<u8> = normalized.bytes().map(|b| b - b'0').collect();
    if digits[0] == 0 {
        return false;
    }
    let first10 = &digits[..10];
    let mut counts = [0u8; 10];
    for &d in first10 {
        counts[usize::from(d)] += 1;
    }
    // Exactly one digit appears 2 or 3 times; all others appear at most once.
    let twos = counts.iter().filter(|&&c| c == 2).count();
    let threes = counts.iter().filter(|&&c| c == 3).count();
    let more = counts.iter().filter(|&&c| c > 3).count();
    if more > 0 || !((twos == 1 && threes == 0) || (twos == 0 && threes == 1)) {
        return false;
    }
    // Never 3 identical digits consecutively.
    if first10.windows(3).any(|w| w[0] == w[1] && w[1] == w[2]) {
        return false;
    }
    iso_7064_mod_11_10(first10) == digits[10]
}

fn is_valid_de_vat(normalized: &str) -> bool {
    let Some(rest) = normalized.strip_prefix("DE") else {
        return false;
    };
    if rest.len() != 9 || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let digits: Vec<u8> = rest.bytes().map(|b| b - b'0').collect();
    digits[0] != 0 && iso_7064_mod_11_10(&digits[..8]) == digits[8]
}

fn is_valid_at_vat(normalized: &str) -> bool {
    let Some(rest) = normalized.strip_prefix("ATU") else {
        return false;
    };
    if rest.len() != 8 || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let digits: Vec<u8> = rest.bytes().map(|b| b - b'0').collect();
    let weights = [1u8, 2, 1, 2, 1, 2, 1];
    let sum: u32 = digits[..7]
        .iter()
        .zip(weights)
        .map(|(&d, w)| {
            let p = d * w;
            u32::from(p / 10 + p % 10)
        })
        .sum();
    let check = ((96 - sum) % 10) as u8;
    check == digits[7]
}

fn is_valid_ch_vat(normalized: &str) -> bool {
    let Some(rest) = normalized.strip_prefix("CHE") else {
        return false;
    };
    if rest.len() != 9 || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let digits: Vec<u8> = rest.bytes().map(|b| b - b'0').collect();
    let weights = [5u32, 4, 3, 2, 7, 6, 5, 4];
    let sum: u32 = digits[..8]
        .iter()
        .zip(weights)
        .map(|(&d, w)| u32::from(d) * w)
        .sum();
    let check = (11 - (sum % 11)) % 11;
    check != 10 && check as u8 == digits[8]
}

fn is_valid_at_svnr(normalized: &str) -> bool {
    if normalized.len() != 10 || !normalized.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let digits: Vec<u8> = normalized.bytes().map(|b| b - b'0').collect();
    if digits[0] == 0 {
        return false;
    }
    let weights = [3u32, 7, 9, 0, 5, 8, 4, 2, 1, 6];
    let sum: u32 = digits
        .iter()
        .zip(weights)
        .map(|(&d, w)| u32::from(d) * w)
        .sum();
    let rem = sum % 11;
    rem != 10 && rem as u8 == digits[3]
}

fn is_valid_ch_ahv(normalized: &str) -> bool {
    if normalized.len() != 13
        || !normalized.starts_with("756")
        || !normalized.bytes().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    let digits: Vec<u8> = normalized.bytes().map(|b| b - b'0').collect();
    let sum: u32 = digits[..12]
        .iter()
        .enumerate()
        .map(|(i, &d)| u32::from(d) * if i % 2 == 0 { 1 } else { 3 })
        .sum();
    let check = ((10 - (sum % 10)) % 10) as u8;
    check == digits[12]
}

fn is_valid_luhn(normalized: &str) -> bool {
    if !(13..=19).contains(&normalized.len()) || !normalized.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let sum: u32 = normalized
        .bytes()
        .rev()
        .enumerate()
        .map(|(i, b)| {
            let mut d = u32::from(b - b'0');
            if i % 2 == 1 {
                d *= 2;
                if d > 9 {
                    d -= 9;
                }
            }
            d
        })
        .sum();
    sum % 10 == 0
}

fn decode_base64url(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in input.bytes() {
        let val: u32 = match b {
            b'A'..=b'Z' => u32::from(b - b'A'),
            b'a'..=b'z' => u32::from(b - b'a' + 26),
            b'0'..=b'9' => u32::from(b - b'0' + 52),
            b'-' => 62,
            b'_' => 63,
            b'=' => continue,
            _ => return None,
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

fn is_valid_jwt_structure(token: &str) -> bool {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
        return false;
    }
    let Some(header_bytes) = decode_base64url(parts[0]) else {
        return false;
    };
    let Some(payload_bytes) = decode_base64url(parts[1]) else {
        return false;
    };
    let Ok(header) = serde_json::from_slice::<serde_json::Value>(&header_bytes) else {
        return false;
    };
    let Ok(payload) = serde_json::from_slice::<serde_json::Value>(&payload_bytes) else {
        return false;
    };
    header.is_object() && header.get("alg").is_some() && payload.is_object()
}

fn verify_positive_finding(case_id: &str, f: &ExpectedFinding) {
    assert!(
        !f.raw.is_empty() && !f.normalized.is_empty(),
        "empty raw/normalized in {case_id}"
    );
    assert_eq!(
        f.default_action,
        f.entity_type.category().default_action(),
        "default_action mismatch in {case_id} for {:?}",
        f.entity_type
    );
    match f.entity_type {
        EntityType::Iban => assert!(
            is_valid_iban(&f.normalized),
            "invalid IBAN checksum in {case_id}: {}",
            f.normalized
        ),
        EntityType::SteuerId => assert!(
            is_valid_de_steuer_id(&f.normalized),
            "invalid DE Steuer-ID in {case_id}: {}",
            f.normalized
        ),
        EntityType::VatId => {
            let valid = is_valid_de_vat(&f.normalized)
                || is_valid_at_vat(&f.normalized)
                || is_valid_ch_vat(&f.normalized);
            assert!(valid, "invalid VAT ID in {case_id}: {}", f.normalized);
        }
        EntityType::SvnrAt => assert!(
            is_valid_at_svnr(&f.normalized),
            "invalid AT-SVNR in {case_id}: {}",
            f.normalized
        ),
        EntityType::AhvCh => assert!(
            is_valid_ch_ahv(&f.normalized),
            "invalid CH-AHV in {case_id}: {}",
            f.normalized
        ),
        EntityType::CreditCard => assert!(
            is_valid_luhn(&f.normalized),
            "invalid Luhn card in {case_id}: {}",
            f.normalized
        ),
        EntityType::Jwt => assert!(
            is_valid_jwt_structure(&f.normalized),
            "invalid JWT structure in {case_id}"
        ),
        _ => {}
    }
}

#[test]
fn gold_corpus_suites_are_valid_and_checksum_verified() {
    let suite_files = [
        "wavect_regression.json",
        "business_docs.json",
        "secrets.json",
        "false_positives.json",
    ];

    let mut seen_ids = HashSet::new();
    let mut covered_gates = BTreeSet::new();
    let mut covered_entities = BTreeSet::new();
    let mut grouped_es_ibans = 0usize;
    let mut adjacent_word_ibans = 0usize;
    let mut at_svnr_cases = 0usize;

    for file in suite_files {
        let suite = load_suite(file);
        for case in &suite.cases {
            assert!(
                seen_ids.insert(case.id.clone()),
                "duplicate case id {}",
                case.id
            );
            assert!(!case.description.is_empty(), "empty description");
            assert!(
                matches!(
                    case.content_hint.as_str(),
                    "unknown" | "prose" | "code" | "structured"
                ),
                "invalid content_hint {} in {}",
                case.content_hint,
                case.id
            );
            covered_gates.insert(case.gate);

            if suite.suite == "false_positives" {
                assert!(
                    case.expected.is_empty(),
                    "false_positives case {} must have empty expected list",
                    case.id
                );
                for allow in &case.policy_allowlisted_entities {
                    assert_eq!(allow, &EntityType::IpAddress);
                }
                for bad in &case.invalid_checksum_candidates {
                    let is_valid = match bad.kind.as_str() {
                        "iban" => is_valid_iban(&bad.value),
                        "steuer_id" => is_valid_de_steuer_id(&bad.value),
                        "svnr_at" => is_valid_at_svnr(&bad.value),
                        "ahv_ch" => is_valid_ch_ahv(&bad.value),
                        "vat_de" => is_valid_de_vat(&bad.value),
                        "vat_at" => is_valid_at_vat(&bad.value),
                        "vat_ch" => is_valid_ch_vat(&bad.value),
                        "credit_card" => is_valid_luhn(&bad.value),
                        "jwt" => is_valid_jwt_structure(&bad.value),
                        other => panic!("unknown invalid_checksum kind {other}"),
                    };
                    assert!(
                        !is_valid,
                        "negative checksum candidate {} ({}) in {} unexpectedly passed validation!",
                        bad.value, bad.kind, case.id
                    );
                }
            } else {
                assert!(
                    !case.expected.is_empty(),
                    "positive case {} must have at least one expected finding",
                    case.id
                );
            }

            if case.tags.iter().any(|t| t == "es") && case.tags.iter().any(|t| t == "grouped") {
                grouped_es_ibans += 1;
            }
            if case.tags.iter().any(|t| t == "adjacent_word") {
                adjacent_word_ibans += 1;
            }

            let mut spans_by_stage: Vec<(DetectorStage, Span)> = Vec::new();
            for finding in &case.expected {
                let span = resolve_nth_span(&case.text, &finding.raw, finding.occurrence);
                assert_eq!(span.slice(&case.text), Some(finding.raw.as_str()));
                for &(prev_stage, prev_span) in &spans_by_stage {
                    if prev_stage == finding.stage {
                        assert!(
                            !prev_span.overlaps(&span),
                            "overlapping expected spans in {}: {prev_span:?} vs {span:?}",
                            case.id
                        );
                    }
                }
                spans_by_stage.push((finding.stage, span));
                verify_positive_finding(&case.id, finding);
                covered_entities.insert(finding.entity_type.clone());
                if finding.entity_type == EntityType::SvnrAt {
                    at_svnr_cases += 1;
                }
            }
        }
    }

    // Coverage invariants from HANDOFF.md §3 & §6 P0.3.
    assert!(
        grouped_es_ibans >= 10,
        "Wavect regression requires >= 10 grouped Spanish IBANs, found {grouped_es_ibans}"
    );
    assert!(
        adjacent_word_ibans >= 4,
        "Wavect regression requires adjacent-word IBAN cases, found {adjacent_word_ibans}"
    );
    assert!(
        at_svnr_cases >= 5,
        "Wavect regression requires AT-SVNR cases, found {at_svnr_cases}"
    );
    for gate in Gate::ALL {
        assert!(
            covered_gates.contains(&gate),
            "corpus missing coverage for gate {gate}"
        );
    }
    for entity in &EntityType::BUILTIN {
        assert!(
            covered_entities.contains(entity),
            "corpus missing coverage for built-in EntityType {entity}"
        );
    }
}

#[test]
fn standalone_sample_files_exist_and_are_non_empty() {
    let samples = [
        "samples/sample.env.fixture",
        "samples/sample_claude_md.md",
        "samples/sample_rechnung.txt",
        "samples/sample_prod.log",
    ];
    for rel in samples {
        let path = corpus_dir().join(rel);
        let content = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("missing sample file {}: {e}", path.display()));
        assert!(
            !content.trim().is_empty(),
            "empty sample {}",
            path.display()
        );
    }
}

#[test]
fn stage_one_matches_every_annotation_and_nothing_else() {
    use localshield_core::{ContentHint, Detector, ScanInput, SensitiveString, validate_findings};
    use localshield_detector::Stage1Detector;

    let detector = Stage1Detector::default();
    for file in [
        "wavect_regression.json",
        "business_docs.json",
        "secrets.json",
        "false_positives.json",
    ] {
        for case in load_suite(file).cases {
            let hint = match case.content_hint.as_str() {
                "code" => ContentHint::Code,
                "prose" => ContentHint::Prose,
                "structured" => ContentHint::Structured,
                "unknown" => ContentHint::Unknown,
                _ => panic!("unexpected content hint"),
            };
            let input = ScanInput::new(&case.text, case.gate).with_hint(hint);
            let actual = detector.detect(&input).unwrap();
            validate_findings(&detector, &input, &actual).unwrap();
            let mut expected: Vec<_> = case
                .expected
                .into_iter()
                .filter(|f| f.stage == DetectorStage::Deterministic)
                .map(|f| {
                    (
                        resolve_nth_span(&case.text, &f.raw, f.occurrence),
                        f.entity_type,
                        SensitiveString::new(f.normalized),
                    )
                })
                .collect();
            expected.sort_by_key(|f| f.0);
            let found: Vec<_> = actual
                .into_iter()
                .map(|f| (f.span, f.entity_type, f.normalized))
                .collect();
            assert_eq!(found, expected, "case {}", case.id);
        }
    }
}
