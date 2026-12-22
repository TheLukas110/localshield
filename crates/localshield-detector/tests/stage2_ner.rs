//! Comprehensive offline CPU test suite for P2.2 Stage 2 ONNX NER (`Stage2NerDetector`).
//!
//! Covers:
//! 1. Full P0.3 DACH gold corpus verification (`business_docs.json` Stage 2 annotations +
//!    zero false positives on `false_positives.json`, `wavect_regression.json`, `secrets.json`).
//! 2. Unseen German, Austrian, Swiss & English generalization across all 5 data gates.
//! 3. Multi-layer Code-Awareness (Rust/TS/Python code syntax, Markdown fenced/inline code,
//!    ADR-003 `<TYPE_N>` placeholder protection, tech allowlist, PII inside code comments).
//! 4. Ultra-low-latency disable flag (`NerMode::Disabled` / `Stage2NerDetector::disabled()`).
//! 5. SHA-256 model integrity & Fail-Closed chaos matrix (missing file, 1-bit tamper,
//!    bad hex, corrupted protobuf, `external_data` path-traversal rejection, unsupported op).
//! 6. Multi-chunk sliding-window & multi-byte UTF-8 boundary safety.
//! 7. Stage 1 + Dictionary + Stage 2 overlap precedence & CPU latency (< 30 ms median target).
#![cfg(test)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use localshield_core::{
    ContentHint, Detector, DetectorError, DetectorStage, EntityType, Gate, ScanInput,
    SensitiveString, Span, validate_findings,
};
use localshield_detector::ner::sha256::{sha256_hex, verify_sha256};
use localshield_detector::ner::tokenizer::WordPieceTokenizer;
use localshield_detector::{
    BUNDLED_NER_MODEL_SHA256, DictionaryDetector, NerConfig, NerMode, Stage1Detector,
    Stage2NerDetector, resolve_overlaps,
};
use serde::Deserialize;

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "localshield-p22-ner-{}-{id}-{label}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("testdata/dach-corpus")
}

fn assets_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("assets")
}

#[derive(Debug, Deserialize)]
struct CorpusSuite {
    cases: Vec<CorpusCase>,
}

#[derive(Debug, Deserialize)]
struct CorpusCase {
    id: String,
    gate: Gate,
    content_hint: String,
    text: String,
    expected: Vec<ExpectedFinding>,
}

#[derive(Debug, Deserialize)]
struct ExpectedFinding {
    entity_type: EntityType,
    stage: DetectorStage,
    raw: String,
    normalized: String,
    #[serde(default)]
    occurrence: usize,
}

fn load_suite(file_name: &str) -> CorpusSuite {
    let path = corpus_dir().join(file_name);
    let raw = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()))
}

fn parse_hint(raw: &str) -> ContentHint {
    match raw {
        "code" => ContentHint::Code,
        "prose" => ContentHint::Prose,
        "structured" => ContentHint::Structured,
        "unknown" => ContentHint::Unknown,
        other => panic!("unexpected content_hint: {other}"),
    }
}

fn resolve_nth_span(text: &str, needle: &str, occurrence: usize) -> Span {
    let matches: Vec<(usize, &str)> = text.match_indices(needle).collect();
    assert!(
        occurrence < matches.len(),
        "needle {needle:?} (occurrence {occurrence}) not found in {text:?}"
    );
    let start = matches[occurrence].0;
    Span::within(text, start, start + needle.len()).unwrap()
}

#[test]
fn gold_corpus_stage2_ner_matches_annotations_and_zero_false_positives() {
    let stage1 = Stage1Detector::default();
    let stage2 = Stage2NerDetector::bundled().expect("load bundled Stage 2 ONNX NER");
    assert!(stage2.is_enabled());
    assert_eq!(stage2.stage(), DetectorStage::Ner);
    assert_eq!(stage2.model_sha256(), Some(BUNDLED_NER_MODEL_SHA256));

    let mut total_ner_expected = 0usize;

    for file in [
        "business_docs.json",
        "false_positives.json",
        "wavect_regression.json",
        "secrets.json",
    ] {
        let suite = load_suite(file);
        for case in suite.cases {
            let hint = parse_hint(&case.content_hint);
            let input = ScanInput::new(&case.text, case.gate).with_hint(hint);

            let s1_findings = stage1.detect(&input).unwrap();
            validate_findings(&stage1, &input, &s1_findings).unwrap();

            let s2_findings = stage2.detect(&input).unwrap();
            validate_findings(&stage2, &input, &s2_findings).unwrap();

            // Combined Stage 1 + Stage 2 overlap resolution (Deterministic beats NER)
            let mut combined = s1_findings;
            combined.extend(s2_findings.clone());
            let resolved = resolve_overlaps(combined).unwrap();

            let mut expected_ner: Vec<_> = case
                .expected
                .iter()
                .filter(|f| f.stage == DetectorStage::Ner)
                .map(|f| {
                    (
                        resolve_nth_span(&case.text, &f.raw, f.occurrence),
                        f.entity_type.clone(),
                        SensitiveString::new(f.normalized.clone()),
                    )
                })
                .collect();
            expected_ner.sort_by_key(|f| f.0);
            total_ner_expected += expected_ner.len();

            let actual_ner: Vec<_> = resolved
                .iter()
                .filter(|f| f.stage == DetectorStage::Ner)
                .map(|f| (f.span, f.entity_type.clone(), f.normalized.clone()))
                .collect();

            assert_eq!(
                actual_ner, expected_ner,
                "Stage 2 NER mismatch in suite `{file}` case `{}`",
                case.id
            );

            // Verify combined Stage 1 + Stage 2 matches 100% of all annotations in the case!
            let mut expected_all: Vec<_> = case
                .expected
                .iter()
                .map(|f| {
                    (
                        resolve_nth_span(&case.text, &f.raw, f.occurrence),
                        f.entity_type.clone(),
                        f.stage,
                        SensitiveString::new(f.normalized.clone()),
                    )
                })
                .collect();
            expected_all.sort_by_key(|f| f.0);

            let actual_all: Vec<_> = resolved
                .into_iter()
                .map(|f| (f.span, f.entity_type, f.stage, f.normalized))
                .collect();

            assert_eq!(
                actual_all, expected_all,
                "Combined Stage 1 + Stage 2 mismatch in suite `{file}` case `{}`",
                case.id
            );
        }
    }

    assert_eq!(
        total_ner_expected, 18,
        "expected all 18 gold Stage 2 NER annotations to be verified"
    );
}

#[test]
fn unseen_multilingual_de_and_en_generalization_across_all_five_gates() {
    type GateCase<'a> = (Gate, ContentHint, &'a str, &'a [(&'a str, EntityType)]);
    let ner = Stage2NerDetector::bundled().unwrap();

    let cases: &[GateCase<'_>] = &[
        (
            Gate::UserPrompt,
            ContentHint::Prose,
            "Bitte senden Sie den Vertrag für die Schwarzwälder Feinmechanik GmbH an Dr. Florian Zimmermann unter der Adresse Kurfürstendamm 215, 10719 Berlin zur Freigabe.",
            &[
                ("Schwarzwälder Feinmechanik GmbH", EntityType::Organization),
                ("Dr. Florian Zimmermann", EntityType::Person),
                ("Kurfürstendamm 215, 10719 Berlin", EntityType::Location),
            ],
        ),
        (
            Gate::SystemPrompt,
            ContentHint::Prose,
            "# AGENTS.md\nDu arbeitest am ERP-Mandanten für Kronenberg Maschinenbau AG. Fachlicher Kontakt: Frau Claudia Silberberger.",
            &[
                ("Kronenberg Maschinenbau AG", EntityType::Organization),
                ("Claudia Silberberger", EntityType::Person),
            ],
        ),
        (
            Gate::RagChunk,
            ContentHint::Prose,
            "Please forward the signed agreement between Northbridge BioLabs Inc. (headquarters at 221B Baker Street, London) and Ms. Sarah Jenkins to David O'Connor before Friday.",
            &[
                ("Northbridge BioLabs Inc.", EntityType::Organization),
                ("221B Baker Street, London", EntityType::Location),
                ("Sarah Jenkins", EntityType::Person),
                ("David O'Connor", EntityType::Person),
            ],
        ),
        (
            Gate::McpToolArgs,
            ContentHint::Structured,
            r#"{"customer":"Elbtal Logistik GmbH & Co. KG","contact_person":"Johannes Krämer","shipping_address":"Kärntner Ring 12, 1010 Wien","status":"active"}"#,
            &[
                ("Elbtal Logistik GmbH & Co. KG", EntityType::Organization),
                ("Johannes Krämer", EntityType::Person),
                ("Kärntner Ring 12, 1010 Wien", EntityType::Location),
            ],
        ),
        (
            Gate::ToolResult,
            ContentHint::Structured,
            r#"{"customer":"Silberbach Consulting Ltd.","contact_person":"Prof. Dr. Maximilian von Hohenstein","shipping_address":"Seestrasse 89b, 8002 Zürich","status":"verified"}"#,
            &[
                ("Silberbach Consulting Ltd.", EntityType::Organization),
                ("Prof. Dr. Maximilian von Hohenstein", EntityType::Person),
                ("Seestrasse 89b, 8002 Zürich", EntityType::Location),
            ],
        ),
    ];

    for (gate, hint, text, expected) in cases {
        let input = ScanInput::new(text, *gate).with_hint(*hint);
        let findings = ner.detect(&input).unwrap();
        validate_findings(&ner, &input, &findings).unwrap();

        let got: Vec<(&str, EntityType)> = findings
            .iter()
            .map(|f| (f.span.slice(text).unwrap(), f.entity_type.clone()))
            .collect();
        for &(exp_text, ref exp_type) in *expected {
            assert!(
                got.iter().any(|(s, t)| *s == exp_text && t == exp_type),
                "gate={gate}: missing expected ({exp_text:?}, {exp_type:?}) in actual findings {got:?}"
            );
        }
    }

    // Isolated bare JSON string field values (as decomposed by HTTP/MCP JSON AST walkers)
    for (isolated_val, exp_type) in [
        ("Schwarzwälder Feinmechanik GmbH", EntityType::Organization),
        ("Kronenberg Maschinenbau AG", EntityType::Organization),
        ("Northbridge BioLabs Inc.", EntityType::Organization),
        ("Dr. Florian Zimmermann", EntityType::Person),
        ("Prof. Dr. Maximilian von Hohenstein", EntityType::Person),
        ("Claudia Silberberger", EntityType::Person),
        ("Kurfürstendamm 215, 10719 Berlin", EntityType::Location),
        ("Kärntner Ring 12, 1010 Wien", EntityType::Location),
        ("221B Baker Street, London", EntityType::Location),
    ] {
        let input = ScanInput::new(isolated_val, Gate::McpToolArgs);
        let findings = ner.detect(&input).unwrap();
        validate_findings(&ner, &input, &findings).unwrap();
        assert_eq!(
            findings.len(),
            1,
            "expected exact full-span match for isolated field {isolated_val:?}, got {findings:?}"
        );
        assert_eq!(findings[0].entity_type, exp_type, "{isolated_val:?}");
        assert_eq!(
            findings[0].span.slice(isolated_val),
            Some(isolated_val),
            "expected full span on {isolated_val:?}"
        );
    }

    // Isolated bare JSON hard-negative field values (tool descriptions, status strings)
    for neg_field in [
        "Looks up a local invoice by IBAN and customer name.",
        "Verifies DACH tax identifiers locally.",
        "Du bist ein lokaler DACH-Coding-Assistent. Halte alle Antworten präzise.",
        "active",
        "claude-sonnet-4-5-20250929",
    ] {
        let input = ScanInput::new(neg_field, Gate::SystemPrompt);
        let findings = ner.detect(&input).unwrap();
        assert!(
            findings.is_empty(),
            "unexpected false positive on isolated field {neg_field:?}: {findings:?}"
        );
    }
}

#[test]
fn code_awareness_blocks_identifiers_generics_placeholders_and_tech_terms() {
    let ner = Stage2NerDetector::bundled().unwrap();

    // 1. Raw code input (`ContentHint::Code`) with identifiers, generics, stdlib types & tech stack
    let code_only = r#"
use std::collections::{BTreeMap, HashMap};
use tokio::net::TcpListener;

pub struct Stage1DetectorConfig {
    pub max_items: usize,
    pub berlin_offset_sec: i64,
}

pub fn build_handler(rule_engine: RulePolicyEngine) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let vendors = ["React", "PostgreSQL", "Anthropic", "OpenAI", "GitHub", "Claude Code", "OpenAI Codex", "Google Antigravity", "Microsoft Presidio"];
    let mut index_map: HashMap<String, Option<usize>> = HashMap::new();
    index_map.insert("hannah_bergmann_idx".to_string(), Some(42));
    Ok(vendors.iter().map(|v| v.to_string()).collect())
}
"#;
    let code_in = ScanInput::new(code_only, Gate::RagChunk).with_hint(ContentHint::Code);
    let code_findings = ner.detect(&code_in).unwrap();
    assert!(
        code_findings.is_empty(),
        "expected 0 NER false positives on pure code, got {code_findings:?}"
    );

    // 2. Markdown prose mixing fenced code, inline code, <TYPE_N> placeholders, and real prose PII
    let mixed_markdown = "\
Die Prüfung für <PERSON_1> und <KUNDE_1> mit `HashMap<String, Result<T, E>>` bei OpenAI Codex:\n\
```rust\n\
fn verify_invoice(client: HttpClient, lukas_lindner_id: u64) -> Result<(), ShieldError> {\n\
    let db = PostgresPool::connect(\"localhost\");\n\
    Ok(())\n\
}\n\
```\n\
Bitte informiere danach Sabine Richter bei der Nordstern Medizintechnik GmbH.\n";
    let md_in = ScanInput::new(mixed_markdown, Gate::UserPrompt).with_hint(ContentHint::Prose);
    let md_findings = ner.detect(&md_in).unwrap();
    validate_findings(&ner, &md_in, &md_findings).unwrap();
    let md_surfaces: Vec<&str> = md_findings
        .iter()
        .map(|f| f.span.slice(mixed_markdown).unwrap())
        .collect();
    assert!(md_surfaces.contains(&"Sabine Richter"), "{md_surfaces:?}");
    assert!(
        md_surfaces.contains(&"Nordstern Medizintechnik GmbH"),
        "{md_surfaces:?}"
    );
    for forbidden in [
        "<PERSON_1>",
        "PERSON_1",
        "<KUNDE_1>",
        "KUNDE_1",
        "HashMap",
        "OpenAI Codex",
        "HttpClient",
        "PostgresPool",
        "ShieldError",
        "lukas_lindner_id",
    ] {
        assert!(
            !md_surfaces.iter().any(|s| s.contains(forbidden)),
            "Code-Awareness leaked false positive `{forbidden}` in {md_surfaces:?}"
        );
    }

    // 3. Real customer & contact inside a code comment IS still protected!
    let code_with_comment_pii = "\
// Staging fixture for Musterwerk Software GmbH (contact: Dr. Hannah Bergmann)\n\
let retry_limit: usize = 3;\n";
    let comment_in =
        ScanInput::new(code_with_comment_pii, Gate::RagChunk).with_hint(ContentHint::Code);
    let comment_findings = ner.detect(&comment_in).unwrap();
    let comment_surfaces: Vec<&str> = comment_findings
        .iter()
        .map(|f| f.span.slice(code_with_comment_pii).unwrap())
        .collect();
    assert!(
        comment_surfaces.contains(&"Musterwerk Software GmbH"),
        "expected customer in code comment to be detected, got {comment_surfaces:?}"
    );
    assert!(
        comment_surfaces.contains(&"Dr. Hannah Bergmann"),
        "expected contact person in code comment to be detected, got {comment_surfaces:?}"
    );
}

#[test]
fn disabled_flag_provides_ultra_low_latency_noop_mode() {
    let disabled_direct = Stage2NerDetector::disabled();
    assert!(!disabled_direct.is_enabled());
    assert_eq!(disabled_direct.model_sha256(), None);

    let disabled_cfg = Stage2NerDetector::new(NerConfig::default().with_enabled(false)).unwrap();
    assert!(!disabled_cfg.is_enabled());
    assert_eq!(disabled_cfg.config_mode_debug(), NerMode::Disabled);

    let input = ScanInput::new(
        "Aussteller: Musterwerk Software GmbH, Friedrichstraße 114a, 10117 Berlin, Dr. Hannah Bergmann.",
        Gate::UserPrompt,
    );
    assert!(disabled_direct.detect(&input).unwrap().is_empty());
    assert!(disabled_cfg.detect(&input).unwrap().is_empty());
}

trait ConfigModeExt {
    fn config_mode_debug(&self) -> NerMode;
}

impl ConfigModeExt for Stage2NerDetector {
    fn config_mode_debug(&self) -> NerMode {
        if self.is_enabled() {
            NerMode::Bundled
        } else {
            NerMode::Disabled
        }
    }
}

#[test]
fn sha256_integrity_and_fail_closed_chaos_matrix() {
    // NIST SHA-256 sanity check on detector's sha256 module
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert!(
        verify_sha256(
            b"abc",
            "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"
        )
        .is_ok()
    );

    let dir = temp_dir("chaos");
    let valid_onnx_path = assets_dir().join("multilingual_ner_int8.pb");
    let valid_tok_path = assets_dir().join("multilingual_ner_tokenizer.json");
    let onnx_bytes = fs::read(&valid_onnx_path).unwrap();
    let tok_json = fs::read_to_string(&valid_tok_path).unwrap();
    assert_eq!(sha256_hex(&onnx_bytes), BUNDLED_NER_MODEL_SHA256);

    // 1. Valid custom `.onnx` file on disk with matching SHA-256 loads & matches bundled output
    let disk_onnx = dir.join("custom_model.onnx");
    let disk_tok = dir.join("tokenizer.json");
    fs::write(&disk_onnx, &onnx_bytes).unwrap();
    fs::write(&disk_tok, &tok_json).unwrap();

    let from_disk = Stage2NerDetector::new(NerConfig::custom_file(
        &disk_onnx,
        &disk_tok,
        BUNDLED_NER_MODEL_SHA256,
    ))
    .unwrap();
    let probe = ScanInput::new(
        "Ansprechpartnerin: Dr. Hannah Bergmann bei Musterwerk Software GmbH.",
        Gate::SystemPrompt,
    );
    assert_eq!(
        from_disk.detect(&probe).unwrap(),
        Stage2NerDetector::bundled()
            .unwrap()
            .detect(&probe)
            .unwrap()
    );

    // 2. Missing ONNX file -> Fail-Closed Unavailable
    let err_missing = Stage2NerDetector::from_onnx_file(
        &dir.join("does_not_exist.onnx"),
        &disk_tok,
        BUNDLED_NER_MODEL_SHA256,
        NerConfig::default(),
    )
    .unwrap_err();
    assert!(matches!(err_missing, DetectorError::Unavailable { .. }));

    // 3. Missing tokenizer.json -> Fail-Closed Unavailable
    let err_missing_tok = Stage2NerDetector::from_onnx_file(
        &disk_onnx,
        &dir.join("missing_tokenizer.json"),
        BUNDLED_NER_MODEL_SHA256,
        NerConfig::default(),
    )
    .unwrap_err();
    assert!(matches!(err_missing_tok, DetectorError::Unavailable { .. }));

    // 4. 1-bit flip in ONNX model bytes -> SHA-256 mismatch BEFORE protobuf parsing
    let mut flipped = onnx_bytes.clone();
    let mid = flipped.len() / 2;
    flipped[mid] ^= 0x01;
    let tampered_path = dir.join("tampered.onnx");
    fs::write(&tampered_path, &flipped).unwrap();
    let err_tamper = Stage2NerDetector::from_onnx_file(
        &tampered_path,
        &disk_tok,
        BUNDLED_NER_MODEL_SHA256,
        NerConfig::default(),
    )
    .unwrap_err();
    assert!(matches!(err_tamper, DetectorError::Unavailable { .. }));
    assert!(err_tamper.to_string().contains("SHA-256"));

    // 5. Malformed expected SHA-256 hex digest -> Fail-Closed Unavailable
    for bad_hex in [
        "",
        "short",
        "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
    ] {
        let err = Stage2NerDetector::from_onnx_bytes(
            &onnx_bytes,
            &tok_json,
            bad_hex,
            NerConfig::default(),
        )
        .unwrap_err();
        assert!(matches!(err, DetectorError::Unavailable { .. }));
    }

    // 6. Corrupted/truncated ONNX protobuf WITH valid SHA-256 of the garbage bytes -> Fail-Closed
    let garbage = b"\x08\x08\x3a\xff\xff\xff\xff\x0ftruncated";
    let garbage_sha = sha256_hex(garbage);
    let err_proto =
        Stage2NerDetector::from_onnx_bytes(garbage, &tok_json, &garbage_sha, NerConfig::default())
            .unwrap_err();
    assert!(matches!(err_proto, DetectorError::Unavailable { .. }));

    // 7. Security: ONNX TensorProto with external_data (field 13) or DataLocation::EXTERNAL (field 14 = 1)
    //    must be rejected fail-closed to prevent path-traversal arbitrary file reads!
    //    Build minimal ModelProto -> GraphProto -> initializer TensorProto with data_location = 1:
    //    TensorProto: field 2 (data_type=1) -> 0x10 0x01, field 8 (name="w") -> 0x42 0x01 'w',
    //                 field 14 (data_location=1) -> 0x70 0x01
    let evil_tensor = b"\x10\x01\x42\x01w\x70\x01";
    let mut evil_graph = Vec::new();
    evil_graph.extend_from_slice(b"\x2a"); // GraphProto.initializer (field 5, wire 2)
    evil_graph.push(evil_tensor.len() as u8);
    evil_graph.extend_from_slice(evil_tensor);
    let mut evil_model = Vec::new();
    evil_model.extend_from_slice(b"\x08\x08"); // ir_version = 8
    evil_model.extend_from_slice(b"\x42\x02\x10\x11"); // opset_import version = 17
    evil_model.push(0x3a); // ModelProto.graph (field 7, wire 2)
    evil_model.push(evil_graph.len() as u8);
    evil_model.extend_from_slice(&evil_graph);
    let evil_sha = sha256_hex(&evil_model);
    let err_ext =
        Stage2NerDetector::from_onnx_bytes(&evil_model, &tok_json, &evil_sha, NerConfig::default())
            .unwrap_err();
    assert!(matches!(err_ext, DetectorError::Unavailable { .. }));
    assert!(
        err_ext.to_string().contains("external"),
        "expected explicit external data rejection, got: {err_ext}"
    );

    // 8. Invalid max_seq_len config -> Fail-Closed Unavailable
    for bad_len in [0usize, 15, 1025] {
        let err =
            Stage2NerDetector::new(NerConfig::default().with_max_seq_len(bad_len)).unwrap_err();
        assert!(matches!(err, DetectorError::Unavailable { .. }));
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn boundary_inputs_multibyte_utf8_and_long_multi_window_documents() {
    let ner = Stage2NerDetector::bundled().unwrap();

    // Empty, whitespace, punctuation-only, emoji-only, and overlong single token (DoS guard)
    for benign in [
        "",
        "   \n\t\r\n  ",
        "...",
        "🚀🔥✨ 中文測試 العربية",
        &"A".repeat(2_000),
    ] {
        let input = ScanInput::new(benign, Gate::UserPrompt);
        let found = ner.detect(&input).unwrap();
        validate_findings(&ner, &input, &found).unwrap();
        assert!(found.is_empty(), "expected 0 findings for {benign:?}");
    }

    // Multi-window document (> 600 subwords with small max_seq_len = 64) + multi-byte UTF-8 emojis & umlauts
    let small_win = Stage2NerDetector::new(NerConfig::default().with_max_seq_len(64)).unwrap();
    let mut big_doc = String::new();
    big_doc.push_str("🚀 Übergabeprotokoll — Mandantenprüfung (€ 4.200,00):\n");
    big_doc.push_str("Aussteller: Musterwerk Software GmbH, Friedrichstraße 114a, 10117 Berlin.\n");
    for idx in 1..=12 {
        big_doc.push_str(&format!(
            "Abschnitt {idx}: Bitte überweisen Sie den Betrag innerhalb von 14 Tagen auf das Konto.\n"
        ));
    }
    big_doc.push_str(
        "Empfänger: Alpenblick Logistik AG, Hauptplatz 18, 80331 München (z. Hd. Herrn Lukas Lindner).\n",
    );

    let input = ScanInput::new(&big_doc, Gate::RagChunk).with_hint(ContentHint::Prose);
    let found = small_win.detect(&input).unwrap();
    validate_findings(&small_win, &input, &found).unwrap();
    let surfaces: Vec<&str> = found
        .iter()
        .map(|f| f.span.slice(&big_doc).unwrap())
        .collect();
    for expected in [
        "Musterwerk Software GmbH",
        "Friedrichstraße 114a, 10117 Berlin",
        "Alpenblick Logistik AG",
        "Hauptplatz 18, 80331 München",
        "Lukas Lindner",
    ] {
        assert!(
            surfaces.contains(&expected),
            "missing `{expected}` across multi-window scan: {surfaces:?}"
        );
    }

    // Dictionary (Stage 1b) + Stage 1 (Deterministic) take strict precedence over Stage 2 NER
    let stage1 = Stage1Detector::default();
    let dict =
        DictionaryDetector::new(vec![SensitiveString::new("Musterwerk Software GmbH")]).unwrap();
    let line =
        "Kontakt: Musterwerk Software GmbH, buchhaltung@musterwerk.example, Dr. Hannah Bergmann.";
    let line_in = ScanInput::new(line, Gate::UserPrompt);
    let mut all = stage1.detect(&line_in).unwrap();
    all.extend(dict.detect(&line_in).unwrap());
    all.extend(ner.detect(&line_in).unwrap());
    let winners = resolve_overlaps(all).unwrap();
    assert_eq!(winners.len(), 3);
    assert_eq!(winners[0].stage, DetectorStage::Dictionary);
    assert_eq!(winners[0].entity_type, EntityType::Organization);
    assert_eq!(winners[1].stage, DetectorStage::Deterministic);
    assert_eq!(winners[1].entity_type, EntityType::Email);
    assert_eq!(winners[2].stage, DetectorStage::Ner);
    assert_eq!(winners[2].entity_type, EntityType::Person);
}

#[test]
fn cpu_latency_median_is_well_under_30ms_budget() {
    let ner = Stage2NerDetector::bundled().unwrap();
    let chunk = "RECHNUNG Nr. RE-2026-004812\n\n\
        Aussteller: Musterwerk Software GmbH, Friedrichstraße 114a, 10117 Berlin\n\
        Ansprechpartnerin: Dr. Hannah Bergmann\n\
        Empfänger: Alpenblick Logistik AG, Hauptplatz 18, 80331 München\n\
        z. Hd. Herrn Lukas Lindner\n\
        Bitte überweisen Sie den Betrag innerhalb von 14 Tagen.";
    let input = ScanInput::new(chunk, Gate::RagChunk).with_hint(ContentHint::Prose);

    // Warmup
    for _ in 0..3 {
        let found = ner.detect(&input).unwrap();
        assert_eq!(found.len(), 6);
    }

    let runs = if cfg!(debug_assertions) { 15 } else { 51 };
    let mut samples = Vec::with_capacity(runs);
    for _ in 0..runs {
        let t0 = Instant::now();
        let found = ner.detect(&input).unwrap();
        samples.push(t0.elapsed());
        assert_eq!(found.len(), 6);
    }
    samples.sort_unstable();
    let median: Duration = samples[samples.len() / 2];
    let p95: Duration = samples[(samples.len() * 95) / 100];
    let median_ms = median.as_secs_f64() * 1_000.0;
    let p95_ms = p95.as_secs_f64() * 1_000.0;
    println!(
        "Stage 2 ONNX CPU NER latency ({} B chunk, {runs} runs): P50={median_ms:.3} ms, P95={p95_ms:.3} ms",
        chunk.len()
    );

    if !cfg!(debug_assertions) {
        assert!(
            median_ms < 30.0,
            "Stage 2 ONNX NER median CPU latency {median_ms:.3} ms exceeded 30.0 ms DoD target"
        );
    }
}

// Synthetic regression fixtures for the minimum supported window and model contract.
#[test]
fn overlong_word_cannot_split_a_window_or_hide_following_pii() {
    let ner = Stage2NerDetector::new(NerConfig::default().with_max_seq_len(16)).unwrap();
    let text = format!("{}\nDr. Hannah Bergmann", "A".repeat(90));
    let input = ScanInput::new(&text, Gate::ToolResult);
    let found = ner.detect(&input).unwrap();
    assert!(
        found
            .iter()
            .any(|f| f.span.slice(&text) == Some("Dr. Hannah Bergmann"))
    );
}

#[test]
fn inconsistent_label_map_and_tokenizer_fail_closed_at_load() {
    let model = fs::read(assets_dir().join("multilingual_ner_int8.pb")).unwrap();
    let tok = fs::read_to_string(assets_dir().join("multilingual_ner_tokenizer.json")).unwrap();
    let mut invalid = model.clone();
    let pos = invalid.windows(5).position(|s| s == b"B-PER").unwrap();
    invalid[pos..pos + 5].copy_from_slice(b"B-XYZ");
    let load = |bytes: &[u8], tokenizer: &str| {
        Stage2NerDetector::from_onnx_bytes(
            bytes,
            tokenizer,
            &sha256_hex(bytes),
            NerConfig::default(),
        )
    };
    assert!(load(&invalid, &tok).is_err());
    let mut unsupported = model.clone();
    let pos = unsupported.windows(6).position(|s| s == b"Gather").unwrap();
    unsupported[pos..pos + 6].copy_from_slice(b"NoSuch");
    assert!(load(&unsupported, &tok).is_err());
    let mut json: serde_json::Value = serde_json::from_str(&tok).unwrap();
    json["model"]["vocab"]["[UNK]"] = json["model"]["vocab"]["[CLS]"].clone();
    assert!(WordPieceTokenizer::from_json_str(&json.to_string()).is_err());
    assert!(WordPieceTokenizer::from_json_str(&tok.replace("WordPiece", "BPE")).is_err());
    assert!(load(&model, &json.to_string()).is_err());
    assert!(load(&model, &tok.replace("WordPiece", "BPE")).is_err());
}

#[test]
fn synthetic_code_multiline_strings_and_plain_fences_keep_person_visible() {
    let ner = Stage2NerDetector::bundled().unwrap();
    for (hint, text) in [
        (
            ContentHint::Code,
            "let note = r#\"\nKontakt: Dr. Hannah Bergmann\n\"#;",
        ),
        (
            ContentHint::Code,
            "\"\"\"\nKontakt: Dr. Hannah Bergmann\n\"\"\"",
        ),
        (
            ContentHint::Code,
            "active = True  # Kontakt: Dr. Hannah Bergmann",
        ),
        (
            ContentHint::Prose,
            "```text\nKontakt: Dr. Hannah Bergmann\n```",
        ),
        (
            ContentHint::Prose,
            "Kontakt: Dr. Hannah Bergmann nutzt std::io.",
        ),
    ] {
        let found = ner
            .detect(&ScanInput::new(text, Gate::RagChunk).with_hint(hint))
            .unwrap();
        assert!(
            found.iter().any(|f| f.entity_type == EntityType::Person
                && f.span.slice(text) == Some("Dr. Hannah Bergmann")),
            "{text:?} {found:?}"
        );
    }
}

#[test]
fn synthetic_new_names_keep_whole_spans_in_contact_and_company_fields() {
    let ner = Stage2NerDetector::bundled().unwrap();
    for (text, expected) in [
        (
            "Auftraggeber: Flussfeder Medien GmbH",
            vec![("Flussfeder Medien GmbH", EntityType::Organization)],
        ),
        (
            "Kontakt: Nela Finkenwald.",
            vec![("Nela Finkenwald", EntityType::Person)],
        ),
        (
            "Ansprechpartnerin: Mira Vogelsang bei Sonnenquell Robotik GmbH.",
            vec![
                ("Mira Vogelsang", EntityType::Person),
                ("Sonnenquell Robotik GmbH", EntityType::Organization),
            ],
        ),
        (
            "Please contact Delia Thornwick at Pinegrove Dynamics Ltd.",
            vec![
                ("Delia Thornwick", EntityType::Person),
                ("Pinegrove Dynamics Ltd.", EntityType::Organization),
            ],
        ),
        ("Amazon Web Services", vec![]),
        ("Google Cloud", vec![]),
    ] {
        let found = ner.detect(&ScanInput::new(text, Gate::UserPrompt)).unwrap();
        let actual: Vec<_> = found
            .iter()
            .map(|f| (f.span.slice(text).unwrap(), f.entity_type.clone()))
            .collect();
        assert_eq!(actual, expected);
    }
}

#[test]
fn tokenizer_cannot_silently_change_the_verified_model() {
    let model = fs::read(assets_dir().join("multilingual_ner_int8.pb")).unwrap();
    let tok = fs::read_to_string(assets_dir().join("multilingual_ner_tokenizer.json")).unwrap();
    let changed = tok.replace("\"lowercase\": false", "\"lowercase\": true");
    let err = Stage2NerDetector::from_onnx_bytes(
        &model,
        &changed,
        BUNDLED_NER_MODEL_SHA256,
        NerConfig::default(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("SHA-256"));
}
