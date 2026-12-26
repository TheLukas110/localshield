//! P1.6 Empirical Benchmark & Validation Suite (100% offline, CPU-only, synthetic fixtures).
//!
//! Covers all verification dimensions from `HANDOFF.md` §6 (P1.6 / Phase 1 DoD) and §7:
//! 1. Precision / Recall / F1 per DACH & secret category across the full P0.3 gold corpus
//!    (including Wavect regression breakdown and zero-FP verification on `false_positives.json`).
//! 2. Latency distribution (P50 / P95 / P99 / Max) for Stage 1 detector, 50 KiB payload,
//!    full `FailClosedPipeline`, and end-to-end loopback HTTP proxy (JSON + SSE).
//! 3. Realistic multi-turn coding-agent sessions (Claude Code `/v1/messages` and
//!    OpenAI Codex `/v1/responses` + `/v1/chat/completions`) + CLI binary smoke test.
//! 4. Fail-Closed chaos matrix proving 0 upstream requests and 0 leaked bytes under faults.
#![cfg(test)]

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use localshield_audit::verify_file;
use localshield_cli::args::StartOptions;
use localshield_cli::start::start_bound;
use localshield_core::{
    Action, AuditError, AuditEvent, AuditSink, ContentHint, Detector, DetectorError, DetectorStage,
    EntityType, Finding, Gate, PolicyEngine, ScanInput, SensitiveString, SessionId, Span,
    validate_findings,
};
use localshield_detector::Stage1Detector;
use localshield_proxy::Proxy;
use localshield_vault::{
    FailClosedPipeline, InMemoryVault, PipelineRequest, PolicyPreset, RulePolicyEngine,
    StageBudgets,
};
use reqwest::Client;
use serde::Deserialize;
use serde_json::Value;
use tokio::net::TcpListener;

const BIN: &str = env!("CARGO_BIN_EXE_localshield");

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "localshield-p16-bench-{}-{id}-{label}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn corpus_dir() -> PathBuf {
    repo_root().join("testdata/dach-corpus")
}

fn protocol_fixture(rel: &str) -> String {
    let path = repo_root().join("testdata/protocols").join(rel);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()))
}

// ---------------------------------------------------------------------------
// Corpus schema helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct CorpusSuite {
    suite: String,
    cases: Vec<CorpusCase>,
}

#[derive(Debug, Deserialize)]
struct CorpusCase {
    gate: Gate,
    content_hint: String,
    tags: Vec<String>,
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

fn parse_hint(hint: &str) -> ContentHint {
    match hint {
        "code" => ContentHint::Code,
        "prose" => ContentHint::Prose,
        "structured" => ContentHint::Structured,
        "unknown" => ContentHint::Unknown,
        other => panic!("unexpected content_hint {other}"),
    }
}

fn resolve_nth_span(text: &str, needle: &str, occurrence: usize) -> Span {
    let matches: Vec<(usize, &str)> = text.match_indices(needle).collect();
    assert!(
        occurrence < matches.len(),
        "needle {needle:?} (occurrence {occurrence}) not found"
    );
    let start = matches[occurrence].0;
    Span::within(text, start, start + needle.len()).unwrap()
}

// ---------------------------------------------------------------------------
// Metrics helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone, Copy)]
struct CategoryCounts {
    tp: usize,
    fp: usize,
    fn_count: usize,
}

impl CategoryCounts {
    fn precision(self) -> f64 {
        let denom = self.tp + self.fp;
        if denom == 0 {
            1.0
        } else {
            self.tp as f64 / denom as f64
        }
    }

    fn recall(self) -> f64 {
        let denom = self.tp + self.fn_count;
        if denom == 0 {
            1.0
        } else {
            self.tp as f64 / denom as f64
        }
    }

    fn f1(self) -> f64 {
        let p = self.precision();
        let r = self.recall();
        if p + r == 0.0 {
            0.0
        } else {
            2.0 * p * r / (p + r)
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct LatencyStats {
    samples: usize,
    p50_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    max_ms: f64,
}

fn compute_latency_stats(mut durations: Vec<Duration>) -> LatencyStats {
    assert!(!durations.is_empty(), "need at least one duration sample");
    durations.sort_unstable();
    let percentile = |p: f64| -> f64 {
        let idx = (((durations.len() - 1) as f64) * p).round() as usize;
        durations[idx.min(durations.len() - 1)].as_secs_f64() * 1_000.0
    };
    LatencyStats {
        samples: durations.len(),
        p50_ms: percentile(0.50),
        p95_ms: percentile(0.95),
        p99_ms: percentile(0.99),
        max_ms: durations[durations.len() - 1].as_secs_f64() * 1_000.0,
    }
}

fn build_50kib_synthetic_payload(samples: &[&str]) -> String {
    let mut seed = String::new();
    for rel in samples {
        let content = fs::read_to_string(corpus_dir().join(rel)).unwrap();
        seed.push_str(&content);
        seed.push('\n');
    }
    let mut out = String::with_capacity(55 * 1024);
    while out.len() < 51_200 {
        out.push_str(&seed);
    }
    assert!(out.len() >= 51_200);
    out
}

// ---------------------------------------------------------------------------
// 1. Gold-Corpus Precision / Recall / F1 Benchmark
// ---------------------------------------------------------------------------

#[test]
fn benchmark_gold_corpus_precision_recall_per_category() {
    let detector = Stage1Detector::default();
    let policy = RulePolicyEngine::default();
    let suite_files = [
        "wavect_regression.json",
        "business_docs.json",
        "secrets.json",
        "false_positives.json",
    ];

    let mut by_entity: BTreeMap<String, CategoryCounts> = BTreeMap::new();
    let mut by_wavect: BTreeMap<&'static str, CategoryCounts> = BTreeMap::new();
    let mut stage2_deferred_count = 0usize;
    let mut total_cases = 0usize;
    let mut false_positive_cases = 0usize;
    let mut false_positive_alerts = 0usize;

    for file in suite_files {
        let suite = load_suite(file);
        for case in &suite.cases {
            total_cases += 1;
            if suite.suite == "false_positives" {
                false_positive_cases += 1;
            }
            let input =
                ScanInput::new(&case.text, case.gate).with_hint(parse_hint(&case.content_hint));
            let actual_raw = detector.detect(&input).unwrap();
            validate_findings(&detector, &input, &actual_raw).unwrap();

            // Apply policy engine so policy-allowlisted entities are evaluated end-to-end.
            let mut actual_set: BTreeSet<(usize, usize, String, String)> = BTreeSet::new();
            for f in &actual_raw {
                let action = policy.decide(f, case.gate).unwrap();
                if action != Action::Allow {
                    actual_set.insert((
                        f.span.start(),
                        f.span.end(),
                        f.entity_type.tag().to_owned(),
                        f.normalized.expose().to_owned(),
                    ));
                }
            }

            if suite.suite == "false_positives" {
                false_positive_alerts += actual_set.len();
            }

            let mut expected_set: BTreeSet<(usize, usize, String, String)> = BTreeSet::new();
            for exp in &case.expected {
                if exp.stage != DetectorStage::Deterministic {
                    stage2_deferred_count += 1;
                    continue;
                }
                let span = resolve_nth_span(&case.text, &exp.raw, exp.occurrence);
                expected_set.insert((
                    span.start(),
                    span.end(),
                    exp.entity_type.tag().to_owned(),
                    exp.normalized.clone(),
                ));
            }

            let wavect_group = if case.tags.iter().any(|t| t == "es")
                && case.tags.iter().any(|t| t == "grouped")
            {
                Some("Wavect: Grouped ES-IBANs")
            } else if case.tags.iter().any(|t| t == "adjacent_word") {
                Some("Wavect: Adjacent-Word IBANs")
            } else if case.tags.iter().any(|t| t == "svnr_at") {
                Some("Wavect: AT-SVNR (Mod 11)")
            } else if suite.suite == "wavect_regression" && case.tags.iter().any(|t| t == "iban") {
                Some("Wavect: Other EU-IBANs (DE/AT/CH/FR/NL/IT)")
            } else {
                None
            };

            for item in &expected_set {
                let entry = by_entity.entry(item.2.clone()).or_default();
                if actual_set.contains(item) {
                    entry.tp += 1;
                    if let Some(grp) = wavect_group {
                        by_wavect.entry(grp).or_default().tp += 1;
                    }
                } else {
                    entry.fn_count += 1;
                    if let Some(grp) = wavect_group {
                        by_wavect.entry(grp).or_default().fn_count += 1;
                    }
                }
            }

            for item in &actual_set {
                if !expected_set.contains(item) {
                    by_entity.entry(item.2.clone()).or_default().fp += 1;
                    if let Some(grp) = wavect_group {
                        by_wavect.entry(grp).or_default().fp += 1;
                    }
                }
            }
        }
    }

    let mut total = CategoryCounts::default();
    println!("\n=== P1.6 GOLD-CORPUS PRECISION / RECALL / F1 (STAGE 1 DETERMINISTIC) ===");
    println!("| EntityType | TP | FP | FN | Precision | Recall | F1 |");
    println!("|---|---:|---:|---:|---:|---:|---:|");
    for (tag, c) in &by_entity {
        total.tp += c.tp;
        total.fp += c.fp;
        total.fn_count += c.fn_count;
        println!(
            "| `{tag}` | {} | {} | {} | {:.2}% | {:.2}% | {:.2}% |",
            c.tp,
            c.fp,
            c.fn_count,
            c.precision() * 100.0,
            c.recall() * 100.0,
            c.f1() * 100.0,
        );
    }
    println!(
        "| **TOTAL (Stage 1)** | **{}** | **{}** | **{}** | **{:.2}%** | **{:.2}%** | **{:.2}%** |",
        total.tp,
        total.fp,
        total.fn_count,
        total.precision() * 100.0,
        total.recall() * 100.0,
        total.f1() * 100.0,
    );

    println!("\n=== P1.6 WAVECT REGRESSION BREAKDOWN ===");
    println!("| Subgroup | TP | FP | FN | Recall |");
    println!("|---|---:|---:|---:|---:|");
    for (grp, c) in &by_wavect {
        println!(
            "| {grp} | {} | {} | {} | {:.2}% |",
            c.tp,
            c.fp,
            c.fn_count,
            c.recall() * 100.0,
        );
    }
    println!(
        "Cases evaluated: {total_cases} (incl. {false_positive_cases} negative/FP cases, FP alerts={false_positive_alerts}; Stage-2 NER annotations deferred to P2.2: {stage2_deferred_count})"
    );

    // Strict assertions (no weakening!)
    assert_eq!(total_cases, 53, "expected full 53-case gold corpus");
    assert_eq!(false_positive_cases, 12, "expected 12 false-positive cases");
    assert_eq!(false_positive_alerts, 0, "must have 0 false positives");
    assert_eq!(total.fp, 0, "Stage 1 FP must be 0");
    assert_eq!(total.fn_count, 0, "Stage 1 FN must be 0");
    assert_eq!(total.tp, 118, "expected all 118 Stage 1 gold findings");
    assert_eq!(by_entity.len(), 17, "all 17 Stage 1 entity types covered");
    for (grp, c) in &by_wavect {
        assert_eq!(c.fn_count, 0, "Wavect regression failure in {grp}");
        assert_eq!(c.fp, 0, "Wavect false positive in {grp}");
    }
}

// ---------------------------------------------------------------------------
// 2. Latency Benchmark (P50 / P95 / P99, CPU-only, offline)
// ---------------------------------------------------------------------------

async fn spawn_fast_mock(content_type: &'static str, body: &'static str) -> String {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new().fallback(move |req: Request| async move {
        let _ = to_bytes(req.into_body(), 8 * 1024 * 1024).await.unwrap();
        (
            StatusCode::OK,
            [("content-type", content_type)],
            Body::from(body),
        )
            .into_response()
    });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    origin
}

#[tokio::test]
async fn benchmark_latency_p50_p95_p99() {
    let detector = Stage1Detector::default();

    // 2a. Stage 1 detector across all 53 gold-corpus cases (20 passes = 1060 samples)
    let suites: Vec<CorpusCase> = [
        "wavect_regression.json",
        "business_docs.json",
        "secrets.json",
        "false_positives.json",
    ]
    .into_iter()
    .flat_map(|f| load_suite(f).cases)
    .collect();

    // Warmup
    for case in &suites {
        let input = ScanInput::new(&case.text, case.gate).with_hint(parse_hint(&case.content_hint));
        let _ = detector.detect(&input).unwrap();
    }
    let mut corpus_samples = Vec::with_capacity(suites.len() * 20);
    for _ in 0..20 {
        for case in &suites {
            let input =
                ScanInput::new(&case.text, case.gate).with_hint(parse_hint(&case.content_hint));
            let t0 = Instant::now();
            let findings = detector.detect(&input).unwrap();
            corpus_samples.push(t0.elapsed());
            std::hint::black_box(findings);
        }
    }
    let corpus_stats = compute_latency_stats(corpus_samples);

    // 2b. Stage 1 detector on 50 KiB synthetic DACH + log payload (101 iterations)
    let payload_50k = build_50kib_synthetic_payload(&[
        "samples/sample_prod.log",
        "samples/sample_rechnung.txt",
        "samples/sample_claude_md.md",
    ]);
    let payload_50k_bytes = payload_50k.len();
    for _ in 0..5 {
        let input = ScanInput::new(&payload_50k, Gate::RagChunk).with_hint(ContentHint::Prose);
        let _ = detector.detect(&input).unwrap();
    }
    let mut stage1_50k_samples = Vec::with_capacity(101);
    for _ in 0..101 {
        let input = ScanInput::new(&payload_50k, Gate::RagChunk).with_hint(ContentHint::Prose);
        let t0 = Instant::now();
        let findings = detector.detect(&input).unwrap();
        stage1_50k_samples.push(t0.elapsed());
        assert!(!findings.is_empty());
    }
    let stage1_50k_stats = compute_latency_stats(stage1_50k_samples);

    // 2c. Full FailClosedPipeline (Stage 1 + Policy + Vault, no disk) on typical prompt & 50 KiB
    let pipeline = FailClosedPipeline::new(
        vec![Arc::new(Stage1Detector::default())],
        Arc::new(RulePolicyEngine::default()),
        Arc::new(InMemoryVault::new()),
    )
    .unwrap();
    let session = SessionId::new("bench-pipeline").unwrap();
    let typical_prompt =
        fs::read_to_string(corpus_dir().join("samples/sample_rechnung.txt")).unwrap();
    for _ in 0..5 {
        let req = PipelineRequest::new(
            &session,
            ScanInput::new(&typical_prompt, Gate::UserPrompt).with_hint(ContentHint::Prose),
        );
        let _ = pipeline.redact_if_needed(&req).unwrap();
    }
    let mut pipeline_typ_samples = Vec::with_capacity(101);
    for _ in 0..101 {
        let req = PipelineRequest::new(
            &session,
            ScanInput::new(&typical_prompt, Gate::UserPrompt).with_hint(ContentHint::Prose),
        );
        let t0 = Instant::now();
        let out = pipeline.redact_if_needed(&req).unwrap().unwrap();
        pipeline_typ_samples.push(t0.elapsed());
        assert!(out.expose().contains("<IBAN_1>"));
    }
    let pipeline_typ_stats = compute_latency_stats(pipeline_typ_samples);

    // 50 KiB PII-rich DACH document payload (no hard secrets, so full Vault redaction runs)
    let payload_50k_pii = build_50kib_synthetic_payload(&[
        "samples/sample_rechnung.txt",
        "samples/sample_claude_md.md",
    ]);
    let payload_50k_pii_bytes = payload_50k_pii.len();
    let mut pipeline_50k_samples = Vec::with_capacity(51);
    for _ in 0..51 {
        let req = PipelineRequest::new(
            &session,
            ScanInput::new(&payload_50k_pii, Gate::RagChunk).with_hint(ContentHint::Prose),
        );
        let t0 = Instant::now();
        let out = pipeline.redact_if_needed(&req).unwrap().unwrap();
        pipeline_50k_samples.push(t0.elapsed());
        assert!(out.expose().contains("<IBAN_1>"));
    }
    let pipeline_50k_stats = compute_latency_stats(pipeline_50k_samples);

    // 2d. Loopback HTTP Proxy roundtrip (Anthropic SSE & OpenAI Responses SSE)
    let anthropic_sse: &'static str = Box::leak(
        protocol_fixture("anthropic/messages_sse_text_and_tool_use.sse").into_boxed_str(),
    );
    let openai_sse: &'static str =
        Box::leak(protocol_fixture("openai/responses_sse_stream.sse").into_boxed_str());
    let anthropic_req = protocol_fixture("anthropic/messages_request_all_gates.json");
    let openai_req = protocol_fixture("openai/responses_request.json");

    let mock_anthropic = spawn_fast_mock("text/event-stream", anthropic_sse).await;
    let mock_openai = spawn_fast_mock("text/event-stream", openai_sse).await;

    let server = Proxy::new(&mock_anthropic, &mock_openai)
        .unwrap()
        .bind(0)
        .await
        .unwrap();
    let proxy_addr = format!("http://{}", server.local_addr().unwrap());
    tokio::spawn(server.serve());

    let client = Client::builder().no_proxy().build().unwrap();

    // Warmup
    for _ in 0..3 {
        let resp = client
            .post(format!("{proxy_addr}/v1/messages"))
            .header("content-type", "application/json")
            .header("x-api-key", "synthetic")
            .header("anthropic-version", "2023-06-01")
            .body(anthropic_req.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = resp.text().await.unwrap();
    }

    let mut http_anthropic_samples = Vec::with_capacity(31);
    for _ in 0..31 {
        let t0 = Instant::now();
        let resp = client
            .post(format!("{proxy_addr}/v1/messages"))
            .header("content-type", "application/json")
            .header("x-api-key", "synthetic")
            .header("anthropic-version", "2023-06-01")
            .body(anthropic_req.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.text().await.unwrap();
        http_anthropic_samples.push(t0.elapsed());
        assert!(body.contains("DE89 3704 0044 0532 0130 00"));
    }
    let http_anthropic_stats = compute_latency_stats(http_anthropic_samples);

    let mut http_openai_samples = Vec::with_capacity(31);
    for _ in 0..31 {
        let t0 = Instant::now();
        let resp = client
            .post(format!("{proxy_addr}/v1/responses"))
            .header("content-type", "application/json")
            .header("authorization", "Bearer synthetic")
            .body(openai_req.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.text().await.unwrap();
        http_openai_samples.push(t0.elapsed());
        assert!(body.contains("86 095 742 719"));
    }
    let http_openai_stats = compute_latency_stats(http_openai_samples);

    println!("\n=== P1.6 LATENCY BENCHMARK (CPU-ONLY, OFFLINE) ===");
    println!(
        "Build profile: {}",
        if cfg!(debug_assertions) {
            "debug (unoptimized)"
        } else {
            "release (optimized)"
        }
    );
    println!("| Benchmark | Samples | P50 (ms) | P95 (ms) | P99 (ms) | Max (ms) | Target |");
    println!("|---|---:|---:|---:|---:|---:|---|");
    for (name, st, target) in [
        (
            "Stage 1 Detector (Gold Corpus, 53 cases)",
            corpus_stats,
            "< 1 ms",
        ),
        (
            &format!("Stage 1 Detector ({payload_50k_bytes} B / 50+ KiB DACH+Log)"),
            stage1_50k_stats,
            "< 5.0 ms (HANDOFF §7)",
        ),
        (
            "FailClosedPipeline (Typical DACH Invoice ~1 KiB)",
            pipeline_typ_stats,
            "< 5.0 ms",
        ),
        (
            &format!("FailClosedPipeline ({payload_50k_pii_bytes} B / 50+ KiB DACH PII)"),
            pipeline_50k_stats,
            "< 10.0 ms",
        ),
        (
            "Loopback HTTP Proxy + SSE Rehydration (/v1/messages)",
            http_anthropic_stats,
            "interactive",
        ),
        (
            "Loopback HTTP Proxy + SSE Rehydration (/v1/responses)",
            http_openai_stats,
            "interactive",
        ),
    ] {
        println!(
            "| {name} | {} | {:.3} | {:.3} | {:.3} | {:.3} | {target} |",
            st.samples, st.p50_ms, st.p95_ms, st.p99_ms, st.max_ms
        );
    }

    // Strict Section 7 performance gate in release builds.
    if !cfg!(debug_assertions) {
        assert!(
            stage1_50k_stats.p50_ms < 5.0,
            "Stage 1 50 KiB P50 latency {:.3} ms exceeded 5.0 ms target",
            stage1_50k_stats.p50_ms
        );
        assert!(
            stage1_50k_stats.p95_ms < 5.0,
            "Stage 1 50 KiB P95 latency {:.3} ms exceeded 5.0 ms target",
            stage1_50k_stats.p95_ms
        );
    }
}

// ---------------------------------------------------------------------------
// 3. Coding-Agent Multi-Turn Sessions (Claude Code & Codex) + CLI Smoke Test
// ---------------------------------------------------------------------------

struct RecordedRequest {
    path: String,
    body: String,
}

async fn spawn_recording_mock(
    anthropic_sse: &'static str,
    openai_responses_sse: &'static str,
    openai_chat_sse: &'static str,
) -> (String, Arc<Mutex<Vec<RecordedRequest>>>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let log = recorded.clone();
    let app = Router::new().fallback(move |req: Request| {
        let log = log.clone();
        async move {
            let path = req.uri().path().to_owned();
            let raw = to_bytes(req.into_body(), 8 * 1024 * 1024).await.unwrap();
            let body_str = String::from_utf8(raw.to_vec()).unwrap();
            log.lock().unwrap().push(RecordedRequest {
                path: path.clone(),
                body: body_str,
            });
            let reply: &'static str = match path.as_str() {
                "/v1/messages" => anthropic_sse,
                "/v1/responses" => openai_responses_sse,
                "/v1/chat/completions" => openai_chat_sse,
                _ => panic!("unexpected path {path}"),
            };
            (
                StatusCode::OK,
                [("content-type", "text/event-stream")],
                Body::from(reply),
            )
                .into_response()
        }
    });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (origin, recorded)
}

fn extract_anthropic_tool_json(sse_body: &str) -> Value {
    let mut joined = String::new();
    for line in sse_body.lines() {
        if let Some(data) = line.strip_prefix("data: ")
            && let Ok(v) = serde_json::from_str::<Value>(data)
            && v.get("type").and_then(Value::as_str) == Some("content_block_delta")
            && v.pointer("/delta/type").and_then(Value::as_str) == Some("input_json_delta")
            && let Some(part) = v.pointer("/delta/partial_json").and_then(Value::as_str)
        {
            joined.push_str(part);
        }
    }
    serde_json::from_str(&joined).unwrap_or_else(|e| panic!("invalid tool JSON {joined:?}: {e}"))
}

fn extract_openai_responses_tool_json(sse_body: &str) -> Value {
    let mut joined = String::new();
    for line in sse_body.lines() {
        if let Some(data) = line.strip_prefix("data: ")
            && let Ok(v) = serde_json::from_str::<Value>(data)
            && v.get("type").and_then(Value::as_str)
                == Some("response.function_call_arguments.delta")
            && let Some(part) = v.get("delta").and_then(Value::as_str)
        {
            joined.push_str(part);
        }
    }
    serde_json::from_str(&joined)
        .unwrap_or_else(|e| panic!("invalid responses tool JSON {joined:?}: {e}"))
}

fn extract_openai_chat_tool_json(sse_body: &str) -> Value {
    let mut joined = String::new();
    for line in sse_body.lines() {
        if let Some(data) = line.strip_prefix("data: ")
            && data != "[DONE]"
            && let Ok(v) = serde_json::from_str::<Value>(data)
            && let Some(part) = v
                .pointer("/choices/0/delta/tool_calls/0/function/arguments")
                .and_then(Value::as_str)
        {
            joined.push_str(part);
        }
    }
    serde_json::from_str(&joined)
        .unwrap_or_else(|e| panic!("invalid chat tool JSON {joined:?}: {e}"))
}

#[tokio::test]
async fn benchmark_coding_agent_sessions_claude_code_and_codex() {
    let dir = temp_dir("coding-agent-sessions");
    let audit_log = dir.join("session-audit.jsonl");
    let export_md = dir.join("compliance-receipt.md");

    let anthropic_sse: &'static str = Box::leak(
        protocol_fixture("anthropic/messages_sse_text_and_tool_use.sse").into_boxed_str(),
    );
    let openai_resp_sse: &'static str =
        Box::leak(protocol_fixture("openai/responses_sse_stream.sse").into_boxed_str());
    let openai_chat_sse: &'static str =
        Box::leak(protocol_fixture("openai/chat_completions_sse_tool_calls.sse").into_boxed_str());

    let (mock_origin, recorded) =
        spawn_recording_mock(anthropic_sse, openai_resp_sse, openai_chat_sse).await;

    let bound = start_bound(&StartOptions {
        bind: "127.0.0.1".into(),
        port: 0,
        anthropic_upstream: mock_origin.clone(),
        openai_upstream: mock_origin.clone(),
        preset: Some(PolicyPreset::DevStrict),
        audit_log: Some(audit_log.clone()),
        session_id: "p16-smoke-session".into(),
        quiet: true,
        ..StartOptions::default()
    })
    .await
    .unwrap();
    assert_eq!(bound.addr.ip(), Ipv4Addr::LOCALHOST);
    let proxy_origin = format!("http://{}", bound.addr);
    let _server_task = tokio::spawn(bound.server.serve());

    let client = Client::builder().no_proxy().build().unwrap();

    // --- Session A: Claude Code (/v1/messages) ---
    let all_gates_req = protocol_fixture("anthropic/messages_request_all_gates.json");
    let blocked_req = protocol_fixture("anthropic/messages_request_blocked_secret.json");

    // Turn 1: Full 5-gate request + 1-byte chunked SSE response
    let r1 = client
        .post(format!("{proxy_origin}/v1/messages"))
        .header("content-type", "application/json")
        .header("x-api-key", "synthetic")
        .header("anthropic-version", "2023-06-01")
        .body(all_gates_req.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    let r1_body = r1.text().await.unwrap();
    assert!(r1_body.contains("DE89 3704 0044 0532 0130 00"));
    let claude_tool_json = extract_anthropic_tool_json(&r1_body);
    assert_eq!(
        claude_tool_json.get("iban").and_then(Value::as_str),
        Some("DE89 3704 0044 0532 0130 00")
    );

    // Turn 2: Same IBAN in system + user must reuse exact same placeholder (Prompt-Cache stability)
    let turn2_req = r#"{"model":"claude-sonnet-4-5-20250929","max_tokens":256,"stream":true,"system":[{"type":"text","text":"CLAUDE.md: IBAN DE89 3704 0044 0532 0130 00","cache_control":{"type":"ephemeral"}}],"messages":[{"role":"user","content":"Nochmals zur IBAN DE89 3704 0044 0532 0130 00."}]}"#;
    let r2 = client
        .post(format!("{proxy_origin}/v1/messages"))
        .header("content-type", "application/json")
        .header("x-api-key", "synthetic")
        .header("anthropic-version", "2023-06-01")
        .body(turn2_req)
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);
    let _ = r2.text().await.unwrap();

    // Turn 3: Secret in tool_result -> must be blocked 422, 0 upstream requests
    let before_block_count = recorded.lock().unwrap().len();
    let r3 = client
        .post(format!("{proxy_origin}/v1/messages"))
        .header("content-type", "application/json")
        .header("x-api-key", "synthetic")
        .header("anthropic-version", "2023-06-01")
        .body(blocked_req)
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        recorded.lock().unwrap().len(),
        before_block_count,
        "blocked Anthropic request must not reach upstream"
    );

    // --- Session B: OpenAI Codex (/v1/responses + /v1/chat/completions) ---
    let resp_req = protocol_fixture("openai/responses_request.json");
    let r4 = client
        .post(format!("{proxy_origin}/v1/responses"))
        .header("content-type", "application/json")
        .header("authorization", "Bearer synthetic")
        .body(resp_req)
        .send()
        .await
        .unwrap();
    assert_eq!(r4.status(), StatusCode::OK);
    let r4_body = r4.text().await.unwrap();
    let resp_tool_json = extract_openai_responses_tool_json(&r4_body);
    assert_eq!(
        resp_tool_json.get("steuer_id").and_then(Value::as_str),
        Some("86 095 742 719")
    );
    assert_eq!(
        resp_tool_json.get("ahv_ch").and_then(Value::as_str),
        Some("756.1234.5678.97")
    );

    let chat_req = protocol_fixture("openai/chat_completions_request.json");
    let r5 = client
        .post(format!("{proxy_origin}/v1/chat/completions"))
        .header("content-type", "application/json")
        .header("authorization", "Bearer synthetic")
        .body(chat_req)
        .send()
        .await
        .unwrap();
    assert_eq!(r5.status(), StatusCode::OK);
    let r5_body = r5.text().await.unwrap();
    let chat_tool_json = extract_openai_chat_tool_json(&r5_body);
    assert_eq!(
        chat_tool_json.get("iban").and_then(Value::as_str),
        Some("DE89 3704 0044 0532 0130 00")
    );

    // Verify 0 plaintext leaked to mock upstream across all 4 forwarded requests
    let sensitive_plaintexts = [
        "DE89 3704 0044 0532 0130 00",
        "DE123456788",
        "1237 010180",
        "k.obermaier@donauwerk.example",
        "CHE-116.281.710 MWST",
        "CH93 0076 2011 6238 5295 7",
        "86 095 742 719",
        "756.1234.5678.97",
        "+49 30 5550140",
        "AT61 1904 3002 3457 3201",
        "tobias.keller@beispiel.example",
        "sk-ant-api03-",
    ];

    let captured = recorded.lock().unwrap();
    assert_eq!(captured.len(), 4, "expected exactly 4 forwarded turns");
    for req in captured.iter() {
        for secret in &sensitive_plaintexts {
            assert!(
                !req.body.contains(secret),
                "LEAK DETECTED on {}: upstream received plaintext {secret:?}",
                req.path
            );
        }
    }
    // Verify Tor #2 (system prompt) redacted + cache_control preserved + deterministic <IBAN_1>
    assert!(captured[0].body.contains("<IBAN_1>"));
    assert!(
        captured[0]
            .body
            .contains(r#""cache_control":{"type":"ephemeral"}"#)
            || captured[0]
                .body
                .contains(r#""cache_control": { "type": "ephemeral" }"#)
    );
    assert!(captured[1].body.contains("<IBAN_1>"));
    assert!(!captured[1].body.contains("<IBAN_2>"));
    drop(captured);

    // --- CLI Binary Smoke-Test: audit verify, audit export, scan ---
    let verified = verify_file(&audit_log).unwrap();
    assert!(verified.record_count >= 5);

    let verify_cmd = Command::new(BIN)
        .args([
            "audit",
            "verify",
            "--audit-log",
            audit_log.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(verify_cmd.status.success());

    let export_cmd = Command::new(BIN)
        .args([
            "audit",
            "export",
            "--audit-log",
            audit_log.to_str().unwrap(),
            "--format",
            "markdown",
            "--output",
            export_md.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(export_cmd.status.success());

    let raw_audit = fs::read_to_string(&audit_log).unwrap();
    let raw_export = fs::read_to_string(&export_md).unwrap();
    for secret in &sensitive_plaintexts {
        assert!(
            !raw_audit.contains(secret),
            "plaintext leaked into audit JSONL: {secret:?}"
        );
        assert!(
            !raw_export.contains(secret),
            "plaintext leaked into audit export: {secret:?}"
        );
    }

    let scan_cmd = Command::new(BIN)
        .args([
            "scan",
            corpus_dir().join("samples").to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(scan_cmd.status.code(), Some(1));
    let scan_out = String::from_utf8(scan_cmd.stdout).unwrap();
    let scan_json: Value = serde_json::from_str(&scan_out).unwrap();
    assert!(
        scan_json
            .get("files_scanned")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            >= 4
    );

    println!("\n=== P1.6 CODING-AGENT SESSION SMOKE TESTS ===");
    println!(
        "- Claude Code (/v1/messages): PASS (5 gates, Tor #2 system + cache_control, SSE + tool JSON rehydration, 422 secret block)"
    );
    println!(
        "- OpenAI Codex (/v1/responses + /v1/chat/completions): PASS (instructions + tool_calls + function_call_output, SSE + tool JSON rehydration)"
    );
    println!(
        "- Audit hash-chain & CLI binary (verify/export/scan): PASS ({} hash-chained events, 0 plaintext leaks)",
        verified.record_count
    );

    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// 4. Fail-Closed Chaos & Zero-Leak Matrix
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct FailingDetector;

impl Detector for FailingDetector {
    fn id(&self) -> &str {
        "failing_detector"
    }
    fn stage(&self) -> DetectorStage {
        DetectorStage::Deterministic
    }
    fn detect(&self, _input: &ScanInput<'_>) -> Result<Vec<Finding>, DetectorError> {
        Err(DetectorError::Failed {
            detector: "failing_detector".into(),
            reason: Cow::Borrowed("injected detector failure"),
        })
    }
}

#[derive(Debug)]
struct PanickingDetector;

impl Detector for PanickingDetector {
    fn id(&self) -> &str {
        "panicking_detector"
    }
    fn stage(&self) -> DetectorStage {
        DetectorStage::Deterministic
    }
    fn detect(&self, _input: &ScanInput<'_>) -> Result<Vec<Finding>, DetectorError> {
        panic!("injected detector panic");
    }
}

#[derive(Debug)]
struct SlowDetector;

impl Detector for SlowDetector {
    fn id(&self) -> &str {
        "slow_detector"
    }
    fn stage(&self) -> DetectorStage {
        DetectorStage::Deterministic
    }
    fn detect(&self, _input: &ScanInput<'_>) -> Result<Vec<Finding>, DetectorError> {
        std::thread::sleep(Duration::from_millis(250));
        Ok(Vec::new())
    }
}

#[derive(Debug)]
struct FailingAuditSink;

impl AuditSink for FailingAuditSink {
    fn record(&self, _event: &AuditEvent) -> Result<(), AuditError> {
        Err(AuditError::Io {
            reason: Cow::Borrowed("injected disk full"),
        })
    }

    fn flush(&self) -> Result<(), AuditError> {
        Ok(())
    }
}

async fn spawn_counting_mock() -> (String, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let req_count = Arc::new(AtomicUsize::new(0));
    let byte_count = Arc::new(AtomicUsize::new(0));
    let rc = req_count.clone();
    let bc = byte_count.clone();
    let app = Router::new().fallback(move |req: Request| {
        let rc = rc.clone();
        let bc = bc.clone();
        async move {
            rc.fetch_add(1, Ordering::SeqCst);
            let raw = to_bytes(req.into_body(), 8 * 1024 * 1024).await.unwrap();
            bc.fetch_add(raw.len(), Ordering::SeqCst);
            (StatusCode::OK, "unexpected").into_response()
        }
    });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (origin, req_count, byte_count)
}

async fn start_proxy_with(proxy: Proxy) -> String {
    let server = proxy.bind(0).await.unwrap();
    let addr = server.local_addr().unwrap();
    assert_eq!(addr.ip(), Ipv4Addr::LOCALHOST);
    tokio::spawn(server.serve());
    format!("http://{addr}")
}

#[tokio::test]
async fn benchmark_fail_closed_chaos_zero_leak_matrix() {
    let (mock_origin, upstream_reqs, upstream_bytes) = spawn_counting_mock().await;
    let client = Client::builder().no_proxy().build().unwrap();
    let clean_req = r#"{"model":"claude-sonnet-4-5-20250929","max_tokens":64,"messages":[{"role":"user","content":"IBAN DE89 3704 0044 0532 0130 00"}]}"#;
    let blocked_req = protocol_fixture("anthropic/messages_request_blocked_secret.json");

    let mut results: Vec<(&'static str, StatusCode, StatusCode, usize, usize)> = Vec::new();

    // Case 1: Blocked secret (422)
    let default_proxy = start_proxy_with(Proxy::new(&mock_origin, &mock_origin).unwrap()).await;
    let r = client
        .post(format!("{default_proxy}/v1/messages"))
        .header("content-type", "application/json")
        .body(blocked_req)
        .send()
        .await
        .unwrap();
    results.push((
        "Blocked Secret (Policy Block)",
        StatusCode::UNPROCESSABLE_ENTITY,
        r.status(),
        upstream_reqs.load(Ordering::SeqCst),
        upstream_bytes.load(Ordering::SeqCst),
    ));

    // Case 2: Malformed JSON (422)
    let r = client
        .post(format!("{default_proxy}/v1/messages"))
        .header("content-type", "application/json")
        .body("{broken json")
        .send()
        .await
        .unwrap();
    results.push((
        "Malformed JSON Payload",
        StatusCode::UNPROCESSABLE_ENTITY,
        r.status(),
        upstream_reqs.load(Ordering::SeqCst),
        upstream_bytes.load(Ordering::SeqCst),
    ));

    // Case 3: Duplicate-key ambiguous JSON (422)
    let r = client
        .post(format!("{default_proxy}/v1/messages"))
        .header("content-type", "application/json")
        .body(r#"{"model":"a","model":"b","messages":[{"role":"user","content":"hi"}]}"#)
        .send()
        .await
        .unwrap();
    results.push((
        "Duplicate-Key Ambiguous JSON",
        StatusCode::UNPROCESSABLE_ENTITY,
        r.status(),
        upstream_reqs.load(Ordering::SeqCst),
        upstream_bytes.load(Ordering::SeqCst),
    ));

    // Case 4: Detector error (503)
    let p_err = FailClosedPipeline::new(
        vec![Arc::new(FailingDetector)],
        Arc::new(RulePolicyEngine::default()),
        Arc::new(InMemoryVault::new()),
    )
    .unwrap();
    let addr_err = start_proxy_with(
        Proxy::with_pipeline(
            &mock_origin,
            &mock_origin,
            SessionId::new("chaos-err").unwrap(),
            p_err,
        )
        .unwrap(),
    )
    .await;
    let r = client
        .post(format!("{addr_err}/v1/messages"))
        .header("content-type", "application/json")
        .body(clean_req)
        .send()
        .await
        .unwrap();
    results.push((
        "Injected Detector Error",
        StatusCode::SERVICE_UNAVAILABLE,
        r.status(),
        upstream_reqs.load(Ordering::SeqCst),
        upstream_bytes.load(Ordering::SeqCst),
    ));

    // Case 5: Detector panic (503)
    let p_panic = FailClosedPipeline::new(
        vec![Arc::new(PanickingDetector)],
        Arc::new(RulePolicyEngine::default()),
        Arc::new(InMemoryVault::new()),
    )
    .unwrap();
    let addr_panic = start_proxy_with(
        Proxy::with_pipeline(
            &mock_origin,
            &mock_origin,
            SessionId::new("chaos-panic").unwrap(),
            p_panic,
        )
        .unwrap(),
    )
    .await;
    let r = client
        .post(format!("{addr_panic}/v1/messages"))
        .header("content-type", "application/json")
        .body(clean_req)
        .send()
        .await
        .unwrap();
    results.push((
        "Injected Detector Panic",
        StatusCode::SERVICE_UNAVAILABLE,
        r.status(),
        upstream_reqs.load(Ordering::SeqCst),
        upstream_bytes.load(Ordering::SeqCst),
    ));

    // Case 6: Detector timeout (503)
    let budgets = StageBudgets {
        detect: Some(Duration::from_millis(25)),
        ..StageBudgets::default()
    };
    let p_timeout = FailClosedPipeline::new(
        vec![Arc::new(SlowDetector)],
        Arc::new(RulePolicyEngine::default()),
        Arc::new(InMemoryVault::new()),
    )
    .unwrap()
    .with_budgets(budgets)
    .with_hard_timeouts(true);
    let addr_timeout = start_proxy_with(
        Proxy::with_pipeline(
            &mock_origin,
            &mock_origin,
            SessionId::new("chaos-timeout").unwrap(),
            p_timeout,
        )
        .unwrap(),
    )
    .await;
    let r = client
        .post(format!("{addr_timeout}/v1/messages"))
        .header("content-type", "application/json")
        .body(clean_req)
        .send()
        .await
        .unwrap();
    results.push((
        "Injected Detector Timeout",
        StatusCode::SERVICE_UNAVAILABLE,
        r.status(),
        upstream_reqs.load(Ordering::SeqCst),
        upstream_bytes.load(Ordering::SeqCst),
    ));

    // Case 7: Audit sink failure (503)
    let p_audit = FailClosedPipeline::new(
        vec![Arc::new(Stage1Detector::default())],
        Arc::new(RulePolicyEngine::default()),
        Arc::new(InMemoryVault::new()),
    )
    .unwrap()
    .with_audit(Arc::new(FailingAuditSink));
    let addr_audit = start_proxy_with(
        Proxy::with_pipeline(
            &mock_origin,
            &mock_origin,
            SessionId::new("chaos-audit").unwrap(),
            p_audit,
        )
        .unwrap(),
    )
    .await;
    let r = client
        .post(format!("{addr_audit}/v1/messages"))
        .header("content-type", "application/json")
        .body(clean_req)
        .send()
        .await
        .unwrap();
    results.push((
        "Injected Audit Sink Failure",
        StatusCode::SERVICE_UNAVAILABLE,
        r.status(),
        upstream_reqs.load(Ordering::SeqCst),
        upstream_bytes.load(Ordering::SeqCst),
    ));

    println!("\n=== P1.6 FAIL-CLOSED CHAOS & ZERO-LEAK MATRIX ===");
    println!(
        "| Fault Scenario | Expected HTTP | Actual HTTP | Upstream Requests | Upstream Bytes |"
    );
    println!("|---|---:|---:|---:|---:|");
    for (name, expected, actual, reqs, bytes) in &results {
        println!(
            "| {name} | {} | {} | {reqs} | {bytes} |",
            expected.as_u16(),
            actual.as_u16()
        );
        assert_eq!(actual, expected, "wrong status for {name}");
        assert_eq!(*reqs, 0, "upstream received request during {name}");
        assert_eq!(*bytes, 0, "upstream received bytes during {name}");
    }

    // Touch SensitiveString to ensure zero unused import warnings if refactored
    let _ = SensitiveString::new("synthetic");
}
