//! Offline release benchmarks. All inputs are synthetic fixtures.
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::{Router, routing::post};
use localshield_core::{Detector, Gate, ScanInput, SessionId};
use localshield_detector::{Stage1Detector, Stage2NerDetector};
use localshield_proxy::Proxy;
use localshield_vault::{
    FailClosedPipeline, InMemoryVault, PipelineRequest, RulePolicyEngine, resolve_overlaps,
};

fn report(name: &str, mut samples: Vec<Duration>) {
    samples.sort_unstable();
    println!(
        "{name}: n={} median={:.3} ms p95={:.3} ms",
        samples.len(),
        samples[samples.len() / 2].as_secs_f64() * 1000.0,
        samples[(samples.len() - 1) * 95 / 100].as_secs_f64() * 1000.0
    );
}

fn fixture(file: usize) -> String {
    (0..256).map(|row| format!("pub fn offset_{file}_{row}(index: usize) -> usize {{ index.saturating_add({row}) }}\n")).collect()
}

#[tokio::test]
#[ignore = "release benchmark with loopback upstream"]
async fn agent_turns() {
    let mock = Router::new().route("/v1/messages", post(|body: String| async move {
        assert!(body.contains("<EMAIL_1>"));
        assert!(!body.contains("@example.test"));
        ([("content-type","application/json")], r#"{"type":"message","role":"assistant","content":[{"type":"text","text":"done"}]}"#)
    }));
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", socket.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(socket, mock).await.unwrap() });
    let server = Proxy::new(&url, &url).unwrap().bind(0).await.unwrap();
    let endpoint = format!("http://{}/v1/messages", server.local_addr().unwrap());
    tokio::spawn(server.serve());
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let mut messages = vec![
        serde_json::json!({"role":"user","content":"Review these files for fixture@example.test"}),
    ];
    for file in 0..6 {
        messages.push(serde_json::json!({"role":"user","content":fixture(file)}));
    }
    let mut samples = Vec::new();
    for turn in 0..22 {
        messages.push(serde_json::json!({"role":"user","content":format!("Check edge case {turn} and summarize.")}));
        let body = serde_json::json!({"model":"fixture","max_tokens":20,"system":"Review code carefully.","messages":messages}).to_string();
        let size = body.len();
        let start = Instant::now();
        let response = client
            .post(&endpoint)
            .header("content-type", "application/json")
            .header("x-api-key", "synthetic")
            .header("anthropic-version", "2023-06-01")
            .body(body)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .text()
            .await
            .unwrap();
        let elapsed = start.elapsed();
        assert!(response.contains("done"));
        if turn == 0 {
            println!("first HTTP turn ({size} B): {elapsed:?}");
        } else {
            samples.push(elapsed);
        }
        messages.push(serde_json::json!({"role":"assistant","content":"done"}));
    }
    report("HTTP follow-up", samples);
}

#[test]
#[ignore = "release CPU benchmark"]
fn detector_and_pipeline() {
    let stage1 = Stage1Detector::default();
    let stage2 = Stage2NerDetector::bundled().unwrap();
    for detector in [&stage1 as &dyn Detector, &stage2] {
        let mut fresh = Vec::new();
        let mut repeated = Vec::new();
        let stable = fixture(0);
        for file in 0..22 {
            let code = fixture(file);
            for (text, times) in [(&code, &mut fresh), (&stable, &mut repeated)] {
                let start = Instant::now();
                let found = detector
                    .detect(&ScanInput::new(text, Gate::ToolResult))
                    .unwrap();
                if file > 0 {
                    times.push(start.elapsed());
                }
                assert!(found.is_empty());
            }
        }
        report(&format!("{} unique", detector.id()), fresh);
        report(&format!("{} repeated", detector.id()), repeated);
    }
    let pipeline = FailClosedPipeline::new(
        vec![Arc::new(stage1)],
        Arc::new(RulePolicyEngine::default()),
        Arc::new(InMemoryVault::new()),
    )
    .unwrap();
    let session = SessionId::new("bench").unwrap();
    let mut overlap = Vec::new();
    let mut dense = Vec::new();
    for run in 0..11 {
        let text: String = (0..8000)
            .map(|row| format!("u{row}@example.test\n"))
            .collect::<String>()
            + &format!("batch {run}");
        let input = ScanInput::new(&text, Gate::RagChunk);
        let findings = Stage1Detector::default().detect(&input).unwrap();
        assert_eq!(findings.len(), 8000);
        let start = Instant::now();
        let resolved = resolve_overlaps(findings);
        overlap.push(start.elapsed());
        assert_eq!(resolved.len(), 8000);
        let start = Instant::now();
        let out = pipeline
            .process(&PipelineRequest::new(&session, input))
            .unwrap();
        dense.push(start.elapsed());
        assert_eq!(out.audit_findings.len(), 8000);
        assert!(out.redacted_text.starts_with("<EMAIL_1>\n"));
        assert!(!out.redacted_text.contains('@'));
    }
    report("resolve 8000", overlap);
    report("pipeline 8000", dense);
}
