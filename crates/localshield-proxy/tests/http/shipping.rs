//! Synthetic, offline provider round trips and failure diagnostics.
use super::*;

async fn json_reply(reply: reqwest::Response) -> Value {
    serde_json::from_str(&reply.text().await.unwrap()).unwrap()
}

#[tokio::test]
async fn codex_tools_round_trip_and_gate_both_directions() {
    let mock = Mock::new("application/json", r#"{"output":[{"type":"custom_tool_call","name":"apply_patch","call_id":"<EMAIL_1>","input":"Add \"<EMAIL_1>\"\n"},{"type":"local_shell_call","action":{"type":"exec","command":["echo","<EMAIL_1>"],"env":{"FOO":"<EMAIL_1>"}}}]}"#).await;
    let audit = Arc::new(Audit::default());
    let origin = start(custom(
        &mock.origin,
        pipeline(Stage1Detector::default()).with_audit(audit.clone()),
    ))
    .await;
    let initial = post(&origin, RESPONSES, &json!({"input":MAIL}).to_string())
        .send()
        .await
        .unwrap();
    let mut items = json_reply(initial).await["output"].take();
    mock.take();
    assert_eq!(items[0]["input"], format!("Add \"{MAIL}\"\n"));
    assert_eq!(items[0]["call_id"], "<EMAIL_1>");
    assert_eq!(items[1]["action"]["command"][1], MAIL);
    assert_eq!(items[1]["action"]["env"]["FOO"], MAIL);
    items[0]["call_id"] = json!("synthetic");
    for kind in ["custom_tool_call_output", "local_shell_call_output"] {
        items
            .as_array_mut()
            .unwrap()
            .push(json!({"type":kind,"output": MAIL}));
    }
    let body = json!({"input":items}).to_string();
    let reply = post(&origin, RESPONSES, &body).send().await.unwrap();
    assert_eq!(reply.status(), 200);
    assert_eq!(mock.take().body, body.replace(MAIL, "<EMAIL_1>"));
    let events = audit.0.lock().unwrap();
    assert!(events.iter().any(|e| e.gate == Gate::McpToolArgs));
    assert!(events.iter().any(|e| e.gate == Gate::ToolResult));
}

#[tokio::test]
async fn local_shell_restores_only_executable_arguments_and_rejects_bad_shapes() {
    let reply = r#"{"output":[{"type":"local_shell_call","action":{"type":"exec","command":["echo","<EMAIL_1>"],"env":{"SYNTH":"<EMAIL_1>"},"user":"<EMAIL_1>","working_directory":"<EMAIL_1>","metadata":"<EMAIL_1>"}}]}"#;
    let mock = Mock::new("application/json", reply).await;
    let origin = start(custom(&mock.origin, pipeline(Stage1Detector::default()))).await;
    let response = post(&origin, RESPONSES, &json!({"input":MAIL}).to_string())
        .send()
        .await
        .unwrap();
    let body = json_reply(response).await;
    let action = &body["output"][0]["action"];
    assert_eq!(action["user"], MAIL);
    assert_eq!(action["working_directory"], MAIL);
    assert_eq!(action["metadata"], "<EMAIL_1>");
    mock.take();
    for action in [
        json!({"command":42}),
        json!({"command":[false]}),
        json!({"command":[],"env":"invalid"}),
    ] {
        let request = json!({"input":[{"type":"local_shell_call","action":action}]});
        assert_eq!(
            post(&origin, RESPONSES, &request.to_string())
                .send()
                .await
                .unwrap()
                .status(),
            422
        );
        assert!(mock.requests.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn identity_and_empty_assistant_calls_preserve_normal_content() {
    let (listener, url) = listen().await;
    let app = Router::new().fallback(|| async {
        (
            [
                ("content-encoding", "iDeNtItY"),
                ("content-type", "application/json"),
            ],
            r#"{"choices":[]}"#,
        )
    });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let origin = start(custom(&url, pipeline(Stage1Detector::default()))).await;
    let body = r#"{"messages":[{"role":"assistant","content":"hello","tool_calls":[]}]}"#;
    for (encoding, status) in [
        ("Identity", 200),
        ("gzip", 422),
        ("identity, br", 422),
        ("zstd", 422),
    ] {
        let reply = post(&origin, CHAT, body)
            .header("content-encoding", encoding)
            .send()
            .await
            .unwrap();
        assert_eq!(reply.status(), status, "{encoding}");
    }
    for payload in [
        r#"{"messages":[{"role":"assistant","content":null,"tool_calls":[]}]}"#,
        r#"{"messages":[{"role":"assistant","tool_calls":[]}]}"#,
        r#"{"messages":[{"role":"assistant","content":"a","tool_calls":[null]}]}"#,
    ] {
        assert_eq!(
            post(&origin, CHAT, payload).send().await.unwrap().status(),
            422
        );
    }
}

#[tokio::test]
async fn binary_and_unsupported_routes_have_local_explanations() {
    let mock = Mock::new("application/json", r#"{"content":[]}"#).await;
    let origin = start(custom(&mock.origin, pipeline(Stage1Detector::default()))).await;
    for kind in ["image", "document", "image_url", "input_image"] {
        let req = json!({"messages":[{"role":"user","content":[{"type":kind,"source":{"type":"base64","data":"ZmFrZQ=="}}]}]});
        let reply = post(&origin, MESSAGES, &req.to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(reply.status(), 422);
        let body = json_reply(reply).await;
        assert_eq!(
            body["error"]["code"],
            "localshield_unsupported_binary_content"
        );
        assert!(body["error"]["message"].as_str().unwrap().contains("PDF"));
        assert!(!body.to_string().contains("ZmFrZQ"));
    }
    for builder in [
        post(&origin, "/v1/messages/count_tokens", "{}"),
        Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .get(format!("{origin}/v1/models")),
    ] {
        let reply = builder.send().await.unwrap();
        assert_eq!(reply.status(), 404);
        let body = json_reply(reply).await;
        assert_eq!(body["error"]["code"], "localshield_unsupported_endpoint");
        assert!(
            body["error"]["message"]
                .as_str()
                .unwrap()
                .contains("/v1/responses")
        );
    }
    assert!(mock.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn upstream_errors_preserve_backoff_and_classify_without_echoing_content() {
    for (status, raw, expected, message) in [
        (
            429,
            r#"{"error":{"type":"rate_limit_error","message":"secret synthetic value"}}"#,
            "rate_limit_error",
            "rate limit",
        ),
        (
            400,
            r#"{"error":{"type":"invalid_request_error","message":"prompt is too long: synthetic"}}"#,
            "context_length_exceeded",
            "prompt is too long",
        ),
        (
            400,
            r#"{"error":{"code":"context_length_exceeded","message":"synthetic"}}"#,
            "context_length_exceeded",
            "prompt is too long",
        ),
        (
            400,
            r#"{"error":{"code":"model_not_found"}}"#,
            "model_not_found",
            "model",
        ),
        (
            401,
            r#"{"error":{"type":"authentication_error","message":"synthetic"}}"#,
            "authentication_error",
            "authentication",
        ),
        (
            429,
            r#"{"error":{"code":"insufficient_quota"}}"#,
            "insufficient_quota",
            "quota",
        ),
        (
            529,
            r#"{"error":{"type":"overloaded_error"}}"#,
            "overloaded_error",
            "overloaded",
        ),
        (
            503,
            "not json synthetic",
            "localshield_upstream_error",
            "upstream",
        ),
    ] {
        let (listener, url) = listen().await;
        let app = Router::new().fallback(move || async move {
            (
                StatusCode::from_u16(status).unwrap(),
                [
                    ("content-type", "application/json"),
                    ("retry-after", "30"),
                    ("request-id", "req_123"),
                    ("x-request-id", "req_456"),
                    ("openai-processing-ms", "93"),
                    ("set-cookie", "private"),
                ],
                raw,
            )
        });
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let origin = start(custom(&url, pipeline(Stage1Detector::default()))).await;
        let reply = post(&origin, RESPONSES, r#"{"input":"ok"}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(reply.status(), status);
        for (name, value) in [
            ("retry-after", "30"),
            ("request-id", "req_123"),
            ("x-request-id", "req_456"),
            ("openai-processing-ms", "93"),
        ] {
            assert_eq!(reply.headers().get(name).unwrap(), value);
        }
        assert!(!reply.headers().contains_key("set-cookie"));
        let body = json_reply(reply).await;
        assert_eq!(body["error"]["code"], expected);
        assert!(body["error"]["message"].as_str().unwrap().contains(message));
        assert!(body["error"]["type"].is_string());
        assert!(!body.to_string().contains("synthetic"));
    }
}

const THINK: &str =
    r#"{"type":"thinking","thinking":"fixture@synthetic.example","signature":"fixture-sig"}"#;
const REDACTED: &str = r#"{"type":"redacted_thinking","data":"redacted-synthetic"}"#;
const ECHO: &str = r#"{"content":[{"type":"thinking","thinking":"fixture@synthetic.example","signature":"fixture-sig"},{"type":"redacted_thinking","data":"redacted-synthetic"}]}"#;
const EVENTS: &str = r#"event: content_block_start
data: {"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"fixture@synthetic."}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"example"}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"fixture-sig"}}

event: content_block_stop
data: {"type":"content_block_stop","index":0}

event: content_block_start
data: {"type":"content_block_start","index":1,"content_block":{"type":"redacted_thinking","data":"redacted-synthetic"}}

event: content_block_stop
data: {"type":"content_block_stop","index":1}

event: message_stop
data: {"type":"message_stop"}

"#;

#[tokio::test]
async fn thinking_echo_is_session_bound_exact_and_assistant_only() {
    for (kind, response, stream) in [
        ("application/json", ECHO, false),
        ("text/event-stream", EVENTS, true),
    ] {
        let mock = Mock::new(kind, response).await;
        let origin = start(custom(&mock.origin, pipeline(Stage1Detector::default()))).await;
        let send = |role: &str, blocks: &str| {
            let body = format!(
                r#"{{"stream":{stream},"messages":[{{"role":"{role}","content":[{blocks}]}}]}}"#
            );
            post(&origin, MESSAGES, &body)
        };
        let echo = format!("{THINK},{REDACTED}");
        assert_eq!(send("assistant", &echo).send().await.unwrap().status(), 422);
        assert!(mock.requests.lock().unwrap().is_empty());
        let reply = send("user", r#"{"type":"text","text":"ok"}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(reply.text().await.unwrap(), response);
        mock.take();
        let reply = send("assistant", &echo).send().await.unwrap();
        assert_eq!(reply.status(), 200);
        assert!(mock.take().body.contains(&echo));
        for (role, data) in [
            ("user", THINK.to_string()),
            ("assistant", THINK.replace("fixture-sig", "altered")),
            ("assistant", THINK.replace("fixture@", "changed@")),
            (
                "assistant",
                THINK.replace('}', r#","extra":"another@synthetic.example"}"#),
            ),
        ] {
            let res = send(role, &data).send().await.unwrap();
            if res.status() == 200 {
                assert!(!mock.take().body.contains("@synthetic.example"));
            } else {
                assert_eq!(res.status(), 422);
                assert!(mock.requests.lock().unwrap().is_empty());
            }
        }
        for (role, data) in [
            ("user", REDACTED.to_owned()),
            ("assistant", REDACTED.replace("synthetic", "other")),
        ] {
            assert_eq!(send(role, &data).send().await.unwrap().status(), 422);
        }
        let other = start(custom(&mock.origin, pipeline(Stage1Detector::default()))).await;
        let req = format!(r#"{{"messages":[{{"role":"assistant","content":[{echo}]}}]}}"#);
        assert_eq!(
            post(&other, MESSAGES, &req).send().await.unwrap().status(),
            422
        );
        assert!(mock.requests.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn web_tools_scan_results_and_documents_at_their_gates() {
    let mock = Mock::new("application/json", r#"{"content":[]}"#).await;
    let audit = Arc::new(Audit::default());
    let origin = start(custom(
        &mock.origin,
        pipeline(Stage1Detector::default()).with_audit(audit.clone()),
    ))
    .await;
    let blocks = json!([
        {"type":"web_search_tool_result","content":[{"type":"web_search_result","title":MAIL,"url":"https://synthetic.example","encrypted_content":"opaque"}]},
        {"type":"web_fetch_tool_result","content":{"type":"web_fetch_result","content":{"type":"document","source":{"type":"text","data":MAIL}}}},
        {"type":"web_fetch_tool_result","content":{"type":"web_fetch_tool_result_error","error_code":"unavailable"}}
    ]);
    let body = json!({"messages":[{"role":"assistant","content":blocks}]}).to_string();
    let response = post(&origin, MESSAGES, &body).send().await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(mock.take().body, body.replace(MAIL, "<EMAIL_1>"));
    for gate in [Gate::ToolResult, Gate::RagChunk] {
        assert!(audit.0.lock().unwrap().iter().any(|e| e.gate == gate));
    }
    for rejected in [
        body.replace(MAIL, "sk-proj-0000000000000000"),
        body.replace(r#""type":"text""#, r#""type":"base64""#),
    ] {
        assert_eq!(
            post(&origin, MESSAGES, &rejected)
                .send()
                .await
                .unwrap()
                .status(),
            422
        );
    }
    assert!(mock.requests.lock().unwrap().is_empty());
}

struct Metered {
    scans: Arc<std::sync::atomic::AtomicUsize>,
    delay_ms: u64,
    detector: Stage1Detector,
}

impl Detector for Metered {
    fn id(&self) -> &str {
        "metered-stage1"
    }
    fn stage(&self) -> DetectorStage {
        DetectorStage::Deterministic
    }
    fn detect(&self, input: &ScanInput<'_>) -> Result<Vec<Finding>, DetectorError> {
        if input.text == MAIL || input.text.len() >= 256 * 1024 {
            self.scans.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(self.delay_ms));
        }
        if input.text.len() >= 256 * 1024 {
            return Ok(vec![]);
        }
        self.detector.detect(input)
    }
}

#[tokio::test]
async fn large_field_budget_grows_but_explicit_timeouts_still_apply() {
    let mock = Mock::new("application/json", r#"{"output":[]}"#).await;
    for explicit in [false, true] {
        let mut pipe = pipeline(Metered {
            scans: Arc::default(),
            delay_ms: if explicit { 100 } else { 2150 },
            detector: Stage1Detector::default(),
        });
        if explicit {
            pipe = pipe.with_budgets(localshield_vault::StageBudgets::uniform(
                Duration::from_millis(50),
            ));
        }
        let origin = start(custom(&mock.origin, pipe)).await;
        let body = json!({"input":"large ".repeat(100_000)}).to_string();
        let reply = post(&origin, RESPONSES, &body).send().await.unwrap();
        if explicit {
            assert_eq!(reply.status(), 503);
            assert_eq!(json_reply(reply).await["error"]["timeout_ms"], 50);
            assert!(mock.requests.lock().unwrap().is_empty());
        } else {
            assert_eq!(reply.status(), 200);
            assert_eq!(mock.take().body, body);
        }
    }
}

#[tokio::test]
async fn ner_timeout_releases_tracked_windows_before_shutdown() {
    use std::fmt::Write as _;
    let mock = Mock::new("application/json", r#"{"output":[]}"#).await;
    let audit = Arc::new(Audit::default());
    let pipe = pipeline(localshield_detector::Stage2NerDetector::bundled().unwrap())
        .with_budgets(localshield_vault::StageBudgets::uniform(
            Duration::from_millis(100),
        ))
        .with_audit(audit.clone());
    let proxy = custom(&mock.origin, pipe);
    let tracker = proxy.in_flight_tracker();
    let origin = start(proxy).await;
    let mut text = String::new();
    for i in 0..24_000 {
        write!(
            text,
            "please review the following source code for the test number {i}. "
        )
        .unwrap();
    }
    let body = json!({"input":text}).to_string();
    let reply = post(&origin, RESPONSES, &body).send().await.unwrap();
    assert_eq!(reply.status(), 503);
    let error = json_reply(reply).await;
    assert_eq!(error["error"]["code"], "localshield_timeout");
    assert_eq!(error["error"]["timeout_ms"], 100);
    tokio::time::timeout(Duration::from_secs(3), tracker.wait_idle())
        .await
        .expect("timed-out NER scan kept processing windows after the HTTP response");
    assert!(audit.0.lock().unwrap().is_empty());
    assert!(mock.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn work_timeout_cancels_orphan_without_poisoning_next_request() {
    let mock = Mock::new("application/json", r#"{"output":[]}"#).await;
    let vault = Arc::new(InMemoryVault::new());
    let audit = Arc::new(Audit::default());
    let scans = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let detector = Metered {
        scans: scans.clone(),
        delay_ms: 2200,
        detector: Stage1Detector::default(),
    };
    let pipe = FailClosedPipeline::new(
        vec![Arc::new(detector)],
        Arc::new(RulePolicyEngine::default()),
        vault.clone(),
    )
    .unwrap()
    .with_budgets(localshield_vault::StageBudgets::uniform(
        Duration::from_secs(5),
    ))
    .with_audit(audit.clone());
    let proxy = custom(&mock.origin, pipe).with_work_budget(Duration::from_secs(2));
    let tracker = proxy.in_flight_tracker();
    let origin = start(proxy).await;
    let body = json!({"input":MAIL,"metadata":{"note":"<EMAIL_1>"}}).to_string();
    let reply = post(&origin, RESPONSES, &body).send().await.unwrap();
    assert_eq!(reply.status(), 503);
    assert_eq!(
        json_reply(reply).await["error"]["code"],
        "localshield_timeout"
    );
    tokio::time::timeout(Duration::from_secs(6), tracker.wait_idle())
        .await
        .unwrap();
    assert_eq!(
        vault
            .session_entry_count(&SessionId::new("fixture").unwrap())
            .unwrap(),
        0
    );
    assert!(audit.0.lock().unwrap().is_empty());
    assert_eq!(scans.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(mock.requests.lock().unwrap().is_empty());
    let good = r#"{"input":"next@synthetic.example"}"#;
    assert_eq!(
        post(&origin, RESPONSES, good)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(mock.take().body, r#"{"input":"<EMAIL_1>"}"#);
}

#[tokio::test]
async fn work_preflight_is_reused_and_large_context_gets_more_than_two_seconds() {
    let mock = Mock::new("application/json", r#"{"content":[]}"#).await;
    for delay_ms in [0, 1100] {
        let scans = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let detector = Metered {
            scans: scans.clone(),
            delay_ms,
            detector: Stage1Detector::default(),
        };
        let origin = start(custom(&mock.origin, pipeline(detector))).await;
        let body =
            json!({"messages":[{"role":"user","content":MAIL},{"role":"user","content":MAIL}]})
                .to_string();
        let reply = post(&origin, MESSAGES, &body).send().await.unwrap();
        assert_eq!(reply.status(), 200);
        assert_eq!(mock.take().body, body.replace(MAIL, "<EMAIL_1>"));
        assert_eq!(scans.load(std::sync::atomic::Ordering::SeqCst), 2);
    }
}
