//! Synthetic MCP fixtures. No live tools or provider calls.
use super::*;
use localshield_detector::Stage1Detector;
use localshield_vault::{InMemoryVault, RulePolicyEngine};
use serde_json::{Value, json};

fn pipeline() -> Arc<FailClosedPipeline> {
    Arc::new(
        FailClosedPipeline::new(
            vec![Arc::new(Stage1Detector::default())],
            Arc::new(RulePolicyEngine::default()),
            Arc::new(InMemoryVault::new()),
        )
        .unwrap(),
    )
}

fn local() -> Arc<Rpc> {
    Rpc::new(pipeline(), "stdio", true).unwrap()
}
const CALL: &str = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read"}}"#;
const RESULT: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"DE89 3704 0044 0532 0130 00"}]}}"#;
const AGAIN: &str = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read","arguments":{"nested":["<IBAN_1>","<EMAIL_4>"]}}}"#;

#[test]
fn nullable_optional_fields_survive_both_transports_and_required_fields_stay_required() {
    for local in [true, false] {
        let rpc = Rpc::new(pipeline(), "nullable", local).unwrap();
        let ping = r#"{"jsonrpc":"2.0","method":"ping","params":null,"id":2}"#;
        assert_eq!(rpc.process(ping, Flow::Client).unwrap().body.expose(), ping);
        let call = r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"read","arguments":null},"id":1}"#;
        let request = rpc.process(call, Flow::Client).unwrap();
        assert_eq!(request.body.expose(), call);
        let result = RESULT.replace(r#""content":"#, r#""structuredContent":null,"content":"#);
        let reply = rpc.process(&result, Flow::Server).unwrap();
        assert_eq!(
            reply.body.expose(),
            result.replace("DE89 3704 0044 0532 0130 00", "<IBAN_1>")
        );
    }
}

#[test]
fn only_checked_ids_are_echoed_on_preflight_failure() {
    let rpc = local();
    for params in [
        json!(null),
        json!([]),
        json!({}),
        json!({"name":"read","arguments":42}),
    ] {
        let frame = json!({"jsonrpc":"2.0","id":"op-3","method":"tools/call","params":params});
        let failure = rpc.process(&frame.to_string(), Flow::Client).err().unwrap();
        let reply: Value = serde_json::from_str(&failure.json()).unwrap();
        assert_eq!(reply["id"], "op-3");
        assert_eq!(reply["error"]["code"], -32600);
    }
    for (id, expected) in [
        (json!(7), json!(7)),
        (json!(false), json!(null)),
        (json!("id@synthetic.example"), json!(null)),
    ] {
        let frame = json!({"jsonrpc":"2.0","id":id,"method":[]});
        let failure = rpc.process(&frame.to_string(), Flow::Client).err().unwrap();
        let reply: Value = serde_json::from_str(&failure.json()).unwrap();
        assert_eq!(reply["id"], expected);
        assert!(!failure.json().contains("synthetic.example"));
    }
}

#[test]
fn round_trip_is_reversible_only_in_local_arguments() {
    let rpc = local();
    rpc.process(CALL, Flow::Client).unwrap();
    let result = rpc.process(RESULT, Flow::Server).unwrap();
    assert_eq!(
        result.body.expose(),
        RESULT.replace("DE89 3704 0044 0532 0130 00", "<IBAN_1>")
    );
    assert_eq!(
        rpc.process(AGAIN, Flow::Client).unwrap().body.expose(),
        AGAIN.replace("<IBAN_1>", "DE89 3704 0044 0532 0130 00")
    );
    assert_eq!(
        local().process(AGAIN, Flow::Client).unwrap().body.expose(),
        AGAIN
    );
}

#[test]
fn interleaved_calls_sort_only_the_matching_page_and_block_fixture_leak() {
    let rpc = local();
    let doc: Value = serde_json::from_str(include_str!(
        "../../../testdata/protocols/mcp/tools_call_and_list.json"
    ))
    .unwrap();
    rpc.process(&doc["tools_call_request"].to_string(), Flow::Client)
        .unwrap();
    rpc.process(
        r#"{"jsonrpc":"2.0","id":102,"method":"tools/list"}"#,
        Flow::Client,
    )
    .unwrap();
    let mut list = doc["tools_list_unsorted_response"].clone();
    list["result"]["nextCursor"] = json!("page-2");
    let sorted = rpc.process(&list.to_string(), Flow::Server).unwrap();
    let output: Value = serde_json::from_str(sorted.body.expose()).unwrap();
    let names: Vec<_> = output["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].clone())
        .collect();
    assert_eq!(json!(names), doc["expected_sorted_tool_names"]);
    assert_eq!(output["result"]["nextCursor"], "page-2");
    let Err(failure) = rpc.process(
        &doc["tools_call_response_with_leaks"].to_string(),
        Flow::Server,
    ) else {
        panic!("expected a block")
    };
    assert_eq!(failure.error.http_status(), 422);
    assert!(!failure.json().contains("postgres"));
}

#[test]
fn invalid_frames_and_mismatched_ids_are_terminal_for_the_message() {
    let rpc = local();
    for frame in [
        "{",
        "[]",
        r#"{"jsonrpc":"2.0","method":"ping","id":1,"\u0069d":2}"#,
        r#"{"jsonrpc":"2.0","method":"tools/call","id":1,"params":{"name":"a","arguments":[]}}"#,
    ] {
        assert!(rpc.process(frame, Flow::Client).is_err());
    }
    rpc.process(CALL, Flow::Client).unwrap();
    assert!(rpc.process(CALL, Flow::Client).is_err());
    assert!(
        rpc.process(&RESULT.replace(":1,", ":\"1\","), Flow::Server)
            .is_err()
    );
    assert!(rpc.process(RESULT, Flow::Server).is_ok());
    assert!(rpc.process(RESULT, Flow::Server).is_err());
}

#[test]
fn nested_json_lines_resources_structured_content_errors_and_binary() {
    let rpc = local();
    rpc.process(CALL, Flow::Client).unwrap();
    let raw = json!({"jsonrpc":"2.0","id":1,"result":{"isError":true,"content":[
        {"type":"resource","resource":{"uri":"file:///sample","text":"fixture@synthetic.example"}},
        {"type":"text","text":"{\"mail\":\"fixture\\u0040synthetic.example\"}\n{\"other\":\"alias@synthetic.example\"}"}],
        "structuredContent":{"nested":[{"mail":"fixture@synthetic.example"}]}}});
    let body = rpc.process(&raw.to_string(), Flow::Server).unwrap().body;
    assert!(!body.expose().contains("synthetic.example"));
    assert_eq!(body.expose().matches("<EMAIL_1>").count(), 3);
    assert_eq!(body.expose().matches("<EMAIL_2>").count(), 1);
    rpc.process(CALL, Flow::Client).unwrap();
    let raw_error = r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"fixture@synthetic.example","data":{"mail":"alias@synthetic.example"}}}"#;
    let error = rpc.process(raw_error, Flow::Server).unwrap();
    assert!(!error.body.expose().contains("synthetic.example"));
    for result in [
        json!({"content":[{"type":"image","data":"YQ=="}]}),
        json!({"content":[],"structuredContent":{"password":"synthetic-secret-fixture"}}),
        json!({"content":[{"type":"text","text":r#"{"a":"safe","a":"hidden"}"#}]}),
    ] {
        rpc.process(CALL, Flow::Client).unwrap();
        assert!(
            rpc.process(
                &json!({"jsonrpc":"2.0","id":1,"result":result}).to_string(),
                Flow::Server
            )
            .is_err()
        );
    }
}

#[test]
fn collisions_json_escaping_and_one_way_entries() {
    use localshield_core::{EntityType, Registration, Reversibility};
    let rpc = local();
    let original = "synthetic\n\"ä\\path";
    for (entity, surface, reversibility) in [
        (EntityType::Email, original, Reversibility::Reversible),
        (EntityType::ApiKey, "synthetic-only", Reversibility::OneWay),
    ] {
        rpc.pipeline
            .vault()
            .placeholder_for(
                &rpc.id,
                &Registration {
                    entity_type: &entity,
                    normalized: surface,
                    surface,
                    reversibility,
                },
            )
            .unwrap();
    }
    let input = AGAIN
        .replace("<IBAN_1>", "<EMAIL_1>")
        .replace("<EMAIL_4>", "<API_KEY_1>");
    let out = rpc.process(&input, Flow::Client).unwrap();
    let parsed: Value = serde_json::from_str(out.body.expose()).unwrap();
    assert_eq!(
        parsed["params"]["arguments"]["nested"],
        json!([original, "<API_KEY_1>"])
    );
    let out = rpc
        .process(
            &RESULT
                .replace(":1,", ":2,")
                .replace("DE89", "<IBAN_1> DE89"),
            Flow::Server,
        )
        .unwrap();
    assert!(out.body.expose().contains("<IBAN_1> <IBAN_2>"));
}

#[test]
fn duplex_ids_notifications_and_cancellation() {
    let rpc = local();
    rpc.process(CALL, Flow::Client).unwrap();
    rpc.process(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#, Flow::Server)
        .unwrap();
    rpc.process(r#"{"jsonrpc":"2.0","id":1,"result":{}}"#, Flow::Client)
        .unwrap();
    rpc.process(
        r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}"#,
        Flow::Client,
    )
    .unwrap();
    assert!(rpc.process(RESULT, Flow::Server).is_err());
}

#[tokio::test]
async fn sse_byte_and_random_splits_have_identical_output() {
    let text = RESULT
        .replace("DE89", "Grüße DE89")
        .replace(",\"result\"", ",\r\ndata: \"result\"");
    let raw = format!(
        ": hidden@synthetic.example\r\n\r\nid: evt-1\r\ndata:\r\n\r\nevent: message\r\ndata: {text}\r\n\r\n"
    );
    let expected = ":\n\nid: evt-1\ndata:\n\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\ndata: \"result\":{\"content\":[{\"type\":\"text\",\"text\":\"Grüße <IBAN_1>\"}]}}\n\n";
    for seed in 0..128u64 {
        let rpc = local();
        rpc.process(CALL, Flow::Client).unwrap();
        let mut decoder = sse::Decoder::new(rpc, Some("1".into()), None);
        let mut left = raw.as_bytes();
        let mut state = seed;
        let mut output = String::new();
        while !left.is_empty() {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            let take = if seed == 0 {
                1
            } else {
                (1 + ((state >> 32) as usize % 91)).min(left.len())
            };
            output.push_str(decoder.push(&left[..take]).await.unwrap().expose());
            left = &left[take..];
        }
        output.push_str(decoder.finish().await.unwrap().expose());
        assert_eq!(output, expected);
    }
}

#[tokio::test]
async fn sse_never_emits_a_partial_or_blocked_frame() {
    let blocked = br#"data: {"jsonrpc":"2.0","method":"notifications/message","params":{"data":"sk-proj-0000000000000000"}}

"#;
    for raw in [b"data: {\n\n".as_slice(), b"data: \xff\n\n", blocked] {
        let mut decoder = sse::Decoder::new(local(), None, None);
        assert!(decoder.push(raw).await.is_err());
    }
    let mut decoder = sse::Decoder::new(local(), None, None);
    assert!(decoder.push(b"data: {").await.unwrap().is_empty());
    assert!(decoder.finish().await.is_err());
}

#[test]
fn sampling_system_prompt_uses_gate_two_even_if_user_prompt_is_allowed() {
    use localshield_core::{Action, EntityType};
    use localshield_vault::PolicyConfig;
    let policy = RulePolicyEngine::new(PolicyConfig::default().with_gate_entity_action(
        Gate::SystemPrompt,
        EntityType::Email,
        Action::Block,
    ))
    .unwrap();
    let pipe = FailClosedPipeline::new(
        vec![Arc::new(Stage1Detector::default())],
        Arc::new(policy),
        Arc::new(InMemoryVault::new()),
    )
    .unwrap();
    let rpc = Rpc::new(Arc::new(pipe), "sampling", true).unwrap();
    let message = r#"{"jsonrpc":"2.0","id":9,"method":"sampling/createMessage","params":{"systemPrompt":"synthetic@fixture.example","messages":[]}}"#;
    assert!(matches!(
        rpc.process(message, Flow::Server),
        Err(Failure {
            error: ShieldError::Blocked {
                gate: Gate::SystemPrompt,
                ..
            },
            ..
        })
    ));
}

#[test]
fn restored_argument_must_pass_credential_context_check() {
    let rpc = local();
    rpc.process(CALL, Flow::Client).unwrap();
    rpc.process(RESULT, Flow::Server).unwrap();
    let input = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"connect","arguments":{"password":"<IBAN_1>"}}}"#;
    assert!(rpc.process(input, Flow::Client).is_err());
}

#[test]
fn binary_data_urls_must_be_rejected_case_insensitively() {
    let input = AGAIN.replace("<IBAN_1>", "DATA:application/pdf;BASE64,YQ==");
    assert!(local().process(&input, Flow::Client).is_err());
}

#[test]
fn failed_http_transport_releases_inflight_id() {
    let rpc = Rpc::new(pipeline(), "http", false).unwrap();
    let first = rpc.process(CALL, Flow::Client).unwrap();
    assert!(rpc.process(CALL, Flow::Client).is_err());
    drop(first);
    assert!(rpc.process(CALL, Flow::Client).is_ok());
}

#[tokio::test]
async fn non_resumable_sse_reply_cannot_end_after_only_a_notification() {
    let rpc = local();
    rpc.process(CALL, Flow::Client).unwrap();
    let mut decoder = sse::Decoder::new(rpc, Some("1".into()), None);
    decoder
        .push(
            b"data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}\n\n",
        )
        .await
        .unwrap();
    assert!(decoder.finish().await.is_err());
}

#[tokio::test]
async fn resumable_stream_keeps_the_request_and_isolates_cursors_by_session() {
    let pipeline = pipeline();
    let rpc = Rpc::new(pipeline.clone(), "fixture-a", false).unwrap();
    let other = Rpc::new(pipeline, "fixture-b", false).unwrap();
    let first = rpc.process(CALL, Flow::Client).unwrap();
    let mut decoder = sse::Decoder::new(rpc.clone(), first.request, first.lease);
    decoder.push(b"id: evt-123\ndata:\n\n").await.unwrap();
    decoder.finish().await.unwrap();
    drop(decoder);
    assert!(other.cursor("evt-123", None, true).await.unwrap().is_none());
    let id = rpc.cursor("evt-123", None, true).await.unwrap().unwrap();
    let mut resumed = sse::Decoder::new(rpc.clone(), Some(id), None);
    let output = resumed
        .push(format!("data: {RESULT}\n\n").as_bytes())
        .await
        .unwrap();
    assert!(output.expose().contains("<IBAN_1>"));
    assert!(!output.expose().contains("DE89"));
    resumed.finish().await.unwrap();
    assert!(rpc.cursor("evt-123", None, true).await.unwrap().is_none());
}

#[test]
fn failed_rehydration_audit_does_not_release_local_arguments() {
    use localshield_core::{AuditAction, AuditError, AuditEvent, AuditSink};
    struct RejectRestore;
    impl AuditSink for RejectRestore {
        fn record(&self, event: &AuditEvent) -> std::result::Result<(), AuditError> {
            if event.action == AuditAction::Rehydrated {
                return Err(AuditError::Io {
                    reason: "synthetic audit failure".into(),
                });
            }
            Ok(())
        }
        fn flush(&self) -> std::result::Result<(), AuditError> {
            Ok(())
        }
    }
    let pipeline = FailClosedPipeline::new(
        vec![Arc::new(Stage1Detector::default())],
        Arc::new(RulePolicyEngine::default()),
        Arc::new(InMemoryVault::new()),
    )
    .unwrap()
    .with_audit(Arc::new(RejectRestore));
    let rpc = Rpc::new(Arc::new(pipeline), "stdio", true).unwrap();
    rpc.process(CALL, Flow::Client).unwrap();
    rpc.process(RESULT, Flow::Server).unwrap();
    let Err(failure) = rpc.process(AGAIN, Flow::Client) else {
        panic!("expected failed audit")
    };
    assert_eq!(failure.error.code(), "localshield_audit_failure");
    assert!(!failure.json().contains("DE89"));
}
