//! Exercise the production streaming API using only synthetic fixtures.

use super::{SseExpected, VaultFixtureEntry, load_pair, parse_sse, protocols_dir};
use localshield_core::{
    EntityType, Placeholder, Registration, Reversibility, SensitiveString, SessionId, SessionVault,
    VaultEntry, VaultError,
};
use localshield_streaming::{Protocol, SseRehydrator};
use serde_json::Value;

struct FixtureVault(Vec<VaultFixtureEntry>);

impl SessionVault for FixtureVault {
    fn resolve(
        &self,
        session: &SessionId,
        key: &Placeholder,
    ) -> Result<Option<VaultEntry>, VaultError> {
        match session.as_str() {
            "failure" => {
                return Err(VaultError::Internal {
                    reason: "fixture failure".into(),
                });
            }
            "panic" => panic!("synthetic vault panic"),
            "fixture" => (),
            _ => return Ok(None),
        }
        Ok(self
            .0
            .iter()
            .find(|e| &e.placeholder == key)
            .map(|e| VaultEntry {
                original: SensitiveString::from(e.plaintext.as_str()),
                reversibility: e.reversibility,
                entity_type: EntityType::custom(key.tag().clone()),
            }))
    }

    fn placeholder_for(
        &self,
        _: &SessionId,
        _: &Registration<'_>,
    ) -> Result<Placeholder, VaultError> {
        panic!("read-only fixture vault")
    }

    fn reserve(&self, _: &SessionId, _: &Placeholder) -> Result<(), VaultError> {
        panic!("read-only fixture vault")
    }

    fn end_session(&self, _: &SessionId) -> Result<(), VaultError> {
        panic!("read-only fixture vault")
    }
}

fn run(
    protocol: Protocol,
    vault: &FixtureVault,
    input: &[u8],
    mut size: impl FnMut() -> usize,
) -> String {
    let session = SessionId::new("fixture").unwrap();
    let mut stream = SseRehydrator::new(protocol, vault, &session);
    let mut rest = input;
    let mut result = String::new();
    while !rest.is_empty() {
        let (chunk, tail) = rest.split_at(size().min(rest.len()));
        result.push_str(stream.push(chunk).unwrap().expose());
        rest = tail;
    }
    result.push_str(stream.finish().unwrap().expose());
    result
}

fn assert_content(output: &str, expected: &SseExpected) {
    let mut text = String::new();
    let mut args = String::new();
    for frame in parse_sse(output) {
        if frame.data == "[DONE]" {
            continue;
        }
        let event: Value = serde_json::from_str(&frame.data).unwrap();
        let delta = &event["delta"];
        let chat = &event["choices"][0]["delta"];
        match event["type"].as_str() {
            Some("content_block_delta") => match delta["type"].as_str().unwrap() {
                "text_delta" => text.push_str(delta["text"].as_str().unwrap()),
                "input_json_delta" => args.push_str(delta["partial_json"].as_str().unwrap()),
                _ => panic!("unexpected fixture delta"),
            },
            None => {
                if let Some(s) = chat["content"].as_str() {
                    text.push_str(s);
                }
                if let Some(calls) = chat["tool_calls"].as_array() {
                    for call in calls {
                        args.push_str(call["function"]["arguments"].as_str().unwrap());
                    }
                }
            }
            Some("response.output_text.delta") => text.push_str(delta.as_str().unwrap()),
            Some("response.function_call_arguments.delta") => {
                args.push_str(delta.as_str().unwrap())
            }
            Some("response.output_text.done") => assert_eq!(event["text"], text),
            Some("response.output_item.done") => {
                assert_eq!(event["item"]["content"][0]["text"], text)
            }
            Some("response.function_call_arguments.done") => assert_eq!(event["arguments"], args),
            _ => (),
        }
    }
    assert_eq!(text, expected.expected_rehydrated_text);
    assert_eq!(
        serde_json::from_str::<Value>(&args).unwrap(),
        expected.expected_tool_calls[0].arguments
    );
}

// Reproducible xorshift partitions, including splits inside UTF-8 and JSON escapes.
fn check_splits(protocol: Protocol, input: &str, vault: &FixtureVault, expected: &str) {
    let bytes = input.as_bytes();
    assert_eq!(run(protocol, vault, bytes, || 1), expected);
    let mut seed = 0x531e_21de_u32;
    for limit in 2..=128 {
        let output = run(protocol, vault, bytes, || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            1 + (seed as usize % limit)
        });
        assert_eq!(
            output.as_bytes(),
            expected.as_bytes(),
            "partition limit {limit}"
        );
    }
}

// Build the expected wire bytes independently from the recorded split points.
// The fixtures contain no placeholder-bearing metadata.
fn expected_wire(protocol: Protocol, input: &str, vault: &FixtureVault) -> String {
    let splits: &[(&str, &str)] = match protocol {
        Protocol::Anthropic => &[
            ("<IB", "AN_1>"),
            ("<PER", "SON_1>"),
            ("<KUNDE_", "1>"),
            ("<KU", "NDE_2>"),
            ("<IB", "AN_1>"),
            ("<ADRES", "SE_1>"),
        ],
        Protocol::ChatCompletions => &[
            ("<IB", "AN_1>"),
            ("<PERSON", "_1>"),
            ("<EM", "AIL_1>"),
            ("<KU", "NDE_1>"),
            ("<IB", "AN_1>"),
            ("<ADRESSE_", "1>"),
        ],
        Protocol::Responses => &[
            ("<STEUER_", "ID_1>"),
            ("<AHV_C", "H_1>"),
            ("<STEUER_", "ID_1>"),
            ("<AHV_", "CH_1>"),
            ("<KUNDE_", "1>"),
        ],
    };
    let mut wire = input.to_owned();
    for (prefix, tail) in splits {
        let at = wire.find(&format!("{prefix}\"")).unwrap();
        wire.replace_range(at..at + prefix.len(), "");
        let next = wire[at..].find(&format!("\"{tail}")).unwrap();
        wire.insert_str(at + next + 1, prefix);
    }
    let mut expected = String::new();
    for line in wire.split_inclusive('\n') {
        let tool = line.contains("partial_json") || line.contains("arguments");
        let mut line = line.to_owned();
        for entry in &vault.0 {
            if entry.reversibility == Reversibility::Reversible {
                let mut escaped = super::json_escape_inner(&entry.plaintext);
                if tool {
                    escaped = super::json_escape_inner(&escaped);
                }
                line = line.replace(&entry.placeholder.to_string(), &escaped);
            }
        }
        expected.push_str(&line);
    }
    expected
}

#[test]
fn all_gold_streams_are_byte_stable_and_match_expected_text_and_tool_json() {
    for (protocol, dir, file) in [
        (
            Protocol::Anthropic,
            "anthropic",
            "messages_sse_text_and_tool_use.expected.json",
        ),
        (
            Protocol::ChatCompletions,
            "openai",
            "chat_completions_sse_tool_calls.expected.json",
        ),
        (
            Protocol::Responses,
            "openai",
            "responses_sse_stream.expected.json",
        ),
    ] {
        let (mut expected, _) = load_pair(dir, file);
        let input = std::fs::read_to_string(protocols_dir().join(dir).join(&expected.fixture_file))
            .unwrap();
        let vault = FixtureVault(std::mem::take(&mut expected.vault_entries));
        let whole = run(protocol, &vault, input.as_bytes(), || input.len());
        assert_eq!(whole, expected_wire(protocol, &input, &vault));
        assert_content(&whole, &expected);
        check_splits(protocol, &input, &vault, &whole);
    }
}

fn vault() -> FixtureVault {
    FixtureVault(vec![
        VaultFixtureEntry {
            placeholder: "<A_1>".parse().unwrap(),
            plaintext: "🦀\"\\\n\t\0<A_1>".into(),
            reversibility: Reversibility::Reversible,
        },
        VaultFixtureEntry {
            placeholder: "<B_1>".parse().unwrap(),
            plaintext: "fixture-forbidden".into(),
            reversibility: Reversibility::OneWay,
        },
    ])
}

#[test]
fn exact_wire_preserves_sse_fields_metadata_and_flushes_incomplete_prefix() {
    let before = concat!(
        ": ping\r\n\r\nid: 9\r\ndata: { \"choices\" : [\r\n",
        "data: {\"index\":0,\"delta\":{\"content\":\"ü <A_\"}} ], \"id\":\"<A_1>\"}\r\n\r\n",
        "data:{\"choices\":[{\"index\":0,\"delta\":{\"content\":\"1> <B_1> <Z_1> <IB\"}}]}\r\n\r\n",
        "data: [DONE]\r\n\r\n",
    );
    let after = before
        .replace("ü <A_", "ü ")
        .replace("1> <B_1>", r#"🦀\"\\\n\t\u0000<A_1> <B_1>"#);
    check_splits(Protocol::ChatCompletions, before, &vault(), &after);
}

fn data(event: Value) -> String {
    format!("data: {event}\n\n")
}

fn tool(fragment: &str) -> String {
    data(serde_json::json!({
        "type":"content_block_delta","index":1,
        "delta":{"type":"input_json_delta","partial_json":fragment}
    }))
}

const STOP: &str = "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n";

#[test]
fn malformed_frames_cannot_resume_or_echo_input() {
    let v = vault();
    let session = SessionId::new("fixture").unwrap();
    for frame in [
        b"data: \xff\n\n".as_slice(),
        b"data: {fixture-private}\n\n",
        b"data: [\"message_stop\"]\n\n",
        b"event: ping\ndata: {\"type\":\"message_stop\"}\n\n",
        b"data: {\"type\":\"content_block_delta\",\"index\":0}\n\n",
        b"data: {\"type\":\"ping\",\"x\":\"fixture-private\ndata: x\"}\n\n",
        b"data: {\"type\":\"error\",\"error\":{\"message\":\"fixture-private\"}}\n\n",
    ] {
        let mut stream = SseRehydrator::new(Protocol::Anthropic, &v, &session);
        let err = stream.push(frame).unwrap_err();
        assert_eq!(err.http_status(), 422);
        assert!(!format!("{err:?} {err} {stream:?}").contains("fixture-private"));
        assert!(stream.push(STOP.as_bytes()).is_err());
        assert!(stream.finish().is_err());
    }
}

#[test]
fn malformed_incomplete_and_unquoted_tool_arguments_release_no_tool_frames() {
    let v = vault();
    let session = SessionId::new("fixture").unwrap();
    for invalid in [
        r#"{"a":<A_1>}"#,
        r#"{"a":"<A_1>",}"#,
        r#"{"a":"\<A_1>"}"#,
        r#"{"a":1}{}"#,
        "[]",
    ] {
        let mut stream = SseRehydrator::new(Protocol::Anthropic, &v, &session);
        assert_eq!(
            stream
                .push(tool(invalid).as_bytes())
                .unwrap_err()
                .http_status(),
            422
        );
        assert!(stream.push(STOP.as_bytes()).is_err());
    }

    for end in [
        STOP,
        "data: {\"type\":\"content_block_stop\",\"index\":1}\n\n",
    ] {
        let mut stream = SseRehydrator::new(Protocol::Anthropic, &v, &session);
        assert!(
            stream
                .push(tool(r#"{"a":"<A_1>"#).as_bytes())
                .unwrap()
                .is_empty()
        );
        assert_eq!(stream.push(end.as_bytes()).unwrap_err().http_status(), 422);
    }
}

#[test]
fn vault_failure_or_panic_is_terminal_and_other_sessions_never_resolve() {
    let frame = tool(r#"{"x":"<A_1>"}"#);
    let v = vault();
    for (id, code) in [
        ("failure", "localshield_vault_failure"),
        ("panic", "localshield_internal_panic"),
    ] {
        let session = SessionId::new(id).unwrap();
        let mut stream = SseRehydrator::new(Protocol::Anthropic, &v, &session);
        let error = stream.push(frame.as_bytes()).unwrap_err();
        assert_eq!(error.http_status(), 503);
        assert_eq!(error.code(), code);
        assert!(stream.push(STOP.as_bytes()).is_err());
    }
    let session = SessionId::new("foreign").unwrap();
    let mut stream = SseRehydrator::new(Protocol::Anthropic, &v, &session);
    assert_eq!(stream.push(frame.as_bytes()).unwrap().expose(), frame);
    assert_eq!(stream.push(STOP.as_bytes()).unwrap().expose(), STOP);
    assert!(stream.finish().unwrap().is_empty());
}

#[test]
fn deltas_split_at_every_character_preserve_nested_json_and_one_way_tokens() {
    let v = vault();
    let raw = r#"{"nested":[{"x":"backslash\\\"} <A_1><B_1><Z_1>"}]}"#;
    let input = raw
        .chars()
        .map(|ch| tool(&ch.to_string()))
        .collect::<String>()
        + STOP;
    let output = run(Protocol::Anthropic, &v, input.as_bytes(), || 1);
    let mut args = String::new();
    for event in parse_sse(&output) {
        let event: Value = serde_json::from_str(&event.data).unwrap();
        if event["type"] == "content_block_delta" {
            args.push_str(event["delta"]["partial_json"].as_str().unwrap());
        }
    }
    assert_eq!(
        serde_json::from_str::<Value>(&args).unwrap(),
        serde_json::json!({
            "nested":[{"x":format!("backslash\\\"}} {}<B_1><Z_1>", v.0[0].plaintext)}]
        })
    );
    assert!(!output.contains("fixture-forbidden"));
}

#[test]
fn concurrent_choices_and_parallel_calls_are_independent() {
    use serde_json::json;
    let v = vault();
    let choices = |a: &str, b: &str, x: &str, y: &str, z: &str| {
        data(json!({"choices":[
            {"index":0,"delta":{"content":a,"tool_calls":[
                {"index":0,"function":{"name":"<A_1>","arguments":x}},
                {"index":1,"function":{"arguments":y}}
            ]}},
            {"index":1,"delta":{"content":b,"tool_calls":[
                {"index":0,"function":{"arguments":z}}
            ]}}
        ]}))
    };
    let first = choices(
        "left <A",
        "right <",
        r#"{"x":"<A_"#,
        r#"{"y":"<B_"#,
        r#"{"z":"<Z_"#,
    );
    let last = choices("_1>", "B_1>", r#"1>"}"#, r#"1>"}"#, r#"1>"}"#);
    let expected_first = choices("left ", "right ", r#"{"x":""#, r#"{"y":""#, r#"{"z":""#);
    let expected_last = choices(
        &v.0[0].plaintext,
        "<B_1>",
        &(super::json_escape_inner(&v.0[0].plaintext) + "\"}"),
        r#"<B_1>"}"#,
        r#"<Z_1>"}"#,
    );
    let done = "data: [DONE]\n\n";
    check_splits(
        Protocol::ChatCompletions,
        &(first + &last + done),
        &v,
        &(expected_first + &expected_last + done),
    );
}

#[test]
fn dispatches_ready_events_and_requires_a_clean_terminator() {
    let v = vault();
    let session = SessionId::new("fixture").unwrap();
    let mut stream = SseRehydrator::new(Protocol::Anthropic, &v, &session);
    let ping = "event: ping\ndata: {\"type\":\"ping\"}\n\n";
    assert_eq!(stream.push(ping.as_bytes()).unwrap().expose(), ping);
    assert_eq!(stream.finish().unwrap_err().http_status(), 422);
    let mut stream = SseRehydrator::new(Protocol::Anthropic, &v, &session);
    let frame = tool(r#"{"x":"<A_1>"}"#);
    let ready = stream.push(frame.as_bytes()).unwrap();
    assert!(ready.expose().contains("🦀"));
    assert!(!format!("{stream:?} {ready:?}").contains("🦀"));
    assert_eq!(stream.push(STOP.as_bytes()).unwrap().expose(), STOP);
    assert!(stream.push(ping.as_bytes()).is_err());
}

#[test]
fn utf8_signature_and_block_start_are_part_of_the_same_stream() {
    let v = vault();
    let before = concat!(
        "\u{feff}data: {\"type\":\"content_block_start\",\"index\":3,\"content_block\":{\"type\":\"text\",\"text\":\"<A_\"}}\r\r",
        "data: {\"type\":\"content_block_delta\",\"index\":3,\"delta\":{\"type\":\"text_delta\",\"text\":\"1> <UN\"}}\r\r",
        "data: {\"type\":\"message_stop\"}\r\r",
    );
    let after = before.replace("<A_", "").replace(
        "1> <UN",
        &(super::json_escape_inner(&v.0[0].plaintext) + " <UN"),
    );
    check_splits(Protocol::Anthropic, before, &v, &after);
}

#[test]
fn missing_tool_data_or_an_error_disguised_as_done_cannot_complete() {
    let v = vault();
    let session = SessionId::new("fixture").unwrap();
    for input in [
        "event: error\ndata: [DONE]\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"fixture\"}}]}}]}\n\ndata: [DONE]\n\n",
    ] {
        let mut stream = SseRehydrator::new(Protocol::ChatCompletions, &v, &session);
        assert_eq!(
            stream.push(input.as_bytes()).unwrap_err().http_status(),
            422
        );
    }
}

#[test]
fn pipeline_timeout_aborts_without_returning_any_queued_bytes() {
    use localshield_core::{PipelineStage, RehydrationTarget, ShieldError};
    let mut stream = SseRehydrator::with_resolver(Protocol::Anthropic, |_, target| {
        assert_eq!(target, RehydrationTarget::ToolArguments);
        Err(ShieldError::Timeout {
            stage: PipelineStage::Rehydrate,
            timeout_ms: 10,
        })
    });
    let head = tool(r#"{"x":"<A_1>","#);
    assert!(stream.push(head.as_bytes()).unwrap().is_empty());
    let tail = tool(r#""y":42}"#);
    let error = stream.push(tail.as_bytes()).unwrap_err();
    assert_eq!(error.http_status(), 503);
    assert_eq!(error.code(), "localshield_timeout");
    assert!(stream.push(STOP.as_bytes()).is_err());
    assert!(stream.finish().is_err());
}

#[test]
fn responses_snapshots_restore_only_call_arguments_and_output_text() {
    use serde_json::json;
    let v = vault();
    let snapshot = |text: &str| {
        let arguments = json!({"value":text,"secret":"<B_1>"}).to_string();
        let item = json!({"type":"function_call","name":"<A_1>","arguments":arguments});
        let part = json!({"type":"output_text","text":text});
        data(
            json!({"type":"response.content_part.done","output_index":1,"content_index":0,"part":part}),
        ) + &data(json!({"type":"response.output_item.done","output_index":0,"item":item}))
            + &data(
                json!({"type":"response.completed","response":{"id":"<A_1>","output":[item,{"type":"message","content":[part]}]}}),
            )
    };
    check_splits(
        Protocol::Responses,
        &snapshot("<A_1>"),
        &v,
        &snapshot(&v.0[0].plaintext),
    );
}

#[test]
fn completed_calls_cannot_append_a_second_object_under_the_same_index() {
    let v = vault();
    let session = SessionId::new("fixture").unwrap();
    let mut stream = SseRehydrator::new(Protocol::Anthropic, &v, &session);
    let frame = tool("{}");
    assert_eq!(stream.push(frame.as_bytes()).unwrap().expose(), frame);
    let stop = "data: {\"type\":\"content_block_stop\",\"index\":1}\n\n";
    assert_eq!(stream.push(stop.as_bytes()).unwrap().expose(), stop);
    assert_eq!(
        stream.push(frame.as_bytes()).unwrap_err().http_status(),
        422
    );
}

#[test]
fn oversized_input_and_excess_lookahead_are_terminal() {
    let v = vault();
    let session = SessionId::new("fixture").unwrap();
    let mut stream = SseRehydrator::new(Protocol::Anthropic, &v, &session);
    let oversize = vec![b' '; 4 * 1024 * 1024 + 1];
    assert_eq!(stream.push(&oversize).unwrap_err().http_status(), 422);
    assert!(stream.finish().is_err());

    let mut stream = SseRehydrator::new(Protocol::Anthropic, &v, &session);
    assert!(stream.push(tool("{").as_bytes()).unwrap().is_empty());
    let pings = ": ping\n\n".repeat(8192);
    assert_eq!(
        stream.push(pings.as_bytes()).unwrap_err().http_status(),
        422
    );
    assert!(stream.push(tool("}").as_bytes()).is_err());
}

#[test]
fn anthropic_empty_input_requires_an_explicit_empty_tool_start() {
    use serde_json::json;
    let start = data(json!({"type":"content_block_start","index":1,
        "content_block":{"type":"tool_use","id":"synthetic","name":"noop","input":{}}}));
    let stop = data(json!({"type":"content_block_stop","index":1}));
    for deltas in [
        String::new(),
        tool(""),
        tool("") + &tool(""),
        tool("") + &tool("{}"),
    ] {
        let wire = format!("{start}{deltas}{stop}{STOP}");
        check_splits(Protocol::Anthropic, &wire, &vault(), &wire);
    }

    for wire in [
        format!("{}{stop}{STOP}", tool("")),
        format!("{start}{}{stop}{STOP}", tool("{")),
        format!("{start}{}{stop}{STOP}", tool(" ")),
        format!("{start}{}{}{stop}{STOP}", tool(""), tool("{")),
        format!(
            "{}{}{stop}{STOP}",
            start.replace("\"input\":{}", "\"input\":{\"x\":1}"),
            tool("")
        ),
    ] {
        let mut stream = SseRehydrator::with_resolver(Protocol::Anthropic, |_, _| Ok(None));
        assert_eq!(stream.push(wire.as_bytes()).unwrap_err().http_status(), 422);
    }
    let mut stream = SseRehydrator::with_resolver(Protocol::ChatCompletions, |_, _| Ok(None));
    let empty = data(json!({"choices":[{"index":0,"delta":{"tool_calls":[
        {"index":0,"function":{"name":"noop","arguments":""}}
    ]}}]}))
        + "data: [DONE]\n\n";
    assert_eq!(
        stream.push(empty.as_bytes()).unwrap_err().http_status(),
        422
    );
}

#[test]
fn responses_custom_and_shell_calls_use_one_json_escape_and_handle_incomplete() {
    use serde_json::json;
    let v = vault();
    let wire = |first: &str, second: &str, text: &str, terminal: &str| {
        let custom = json!({"type":"custom_tool_call","name":"apply_patch","input":text});
        let shell = json!({"type":"local_shell_call","action":{"type":"exec","command":["echo",text],
            "env":{"SYNTH":text},"working_directory":text,"user":text,"metadata":"<A_1>"}});
        [
            json!({"type":"response.output_item.added","output_index":0,"item":{"type":"function_call","arguments":""}}),
            json!({"type":"response.output_item.added","output_index":1,"item":custom}),
            json!({"type":"response.output_item.added","output_index":2,"item":shell}),
            json!({"type":"response.custom_tool_call_input.delta","output_index":1,"delta":first}),
            json!({"type":"response.custom_tool_call_input.delta","output_index":1,"delta":second}),
            json!({"type":"response.custom_tool_call_input.done","output_index":1,"input":text}),
            json!({"type":"response.output_item.done","output_index":1,"item":custom}),
            json!({"type":"response.output_item.done","output_index":2,"item":shell}),
            json!({"type":terminal,"response":{"output":[custom, shell, {"type":"message","content":[
                {"type":"output_text","text":text}]}]}}),
        ].into_iter().map(data).collect::<String>()
    };
    for terminal in ["response.incomplete", "response.completed"] {
        let input = wire("patch <A_", "1> <B_1>", "patch <A_1> <B_1>", terminal);
        let escaped = format!("{} <B_1>", v.0[0].plaintext);
        let expected = wire("patch ", &escaped, &format!("patch {escaped}"), terminal);
        check_splits(Protocol::Responses, &input, &v, &expected);
    }
    let mut stream = SseRehydrator::with_resolver(Protocol::Responses, |_, _| Ok(None));
    let invalid =
        data(json!({"type":"response.function_call_arguments.delta","output_index":0,"delta":"{"}))
            + &data(json!({"type":"response.incomplete","response":{"output":[]}}));
    assert_eq!(
        stream.push(invalid.as_bytes()).unwrap_err().http_status(),
        422
    );
}
