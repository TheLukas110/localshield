//! Self-verification of the P0.3 Anthropic & OpenAI SSE streaming fixtures.
//!
//! Validates that every `.sse` fixture:
//! 1. Contains syntactically valid SSE frames and JSON payloads (plus `[DONE]` for OpenAI chat).
//! 2. Actually splits `<TYPE_N>` placeholders across chunk boundaries (verified via
//!    `localshield_core::placeholder::pending_suffix_len`).
//! 3. Rehydrates cleanly with JSON-escaping in tool-call arguments (`input_json_delta`,
//!    `delta.tool_calls[].function.arguments`, `response.function_call_arguments.delta`),
//!    preserving unregistered placeholders, code generics, and one-way secret restrictions.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use localshield_core::placeholder::{find_placeholders, pending_suffix_len};
use localshield_core::{Placeholder, RehydrationTarget, Reversibility};
use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Deserialize)]
struct SseExpected {
    schema_version: u32,
    protocol: String,
    fixture_file: String,
    vault_entries: Vec<VaultFixtureEntry>,
    expected_rehydrated_text: String,
    expected_tool_calls: Vec<ExpectedToolCall>,
}

#[derive(Debug, Deserialize)]
struct VaultFixtureEntry {
    placeholder: Placeholder,
    plaintext: String,
    reversibility: Reversibility,
}

#[derive(Debug, Deserialize)]
struct ExpectedToolCall {
    id: String,
    name: String,
    arguments: Value,
}

#[derive(Debug)]
struct SseEvent {
    event: Option<String>,
    data: String,
}

fn protocols_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("testdata/protocols")
}

fn parse_sse(raw: &str) -> Vec<SseEvent> {
    let mut events = Vec::new();
    let normalized = raw.replace("\r\n", "\n");
    for block in normalized.split("\n\n") {
        let trimmed = block.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut event_name = None;
        let mut data_lines = Vec::new();
        for line in trimmed.lines() {
            if let Some(ev) = line.strip_prefix("event:") {
                event_name = Some(ev.trim().to_owned());
            } else if let Some(d) = line.strip_prefix("data:") {
                data_lines.push(d.trim_start().to_owned());
            } else {
                panic!("unexpected SSE line: {line:?}");
            }
        }
        assert!(
            !data_lines.is_empty(),
            "SSE frame missing data: {trimmed:?}"
        );
        events.push(SseEvent {
            event: event_name,
            data: data_lines.join("\n"),
        });
    }
    events
}

fn json_escape_inner(plaintext: &str) -> String {
    let quoted = serde_json::to_string(plaintext)
        .unwrap_or_else(|e| panic!("failed to serialize string: {e}"));
    quoted[1..quoted.len() - 1].to_owned()
}

fn rehydrate_text(
    input: &str,
    vault: &HashMap<Placeholder, (&str, Reversibility)>,
    target: RehydrationTarget,
    json_escape: bool,
) -> String {
    let found = find_placeholders(input);
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    for (span, placeholder) in found {
        out.push_str(&input[cursor..span.start()]);
        if let Some(&(plaintext, rev)) = vault.get(&placeholder) {
            if rev.permits(target) {
                if json_escape {
                    out.push_str(&json_escape_inner(plaintext));
                } else {
                    out.push_str(plaintext);
                }
            } else {
                out.push_str(&input[span.start()..span.end()]);
            }
        } else {
            // Collision safety: unregistered placeholders remain verbatim.
            out.push_str(&input[span.start()..span.end()]);
        }
        cursor = span.end();
    }
    out.push_str(&input[cursor..]);
    out
}

fn load_pair(subdir: &str, expected_name: &str) -> (SseExpected, Vec<SseEvent>) {
    let dir = protocols_dir().join(subdir);
    let exp_raw = fs::read_to_string(dir.join(expected_name))
        .unwrap_or_else(|e| panic!("failed to read {expected_name}: {e}"));
    let expected: SseExpected = serde_json::from_str(&exp_raw)
        .unwrap_or_else(|e| panic!("failed to parse {expected_name}: {e}"));
    assert_eq!(expected.schema_version, 1);
    let sse_raw = fs::read_to_string(dir.join(&expected.fixture_file))
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", expected.fixture_file));
    let events = parse_sse(&sse_raw);
    assert!(!events.is_empty());
    (expected, events)
}

fn build_vault(entries: &[VaultFixtureEntry]) -> HashMap<Placeholder, (&str, Reversibility)> {
    entries
        .iter()
        .map(|e| {
            (
                e.placeholder.clone(),
                (e.plaintext.as_str(), e.reversibility),
            )
        })
        .collect()
}

#[test]
fn anthropic_messages_sse_fixture_splits_and_rehydrates() {
    let (expected, events) = load_pair("anthropic", "messages_sse_text_and_tool_use.expected.json");
    assert_eq!(expected.protocol, "anthropic_messages_sse");
    let vault = build_vault(&expected.vault_entries);

    let mut raw_text = String::new();
    let mut text_splits = 0usize;
    let mut tool_splits = 0usize;
    let mut tool_id = String::new();
    let mut tool_name = String::new();
    let mut raw_tool_json = String::new();
    let mut saw_message_stop = false;

    for ev in &events {
        let payload: Value = serde_json::from_str(&ev.data).expect("valid JSON in SSE data");
        let ev_type = payload["type"].as_str().expect("Anthropic event type");
        assert_eq!(ev.event.as_deref(), Some(ev_type));
        match ev_type {
            "content_block_start" => {
                let block = &payload["content_block"];
                if block["type"].as_str() == Some("tool_use") {
                    tool_id = block["id"].as_str().unwrap().to_owned();
                    tool_name = block["name"].as_str().unwrap().to_owned();
                }
            }
            "content_block_delta" => {
                let delta = &payload["delta"];
                match delta["type"].as_str().unwrap() {
                    "text_delta" => {
                        let chunk = delta["text"].as_str().unwrap();
                        if pending_suffix_len(chunk) > 0 {
                            text_splits += 1;
                        }
                        raw_text.push_str(chunk);
                    }
                    "input_json_delta" => {
                        let chunk = delta["partial_json"].as_str().unwrap();
                        if pending_suffix_len(chunk) > 0 {
                            tool_splits += 1;
                        }
                        raw_tool_json.push_str(chunk);
                    }
                    other => panic!("unexpected Anthropic delta type {other}"),
                }
            }
            "message_stop" => saw_message_stop = true,
            _ => {}
        }
    }

    assert!(saw_message_stop, "missing message_stop event");
    assert!(
        text_splits >= 2,
        "fixture must test chunk-split placeholders in text_delta"
    );
    assert!(
        tool_splits >= 2,
        "fixture must test chunk-split placeholders in input_json_delta"
    );

    let rehydrated_text = rehydrate_text(&raw_text, &vault, RehydrationTarget::ChatText, false);
    assert_eq!(rehydrated_text, expected.expected_rehydrated_text);
    // One-way secret must remain redacted in chat text.
    assert!(rehydrated_text.contains("<ENV_SECRET_1>"));
    assert!(!rehydrated_text.contains("SynthMailPass"));
    // Unregistered placeholder and Rust generics stay untouched.
    assert!(rehydrated_text.contains("<UNREGISTERED_1>"));
    assert!(rehydrated_text.contains("Result<T, E>"));

    let rehydrated_tool_json = rehydrate_text(
        &raw_tool_json,
        &vault,
        RehydrationTarget::ToolArguments,
        true,
    );
    let parsed_args: Value = serde_json::from_str(&rehydrated_tool_json)
        .expect("rehydrated Anthropic tool input_json_delta must parse as valid JSON");
    assert_eq!(expected.expected_tool_calls.len(), 1);
    assert_eq!(tool_id, expected.expected_tool_calls[0].id);
    assert_eq!(tool_name, expected.expected_tool_calls[0].name);
    assert_eq!(parsed_args, expected.expected_tool_calls[0].arguments);
}

#[test]
fn openai_chat_completions_sse_fixture_splits_and_rehydrates() {
    let (expected, events) = load_pair("openai", "chat_completions_sse_tool_calls.expected.json");
    assert_eq!(expected.protocol, "openai_chat_completions_sse");
    let vault = build_vault(&expected.vault_entries);

    let mut raw_text = String::new();
    let mut text_splits = 0usize;
    let mut tool_splits = 0usize;
    let mut tool_id = String::new();
    let mut tool_name = String::new();
    let mut raw_tool_json = String::new();
    let mut saw_done = false;

    for ev in &events {
        if ev.data == "[DONE]" {
            saw_done = true;
            continue;
        }
        let payload: Value = serde_json::from_str(&ev.data).expect("valid JSON in OpenAI SSE");
        let delta = &payload["choices"][0]["delta"];
        if let Some(content) = delta["content"].as_str() {
            if pending_suffix_len(content) > 0 {
                text_splits += 1;
            }
            raw_text.push_str(content);
        }
        if let Some(tcs) = delta["tool_calls"].as_array() {
            for tc in tcs {
                if let Some(id) = tc["id"].as_str() {
                    tool_id = id.to_owned();
                }
                if let Some(name) = tc["function"]["name"].as_str() {
                    tool_name = name.to_owned();
                }
                if let Some(args) = tc["function"]["arguments"].as_str() {
                    if pending_suffix_len(args) > 0 {
                        tool_splits += 1;
                    }
                    raw_tool_json.push_str(args);
                }
            }
        }
    }

    assert!(saw_done, "missing [DONE] sentinel");
    assert!(text_splits >= 2);
    assert!(tool_splits >= 2);

    let rehydrated_text = rehydrate_text(&raw_text, &vault, RehydrationTarget::ChatText, false);
    assert_eq!(rehydrated_text, expected.expected_rehydrated_text);

    let rehydrated_tool_json = rehydrate_text(
        &raw_tool_json,
        &vault,
        RehydrationTarget::ToolArguments,
        true,
    );
    let parsed_args: Value = serde_json::from_str(&rehydrated_tool_json)
        .expect("rehydrated OpenAI tool_calls arguments must parse as valid JSON");
    assert_eq!(expected.expected_tool_calls.len(), 1);
    assert_eq!(tool_id, expected.expected_tool_calls[0].id);
    assert_eq!(tool_name, expected.expected_tool_calls[0].name);
    assert_eq!(parsed_args, expected.expected_tool_calls[0].arguments);
}

#[test]
fn openai_responses_sse_fixture_splits_and_rehydrates() {
    let (expected, events) = load_pair("openai", "responses_sse_stream.expected.json");
    assert_eq!(expected.protocol, "openai_responses_sse");
    let vault = build_vault(&expected.vault_entries);

    let mut raw_text = String::new();
    let mut text_splits = 0usize;
    let mut tool_splits = 0usize;
    let mut call_id = String::new();
    let mut tool_name = String::new();
    let mut raw_tool_json = String::new();
    let mut saw_completed = false;

    for ev in &events {
        let payload: Value = serde_json::from_str(&ev.data).expect("valid JSON in Responses SSE");
        let ev_type = payload["type"].as_str().expect("Responses event type");
        assert_eq!(ev.event.as_deref(), Some(ev_type));
        match ev_type {
            "response.output_item.added" => {
                let item = &payload["item"];
                if item["type"].as_str() == Some("function_call") {
                    call_id = item["call_id"].as_str().unwrap().to_owned();
                    tool_name = item["name"].as_str().unwrap().to_owned();
                }
            }
            "response.output_text.delta" => {
                let chunk = payload["delta"].as_str().unwrap();
                if pending_suffix_len(chunk) > 0 {
                    text_splits += 1;
                }
                raw_text.push_str(chunk);
            }
            "response.function_call_arguments.delta" => {
                let chunk = payload["delta"].as_str().unwrap();
                if pending_suffix_len(chunk) > 0 {
                    tool_splits += 1;
                }
                raw_tool_json.push_str(chunk);
            }
            "response.completed" => saw_completed = true,
            _ => {}
        }
    }

    assert!(saw_completed, "missing response.completed event");
    assert!(text_splits >= 2);
    assert!(tool_splits >= 2);

    let rehydrated_text = rehydrate_text(&raw_text, &vault, RehydrationTarget::ChatText, false);
    assert_eq!(rehydrated_text, expected.expected_rehydrated_text);

    let rehydrated_tool_json = rehydrate_text(
        &raw_tool_json,
        &vault,
        RehydrationTarget::ToolArguments,
        true,
    );
    let parsed_args: Value = serde_json::from_str(&rehydrated_tool_json)
        .expect("rehydrated Responses function_call arguments must parse as valid JSON");
    assert_eq!(expected.expected_tool_calls.len(), 1);
    assert_eq!(call_id, expected.expected_tool_calls[0].id);
    assert_eq!(tool_name, expected.expected_tool_calls[0].name);
    assert_eq!(parsed_args, expected.expected_tool_calls[0].arguments);
}

#[cfg(test)]
#[path = "sse_fixtures/streaming.rs"]
mod streaming;
