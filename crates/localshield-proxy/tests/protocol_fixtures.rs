//! Structural validation of the P0.3 Anthropic & OpenAI JSON protocol fixtures.
//!
//! Ensures all recorded request/response fixtures parse cleanly and cover all 5 data gates
//! (`system` string & content-block array with `cache_control`, `developer`, `instructions`,
//! `user`, `document`, `tool_use`, `tool_result`, `tool_calls`, `role: tool`, `function_call`,
//! `function_call_output`).

use std::fs;
use std::path::{Path, PathBuf};

use localshield_core::placeholder::find_placeholders;
use serde_json::Value;

fn protocols_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("testdata/protocols")
}

fn load_json(rel: &str) -> Value {
    let path = protocols_dir().join(rel);
    let raw = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("invalid JSON in {}: {e}", path.display()))
}

#[test]
fn anthropic_request_and_response_fixtures_cover_all_gates() {
    // 1. System as string (Gate 2) + user message (Gate 1) + tools
    let req_str = load_json("anthropic/messages_request_system_string.json");
    assert!(req_str["system"].is_string());
    assert!(req_str["messages"].as_array().unwrap().len() == 1);
    assert!(req_str["tools"].is_array());

    // 2. System as content-block array with cache_control + document + thinking + tool_use + tool_result
    let req_all = load_json("anthropic/messages_request_all_gates.json");
    let sys_blocks = req_all["system"].as_array().unwrap();
    assert_eq!(sys_blocks.len(), 2);
    assert!(
        sys_blocks
            .iter()
            .all(|b| b["cache_control"]["type"].as_str() == Some("ephemeral")),
        "cache_control markers must be present for prompt-cache stability tests"
    );
    let msgs = req_all["messages"].as_array().unwrap();
    assert_eq!(msgs.len(), 3);
    assert_eq!(msgs[0]["content"][1]["type"].as_str(), Some("document"));
    assert_eq!(msgs[1]["content"][0]["type"].as_str(), Some("thinking"));
    assert_eq!(msgs[1]["content"][1]["type"].as_str(), Some("tool_use"));
    assert_eq!(msgs[2]["content"][0]["type"].as_str(), Some("tool_result"));

    // 3. Hard-secret fail-closed block fixture (Gate 2 + Gate 5)
    let req_block = load_json("anthropic/messages_request_blocked_secret.json");
    assert!(
        req_block["system"]
            .as_str()
            .unwrap()
            .contains("sk-ant-api03-")
    );
    assert!(
        req_block["messages"][0]["content"][0]["content"]
            .as_str()
            .unwrap()
            .contains("postgres://")
    );

    // 4. Non-streaming response with placeholders in text and tool_use.input
    let resp = load_json("anthropic/messages_response_non_streaming.json");
    let text = resp["content"][0]["text"].as_str().unwrap();
    assert!(find_placeholders(text).len() >= 4);
    assert_eq!(resp["content"][1]["type"].as_str(), Some("tool_use"));
}

#[test]
fn openai_chat_and_responses_fixtures_cover_all_gates() {
    // 1. Chat Completions request: developer + system (Gate 2), user (Gate 1/3), tool_calls (Gate 4), tool (Gate 5)
    let chat_req = load_json("openai/chat_completions_request.json");
    let roles: Vec<&str> = chat_req["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["role"].as_str().unwrap())
        .collect();
    assert_eq!(
        roles,
        vec!["developer", "system", "user", "assistant", "tool"]
    );
    let tool_args = chat_req["messages"][3]["tool_calls"][0]["function"]["arguments"]
        .as_str()
        .unwrap();
    let parsed_args: Value = serde_json::from_str(tool_args).expect("valid tool_calls JSON");
    assert!(parsed_args["iban"].is_string());

    // 2. Chat Completions non-streaming response
    let chat_resp = load_json("openai/chat_completions_response_non_streaming.json");
    let content = chat_resp["choices"][0]["message"]["content"]
        .as_str()
        .unwrap();
    assert!(find_placeholders(content).len() >= 3);

    // 3. Responses API request: instructions (Gate 2), message (Gate 1), function_call (Gate 4), function_call_output (Gate 5)
    let resp_req = load_json("openai/responses_request.json");
    assert!(resp_req["instructions"].is_string());
    let types: Vec<&str> = resp_req["input"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["type"].as_str().unwrap())
        .collect();
    assert_eq!(
        types,
        vec!["message", "function_call", "function_call_output"]
    );
    let fc_args = resp_req["input"][1]["arguments"].as_str().unwrap();
    let parsed_fc: Value = serde_json::from_str(fc_args).expect("valid function_call JSON");
    assert!(parsed_fc["steuer_id"].is_string());
}
