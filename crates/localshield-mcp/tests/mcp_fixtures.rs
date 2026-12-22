//! Structural validation of the P0.3 MCP JSON-RPC 2.0 test fixture.

use std::fs;
use std::path::Path;

use localshield_core::placeholder::find_placeholders;
use serde_json::Value;

#[test]
fn mcp_tools_call_and_list_fixture_is_valid() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("testdata/protocols/mcp/tools_call_and_list.json");
    let raw = fs::read_to_string(&path).expect("read mcp fixture");
    let doc: Value = serde_json::from_str(&raw).expect("parse mcp fixture");

    assert_eq!(doc["schema_version"].as_u64(), Some(1));
    assert_eq!(doc["tools_call_request"]["jsonrpc"].as_str(), Some("2.0"));
    assert_eq!(
        doc["tools_call_request"]["method"].as_str(),
        Some("tools/call")
    );
    let req_iban = doc["tools_call_request"]["params"]["arguments"]["iban"]
        .as_str()
        .unwrap();
    assert_eq!(find_placeholders(req_iban).len(), 1);

    let resp_text = doc["tools_call_response_with_leaks"]["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    assert!(resp_text.contains("DE89 3704 0044 0532 0130 00"));
    assert!(resp_text.contains("1237 010180"));
    assert!(resp_text.contains("postgres://"));

    let mut names: Vec<String> = doc["tools_list_unsorted_response"]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect();
    let expected_sorted: Vec<String> = doc["expected_sorted_tool_names"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    assert_ne!(
        names, expected_sorted,
        "fixture tools/list must start unsorted"
    );
    names.sort();
    assert_eq!(names, expected_sorted);
}
