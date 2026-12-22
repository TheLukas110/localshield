//! The five mandatory data gates (HANDOFF.md §4.2).

use std::fmt;

use serde::{Deserialize, Serialize};

/// One of the five data gates every payload fragment must pass through.
///
/// The serialized names are the exact values used in the audit log
/// (`gate` field, HANDOFF.md §4.3 Stufe 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Gate {
    /// Gate 1: direct user input (`messages[].content` with `role: user`, Responses `input`).
    UserPrompt,
    /// Gate 2: system prompts and injected context files (`system`, `CLAUDE.md`, `AGENTS.md`).
    /// **Must never be skipped.**
    SystemPrompt,
    /// Gate 3: RAG chunks, embedded files, logs, `.env` contents, documents.
    RagChunk,
    /// Gate 4: tool-call arguments (`tool_use.input`, `tool_calls[].function.arguments`, MCP `tools/call`).
    McpToolArgs,
    /// Gate 5: tool results returned to the model (`tool_result`, `role: tool`, MCP results).
    ToolResult,
}

impl Gate {
    /// All gates, in canonical order. Useful for exhaustive coverage tests.
    pub const ALL: [Gate; 5] = [
        Gate::UserPrompt,
        Gate::SystemPrompt,
        Gate::RagChunk,
        Gate::McpToolArgs,
        Gate::ToolResult,
    ];

    /// Stable machine-readable name (identical to the serde representation).
    pub const fn as_str(self) -> &'static str {
        match self {
            Gate::UserPrompt => "user_prompt",
            Gate::SystemPrompt => "system_prompt",
            Gate::RagChunk => "rag_chunk",
            Gate::McpToolArgs => "mcp_tool_args",
            Gate::ToolResult => "tool_result",
        }
    }

    /// 1-based gate number as used in the specification ("Tor 1" … "Tor 5").
    pub const fn number(self) -> u8 {
        match self {
            Gate::UserPrompt => 1,
            Gate::SystemPrompt => 2,
            Gate::RagChunk => 3,
            Gate::McpToolArgs => 4,
            Gate::ToolResult => 5,
        }
    }
}

impl fmt::Display for Gate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serde_names_match_audit_spec() {
        for gate in Gate::ALL {
            let json = serde_json::to_string(&gate).unwrap();
            assert_eq!(json, format!("\"{}\"", gate.as_str()));
            let back: Gate = serde_json::from_str(&json).unwrap();
            assert_eq!(back, gate);
        }
    }

    #[test]
    fn numbers_are_one_to_five_in_order() {
        let numbers: Vec<u8> = Gate::ALL.iter().map(|g| g.number()).collect();
        assert_eq!(numbers, vec![1, 2, 3, 4, 5]);
    }
}
