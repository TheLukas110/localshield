//! Translate only protocol-defined payload fields. IDs, tool names, signatures,
//! thinking blocks and other metadata never go through the vault.

use localshield_core::RehydrationTarget::{ChatText, ToolArguments};
use serde::Deserialize;
use serde_json::value::RawValue;

use super::delta::{Channel, Deltas};
use super::{Protocol, Result, malformed};

fn parse<'a, T: Deserialize<'a>>(data: &'a str) -> Result<T> {
    if !data.trim_start().starts_with('{') {
        return Err(malformed("expected JSON object"));
    }
    serde_json::from_str(data).map_err(|_| malformed("invalid SSE JSON or field type"))
}

fn required<T>(field: Option<T>) -> Result<T> {
    field.ok_or_else(|| malformed("missing required SSE field"))
}

#[derive(Deserialize)]
struct Event<'a> {
    #[serde(rename = "type")]
    kind: Option<&'a str>,
    index: Option<u64>,
    output_index: Option<u64>,
    content_index: Option<u64>,
    #[serde(borrow)]
    delta: Option<&'a RawValue>,
    content_block: Option<&'a RawValue>,
    text: Option<&'a RawValue>,
    arguments: Option<&'a RawValue>,
    item: Option<&'a RawValue>,
    part: Option<&'a RawValue>,
    response: Option<&'a RawValue>,
    choices: Option<Vec<Choice<'a>>>,
    error: Option<&'a RawValue>,
}

pub(super) fn rewrite(
    protocol: Protocol,
    name: Option<&str>,
    data: &str,
    deltas: &mut Deltas<'_>,
) -> Result<bool> {
    if protocol == Protocol::ChatCompletions
        && data.trim_matches([' ', '\n', '\r', '\t']) == "[DONE]"
    {
        return Ok(true);
    }
    let event: Event = parse(data)?;
    if event.error.is_some() {
        return Err(malformed("upstream SSE error"));
    }
    if name.is_some_and(|n| Some(n) != event.kind && n != "message" && !n.is_empty()) {
        return Err(malformed("SSE event type mismatch"));
    }
    match protocol {
        Protocol::Anthropic => anthropic(required(event.kind)?, event, data, deltas),
        Protocol::Responses => responses(required(event.kind)?, event, data, deltas),
        Protocol::ChatCompletions => {
            for choice in required(event.choices)? {
                choice.apply(data, deltas)?;
            }
            Ok(false)
        }
    }
}

#[derive(Deserialize)]
struct BlockDelta<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    #[serde(borrow)]
    text: Option<&'a RawValue>,
    partial_json: Option<&'a RawValue>,
}

fn anthropic(kind: &str, event: Event<'_>, data: &str, deltas: &mut Deltas<'_>) -> Result<bool> {
    match kind {
        "content_block_start" => {
            let i = required(event.index)?;
            let block: Part = parse(required(event.content_block)?.get())?;
            if block.kind == "text" {
                deltas.delta(data, required(block.text)?, Channel::Text(i, 0))?;
            }
        }
        "content_block_delta" => {
            let i = required(event.index)?;
            let delta: BlockDelta = parse(required(event.delta)?.get())?;
            match delta.kind {
                "text_delta" => deltas.delta(data, required(delta.text)?, Channel::Text(i, 0))?,
                "input_json_delta" => {
                    deltas.delta(data, required(delta.partial_json)?, Channel::Tool(i, 0))?
                }
                "thinking_delta" | "signature_delta" | "citations_delta" => (),
                _ => return Err(malformed("unsupported content block delta")),
            }
        }
        "content_block_stop" => deltas.close_output(required(event.index)?)?,
        "message_stop" => return Ok(true),
        "message_start" | "message_delta" | "ping" => (),
        _ => return Err(malformed("unsupported Anthropic event")),
    }
    Ok(false)
}

#[derive(Deserialize)]
struct Choice<'a> {
    index: u64,
    #[serde(borrow)]
    delta: ChatDelta<'a>,
    finish_reason: Option<String>,
}

#[derive(Deserialize)]
struct ChatDelta<'a> {
    #[serde(borrow)]
    content: Option<&'a RawValue>,
    tool_calls: Option<Vec<ToolCall<'a>>>,
}

#[derive(Deserialize)]
struct ToolCall<'a> {
    index: u64,
    #[serde(borrow)]
    function: Function<'a>,
}

#[derive(Deserialize)]
struct Function<'a> {
    #[serde(borrow)]
    arguments: Option<&'a RawValue>,
}

impl Choice<'_> {
    fn apply(self, data: &str, deltas: &mut Deltas<'_>) -> Result<()> {
        if let Some(content) = self.delta.content {
            deltas.delta(data, content, Channel::Text(self.index, 0))?;
        }
        for call in self.delta.tool_calls.into_iter().flatten() {
            let channel = Channel::Tool(self.index, call.index);
            if let Some(arguments) = call.function.arguments {
                deltas.delta(data, arguments, channel)?;
            } else {
                // A name-only first delta still needs a complete JSON object later.
                deltas.arguments(channel, "")?;
            }
        }
        if self.finish_reason.is_some() {
            deltas.close_output(self.index)?;
        }
        Ok(())
    }
}

#[derive(Deserialize)]
struct Response<'a> {
    #[serde(borrow)]
    output: Option<Vec<Item<'a>>>,
}

#[derive(Deserialize)]
struct Item<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    #[serde(borrow)]
    arguments: Option<&'a RawValue>,
    content: Option<Vec<Part<'a>>>,
}

#[derive(Deserialize)]
struct Part<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    #[serde(borrow)]
    text: Option<&'a RawValue>,
}

impl Part<'_> {
    fn snapshot(self, data: &str, deltas: &mut Deltas<'_>) -> Result<()> {
        if self.kind == "output_text" {
            deltas.snapshot(data, required(self.text)?, ChatText)?;
        }
        Ok(())
    }
}

impl Item<'_> {
    fn snapshot(self, data: &str, deltas: &mut Deltas<'_>) -> Result<()> {
        match self.kind {
            "message" => {
                for part in required(self.content)? {
                    part.snapshot(data, deltas)?;
                }
            }
            "function_call" => deltas.snapshot(data, required(self.arguments)?, ToolArguments)?,
            _ => (),
        }
        Ok(())
    }
}

fn responses(kind: &str, event: Event<'_>, data: &str, deltas: &mut Deltas<'_>) -> Result<bool> {
    match kind {
        "response.output_text.delta" | "response.function_call_arguments.delta" => {
            let i = required(event.output_index)?;
            let channel = if kind == "response.output_text.delta" {
                Channel::Text(i, required(event.content_index)?)
            } else {
                Channel::Tool(i, 0)
            };
            deltas.delta(data, required(event.delta)?, channel)?;
        }
        "response.output_text.done" => {
            let key = Channel::Text(
                required(event.output_index)?,
                required(event.content_index)?,
            );
            deltas.close(key)?;
            deltas.snapshot(data, required(event.text)?, ChatText)?;
        }
        "response.function_call_arguments.done" => {
            let key = Channel::Tool(required(event.output_index)?, 0);
            deltas.close(key)?;
            deltas.snapshot(data, required(event.arguments)?, ToolArguments)?;
        }
        "response.content_part.done" => {
            deltas.close(Channel::Text(
                required(event.output_index)?,
                required(event.content_index)?,
            ))?;
            parse::<Part>(required(event.part)?.get())?.snapshot(data, deltas)?;
        }
        "response.output_item.done" => {
            deltas.close_output(required(event.output_index)?)?;
            parse::<Item>(required(event.item)?.get())?.snapshot(data, deltas)?;
        }
        "response.completed" => {
            let response: Response = parse(required(event.response)?.get())?;
            for item in response.output.into_iter().flatten() {
                item.snapshot(data, deltas)?;
            }
            return Ok(true);
        }
        "response.failed" | "response.incomplete" | "error" => {
            return Err(malformed("upstream response failed"));
        }
        _ if kind.starts_with("response.") => (),
        _ => return Err(malformed("unsupported Responses event")),
    }
    Ok(false)
}
