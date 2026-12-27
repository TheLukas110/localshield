//! Only assistant text and tool input values are eligible for rehydration.
//! Never resolve identifiers, signatures, field names or arbitrary metadata.
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::http::WorkCancellation;
use localshield_core::RehydrationTarget::{self, ChatText, ToolArguments};
use localshield_core::placeholder::find_placeholders;
use localshield_core::{
    AuditFinding, DetectorStage, EntityType, Gate, PipelineStage, Placeholder, ScanInput,
    SensitiveString, ShieldError,
};
use localshield_streaming::Protocol;
use localshield_vault::PipelineRequest;

use crate::json::{Edits, Node};
use crate::{LIMIT, Result, Session, malformed};

fn check_cancelled(cancel: Option<&WorkCancellation>) -> Result<()> {
    if cancel.is_some_and(WorkCancellation::cancelled) {
        return Err(ShieldError::Timeout {
            stage: PipelineStage::Rehydrate,
            timeout_ms: 0,
        });
    }
    Ok(())
}

pub(crate) struct ResolvedItem {
    pub target: RehydrationTarget,
    pub entity_type: EntityType,
    pub placeholder: Placeholder,
}

pub(crate) fn record_rehydrated_batch(
    session: &Session,
    host: &str,
    items: Vec<ResolvedItem>,
    latency_us: u64,
) -> Result<()> {
    if items.is_empty() {
        return Ok(());
    }
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| malformed())?
        .as_millis() as u64;
    let mut chat_findings: Vec<AuditFinding> = Vec::new();
    let mut tool_findings: Vec<AuditFinding> = Vec::new();
    for item in items {
        let bucket = match item.target {
            ChatText => &mut chat_findings,
            ToolArguments | RehydrationTarget::ApprovedLocalTool => &mut tool_findings,
        };
        if let Some(existing) = bucket.iter_mut().find(|f| {
            f.entity_type == item.entity_type
                && f.placeholder_id.as_ref() == Some(&item.placeholder)
        }) {
            existing.count = existing.count.saturating_add(1);
        } else {
            bucket.push(AuditFinding {
                entity_type: item.entity_type,
                detector_stage: DetectorStage::Deterministic,
                count: 1,
                placeholder_id: Some(item.placeholder),
                sha256_prefix_salted: None,
            });
        }
    }
    for (gate, findings) in [
        (Gate::UserPrompt, chat_findings),
        (Gate::McpToolArgs, tool_findings),
    ] {
        if !findings.is_empty() {
            let req = PipelineRequest::new(&session.id, ScanInput::new("", gate))
                .with_audit_metadata(None, timestamp, None, Some(host));
            session
                .pipeline
                .record_rehydrated(&req, findings, latency_us)?;
        }
    }
    Ok(())
}

pub(crate) fn rewrite(
    session: &Session,
    protocol: Protocol,
    host: &str,
    input: &str,
    cancel: Option<&WorkCancellation>,
) -> Result<SensitiveString> {
    check_cancelled(cancel)?;
    let started = Instant::now();
    let root = Node::parse(input)?;
    let mut edits = Edits::new(input);
    let mut resolved = Vec::new();
    let mut thinking = Vec::new();
    match protocol {
        Protocol::Anthropic => {
            for part in root.require("content")?.array()? {
                match part.kind()? {
                    "thinking" | "redacted_thinking" => {
                        if let Some(key) = crate::thinking::digest(part)? {
                            thinking.push(key);
                        }
                    }
                    "text" => session.restore(
                        part.require("text")?,
                        ChatText,
                        &mut edits,
                        &mut resolved,
                    )?,
                    "tool_use" => {
                        session.tool_object(part.require("input")?, &mut edits, &mut resolved)?
                    }
                    _ => (),
                }
            }
        }
        Protocol::ChatCompletions => {
            for choice in root.require("choices")?.array()? {
                let message = choice.require("message")?;
                if !matches!(message, Node::Object(_)) {
                    return Err(malformed());
                }
                match message.get("content") {
                    None | Some(Node::Literal("null")) => (),
                    Some(Node::Array(parts)) => session.parts(parts, &mut edits, &mut resolved)?,
                    Some(text) => session.restore(text, ChatText, &mut edits, &mut resolved)?,
                }
                match message.get("tool_calls") {
                    None | Some(Node::Literal("null")) => (),
                    Some(calls) => {
                        for call in calls.array()? {
                            session.arguments(
                                call.require("function")?,
                                &mut edits,
                                &mut resolved,
                            )?;
                        }
                    }
                }
                match message.get("function_call") {
                    None | Some(Node::Literal("null")) => (),
                    Some(function) => session.arguments(function, &mut edits, &mut resolved)?,
                }
            }
        }
        Protocol::Responses => {
            for item in root.require("output")?.array()? {
                match item.kind()? {
                    "message" => session.parts(
                        item.require("content")?.array()?,
                        &mut edits,
                        &mut resolved,
                    )?,
                    "function_call" => session.arguments(item, &mut edits, &mut resolved)?,
                    "custom_tool_call" => session.restore(
                        item.require("input")?,
                        ToolArguments,
                        &mut edits,
                        &mut resolved,
                    )?,
                    "local_shell_call" => {
                        crate::request::visit_shell_args(item.require("action")?, |field| {
                            session.restore(field, ToolArguments, &mut edits, &mut resolved)
                        })?
                    }
                    _ => (),
                }
            }
        }
    }
    check_cancelled(cancel)?;
    let output = edits.apply()?;
    check_cancelled(cancel)?;
    let latency_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    record_rehydrated_batch(session, host, resolved, latency_us)?;
    for key in thinking {
        check_cancelled(cancel)?;
        session.thinking.remember(key)?;
    }
    Ok(output)
}

impl Session {
    /// Restore only the selected object in a previously inspected local tool request.
    pub fn restore_arguments(
        &self,
        input: &str,
        arguments: &Node<'_>,
        host: &str,
    ) -> Result<SensitiveString> {
        let started = Instant::now();
        let mut edits = Edits::new(input);
        let mut resolved = Vec::new();
        self.tool_object(arguments, &mut edits, &mut resolved)?;
        let output = edits.apply()?;
        if !resolved.is_empty() {
            self.verify_restored(output.expose(), host)?;
        }
        record_rehydrated_batch(self, host, resolved, started.elapsed().as_micros() as u64)?;
        Ok(output)
    }

    fn parts(
        &self,
        parts: &[Node<'_>],
        edits: &mut Edits<'_>,
        resolved: &mut Vec<ResolvedItem>,
    ) -> Result<()> {
        for part in parts {
            if matches!(part.kind()?, "text" | "output_text") {
                self.restore(part.require("text")?, ChatText, edits, resolved)?;
            }
        }
        Ok(())
    }

    fn arguments(
        &self,
        function: &Node<'_>,
        edits: &mut Edits<'_>,
        resolved: &mut Vec<ResolvedItem>,
    ) -> Result<()> {
        let field = function.require("arguments")?;
        let json = field.text()?;
        let mut nested = Edits::new(json);
        self.tool_object(&Node::parse(json)?, &mut nested, resolved)?;
        edits.replace(field, nested.apply()?.expose())
    }

    fn tool_object(
        &self,
        node: &Node<'_>,
        edits: &mut Edits<'_>,
        resolved: &mut Vec<ResolvedItem>,
    ) -> Result<()> {
        if !matches!(node, Node::Object(_)) {
            return Err(malformed());
        }
        self.tool_values(node, edits, resolved)
    }

    fn tool_values(
        &self,
        node: &Node<'_>,
        edits: &mut Edits<'_>,
        resolved: &mut Vec<ResolvedItem>,
    ) -> Result<()> {
        match node {
            Node::Object(fields) => {
                for (_, value) in fields {
                    self.tool_values(value, edits, resolved)?;
                }
            }
            Node::Array(items) => {
                for value in items {
                    self.tool_values(value, edits, resolved)?;
                }
            }
            Node::Text(..) => self.restore(node, ToolArguments, edits, resolved)?,
            Node::Literal(_) => (),
        }
        Ok(())
    }

    fn restore(
        &self,
        field: &Node<'_>,
        target: RehydrationTarget,
        edits: &mut Edits<'_>,
        resolved: &mut Vec<ResolvedItem>,
    ) -> Result<()> {
        let text = field.text()?;
        let mut changes = Vec::new();
        let mut size = text.len();
        for (span, key) in find_placeholders(text) {
            if let Some(entry) = self
                .pipeline
                .resolve_placeholder_entry(&self.id, &key, target)?
            {
                let value = entry.original;
                size = size - span.byte_len() + value.len();
                if size > LIMIT {
                    return Err(malformed());
                }
                resolved.push(ResolvedItem {
                    target,
                    entity_type: entry.entity_type,
                    placeholder: key,
                });
                changes.push((span, value));
            }
        }
        if !changes.is_empty() {
            let mut output = String::with_capacity(size);
            let mut pos = 0;
            for (span, value) in changes {
                output.push_str(&text[pos..span.start()]);
                output.push_str(value.expose());
                pos = span.end();
            }
            output.push_str(&text[pos..]);
            edits.replace(field, SensitiveString::from(output).expose())?;
        }
        Ok(())
    }
}
