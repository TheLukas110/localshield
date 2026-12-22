//! Classify protocol envelopes before descending into arbitrary user data.
//! In particular, a "role" or "type" inside a tool argument cannot change its gate.
use std::collections::HashSet;
use std::ops::Range;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use localshield_core::placeholder::find_placeholders;
use localshield_core::{EntityCategory, Gate, Placeholder, ScanInput, SensitiveString, VaultError};
use localshield_streaming::Protocol;
use localshield_vault::PipelineRequest;
use serde::de::IgnoredAny;

use crate::json::{Edits, Node};
use crate::{Result, Session, malformed};

#[derive(Clone, Copy)]
enum Scope {
    Root(Protocol),
    Message(Protocol),
    Content(Gate),
    DocumentSource,
    Call,
    Function,
    Arguments,
    Data(Gate),
    Payload(Gate),
    Embedded(Gate),
}

impl Scope {
    fn gate(self) -> Gate {
        match self {
            Self::Root(_) | Self::Message(_) => Gate::UserPrompt,
            Self::Content(gate) | Self::Data(gate) | Self::Payload(gate) | Self::Embedded(gate) => {
                gate
            }
            Self::DocumentSource => Gate::RagChunk,
            Self::Call | Self::Function | Self::Arguments => Gate::McpToolArgs,
        }
    }

    fn classify(self, node: &Node<'_>) -> Result<Self> {
        use Gate::*;
        match self {
            Self::Message(protocol) => {
                if protocol == Protocol::Responses {
                    match node.get("type").map(Node::text).transpose()? {
                        Some("function_call") => return Ok(Self::Function),
                        Some("function_call_output") => {
                            optional_content(node.require("output")?)?;
                            return Ok(Self::Content(ToolResult));
                        }
                        Some("message") | None => (),
                        Some("reasoning" | "item_reference") => return Ok(Self::Data(RagChunk)),
                        _ => return Err(malformed()),
                    }
                }
                let role = node.require("role")?.text()?;
                let gate = match (protocol, role) {
                    (_, "user" | "assistant") => UserPrompt,
                    (Protocol::ChatCompletions | Protocol::Responses, "system" | "developer") => {
                        SystemPrompt
                    }
                    (Protocol::ChatCompletions, "tool" | "function") => ToolResult,
                    _ => return Err(malformed()),
                };
                let calls = node
                    .get("tool_calls")
                    .is_some_and(|v| !matches!(v, Node::Literal("null")))
                    || node
                        .get("function_call")
                        .is_some_and(|v| !matches!(v, Node::Literal("null")));
                let refusal = node
                    .get("refusal")
                    .is_some_and(|v| !matches!(v, Node::Literal("null")));
                match node.get("content") {
                    None | Some(Node::Literal("null"))
                        if (calls || refusal) && role == "assistant" => {}
                    Some(value) => content(value)?,
                    None => return Err(malformed()),
                }
                Ok(Self::Content(gate))
            }
            Self::Call => {
                node.require("function")?;
                Ok(self)
            }
            Self::Content(gate) => match node.kind()? {
                "text" | "input_text" | "output_text" => {
                    node.require("text")?.text()?;
                    Ok(self)
                }
                "tool_use" | "server_tool_use" => {
                    if !matches!(node.require("input")?, Node::Object(_)) {
                        return Err(malformed());
                    }
                    Ok(Self::Data(McpToolArgs))
                }
                "tool_result" => {
                    if let Some(c) = node.get("content") {
                        optional_content(c)?;
                    }
                    Ok(Self::Content(ToolResult))
                }
                "document" => {
                    let source = node.require("source")?;
                    match source.kind()? {
                        "text" => {
                            source.require("data")?.text()?;
                        }
                        "content" => content(source.require("content")?)?,
                        _ => return Err(malformed()),
                    }
                    Ok(Self::Content(RagChunk))
                }
                "input_file" | "file" => {
                    // File IDs and encoded uploads do not give Stage 1 access
                    // to the file text. Only accept inspectable inline text.
                    let file = node.get("file").unwrap_or(node);
                    for field in [node, file] {
                        if ["file_data", "file_id", "file_url"]
                            .iter()
                            .any(|key| field.get(key).is_some())
                        {
                            return Err(malformed());
                        }
                    }
                    file.require("text")?.text()?;
                    Ok(Self::Data(RagChunk))
                }
                "thinking" => {
                    node.require("thinking")?.text()?;
                    Ok(Self::Data(gate))
                }
                "refusal" => Ok(Self::Data(gate)),
                // No OCR, opaque thinking or binary transport in Stage 1.
                _ => Err(malformed()),
            },
            _ => Ok(self),
        }
    }

    fn child(self, key: &str, value: &Node<'_>) -> Result<Self> {
        use Gate::*;
        Ok(match (self, key) {
            (Self::Root(protocol), "messages") => Self::Message(protocol),
            (Self::Root(Protocol::Responses), "input") if matches!(value, Node::Array(_)) => {
                Self::Message(Protocol::Responses)
            }
            (Self::Root(_), "system" | "instructions") => {
                if matches!(value, Node::Literal("null")) {
                    Self::Data(SystemPrompt)
                } else {
                    optional_content(value)?;
                    Self::Content(SystemPrompt)
                }
            }
            (Self::Root(_), "tools") => {
                if !matches!(value, Node::Literal("null")) {
                    value.array()?;
                }
                Self::Data(SystemPrompt)
            }
            (Self::Content(gate), "content" | "output" | "text") => Self::Content(gate),
            (Self::Content(RagChunk), "source") => Self::DocumentSource,
            (Self::DocumentSource, "content") => Self::Content(RagChunk),
            (Self::Content(_), "tool_calls") => {
                if matches!(value, Node::Literal("null")) {
                    Self::Data(self.gate())
                } else {
                    nonempty_objects(value)?;
                    Self::Call
                }
            }
            (Self::Call, "function") => Self::Function,
            (Self::Content(_), "function_call") => {
                if matches!(value, Node::Literal("null")) {
                    Self::Data(self.gate())
                } else {
                    if !matches!(value, Node::Object(_)) {
                        return Err(malformed());
                    }
                    Self::Function
                }
            }
            (Self::Function, "arguments") => Self::Arguments,
            (_, "documents" | "files" | "attachments") if matches!(self, Self::Root(_)) => {
                Self::Data(RagChunk)
            }
            (Self::Payload(UserPrompt), "systemPrompt" | "system" | "instructions") => {
                Self::Payload(SystemPrompt)
            }
            (Self::Payload(UserPrompt), "resources" | "resource" | "documents" | "files") => {
                Self::Payload(RagChunk)
            }
            (Self::Payload(_) | Self::Embedded(_), _) => self,
            _ => Self::Data(self.gate()),
        })
    }
}

fn objects_allow_empty(value: &Node<'_>) -> Result<()> {
    let list = value.array()?;
    if !list.iter().all(|n| matches!(n, Node::Object(_))) {
        return Err(malformed());
    }
    Ok(())
}

fn nonempty_objects(value: &Node<'_>) -> Result<()> {
    let list = value.array()?;
    if list.is_empty() || !list.iter().all(|n| matches!(n, Node::Object(_))) {
        return Err(malformed());
    }
    Ok(())
}

fn content(value: &Node<'_>) -> Result<()> {
    match value {
        Node::Text(..) => Ok(()),
        _ => nonempty_objects(value),
    }
}

fn optional_content(value: &Node<'_>) -> Result<()> {
    match value {
        Node::Text(..) | Node::Literal("null") => Ok(()),
        _ => objects_allow_empty(value),
    }
}

pub(crate) fn rewrite(
    session: &Session,
    protocol: Protocol,
    host: &str,
    input: &str,
) -> Result<(SensitiveString, bool)> {
    let root = Node::parse(input)?;
    match protocol {
        Protocol::Responses => content(root.require("input")?)?,
        _ => nonempty_objects(root.require("messages")?)?,
    }
    let stream = match root.get("stream") {
        None | Some(Node::Literal("false" | "null")) => false,
        Some(Node::Literal("true")) => true,
        _ => return Err(malformed()),
    };
    Ok((
        protect(session, &root, Scope::Root(protocol), host, input)?,
        stream,
    ))
}

impl Session {
    // Restoration can create a secret in context, e.g. a password assignment.
    // Re-check the final document without allocating placeholders or recording
    // false redactions for values explicitly permitted in local arguments.
    pub(super) fn verify_restored(&self, input: &str, host: &str) -> Result<()> {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| malformed())?
            .as_millis() as u64;
        Pass {
            session: self,
            host,
            timestamp,
            phase: Phase::Verify,
            dirty_tokens: &mut HashSet::new(),
            redacted_any: &mut false,
        }
        .walk(
            &Node::parse(input)?,
            Scope::Payload(Gate::McpToolArgs),
            &mut Edits::new(input),
        )
    }

    /// Inspect an entire protocol message, including escaped JSON/JSONL and credentials.
    pub fn protect_json(&self, input: &str, gate: Gate, host: &str) -> Result<SensitiveString> {
        if input.len() > crate::LIMIT {
            return Err(malformed());
        }
        protect(
            self,
            &Node::parse(input)?,
            Scope::Payload(gate),
            host,
            input,
        )
    }
}

fn protect(
    session: &Session,
    root: &Node<'_>,
    scope: Scope,
    host: &str,
    input: &str,
) -> Result<SensitiveString> {
    let started = Instant::now();
    let mut edits = Edits::new(input);
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| malformed())?
        .as_millis() as u64;

    // 1. Preflight all structural tokens and content fields for blocks/errors
    //    before mutating the vault or writing Redacted/Allowed audit records,
    //    recording which string tokens actually require redaction.
    let mut dirty_tokens: HashSet<(usize, usize)> = HashSet::new();
    let mut redacted_any = false;
    {
        let mut preflight = Pass {
            session,
            host,
            timestamp,
            phase: Phase::Preflight,
            dirty_tokens: &mut dirty_tokens,
            redacted_any: &mut redacted_any,
        };
        preflight.walk(root, scope, &mut edits)?;
    }

    // 2 & 3. Serialize `(Reserve -> Redact)` per session so concurrent requests on
    //        the same session cannot race literal reservations against new allocations.
    let _mutation_guard = session
        .mutation_lock
        .lock()
        .map_err(|_| VaultError::Internal {
            reason: "session mutation lock poisoned".into(),
        })?;
    for phase in [Phase::Reserve, Phase::Redact] {
        let mut pass = Pass {
            session,
            host,
            timestamp,
            phase,
            dirty_tokens: &mut dirty_tokens,
            redacted_any: &mut redacted_any,
        };
        pass.walk(root, scope, &mut edits)?;
    }

    let output = edits.apply()?;
    if !redacted_any {
        let latency_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        let req = PipelineRequest::new(&session.id, ScanInput::new("", scope.gate()))
            .with_audit_metadata(None, timestamp, None, Some(host));
        session.pipeline.record_allowed(&req, latency_us)?;
    }
    Ok(output)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Preflight,
    Verify,
    Reserve,
    Redact,
}

struct Pass<'a> {
    session: &'a Session,
    host: &'a str,
    timestamp: u64,
    phase: Phase,
    dirty_tokens: &'a mut HashSet<(usize, usize)>,
    redacted_any: &'a mut bool,
}

fn token_key(raw: &str) -> (usize, usize) {
    (raw.as_ptr() as usize, raw.len())
}

fn keyword_suffix(key: &str, suffix: &str) -> bool {
    if key.len() < suffix.len() || !key.is_char_boundary(key.len() - suffix.len()) {
        return false;
    }
    let (prefix, word) = key.split_at(key.len() - suffix.len());
    word.eq_ignore_ascii_case(suffix)
        && (prefix.is_empty()
            || prefix.ends_with(['_', '-'])
            || (prefix.ends_with(|c: char| c.is_ascii_lowercase())
                && word.starts_with(|c: char| c.is_ascii_uppercase())))
}

fn is_credential_key(key: &str) -> bool {
    [
        "key",
        "secret",
        "token",
        "password",
        "credential",
        "authorization",
        "database_url",
    ]
    .iter()
    .any(|suffix| keyword_suffix(key, suffix))
}

enum ToolTextKind<'a> {
    SingleJson(Node<'a>),
    JsonLines(Vec<(Range<usize>, &'a str, Node<'a>)>),
    PlainText,
}

fn classify_tool_result_text(value: &str) -> Result<ToolTextKind<'_>> {
    let trimmed_start = value.trim_start();
    let trimmed_end = value.trim_end();
    if !(trimmed_start.starts_with(['{', '[']) && trimmed_end.ends_with(['}', ']'])) {
        return Ok(ToolTextKind::PlainText);
    }

    match Node::parse(value) {
        Ok(inner) => return Ok(ToolTextKind::SingleJson(inner)),
        Err(_) => {
            // Valid single JSON rejected by `Node::parse` (duplicate keys, >64 depth, >100k nodes)
            // must still fail closed (`422`), never falling back to raw text scanning.
            if serde_json::from_str::<IgnoredAny>(value).is_ok() {
                return Err(malformed());
            }
        }
    }

    // Check multi-line JSONL / NDJSON (e.g. `audit.jsonl`, `cargo test --message-format=json`).
    if value.contains('\n') {
        let mut candidates: Vec<(Range<usize>, &str)> = Vec::new();
        let mut all_bracketed = true;
        let base_ptr = value.as_ptr() as usize;
        for line in value.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if !(trimmed.starts_with(['{', '[']) && trimmed.ends_with(['}', ']'])) {
                all_bracketed = false;
                break;
            }
            let start = (trimmed.as_ptr() as usize)
                .checked_sub(base_ptr)
                .ok_or_else(malformed)?;
            candidates.push((start..start + trimmed.len(), trimmed));
        }

        if all_bracketed && candidates.len() >= 2 {
            let mut parsed = Vec::with_capacity(candidates.len());
            let mut all_json = true;
            for (range, slice) in candidates {
                match Node::parse(slice) {
                    Ok(node) => parsed.push((range, slice, node)),
                    Err(_) => {
                        if serde_json::from_str::<IgnoredAny>(slice).is_ok() {
                            return Err(malformed());
                        }
                        all_json = false;
                        break;
                    }
                }
            }
            if all_json {
                return Ok(ToolTextKind::JsonLines(parsed));
            }
        }
    }

    // Non-JSON bracketed plain text (e.g. `Cargo.toml`, `[2026-12-22] log [OK]`, `{ fn f() {} }`).
    Ok(ToolTextKind::PlainText)
}

impl Pass<'_> {
    fn pipeline_request<'b>(&'b self, text: &'b str, gate: Gate) -> PipelineRequest<'b> {
        PipelineRequest::new(&self.session.id, ScanInput::new(text, gate)).with_audit_metadata(
            None,
            self.timestamp,
            None,
            Some(self.host),
        )
    }

    fn reserve_literals(&self, text: &str) -> Result<()> {
        let Session { pipeline, id, .. } = self.session;
        for (_, ph) in find_placeholders(text) {
            pipeline.vault().reserve(id, &ph)?;
        }
        Ok(())
    }

    fn scan(&mut self, raw_token: &str, text: &str, gate: Gate) -> Result<Option<SensitiveString>> {
        let Session { pipeline, .. } = self.session;
        match self.phase {
            Phase::Preflight | Phase::Verify => {
                let decided = pipeline.inspect(&self.pipeline_request(text, gate))?;
                if self.phase == Phase::Verify
                    && decided.iter().any(|(finding, action)| {
                        finding.entity_type.category() == EntityCategory::Secret
                            || *action == localshield_core::Action::RedactOneWay
                    })
                {
                    return Err(malformed());
                }
                if !decided.is_empty() {
                    self.dirty_tokens.insert(token_key(raw_token));
                }
                Ok(None)
            }
            Phase::Reserve => {
                self.reserve_literals(text)?;
                Ok(None)
            }
            Phase::Redact => {
                if !self.dirty_tokens.contains(&token_key(raw_token)) {
                    return Ok(None);
                }
                let outcome = pipeline.redact_if_needed(&self.pipeline_request(text, gate))?;
                if outcome.is_some() {
                    *self.redacted_any = true;
                }
                Ok(outcome)
            }
        }
    }

    // Replacing a key could collapse two properties. Replacing a numeric
    // literal with a placeholder would break the schema. Reject either case
    // during Preflight without polluting the vault or logging a false Redacted event.
    fn structural(&self, text: &str, gate: Gate) -> Result<()> {
        match self.phase {
            Phase::Preflight | Phase::Verify => {
                let decided = self
                    .session
                    .pipeline
                    .inspect(&self.pipeline_request(text, gate))?;
                if decided
                    .iter()
                    .any(|(_, action)| action.reversibility().is_some())
                {
                    return Err(malformed());
                }
                Ok(())
            }
            Phase::Reserve => self.reserve_literals(text),
            Phase::Redact => Ok(()),
        }
    }

    fn walk(&mut self, node: &Node<'_>, scope: Scope, edits: &mut Edits<'_>) -> Result<()> {
        if matches!(scope, Scope::Function) {
            node.require("arguments")?.text()?;
        }
        match node {
            Node::Array(items) => {
                for item in items {
                    self.walk(item, scope, edits)?;
                }
            }
            Node::Object(fields) => {
                let scope = scope.classify(node)?;
                if matches!(scope, Scope::Function) {
                    node.require("arguments")?.text()?;
                }
                for (key, value) in fields {
                    let key = key.expose();
                    let child = scope.child(key, value)?;
                    self.structural(key, child.gate())?;
                    if matches!(
                        scope,
                        Scope::Data(Gate::McpToolArgs | Gate::ToolResult)
                            | Scope::Payload(_)
                            | Scope::Embedded(_)
                    ) {
                        if let Some(redacted) = self.credential(key, value, child.gate())? {
                            edits.replace(value, redacted.expose())?;
                            continue;
                        }
                    }
                    self.walk(value, child, edits)?;
                }
            }
            Node::Literal(raw) => self.structural(raw, scope.gate())?,
            Node::Text(raw_token, text) => {
                let value = text.expose();
                if matches!(scope, Scope::Arguments) {
                    if self.phase == Phase::Redact
                        && !self.dirty_tokens.contains(&token_key(raw_token))
                    {
                        return Ok(());
                    }
                    let inner = Node::parse(value)?;
                    if !matches!(inner, Node::Object(_)) {
                        return Err(malformed());
                    }
                    let before_dirty = self.dirty_tokens.len();
                    let mut nested = Edits::new(value);
                    self.walk(&inner, Scope::Data(scope.gate()), &mut nested)?;
                    if self.phase == Phase::Preflight && self.dirty_tokens.len() > before_dirty {
                        self.dirty_tokens.insert(token_key(raw_token));
                    }
                    if self.phase == Phase::Redact {
                        edits.replace(node, nested.apply()?.expose())?;
                    }
                } else if matches!(scope, Scope::Content(Gate::ToolResult) | Scope::Payload(_)) {
                    let inner_scope = if matches!(scope, Scope::Payload(_)) {
                        Scope::Embedded(scope.gate())
                    } else {
                        Scope::Data(scope.gate())
                    };
                    if self.phase == Phase::Redact
                        && !self.dirty_tokens.contains(&token_key(raw_token))
                    {
                        return Ok(());
                    }
                    match classify_tool_result_text(value)? {
                        ToolTextKind::SingleJson(inner) => {
                            let before_dirty = self.dirty_tokens.len();
                            let mut nested = Edits::new(value);
                            self.walk(&inner, inner_scope, &mut nested)?;
                            if self.phase == Phase::Preflight
                                && self.dirty_tokens.len() > before_dirty
                            {
                                self.dirty_tokens.insert(token_key(raw_token));
                            }
                            if self.phase == Phase::Redact {
                                edits.replace(node, nested.apply()?.expose())?;
                            }
                        }
                        ToolTextKind::JsonLines(lines) => {
                            let before_dirty = self.dirty_tokens.len();
                            let mut out = if self.phase == Phase::Redact {
                                String::with_capacity(value.len())
                            } else {
                                String::new()
                            };
                            let mut pos = 0usize;
                            for (range, line_slice, line_node) in lines {
                                let mut nested = Edits::new(line_slice);
                                self.walk(&line_node, inner_scope, &mut nested)?;
                                if self.phase == Phase::Redact {
                                    out.push_str(
                                        value.get(pos..range.start).ok_or_else(malformed)?,
                                    );
                                    out.push_str(nested.apply()?.expose());
                                    pos = range.end;
                                }
                            }
                            if self.phase == Phase::Preflight
                                && self.dirty_tokens.len() > before_dirty
                            {
                                self.dirty_tokens.insert(token_key(raw_token));
                            }
                            if self.phase == Phase::Redact {
                                out.push_str(value.get(pos..).ok_or_else(malformed)?);
                                let wrapped = SensitiveString::from(out);
                                edits.replace(node, wrapped.expose())?;
                            }
                        }
                        ToolTextKind::PlainText => {
                            if let Some(safe) = self.scan(raw_token, value, scope.gate())? {
                                edits.replace(node, safe.expose())?;
                            }
                        }
                    }
                } else if matches!(scope, Scope::Embedded(_))
                    && !matches!(classify_tool_result_text(value)?, ToolTextKind::PlainText)
                {
                    // More layers of encoded documents would bypass inspection.
                    return Err(malformed());
                } else if let Some(safe) = self.scan(raw_token, value, scope.gate())? {
                    edits.replace(node, safe.expose())?;
                }
            }
        }
        Ok(())
    }

    // Keep contextual credential detectors effective for split JSON key/value pairs
    // without leaking prefixes on mixed values or corrupting `<TYPE_N>` placeholders
    // in multi-turn history.
    fn credential(
        &mut self,
        key: &str,
        node: &Node<'_>,
        gate: Gate,
    ) -> Result<Option<SensitiveString>> {
        let Node::Text(raw_token, value) = node else {
            return Ok(None);
        };
        if !is_credential_key(key) || matches!(self.phase, Phase::Reserve) {
            return Ok(None);
        }
        let raw_val = value.expose();
        if Placeholder::parse(raw_val.trim()).is_ok() {
            return Ok(None);
        }
        if self.phase == Phase::Redact && !self.dirty_tokens.contains(&token_key(raw_token)) {
            return Ok(None);
        }

        let quoted =
            SensitiveString::from(serde_json::to_string(raw_val).map_err(|_| malformed())?);
        let assignment = SensitiveString::new(format!("{key}={}", quoted.expose()));
        let decided = self
            .session
            .pipeline
            .inspect(&self.pipeline_request(assignment.expose(), gate))?;

        let contextual_secret = decided.into_iter().find_map(|(finding, action)| {
            (finding.entity_type.category() == EntityCategory::Secret)
                .then(|| action.reversibility().map(|rev| (finding, rev)))
                .flatten()
        });

        if self.phase == Phase::Verify {
            return if contextual_secret.is_some() {
                Err(malformed())
            } else {
                Ok(None)
            };
        }
        if self.phase == Phase::Preflight {
            if contextual_secret.is_some() {
                self.dirty_tokens.insert(token_key(raw_token));
            }
            return Ok(None);
        }

        let Some((finding, reversibility)) = contextual_secret else {
            return Ok(None);
        };

        // Only defer to `walk` when a standalone secret finding already covers 100%
        // of `raw_val` (e.g. `{"api_key": "sk-proj-..."}` -> `<API_KEY_1>`). If an
        // embedded token only covers part of `raw_val`, redact the entire value so
        // surrounding password text can never leak in plaintext.
        let standalone_covers_whole_value = self
            .session
            .pipeline
            .inspect(&self.pipeline_request(raw_val, gate))?
            .iter()
            .any(|(f, a)| {
                f.entity_type.category() == EntityCategory::Secret
                    && a.reversibility().is_some()
                    && f.span.start() == 0
                    && f.span.end() == raw_val.len()
            });
        if standalone_covers_whole_value {
            return Ok(None);
        }

        let placeholder = self.session.pipeline.redact_whole_value(
            &self.pipeline_request(raw_val, gate),
            finding.entity_type,
            finding.stage,
            reversibility,
        )?;
        *self.redacted_any = true;
        Ok(Some(SensitiveString::from(placeholder.to_string())))
    }
}
