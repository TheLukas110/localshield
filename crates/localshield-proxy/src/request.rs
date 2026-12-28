//! Classify protocol envelopes before descending into arbitrary user data.
//! In particular, a "role" or "type" inside a tool argument cannot change its gate.
use std::collections::HashMap;
use std::ops::Range;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::http::WorkCancellation;
use localshield_core::placeholder::find_placeholders;
use localshield_core::{
    Action, EntityCategory, EntityType, Gate, PipelineStage, Placeholder, ScalarKind, ScanInput,
    SensitiveString, ShieldError, VaultError,
};
use localshield_detector::{
    cli_flag_key, credential_field, is_address_key, is_auth_container_key, is_contact_key,
    is_credential_key, is_entry_value_key, is_login_key, is_pair_collection, is_tokenizer_sentinel,
    is_ui_kind, is_ui_label, is_value_key, names_credential, scalar_kind,
};
use localshield_streaming::Protocol;
use localshield_vault::{PipelineRequest, PreparedRedaction};
use serde::de::IgnoredAny;

use crate::json::{Edits, Node};
use crate::{Result, Session, malformed};

pub(super) const BINARY_MESSAGE: &str =
    "Images, PDFs and opaque file references cannot be inspected. Provide inline text.";

fn binary_content() -> ShieldError {
    ShieldError::Malformed {
        stage: PipelineStage::Parse,
        reason: BINARY_MESSAGE.into(),
    }
}

fn check_cancelled(cancel: Option<&WorkCancellation>) -> Result<()> {
    if cancel.is_some_and(WorkCancellation::cancelled) {
        return Err(ShieldError::Timeout {
            stage: PipelineStage::Parse,
            timeout_ms: 0,
        });
    }
    Ok(())
}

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
                        Some("custom_tool_call") => {
                            node.require("input")?.text()?;
                            return Ok(Self::Data(McpToolArgs));
                        }
                        Some("local_shell_call") => {
                            visit_shell_args(node.require("action")?, |_| Ok(()))?;
                            return Ok(Self::Data(McpToolArgs));
                        }
                        Some(
                            "function_call_output"
                            | "custom_tool_call_output"
                            | "local_shell_call_output",
                        ) => {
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
                    .is_some_and(|v| matches!(v, Node::Array(items) if !items.is_empty()))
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
                "web_search_tool_result" | "web_fetch_tool_result" => {
                    if !matches!(node.require("content")?, Node::Object(_) | Node::Array(_)) {
                        return Err(malformed());
                    }
                    Ok(Self::Content(ToolResult))
                }
                "web_fetch_result" if gate == ToolResult => {
                    node.require("content")?;
                    Ok(Self::Content(ToolResult))
                }
                "web_search_result"
                | "web_search_tool_result_error"
                | "web_fetch_tool_result_error"
                    if gate == ToolResult =>
                {
                    Ok(Self::Data(ToolResult))
                }
                "image" | "input_image" | "image_url" => Err(binary_content()),
                "document" => {
                    let source = node.require("source")?;
                    match source.kind()? {
                        "text" => {
                            source.require("data")?.text()?;
                        }
                        "content" => content(source.require("content")?)?,
                        "base64" | "file" | "url" => return Err(binary_content()),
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
                            return Err(binary_content());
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
                    objects_allow_empty(value)?;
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

/// Validate the same executable fields on both paths. The request walker still
/// scans all values, but the response must never rehydrate arbitrary metadata.
pub(super) fn visit_shell_args(
    action: &Node<'_>,
    mut visit: impl FnMut(&Node<'_>) -> Result<()>,
) -> Result<()> {
    let mut argument = |value: &Node<'_>| {
        value.text()?;
        visit(value)
    };
    for value in action.require("command")?.array()? {
        argument(value)?;
    }
    match action.get("env") {
        None | Some(Node::Literal("null")) => (),
        Some(Node::Object(fields)) => {
            for (_, value) in fields {
                argument(value)?;
            }
        }
        _ => return Err(malformed()),
    }
    for key in ["working_directory", "user"] {
        match action.get(key) {
            None | Some(Node::Literal("null")) => (),
            Some(value) => argument(value)?,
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
) -> Result<(SensitiveString, bool)> {
    check_cancelled(cancel)?;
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
        protect(session, &root, Scope::Root(protocol), host, input, cancel)?,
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
            plans: &mut HashMap::new(),
            redacted_any: &mut false,
            cancel: None,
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
            None,
        )
    }
}

fn protect(
    session: &Session,
    root: &Node<'_>,
    scope: Scope,
    host: &str,
    input: &str,
    cancel: Option<&WorkCancellation>,
) -> Result<SensitiveString> {
    check_cancelled(cancel)?;
    let started = Instant::now();
    let mut edits = Edits::new(input);
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| malformed())?
        .as_millis() as u64;

    // 1. Preflight all structural tokens and content fields for blocks/errors
    //    before mutating the vault or writing Redacted/Allowed audit records,
    //    recording which string tokens actually require redaction.
    let mut plans = HashMap::new();
    let mut redacted_any = false;
    {
        let mut preflight = Pass {
            session,
            host,
            timestamp,
            phase: Phase::Preflight,
            plans: &mut plans,
            redacted_any: &mut redacted_any,
            cancel,
        };
        preflight.walk(root, scope, &mut edits)?;
    }

    check_cancelled(cancel)?;

    // 2 & 3. Serialize `(Reserve -> Redact)` per session so concurrent requests on
    //        the same session cannot race literal reservations against new allocations.
    let _mutation_guard = session
        .mutation_lock
        .lock()
        .map_err(|_| VaultError::Internal {
            reason: "session mutation lock poisoned".into(),
        })?;
    check_cancelled(cancel)?;
    for phase in [Phase::Reserve, Phase::Redact] {
        check_cancelled(cancel)?;
        let mut pass = Pass {
            session,
            host,
            timestamp,
            phase,
            plans: &mut plans,
            redacted_any: &mut redacted_any,
            cancel,
        };
        pass.walk(root, scope, &mut edits)?;
    }

    check_cancelled(cancel)?;
    let output = edits.apply()?;
    if !redacted_any {
        check_cancelled(cancel)?;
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

// A plan is indexed by the original JSON token, including for fields of
// embedded documents. No detector or policy call is made under mutation_lock.
enum Plan<'s> {
    Nested,
    Replace(PreparedRedaction<'s>),
    Labeled(PreparedRedaction<'s>),
    Whole(
        EntityType,
        localshield_core::DetectorStage,
        localshield_core::Reversibility,
    ),
}

struct Pass<'a, 's> {
    session: &'s Session,
    host: &'a str,
    timestamp: u64,
    phase: Phase,
    plans: &'a mut HashMap<(usize, usize), Plan<'s>>,
    redacted_any: &'a mut bool,
    cancel: Option<&'a WorkCancellation>,
}

fn token_key(raw: &str) -> (usize, usize) {
    (raw.as_ptr() as usize, raw.len())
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

#[derive(Clone, Copy)]
enum FieldCtx<'a> {
    None,
    Label(&'a str),
    AuthObject(Option<&'a str>),
    Scalar(ScalarKind),
}

impl<'a> FieldCtx<'a> {
    fn scalar(self) -> Option<ScalarKind> {
        if let Self::Scalar(kind) = self {
            Some(kind)
        } else {
            None
        }
    }

    fn label(self) -> Option<&'a str> {
        match self {
            Self::Label(name) => Some(name),
            Self::AuthObject(name) => name,
            Self::None | Self::Scalar(_) => None,
        }
    }
}

fn is_cli_long_flag(value: &str) -> bool {
    value.starts_with("--")
        && value.len() > 2
        && value[2..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

impl Pass<'_, '_> {
    fn pipeline_request<'b>(&'b self, text: &'b str, gate: Gate) -> PipelineRequest<'b> {
        PipelineRequest::new(&self.session.id, ScanInput::new(text, gate)).with_audit_metadata(
            None,
            self.timestamp,
            None,
            Some(self.host),
        )
    }

    fn reserve_literals(&self, text: &str) -> Result<()> {
        check_cancelled(self.cancel)?;
        let Session { pipeline, id, .. } = self.session;
        for (_, ph) in find_placeholders(text) {
            check_cancelled(self.cancel)?;
            pipeline.reserve_literal(id, ph)?;
        }
        Ok(())
    }

    fn scan(&mut self, raw_token: &str, text: &str, gate: Gate, field: FieldCtx<'_>) -> Result<()> {
        check_cancelled(self.cancel)?;
        let mut request = self.pipeline_request(text, gate);
        request.input.scalar = field.scalar();
        match self.phase {
            Phase::Preflight => {
                let key = token_key(raw_token);
                // Contextual plans already checked the complete standalone value.
                if !self.plans.contains_key(&key) {
                    if let Some(plan) = self.session.pipeline.prepare_redaction(&request)? {
                        self.plans.insert(key, Plan::Replace(plan));
                    }
                }
                Ok(())
            }
            Phase::Verify => {
                let decided = self.session.pipeline.inspect(&request)?;
                if decided.iter().any(|(finding, action)| {
                    finding.entity_type.category() == EntityCategory::Secret
                        || *action == Action::RedactOneWay
                }) {
                    return Err(malformed());
                }
                Ok(())
            }
            Phase::Reserve => self.reserve_literals(text),
            // Clean tokens and replacement plans are handled before decoding
            // nested JSON. A Nested plan must always take a document branch.
            Phase::Redact => Err(malformed()),
        }
    }

    fn apply_plan(
        &mut self,
        plan: Plan<'_>,
        value: &str,
        gate: Gate,
        field: FieldCtx<'_>,
    ) -> Result<SensitiveString> {
        check_cancelled(self.cancel)?;
        let mut request = self.pipeline_request(value, gate);
        request.input.scalar = field.scalar();
        let safe = match plan {
            Plan::Nested => return Err(malformed()),
            Plan::Replace(plan) => plan.apply(&request)?,
            Plan::Whole(entity, stage, reversibility) => {
                let placeholder = self.session.pipeline.redact_whole_value(
                    &request,
                    entity,
                    stage,
                    reversibility,
                )?;
                SensitiveString::from(placeholder.to_string())
            }
            Plan::Labeled(plan) => {
                let key = field.label().ok_or_else(malformed)?;
                let text = SensitiveString::new(format!("{key}: {value}"));
                let prefix = &text.expose()[..text.len() - value.len()];
                let replaced = plan.apply(&self.pipeline_request(text.expose(), gate))?;
                SensitiveString::from(
                    replaced
                        .expose()
                        .strip_prefix(prefix)
                        .ok_or_else(malformed)?,
                )
            }
        };
        *self.redacted_any = true;
        Ok(safe)
    }

    // Replacing a key could collapse two properties. Replacing a numeric
    // literal with a placeholder would break the schema. Reject either case
    // during Preflight without polluting the vault or logging a false Redacted event.
    fn structural(&self, text: &str, gate: Gate, scalar: Option<ScalarKind>) -> Result<()> {
        check_cancelled(self.cancel)?;
        match self.phase {
            Phase::Preflight | Phase::Verify => {
                let mut request = self.pipeline_request(text, gate);
                request.input.scalar = scalar;
                let decided = self.session.pipeline.inspect(&request)?;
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
        self.walk_field(node, scope, edits, FieldCtx::None)
    }

    // A header or parameter pair binds only its own second member.
    // Other shapes still pass through the ordinary recursive scanner.
    fn walk_pair(&mut self, entry: &Node<'_>, scope: Scope, edits: &mut Edits<'_>) -> Result<()> {
        if let Node::Array(pair) = entry {
            if let [label @ Node::Text(_, name), data] = pair.as_slice() {
                if names_credential("name", name.expose()) {
                    self.walk(label, scope, edits)?;
                    let ctx =
                        credential_field(name.expose()).map_or(FieldCtx::None, FieldCtx::Label);
                    return self.walk_field(data, scope, edits, ctx);
                }
            }
        }
        self.walk(entry, scope, edits)
    }

    // An array does not change the meaning of its elements. Explicit value
    // wrappers keep the enclosing label, unlike schema keys such as "type".
    fn walk_field(
        &mut self,
        node: &Node<'_>,
        scope: Scope,
        edits: &mut Edits<'_>,
        field: FieldCtx<'_>,
    ) -> Result<()> {
        if matches!(scope, Scope::Function) {
            node.require("arguments")?.text()?;
        }
        match node {
            Node::Array(items) => {
                let mut pending_flag: Option<&str> = None;
                for item in items {
                    let item_ctx = if let Some(flag_key) = pending_flag.take() {
                        if matches!(item, Node::Text(_, text) if !text.is_empty() && !is_cli_long_flag(text.expose()))
                        {
                            FieldCtx::Label(flag_key)
                        } else {
                            field
                        }
                    } else {
                        field
                    };
                    if matches!(field, FieldCtx::None) {
                        if let Node::Text(_, text) = item {
                            pending_flag = cli_flag_key(text.expose());
                        }
                    }
                    self.walk_field(item, scope, edits, item_ctx)?;
                }
            }
            Node::Object(fields) => {
                let assistant = matches!(scope, Scope::Message(Protocol::Anthropic))
                    && node.require("role")?.text()? == "assistant";
                let scope = scope.classify(node)?;
                if matches!(scope, Scope::Function) {
                    node.require("arguments")?.text()?;
                }
                // JSON object order is immaterial. A named environment
                // variable or header supplies context only to its own slots.
                let entry = fields.iter().find_map(|(key, value)| match value {
                    Node::Text(_, label) if names_credential(key.expose(), label.expose()) => {
                        credential_field(label.expose())
                    }
                    _ => None,
                });
                let in_auth = matches!(field, FieldCtx::AuthObject(_))
                    || fields.iter().any(|(k, _)| is_login_key(k.expose()));
                let ui_action = matches!(node.get("kind"), Some(Node::Text(_, kind)) if is_ui_kind(kind.expose()));
                let tokenizer_config = fields
                    .iter()
                    .filter(|(k, v)| {
                        matches!(v, Node::Text(_, text) if is_tokenizer_sentinel(k.expose(), text.expose()))
                    })
                    .count()
                    >= 2;
                for (key, value) in fields {
                    let key = key.expose();
                    let child = scope.child(key, value)?;
                    self.structural(key, child.gate(), None)?;
                    if assistant && key == "content" {
                        if let Node::Array(blocks) = value {
                            for block in blocks {
                                if let Some(digest) = crate::thinking::digest(block)? {
                                    if !self.session.thinking.contains(digest)? {
                                        return Err(malformed());
                                    }
                                    if self.phase == Phase::Reserve {
                                        if let Some(text) = block.get("thinking") {
                                            self.reserve_literals(text.text()?)?;
                                        }
                                    }
                                } else {
                                    self.walk(block, child, edits)?;
                                }
                            }
                            continue;
                        }
                    }
                    // A decoded credential key or explicit personal field can
                    // appear at any gate, including defaults in tool schemas.
                    // Only treat the ambiguous "name" as a person in payloads
                    // where it is not also a protocol-level identifier.
                    let payload = matches!(
                        scope,
                        Scope::Data(Gate::McpToolArgs | Gate::ToolResult)
                            | Scope::Payload(_)
                            | Scope::Embedded(_)
                    );
                    let ui_label = ui_action
                        && key.eq_ignore_ascii_case("name")
                        && matches!(value, Node::Text(_, text) if is_ui_label(text.expose()));
                    let tokenizer_field = tokenizer_config
                        && matches!(value, Node::Text(_, text) if is_tokenizer_sentinel(key, text.expose()));
                    let protocol_cache_key = matches!(
                        scope,
                        Scope::Root(Protocol::Responses | Protocol::ChatCompletions)
                    ) && key == "prompt_cache_key";
                    let label = if tokenizer_field || protocol_cache_key {
                        FieldCtx::None
                    } else if is_auth_container_key(key) && matches!(value, Node::Object(_)) {
                        FieldCtx::AuthObject(credential_field(key))
                    } else if let Some(name) = credential_field(key) {
                        FieldCtx::Label(name)
                    } else if in_auth
                        && (key.eq_ignore_ascii_case("pass") || key.eq_ignore_ascii_case("pwd"))
                    {
                        FieldCtx::Label("password")
                    } else if is_address_key(key)
                        || is_contact_key(key)
                            && !ui_label
                            && (payload || !key.eq_ignore_ascii_case("name"))
                    {
                        FieldCtx::Label(key)
                    } else if is_entry_value_key(key) {
                        entry
                            .or(field.label())
                            .map_or(FieldCtx::None, FieldCtx::Label)
                    } else if is_value_key(key) {
                        field.label().map_or(FieldCtx::None, FieldCtx::Label)
                    } else if matches!(value, Node::Literal(_) | Node::Text(..)) {
                        scalar_kind(key, matches!(value, Node::Text(..)))
                            .map_or(FieldCtx::None, FieldCtx::Scalar)
                    } else {
                        FieldCtx::None
                    };
                    if let Node::Array(entries) = value {
                        if is_pair_collection(key) && label.label().is_none() {
                            for entry in entries {
                                self.walk_pair(entry, child, edits)?;
                            }
                            continue;
                        }
                    }
                    self.walk_field(value, child, edits, label)?;
                }
            }
            Node::Literal(raw) => {
                if let Some(key) = field
                    .label()
                    .filter(|s| is_credential_key(s) && !matches!(*raw, "false" | "true" | "null"))
                {
                    let assignment = SensitiveString::new(format!("{key}={raw}"));
                    self.structural(assignment.expose(), scope.gate(), None)?;
                }
                self.structural(raw, scope.gate(), field.scalar())?;
            }
            Node::Text(raw_token, text) => {
                let value = text.expose();
                if self.phase == Phase::Redact {
                    match self.plans.remove(&token_key(raw_token)) {
                        None => return Ok(()),
                        Some(Plan::Nested) => {}
                        Some(plan) => {
                            let safe = self.apply_plan(plan, value, scope.gate(), field)?;
                            return edits.replace(node, safe.expose());
                        }
                    }
                } else if let Some(key) = field.label() {
                    self.contextual_value(key, raw_token, value, scope.gate())?;
                }
                if matches!(scope, Scope::Arguments) {
                    let inner = Node::parse(value)?;
                    if !matches!(inner, Node::Object(_)) {
                        return Err(malformed());
                    }
                    let before_dirty = self.plans.len();
                    let mut nested = Edits::new(value);
                    self.walk(&inner, Scope::Data(scope.gate()), &mut nested)?;
                    if self.phase == Phase::Preflight && self.plans.len() > before_dirty {
                        self.plans
                            .entry(token_key(raw_token))
                            .or_insert(Plan::Nested);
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
                    match classify_tool_result_text(value)? {
                        ToolTextKind::SingleJson(inner) => {
                            let before_dirty = self.plans.len();
                            let mut nested = Edits::new(value);
                            self.walk(&inner, inner_scope, &mut nested)?;
                            if self.phase == Phase::Preflight && self.plans.len() > before_dirty {
                                self.plans
                                    .entry(token_key(raw_token))
                                    .or_insert(Plan::Nested);
                            }
                            if self.phase == Phase::Redact {
                                edits.replace(node, nested.apply()?.expose())?;
                            }
                        }
                        ToolTextKind::JsonLines(lines) => {
                            let before_dirty = self.plans.len();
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
                            if self.phase == Phase::Preflight && self.plans.len() > before_dirty {
                                self.plans
                                    .entry(token_key(raw_token))
                                    .or_insert(Plan::Nested);
                            }
                            if self.phase == Phase::Redact {
                                out.push_str(value.get(pos..).ok_or_else(malformed)?);
                                let wrapped = SensitiveString::from(out);
                                edits.replace(node, wrapped.expose())?;
                            }
                        }
                        ToolTextKind::PlainText => {
                            self.scan(raw_token, value, scope.gate(), field)?;
                        }
                    }
                } else if matches!(scope, Scope::Embedded(_))
                    && !matches!(classify_tool_result_text(value)?, ToolTextKind::PlainText)
                {
                    // More layers of encoded documents would bypass inspection.
                    return Err(malformed());
                } else {
                    self.scan(raw_token, value, scope.gate(), field)?;
                }
            }
        }
        Ok(())
    }

    // Keep contextual detectors effective for split JSON key/value pairs
    // without leaking prefixes on mixed values or corrupting `<TYPE_N>` placeholders
    // in multi-turn history.
    fn contextual_value(
        &mut self,
        key: &str,
        raw_token: &str,
        raw_val: &str,
        gate: Gate,
    ) -> Result<()> {
        check_cancelled(self.cancel)?;
        if matches!(self.phase, Phase::Reserve) {
            return Ok(());
        }
        if Placeholder::parse(raw_val.trim()).is_ok() {
            return Ok(());
        }

        if is_contact_key(key) || is_address_key(key) {
            return self.contact_value(key, raw_token, raw_val, gate);
        }
        let quoted =
            SensitiveString::from(serde_json::to_string(raw_val).map_err(|_| malformed())?);
        let assignment = SensitiveString::new(format!("{key}={}", quoted.expose()));
        let decided = self
            .session
            .pipeline
            .inspect(&self.pipeline_request(assignment.expose(), gate))?;

        let contextual = decided
            .iter()
            .find(|(finding, _)| finding.entity_type.category() == EntityCategory::Secret);

        if self.phase == Phase::Verify {
            return if contextual.is_some() {
                Err(malformed())
            } else {
                Ok(())
            };
        }
        let Some((finding, _)) = contextual else {
            return Ok(());
        };

        // A field-level secret can cover a stricter finding in the decoded
        // text. Keep the strongest action across both views of the value.
        let standalone = self
            .session
            .pipeline
            .prepare_redaction(&self.pipeline_request(raw_val, gate))?;
        let raw_decisions = standalone
            .as_ref()
            .map(PreparedRedaction::decisions)
            .unwrap_or_default();
        let strictest = decided
            .iter()
            .chain(raw_decisions)
            .map(|(_, action)| *action)
            .max()
            .ok_or_else(malformed)?;
        let reversibility = strictest.reversibility().ok_or_else(malformed)?;
        // Prefer a more specific standalone rule only if it protects the
        // entire field with the same strength.
        let plan = if raw_decisions.iter().any(|(f, action)| {
            *action == strictest
                && f.entity_type.category() == EntityCategory::Secret
                && f.span.start() == 0
                && f.span.end() == raw_val.len()
        }) {
            Plan::Replace(standalone.ok_or_else(malformed)?)
        } else {
            Plan::Whole(finding.entity_type.clone(), finding.stage, reversibility)
        };
        self.plans.insert(token_key(raw_token), plan);
        Ok(())
    }

    // A name or address can share a field with a second value, e.g. a
    // mail address or a one-way credential. Run the normal pipeline over
    // the complete field, removing only the synthetic label afterwards.
    fn contact_value(&mut self, key: &str, raw_token: &str, value: &str, gate: Gate) -> Result<()> {
        if value.len() > 256
            || !value.contains(char::is_whitespace)
            || value.trim_start().starts_with(['{', '[', '"'])
        {
            return Ok(());
        }
        let labeled = SensitiveString::new(format!("{key}: {value}"));
        let text = labeled.expose();
        let offset = text.len() - value.len();
        let pipeline = &self.session.pipeline;
        let Some(plan) = pipeline.prepare_redaction(&self.pipeline_request(text, gate))? else {
            return Ok(());
        };
        let contextual = plan.decisions();
        if !contextual.iter().any(|(f, _)| {
            f.span.start() == text.len() - value.trim_start().len()
                && matches!(
                    f.entity_type,
                    EntityType::Person | EntityType::Organization | EntityType::Location
                )
        }) {
            return Ok(());
        }
        if self.phase == Phase::Verify {
            if contextual.iter().any(|(f, a)| {
                f.entity_type.category() == EntityCategory::Secret || *a == Action::RedactOneWay
            }) {
                return Err(malformed());
            }
            return Ok(());
        }

        // Adding a field label must never omit an independent finding
        // or lower its required protection. Check this before any mutation.
        let standalone = pipeline.inspect(&self.pipeline_request(value, gate))?;
        if standalone.iter().any(|(f, a)| {
            !contextual.iter().any(|(other, action)| {
                other.span.start() <= offset + f.span.start()
                    && other.span.end() >= offset + f.span.end()
                    && (*a != Action::RedactOneWay || *action == Action::RedactOneWay)
                    && (f.entity_type.category() != EntityCategory::Secret
                        || other.entity_type.category() == EntityCategory::Secret)
            })
        }) || contextual.iter().any(|(f, _)| f.span.start() < offset)
        {
            return Err(malformed());
        }
        self.plans.insert(token_key(raw_token), Plan::Labeled(plan));
        Ok(())
    }
}
