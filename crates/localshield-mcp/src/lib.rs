//! Native MCP privacy boundary. One vault scope per child or HTTP session.
//! Only a local child may receive reversible values in tools/call arguments.

use localshield_core::{Gate, PipelineStage, ScanInput, SensitiveString, SessionId, ShieldError};
use localshield_proxy::{JsonNode as Node, Session};
use localshield_vault::{FailClosedPipeline, PipelineRequest};
use serde::Deserialize;
use serde_json::value::RawValue;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::timeout;

mod http;
mod sse;
mod stdio;
#[cfg(test)]
mod tests;
pub use http::Server;
pub use stdio::{wrap, wrap_with_credentials, wrap_with_shutdown};

const LIMIT: usize = 8 * 1024 * 1024;
const WORK: Duration = Duration::from_secs(2);
type Result<T> = std::result::Result<T, Failure>;
type Id = SensitiveString;

#[derive(Debug)]
struct Failure {
    error: ShieldError,
    id: Option<Id>,
}

impl From<ShieldError> for Failure {
    fn from(error: ShieldError) -> Self {
        Self { error, id: None }
    }
}

fn invalid() -> Failure {
    ShieldError::Malformed {
        stage: PipelineStage::Parse,
        reason: "invalid MCP message".into(),
    }
    .into()
}

fn internal() -> Failure {
    ShieldError::Panicked {
        stage: PipelineStage::Parse,
    }
    .into()
}

impl Failure {
    fn json(&self) -> String {
        let id = self.id.as_ref().map_or("null", SensitiveString::expose);
        let code = match self.error {
            ShieldError::Malformed { .. } => -32600,
            ShieldError::Blocked { .. } => -32001,
            _ => -32603,
        };
        format!(
            r#"{{"jsonrpc":"2.0","id":{id},"error":{{"code":{code},"message":"{}"}}}}"#,
            self.error.code()
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Call,
    List,
    Initialize,
    Other,
}

enum Flow {
    Client,
    Server,
    // A POST response must belong to this particular request.
    Reply(Id),
    Events,
}

struct Packet {
    body: SensitiveString,
    request: Option<Id>,
    // The transport owns this until a reply or resumable event arrives.
    lease: Option<Arc<()>>,
    response: bool,
    initialize: bool,
}

struct Entry {
    kind: Kind,
    transport: Option<std::sync::Weak<()>>,
    cursor: Option<SensitiveString>,
}

#[derive(Default)]
struct Pending {
    client: HashMap<Id, Entry>,
    server: HashMap<Id, Entry>,
}

struct Rpc {
    session: Session,
    id: SessionId,
    pipeline: Arc<FailClosedPipeline>,
    local: bool,
    pending: Mutex<Pending>,
}

fn read_id(node: &Node<'_>) -> Result<Id> {
    match node {
        Node::Text(_, s) if s.len() <= 1024 => Ok(serde_json::to_string(s.expose())
            .map_err(|_| invalid())?
            .into()),
        Node::Literal(n) if n.parse::<i64>().is_ok() || n.parse::<u64>().is_ok() => Ok((*n).into()),
        _ => Err(invalid()),
    }
}

fn object(node: &Node<'_>) -> Result<()> {
    if matches!(node, Node::Object(_)) {
        Ok(())
    } else {
        Err(invalid())
    }
}

fn optional<'a, 'text>(node: Option<&'a Node<'text>>) -> Option<&'a Node<'text>> {
    node.filter(|value| !matches!(value, Node::Literal("null")))
}

fn is_data_uri(value: &str) -> bool {
    let trimmed = value.trim_start();
    let Some(rest) = trimmed
        .get(..5)
        .filter(|p| p.eq_ignore_ascii_case("data:"))
        .map(|_| &trimmed[5..])
    else {
        return false;
    };
    let Some((header, _)) = rest.split_once(',') else {
        return false;
    };
    if header.is_empty() {
        return true;
    }
    if header.starts_with(char::is_whitespace) || header.contains(['\r', '\n', '{', '}']) {
        return false;
    }
    let mut parts = header.split(';');
    let first = parts.next().unwrap_or_default();
    let media_ok = first.is_empty()
        || first.split_once('/').is_some_and(|(ty, sub)| {
            !ty.is_empty()
                && !sub.is_empty()
                && ty
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'+' | b'.'))
                && sub
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'+' | b'.'))
        });
    media_ok
        && parts.all(|param| {
            param.eq_ignore_ascii_case("base64")
                || param.split_once('=').is_some_and(|(k, v)| {
                    !k.is_empty()
                        && !v.is_empty()
                        && !k.contains(char::is_whitespace)
                        && !v.contains(char::is_whitespace)
                })
        })
}

fn reject_binary(node: &Node<'_>) -> Result<()> {
    match node {
        Node::Object(fields) => {
            if node.get("blob").is_some()
                || matches!(node.get("type"),Some(Node::Text(_,s)) if matches!(s.expose(),"image"|"audio"|"binary"))
            {
                return Err(invalid());
            }
            for (_, v) in fields {
                reject_binary(v)?;
            }
        }
        Node::Array(items) => {
            for v in items {
                reject_binary(v)?;
            }
        }
        Node::Text(_, v) if is_data_uri(v.expose()) => {
            return Err(invalid());
        }
        _ => (),
    }
    Ok(())
}

// A timed-out worker owns no transport handles and can never forward data.
async fn worker<T: Send + 'static>(
    stage: PipelineStage,
    f: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    timeout(WORK, tokio::task::spawn_blocking(f))
        .await
        .map_err(|_| {
            Failure::from(ShieldError::Timeout {
                stage,
                timeout_ms: WORK.as_millis() as u64,
            })
        })?
        .map_err(|_| internal())?
}

impl Rpc {
    fn new(pipeline: Arc<FailClosedPipeline>, name: &str, local: bool) -> Result<Arc<Self>> {
        let id = SessionId::new(name).map_err(|_| invalid())?;
        Ok(Arc::new(Self {
            session: Session::new(id.clone(), pipeline.clone()),
            id,
            pipeline,
            local,
            pending: Mutex::default(),
        }))
    }

    async fn run(self: &Arc<Self>, body: SensitiveString, flow: Flow) -> Result<Packet> {
        let rpc = self.clone();
        worker(PipelineStage::Detect, move || {
            rpc.process(body.expose(), flow)
        })
        .await
    }

    // Only the stream which supplied an event ID may be resumed with that ID.
    async fn cursor(
        self: &Arc<Self>,
        value: &str,
        request: Option<Id>,
        incoming: bool,
    ) -> Result<Option<Id>> {
        if value.len() > 1024 || !value.bytes().all(|c| c.is_ascii_graphic()) {
            return Err(invalid());
        }
        let rpc = self.clone();
        let cursor = SensitiveString::from(value);
        worker(PipelineStage::Detect, move || {
            rpc.structural(
                cursor.expose(),
                if incoming {
                    Gate::McpToolArgs
                } else {
                    Gate::ToolResult
                },
            )?;
            let mut state = rpc.pending.lock().map_err(|_| internal())?;
            let existing = state
                .client
                .iter()
                .find(|(_, entry)| entry.cursor.as_ref() == Some(&cursor))
                .map(|(key, _)| key.clone());
            if incoming {
                return Ok(existing);
            }
            if existing.is_some() && existing != request {
                return Err(invalid());
            }
            if let Some(key) = request {
                let entry = state.client.get_mut(&key).ok_or_else(invalid)?;
                entry.cursor = (!cursor.is_empty()).then_some(cursor);
            }
            Ok(None)
        })
        .await
    }

    fn structural(&self, value: &str, gate: Gate) -> Result<()> {
        if !self
            .pipeline
            .inspect(&PipelineRequest::new(&self.id, ScanInput::new(value, gate)))?
            .is_empty()
        {
            return Err(invalid());
        }
        Ok(())
    }

    fn process(&self, input: &str, flow: Flow) -> Result<Packet> {
        if input.len() > LIMIT {
            return Err(invalid());
        }
        let root = Node::parse(input)?;
        if root.require("jsonrpc")?.text()? != "2.0" {
            return Err(invalid());
        }
        let client = matches!(flow, Flow::Client);
        let gate = if client {
            Gate::McpToolArgs
        } else {
            Gate::ToolResult
        };
        let id = root.get("id").map(read_id).transpose()?;
        if let Some(node) = root.get("id") {
            self.structural(
                match node {
                    Node::Text(_, s) => s.expose(),
                    Node::Literal(s) => s,
                    _ => return Err(invalid()),
                },
                gate,
            )?;
        }
        // Only reflect IDs after type, length, and sensitive-data checks.
        self.process_checked(input, &root, flow, gate, &id)
            .map_err(|mut failure| {
                failure.id = id;
                failure
            })
    }

    fn process_checked(
        &self,
        input: &str,
        root: &Node<'_>,
        flow: Flow,
        gate: Gate,
        id: &Option<Id>,
    ) -> Result<Packet> {
        let client = matches!(flow, Flow::Client);
        let method = root.get("method").map(Node::text).transpose()?;
        let mut state = self.pending.lock().map_err(|_| internal())?;
        state.client.retain(|_, entry| {
            entry.cursor.is_some()
                || entry
                    .transport
                    .as_ref()
                    .is_none_or(|lease| lease.strong_count() > 0)
        });
        let (kind, gate) = if let Some(method) = method {
            if method.is_empty() || root.get("result").is_some() || root.get("error").is_some() {
                return Err(invalid());
            }
            if let Some(params) = optional(root.get("params")) {
                object(params)?;
            }
            self.structural(method, gate)?;
            let pending = if client { &state.client } else { &state.server };
            if id
                .as_ref()
                .is_some_and(|id| pending.contains_key(id) || pending.len() >= 1024)
            {
                return Err(invalid());
            }
            match method {
                "tools/call" | "tools/list" | "initialize" if !client || id.is_none() => {
                    return Err(invalid());
                }
                "tools/call" => {
                    let params = root.require("params")?;
                    let name = params.require("name")?.text()?;
                    if name.is_empty() {
                        return Err(invalid());
                    }
                    self.structural(name, gate)?;
                    if let Some(args) = optional(params.get("arguments")) {
                        object(args)?;
                    }
                    (Kind::Call, gate)
                }
                "tools/list" => (Kind::List, gate),
                "initialize" => (Kind::Initialize, gate),
                "prompts/get" | "sampling/createMessage" => (Kind::Other, Gate::UserPrompt),
                "resources/read" => (Kind::Other, Gate::RagChunk),
                _ => (Kind::Other, gate),
            }
        } else {
            let key = id.as_ref().ok_or_else(invalid)?;
            if matches!(&flow,Flow::Reply(expected) if key!=expected)
                || matches!(flow, Flow::Events)
            {
                return Err(invalid());
            }
            let pending = if client {
                &mut state.server
            } else {
                &mut state.client
            };
            let kind = pending.remove(key).ok_or_else(invalid)?.kind;
            (
                kind,
                match kind {
                    Kind::List | Kind::Initialize => Gate::SystemPrompt,
                    _ => gate,
                },
            )
        };

        let body = self.rewrite(input, root, kind, gate, method.is_none())?;
        let lease =
            (client && !self.local && method.is_some() && id.is_some()).then(|| Arc::new(()));
        if let Some(method) = method {
            let pending = if client {
                &mut state.client
            } else {
                &mut state.server
            };
            if method == "notifications/cancelled" {
                if id.is_some() {
                    return Err(invalid());
                }
                let cancel = read_id(root.require("params")?.require("requestId")?)?;
                pending.remove(&cancel);
            }
            if let Some(key) = id {
                pending.insert(
                    key.clone(),
                    Entry {
                        kind,
                        transport: lease.as_ref().map(Arc::downgrade),
                        cursor: None,
                    },
                );
            }
        }
        Ok(Packet {
            body,
            lease,
            request: if method.is_some() { id.clone() } else { None },
            response: method.is_none(),
            initialize: kind == Kind::Initialize,
        })
    }

    fn rewrite(
        &self,
        input: &str,
        root: &Node<'_>,
        kind: Kind,
        gate: Gate,
        response: bool,
    ) -> Result<SensitiveString> {
        reject_binary(root)?;
        if response {
            if root.get("params").is_some() {
                return Err(invalid());
            }
            match (root.get("result"), root.get("error")) {
                (Some(result), None) => {
                    object(result)?;
                    if kind == Kind::Call {
                        if let Some(value) = optional(result.get("structuredContent")) {
                            object(value)?;
                        }
                        for block in result.require("content")?.array()? {
                            match block.kind()? {
                                "text" => {
                                    block.require("text")?.text()?;
                                }
                                "resource" => {
                                    block.require("resource")?.require("text")?.text()?;
                                }
                                "resource_link" => {
                                    block.require("uri")?.text()?;
                                }
                                _ => return Err(invalid()),
                            }
                        }
                    } else if kind == Kind::List {
                        for tool in result.require("tools")?.array()? {
                            let name = tool.require("name")?.text()?;
                            if name.is_empty() {
                                return Err(invalid());
                            }
                            self.structural(name, gate)?;
                        }
                    }
                }
                (None, Some(error)) => {
                    error.require("message")?.text()?;
                    if !matches!(error.require("code")?,Node::Literal(n) if n.parse::<i64>().is_ok())
                    {
                        return Err(invalid());
                    }
                }
                _ => return Err(invalid()),
            }
        }
        let host = if self.local { "mcp-stdio" } else { "mcp-http" };
        let safe = self.session.protect_json(input, gate, host)?;
        if response && kind == Kind::List && root.get("result").is_some() {
            return sort_page(safe);
        }
        if !response && self.local && kind == Kind::Call {
            let parsed = Node::parse(safe.expose())?;
            if let Some(arguments) = optional(parsed.require("params")?.get("arguments")) {
                return Ok(self
                    .session
                    .restore_arguments(safe.expose(), arguments, host)?);
            }
        }
        Ok(safe)
    }
}

// Replace only the tool objects, retaining whitespace, schemas and pagination.
fn sort_page(body: SensitiveString) -> Result<SensitiveString> {
    #[derive(Deserialize)]
    struct Page<'a> {
        #[serde(borrow)]
        result: Tools<'a>,
    }
    #[derive(Deserialize)]
    struct Tools<'a> {
        #[serde(borrow)]
        tools: Vec<&'a RawValue>,
    }
    let raw = body.expose();
    let page: Page = serde_json::from_str(raw).map_err(|_| invalid())?;
    let tools = page.result.tools;
    let mut sorted = Vec::with_capacity(tools.len());
    for tool in &tools {
        let node = Node::parse(tool.get())?;
        sorted.push((
            SensitiveString::from(node.require("name")?.text()?),
            tool.get(),
        ));
    }
    sorted.sort_by(|a, b| a.0.expose().cmp(b.0.expose()));
    let mut out = String::with_capacity(raw.len());
    let mut pos = 0;
    for (old, (_, new)) in tools.iter().zip(sorted) {
        let start = (old.get().as_ptr() as usize)
            .checked_sub(raw.as_ptr() as usize)
            .ok_or_else(invalid)?;
        out.push_str(raw.get(pos..start).ok_or_else(invalid)?);
        out.push_str(new);
        pos = start + old.get().len();
    }
    out.push_str(&raw[pos..]);
    Ok(out.into())
}
