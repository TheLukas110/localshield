//! Rehydrate one Anthropic Messages or OpenAI SSE response per [`SseRehydrator`].
//!
//! Feed arbitrary transport bytes to [`SseRehydrator::push`], then call
//! [`SseRehydrator::finish`] at EOF. Forward the returned bytes only to the
//! local client. Any error is terminal, even if earlier events were delivered.
//!
//! A possible placeholder suffix delays the containing event until the next
//! delta or stop. Tool events are released in wire order only once the argument
//! object validates. Limits are 4 MiB per input frame, 8 MiB of queued wire and
//! edited fields, 8192 queued frames, and 256 tool calls per response.

mod delta;
mod protocol;
mod sse;
mod thinking;

use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};

use localshield_core::{
    PipelineStage, Placeholder, RehydrationTarget, SensitiveString, SessionId, SessionVault,
    ShieldError,
};

use delta::Deltas;
pub use sse::Framer;
pub use thinking::ThinkingDigest;

/// The protocol selected by the HTTP route. Never infer it from untrusted data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Protocol {
    /// Anthropic `/v1/messages`.
    Anthropic,
    /// OpenAI `/v1/chat/completions`.
    ChatCompletions,
    /// OpenAI `/v1/responses`.
    Responses,
}

type Result<T> = std::result::Result<T, ShieldError>;
type Resolver<'a> =
    dyn Fn(&Placeholder, RehydrationTarget) -> Result<Option<SensitiveString>> + Send + Sync + 'a;

fn malformed(reason: &'static str) -> ShieldError {
    ShieldError::Malformed {
        stage: PipelineStage::Rehydrate,
        reason: reason.into(),
    }
}

/// Incremental, session-bound rewriter. Debug never exposes the session,
/// buffered data or the vault. No approval for local MCP tools is implied.
pub struct SseRehydrator<'a> {
    protocol: Protocol,
    framer: Framer,
    deltas: Deltas<'a>,
    started: bool,
    ended: bool,
    failed: bool,
}

impl fmt::Debug for SseRehydrator<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SseRehydrator")
            .field("protocol", &self.protocol)
            .field("ended", &self.ended)
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

impl<'a> SseRehydrator<'a> {
    /// Start a fresh response for the given vault session.
    pub fn new(protocol: Protocol, vault: &'a dyn SessionVault, session: &'a SessionId) -> Self {
        Self::with_resolver(protocol, move |key, target| {
            let entry = vault.resolve(session, key)?;
            Ok(entry.and_then(|e| e.reversibility.permits(target).then_some(e.original)))
        })
    }

    /// Use a trusted session-bound policy wrapper, e.g.
    /// `|key, target| pipeline.resolve_placeholder(&session, key, target)`.
    /// It must return only registered values permitted for the supplied target
    /// and propagate all failures, including timeouts.
    pub fn with_resolver(
        protocol: Protocol,
        resolve: impl Fn(&Placeholder, RehydrationTarget) -> Result<Option<SensitiveString>>
        + Send
        + Sync
        + 'a,
    ) -> Self {
        Self {
            protocol,
            framer: Framer::default(),
            deltas: Deltas::new(Box::new(resolve)),
            started: false,
            ended: false,
            failed: false,
        }
    }

    /// Observe only completed signed or redacted assistant blocks for this session.
    pub fn with_thinking_observer(
        mut self,
        observer: impl Fn(ThinkingDigest) -> Result<()> + Send + Sync + 'a,
    ) -> Self {
        self.deltas.thinking.observer = Some(Box::new(observer));
        self
    }

    /// Return all safely dispatchable SSE frames, possibly none.
    pub fn push(&mut self, bytes: &[u8]) -> Result<SensitiveString> {
        self.process(bytes, false)
    }

    /// Process a final frame without a blank line. A missing protocol terminator
    /// or an incomplete tool call is a truncated response, never a success.
    pub fn finish(mut self) -> Result<SensitiveString> {
        self.process(&[], true)
    }

    fn process(&mut self, bytes: &[u8], eof: bool) -> Result<SensitiveString> {
        if self.failed {
            return Err(malformed("stream already failed"));
        }
        self.failed = true;
        let result = catch_unwind(AssertUnwindSafe(|| {
            let mut out = Vec::new();
            for &byte in bytes {
                if let Some(frame) = self.framer.push(byte)? {
                    self.frame(frame, &mut out)?;
                }
            }
            if eof {
                if let Some(frame) = self.framer.finish()? {
                    self.frame(frame, &mut out)?;
                }
                if !self.ended {
                    return Err(malformed("missing stream terminator"));
                }
            }
            Ok(join(out))
        }))
        .map_err(|_| ShieldError::Panicked {
            stage: PipelineStage::Rehydrate,
        })?;
        self.failed = result.is_err();
        result
    }

    fn frame(&mut self, raw: String, out: &mut Vec<SensitiveString>) -> Result<()> {
        let event = sse::Event::parse(&raw, !self.started)?;
        self.started = true;
        if let Some(data) = event.data.as_deref() {
            if self.ended {
                return Err(malformed("data after stream terminator"));
            }
            self.ended = protocol::rewrite(self.protocol, event.name, data, &mut self.deltas)?;
            if self.ended {
                self.deltas.close_all()?;
            }
        }
        self.deltas.emit(raw, out)
    }
}

fn join(mut parts: Vec<SensitiveString>) -> SensitiveString {
    if parts.len() <= 1 {
        return parts.pop().unwrap_or_default();
    }
    let mut result = String::with_capacity(parts.iter().map(SensitiveString::len).sum());
    for part in parts {
        result.push_str(part.expose());
    }
    result.into()
}
