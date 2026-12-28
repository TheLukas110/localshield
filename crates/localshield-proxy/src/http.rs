use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes, to_bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::{IntoResponse, Response};
use futures_util::stream;
use localshield_core::{AuditError, PipelineStage, SensitiveString, ShieldError, VaultError};
use localshield_streaming::{Protocol, SseRehydrator};
use tokio::sync::watch;
use tokio::time::timeout;

use crate::response::{ResolvedItem, record_rehydrated_batch};
use crate::{
    CancelHub, InFlightGuard, InFlightTracker, LIMIT, Proxy, Result, Session, malformed, request,
    response,
};

const SHORT_WORK_BUDGET: Duration = Duration::from_secs(2);
const BODY_BUDGET: Duration = Duration::from_secs(30);
const JSON_CHUNK_SIZE: usize = 16 * 1024;

fn is_cancelled(cancel: &Option<watch::Receiver<bool>>, hub: &Arc<CancelHub>) -> bool {
    if hub.is_cancelled() {
        return true;
    }
    if cancel.as_ref().is_some_and(|rx| *rx.borrow()) {
        hub.cancel();
        return true;
    }
    false
}

async fn wait_cancelled(cancel: &mut Option<watch::Receiver<bool>>, hub: &Arc<CancelHub>) {
    if hub.is_cancelled() {
        return;
    }
    match cancel {
        Some(rx) => {
            if *rx.borrow() {
                hub.cancel();
                return;
            }
            while rx.changed().await.is_ok() {
                if *rx.borrow() {
                    hub.cancel();
                    return;
                }
            }
            std::future::pending::<()>().await;
        }
        None => std::future::pending::<()>().await,
    }
}

struct Wire(SensitiveString);

impl AsRef<[u8]> for Wire {
    fn as_ref(&self) -> &[u8] {
        self.0.expose().as_bytes()
    }
}

fn bytes(text: SensitiveString) -> Bytes {
    Bytes::from_owner(Wire(text))
}

pub(crate) enum Failure {
    Shield(ShieldError),
    Upstream,
    Stopped,
}

impl From<ShieldError> for Failure {
    fn from(error: ShieldError) -> Self {
        Self::Shield(error)
    }
}

mod diagnostics;
pub(super) use diagnostics::unsupported_endpoint;

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        match self {
            Self::Shield(e) => diagnostics::shield(e),
            Self::Upstream => diagnostics::unavailable(false),
            Self::Stopped => diagnostics::unavailable(true),
        }
    }
}

fn expired(stage: PipelineStage, duration: Duration) -> ShieldError {
    ShieldError::Timeout {
        stage,
        timeout_ms: duration.as_millis() as u64,
    }
}

// The asynchronous owner's drop path runs on timeout, cancellation and client
// disconnect even though an already-running spawn_blocking task cannot be aborted.
struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

pub(super) struct WorkCancellation {
    flag: Arc<AtomicBool>,
    shutdown: Option<watch::Receiver<bool>>,
}

impl WorkCancellation {
    pub fn cancelled(&self) -> bool {
        self.flag.load(Ordering::Acquire) || self.shutdown.as_ref().is_some_and(|rx| *rx.borrow())
    }

    fn session(&self, shared: &Session) -> Session {
        Session {
            pipeline: Arc::new(
                (*shared.pipeline)
                    .clone()
                    .with_cancel_flag(Arc::clone(&self.flag)),
            ),
            id: shared.id.clone(),
            mutation_lock: Arc::clone(&shared.mutation_lock),
            thinking: Arc::clone(&shared.thinking),
        }
    }
}

// The worker owns only the transformation. A timed-out or cancelled worker can never
// initiate network I/O, and holds an `InFlightGuard` until the blocking thread exits so
// shutdown waits for all reserve/redact workers before completing.
async fn worker<T: Send + 'static>(
    stage: PipelineStage,
    budget: Duration,
    tracker: &Arc<InFlightTracker>,
    hub: &Arc<CancelHub>,
    cancel: &mut Option<watch::Receiver<bool>>,
    job: impl FnOnce(&WorkCancellation) -> Result<T> + Send + 'static,
) -> std::result::Result<T, Failure> {
    if is_cancelled(cancel, hub) {
        return Err(Failure::Stopped);
    }
    let worker_guard = tracker.enter();
    let owner = CancelOnDrop(Arc::new(AtomicBool::new(false)));
    let worker_cancel = WorkCancellation {
        flag: Arc::clone(&owner.0),
        shutdown: cancel.clone(),
    };
    let worker_hub = Arc::clone(hub);
    let handle = tokio::task::spawn_blocking(move || {
        let _guard = worker_guard;
        if worker_cancel.cancelled() || worker_hub.is_cancelled() {
            return Err(Failure::Stopped);
        }
        let result = job(&worker_cancel);
        if worker_cancel.cancelled() || worker_hub.is_cancelled() {
            return Err(Failure::Stopped);
        }
        result.map_err(Failure::Shield)
    });
    tokio::select! {
        biased;
        () = wait_cancelled(cancel, hub) => Err(Failure::Stopped),
        res = timeout(budget, handle) => {
            res.map_err(|_| Failure::Shield(expired(stage, budget)))?
                .map_err(|_| Failure::Shield(ShieldError::Panicked { stage }))?
        }
    }
}

fn media_type(headers: &HeaderMap) -> Result<&str> {
    let mut encodings = headers.get_all(header::CONTENT_ENCODING).iter();
    if encodings
        .next()
        .is_some_and(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"))
        || encodings.next().is_some()
        || headers.get_all(header::CONTENT_TYPE).iter().count() != 1
    {
        return Err(malformed());
    }
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map(str::trim)
        .ok_or_else(malformed)
}

// Only end-to-end provider headers. In particular, never copy Host, length,
// cookies, forwarding information or dynamically nominated hop-by-hop fields.
fn passthrough(headers: &HeaderMap, names: &[&'static str]) -> Result<HeaderMap> {
    let mut result = HeaderMap::new();
    for &name in names {
        for connection in headers.get_all(header::CONNECTION) {
            let tokens = connection.to_str().map_err(|_| malformed())?;
            if tokens
                .split(',')
                .any(|t| t.trim().eq_ignore_ascii_case(name))
            {
                return Err(malformed());
            }
        }
        for value in headers.get_all(name) {
            let mut value = value.clone();
            value.set_sensitive(true);
            result.append(name, value);
        }
    }
    Ok(result)
}

pub(crate) async fn forward(
    State(proxy): State<Proxy>,
    request: Request,
) -> std::result::Result<Response, Failure> {
    let _req_guard = proxy.tracker.enter();
    let hub = Arc::clone(&proxy.cancel_hub);
    let mut cancel = proxy.cancel.clone();
    if is_cancelled(&cancel, &hub) {
        return Err(Failure::Stopped);
    }
    let (parts, body) = request.into_parts();
    let (protocol, base_url, provider_headers): (_, _, &[&str]) = match parts.uri.path() {
        "/v1/messages" => (
            Protocol::Anthropic,
            &proxy.anthropic,
            &[
                "x-api-key",
                "anthropic-version",
                "anthropic-beta",
                "anthropic-dangerous-direct-browser-access",
                "x-claude-code-session-id",
                "x-app",
            ],
        ),
        "/v1/chat/completions" => (Protocol::ChatCompletions, &proxy.openai, OPENAI_HEADERS),
        "/v1/responses" => (Protocol::Responses, &proxy.openai, OPENAI_HEADERS),
        _ => return Err(malformed().into()),
    };
    if !media_type(&parts.headers)?.eq_ignore_ascii_case("application/json")
        || parts.headers.contains_key(header::ORIGIN)
    {
        return Err(malformed().into());
    }
    let mut url = crate::join_endpoint(base_url, parts.uri.path());
    match parts.uri.query() {
        None => (),
        Some("beta=true") if protocol == Protocol::Anthropic => url.set_query(Some("beta=true")),
        _ => return Err(malformed().into()),
    }
    let mut headers = passthrough(
        &parts.headers,
        &[
            "authorization",
            "accept",
            "user-agent",
            "idempotency-key",
            "x-opencode-session",
            "x-opencode-session-id",
            "x-opencode-client",
            "x-opencode-org-id",
            "x-opencode-project",
            "x-session-id",
            "x-session-affinity",
            "http-referer",
            "x-title",
        ],
    )?;
    headers.extend(passthrough(&parts.headers, provider_headers)?);
    let input = tokio::select! {
        biased;
        () = wait_cancelled(&mut cancel, &hub) => return Err(Failure::Stopped),
        res = timeout(BODY_BUDGET, to_bytes(body, LIMIT)) => {
            res.map_err(|_| Failure::Shield(expired(PipelineStage::Parse, BODY_BUDGET)))?
                .map_err(|_| Failure::Shield(malformed()))?
        }
    };
    if is_cancelled(&cancel, &hub) {
        return Err(Failure::Stopped);
    }
    let session = proxy.session.clone();
    let host = url.host_str().ok_or_else(malformed)?.to_owned();
    let req_host = host.clone();
    let (safe, streaming) = worker(
        PipelineStage::Parse,
        proxy.work_budget,
        &proxy.tracker,
        &hub,
        &mut cancel,
        move |worker_cancel| {
            let raw = std::str::from_utf8(&input).map_err(|_| malformed())?;
            request::rewrite(
                &worker_cancel.session(&session),
                protocol,
                &req_host,
                raw,
                Some(worker_cancel),
            )
        },
    )
    .await?;

    if is_cancelled(&cancel, &hub) {
        return Err(Failure::Stopped);
    }
    if let Some((store, auth)) = &proxy.upstream_auth {
        match protocol {
            Protocol::Anthropic if auth.anthropic.is_some() => {
                headers.remove("x-api-key");
                headers.remove(header::AUTHORIZATION);
                let store = Arc::clone(store);
                let auth = auth.clone();
                let value = worker(
                    PipelineStage::Vault,
                    SHORT_WORK_BUDGET,
                    &proxy.tracker,
                    &hub,
                    &mut cancel,
                    move |_| {
                        let secret = auth
                            .resolve_anthropic_header(store.as_ref())
                            .map_err(|err| ShieldError::Vault(err.into()))?
                            .ok_or_else(|| {
                                ShieldError::Vault(VaultError::Internal {
                                    reason: "missing anthropic keychain binding".into(),
                                })
                            })?;
                        let mut value = HeaderValue::from_str(secret.expose()).map_err(|_| {
                            ShieldError::Vault(VaultError::Internal {
                                reason: "invalid anthropic keychain header value".into(),
                            })
                        })?;
                        value.set_sensitive(true);
                        drop(secret);
                        Ok(value)
                    },
                )
                .await?;
                headers.insert("x-api-key", value);
            }
            Protocol::ChatCompletions | Protocol::Responses if auth.openai.is_some() => {
                headers.remove(header::AUTHORIZATION);
                let store = Arc::clone(store);
                let auth = auth.clone();
                let value = worker(
                    PipelineStage::Vault,
                    SHORT_WORK_BUDGET,
                    &proxy.tracker,
                    &hub,
                    &mut cancel,
                    move |_| {
                        let secret = auth
                            .resolve_openai_header(store.as_ref())
                            .map_err(|err| ShieldError::Vault(err.into()))?
                            .ok_or_else(|| {
                                ShieldError::Vault(VaultError::Internal {
                                    reason: "missing openai keychain binding".into(),
                                })
                            })?;
                        let mut value = HeaderValue::from_str(secret.expose()).map_err(|_| {
                            ShieldError::Vault(VaultError::Internal {
                                reason: "invalid openai keychain header value".into(),
                            })
                        })?;
                        value.set_sensitive(true);
                        drop(secret);
                        Ok(value)
                    },
                )
                .await?;
                headers.insert(header::AUTHORIZATION, value);
            }
            _ => {}
        }
    }
    if is_cancelled(&cancel, &hub) {
        return Err(Failure::Stopped);
    }
    let upstream_req = proxy
        .client
        .post(url)
        .headers(headers)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT_ENCODING, "identity")
        .body(bytes(safe))
        .send();
    let mut upstream = tokio::select! {
        biased;
        () = wait_cancelled(&mut cancel, &hub) => return Err(Failure::Stopped),
        resp = upstream_req => resp.map_err(|_| Failure::Upstream)?,
    };
    if is_cancelled(&cancel, &hub) {
        return Err(Failure::Stopped);
    }
    let status = upstream.status();
    let mut reply_headers = passthrough(
        upstream.headers(),
        &[
            "request-id",
            "x-request-id",
            "retry-after",
            "openai-processing-ms",
        ],
    )?;
    reply_headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if status.is_client_error() || status.is_server_error() {
        let mut reply = tokio::select! {
            biased;
            () = wait_cancelled(&mut cancel, &hub) => return Err(Failure::Stopped),
            res = timeout(BODY_BUDGET, diagnostics::provider(&mut upstream)) => {
                res.map_err(|_| expired(PipelineStage::Rehydrate, BODY_BUDGET))??
            }
        };
        reply.headers_mut().extend(reply_headers);
        return Ok(reply);
    }
    if !status.is_success() {
        return Err(Failure::Upstream);
    }
    let kind = media_type(upstream.headers())?;
    let body = if streaming && kind.eq_ignore_ascii_case("text/event-stream") {
        reply_headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream"),
        );
        let session = proxy.session;
        let resolver_session = Arc::clone(&session);
        let resolved_items: Arc<Mutex<Vec<ResolvedItem>>> = Arc::new(Mutex::new(Vec::new()));
        let resolver_items = Arc::clone(&resolved_items);
        let history = Arc::clone(&session.thinking);
        let sse = SseRehydrator::with_resolver(protocol, move |key, target| {
            let Some(entry) = resolver_session.pipeline.resolve_placeholder_entry(
                &resolver_session.id,
                key,
                target,
            )?
            else {
                return Ok(None);
            };
            let mut guard = resolver_items.lock().map_err(|_| AuditError::Io {
                reason: "rehydration audit buffer poisoned".into(),
            })?;
            guard.push(ResolvedItem {
                target,
                entity_type: entry.entity_type,
                placeholder: key.clone(),
            });
            Ok(Some(entry.original))
        })
        .with_thinking_observer(move |digest| history.remember(digest));
        let stream_guard = proxy.tracker.enter();
        stream_body(
            upstream,
            sse,
            session,
            host,
            resolved_items,
            proxy.tracker,
            hub,
            stream_guard,
            cancel,
        )
    } else if !streaming && kind.eq_ignore_ascii_case("application/json") {
        reply_headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        let input = tokio::select! {
            biased;
            () = wait_cancelled(&mut cancel, &hub) => return Err(Failure::Stopped),
            res = timeout(BODY_BUDGET, read_json(&mut upstream, LIMIT)) => {
                res.map_err(|_| expired(PipelineStage::Rehydrate, BODY_BUDGET))??
            }
        };
        if is_cancelled(&cancel, &hub) {
            return Err(Failure::Stopped);
        }
        let session = proxy.session;
        let output = worker(
            PipelineStage::Rehydrate,
            proxy.work_budget,
            &proxy.tracker,
            &hub,
            &mut cancel,
            move |worker_cancel| {
                response::rewrite(
                    &worker_cancel.session(&session),
                    protocol,
                    &host,
                    input.expose(),
                    Some(worker_cancel),
                )
            },
        )
        .await?;
        if is_cancelled(&cancel, &hub) {
            return Err(Failure::Stopped);
        }
        reply_headers.insert(header::CONTENT_LENGTH, HeaderValue::from(output.len()));
        let stream_guard = proxy.tracker.enter();
        json_body(output, stream_guard, hub, cancel)
    } else {
        return Err(malformed().into());
    };
    Ok((status, reply_headers, body).into_response())
}

const OPENAI_HEADERS: &[&str] = &[
    "openai-organization",
    "openai-project",
    "openai-beta",
    "x-client-request-id",
    "chatgpt-account-id",
    "originator",
    "session_id",
    "x-codex-turn-metadata",
    "x-codex-beta-features",
];

async fn read_json(
    upstream: &mut reqwest::Response,
    limit: usize,
) -> std::result::Result<SensitiveString, Failure> {
    let mut input = Vec::new();
    while let Some(chunk) = upstream.chunk().await.map_err(|_| Failure::Upstream)? {
        if chunk.len() > limit - input.len() {
            return Err(malformed().into());
        }
        input.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8(input).map_err(|_| malformed())?.into())
}

fn json_body(
    output: SensitiveString,
    stream_guard: InFlightGuard,
    hub: Arc<CancelHub>,
    cancel: Option<watch::Receiver<bool>>,
) -> Body {
    // Emit non-streaming rehydrated JSON in bounded chunks while holding `stream_guard`,
    // checking cancellation before every chunk and zeroizing `SensitiveString` immediately
    // on completion, cancellation, or connection abort.
    let stream = stream::try_unfold(
        (Some(output), 0usize, stream_guard, hub, cancel),
        |(mut output, mut offset, stream_guard, hub, cancel)| async move {
            if is_cancelled(&cancel, &hub) {
                drop(output);
                return Err(io::Error::other("localshield_proxy_stopped"));
            }
            let Some(text_ref) = output.as_ref() else {
                return Ok(None);
            };
            let exposed = text_ref.expose();
            if offset >= exposed.len() {
                drop(output);
                return Ok(None);
            }
            let mut end = (offset + JSON_CHUNK_SIZE).min(exposed.len());
            while end < exposed.len() && !exposed.is_char_boundary(end) {
                end -= 1;
            }
            let chunk = bytes(SensitiveString::new(&exposed[offset..end]));
            offset = end;
            if offset >= exposed.len() {
                output = None;
            }
            Ok(Some((chunk, (output, offset, stream_guard, hub, cancel))))
        },
    );
    Body::from_stream(stream)
}

#[allow(clippy::too_many_arguments)]
fn stream_body(
    upstream: reqwest::Response,
    sse: SseRehydrator<'static>,
    session: Arc<Session>,
    host: String,
    resolved_items: Arc<Mutex<Vec<ResolvedItem>>>,
    tracker: Arc<InFlightTracker>,
    hub: Arc<CancelHub>,
    stream_guard: InFlightGuard,
    cancel: Option<watch::Receiver<bool>>,
) -> Body {
    // Pull one transport chunk at a time for backpressure. Once headers have
    // left the proxy, a failed stream must end with a body error, never clean EOF.
    // `stream_guard` stays live for the full SSE body lifetime (including between
    // chunks) until EOF, cancellation, error, or connection drop.
    let stream = stream::try_unfold(
        (
            upstream,
            Some(sse),
            session,
            host,
            resolved_items,
            tracker,
            hub,
            stream_guard,
            cancel,
        ),
        |(
            mut upstream,
            mut state,
            session,
            host,
            resolved_items,
            tracker,
            hub,
            stream_guard,
            mut cancel,
        )| async move {
            let failed = || io::Error::other("localshield stream aborted");
            while let Some(mut sse) = state {
                if is_cancelled(&cancel, &hub) {
                    return Err(failed());
                }
                let chunk = tokio::select! {
                    biased;
                    () = wait_cancelled(&mut cancel, &hub) => return Err(failed()),
                    next = upstream.chunk() => next.map_err(|_| failed())?,
                };
                if is_cancelled(&cancel, &hub) {
                    return Err(failed());
                }
                let step_session = Arc::clone(&session);
                let step_host = host.clone();
                let step_items = Arc::clone(&resolved_items);
                let (next, output) = worker(
                    PipelineStage::Rehydrate,
                    SHORT_WORK_BUDGET,
                    &tracker,
                    &hub,
                    &mut cancel,
                    move |worker_cancel| {
                        let started = Instant::now();
                        let (next, output) = match chunk {
                            Some(chunk) => {
                                let output = sse.push(&chunk)?;
                                (Some(sse), output)
                            }
                            None => (None, sse.finish()?),
                        };
                        if worker_cancel.cancelled() {
                            return Err(expired(PipelineStage::Rehydrate, Duration::ZERO));
                        }
                        let items = {
                            let mut guard = step_items.lock().map_err(|_| AuditError::Io {
                                reason: "rehydration audit buffer poisoned".into(),
                            })?;
                            std::mem::take(&mut *guard)
                        };
                        if !items.is_empty() {
                            let latency_us =
                                u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
                            record_rehydrated_batch(
                                &worker_cancel.session(&step_session),
                                &step_host,
                                items,
                                latency_us,
                            )?;
                        }
                        Ok((next, output))
                    },
                )
                .await
                .map_err(|_| failed())?;
                if !output.is_empty() {
                    return Ok(Some((
                        bytes(output),
                        (
                            upstream,
                            next,
                            session,
                            host,
                            resolved_items,
                            tracker,
                            hub,
                            stream_guard,
                            cancel,
                        ),
                    )));
                }
                state = next;
            }
            Ok::<_, io::Error>(None)
        },
    );
    Body::from_stream(stream)
}
