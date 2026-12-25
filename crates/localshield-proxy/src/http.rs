use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes, to_bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_util::stream;
use localshield_core::{AuditError, PipelineStage, SensitiveString, ShieldError};
use localshield_streaming::{Protocol, SseRehydrator};
use tokio::sync::watch;
use tokio::time::timeout;

use crate::response::{ResolvedItem, record_rehydrated_batch};
use crate::{LIMIT, Proxy, Result, Session, malformed, request, response};

const WORK_BUDGET: Duration = Duration::from_secs(2);
const BODY_BUDGET: Duration = Duration::from_secs(30);

fn is_cancelled(cancel: &Option<watch::Receiver<bool>>) -> bool {
    cancel.as_ref().is_some_and(|rx| *rx.borrow())
}

async fn wait_cancelled(cancel: &mut Option<watch::Receiver<bool>>) {
    match cancel {
        Some(rx) => {
            if *rx.borrow() {
                return;
            }
            while rx.changed().await.is_ok() {
                if *rx.borrow() {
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

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        // Never echo provider bodies, panic payloads, arbitrary error reasons or URLs.
        let (status, code) = match self {
            Self::Shield(e) => (
                StatusCode::from_u16(e.http_status()).unwrap_or(StatusCode::SERVICE_UNAVAILABLE),
                e.code(),
            ),
            Self::Upstream => (
                StatusCode::SERVICE_UNAVAILABLE,
                "localshield_upstream_failure",
            ),
            Self::Stopped => (StatusCode::SERVICE_UNAVAILABLE, "localshield_proxy_stopped"),
        };
        error(status, code)
    }
}

fn error(status: StatusCode, code: &'static str) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "application/json")],
        format!(r#"{{"error":{{"code":"{code}"}}}}"#),
    )
        .into_response()
}

fn expired(stage: PipelineStage, duration: Duration) -> ShieldError {
    ShieldError::Timeout {
        stage,
        timeout_ms: duration.as_millis() as u64,
    }
}

// The worker owns only the transformation. A timed-out worker can never
// initiate network I/O, even if a blocking detector eventually returns.
async fn worker<T: Send + 'static>(
    stage: PipelineStage,
    job: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    timeout(WORK_BUDGET, tokio::task::spawn_blocking(job))
        .await
        .map_err(|_| expired(stage, WORK_BUDGET))?
        .map_err(|_| ShieldError::Panicked { stage })?
}

fn media_type(headers: &HeaderMap) -> Result<&str> {
    if headers.contains_key(header::CONTENT_ENCODING)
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
    let mut cancel = proxy.cancel.clone();
    if is_cancelled(&cancel) {
        return Err(Failure::Stopped);
    }
    let (parts, body) = request.into_parts();
    let (protocol, mut url, provider_headers): (_, _, &[&str]) = match parts.uri.path() {
        "/v1/messages" => (
            Protocol::Anthropic,
            proxy.anthropic,
            &[
                "x-api-key",
                "anthropic-version",
                "anthropic-beta",
                "anthropic-dangerous-direct-browser-access",
            ],
        ),
        "/v1/chat/completions" => (Protocol::ChatCompletions, proxy.openai, OPENAI_HEADERS),
        "/v1/responses" => (Protocol::Responses, proxy.openai, OPENAI_HEADERS),
        _ => return Err(malformed().into()),
    };
    if !media_type(&parts.headers)?.eq_ignore_ascii_case("application/json")
        || parts.headers.contains_key(header::ORIGIN)
    {
        return Err(malformed().into());
    }
    match parts.uri.query() {
        None => (),
        Some("beta=true") if protocol == Protocol::Anthropic => url.set_query(Some("beta=true")),
        _ => return Err(malformed().into()),
    }
    url.set_path(parts.uri.path());
    let mut headers = passthrough(
        &parts.headers,
        &["authorization", "accept", "user-agent", "idempotency-key"],
    )?;
    headers.extend(passthrough(&parts.headers, provider_headers)?);
    let input = timeout(BODY_BUDGET, to_bytes(body, LIMIT))
        .await
        .map_err(|_| expired(PipelineStage::Parse, BODY_BUDGET))?
        .map_err(|_| malformed())?;
    let session = proxy.session.clone();
    let host = url.host_str().ok_or_else(malformed)?.to_owned();
    let req_host = host.clone();
    let (safe, streaming) = worker(PipelineStage::Parse, move || {
        let raw = std::str::from_utf8(&input).map_err(|_| malformed())?;
        request::rewrite(&session, protocol, &req_host, raw)
    })
    .await?;

    if is_cancelled(&cancel) {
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
        () = wait_cancelled(&mut cancel) => return Err(Failure::Stopped),
        resp = upstream_req => resp.map_err(|_| Failure::Upstream)?,
    };
    if is_cancelled(&cancel) {
        return Err(Failure::Stopped);
    }
    let status = upstream.status();
    if !status.is_success() {
        if status.is_client_error() || status.is_server_error() {
            return Ok(error(status, "localshield_upstream_error"));
        }
        return Err(Failure::Upstream);
    }
    let kind = media_type(upstream.headers())?;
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
    let body = if streaming && kind.eq_ignore_ascii_case("text/event-stream") {
        reply_headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream"),
        );
        let session = proxy.session;
        let resolver_session = Arc::clone(&session);
        let resolved_items: Arc<Mutex<Vec<ResolvedItem>>> = Arc::new(Mutex::new(Vec::new()));
        let resolver_items = Arc::clone(&resolved_items);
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
        });
        stream_body(upstream, sse, session, host, resolved_items, cancel)
    } else if !streaming && kind.eq_ignore_ascii_case("application/json") {
        reply_headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        let input = tokio::select! {
            biased;
            () = wait_cancelled(&mut cancel) => return Err(Failure::Stopped),
            res = timeout(BODY_BUDGET, read_json(&mut upstream)) => {
                res.map_err(|_| expired(PipelineStage::Rehydrate, BODY_BUDGET))??
            }
        };
        if is_cancelled(&cancel) {
            return Err(Failure::Stopped);
        }
        let output = worker(PipelineStage::Rehydrate, move || {
            response::rewrite(&proxy.session, protocol, &host, input.expose())
        })
        .await?;
        if is_cancelled(&cancel) {
            return Err(Failure::Stopped);
        }
        Body::from(bytes(output))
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
];

async fn read_json(
    upstream: &mut reqwest::Response,
) -> std::result::Result<SensitiveString, Failure> {
    let mut input = Vec::new();
    while let Some(chunk) = upstream.chunk().await.map_err(|_| Failure::Upstream)? {
        if chunk.len() > LIMIT - input.len() {
            return Err(malformed().into());
        }
        input.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8(input).map_err(|_| malformed())?.into())
}

fn stream_body(
    upstream: reqwest::Response,
    sse: SseRehydrator<'static>,
    session: Arc<Session>,
    host: String,
    resolved_items: Arc<Mutex<Vec<ResolvedItem>>>,
    cancel: Option<watch::Receiver<bool>>,
) -> Body {
    // Pull one transport chunk at a time for backpressure. Once headers have
    // left the proxy, a failed stream must end with a body error, never clean EOF.
    let stream = stream::try_unfold(
        (upstream, Some(sse), session, host, resolved_items, cancel),
        |(mut upstream, mut state, session, host, resolved_items, mut cancel)| async move {
            let failed = || io::Error::other("localshield stream aborted");
            while let Some(mut sse) = state {
                if is_cancelled(&cancel) {
                    return Err(failed());
                }
                let chunk = tokio::select! {
                    biased;
                    () = wait_cancelled(&mut cancel) => return Err(failed()),
                    next = upstream.chunk() => next.map_err(|_| failed())?,
                };
                if is_cancelled(&cancel) {
                    return Err(failed());
                }
                let step_session = Arc::clone(&session);
                let step_host = host.clone();
                let step_items = Arc::clone(&resolved_items);
                let (next, output) = worker(PipelineStage::Rehydrate, move || {
                    let started = Instant::now();
                    let (next, output) = match chunk {
                        Some(chunk) => {
                            let output = sse.push(&chunk)?;
                            (Some(sse), output)
                        }
                        None => (None, sse.finish()?),
                    };
                    let items = {
                        let mut guard = step_items.lock().map_err(|_| AuditError::Io {
                            reason: "rehydration audit buffer poisoned".into(),
                        })?;
                        std::mem::take(&mut *guard)
                    };
                    if !items.is_empty() {
                        let latency_us =
                            u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
                        record_rehydrated_batch(&step_session, &step_host, items, latency_us)?;
                    }
                    Ok((next, output))
                })
                .await
                .map_err(|_| failed())?;
                if !output.is_empty() {
                    return Ok(Some((
                        bytes(output),
                        (upstream, next, session, host, resolved_items, cancel),
                    )));
                }
                state = next;
            }
            Ok::<_, io::Error>(None)
        },
    );
    Body::from_stream(stream)
}
