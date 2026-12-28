//! Loopback HTTP adapter for one trusted local session. Use a separate proxy
//! and vault session for each trust boundary. No request can select the upstream
//! origin or vault session. Only HTTPS and local HTTP mocks are accepted.
//!
//! Call [Proxy::new] with the two provider origins, or [Proxy::with_pipeline]
//! to supply a policy, audit sink and session. Then [Proxy::bind] and [Server::serve].
//! JSON bodies are limited to 8 MiB. SSE is processed incrementally.

mod http;
mod json;
mod request;
mod response;
mod thinking;

pub use json::Node as JsonNode;

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use axum::{Router, routing::post};
use localshield_core::{PipelineStage, SessionId, ShieldError};
use localshield_detector::{Stage1Detector, Stage2NerDetector};
use localshield_vault::{
    CredentialStore, FailClosedPipeline, InMemoryVault, RulePolicyEngine, StageThreadHook,
    UpstreamAuthConfig,
};
use reqwest::{Client, Url};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

const LIMIT: usize = 8 * 1024 * 1024;
type Result<T> = std::result::Result<T, ShieldError>;

/// Tracks active request handlers, SSE streams, and blocking pipeline workers so
/// shutdown can wait until every in-flight operation has fully exited.
#[derive(Debug, Default)]
pub struct InFlightTracker {
    active: AtomicUsize,
    idle: Notify,
}

impl InFlightTracker {
    /// Creates an empty tracker with zero active operations.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an active operation and returns an RAII guard that decrements the counter on drop.
    pub fn enter(self: &Arc<Self>) -> InFlightGuard {
        self.active.fetch_add(1, Ordering::AcqRel);
        InFlightGuard(Arc::clone(self))
    }

    /// Returns the number of currently active request handlers, streams, and workers.
    pub fn active_count(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    /// Waits until [`Self::active_count`] reaches zero without lost wakeups.
    pub async fn wait_idle(&self) {
        loop {
            let notified = self.idle.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.active.load(Ordering::Acquire) == 0 {
                return;
            }
            notified.await;
        }
    }
}

#[derive(Debug)]
struct StageTrackerHook(Arc<InFlightTracker>);

impl StageThreadHook for StageTrackerHook {
    fn enter_stage_thread(&self) -> Box<dyn Send> {
        Box::new(self.0.enter())
    }
}

/// RAII guard returned by [`InFlightTracker::enter`]; decrements active count on drop.
#[derive(Debug)]
pub struct InFlightGuard(Arc<InFlightTracker>);

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if self.0.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.idle.notify_waiters();
        }
    }
}

/// Coordinates immediate transport- and pipeline-level cancellation without lost wakeups.
#[derive(Debug)]
pub(crate) struct CancelHub {
    cancelled: Arc<AtomicBool>,
    next_id: AtomicU64,
    wakers: Mutex<HashMap<u64, Waker>>,
}

impl CancelHub {
    fn new() -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
            next_id: AtomicU64::new(1),
            wakers: Mutex::new(HashMap::new()),
        }
    }

    fn flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancelled)
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    pub(crate) fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        let wakers: Vec<Waker> = {
            let mut guard = match self.wakers.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.drain().map(|(_, w)| w).collect()
        };
        for waker in wakers {
            waker.wake();
        }
    }

    fn alloc_slot(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    fn register(&self, id: u64, waker: &Waker) -> bool {
        let mut guard = match self.wakers.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if self.cancelled.load(Ordering::Acquire) {
            return true;
        }
        guard.insert(id, waker.clone());
        false
    }

    fn unregister(&self, id: u64) {
        let mut guard = match self.wakers.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.remove(&id);
    }
}

fn cancelled_io() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "localshield proxy stopped",
    )
}

struct CancelableTcpStream {
    inner: TcpStream,
    hub: Arc<CancelHub>,
    read_slot: u64,
    write_slot: u64,
}

impl CancelableTcpStream {
    fn new(inner: TcpStream, hub: Arc<CancelHub>) -> Self {
        let read_slot = hub.alloc_slot();
        let write_slot = hub.alloc_slot();
        Self {
            inner,
            hub,
            read_slot,
            write_slot,
        }
    }
}

impl Drop for CancelableTcpStream {
    fn drop(&mut self) {
        self.hub.unregister(self.read_slot);
        self.hub.unregister(self.write_slot);
    }
}

impl AsyncRead for CancelableTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.hub.is_cancelled() {
            return Poll::Ready(Err(cancelled_io()));
        }
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Pending => {
                if self.hub.register(self.read_slot, cx.waker()) {
                    return Poll::Ready(Err(cancelled_io()));
                }
                Poll::Pending
            }
            ready => ready,
        }
    }
}

impl AsyncWrite for CancelableTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.hub.is_cancelled() {
            return Poll::Ready(Err(cancelled_io()));
        }
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Pending => {
                if self.hub.register(self.write_slot, cx.waker()) {
                    return Poll::Ready(Err(cancelled_io()));
                }
                Poll::Pending
            }
            ready => ready,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.hub.is_cancelled() {
            return Poll::Ready(Err(cancelled_io()));
        }
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Pending => {
                if self.hub.register(self.write_slot, cx.waker()) {
                    return Poll::Ready(Err(cancelled_io()));
                }
                Poll::Pending
            }
            ready => ready,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.hub.is_cancelled() {
            return Poll::Ready(Err(cancelled_io()));
        }
        match Pin::new(&mut self.inner).poll_shutdown(cx) {
            Poll::Pending => {
                if self.hub.register(self.write_slot, cx.waker()) {
                    return Poll::Ready(Err(cancelled_io()));
                }
                Poll::Pending
            }
            ready => ready,
        }
    }
}

struct CancelableListener {
    inner: TcpListener,
    hub: Arc<CancelHub>,
}

impl axum::serve::Listener for CancelableListener {
    type Io = CancelableTcpStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let (stream, addr) = <TcpListener as axum::serve::Listener>::accept(&mut self.inner).await;
        // A small SSE event often follows the headers in its own write.
        // Do not wait for a delayed ACK before delivering it on loopback.
        if stream.set_nodelay(true).is_err() {
            // This transport hint has no effect on screening or deadlines.
            static WARN: std::sync::Once = std::sync::Once::new();
            WARN.call_once(|| {
                eprintln!("localshield: TCP_NODELAY unavailable, streaming may be slower")
            });
        }
        (
            CancelableTcpStream::new(stream, Arc::clone(&self.hub)),
            addr,
        )
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

/// Synchronous cancellation handle that immediately cancels active proxy connections,
/// streams, and pipeline checkpoints without waiting for an async watcher task.
#[derive(Debug, Clone)]
pub struct CancelHandle(Arc<CancelHub>);

impl CancelHandle {
    /// Immediately marks the proxy as cancelled and wakes all parked connection I/O tasks.
    pub fn cancel(&self) {
        self.0.cancel();
    }
}

struct AbortOnDrop {
    handle: Option<tokio::task::JoinHandle<()>>,
    hub: Arc<CancelHub>,
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        // Always cancel `CancelHub` synchronously when the server task exits or is aborted
        // so detached Hyper connection tasks can never continue reading/writing afterwards.
        self.hub.cancel();
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

fn spawn_cancel_bridge(
    cancel: Option<tokio::sync::watch::Receiver<bool>>,
    hub: Arc<CancelHub>,
) -> AbortOnDrop {
    let Some(mut rx) = cancel else {
        return AbortOnDrop { handle: None, hub };
    };
    if *rx.borrow() {
        hub.cancel();
        return AbortOnDrop { handle: None, hub };
    }
    let bridge_hub = Arc::clone(&hub);
    let handle = tokio::spawn(async move {
        if *rx.borrow_and_update() {
            bridge_hub.cancel();
            return;
        }
        while rx.changed().await.is_ok() {
            if *rx.borrow() {
                bridge_hub.cancel();
                return;
            }
        }
    });
    AbortOnDrop {
        handle: Some(handle),
        hub,
    }
}

fn malformed() -> ShieldError {
    ShieldError::Malformed {
        stage: PipelineStage::Parse,
        reason: "invalid or unsupported protocol payload".into(),
    }
}

/// Shared JSON inspection and tool argument restoration for protocol adapters.
pub struct Session {
    pipeline: Arc<FailClosedPipeline>,
    id: SessionId,
    mutation_lock: Arc<Mutex<()>>,
    thinking: Arc<thinking::History>,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session").finish_non_exhaustive()
    }
}

impl Session {
    /// Each distinct vault session must have exactly one mutation lock.
    pub fn new(id: SessionId, pipeline: Arc<FailClosedPipeline>) -> Self {
        Self {
            id,
            pipeline,
            mutation_lock: Arc::new(Mutex::new(())),
            thinking: Arc::default(),
        }
    }
}

/// Fixed provider origins and one instance-scoped vault session.
#[derive(Clone)]
pub struct Proxy {
    client: Client,
    anthropic: Url,
    openai: Url,
    session: Arc<Session>,
    work_budget: Duration,
    upstream_auth: Option<(Arc<dyn CredentialStore>, UpstreamAuthConfig)>,
    cancel: Option<tokio::sync::watch::Receiver<bool>>,
    cancel_hub: Arc<CancelHub>,
    tracker: Arc<InFlightTracker>,
}

impl fmt::Debug for Proxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Proxy").finish_non_exhaustive()
    }
}

fn has_unsafe_path_syntax(raw: &str) -> bool {
    let Some((_, after_scheme)) = raw.split_once("://") else {
        return true;
    };
    let Some((_, path)) = after_scheme.split_once('/') else {
        return false;
    };
    let lower = path.to_ascii_lowercase();
    if path.contains('\\')
        || lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
    {
        return true;
    }
    path.split('/').any(|seg| seg == "." || seg == "..")
}

fn origin(value: &str) -> io::Result<Url> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected an HTTPS origin or loopback HTTP origin",
        )
    };
    let mut url = Url::parse(value).map_err(|_| invalid())?;
    let local = url.scheme() == "http" && url.host_str() == Some("127.0.0.1");
    if (!local && url.scheme() != "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.host_str().is_none()
        || has_unsafe_path_syntax(value)
    {
        return Err(invalid());
    }
    let trimmed = url.path().trim_end_matches('/');
    if trimmed.is_empty() {
        url.set_path("/");
    } else if trimmed != url.path() {
        let normalized = trimmed.to_owned();
        url.set_path(&normalized);
    }
    Ok(url)
}

pub(crate) fn join_endpoint(base: &Url, route_path: &str) -> Url {
    let mut url = base.clone();
    let base_path = base.path().trim_end_matches('/');
    if base_path.is_empty() {
        url.set_path(route_path);
    } else {
        let suffix = route_path.strip_prefix("/v1").unwrap_or(route_path);
        url.set_path(&format!("{base_path}{suffix}"));
    }
    url
}

impl Proxy {
    /// Stage 1 and bundled CPU NER, DevStrict, a fresh RAM vault and no persistent audit sink.
    /// Model validation must succeed before a listener can be opened.
    pub fn new(anthropic: &str, openai: &str) -> io::Result<Self> {
        let pipeline = FailClosedPipeline::new(
            vec![
                Arc::new(Stage1Detector::default()),
                Arc::new(Stage2NerDetector::bundled().map_err(io::Error::other)?),
            ],
            Arc::new(RulePolicyEngine::default()),
            Arc::new(InMemoryVault::new()),
        )
        .map_err(io::Error::other)?;
        let id = SessionId::new("localshield").map_err(io::Error::other)?;
        Self::with_pipeline(anthropic, openai, id, pipeline)
    }

    /// The caller supplies a trusted, non-sensitive session identifier.
    pub fn with_pipeline(
        anthropic: &str,
        openai: &str,
        id: SessionId,
        pipeline: FailClosedPipeline,
    ) -> io::Result<Self> {
        let tracker = Arc::new(InFlightTracker::new());
        let cancel_hub = Arc::new(CancelHub::new());
        let pipeline = pipeline
            .with_stage_thread_hook(Arc::new(StageTrackerHook(Arc::clone(&tracker))))
            .with_cancel_flag(cancel_hub.flag());
        Ok(Self {
            anthropic: origin(anthropic)?,
            openai: origin(openai)?,
            client: Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .retry(reqwest::retry::never())
                .connect_timeout(Duration::from_secs(10))
                .read_timeout(Duration::from_secs(120))
                .build()
                .map_err(|_| io::Error::other("HTTP client unavailable"))?,
            session: Arc::new(Session::new(id, Arc::new(pipeline))),
            work_budget: Duration::from_secs(30),
            upstream_auth: None,
            cancel: None,
            cancel_hub,
            tracker,
        })
    }

    /// Set the aggregate deadline per complete JSON transformation (default 30 s).
    /// Individual stage budgets remain independently enforced.
    pub fn with_work_budget(mut self, budget: Duration) -> Self {
        self.work_budget = budget;
        self
    }

    /// Attaches an OS keychain credential store and upstream API-key bindings.
    ///
    /// When configured for a provider route, the proxy strips any client-supplied
    /// API key header and injects the credential resolved from `store` just-in-time
    /// inside a bounded, panic-guarded worker (strict fail-closed → HTTP `503`).
    pub fn with_upstream_auth(
        mut self,
        store: Arc<dyn CredentialStore>,
        auth: UpstreamAuthConfig,
    ) -> Self {
        if !auth.is_empty() {
            self.upstream_auth = Some((store, auth));
        }
        self
    }

    /// Attaches a cancellation signal that immediately aborts in-flight body reads,
    /// request workers, upstream requests, active SSE streams, and non-streaming response
    /// writers with HTTP `503` / connection abort when `true` is broadcast.
    pub fn with_cancel(mut self, cancel: tokio::sync::watch::Receiver<bool>) -> Self {
        if *cancel.borrow() {
            self.cancel_hub.cancel();
        }
        self.cancel = Some(cancel);
        self
    }

    /// Returns the shared [`InFlightTracker`] covering request handlers, SSE streams,
    /// and blocking pipeline workers for this proxy instance.
    pub fn in_flight_tracker(&self) -> Arc<InFlightTracker> {
        Arc::clone(&self.tracker)
    }

    /// Returns a synchronous [`CancelHandle`] that immediately aborts active connections
    /// and pipeline checkpoints when [`CancelHandle::cancel`] is called.
    pub fn cancel_handle(&self) -> CancelHandle {
        CancelHandle(Arc::clone(&self.cancel_hub))
    }

    /// Bind strictly to IPv4 loopback. Port zero requests an ephemeral port.
    pub async fn bind(self, port: u16) -> io::Result<Server> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
        Ok(Server {
            listener,
            proxy: self,
        })
    }
}

/// A bound proxy. The listening socket is never supplied by the client.
#[derive(Debug)]
pub struct Server {
    listener: TcpListener,
    proxy: Proxy,
}

impl Server {
    /// Actual loopback address, including the OS-selected port.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Returns the shared [`InFlightTracker`] for waiting until all request handlers,
    /// SSE streams, and blocking pipeline workers have exited during shutdown.
    pub fn in_flight_tracker(&self) -> Arc<InFlightTracker> {
        self.proxy.in_flight_tracker()
    }

    /// Returns a synchronous [`CancelHandle`] for immediate connection and pipeline cancellation.
    pub fn cancel_handle(&self) -> CancelHandle {
        self.proxy.cancel_handle()
    }

    fn router(proxy: Proxy) -> Router {
        Router::new()
            .route("/v1/messages", post(http::forward))
            .route("/v1/chat/completions", post(http::forward))
            .route("/v1/responses", post(http::forward))
            .fallback(http::unsupported_endpoint)
            .with_state(proxy)
    }

    /// Run until stopped by the owner.
    pub async fn serve(self) -> io::Result<()> {
        let hub = Arc::clone(&self.proxy.cancel_hub);
        let _bridge = spawn_cancel_bridge(self.proxy.cancel.clone(), Arc::clone(&hub));
        let listener = CancelableListener {
            inner: self.listener,
            hub,
        };
        axum::serve(listener, Self::router(self.proxy)).await
    }

    /// Run until `signal` completes, then stop accepting connections and drain in-flight requests.
    pub async fn serve_with_graceful_shutdown<F>(self, signal: F) -> io::Result<()>
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let hub = Arc::clone(&self.proxy.cancel_hub);
        let _bridge = spawn_cancel_bridge(self.proxy.cancel.clone(), Arc::clone(&hub));
        let listener = CancelableListener {
            inner: self.listener,
            hub,
        };
        axum::serve(listener, Self::router(self.proxy))
            .with_graceful_shutdown(signal)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::serve::Listener;

    #[tokio::test]
    async fn streaming_connections_send_small_events_without_nagle_delay() {
        let inner = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = inner.local_addr().unwrap();
        let mut listener = CancelableListener {
            inner,
            hub: Arc::new(CancelHub::new()),
        };
        let _client = TcpStream::connect(addr).await.unwrap();
        let (stream, _) = listener.accept().await;
        assert!(stream.inner.nodelay().unwrap());
    }
}
