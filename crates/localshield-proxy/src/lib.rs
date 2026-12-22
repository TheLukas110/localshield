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

use std::fmt;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::{Router, routing::post};
use localshield_core::{PipelineStage, SessionId, ShieldError};
use localshield_detector::Stage1Detector;
use localshield_vault::{FailClosedPipeline, InMemoryVault, RulePolicyEngine};
use reqwest::{Client, Url};
use tokio::net::TcpListener;

const LIMIT: usize = 8 * 1024 * 1024;
type Result<T> = std::result::Result<T, ShieldError>;

fn malformed() -> ShieldError {
    ShieldError::Malformed {
        stage: PipelineStage::Parse,
        reason: "invalid or unsupported protocol payload".into(),
    }
}

struct Session {
    pipeline: FailClosedPipeline,
    id: SessionId,
    mutation_lock: Mutex<()>,
}

/// Fixed provider origins and one instance-scoped vault session.
#[derive(Clone)]
pub struct Proxy {
    client: Client,
    anthropic: Url,
    openai: Url,
    session: Arc<Session>,
}

impl fmt::Debug for Proxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Proxy").finish_non_exhaustive()
    }
}

fn origin(value: &str) -> io::Result<Url> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected an HTTPS origin or loopback HTTP origin",
        )
    };
    let url = Url::parse(value).map_err(|_| invalid())?;
    let local = url.scheme() == "http" && url.host_str() == Some("127.0.0.1");
    if (!local && url.scheme() != "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
        || url.host_str().is_none()
    {
        return Err(invalid());
    }
    Ok(url)
}

impl Proxy {
    /// Stage 1, DevStrict, a fresh RAM vault and no persistent audit sink.
    pub fn new(anthropic: &str, openai: &str) -> io::Result<Self> {
        let pipeline = FailClosedPipeline::new(
            vec![Arc::new(Stage1Detector::default())],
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
            session: Arc::new(Session {
                pipeline,
                id,
                mutation_lock: Mutex::new(()),
            }),
        })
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

    /// Run until stopped by the owner.
    pub async fn serve(self) -> io::Result<()> {
        let app = Router::new()
            .route("/v1/messages", post(http::forward))
            .route("/v1/chat/completions", post(http::forward))
            .route("/v1/responses", post(http::forward))
            .with_state(self.proxy);
        axum::serve(self.listener, app).await
    }
}
