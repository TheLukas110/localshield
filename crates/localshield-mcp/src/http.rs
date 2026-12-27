//! Fixed-destination Streamable HTTP. Session credentials are never audit identifiers.
use super::*;
use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    extract::{Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use localshield_core::VaultError;
use localshield_vault::{CredentialStore, McpHttpAuthBinding};
use reqwest::{Client, Url};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

const SESSION: &str = "mcp-session-id";
const VERSION: &str = "mcp-protocol-version";
const JSON: &str = "application/json";
const SSE: &str = "text/event-stream";
const BODY: Duration = Duration::from_secs(30);

struct Wire(SensitiveString);
impl AsRef<[u8]> for Wire {
    fn as_ref(&self) -> &[u8] {
        self.0.expose().as_bytes()
    }
}
pub(super) fn wire(s: SensitiveString) -> Bytes {
    Bytes::from_owner(Wire(s))
}

#[derive(Clone)]
struct Connection {
    rpc: Arc<Rpc>,
    remote: Option<HeaderValue>,
}

struct Proxy {
    client: Client,
    url: Url,
    addr: SocketAddr,
    pipeline: Arc<FailClosedPipeline>,
    auth: Option<(Arc<dyn CredentialStore>, McpHttpAuthBinding)>,
    sessions: Mutex<HashMap<HeaderValue, Connection>>,
    next: AtomicU64,
    stateless: Connection,
}

/// Loopback-only MCP server with a fixed remote URL.
pub struct Server {
    listener: TcpListener,
    proxy: Arc<Proxy>,
}

impl std::fmt::Debug for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpServer").finish_non_exhaustive()
    }
}

impl Server {
    /// Accept HTTPS endpoints and loopback HTTP test servers only.
    pub async fn bind(endpoint: &str, port: u16, pipeline: FailClosedPipeline) -> io::Result<Self> {
        Self::bind_with_auth(endpoint, port, pipeline, None).await
    }

    /// Bind a loopback-only MCP HTTP proxy with optional OS keychain upstream authentication.
    pub async fn bind_with_auth(
        endpoint: &str,
        port: u16,
        pipeline: FailClosedPipeline,
        auth: Option<(Arc<dyn CredentialStore>, McpHttpAuthBinding)>,
    ) -> io::Result<Self> {
        let bad = || io::Error::other("invalid MCP upstream");
        let url = Url::parse(endpoint).map_err(|_| bad())?;
        if !(url.scheme() == "https"
            || (url.scheme() == "http" && url.host_str() == Some("127.0.0.1")))
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || url.query().is_some()
        {
            return Err(bad());
        }
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(120))
            .build()
            .map_err(|_| bad())?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
        let addr = listener.local_addr()?;
        let pipeline = Arc::new(pipeline);
        let stateless = Connection {
            rpc: Rpc::new(pipeline.clone(), "mcp-stateless", false).map_err(|_| bad())?,
            remote: None,
        };
        let proxy = Arc::new(Proxy {
            client,
            url,
            addr,
            pipeline,
            auth,
            stateless,
            next: AtomicU64::new(1),
            sessions: Mutex::default(),
        });
        Ok(Self { listener, proxy })
    }
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }
    pub async fn serve(self) -> io::Result<()> {
        let app = Router::new()
            .route("/mcp", post(forward).get(forward).delete(forward))
            .with_state(self.proxy);
        axum::serve(self.listener, app).await
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.error.http_status())
            .unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
        (status, [(header::CONTENT_TYPE, JSON)], self.json()).into_response()
    }
}

fn unavailable() -> Failure {
    ShieldError::Timeout {
        stage: PipelineStage::Parse,
        timeout_ms: BODY.as_millis() as u64,
    }
    .into()
}

fn single<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a HeaderValue>> {
    if headers.get_all(name).iter().count() > 1 {
        return Err(invalid());
    }
    Ok(headers.get(name))
}

fn media(headers: &HeaderMap) -> Result<&str> {
    if single(headers, "content-encoding")?
        .is_some_and(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"))
    {
        return Err(invalid());
    }
    single(headers, "content-type")?
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map(str::trim)
        .ok_or_else(invalid)
}

async fn read_body(upstream: &mut reqwest::Response) -> Result<SensitiveString> {
    let mut buf = Zeroizing::new(Vec::new());
    while let Some(chunk) = upstream.chunk().await.map_err(|_| unavailable())? {
        if chunk.len() > LIMIT - buf.len() {
            return Err(invalid());
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(std::str::from_utf8(&buf).map_err(|_| invalid())?.into())
}

impl Proxy {
    fn register(&self, rpc: Arc<Rpc>, headers: &HeaderMap) -> Result<HeaderValue> {
        let mut remote = single(headers, SESSION)?.cloned();
        if let Some(value) = &mut remote {
            if value.is_empty() || !value.as_bytes().iter().all(u8::is_ascii_graphic) {
                return Err(invalid());
            }
            value.set_sensitive(true);
        }
        let mut random = [0; 16];
        getrandom::getrandom(&mut random).map_err(|_| internal())?;
        let mut token = HeaderValue::from_str(&format!("{:032x}", u128::from_be_bytes(random)))
            .map_err(|_| internal())?;
        token.set_sensitive(true);
        let mut map = self.sessions.lock().map_err(|_| internal())?;
        if map.len() >= 1024 || map.contains_key(&token) {
            return Err(internal());
        }
        map.insert(token.clone(), Connection { rpc, remote });
        Ok(token)
    }

    fn remove(&self, token: &HeaderValue) -> Result<()> {
        let session = self.sessions.lock().map_err(|_| internal())?.remove(token);
        if let Some(session) = session {
            self.pipeline
                .vault()
                .end_session(&session.rpc.id)
                .map_err(ShieldError::from)?;
        }
        Ok(())
    }
}

async fn forward(State(proxy): State<Arc<Proxy>>, req: Request) -> Result<Response> {
    let (parts, body) = req.into_parts();
    let headers = &parts.headers;
    let method = parts.method;
    if method == Method::HEAD {
        return Ok(StatusCode::METHOD_NOT_ALLOWED.into_response());
    }
    if parts.uri.query().is_some()
        || single(headers, "host")?.is_none_or(|v| v != proxy.addr.to_string().as_str())
        || single(headers, "origin")?
            .is_some_and(|v| v != format!("http://{}", proxy.addr).as_str())
    {
        return Ok(StatusCode::FORBIDDEN.into_response());
    }
    let mut outbound = HeaderMap::new();
    if let Some(version) = single(headers, VERSION)? {
        if !matches!(
            version.as_bytes(),
            b"2025-03-26" | b"2025-06-18" | b"2025-11-25"
        ) {
            return Ok(StatusCode::BAD_REQUEST.into_response());
        }
        outbound.insert(VERSION, version.clone());
    }
    if proxy.auth.is_none() {
        if let Some(auth) = single(headers, "authorization")? {
            let mut auth = auth.clone();
            auth.set_sensitive(true);
            outbound.insert(header::AUTHORIZATION, auth);
        }
    }
    let token = single(headers, SESSION)?;
    let mut conn = if let Some(token) = token {
        let Some(conn) = proxy
            .sessions
            .lock()
            .map_err(|_| internal())?
            .get(token)
            .cloned()
        else {
            return Ok(StatusCode::NOT_FOUND.into_response());
        };
        conn
    } else {
        proxy.stateless.clone()
    };
    if let Some(remote) = conn.remote.clone() {
        outbound.insert(SESSION, remote);
    }
    let mut up = proxy
        .client
        .request(method.clone(), proxy.url.clone())
        .header(header::ACCEPT_ENCODING, "identity");
    let mut expected = None;
    let mut initializing = false;
    let mut lease = None;
    let mut resume = None;
    if method == Method::POST {
        if !media(headers)?.eq_ignore_ascii_case(JSON) {
            return Err(invalid());
        }
        let bytes = timeout(BODY, to_bytes(body, LIMIT))
            .await
            .map_err(|_| unavailable())?
            .map_err(|_| invalid())?;
        let input = SensitiveString::from(std::str::from_utf8(&bytes).map_err(|_| invalid())?);
        let (input, init) = worker(PipelineStage::Parse, move || {
            // Only choose a session here. Rpc validates the actual method
            // after checking the ID so malformed calls can still be correlated.
            let init = matches!(Node::parse(input.expose())?.get("method"),
                Some(Node::Text(_, method)) if method.expose() == "initialize");
            Ok((input, init))
        })
        .await?;
        if init {
            if token.is_some() {
                return Err(invalid());
            }
            let id = proxy.next.fetch_add(1, Ordering::Relaxed);
            conn.rpc = Rpc::new(proxy.pipeline.clone(), &format!("mcp-http-{id}"), false)?;
        }
        let packet = conn.rpc.run(input, Flow::Client).await?;
        initializing = packet.initialize;
        expected = packet.request;
        lease = packet.lease;
        up = up
            .header(header::CONTENT_TYPE, JSON)
            .header(header::ACCEPT, "application/json, text/event-stream")
            .body(wire(packet.body));
    } else {
        if !timeout(BODY, to_bytes(body, 0))
            .await
            .map_err(|_| unavailable())?
            .map_err(|_| invalid())?
            .is_empty()
        {
            return Err(invalid());
        }
        if method == Method::GET {
            up = up.header(header::ACCEPT, SSE);
            if let Some(last) = single(headers, "last-event-id")? {
                let id = last.to_str().map_err(|_| invalid())?;
                resume = conn.rpc.cursor(id, None, true).await?;
                up = up.header("last-event-id", last);
            }
        } else if token.is_none() {
            return Ok(StatusCode::BAD_REQUEST.into_response());
        }
    }
    if let Some((store, binding)) = &proxy.auth {
        let store = Arc::clone(store);
        let binding = binding.clone();
        let (header_name, header_value) = worker(PipelineStage::Vault, move || {
            let (name, secret) = binding
                .resolve_header(store.as_ref())
                .map_err(|err| Failure::from(ShieldError::Vault(err.into())))?;
            let parsed_name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
                Failure::from(ShieldError::Vault(VaultError::Internal {
                    reason: "invalid MCP keychain header name".into(),
                }))
            })?;
            let mut parsed_val = HeaderValue::from_str(secret.expose()).map_err(|_| {
                Failure::from(ShieldError::Vault(VaultError::Internal {
                    reason: "invalid MCP keychain header value".into(),
                }))
            })?;
            parsed_val.set_sensitive(true);
            drop(secret);
            Ok((parsed_name, parsed_val))
        })
        .await
        .map_err(|mut failure| {
            if failure.id.is_none() {
                failure.id = expected.clone();
            }
            failure
        })?;
        outbound.remove(&header_name);
        outbound.insert(header_name, header_value);
    }
    let mut response = match up.headers(outbound).send().await {
        Ok(response) => response,
        Err(_) => return Ok(StatusCode::SERVICE_UNAVAILABLE.into_response()),
    };
    let status = response.status();
    if !status.is_success() || method == Method::DELETE {
        if status == StatusCode::NOT_FOUND || (method == Method::DELETE && status.is_success()) {
            if let Some(key) = token {
                proxy.remove(key)?;
            }
        }
        return Ok(if status.is_redirection() {
            StatusCode::BAD_GATEWAY
        } else {
            status
        }
        .into_response());
    }
    if method == Method::POST && expected.is_none() {
        return if status == StatusCode::ACCEPTED {
            Ok(status.into_response())
        } else {
            Err(invalid())
        };
    }
    let content = media(response.headers())?;
    let mut reply = HeaderMap::new();
    let body = if content.eq_ignore_ascii_case(JSON) && method == Method::POST {
        let input = timeout(BODY, read_body(&mut response))
            .await
            .map_err(|_| unavailable())??;
        let packet = conn
            .rpc
            .run(input, Flow::Reply(expected.ok_or_else(invalid)?))
            .await?;
        if !packet.response {
            return Err(invalid());
        }
        if initializing && Node::parse(packet.body.expose())?.get("result").is_some() {
            reply.insert(SESSION, proxy.register(conn.rpc, response.headers())?);
        }
        reply.insert(header::CONTENT_TYPE, HeaderValue::from_static(JSON));
        Body::from(wire(packet.body))
    } else if content.eq_ignore_ascii_case(SSE) {
        if initializing {
            reply.insert(
                SESSION,
                proxy.register(conn.rpc.clone(), response.headers())?,
            );
        }
        reply.insert(header::CONTENT_TYPE, HeaderValue::from_static(SSE));
        reply.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        sse::stream(response, conn.rpc, expected.or(resume), lease)
    } else {
        return Err(invalid());
    };
    Ok((status, reply, body).into_response())
}
