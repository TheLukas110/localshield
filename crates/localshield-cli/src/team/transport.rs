//! No background updates. Only the explicit pull command enters this module's fetch path.

use std::{path::PathBuf, process::Stdio, time::Duration};

use reqwest::{Client, StatusCode, Url, redirect};
use serde::Deserialize;
use tokio::{io::AsyncReadExt, process::Command};
use zeroize::Zeroizing;

use super::{MAX_BUNDLE, Result, TRUST};

const FETCH: &str = "team policy fetch failed";

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Source {
    Https(String),
    GitDir(PathBuf),
}

impl Source {
    pub(super) fn validate(&self) -> Result<()> {
        match self {
            Self::Https(raw) => https_url(raw).map(|_| ()),
            Self::GitDir(dir) if dir.is_absolute() => Ok(()),
            _ => Err(TRUST),
        }
    }

    pub(super) async fn fetch(&self) -> Result<Zeroizing<Vec<u8>>> {
        match self {
            Self::Https(raw) => {
                let url = https_url(raw)?;
                let client = client_builder().build().map_err(|_| FETCH)?;
                download(client, url).await
            }
            Self::GitDir(dir) => {
                // Read a committed blob from an administrator-maintained mirror, never
                // the worktree. Disable lazy network fetches, replacements and helpers,
                // while preserving executable lookup (`PATH` / Windows system roots) and
                // permitting admin-owned mirror directories on Git >= 2.35.2.
                let mut command = Command::new("git");
                command.env_clear();
                if let Some(path) = std::env::var_os("PATH") {
                    command.env("PATH", path);
                }
                #[cfg(windows)]
                for var in ["SystemRoot", "WINDIR"] {
                    if let Some(value) = std::env::var_os(var) {
                        command.env(var, value);
                    }
                }
                let mut child = command
                    .env("GIT_CONFIG_NOSYSTEM", "1")
                    .env(
                        "GIT_CONFIG_GLOBAL",
                        if cfg!(windows) { "NUL" } else { "/dev/null" },
                    )
                    .env("GIT_TERMINAL_PROMPT", "0")
                    .env("GIT_NO_LAZY_FETCH", "1")
                    .env("GIT_ALLOW_PROTOCOL", "")
                    .arg("--no-pager")
                    .arg("--git-dir")
                    .arg(dir)
                    .args([
                        "--no-replace-objects",
                        "-c",
                        "safe.directory=*",
                        "-c",
                        "core.fsmonitor=false",
                        "cat-file",
                        "blob",
                        "HEAD:team.bundle",
                    ])
                    .stdin(Stdio::null())
                    .stderr(Stdio::null())
                    .stdout(Stdio::piped())
                    .kill_on_drop(true)
                    .spawn()
                    .map_err(|_| FETCH)?;
                let mut bytes = Zeroizing::new(Vec::new());
                child
                    .stdout
                    .take()
                    .ok_or(FETCH)?
                    .take(MAX_BUNDLE + 1)
                    .read_to_end(&mut bytes)
                    .await
                    .map_err(|_| FETCH)?;
                if bytes.len() as u64 > MAX_BUNDLE {
                    let _ = child.kill().await;
                    return Err(FETCH);
                }
                if !child.wait().await.map_err(|_| FETCH)?.success() {
                    return Err(FETCH);
                }
                Ok(bytes)
            }
        }
    }
}

fn client_builder() -> reqwest::ClientBuilder {
    Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(redirect::Policy::none())
        .retry(reqwest::retry::never())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(14))
}

fn https_url(raw: &str) -> Result<Url> {
    let url = Url::parse(raw).map_err(|_| TRUST)?;
    if !raw.starts_with("https://")
        || raw.starts_with("https:///")
        || raw.contains(['\\', '@'])
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
        || url.scheme() != "https"
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(TRUST);
    }
    Ok(url)
}

async fn download(client: Client, url: Url) -> Result<Zeroizing<Vec<u8>>> {
    let mut response = client.get(url).send().await.map_err(|_| FETCH)?;
    if response.status() != StatusCode::OK
        || response.content_length().is_some_and(|n| n > MAX_BUNDLE)
    {
        return Err(FETCH);
    }
    let mut bytes = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await.map_err(|_| FETCH)? {
        if chunk.len() > MAX_BUNDLE as usize - bytes.len() {
            return Err(FETCH);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::{io::AsyncWriteExt, net::TcpListener};
    use tokio_rustls::{
        TlsAcceptor,
        rustls::{
            ServerConfig,
            pki_types::{CertificateDer, PrivatePkcs8KeyDer},
        },
    };

    #[test]
    fn only_explicit_credential_free_https() {
        for raw in [
            "http://127.0.0.1/",
            "file:///tmp/test",
            "https:///example.invalid",
            "https://user:fixture@example.invalid/",
            "https://example.invalid/?access=fixture",
            "https://example.invalid/#fragment",
            "https://example.invalid/\r\n",
            "https://example.invalid\\path",
        ] {
            assert!(https_url(raw).is_err());
        }
        assert!(https_url("https://example.invalid/policies/main/team.bundle").is_ok());
    }

    // Synthetic self-signed loopback leaf, valid 2020–2099. Only this test client trusts it.
    const CERT: &[u8] = include_bytes!("../../tests/project_policy/synthetic-loopback.der");

    fn fixture_acceptor() -> TlsAcceptor {
        // PKCS#8 Ed25519 fixture with an intentionally public, repeated-byte seed.
        let mut pkcs8 = vec![48, 46, 2, 1, 0, 48, 5, 6, 3, 43, 101, 112, 4, 34, 4, 32];
        pkcs8.extend([7; 32]);
        #[expect(
            deprecated,
            reason = "loopback fixture uses the same ring provider as reqwest 0.12"
        )]
        let config = ServerConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(CERT.to_vec())],
            PrivatePkcs8KeyDer::from(pkcs8).into(),
        )
        .unwrap();
        TlsAcceptor::from(Arc::new(config))
    }

    #[tokio::test]
    async fn production_client_rejects_an_untrusted_certificate_before_http() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}/team.bundle", listener.local_addr().unwrap());
        let peer = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            assert!(fixture_acceptor().accept(socket).await.is_err());
        });
        assert_eq!(Source::Https(url).fetch().await.unwrap_err(), FETCH);
        peer.await.unwrap();
    }

    async fn serve(response: Vec<u8>) -> (Url, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = https_url(&format!(
            "https://{}/team.bundle",
            listener.local_addr().unwrap()
        ))
        .unwrap();
        let task = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = fixture_acceptor().accept(socket).await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                assert!(request.len() < 1024);
                request.push(socket.read_u8().await.unwrap());
            }
            let request = String::from_utf8(request).unwrap().to_lowercase();
            assert!(request.starts_with("get /team.bundle http/1.1\r\n"));
            for forbidden in ["authorization:", "cookie:", "referer:", "fixture"] {
                assert!(!request.contains(forbidden));
            }
            socket.write_all(&response).await.unwrap();
            socket.shutdown().await.unwrap();
        });
        (url, task)
    }

    #[tokio::test]
    async fn bounded_https_get_rejects_redirects_partial_errors_and_oversize() {
        let client = client_builder()
            .add_root_certificate(reqwest::Certificate::from_der(CERT).unwrap())
            .build()
            .unwrap();
        let trap = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redirect = format!(
            "302 Found\r\nLocation: https://{}/other\r\nContent-Length: 0\r\n\r\n",
            trap.local_addr().unwrap()
        );
        for (response, valid) in [
            (
                "200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n1\r\nc\r\n0\r\n\r\n",
                true,
            ),
            (redirect.as_str(), false),
            ("206 Partial Content\r\nContent-Length: 3\r\n\r\nabc", false),
            (
                "500 Internal Server Error\r\nContent-Length: 0\r\n\r\n",
                false,
            ),
            ("200 OK\r\nContent-Length: 4\r\n\r\nabc", false),
            ("200 OK\r\nContent-Length: 3000000\r\n\r\n", false),
        ] {
            let (url, task) = serve(format!("HTTP/1.1 {response}").into_bytes()).await;
            let result = download(client.clone(), url).await;
            task.await.unwrap();
            if valid {
                assert_eq!(result.unwrap().as_slice(), b"abc");
            } else {
                assert!(result.is_err());
            }
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(100), trap.accept())
                .await
                .is_err()
        );
    }
}
