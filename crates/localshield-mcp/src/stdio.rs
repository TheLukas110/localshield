//! Line-framed, bidirectional MCP subprocess transport.
use super::*;
use localshield_vault::{CredentialStore, McpStdioEnvBinding, resolve_stdio_env};
use std::ffi::OsString;
use std::io::{self, BufRead, Read};
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, Stdout};
use tokio::process::{ChildStdin, ChildStdout, Command};
use tokio::sync::{Mutex, mpsc};
use zeroize::Zeroizing;

fn stopped() -> io::Error {
    io::Error::other("MCP transport stopped")
}

fn decode(bytes: &[u8]) -> Result<SensitiveString> {
    let line = bytes.strip_suffix(b"\n").ok_or_else(invalid)?;
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if line.len() > LIMIT || line.contains(&b'\r') {
        return Err(invalid());
    }
    Ok(std::str::from_utf8(line).map_err(|_| invalid())?.into())
}

async fn emit(out: &Mutex<Stdout>, line: &str) -> io::Result<()> {
    let mut out = out.lock().await;
    out.write_all(line.as_bytes()).await?;
    out.write_all(b"\n").await?;
    out.flush().await
}

async fn send(rpc: &Arc<Rpc>, mut pipe: ChildStdin, out: &Mutex<Stdout>) -> io::Result<()> {
    // A blocking terminal read must not hold up runtime shutdown if the child dies.
    let (tx, mut rx) = mpsc::channel(1);
    std::thread::Builder::new().spawn(move || {
        let mut stdin = io::stdin().lock();
        loop {
            let mut line = Zeroizing::new(Vec::new());
            let frame = match stdin
                .by_ref()
                .take(LIMIT as u64 + 2)
                .read_until(b'\n', &mut line)
            {
                Ok(0) => break,
                Ok(_) => decode(&line),
                Err(_) => Err(invalid()),
            };
            let terminal = frame.is_err();
            if tx.blocking_send(frame).is_err() || terminal {
                break;
            }
        }
    })?;
    while let Some(frame) = rx.recv().await {
        let input = match frame {
            Ok(line) => line,
            Err(e) => {
                emit(out, &e.json()).await?;
                return Err(stopped());
            }
        };
        match rpc.run(input, Flow::Client).await {
            Ok(packet) => {
                pipe.write_all(packet.body.expose().as_bytes()).await?;
                pipe.write_all(b"\n").await?;
                pipe.flush().await?;
            }
            Err(e) => {
                emit(out, &e.json()).await?;
                if e.error.http_status() == 503 {
                    return Err(stopped());
                }
            }
        }
    }
    pipe.shutdown().await
}

async fn receive(rpc: &Arc<Rpc>, pipe: ChildStdout, out: &Mutex<Stdout>) -> io::Result<()> {
    let mut reader = BufReader::new(pipe);
    loop {
        let mut line = Zeroizing::new(Vec::new());
        if (&mut reader)
            .take(LIMIT as u64 + 2)
            .read_until(b'\n', &mut line)
            .await?
            == 0
        {
            let state = rpc.pending.lock().map_err(|_| stopped())?;
            return if state.client.is_empty() && state.server.is_empty() {
                Ok(())
            } else {
                Err(stopped())
            };
        }
        let result = match decode(&line) {
            Ok(input) => rpc.run(input, Flow::Server).await,
            Err(e) => Err(e),
        };
        match result {
            Ok(packet) => emit(out, packet.body.expose()).await?,
            Err(e) => {
                emit(out, &e.json()).await?;
                if e.id.is_none() || e.error.http_status() == 503 {
                    return Err(stopped());
                }
            }
        }
    }
}

/// Launch a trusted local server without invoking a shell. Only JSON-RPC is
/// written to stdout. Never inherit untrusted server diagnostics.
pub async fn wrap(command: &[OsString], pipeline: FailClosedPipeline) -> io::Result<()> {
    wrap_inner(command, pipeline, Vec::new()).await
}

/// Launch a trusted local server while injecting OS keychain credentials exclusively
/// into the child process environment (fail-closed: if any credential lookup or
/// validation fails, the subprocess is never spawned).
pub async fn wrap_with_credentials(
    command: &[OsString],
    pipeline: FailClosedPipeline,
    bindings: &[McpStdioEnvBinding],
    store: &dyn CredentialStore,
) -> io::Result<()> {
    let resolved = resolve_stdio_env(bindings, store)
        .map_err(|_| io::Error::other("MCP keychain credentials unavailable"))?;
    wrap_inner(command, pipeline, resolved).await
}

async fn wrap_inner(
    command: &[OsString],
    pipeline: FailClosedPipeline,
    injected_env: Vec<(String, SensitiveString)>,
) -> io::Result<()> {
    let (program, args) = command.split_first().ok_or_else(stopped)?;
    let rpc = Rpc::new(Arc::new(pipeline), "mcp-stdio", true).map_err(|_| stopped())?;
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    for (var, secret) in &injected_env {
        cmd.env(var, secret.expose());
    }
    let child_res = cmd.spawn();
    // Immediately drop and zeroize all resolved credentials in the parent process.
    drop(injected_env);
    let mut child = child_res.map_err(|_| stopped())?;
    let out = Mutex::new(tokio::io::stdout());
    let input = child.stdin.take().ok_or_else(stopped)?;
    let output = child.stdout.take().ok_or_else(stopped)?;
    let result = {
        let recv = receive(&rpc, output, &out);
        tokio::pin!(recv);
        tokio::select! {
            result = send(&rpc, input, &out) => match result {
                Ok(()) => timeout(Duration::from_secs(5), recv).await.unwrap_or_else(|_| Err(stopped())),
                Err(e) => Err(e),
            },
            result = &mut recv => result,
        }
    };
    if result.is_err() {
        child.kill().await?;
        return result;
    }
    match timeout(WORK, child.wait()).await {
        Ok(Ok(status)) if status.success() => Ok(()),
        Ok(_) => Err(stopped()),
        Err(_) => {
            child.kill().await?;
            Err(stopped())
        }
    }
}
