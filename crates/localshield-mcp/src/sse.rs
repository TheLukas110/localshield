//! Buffer one SSE event before releasing any of its JSON-RPC payload.
use super::*;
use axum::body::{Body, Bytes};
use localshield_streaming::Framer;
use std::io;

pub(super) struct Decoder {
    framer: Framer,
    rpc: Arc<Rpc>,
    expected: Option<Id>,
    resumable: bool,
    _lease: Option<Arc<()>>,
    answered: bool,
    first: bool,
}

impl Decoder {
    pub(super) fn new(rpc: Arc<Rpc>, expected: Option<Id>, lease: Option<Arc<()>>) -> Self {
        Self {
            rpc,
            expected,
            resumable: false,
            _lease: lease,
            framer: Framer::default(),
            answered: false,
            first: true,
        }
    }

    pub(super) async fn push(&mut self, chunk: &[u8]) -> Result<SensitiveString> {
        let mut output = String::new();
        for &byte in chunk {
            if let Some(frame) = self.framer.push(byte)? {
                let safe = self.frame(frame.into()).await?;
                if safe.len() > LIMIT - output.len() {
                    return Err(invalid());
                }
                output.push_str(safe.expose());
            }
        }
        Ok(output.into())
    }

    pub(super) async fn finish(&mut self) -> Result<SensitiveString> {
        let output = if let Some(raw) = self.framer.finish()? {
            if !raw.ends_with("\r\r") && !raw.ends_with("\n\r") {
                return Err(invalid());
            }
            self.frame(raw.into()).await?
        } else {
            "".into()
        };
        if self.expected.is_some() && !self.answered && !self.resumable {
            return Err(invalid());
        }
        Ok(output)
    }

    async fn frame(&mut self, frame: SensitiveString) -> Result<SensitiveString> {
        let mut data = Vec::new();
        let mut out = String::new();
        let mut raw = frame.expose();
        if self.first {
            self.first = false;
            raw = raw.strip_prefix('\u{feff}').unwrap_or(raw);
        }
        for line in raw.split(['\r', '\n']) {
            if line.is_empty() || line.starts_with(':') {
                continue;
            }
            let (field, value) = line.split_once(':').unwrap_or((line, ""));
            let value = value.strip_prefix(' ').unwrap_or(value);
            match field {
                "data" => data.push(value),
                "event" if value == "message" => out.push_str("event: message\n"),
                "id" if value.len() <= 1024 && value.bytes().all(|c| c.is_ascii_graphic()) => {
                    self.rpc.cursor(value, self.expected.clone(), false).await?;
                    self.resumable = !value.is_empty();
                    out.push_str("id: ");
                    out.push_str(value);
                    out.push('\n');
                }
                "retry" if value.parse::<u32>().is_ok() => {
                    out.push_str("retry: ");
                    out.push_str(value);
                    out.push('\n');
                }
                _ => return Err(invalid()),
            }
        }
        if !data.is_empty() {
            let body = SensitiveString::from(data.join("\n"));
            if body.is_empty() {
                out.push_str("data:\n");
            } else {
                let flow = match self.expected.as_ref() {
                    Some(id) => Flow::Reply(id.clone()),
                    None => Flow::Events,
                };
                if self.answered {
                    return Err(invalid());
                }
                let packet = self.rpc.run(body, flow).await?;
                self.answered = packet.response;
                for line in packet.body.expose().split('\n') {
                    out.push_str("data: ");
                    out.push_str(line);
                    out.push('\n');
                }
            }
        }
        // Replace opaque comments with a fixed heartbeat.
        if out.is_empty() {
            out.push_str(":\n");
        }
        out.push('\n');
        Ok(out.into())
    }
}

pub(super) fn stream(
    upstream: reqwest::Response,
    rpc: Arc<Rpc>,
    expected: Option<Id>,
    lease: Option<Arc<()>>,
) -> Body {
    let decoder = Decoder::new(rpc, expected, lease);
    Body::from_stream(futures_util::stream::try_unfold(
        (upstream, Some(decoder)),
        |(mut upstream, state)| async move {
            let failure = || io::Error::other("MCP event stream aborted");
            let Some(mut decoder) = state else {
                return Ok::<Option<(Bytes, _)>, io::Error>(None);
            };
            loop {
                let chunk = upstream.chunk().await.map_err(|_| failure())?;
                let frame = match &chunk {
                    Some(bytes) => decoder.push(bytes).await,
                    None => decoder.finish().await,
                }
                .map_err(|_| failure())?;
                if !frame.is_empty() {
                    return Ok(Some((
                        http::wire(frame),
                        (upstream, chunk.map(|_| decoder)),
                    )));
                }
                if chunk.is_none() {
                    return Ok(None);
                }
            }
        },
    ))
}
