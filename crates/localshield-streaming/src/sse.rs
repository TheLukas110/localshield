//! SSE framing is byte-oriented. UTF-8 is checked only after a frame is complete.

use super::{Result, malformed};

const MAX_FRAME: usize = 4 * 1024 * 1024;

#[derive(Default)]
pub struct Framer {
    bytes: Vec<u8>,
    line_start: usize,
}

impl std::fmt::Debug for Framer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Framer")
            .field("buffered", &self.bytes.len())
            .finish()
    }
}

impl Framer {
    pub fn push(&mut self, byte: u8) -> Result<Option<String>> {
        // A CR can terminate a line by itself or be the first byte of CRLF.
        let mut frame = None;
        if self.bytes.last() == Some(&b'\r') && byte != b'\n' {
            frame = self.end_line(1)?;
        }
        if self.bytes.len() >= MAX_FRAME {
            return Err(malformed("SSE frame size limit exceeded"));
        }
        self.bytes.push(byte);
        if byte == b'\n' {
            return self.end_line(if self.bytes.ends_with(b"\r\n") { 2 } else { 1 });
        }
        Ok(frame)
    }

    fn end_line(&mut self, delimiter: usize) -> Result<Option<String>> {
        if self.bytes.len() == self.line_start + delimiter {
            self.finish()
        } else {
            self.line_start = self.bytes.len();
            Ok(None)
        }
    }

    pub fn finish(&mut self) -> Result<Option<String>> {
        self.line_start = 0;
        if self.bytes.is_empty() {
            return Ok(None);
        }
        String::from_utf8(std::mem::take(&mut self.bytes))
            .map(Some)
            .map_err(|_| malformed("invalid UTF-8 in SSE frame"))
    }
}

pub(super) struct Event<'a> {
    pub name: Option<&'a str>,
    pub data: Option<String>,
}

impl<'a> Event<'a> {
    pub fn parse(raw: &'a str, first: bool) -> Result<Self> {
        let mut name = None;
        let mut data: Option<String> = None;
        let body = if first {
            raw.strip_prefix('\u{feff}').unwrap_or(raw)
        } else {
            raw
        };
        // Pad non-data fields with JSON whitespace. This preserves byte offsets
        // into the wire frame, even for multiple data lines and mixed line ends.
        for line in body.split_inclusive(['\r', '\n']) {
            let line = line.trim_end_matches(['\r', '\n']);
            let (field, value) = line.split_once(':').unwrap_or((line, ""));
            let value = value.strip_prefix(' ').unwrap_or(value);
            match field {
                "data" => {
                    let start =
                        line.as_ptr() as usize - raw.as_ptr() as usize + line.len() - value.len();
                    // SSE joins data lines with LF. A line break inside a JSON
                    // string must remain invalid rather than becoming a space.
                    if let Some(json) = &mut data {
                        json.push('\n');
                    }
                    let json = data.get_or_insert_with(String::new);
                    json.extend(std::iter::repeat_n(' ', start - json.len()));
                    json.push_str(value);
                }
                "event" => name = Some(value),
                _ => (), // SSE comments, id, retry and extension fields are opaque.
            }
        }
        if name == Some("error") {
            return Err(malformed("upstream SSE error"));
        }
        Ok(Self { name, data })
    }
}
