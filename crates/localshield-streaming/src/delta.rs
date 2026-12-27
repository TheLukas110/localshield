//! One independent suffix per logical output. Never rescan restored values.

use std::collections::{BTreeMap, VecDeque};
use std::ops::Range;

use localshield_core::placeholder::{find_placeholders, pending_suffix_len};
use localshield_core::{RehydrationTarget, SensitiveString};
use serde_json::value::RawValue;

use super::{Resolver, Result, malformed};

// Bound head-of-line blocking from a dangling prefix or unfinished tool call.
const MAX_BUFFER: usize = 8 * 1024 * 1024;
const MAX_FRAMES: usize = 8192;
const MAX_CALLS: usize = 256;

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum Channel {
    Text(u64, u64),
    Tool(u64, u64),
    RawTool(u64),
}

impl Channel {
    fn field(self) -> Field {
        match self {
            Self::Text(..) => Field::Text,
            Self::Tool(..) => Field::JsonArguments,
            Self::RawTool(_) => Field::RawArguments,
        }
    }

    fn output(self) -> u64 {
        match self {
            Self::Text(i, _) | Self::Tool(i, _) | Self::RawTool(i) => i,
        }
    }
}

/// A custom tool takes plain text. Only function arguments embed a second
/// JSON document inside the enclosing event's JSON string.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Field {
    Text,
    JsonArguments,
    RawArguments,
}

impl Field {
    fn target(self) -> RehydrationTarget {
        match self {
            Self::Text => RehydrationTarget::ChatText,
            Self::JsonArguments | Self::RawArguments => RehydrationTarget::ToolArguments,
        }
    }
}

struct Edit {
    range: Range<usize>,
    value: SensitiveString,
    kind: Field,
    moved: bool,
}

struct Frame {
    raw: SensitiveString,
    edits: Vec<Edit>,
    size: usize,
}

/// Keep replacements protected while lookups can still fail. Allocate
/// the final plaintext string once, after all fallible work has succeeded.
#[derive(Default)]
struct Patches {
    values: Vec<(Range<usize>, SensitiveString)>,
    bytes: usize,
}

impl Patches {
    fn push(&mut self, range: Range<usize>, value: SensitiveString) -> Result<()> {
        self.bytes += value.len();
        if self.bytes > MAX_BUFFER {
            return Err(malformed("rehydrated payload limit exceeded"));
        }
        self.values.push((range, value));
        Ok(())
    }

    fn apply(self, input: SensitiveString) -> SensitiveString {
        if self.values.is_empty() {
            return input;
        }
        let mut result = String::with_capacity(input.len() + self.bytes);
        let mut cursor = 0;
        for (range, value) in self.values {
            result.push_str(&input.expose()[cursor..range.start]);
            result.push_str(value.expose());
            cursor = range.end;
        }
        result.push_str(&input.expose()[cursor..]);
        result.into()
    }
}

fn string(field: &RawValue) -> Result<String> {
    serde_json::from_str(field.get()).map_err(|_| malformed("expected string in SSE payload"))
}

fn quote(value: &str) -> Result<SensitiveString> {
    serde_json::to_string(value)
        .map(SensitiveString::from)
        .map_err(|_| malformed("cannot encode JSON string"))
}

fn inner(quoted: &SensitiveString) -> &str {
    // serde_json always encloses a serialized str in two ASCII double quotes.
    &quoted.expose()[1..quoted.len() - 1]
}

/// Buffer the redacted argument bytes only for validation. No tool delta
/// may be dispatched until its complete JSON object has passed the decoder.
struct Arguments {
    first_frame: usize,
    raw: String,
    depth: usize,
    quoted: bool,
    escaped: bool,
    complete: bool,
    empty_input: bool,
}

impl Arguments {
    fn new(first_frame: usize) -> Self {
        Self {
            first_frame,
            raw: String::new(),
            depth: 0,
            quoted: false,
            escaped: false,
            complete: false,
            empty_input: false,
        }
    }

    fn push(&mut self, fragment: &str) -> Result<()> {
        for byte in fragment.bytes() {
            if self.escaped {
                self.escaped = false;
            } else if self.quoted {
                match byte {
                    b'\\' => self.escaped = true,
                    b'"' => self.quoted = false,
                    _ => (),
                }
            } else {
                match byte {
                    b' ' | b'\r' | b'\n' | b'\t' => (),
                    b'{' if !self.complete => self.depth += 1,
                    _ if self.depth == 0 => {
                        return Err(malformed("expected one tool argument object"));
                    }
                    b'"' => self.quoted = true,
                    b'}' => {
                        self.depth -= 1;
                        self.complete = self.depth == 0;
                    }
                    b'<' => return Err(malformed("placeholder outside tool JSON string")),
                    _ => (),
                }
            }
        }
        self.raw.push_str(fragment);
        if self.complete {
            if !self.raw.trim().is_empty() {
                validate_arguments(&self.raw)?;
            }
            self.raw = String::new();
        }
        Ok(())
    }
}

fn validate_arguments(raw: &str) -> Result<()> {
    match serde_json::from_str::<serde_json::Value>(raw) {
        Ok(serde_json::Value::Object(_)) => Ok(()),
        _ => Err(malformed("invalid tool argument JSON")),
    }
}

pub(super) struct Deltas<'a> {
    resolve: Box<Resolver<'a>>,
    pub thinking: super::thinking::ThinkingStream<'a>,
    // Absolute frame and edit indices. Consuming a suffix clears it in
    // place. Closing a channel leaves it intact for verbatim flushing.
    pending: BTreeMap<Channel, (usize, usize, usize)>,
    tools: BTreeMap<Channel, Arguments>,
    queue: VecDeque<Frame>,
    edits: Vec<Edit>,
    first: usize,
    buffered: usize,
}

impl<'a> Deltas<'a> {
    pub fn new(resolve: Box<Resolver<'a>>) -> Self {
        Self {
            resolve,
            thinking: Default::default(),
            pending: BTreeMap::new(),
            tools: BTreeMap::new(),
            queue: VecDeque::new(),
            edits: Vec::new(),
            first: 0,
            buffered: 0,
        }
    }

    pub fn start_empty_tool(&mut self, index: u64) -> Result<()> {
        let channel = Channel::Tool(index, 0);
        if self.tools.contains_key(&channel) || self.tools.len() >= MAX_CALLS {
            return Err(malformed("duplicate or excessive tool start"));
        }
        let mut args = Arguments::new(self.first + self.queue.len());
        args.empty_input = true;
        self.tools.insert(channel, args);
        Ok(())
    }

    pub fn stop_anthropic(&mut self, index: u64) -> Result<()> {
        if let Some(args) = self.tools.get_mut(&Channel::Tool(index, 0)) {
            // The empty object in the start event is the complete input only
            // if no bytes were supplied by subsequent input_json_delta events.
            if args.empty_input && args.raw.is_empty() {
                args.complete = true;
            }
        }
        self.close_output(index)?;
        self.thinking.stop(index)
    }

    pub fn arguments(&mut self, channel: Channel, value: &str) -> Result<()> {
        let pos = self.first + self.queue.len();
        self.tools
            .entry(channel)
            .or_insert_with(|| Arguments::new(pos))
            .push(value)?;
        if self.tools.len() > MAX_CALLS {
            return Err(malformed("too many tool calls in response"));
        }
        Ok(())
    }

    pub fn delta(&mut self, data: &str, field: &RawValue, channel: Channel) -> Result<()> {
        let mut value = string(field)?;
        let pos = self.first + self.queue.len();
        if matches!(channel, Channel::Tool(..)) {
            self.arguments(channel, &value)?;
        }

        let pending = self.pending.remove(&channel);
        if let Some((frame, edit, hold)) = pending {
            let old = self
                .queue
                .get_mut(frame - self.first)
                .and_then(|f| f.edits.get_mut(edit))
                .ok_or_else(|| malformed("duplicate stream channel in event"))?;
            let (keep, suffix) = old.value.expose().split_at(old.value.len() - hold);
            value.insert_str(0, suffix);
            old.value = keep.into();
            old.moved = true;
        }
        let hold = pending_suffix_len(&value);
        if hold != 0 {
            self.pending.insert(channel, (pos, self.edits.len(), hold));
        }
        self.edit(data, field, value, channel.field(), pending.is_some());
        Ok(())
    }

    /// Responses repeats complete values in done/completed events. These
    /// snapshots are independent of any prefix in the incremental channel.
    pub fn snapshot(&mut self, data: &str, field: &RawValue, kind: Field) -> Result<()> {
        let value = string(field)?;
        if kind == Field::JsonArguments {
            validate_arguments(&value)?;
        }
        self.edit(data, field, value, kind, false);
        Ok(())
    }

    fn edit(&mut self, data: &str, field: &RawValue, value: String, kind: Field, moved: bool) {
        if !value.contains('<') {
            return;
        }
        // RawValue borrows a slice of the padded payload at the exact
        // offset of the original field, even when two values are identical.
        let start = field.get().as_ptr() as usize - data.as_ptr() as usize;
        self.edits.push(Edit {
            range: start..start + field.get().len(),
            value: value.into(),
            kind,
            moved,
        });
    }

    /// Resolve as late as possible: only after validation, never when
    /// queuing a partial tool call or waiting for the rest of a placeholder.
    fn render(&self, mut frame: Frame) -> Result<SensitiveString> {
        frame.edits.sort_unstable_by_key(|e| e.range.start);
        let mut fields = Patches::default();
        for edit in frame.edits {
            let mut replacements = Patches::default();
            for (span, placeholder) in find_placeholders(edit.value.expose()) {
                let Some(original) = (self.resolve)(&placeholder, edit.kind.target())? else {
                    continue;
                };
                // A literal '<' in valid JSON can only occur inside a string.
                // Escape once for tool JSON and once for the SSE JSON envelope.
                let value = match edit.kind {
                    Field::JsonArguments => inner(&quote(original.expose())?).into(),
                    _ => original,
                };
                replacements.push(span.start()..span.end(), value)?;
            }
            if edit.moved || !replacements.values.is_empty() {
                let restored = replacements.apply(edit.value);
                fields.push(edit.range, quote(restored.expose())?)?;
            }
        }
        Ok(fields.apply(frame.raw))
    }

    // Keep the completion flag (the input has already been dropped) to
    // prevent a second JSON object being appended under a finished index.
    fn close_matching(&mut self, matches: impl Fn(Channel) -> bool) -> Result<()> {
        if self
            .tools
            .iter()
            .any(|(&key, args)| matches(key) && !args.complete)
        {
            return Err(malformed("incomplete tool arguments"));
        }
        self.pending.retain(|&key, _| !matches(key));
        Ok(())
    }

    pub fn close(&mut self, channel: Channel) -> Result<()> {
        self.close_matching(|key| key == channel)
    }

    pub fn close_output(&mut self, index: u64) -> Result<()> {
        self.close_matching(|key| key.output() == index)
    }

    pub fn close_all(&mut self) -> Result<()> {
        self.close_matching(|_| true)
    }

    pub fn emit(&mut self, raw: String, out: &mut Vec<SensitiveString>) -> Result<()> {
        let size = raw.len() + self.edits.iter().map(|e| e.value.len()).sum::<usize>();
        self.buffered += size;
        if self.buffered > MAX_BUFFER || self.queue.len() >= MAX_FRAMES {
            return Err(malformed("SSE lookahead limit exceeded"));
        }
        self.queue.push_back(Frame {
            raw: raw.into(),
            edits: std::mem::take(&mut self.edits),
            size,
        });
        let stop = self
            .pending
            .values()
            .map(|&(i, _, _)| i)
            .chain(
                self.tools
                    .values()
                    .filter(|a| !a.complete)
                    .map(|a| a.first_frame),
            )
            .min()
            .unwrap_or(self.first + self.queue.len());
        while self.first < stop {
            let frame = self
                .queue
                .pop_front()
                .ok_or_else(|| malformed("missing queued frame"))?;
            self.buffered -= frame.size;
            self.first += 1;
            out.push(self.render(frame)?);
        }
        Ok(())
    }
}
