//! Block-oriented configuration fragments. A YAML literal or folded scalar
//! can contain assignments, empty lines and apparent comments. Cover the full
//! value under a credential label without consuming the next sibling field.
use super::{Binding, Key, Value, lookup, structured, syntax, types};

pub(super) fn column(prefix: &str) -> Option<usize> {
    let list = prefix.trim_start_matches(' ');
    if list.is_empty() || list.starts_with("- ") && list[1..].trim_matches(' ').is_empty() {
        Some(prefix.len())
    } else {
        None
    }
}

fn indicator(s: &str) -> bool {
    let Some(tail) = s.strip_prefix(['|', '>']) else {
        return false;
    };
    let suffix = tail.trim_end();
    let (flags, rest) = suffix.split_at(suffix.find([' ', '\t']).unwrap_or(suffix.len()));
    if !rest.is_empty() && !rest.trim_start().starts_with('#') {
        return false;
    }
    matches!(
        flags.as_bytes(),
        [] | [b'-' | b'+' | b'1'..=b'9'] | [b'1'..=b'9', b'-' | b'+'] | [b'-' | b'+', b'1'..=b'9']
    )
}

fn plain_data(first: &str) -> bool {
    !(lookup::read(first)
        || first.ends_with([',', ';'])
            && (types::after_type(first).is_some() || syntax::call_or_member(first)))
}

fn mapping(line: &str) -> Option<(&str, &str)> {
    let (key, rest) = line.split_once(':')?;
    (rest.is_empty() || rest.starts_with(char::is_whitespace))
        .then_some((key.trim_end().trim_matches(['\'', '"']), rest.trim_start()))
}

// Keep '#' inside quotes or a plain token. Only a separate, unquoted
// indicator can start a comment. Return a prefix to preserve byte offsets.
pub(super) fn inline(raw: &str) -> &str {
    let delimiter = raw.chars().next().filter(|c| matches!(c, '\'' | '"'));
    if let Some(quote) = delimiter {
        let mut chars = raw[1..].char_indices().peekable();
        while let Some((i, c)) = chars.next() {
            if c == '\\' && quote == '"'
                || c == '\'' && quote == '\'' && chars.peek().is_some_and(|&(_, next)| next == '\'')
            {
                chars.next();
            } else if c == quote {
                let tail = &raw[i + 2..];
                if tail.starts_with(char::is_whitespace) && tail.trim_start().starts_with('#') {
                    return &raw[..i + 2];
                }
                break;
            }
        }
        return raw.trim_end();
    }
    for (i, _) in raw.match_indices('#') {
        if i == 0 || raw[..i].ends_with(char::is_whitespace) {
            return raw[..i].trim_end();
        }
    }
    raw.trim_end()
}

fn metadata(field: &str) -> bool {
    matches!(
        field,
        "type" | "description" | "title" | "format" | "required"
    )
}

fn boundary(line: &str) -> bool {
    matches!(inline(line), "---" | "...")
}

// Look for preceding siblings at the same indentation. Stop at list and
// document boundaries even if two successive entries have the same shape.
pub(super) fn preceding(text: &str, line_start: usize, width: usize) -> Option<&str> {
    let mut offset = line_start;
    let mut first = None;
    for line in text[..line_start].split_inclusive('\n').rev() {
        offset -= line.len();
        let content = line.trim_start_matches(' ');
        if content.trim().is_empty() || content.starts_with('#') {
            continue;
        }
        let indent = line.len() - content.len();
        if indent > width {
            continue;
        }
        let list = content.starts_with("- ");
        if indent + usize::from(list) * 2 != width || boundary(content) {
            break;
        }
        let field = if list { &content[2..] } else { content };
        if mapping(field).is_some_and(|(key, _)| structured::selector(key)) {
            return None;
        }
        first = Some(&text[offset..]);
        if list {
            break;
        }
    }
    first
}

// Keep sibling values separate. A nested object, list or following entry
// cannot supply a value for the current name.
pub(super) fn entry_values<'a>(
    text: &'a str,
    mut body: &'a str,
    width: usize,
    named: bool,
) -> impl Iterator<Item = Value<'a>> {
    let initial = body.len();
    std::iter::from_fn(move || {
        while !body.is_empty() {
            let current = body;
            let (line, rest) = body.split_once('\n').unwrap_or((body, ""));
            body = rest;
            let trimmed = line.trim_start_matches(' ');
            if trimmed.trim().is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let trimmed = if current.len() == initial && line.len() - trimmed.len() + 2 == width {
                trimmed.strip_prefix("- ").unwrap_or(trimmed)
            } else {
                trimmed
            };
            let indent = line.len() - trimmed.len();
            if indent < width || indent == width && (trimmed.starts_with("- ") || boundary(trimmed))
            {
                break;
            }
            if indent > width {
                continue;
            }
            let Some((field, tail)) = mapping(trimmed) else {
                continue;
            };
            if named && structured::selector(field) {
                break;
            }
            if !(structured::is_entry_value_key(field) || !named && structured::is_value_key(field))
            {
                continue;
            }
            let raw = inline(tail);
            if raw.is_empty() || indicator(raw) {
                let plain = raw.is_empty();
                let value = indented(text, body, width, plain);
                let only_schema = plain
                    && value.raw.lines().all(|l| {
                        let part = l.trim_start();
                        part.is_empty()
                            || part.starts_with('#')
                            || mapping(part).is_some_and(|(field, _)| metadata(field))
                    });
                if !value.raw.is_empty() && !only_schema {
                    return Some(value);
                }
                continue;
            }
            if raw.eq_ignore_ascii_case("null") || raw == "~" || lookup::read(raw) {
                continue;
            }
            let start = line.len() - tail.len();
            let quote = raw
                .chars()
                .next()
                .filter(|&q| matches!(q, '\'' | '"') && raw.len() >= 2 && raw.ends_with(q));
            let offset = usize::from(quote.is_some());
            let len = raw.len() - offset * 2;
            if len > 0 {
                return Some(Value::span(text, &current[start + offset..], len));
            }
        }
        None
    })
}

pub(super) fn value<'a>(text: &'a str, binding: &Binding<'a>) -> Option<Value<'a>> {
    if binding.key == Key::Generic
        || !binding.field
        || binding.code
        || binding.query
        || !binding.rhs.starts_with(['|', '>', '\r', '\n'])
    {
        return None;
    }
    let indent = column(binding.prefix)?;
    let (header, body) = binding.rhs.split_once('\n')?;
    let header = header.trim_end();
    let plain = header.is_empty();
    if !plain && !indicator(header) {
        return None;
    }
    let scalar = indented(text, body, indent, plain);
    if plain
        && scalar
            .raw
            .lines()
            .next()
            .and_then(mapping)
            .is_some_and(|(field, _)| {
                structured::is_value_key(field) || metadata(field) || field == "valueFrom"
            })
    {
        let prefix = &text[..scalar.start];
        let width = prefix.rsplit('\n').next()?.len();
        let mut values = entry_values(text, &text[scalar.start - width..], width, false);
        if let Some(first) = values.next() {
            let end = values.last().map_or(first.end, |v| v.end);
            return Some(Value::span(text, &text[first.start..], end - first.start));
        }
        return Some(Value::span(text, body, 0));
    }
    Some(scalar)
}

pub(super) fn indented<'a>(text: &'a str, body: &'a str, indent: usize, plain: bool) -> Value<'a> {
    let mut at = 0;
    let mut start = None;
    let mut end = 0;
    for line in body.split_inclusive('\n') {
        let part = line.trim_end_matches(['\r', '\n']);
        let content = part.trim_start_matches(' ');
        if plain && content.starts_with('#') {
            at += line.len();
            continue;
        }
        if !content.is_empty() {
            let width = part.len() - content.len();
            if width <= indent {
                break;
            }
            if start.is_none() {
                if plain && !plain_data(content.trim_end()) {
                    break;
                }
                start = Some(at + width);
            }
            end = at + part.len();
        }
        at += line.len();
    }
    let start = start.unwrap_or(0);
    Value::span(text, &body[start..], end - start)
}

// Aliases can point to an earlier scalar under a different key and at
// another indentation. Index only lines preceding an actual lookup, once
// per scan. Values stay in the input and never enter a persistent cache.
#[derive(Default)]
pub(super) struct Anchors<'a> {
    through: usize,
    offsets: std::collections::HashMap<&'a str, (usize, usize)>,
}

fn properties(mut rhs: &str) -> (Option<&str>, &str) {
    let mut name = None;
    for _ in 0..2 {
        let Some((prop, _)) = rhs.split_once(char::is_whitespace) else {
            break;
        };
        if let Some(id) = prop.strip_prefix('&').filter(|s| anchor(s)) {
            name = Some(id);
        } else if !prop.strip_prefix('!').is_some_and(|s| !s.is_empty()) {
            break;
        }
        rhs = rhs[prop.len()..].trim_start_matches(super::SPACE);
    }
    (name, rhs)
}

impl<'a> Anchors<'a> {
    fn lookup(&mut self, text: &'a str, before: usize, alias: &str) -> Option<(usize, usize)> {
        // A binding after a block comment can revisit an earlier operator.
        // Never consult a future anchor or slice backwards through the index.
        if before <= self.through {
            return self
                .offsets
                .get(alias)
                .copied()
                .filter(|(offset, _)| *offset < before);
        }
        for line in text.get(self.through..before)?.split_inclusive('\n') {
            if !line.ends_with('\n') {
                break;
            }
            self.through += line.len();
            let content = line.trim_start();
            if boundary(content) {
                self.offsets.clear();
            } else if let Some((_, rest)) = mapping(content) {
                if let (Some(name), _) = properties(rest) {
                    self.offsets.insert(
                        name,
                        (self.through - rest.len(), line.len() - content.len()),
                    );
                }
            }
        }
        self.offsets.get(alias).copied()
    }
}

// YAML aliases resemble pointer types. Require a whole alias or a named
// anchor with a value, preserving Rust borrows and pointer declarations.
pub(super) fn node_property(rhs: &str) -> bool {
    if !rhs.starts_with(['&', '*']) {
        return false;
    }
    let raw = inline(rhs.lines().next().unwrap_or_default());
    if let Some(alias) = raw.strip_prefix('*') {
        return anchor(alias);
    }
    let (name, value) = properties(raw);
    name.is_some_and(|s| s != "mut") && !value.is_empty() && !value.starts_with(['=', ','])
}

// Pure template variable reference with optional zero-argument formatting
// filters (`quote`, `trim`, `b64enc`, ...). Any filter with arguments
// (such as `default "literal"`) or concatenation outside `{{ ... }}` fails.
fn is_pure_template_ref(expr: &str, allow_helm: bool) -> bool {
    let Some(inner) = expr
        .strip_prefix("{{")
        .and_then(|v| v.strip_suffix("}}"))
        .map(str::trim)
    else {
        return false;
    };
    let mut parts = inner.split('|').map(str::trim);
    let Some(root) = parts.next() else {
        return false;
    };
    let valid_root = root.strip_prefix("vault_").is_some_and(syntax::ident)
        || root
            .strip_prefix("vault.")
            .is_some_and(|rest| !rest.is_empty() && rest.split('.').all(syntax::ident))
        || allow_helm
            && root
                .strip_prefix(".Values.")
                .is_some_and(|rest| !rest.is_empty() && rest.split('.').all(syntax::ident));
    if !valid_root {
        return false;
    }
    parts.all(|filter| {
        matches!(
            filter,
            "quote"
                | "squote"
                | "trim"
                | "b64enc"
                | "upper"
                | "lower"
                | "string"
                | "toJson"
                | "toYaml"
                | "chomp"
                | "strip"
        )
    })
}

// YAML node properties precede the value. They are never themselves the
// password. Retain the original source offsets, including for block scalars.
pub(super) fn decorated<'a>(
    scan: &mut super::Scan<'a>,
    binding: &Binding<'a>,
    known: &std::collections::HashSet<(usize, usize)>,
    anchors: &mut Anchors<'a>,
) -> Result<bool, localshield_core::DetectorError> {
    if !binding.field || binding.code || binding.query || binding.key == Key::Generic {
        return Ok(false);
    }
    let Some(mut indent) = column(binding.prefix) else {
        return Ok(false);
    };
    let mut rhs = binding.rhs;
    if !rhs.starts_with(['!', '&', '*', '"', '\'', '{']) {
        return Ok(false);
    }
    let line = inline(rhs.lines().next().unwrap_or_default());
    if line.starts_with("{{") {
        // Unquoted Helm/Jinja YAML template expression (`password: {{ .Values.password | quote }}`).
        return Ok(!binding.json_field && is_pure_template_ref(line, true));
    }
    if let Some(q) = line.chars().next().filter(|c| matches!(c, '"' | '\'')) {
        // Only a whole, explicitly vault- or Helm-scoped template expression.
        // Defaults, fallbacks, concatenation and JSON strings remain data.
        return Ok(!binding.json_field
            && line[1..]
                .strip_suffix(q)
                .is_some_and(|v| is_pure_template_ref(v, true)));
    }
    let text = scan.text;
    if let Some(alias) = line.strip_prefix('*').filter(|s| anchor(s)) {
        if let Some((at, width)) = anchors.lookup(text, binding.from, alias) {
            rhs = &text[at..];
            indent = width;
        }
    }
    let (_, value) = properties(rhs);
    if value.len() == rhs.len() {
        return Ok(false);
    }
    let rhs = value;
    let raw = inline(rhs.lines().next().unwrap_or_default());
    let value = if indicator(raw) || raw.is_empty() {
        let body = rhs.split_once('\n').map_or("", |(_, tail)| tail);
        indented(text, body, indent, raw.is_empty())
    } else if let Some(q) = raw.chars().next().filter(|c| matches!(c, '"' | '\'')) {
        if raw.len() < 2 || !raw.ends_with(q) {
            return Err(super::failure("unterminated credential assignment"));
        }
        Value::span(text, &rhs[1..], raw.len() - 2)
    } else {
        Value::span(text, rhs, raw.len())
    };
    super::record_at(scan, binding.key, value.start, false, value, true, known)?;
    Ok(true)
}

fn anchor(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
}
