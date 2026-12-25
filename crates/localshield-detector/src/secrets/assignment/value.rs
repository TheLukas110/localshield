//! Literal and expression boundaries. Keep source byte offsets for one-way
//! redaction, including quotes embedded in a raw string or a fallback.
use localshield_core::DetectorError;

use super::{Binding, SPACE, failure};

pub(super) struct Value<'a> {
    pub(super) raw: &'a str,
    pub(super) start: usize,
    pub(super) end: usize,
    pub(super) after: usize,
}

impl<'a> Value<'a> {
    // A single token ends at whitespace. A parameter list (Digest,
    // Signature, etc.) is one field, including quoted values and commas.
    // A source literal may contain a second header after an escaped CRLF.
    pub(super) fn header(text: &'a str, tail: &'a str, binding: &Binding<'_>) -> Self {
        let token = Self::bare(text, tail, binding);
        let key_len = tail
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            .count();
        let params = key_len > 0
            && tail[key_len..]
                .trim_start_matches(SPACE)
                .strip_prefix('=')
                .is_some_and(|rest| {
                    let value = rest.trim_start_matches(SPACE);
                    !value.is_empty()
                        && !value.starts_with(['=', '\r', '\n'])
                        && !binding.enclosing.is_some_and(|q| value.starts_with(q))
                });
        let mut end = token.raw.len();
        let quoted = tail
            .strip_prefix('\\')
            .unwrap_or(tail)
            .starts_with(['"', '\''])
            && !binding.enclosing.is_some_and(|q| tail.starts_with(q));
        if params || quoted {
            let mut escaped = false;
            end = tail.len();
            for (i, c) in tail.char_indices() {
                if matches!(c, '\r' | '\n') || !escaped && Some(c) == binding.enclosing {
                    end = i;
                    break;
                }
                escaped = c == '\\' && !escaped;
            }
        }
        if binding.enclosing.is_some() {
            if let Some((before, _)) = tail[..end].split_once("\\r\\n") {
                end = before.len();
            }
        }
        Self::span(text, tail, end)
    }

    pub(super) fn bare(text: &'a str, tail: &'a str, binding: &Binding<'_>) -> Self {
        // A template fallback may contain quotes and whitespace. Keep the
        // entire expression up to its enclosing delimiter in that case.
        let template = tail.starts_with("${") && binding.enclosing == Some('`');
        let mut in_template = template;
        let mut depth = 0usize;
        let mut end = tail.len();
        for (i, c) in tail.char_indices() {
            if c == '}' {
                in_template = false;
            }
            if matches!(c, '\r' | '\n')
                || binding.enclosing == Some(c)
                || !in_template
                    && (c.is_whitespace() || binding.query && matches!(c, '&' | '"' | '\'' | '`'))
            {
                end = i;
                break;
            }
            // Never run the entropy calculation across adjacent statements.
            // Retain a terminator for field/declaration recognition. The
            // literal scanner separately handles quoted strings and arrays.
            if binding.code && binding.enclosing.is_none() {
                match c {
                    ',' | ';' | '}' if depth == 0 => {
                        end = i + 1;
                        break;
                    }
                    '(' | '[' | '{' => depth += 1,
                    ')' | ']' | '}' => depth = depth.saturating_sub(1),
                    _ => (),
                }
            }
        }
        Self::span(text, tail, end)
    }

    pub(super) fn span(text: &'a str, tail: &'a str, len: usize) -> Self {
        let raw = &tail[..len];
        let start = text.len() - tail.len();
        let end = start + raw.len();
        Self {
            raw,
            start,
            end,
            after: end,
        }
    }

    // Bare dotenv values may contain spaces. Preserve a new assignment
    // or a comment after the value, including its separating whitespace.
    pub(super) fn full_line(text: &'a str, rhs: &'a str) -> Self {
        let line = rhs
            .split(['\n', '\r'])
            .next()
            .unwrap_or_default()
            .trim_end();
        let mut n = 0;
        for word in line.split_inclusive(SPACE) {
            if n > 0
                && (word.starts_with('#')
                    || word.starts_with("//")
                    || word
                        .split_once('=')
                        .is_some_and(|(key, _)| super::syntax::ident(key)))
            {
                break;
            }
            n += word.len();
        }
        Self::span(text, rhs, line[..n].trim_end().len())
    }

    pub(super) fn quoted(
        text: &'a str,
        start: usize,
        hashes: usize,
    ) -> Result<Self, DetectorError> {
        Self::quoted_token(text, start, hashes)
            .ok_or_else(|| failure("unterminated credential assignment"))
    }

    // A speculative source token can be cut off by an excerpt. Parsing a
    // credential itself must use quoted() and reject an incomplete value.
    pub(super) fn quoted_token(text: &'a str, start: usize, hashes: usize) -> Option<Self> {
        let tail = &text[start..];
        let quote = tail.as_bytes()[0];
        let width = if hashes == 0 && tail.as_bytes().starts_with(&[quote; 3]) {
            3
        } else {
            1
        };
        let delimiter = &tail[..width];
        let mut escaped = false;
        for (offset, b) in tail.bytes().enumerate().skip(width) {
            if b == quote
                && !escaped
                && tail[offset..].starts_with(delimiter)
                && tail
                    .as_bytes()
                    .get(offset + width..offset + width + hashes)
                    .is_some_and(|s| s.iter().all(|&b| b == b'#'))
            {
                let end = start + offset;
                return Some(Self {
                    raw: &tail[width..offset],
                    start: start + width,
                    end,
                    after: end + width + hashes,
                });
            }
            escaped = hashes == 0 && b == b'\\' && !escaped;
        }
        None
    }
}

// Number of hashes in a Rust r#"..."# / br#"..."# string. A plain quote
// or a Python/Rust byte literal also enters the expression scanner.
fn hashes(tail: &str) -> Option<usize> {
    let tail = tail.strip_prefix('r')?;
    let n = tail.bytes().take_while(|&b| b == b'#').count();
    (tail.as_bytes().get(n) == Some(&b'"')).then_some(n)
}

pub(super) fn starts_literal(tail: &str) -> bool {
    let tail = tail.strip_prefix('b').unwrap_or(tail);
    tail.starts_with(['"', '\'', '`'])
        || hashes(tail).is_some()
        || tail
            .strip_prefix('f')
            .is_some_and(|s| s.starts_with(['"', '\'']))
}

// A statement can construct a credential from multiple literals. Separate
// statements in a block are independent inputs to the entropy check.
pub(super) struct Expression<'a> {
    pub(super) source: &'a str,
    pub(super) literal: Option<Value<'a>>,
    pub(super) separate: Vec<Value<'a>>,
}

pub(super) fn expression<'a>(
    text: &'a str,
    binding: &Binding<'a>,
) -> Result<Expression<'a>, DetectorError> {
    scan_expression(text, binding.rhs, Some(binding), false)
}

pub(super) fn argument<'a>(
    text: &'a str,
    rhs: &'a str,
) -> Result<(&'a str, Option<Value<'a>>), DetectorError> {
    let result = scan_expression(text, rhs, None, false)?;
    Ok((result.source, result.literal))
}

// Within a recognized format call the argument ends at a delimiter.
// Comments and line breaks can separate parts of the same expression.
pub(super) fn format_argument<'a>(
    text: &'a str,
    rhs: &'a str,
) -> Result<Expression<'a>, DetectorError> {
    scan_expression(text, rhs, None, true)
}

// A search tool can return independent matches on adjacent lines. An
// unfinished callback head must not turn a following, unindented declaration
// into a literal argument. Always follow a closed callback or a fallback.
fn separate_excerpt(text: &str, base: usize, next: &str) -> bool {
    let field = next
        .split_ascii_whitespace()
        .next()
        .and_then(|token| token.strip_suffix(':'))
        .is_some_and(super::syntax::ident);
    if !field
        && !["let ", "pub ", "struct ", "fn "]
            .iter()
            .any(|kw| next.starts_with(kw))
        || next
            .lines()
            .take(64)
            .any(|line| line.trim_start().starts_with("})"))
    {
        return false;
    }
    let before = text[..base].rsplit('\n').next().unwrap_or_default();
    let indent = before.len() - before.trim_start_matches(SPACE).len();
    let at = text.len() - next.len();
    let column = text[..at].rsplit('\n').next().map_or(0, str::len);
    column <= indent
}

fn numeric_default(prefix: &str, format_arg: bool) -> bool {
    let before = prefix.trim_end();
    format_arg && before.ends_with([',', '='])
        || before.ends_with(['?', ':', '{'])
        || ["||", "&&", "=>", ".unwrap_or("]
            .iter()
            .any(|op| before.ends_with(op))
}

fn include<'a>(text: &'a str, first: &mut Option<Value<'a>>, mut value: Value<'a>) {
    if let Some(start) = first {
        value.start = start.start;
        value.raw = &text[start.start..value.end];
    }
    *first = Some(value);
}

fn scan_expression<'a>(
    text: &'a str,
    rhs: &'a str,
    binding: Option<&Binding<'_>>,
    format_argument: bool,
) -> Result<Expression<'a>, DetectorError> {
    let enclosing = binding.and_then(|b| b.enclosing);
    let env = binding.is_some_and(|b| b.env);
    let doc = binding.and_then(|b| {
        ["///", "//!", "//"]
            .into_iter()
            .find(|marker| b.prefix.trim_start().starts_with(marker))
    });
    let generic = binding.is_some_and(|b| b.key == super::Key::Generic && b.code);
    let branches = generic && (rhs.starts_with("if ") || rhs.starts_with("match "));
    let generic_block = generic && (branches || rhs.starts_with('{'));
    let credential_code = binding.is_some_and(|b| b.code && b.key != super::Key::Generic);
    let auth = binding.is_some_and(|b| b.key == super::Key::Authorization);
    let mut separate = Vec::new();
    let base = text.len() - rhs.len();
    let mut literal: Option<Value<'a>> = None;
    let mut depth = 0usize;
    let mut callback = false;
    let mut format_depth = None;
    let mut i = 0;
    while let Some(&b) = rhs.as_bytes().get(i) {
        // A condition, each alternative and the following statement are
        // separate entropy samples. Preserve concatenation within an arm.
        if branches
            && (b == b'{' && depth == 0
                || depth == 1 && (b == b'}' || b == b',' && rhs.starts_with("match ")))
        {
            if let Some(value) = literal.take() {
                separate.push(value);
            }
        }
        match b {
            b'\n' | b'\r' => {
                let next = rhs[i..].trim_start();
                callback |= depth >= 2 && rhs[..i].ends_with("| {");
                if callback && depth >= 2 && separate_excerpt(text, base, next) {
                    break;
                }
                if !(format_argument
                    || depth > 0
                    || next.starts_with("??")
                    || next.starts_with("||")
                    || (credential_code || branches)
                        && (next.starts_with("else ")
                            || rhs[..i].trim_end().ends_with("??")
                            || rhs[..i].trim_end().ends_with("||"))
                    || next.starts_with(".unwrap_or")
                    || credential_code
                        && next
                            .strip_prefix("?.")
                            .or_else(|| next.strip_prefix('.'))
                            .is_some_and(|s| s.starts_with(|c: char| c.is_ascii_alphabetic())))
                {
                    break;
                }
                let next = if let Some(marker) = doc {
                    let Some(body) = next.strip_prefix(marker) else {
                        break;
                    };
                    let body = body.trim_start_matches(SPACE);
                    body.strip_prefix("# ")
                        .unwrap_or(body)
                        .trim_start_matches(SPACE)
                } else {
                    next
                };
                i = rhs.len() - next.len();
                continue;
            }
            b';' if depth == 0 => break,
            b';' if generic_block => {
                if let Some(value) = literal.take() {
                    separate.push(value);
                }
            }
            b'>' if depth == 0 && literal.is_some() && rhs[i + 1..].starts_with(" + ") => break,
            // A terminal diagnostic is not part of the credential. An
            // expression continuing after it may still supply a fallback.
            b'.' if depth == 0 && !env && rhs[i..].starts_with(".expect(") => {
                let arg = rhs[i + ".expect(".len()..].trim_start();
                if arg.starts_with('"') {
                    let msg = Value::quoted(text, text.len() - arg.len(), 0)?;
                    if let Some(after) = text[msg.after..].trim_start().strip_prefix(')') {
                        let next = after.trim_start();
                        if !next.starts_with(['.', '?', '+', '|', '&']) {
                            break;
                        }
                        i = rhs.len() - after.len();
                        continue;
                    }
                }
            }
            b',' | b'}' | b')' | b']' if depth == 0 => break,
            b'/' if depth == 0
                && !format_argument
                && (rhs[i..].starts_with("//") || rhs[i..].starts_with("/*")) =>
            {
                if !credential_code {
                    break;
                }
                let next = super::syntax::initializer(&rhs[i..])?;
                if !super::syntax::continuation(next) {
                    break;
                }
                i = rhs.len() - next.len();
                continue;
            }
            b'/' if rhs[i..].starts_with("//") => {
                i += rhs[i..].find('\n').unwrap_or(rhs.len() - i);
                continue;
            }
            b'/' if rhs[i..].starts_with("/*") => {
                let rest = super::syntax::after_comment(&rhs[i + 2..])
                    .ok_or_else(|| failure("unterminated credential expression comment"))?;
                i = rhs.len() - rest.len();
                continue;
            }
            b'#' if rhs[..i].ends_with(SPACE)
                && !(depth > 0 && credential_code && rhs[i..].starts_with("#[")) =>
            {
                break;
            }
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                if format_depth == Some(depth) {
                    format_depth = None;
                }
                depth = depth.saturating_sub(1);
            }
            b if depth == 0 && enclosing == Some(char::from(b)) => break,
            b'0'..=b'9'
                if credential_code
                    && i > 0
                    && !rhs.as_bytes()[i - 1].is_ascii_alphanumeric()
                    && numeric_default(&rhs[..i], format_depth == Some(depth)) =>
            {
                if let Some(len) = integer(&rhs[i..], 4) {
                    include(text, &mut literal, Value::span(text, &rhs[i..], len));
                    i += len;
                    continue;
                }
            }
            b'"' | b'\'' | b'`' | b'r' => {
                let hashes = if b == b'r' {
                    let Some(n) = hashes(&rhs[i..]) else {
                        i += 1;
                        continue;
                    };
                    if n > 255 {
                        return Err(failure("invalid credential delimiter"));
                    }
                    i += 1 + n;
                    n
                } else {
                    0
                };
                let diagnostic = generic_block && rhs[..i].ends_with("panic!(");
                let value = Value::quoted(text, base + i, hashes)?;
                let after = &text[value.after..];
                if depth > 0
                    && binding.is_some_and(|b| b.code)
                    && (super::syntax::diagnostic(&rhs[..i], after)
                        || super::syntax::error_message(&rhs[..i], value.raw, after)
                        || rhs.starts_with("match ") && after.trim_start().starts_with("=>"))
                {
                    i = value.after - base;
                    continue;
                }
                if credential_code
                    && b == b'"'
                    && super::format::symbolic_template(&rhs[..i], value.raw, auth)
                {
                    format_depth = Some(depth);
                    i = value.after - base;
                    continue;
                }
                i = value.after - base;
                if diagnostic {
                    continue;
                }
                include(text, &mut literal, value);
                if depth == 0 && b == b'`' && rhs[i..].starts_with(['"', '\'']) {
                    break;
                }
                continue;
            }
            _ => (),
        }
        i += 1;
    }
    Ok(Expression {
        source: rhs[..i].trim_end(),
        literal: literal.or_else(|| separate.pop()),
        separate,
    })
}

// Distinguish array literals from type annotations such as [[u8; 16]; 4].
pub(super) fn starts_array(rhs: &str) -> bool {
    let Some(mut item) = rhs.strip_prefix('[') else {
        return false;
    };
    item = item.trim_start();
    while let Some(next) = item.strip_prefix('[') {
        item = next.trim_start();
    }
    item.starts_with(|c: char| c.is_ascii_digit())
        || item.starts_with("b'")
        || item.starts_with("b\"")
}

// A credential can be a nested array or include quoted closing brackets.
// Only return at the matching outer bracket. Missing, mismatched and
// excessively deep structures have no safe partial span.
pub(super) fn array<'a>(text: &'a str, rhs: &'a str) -> Result<Value<'a>, DetectorError> {
    let mut closers = [0u8; 64];
    let mut depth = 0;
    let mut at = 0;
    let base = text.len() - rhs.len();
    let invalid = || failure("invalid credential array");
    while let Some(&b) = rhs.as_bytes().get(at) {
        match b {
            b'[' | b'(' | b'{' => {
                *closers.get_mut(depth).ok_or_else(invalid)? = match b {
                    b'[' => b']',
                    b'(' => b')',
                    _ => b'}',
                };
                depth += 1;
            }
            b']' | b')' | b'}' => {
                depth = depth.checked_sub(1).ok_or_else(invalid)?;
                if closers[depth] != b {
                    return Err(invalid());
                }
                if depth == 0 {
                    return Ok(Value::span(text, rhs, at + 1));
                }
            }
            b'"' | b'\'' | b'`' => {
                at = Value::quoted(text, base + at, 0)?.after - base;
                continue;
            }
            b'/' if rhs[at..].starts_with("//") => {
                at += rhs[at..].find('\n').ok_or_else(invalid)?;
            }
            b'/' if rhs[at..].starts_with("/*") => {
                let rest = super::syntax::after_comment(&rhs[at + 2..]).ok_or_else(invalid)?;
                at = rhs.len() - rest.len();
                continue;
            }
            _ => (),
        }
        at += 1;
    }
    Err(invalid())
}

// Numeric credentials in source often have a type suffix or use digit
// separators. Preserve a whole literal (including a simple constant sum).
fn integer(input: &str, minimum: usize) -> Option<usize> {
    let raw = input
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .next()?;
    let (radix, digits) = match raw.as_bytes().get(..2) {
        Some(b"0x" | b"0X") => (16, &raw[2..]),
        Some(b"0b" | b"0B") => (2, &raw[2..]),
        Some(b"0o" | b"0O") => (8, &raw[2..]),
        _ => (10, raw),
    };
    let end = digits
        .bytes()
        .take_while(|&b| b == b'_' || char::from(b).is_digit(radix))
        .count();
    let suffix = &digits[end..];
    (digits[..end].bytes().filter(|&b| b != b'_').count() >= minimum
        && crate::numbers::integer_suffix(suffix.as_bytes()))
    .then_some(raw.len())
}

pub(super) fn numeric_source<'a>(text: &'a str, rhs: &'a str) -> Option<Value<'a>> {
    if !rhs.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    let mut end = integer(rhs, 4)?;
    if let Some(tail) = rhs[end..].trim_start_matches(SPACE).strip_prefix('+') {
        let other = tail.trim_start_matches(SPACE);
        end = rhs.len() - other.len() + integer(other, 1)?;
    }
    let tail = rhs[end..].trim_start_matches(SPACE);
    (tail.is_empty() || tail.starts_with([';', ',', ')', '}', ']', '\n', '\r']))
        .then(|| Value::span(text, rhs, end))
}
