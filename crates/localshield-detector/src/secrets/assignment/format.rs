//! Bind a credential placeholder to its argument in Rust or Go formatting calls.
//! A dynamic reference is source syntax. A literal inside the selected
//! argument (including a fallback) must still be inspected at its own span.

use super::{Value, failure, syntax, syntax::ident, value::format_argument};
use localshield_core::DetectorError;

pub(super) enum Formatted<'a> {
    Dynamic,
    Literal(Value<'a>),
}

// Skip only the format string itself. Continue scanning all arguments,
// including literal defaults inside a call. A literal prefix or suffix
// other than a recognized HTTP scheme is still credential material.
pub(super) fn symbolic_template(prefix: &str, raw: &str, auth: bool) -> bool {
    let Some(head) = prefix.trim_end().strip_suffix("format!(") else {
        return false;
    };
    if head.ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
        return false;
    }
    let mut body = raw;
    if auth {
        body = body.strip_suffix("\\r\\n").unwrap_or(body);
        if let Some((header, rest)) = body.split_once(": ") {
            if header.eq_ignore_ascii_case("authorization")
                || header.eq_ignore_ascii_case("proxy-authorization")
            {
                body = rest;
            }
        }
        if let Some((scheme, rest)) = body.split_once(' ') {
            if super::known_scheme(scheme) {
                body = rest;
            }
        }
    }
    loop {
        let Some((field, tail)) = body.strip_prefix('{').and_then(|s| s.split_once('}')) else {
            return false;
        };
        let (name, spec) = field.split_once(':').unwrap_or((field, ""));
        let kind = spec
            .trim_start_matches('#')
            .trim_start_matches(|c: char| c.is_ascii_digit());
        if !(ident(name) || name.bytes().all(|b| b.is_ascii_digit()))
            || !matches!(
                kind,
                "" | "x" | "X" | "?" | "x?" | "X?" | "b" | "e" | "E" | "o"
            )
        {
            return false;
        }
        if tail.is_empty() {
            return true;
        }
        let Some(next) = tail.strip_prefix([' ', ':']) else {
            return false;
        };
        body = next;
    }
}

fn macro_prefix(prefix: &str) -> Option<&str> {
    let (call, body) = prefix.rsplit_once('"')?;
    let (func, target, _) = template_call(call)?;
    rust_macro(func, target).then_some(body)
}

// A URL inside an earlier string or block comment must not turn a
// subsequent format call on the same line into a line comment.
fn before_line_comment(prefix: &str) -> Option<&str> {
    let (earlier, line) = prefix.rsplit_once(['\r', '\n']).unwrap_or(("", prefix));
    if !line.contains("//") {
        return None;
    }
    // The line may start in a block opened on a previous line. Only
    // look back to the nearest delimiter if the first close is unmatched.
    let mut tail = line;
    if let Some((head, rest)) = line.split_once("*/") {
        if !head.contains("/*")
            && earlier
                .as_bytes()
                .windows(2)
                .rev()
                .find(|pair| matches!(*pair, b"/*" | b"*/"))
                .is_some_and(|pair| pair == b"/*")
        {
            tail = rest;
        }
    }
    while let Some(at) = tail.find(['/', '"', '`', '\'']) {
        tail = &tail[at..];
        if tail.starts_with("//") {
            return Some(&prefix[..prefix.len() - tail.len()]);
        }
        if let Some(body) = tail.strip_prefix("/*") {
            tail = syntax::after_comment(body)?;
        } else if let Some(rest) = tail.strip_prefix('/') {
            tail = rest;
        } else if let Some(rest) = tail.strip_prefix('\'') {
            // Do not mistake Rust lifetimes for character literals.
            tail = rest
                .strip_prefix('\\')
                .unwrap_or(rest)
                .strip_prefix(['"', '`'])
                .and_then(|s| s.strip_prefix('\''))
                .unwrap_or(rest);
        } else if let Some(raw) = tail.strip_prefix('`') {
            tail = raw.split_once('`')?.1;
        } else {
            let prefix = &line[..line.len() - tail.len()];
            let stem = prefix.trim_end_matches('#');
            let hashes = if stem.ends_with('r') {
                prefix.len() - stem.len()
            } else {
                0
            };
            tail = &tail[Value::quoted_token(tail, 0, hashes)?.after..];
        }
    }
    None
}

// Only traverse the adjacent comments. Scanning the entire file prefix
// for each template would make a list of commented calls quadratic.
fn before_comments(mut prefix: &str) -> &str {
    loop {
        let trimmed = prefix.trim_end();
        if prefix[trimmed.len()..].contains(['\r', '\n']) {
            if let Some(earlier) = before_line_comment(trimmed) {
                prefix = earlier;
                continue;
            }
        }
        if let Some(body) = trimmed.strip_suffix("*/") {
            let mut depth = 1;
            let mut end = body.len();
            while end >= 2 && depth > 0 {
                match &body.as_bytes()[end - 2..end] {
                    b"/*" => depth -= 1,
                    b"*/" => depth += 1,
                    _ => {
                        end -= 1;
                        continue;
                    }
                }
                end -= 2;
            }
            if depth == 0 {
                prefix = &body[..end];
                continue;
            }
        }
        return trimmed;
    }
}

// Keep the original position of '(' for the whole-call fallback, even
// when either adjacent comment contains parentheses or raw string markers.
fn template_call(head: &str) -> Option<(&str, &str, usize)> {
    // Keep trailing newlines here: only a newline terminates a line
    // comment. A raw string prefix must touch the opening quote.
    let before_raw = head.trim_end_matches('#').strip_suffix('r').unwrap_or(head);
    let before = before_comments(before_raw);
    let (call, target) = before.rsplit_once('(')?;
    let target = if target.is_empty() {
        &head[before_raw.len()..]
    } else {
        target
    };
    Some((before_comments(call), target, call.len()))
}

fn rust_macro(func: &str, target: &str) -> bool {
    let name = func
        .trim_end()
        .strip_suffix('!')
        .and_then(|s| {
            s.rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .next()
        })
        .unwrap_or_default();
    match name {
        "write" | "writeln" => target.trim().ends_with(','),
        "format" | "format_args" | "print" | "println" | "eprint" | "eprintln" | "debug"
        | "trace" | "warn" | "error" | "info" => target.trim().is_empty(),
        _ => false,
    }
}

fn rust_hashes(func: &str, target: &str) -> Option<usize> {
    let hashes = target
        .trim()
        .strip_prefix('r')
        .filter(|s| s.len() <= 255 && s.bytes().all(|b| b == b'#'));
    rust_macro(func, if hashes.is_some() { "" } else { target })
        .then_some(hashes.map_or(0, str::len))
}

pub(in crate::secrets) fn rust_template(before: &str) -> bool {
    before
        .rsplit_once('"')
        .and_then(|(head, _)| template_call(head))
        .and_then(|(func, target, _)| rust_hashes(func, target))
        .is_some()
}

fn implicit_index(mut prefix: &str) -> Option<usize> {
    let mut count = 0;
    while let Some((_, rest)) = prefix.split_once('{') {
        if let Some(after) = rest.strip_prefix('{') {
            prefix = after;
        } else {
            let (field, after) = rest.split_once('}')?;
            count += usize::from(field.is_empty() || field.starts_with(':'));
            prefix = after;
        }
    }
    Some(count)
}

pub(super) fn resolve<'a>(
    text: &'a str,
    from: usize,
    rhs: &'a str,
    budget: &mut usize,
) -> Result<Option<Formatted<'a>>, DetectorError> {
    let Some((spec, after)) = rhs.strip_prefix('{').and_then(|s| s.split_once('}')) else {
        return Ok(None);
    };
    let start = (from.saturating_sub(256)..=from)
        .find(|&at| text.is_char_boundary(at))
        .unwrap_or(from);
    let Some(body) = macro_prefix(&text[start..from]) else {
        return Ok(None);
    };
    if !after.starts_with(['"', '&', ',', ' ', '@']) && !after.starts_with("\\r\\n\"")
        || spec.contains(['{', '"', '\'', '\n', '\r'])
        || spec.len() > 64
    {
        return Ok(None);
    }
    let Some((suffix, rest)) = after.split_once('"') else {
        return Ok(None);
    };
    if suffix.ends_with('\\') || suffix.contains(['\r', '\n']) {
        return Ok(None);
    }
    rust_argument(text, body, spec, rest, budget)
}

fn rust_argument<'a>(
    text: &'a str,
    body: &str,
    spec: &str,
    rest: &'a str,
    budget: &mut usize,
) -> Result<Option<Formatted<'a>>, DetectorError> {
    let field = spec.split_once(':').map_or(spec, |(name, _)| name);
    let position = if field.is_empty() {
        implicit_index(body)
    } else {
        field.parse::<usize>().ok()
    };
    if position.is_none() && !ident(field) {
        return Ok(None);
    }
    selected(text, rest, position, field, budget)
}

// A mixed template has both fixed and substituted credential bytes.
// Keep them together when it is unsafe to select just one argument.
pub(super) fn password<'a>(
    text: &'a str,
    from: usize,
    pass: &str,
    budget: &mut usize,
) -> Result<Option<Formatted<'a>>, DetectorError> {
    if !pass.contains(['{', '%']) {
        return Ok(None);
    }
    let Some((head, body)) = text[..from].rsplit_once(['"', '`']) else {
        return Ok(None);
    };
    let Some((func, target, open)) = template_call(head) else {
        return Ok(None);
    };
    let go = target.trim().is_empty()
        && pass.contains('%')
        && func
            .trim_end()
            .strip_suffix("fmt.Sprintf")
            .is_some_and(|s| !s.ends_with(|c: char| c.is_alphanumeric() || c == '_' || c == '.'));
    let hashes = if go {
        0
    } else if pass.contains('{') && text.as_bytes()[head.len()] == b'"' {
        let Some(hashes) = rust_hashes(func, target) else {
            return Ok(None);
        };
        hashes
    } else {
        return Ok(None);
    };
    let template = Value::quoted(text, head.len(), hashes)?;
    let rest = &text[template.after..];
    let resolved = if go {
        match go_index(body, pass) {
            Some(index) => selected(text, rest, Some(index), "", budget)?,
            None => None,
        }
    } else if let Some(spec) = pass
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .filter(|spec| !spec.contains(['{', '}', '*']) && !body.contains(".*"))
    {
        rust_argument(text, body, spec, rest, budget)?
    } else {
        None
    };
    if resolved.is_some() {
        return Ok(resolved);
    }
    let call = super::value::array(text, &text[open..])?;
    Ok(Some(Formatted::Literal(call)))
}

// Only infer positions for simple Go verbs. Never count escaped percent
// signs as arguments or guess after an indexed verb or variable width.
fn go_index(body: &str, pass: &str) -> Option<usize> {
    if !matches!(pass, "%s" | "%v" | "%q" | "%d" | "%x" | "%X") {
        return None;
    }
    let mut index = 0;
    let mut before = body;
    while let Some((_, rest)) = before.split_once('%') {
        if let Some(tail) = rest.strip_prefix('%') {
            before = tail;
        } else {
            before = rest.strip_prefix(['s', 'v', 'd', 'q', 'x', 'X', 't'])?;
            index += 1;
        }
    }
    Some(index)
}

// The first '=' may be inside a comment, or part of a comparison.
fn named_argument(expr: &str) -> Option<(&str, &str)> {
    let tail = expr.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
    let name = &expr[..expr.len() - tail.len()];
    if !ident(name) {
        return None;
    }
    let rest = syntax::after_comments(tail.trim_start())?.strip_prefix('=')?;
    if rest.starts_with(['=', '>']) {
        return None;
    }
    Some((name, syntax::after_comments(rest.trim_start())?))
}

fn selected<'a>(
    text: &'a str,
    mut rest: &'a str,
    position: Option<usize>,
    field: &str,
    budget: &mut usize,
) -> Result<Option<Formatted<'a>>, DetectorError> {
    let mut index = 0;
    rest = syntax::initializer(rest.trim_start())?;
    while let Some(tail) = rest.trim_start().strip_prefix(',') {
        let start = syntax::initializer(tail.trim_start())?;
        let argument = format_argument(text, start)?;
        let expr = argument.source;
        let literal = argument.literal;
        *budget = budget
            .checked_sub(tail.len() - start.len() + expr.len())
            .ok_or_else(|| failure("format argument budget exceeded"))?;
        if expr.is_empty() {
            rest = start;
            break;
        }
        let named = named_argument(expr);
        let matches =
            position.map_or_else(|| named.is_some_and(|(k, _)| k == field), |p| p == index);
        if matches {
            let value = named.map_or(expr, |(_, v)| v);
            if super::lookup::read(value) {
                return Ok(Some(Formatted::Dynamic));
            }
            // Typed numbers and inline byte arrays can also occur inside
            // a conversion or fallback. Do not lose numeric operands when
            // an earlier string was the field name of a lookup.
            let numeric = |s: &str| {
                s.split(|c: char| !c.is_alphanumeric() && c != '_')
                    .any(|token| token.starts_with(|c: char| c.is_ascii_digit()))
            };
            let outside = literal.as_ref().map_or_else(
                || numeric(value),
                |v| {
                    let base = text.len() - start.len();
                    numeric(&text[base..v.start]) || numeric(&text[v.after..base + expr.len()])
                },
            );
            if outside {
                let offset = expr.len() - value.len();
                return Ok(Some(Formatted::Literal(Value::span(
                    text,
                    &start[offset..],
                    value.len(),
                ))));
            }
            return Ok(Some(literal.map_or(Formatted::Dynamic, Formatted::Literal)));
        }
        rest = &start[expr.len()..];
        index += 1;
    }
    Ok((position.is_none() && rest.trim_start().starts_with(')')).then_some(Formatted::Dynamic))
}
