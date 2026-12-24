//! Bind a credential placeholder to its argument in Rust formatting calls.
//! A dynamic reference is source syntax. A literal inside the selected
//! argument (including a fallback) must still be inspected at its own span.

use super::{Value, failure, syntax::ident, value::argument};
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
    let (func, target) = call.rsplit_once('(')?;
    let name = func
        .trim_end()
        .strip_suffix('!')?
        .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .next()?;
    match name {
        "write" | "writeln" if target.trim().ends_with(',') => Some(body),
        "format" | "format_args" | "print" | "println" | "eprint" | "eprintln" | "debug"
        | "trace" | "warn" | "error" | "info"
            if target.trim().is_empty() =>
        {
            Some(body)
        }
        _ => None,
    }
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
    let field = spec.split_once(':').map_or(spec, |(name, _)| name);
    if !after.starts_with(['"', '&', ',', ' ']) && !after.starts_with("\\r\\n\"")
        || spec.contains(['{', '"', '\'', '\n', '\r'])
        || spec.len() > 64
    {
        return Ok(None);
    }
    let position = if field.is_empty() {
        implicit_index(body)
    } else {
        field.parse::<usize>().ok()
    };
    if position.is_none() && !ident(field) {
        return Ok(None);
    }
    let Some((suffix, mut rest)) = after.split_once('"') else {
        return Ok(None);
    };
    if suffix.ends_with('\\') || suffix.contains(['\r', '\n']) {
        return Ok(None);
    }
    let mut index = 0;
    while let Some(tail) = rest.trim_start().strip_prefix(',') {
        let start = tail.trim_start();
        let (expr, literal) = argument(text, start)?;
        *budget = budget
            .checked_sub(expr.len())
            .ok_or_else(|| failure("format argument budget exceeded"))?;
        if expr.is_empty() {
            rest = start;
            break;
        }
        let named = expr.split_once('=').filter(|(k, _)| ident(k.trim_end()));
        let matches = position.map_or_else(
            || named.is_some_and(|(k, _)| k.trim_end() == field),
            |p| p == index,
        );
        if matches {
            if let Some(value) = literal {
                return Ok(Some(Formatted::Literal(value)));
            }
            let value = named.map_or(expr, |(_, v)| v.trim_start());
            if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
                let offset = expr.len() - value.len();
                return Ok(Some(Formatted::Literal(Value::span(
                    text,
                    &start[offset..],
                    value.len(),
                ))));
            }
            return Ok(Some(Formatted::Dynamic));
        }
        rest = &start[expr.len()..];
        index += 1;
    }
    Ok((position.is_none() && rest.trim_start().starts_with(')')).then_some(Formatted::Dynamic))
}
