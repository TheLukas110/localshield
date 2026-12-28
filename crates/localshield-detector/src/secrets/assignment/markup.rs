//! Element names, attributes and CDATA in markup snippets. Keep each
//! selector local to one start tag, even when the value precedes it.

use super::{Key, Scan, Value, failure, record_at, structured, syntax};
use localshield_core::DetectorError;
use std::collections::HashSet;

fn identifier(input: &str) -> (&str, &str) {
    let tail = input
        .trim_start_matches(|c: char| c.is_alphanumeric() || matches!(c, '_' | ':' | '-' | '.'));
    input.split_at(input.len() - tail.len())
}

fn protect(
    scan: &mut Scan<'_>,
    key: Key,
    input: &str,
    len: usize,
    known: &HashSet<(usize, usize)>,
) -> Result<(), DetectorError> {
    let raw = &input[..len];
    if raw
        .strip_prefix("${env.")
        .and_then(|s| s.strip_suffix('}'))
        .is_some_and(syntax::ident)
    {
        return Ok(());
    }
    let value = Value::span(scan.text, input, len);
    record_at(scan, key, value.start, false, value, true, known)
}

pub(super) fn scan(
    scan: &mut Scan<'_>,
    known: &HashSet<(usize, usize)>,
) -> Result<(), DetectorError> {
    let text = scan.text;
    for pos in memchr::memchr_iter(b'<', text.as_bytes()) {
        let (tag, mut tail) = identifier(&text[pos + 1..]);
        if tag.is_empty() || !tail.starts_with(|c: char| c.is_whitespace() || c == '>') {
            continue;
        }
        let mut key = structured::named_key(tag);
        let mut values = Vec::new();
        loop {
            tail = tail.trim_start();
            let (name, rest) = identifier(tail);
            if name.is_empty() {
                break;
            }
            tail = rest.trim_start();
            let Some(rhs) = tail.strip_prefix('=') else {
                continue;
            };
            let rhs = rhs.trim_start();
            let Some(quote) = rhs.chars().next().filter(|c| matches!(c, '"' | '\'')) else {
                break;
            };
            let arg = &rhs[1..];
            let Some((raw, after)) = arg.split_once(quote) else {
                if key.is_some() {
                    return Err(failure("unterminated credential assignment"));
                }
                break;
            };
            tail = after;
            if structured::selector(name)
                || tag.eq_ignore_ascii_case("input") && name.eq_ignore_ascii_case("type")
            {
                key = structured::named_key(raw).or(key);
            } else if structured::is_entry_value_key(name)
                || matches!(name, ":value" | "v-bind:value") && !raw.split('.').all(syntax::ident)
            {
                values.push((arg, raw.len()));
            }
        }
        let Some(key) = key else { continue };
        for (arg, len) in values {
            protect(scan, key, arg, len, known)?;
        }
        let Some(body) = tail.strip_prefix('>').map(str::trim_start) else {
            continue;
        };
        if let Some(data) = body.strip_prefix("<![CDATA[") {
            let len = data
                .find("]]>")
                .ok_or_else(|| failure("unterminated credential CDATA"))?;
            protect(scan, key, data, len, known)?;
        } else if let Some((raw, close)) = body.split_once('<') {
            if close
                .strip_prefix('/')
                .and_then(|s| s.strip_prefix(tag))
                .is_some_and(|s| s.trim_start().starts_with('>'))
            {
                protect(scan, key, body, raw.trim_end().len(), known)?;
            }
        }
    }
    Ok(())
}
