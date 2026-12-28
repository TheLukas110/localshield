//! Some configuration formats split a credential into two sibling fields,
//! Bind each named environment variable only to values in the same entry.
//! This also handles snippets embedded in a larger document or source file.
use std::collections::HashSet;

use localshield_core::DetectorError;
use zeroize::Zeroizing;

use super::{Key, Scan, Value, failure, lookup, record_at, scalar, structured, syntax, value};

fn protect(
    scan: &mut Scan<'_>,
    key: Key,
    value: Value<'_>,
    known: &HashSet<(usize, usize)>,
) -> Result<(), DetectorError> {
    record_at(scan, key, value.start, false, value, true, known)
}

fn invalid() -> DetectorError {
    failure("invalid structured credential field")
}

fn charge(budget: &mut usize, bytes: usize) -> Result<(), DetectorError> {
    *budget = budget
        .checked_sub(bytes)
        .ok_or_else(|| failure("credential expression budget exceeded"))?;
    Ok(())
}

// The value may precede the name. Work back from the selector to its nearest
// enclosing object, ignoring braces in escaped strings and nested objects.
pub(super) fn object_start(before: &str, budget: &mut usize) -> Result<usize, DetectorError> {
    let mut level = 0;
    let mut quote = None;
    let mut last = before.len();
    for (i, c) in before.rmatch_indices(['{', '}', '"', '\'', '`']) {
        charge(budget, last - i)?;
        last = i;
        match c {
            "\"" | "'" | "`" => {
                let escapes = before.as_bytes()[..i]
                    .iter()
                    .rev()
                    .take_while(|&&b| b == b'\\')
                    .count();
                if escapes % 2 == 0 {
                    match quote {
                        None => quote = Some(c),
                        Some(q) if q == c => quote = None,
                        _ => (),
                    }
                }
            }
            _ if quote.is_some() => (),
            "}" => level += 1,
            "{" if level == 0 => return Ok(i + 1),
            "{" => level -= 1,
            _ => (),
        }
    }
    Ok(before.len())
}

// JavaScript and Python object expressions can contain single quotes,
// identifiers or calls. Only enter this grammar with a source cue. Keep
// the strict JSON reader for ordinary structured input.
fn source_context(prefix: &str) -> bool {
    // Both JSON and source can wrap objects in an array. Demand independent
    // evidence of an assignment, call or return before the array itself.
    let head = prefix.trim_end_matches(|c: char| c.is_whitespace() || c == '[');
    head.ends_with(['=', '('])
        || head.strip_suffix("return").is_some_and(|s| {
            s.is_empty() || s.ends_with(char::is_whitespace) || s.ends_with(['{', ';'])
        })
}

fn source_value<'a>(
    text: &'a str,
    rhs: &'a str,
) -> Result<(&'a str, Option<Value<'a>>), DetectorError> {
    let (expr, literal) = value::argument(text, rhs)?;
    if expr.is_empty() {
        return Err(invalid());
    }
    let after = &rhs[expr.len()..];
    if lookup::read(expr) || matches!(expr, "''" | "\"\"" | "null" | "None" | "true" | "false") {
        return Ok((after, None));
    }
    if let Some(mut value) = literal {
        if value.after == text.len() - after.len() && value.start == text.len() - rhs.len() + 1 {
            value.after = value.end;
            return Ok((after, Some(value)));
        }
    } else if syntax::ident(expr)
        || expr.ends_with("()") && syntax::call_or_member(expr)
        || !expr.contains(['(', '?', '|', '&', '+']) && syntax::call_or_member(expr)
    {
        return Ok((after, None));
    }
    // A computed fallback may have several literal parts, including numbers.
    Ok((after, Some(Value::span(text, rhs, expr.len()))))
}

pub(super) fn json_field(input: &str) -> Result<(&str, Zeroizing<String>), DetectorError> {
    let mut labels = serde_json::Deserializer::from_str(input).into_iter::<String>();
    let label = Zeroizing::new(labels.next().and_then(Result::ok).ok_or_else(invalid)?);
    let rest = input[labels.byte_offset()..]
        .trim_start()
        .strip_prefix(':')
        .ok_or_else(invalid)?;
    Ok((rest.trim_start(), label))
}

fn field(input: &str, source: bool) -> Result<(&str, bool), DetectorError> {
    let (rest, slot) = if source && !input.starts_with('"') {
        let (key, rest) = input.split_once(':').ok_or_else(invalid)?;
        let key = key.trim_end().trim_matches('\'');
        if !syntax::ident(key) {
            return Err(invalid());
        }
        (rest, structured::is_entry_value_key(key))
    } else {
        let (rest, label) = json_field(input)?;
        (rest, structured::is_entry_value_key(&label))
    };
    Ok((rest.trim_start(), slot))
}

fn object(
    scan: &mut Scan<'_>,
    start: usize,
    key: Key,
    source: bool,
    known: &HashSet<(usize, usize)>,
    budget: &mut usize,
) -> Result<(), DetectorError> {
    let text = scan.text;
    let at = object_start(&text[..start], budget)?;
    let source = source || text[..at].strip_suffix('{').is_some_and(source_context);
    let mut fields = &text[at..];
    loop {
        let input = fields.trim_start();
        if input.is_empty() || input.starts_with('}') {
            break;
        }
        let (rhs, slot) = field(input, source)?;
        let (after, value) = if source {
            source_value(text, rhs)?
        } else {
            structured::read_value(text, rhs)?
        };
        charge(budget, fields.len() - after.len())?;
        if let Some(mut value) = value.filter(|_| slot) {
            if !source {
                value = structured::unquote(text, value);
            }
            protect(scan, key, value, known)?;
        }
        let rest = after.trim_start();
        if rest.is_empty() || rest.starts_with('}') {
            break;
        }
        fields = rest.strip_prefix(',').ok_or_else(invalid)?;
    }
    Ok(())
}

fn object_key(left: &str, tail: &str) -> Result<Option<(usize, Key, bool)>, DetectorError> {
    let lb = left.as_bytes();
    let Some(&last_b) = lb.last() else {
        return Ok(None);
    };
    // `structured::selector` only matches `name`, `key`, or `header` (case-insensitive)
    // unless a JSON string key uses `\uXXXX` escapes (ending in a hex digit).
    let (before, field, source) = if matches!(last_b, b'\'' | b'"') {
        if lb.len() < 4 {
            return Ok(None);
        }
        let prev = lb[lb.len() - 2];
        if !matches!(prev.to_ascii_lowercase(), b'e' | b'y' | b'r')
            && !(last_b == b'"' && prev.is_ascii_hexdigit())
        {
            return Ok(None);
        }
        let quote = char::from(last_b);
        let Some((before, field)) = left[..left.len() - 1].rsplit_once(quote) else {
            return Ok(None);
        };
        (before, field, last_b == b'\'')
    } else {
        if !matches!(last_b.to_ascii_lowercase(), b'e' | b'y' | b'r') {
            return Ok(None);
        }
        let mut s = lb.len();
        while s > 0 && lb[s - 1].is_ascii_alphabetic() {
            s -= 1;
        }
        (&left[..s], &left[s..], true)
    };
    if field.is_empty() || field.len() > 24 || !before.trim_end().ends_with(['{', ',']) {
        return Ok(None);
    }
    let decoded;
    let field = if field.contains("\\u") && !source {
        decoded = Zeroizing::new(
            serde_json::from_str::<String>(&left[before.len()..]).map_err(|_| invalid())?,
        );
        &*decoded
    } else {
        field
    };
    if !structured::selector(field) {
        return Ok(None);
    }
    let rhs = tail.trim_start();
    if let Some(quote) = rhs.chars().next().filter(|&q| matches!(q, '"' | '\'')) {
        let Some((name, _)) = rhs[1..].split_once(quote) else {
            return Ok(None);
        };
        let unescaped;
        let name = if name.contains("\\u") && !name.ends_with('\\') && quote == '"' {
            unescaped = Zeroizing::new(
                serde_json::from_str::<String>(&rhs[..name.len() + 2]).map_err(|_| invalid())?,
            );
            &*unescaped
        } else {
            name
        };
        return Ok(
            structured::named_key(name).map(|key| (before.len(), key, source || quote == '\''))
        );
    }
    // Unquoted YAML flow-mapping selector value: `{name: DB_PASSWORD, value: '...'}`
    if left.ends_with(['"', '\'']) {
        return Ok(None);
    }
    let len = rhs
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
        .count();
    let name = &rhs[..len];
    let after = rhs[len..].trim_start();
    if name.is_empty() || !after.starts_with([',', '}']) {
        return Ok(None);
    }
    // Require a complete same-line flow object (`{...}`) with a sibling value key
    // so ordinary code objects or truncated fragments do not enter the pair parser.
    let before_line = before.rsplit('\n').next().unwrap_or(before);
    let Some((_, open_tail)) = before_line.rsplit_once('{') else {
        return Ok(None);
    };
    if open_tail.contains('}') {
        return Ok(None);
    }
    let after_line = after.split('\n').next().unwrap_or(after);
    let Some((close_head, _)) = after_line.split_once('}') else {
        return Ok(None);
    };
    let has_value_sibling = [open_tail, close_head].iter().any(|part| {
        part.split(',').any(|entry| {
            entry.split_once(':').is_some_and(|(k, _)| {
                structured::is_entry_value_key(k.trim().trim_matches(['"', '\'']))
            })
        })
    });
    if !has_value_sibling {
        return Ok(None);
    }
    Ok(structured::named_key(name).map(|key| (before.len(), key, true)))
}

pub(super) fn inspect(
    scan: &mut Scan<'_>,
    at: usize,
    known: &HashSet<(usize, usize)>,
    budget: &mut usize,
) -> Result<(), DetectorError> {
    let text = scan.text;
    let left = text[..at].trim_end();
    let tail = &text[at + 1..];
    if let Some(array) = tail.trim_start().strip_prefix('[') {
        if let Some((before, name)) = left.strip_suffix('"').and_then(|s| s.rsplit_once('"')) {
            let decoded;
            let name = if name.contains("\\u") && name.len() <= 48 {
                decoded = Zeroizing::new(
                    serde_json::from_str::<String>(&left[before.len()..]).map_err(|_| invalid())?,
                );
                decoded.as_str()
            } else {
                name
            };
            if is_pair_collection(name) {
                pair_array(scan, array.trim_start(), known, budget)?;
            }
        }
    }
    if let Some((start, key, source)) = object_key(left, tail)? {
        return object(scan, start, key, source, known, budget);
    }

    let field = left
        .rsplit(|c: char| !(c.is_ascii_alphabetic() || matches!(c, '\'' | '"')))
        .next()
        .unwrap_or_default();
    if !structured::selector(field.trim_matches(['"', '\''])) {
        return Ok(());
    }
    let before = &left[..left.len() - field.len()];
    let head = before.trim_end_matches(' ');
    let head = head.strip_suffix('-').unwrap_or(head).trim_end_matches(' ');
    if !head.is_empty() && !head.ends_with('\n') {
        return Ok(());
    }
    let prefix = &before[head.len()..];
    let Some(width) = scalar::column(prefix) else {
        return Ok(());
    };
    let (name, body) = tail.split_once('\n').unwrap_or((tail, ""));
    let name = scalar::inline(name.trim_start()).trim_matches(['"', '\'']);
    if let Some(key) = structured::named_key(name) {
        let earlier = if prefix.contains('-') {
            None
        } else {
            scalar::preceding(text, head.len(), width)
        };
        for part in earlier.into_iter().chain([body]) {
            for value in scalar::entry_values(text, part, width, true) {
                protect(scan, key, value, known)?;
            }
        }
    }
    Ok(())
}

/// Array-of-pairs fields, as opposed to lists of schema names.
pub fn is_pair_collection(key: &str) -> bool {
    ["headers", "params", "env"]
        .iter()
        .any(|label| key.eq_ignore_ascii_case(label))
}

fn pair_array<'a>(
    scan: &mut Scan<'a>,
    mut items: &'a str,
    known: &HashSet<(usize, usize)>,
    budget: &mut usize,
) -> Result<(), DetectorError> {
    let text = scan.text;
    while !items.is_empty() && !items.starts_with(']') {
        // Skip over a complete sibling, including objects with their own
        // selectors. A non-pair must never terminate the outer search.
        let (after, _) = structured::read_value(text, items)?;
        charge(budget, items.len() - after.len())?;
        if let Some(pair) = items
            .strip_prefix('[')
            .map(str::trim_start)
            .filter(|s| s.starts_with('"'))
        {
            let mut labels = serde_json::Deserializer::from_str(pair).into_iter::<String>();
            let label = Zeroizing::new(labels.next().and_then(Result::ok).ok_or_else(invalid)?);
            if let Some(key) = structured::named_key(&label) {
                if let Some(rhs) = pair[labels.byte_offset()..].trim_start().strip_prefix(',') {
                    let rhs = rhs.trim_start();
                    let (end, value) = structured::read_value(text, rhs)?;
                    if !end.trim_start().starts_with(']') {
                        return Err(invalid());
                    }
                    if let Some(mut value) = value {
                        if value.raw.starts_with('"') {
                            value = Value::span(text, &rhs[1..], value.raw.len() - 2);
                        }
                        protect(scan, key, value, known)?;
                    }
                }
            }
        }
        let Some(next) = after.trim_start().strip_prefix(',') else {
            break;
        };
        items = next.trim_start();
    }
    Ok(())
}
