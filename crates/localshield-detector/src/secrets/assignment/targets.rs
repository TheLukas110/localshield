//! Source constructs where the operator is separated from the name, or
//! where more than one variable is initialized by the same operator.
use super::{Key, Scan, calls, failure, structured, syntax, value};
use localshield_core::DetectorError;
use std::collections::HashSet;

// Follow top-level commas only. The expression reader understands nested
// calls, strings, escapes and comments. Never shift a subsequent operand
// into the place of a skipped reference.
pub(super) fn assignment(
    scan: &mut Scan<'_>,
    pos: usize,
    known: &HashSet<(usize, usize)>,
    budget: &mut usize,
) -> Result<bool, DetectorError> {
    let text = scan.text;
    let (left, right) = text.split_at(pos);
    let Some(rhs) = right.strip_prefix(":=").or_else(|| right.strip_prefix('=')) else {
        return Ok(false);
    };
    if rhs.starts_with(['=', '>']) || left.ends_with(':') {
        return Ok(false);
    }
    let left = left.trim_end_matches(super::SPACE);
    let Some(&last_b) = left.as_bytes().last() else {
        return Ok(false);
    };
    if !(matches!(last_b, b')' | b'}' | b']' | b'_') || last_b.is_ascii_alphanumeric()) {
        return Ok(false);
    }
    // A long generated line must not be rescanned at every '='.
    let probe_start = left.len().saturating_sub(512);
    let line_start = memchr::memrchr(b'\n', &left.as_bytes()[probe_start..])
        .map(|rel| probe_start + rel + 1)
        .unwrap_or_else(|| {
            (probe_start..=left.len())
                .find(|&at| left.is_char_boundary(at))
                .unwrap_or(left.len())
        });
    let line = &left[line_start..];
    if last_b != b'}' && memchr::memchr(b',', line.as_bytes()).is_none() {
        return Ok(false);
    }
    if let Some(head) = line.strip_suffix('}') {
        if let Some((decl, props)) = head.rsplit_once('{') {
            let mut props = props.split(';').map(str::trim).filter(|s| !s.is_empty());
            if props.next() == Some("get")
                && matches!(
                    props.next(),
                    Some("set" | "init" | "private set" | "private init")
                )
                && props.next().is_none()
            {
                if let Some(key) = decl
                    .split_whitespace()
                    .next_back()
                    .and_then(structured::named_key)
                {
                    calls::protect(scan, key, rhs.trim_start(), known, budget)?;
                    return Ok(true);
                }
            }
        }
        return Ok(false);
    }
    let targets = line
        .rsplit([';', '{', '}'])
        .next()
        .unwrap_or_default()
        .trim();
    if !targets.contains(',') {
        return Ok(false);
    }
    let targets = targets
        .strip_prefix("const ")
        .or_else(|| targets.strip_prefix("var "))
        .or_else(|| targets.strip_prefix("let "))
        .unwrap_or(targets)
        .trim_start();
    let (targets, bracketed) =
        if let Some(inner) = targets.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            (inner, true)
        } else {
            (
                targets
                    .strip_prefix('(')
                    .and_then(|s| s.strip_suffix(')'))
                    .unwrap_or(targets),
                false,
            )
        };
    let names = targets.split(',').map(str::trim);
    if !names.clone().all(|n| n.split('.').all(syntax::ident)) {
        return Ok(false);
    }
    let keys = names.map(|n| n.rsplit('.').next().and_then(structured::named_key));
    if !keys.clone().any(|k| k.is_some()) {
        return Ok(false);
    }
    let mut args = rhs.trim_start();
    if bracketed {
        let Some(inner) = args.strip_prefix('[') else {
            return Ok(false);
        };
        args = inner.trim_start();
    } else if let Some(inner) = args.strip_prefix('(') {
        // In "(f()), value" the parentheses belong to the first operand.
        let (first, _) = value::argument(text, inner)?;
        if inner[first.len()..].trim_start().starts_with(',') {
            args = inner.trim_start();
        }
    }
    let mut operands = Vec::new();
    for (index, key) in keys.enumerate() {
        if index != 0 {
            let Some(next) = args.strip_prefix(',') else {
                // A single call can return a tuple. Its arguments are not
                // positional return values. Retain normal assignment checks.
                return Ok(false);
            };
            args = next.trim_start();
        }
        let (expr, _) = value::argument(text, args)?;
        if expr.is_empty() {
            return Err(failure("unterminated credential assignment"));
        }
        *budget = budget
            .checked_sub(expr.len())
            .ok_or_else(|| failure("credential operand budget exceeded"))?;
        if let Some(key) = key {
            operands.push((key, args));
        }
        args = args[expr.len()..].trim_start_matches(super::SPACE);
    }
    for (key, arg) in operands {
        calls::protect(scan, key, arg, known, budget)?;
    }
    Ok(true)
}

// A quoted hash key followed by a fat arrow is distinct from a match arm
// with an identifier, and from a dotenv value beginning with '>'.
pub(super) fn hash_entry(text: &str, pos: usize) -> Option<(Key, &str)> {
    let tail = text[pos..].strip_prefix("=>")?;
    let left = text[..pos].trim_end();
    let quote = left
        .chars()
        .next_back()
        .filter(|c| matches!(c, '\'' | '"'))?;
    let (prefix, name) = left[..left.len() - 1].rsplit_once(quote)?;
    if !prefix.trim_end().ends_with(['[', '{', ',', '(']) {
        return None;
    }
    Some((structured::named_key(name)?, tail.trim_start()))
}
