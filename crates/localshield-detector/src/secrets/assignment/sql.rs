//! Distinguish SQL parameter references from quoted passwords in account statements.

use super::{Key, Scan, Value, failure, record_at, syntax::ident};
use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use localshield_core::DetectorError;
use std::collections::HashSet;
use std::sync::OnceLock;

// SQL bind markers and qualified column references have meaning only
// in the corresponding statement. Quoted parameters are literal data.
pub(super) fn reference(prefix: &str, rhs: &str, raw: &str) -> bool {
    let Some(last) = prefix.split_ascii_whitespace().next_back() else {
        return false;
    };
    if !(["where", "set", "and", "or", "on"]
        .iter()
        .any(|kw| last.eq_ignore_ascii_case(kw))
        || last.ends_with(',')
            && prefix
                .split_ascii_whitespace()
                .any(|w| w.eq_ignore_ascii_case("set")))
    {
        return false;
    }
    let clause = prefix.split_ascii_whitespace().any(|s| {
        ["select", "from", "update", "join", "delete"]
            .iter()
            .any(|kw| s.eq_ignore_ascii_case(kw))
    }) || rhs.split_ascii_whitespace().nth(1).is_some_and(|w| {
        ["where", "and", "or", "limit", "order"]
            .iter()
            .any(|kw| w.eq_ignore_ascii_case(kw))
    });
    let token = raw.trim_end_matches([',', ';']);
    clause
        && (matches!(token, "?" | "%s")
            || token
                .strip_prefix(['$', '?'])
                .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            || token.strip_prefix([':', '@']).is_some_and(ident)
            || token.contains('.') && token.split('.').all(ident))
}

// Look back from the opening quote. Require an account declaration and
// credential clause, not merely a column or a word in a comment.
fn account_clause(prefix: &str) -> bool {
    if !prefix.ends_with(char::is_whitespace) {
        return false;
    }
    let start = (prefix.len().saturating_sub(256)..=prefix.len())
        .find(|&n| prefix.is_char_boundary(n))
        .unwrap_or(prefix.len());
    let mut words = prefix[start..].split_ascii_whitespace().rev();
    let Some(last) = words.next() else {
        return false;
    };
    if last.eq_ignore_ascii_case("by") {
        if !words
            .next()
            .is_some_and(|word| word.eq_ignore_ascii_case("identified"))
        {
            return false;
        }
    } else if last.eq_ignore_ascii_case("password") {
        let options = ["with", "login", "encrypted", "unencrypted"];
        while words
            .clone()
            .next()
            .is_some_and(|w| options.iter().any(|o| w.eq_ignore_ascii_case(o)))
        {
            words.next();
        }
    } else {
        return false;
    }
    words.next().is_some_and(|name| !name.contains(';'))
        && words.next().is_some_and(|kind| {
            kind.eq_ignore_ascii_case("user") || kind.eq_ignore_ascii_case("role")
        })
        && words.next().is_some_and(|action| {
            let action = action.trim_start_matches(['"', '\'', '`']);
            action.eq_ignore_ascii_case("create") || action.eq_ignore_ascii_case("alter")
        })
}

// In a SQL password clause, the colon can introduce a named parameter.
// Check the complete statement tail to keep a literal header or a
// trailing fallback outside this exception.
pub(super) fn parameter(prefix: &str, rhs: &str) -> bool {
    account_clause(prefix)
        && rhs
            .split([';', '\r', '\n'])
            .next()
            .is_some_and(|s| ident(s.trim_end()))
}

pub(super) fn literal_len(mut data: &str, quote: char) -> Result<usize, DetectorError> {
    let len = data.len();
    // Read through SQL's doubled quote and backslash-escaped delimiters.
    while let Some((_, tail)) = data.split_once([quote, '\\']) {
        let escaped = data[..data.len() - tail.len()].ends_with('\\');
        if escaped {
            let Some(ch) = tail.chars().next() else {
                break;
            };
            data = &tail[ch.len_utf8()..];
        } else if let Some(after) = tail.strip_prefix(quote) {
            data = after;
        } else {
            return Ok(len - tail.len() - 1);
        }
    }
    Err(failure("unterminated SQL credential"))
}

pub(super) fn scan(
    scan: &mut Scan<'_>,
    known: &HashSet<(usize, usize)>,
) -> Result<(), DetectorError> {
    let text = scan.text;
    static SQL_CRED_AC: OnceLock<Option<AhoCorasick>> = OnceLock::new();
    let has_clause = SQL_CRED_AC
        .get_or_init(|| {
            AhoCorasickBuilder::new()
                .ascii_case_insensitive(true)
                .build(["identified", "password"])
                .ok()
        })
        .as_ref()
        .map_or(true, |ac| ac.is_match(text));
    if !has_clause {
        return Ok(());
    }
    let bytes = text.as_bytes();
    for pos in memchr::memchr2_iter(b'"', b'\'', bytes) {
        if !account_clause(&text[..pos]) {
            continue;
        }
        let rhs = &text[pos + 1..];
        let value = Value::span(text, rhs, literal_len(rhs, char::from(bytes[pos]))?);
        record_at(
            scan,
            Key::Credential,
            value.start,
            false,
            value,
            true,
            known,
        )?;
    }
    Ok(())
}
