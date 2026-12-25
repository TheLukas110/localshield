//! ADO.NET and ODBC password fields. Keep source offsets even when the
//! connection string itself is quoted inside a C# declaration.

use super::{Key, SPACE, Value, failure};
use localshield_core::DetectorError;

fn field(part: &str) -> bool {
    let Some((head, _)) = part.rsplit_once('=') else {
        return false;
    };
    let name = head
        .rsplit(['"', '\'', '`'])
        .next()
        .unwrap_or_default()
        .trim();
    [
        "server",
        "host",
        "database",
        "data source",
        "user id",
        "uid",
        "driver",
        "dsn",
        "initial catalog",
    ]
    .iter()
    .any(|label| name.eq_ignore_ascii_case(label))
}

pub(super) fn key(name: &str, before: &str, tail: &str) -> Option<Key> {
    let short = name.eq_ignore_ascii_case("pwd");
    if !short && !name.eq_ignore_ascii_case("password") {
        return None;
    }
    let line = before.rsplit(['\n', '\r']).next()?.trim_end_matches(SPACE);
    let prev = line.strip_suffix(';');
    let first = line.is_empty() || line.ends_with(['"', '\'', '`']);
    if prev.is_none() && !first {
        return None;
    }
    // The password can precede the server. Require another DSN label
    // before applying DSN string boundaries to an ordinary assignment.
    if prev.is_some_and(|s| s.rsplit(';').any(field))
        || tail.lines().next()?.split(';').skip(1).any(field)
    {
        return Some(Key::ConnectionPassword);
    }
    // Preserve the short alias in bare key/value lists. Avoid treating
    // the Unix working directory and source declarations as passwords.
    let prev = prev?;
    (short
        && !tail.trim_start_matches(SPACE).starts_with('/')
        && prev.contains('=')
        && !prev
            .split_ascii_whitespace()
            .any(|w| matches!(w, "let" | "const" | "var" | "fn" | "mut" | "return")))
    .then_some(Key::Credential)
}

pub(super) fn value<'a>(text: &'a str, rhs: &'a str) -> Result<Value<'a>, DetectorError> {
    // Double quotes inside C# ordinary and verbatim strings are written
    // as \" and "" respectively. A doubled DSN delimiter escapes itself.
    let quote = if rhs.starts_with("\\\"") {
        Some(("\\\"", "\\\""))
    } else if rhs.starts_with("\"\"") && !rhs[2..].trim_start().starts_with(';') && rhs.len() > 2 {
        Some(("\"\"", "\"\""))
    } else {
        match rhs.as_bytes().first() {
            Some(b'{') => Some(("{", "}")),
            Some(b'\'') => Some(("'", "'")),
            Some(b'"') => Some(("\"", "\"")),
            _ => None,
        }
    };
    let len = if let Some((open, close)) = quote {
        let mut rest = &rhs[open.len()..];
        loop {
            let (_, after) = rest
                .split_once(close)
                .ok_or_else(|| failure("unterminated connection string value"))?;
            if let Some(next) = after.strip_prefix(close) {
                rest = next;
            } else {
                break rhs.len() - after.len();
            }
        }
    } else {
        let raw = rhs
            .split([';', '\r', '\n'])
            .next()
            .unwrap_or_default()
            .trim_end();
        raw.strip_suffix(['"', '`']).unwrap_or(raw).len()
    };
    Ok(Value::span(text, rhs, len))
}
