//! Some command lines separate a secret label from its argument with
//! whitespace. Identify only explicit value positions. No evaluation,
//! environment access or shell expansion takes place here.

use super::{
    Binding, Key, SPACE, Scan, Value, classify, lookup, record, record_at, scalar, syntax,
};
use localshield_core::DetectorError;
use std::collections::HashSet;

pub(super) fn continuation(input: &str) -> &str {
    let Some(next) = input
        .strip_prefix("\\\r\n")
        .or_else(|| input.strip_prefix("\\\n"))
    else {
        return input;
    };
    next.trim_start_matches(SPACE)
}

fn variable(word: &str) -> bool {
    if syntax::shell_reference(word) {
        return true;
    }
    if let Some((name, error)) = word
        .strip_prefix("${")
        .and_then(|v| v.strip_suffix('}'))
        .and_then(|s| s.split_once(":?"))
    {
        return syntax::ident(name) && matches!(error, "missing" | "required");
    }
    word.strip_prefix("$(")
        .and_then(|s| s.strip_suffix(')'))
        .is_some_and(|cmd| {
            syntax::ident(cmd)
                || cmd.strip_prefix("cat ").is_some_and(|file| {
                    (file.starts_with("./") || file.starts_with('/'))
                        && file
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
                })
        })
}

// Quoting by itself is not a variable reference. In particular, single
// quotes instruct a shell to use the contents literally.
fn symbolic(word: &str) -> bool {
    let value = word
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(word);
    variable(value)
}

fn first_word(rhs: &str) -> &str {
    let mut quote = None;
    let mut escaped = false;
    for (i, c) in rhs.char_indices() {
        if matches!(c, '\r' | '\n') || !escaped && quote.is_none() && c.is_whitespace() {
            return &rhs[..i];
        }
        if !escaped && quote.is_some_and(|q| q == c) {
            quote = None;
        } else if !escaped && quote.is_none() && matches!(c, '\'' | '"') {
            quote = Some(c);
        }
        escaped = c == '\\' && !escaped && quote != Some('\'');
    }
    rhs
}

fn strong_label(name: &str) -> Option<Key> {
    classify(name).filter(|k| *k != Key::Generic)
}

// Bare scheme names and documentation such as "Bearer token" are common.
// In the absence of an Authorization label require an entire isolated line
// and a mixed, opaque payload. Known providers still have priority.
fn bearer(line: &str) -> Option<&str> {
    let line = line.trim();
    let line = ["///", "//", "#"]
        .iter()
        .find_map(|s| line.strip_prefix(s))
        .unwrap_or(line)
        .trim_start();
    let (scheme, rest) = line.split_at_checked(6)?;
    if !scheme.eq_ignore_ascii_case("bearer") || !rest.starts_with(SPACE) {
        return None;
    }
    let raw = rest.trim_start_matches(SPACE);
    (raw.len() >= 10
        && raw.bytes().any(|b| b.is_ascii_alphabetic())
        && raw.bytes().any(|b| b.is_ascii_digit())
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.~+/=!".contains(&b)))
    .then_some(raw)
}

fn separated(
    scan: &mut Scan<'_>,
    at: usize,
    docker: bool,
    known: &HashSet<(usize, usize)>,
) -> Result<(), DetectorError> {
    let text = scan.text;
    let name = &text[at..];
    let tail =
        name.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'));
    if !tail.starts_with(SPACE) {
        return Ok(());
    }
    let name = &name[..name.len() - tail.len()];
    let Some(key) = strong_label(name) else {
        return Ok(());
    };
    let rhs = continuation(tail.trim_start_matches(SPACE));
    if rhs.is_empty() || rhs.starts_with(['\n', '\r', '=']) || rhs.starts_with("// ") {
        return Ok(());
    }
    let arg = if docker {
        rhs.lines().next().unwrap_or_default().trim_end()
    } else {
        first_word(rhs)
    };
    let usage = text[..at].rsplit('\n').next().unwrap_or_default();
    if !docker
        && usage.contains("Usage:")
        && arg
            .trim_end_matches(['"', '\''])
            .strip_prefix('<')
            .and_then(|s| s.strip_suffix('>'))
            .is_some_and(|s| s.eq_ignore_ascii_case(name) || s == "VALUE")
    {
        return Ok(());
    }
    if symbolic(arg)
        || matches!(arg, "''" | "\"\"" | "\\")
        || !docker
            && (matches!(arg, "--help" | "--version")
                || arg
                    .strip_prefix('<')
                    .and_then(|s| s.strip_suffix('>'))
                    .is_some_and(|s| s == "VALUE" || s.eq_ignore_ascii_case(name)))
    {
        return Ok(());
    }
    let value = Value::span(text, rhs, arg.len());
    record_at(scan, key, at, false, value, true, known)
}

pub(super) fn scan(
    scan: &mut Scan<'_>,
    known: &HashSet<(usize, usize)>,
) -> Result<(), DetectorError> {
    let text = scan.text;
    config(scan, known)?;
    for (at, _) in text.match_indices("--") {
        if at == 0 || text[..at].ends_with(char::is_whitespace) {
            separated(scan, at + 2, false, known)?;
        }
    }
    if text.contains("ENV") || text.contains(['B', 'b']) {
        let mut start = 0;
        for line in text.split_inclusive('\n') {
            if let Some(raw) = bearer(line) {
                let at = start + line.trim_end().len() - raw.len();
                let value = Value::span(text, &text[at..], raw.len());
                record_at(scan, Key::Authorization, at, false, value, true, known)?;
            }
            if let Some(rest) = line
                .trim_start_matches(SPACE)
                .strip_prefix("ENV")
                .filter(|s| s.starts_with(SPACE))
            {
                separated(
                    scan,
                    start + line.len() - rest.trim_start_matches(SPACE).len(),
                    true,
                    known,
                )?;
            }
            start += line.len();
        }
    }
    Ok(())
}

// Handle only unambiguous shell or build syntax. An arbitrary quoted
// credential in JSON or ordinary source does not become a reference.
pub(super) fn handled(
    scan: &mut Scan<'_>,
    b: &Binding<'_>,
    known: &HashSet<(usize, usize)>,
) -> Result<bool, DetectorError> {
    let rhs = b.rhs;
    let text = scan.text;
    if b.field && rhs.starts_with("${{") {
        let full = scalar::inline(rhs.lines().next().unwrap_or_default());
        if !lookup::read(full) {
            record(scan, b, Value::span(text, rhs, full.len()), true, known)?;
        }
        return Ok(true);
    }
    let prefix = b.prefix.trim();
    let make = prefix.is_empty()
        && b.name.bytes().all(|c| !c.is_ascii_lowercase())
        && text[..text.len() - rhs.len()]
            .trim_end_matches(SPACE)
            .strip_suffix('=')
            .is_some_and(|s| s.ends_with([':', '?']));
    if make {
        let line = rhs.lines().next().unwrap_or_default().trim_end();
        if symbolic(line)
            || line
                .strip_prefix("$(shell ")
                .and_then(|s| s.strip_suffix(')'))
                .is_some_and(syntax::ident)
        {
            return Ok(true);
        }
        if !lookup::read(line)
            && (syntax::ident(line) || line.contains("$(") || line.contains("${"))
        {
            record(scan, b, Value::span(text, rhs, line.len()), true, known)?;
            return Ok(true);
        }
    }
    if b.field || b.query || b.enclosing.is_some() {
        return Ok(false);
    }
    let explicit = matches!(prefix, "ENV" | "ARG")
        || b.name.starts_with("--")
        || prefix.is_empty()
            && text.starts_with("#!")
            && text.lines().next().is_some_and(|s| s.ends_with("sh"));
    if explicit && symbolic(first_word(rhs)) {
        return Ok(true);
    }
    if prefix == "export" && (rhs.starts_with('$') || rhs.starts_with("\"$")) {
        let line = rhs.lines().next().unwrap_or_default().trim_end();
        if (line.contains(":?") || line.contains("$(")) && symbolic(line) {
            return Ok(true);
        }
        if rhs.starts_with("$(") {
            record(scan, b, Value::span(text, rhs, line.len()), true, known)?;
            return Ok(true);
        }
    }
    Ok(false)
}

// The credential half of a curl user:password argument. Preserve a colon
// inside the password. Single-quoted variables are literal shell data.
fn curl(
    scan: &mut Scan<'_>,
    mut args: &str,
    known: &HashSet<(usize, usize)>,
) -> Result<(), DetectorError> {
    while !args.is_empty() {
        let flag = first_word(args);
        args = args[flag.len()..].trim_start();
        let data = if matches!(flag, "-u" | "--user" | "--proxy-user" | "-U") {
            first_word(args)
        } else if let Some(data) = flag
            .strip_prefix("--user=")
            .or_else(|| flag.strip_prefix("--proxy-user="))
            .or_else(|| flag.strip_prefix("-u"))
            .or_else(|| flag.strip_prefix("-U"))
        {
            data
        } else {
            continue;
        };
        let single = data.starts_with('\'');
        let data = data
            .chars()
            .next()
            .filter(|c| matches!(c, '"' | '\''))
            .and_then(|q| data[1..].strip_suffix(q))
            .unwrap_or(data);
        if let Some((_, password)) = data.split_once(':') {
            if single || !symbolic(password) {
                literal(scan, Key::Credential, password, known)?;
            }
        }
    }
    Ok(())
}

// The raw slice comes directly from a borrowed line. There is no decoding
// or normalization before calculating its source interval.
fn literal(
    scan: &mut Scan<'_>,
    key: Key,
    raw: &str,
    known: &HashSet<(usize, usize)>,
) -> Result<(), DetectorError> {
    if raw.is_empty() || matches!(raw, "\"\"" | "''") {
        return Ok(());
    }
    let invalid = || super::failure("invalid credential argument");
    let start = (raw.as_ptr() as usize)
        .checked_sub(scan.text.as_ptr() as usize)
        .ok_or_else(invalid)?;
    let tail = scan
        .text
        .get(start..)
        .filter(|s| s.starts_with(raw))
        .ok_or_else(invalid)?;
    let value = Value::span(scan.text, tail, raw.len());
    record_at(scan, key, start, false, value, true, known)
}

fn netrc(
    scan: &mut Scan<'_>,
    mut fields: &str,
    known: &HashSet<(usize, usize)>,
) -> Result<(), DetectorError> {
    while !fields.is_empty() {
        let label = first_word(fields);
        fields = fields[label.len()..].trim_start();
        if label == "default" {
            continue;
        }
        let raw = first_word(fields);
        if label == "password" {
            literal(scan, Key::Credential, raw, known)?;
        }
        fields = fields[raw.len()..].trim_start();
    }
    Ok(())
}

fn config(scan: &mut Scan<'_>, known: &HashSet<(usize, usize)>) -> Result<(), DetectorError> {
    let mut machine = false;
    let mut variable = None;
    let mut credentials = false;
    let mut continued_curl = false;
    for line in scan.text.lines() {
        let line = line.trim();
        let mut words = line.split_ascii_whitespace();
        let Some(first) = words.next() else { continue };
        if continued_curl || first == "curl" || first.ends_with("/curl") {
            curl(scan, line, known)?;
            continued_curl = line.ends_with('\\');
        }
        if first == "machine" || first == "default" && words.clone().next() == Some("login") {
            machine = true;
        } else if !matches!(first, "login" | "password" | "account") && !first.starts_with('#') {
            machine = false;
        }
        if machine {
            netrc(scan, line, known)?;
        }
        let mut body = line;
        if first == "variable" || first == "credentials" {
            let Some((head, rest)) = line.split_once('{') else {
                continue;
            };
            body = rest.trim_start();
            credentials = first == "credentials";
            variable = head
                .strip_prefix("variable")
                .and_then(|s| s.trim().strip_prefix('"'))
                .and_then(|s| s.strip_suffix('"'))
                .and_then(super::structured::named_key);
        }
        if let Some(key) = variable {
            if let Some(rhs) = body
                .strip_prefix("default")
                .and_then(|s| s.trim_start().strip_prefix('='))
            {
                let rhs = rhs.trim_start();
                if rhs.starts_with('"') || rhs.starts_with(|c: char| c.is_ascii_digit()) {
                    literal(scan, key, first_word(rhs), known)?;
                }
            }
        }
        let gradle = credentials;
        if body.contains('}') {
            variable = None;
            credentials = false;
        }
        let (label, rhs) = match first {
            "\\set" | "proxy_set_header" | "add_header" => {
                let Some((label, rest)) = line[first.len()..]
                    .trim_start()
                    .split_once(char::is_whitespace)
                else {
                    continue;
                };
                (label, rest.trim_start())
            }
            _ if gradle => {
                let Some((label, rest)) = body.split_once(char::is_whitespace) else {
                    continue;
                };
                (label, rest.trim_start())
            }
            _ if first.starts_with('@')
                || first.contains('.') && first.split('.').all(syntax::ident) =>
            {
                (
                    first.trim_start_matches('@'),
                    line[first.len()..].trim_start(),
                )
            }
            _ => continue,
        };
        let Some(key) = super::structured::named_key(label) else {
            continue;
        };
        if rhs.is_empty()
            || rhs.starts_with(['=', ':', '(', '{', ',', ';'])
            || ["??=", "||=", "&&=", "+="]
                .iter()
                .any(|op| rhs.starts_with(op))
        {
            continue;
        }
        if !rhs.starts_with(['"', '\''])
            && (gradle || first.starts_with('@') || symbolic(first_word(rhs)))
        {
            continue;
        }
        let raw = if first.contains('.') {
            rhs
        } else {
            first_word(rhs).trim_end_matches(';')
        };
        literal(scan, key, raw, known)?;
    }
    Ok(())
}
