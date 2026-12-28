//! Some command lines separate a secret label from its argument with
//! whitespace. Identify only explicit value positions. No evaluation,
//! environment access or shell expansion takes place here.

use super::{
    Binding, Key, SPACE, Scan, Value, classify, lookup, record, record_at, scalar, syntax,
};
use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use localshield_core::DetectorError;
use std::collections::HashSet;
use std::sync::OnceLock;

pub(super) fn continuation(input: &str) -> &str {
    let Some(next) = input
        .strip_prefix("\\\r\n")
        .or_else(|| input.strip_prefix("\\\n"))
    else {
        return input;
    };
    next.trim_start_matches(SPACE)
}

pub(super) fn is_cat_secret_sub(word: &str) -> bool {
    word.strip_prefix("$(")
        .and_then(|s| s.strip_suffix(')'))
        .and_then(|cmd| cmd.strip_prefix("cat "))
        .is_some_and(|file| {
            (file.starts_with("./") || file.starts_with('/'))
                && file
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
        })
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

/// Returns the credential field name for a standalone long CLI flag
/// (such as `--password` or `--oauth2-bearer`) in an argument array.
pub fn cli_flag_key(flag: &str) -> Option<&str> {
    let name = flag.strip_prefix("--")?;
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return None;
    }
    if name.eq_ignore_ascii_case("oauth2-bearer") {
        return Some("authorization");
    }
    strong_label(name).map(|_| name)
}

fn unquote(data: &str) -> &str {
    data.chars()
        .next()
        .filter(|c| matches!(c, '"' | '\''))
        .and_then(|q| data[1..].strip_suffix(q))
        .unwrap_or(data)
}

fn long_flag(word: &str) -> bool {
    word.starts_with("--")
        && word.len() > 2
        && word[2..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

// Array-style command arguments such as `args: ["--password", "..."]` or
// `{"args":["--password","..."]}`. Require an enclosing `[...]`, never `(...)`.
fn array_flag(
    scan: &mut Scan<'_>,
    at: usize,
    known: &HashSet<(usize, usize)>,
) -> Result<(), DetectorError> {
    let text = scan.text;
    let Some(&open_byte) = at.checked_sub(1).and_then(|i| text.as_bytes().get(i)) else {
        return Ok(());
    };
    if !matches!(open_byte, b'"' | b'\'') {
        return Ok(());
    }
    let quote = char::from(open_byte);
    let before = &text[..at - 1];
    let trimmed_before = before.trim_end();
    if !trimmed_before.ends_with(['[', ',']) {
        return Ok(());
    }
    if trimmed_before.ends_with(',') {
        let start = (before.len().saturating_sub(256)..=before.len())
            .find(|&n| before.is_char_boundary(n))
            .unwrap_or(before.len());
        let window = &before[start..];
        let last_bracket = window.rfind('[');
        let last_paren = window.rfind('(');
        let last_close = window.rfind(']');
        if last_bracket.is_none()
            || last_close.is_some_and(|c| last_bracket.is_some_and(|b| c > b))
            || last_paren.is_some_and(|p| last_bracket.is_some_and(|b| p > b))
        {
            return Ok(());
        }
    }
    let Some((flag, after_flag)) = text[at..].split_once(quote) else {
        return Ok(());
    };
    let Some(key_name) = cli_flag_key(flag) else {
        return Ok(());
    };
    let Some(key) = classify(key_name) else {
        return Ok(());
    };
    let Some(next) = after_flag.trim_start().strip_prefix(',') else {
        return Ok(());
    };
    let next = next.trim_start();
    let Some(val_quote) = next.chars().next().filter(|c| matches!(c, '"' | '\'')) else {
        return Ok(());
    };
    let body = &next[1..];
    let mut escaped = false;
    let mut end = None;
    for (idx, c) in body.char_indices() {
        if !escaped && c == val_quote {
            end = Some(idx);
            break;
        }
        escaped = val_quote == '"' && c == '\\' && !escaped;
    }
    let Some(end) = end else {
        return Err(super::failure("unterminated credential argument"));
    };
    let raw = &body[..end];
    if raw.is_empty() || long_flag(raw) || (val_quote != '\'' && symbolic(raw)) {
        return Ok(());
    }
    literal(scan, key, raw, known)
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
    if !docker {
        let before_flag = text[..at.saturating_sub(2)].trim_end();
        let prev_word = before_flag
            .split_whitespace()
            .next_back()
            .unwrap_or_default();
        let flag_mention = ["option", "flag", "parameter", "argument", "switch"]
            .iter()
            .any(|w| prev_word.eq_ignore_ascii_case(w));
        if flag_mention
            && matches!(
                arg,
                "und"
                    | "oder"
                    | "ist"
                    | "sind"
                    | "wird"
                    | "hat"
                    | "kann"
                    | "für"
                    | "mit"
                    | "ohne"
                    | "von"
                    | "in"
                    | "and"
                    | "or"
                    | "is"
                    | "are"
                    | "to"
                    | "for"
                    | "with"
                    | "without"
                    | "from"
                    | "as"
                    | "takes"
                    | "accepts"
                    | "requires"
                    | "sets"
                    | "reads"
                    | "works"
            )
        {
            return Ok(());
        }
    }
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
    let bytes = text.as_bytes();
    let commented_flags = config(scan, known)?;
    for at in memchr::memmem::find_iter(bytes, b"--") {
        if commented_flags.contains(&at) {
            continue;
        }
        if at == 0 || text[..at].ends_with(char::is_whitespace) {
            separated(scan, at + 2, false, known)?;
        } else {
            array_flag(scan, at, known)?;
        }
    }
    static BEARER_AC: OnceLock<Option<AhoCorasick>> = OnceLock::new();
    let has_bearer = BEARER_AC
        .get_or_init(|| {
            AhoCorasickBuilder::new()
                .ascii_case_insensitive(true)
                .build(["bearer"])
                .ok()
        })
        .as_ref()
        .map_or(true, |ac| ac.is_match(text));
    if has_bearer || memchr::memmem::find(bytes, b"ENV").is_some() {
        let mut start = 0;
        for line in text.split_inclusive('\n') {
            if has_bearer {
                if let Some(raw) = bearer(line) {
                    let at = start + line.trim_end().len() - raw.len();
                    let value = Value::span(text, &text[at..], raw.len());
                    record_at(scan, Key::Authorization, at, false, value, true, known)?;
                }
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
    // A shell environment prefix needs a command on this same line.
    // Do not infer expansion from the variable name or quotes alone.
    if prefix.is_empty()
        && matches!(b.name, "PGPASSWORD" | "REDISCLI_AUTH")
        && text[b.from..text.len() - rhs.len()].strip_suffix('=') == Some(b.name)
    {
        let word = first_word(rhs);
        let command = rhs[word.len()..].trim_start_matches(SPACE);
        let program = first_word(command).rsplit('/').next();
        let reference = word
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .unwrap_or(word);
        if syntax::shell_reference(reference)
            && matches!(
                (b.name, program),
                (
                    "PGPASSWORD",
                    Some("psql" | "pg_dump" | "pg_restore" | "pg_isready")
                ) | ("REDISCLI_AUTH", Some("redis-cli"))
            )
        {
            return Ok(true);
        }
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
        if flag == "--oauth2-bearer" {
            let token = first_word(args);
            args = args[token.len()..].trim_start();
            let single = token.starts_with('\'');
            let token = unquote(token);
            if single || !symbolic(token) {
                literal(scan, Key::Authorization, token, known)?;
            }
            continue;
        }
        if let Some(token) = flag.strip_prefix("--oauth2-bearer=") {
            let single = token.starts_with('\'');
            let token = unquote(token);
            if single || !symbolic(token) {
                literal(scan, Key::Authorization, token, known)?;
            }
            continue;
        }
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
        let data = unquote(data);
        if let Some((_, password)) = data.split_once(':') {
            if single || !symbolic(password) {
                literal(scan, Key::Credential, password, known)?;
            }
        }
    }
    Ok(())
}

fn redis_cli(
    scan: &mut Scan<'_>,
    mut args: &str,
    known: &HashSet<(usize, usize)>,
) -> Result<(), DetectorError> {
    while !args.is_empty() {
        let flag = first_word(args);
        args = args[flag.len()..].trim_start();
        let data = if matches!(flag, "-a" | "--pass") {
            let value = first_word(args);
            args = args[value.len()..].trim_start();
            value
        } else if let Some(value) = flag.strip_prefix("--pass=").or_else(|| {
            flag.strip_prefix("-a")
                .filter(|s| !s.is_empty() && !s.starts_with('-'))
        }) {
            value
        } else {
            continue;
        };
        let single = data.starts_with('\'');
        let password = unquote(data);
        if single || !symbolic(password) {
            literal(scan, Key::Credential, password, known)?;
        }
    }
    Ok(())
}

// MySQL/MariaDB only treat `-p<password>` (no space) as an inline password.
// Bare `-p` prompts interactively and the next argument is the database name.
fn mysql_cli(
    scan: &mut Scan<'_>,
    mut args: &str,
    known: &HashSet<(usize, usize)>,
) -> Result<(), DetectorError> {
    while !args.is_empty() {
        let flag = first_word(args);
        args = args[flag.len()..].trim_start();
        let Some(data) = flag
            .strip_prefix("-p")
            .filter(|s| !s.is_empty() && !s.starts_with('-'))
        else {
            continue;
        };
        let single = data.starts_with('\'');
        let password = unquote(data);
        if single || !symbolic(password) {
            literal(scan, Key::Credential, password, known)?;
        }
    }
    Ok(())
}

// Only `docker login -p <password>` carries a credential; `docker run -p` maps ports.
fn docker_login(
    scan: &mut Scan<'_>,
    mut args: &str,
    known: &HashSet<(usize, usize)>,
) -> Result<(), DetectorError> {
    while !args.is_empty() {
        let flag = first_word(args);
        args = args[flag.len()..].trim_start();
        let data = if flag == "-p" {
            let value = first_word(args);
            args = args[value.len()..].trim_start();
            value
        } else if let Some(value) = flag
            .strip_prefix("-p")
            .filter(|s| !s.is_empty() && !s.starts_with('-'))
        {
            value
        } else {
            continue;
        };
        let single = data.starts_with('\'');
        let password = unquote(data);
        if single || !symbolic(password) {
            literal(scan, Key::Credential, password, known)?;
        }
    }
    Ok(())
}

// The raw slice comes directly from a borrowed line. There is no decoding
// or normalization before calculating its source interval.
fn source_tail<'a>(text: &'a str, raw: &str) -> Result<&'a str, DetectorError> {
    let invalid = || super::failure("invalid credential argument");
    let start = (raw.as_ptr() as usize)
        .checked_sub(text.as_ptr() as usize)
        .ok_or_else(invalid)?;
    text.get(start..)
        .filter(|s| s.starts_with(raw))
        .ok_or_else(invalid)
}

fn literal(
    scan: &mut Scan<'_>,
    key: Key,
    raw: &str,
    known: &HashSet<(usize, usize)>,
) -> Result<(), DetectorError> {
    if raw.is_empty() || matches!(raw, "\"\"" | "''") {
        return Ok(());
    }
    let tail = source_tail(scan.text, raw)?;
    let value = Value::span(scan.text, tail, raw.len());
    record_at(scan, key, value.start, false, value, true, known)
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

// Match an entire YAML key. Quotes around the key and whitespace before
// the colon are presentation details, not part of the command name.
fn command_field(line: &str) -> Option<(&str, &str)> {
    let (key, value) = line.split_once(':')?;
    if !value.is_empty() && !value.starts_with(SPACE) {
        return None;
    }
    Some((unquote(key.trim_end()), value.trim_start()))
}

// Strip only explicit CI command labels and the container/option
// prefix of an exec command. A port mapping on docker run is not login.
fn command_line(line: &str) -> &str {
    let candidate = line.strip_prefix("- ").unwrap_or(line).trim_start();
    let line = match command_field(candidate) {
        Some(("run", value)) if value.starts_with(['"', '\'']) => unquote(scalar::inline(value)),
        Some(("run", value)) => value,
        _ => line,
    };
    let first = first_word(line);
    if !matches!(
        first.rsplit('/').next(),
        Some("docker" | "podman" | "nerdctl")
    ) {
        return line;
    }
    let Some(mut tail) = line[first.len()..]
        .trim_start()
        .strip_prefix("exec")
        .filter(|s| s.starts_with(SPACE))
        .map(str::trim_start)
    else {
        return line;
    };
    while !tail.is_empty() {
        let word = first_word(tail);
        tail = tail[word.len()..].trim_start();
        if !word.starts_with('-') {
            return tail;
        }
        // A final -u, -w or -e consumes the next word even in a short
        // option group such as -itu. An attached value consumes no word.
        let short_arg = word
            .strip_prefix('-')
            .and_then(|opts| opts.strip_suffix(['u', 'w', 'e']))
            .is_some_and(|flags| flags.bytes().all(|b| matches!(b, b'i' | b't' | b'd')));
        if short_arg
            || matches!(
                word,
                "--user" | "--env" | "--env-file" | "--workdir" | "--detach-keys"
            )
        {
            tail = tail[first_word(tail).len()..].trim_start();
        }
    }
    line
}

// Only adjacent siblings of an args/command sequence form a flag/value
// pair. Kubernetes supplies literal arguments, including dollar signs.
#[derive(Default)]
struct ArgumentList {
    indent: Option<usize>,
    pending: Option<(usize, Key)>,
    commented_flags: HashSet<usize>,
}

impl ArgumentList {
    fn item<'a>(
        &mut self,
        text: &'a str,
        line: &'a str,
    ) -> Result<Option<(Key, &'a str)>, DetectorError> {
        let body = line.trim_start();
        let width = line.len() - body.len();
        if body.is_empty() || body.starts_with('#') {
            return Ok(None);
        }
        let previous = self.pending.take();
        if self.indent.is_some_and(|indent| width >= indent) {
            if let Some(item) = body.strip_prefix("- ") {
                let source = item.trim_start();
                let item = scalar::inline(source);
                let raw = unquote(item);
                if let Some((_, key)) = previous.filter(|(level, _)| *level == width) {
                    if item.starts_with(['"', '\'']) {
                        if raw == item {
                            return Err(super::failure("incomplete credential argument"));
                        }
                        return Ok(Some((key, raw)));
                    }
                    // A plain or folded YAML scalar may span several lines.
                    // Stop before a sibling flag or a new mapping.
                    let tail = source_tail(text, item)?;
                    if let Some((_, rest)) = tail.split_once('\n') {
                        let next = scalar::indented(text, rest, width, false);
                        if !next.raw.is_empty() {
                            let start = text.len() - tail.len();
                            return Ok(Some((key, &text[start..next.end])));
                        }
                    }
                    return Ok(Some((key, raw)));
                }
                self.pending = cli_flag_key(raw).and_then(classify).map(|key| (width, key));
                // In a YAML argument list, the next sibling holds the value.
                // Do not also read a standalone comment marker as a shell
                // argument. Keep hash-prefixed tokens and other flags subject
                // to the normal scan, including credentials in the comment.
                if self.pending.is_some()
                    && item.starts_with("--")
                    && first_word(source[item.len()..].trim_start()) == "#"
                {
                    self.commented_flags
                        .insert(text.len() - source_tail(text, item)?.len());
                }
                return Ok(None);
            }
        }
        let header = body.strip_prefix("- ").unwrap_or(body).trim_start();
        self.indent = match command_field(header) {
            Some(("args" | "command", tail)) if tail.is_empty() || tail.starts_with('#') => {
                Some(line.len() - header.len())
            }
            _ => None,
        };
        Ok(None)
    }
}

fn config(
    scan: &mut Scan<'_>,
    known: &HashSet<(usize, usize)>,
) -> Result<HashSet<usize>, DetectorError> {
    static CONFIG_LINE_AC: OnceLock<Option<AhoCorasick>> = OnceLock::new();
    let has_config_cue = CONFIG_LINE_AC
        .get_or_init(|| {
            AhoCorasickBuilder::new()
                .ascii_case_insensitive(true)
                .build([
                    "curl",
                    "redis-cli",
                    "mysql",
                    "mariadb",
                    "docker",
                    "podman",
                    "nerdctl",
                    "machine",
                    "default",
                    "variable",
                    "credentials",
                    "\\set",
                    "proxy_set_header",
                    "add_header",
                    "args",
                    "command",
                    "secret",
                    "passwort",
                    "token",
                    "password",
                    "passwd",
                    "passphrase",
                    "rediscli_auth",
                    "api_key",
                    "api-key",
                    "apikey",
                    "private_key",
                    "private-key",
                    "privatekey",
                    "database_url",
                    "database-url",
                    "databaseurl",
                    "authorization",
                ])
                .ok()
        })
        .as_ref()
        .map_or(true, |ac| ac.is_match(scan.text));
    if !has_config_cue {
        return Ok(HashSet::new());
    }
    let mut machine = false;
    let mut variable = None;
    let mut credentials = false;
    let mut continued_curl = false;
    let mut list = ArgumentList::default();
    for line in scan.text.lines() {
        if list.indent.is_some()
            || memchr::memchr(b':', line.as_bytes()).is_some()
        {
            if let Some((key, raw)) = list.item(scan.text, line)? {
                literal(scan, key, raw, known)?;
            }
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if !continued_curl && !machine && variable.is_none() && !credentials {
                continue;
            }
        }
        let line = if memchr::memchr(b':', trimmed.as_bytes()).is_some()
            || trimmed.starts_with("docker")
            || trimmed.starts_with("podman")
            || trimmed.starts_with("nerdctl")
            || trimmed.starts_with('/')
            || trimmed.starts_with("- ")
        {
            command_line(trimmed)
        } else {
            trimmed
        };
        let mut words = line.split_ascii_whitespace();
        let Some(first) = words.next() else { continue };
        if continued_curl || first == "curl" || first.ends_with("/curl") {
            curl(scan, line, known)?;
            continued_curl = line.ends_with('\\');
        }
        let tool = first.rsplit('/').next().unwrap_or(first);
        let rest_args = line[first.len()..].trim_start();
        if tool == "redis-cli" {
            redis_cli(scan, rest_args, known)?;
        } else if matches!(tool, "mysql" | "mariadb" | "mysqldump" | "mysqladmin") {
            mysql_cli(scan, rest_args, known)?;
        } else if matches!(tool, "docker" | "podman" | "nerdctl")
            && words.clone().next() == Some("login")
        {
            let after_login = rest_args
                .strip_prefix("login")
                .map(str::trim_start)
                .unwrap_or_default();
            docker_login(scan, after_login, known)?;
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
    Ok(list.commented_flags)
}
