//! Associate a column declaration with its own data rows. All fields are
//! borrowed from the input. No execution, schema inference or value copying.
use std::collections::HashSet;
use std::ops::Range;
use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use localshield_core::DetectorError;

use super::{Key, Scan, Value, failure, record_at, structured, syntax};

#[derive(Clone, Copy, PartialEq)]
enum Format {
    Sql,
    Csv(u8),
    Copy,
}

fn invalid() -> DetectorError {
    failure("invalid credential row")
}

// Consume a complete SQL parenthesized list (after its opening parenthesis)
// or a delimited record. Ignore separators in quoted and nested expressions.
fn row(input: &str, format: Format) -> Result<(Vec<Range<usize>>, &str), DetectorError> {
    let mut fields = Vec::new();
    let mut start = 0;
    let mut depth = 0usize;
    let mut quote = None;
    let mut bytes = input.bytes().enumerate().peekable();
    while let Some((i, b)) = bytes.next() {
        if !matches!(format, Format::Csv(_)) && b == b'\\' {
            bytes.next();
            continue;
        }
        if let Some(q) = quote {
            if b == q {
                if bytes.peek().is_some_and(|&(_, next)| next == q) {
                    bytes.next();
                } else {
                    quote = None;
                }
            }
            continue;
        }
        match (format, b) {
            (Format::Sql, b'\'' | b'"' | b'`') => quote = Some(b),
            (Format::Csv(_), b'"') if input[start..i].trim().is_empty() => quote = Some(b),
            (Format::Sql, b'(') => depth += 1,
            (Format::Sql, b')') if depth > 0 => depth -= 1,
            (Format::Sql, b')') | (Format::Csv(_) | Format::Copy, b'\n') => {
                fields.push(start..i);
                return Ok((fields, &input[i + 1..]));
            }
            (Format::Csv(delim), b) if b == delim && depth == 0 => {
                if fields.len() >= 4096 {
                    return Err(invalid());
                }
                fields.push(start..i);
                start = i + 1;
            }
            (Format::Sql, b',') | (Format::Copy, b'\t') if depth == 0 => {
                if fields.len() >= 4096 {
                    return Err(invalid());
                }
                fields.push(start..i);
                start = i + 1;
            }
            _ => (),
        }
    }
    if format == Format::Sql || quote.is_some() {
        return Err(invalid());
    }
    fields.push(start..input.len());
    Ok((fields, ""))
}

fn parameter(field: &str) -> bool {
    matches!(field, "?" | "%s")
        || field.eq_ignore_ascii_case("null")
        || field.eq_ignore_ascii_case("default")
        || field
            .strip_prefix(['$', '?'])
            .is_some_and(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
        || field.strip_prefix([':', '@']).is_some_and(syntax::ident)
}

fn cell(
    scan: &mut Scan<'_>,
    key: Key,
    input: &str,
    range: Range<usize>,
    format: Format,
    known: &HashSet<(usize, usize)>,
) -> Result<(), DetectorError> {
    let field = &input[range.clone()];
    let trimmed = field.trim_start();
    let raw = trimmed.trim_end();
    if raw.is_empty()
        || format == Format::Sql && parameter(raw)
        || format == Format::Copy && raw == "\\N"
    {
        return Ok(());
    }
    let quoted = format != Format::Copy
        && raw.len() >= 2
        && raw
            .chars()
            .next()
            .is_some_and(|q| (q == '"' || format == Format::Sql && q == '\'') && raw.ends_with(q));
    let padding = usize::from(quoted);
    let at = scan.text.len() - input.len() + range.start + field.len() - trimmed.len() + padding;
    let value = Value::span(scan.text, &scan.text[at..], raw.len() - padding * 2);
    record_at(scan, key, at, false, value, true, known)
}

// A strict, bounded grammar for the unquoted trailer line a database CLI
// may print after the data: "End of export", "Total: <n>" or "<n> row[s]
// exported". A present count must equal the data rows consumed above, so
// a leaked value or a ragged row never passes as a trailer.
fn summary(field: &str, data_rows: usize) -> bool {
    let field = field.trim();
    if field.is_empty() || field.starts_with('"') {
        return false;
    }
    if field == "End of export" {
        return true;
    }
    let counted = |text: &str| {
        !text.is_empty()
            && text.bytes().all(|b| b.is_ascii_digit())
            && text.parse::<usize>().is_ok_and(|count| count == data_rows)
    };
    if let Some(number) = field.strip_prefix("Total: ") {
        return counted(number);
    }
    let Some((number, tail)) = field.split_once(' ') else {
        return false;
    };
    counted(number)
        && tail
            == if data_rows == 1 {
                "row exported"
            } else {
                "rows exported"
            }
}

fn rows<'a>(
    scan: &mut Scan<'_>,
    mut input: &'a str,
    columns: &[Option<Key>],
    format: Format,
    known: &HashSet<(usize, usize)>,
) -> Result<&'a str, DetectorError> {
    let mut data_rows = 0usize;
    while !input.is_empty() {
        if format == Format::Sql {
            let Some(rest) = input.trim_start().strip_prefix('(') else {
                break;
            };
            input = rest;
        } else if input.starts_with(['\r', '\n']) || input.lines().next() == Some("\\.") {
            break;
        }
        let (fields, after) = row(input, format)?;
        if fields.len() != columns.len() {
            if let (Format::Csv(delim), [one]) = (format, fields.as_slice()) {
                let field = &input[one.clone()];
                // Confirm a possible header against the first *logical* row.
                // No separator at all is typical of source code. A separator
                // only inside quotes leaves a ragged row and must fail closed.
                if data_rows == 0 && !field.contains(char::from(delim)) {
                    break;
                }
                if data_rows > 0 && after.trim().is_empty() && summary(field, data_rows) {
                    break;
                }
            }
            return Err(invalid());
        }
        data_rows += 1;
        for (&key, range) in columns.iter().zip(fields) {
            if let Some(key) = key {
                cell(scan, key, input, range, format, known)?;
            }
        }
        input = after;
        if format == Format::Sql {
            let Some(rest) = after.trim_start().strip_prefix(',') else {
                break;
            };
            input = rest;
        }
    }
    Ok(input)
}

fn column(label: &str) -> &str {
    label
        .trim()
        .trim_start_matches('\u{feff}')
        .trim_matches(['"', '`', '[', ']'])
}

fn csv_header_cell(raw: &str) -> Option<&str> {
    let trimmed = raw.trim().trim_start_matches('\u{feff}');
    let quoted = trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"');
    let inner = if quoted {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };
    if inner.is_empty() || inner.len() > 64 {
        return None;
    }
    let mut word_count = 0usize;
    for w in inner.split(' ') {
        word_count += 1;
        if word_count > 3 || w.is_empty() {
            return None;
        }
        if !w.split(['.', ':', '-']).all(|part| {
            part.starts_with(|c: char| c == '_' || c.is_alphabetic())
                && part.chars().all(|c| {
                    c == '_' || c.is_alphanumeric() || matches!(c, '\u{0300}'..='\u{036f}')
                })
        }) {
            return None;
        }
    }
    Some(inner)
}

fn csv_header(line: &str) -> Option<(u8, Vec<Option<Key>>)> {
    let line = line.trim_end_matches('\r');
    let bytes = line.as_bytes();
    if bytes.is_empty() || matches!(bytes[0], b' ' | b'\t') {
        return None;
    }
    if memchr::memchr3(b',', b';', b'\t', bytes).is_none() {
        return None;
    }
    for delim in *b",;\t" {
        if memchr::memchr(delim, bytes).is_none() {
            continue;
        }
        let ch = char::from(delim);
        let mut count = 0usize;
        let mut has_key = false;
        let mut valid = true;
        for part in line.split(ch) {
            let Some(name) = csv_header_cell(part) else {
                valid = false;
                break;
            };
            count += 1;
            if structured::named_key(name).is_some() {
                has_key = true;
            }
        }
        if !valid || count < 2 || !has_key {
            continue;
        }
        let columns = line
            .split(ch)
            .map(|part| csv_header_cell(part).and_then(structured::named_key))
            .collect();
        return Some((delim, columns));
    }
    None
}

fn csv(scan: &mut Scan<'_>, known: &HashSet<(usize, usize)>) -> Result<(), DetectorError> {
    let mut rest = scan.text;
    while let Some((line, after)) = rest.split_once('\n') {
        rest = after;
        if let Some((delim, columns)) = csv_header(line) {
            rest = rows(scan, rest, &columns, Format::Csv(delim), known)?;
        }
    }
    Ok(())
}

fn take_word<'a>(input: &'a str, keyword: &str) -> Option<&'a str> {
    let (word, rest) = input.trim_start().split_at_checked(keyword.len())?;
    (word.eq_ignore_ascii_case(keyword) && !rest.starts_with(char::is_alphanumeric)).then_some(rest)
}

// Recognize a COPY statement only at a statement boundary with a
// PostgreSQL stdin source. A prose fragment is not a malformed export.
fn copy_from_stdin<'a>(text: &str, op: &str, columns: &'a str) -> Option<&'a str> {
    let start = op.as_ptr() as usize - text.as_ptr() as usize;
    let prefix = text[..start].trim_end_matches([' ', '\t', '\r']);
    if !prefix.is_empty() && !prefix.ends_with([';', '\n']) {
        return None;
    }
    // COPY column names may contain semicolons and parentheses inside
    // double quotes. A second unquoted '(' starts a different construct.
    let mut quoted = false;
    for (i, b) in columns.bytes().enumerate() {
        match b {
            b'"' => quoted = !quoted,
            b';' | b'(' if !quoted => return None,
            b')' if !quoted => {
                let source = take_word(&columns[i + 1..], "from")?;
                let tail = take_word(source, "stdin")?.trim_start().strip_prefix(';')?;
                let (suffix, body) = tail.split_once('\n')?;
                // A query string ending here cannot own the following source
                // lines. SQL comments after the terminator still allow data.
                if suffix
                    .trim_start()
                    .trim_start_matches('\\')
                    .starts_with(['"', '\'', '`'])
                {
                    return None;
                }
                return Some(body);
            }
            _ => {}
        }
    }
    None
}

pub(super) fn scan(
    scan: &mut Scan<'_>,
    known: &HashSet<(usize, usize)>,
) -> Result<(), DetectorError> {
    let text = scan.text;
    let bytes = text.as_bytes();
    static CSV_KEY_AC: OnceLock<Option<AhoCorasick>> = OnceLock::new();
    let may_have_csv_key = memchr::memchr(b'\n', bytes).is_some()
        && memchr::memchr3(b',', b';', b'\t', bytes).is_some()
        && CSV_KEY_AC
            .get_or_init(|| {
                AhoCorasickBuilder::new()
                    .ascii_case_insensitive(true)
                    .build([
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
            .map_or(true, |ac| ac.is_match(text));
    if may_have_csv_key {
        csv(scan, known)?;
    }
    static EXPORT_SQL_AC: OnceLock<Option<AhoCorasick>> = OnceLock::new();
    let has_sql_export = EXPORT_SQL_AC
        .get_or_init(|| {
            AhoCorasickBuilder::new()
                .ascii_case_insensitive(true)
                .build(["insert", "create", "copy"])
                .ok()
        })
        .as_ref()
        .map_or(true, |ac| ac.is_match(text));
    if !has_sql_export {
        return Ok(());
    }
    for pos in memchr::memchr_iter(b'(', bytes) {
        let start = (pos.saturating_sub(256)..=pos)
            .find(|&at| text.is_char_boundary(at))
            .unwrap_or(pos);
        let mut words = text[start..pos].split_ascii_whitespace().rev();
        let Some(table) = words.next() else { continue };
        if table.contains(['(', ')', ';']) {
            continue;
        }
        let Some(op) = words.next() else { continue };
        let insert = op.eq_ignore_ascii_case("into")
            && words
                .next()
                .is_some_and(|s| s.eq_ignore_ascii_case("insert"));
        let create = op.eq_ignore_ascii_case("table")
            && words
                .next()
                .is_some_and(|s| s.eq_ignore_ascii_case("create"));
        let copy = op.eq_ignore_ascii_case("copy");
        if !insert && !create && !copy {
            continue;
        }
        let input = &text[pos + 1..];
        let copy_body = if copy {
            let Some(body) = copy_from_stdin(text, op, input) else {
                continue;
            };
            Some(body)
        } else {
            None
        };
        let (fields, rest) = row(input, Format::Sql)?;
        let mut columns = Vec::with_capacity(fields.len());
        for range in fields {
            let field = &input[range.clone()];
            let mut words = field.split_ascii_whitespace();
            let label = words.next().unwrap_or_default();
            let key = structured::named_key(column(label));
            columns.push(key);
            if let Some(key) = key.filter(|_| create) {
                if let Some(word) = field.match_indices(['d', 'D']).find_map(|(i, _)| {
                    if !field[..i].ends_with(char::is_whitespace) {
                        return None;
                    }
                    take_word(&field[i..], "default").map(str::trim_start)
                }) {
                    if let Some(q) = word.chars().next().filter(|c| matches!(c, '\'' | '"')) {
                        let len = super::sql::literal_len(&word[1..], q)?;
                        let offset = range.start + field.len() - word.len();
                        cell(
                            scan,
                            key,
                            input,
                            offset..offset + len + 2,
                            Format::Sql,
                            known,
                        )?;
                    }
                }
            }
        }
        if !columns.iter().any(Option::is_some) {
            continue;
        }
        if insert {
            if let Some(body) = take_word(rest, "values") {
                rows(scan, body, &columns, Format::Sql, known)?;
            }
        } else if let Some(body) = copy_body {
            rows(scan, body, &columns, Format::Copy, known)?;
        }
    }
    Ok(())
}
