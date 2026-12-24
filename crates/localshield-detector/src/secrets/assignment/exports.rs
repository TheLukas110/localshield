//! Associate a column declaration with its own data rows. All fields are
//! borrowed from the input. No execution, schema inference or value copying.
use std::collections::HashSet;
use std::ops::Range;

use localshield_core::DetectorError;

use super::{Key, Scan, Value, failure, record_at, structured, syntax};

#[derive(Clone, Copy, PartialEq)]
enum Format {
    Sql,
    Csv,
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
        if format != Format::Csv && b == b'\\' {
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
            (Format::Csv, b'"') if input[start..i].trim().is_empty() => quote = Some(b),
            (Format::Sql, b'(') => depth += 1,
            (Format::Sql, b')') if depth > 0 => depth -= 1,
            (Format::Sql, b')') | (Format::Csv | Format::Copy, b'\n') => {
                fields.push(start..i);
                return Ok((fields, &input[i + 1..]));
            }
            (Format::Csv | Format::Sql, b',') | (Format::Copy, b'\t') if depth == 0 => {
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

fn rows<'a>(
    scan: &mut Scan<'_>,
    mut input: &'a str,
    columns: &[Option<Key>],
    format: Format,
    known: &HashSet<(usize, usize)>,
) -> Result<&'a str, DetectorError> {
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
            return Err(invalid());
        }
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
    label.trim().trim_matches(['"', '`', '[', ']'])
}

fn csv(scan: &mut Scan<'_>, known: &HashSet<(usize, usize)>) -> Result<(), DetectorError> {
    let mut rest = scan.text;
    while let Some((line, after)) = rest.split_once('\n') {
        rest = after;
        if !line.contains(',') || !line.split(',').all(|s| syntax::ident(column(s))) {
            continue;
        }
        let columns: Vec<_> = line
            .split(',')
            .map(|s| structured::named_key(column(s)))
            .collect();
        if columns.iter().any(Option::is_some) {
            rest = rows(scan, rest, &columns, Format::Csv, known)?;
        }
    }
    Ok(())
}

fn take_word<'a>(input: &'a str, keyword: &str) -> Option<&'a str> {
    let (word, rest) = input.trim_start().split_at_checked(keyword.len())?;
    (word.eq_ignore_ascii_case(keyword) && !rest.starts_with(char::is_alphanumeric)).then_some(rest)
}

pub(super) fn scan(
    scan: &mut Scan<'_>,
    known: &HashSet<(usize, usize)>,
) -> Result<(), DetectorError> {
    let text = scan.text;
    if text.contains(',') && text.contains('\n') {
        csv(scan, known)?;
    }
    for (pos, _) in text.match_indices('(') {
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
        // Do not interpret COPY calls or function arguments as exports.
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
        } else if copy {
            if let Some(body) = take_word(rest, "from")
                .and_then(|s| take_word(s, "stdin"))
                .and_then(|s| s.trim_start().strip_prefix(';'))
                .and_then(|s| s.split_once('\n').map(|(_, body)| body))
            {
                rows(scan, body, &columns, Format::Copy, known)?;
            }
        }
    }
    Ok(())
}
