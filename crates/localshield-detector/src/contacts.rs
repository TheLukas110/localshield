use crate::{IpMode, Scan, numbers};
use localshield_core::{DetectorError, EntityType};
use std::net::IpAddr;

// Quoted local parts can contain spaces and escaped double quotes.
fn mailbox<'a>(before: &'a str, after: &str) -> &'a str {
    if let Some(head) = before.strip_suffix('"') {
        for (i, c) in head.char_indices().rev() {
            if matches!(c, '\n' | '\r') {
                break;
            }
            if c == '"'
                && head.as_bytes()[..i]
                    .iter()
                    .rev()
                    .take_while(|&&b| b == b'\\')
                    .count()
                    % 2
                    == 0
            {
                return &before[i..];
            }
        }
        return "";
    }
    let mut local = before
        .rsplit(|c: char| {
            !c.is_alphanumeric()
                && !matches!(c, '\u{300}'..='\u{36f}')
                && !".!#$%&*+-/?^_{|}~'=".contains(c)
        })
        .next()
        .unwrap_or_default();
    if let Some((head, tail)) = local.rsplit_once('/') {
        if head.starts_with('/') || head.is_empty() || after.starts_with('/') {
            local = tail;
        }
    }
    if after.starts_with('|') {
        local = local.rsplit('|').next().unwrap_or_default();
    }
    if let Some((key, value)) = local.split_once('=') {
        if value.starts_with('\'')
            || ["email", "mail", "user", "username", "login", "to", "from"]
                .iter()
                .any(|label| key.eq_ignore_ascii_case(label))
        {
            local = value;
        }
    }
    for mark in ["**", "__", "*", "'", "~"] {
        if after.starts_with(mark) {
            if let Some(inner) = local.strip_prefix(mark) {
                return inner;
            }
        }
    }
    local
}

fn email(scan: &mut Scan<'_>, at: usize) -> Result<(), DetectorError> {
    let domain = scan.text[at + 1..]
        .split(|c: char| !c.is_alphanumeric() && !matches!(c, '.' | '-' | '\u{300}'..='\u{36f}'))
        .next()
        .unwrap_or_default()
        .trim_end_matches('.');
    let Some((_, tld)) = domain.rsplit_once('.') else {
        return Ok(());
    };
    let end = at + 1 + domain.len();
    let local = mailbox(&scan.text[..at], &scan.text[end..]);
    if local.is_empty()
        || local == "\"\""
        || local.starts_with('.')
        || local.ends_with('.')
        || !local.starts_with('"') && local.contains("..")
        || tld.chars().count() < 2
        || !tld.chars().all(char::is_alphabetic)
        || domain
            .split('.')
            .any(|s| s.is_empty() || s.starts_with('-') || s.ends_with('-'))
    {
        return Ok(());
    }
    let start = at - local.len();
    let mut normalized = String::with_capacity(end - start);
    normalized.push_str(local);
    normalized.push('@');
    normalized.extend(domain.chars().flat_map(char::to_lowercase));
    scan.push(EntityType::Email, "contact.email", start, end, normalized)
}

fn excluded(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v) => {
            v.is_loopback()
                || v.is_private()
                || v.is_link_local()
                || v.is_documentation()
                || v.is_unspecified()
        }
        IpAddr::V6(v) => {
            v.is_loopback()
                || v.is_unspecified()
                || v.is_unique_local()
                || v.is_unicast_link_local()
                || v.segments()[..2] == [0x2001, 0xdb8]
        }
    }
}

mod paths;
pub(crate) use paths::{across_oid_arcs, typed_oid};

fn addresses(scan: &mut Scan<'_>, mode: IpMode) -> Result<(), DetectorError> {
    let mut offset = 0;
    let delimiter = |c: char| !c.is_ascii_hexdigit() && !matches!(c, ':' | '.');
    for piece in scan.text.split_inclusive(delimiter) {
        let token = piece.trim_end_matches(delimiter);
        let start = offset;
        offset += piece.len();
        if token.len() < 2 || !token.contains(['.', ':']) {
            continue;
        }
        let raw = token.trim_end_matches('.');
        // A port is outside the IPv4 span. Brackets already delimit IPv6.
        let candidate = if let Some(skip) = paths::compact_label(scan.text, start, raw) {
            (skip, &raw[skip..])
        } else if raw.contains('.') && !raw.contains("::") {
            let (before, after) = raw.split_once('.').unwrap_or_default();
            let prefix = before.rsplit(':').next().unwrap_or_default();
            let start = before.len() - prefix.len();
            let end = before.len() + 1 + after.find(':').unwrap_or(after.len());
            (start, &raw[start..end])
        } else {
            (0, raw)
        };
        let (skip, raw) = candidate;
        let left = &scan.text[..start + skip];
        let right = &scan.text[start + skip + raw.len()..];
        if left.ends_with(char::is_alphanumeric) || right.starts_with(char::is_alphanumeric) {
            continue;
        }
        if let Ok(ip) = raw.parse::<IpAddr>() {
            if (mode == IpMode::All || !excluded(ip)) && !paths::source_reference(left, raw, right)
            {
                scan.push(
                    EntityType::IpAddress,
                    "contact.ip",
                    start + skip,
                    start + skip + raw.len(),
                    ip.to_string(),
                )?;
            }
        }
    }
    Ok(())
}

fn phone(scan: &mut Scan<'_>, start: usize) -> Result<(), DetectorError> {
    if numbers::in_date_run(scan.text, start) {
        return Ok(());
    }
    let text = &scan.text[start..];
    let international = text.starts_with('+') || text.starts_with("00");
    let mut tail = text;
    if international {
        tail = &text[if text.starts_with('+') { 1 } else { 2 }..];
        if !matches!(tail.get(..2), Some("49" | "43" | "41")) {
            return Ok(());
        }
    }
    let mut count = 0;
    let mut end = 0;
    for (i, c) in tail.char_indices() {
        if c.is_ascii_digit() {
            let position = text.len() - tail.len() + i;
            if position > end
                && (numbers::date_run(scan.text, start + position)
                    || count >= if international { 9 } else { 8 }
                        && numbers::column_break(
                            &text[..end],
                            &text[end..position],
                            &text[position..],
                        ))
            {
                break;
            }
            count += 1;
            if count > 16 {
                return Ok(());
            }
            end = text.len() - tail.len() + i + 1;
        } else if !(international
            && c == '.'
            && tail.as_bytes().get(i + 1).is_some_and(u8::is_ascii_digit))
            && !matches!(
                c,
                ' ' | '\u{2009}' | '\t' | '\u{a0}' | '\u{202f}' | '/' | '-' | '(' | ')'
            )
        {
            break;
        }
    }
    if count < 8 || numbers::radix_literal(scan.text, start, start + end) {
        return Ok(());
    }
    let digits = if international {
        let national = tail[2..]
            .chars()
            .filter(char::is_ascii_digit)
            .take(count - 2);
        let trunk_zero = national.clone().next() == Some('0');
        if !(9..=15).contains(&(count - usize::from(trunk_zero))) {
            return Ok(());
        }
        let mut value = String::with_capacity(16);
        value.push('+');
        value.push_str(&tail[..2]);
        value.extend(national.skip(usize::from(trunk_zero)));
        value
    } else {
        if !(8..=13).contains(&count) {
            return Ok(());
        }
        let before = scan.text[..start].trim_end_matches([' ', ':', '.', '(']);
        // A byte-table ruler has all ten column indices, in order, and
        // repeated spaces between columns. Other comment numbers are data.
        let raw = &text[..end];
        if before.ends_with("//")
            && raw.contains("  ")
            && raw
                .split_ascii_whitespace()
                .eq(["0", "1", "2", "3", "4", "5", "6", "7", "8", "9"])
        {
            return Ok(());
        }
        let context = ["tel", "telefon", "phone", "mobil", "fax"].iter().any(|s| {
            before
                .get(before.len().saturating_sub(s.len())..)
                .is_some_and(|v| v.eq_ignore_ascii_case(s))
        });
        let ambiguous =
            text.starts_with("01") && !matches!(text.as_bytes()[2], b'5'..=b'7') && count == end;
        let continuation = before.ends_with(|c: char| c.is_ascii_digit())
            || before
                .strip_suffix(['-', '/'])
                .is_some_and(|s| s.trim_end().ends_with(|c: char| c.is_ascii_digit()));
        if !context && (ambiguous || continuation && !numbers::after_date_run(scan.text, start)) {
            return Ok(());
        }
        let mut value = String::with_capacity(count);
        value.extend(text[..end].chars().filter(char::is_ascii_digit));
        value
    };
    scan.push(
        EntityType::Phone,
        "contact.dach_phone",
        start,
        start + end,
        digits,
    )
}

pub(super) fn scan(scan: &mut Scan<'_>, mode: IpMode) -> Result<(), DetectorError> {
    let bytes = scan.text.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'@' => email(scan, i)?,
            b'+' | b'0' if i == 0 || !bytes[i - 1].is_ascii_digit() => phone(scan, i)?,
            _ => {}
        }
    }
    if mode != IpMode::Disabled {
        addresses(scan, mode)?;
    }
    Ok(())
}
