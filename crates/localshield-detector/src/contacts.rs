use crate::{IpMode, Scan};
use localshield_core::{DetectorError, EntityType};
use std::net::IpAddr;

fn email(scan: &mut Scan<'_>, at: usize) -> Result<(), DetectorError> {
    let local = scan.text[..at]
        .rsplit(|c: char| !c.is_ascii_alphanumeric() && !".!#$%&*+-/?^_{|}~".contains(c))
        .next()
        .unwrap_or_default();
    let domain = scan.text[at + 1..]
        .split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '.' | '-'))
        .next()
        .unwrap_or_default()
        .trim_end_matches('.');
    let Some((_, tld)) = domain.rsplit_once('.') else {
        return Ok(());
    };
    if local.is_empty()
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || tld.len() < 2
        || !tld.bytes().all(|b| b.is_ascii_alphabetic())
        || domain
            .split('.')
            .any(|s| s.is_empty() || s.starts_with('-') || s.ends_with('-'))
    {
        return Ok(());
    }
    let start = at - local.len();
    let end = at + 1 + domain.len();
    let mut normalized = scan.text[start..end].to_owned();
    normalized[local.len() + 1..].make_ascii_lowercase();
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
        let candidate = if raw.contains('.') && !raw.contains("::") {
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
            if mode == IpMode::All || !excluded(ip) {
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
            count += 1;
            if count > 16 {
                return Ok(());
            }
            end = text.len() - tail.len() + i + 1;
        } else if !matches!(c, ' ' | '\u{a0}' | '\u{202f}' | '/' | '-' | '(' | ')') {
            break;
        }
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
        let context = ["tel", "telefon", "phone", "mobil", "fax"].iter().any(|s| {
            before
                .get(before.len().saturating_sub(s.len())..)
                .is_some_and(|v| v.eq_ignore_ascii_case(s))
        });
        let ambiguous =
            text.starts_with("01") && !matches!(text.as_bytes()[2], b'5'..=b'7') && count == end;
        let continuation = before.ends_with(|c: char| c.is_ascii_digit() || matches!(c, '-' | '/'));
        if !context && (ambiguous || continuation) {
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
