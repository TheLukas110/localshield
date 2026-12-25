//! Local boundaries shared by phone and numeric identifier extraction.
//! None of these recognizers changes the text seen by any other detector.

mod bindings;
pub(crate) use bindings::platform_sequence;
mod powers;
mod tables;

use localshield_core::{EntityType, ScalarKind};
use std::ops::Range;

/// Classify a direct JSON field without carrying untrusted key bytes into
/// the scalar scan. Numeric exceptions apply only to unquoted integers.
pub fn scalar_kind(key: &str, quoted: bool) -> Option<ScalarKind> {
    if !key
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
    {
        return None;
    }
    if quoted {
        return is_version_key(key).then_some(ScalarKind::Version);
    }
    bindings::numeric_kind(key)
}

// Require a distinct word in snake_case, kebab-case or camelCase.
// A coincidental suffix such as "conversion" is not version metadata.
pub(crate) fn is_version_key(key: &str) -> bool {
    let Some((head, tail)) = key.split_at_checked(key.len().saturating_sub("version".len())) else {
        return false;
    };
    tail.eq_ignore_ascii_case("version")
        && (head.is_empty()
            || head.ends_with(['_', '-'])
            || tail.starts_with('V') && head.ends_with(|c: char| c.is_ascii_lowercase()))
}

pub(super) fn scalar_matches(context: ScalarKind, raw: &str, kind: &EntityType) -> bool {
    match context {
        ScalarKind::Version => {
            *kind == EntityType::IpAddress && raw.parse::<std::net::Ipv4Addr>().is_ok()
        }
        _ => bindings::numeric_value(context, raw, kind),
    }
}

fn decimal(s: &str) -> Option<u32> {
    if (s.starts_with('0') && s.len() > 1) || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn retain_unverified(
    scan: &mut crate::Scan<'_>,
    mut verified: Vec<Range<usize>>,
    eligible: fn(&EntityType) -> bool,
) {
    if verified.is_empty() {
        return;
    }
    verified.sort_unstable_by_key(|r| r.end);
    scan.findings.retain(|f| {
        if !eligible(&f.entity_type) {
            return true;
        }
        let i = verified.partition_point(|r| r.end <= f.span.start());
        !verified
            .get(i)
            .is_some_and(|r| r.start <= f.span.start() && f.span.end() <= r.end)
    });
}

pub(super) fn filter_source_literals(scan: &mut crate::Scan<'_>) {
    bindings::filter(scan);
    powers::filter(scan);
    tables::filter(scan);
}

/// Only suppress digits wholly contained in a well-formed, base-prefixed
/// integer. A preceding 'x', a nearby mask or a partial match is insufficient.
pub(super) fn radix_literal(text: &str, start: usize, end: usize) -> bool {
    let bytes = text.as_bytes();
    if !bytes[start..end].iter().all(u8::is_ascii_digit) {
        return false;
    }
    let word = |&&b: &&u8| b.is_ascii_alphanumeric() || b == b'_';
    let left = bytes[..start]
        .iter()
        .rev()
        .take(256)
        .take_while(word)
        .count();
    let right = bytes[end..].iter().take(256).take_while(word).count();
    if left < 2 || left == 256 || right == 256 {
        return false;
    }
    let raw = &bytes[start - left..end + right];
    let [b'0', base, rest @ ..] = raw else {
        return false;
    };
    let radix = match base {
        b'x' | b'X' => 16,
        b'o' | b'O' => 8,
        b'b' | b'B' => 2,
        _ => return false,
    };
    let digits = rest
        .iter()
        .take_while(|&&b| b == b'_' || char::from(b).is_digit(radix))
        .count();
    digits + 2 >= left + end - start && integer_suffix(&rest[digits..])
}

// Rust, C-family and JS literals. Both the numeric and credential scanners
// need the same boundary, even when they take different actions.
pub(super) fn integer_suffix(suffix: &[u8]) -> bool {
    matches!(
        suffix,
        b"" | b"u8"
            | b"u16"
            | b"u32"
            | b"u64"
            | b"u128"
            | b"usize"
            | b"i8"
            | b"i16"
            | b"i32"
            | b"i64"
            | b"i128"
            | b"isize"
            | b"u"
            | b"U"
            | b"L"
            | b"LL"
            | b"UL"
            | b"ULL"
            | b"n"
    )
}

fn date(bytes: &[u8]) -> bool {
    let Some([a, b, c, d, b'-', m, n, b'-', p, q]) = bytes.get(..10) else {
        return false;
    };
    if ![a, b, c, d, m, n, p, q].into_iter().all(u8::is_ascii_digit)
        || bytes.get(10).is_some_and(u8::is_ascii_digit)
    {
        return false;
    }
    let two = |x: &u8, y: &u8| (x - b'0') * 10 + (y - b'0');
    let year = u16::from(two(a, b)) * 100 + u16::from(two(c, d));
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let last = match two(m, n) {
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        4 | 6 | 9 | 11 => 30,
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        _ => return false,
    };
    year != 0 && (1..=last).contains(&two(p, q))
}

fn previous_date(before: &str) -> bool {
    let trimmed = before.trim_end();
    trimmed.len() < before.len()
        && trimmed.len() >= 10
        && date(&trimmed.as_bytes()[trimmed.len() - 10..])
}

// Consecutive ISO dates often satisfy Luhn by chance, especially if a
// candidate starts in the middle of one date or ends inside the next.
pub(super) fn date_run(text: &str, start: usize) -> bool {
    if !date(&text.as_bytes()[start..]) {
        return false;
    }
    let rest = &text[start + 10..];
    let next = rest.trim_start();
    next.len() < rest.len() && date(next.as_bytes()) || previous_date(&text[..start])
}

pub(super) fn in_date_run(text: &str, start: usize) -> bool {
    date_run(text, start)
        || (text[..start].ends_with('-')
            && [5, 8]
                .into_iter()
                .any(|offset| start.checked_sub(offset).is_some_and(|i| date_run(text, i))))
}

pub(super) fn after_date_run(text: &str, start: usize) -> bool {
    let before = &text[..start];
    previous_date(before) && date_run(text, before.trim_end().len() - 10)
}

fn has_unit(next: &str) -> bool {
    let rest = next.trim_start_matches(|c: char| c.is_ascii_digit() || matches!(c, '.' | ','));
    if rest.len() == next.len() {
        return false;
    }
    let unit = rest.trim_start_matches([' ', '\t']);
    unit.starts_with(['€', '$', '£', '%'])
        || unit.split_whitespace().next().is_some_and(|s| {
            matches!(
                s.trim_end_matches(['.', ',', ';', ')']),
                "EUR" | "CHF" | "GBP" | "USD" | "kg" | "g" | "km" | "m" | "Stk" | "Stk."
            )
        })
}

fn expiry_date(next: &str) -> bool {
    let bytes = next.as_bytes();
    if bytes.len() < 5
        || bytes[2] != b'/'
        || !bytes[0].is_ascii_digit()
        || !bytes[1].is_ascii_digit()
    {
        return false;
    }
    let month = (bytes[0] - b'0') * 10 + (bytes[1] - b'0');
    if !(1..=12).contains(&month) {
        return false;
    }
    let year_len = bytes[3..].iter().take_while(|b| b.is_ascii_digit()).count();
    matches!(year_len, 2 | 4) && bytes.get(3 + year_len) != Some(&b'/')
}

fn standalone_year(next: &str) -> bool {
    let len = next.bytes().take_while(u8::is_ascii_digit).count();
    if len != 4 {
        return false;
    }
    let Ok(year) = next[..4].parse::<u16>() else {
        return false;
    };
    if !(1900..=2099).contains(&year) {
        return false;
    }
    let rest = &next[4..];
    let trimmed = rest.trim_start_matches([' ', '\t', '-', '.']);
    trimmed.len() == rest.len() || !trimmed.starts_with(|c: char| c.is_ascii_digit())
}

// A period followed by whitespace ends a sentence. An isolated tab or
// widened space can start a table cell. Even a single space separates a
// complete identifier from an amount/unit, expiry date, year, or after a
// different internal separator (such as '.' or '-').
pub(super) fn column_break(prefix: &str, gap: &str, next: &str) -> bool {
    if gap.starts_with('.') && gap[1..].starts_with(char::is_whitespace) {
        return true;
    }
    if has_unit(next) || expiry_date(next) || standalone_year(next) {
        return true;
    }
    if gap.contains('\t') || gap.contains("  ") {
        return !prefix.contains(gap);
    }
    gap == " " && !prefix.contains(' ') && prefix.contains(['.', '-'])
}
