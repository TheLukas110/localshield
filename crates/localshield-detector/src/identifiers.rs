//! Candidate extraction is bounded by the longest supported identifier.
//! Stop at the country-specific IBAN length even if prose immediately follows.

use crate::{Scan, numbers};
use localshield_core::{DetectorError, EntityType, SensitiveString};

// SWIFT IBAN Registry, SEPA countries and territories (26x26 uppercase LUT).
const IBAN_LEN_LUT: [u8; 676] = {
    let mut table = [0u8; 676];
    let entries: &[(&[u8; 2], u8)] = &[
        (b"NO", 15),
        (b"BE", 16),
        (b"DK", 18),
        (b"FI", 18),
        (b"FO", 18),
        (b"GL", 18),
        (b"NL", 18),
        (b"MK", 19),
        (b"SI", 19),
        (b"AT", 20),
        (b"EE", 20),
        (b"LT", 20),
        (b"LU", 20),
        (b"CH", 21),
        (b"HR", 21),
        (b"LI", 21),
        (b"LV", 21),
        (b"BG", 22),
        (b"DE", 22),
        (b"GB", 22),
        (b"IE", 22),
        (b"ME", 22),
        (b"RS", 22),
        (b"VA", 22),
        (b"GI", 23),
        (b"AD", 24),
        (b"CZ", 24),
        (b"ES", 24),
        (b"MD", 24),
        (b"RO", 24),
        (b"SE", 24),
        (b"SK", 24),
        (b"PT", 25),
        (b"IS", 26),
        (b"FR", 27),
        (b"GR", 27),
        (b"IT", 27),
        (b"MC", 27),
        (b"SM", 27),
        (b"AL", 28),
        (b"CY", 28),
        (b"HU", 28),
        (b"PL", 28),
        (b"MT", 31),
    ];
    let mut idx = 0;
    while idx < entries.len() {
        let (code, len) = entries[idx];
        let slot = (code[0] - b'A') as usize * 26 + (code[1] - b'A') as usize;
        table[slot] = len;
        idx += 1;
    }
    table
};

#[inline]
fn iban_len(code: &[u8]) -> Option<usize> {
    if code.len() != 2 || !code[0].is_ascii_uppercase() || !code[1].is_ascii_uppercase() {
        return None;
    }
    let len = IBAN_LEN_LUT[(code[0] - b'A') as usize * 26 + (code[1] - b'A') as usize];
    (len != 0).then_some(usize::from(len))
}

fn separator(c: char) -> bool {
    matches!(
        c,
        ' ' | '-' | '‐' | '‑' | '\t' | '\u{a0}' | '\u{202f}' | '\u{2009}'
    )
}

fn iban(text: &str, code: &[u8]) -> Option<(usize, SensitiveString)> {
    let len = iban_len(code)?;
    let mut compact = [0; 31];
    let mut chars = text
        .char_indices()
        .filter(|&(_, c)| !separator(c) && !matches!(c, '\r' | '\n'));
    let mut end = 0;
    for (index, slot) in compact[..len].iter_mut().enumerate() {
        let (offset, c) = chars.next()?;
        // A folded line may continue a complete group of four. Avoid
        // stitching together separate paragraphs or unrelated prose.
        let gap = &text[end..offset];
        if gap.contains(['\n', '\r'])
            && (index < 4 || index % 4 != 0 || gap.matches('\n').count() != 1)
        {
            return None;
        }
        // A coincidental MOD-97 match in prose must also fit the numeric
        // bank identifier. Swiss account fields can contain letters.
        let numeric = matches!(index, 2 | 3)
            || index >= 4 && matches!(code, b"AT" | b"DE" | b"ES" | b"SE")
            || (4..9).contains(&index) && code == b"CH";
        if !c.is_ascii_alphanumeric() || (numeric && !c.is_ascii_digit()) {
            return None;
        }
        *slot = c.to_ascii_uppercase() as u8;
        end = offset + 1;
    }
    let bytes = &compact[..len];
    let check = (bytes[2] - b'0') * 10 + bytes[3] - b'0';
    if !(2..=98).contains(&check) || text.as_bytes().get(end).is_some_and(u8::is_ascii_digit) {
        return None;
    }
    let mut rem = 0u32;
    for &b in bytes[4..].iter().chain(&bytes[..4]) {
        rem = if b.is_ascii_digit() {
            rem * 10 + u32::from(b - b'0')
        } else {
            rem * 100 + u32::from(b - b'A' + 10)
        } % 97;
    }
    (rem == 1).then(|| {
        (
            end,
            SensitiveString::new(bytes.iter().copied().map(char::from).collect::<String>()),
        )
    })
}

fn mod_11_10(d: &[u8]) -> bool {
    let mut product = 10;
    for &digit in &d[..d.len() - 1] {
        let sum = (product + digit - 1) % 10 + 1;
        product = 2 * sum % 11;
    }
    (11 - product) % 10 == d[d.len() - 1]
}

fn tax_id(d: &[u8]) -> bool {
    let mut counts = [0; 10];
    for &digit in &d[..10] {
        counts[usize::from(digit)] += 1;
    }
    d[0] != 0
        && counts.iter().filter(|&&c| c > 1).count() == 1
        && counts.iter().all(|&c| c <= 3)
        && !d[..10].windows(3).any(|w| w[0] == w[1] && w[1] == w[2])
        && mod_11_10(d)
}

fn weighted(d: &[u8], weights: &[u8]) -> u32 {
    d.iter()
        .zip(weights.iter().cycle())
        .map(|(&n, &w)| u32::from(n * w))
        .sum()
}

fn double(d: u8) -> u8 {
    if d >= 5 { d * 2 - 9 } else { d * 2 }
}

fn luhn(d: &[u8]) -> bool {
    d.iter().any(|&v| v != d[0])
        && d.iter()
            .rev()
            .enumerate()
            .map(|(i, &n)| if i % 2 == 0 { n } else { double(n) })
            .sum::<u8>()
            % 10
            == 0
}

fn vat(text: &str, prefix: &str) -> Option<(usize, SensitiveString)> {
    let count = if prefix == "ATU" { 8 } else { 9 };
    let mut digits = [0; 9];
    let mut tail = &text[prefix.len()..];
    for d in &mut digits[..count] {
        tail = tail.trim_start_matches(|c| separator(c) || c == '.');
        let b = *tail.as_bytes().first()?;
        if !b.is_ascii_digit() {
            return None;
        }
        *d = b - b'0';
        tail = &tail[1..];
    }
    if tail.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        return None;
    }
    let valid = match prefix {
        "DE" => digits[0] != 0 && mod_11_10(&digits),
        "ATU" => {
            let sum: u8 = digits[..7]
                .iter()
                .enumerate()
                .map(|(i, &n)| if i % 2 == 0 { n } else { double(n) })
                .sum();
            (96 - sum) % 10 == digits[7]
        }
        "CHE" => {
            let suffix = tail.trim_start_matches([' ', '\t', '\u{a0}']);
            for tag in ["MWST", "TVA", "IVA"] {
                if suffix
                    .get(..tag.len())
                    .is_some_and(|s| s.eq_ignore_ascii_case(tag))
                {
                    tail = &suffix[tag.len()..];
                    break;
                }
            }
            weighted(&digits, &[5, 4, 3, 2, 7, 6, 5, 4, 1]) % 11 == 0
        }
        _ => false,
    };
    valid.then(|| {
        let mut normalized = String::with_capacity(prefix.len() + count);
        normalized.push_str(prefix);
        normalized.extend(digits[..count].iter().map(|d| char::from(b'0' + d)));
        (text.len() - tail.len(), SensitiveString::new(normalized))
    })
}

// ELSTER Länder formats include NRW's FFF/BBBB/UUUP.
// Allow spaces around `/` (`143 / 123 / 45678`) only with explicit tax context.
fn tax_number(text: &str, before: &str) -> Option<(usize, String)> {
    let a_len = text.bytes().take(4).take_while(u8::is_ascii_digit).count();
    if !(2..=3).contains(&a_len) {
        return None;
    }
    let a = &text[..a_len];
    let after_a = &text[a_len..];
    let trimmed_a = after_a.trim_start_matches([' ', '\t']);
    let spaced = trimmed_a.len() != after_a.len();
    let after_slash1 = trimmed_a.strip_prefix('/')?;
    let before_b = after_slash1.trim_start_matches([' ', '\t']);
    let spaced = spaced || before_b.len() != after_slash1.len();
    let b_len = before_b
        .bytes()
        .take(5)
        .take_while(u8::is_ascii_digit)
        .count();
    let c_len = match (a_len, b_len) {
        (2 | 3, 3) => 5,
        (3, 4) => 4,
        _ => return None,
    };
    let b = &before_b[..b_len];
    let after_b = &before_b[b_len..];
    let trimmed_b = after_b.trim_start_matches([' ', '\t']);
    let spaced = spaced || trimmed_b.len() != after_b.len();
    let after_slash2 = trimmed_b.strip_prefix('/')?;
    let before_c = after_slash2.trim_start_matches([' ', '\t']);
    let spaced = spaced || before_c.len() != after_slash2.len();
    if spaced && !elster_context(before) {
        return None;
    }
    let c = before_c.get(..c_len)?;
    if !c.bytes().all(|b| b.is_ascii_digit())
        || before_c
            .as_bytes()
            .get(c_len)
            .is_some_and(u8::is_ascii_digit)
    {
        return None;
    }
    let span_len = text.len() - before_c.len() + c_len;
    let normalized = format!("{a}/{b}/{c}");
    Some((span_len, normalized))
}

fn elster_context(before: &str) -> bool {
    let start = before.char_indices().rev().nth(48).map_or(0, |(i, _)| i);
    before[start..]
        .split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '.' | '_'))
        .any(|word| {
            [
                "steuernummer",
                "steuernr",
                "steuer-nr",
                "steuer_nr",
                "st.-nr",
                "stnr",
                "st-nr",
                "st_nr",
                "elster",
            ]
            .iter()
            .any(|key| word.trim_end_matches('.').eq_ignore_ascii_case(key))
        })
}

fn iban_shape(text: &str, code: &[u8]) -> Option<usize> {
    let len = iban_len(code)?;
    let mut chars = text
        .char_indices()
        .filter(|&(_, c)| !separator(c) && !matches!(c, '\r' | '\n'));
    let mut end = 0;
    for index in 0..len {
        let (offset, c) = chars.next()?;
        let gap = &text[end..offset];
        if gap.contains(['\n', '\r'])
            && (index < 4 || index % 4 != 0 || gap.matches('\n').count() != 1)
        {
            return None;
        }
        let alpha_only = (4..8).contains(&index) && code == b"NL";
        let numeric = matches!(index, 2 | 3)
            || index >= 4 && matches!(code, b"AT" | b"DE" | b"ES" | b"SE")
            || (4..9).contains(&index) && code == b"CH"
            || index >= 8 && code == b"NL";
        if !c.is_ascii_alphanumeric()
            || (numeric && !c.is_ascii_digit())
            || (alpha_only && !c.is_ascii_alphabetic())
        {
            return None;
        }
        end = offset + 1;
    }
    (!text.as_bytes().get(end).is_some_and(u8::is_ascii_digit)).then_some(end)
}

// An invalid IBAN's BBAN or check+BBAN substring can accidentally satisfy
// Luhn, SVNR Mod-11, or phone patterns. Never reinterpret bytes inside an
// IBAN-shaped span as a different identifier when the IBAN check fails.
pub(crate) fn in_iban_shaped_span(text: &str, start: usize, end: usize) -> bool {
    let bytes = text.as_bytes();
    let min_i = start.saturating_sub(44);
    for i in min_i..start {
        if !text.is_char_boundary(i) || i + 2 >= bytes.len() {
            continue;
        }
        if i > 0 && bytes[i - 1].is_ascii_alphanumeric() {
            continue;
        }
        let (a, b) = (bytes[i], bytes[i + 1]);
        if !a.is_ascii_alphabetic()
            || !b.is_ascii_alphabetic()
            || bytes[i + 2].is_ascii_alphabetic()
        {
            continue;
        }
        let code = [a.to_ascii_uppercase(), b.to_ascii_uppercase()];
        if let Some(span_len) = iban_shape(&text[i..], &code) {
            if i + span_len >= end {
                return true;
            }
        }
    }
    false
}

fn identifier(d: &[u8], raw: &str, before: &str) -> Option<(EntityType, &'static str)> {
    let n = d.len();
    Some(match n {
        // Also recognize nonstandard grouping when DDMM is plausible.
        // Preserve the usual compact and 4+6 forms for substitute dates.
        10 if d[0] != 0
            && (raw.len() == 10
                || !raw.as_bytes()[4].is_ascii_digit()
                || (1..=31).contains(&(d[4] * 10 + d[5]))
                    && (1..=12).contains(&(d[6] * 10 + d[7])))
            && weighted(d, &[3, 7, 9, 0, 5, 8, 4, 2, 1, 6]) % 11 == u32::from(d[3]) =>
        {
            (EntityType::SvnrAt, "at.svnr")
        }
        11 if tax_id(d) => (EntityType::SteuerId, "de.tax_id"),
        13 if d.starts_with(&[7, 5, 6]) && weighted(d, &[1, 3]) % 10 == 0 => {
            (EntityType::AhvCh, "ch.ahv")
        }
        13 if raw.len() == 13 && elster_context(before) => (EntityType::Steuernummer, "de.elster"),
        // Never reinterpret a 13-digit Swiss AHV (`756...`) with a flipped check digit as a card.
        13..=19 if !raw.contains('.') && !(n == 13 && d.starts_with(&[7, 5, 6])) && luhn(d) => {
            (EntityType::CreditCard, "payment.luhn")
        }
        _ => return None,
    })
}

fn numeric(scan: &mut Scan<'_>, start: usize, column_end: &mut usize) -> Result<(), DetectorError> {
    // Fast-reject short numeric runs that can neither form a `tax_number` (needs `/`)
    // nor reach the minimum 10 digits required by any `identifier` (SVNR/TaxID/AHV/Card).
    let bytes = scan.text.as_bytes();
    let mut fast_digits = 0usize;
    let mut k = start;
    while k < bytes.len() && fast_digits < 10 {
        let b = bytes[k];
        if b.is_ascii_digit() {
            fast_digits += 1;
            k += 1;
        } else if matches!(b, b' ' | b'-' | b'\t' | b'.') {
            k += 1;
            while k < bytes.len() && matches!(bytes[k], b' ' | b'-' | b'\t' | b'.') {
                k += 1;
            }
            if k < bytes.len() {
                let nb = bytes[k];
                if nb.is_ascii_digit() {
                    continue;
                }
                if nb == b'/' || nb >= 0x80 {
                    fast_digits = 10;
                    break;
                }
            }
            break;
        } else if b == b'/' || b >= 0x80 {
            fast_digits = 10;
            break;
        } else {
            break;
        }
    }
    if fast_digits < 10 {
        return Ok(());
    }

    if numbers::in_date_run(scan.text, start) {
        return Ok(());
    }
    let text = &scan.text[start..];
    if let Some((len, normalized)) = tax_number(text, &scan.text[..start]) {
        scan.push(
            EntityType::Steuernummer,
            "de.tax_number",
            start,
            start + len,
            normalized,
        )?;
    }
    let mut digits = [0; 19];
    let mut n = 0;
    let mut end = 0;
    for (i, c) in text.char_indices() {
        if c.is_ascii_digit() {
            // Once a complete identifier has established the column edge,
            // no later suffix candidate may incorporate the next cell.
            if i > end && (start + end == *column_end || numbers::date_run(scan.text, start + i)) {
                break;
            }
            // Stop before a new compact identifier, or a group that
            // would exceed even the longest supported payment card.
            if n >= 10 && i > end {
                let next_group = text[i..]
                    .bytes()
                    .take(8)
                    .take_while(u8::is_ascii_digit)
                    .count();
                if next_group == 8 || n + next_group > digits.len() {
                    break;
                }
                if numbers::column_break(&text[..end], &text[end..i], &text[i..])
                    && identifier(&digits[..n], &text[..end], &scan.text[..start]).is_some()
                {
                    *column_end = start + end;
                    break;
                }
            }
            if n == digits.len() {
                return Ok(());
            }
            digits[n] = c as u8 - b'0';
            n += 1;
            end = i + 1;
        } else if !separator(c) && c != '.' {
            break;
        }
    }
    let d = &digits[..n];
    let raw = &text[..end];
    let Some(kind) = identifier(d, raw, &scan.text[..start]) else {
        return Ok(());
    };
    if numbers::radix_literal(scan.text, start, start + end)
        || in_iban_shaped_span(scan.text, start, start + end)
        || kind.0 == EntityType::SvnrAt
            && raw.contains('.')
            && crate::contacts::across_oid_arcs(scan.text, start, start + end)
    {
        return Ok(());
    }
    let value: String = d.iter().map(|v| char::from(b'0' + v)).collect();
    scan.push(kind.0, kind.1, start, start + end, value)
}

pub(super) fn scan(scan: &mut Scan<'_>) -> Result<(), DetectorError> {
    let bytes = scan.text.as_bytes();
    let len = bytes.len();
    let mut column_end = 0;
    for (i, &b) in bytes.iter().enumerate() {
        if b.is_ascii_digit() {
            if i == 0 || !bytes[i - 1].is_ascii_digit() {
                numeric(scan, i, &mut column_end)?;
            }
            continue;
        }
        if !b.is_ascii_alphabetic() || i + 2 >= len || !bytes[i + 1].is_ascii_alphabetic() {
            continue;
        }
        let code = [b.to_ascii_uppercase(), bytes[i + 1].to_ascii_uppercase()];
        let slot = (code[0] - b'A') as usize * 26 + (code[1] - b'A') as usize;
        // IBAN check digits (positions 2..4) must be ASCII digits after optional separators.
        if IBAN_LEN_LUT[slot] != 0 && !bytes[i + 2].is_ascii_alphabetic() {
            let mut k = i + 2;
            while k < len && matches!(bytes[k], b' ' | b'-' | b'\t' | b'\r' | b'\n') {
                k += 1;
            }
            if k < len && (bytes[k].is_ascii_digit() || bytes[k] >= 0x80) {
                if let Some((span_len, value)) = iban(&scan.text[i..], &code) {
                    scan.push(EntityType::Iban, "eu.iban", i, i + span_len, value)?;
                }
            }
        }
        let prefix = match &code {
            b"DE" => "DE",
            b"AT" if bytes[i + 2].eq_ignore_ascii_case(&b'U') => "ATU",
            b"CH" if bytes[i + 2].eq_ignore_ascii_case(&b'E') => "CHE",
            _ => continue,
        };
        let mut k = i + prefix.len();
        while k < len && matches!(bytes[k], b' ' | b'-' | b'\t' | b'.') {
            k += 1;
        }
        if k < len && (bytes[k].is_ascii_digit() || bytes[k] >= 0x80) {
            if let Some((span_len, value)) = vat(&scan.text[i..], prefix) {
                scan.push(EntityType::VatId, "dach.vat", i, i + span_len, value)?;
            }
        }
    }
    Ok(())
}
