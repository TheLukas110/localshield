//! Numeric validators can join independent columns and accidentally find
//! valid check digits. Verify whole generated rows before discarding only
//! phone / identifier matches contained in their numeric source ranges.

use super::decimal;
use crate::Scan;
use localshield_core::EntityType;
use std::ops::Range;

fn counted_indices(line: &str) -> bool {
    let Some((count, row)) = line.split_once("=>") else {
        return false;
    };
    let Some(count @ 8..=4096) = decimal(count.trim_end()) else {
        return false;
    };
    let Some(indices) = row
        .trim()
        .trim_end_matches([',', ';'])
        .strip_prefix('(')
        .and_then(|v| v.strip_suffix(')'))
    else {
        return false;
    };
    indices
        .split_ascii_whitespace()
        .map(decimal)
        .eq((0..count).map(Some))
}

// Require all hexadecimal column labels. Only the exact repeated prefix
// of the next row is part of the ruler, never an adjacent telephone number.
fn ruler(line: &str) -> Option<usize> {
    let mut rest = line;
    let mut end = None;
    for (i, symbol) in b"0123456789abcdef0123456789".iter().enumerate() {
        let start = rest.trim_start();
        let token = start.split_ascii_whitespace().next().unwrap_or_default();
        if !token.as_bytes().eq_ignore_ascii_case(&[*symbol]) {
            break;
        }
        rest = &start[token.len()..];
        if i == 15 || i == 25 {
            end = Some(line.len() - rest.len());
        }
    }
    end
}

// Verify the entire numbered macro, including its closing brace. An
// interrupted sequence, an opaque argument or a single changed item fails.
fn macro_indices(line: &str, rest: &str) -> Option<usize> {
    let name = line.strip_suffix('{')?.trim_end().strip_suffix('!')?;
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_') {
        return None;
    }
    let mut input = rest;
    for n in 1..=100 {
        input = input.trim_start();
        if input.starts_with('}') && n > 10 {
            return Some(rest.len() - input.len());
        }
        let value = input.split_ascii_whitespace().next()?;
        if value.len() != 2
            || !value.bytes().all(|b| b.is_ascii_digit())
            || value.parse::<u8>().ok()? != n
        {
            return None;
        }
        input = &input[2..];
    }
    None
}

fn diagram(body: &str, next: &str) -> bool {
    let border = next
        .lines()
        .next()
        .unwrap_or_default()
        .trim()
        .trim_start_matches('/')
        .trim_start_matches('!')
        .trim_start();
    let Some(cells) = border.strip_prefix('+') else {
        return false;
    };
    let n = cells.len() / 2;
    matches!(n, 16 | 32 | 64 | 128)
        && cells.as_bytes().chunks(2).all(|s| s == b"-+")
        && body
            .split_ascii_whitespace()
            .map(str::as_bytes)
            .eq((0..n).map(|k| &b"0123456789"[k % 10..k % 10 + 1]))
}

fn bit_columns(line: &str) -> bool {
    let Some((label, cells)) = line.split_once('=') else {
        return false;
    };
    let mut label = label.trim_end().bytes();
    if !label.next().is_some_and(|b| b.is_ascii_uppercase())
        || !label.all(|b| b.is_ascii_digit())
        || !cells.trim().contains("  ")
    {
        return false;
    }
    let mut byte = false;
    let mut count = 0;
    for cell in cells.split_ascii_whitespace() {
        if !matches!(cell.len(), 1 | 8) || !cell.bytes().all(|b| matches!(b, b'0' | b'1')) {
            return false;
        }
        byte |= cell.len() == 8;
        count += 1;
    }
    byte && count >= 4
}

// A SIMD diagram elides the middle bytes of each lane: last, penultimate,
// first. Verify both the lane width and the ordering. An aligned column of
// unrelated decimal groups can still be a phone number or a payment card.
fn index_columns(line: &str) -> bool {
    let Some((label @ ("byte" | "offset" | "buckets"), cells)) = line.split_once(':') else {
        return false;
    };
    if !cells.trim().contains("  ") {
        return false;
    }
    let mut cells = cells.split_ascii_whitespace();
    let mut columns = [""; 6];
    for column in &mut columns {
        let Some(cell) = cells.next() else {
            return false;
        };
        *column = cell;
    }
    if cells.next().is_some() {
        return false;
    }
    if label == "buckets" {
        let ranges = columns.map(|c| {
            let (lo, hi) = c.split_once('-')?;
            Some((decimal(lo)?, decimal(hi)?))
        });
        return [8, 16, 32, 64].into_iter().any(|w| {
            ranges[..3] == [Some((w, 2 * w - 1)); 3] && ranges[3..] == [Some((0, w - 1)); 3]
        });
    }
    let indices = columns.map(decimal);
    [8, 16, 32, 64].into_iter().any(|w| {
        let base = if label == "byte" { w } else { 0 };
        indices == [base + w - 1, base + w - 2, base, w - 1, w - 2, 0].map(Some)
    })
}

// Two different, single-bit constants belonging to the same family. An
// arbitrary integer constant, or even a lone mask, still gets checked.
fn flag(line: &str) -> Option<(&str, &str, u32)> {
    let line = line
        .strip_prefix("pub ")
        .unwrap_or(line)
        .strip_prefix("const ")?;
    let (name, rhs) = line.split_once(':')?;
    let (family, _) = name.split_once('_')?;
    if family.is_empty()
        || !family.bytes().all(|b| b.is_ascii_uppercase())
        || super::bindings::data_name(name)
        || !name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        || !name
            .split('_')
            .any(|w| matches!(w, "MASK" | "FLAG" | "BIT" | "READ" | "WRITE" | "EXECUTE"))
    {
        return None;
    }
    let (ty, value) = rhs.split_once('=')?;
    let n = decimal(value.trim().strip_suffix(';')?)?;
    if !n.is_power_of_two()
        || !matches!(ty.trim(), "u32" | "i32")
        || ty.trim() == "i32" && n > i32::MAX as u32
    {
        return None;
    }
    Some((family, name, n))
}

// A formatting assertion provides explicit provenance for an otherwise
// ambiguous all-hex string. Standalone strings do not have this provenance.
fn expected_hex(text: &str, at: usize) -> Option<Range<usize>> {
    let start = (at.saturating_sub(256)..=at).find(|&at| text.is_char_boundary(at))?;
    let (before, expr) = text[start..at].rsplit_once("format!(\"{")?;
    let before = before.strip_suffix("std::").unwrap_or(before).trim_end();
    if expr.contains(['"', '\n', '}']) || !before.ends_with("assert_eq!(") {
        return None;
    }
    let rest = text[at..]
        .strip_prefix(":x?}\"),")?
        .trim_start()
        .strip_prefix('"')?;
    let (hex, _) = rest.split_once('"')?;
    if hex.len() >= 32
        && hex.len() % 2 == 0
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
        && hex.bytes().any(|b| b.is_ascii_alphabetic())
    {
        let start = text.len() - rest.len();
        return Some(start..start + hex.len());
    }
    None
}

fn labeled_indices(line: &str) -> bool {
    let Some((label, rest)) = line.split_once(':') else {
        return false;
    };
    if !matches!(
        label.trim().to_ascii_lowercase().as_str(),
        "indices" | "indexes" | "columns" | "positions"
    ) {
        return false;
    }
    let items: Vec<_> = rest.split_ascii_whitespace().collect();
    items.len() >= 8
        && items
            .iter()
            .copied()
            .map(decimal)
            .eq((0..items.len() as u32).map(Some))
}

fn ranges(text: &str) -> Vec<Range<usize>> {
    let mut verified = Vec::new();
    let mut base = 0;
    let mut previous = None;
    for raw in text.split_inclusive('\n') {
        let start = base;
        base += raw.len();
        let line = raw.trim();
        let comment = line.starts_with("//");
        let body = if comment {
            line.trim_start_matches('/')
                .trim_start_matches('!')
                .trim_start()
        } else {
            line
        };
        if let Some((family, name, mask)) = flag(line) {
            // Only the literal after '=' is explained by the other mask.
            let end = start + raw.trim_end().len() - 1;
            let literal = end - (mask.ilog10() as usize + 1)..end;
            if let Some((other, label, value, range)) = previous.take() {
                if family == other && label != name && mask != value {
                    verified.push(range);
                    verified.push(literal.clone());
                }
            }
            previous = Some((family, name, mask, literal));
            continue;
        }
        previous = None;
        if let Some(len) = macro_indices(line, &text[base..]) {
            verified.push(base..base + len);
        } else if counted_indices(body)
            || bit_columns(body)
            || index_columns(body)
            || labeled_indices(body)
        {
            verified.push(start..base);
        } else if comment && body.starts_with('0') {
            if diagram(body, &text[base..]) {
                verified.push(start..base);
            } else if let Some(end) = ruler(body) {
                let offset = start + raw.trim_end().len() - body.len();
                verified.push(offset..offset + end);
            }
        }
        for (at, _) in raw.match_indices(":x?}\"),") {
            if let Some(range) = expected_hex(text, start + at) {
                verified.push(range);
            }
        }
    }
    verified
}

pub(super) fn filter(scan: &mut Scan<'_>) {
    let possible = |kind: &EntityType| {
        matches!(
            kind,
            EntityType::Phone
                | EntityType::CreditCard
                | EntityType::SvnrAt
                | EntityType::SteuerId
                | EntityType::AhvCh
        )
    };
    if !scan.findings.iter().any(|f| possible(&f.entity_type)) {
        return;
    }
    super::retain_unverified(scan, ranges(scan.text), possible);
}
