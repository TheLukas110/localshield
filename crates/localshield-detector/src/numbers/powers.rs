//! Fixed-width words of generated arithmetic tables sometimes satisfy Luhn
//! or SVNR checksums. Verify each row by exact integer arithmetic. Arbitrary
//! arrays, incomplete tables and changed rows stay visible.
mod scaled;
use std::ops::Range;

use localshield_core::EntityType;
use zeroize::Zeroizing;

use crate::Scan;

const MAX_WORDS: usize = 1024;

struct Row {
    width: u32,
    words: Zeroizing<Vec<u64>>,
    body: Range<usize>,
    next: usize,
}

fn number(input: &mut &str) -> Option<u64> {
    let count = input.bytes().take_while(u8::is_ascii_digit).count();
    if count > 1 && input.starts_with('0') {
        return None;
    }
    let n = input[..count].parse().ok()?;
    *input = input[count..].trim_start();
    Some(n)
}

fn declaration(text: &str, start: usize) -> Option<&str> {
    let tail = text[start..].split_once(' ')?.1.trim_start();
    if !tail.starts_with(|c: char| c == '_' || c.is_ascii_alphabetic()) {
        return None;
    }
    let rest = tail.trim_start_matches(|c: char| c == '_' || c.is_ascii_alphanumeric());
    rest.trim_start()
        .strip_prefix(':')?
        .trim_start()
        .strip_prefix('[')
}

fn row(text: &str, decl: &str) -> Option<Row> {
    let mut rest = decl.strip_prefix('u')?;
    let width = match number(&mut rest)? {
        32 => 32,
        64 => 64,
        _ => return None,
    };
    rest = rest.strip_prefix(';')?.trim_start();
    let len = usize::try_from(number(&mut rest)?).ok()?;
    if !(1..=MAX_WORDS).contains(&len) {
        return None;
    }
    rest = rest
        .strip_prefix(']')?
        .trim_start()
        .strip_prefix('=')?
        .trim_start()
        .strip_prefix('[')?
        .trim_start();
    let begin = text.len() - rest.len();
    let mut words = Zeroizing::new(Vec::with_capacity(len));
    for i in 0..len {
        if i > 0 {
            rest = rest.strip_prefix(',')?.trim_start();
        }
        let word = number(&mut rest)?;
        if width == 32 && word > u64::from(u32::MAX) {
            return None;
        }
        words.push(word);
    }
    let body = begin..text.len() - rest.len();
    rest = rest
        .strip_prefix(',')
        .unwrap_or(rest)
        .trim_start()
        .strip_prefix(']')?
        .trim_start()
        .strip_prefix(';')?
        .trim_start();
    Some(Row {
        width,
        words,
        body,
        next: text.len() - rest.len(),
    })
}

fn is_square(prev: &Row, next: &Row) -> bool {
    let n = prev.words.len();
    if prev.width != next.width || !(2 * n - 1..=2 * n).contains(&next.words.len()) {
        return false;
    }
    // Inputs and carry fit in one word. u128 holds (B-1)^2 + 2*(B-1)
    // even for base B = 2^64. Only already proven rows are multiplied.
    let mask = (1u128 << prev.width) - 1;
    let mut product = vec![0u64; 2 * n];
    for (i, &x) in prev.words.iter().enumerate() {
        let mut carry = 0;
        for (j, &y) in prev.words.iter().enumerate() {
            let v = u128::from(x) * u128::from(y) + u128::from(product[i + j]) + carry;
            product[i + j] = (v & mask) as u64;
            carry = v >> prev.width;
        }
        product[i + n] = carry as u64;
    }
    if product.last() == Some(&0) {
        product.pop();
    }
    product == *next.words
}

// Single-word tables use multiplication by a fixed small base instead of
// repeated squaring. Verify every element including the seed and the tail.
fn geometric(words: &[u64]) -> bool {
    let [1, base @ 2..=16, _, ..] = words else {
        return false;
    };
    words
        .windows(2)
        .all(|pair| pair[0].checked_mul(*base) == Some(pair[1]))
}

pub(in crate::numbers) fn filter(scan: &mut Scan<'_>) {
    let collision = |kind: &EntityType| matches!(kind, EntityType::SvnrAt | EntityType::CreditCard);
    if !scan.findings.iter().any(|f| collision(&f.entity_type))
        || !(scan.text.contains("[u") || scan.text.contains("[(u64, u64)"))
    {
        return;
    }
    let mut verified = Vec::new();
    let mut previous: Option<Row> = None;
    let declarations = scan
        .text
        .match_indices("const ")
        .chain(scan.text.match_indices("static "));
    for (start, _) in declarations {
        let Some(decl) = declaration(scan.text, start) else {
            continue;
        };
        if let Some(size) = decl.strip_prefix("(u64, u64);") {
            if let Some(range) = scaled::verified(scan.text, start, size) {
                verified.push(range);
            }
            continue;
        }
        let Some(current) = row(scan.text, decl) else {
            continue;
        };
        if geometric(&current.words) {
            verified.push(current.body);
            previous = None;
            continue;
        }
        if previous
            .as_ref()
            .is_some_and(|p| p.next == start && is_square(p, &current))
        {
            verified.push(current.body.clone());
        } else if !matches!(current.words.as_slice(), [2..=16]) {
            previous = None;
            continue;
        }
        previous = Some(current);
    }
    super::retain_unverified(scan, verified, collision);
}
