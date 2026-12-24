//! Decimal-to-binary conversion uses 125 significant bits of 5^k or its
//! reciprocal, stored as two little-endian u64 words. Prove the complete
//! table independently of its name, library, or file extension.
use super::number;
use std::ops::Range;

// 5^384 has 892 bits. A reciprocal starting at 2^1024 therefore retains
// more than 125 significant bits throughout the supported range.
const MAX_EXPONENT: usize = 384;
const PRECISION: usize = 125;

struct Power {
    inverse: bool,
    words: [u64; 17],
}

impl Power {
    fn seed(value: u128) -> Option<Self> {
        let inverse = match value {
            v if v == 1 << (PRECISION - 1) => false,
            v if v == (1 << PRECISION) + 1 => true,
            _ => return None,
        };
        let mut words = [0; 17];
        words[if inverse { 16 } else { 0 }] = 1;
        Some(Self { inverse, words })
    }

    fn advance(&mut self, step: usize) {
        for _ in 0..step {
            let mut carry = 0u128;
            if self.inverse {
                // floor(floor(x/a)/b) = floor(x/(ab)) for positive integers.
                for word in self.words.iter_mut().rev() {
                    let dividend = (carry << 64) | u128::from(*word);
                    *word = (dividend / 5) as u64;
                    carry = dividend % 5;
                }
            } else {
                for word in &mut self.words {
                    let product = u128::from(*word) * 5 + carry;
                    *word = product as u64;
                    carry = product >> 64;
                }
            }
        }
    }

    fn coefficient(&self) -> Option<u128> {
        let high = self.words.iter().rposition(|&n| n != 0)?;
        let width = 64 * (high + 1) - self.words[high].leading_zeros() as usize;
        let mut value = 0;
        for index in (width.saturating_sub(PRECISION)..width).rev() {
            let bit = self.words[index / 64] >> (index % 64) & 1;
            value = (value << 1) | u128::from(bit);
        }
        // Positive powers are rounded down, reciprocals up.
        Some((value << PRECISION.saturating_sub(width)) + u128::from(self.inverse))
    }
}

fn length_matches(before: &str, size: &str, count: usize) -> bool {
    if let Some(n) = super::super::decimal(size) {
        return n as usize == count;
    }
    if size.len() > 128
        || !size.starts_with(|c: char| c.is_ascii_uppercase())
        || !size
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return false;
    }
    let declaration = format!("const {size}: usize = {count};");
    before
        .lines()
        .rev()
        .take(512)
        .any(|line| line.trim() == declaration)
}

pub(super) fn verified(text: &str, start: usize, decl: &str) -> Option<Range<usize>> {
    let (size, init) = decl.split_once(']')?;
    let input = init
        .trim_start()
        .strip_prefix('=')?
        .trim_start()
        .strip_prefix('[')?;
    let mut rest = input.trim_start();
    let mut step = 1;
    let mut power: Option<Power> = None;
    for i in 0..=MAX_EXPONENT {
        if i * step > MAX_EXPONENT {
            return None;
        }
        rest = rest.strip_prefix('(')?.trim_start();
        let lo = number(&mut rest)?;
        rest = rest.strip_prefix(',')?.trim_start();
        let hi = number(&mut rest)?;
        rest = rest.strip_prefix(')')?.trim_start();
        let value = u128::from(lo) | (u128::from(hi) << 64);
        if let Some(current) = &mut power {
            current.advance(step);
            if i == 1 && current.coefficient()? != value {
                // Compact tables store every 26th coefficient.
                step = 26;
                current.advance(step - 1);
            }
            if current.coefficient()? != value {
                return None;
            }
        } else {
            power = Some(Power::seed(value)?);
        }
        let comma = rest.strip_prefix(',');
        rest = comma.unwrap_or(rest).trim_start();
        if let Some(after) = rest.strip_prefix(']') {
            if i < 2
                || !after.trim_start().starts_with(';')
                || !length_matches(&text[..start], size.trim(), i + 1)
            {
                return None;
            }
            return Some(text.len() - input.len()..text.len() - rest.len());
        }
        comma?;
    }
    None
}
