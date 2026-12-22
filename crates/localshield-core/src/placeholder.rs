//! Placeholder grammar (ADR-003): `<TYPE_N>`.
//!
//! ```text
//! placeholder := "<" tag "_" index ">"
//! tag         := segment ("_" segment)*        ; 1..=32 bytes
//! segment     := [A-Z] [A-Z0-9]*
//! index       := [1-9] [0-9]*                  ; 1..=u32::MAX, no leading zeros
//! ```
//!
//! Because every tag segment must start with a letter, the index is always the
//! unique trailing all-digit segment — parsing is unambiguous (`<STEUER_ID_12>` →
//! tag `STEUER_ID`, index `12`).
//!
//! This module is the **single source of truth** for the grammar. The streaming
//! rehydrator must use [`match_prefix`] / [`pending_suffix_len`] for chunk-boundary
//! buffering instead of re-implementing the syntax.

use std::fmt;
use std::num::NonZeroU32;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::InvalidValue;
use crate::span::Span;

/// Maximum tag length in bytes.
pub const MAX_TAG_LEN: usize = 32;
/// Maximum number of index digits (`u32::MAX` has 10 digits).
pub const MAX_INDEX_DIGITS: usize = 10;
/// Maximum length of a complete placeholder in bytes.
pub const MAX_PLACEHOLDER_LEN: usize = 1 + MAX_TAG_LEN + 1 + MAX_INDEX_DIGITS + 1;

/// Validated `UPPER_SNAKE_CASE` placeholder type name (e.g. `IBAN`, `STEUER_ID`, `KUNDE`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PlaceholderTag(String);

impl PlaceholderTag {
    /// Validates and wraps a tag.
    pub fn new(tag: impl Into<String>) -> Result<Self, InvalidValue> {
        let tag = tag.into();
        if is_valid_tag(&tag) {
            Ok(Self(tag))
        } else {
            Err(InvalidValue::new(
                "placeholder tag",
                "expected 1..=32 bytes of UPPER_SNAKE_CASE segments, each starting with A-Z",
            ))
        }
    }

    /// Crate-internal constructor for compile-time constant tags (validity is unit-tested).
    pub(crate) fn new_unchecked(tag: &str) -> Self {
        debug_assert!(is_valid_tag(tag), "invalid built-in tag");
        Self(tag.to_owned())
    }

    /// The tag as string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for PlaceholderTag {
    type Error = InvalidValue;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<PlaceholderTag> for String {
    fn from(tag: PlaceholderTag) -> Self {
        tag.0
    }
}

impl fmt::Display for PlaceholderTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Returns whether `tag` satisfies the tag grammar.
pub fn is_valid_tag(tag: &str) -> bool {
    if tag.is_empty() || tag.len() > MAX_TAG_LEN {
        return false;
    }
    tag.split('_').all(|segment| {
        let bytes = segment.as_bytes();
        match bytes.split_first() {
            Some((first, rest)) => {
                first.is_ascii_uppercase()
                    && rest
                        .iter()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
            }
            None => false,
        }
    })
}

/// Error returned when parsing a placeholder string fails.
///
/// Variants never echo the rejected input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PlaceholderError {
    /// Missing `<` / `>`.
    #[error("placeholder must be enclosed in '<' and '>'")]
    MissingBrackets,
    /// No `_N` suffix.
    #[error("placeholder has no `_N` index suffix")]
    MissingIndex,
    /// Index is not a canonical 1-based `u32`.
    #[error("placeholder index must be 1..=4294967295 without leading zeros")]
    InvalidIndex,
    /// Tag violates the grammar.
    #[error("placeholder tag must be UPPER_SNAKE_CASE (1..=32 bytes)")]
    InvalidTag,
}

/// A typed, session-scoped placeholder such as `<IBAN_1>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Placeholder {
    tag: PlaceholderTag,
    index: NonZeroU32,
}

impl Placeholder {
    /// Creates a placeholder from its parts.
    pub const fn new(tag: PlaceholderTag, index: NonZeroU32) -> Self {
        Self { tag, index }
    }

    /// The type tag (e.g. `IBAN`).
    pub fn tag(&self) -> &PlaceholderTag {
        &self.tag
    }

    /// The 1-based index.
    pub const fn index(&self) -> NonZeroU32 {
        self.index
    }

    /// Parses an exact placeholder string (no surrounding text allowed).
    pub fn parse(s: &str) -> Result<Self, PlaceholderError> {
        let inner = s
            .strip_prefix('<')
            .and_then(|rest| rest.strip_suffix('>'))
            .ok_or(PlaceholderError::MissingBrackets)?;
        let (tag, index) = inner
            .rsplit_once('_')
            .ok_or(PlaceholderError::MissingIndex)?;
        let index = parse_index(index).ok_or(PlaceholderError::InvalidIndex)?;
        if !is_valid_tag(tag) {
            return Err(PlaceholderError::InvalidTag);
        }
        Ok(Self {
            tag: PlaceholderTag(tag.to_owned()),
            index,
        })
    }
}

fn parse_index(digits: &str) -> Option<NonZeroU32> {
    let bytes = digits.as_bytes();
    let first = *bytes.first()?;
    if bytes.len() > MAX_INDEX_DIGITS || first == b'0' || !bytes.iter().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    digits.parse::<u32>().ok().and_then(NonZeroU32::new)
}

impl fmt::Display for Placeholder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{}_{}>", self.tag, self.index)
    }
}

impl FromStr for Placeholder {
    type Err = PlaceholderError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<String> for Placeholder {
    type Error = PlaceholderError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<Placeholder> for String {
    fn from(p: Placeholder) -> Self {
        p.to_string()
    }
}

/// Result of [`match_prefix`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrefixMatch {
    /// No placeholder starts with this string.
    Invalid,
    /// The string is a proper prefix of at least one valid placeholder.
    Partial,
    /// The string is exactly one complete, syntactically valid placeholder.
    Complete,
}

/// Classifies `s` against the placeholder grammar.
///
/// `Partial` means "keep buffering": some continuation can still form a valid
/// placeholder. `Complete` is equivalent to `Placeholder::parse(s).is_ok()`.
pub fn match_prefix(s: &str) -> PrefixMatch {
    #[derive(Clone, Copy)]
    enum State {
        Start,
        AfterOpen,
        InTag,
        AfterUnderscore,
        InIndex,
        Done,
    }

    let mut state = State::Start;
    let mut tag_len = 0usize;
    let mut index_digits = 0usize;
    let mut index_value = 0u64;

    for &c in s.as_bytes() {
        state = match state {
            State::Start if c == b'<' => State::AfterOpen,
            State::AfterOpen if c.is_ascii_uppercase() => {
                tag_len = 1;
                State::InTag
            }
            State::InTag if c.is_ascii_uppercase() || c.is_ascii_digit() => {
                tag_len += 1;
                if tag_len > MAX_TAG_LEN {
                    return PrefixMatch::Invalid;
                }
                State::InTag
            }
            State::InTag if c == b'_' => State::AfterUnderscore,
            State::AfterUnderscore if c.is_ascii_uppercase() => {
                // The pending '_' turned out to be part of the tag.
                tag_len += 2;
                if tag_len > MAX_TAG_LEN {
                    return PrefixMatch::Invalid;
                }
                State::InTag
            }
            State::AfterUnderscore if (b'1'..=b'9').contains(&c) => {
                index_digits = 1;
                index_value = u64::from(c - b'0');
                State::InIndex
            }
            State::InIndex if c.is_ascii_digit() => {
                index_digits += 1;
                index_value = index_value * 10 + u64::from(c - b'0');
                if index_digits > MAX_INDEX_DIGITS || index_value > u64::from(u32::MAX) {
                    return PrefixMatch::Invalid;
                }
                State::InIndex
            }
            State::InIndex if c == b'>' => State::Done,
            _ => return PrefixMatch::Invalid,
        };
    }

    match state {
        State::Start => PrefixMatch::Invalid,
        State::Done => PrefixMatch::Complete,
        State::AfterOpen | State::InTag | State::AfterUnderscore | State::InIndex => {
            PrefixMatch::Partial
        }
    }
}

/// Number of trailing bytes of `text` that form an *incomplete* placeholder prefix
/// and must therefore be held back by a streaming rehydrator until the next chunk
/// arrives (or flushed verbatim at end of stream).
///
/// Only the last `<` can start such a prefix, because `<` never occurs inside a
/// placeholder. The result is always `< MAX_PLACEHOLDER_LEN` and falls on a char
/// boundary.
pub fn pending_suffix_len(text: &str) -> usize {
    let window_start = text.len().saturating_sub(MAX_PLACEHOLDER_LEN - 1);
    let window = &text.as_bytes()[window_start..];
    match window.iter().rposition(|&b| b == b'<') {
        Some(rel) => {
            let pos = window_start + rel;
            // `pos` points at an ASCII '<', hence a valid char boundary.
            match text.get(pos..).map(match_prefix) {
                Some(PrefixMatch::Partial) => text.len() - pos,
                _ => 0,
            }
        }
        None => 0,
    }
}

/// Finds all syntactically valid placeholders in `text` (left to right, non-overlapping).
///
/// Syntax only — callers must still check the session vault, because user content
/// may legitimately contain placeholder-like strings (ADR-003 collision protection).
pub fn find_placeholders(text: &str) -> Vec<(Span, Placeholder)> {
    let bytes = text.as_bytes();
    let mut found = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        let limit = (i + MAX_PLACEHOLDER_LEN).min(bytes.len());
        let close = bytes[i + 1..limit].iter().position(|&b| b == b'>');
        if let Some(rel) = close {
            let end = i + 1 + rel + 1;
            if let (Some(candidate), Ok(span)) = (text.get(i..end), Span::new(i, end)) {
                if let Ok(placeholder) = Placeholder::parse(candidate) {
                    found.push((span, placeholder));
                    i = end;
                    continue;
                }
            }
        }
        i += 1;
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ph(tag: &str, index: u32) -> Placeholder {
        Placeholder::new(
            PlaceholderTag::new(tag).unwrap(),
            NonZeroU32::new(index).unwrap(),
        )
    }

    #[test]
    fn display_and_parse_roundtrip() {
        for (tag, idx) in [
            ("IBAN", 1),
            ("STEUER_ID", 12),
            ("SECRET_BLOCKED", 3),
            ("AHV_CH", 4_294_967_295),
        ] {
            let p = ph(tag, idx);
            let s = p.to_string();
            assert_eq!(s, format!("<{tag}_{idx}>"));
            assert_eq!(Placeholder::parse(&s).unwrap(), p);
        }
    }

    #[test]
    fn parse_rejects_malformed() {
        use PlaceholderError::*;
        let cases = [
            ("IBAN_1", MissingBrackets),
            ("<IBAN_1", MissingBrackets),
            ("<IBAN>", MissingIndex),
            ("<IBAN_0>", InvalidIndex),
            ("<IBAN_01>", InvalidIndex),
            ("<IBAN_4294967296>", InvalidIndex),
            ("<IBAN_1a>", InvalidIndex),
            ("<IBAN_>", InvalidIndex),
            ("<iban_1>", InvalidTag),
            ("<_1>", InvalidTag),
            ("<A__1>", InvalidTag),
            ("<A_1B_2>", InvalidTag),
            ("<1A_2>", InvalidTag),
            ("< IBAN_1>", InvalidTag),
        ];
        for (input, expected) in cases {
            assert_eq!(Placeholder::parse(input), Err(expected), "input {input:?}");
        }
    }

    #[test]
    fn tag_length_limit() {
        let max = format!("A{}", "B".repeat(MAX_TAG_LEN - 1));
        assert!(PlaceholderTag::new(max.clone()).is_ok());
        assert!(PlaceholderTag::new(format!("{max}C")).is_err());
        let full = format!("<{max}_4294967295>");
        assert_eq!(full.len(), MAX_PLACEHOLDER_LEN);
        assert_eq!(match_prefix(&full), PrefixMatch::Complete);
        assert_eq!(match_prefix(&format!("<{max}C")), PrefixMatch::Invalid);
        // "A_" + 31 x "B" = 33 bytes > MAX_TAG_LEN.
        let with_underscores = format!("<A_{}_1>", "B".repeat(MAX_TAG_LEN - 1));
        assert_eq!(match_prefix(&with_underscores), PrefixMatch::Invalid);
        assert!(Placeholder::parse(&with_underscores).is_err());
    }

    #[test]
    fn serde_uses_canonical_string() {
        let p = ph("KUNDE", 7);
        assert_eq!(serde_json::to_string(&p).unwrap(), "\"<KUNDE_7>\"");
        let back: Placeholder = serde_json::from_str("\"<KUNDE_7>\"").unwrap();
        assert_eq!(back, p);
        assert!(serde_json::from_str::<Placeholder>("\"<kunde_7>\"").is_err());
    }

    /// Generates every string up to `max_len` over a small alphabet that covers all
    /// grammar-relevant byte classes.
    fn all_strings(max_len: usize) -> Vec<String> {
        const ALPHABET: [char; 8] = ['<', '>', 'A', 'Z', '_', '0', '1', '9'];
        let mut out = vec![String::new()];
        let mut frontier = vec![String::new()];
        for _ in 0..max_len {
            let mut next = Vec::with_capacity(frontier.len() * ALPHABET.len());
            for s in &frontier {
                for c in ALPHABET {
                    let mut t = s.clone();
                    t.push(c);
                    next.push(t);
                }
            }
            out.extend(next.iter().cloned());
            frontier = next;
        }
        out
    }

    #[test]
    fn prefix_matcher_agrees_with_parser_exhaustively() {
        for s in all_strings(6) {
            let m = match_prefix(&s);
            assert_eq!(
                m == PrefixMatch::Complete,
                Placeholder::parse(&s).is_ok(),
                "disagreement on {s:?}"
            );
            if m != PrefixMatch::Invalid {
                // Prefix-closed: every shorter non-empty prefix is Partial.
                for cut in 1..s.len() {
                    assert_eq!(
                        match_prefix(&s[..cut]),
                        PrefixMatch::Partial,
                        "prefix of {s:?}"
                    );
                }
            }
            if m == PrefixMatch::Partial {
                // Completable: some suffix yields a valid placeholder.
                let completable = [">", "1>", "_1>", "A_1>"]
                    .iter()
                    .any(|tail| Placeholder::parse(&format!("{s}{tail}")).is_ok());
                assert!(completable, "partial {s:?} cannot be completed");
            }
        }
    }

    #[test]
    fn pending_suffix_detects_split_placeholders() {
        assert_eq!(pending_suffix_len("Die IBAN ist <IB"), 3);
        assert_eq!(pending_suffix_len("Die IBAN ist <"), 1);
        assert_eq!(pending_suffix_len("<IBAN_1"), 7);
        assert_eq!(
            pending_suffix_len("<IBAN_1>"),
            0,
            "complete placeholder needs no hold-back"
        );
        assert_eq!(pending_suffix_len("a < b"), 0);
        assert_eq!(pending_suffix_len("Vec<T>"), 0);
        assert_eq!(pending_suffix_len("x <A <IBAN_"), 6);
        assert_eq!(pending_suffix_len("Grüße <K"), 2);
        assert_eq!(pending_suffix_len(""), 0);
        let long_tag = format!("<{}", "A".repeat(MAX_TAG_LEN + 1));
        assert_eq!(pending_suffix_len(&long_tag), 0);
    }

    #[test]
    fn pending_suffix_reassembles_any_split() {
        // Splitting a text containing placeholders at every byte position and holding back
        // the pending suffix must never cut a placeholder in half.
        let text = "Bitte an <PERSON_1> (<EMAIL_12>) überweisen: <IBAN_3>.";
        let expected: Vec<String> = find_placeholders(text)
            .into_iter()
            .map(|(_, p)| p.to_string())
            .collect();
        assert_eq!(expected, vec!["<PERSON_1>", "<EMAIL_12>", "<IBAN_3>"]);
        for cut in 0..=text.len() {
            if !text.is_char_boundary(cut) {
                continue;
            }
            let (first, second) = text.split_at(cut);
            let hold = pending_suffix_len(first);
            let emitted = &first[..first.len() - hold];
            let carried = format!("{}{}", &first[first.len() - hold..], second);
            let mut seen: Vec<String> = find_placeholders(emitted)
                .into_iter()
                .map(|(_, p)| p.to_string())
                .collect();
            seen.extend(
                find_placeholders(&carried)
                    .into_iter()
                    .map(|(_, p)| p.to_string()),
            );
            assert_eq!(seen, expected, "split at byte {cut}");
        }
    }

    #[test]
    fn find_placeholders_reports_spans() {
        let text = "<<IBAN_1> and Vec<T> and <KUNDE_2>";
        let found = find_placeholders(text);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].0.slice(text), Some("<IBAN_1>"));
        assert_eq!(found[0].1, ph("IBAN", 1));
        assert_eq!(found[1].0.slice(text), Some("<KUNDE_2>"));
    }
}
