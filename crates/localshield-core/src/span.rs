//! Byte ranges of findings within a scanned text.

use std::fmt;

/// Error returned for invalid spans.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SpanError {
    /// `start >= end`; findings are never empty.
    #[error("span is empty or inverted (start {start} >= end {end})")]
    Empty {
        /// Start offset.
        start: usize,
        /// End offset.
        end: usize,
    },
    /// The span exceeds the text length.
    #[error("span end {end} exceeds text length {len}")]
    OutOfBounds {
        /// End offset.
        end: usize,
        /// Text length in bytes.
        len: usize,
    },
    /// A span boundary splits a UTF-8 code point.
    #[error("span boundary {offset} is not on a UTF-8 character boundary")]
    NotCharBoundary {
        /// Offending offset.
        offset: usize,
    },
}

/// Non-empty, half-open byte range `[start, end)` into a UTF-8 text.
///
/// Spans are always byte offsets (not char indices), so slicing is O(1).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Span {
    start: usize,
    end: usize,
}

impl Span {
    /// Creates a span; fails if `start >= end`.
    pub const fn new(start: usize, end: usize) -> Result<Self, SpanError> {
        if start >= end {
            return Err(SpanError::Empty { start, end });
        }
        Ok(Self { start, end })
    }

    /// Creates a span and verifies it is in bounds and on char boundaries of `text`.
    pub fn within(text: &str, start: usize, end: usize) -> Result<Self, SpanError> {
        let span = Self::new(start, end)?;
        span.check_against(text)?;
        Ok(span)
    }

    /// Verifies that this span is in bounds and on char boundaries of `text`.
    pub fn check_against(&self, text: &str) -> Result<(), SpanError> {
        if self.end > text.len() {
            return Err(SpanError::OutOfBounds {
                end: self.end,
                len: text.len(),
            });
        }
        for offset in [self.start, self.end] {
            if !text.is_char_boundary(offset) {
                return Err(SpanError::NotCharBoundary { offset });
            }
        }
        Ok(())
    }

    /// Inclusive start offset.
    pub const fn start(&self) -> usize {
        self.start
    }

    /// Exclusive end offset.
    pub const fn end(&self) -> usize {
        self.end
    }

    /// Length in bytes (always `>= 1`).
    pub const fn byte_len(&self) -> usize {
        self.end - self.start
    }

    /// Whether the two spans share at least one byte.
    pub const fn overlaps(&self, other: &Span) -> bool {
        self.start < other.end && other.start < self.end
    }

    /// Whether `other` lies completely inside `self`.
    pub const fn contains(&self, other: &Span) -> bool {
        self.start <= other.start && other.end <= self.end
    }

    /// Returns the covered substring, or `None` if the span is invalid for `text`.
    pub fn slice<'a>(&self, text: &'a str) -> Option<&'a str> {
        text.get(self.start..self.end)
    }
}

impl fmt::Debug for Span {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}..{}", self.start, self.end)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_and_inverted() {
        assert!(matches!(Span::new(3, 3), Err(SpanError::Empty { .. })));
        assert!(matches!(Span::new(4, 3), Err(SpanError::Empty { .. })));
        assert!(Span::new(0, 1).is_ok());
    }

    #[test]
    fn within_checks_bounds_and_utf8() {
        let text = "Grüße"; // 'ü' and 'ß' are 2 bytes each
        assert!(Span::within(text, 0, 2).is_ok());
        assert_eq!(
            Span::within(text, 0, 3),
            Err(SpanError::NotCharBoundary { offset: 3 })
        );
        assert_eq!(
            Span::within(text, 0, 99),
            Err(SpanError::OutOfBounds { end: 99, len: 7 })
        );
    }

    #[test]
    fn overlap_and_containment() {
        let a = Span::new(0, 5).unwrap();
        let b = Span::new(4, 8).unwrap();
        let c = Span::new(5, 8).unwrap();
        let d = Span::new(1, 3).unwrap();
        assert!(a.overlaps(&b));
        assert!(
            !a.overlaps(&c),
            "half-open ranges touching at 5 do not overlap"
        );
        assert!(a.contains(&d));
        assert!(!d.contains(&a));
        assert_eq!(a.byte_len(), 5);
        assert_eq!(d.slice("abcdef"), Some("bc"));
    }
}
