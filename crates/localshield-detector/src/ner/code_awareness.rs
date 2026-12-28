//! Multi-layer Code-Awareness filter for Stage 2 NER (`HANDOFF.md` §4.3 Stufe 2, §6 P2.2).
//!
//! Combines four orthogonal guards to eliminate false positives on source code and
//! technical prose without creating a blind spot for real customer/person PII inside
//! code comments or string literals:
//! 1. **Region analysis:** distinguishes natural prose, Markdown inline code, raw code
//!    syntax (inside fenced blocks or `ContentHint::Code`), and comments/string literals.
//! 2. **Programming identifier & syntax rejection:** rejects `snake_case`, `camelCase`
//!    identifiers, module paths (`::`), generics (`Result<T, E>`), call sites (`Foo(`),
//!    file paths, URLs/emails, and existing ADR-003 `<TYPE_N>` placeholders.
//! 3. **Developer & tech-ecosystem allowlist:** prevents frameworks, databases, runtimes
//!    and AI/cloud tool names (`React`, `PostgreSQL`, `Anthropic`, `GitHub`, `Claude Code`,
//!    …) from being misclassified as `<PERSON_N>` or `<KUNDE_N>`.
//! 4. **Context-dependent confidence thresholds:** requires a stricter neural confidence
//!    score for findings originating inside code regions.

use std::collections::BTreeSet;

use localshield_core::placeholder::find_placeholders;
use localshield_core::{Confidence, ContentHint, EntityType, Span};

/// Classification of a byte region in the input text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegionKind {
    /// Natural-language prose or structured data values.
    Prose,
    /// Markdown inline backtick span (`` `...` ``).
    InlineCode,
    /// Raw programming syntax outside comments and string literals.
    CodeSyntax,
    /// Comment or string literal inside source code.
    CodeStringOrComment,
}

#[derive(Debug, Clone, Copy)]
struct ByteRange {
    start: usize,
    end: usize,
    kind: RegionKind,
}

/// Precomputed region map and placeholder spans for one scanned input.
#[derive(Debug)]
pub struct CodeContext {
    regions: Vec<ByteRange>,
    placeholder_spans: Vec<Span>,
}

impl CodeContext {
    /// Analyzes `text` under `hint` in a single linear pass.
    pub fn analyze(text: &str, hint: ContentHint) -> Self {
        let placeholder_spans = find_placeholders(text)
            .into_iter()
            .map(|(sp, _)| sp)
            .collect();

        let regions = match hint {
            ContentHint::Code => analyze_raw_code(text, 0, text.len()),
            ContentHint::Prose | ContentHint::Unknown | ContentHint::Structured => {
                analyze_markdown_and_unmarked_code(text, hint)
            }
        };

        Self {
            regions,
            placeholder_spans,
        }
    }

    /// Re-evaluate the content of short strings/comments without their source
    /// delimiters. Unmarked code and structured payloads may be classed as prose.
    pub(super) fn visit_values<'a, E>(
        &self,
        text: &'a str,
        mut visit: impl FnMut(usize, &'a str) -> Result<(), E>,
    ) -> Result<(), E> {
        for region in &self.regions {
            let raw = &text[region.start..region.end];
            if region.kind == RegionKind::CodeSyntax || !raw.contains(char::is_alphanumeric) {
                continue;
            }
            // Documentation often contains another quoted value (for
            // example a JSON field inside a Rust documentation comment).
            if memchr::memchr3(b'"', b'\'', b'`', raw.as_bytes()).is_some() {
                let body = raw.trim_start_matches(['/', '*', '#', '!']);
                let base = region.end - body.len();
                visit_quoted_and_comment_inner(text, base, region.end, &mut visit)?;
            }
            visit(region.start, raw)?;
        }
        Ok(())
    }

    /// Every possible candidate in this interval would fail the CodeSyntax
    /// filter. A single overlap (region_for) is insufficient to prove that.
    pub(super) fn syntax_only(&self, start: usize, end: usize) -> bool {
        let mut covered = start;
        let first = self.regions.partition_point(|r| r.end <= start);
        for region in &self.regions[first..] {
            if region.start > covered || region.kind != RegionKind::CodeSyntax {
                return false;
            }
            covered = region.end;
            if covered >= end {
                return true;
            }
        }
        false
    }

    /// Returns the strictest [`RegionKind`] overlapping `[start, end)`.
    pub fn region_for(&self, start: usize, end: usize) -> RegionKind {
        let mut strictest = RegionKind::Prose;
        let idx = self.regions.partition_point(|r| r.end <= start);
        for r in &self.regions[idx..] {
            if r.start >= end {
                break;
            }
            strictest = stricter_region(strictest, r.kind);
            if strictest == RegionKind::CodeSyntax {
                break;
            }
        }
        strictest
    }

    /// Checks non-syntax regions for structural cues before tokenization.
    pub(super) fn window_has_ner_candidate(&self, text: &str, start: usize, end: usize) -> bool {
        let idx = self.regions.partition_point(|r| r.end <= start);
        let mut span_start: Option<usize> = None;
        let mut span_end = 0usize;
        for r in &self.regions[idx..] {
            if r.start >= end {
                break;
            }
            if r.kind == RegionKind::CodeSyntax {
                if let Some(s) = span_start.take() {
                    if non_syntax_span_has_candidate(text, s, span_end) {
                        return true;
                    }
                }
                continue;
            }
            let rs = r.start.max(start);
            let re = r.end.min(end);
            if rs >= re {
                continue;
            }
            match span_start {
                Some(_) if rs <= span_end => span_end = span_end.max(re),
                Some(s) => {
                    if non_syntax_span_has_candidate(text, s, span_end) {
                        return true;
                    }
                    span_start = Some(rs);
                    span_end = re;
                }
                None => {
                    span_start = Some(rs);
                    span_end = re;
                }
            }
        }
        span_start.is_some_and(|s| non_syntax_span_has_candidate(text, s, span_end))
    }

    /// Finds plausible name, company and address spans in prose and comments.
    /// Keep adjacent words, field labels and extra context for escaped text.
    /// Merging nearby spans saves repeated tokenization and model calls.
    pub(super) fn candidate_slices(
        &self,
        text: &str,
        tech_allowlist_lower: &BTreeSet<String>,
    ) -> Vec<(usize, usize)> {
        let mut raw_slices: Vec<(usize, usize)> = Vec::new();
        let mut span_start: Option<usize> = None;
        let mut span_end = 0usize;
        for r in &self.regions {
            if r.kind == RegionKind::CodeSyntax {
                if let Some(s) = span_start.take() {
                    collect_span_candidate_slices(
                        text,
                        s,
                        span_end,
                        tech_allowlist_lower,
                        &mut raw_slices,
                    );
                }
                continue;
            }
            if r.start >= r.end {
                continue;
            }
            match span_start {
                Some(_) if r.start <= span_end => span_end = span_end.max(r.end),
                Some(s) => {
                    collect_span_candidate_slices(
                        text,
                        s,
                        span_end,
                        tech_allowlist_lower,
                        &mut raw_slices,
                    );
                    span_start = Some(r.start);
                    span_end = r.end;
                }
                None => {
                    span_start = Some(r.start);
                    span_end = r.end;
                }
            }
        }
        if let Some(s) = span_start {
            collect_span_candidate_slices(text, s, span_end, tech_allowlist_lower, &mut raw_slices);
        }
        if raw_slices.len() <= 1 {
            return raw_slices;
        }
        raw_slices.sort_unstable_by_key(|&(s, e)| (s, e));
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(raw_slices.len());
        for (s, e) in raw_slices {
            if let Some(last) = merged.last_mut() {
                if s <= last.1.saturating_add(6) {
                    last.1 = last.1.max(e);
                    continue;
                }
            }
            merged.push((s, e));
        }
        merged
    }

    /// Returns `true` if `[start, end)` overlaps any ADR-003 `<TYPE_N>` placeholder.
    pub fn overlaps_placeholder(&self, span: Span) -> bool {
        let index = self
            .placeholder_spans
            .partition_point(|p| p.end() <= span.start());
        self.placeholder_spans
            .get(index)
            .is_some_and(|p| p.overlaps(&span))
    }
}

const fn region_rank(k: RegionKind) -> u8 {
    match k {
        RegionKind::Prose => 0,
        RegionKind::CodeStringOrComment => 1,
        RegionKind::InlineCode => 2,
        RegionKind::CodeSyntax => 3,
    }
}

const fn stricter_region(a: RegionKind, b: RegionKind) -> RegionKind {
    if region_rank(b) > region_rank(a) {
        b
    } else {
        a
    }
}

/// Lightweight inner-string/comment visitor for `CodeContext::visit_values`.
/// Visits the exact same quoted literals and comments as `analyze_raw_code` without
/// paying per-line `CodeSyntax` promotion work (the outer region is visited right after).
fn visit_quoted_and_comment_inner<'a, E>(
    full_text: &'a str,
    base: usize,
    end: usize,
    visit: &mut impl FnMut(usize, &'a str) -> Result<(), E>,
) -> Result<(), E> {
    let bytes = &full_text.as_bytes()[base..end];
    let len = bytes.len();
    let mut i = 0usize;
    while i < len {
        let b = bytes[i];
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            let c_start = i;
            i += 2;
            if let Some(rel) = memchr::memchr(b'\n', &bytes[i..]) {
                i += rel;
            } else {
                i = len;
            }
            visit(base + c_start, &full_text[base + c_start..base + i])?;
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            let c_start = i;
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(len);
            visit(base + c_start, &full_text[base + c_start..base + i])?;
            continue;
        }
        let delimiter = if matches!(b, b'\'' | b'"') && bytes[i..].starts_with(&[b; 3]) {
            Some((3, &bytes[i..i + 3]))
        } else if b == b'`' {
            Some((1, &bytes[i..i + 1]))
        } else if b == b'r' {
            let hashes = bytes[i + 1..]
                .iter()
                .take(255)
                .take_while(|&&ch| ch == b'#')
                .count();
            let open = i + hashes + 1;
            if bytes.get(open) == Some(&b'"') {
                let mut close = open + 1;
                while close < len
                    && (bytes[close] != b'"'
                        || !bytes[close + 1..].starts_with(&bytes[i + 1..open]))
                {
                    close += 1;
                }
                if close > open + 1 {
                    visit(base + open + 1, &full_text[base + open + 1..base + close])?;
                }
                i = (close + 1 + hashes).min(len);
                continue;
            }
            None
        } else {
            None
        };
        if let Some((width, close)) = delimiter {
            i += width;
            let content = i;
            while i < len && !bytes[i..].starts_with(close) {
                i = (i + if bytes[i] == b'\\' { 2 } else { 1 }).min(len);
            }
            if i > content {
                visit(base + content, &full_text[base + content..base + i])?;
            }
            i = (i + width).min(len);
            continue;
        }
        if b == b'#'
            && (i == 0 || bytes[i - 1].is_ascii_whitespace())
            && !matches!(bytes.get(i + 1), Some(b'[' | b'!'))
        {
            let start = i;
            if let Some(rel) = memchr::memchr(b'\n', &bytes[i..]) {
                i += rel;
            } else {
                i = len;
            }
            visit(base + start, &full_text[base + start..base + i])?;
            continue;
        }
        if b == b'"' {
            i += 1;
            let s_start = i;
            while i < len && bytes[i] != b'"' && bytes[i] != b'\n' {
                if bytes[i] == b'\\' && i + 1 < len {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if i > s_start {
                visit(base + s_start, &full_text[base + s_start..base + i])?;
            }
            if i < len && bytes[i] == b'"' {
                i += 1;
            }
            continue;
        }
        if b == b'\'' {
            let mut close = i + 1;
            let mut found_close = false;
            while close < len && bytes[close] != b'\n' {
                if bytes[close] == b'\\' && close + 1 < len {
                    close += 2;
                    continue;
                }
                if bytes[close] == b'\'' {
                    found_close = close > i + 2;
                    break;
                }
                close += 1;
            }
            if found_close {
                visit(base + i + 1, &full_text[base + i + 1..base + close])?;
                i = close + 1;
                continue;
            }
        }
        i += 1;
    }
    Ok(())
}

/// Lexes raw source code `[base..end)` into `CodeSyntax` vs `CodeStringOrComment`.
fn analyze_raw_code(full_text: &str, base: usize, end: usize) -> Vec<ByteRange> {
    let bytes = &full_text.as_bytes()[base..end];
    let len = bytes.len();
    let mut out = Vec::new();
    let mut syntax_start = 0usize;
    let mut i = 0usize;

    let push_range = |out: &mut Vec<ByteRange>, s: usize, e: usize, kind: RegionKind| {
        // A tool can mix source code and unquoted structured fields.
        // Narrowly recognize whole labeled lines, even under a code hint.
        let mut s = s;
        if kind == RegionKind::CodeSyntax {
            let mut at = s;
            let mut csv_delim: Option<char> = None;
            let mut prev_was_signoff = false;
            let mut prev_was_addr_key = false;
            for line in full_text[base + s..base + e].split_inclusive('\n') {
                // Only lines that start at a real line boundary have a previous line.
                let line_start = base + at;
                let has_prev = line_start > 0 && full_text.as_bytes()[line_start - 1] == b'\n';
                if at == s && has_prev {
                    let prev = full_text[..line_start - 1]
                        .rsplit('\n')
                        .next()
                        .unwrap_or_default()
                        .trim_end_matches('\r');
                    prev_was_signoff = super::phrases::is_closing_signoff(prev);
                    prev_was_addr_key = memchr::memchr(b':', prev.as_bytes()).is_some()
                        && prev
                            .split_once(':')
                            .is_some_and(|(key, _)| super::values::is_address_key(key.trim()));
                }
                let lb = line.as_bytes();
                let has_colon = memchr::memchr(b':', lb).is_some();
                let is_csv_row =
                    csv_delim.is_some_and(|d| !line.trim().is_empty() && line.contains(d));
                let cur_is_signoff = super::phrases::is_closing_signoff(line);
                let promoted = is_csv_row
                    || ((has_colon || lb.len() >= 10) && super::values::data_line(line))
                    || (memchr::memchr(b'<', lb).is_some()
                        && super::values::xml_contact_line(line))
                    || super::values::prose_cue_line(line)
                    || cur_is_signoff
                    || (has_prev && prev_was_signoff)
                    || (has_prev && prev_was_addr_key && super::values::locality(line));
                if !is_csv_row {
                    csv_delim = if memchr::memchr3(b',', b';', b'\t', lb).is_some()
                        && memchr::memchr3(b'{', b'}', b'(', lb).is_none()
                    {
                        super::values::csv_contact_header(line).map(|(d, _)| d)
                    } else {
                        None
                    };
                }
                if promoted {
                    if s < at {
                        out.push(ByteRange {
                            start: base + s,
                            end: base + at,
                            kind,
                        });
                    }
                    s = at + line.len();
                    out.push(ByteRange {
                        start: base + at,
                        end: base + s,
                        kind: RegionKind::CodeStringOrComment,
                    });
                }
                prev_was_signoff = cur_is_signoff;
                prev_was_addr_key = has_colon
                    && line
                        .split_once(':')
                        .is_some_and(|(key, _)| super::values::is_address_key(key.trim()));
                at += line.len();
            }
        }
        if e > s {
            out.push(ByteRange {
                start: base + s,
                end: base + e,
                kind,
            });
        }
    };

    while i < len {
        // Line comment `//...`
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            push_range(&mut out, syntax_start, i, RegionKind::CodeSyntax);
            let c_start = i;
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            push_range(&mut out, c_start, i, RegionKind::CodeStringOrComment);
            syntax_start = i;
            continue;
        }
        // Block comment `/* ... */`
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            push_range(&mut out, syntax_start, i, RegionKind::CodeSyntax);
            let c_start = i;
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(len);
            push_range(&mut out, c_start, i, RegionKind::CodeStringOrComment);
            syntax_start = i;
            continue;
        }
        // Multiline strings in Python, JS/TS and Rust raw literals.
        let quote = bytes[i];
        let delimiter = if matches!(quote, b'\'' | b'"') && bytes[i..].starts_with(&[quote; 3]) {
            Some((3, &bytes[i..i + 3]))
        } else if quote == b'`' {
            Some((1, &bytes[i..i + 1]))
        } else if quote == b'r' {
            let hashes = bytes[i + 1..]
                .iter()
                .take(255)
                .take_while(|&&b| b == b'#')
                .count();
            let open = i + hashes + 1;
            if bytes.get(open) == Some(&b'"') {
                let mut close = open + 1;
                while close < len
                    && (bytes[close] != b'"'
                        || !bytes[close + 1..].starts_with(&bytes[i + 1..open]))
                {
                    close += 1;
                }
                push_range(&mut out, syntax_start, open + 1, RegionKind::CodeSyntax);
                push_range(&mut out, open + 1, close, RegionKind::CodeStringOrComment);
                syntax_start = close;
                i = (close + 1 + hashes).min(len);
                continue;
            }
            None
        } else {
            None
        };
        if let Some((width, close)) = delimiter {
            push_range(&mut out, syntax_start, i + width, RegionKind::CodeSyntax);
            i += width;
            let content = i;
            while i < len && !bytes[i..].starts_with(close) {
                i = (i + if bytes[i] == b'\\' { 2 } else { 1 }).min(len);
            }
            push_range(&mut out, content, i, RegionKind::CodeStringOrComment);
            syntax_start = i;
            i = (i + width).min(len);
            continue;
        }
        // Python, shell and TOML comments can follow code on the same line.
        if bytes[i] == b'#'
            && (i == 0 || bytes[i - 1].is_ascii_whitespace())
            && !matches!(bytes.get(i + 1), Some(b'[' | b'!'))
        {
            push_range(&mut out, syntax_start, i, RegionKind::CodeSyntax);
            let start = i;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            push_range(&mut out, start, i, RegionKind::CodeStringOrComment);
            syntax_start = i;
            continue;
        }
        // Double-quoted string literal `"..."`
        if bytes[i] == b'"' {
            push_range(&mut out, syntax_start, i, RegionKind::CodeSyntax);
            i += 1;
            let s_start = i;
            while i < len && bytes[i] != b'"' && bytes[i] != b'\n' {
                if bytes[i] == b'\\' && i + 1 < len {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            push_range(&mut out, s_start, i, RegionKind::CodeStringOrComment);
            if i < len && bytes[i] == b'"' {
                push_range(&mut out, i, i + 1, RegionKind::CodeSyntax);
                i += 1;
            }
            syntax_start = i;
            continue;
        }
        // Single-quoted string literal `'...'` (avoid Rust lifetimes `'a` by checking closing quote)
        if bytes[i] == b'\'' {
            let mut close = i + 1;
            let mut found_close = false;
            while close < len && bytes[close] != b'\n' {
                if bytes[close] == b'\\' && close + 1 < len {
                    close += 2;
                    continue;
                }
                if bytes[close] == b'\'' {
                    found_close = close > i + 2;
                    break;
                }
                close += 1;
            }
            if found_close {
                push_range(&mut out, syntax_start, i + 1, RegionKind::CodeSyntax);
                push_range(&mut out, i + 1, close, RegionKind::CodeStringOrComment);
                push_range(&mut out, close, close + 1, RegionKind::CodeSyntax);
                i = close + 1;
                syntax_start = i;
                continue;
            }
        }
        i += 1;
    }

    push_range(&mut out, syntax_start, len, RegionKind::CodeSyntax);
    out
}

fn analyze_markdown_and_unmarked_code(text: &str, hint: ContentHint) -> Vec<ByteRange> {
    if hint == ContentHint::Structured {
        // JSON / CSV / structured logs are data payloads, not source code ASTs.
        return vec![ByteRange {
            start: 0,
            end: text.len(),
            kind: RegionKind::Prose,
        }];
    }

    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut out = Vec::new();
    let mut i = 0usize;

    while i < len {
        // Check for Markdown fenced code block at start of line (` ``` ` or ` ~~~ `)
        let at_line_start = i == 0 || bytes[i - 1] == b'\n';
        if at_line_start {
            let mut ws = i;
            while ws < len && (bytes[ws] == b' ' || bytes[ws] == b'\t') {
                ws += 1;
            }
            if ws + 3 <= len
                && ((bytes[ws] == b'`' && bytes[ws + 1] == b'`' && bytes[ws + 2] == b'`')
                    || (bytes[ws] == b'~' && bytes[ws + 1] == b'~' && bytes[ws + 2] == b'~'))
            {
                let fence_ch = bytes[ws];
                let mut fence_len = 3usize;
                while ws + fence_len < len && bytes[ws + fence_len] == fence_ch {
                    fence_len += 1;
                }
                // Advance past info-string line
                let mut body_start = ws + fence_len;
                while body_start < len && bytes[body_start] != b'\n' {
                    body_start += 1;
                }
                let language = text[ws + fence_len..body_start]
                    .split_whitespace()
                    .next()
                    .unwrap_or_default();
                if body_start < len {
                    body_start += 1;
                }
                out.push(ByteRange {
                    start: i,
                    end: body_start,
                    kind: RegionKind::CodeSyntax,
                });

                // Find closing fence
                let mut scan = body_start;
                let mut body_end = len;
                let mut after_fence = len;
                while scan < len {
                    let line_st = scan;
                    let mut lws = line_st;
                    while lws < len && (bytes[lws] == b' ' || bytes[lws] == b'\t') {
                        lws += 1;
                    }
                    let mut run = 0usize;
                    while lws + run < len && bytes[lws + run] == fence_ch {
                        run += 1;
                    }
                    let mut line_end = lws + run;
                    while line_end < len && bytes[line_end] != b'\n' {
                        line_end += 1;
                    }
                    let rest_blank = bytes[lws + run..line_end]
                        .iter()
                        .all(|&b| b == b' ' || b == b'\t' || b == b'\r');
                    if run >= fence_len && rest_blank {
                        body_end = line_st;
                        after_fence = if line_end < len { line_end + 1 } else { len };
                        break;
                    }
                    scan = if line_end < len { line_end + 1 } else { len };
                }

                if body_end > body_start {
                    // Unlabelled fences often contain pasted logs or documents.
                    if matches!(
                        language,
                        "" | "text"
                            | "txt"
                            | "plaintext"
                            | "log"
                            | "csv"
                            | "json"
                            | "jsonl"
                            | "md"
                            | "markdown"
                            | "yaml"
                    ) {
                        out.push(ByteRange {
                            start: body_start,
                            end: body_end,
                            kind: RegionKind::Prose,
                        });
                    } else {
                        out.extend(analyze_raw_code(text, body_start, body_end));
                    }
                }
                if after_fence > body_end {
                    out.push(ByteRange {
                        start: body_end,
                        end: after_fence,
                        kind: RegionKind::CodeSyntax,
                    });
                }
                i = after_fence;
                continue;
            }
        }

        // Process a normal prose line (detecting unfenced code lines & inline backticks)
        let line_start = i;
        while i < len && bytes[i] != b'\n' {
            i += 1;
        }
        let line_end = if i < len {
            i += 1;
            i
        } else {
            len
        };
        let line_str = &text[line_start..line_end];

        if looks_like_unfenced_code_line(line_str) {
            out.extend(analyze_raw_code(text, line_start, line_end));
        } else {
            scan_inline_backticks(text, line_start, line_end, &mut out);
        }
    }

    out
}

fn looks_like_unfenced_code_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return false;
    }
    const CODE_PREFIXES: &[&str] = &[
        "use ",
        "pub fn ",
        "fn ",
        "async fn ",
        "pub struct ",
        "struct ",
        "pub enum ",
        "enum ",
        "impl ",
        "impl<",
        "let ",
        "let mut ",
        "const ",
        "static ",
        "mod ",
        "pub mod ",
        "import ",
        "from ",
        "export default ",
        "export const ",
        "export function ",
        "function ",
        "interface ",
        "def ",
        "class ",
        "package ",
        "#include ",
        "#[derive(",
        "#[cfg(",
    ];
    if CODE_PREFIXES.iter().any(|p| trimmed.starts_with(p)) {
        return true;
    }
    trimmed.ends_with(");") || trimmed.ends_with("};")
}

fn scan_inline_backticks(text: &str, start: usize, end: usize, out: &mut Vec<ByteRange>) {
    let bytes = &text.as_bytes()[start..end];
    let len = bytes.len();
    if memchr::memchr(b'`', bytes).is_none() {
        if len > 0 {
            out.push(ByteRange {
                start,
                end,
                kind: RegionKind::Prose,
            });
        }
        return;
    }
    // Index the final run for each width. Only matched openers perform
    // lookahead, and a match advances past its closer, so scans are disjoint.
    let mut last_run = std::collections::HashMap::new();
    let mut index = 0;
    while index < len {
        let run = index;
        while index < len && bytes[index] == b'`' {
            index += 1;
        }
        if index > run {
            last_run.insert(index - run, run);
        }
        index += 1;
    }
    let mut prose_start = 0usize;
    let mut i = 0usize;

    while i < len {
        if bytes[i] == b'`' {
            let tick_start = i;
            let mut ticks = 1usize;
            while i + ticks < len && bytes[i + ticks] == b'`' {
                ticks += 1;
            }
            let content_start = i + ticks;
            if last_run.get(&ticks) == Some(&i) {
                i = content_start;
                continue;
            }
            let mut scan = content_start;
            let mut close_pos = None;
            while scan < len {
                if bytes[scan] == b'`' {
                    let mut cticks = 1usize;
                    while scan + cticks < len && bytes[scan + cticks] == b'`' {
                        cticks += 1;
                    }
                    if cticks == ticks {
                        close_pos = Some(scan + cticks);
                        break;
                    }
                    scan += cticks;
                } else {
                    scan += 1;
                }
            }
            if let Some(after_close) = close_pos {
                if tick_start > prose_start {
                    out.push(ByteRange {
                        start: start + prose_start,
                        end: start + tick_start,
                        kind: RegionKind::Prose,
                    });
                }
                out.push(ByteRange {
                    start: start + tick_start,
                    end: start + after_close,
                    kind: RegionKind::InlineCode,
                });
                i = after_close;
                prose_start = i;
                continue;
            }
            i += ticks;
        } else {
            i += 1;
        }
    }

    if len > prose_start {
        out.push(ByteRange {
            start: start + prose_start,
            end: start + len,
            kind: RegionKind::Prose,
        });
    }
}

use super::phrases::{BUILTIN_TECH_ALLOWLIST, technical_fragment, technical_label};

/// Returns the default lowercase tech-ecosystem allowlist set.
pub fn default_ner_tech_allowlist() -> BTreeSet<String> {
    BUILTIN_TECH_ALLOWLIST
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

/// Evaluates whether a candidate Stage 2 NER span passes all Code-Awareness guards.
#[allow(clippy::too_many_arguments)]
pub fn is_valid_ner_candidate(
    full_text: &str,
    span: Span,
    entity_type: &EntityType,
    confidence: Confidence,
    ctx: &CodeContext,
    tech_allowlist_lower: &BTreeSet<String>,
    min_prose_confidence: Confidence,
    min_code_confidence: Confidence,
) -> bool {
    if ctx.overlaps_placeholder(span) {
        return false;
    }

    let Some(surface) = span.slice(full_text) else {
        return false;
    };
    let trimmed = surface.trim();
    if trimmed.len() < 3 {
        return false;
    }

    // 1. Region & confidence threshold check
    let region = ctx.region_for(span.start(), span.end());
    match region {
        RegionKind::CodeSyntax => return false,
        RegionKind::InlineCode | RegionKind::CodeStringOrComment => {
            if confidence < min_code_confidence {
                return false;
            }
        }
        RegionKind::Prose => {
            if confidence < min_prose_confidence {
                return false;
            }
        }
    }

    // 2. Reject spans containing code/URI/identifier punctuation
    //    (allow legal German suffix ` (haftungsbeschränkt)` on Organizations).
    let ug_suffix = " (haftungsbeschränkt)";
    let punct_body = if *entity_type == EntityType::Organization {
        trimmed.strip_suffix(ug_suffix).unwrap_or(trimmed)
    } else {
        trimmed
    };
    if punct_body.contains('_')
        || punct_body.contains("->")
        || punct_body.contains("=>")
        || punct_body.contains("://")
        || punct_body.contains('@')
        || punct_body.contains('<')
        || punct_body.contains('>')
        || punct_body.contains('(')
        || punct_body.contains(')')
        || punct_body.contains('[')
        || punct_body.contains(']')
        || punct_body.contains('{')
        || punct_body.contains('}')
        || punct_body.contains(';')
        || punct_body.contains('=')
        || punct_body.contains('$')
        || punct_body.contains('\\')
        || punct_body.contains('`')
    {
        return false;
    }

    // 3. Reject spans directly attached to code syntax in surrounding text
    let prev_byte = span
        .start()
        .checked_sub(1)
        .and_then(|i| full_text.as_bytes().get(i).copied());
    let next_byte = full_text.as_bytes().get(span.end()).copied();
    let prefix = &full_text[..span.start()];
    let follows_comment = prefix.ends_with("//") && !prefix.ends_with("://")
        || prefix
            .strip_suffix('#')
            .is_some_and(|p| p.is_empty() || p.ends_with(char::is_whitespace));
    if matches!(prev_byte, Some(b'_' | b'/' | b'\\' | b'$' | b'@' | b'#')) && !follows_comment {
        return false;
    }
    if prev_byte == Some(b'.') {
        // Method/field access `foo.Bar` (no whitespace after dot)
        return false;
    }
    if prev_byte == Some(b':')
        && span
            .start()
            .checked_sub(2)
            .and_then(|i| full_text.as_bytes().get(i).copied())
            == Some(b':')
    {
        return false;
    }
    if matches!(next_byte, Some(b'_' | b'(' | b'[' | b'/'))
        || next_byte == Some(b'<') && !full_text[span.end()..].starts_with("</")
    {
        return false;
    }
    if next_byte == Some(b':') && full_text.as_bytes().get(span.end() + 1).copied() == Some(b':') {
        return false;
    }

    // 4. Canonical whitespace-normalized text & tech allowlist check
    let canonical = localshield_core::SensitiveString::new(collapse_whitespace(trimmed));
    let canonical = canonical.expose();
    let lower = localshield_core::SensitiveString::new(canonical.to_lowercase());
    if tech_allowlist_lower.contains(lower.expose())
        || super::phrases::is_signoff_or_greeting(lower.expose())
    {
        return false;
    }

    let words: Vec<&str> = canonical.split(' ').filter(|w| !w.is_empty()).collect();
    if words.is_empty()
        || technical_label(&words, lower.expose())
        || technical_fragment(prefix, &words, &full_text[span.end()..])
    {
        return false;
    }

    // If every word in the span is individually a known tech allowlist term (e.g. "Rust Tokio"),
    // reject unless it ends with a legal company suffix.
    if !has_legal_company_suffix(&words)
        && words.iter().all(|w| {
            tech_allowlist_lower.contains(
                localshield_core::SensitiveString::new(w.trim_matches('.').to_lowercase()).expose(),
            )
        })
    {
        return false;
    }

    if next_byte == Some(b':') && words.last().is_some_and(|w| is_non_entity_german_label(w)) {
        return false;
    }
    let mut letters = canonical.chars().filter(|c| c.is_alphabetic()).peekable();
    if letters.peek().is_none()
        || letters.all(char::is_uppercase)
            && !has_legal_company_suffix(&words)
            && !(*entity_type == EntityType::Person
                && super::values::uppercase_contact(prefix, &words))
    {
        return false;
    }

    // Entity-specific checks apply to model predictions in every region. An
    // introductory capital and a following verb do not form a proper name.
    match entity_type {
        EntityType::Person => {
            !super::values::ui_name(prefix, trimmed, &full_text[span.end()..])
                && (words.len() >= 2
                    || region == RegionKind::Prose
                        && preceded_by_personal_salutation(full_text, span.start()))
                && (name_words(&words) || super::values::explicit_contact_name(prefix, trimmed))
                && !is_non_entity_german_label(words[0])
                && words[0] != "The"
                && !words.iter().any(|w| is_camel_case_identifier(w))
        }
        EntityType::Organization => {
            words.len() >= 2
                && starts_with_uppercase(words[0])
                && (has_legal_company_suffix(&words) || name_words(&words))
        }
        EntityType::Location => {
            // A house number or postal code must be a separate token. Type
            // parameters, hex bytes and argument names can also contain digits.
            if prev_byte == Some(b'(')
                && next_byte == Some(b')')
                && matches!(words.as_slice(), [index, "None"] if index.strip_suffix(',').is_some_and(|s| s.parse::<usize>().is_ok()))
            {
                return false;
            }
            if street(&words) || super::values::postal_address(trimmed) {
                return true;
            }
            if words.len() == 2 && house_number(words[1]) {
                // A short label plus a counter is common in logs and UIs.
                // Require a street marker, a longer address or an explicit field.
                return super::values::address_field(prefix);
            }
            words.iter().any(|w| house_number(w.trim_end_matches(',')))
                && words.iter().any(|w| {
                    starts_with_uppercase(w) && w.chars().filter(|c| c.is_alphabetic()).count() >= 3
                })
        }
        _ => true,
    }
}

pub(super) fn street(words: &[&str]) -> bool {
    let Some((first, rest)) = words.split_first() else {
        return false;
    };
    let Some((last, names)) = rest.split_last() else {
        return false;
    };
    if house_number(first) {
        return !names.is_empty()
            && name_words(names)
            && matches!(
                *last,
                "Street"
                    | "Road"
                    | "Avenue"
                    | "Drive"
                    | "Lane"
                    | "Place"
                    | "Way"
                    | "Boulevard"
                    | "Square"
                    | "St."
                    | "Rd."
                    | "Ave."
            );
    }
    let names = match words {
        [names @ .., number, letter]
            if letter.len() == 1
                && letter.starts_with(|c: char| c.is_ascii_alphabetic())
                && house_number(number) =>
        {
            names
        }
        [names @ .., number] if house_designator(number) => names,
        _ => return false,
    };
    let Some(stem) = names.last() else {
        return false;
    };
    if !name_words(names) || is_camel_case_identifier(stem) {
        return false;
    }
    if *stem == "Ring" && names.len() > 1 {
        return true;
    }
    let lower = localshield_core::SensitiveString::new(stem.to_lowercase());
    if lower.expose().ends_with("str.") && stem.len() > 4 {
        return true;
    }
    [
        "straße", "strasse", "platz", "gasse", "weg", "allee", "damm", "ufer", "markt", "chaussee",
        "steig",
    ]
    .iter()
    .any(|suffix| lower.expose().ends_with(suffix))
}

// Only a street marker gives ranges and apartment numbers their address
// meaning. Keep the ordinary house-number test strict for log counters.
fn house_designator(word: &str) -> bool {
    if let Some((from, to)) = word.split_once(['-', '–', '‑']) {
        return house_number(from) && house_number(to);
    }
    let mut parts = word.split('/');
    (1..=3).contains(&parts.clone().count()) && parts.all(house_number)
}

pub(super) fn name_words(words: &[&str]) -> bool {
    words.iter().enumerate().all(|(i, &word)| {
        if i > 0
            && i + 1 < words.len()
            && matches!(
                word,
                "van"
                    | "der"
                    | "von"
                    | "vom"
                    | "zu"
                    | "zur"
                    | "den"
                    | "de"
                    | "di"
                    | "du"
                    | "del"
                    | "da"
                    | "dos"
                    | "das"
                    | "la"
                    | "le"
                    | "al"
                    | "bin"
            )
        {
            return true;
        }
        let word = word.trim_end_matches('.');
        // A decomposed accent belongs to the preceding letter. Inspect
        // the input in place so replacement keeps the exact UTF-8 bytes.
        let mut letter = false;
        starts_with_uppercase(word)
            && word.chars().all(|c| {
                if matches!(c, '\u{300}'..='\u{36f}') {
                    return letter;
                }
                letter = c.is_alphabetic();
                letter || matches!(c, '-' | '\'' | '’')
            })
    })
}

pub(super) fn house_number(word: &str) -> bool {
    let count = word.bytes().take_while(u8::is_ascii_digit).count();
    (1..=5).contains(&count)
        && (word.len() == count
            || word.len() == count + 1 && word.as_bytes()[count].is_ascii_alphabetic())
}

/// Collapses runs of whitespace into a single ASCII space `' '`.
pub fn collapse_whitespace(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_space = false;
    for ch in s.trim().chars() {
        if ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    out
}

fn starts_with_uppercase(word: &str) -> bool {
    word.chars().next().is_some_and(char::is_uppercase)
}

fn is_camel_case_identifier(word: &str) -> bool {
    // Allow hyphenated names (`Wagenknecht-Hofmann`), `O'Connor`, `McDonald`, `MacArthur`
    if word.contains('-') || word.contains('\'') || word.contains('’') {
        return false;
    }
    if let Some(rest) = word.strip_prefix("Mc").or_else(|| word.strip_prefix("Mac")) {
        if rest.chars().next().is_some_and(char::is_uppercase)
            && rest.chars().skip(1).all(|c| !c.is_uppercase())
        {
            return false;
        }
    }
    let mut seen_lower = false;
    for ch in word.chars() {
        if ch.is_lowercase() {
            seen_lower = true;
        } else if ch.is_uppercase() && seen_lower {
            return true;
        }
    }
    false
}

pub(super) fn has_legal_company_suffix(words: &[&str]) -> bool {
    if words.len() >= 3
        && matches!(
            words[words.len() - 2..],
            ["UG" | "Unternehmergesellschaft", "(haftungsbeschränkt)"]
        )
    {
        return true;
    }
    let Some(&last_raw) = words.last() else {
        return false;
    };
    let last = last_raw.trim_matches('.');
    matches!(
        last,
        "GmbH"
            | "GesmbH"
            | "Ges.m.b.H"
            | "AG"
            | "KG"
            | "OHG"
            | "PartG"
            | "mbB"
            | "UG"
            | "SE"
            | "KGaA"
            | "GbR"
            | "eG"
            | "e.K"
            | "e.V"
            | "Inc"
            | "Incorporated"
            | "Ltd"
            | "Limited"
            | "LLC"
            | "LLP"
            | "Corp"
            | "Corporation"
            | "PLC"
            | "S.L"
            | "S.A"
            | "B.V"
            | "N.V"
            | "AB"
            | "Oy"
            | "SARL"
            | "Sàrl"
            | "SàRL"
            | "Sarl"
            | "Stiftung"
    )
}

pub(super) fn salutation(word: &str) -> bool {
    matches!(
        word.trim_end_matches('.'),
        "Herr" | "Herrn" | "Frau" | "Mr" | "Mrs" | "Ms"
    )
}

fn preceded_by_personal_salutation(full_text: &str, span_start: usize) -> bool {
    let prefix = full_text[..span_start].trim_end();
    const SALUTATIONS: &[&str] = &[
        "Herr", "Herrn", "Frau", "Mr.", "Mr", "Mrs.", "Mrs", "Ms.", "Ms",
    ];
    for sal in SALUTATIONS {
        if let Some(before) = prefix.strip_suffix(sal) {
            if before.is_empty()
                || before
                    .chars()
                    .next_back()
                    .is_some_and(|c| !c.is_alphanumeric())
            {
                return true;
            }
        }
    }
    false
}

pub(super) fn is_non_entity_german_label(first_word: &str) -> bool {
    let clean = first_word.trim_matches(|c: char| !c.is_alphabetic());
    matches!(
        clean,
        "Rechnung"
            | "Vertrag"
            | "Dienstleistungsvertrag"
            | "Ticket"
            | "Doppelte"
            | "Beschreibung"
            | "Aussteller"
            | "Empfänger"
            | "Ansprechpartner"
            | "Ansprechpartnerin"
            | "Mitarbeiter"
            | "Mitarbeiterin"
            | "Bearbeiter"
            | "Bearbeiterin"
            | "Sachbearbeiter"
            | "Sachbearbeiterin"
            | "Kunde"
            | "Kundin"
            | "Mandant"
            | "Firma"
            | "Kontakt"
            | "Projektleitung"
            | "Freiberuflicher"
            | "Berater"
            | "Bitte"
            | "Verwende"
            | "Prüfe"
            | "Gefunden"
            | "Rückgabe"
            | "Gültige"
            | "Ungültige"
            | "Leistungszeitraum"
            | "Nettobetrag"
            | "Gesamtbetrag"
            | "Gesamtpreis"
            | "Steuernummer"
            | "Abrechnungskonto"
            | "Projektkontext"
    )
}

fn is_nobiliary_particle_word(word: &str) -> bool {
    matches!(
        word,
        "van"
            | "der"
            | "von"
            | "vom"
            | "zu"
            | "zur"
            | "den"
            | "de"
            | "di"
            | "du"
            | "del"
            | "da"
            | "dos"
            | "das"
            | "la"
            | "le"
            | "al"
            | "bin"
    )
}

fn is_legal_suffix_token(word: &str) -> bool {
    word == "Unternehmergesellschaft" || has_legal_company_suffix(&[word])
}

fn is_postcode_token(word: &str) -> bool {
    let postcode = ["D-", "DE-", "A-", "AT-", "CH-", "FL-", "LI-", "L-", "LU-"]
        .iter()
        .find_map(|prefix| word.strip_prefix(prefix))
        .unwrap_or(word);
    (4..=5).contains(&postcode.len()) && postcode.bytes().all(|b| b.is_ascii_digit())
}

#[inline]
fn is_outer_trim_punct(c: char) -> bool {
    matches!(
        c,
        '\'' | '`'
            | ','
            | '!'
            | '?'
            | '*'
            | '~'
            | '–'
            | '—'
            | '„'
            | '“'
            | '”'
            | '‘'
            | '’'
            | '«'
            | '»'
            | '•'
            | '·'
            | '…'
            | '#'
    )
}

fn snap_left_word_boundary(text: &str, floor: usize, target: usize, max_walk: usize) -> usize {
    debug_assert!(text.is_char_boundary(floor));
    let mut pos = target.max(floor);
    while pos > floor && !text.is_char_boundary(pos) {
        pos -= 1;
    }
    let mut walked = 0usize;
    while pos > floor && walked < max_walk {
        let Some(prev_ch) = text[floor..pos].chars().next_back() else {
            break;
        };
        if prev_ch.is_whitespace() || prev_ch.is_ascii_punctuation() {
            break;
        }
        let len = prev_ch.len_utf8();
        pos -= len;
        walked += len;
    }
    pos
}

fn snap_right_word_boundary(
    text: &str,
    a_end: usize,
    ceil: usize,
    target: usize,
    max_walk: usize,
) -> usize {
    debug_assert!(text.is_char_boundary(ceil));
    let mut pos = target.min(ceil);
    while pos < ceil && !text.is_char_boundary(pos) {
        pos += 1;
    }
    // If `pos` landed inside a word, extend right only for short words (<= max_walk);
    // otherwise retreat cleanly to the preceding word boundary (never past `a_end`) so
    // long unrelated trailing prose words are not pulled into the slice.
    let mut probe = pos;
    let mut walked = 0usize;
    while probe < ceil && walked <= max_walk {
        let Some(next_ch) = text[probe..ceil].chars().next() else {
            break;
        };
        if next_ch.is_whitespace() || next_ch.is_ascii_punctuation() {
            return probe;
        }
        let len = next_ch.len_utf8();
        probe += len;
        walked += len;
    }
    if walked <= max_walk {
        return probe;
    }
    let mut back = pos;
    while back > a_end {
        let Some(prev_ch) = text[a_end..back].chars().next_back() else {
            break;
        };
        if prev_ch.is_whitespace() || prev_ch.is_ascii_punctuation() {
            return back;
        }
        back -= prev_ch.len_utf8();
    }
    pos
}

fn expand_anchor(
    full_text: &str,
    span_start: usize,
    span_end: usize,
    a_start: usize,
    a_end: usize,
) -> (usize, usize) {
    const LEFT_LABEL_CTX_BYTES: usize = 32;
    // Escaped line breaks expand to several punctuation tokens. Allow extra
    // context on both sides so salutations in serialized documents survive.
    let bytes = full_text.as_bytes();
    let before = &bytes[a_start.saturating_sub(24).max(span_start)..a_start];
    let after = &bytes[a_end..(a_end + 24).min(span_end)];
    let escaped = before.contains(&b'\\') || after.contains(&b'\\');
    let left_context = if escaped { 20 } else { 4 };
    // A comma can separate surnames, ordinary list items or a postal address.
    // Include the next word to let the model disambiguate these cases.
    let right_context = if escaped {
        24
    } else if bytes[a_end - 1] == b',' || after.first() == Some(&b',') {
        8
    } else {
        4
    };

    let label_probe_start = a_start.saturating_sub(36).max(span_start);
    let raw_colon = memchr::memrchr(b':', &bytes[label_probe_start..a_start])
        .map(|rel| label_probe_start + rel);
    let mut colon_pos = None;
    let mut numeric_colon_floor = None;
    if let Some(cpos) = raw_colon {
        let is_double_or_uri = bytes.get(cpos + 1) == Some(&b':')
            || (cpos > span_start && bytes[cpos - 1] == b':')
            || bytes.get(cpos + 1..cpos + 3) == Some(b"//");
        if !is_double_or_uri {
            let mut k = cpos;
            while k > span_start && matches!(bytes[k - 1], b' ' | b'\t' | b'"' | b'\'') {
                k -= 1;
            }
            if k > span_start && bytes[k - 1].is_ascii_digit() {
                // Numeric/section/timestamp colon (e.g. `Abschnitt 1.2:`, `12:30:`,
                // `src/foo.rs:42:`): treat as a clause boundary rather than a field label.
                let mut after = cpos + 1;
                while after < a_start && matches!(bytes[after], b' ' | b'\t') {
                    after += 1;
                }
                numeric_colon_floor = Some(after);
            } else {
                colon_pos = Some(cpos);
            }
        }
    }
    let has_sal_or_addr = preceded_by_personal_salutation(full_text, a_start)
        || super::values::address_field(&full_text[..a_start]);

    let left_limit = if let Some(cpos) = colon_pos {
        // Include the alphabetic field label directly preceding `:` (bounded to LEFT_LABEL_CTX_BYTES).
        let floor = a_start.saturating_sub(LEFT_LABEL_CTX_BYTES).max(span_start);
        let mut key_start = cpos;
        while key_start > floor && matches!(bytes[key_start - 1], b' ' | b'\t' | b'"' | b'\'') {
            key_start -= 1;
        }
        while key_start > floor {
            let b = bytes[key_start - 1];
            if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-') || b >= 0x80 {
                key_start -= 1;
            } else {
                break;
            }
        }
        while key_start > span_start && !full_text.is_char_boundary(key_start) {
            key_start -= 1;
        }
        key_start.min(a_start.saturating_sub(left_context).max(span_start))
    } else if has_sal_or_addr {
        a_start.saturating_sub(LEFT_LABEL_CTX_BYTES).max(span_start)
    } else if let Some(nc_floor) = numeric_colon_floor {
        nc_floor.max(a_start.saturating_sub(left_context).max(span_start))
    } else {
        a_start.saturating_sub(left_context).max(span_start)
    };

    let mut left_floor: Option<usize> = numeric_colon_floor.filter(|_| !has_sal_or_addr);
    // Stop left expansion at the preceding newline unless the prior line ends
    // with a field colon (`Kontakt:\n`), personal salutation, or address label.
    if let Some(rel_nl) = memchr::memrchr(b'\n', &bytes[left_limit..a_start]) {
        let nl = left_limit + rel_nl;
        let line_before = full_text[span_start..nl].trim_end();
        let keep_prev_line = line_before.ends_with(':') || has_sal_or_addr;
        if keep_prev_line {
            if let Some(prev_nl) = memchr::memrchr(b'\n', &bytes[left_limit..nl]) {
                let candidate = left_limit + prev_nl + 1;
                left_floor = Some(left_floor.map_or(candidate, |f| f.max(candidate)));
            }
        } else {
            let candidate = nl + 1;
            left_floor = Some(left_floor.map_or(candidate, |f| f.max(candidate)));
        }
    }
    let s_start = if let Some(floor) = left_floor {
        floor
    } else {
        let walk = if colon_pos.is_some() || has_sal_or_addr {
            16
        } else {
            8
        };
        snap_left_word_boundary(full_text, span_start, left_limit, walk)
    };

    let right_limit = a_end.saturating_add(right_context).min(span_end);
    let s_end = if let Some(rel_nl) = memchr::memchr(b'\n', &bytes[a_end..right_limit]) {
        a_end + rel_nl
    } else {
        snap_right_word_boundary(full_text, a_end, span_end, right_limit, 8)
    };

    (s_start.min(a_start), s_end.max(a_end))
}

#[inline]
fn is_hard_run_sep(c: char) -> bool {
    matches!(
        c,
        ',' | '!'
            | '?'
            | '—'
            | '–'
            | '…'
            | '*'
            | '`'
            | '“'
            | '”'
            | '„'
            | '«'
            | '»'
            | '•'
            | '·'
    )
}

fn is_name_word_clean(word: &str) -> bool {
    let mut letter = false;
    starts_with_uppercase(word)
        && word.chars().all(|c| {
            if matches!(c, '\u{300}'..='\u{36f}') {
                return letter;
            }
            letter = c.is_alphabetic();
            letter || matches!(c, '-' | '\'' | '’')
        })
}

fn is_in_allowlist_fast(word: &str, allowlist_lower: &BTreeSet<String>) -> bool {
    if allowlist_lower.is_empty() {
        return false;
    }
    let clean = word.trim_matches('.');
    if clean.is_empty() {
        return false;
    }
    if clean.is_ascii() && clean.len() <= 48 {
        let mut buf = [0u8; 48];
        for (dst, &b) in buf.iter_mut().zip(clean.as_bytes()) {
            *dst = b.to_ascii_lowercase();
        }
        if let Ok(s) = std::str::from_utf8(&buf[..clean.len()]) {
            return allowlist_lower.contains(s);
        }
    }
    let lower = localshield_core::SensitiveString::new(clean.to_lowercase());
    allowlist_lower.contains(lower.expose())
}

struct AnchorWord<'a> {
    start: usize,
    end: usize,
    line: u32,
    para: u32,
    clean: &'a str,
    is_upper: bool,
    is_upper_loc: bool,
    is_cap_name: bool,
    has_lower: bool,
    lead_sep: bool,
    trail_sep: bool,
    is_particle: bool,
    is_sal: bool,
    is_legal: bool,
    is_postcode: bool,
    is_house_or_plz: bool,
}

// After splitting fields at colons, an ISO time can leave a token such
// as "05Z" next to a capitalized log level. Only reject the seconds
// fragment itself. Keep scanning the rest of the line for all anchors.
fn utc_seconds(prefix: &[u8], word: &[u8]) -> bool {
    if !matches!(word, [b'0'..=b'5', b'0'..=b'9', b'Z']) {
        return false;
    }
    matches!(
        prefix,
        [
            ..,
            b'T',
            b'0'..=b'2',
            b'0'..=b'9',
            b':',
            b'0'..=b'5',
            b'0'..=b'9',
            b':'
        ]
    )
}

fn collect_span_candidate_slices(
    full_text: &str,
    span_start: usize,
    span_end: usize,
    tech_allowlist_lower: &BTreeSet<String>,
    out: &mut Vec<(usize, usize)>,
) {
    let slice = &full_text[span_start..span_end];
    if slice.len() < 3 {
        return;
    }
    let short_span = slice.len() <= 32;
    let mut words: Vec<AnchorWord<'_>> = Vec::with_capacity(32);

    let emit = |a_start: usize, a_end: usize, out: &mut Vec<(usize, usize)>| {
        if short_span {
            out.push((span_start, span_end));
        } else {
            out.push(expand_anchor(
                full_text, span_start, span_end, a_start, a_end,
            ));
        }
    };

    let mut part_off = span_start;
    for part in slice.split([
        '(', ')', '|', ';', ':', '"', '\\', '{', '}', '[', ']', '<', '>', '=',
    ]) {
        let p_start = part_off;
        let p_end = p_start + part.len();
        part_off = p_end + 1;
        let trimmed_start = part.trim_start();
        if trimmed_start.len() < 3 {
            continue;
        }
        let first_non_ws = p_start + (part.len() - trimmed_start.len());
        let prefix = &full_text[..first_non_ws];
        let pbytes = prefix.as_bytes();
        // Fast check whether `prefix` can end with a field delimiter (`:` / `=`) or salutation.
        let mut last_nb = pbytes.len();
        while last_nb > 0 && matches!(pbytes[last_nb - 1], b' ' | b'\t' | b'"' | b'\'' | b'`') {
            last_nb -= 1;
        }
        let has_field_delim = last_nb > 0 && matches!(pbytes[last_nb - 1], b':' | b'=');
        if has_field_delim
            && super::values::has_explicit_contact_prefix(prefix)
            && trimmed_start
                .bytes()
                .any(|b| b.is_ascii_alphabetic() || b >= 0x80)
        {
            let line_end = first_non_ws
                + memchr::memchr(b'\n', &full_text.as_bytes()[first_non_ws..p_end])
                    .unwrap_or(p_end - first_non_ws);
            if line_end > first_non_ws {
                emit(first_non_ws, line_end, out);
                if short_span {
                    return;
                }
            }
        }
        let prefix_addr = has_field_delim && super::values::address_field(prefix);
        // Every remaining anchor requires at least one uppercase/non-ASCII byte in `part`
        // unless `prefix_addr` allows bare address fields.
        if !prefix_addr
            && !trimmed_start
                .bytes()
                .any(|b| b.is_ascii_uppercase() || b >= 0x80)
        {
            continue;
        }
        let prefix_sal = last_nb > 0
            && matches!(pbytes[last_nb - 1], b'r' | b'n' | b'u' | b's' | b'.')
            && preceded_by_personal_salutation(full_text, first_non_ws);

        words.clear();
        let mut line = 0u32;
        let mut para = 0u32;
        let mut pos = 0usize;
        let p_bytes = part.as_bytes();
        let p_len = p_bytes.len();

        while pos < p_len {
            let mut nl_count = 0u32;
            while pos < p_len {
                let b = p_bytes[pos];
                if b <= b' ' {
                    if b == b'\n' {
                        nl_count += 1;
                    }
                    pos += 1;
                } else if b < 0x80 {
                    break;
                } else {
                    let Some(ch) = part[pos..].chars().next() else {
                        break;
                    };
                    if ch.is_whitespace() {
                        pos += ch.len_utf8();
                    } else {
                        break;
                    }
                }
            }
            if pos >= p_len {
                break;
            }
            if !words.is_empty() && nl_count > 0 {
                line += nl_count;
                if nl_count >= 2 {
                    para += 1;
                }
            }
            let w_rel_start = pos;
            while pos < p_len {
                let b = p_bytes[pos];
                if b <= b' ' {
                    break;
                } else if b < 0x80 {
                    pos += 1;
                } else {
                    let Some(ch) = part[pos..].chars().next() else {
                        break;
                    };
                    if ch.is_whitespace() {
                        break;
                    }
                    pos += ch.len_utf8();
                }
            }
            let w_rel_end = pos;

            let raw = &part[w_rel_start..w_rel_end];
            let rbytes = raw.as_bytes();
            let first_b = rbytes[0];
            let last_b = rbytes[rbytes.len() - 1];

            // Fast path for plain ASCII lowercase words (majority of prose tokens).
            if first_b.is_ascii_lowercase() && last_b.is_ascii_lowercase() {
                let is_particle = raw.len() <= 3 && is_nobiliary_particle_word(raw);
                let is_legal = raw.len() <= 4 && is_legal_suffix_token(raw);
                words.push(AnchorWord {
                    start: p_start + w_rel_start,
                    end: p_start + w_rel_end,
                    line,
                    para,
                    clean: raw,
                    is_upper: false,
                    is_upper_loc: false,
                    is_cap_name: false,
                    has_lower: false,
                    lead_sep: false,
                    trail_sep: false,
                    is_particle,
                    is_sal: false,
                    is_legal,
                    is_postcode: false,
                    is_house_or_plz: false,
                });
                continue;
            }

            let lead_sep = if first_b < 0x80 {
                matches!(first_b, b',' | b'!' | b'?' | b'*' | b'`')
            } else {
                raw.chars().next().is_some_and(is_hard_run_sep)
            };
            let trail_sep = if last_b < 0x80 {
                matches!(last_b, b',' | b'!' | b'?' | b'*' | b'`')
            } else {
                raw.chars().next_back().is_some_and(is_hard_run_sep)
            };
            let w = if first_b.is_ascii_alphanumeric() && last_b.is_ascii_alphanumeric() {
                raw
            } else {
                raw.trim_matches(is_outer_trim_punct)
            };
            let w_no_dot = w.trim_end_matches('.');
            let wb = w_no_dot.as_bytes();
            let starts_upper = if wb.is_empty() {
                false
            } else if wb[0] < 0x80 {
                wb[0].is_ascii_uppercase()
            } else {
                starts_with_uppercase(w_no_dot)
            };
            let is_upper =
                starts_upper && !wb.iter().any(|&b| matches!(b, b'_' | b'\\' | b'$' | b'@'));
            let is_upper_loc = is_upper
                && (w_no_dot.len() >= 3
                    && w_no_dot.chars().filter(|c| c.is_alphabetic()).count() >= 3
                    || matches!(w_no_dot, "St" | "Rd" | "Ave" | "Am" | "Im" | "An"));
            let is_cap_name = is_upper && is_name_word_clean(w_no_dot);
            let has_lower = is_cap_name
                && (if w_no_dot.is_ascii() {
                    wb.iter().any(u8::is_ascii_lowercase)
                } else {
                    w_no_dot.chars().any(char::is_lowercase)
                });
            let is_particle = !is_upper && wb.len() <= 3 && is_nobiliary_particle_word(w_no_dot);
            let is_sal = is_upper && w.len() <= 6 && salutation(w);
            let is_legal = !w.is_empty()
                && (is_legal_suffix_token(w)
                    || (!w_no_dot.is_empty() && is_legal_suffix_token(w_no_dot)));
            let maybe_digit = !wb.is_empty()
                && (wb[0].is_ascii_digit()
                    || wb.len() >= 6 && wb[1] == b'-'
                    || wb.len() >= 7 && wb[2] == b'-');
            let is_postcode = maybe_digit && is_postcode_token(w_no_dot);
            let is_house_or_plz = is_postcode
                || (maybe_digit
                    && wb[0].is_ascii_digit()
                    && (house_number(w_no_dot) || house_designator(w_no_dot))
                    && !utc_seconds(&full_text.as_bytes()[..p_start + w_rel_start], wb));

            words.push(AnchorWord {
                start: p_start + w_rel_start,
                end: p_start + w_rel_end,
                line,
                para,
                clean: w_no_dot,
                is_upper,
                is_upper_loc,
                is_cap_name,
                has_lower,
                lead_sep,
                trail_sep,
                is_particle,
                is_sal,
                is_legal,
                is_postcode,
                is_house_or_plz,
            });
        }

        if words.is_empty() {
            continue;
        }

        // Prefix personal salutation applies to the first word of the part.
        if prefix_sal && words[0].is_upper {
            emit(words[0].start, words[0].end, out);
            if short_span {
                return;
            }
        }

        // Track runs of capitalized name words (with up to 2 nobiliary particles).
        // Defer allowlist BTreeSet lookups until a 2-word run actually forms!
        let mut run_start_idx: Option<usize> = None;
        let mut run_para = 0u32;
        let mut run_has_lower = false;
        let mut run_has_non_tech: Option<bool> = None;
        let mut particle_run = 0u8;

        for i in 0..words.len() {
            let wi = &words[i];
            if wi.para != run_para || wi.lead_sep {
                run_start_idx = None;
                run_has_lower = false;
                run_has_non_tech = None;
                particle_run = 0;
            }
            if wi.is_cap_name {
                if let Some(rs_idx) = run_start_idx {
                    run_has_lower |= wi.has_lower;
                    let non_tech = match run_has_non_tech {
                        Some(true) => true,
                        Some(false) => !is_in_allowlist_fast(wi.clean, tech_allowlist_lower),
                        None => {
                            !is_in_allowlist_fast(words[rs_idx].clean, tech_allowlist_lower)
                                || !is_in_allowlist_fast(wi.clean, tech_allowlist_lower)
                        }
                    };
                    run_has_non_tech = Some(non_tech);
                    if run_has_lower && non_tech {
                        emit(words[rs_idx].start, wi.end, out);
                        if short_span {
                            return;
                        }
                    }
                    particle_run = 0;
                } else {
                    run_start_idx = Some(i);
                    run_para = wi.para;
                    run_has_lower = wi.has_lower;
                    run_has_non_tech = None;
                    particle_run = 0;
                }
                if wi.trail_sep {
                    run_start_idx = None;
                    run_has_lower = false;
                    run_has_non_tech = None;
                    particle_run = 0;
                }
            } else if run_start_idx.is_some() && !wi.trail_sep && wi.is_particle && particle_run < 2
            {
                run_has_lower = true;
                run_has_non_tech = Some(true);
                particle_run += 1;
            } else {
                run_start_idx = None;
                run_has_lower = false;
                run_has_non_tech = None;
                particle_run = 0;
            }

            // Salutation followed by an uppercase word within +1..=+4 words in same paragraph.
            if wi.is_sal {
                let mut end_sal = None;
                for wj in &words[i + 1..(i + 5).min(words.len())] {
                    if wj.para != wi.para {
                        break;
                    }
                    if wj.is_upper {
                        end_sal = Some(wj.end);
                    }
                }
                if let Some(e) = end_sal {
                    emit(wi.start, e, out);
                    if short_span {
                        return;
                    }
                }
            }

            // Legal company suffix preceded by an uppercase word within 7 words.
            if wi.is_legal {
                let mut org_start = None;
                for wj in &words[i.saturating_sub(7)..i] {
                    if wj.para == wi.para && wj.is_upper {
                        org_start = Some(wj.start);
                        break;
                    }
                }
                if let Some(os) = org_start {
                    let mut oe = wi.end;
                    if full_text[oe..span_end].starts_with(" (haftungsbeschränkt)") {
                        oe += " (haftungsbeschränkt)".len();
                    }
                    emit(os, oe, out);
                    if short_span {
                        return;
                    }
                }
            }

            // House number / house designator / postcode within ±6 words of an uppercase word
            // (same line for bare house numbers, same paragraph for postcodes or address fields).
            if wi.is_house_or_plz {
                if prefix_addr && wi.para == 0 {
                    let end_idx = (i + 3).min(words.len() - 1);
                    emit(words[0].start, words[end_idx].end, out);
                    if short_span {
                        return;
                    }
                } else {
                    let lo = i.saturating_sub(6);
                    let hi = (i + 6).min(words.len() - 1);
                    let mut loc_start = wi.start;
                    let mut loc_end = wi.end;
                    let mut found_upper = false;
                    for (j, wj) in words[lo..=hi].iter().enumerate() {
                        if lo + j == i {
                            continue;
                        }
                        let scope_ok = if wi.is_postcode {
                            wj.para == wi.para
                        } else {
                            wj.line == wi.line
                        };
                        if !scope_ok {
                            continue;
                        }
                        if wj.is_upper_loc || (wj.is_upper && wj.clean == "Ring") {
                            found_upper = true;
                            loc_start = loc_start.min(wj.start);
                            loc_end = loc_end.max(wj.end);
                        }
                    }
                    if found_upper {
                        emit(loc_start, loc_end, out);
                        if short_span {
                            return;
                        }
                    }
                }
            }
        }
    }
}

/// Sound necessary-condition check for whether `&full_text[start..end]` (which is
/// non-`CodeSyntax`) can contain any span accepted by `is_valid_ner_candidate`.
fn non_syntax_span_has_candidate(full_text: &str, start: usize, end: usize) -> bool {
    let slice = &full_text[start..end];
    let mut line_off = start;
    for line in slice.split_inclusive('\n') {
        let seg_start = line_off;
        line_off += line.len();
        let line = line.trim_end_matches(['\n', '\r']);
        if line.len() < 3 {
            continue;
        }
        // Split on hard delimiters that `decode_chunk_entities` and `is_valid_ner_candidate`
        // never allow inside an entity span.
        let mut part_off = seg_start;
        for part in line.split([
            '(', ')', '|', ';', ':', '"', '\\', '{', '}', '[', ']', '<', '>', '=',
        ]) {
            let p_start = part_off;
            part_off += part.len() + 1;
            let trimmed_start = part.trim_start();
            if trimmed_start.len() < 3 {
                continue;
            }
            let first_non_ws = p_start + (part.len() - trimmed_start.len());
            let prefix = &full_text[..first_non_ws];
            if super::values::has_explicit_contact_prefix(prefix)
                && trimmed_start
                    .bytes()
                    .any(|b| b.is_ascii_alphabetic() || b >= 0x80)
            {
                return true;
            }
            let prefix_sal = preceded_by_personal_salutation(full_text, first_non_ws);
            let prefix_addr = super::values::address_field(prefix);

            let mut prev_cap_name = false;
            let mut prev_particle_after_cap = false;
            let mut any_upper = false;
            let mut any_house = false;
            let mut any_legal = false;
            let mut any_sal = prefix_sal;
            let mut word_count = 0usize;

            for raw in trimmed_start.split_whitespace() {
                word_count += 1;
                // Strip outer standalone punctuation that `finalize_candidate` trims.
                let w = raw.trim_matches(|c: char| {
                    matches!(
                        c,
                        '\'' | '`'
                            | ','
                            | '!'
                            | '?'
                            | '*'
                            | '~'
                            | '–'
                            | '—'
                            | '„'
                            | '“'
                            | '”'
                            | '‘'
                            | '’'
                            | '«'
                            | '»'
                            | '•'
                            | '·'
                            | '…'
                            | '#'
                    )
                });
                let w_no_dot = w.trim_end_matches('.');
                if w_no_dot.is_empty() {
                    prev_cap_name = false;
                    prev_particle_after_cap = false;
                    continue;
                }
                if is_legal_suffix_token(w) || is_legal_suffix_token(w_no_dot) {
                    any_legal = true;
                    if word_count >= 2 && any_upper {
                        return true;
                    }
                }
                if salutation(w) {
                    any_sal = true;
                }
                if house_number(w_no_dot) || house_designator(w_no_dot) {
                    any_house = true;
                    if any_upper || prefix_addr {
                        return true;
                    }
                }
                // Check for uppercase-starting word (excluding forbidden code punctuation).
                let has_forbidden = w_no_dot
                    .bytes()
                    .any(|b| matches!(b, b'_' | b'\\' | b'$' | b'@'));
                if !has_forbidden && starts_with_uppercase(w_no_dot) {
                    any_upper = true;
                    if any_sal || any_house || (any_legal && word_count >= 2) {
                        return true;
                    }
                    // Candidate name word (for Person/Org 2+ word spans).
                    let is_cap_name = !w_no_dot.contains('/');
                    if is_cap_name {
                        if prev_cap_name || prev_particle_after_cap {
                            return true;
                        }
                        prev_cap_name = true;
                        prev_particle_after_cap = false;
                        continue;
                    }
                } else if prev_cap_name && is_nobiliary_particle_word(w_no_dot) {
                    prev_cap_name = false;
                    prev_particle_after_cap = true;
                    continue;
                }
                prev_cap_name = false;
                prev_particle_after_cap = false;
            }
        }
    }
    false
}

#[cfg(test)]
mod shipping_tests {
    use super::*;

    #[test]
    fn shipping_unclosed_backticks_keep_prose_and_find_inner_pairs() {
        // Adversarial, synthetic Markdown line with no equal-length closer.
        let mut text = String::new();
        for n in 3..1800 {
            text.extend(std::iter::repeat_n('`', n));
            text.push(' ');
        }
        let start = text.len();
        text.push_str("``x ` y`` tail");
        let before = std::time::Instant::now();
        let mut ranges = Vec::new();
        scan_inline_backticks(&text, 0, text.len(), &mut ranges);
        assert!(before.elapsed() < std::time::Duration::from_secs(2));
        assert_eq!(ranges.len(), 3);
        assert_eq!(ranges[0].kind, RegionKind::Prose);
        assert_eq!(ranges[0].end, start);
        assert_eq!(ranges[1].kind, RegionKind::InlineCode);
        assert_eq!(&text[ranges[1].start..ranges[1].end], "``x ` y``");
        assert_eq!(ranges[2].kind, RegionKind::Prose);
    }
}

#[cfg(test)]
mod scan_tests {
    use super::*;

    #[test]
    fn timestamp_seconds_are_not_street_numbers() {
        // Synthetic log fixture. Preserve real names and street numbers after the timestamp.
        let line = "2030-01-02T03:04:05Z INFO worker=42 status=200\n";
        let mut text = line.repeat(8);
        let terms = default_ner_tech_allowlist();
        let slices =
            |s: &str| CodeContext::analyze(s, ContentHint::Unknown).candidate_slices(s, &terms);
        assert!(slices(&text).is_empty());
        text.push_str("2030-01-02T03:04:05Z INFO Kontakt: Liora Fiktiva, Teststraße 12\n");
        let spans = slices(&text);
        for value in ["Liora Fiktiva", "Teststraße 12"] {
            assert!(spans.iter().any(|&(s, e)| text[s..e].contains(value)));
        }
    }
}
