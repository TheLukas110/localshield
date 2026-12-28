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
            if raw.contains(['"', '\'', '`']) {
                let body = raw.trim_start_matches(['/', '*', '#', '!']);
                let base = region.end - body.len();
                for inner in analyze_raw_code(text, base, region.end) {
                    if inner.kind == RegionKind::CodeStringOrComment {
                        visit(inner.start, &text[inner.start..inner.end])?;
                    }
                }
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
            for line in full_text[base + s..base + e].split_inclusive('\n') {
                // A quoted fragment in the middle of a line is not a new
                // line. Re-reading its entire prefix for every quote made
                // long Markdown lines quadratic during value recovery.
                let before = &full_text[..base + at];
                let previous = before.strip_suffix('\n').map(|s| {
                    s.rsplit('\n')
                        .next()
                        .unwrap_or_default()
                        .trim_end_matches('\r')
                });
                let is_csv_row =
                    csv_delim.is_some_and(|d| !line.trim().is_empty() && line.contains(d));
                let promoted = is_csv_row
                    || super::values::data_line(line)
                    || super::values::xml_contact_line(line)
                    || super::values::prose_cue_line(line)
                    || super::phrases::is_closing_signoff(line)
                    || previous.is_some_and(super::phrases::is_closing_signoff)
                    || super::values::locality(line)
                        && previous
                            .and_then(|s| s.split_once(':'))
                            .is_some_and(|(key, _)| super::values::is_address_key(key.trim()));
                if !is_csv_row {
                    csv_delim = super::values::csv_contact_header(line).map(|(d, _)| d);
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
    if !bytes.contains(&b'`') {
        out.push(ByteRange {
            start,
            end,
            kind: RegionKind::Prose,
        });
        return;
    }
    let len = bytes.len();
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
