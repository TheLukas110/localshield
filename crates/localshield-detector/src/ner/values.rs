//! Recognize short fields across source delimiters. A contact label, a
//! legal form or a street marker provides independent structural evidence.
//! Unlabelled names require a complete neural prediction of the isolated
//! value. Both paths use the original source offsets and Stage 2 controls.

use localshield_core::{Confidence, DetectorError, EntityType, Finding, Span};
use std::collections::HashSet;

use super::code_awareness::{
    CodeContext, has_legal_company_suffix, name_words, salutation, street,
};
use super::{
    BioLabel, LoadedModel, Stage2NerDetector, checked_finding, failed, finalize_candidate,
};

// Rule score for a complete, explicitly marked field. This is the default
// code threshold, not an ONNX probability. A stricter configuration requires
// the ordinary neural path to recognize the field on its own.
const FIELD_SCORE_BP: u16 = 8_000;

enum Form {
    Name,
    Field(EntityType),
}

/// Whether a decoded field label can provide the context for a personal name.
pub fn is_contact_key(label: &str) -> bool {
    [
        "Kontakt",
        "Ansprechpartner",
        "Ansprechpartnerin",
        "Contact",
        "Name",
        "fullName",
        "full_name",
    ]
    .iter()
    .any(|term| label.eq_ignore_ascii_case(term))
}

/// Whether a decoded field label can provide the context for a postal address.
pub fn is_address_key(field: &str) -> bool {
    ["Adresse", "Address", "Anschrift", "Street"]
        .iter()
        .any(|label| field.eq_ignore_ascii_case(label))
}

fn company_label(key: &str) -> bool {
    [
        "Mandant", "Firma", "Kunde", "Kundin", "Client", "Customer", "Company",
    ]
    .iter()
    .any(|label| key.eq_ignore_ascii_case(label))
}

pub(super) fn data_line(line: &str) -> bool {
    if line.split_once(':').is_some_and(|(key, value)| {
        let key = key.trim();
        (is_contact_key(key) || is_address_key(key) || company_label(key))
            && value.split_whitespace().nth(1).is_some()
    }) {
        return true;
    }
    // A code gate can contain a prose header followed by several fields,
    // e.g. "System: Mandant Example AG, Kontakt: ...".
    let first = fields(line).next().unwrap_or_default();
    let value = first.rsplit_once(':').map_or(first, |(_, after)| after);
    let mut words = value.split_whitespace();
    words.next().is_some_and(company_label)
        && words.next().is_some()
        && words.next().is_some()
        && matches!(
            fragment(first, 0, first),
            Some((_, _, Form::Field(EntityType::Organization)))
        )
}

fn field_key(prefix: &str) -> Option<&str> {
    // Limit look-behind to a field name and delimiters, including a quoted
    // JSON key or a source identifier. Never cross a line boundary.
    let start = (prefix.len().saturating_sub(96)..=prefix.len())
        .find(|&at| prefix.is_char_boundary(at))
        .unwrap_or(prefix.len());
    let prefix = &prefix[start..];
    let prefix = prefix.trim_end_matches([' ', '\t', '"', '\'', '`']);
    let key = prefix.strip_suffix([':', '='])?;
    let key = key.trim_end_matches([' ', '\t', '"', '\'', '`']);
    key.rsplit(|c: char| !c.is_alphanumeric() && c != '_')
        .next()
}

fn explicit_contact(prefix: &str) -> bool {
    field_key(prefix).is_some_and(|key| is_contact_key(key) && !key.eq_ignore_ascii_case("name"))
}

// Resolve a disagreement between the isolated field and the sequence model
// before either of the two rules is used for policy evaluation.
pub(super) fn named_entity(prefix: &str, value: &str, predicted: EntityType) -> EntityType {
    if matches!(predicted, EntityType::Person | EntityType::Organization) {
        let words: Vec<_> = value.split_whitespace().collect();
        if has_legal_company_suffix(&words) {
            return EntityType::Organization;
        }
        if explicit_contact(prefix) && (2..=5).contains(&words.len()) && name_words(&words) {
            return EntityType::Person;
        }
    }
    predicted
}

// Never strip the sole word before the legal form, or a label-shaped word
// inside a field that already has an explicit company label.
pub(super) fn company_start(prefix: &str, value: &str) -> usize {
    let mut words = value.split_whitespace();
    if words.next().is_some_and(company_label)
        && words.next().is_some()
        && words
            .next_back()
            .is_some_and(|last| has_legal_company_suffix(&[last]))
        && !field_key(prefix).is_some_and(company_label)
        && !prefix
            .split_whitespace()
            .next_back()
            .is_some_and(company_label)
    {
        if let Some((_, rest)) = value.split_once(char::is_whitespace) {
            return prefix.len() + value.len() - rest.trim_start().len();
        }
    }
    prefix.len()
}

pub(super) fn uppercase_contact(prefix: &str, words: &[&str]) -> bool {
    explicit_contact(prefix)
        && (2..=5).contains(&words.len())
        && words
            .iter()
            .all(|w| w.chars().filter(|c| c.is_alphabetic()).count() >= 3)
        && !words.iter().any(|w| {
            matches!(
                *w,
                "HTTP" | "UTF" | "DNS" | "JSON" | "XML" | "CLI" | "API" | "SQL"
            )
        })
}

pub(super) fn address_field(prefix: &str) -> bool {
    field_key(prefix).is_some_and(is_address_key)
}

// The suffix "ring" by itself is ambiguous (e.g. "Rendering 3").
fn address_shape(value: &str, words: &[&str], address: bool) -> bool {
    street(words)
        || postal_address(value)
        || address
            && matches!(words, [name, number]
            if name.ends_with("ring") && name_words(&[name]) && super::code_awareness::house_number(number))
}

// A location prediction can absorb a following label (e.g. ", Mail:").
// Shorten it only if the part before the delimiter is a complete address.
pub(super) fn address_end(text: &str, start: usize, end: usize) -> usize {
    if !text[end..].trim_start_matches([' ', '\t']).starts_with(':') {
        return end;
    }
    let Some((address, label)) = text[start..end].rsplit_once([',', '\t']) else {
        return end;
    };
    let address = address.trim_end();
    let label = label.trim();
    if !label.is_empty()
        && label.chars().all(|c| c.is_alphabetic() || c == '_')
        && address_shape(
            address,
            &address.split_whitespace().collect::<Vec<_>>(),
            address_field(&text[..start]),
        )
    {
        start + address.len()
    } else {
        end
    }
}

// Recognize the full street and postcode as one value. A model window
// may otherwise stop just before the city or after the house number.
pub(super) fn postal_address(value: &str) -> bool {
    value.split_once([',', '\n']).is_some_and(|(line, town)| {
        locality(town) && street(&line.split_whitespace().collect::<Vec<_>>())
    })
}

fn form(value: &str, contact: bool, address: bool) -> Option<Form> {
    let words: Vec<_> = value.split_whitespace().take(11).collect();
    if !(2..=10).contains(&words.len()) {
        return None;
    }
    if has_legal_company_suffix(&words)
        && words[0].starts_with(char::is_uppercase)
        && words[..words.len() - 1]
            .iter()
            .all(|w| *w == "&" || name_words(&[w]))
    {
        return Some(Form::Field(EntityType::Organization));
    }
    if address_shape(value, &words, address) {
        return Some(Form::Field(EntityType::Location));
    }
    if !name_words(&words) {
        return None;
    }
    if contact || matches!(words[0], "Dr." | "Prof.") {
        Some(Form::Field(EntityType::Person))
    } else if words.len() == 2 {
        Some(Form::Name)
    } else {
        None
    }
}

fn fragment<'a>(text: &str, at: usize, line: &'a str) -> Option<(usize, &'a str, Form)> {
    if line.len() > 256 {
        return None;
    }
    let mut value = line.rsplit_once(':').map_or(line, |(_, after)| after);
    value = value.trim_start_matches(|c: char| !c.is_alphanumeric());
    let prefix = &text[..at + line.len() - value.len()];
    let mut contact = field_key(prefix).is_some_and(is_contact_key);
    let address = address_field(prefix);
    if let Some((first, rest)) = value.split_once(char::is_whitespace) {
        if salutation(first) {
            contact = true;
            value = rest.trim_start();
        }
    }
    let start = at + line.len() - value.len();
    value = value.trim_end_matches(|c: char| {
        !c.is_alphanumeric() && !matches!(c, '.' | '\u{300}'..='\u{36f}')
    });
    if ![
        "Inc.", "Ltd.", "Corp.", "e.K.", "e.V.", "S.L.", "S.A.", "B.V.", "N.V.", " St.", " Rd.",
        " Ave.",
    ]
    .iter()
    .any(|suffix| value.ends_with(suffix))
    {
        value = value.trim_end_matches('.');
    }
    Some((start, value, form(value, contact, address)?))
}

// Keep commas in street addresses and whitespace inside names. A new
// label after a delimiter starts a separate field on the same line.
fn fields(mut line: &str) -> impl Iterator<Item = &str> {
    std::iter::from_fn(move || {
        if line.is_empty() {
            return None;
        }
        let mut end = line.len();
        for (i, _) in line.match_indices([',', ';', '|', '\t']) {
            // Bound lookahead even on long runs of tab separators.
            let raw = &line[i + 1..];
            let stop = raw.len().min(96);
            let stop = (stop.saturating_sub(3)..=stop)
                .rev()
                .find(|&at| raw.is_char_boundary(at))
                .unwrap_or(0);
            let next = raw[..stop].trim_start();
            let rest = next.trim_start_matches(|c: char| c.is_alphabetic() || c == '_');
            if rest.len() < next.len() && rest.trim_start().starts_with(':') {
                end = i + 1;
                break;
            }
        }
        let (field, rest) = line.split_at(end);
        line = rest;
        Some(field)
    })
}

pub(super) fn recover(
    detector: &Stage2NerDetector,
    model: &LoadedModel,
    text: &str,
    ctx: &CodeContext,
    findings: &mut Vec<Finding>,
) -> Result<(), DetectorError> {
    let max = detector.config.max_seq_len - 2;
    let score = Confidence::from_basis_points(FIELD_SCORE_BP)
        .map_err(|_| failed("invalid structured field score"))?;
    let mut seen: HashSet<_> = findings.iter().map(|f| f.span).collect();
    ctx.visit_values(text, |mut at, region| {
        for line in region.split_inclusive('\n').flat_map(fields) {
            let base = at;
            at += line.len();
            if let Some(spans) = contacts(text, base, line) {
                for span in spans {
                    if seen.insert(span) {
                        if let Some(finding) = checked_finding(
                            text,
                            span,
                            EntityType::Person,
                            score,
                            ctx,
                            &detector.config,
                            &detector.tech_allowlist_lower,
                        )? {
                            findings.push(finding);
                        }
                    }
                }
                continue;
            }
            let Some((start, value, kind)) = fragment(text, base, line) else {
                continue;
            };
            let mut end = start + value.len();
            if matches!(kind, Form::Field(EntityType::Location)) && !postal_address(value) {
                end = address_continuation(text, start, end);
            }
            let span = Span::within(text, start, end)
                .map_err(|_| failed("invalid structured field span"))?;
            if !seen.insert(span) {
                continue;
            }
            if let Form::Field(entity) = kind {
                if let Some(finding) = checked_finding(
                    text,
                    span,
                    entity,
                    score,
                    ctx,
                    &detector.config,
                    &detector.tech_allowlist_lower,
                )? {
                    findings.push(finding);
                }
                continue;
            }
            let mut pieces: Vec<_> = model.tokenizer.pieces(value, max).take(max + 1).collect();
            if pieces.len() > max || pieces.is_empty() {
                continue;
            }
            for sw in &mut pieces {
                sw.byte_start += start;
                sw.byte_end += start;
            }
            let words = model.predict_words(&pieces)?;
            if words[0].label != BioLabel::Begin(EntityType::Person)
                || words[1..]
                    .iter()
                    .any(|w| w.label != BioLabel::Inside(EntityType::Person))
            {
                continue;
            }
            if let Some(finding) = finalize_candidate(
                text,
                &words,
                EntityType::Person,
                ctx,
                &detector.config,
                &detector.tech_allowlist_lower,
            )? {
                findings.push(finding);
            }
        }
        Ok(())
    })
}

/// Only technical word pairs in an explicitly marked UI action lose the
/// additional name-field signal. The standalone scan remains mandatory.
pub fn is_ui_label(value: &str) -> bool {
    let mut parts = value.split_whitespace();
    let (Some(first), Some(last), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    matches!(
        first,
        "Open" | "Save" | "Close" | "New" | "Edit" | "Delete" | "Select" | "Show" | "Hide"
    ) && matches!(
        last,
        "File" | "Folder" | "Project" | "Window" | "Tab" | "Document" | "Settings"
    ) || first == "Sign" && matches!(last, "In" | "Out" | "Up")
        || matches!(
            first,
            "File"
                | "Code"
                | "Page"
                | "Error"
                | "Quick"
                | "Database"
                | "Query"
                | "Tool"
                | "Markdown"
                | "Default"
                | "Event"
                | "Rule"
                | "Color"
                | "Project"
                | "User"
                | "Application"
                | "Account"
                | "Build"
                | "Network"
                | "Image"
                | "Text"
                | "Document"
        ) && matches!(
            last,
            "Upload"
                | "Download"
                | "Review"
                | "Layout"
                | "Details"
                | "Start"
                | "Connection"
                | "Parser"
                | "Arguments"
                | "Preview"
                | "Theme"
                | "Listener"
                | "Engine"
                | "Picker"
                | "Settings"
                | "Status"
                | "Profile"
                | "Editor"
                | "Options"
        )
}

pub(super) fn ui_name(prefix: &str, surface: &str, after: &str) -> bool {
    if !field_key(prefix).is_some_and(|s| s.eq_ignore_ascii_case("name")) || !is_ui_label(surface) {
        return false;
    }
    let kind = |field: &str| {
        field.split_once(':').is_some_and(|(key, value)| {
            key.trim().trim_matches(['"', '\'']) == "kind"
                && value.trim().trim_matches(['"', '\'']) == "ui_action"
        })
    };
    // Only inspect siblings of this field. Do not inherit the kind from
    // adjacent objects, properties of nested objects or other records.
    let before = prefix
        .char_indices()
        .rev()
        .nth(512)
        .map_or(prefix, |(i, _)| &prefix[i..]);
    if before.trim_end().ends_with('"') {
        let end = after
            .char_indices()
            .nth(512)
            .map_or(after.len(), |(i, _)| i);
        let head = before.rsplit(['{', '}']).next().unwrap_or_default();
        let tail = after[..end].split(['{', '}']).next().unwrap_or_default();
        head.split(',').chain(tail.split(',')).any(kind)
    } else {
        before.lines().rev().nth(1).is_some_and(kind)
    }
}

// Split complete lists only, so a conjunction in a legal company name,
// incomplete clause or neighboring field cannot manufacture a new person.
fn contacts(text: &str, base: usize, line: &str) -> Option<Vec<Span>> {
    if line.len() > 256 {
        return None;
    }
    let value = line
        .rsplit_once(':')
        .map_or(line, |(_, rest)| rest)
        .trim_start_matches([' ', '\t', '"', '\'']);
    let mut pos = base + line.len() - value.len();
    if !field_key(&text[..pos]).is_some_and(is_contact_key) {
        return None;
    }
    let mut rest = value.trim_end_matches(['\n', '\r', ';', ',', '|', '\t', ' ', '"', '\'', '.']);
    let mut spans = Vec::new();
    loop {
        let sep = [",", " & ", " und ", " and "]
            .into_iter()
            .filter_map(|s| rest.find(s).map(|i| (i, s.len())))
            .min();
        let (end, skip) = sep.unwrap_or((rest.len(), 0));
        let part = rest[..end].trim_end();
        if !matches!(
            form(part, true, false),
            Some(Form::Field(EntityType::Person))
        ) {
            return None;
        }
        spans.push(Span::within(text, pos, pos + part.len()).ok()?);
        if skip == 0 {
            break;
        }
        let next = rest[end + skip..].trim_start();
        pos += rest.len() - next.len();
        rest = next;
    }
    (spans.len() > 1).then_some(spans)
}

pub(super) fn locality(line: &str) -> bool {
    let Some((postcode, town)) = line.trim().split_once(char::is_whitespace) else {
        return false;
    };
    if !(4..=5).contains(&postcode.len()) || !postcode.bytes().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let words: Vec<_> = town.split_whitespace().take(6).collect();
    (1..=5).contains(&words.len()) && name_words(&words)
}

fn address_continuation(text: &str, start: usize, end: usize) -> usize {
    if !address_field(&text[..start]) {
        return end;
    }
    let Some(tail) = text[end..]
        .trim_start_matches([' ', '\t', '\r'])
        .strip_prefix('\n')
    else {
        return end;
    };
    let next = tail.lines().next().unwrap_or_default().trim_end();
    if next.len() <= 128 && locality(next) {
        text.len() - tail.len() + next.len()
    } else {
        end
    }
}
