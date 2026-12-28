//! Recognize short fields across source delimiters. A contact label, a
//! legal form or a street marker provides independent structural evidence.
//! Unlabelled names require a complete neural prediction of the isolated
//! value. Both paths use the original source offsets and Stage 2 controls.

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use localshield_core::{Confidence, DetectorError, EntityType, Finding, Span};
use std::collections::{HashMap, HashSet, hash_map::Entry};
use std::sync::OnceLock;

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
        "contactName",
        "contact_name",
        "contactPerson",
        "contact_person",
        "Name",
        "fullName",
        "full_name",
        "billingName",
        "billing_name",
        "customerName",
        "customer_name",
        "clientName",
        "client_name",
        "employeeName",
        "employee_name",
        "Mitarbeiter",
        "Mitarbeiterin",
        "Bearbeiter",
        "Bearbeiterin",
        "Sachbearbeiter",
        "Sachbearbeiterin",
        "Author",
        "Autor",
        "Autorin",
        "Co-authored-by",
        "Signed-off-by",
        "Reviewed-by",
        "Acked-by",
        "Committed-by",
        "Reported-by",
        "Tested-by",
    ]
    .iter()
    .any(|term| label.eq_ignore_ascii_case(term))
}

fn explicit_contact_key(label: &str) -> bool {
    is_contact_key(label) && !label.eq_ignore_ascii_case("name")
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
    if !line.contains(':') {
        // Without ':', only lines starting with a company label (`Mandant Example AG`) match.
        let mut words = line.split_whitespace();
        return words.next().is_some_and(company_label)
            && words.next().is_some()
            && words.next().is_some()
            && matches!(
                fragment(line, 0, line),
                Some((_, _, Form::Field(EntityType::Organization)))
            );
    }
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
    key.rsplit(|c: char| !c.is_alphanumeric() && !matches!(c, '_' | '-'))
        .next()
}

fn explicit_contact(prefix: &str) -> bool {
    field_key(prefix).is_some_and(explicit_contact_key)
}

pub(super) fn has_explicit_contact_prefix(prefix: &str) -> bool {
    explicit_contact(prefix)
}

// Explicit contact fields may format a name as `Last, First` (single surname +
// given name) rather than `First Last`. Multi-person lists (`A B, C D`) are
// handled earlier by `contacts()`.
fn comma_inverted_name(value: &str) -> bool {
    let Some((last, first)) = value.split_once(',') else {
        return false;
    };
    if first.contains(',') {
        return false;
    }
    let last_words: Vec<_> = last.split_whitespace().collect();
    let first_words: Vec<_> = first.split_whitespace().collect();
    (1..=2).contains(&last_words.len())
        && (1..=2).contains(&first_words.len())
        && name_words(&last_words)
        && name_words(&first_words)
        && !has_legal_company_suffix(&last_words)
        && !has_legal_company_suffix(&first_words)
}

// Explicit contact fields (never bare `name:` or unlabelled prose) may contain
// all-lowercase personal names such as `Kontakt: liora fiktiva`.
fn lowercase_contact_name(value: &str) -> bool {
    let words: Vec<_> = value.split_whitespace().collect();
    if !(2..=3).contains(&words.len()) {
        return false;
    }
    words.iter().all(|w| {
        let mut chars = w.chars();
        let Some(first) = chars.next() else {
            return false;
        };
        let mut letter_count = usize::from(first.is_lowercase());
        if letter_count == 0 {
            return false;
        }
        let mut prev_letter = true;
        for c in chars {
            if matches!(c, '\u{300}'..='\u{36f}') {
                if !prev_letter {
                    return false;
                }
                continue;
            }
            if c.is_lowercase() {
                letter_count += 1;
                prev_letter = true;
            } else if matches!(c, '-' | '\'' | '’') && prev_letter {
                prev_letter = false;
            } else {
                return false;
            }
        }
        letter_count >= 2
            && !matches!(
                *w,
                "none"
                    | "null"
                    | "nil"
                    | "unknown"
                    | "default"
                    | "missing"
                    | "required"
                    | "optional"
                    | "empty"
                    | "true"
                    | "false"
                    | "not"
                    | "available"
                    | "set"
                    | "pending"
                    | "todo"
                    | "tbd"
                    | "no"
                    | "yes"
                    | "ja"
                    | "nein"
                    | "see"
                    | "below"
                    | "above"
                    | "unbekannt"
                    | "keine"
                    | "kein"
                    | "angabe"
                    | "nicht"
                    | "angegeben"
                    | "siehe"
                    | "unten"
                    | "oben"
                    | "oder"
                    | "und"
                    | "and"
                    | "or"
                    | "the"
                    | "for"
                    | "with"
                    | "from"
                    | "this"
                    | "that"
                    | "here"
                    | "there"
                    | "test"
                    | "example"
                    | "sample"
                    | "dummy"
                    | "admin"
                    | "root"
                    | "user"
                    | "guest"
                    | "support"
                    | "info"
                    | "sales"
                    | "billing"
                    | "contact"
                    | "name"
                    | "value"
                    | "string"
                    | "number"
                    | "error"
                    | "failed"
                    | "invalid"
                    | "valid"
                    | "active"
                    | "inactive"
                    | "enabled"
                    | "disabled"
                    | "rotate"
                    | "monthly"
                    | "daily"
                    | "weekly"
            )
    })
}

pub(super) fn explicit_contact_name(prefix: &str, value: &str) -> bool {
    explicit_contact(prefix) && (comma_inverted_name(value) || lowercase_contact_name(value))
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

fn form(value: &str, contact: bool, explicit: bool, address: bool) -> Option<Form> {
    let mut words_buf = [""; 11];
    let mut word_len = 0usize;
    for w in value.split_whitespace() {
        if word_len == 11 {
            return None;
        }
        words_buf[word_len] = w;
        word_len += 1;
    }
    if !(2..=10).contains(&word_len) {
        return None;
    }
    let words = &words_buf[..word_len];
    if has_legal_company_suffix(&words) {
        let suffix_len = if words.len() >= 3
            && matches!(
                words[words.len() - 2..],
                ["UG" | "Unternehmergesellschaft", "(haftungsbeschränkt)"]
            ) {
            2
        } else {
            1
        };
        if words[0].starts_with(char::is_uppercase)
            && words[..words.len() - suffix_len]
                .iter()
                .all(|w| *w == "&" || name_words(&[w]))
        {
            return Some(Form::Field(EntityType::Organization));
        }
    }
    if address_shape(value, &words, address) {
        return Some(Form::Field(EntityType::Location));
    }
    if explicit && (comma_inverted_name(value) || lowercase_contact_name(value)) {
        return Some(Form::Field(EntityType::Person));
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

fn prev_line_is_signoff(text: &str, base: usize) -> bool {
    let Some(before) = text[..base].strip_suffix('\n') else {
        return false;
    };
    let prev = before
        .strip_suffix('\r')
        .unwrap_or(before)
        .rsplit('\n')
        .next()
        .unwrap_or_default();
    super::phrases::is_closing_signoff(prev)
}

fn fragment<'a>(text: &str, at: usize, line: &'a str) -> Option<(usize, &'a str, Form)> {
    if line.len() > 256 {
        return None;
    }
    let signoff_follow = !line.contains(':') && prev_line_is_signoff(text, at);
    let mut value = line.rsplit_once(':').map_or(line, |(_, after)| after);
    value = value.trim_start_matches(|c: char| !c.is_alphanumeric());
    let prefix = &text[..at + line.len() - value.len()];
    let explicit = explicit_contact(prefix);
    let mut contact = signoff_follow || field_key(prefix).is_some_and(is_contact_key);
    let address = address_field(prefix);
    if let Some((first, rest)) = value.split_once(char::is_whitespace) {
        if salutation(first) {
            contact = true;
            value = rest.trim_start();
        }
    }
    let start = at + line.len() - value.len();
    // Git author trailers keep the address as a separate entity.
    if explicit {
        if let Some((name, mail)) = value
            .trim_end()
            .strip_suffix('>')
            .and_then(|s| s.rsplit_once(" <"))
        {
            if mail.contains('@') && !mail.contains(char::is_whitespace) {
                value = name.trim_end();
            }
        }
    }
    let trimmed_ws = value.trim_end();
    if trimmed_ws.ends_with("(haftungsbeschränkt)") {
        value = trimmed_ws;
    } else {
        value = value.trim_end_matches(|c: char| {
            !c.is_alphanumeric() && !matches!(c, '.' | '\u{300}'..='\u{36f}')
        });
    }
    if ![
        "Inc.", "Ltd.", "Corp.", "e.K.", "e.V.", "S.L.", "S.A.", "B.V.", "N.V.", " St.", " Rd.",
        " Ave.",
    ]
    .iter()
    .any(|suffix| value.ends_with(suffix))
    {
        value = value.trim_end_matches('.');
    }
    Some((start, value, form(value, contact, explicit, address)?))
}

// Keep commas in street addresses and whitespace inside names. A new
// label after a delimiter starts a separate field on the same line.
fn fields(mut line: &str) -> impl Iterator<Item = &str> {
    let has_colon = memchr::memchr(b':', line.as_bytes()).is_some();
    std::iter::from_fn(move || {
        if line.is_empty() {
            return None;
        }
        if !has_colon {
            let all = line;
            line = "";
            return Some(all);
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

// Keep word offsets relative to the borrowed value. Context, gate, confidence
// and code-region filtering still run separately at every original position.
fn predict_name(
    detector: &Stage2NerDetector,
    model: &LoadedModel,
    value: &str,
    scratch: &mut super::native::Scratch,
    scan_cache: Option<&super::ScanNerCache>,
) -> Result<Option<Vec<super::WordPred>>, DetectorError> {
    let canonical =
        localshield_core::SensitiveString::new(super::code_awareness::collapse_whitespace(value));
    let lower = localshield_core::SensitiveString::new(canonical.expose().to_lowercase());
    if detector.tech_allowlist_lower.contains(lower.expose())
        || super::phrases::technical_label(
            &canonical.expose().split_whitespace().collect::<Vec<_>>(),
            lower.expose(),
        )
    {
        return Ok(None);
    }
    let max = detector.config.max_seq_len - 2;
    let pieces: Vec<_> = model.tokenizer.pieces(value, max).take(max + 1).collect();
    if pieces.len() > max || pieces.is_empty() {
        return Ok(None);
    }
    let words = model.predict_words(&pieces, None, scratch, scan_cache)?;
    let Some((first, rest)) = words.split_first() else {
        return Err(failed("empty structured name prediction"));
    };
    if first.label != BioLabel::Begin(EntityType::Person)
        || rest
            .iter()
            .any(|w| w.label != BioLabel::Inside(EntityType::Person))
    {
        return Ok(None);
    }
    Ok(Some(words))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn recover(
    detector: &Stage2NerDetector,
    model: &LoadedModel,
    text: &str,
    ctx: &CodeContext,
    findings: &mut Vec<Finding>,
    scratch: &mut super::native::Scratch,
    scan_cache: Option<&super::ScanNerCache>,
    check: &dyn Fn() -> Result<(), DetectorError>,
) -> Result<(), DetectorError> {
    check()?;
    let mut names = HashMap::new();
    let score = Confidence::from_basis_points(FIELD_SCORE_BP)
        .map_err(|_| failed("invalid structured field score"))?;
    let mut seen: HashSet<_> = findings.iter().map(|f| f.span).collect();
    recover_structured_contacts(detector, text, ctx, score, &mut seen, findings)?;
    check()?;
    recover_prose_cues(detector, text, ctx, score, &mut seen, findings)?;
    ctx.visit_values(text, |mut at, region| {
        for line in region.split_inclusive('\n').flat_map(fields) {
            check()?;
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
            let prediction = match names.entry(value) {
                Entry::Vacant(slot) => {
                    slot.insert(predict_name(detector, model, value, scratch, scan_cache)?)
                }
                Entry::Occupied(slot) => slot.into_mut(),
            };
            let Some(mut words) = prediction.clone() else {
                continue;
            };
            for word in &mut words {
                word.byte_start += start;
                word.byte_end += start;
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

/// Whether a sibling `kind` field denotes a UI element or workflow action
/// rather than a contact or person record.
pub fn is_ui_kind(kind: &str) -> bool {
    matches!(
        kind,
        "ui_action" | "menu" | "menuitem" | "button" | "action" | "command" | "toolbar"
    )
}

/// Only technical word pairs in an explicitly marked UI action or workflow
/// step lose the additional name-field signal. The standalone scan remains mandatory.
pub fn is_ui_label(value: &str) -> bool {
    let mut parts = value.split_whitespace();
    let (Some(first), Some(last), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    if (first, last) == ("Checkout", "Repository") {
        return true;
    }
    matches!(
        first,
        "Open"
            | "Save"
            | "Close"
            | "New"
            | "Edit"
            | "Delete"
            | "Select"
            | "Show"
            | "Hide"
            | "Clear"
            | "Export"
            | "Import"
            | "Run"
            | "Build"
            | "Test"
            | "Deploy"
            | "Lint"
            | "Check"
            | "Format"
            | "Publish"
            | "Release"
            | "Install"
            | "Update"
            | "Create"
            | "Remove"
            | "Reset"
            | "Refresh"
            | "Reload"
            | "Copy"
            | "Paste"
            | "Toggle"
            | "Enable"
            | "Disable"
            | "Print"
            | "Share"
            | "Sync"
            | "Send"
            | "Submit"
            | "Cancel"
            | "Apply"
            | "Confirm"
            | "Add"
            | "Upload"
            | "Download"
            | "Search"
            | "Filter"
            | "Sort"
            | "View"
            | "Preview"
            | "Start"
            | "Stop"
            | "Restart"
    ) && matches!(
        last,
        "File"
            | "Files"
            | "Folder"
            | "Project"
            | "Window"
            | "Tab"
            | "Document"
            | "Documentation"
            | "Docs"
            | "Settings"
            | "Changes"
            | "Cache"
            | "Report"
            | "Tests"
            | "Test"
            | "Build"
            | "Artifacts"
            | "Logs"
            | "History"
            | "Data"
            | "Config"
            | "Configuration"
            | "Workspace"
            | "Branch"
            | "Code"
            | "Dependencies"
            | "Packages"
            | "Images"
            | "Container"
            | "Server"
            | "Service"
            | "Database"
            | "Schema"
            | "Migration"
            | "Checks"
            | "Linter"
            | "Benchmarks"
            | "Coverage"
            | "Pipeline"
            | "Workflow"
            | "Action"
            | "Menu"
            | "Dialog"
            | "Panel"
            | "Sidebar"
            | "View"
            | "Theme"
            | "Layout"
            | "Session"
            | "Token"
            | "Key"
            | "Keys"
            | "Secrets"
            | "Export"
            | "Output"
            | "Input"
            | "Buffer"
            | "Selection"
            | "Items"
            | "List"
            | "Table"
            | "Graph"
            | "Chart"
            | "Index"
            | "Audit"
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
                && is_ui_kind(value.trim().trim_matches(['"', '\'']))
        })
    };
    let workflow_sibling = |line: &str| {
        line.split_once(':').is_some_and(|(key, _)| {
            matches!(
                key.trim().trim_start_matches("- ").trim(),
                "on" | "run" | "uses" | "runs-on" | "steps" | "jobs"
            )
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
        let prev_line = before.lines().rev().nth(1);
        let next_line = after
            .split_once('\n')
            .and_then(|(_, rest)| rest.lines().next());
        prev_line.is_some_and(kind)
            || next_line.is_some_and(|line| kind(line) || workflow_sibling(line))
    }
}

// Split complete lists only, so a conjunction in a legal company name,
// incomplete clause or neighboring field cannot manufacture a new person.
fn contacts(text: &str, base: usize, line: &str) -> Option<Vec<Span>> {
    if line.len() > 256 {
        return None;
    }
    let has_colon = memchr::memchr(b':', line.as_bytes()).is_some();
    if !has_colon {
        let before = text[..base].trim_end_matches([' ', '\t', '"', '\'', '`']);
        if !before.ends_with([':', '=']) {
            return None;
        }
    }
    let value = if has_colon {
        line.rsplit_once(':').map_or(line, |(_, rest)| rest)
    } else {
        line
    }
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
            form(part, true, false, false),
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
    let Some((raw_postcode, town)) = line.trim().split_once(char::is_whitespace) else {
        return false;
    };
    let postcode = ["D-", "DE-", "A-", "AT-", "CH-", "FL-", "LI-", "L-", "LU-"]
        .iter()
        .find_map(|prefix| raw_postcode.strip_prefix(prefix))
        .unwrap_or(raw_postcode);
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

fn push_person_span(
    detector: &Stage2NerDetector,
    text: &str,
    ctx: &CodeContext,
    score: Confidence,
    (start, end): (usize, usize),
    seen: &mut HashSet<Span>,
    findings: &mut Vec<Finding>,
) -> Result<(), DetectorError> {
    if start >= end {
        return Ok(());
    }
    let span =
        Span::within(text, start, end).map_err(|_| failed("invalid structured contact span"))?;
    if !seen.insert(span) || findings.iter().any(|f| f.span.overlaps(&span)) {
        return Ok(());
    }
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
    Ok(())
}

// Lightweight line classifiers used by `code_awareness::analyze_raw_code` so
// explicit contact XML/CSV/prose snippets remain protected under ContentHint::Code.
pub(super) fn xml_contact_line(line: &str) -> bool {
    if memchr::memmem::find(line.as_bytes(), b"</").is_none() {
        return false;
    }
    let mut rest = line;
    while let Some((_, after)) = rest.split_once('<') {
        rest = after;
        let tag_len = after
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':'))
            .count();
        if tag_len == 0 || tag_len > 48 {
            continue;
        }
        let tag = &after[..tag_len];
        let local = tag.rsplit(':').next().unwrap_or(tag);
        if !explicit_contact_key(local) {
            continue;
        }
        let Some((_, body_rest)) = after[tag_len..].split_once('>') else {
            continue;
        };
        if let Some((body, _)) = body_rest.split_once(&format!("</{tag}>")) {
            let trimmed = body.trim();
            if !trimmed.contains('<')
                && matches!(
                    form(trimmed, true, true, false),
                    Some(Form::Field(EntityType::Person))
                )
            {
                return true;
            }
        }
    }
    false
}

pub(super) fn csv_contact_header(line: &str) -> Option<(char, Vec<bool>)> {
    let line = line.trim_end_matches(['\r', '\n']);
    let bytes = line.as_bytes();
    if bytes.is_empty() || matches!(bytes[0], b' ' | b'\t') {
        return None;
    }
    if memchr::memchr3(b',', b';', b'\t', bytes).is_none() {
        return None;
    }
    for delim in [',', ';', '\t'] {
        if memchr::memchr(delim as u8, bytes).is_none() {
            continue;
        }
        // Pre-validate every column before allocating `Vec<bool>`.
        let mut count = 0usize;
        let mut has_contact = false;
        let mut valid = true;
        for part in line.split(delim) {
            let col = part.trim().trim_start_matches('\u{feff}').trim_matches('"');
            if col.is_empty()
                || col.len() > 48
                || !col
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            {
                valid = false;
                break;
            }
            count += 1;
            let leaf = col.rsplit('.').next().unwrap_or(col);
            has_contact |= explicit_contact_key(leaf);
        }
        if valid && count >= 2 && has_contact {
            let flags = line
                .split(delim)
                .map(|part| {
                    let col = part.trim().trim_start_matches('\u{feff}').trim_matches('"');
                    let leaf = col.rsplit('.').next().unwrap_or(col);
                    explicit_contact_key(leaf)
                })
                .collect();
            return Some((delim, flags));
        }
    }
    None
}

pub(super) fn prose_cue_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed.contains([';', '{', '}', '(', ')'])
        || trimmed.contains("=>")
        || trimmed.contains("::")
    {
        return false;
    }
    find_prose_cue_spans(trimmed).next().is_some()
}

fn recover_structured_contacts(
    detector: &Stage2NerDetector,
    text: &str,
    ctx: &CodeContext,
    score: Confidence,
    seen: &mut HashSet<Span>,
    findings: &mut Vec<Finding>,
) -> Result<(), DetectorError> {
    // 1. XML tags with explicit contact names (`<fullName>Liora Fiktiva</fullName>`).
    if memchr::memmem::find(text.as_bytes(), b"</").is_some() {
        for lt in memchr::memchr_iter(b'<', text.as_bytes()) {
            let after = &text[lt + 1..];
            let tag_len = after
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':'))
                .count();
            if tag_len == 0 || tag_len > 48 {
                continue;
            }
            let tag = &after[..tag_len];
            let local = tag.rsplit(':').next().unwrap_or(tag);
            if !explicit_contact_key(local) {
                continue;
            }
            let after_tag = &after[tag_len..];
            let Some(gt) = after_tag.find('>') else {
                continue;
            };
            if gt > 128 || after_tag[..gt].contains('<') || after_tag[..gt].ends_with('/') {
                continue;
            }
            let body_offset = lt + 1 + tag_len + gt + 1;
            let body_rest = &text[body_offset..];
            let limit = body_rest.len().min(128);
            let limit = (limit.saturating_sub(3)..=limit)
                .rev()
                .find(|&n| body_rest.is_char_boundary(n))
                .unwrap_or(0);
            let close = format!("</{tag}>");
            let Some(close_idx) = body_rest[..limit].find(&close) else {
                continue;
            };
            let body = &body_rest[..close_idx];
            if body.contains('<') {
                continue;
            }
            let lead = body.len() - body.trim_start().len();
            let trimmed = body.trim();
            if matches!(
                form(trimmed, true, true, false),
                Some(Form::Field(EntityType::Person))
            ) {
                push_person_span(
                    detector,
                    text,
                    ctx,
                    score,
                    (body_offset + lead, body_offset + lead + trimmed.len()),
                    seen,
                    findings,
                )?;
            }
        }
    }

    // 2. SQL `INSERT INTO <table> (<cols>) VALUES (<vals>)` with explicit contact columns.
    static INSERT_AC: OnceLock<Option<AhoCorasick>> = OnceLock::new();
    let has_insert = INSERT_AC
        .get_or_init(|| {
            AhoCorasickBuilder::new()
                .ascii_case_insensitive(true)
                .build(["insert"])
                .ok()
        })
        .as_ref()
        .map_or(true, |ac| ac.is_match(text));
    if has_insert && memchr::memchr(b'(', text.as_bytes()).is_some() {
        for pos in memchr::memchr_iter(b'(', text.as_bytes()) {
            let start = (pos.saturating_sub(256)..=pos)
                .find(|&at| text.is_char_boundary(at))
                .unwrap_or(pos);
            let mut words = text[start..pos].split_ascii_whitespace().rev();
            let Some(table) = words.next() else {
                continue;
            };
            if table.contains(['(', ')', ';']) {
                continue;
            }
            if !words.next().is_some_and(|w| w.eq_ignore_ascii_case("into"))
                || !words
                    .next()
                    .is_some_and(|w| w.eq_ignore_ascii_case("insert"))
            {
                continue;
            }
            let Some((cols_str, after_cols)) = text[pos + 1..].split_once(')') else {
                continue;
            };
            if cols_str.len() > 1024 {
                continue;
            }
            let cols: Vec<bool> = cols_str
                .split(',')
                .map(|c| {
                    let name = c.trim().trim_matches(['"', '`', '[', ']']);
                    explicit_contact_key(name)
                })
                .collect();
            if cols.is_empty() || !cols.iter().any(|&b| b) {
                continue;
            }
            let after_ws = after_cols.trim_start();
            let Some(rest) = after_ws
                .get(..6)
                .filter(|w| w.eq_ignore_ascii_case("values"))
                .map(|_| &after_ws[6..])
            else {
                continue;
            };
            let mut cur = rest.trim_start();
            while let Some(tuple_body) = cur.strip_prefix('(') {
                let Some((cells, after_tuple)) = parse_sql_tuple(text, tuple_body) else {
                    break;
                };
                if cells.len() == cols.len() {
                    for (&is_contact, (c_start, c_end)) in cols.iter().zip(cells.iter()) {
                        if !is_contact || c_start >= c_end {
                            continue;
                        }
                        let raw = text[*c_start..*c_end].trim();
                        if raw.len() < 4 {
                            continue;
                        }
                        let quote = raw.as_bytes()[0];
                        if !matches!(quote, b'\'' | b'"') || raw.as_bytes()[raw.len() - 1] != quote
                        {
                            continue;
                        }
                        let inner_start = *c_start
                            + (text[*c_start..*c_end].len()
                                - text[*c_start..*c_end].trim_start().len())
                            + 1;
                        let inner = &raw[1..raw.len() - 1];
                        let lead = inner.len() - inner.trim_start().len();
                        let trimmed = inner.trim();
                        if matches!(
                            form(trimmed, true, true, false),
                            Some(Form::Field(EntityType::Person))
                        ) {
                            push_person_span(
                                detector,
                                text,
                                ctx,
                                score,
                                (inner_start + lead, inner_start + lead + trimmed.len()),
                                seen,
                                findings,
                            )?;
                        }
                    }
                }
                let Some(next) = after_tuple.trim_start().strip_prefix(',') else {
                    break;
                };
                cur = next.trim_start();
            }
        }
    }

    // 3. CSV / TSV exports with explicit contact header columns (`id,contact\n7,Liora Fiktiva`).
    if memchr::memchr(b'\n', text.as_bytes()).is_some()
        && memchr::memchr3(b',', b';', b'\t', text.as_bytes()).is_some()
    {
        let mut offset = 0usize;
        let mut active_csv: Option<(char, Vec<bool>)> = None;
        for raw_line in text.split_inclusive('\n') {
            let line_start = offset;
            offset += raw_line.len();
            let line = raw_line.trim_end_matches(['\r', '\n']);
            if line.trim().is_empty() {
                active_csv = None;
                continue;
            }
            if let Some((delim, flags)) = &active_csv {
                let cells = split_csv_cells(line, *delim);
                if cells.len() == flags.len() {
                    for (&is_contact, (c_start, c_end)) in flags.iter().zip(cells.iter()) {
                        if !is_contact {
                            continue;
                        }
                        let raw = &line[*c_start..*c_end];
                        let trimmed_outer = raw.trim();
                        let outer_lead = raw.len() - raw.trim_start().len();
                        let (inner, quote_pad) = if trimmed_outer.len() >= 2
                            && trimmed_outer.starts_with('"')
                            && trimmed_outer.ends_with('"')
                        {
                            (&trimmed_outer[1..trimmed_outer.len() - 1], 1usize)
                        } else {
                            (trimmed_outer, 0usize)
                        };
                        let inner_lead = inner.len() - inner.trim_start().len();
                        let val = inner.trim();
                        if matches!(
                            form(val, true, true, false),
                            Some(Form::Field(EntityType::Person))
                        ) {
                            let abs_start =
                                line_start + c_start + outer_lead + quote_pad + inner_lead;
                            push_person_span(
                                detector,
                                text,
                                ctx,
                                score,
                                (abs_start, abs_start + val.len()),
                                seen,
                                findings,
                            )?;
                        }
                    }
                    continue;
                }
            }
            active_csv = csv_contact_header(line);
        }
    }

    Ok(())
}

fn parse_sql_tuple<'a>(
    full_text: &'a str,
    tuple_body: &'a str,
) -> Option<(Vec<(usize, usize)>, &'a str)> {
    let base = full_text.len() - tuple_body.len();
    let mut cells = Vec::new();
    let mut start = 0usize;
    let mut quote: Option<u8> = None;
    let mut depth = 0usize;
    let mut bytes = tuple_body.bytes().enumerate().peekable();
    while let Some((i, b)) = bytes.next() {
        if let Some(q) = quote {
            if b == b'\\' {
                bytes.next();
            } else if b == q {
                if bytes.peek().is_some_and(|&(_, next)| next == q) {
                    bytes.next();
                } else {
                    quote = None;
                }
            }
            continue;
        }
        match b {
            b'\'' | b'"' => quote = Some(b),
            b'(' => depth += 1,
            b')' if depth > 0 => depth -= 1,
            b')' => {
                cells.push((base + start, base + i));
                return Some((cells, &tuple_body[i + 1..]));
            }
            b',' if depth == 0 => {
                cells.push((base + start, base + i));
                start = i + 1;
            }
            _ => (),
        }
    }
    None
}

fn split_csv_cells(line: &str, delim: char) -> Vec<(usize, usize)> {
    let mut cells = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut chars = line.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek().is_some_and(|&(_, next)| next == '"') {
                    chars.next();
                } else {
                    in_quotes = false;
                }
            }
        } else if c == '"' && line[start..i].trim().is_empty() {
            in_quotes = true;
        } else if c == delim {
            cells.push((start, i));
            start = i + c.len_utf8();
        }
    }
    cells.push((start, line.len()));
    cells
}

fn is_nobiliary_particle(word: &str) -> bool {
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

fn is_prose_trailing_stopword(word: &str) -> bool {
    matches!(
        word,
        "Monday"
            | "Tuesday"
            | "Wednesday"
            | "Thursday"
            | "Friday"
            | "Saturday"
            | "Sunday"
            | "Montag"
            | "Dienstag"
            | "Mittwoch"
            | "Donnerstag"
            | "Freitag"
            | "Samstag"
            | "Sonntag"
            | "Today"
            | "Tomorrow"
            | "Yesterday"
            | "Heute"
            | "Morgen"
            | "Gestern"
    )
}

fn extract_prose_name_span(text: &str, cue_end: usize) -> Option<(usize, usize)> {
    let rest = &text[cue_end..];
    let ws = rest.len() - rest.trim_start_matches([' ', '\t']).len();
    if ws == 0 {
        return None;
    }
    let after_ws = &rest[ws..];
    let (backtick, body_start_offset) = if after_ws.starts_with('`') {
        (true, cue_end + ws + 1)
    } else {
        (false, cue_end + ws)
    };
    let line_rest = &text[body_start_offset..];
    let line = line_rest.split(['\n', '\r']).next().unwrap_or_default();
    let scan_slice = if backtick {
        line.split_once('`')?.0
    } else {
        line
    };
    let mut words: Vec<&str> = Vec::new();
    let mut end_rel = 0usize;
    let mut pos = 0usize;
    while pos < scan_slice.len() && words.len() < 5 {
        if pos > 0 {
            let space_run = scan_slice[pos..].bytes().take_while(|&b| b == b' ').count();
            if space_run == 0 {
                break;
            }
            pos += space_run;
        }
        let tok_len = scan_slice[pos..]
            .find(|c: char| c.is_whitespace())
            .unwrap_or(scan_slice.len() - pos);
        if tok_len == 0 {
            break;
        }
        let raw_tok = &scan_slice[pos..pos + tok_len];
        let honorific = matches!(raw_tok, "Dr." | "Prof.");
        let clean = if honorific {
            raw_tok
        } else {
            raw_tok.trim_end_matches(['.', ',', ';', '!', '?', ':', ')', ']', '"', '\''])
        };
        let had_punct = clean.len() < raw_tok.len();
        if clean.is_empty() {
            break;
        }
        if !words.is_empty() && !had_punct && is_nobiliary_particle(clean) {
            // Only accept a particle if the following token is a capitalized name word.
            let next_pos = pos + tok_len;
            let next_trimmed = scan_slice[next_pos..].trim_start_matches(' ');
            let next_tok = next_trimmed
                .split_whitespace()
                .next()
                .unwrap_or_default()
                .trim_end_matches(['.', ',', ';', '!', '?', ':', ')', ']', '"', '\'']);
            if !next_tok.is_empty() && name_words(&[next_tok]) {
                words.push(clean);
                pos += tok_len;
                end_rel = pos;
                continue;
            }
            break;
        }
        if words.len() >= 2 && is_prose_trailing_stopword(clean) {
            break;
        }
        if !name_words(&[clean]) {
            break;
        }
        words.push(clean);
        end_rel = pos + clean.len();
        pos += tok_len;
        if had_punct {
            break;
        }
    }
    if backtick && end_rel != scan_slice.len() {
        return None;
    }
    if words.len() < 2 || has_legal_company_suffix(&words) {
        return None;
    }
    Some((body_start_offset, body_start_offset + end_rel))
}

const CI_PROSE_CUES: &[&str] = &[
    "ich heiße",
    "ich heisse",
    "mein name ist",
    "der name lautet",
    "ihr name lautet",
    "sein name lautet",
    "my name is",
    "the name is",
    "please contact",
    "signed by",
    "authored by",
];

const CASE_PROSE_SALUTATIONS: &[&str] = &[
    "Herrn", "Herr", "Frau", "Mrs.", "Mrs", "Mr.", "Mr", "Ms.", "Ms",
];

fn prose_cue_matcher() -> Option<&'static AhoCorasick> {
    static AC: OnceLock<Option<AhoCorasick>> = OnceLock::new();
    AC.get_or_init(|| {
        // Include both `ß` and `ẞ` variants for German case-insensitivity alongside ASCII CI.
        let mut patterns: Vec<&str> = Vec::with_capacity(CI_PROSE_CUES.len() + CASE_PROSE_SALUTATIONS.len() + 1);
        patterns.extend_from_slice(CI_PROSE_CUES);
        patterns.push("ich heiẞe");
        patterns.extend_from_slice(CASE_PROSE_SALUTATIONS);
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::Standard)
            .build(patterns)
            .ok()
    })
    .as_ref()
}

fn find_prose_cue_spans(text: &str) -> impl Iterator<Item = (usize, usize)> + '_ {
    let mut matches: Vec<(usize, usize)> = Vec::new();
    if let Some(ac) = prose_cue_matcher() {
        let mut seen_start: Option<usize> = None;
        for m in ac.find_overlapping_iter(text) {
            let i = m.start();
            let boundary = i == 0
                || text[..i]
                    .chars()
                    .next_back()
                    .is_some_and(|prev| !prev.is_alphanumeric() && prev != '_');
            if !boundary {
                continue;
            }
            let pid = m.pattern().as_usize();
            let cue_end = if pid <= CI_PROSE_CUES.len() {
                m.end()
            } else {
                // Exact case required for salutations (`Herr`, `Frau`, `Mr.`, ...).
                let sal = CASE_PROSE_SALUTATIONS[pid - CI_PROSE_CUES.len() - 1];
                if &text[i..m.end()] != sal {
                    continue;
                }
                // Match original precedence: longer `Herrn`/`Mrs.`/`Mr.`/`Ms.` over prefix.
                if seen_start == Some(i) {
                    continue;
                }
                m.end()
            };
            let Some((start, end)) = extract_prose_name_span(text, cue_end) else {
                continue;
            };
            if text[..cue_end]
                .get(cue_end.saturating_sub("please contact".len())..)
                .is_some_and(|s| s.eq_ignore_ascii_case("please contact"))
                && text[start..end].eq_ignore_ascii_case("Customer Support")
            {
                continue;
            }
            seen_start = Some(i);
            matches.push((start, end));
        }
    }
    matches.into_iter()
}

fn recover_prose_cues(
    detector: &Stage2NerDetector,
    text: &str,
    ctx: &CodeContext,
    score: Confidence,
    seen: &mut HashSet<Span>,
    findings: &mut Vec<Finding>,
) -> Result<(), DetectorError> {
    for range in find_prose_cue_spans(text) {
        push_person_span(detector, text, ctx, score, range, seen, findings)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use localshield_core::ContentHint;

    #[test]
    fn shipping_isolated_prediction_is_once_per_distinct_value_and_scan() {
        let mut detector = Stage2NerDetector::bundled().unwrap();
        detector
            .tech_allowlist_lower
            .insert("general inquiry".to_owned());
        let model = detector.model.as_ref().unwrap();
        let text = "const LABEL = \"General Inquiry\";\nconst TEST = \"Hannah Bergmann\";\nconst MSG = \"Order Pending\";\n".repeat(32);
        let ctx = CodeContext::analyze(&text, ContentHint::Code);
        for _ in 0..2 {
            super::super::MODEL_CALLS.set(0);
            let mut found = Vec::new();
            let mut scratch = super::super::native::Scratch::default();
            recover(
                &detector,
                model,
                &text,
                &ctx,
                &mut found,
                &mut scratch,
                None,
                &|| Ok(()),
            )
            .unwrap();
            let calls = super::super::MODEL_CALLS.get();
            assert!(
                (1..=2).contains(&calls),
                "unexpected isolated predictions {calls}"
            );
            let offsets: Vec<_> = found
                .iter()
                .filter(|f| f.span.slice(&text) == Some("Hannah Bergmann"))
                .map(|f| f.span.start())
                .collect();
            assert_eq!(
                offsets,
                text.match_indices("Hannah Bergmann")
                    .map(|(i, _)| i)
                    .collect::<Vec<_>>()
            );
        }
    }
}
