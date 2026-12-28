//! Contextual assignment detection. Provider patterns are scanned independently
//! over the entire input before any syntax decision is made here.
mod binding;
mod calls;
mod command;
mod connection;
mod exports;
mod format;
mod lookup;
mod markup;
mod metadata;
mod pairs;
mod scalar;
mod sql;
mod structured;
mod syntax;
mod targets;
mod types;
mod value;

pub use binding::{credential_field, is_credential_key};
pub use command::cli_flag_key;
pub(super) use format::rust_template;
pub use metadata::is_tokenizer_sentinel;
pub use pairs::is_pair_collection;
pub use structured::{
    is_auth_container_key, is_entry_value_key, is_login_key, is_value_key, names_credential,
};

// A URL template is not the credential. For a literal argument, keep
// the URL rule and move its span to the source bytes of the password.
pub(super) fn formatted_password(
    scan: &mut Scan<'_>,
    from: usize,
    pass: &str,
    kind: &EntityType,
    rule: &'static str,
) -> Result<bool, DetectorError> {
    let text = scan.text;
    let mut budget = text.len().saturating_mul(2);
    match format::password(text, from, pass, &mut budget)? {
        Some(format::Formatted::Literal(value)) => {
            if !value.raw.is_empty() {
                scan.push(kind.clone(), rule, value.start, value.end, value.raw)?;
            }
            Ok(true)
        }
        Some(format::Formatted::Dynamic) => Ok(true),
        None => Ok(false),
    }
}

use binding::{Binding, Key, authorization_value, classify, known_scheme};
use value::{Value, expression, starts_literal};

use std::collections::HashSet;

use localshield_core::{DetectorError, EntityType};

use super::{Scan, failure, high_entropy};

const SPACE: [char; 2] = [' ', '\t'];

fn record(
    scan: &mut Scan<'_>,
    binding: &Binding<'_>,
    value: Value<'_>,
    literal: bool,
    known: &HashSet<(usize, usize)>,
) -> Result<(), DetectorError> {
    record_at(
        scan,
        binding.key,
        binding.from,
        binding.env,
        value,
        literal,
        known,
    )
}

fn is_redacted_placeholder_or_mask(raw: &str) -> bool {
    let trimmed = raw.trim();
    let unquoted = trimmed
        .chars()
        .next()
        .filter(|&q| matches!(q, '"' | '\''))
        .and_then(|q| {
            trimmed
                .len()
                .checked_sub(2)
                .and_then(|_| trimmed[1..].strip_suffix(q))
        })
        .unwrap_or(trimmed);
    if localshield_core::Placeholder::parse(unquoted).is_ok() {
        return true;
    }
    unquoted.len() >= 4 && unquoted.bytes().all(|b| b == b'*')
        || unquoted.chars().count() >= 4 && unquoted.chars().all(|c| c == '•')
}

fn is_doc_angle_placeholder(raw: &str) -> bool {
    let Some(inner) = raw.strip_prefix('<').and_then(|s| s.strip_suffix('>')) else {
        return false;
    };
    if !(3..=40).contains(&inner.len())
        || !inner
            .bytes()
            .all(|b| b.is_ascii_alphabetic() || matches!(b, b'_' | b'-'))
    {
        return false;
    }
    let all_lower = inner.bytes().all(|b| !b.is_ascii_uppercase());
    let all_upper = inner.bytes().all(|b| !b.is_ascii_lowercase());
    (all_lower || all_upper) && inner.bytes().filter(u8::is_ascii_alphabetic).count() >= 3
}

fn record_at(
    scan: &mut Scan<'_>,
    key: Key,
    from: usize,
    env: bool,
    value: Value<'_>,
    literal: bool,
    known: &HashSet<(usize, usize)>,
) -> Result<(), DetectorError> {
    if value.raw.is_empty()
        || known.contains(&(value.start, value.end))
        || is_redacted_placeholder_or_mask(value.raw)
    {
        return Ok(());
    }
    if key == Key::Aws {
        scan.push(
            EntityType::ApiKey,
            "secret.aws_secret",
            value.start,
            value.end,
            value.raw,
        )?;
    } else if !env && high_entropy(value.raw) {
        scan.push(
            EntityType::HighEntropySecret,
            "secret.entropy",
            value.start,
            value.end,
            value.raw,
        )?;
    } else if env || literal && matches!(key, Key::Credential | Key::Authorization) {
        scan.push(
            EntityType::EnvSecret,
            "secret.env",
            from,
            value.after,
            &scan.text[from..value.after],
        )?;
    }
    Ok(())
}

pub(super) fn scan(
    scan: &mut Scan<'_>,
    known: &HashSet<(usize, usize)>,
) -> Result<(), DetectorError> {
    let text = scan.text;
    let mut budget = text.len().saturating_mul(8);
    let mut comments = syntax::Comments::default();
    let mut anchors = scalar::Anchors::default();
    command::scan(scan, known)?;
    sql::scan(scan, known)?;
    exports::scan(scan, known)?;
    markup::scan(scan, known)?;
    let bytes = text.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'(' | b'[' | b'{' => {
                calls::inspect(scan, i, known, &mut budget)?;
            }
            b'=' => {
                let next = bytes.get(i + 1).copied();
                if !matches!(next, Some(b'=' | b'>'))
                    && (i == 0 || bytes[i - 1] != b':')
                    && targets::assignment(scan, i, known, &mut budget)?
                {
                    continue;
                }
                if next == Some(b'>') {
                    if let Some((key, rhs)) = targets::hash_entry(text, i) {
                        calls::protect(scan, key, rhs, known, &mut budget)?;
                        continue;
                    }
                }
                if let Some(binding) = Binding::parse(text, i, &mut comments) {
                    inspect(scan, binding, known, &mut budget, &mut anchors)?;
                }
            }
            b':' => {
                let next = bytes.get(i + 1).copied();
                if next == Some(b'=')
                    && (i == 0 || bytes[i - 1] != b':')
                    && targets::assignment(scan, i, known, &mut budget)?
                {
                    continue;
                }
                pairs::inspect(scan, i, known, &mut budget)?;
                if next != Some(b':') && (i == 0 || bytes[i - 1] != b':') {
                    if let Some(binding) = Binding::parse(text, i, &mut comments) {
                        inspect(scan, binding, known, &mut budget, &mut anchors)?;
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn inspect<'a>(
    scan: &mut Scan<'a>,
    mut binding: Binding<'a>,
    known: &HashSet<(usize, usize)>,
    budget: &mut usize,
    anchors: &mut scalar::Anchors<'a>,
) -> Result<(), DetectorError> {
    let text = scan.text;
    if binding.key == Key::ConnectionPassword {
        binding.key = Key::Credential;
        // The DSN literal may end immediately after the equals sign.
        // Follow a concatenated operand just like an ordinary assignment.
        if let Some(arg) = binding
            .rhs
            .strip_prefix(['"', '\''])
            .and_then(|after| after.trim_start().strip_prefix('+'))
        {
            return calls::protect(scan, binding.key, arg.trim_start(), known, budget);
        }
        let value = connection::value(text, binding.rhs)?;
        if formatted_password(
            scan,
            value.start,
            value.raw,
            &EntityType::EnvSecret,
            "secret.env",
        )? {
            return Ok(());
        }
        return record(scan, &binding, value, true, known);
    }
    if binding.key == Key::AuthAlias {
        if structured::in_auth_object(text, binding.from, budget)? {
            let (after, value) = structured::read_value(text, binding.rhs)?;
            *budget = budget
                .checked_sub(binding.rhs.len() - after.len())
                .ok_or_else(|| failure("credential expression budget exceeded"))?;
            if let Some(value) = value {
                let value = structured::unquote(text, value);
                return record_at(
                    scan,
                    Key::Credential,
                    value.start,
                    false,
                    value,
                    true,
                    known,
                );
            }
        }
        return Ok(());
    }
    if binding.prefix.trim_end().ends_with('[')
        && text[binding.from..text.len() - binding.rhs.len()].contains([':', '.'])
        && binding.code
        && !binding.field
    {
        return calls::protect(scan, binding.key, binding.rhs.trim_start(), known, budget);
    }
    if command::handled(scan, &binding, known)? {
        return Ok(());
    }
    if proto_field(scan, &binding, known, budget)? {
        return Ok(());
    }
    if binding.code && !binding.json_field {
        binding.rhs = syntax::initializer(binding.rhs)?;
        if binding.rhs.is_empty() {
            return Ok(());
        }
    }
    let rhs = binding.rhs;
    if scalar::decorated(scan, &binding, known, anchors)? {
        return Ok(());
    }
    if let Some(value) = scalar::value(text, &binding) {
        return record(scan, &binding, value, true, known);
    }
    if structured::applies(text, &binding) {
        if let (_, Some(value)) = structured::read_value(text, rhs)? {
            return record(scan, &binding, value, true, known);
        }
        return Ok(());
    }
    let payload = if binding.key == Key::Authorization && !binding.code {
        authorization_value(rhs, binding.enclosing)
    } else {
        None
    };
    let tail = payload.unwrap_or(rhs);
    if let Some(closed) = binding.enclosing.and_then(|q| tail.strip_prefix(q)) {
        // The label ends the string. A concatenated operand can still
        // provide the value, including via a literal fallback.
        if let Some(arg) = closed.trim_start().strip_prefix('+') {
            return calls::protect(scan, binding.key, arg.trim_start(), known, budget);
        }
        return Ok(());
    }
    if let Some(formatted) = format::resolve(text, binding.from, tail, budget)? {
        protect_static_prefix(scan, &binding, tail, known)?;
        return match formatted {
            format::Formatted::Dynamic => Ok(()),
            format::Formatted::Literal(mut value) => {
                // Only the selected argument is sensitive. Keep the macro,
                // surrounding syntax and unrelated arguments untouched.
                let label = Binding {
                    from: value.start,
                    ..binding
                };
                value.after = value.end;
                record(scan, &label, value, true, known)
            }
        };
    }
    let mut raw = if payload.is_some() {
        Value::header(text, tail, &binding)
    } else {
        Value::bare(text, tail, &binding)
    };
    if syntax::formatted_argument(binding.prefix, raw.raw) {
        return protect_static_prefix(scan, &binding, tail, known);
    }
    if payload.is_some() {
        let scheme = rhs[..rhs.len() - tail.len()].trim();
        if known_scheme(scheme) && is_doc_angle_placeholder(raw.raw) {
            return Ok(());
        }
        // Double-quoted shell `curl -H "Authorization: Bearer ${TOKEN}"` references
        // an environment variable, unlike single-quoted or JSON payloads.
        let curl_header_var = binding.key == Key::Authorization
            && binding.enclosing == Some('"')
            && !binding.json_field
            && syntax::shell_reference(raw.raw)
            && !raw.raw.contains(":-")
            && binding.prefix.contains("curl ")
            && (binding.prefix.ends_with("-H \"") || binding.prefix.ends_with("--header \""));
        if curl_header_var {
            return Ok(());
        }
        return record(scan, &binding, raw, true, known);
    }
    if binding.field
        && !binding.json_field
        && !binding.query
        && !starts_literal(rhs)
        && syntax::prose_validation(&binding)
    {
        return Ok(());
    }
    if binding.env && matches!(raw.raw, ">" | "=" | "==") && rhs[raw.raw.len()..].starts_with(SPACE)
    {
        raw.raw = rhs.lines().next().unwrap_or_default().trim_end();
        raw.end = raw.start + raw.raw.len();
        raw.after = raw.end;
    }
    if !binding.query
        && binding.enclosing.is_none()
        && (syntax::presence_flag(binding.name, rhs)
            || syntax::enum_variant(text, &binding, raw.raw))
    {
        return Ok(());
    }
    let direct = starts_literal(rhs);
    if !direct && binding.query {
        return record(scan, &binding, raw, true, known);
    }
    if !binding.field && !binding.code && syntax::regex_pattern(binding.prefix, rhs) {
        return Ok(());
    }
    if value::starts_array(rhs) {
        let array = value::array(text, rhs)?;
        let close = array.raw.len() - 1;
        if syntax::scratch_buffer(text, &binding, &rhs[1..close], &rhs[close + 1..]) {
            return Ok(());
        }
        return record(scan, &binding, array, true, known);
    }
    if !direct
        && (types::alias(binding.prefix, rhs)
            || types::associated_type(binding.prefix, binding.name, rhs)
            || syntax::token_rule(binding.prefix, binding.name, rhs))
    {
        return Ok(());
    }
    if binding.field
        && matches!(
            raw.raw.trim_end_matches([',', '}', ')', ';']),
            "null" | "None" | "undefined"
        )
    {
        return Ok(());
    }
    if !direct && syntax::non_literal(&binding, raw.raw) {
        return Ok(());
    }

    inspect_expression(scan, &binding, raw, known, budget)
}

// Keep the decision about a literal separate from syntactic checks above.
// Unquoted data falls through to the same checks after an expression with
// no literal (for example a standalone dotenv value containing parentheses).
fn inspect_expression<'a>(
    scan: &mut Scan<'a>,
    binding: &Binding<'a>,
    raw: Value<'_>,
    known: &HashSet<(usize, usize)>,
    budget: &mut usize,
) -> Result<(), DetectorError> {
    let text = scan.text;
    let rhs = binding.rhs;
    let direct = starts_literal(rhs);
    let export = binding.prefix.trim() == "export";
    if !direct
        && export
        && syntax::shell_reference(raw.raw)
        && (raw.raw.ends_with('}')
            || raw.raw.bytes().all(|c| !c.is_ascii_lowercase())
            || text.starts_with("#!")
                && text.lines().next().is_some_and(|line| line.ends_with("sh")))
    {
        return Ok(());
    }
    let call = raw
        .raw
        .split_once(['(', '['])
        .is_some_and(|(head, _)| !head.contains(['"', '\'', '`']));
    let macro_body = binding.code
        && raw.raw.strip_suffix('!').is_some_and(syntax::ident)
        && rhs[raw.raw.len()..].trim_start().starts_with('{');
    let conditional = binding.code && syntax::conditional(rhs)?;
    if direct
        || call
        || conditional
        || rhs.starts_with("await ")
        || raw.raw.starts_with("process.env.")
        || raw.raw.starts_with("var.")
        || rhs.starts_with('{')
        || macro_body
    {
        let value::Expression {
            source: expr,
            literal,
            separate,
        } = expression(text, binding)?;
        *budget = budget
            .checked_sub(expr.len())
            .ok_or_else(|| failure("credential expression budget exceeded"))?;
        if calls::symbolic(expr, binding.key)
            || !direct
                && (lookup::read(expr)
                    || syntax::call_after_declaration(binding, expr)
                    || lookup::block(expr)
                    || binding.code && metadata::delimiter(expr)
                    || binding.code && metadata::lexer_token_object(binding, expr))
        {
            return Ok(());
        }
        for value in separate {
            record(scan, binding, value, true, known)?;
        }
        if let Some(value) = literal {
            return inspect_literal(scan, binding, expr, value, known);
        }
        if macro_body
            || syntax::dynamic_block(binding, expr)
            || conditional
            || binding.field && !binding.json_field && syntax::schema_object(expr)
        {
            return Ok(());
        }
        if binding.field && rhs.starts_with('{') && !matches!(expr, "{}" | "{ }") {
            return record(
                scan,
                binding,
                Value::span(text, rhs, expr.len()),
                true,
                known,
            );
        }
    }
    inspect_unquoted(scan, binding, raw, known)
}

fn inspect_literal<'a>(
    scan: &mut Scan<'a>,
    binding: &Binding<'_>,
    expr: &str,
    mut value: Value<'a>,
    known: &HashSet<(usize, usize)>,
) -> Result<(), DetectorError> {
    let text = scan.text;
    let rhs = binding.rhs;
    let direct = starts_literal(rhs);
    if binding.key == Key::Authorization
        && value.raw.split_once(' ').is_some_and(|(scheme, rest)| {
            known_scheme(scheme) && is_doc_angle_placeholder(rest.trim())
        })
    {
        return Ok(());
    }
    if metadata::literal(text, binding, &value)
        || metadata::symbol(binding, expr, value.raw)
        || binding.name.starts_with("szOID_")
            && crate::contacts::typed_oid(&text[..value.start], value.raw, &text[value.end..])
    {
        return Ok(());
    }
    let end = text.len() - rhs.len() + expr.len();
    if end == value.after {
        if binding.prefix.trim() == "export"
            && rhs.starts_with('"')
            && syntax::shell_reference(value.raw)
        {
            return Ok(());
        }
        if !binding.json_field
            && !binding.field
            && rhs.starts_with('"')
            && command::is_cat_secret_sub(value.raw)
        {
            return Ok(());
        }
        if metadata::marker(binding.prefix, binding.name, binding.annotation, value.raw) {
            return Ok(());
        }
    }
    if binding.env && direct && end > value.after {
        value.end = end;
        value.after = end;
        value.raw = &text[value.start..end];
    }
    // Uniform padding in a generic code constant carries no signal.
    let padding = binding.prefix.trim() == "const"
        && direct
        && end == value.after
        && binding.annotation.is_empty()
        && binding.name == "secret"
        && value.raw.len() >= 20
        && value.raw.as_bytes()[0].is_ascii_alphabetic()
        && value
            .raw
            .bytes()
            .all(|b| Some(&b) == value.raw.as_bytes().first());
    record(scan, binding, value, !padding, known)
}

fn inspect_unquoted(
    scan: &mut Scan<'_>,
    binding: &Binding<'_>,
    raw: Value<'_>,
    known: &HashSet<(usize, usize)>,
) -> Result<(), DetectorError> {
    let text = scan.text;
    let rhs = binding.rhs;
    if (binding.code
        || syntax::field_reference(binding, raw.raw)
        || binding.key == Key::Generic
            && !binding.field
            && binding.prefix.trim().is_empty()
            && raw.raw.contains("::")
            && raw.raw.contains('('))
        && syntax::call_or_member(raw.raw)
    {
        return Ok(());
    }
    let comment = ["//", "#", "/*"]
        .iter()
        .any(|p| binding.prefix.trim_end().ends_with(p));
    let raw = if binding.env && binding.prefix.trim().is_empty() {
        Value::full_line(text, rhs)
    } else {
        raw
    };
    let data = !binding.code && !binding.field && !sql::reference(binding.prefix, rhs, raw.raw);
    if binding.code {
        if let Some(value) = value::numeric_source(text, rhs) {
            if binding.prefix.trim() == "pub const"
                && (crate::numbers::platform_sequence(text, binding.from)
                    || binding.name.split('_').any(|n| n == "BUFLEN")
                        && binding.annotation.trim() == "usize"
                        && value.raw.parse::<usize>().is_ok_and(usize::is_power_of_two))
            {
                return Ok(());
            }
            return record(scan, binding, value, true, known);
        }
    }
    let literal = comment
        || data
        || binding.field && !binding.code
        || binding.code && raw.raw.contains(['!', '@', '%', '+']);
    record(scan, binding, raw, literal, known)
}

// Protobuf field tags (`optional string password = 2 [default = "..."];`) are
// schema numbers, not secrets, while `[default = ...]` carries real values.
fn proto_field<'a>(
    scan: &mut Scan<'a>,
    binding: &Binding<'a>,
    known: &HashSet<(usize, usize)>,
    budget: &mut usize,
) -> Result<bool, DetectorError> {
    if binding.field || binding.query || binding.json_field || binding.enclosing.is_some() {
        return Ok(false);
    }
    let mut words = binding.prefix.split_ascii_whitespace().rev();
    let Some(ty) = words.next() else {
        return Ok(false);
    };
    if !matches!(
        ty,
        "string"
            | "bytes"
            | "bool"
            | "int32"
            | "int64"
            | "uint32"
            | "uint64"
            | "sint32"
            | "sint64"
            | "fixed32"
            | "fixed64"
            | "sfixed32"
            | "sfixed64"
            | "float"
            | "double"
    ) {
        return Ok(false);
    }
    let has_label = words
        .next()
        .is_some_and(|w| matches!(w, "optional" | "required" | "repeated"));
    let in_message = if has_label {
        true
    } else {
        let before = &scan.text[..binding.from];
        let start = (before.len().saturating_sub(4096)..=before.len())
            .find(|&n| before.is_char_boundary(n))
            .unwrap_or(before.len());
        let window = &before[start..];
        let Some((head, body)) = window.rsplit_once('{') else {
            return Ok(false);
        };
        if body.contains('}') {
            return Ok(false);
        }
        let mut head_words = head.split_ascii_whitespace().rev();
        head_words.next().is_some_and(syntax::ident)
            && head_words.next().is_some_and(|kw| kw == "message")
    };
    if !in_message {
        return Ok(false);
    }
    let rhs = binding.rhs;
    let digits = rhs.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 || (digits > 1 && rhs.starts_with('0')) {
        return Ok(false);
    }
    let Ok(tag_num) = rhs[..digits].parse::<u32>() else {
        return Ok(false);
    };
    if !(1..=536_870_911).contains(&tag_num) {
        return Ok(false);
    }
    let after_num = rhs[digits..].trim_start_matches(SPACE);
    if after_num.starts_with(';') {
        return Ok(true);
    }
    let Some(opts_body) = after_num.strip_prefix('[') else {
        return Ok(false);
    };
    let mut quote = None;
    let mut escaped = false;
    let mut close = None;
    for (idx, c) in opts_body.char_indices() {
        if let Some(q) = quote {
            if !escaped && c == q {
                quote = None;
            }
            escaped = c == '\\' && !escaped;
            continue;
        }
        match c {
            '"' | '\'' => quote = Some(c),
            ']' => {
                close = Some(idx);
                break;
            }
            _ => (),
        }
    }
    let Some(close_idx) = close else {
        return Err(failure("unterminated protobuf field options"));
    };
    let after_close = opts_body[close_idx + 1..].trim_start_matches(SPACE);
    if !after_close.starts_with(';') {
        return Ok(false);
    }
    // Scan option assignments inside `[ ... ]` for `default = <value>`.
    // Keep `rest` as a suffix of `scan.text` so byte offsets match `text.len() - rhs.len()`.
    let stop_len = opts_body.len() - close_idx;
    let mut rest = opts_body;
    while rest.len() > stop_len {
        let trimmed = rest.trim_start_matches(|c: char| c.is_whitespace() || c == ',');
        if trimmed.len() <= stop_len {
            break;
        }
        let avail = trimmed.len() - stop_len;
        let key_len = trimmed[..avail]
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'(' | b')'))
            .count();
        let opt_name = &trimmed[..key_len];
        let after_key = trimmed[key_len..].trim_start();
        if after_key.len() <= stop_len {
            break;
        }
        let Some(opt_rhs) = after_key.strip_prefix('=').map(str::trim_start) else {
            break;
        };
        if opt_rhs.len() <= stop_len {
            break;
        }
        if opt_name == "default" {
            calls::protect(scan, binding.key, opt_rhs, known, budget)?;
        }
        let (expr, _) = value::argument(scan.text, opt_rhs)?;
        if expr.is_empty() {
            return Err(failure("invalid protobuf field option"));
        }
        rest = &opt_rhs[expr.len()..];
    }
    Ok(true)
}

// A first word before a substitution may itself be part of the credential.
// Only known authorization schemes are syntax in this position. In Rust
// the argument may also contain a separate credential, handled by resolve.
fn protect_static_prefix(
    scan: &mut Scan<'_>,
    binding: &Binding<'_>,
    tail: &str,
    known: &HashSet<(usize, usize)>,
) -> Result<(), DetectorError> {
    let rhs = binding.rhs;
    let word = rhs[..rhs.len() - tail.len()].trim_end_matches(SPACE);
    if !word.is_empty() && !known_scheme(word) {
        let value = Value::span(scan.text, rhs, word.len());
        record_at(scan, binding.key, value.start, false, value, true, known)?;
    }
    Ok(())
}
