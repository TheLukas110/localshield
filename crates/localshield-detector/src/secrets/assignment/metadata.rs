//! Technical string values which are meaningful only in narrowly typed
//! source expressions. No lookup here disables scanning of surrounding data.
use super::syntax::ident;

// A separator is syntax only as the sole argument of a known string
// operation on a variable. In particular, do not accept a literal fallback.
pub(super) fn delimiter(expr: &str) -> bool {
    let expr = expr.strip_suffix('?').unwrap_or(expr);
    let expr = expr.strip_suffix(".unwrap_or_default()").unwrap_or(expr);
    let expr = expr.strip_suffix(".map(|(_, v)| v)").unwrap_or(expr);
    let expr = if let Some((head, fallback)) = expr.rsplit_once(".unwrap_or(") {
        if !fallback
            .strip_suffix(')')
            .is_some_and(|s| ident(s) || s == "\"\"")
        {
            return false;
        }
        head
    } else {
        expr
    };
    let Some((call, pattern)) = expr.strip_suffix(')').and_then(|s| s.split_once('(')) else {
        return false;
    };
    let Some((receiver, method)) = call.rsplit_once('.') else {
        return false;
    };
    if !receiver.trim_end().split('.').all(ident) {
        return false;
    }
    if delimiter_pattern(method, pattern) {
        return true;
    }
    // Rust permits line breaks before each method. A chain is syntax
    // only when every call trims a complete, punctuation-only pattern.
    let trim = |s: &str| {
        matches!(
            s,
            "trim_matches" | "trim_start_matches" | "trim_end_matches"
        )
    };
    let mut parts = pattern.split(')');
    trim(method)
        && parts.next().is_some_and(|p| delimiter_pattern(method, p))
        && parts.all(|part| {
            part.trim_start()
                .strip_prefix('.')
                .and_then(|s| s.split_once('('))
                .is_some_and(|(m, p)| trim(m) && delimiter_pattern(m, p))
        })
}

fn delimiter_pattern(method: &str, pattern: &str) -> bool {
    if !matches!(
        method,
        "strip_prefix"
            | "strip_suffix"
            | "split"
            | "rsplit"
            | "split_once"
            | "rsplit_once"
            | "trim_matches"
            | "trim_start_matches"
            | "trim_end_matches"
    ) {
        return false;
    }
    let punctuation = |b: u8| b.is_ascii_punctuation() || b == b' ';
    if let Some(string) = pattern.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        if matches!(method, "strip_prefix" | "trim_start_matches")
            && matches!(string, "Bearer " | "Basic ")
        {
            return true;
        }
        return (1..=2).contains(&string.len()) && string.bytes().all(punctuation);
    }
    let mut chars = pattern
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(pattern)
        .trim();
    loop {
        let [b'\'', b, b'\'', ..] = chars.as_bytes() else {
            return false;
        };
        if !punctuation(*b) {
            return false;
        }
        let rest = chars[3..].trim_start();
        if rest.is_empty() {
            return true;
        }
        let Some(next) = rest.strip_prefix(',') else {
            return false;
        };
        chars = next.trim_start();
    }
}

/// Whether `(key, value)` is a standard HuggingFace/WordPiece special-token
/// sentinel pair such as `("bos_token", "<s>")` or `("pad_token", "[PAD]")`.
pub fn is_tokenizer_sentinel(key: &str, value: &str) -> bool {
    let Some(label) = key.strip_suffix("_token") else {
        return false;
    };
    let lower = label.to_ascii_lowercase();
    match lower.as_str() {
        "bos" => matches!(
            value,
            "<s>" | "[BOS]" | "<bos>" | "<|begin_of_text|>" | "<|startoftext|>"
        ),
        "eos" => matches!(
            value,
            "</s>" | "[EOS]" | "<eos>" | "<|end_of_text|>" | "<|endoftext|>"
        ),
        "pad" => matches!(value, "[PAD]" | "<pad>" | "<|pad|>"),
        "unk" => matches!(value, "[UNK]" | "<unk>" | "<|unk|>"),
        "cls" => matches!(value, "[CLS]" | "<cls>"),
        "sep" => matches!(value, "[SEP]" | "<sep>"),
        "mask" => matches!(value, "[MASK]" | "<mask>"),
        _ => false,
    }
}

fn json_tokenizer_object(text: &str, binding: &super::Binding<'_>, raw: &str) -> bool {
    if !binding.json_field || !is_tokenizer_sentinel(binding.name, raw) {
        return false;
    }
    let before = &text[..binding.from];
    let Some(open) = before.rfind('{') else {
        return false;
    };
    if before[open + 1..].contains('}') {
        return false;
    }
    let tail = &text[open..];
    let mut de = serde_json::Deserializer::from_str(tail);
    let Ok(map) =
        <std::collections::BTreeMap<String, serde_json::Value> as serde::Deserialize>::deserialize(
            &mut de,
        )
    else {
        return false;
    };
    // Require at least two distinct corroborated special-token sentinels in the
    // same JSON object, keeping isolated `{"pad_token":"[PAD]"}` blocked.
    map.iter()
        .filter(|(k, v)| v.as_str().is_some_and(|s| is_tokenizer_sentinel(k, s)))
        .count()
        >= 2
}

fn tokenizer_marker(text: &str, binding: &super::Binding<'_>, value: &super::Value<'_>) -> bool {
    if json_tokenizer_object(text, binding, value.raw) {
        return true;
    }
    if !binding.field || binding.json_field || !binding.rhs.starts_with('"') {
        return false;
    }
    let Some(label) = binding.name.strip_suffix("_token") else {
        return false;
    };
    let Some(tag) = value
        .raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
    else {
        return false;
    };
    matches!(tag, "UNK" | "PAD" | "CLS" | "SEP" | "MASK" | "BOS" | "EOS")
        && tag.eq_ignore_ascii_case(label)
        && binding.rhs.get(value.raw.len() + 2..).is_some_and(|s| {
            [".to_owned(),", ".into(),", ".to_string(),"]
                .iter()
                .any(|tail| s.starts_with(tail))
        })
}

fn is_lexer_token_kind(raw: &str) -> bool {
    matches!(
        raw,
        "NEWLINE"
            | "INDENT"
            | "DEDENT"
            | "ENDMARKER"
            | "EOF"
            | "IDENTIFIER"
            | "KEYWORD"
            | "OPERATOR"
            | "PUNCTUATION"
            | "WHITESPACE"
            | "COMMENT"
            | "NUMBER"
            | "STRING"
            | "LITERAL"
            | "Identifier"
            | "Keyword"
            | "Operator"
            | "Punctuation"
            | "Whitespace"
            | "Comment"
            | "Number"
            | "String"
            | "Literal"
            | "Newline"
            | "Eof"
    )
}

fn is_language_keyword(raw: &str) -> bool {
    matches!(
        raw,
        "if" | "else"
            | "while"
            | "match"
            | "for"
            | "let"
            | "fn"
            | "return"
            | "struct"
            | "enum"
            | "break"
            | "continue"
            | "loop"
            | "pub"
            | "mod"
            | "use"
            | "impl"
            | "trait"
            | "const"
            | "static"
            | "type"
            | "where"
            | "async"
            | "await"
            | "move"
            | "in"
            | "as"
            | "ref"
            | "mut"
            | "self"
            | "super"
            | "crate"
            | "unsafe"
            | "extern"
            | "dyn"
            | "true"
            | "false"
            | "function"
            | "class"
            | "switch"
            | "case"
            | "default"
            | "import"
            | "export"
    )
}

// TypeScript/JS lexer token object literal: `const token: Token = { kind: "Identifier", text: "return" };`
pub(super) fn lexer_token_object(binding: &super::Binding<'_>, expr: &str) -> bool {
    let typed_token = binding.name.eq_ignore_ascii_case("token")
        && binding.annotation.trim().rsplit("::").next() == Some("Token");
    let at_equals = binding.name == "Token"
        && binding
            .prefix
            .trim_end()
            .strip_suffix(':')
            .and_then(|s| s.split_whitespace().next_back())
            .is_some_and(|w| w.eq_ignore_ascii_case("token"));
    if !typed_token && !at_equals {
        return false;
    }
    let Some(body) = expr
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .map(str::trim)
    else {
        return false;
    };
    if body.is_empty() {
        return false;
    }
    let mut saw_kind = false;
    for entry in body.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let Some((key, val)) = entry.split_once(':') else {
            return false;
        };
        let key = key.trim();
        let val = val.trim();
        let unquoted = val
            .chars()
            .next()
            .filter(|c| matches!(c, '"' | '\''))
            .and_then(|q| val[1..].strip_suffix(q));
        match key {
            "kind" | "type" | "tag" => {
                saw_kind = true;
                if !unquoted.is_some_and(is_lexer_token_kind) {
                    return false;
                }
            }
            "text" | "lexeme" => {
                if !unquoted.is_some_and(|s| is_language_keyword(s) || is_lexer_token_kind(s)) {
                    return false;
                }
            }
            "line" | "col" | "column" | "pos" | "start" | "end" => {
                if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                    return false;
                }
            }
            _ => return false,
        }
    }
    saw_kind
}

// Symbol descriptions repeat the binding's name. Lexer constructors
// have a different grammar and only apply to the unqualified local "token".
pub(super) fn symbol(binding: &super::Binding<'_>, expr: &str, raw: &str) -> bool {
    let Some((ctor, arg)) = expr.split_once('(') else {
        return false;
    };
    let Some(quote) = arg.chars().next().filter(|c| matches!(c, '"' | '\'')) else {
        return false;
    };
    if arg[1..]
        .strip_prefix(raw)
        .and_then(|s| s.strip_prefix(quote))
        != Some(")")
    {
        return false;
    }
    match (binding.prefix.trim(), ctor) {
        ("const", "Symbol" | "Symbol.for") => {
            raw.eq_ignore_ascii_case(binding.name)
                || binding.name.eq_ignore_ascii_case("token")
                    && matches!(
                        raw.to_ascii_lowercase().as_str(),
                        "identifier"
                            | "number"
                            | "string"
                            | "keyword"
                            | "operator"
                            | "punctuation"
                            | "whitespace"
                            | "newline"
                            | "comment"
                            | "eof"
                            | "literal"
                    )
        }
        ("let", "Token::new" | "Token::from") if binding.name == "token" => {
            is_language_keyword(raw)
        }
        _ => false,
    }
}

// Recognize a Rust serialization marker only in the exact constant declaration
// shape. A string with the same spelling in an env file or a payload is data.
pub(super) fn marker(prefix: &str, name: &str, annotation: &str, raw: &str) -> bool {
    if name != "TOKEN" || !prefix.trim_end().ends_with("const") || annotation.trim() != "&str" {
        return false;
    }
    let Some(path) = raw.strip_prefix('$') else {
        return false;
    };
    let mut segments = path.split("::");
    segments.clone().count() >= 3 && segments.all(ident)
}

fn registry_path(raw: &str, separator: &str) -> bool {
    let mut path = raw.split(separator);
    let root = match path.next() {
        Some("") if path.next() == Some("Registry") && path.next() == Some("Machine") => {
            path.next()
        }
        root => root,
    };
    root.is_some_and(|s| {
        [
            "SOFTWARE",
            "SYSTEM",
            "HKEY_LOCAL_MACHINE",
            "HKEY_CURRENT_USER",
            "HKLM",
            "HKCU",
        ]
        .iter()
        .any(|key| s.eq_ignore_ascii_case(key))
    }) && path.clone().count() >= 2
        && path.all(|part| {
            !part.is_empty()
                && !super::high_entropy(part)
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b" _.-".contains(&b))
        })
}

fn typed_registry_path(binding: &super::Binding<'_>, raw: &str) -> bool {
    if binding.prefix.trim() != "pub const" || !binding.name.ends_with("_KEY") {
        return false;
    }
    let (open, close) = match binding.annotation.trim() {
        "&'static str" => ("\"", "\";"),
        "windows_sys::core::PCWSTR" => ("windows_sys::core::w!(\"", "\");"),
        "::windows_sys::core::PCWSTR" => ("::windows_sys::core::w!(\"", "\");"),
        "windows_sys::core::PCSTR" => ("windows_sys::core::s!(\"", "\");"),
        "::windows_sys::core::PCSTR" => ("::windows_sys::core::s!(\"", "\");"),
        _ => return false,
    };
    binding
        .rhs
        .strip_prefix(open)
        .and_then(|s| s.strip_prefix(raw))
        .is_some_and(|rest| rest.starts_with(close))
        && registry_path(raw, "\\\\")
}

// Keep registry paths and NUL-terminated option names distinct from keys.
// Only a generic 'key' in source syntax is eligible, never a credential,
// a literal with an opaque component, or an external data field.
pub(super) fn literal(text: &str, binding: &super::Binding<'_>, value: &super::Value<'_>) -> bool {
    if tokenizer_marker(text, binding, value) {
        return true;
    }
    // Python/code lexer token kind constant corroborated by an inline lexer/parser comment.
    if binding.name == "token"
        && !binding.field
        && !binding.json_field
        && is_lexer_token_kind(value.raw)
    {
        let rest_of_line = text[value.after..].lines().next().unwrap_or_default();
        if let Some((_, comment)) = rest_of_line
            .split_once('#')
            .or_else(|| rest_of_line.split_once("//"))
        {
            let lower = comment.to_ascii_lowercase();
            if lower.contains("lexer") || lower.contains("parser") || lower.contains("tokenize") {
                return true;
            }
        }
    }
    if binding.key != super::Key::Generic || !binding.code {
        return false;
    }
    let raw = value.raw;
    if !binding.name.eq_ignore_ascii_case("key") {
        return typed_registry_path(binding, raw);
    }
    if binding.rhs.starts_with("r\"") || binding.rhs.starts_with("r#") {
        return registry_path(raw, "\\");
    }
    if binding.annotation.trim() == "&[u8]" && binding.rhs.starts_with("b\"") {
        return raw.strip_suffix("\\0").is_some_and(|option| {
            option.contains('.')
                && option
                    .split('.')
                    .all(|segment| ident(segment) && !super::high_entropy(segment))
        });
    }
    false
}
