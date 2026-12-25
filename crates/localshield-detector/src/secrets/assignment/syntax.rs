//! Small positive recognizers for the syntax immediately around a binding.
//! No decision here applies to a whole file, a line or a nested credential.

pub(super) fn ident(s: &str) -> bool {
    s.starts_with(|c: char| c == '_' || c.is_ascii_alphabetic())
        && s.bytes().all(|c| c == b'_' || c.is_ascii_alphanumeric())
}

// The scan visits operators in increasing byte order. Lazily pair delimiters
// up to the last trailing comment, once per byte even in damaged excerpts
// with thousands of stray closers. The stack stores only byte positions.
#[derive(Default)]
pub(super) struct Comments {
    through: usize,
    open: Vec<usize>,
}

impl Comments {
    pub(super) fn before_operator<'a>(&mut self, left: &'a str) -> &'a str {
        let left = left.trim_end_matches(super::SPACE);
        if !left.ends_with("*/") {
            return left;
        }
        let mut previous = None;
        let mut at = self.through;
        while let Some(pair) = left.as_bytes().get(at..at + 2) {
            match pair {
                b"/*" => {
                    let start = left[..at].trim_end_matches(super::SPACE).len();
                    // Adjacent comments share the same left boundary.
                    self.open.push(match previous {
                        Some((end, first)) if start == end => first,
                        _ => start,
                    });
                    at += 2;
                }
                b"*/" => {
                    at += 2;
                    previous = self.open.pop().map(|start| (at, start));
                }
                _ => at += 1,
            }
        }
        self.through = left.len();
        match previous {
            Some((end, first)) if end == left.len() => &left[..first],
            _ => left,
        }
    }
}

// The opening delimiter has already been consumed. Rust block comments
// can nest. Do not lose the initializer after an inner closing delimiter.
pub(super) fn after_comment(body: &str) -> Option<&str> {
    let mut depth = 1;
    let mut at = 0;
    while let Some(pair) = body.as_bytes().get(at..at + 2) {
        match pair {
            b"/*" => depth += 1,
            b"*/" => {
                depth -= 1;
                if depth == 0 {
                    return Some(&body[at + 2..]);
                }
            }
            _ => {
                at += 1;
                continue;
            }
        }
        at += 2;
    }
    None
}

pub(super) fn declaration(prefix: &str, name: &str) -> bool {
    let lead = prefix.trim();
    lead.ends_with(':')
        && (name.starts_with(char::is_uppercase) || name == "passwd")
        && lead
            .split_whitespace()
            .any(|kw| matches!(kw, "const" | "let" | "static"))
        || prefix.ends_with(['.', '*', '$'])
        || matches!(
            lead.rsplit([';', '{', '}'])
                .next()
                .unwrap_or_default()
                .split_whitespace()
                .next_back()
                .map(|s| s.trim_start_matches('`')),
            Some("let" | "var" | "mut" | "val" | "auto" | "String" | "const" | "static")
        )
        || lead.ends_with('>')
}

// A semicolon can separate two source statements instead of DSN fields.
// Only recognize a complete zero-argument call after a declaration on
// the same line. Quoted initializers may themselves contain a DSN.
pub(super) fn call_after_declaration(binding: &super::Binding<'_>, expr: &str) -> bool {
    if binding.field
        || binding.env
        || binding.query
        || binding.enclosing.is_some()
        || !expr.strip_suffix("()").is_some_and(ident)
        || !binding.rhs[expr.len()..].trim_start().starts_with(';')
    {
        return false;
    }
    let Some(previous) = binding.prefix.trim().strip_suffix(';') else {
        return false;
    };
    previous.split_once('=').is_some_and(|(decl, initial)| {
        let mut words = decl.split_ascii_whitespace();
        matches!(words.next(), Some("let" | "const" | "var"))
            && words.next().is_some_and(ident)
            && words.next().is_none()
            && ident(initial.trim())
    })
}

// Only skip leading comments at a source initializer. A plain environment
// value can itself start with slashes. The outer scanner still visits each
// assignment and provider pattern inside a comment.
pub(super) fn initializer(rhs: &str) -> Result<&str, localshield_core::DetectorError> {
    after_comments(rhs).ok_or_else(|| super::failure("unterminated initializer comment"))
}

pub(super) fn after_comments(mut rhs: &str) -> Option<&str> {
    loop {
        if let Some(comment) = rhs.strip_prefix("/*") {
            rhs = after_comment(comment)?.trim_start();
        } else if let Some(comment) = rhs.strip_prefix("//") {
            rhs = comment
                .split_once(['\r', '\n'])
                .map_or("", |(_, rest)| rest.trim_start());
        } else {
            return Some(rhs);
        }
    }
}

// Look past a symbolic first operand before deciding that a declaration
// has no value. A fallback or an alternative branch can carry a literal.
pub(super) fn conditional(rhs: &str) -> Result<bool, localshield_core::DetectorError> {
    if rhs.starts_with('(')
        || ["if ", "match ", "await ", "new ", "switch "]
            .iter()
            .any(|head| rhs.starts_with(head))
    {
        return Ok(true);
    }
    if !rhs.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
        return Ok(false);
    }
    let after = rhs
        .trim_start_matches(|c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.'))
        .trim_start();
    let after = initializer(after)?;
    Ok(continuation(after))
}

pub(super) fn continuation(after: &str) -> bool {
    after.starts_with(['?', '+', '.']) || after.starts_with("||") || after.starts_with("&&")
}

// A standalone diagnostic statement in a block does not yield its value.
// Check both statement boundaries and the exact macro name. Assignment
// and provider patterns inside the message are still scanned independently.
pub(super) fn diagnostic(before: &str, after: &str) -> bool {
    let Some(path) = before.trim_end().strip_suffix("!(") else {
        return false;
    };
    let name = path
        .rsplit(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | ':'))
        .next()
        .unwrap_or_default();
    matches!(
        name.rsplit("::").next(),
        Some("debug" | "trace" | "info" | "warn" | "error" | "println" | "eprintln")
    ) && path[..path.len() - name.len()]
        .trim_end()
        .ends_with(['{', ';'])
        && after
            .trim_start()
            .strip_prefix(')')
            .is_some_and(|s| s.trim_start().starts_with(';'))
}

// In fallible code a terminal error message cannot become the returned
// credential. Keep this local to a single quoted diagnostic argument.
pub(super) fn error_message(before: &str, message: &str, after: &str) -> bool {
    let Some(rest) = after.trim_start().strip_prefix(')') else {
        return false;
    };
    let caller = before.trim_end();
    let rest = rest.trim_start();
    (caller.ends_with(".ok_or(") && rest.starts_with('?')
        || caller.ends_with("return Err(") && rest.starts_with([',', ';', '}']))
        && message.split_once(' ').is_some_and(|(cause, field)| {
            matches!(cause, "Missing" | "Invalid" | "missing" | "invalid")
                && super::is_credential_key(field)
        })
}

pub(super) fn shell_reference(s: &str) -> bool {
    if let Some(inner) = s.strip_prefix("${").and_then(|v| v.strip_suffix('}')) {
        ident(inner.strip_suffix(":-").unwrap_or(inner))
    } else {
        s.strip_prefix('$').is_some_and(ident)
    }
}

pub(super) fn operator(prefix: &str, rest: &str, separated: bool) -> bool {
    // At the start of an env value both '>' and '=' are legal password bytes.
    let Some(op) = rest
        .strip_prefix('>')
        .or_else(|| rest.strip_prefix("=="))
        .or_else(|| rest.strip_prefix('='))
    else {
        return false;
    };
    prefix.ends_with("::")
        || prefix.ends_with('.')
        || separated && op.starts_with(char::is_whitespace)
        || ["if(", "if (", "assert!(", "while(", "while ("]
            .iter()
            .any(|kw| prefix.contains(kw))
}

pub(super) fn call_or_member(token: &str) -> bool {
    let token = token
        .trim_start_matches(['&', '*'])
        .trim_end_matches([';', ',', '}', '?']);
    let token = token.strip_prefix("::").unwrap_or(token);
    let call = token.split_once('(');
    let path = call.map_or(token, |(path, _)| path);
    if !(path.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        || path.starts_with('<') && path.contains(">::"))
    {
        return false;
    }
    if call.is_some() {
        if path.ends_with(':') {
            return false;
        }
        if path.contains('!') && !(path.ends_with('!') || path.contains("!["))
            || path.contains('-') && !path.contains("->")
        {
            return false;
        }
        // Only a call head is inspected here. Quoted arguments are handled
        // separately before this test.
        return path.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'_' | b'.'
                        | b':'
                        | b'?'
                        | b'<'
                        | b'>'
                        | b'-'
                        | b'!'
                        | b'['
                        | b']'
                        | b'='
                        | b';'
                        | b','
                )
        });
    }
    (path.contains('.')
        && path.split('.').all(|f| {
            let field = f.trim_end_matches('?');
            let mut parts = field.split('[');
            parts.next().is_some_and(ident) && parts.all(|v| v.strip_suffix(']').is_some_and(ident))
        }))
        || (path.contains("::") && path.split("::").all(ident))
}

// Only used after scanning the whole block for literal values.
pub(super) fn dynamic_block(binding: &super::Binding<'_>, expr: &str) -> bool {
    let Some(body) = expr
        .strip_prefix('{')
        .and_then(|b| b.strip_suffix('}'))
        .map(str::trim)
    else {
        return false;
    };
    field_position(binding)
        && (body.starts_with("let ")
            || body.starts_with("if ")
            || body.starts_with("match ")
            || body.contains('(') && call_or_member(body))
}

// ABNF repetitions in protocol documentation. Require the exact rule name,
// an isolated comment and only grammar terminals, including on both sides
// of a group. A quoted literal or an environment assignment remains data.
pub(super) fn token_rule(prefix: &str, name: &str, rhs: &str) -> bool {
    if name != "token" || !matches!(prefix.trim(), "//" | "///" | "//!" | "*") {
        return false;
    }
    let line = rhs.lines().next().unwrap_or_default().trim();
    if line.starts_with("<token, defined in [RFC")
        && line.ends_with('>')
        && line.contains("], Section ")
        && !line.contains(['"', '\'', '`'])
    {
        return true;
    }
    let Some(rest) = rhs.strip_prefix("1*") else {
        return false;
    };
    let rule = rest.lines().next().unwrap_or_default().trim();
    let terminal = |s: &str| {
        matches!(
            s,
            "tchar" | "ALPHA" | "DIGIT" | "VCHAR" | "HEXDIG" | "CHAR" | "OCTET"
        )
    };
    terminal(rule)
        || rule == "<any CHAR except CTLs or separators>"
        || rule
            .strip_prefix('(')
            .and_then(|s| s.strip_suffix(')'))
            .is_some_and(|group| group.split('/').all(|s| terminal(s.trim())))
}

// A boolean flag is often named after the field whose presence it tests.
// Only recognize explicit code, and never an arbitrary quoted default.
pub(super) fn presence_flag(name: &str, rhs: &str) -> bool {
    if !name.starts_with("has_") && !name.starts_with("is_") {
        return false;
    }
    let Some((expr, _)) = rhs.lines().next().and_then(|line| line.split_once(';')) else {
        return false;
    };
    if expr.contains(['\n', '\r', '"', '`']) {
        return false;
    }
    matches!(expr, "true" | "false")
        || expr.starts_with('!') && expr.ends_with(".is_empty()")
        || expr
            .split_once(" == b'")
            .is_some_and(|(lhs, chr)| !lhs.contains('\'') && chr.len() == 2 && chr.ends_with('\''))
}

fn field_position(binding: &super::Binding<'_>) -> bool {
    binding.code
        || binding.prefix.ends_with("    ")
        || binding.prefix.ends_with('\t')
        || matches!(binding.prefix.trim(), "///" | "//!" | "*")
}

pub(super) fn field_reference(binding: &super::Binding<'_>, raw: &str) -> bool {
    binding.field
        && binding.enclosing.is_none()
        && (raw.ends_with([',', ';'])
            || raw.contains("!(")
            || raw.contains("![")
            || field_position(binding) && raw.contains('('))
        && (!super::high_entropy(raw)
            || field_position(binding) && (raw.contains(['(', '[']) || raw.starts_with("self.")))
}

// Recognize a destructuring field or the identifier on the right of a
// Rust field initializer. The first comma must terminate the identifier.
fn pattern(binding: &super::Binding<'_>, raw: &str) -> bool {
    if !binding.field || !field_position(binding) {
        return false;
    }
    if raw == "match"
        && binding
            .rhs
            .lines()
            .next()
            .is_some_and(|s| s.trim_end().ends_with('{'))
    {
        return true;
    }
    let rhs = binding
        .rhs
        .strip_prefix("ref mut ")
        .or_else(|| binding.rhs.strip_prefix("ref "))
        .unwrap_or(binding.rhs);
    let Some((name, _)) = rhs.lines().next().and_then(|line| line.split_once(',')) else {
        return false;
    };
    let name = name.strip_prefix('$').unwrap_or(name);
    ident(name)
        && (name.ends_with(binding.name) && name.contains('_')
            || !super::high_entropy(raw)
                && name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'))
}

// Require actual parser syntax, not just a variable ending in "_token".
fn parser_option(binding: &super::Binding<'_>, raw: &str) -> bool {
    if !binding.name.ends_with("_token")
        || !field_position(binding)
        || binding.field
        || !raw.ends_with(';')
    {
        return false;
    }
    raw == "None;"
        || raw
            .strip_prefix("Some(")
            .and_then(|v| v.strip_suffix(");"))
            .is_some_and(|arg| {
                !arg.contains(['"', '\'', '`']) && (ident(arg) || call_or_member(arg))
            })
}

// Pseudocode with a named function, several symbolic arguments, and an
// optional quoted label exactly equal to the binding name. Arbitrary string
// literals, even inside otherwise identical examples, still get scanned.
fn documented_call(binding: &super::Binding<'_>) -> bool {
    if binding.field
        || !matches!(binding.prefix.trim(), "//" | "///" | "//!" | "*")
        || binding.name.bytes().any(|b| b.is_ascii_uppercase())
    {
        return false;
    }
    let Some((func, args)) = binding.rhs.lines().next().and_then(|s| s.split_once('(')) else {
        return false;
    };
    if !ident(func) || !func.starts_with(char::is_uppercase) || !args.contains(',') {
        return false;
    }
    let Some(args) = args.trim_end().strip_suffix([')', ',']) else {
        return false;
    };
    let mut args = args.split(',').map(str::trim);
    args.next().is_some_and(ident)
        && args.all(|arg| {
            ident(arg)
                || arg.strip_prefix('"').and_then(|a| a.strip_suffix('"')) == Some(binding.name)
        })
}

pub(super) fn non_literal(binding: &super::Binding<'_>, raw: &str) -> bool {
    binding.enclosing.is_none()
        && (pattern(binding, raw) || parser_option(binding, raw) || documented_call(binding))
}

// A header builder can assign a formatting argument. Require an actual
// formatting call and exactly one placeholder without literal affixes.
pub(super) fn formatted_argument(prefix: &str, raw: &str) -> bool {
    if let Some(inner) = raw.strip_prefix("${").and_then(|s| s.strip_suffix('}')) {
        return inner.split('.').all(ident)
            && prefix.matches('`').count() % 2 == 1
            && prefix
                .rsplit_once('`')
                .is_some_and(|(head, _)| head.trim_end().ends_with('='));
    }
    false
}

// A bracketed expression in a credential field is data unless the complete
// declaration proves a mutable buffer initialization or immediate erasure.
pub(super) fn scratch_buffer(
    text: &str,
    binding: &super::Binding<'_>,
    array: &str,
    tail: &str,
) -> bool {
    if let Some((init, width)) = array.split_once(';') {
        if matches!(init.trim(), "0" | "0u8" | "0u32" | "0_u8") {
            if binding.name.starts_with(char::is_uppercase)
                && tail.starts_with(';')
                && matches!(binding.prefix.trim(), "let zeros:" | "let mut scratch:")
                && ident(width.trim())
            {
                return true;
            }
            if binding.field
                && binding.key == super::Key::Generic
                && tail.starts_with(',')
                && binding.prefix.trim().is_empty()
                && text[..binding.from]
                    .trim_end()
                    .lines()
                    .next_back()
                    .is_some_and(|s| {
                        s.trim().starts_with("let mut ")
                            && s.trim_end().ends_with('{')
                            && s.contains(" = ")
                    })
                && width
                    .trim()
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b" _0123456789*()+".contains(&b))
            {
                return true;
            }
        }
    }
    let Some(prefix) = binding.prefix.trim_end().strip_suffix("let mut") else {
        return false;
    };
    if !matches!(prefix.trim(), "" | "///" | "//!") || !tail.starts_with(';') {
        return false;
    }
    let Some((byte, size)) = array.split_once(';') else {
        return false;
    };
    let byte = byte.trim();
    let size = size.trim();
    if !(size.split("::").all(ident) || size.parse::<usize>().is_ok()) {
        return false;
    }
    if matches!(byte, "0" | "0u8" | "0_u8") {
        return true;
    }
    byte.strip_suffix("u8")
        .is_some_and(|v| v.parse::<u8>().is_ok())
        && tail
            .strip_prefix(';')
            .and_then(|s| s.trim_start().strip_prefix(prefix.trim()))
            .and_then(|s| s.trim_start().strip_prefix("zeroize::zeroize_bytes(&mut "))
            .and_then(|s| s.strip_prefix(binding.name))
            .is_some_and(|s| s.starts_with(");"))
}

pub(super) fn condition(prefix: &str, rhs: &str) -> bool {
    matches!(
        prefix.split_whitespace().next(),
        Some("if" | "elif" | "while")
    ) && ["==", "!=", " is ", " is not "]
        .iter()
        .any(|op| prefix.contains(op))
        && matches!(
            rhs.split_whitespace().next(),
            Some("return" | "pass" | "continue" | "raise" | "break")
        )
}

// An enum is established by its opening declaration, not by indentation or
// a trailing comma. String discriminants must repeat the exact variant name.
pub(super) fn enum_variant(text: &str, binding: &super::Binding<'_>, raw: &str) -> bool {
    if binding.field || binding.code && !binding.prefix.trim_end().ends_with(['{', ',']) {
        return false;
    }
    let Some(tag) = raw.strip_suffix(',').or_else(|| {
        binding.rhs[raw.len()..]
            .trim_start()
            .starts_with('}')
            .then_some(raw)
    }) else {
        return false;
    };
    let label = tag
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .is_some_and(|s| s.eq_ignore_ascii_case(binding.name));
    let number = discriminant(tag);
    if !label && number.is_none() {
        return false;
    }
    let prefix = &text[..binding.from];
    let start = (prefix.len().saturating_sub(32768)..=prefix.len())
        .find(|&at| prefix.is_char_boundary(at))
        .unwrap_or(prefix.len());
    let Some((head, body)) = prefix[start..].rsplit_once('{') else {
        return false;
    };
    let line = head.rsplit('\n').next().unwrap_or_default();
    if line.contains(['"', '\'', '`', '/']) || body.contains(['}', ';']) {
        return false;
    }
    if line.trim().strip_suffix('!').is_some_and(ident) {
        let Some(n) = number else { return false };
        let mut previous = body.trim_end().lines().rev();
        let next = binding.rhs.lines().nth(1);
        return previous.next().and_then(variant_number) == n.checked_sub(1)
            && n > 0
            && (n >= 2 && previous.next().and_then(variant_number) == Some(n - 2)
                || n < u32::MAX && next.and_then(variant_number) == Some(n + 1));
    }
    let Some((_, name)) = head.trim_end().rsplit_once("enum ") else {
        return false;
    };
    ident(name)
}

fn discriminant(tag: &str) -> Option<u32> {
    tag.strip_prefix("0x")
        .map_or_else(|| tag.parse().ok(), |hex| u32::from_str_radix(hex, 16).ok())
}

fn variant_number(line: &str) -> Option<u32> {
    let (name, value) = line.trim().strip_suffix(',')?.split_once('=')?;
    if !ident(name.trim()) || name.bytes().any(|b| b.is_ascii_lowercase()) {
        return None;
    }
    discriminant(value.trim())
}

// Unquoted JS/Mongoose/Vue schema descriptor `{ type: String, required: true }`
// containing only schema metadata keys and primitive/boolean/integer values.
pub(super) fn schema_object(expr: &str) -> bool {
    let Some(body) = expr
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .map(str::trim)
    else {
        return false;
    };
    if body.is_empty() || body.contains(['"', '\'', '`', '{', '}']) {
        return false;
    }
    let mut saw_type = false;
    let mut count = 0usize;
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
        if !matches!(
            key,
            "type"
                | "required"
                | "minLength"
                | "maxLength"
                | "min"
                | "max"
                | "nullable"
                | "optional"
                | "unique"
                | "index"
                | "select"
                | "trim"
                | "readonly"
                | "writeOnly"
        ) {
            return false;
        }
        let valid_val = if key == "type" {
            saw_type = true;
            matches!(
                val,
                "String"
                    | "Number"
                    | "Boolean"
                    | "Buffer"
                    | "Date"
                    | "string"
                    | "number"
                    | "boolean"
            )
        } else {
            matches!(val, "true" | "false")
                || (!val.is_empty() && val.len() <= 6 && val.bytes().all(|b| b.is_ascii_digit()))
        };
        if !valid_val {
            return false;
        }
        count += 1;
    }
    saw_type && count >= 1
}

// Validation errors (`raise ValueError("Invalid password: too short")`) and
// password policy prose (`Password: must contain at least 12 characters.`).
pub(super) fn prose_validation(binding: &super::Binding<'_>) -> bool {
    let line = binding.rhs.lines().next().unwrap_or_default();
    if let Some(q) = binding.enclosing {
        let Some((body, _)) = line.split_once(q) else {
            return false;
        };
        let Some((_, before_name)) = binding.prefix.rsplit_once(q) else {
            return false;
        };
        let err_prefix = [
            "invalid",
            "missing",
            "empty",
            "weak",
            "wrong",
            "incorrect",
            "bad",
        ]
        .iter()
        .any(|adj| {
            before_name
                .trim_end()
                .rsplit(|c: char| !c.is_ascii_alphabetic())
                .next()
                .is_some_and(|w| w.eq_ignore_ascii_case(adj))
        });
        if !err_prefix {
            return false;
        }
        let words: Vec<&str> = body.split_whitespace().collect();
        return (2..=8).contains(&words.len())
            && words.iter().all(|w| {
                let w = w.trim_end_matches(['.', ',', '!']);
                !w.is_empty() && w.bytes().all(|b| b.is_ascii_lowercase())
            });
    }
    if !binding.prefix.trim().is_empty() {
        return false;
    }
    let trimmed = line.trim();
    let starts_modal = [
        "must ",
        "should ",
        "cannot ",
        "may not ",
        "needs to ",
        "muss ",
        "darf ",
        "sollte ",
    ]
    .iter()
    .any(|verb| trimmed.starts_with(verb));
    if !starts_modal {
        return false;
    }
    let words: Vec<&str> = trimmed.split_whitespace().collect();
    words.len() >= 4
        && words.iter().all(|w| {
            let w = w.trim_end_matches(['.', ',', ';']);
            !w.is_empty()
                && (w.bytes().all(|b| b.is_ascii_lowercase())
                    || (w.len() <= 2 && w.bytes().all(|b| b.is_ascii_digit())))
        })
}

// An anchored JavaScript assignment matcher consisting of one character
// class and a repetition. A literal in an otherwise similar pattern is data.
pub(super) fn regex_pattern(prefix: &str, rhs: &str) -> bool {
    if !prefix
        .strip_suffix("/^")
        .is_some_and(|s| s.trim_end().ends_with('='))
    {
        return false;
    }
    let Some((pattern, flags)) = rhs.lines().next().and_then(|s| s.split_once("$/")) else {
        return false;
    };
    if !flags
        .trim_end()
        .strip_suffix(';')
        .is_some_and(|s| s.bytes().all(|b| b"gimsuy".contains(&b)))
    {
        return false;
    }
    let quantifier =
        if let Some((class, tail)) = pattern.strip_prefix('[').and_then(|s| s.split_once(']')) {
            if class.is_empty()
                || !class
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_^;".contains(&b))
            {
                return false;
            }
            tail
        } else if let Some(tail) = pattern.strip_prefix("\\d") {
            tail
        } else {
            return false;
        };
    matches!(quantifier, "+" | "*")
        || quantifier
            .strip_prefix('{')
            .and_then(|s| s.strip_suffix('}'))
            .is_some_and(|n| n.parse::<u32>().is_ok())
}
