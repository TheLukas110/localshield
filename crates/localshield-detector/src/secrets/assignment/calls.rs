//! An explicit setter or header call can carry a credential without a
//! colon or an equals sign. Inspect only the designated value argument,
//! preserving the original offsets even for a nested expression.

use super::{Binding, Key, Scan, failure, lookup, record_at, syntax, value};
use localshield_core::DetectorError;
use std::collections::HashSet;

fn field_name(name: &str) -> Option<Key> {
    super::structured::named_key(name)
}

fn setter(method: &str) -> Option<Key> {
    if matches!(
        method,
        "bearer_auth" | "SecretString::new" | "SecretString::from" | "Password::new"
    ) {
        return Some(Key::Credential);
    }
    let name = method.strip_prefix("set")?;
    let name = name
        .strip_prefix('_')
        .or_else(|| name.starts_with(char::is_uppercase).then_some(name))?;
    field_name(name)
}

// A username can itself be quoted. Only associate the second argument
// with the password, leaving identity detection to the ordinary pipeline.
fn login_password<'a>(path: &str, args: &'a str) -> Option<&'a str> {
    let method = path.rsplit('.').next()?;
    if !matches!(
        method,
        "Login::new"
            | "BasicAuth::new"
            | "Credentials::new"
            | "NetworkCredential"
            | "basic_auth"
            | "SetBasicAuth"
            | "HTTPBasicAuth"
    ) {
        return None;
    }
    second_pair_arg(args)
}

fn second_pair_arg(args: &str) -> Option<&str> {
    let rest = match args.chars().next()? {
        quote @ ('"' | '\'') => args[1..].split_once(quote)?.1,
        _ => args.trim_start_matches(|c: char| {
            c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '&')
        }),
    };
    rest.trim_start().strip_prefix(',').map(str::trim_start)
}

// Keyword argument auth=(user, password) or session.auth = (...).
fn auth_tuple(head: &str) -> bool {
    head.strip_suffix('=')
        .and_then(|s| s.trim_end().strip_suffix("auth"))
        .is_some_and(|s| s.trim_end().ends_with([',', '(', '.']))
}

fn paired_call(path: &str) -> bool {
    if matches!(
        path,
        "setenv"
            | "getenv"
            | "os.Setenv"
            | "std::env::set_var"
            | "env::set_var"
            | "os.environ.setdefault"
            | "os.environ.get"
            | "os.getenv"
            | "System.getProperty"
            | "System.setProperty"
            | "properties.getProperty"
            | "properties.setProperty"
            | "config.set"
            | "config.get"
            | "settings.set"
            | "settings.get"
    ) {
        return true;
    }
    let Some((receiver, method)) = path.rsplit_once('.') else {
        return false;
    };
    match method {
        "header" | "setHeader" | "addHeader" | "setRequestHeader" | "setProperty" | "setItem"
        | "put" | "insert" | "set" | "append" => true,
        "add" | "Set" | "Add" => receiver
            .rsplit('.')
            .next()
            .is_some_and(|s| s.eq_ignore_ascii_case("headers") || s == "Header"),
        _ => false,
    }
}

// A list of schema names, or an arbitrary tuple of strings, does not
// supply a value. Require an explicit header or parameter collection.
fn collection(decl: &str) -> bool {
    let decl = decl.trim_end();
    if decl.ends_with("new Headers(") || decl.ends_with("Map::from(") {
        return true;
    }
    let Some(binding) = decl.strip_suffix('=') else {
        return false;
    };
    let binding = binding.rsplit('\n').next().unwrap_or_default();
    let label = binding.split_once(':').map_or(binding, |(name, _)| name);
    matches!(
        label.split_whitespace().next_back(),
        Some("params" | "headers")
    )
}

fn pair_list(head: &str, tuple: bool) -> bool {
    let Some((at, _)) = head
        .rmatch_indices('[')
        .find(|(i, _)| collection(&head[..*i]))
    else {
        return false;
    };
    let (open, close) = if tuple { ('(', ')') } else { ('[', ']') };
    let mut previous = head[at + 1..].trim_start();
    while !previous.is_empty() {
        let Some(rest) = previous
            .strip_prefix(open)
            .and_then(|item| item.split_once(close))
            .and_then(|(_, tail)| tail.trim_start().strip_prefix(','))
        else {
            return false;
        };
        previous = rest.trim_start();
    }
    true
}

fn argument(text: &str, at: usize) -> Option<(Key, &str)> {
    let bytes = text.as_bytes();
    let open = bytes[at];
    let args = text[at + 1..].trim_start();
    let first_b = *args.as_bytes().first()?;
    if open == b'{' {
        if !(first_b.is_ascii_alphanumeric() || first_b == b'_') {
            return None;
        }
        let mut atom_len = 0usize;
        for &b in args.as_bytes() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                atom_len += 1;
            } else {
                break;
            }
        }
        let rhs = args[atom_len..]
            .trim_start()
            .strip_prefix(',')?
            .trim_start();
        if !value::starts_literal(rhs) {
            return None;
        }
        let key = field_name(&args[..atom_len])?;
        return Some((key, rhs));
    }
    // Extract the trailing ASCII identifier/path before `at` without scanning 256 bytes backward.
    let mut head_end = at;
    while head_end > 0 && bytes[head_end - 1].is_ascii_whitespace() {
        head_end -= 1;
    }
    let mut path_start = head_end;
    while path_start > 0 {
        let b = bytes[path_start - 1];
        if b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'.') {
            path_start -= 1;
        } else {
            break;
        }
    }
    let path = &text[path_start..head_end];
    let call = open == b'(';
    if call {
        if !path.is_empty() {
            if let Some(key) = path.rsplit('.').next().and_then(setter) {
                return Some((key, args));
            }
            if let Some(rhs) = login_password(path, args) {
                return Some((Key::Credential, rhs));
            }
        }
    } else if matches!(path, "let" | "const" | "var") {
        // A single destructured variable receives the first array item.
        // Do not associate any following, independent elements with it.
        let label = args;
        let rest = label.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
        let name = &label[..label.len() - rest.len()];
        let key = field_name(name)?;
        let rhs = rest
            .trim_start()
            .strip_prefix(']')?
            .trim_start()
            .strip_prefix('=')?
            .trim_start()
            .strip_prefix('[')?;
        return Some((key, rhs.trim_start()));
    }
    let (label, rest) = if matches!(first_b, b'"' | b'\'') {
        let quote = char::from(first_b);
        args[1..].split_once(quote)?
    } else {
        if !(first_b.is_ascii_alphanumeric() || matches!(first_b, b'_' | b':')) {
            return None;
        }
        let mut len = 0usize;
        for &b in args.as_bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'_' | b':') {
                len += 1;
            } else {
                break;
            }
        }
        let constant = args[..len].rsplit("::").next()?;
        if !matches!(constant, "AUTHORIZATION" | "PROXY_AUTHORIZATION") {
            return None;
        }
        (constant, &args[len..])
    };
    let rhs = rest.trim_start().strip_prefix(',')?.trim_start();
    if label.len() > 128
        || !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
    {
        return None;
    }
    let key = field_name(label)?;
    if call && paired_call(path) {
        return Some((key, rhs));
    }
    let start = (at.saturating_sub(256)..=at).find(|&n| text.is_char_boundary(n))?;
    let head = text[start..at].trim_end();
    pair_list(head, call).then_some((key, rhs))
}

// Only an entire symbolic template qualifies. An added literal, fallback
// operand or expression inside the substitution remains visible.
pub(super) fn symbolic(expr: &str, key: Key) -> bool {
    let reference = |s: &str| s.split('.').all(syntax::ident);
    if let Some((head, tail)) = expr.split_once('+') {
        let head = head.trim_end();
        if let Some(quote) = head.chars().next().filter(|c| matches!(c, '\'' | '"')) {
            return key == Key::Authorization
                && head[1..]
                    .strip_suffix(quote)
                    .and_then(|s| s.strip_suffix(' '))
                    .is_some_and(super::known_scheme)
                && reference(tail.trim());
        }
    }
    let (body, open) = if let Some(body) = expr.strip_prefix('`').and_then(|s| s.strip_suffix('`'))
    {
        (body, "${")
    } else if let Some(body) = expr
        .strip_prefix("f'")
        .and_then(|s| s.strip_suffix('\''))
        .or_else(|| expr.strip_prefix("f\"").and_then(|s| s.strip_suffix('"')))
    {
        (body, "{")
    } else {
        return false;
    };
    let mut arg = match body.split_once(' ') {
        Some((scheme, arg)) if key == Key::Authorization && super::known_scheme(scheme) => arg,
        _ => body,
    };
    while let Some((name, rest)) = arg.strip_prefix(open).and_then(|s| s.split_once('}')) {
        if !reference(name) {
            return false;
        }
        if rest.is_empty() {
            return true;
        }
        arg = rest.strip_prefix([':', '.', '_', '-']).unwrap_or(rest);
    }
    false
}

pub(super) fn inspect(
    scan: &mut Scan<'_>,
    at: usize,
    known: &HashSet<(usize, usize)>,
    budget: &mut usize,
) -> Result<(), DetectorError> {
    let text = scan.text;
    if text.as_bytes()[at] == b'(' && auth_tuple(text[..at].trim_end()) {
        // A username can itself be a call with quoted arguments.
        let args = text[at + 1..].trim_start();
        let (user, _) = value::argument(text, args)?;
        *budget = budget
            .checked_sub(user.len())
            .ok_or_else(|| failure("credential argument budget exceeded"))?;
        if let Some(rhs) = args[user.len()..].trim_start().strip_prefix(',') {
            return protect(scan, Key::Credential, rhs.trim_start(), known, budget);
        }
    }
    let Some((key, rhs)) = argument(text, at) else {
        return Ok(());
    };
    protect(scan, key, rhs, known, budget)
}

pub(super) fn protect(
    scan: &mut Scan<'_>,
    key: Key,
    rhs: &str,
    known: &HashSet<(usize, usize)>,
    budget: &mut usize,
) -> Result<(), DetectorError> {
    let text = scan.text;
    let rhs = syntax::initializer(rhs)?;
    if value::starts_array(rhs) {
        let array = value::array(text, rhs)?;
        *budget = budget
            .checked_sub(array.raw.len())
            .ok_or_else(|| failure("credential argument budget exceeded"))?;
        return record_at(scan, key, array.start, false, array, true, known);
    }
    let binding = Binding {
        key,
        name: "",
        from: text.len() - rhs.len(),
        prefix: "",
        rhs,
        annotation: "",
        enclosing: None,
        env: false,
        query: false,
        code: true,
        field: false,
        json_field: false,
    };
    let expr = value::expression(text, &binding)?;
    *budget = budget
        .checked_sub(expr.source.len())
        .ok_or_else(|| failure("credential argument budget exceeded"))?;
    if lookup::read(expr.source) || symbolic(expr.source, key) {
        return Ok(());
    }
    if let Some(mut value) = expr.literal.or_else(|| value::numeric_source(text, rhs)) {
        value.after = value.end;
        record_at(scan, key, value.start, false, value, true, known)?;
    }
    Ok(())
}
