//! Positive recognition of declarations. Follow any initializer after a type
//! annotation so the type itself cannot hide a literal credential.
use super::syntax::ident;

// Type annotations must terminate cleanly. The caller follows a possible
// initializer after '='. A mere '::' in arbitrary data is insufficient.
pub(super) fn after_type(text: &str) -> Option<&str> {
    if super::value::starts_array(text) {
        return None;
    }
    let mut stack = [0; 32];
    let mut depth = 0;
    let mut end = 0;
    let mut complex = false;
    for (i, b) in text.bytes().take(512).enumerate() {
        if i < end {
            continue;
        }
        match b {
            // Delimiters in a token type macro are data for the macro. In
            // particular, Token![=] is not the start of an initializer.
            b'!' if text[..i].ends_with("Token") && text[i..].starts_with("![") => {
                let item = text[i + 2..].split([']', '\r', '\n']).next()?;
                if item.is_empty()
                    || item.len() > 64
                    || item.contains(['"', '\'', '`'])
                    || text.as_bytes().get(i + 2 + item.len()) != Some(&b']')
                {
                    return None;
                }
                end = i + 3 + item.len();
                complex = true;
                continue;
            }
            b'<' | b'[' | b'(' if b != b'(' || depth > 0 || i == 0 || text[..i].ends_with(' ') => {
                *stack.get_mut(depth)? = match b {
                    b'<' => b'>',
                    b'[' => b']',
                    _ => b')',
                };
                depth += 1;
                complex = true;
            }
            b'>' | b']' | b')' if depth > 0 && stack[depth - 1] == b => depth -= 1,
            b',' | b';' | b'\r' | b'\n' if depth > 0 => (),
            b':' if text[i..].starts_with("::") || text[..i].ends_with(':') => (),
            b'&' | b'*' if i == 0 || depth > 0 || text[..i].ends_with(' ') => complex = true,
            b'|' | b'+' if text[..i].ends_with(' ') && text[i + 1..].starts_with(' ') => {
                complex = true
            }
            b'\'' if depth > 0 || text[..i].ends_with('&') || text[..i].ends_with("+ ") => (),
            b' ' | b'\t' | b'_' | b'?' => (),
            b'!' if text.as_bytes().get(i + 1).is_none_or(|b| {
                matches!(b, b' ' | b'\t' | b'}' | b')' | b',' | b']' | b'\n' | b'\r')
            }) => {}
            _ if b.is_ascii_alphanumeric() => (),
            _ => break,
        }
        end = i + 1;
    }
    let ty = text[..end].trim();
    let mut rest = &text[end..];
    while let Some(comment) = rest.strip_prefix("/*") {
        // Continue through the initializer, even after an inline comment.
        let after = super::syntax::after_comment(comment)?;
        rest = after.trim_start_matches(super::SPACE);
    }
    if depth != 0
        || ty.is_empty()
        || !(rest.is_empty() || rest.starts_with([',', ';', ')', '}', '=', '\n', '\r', '{', '`']))
    {
        return None;
    }
    if rest.starts_with([',', ';', ')', '}'])
        && (rest.starts_with(",;") || rest[1..].starts_with(|c: char| c.is_alphanumeric()))
        && !(rest.starts_with(',')
            && rest[1..]
                .split_once(':')
                .is_some_and(|(next, _)| ident(next.trim_end())))
    {
        return None;
    }
    let initializer = rest.trim_start().starts_with('=');
    let path = ty.contains("::")
        && ty
            .strip_prefix("::")
            .unwrap_or(ty)
            .split("::")
            .all(|part| ident(part.trim()))
        && (initializer || rest.starts_with([',', ';', ')', '}', '{']));
    let graphql = ty
        .strip_suffix('!')
        .is_some_and(|base| matches!(base, "String" | "Int" | "Float" | "Boolean" | "ID"));
    let primitive = graphql
        || matches!(
            ty.strip_suffix('?').unwrap_or(ty),
            "str"
                | "String"
                | "string"
                | "bytes"
                | "number"
                | "bool"
                | "boolean"
                | "Boolean"
                | "int"
                | "Int"
                | "Float"
                | "ID"
                | "uint"
                | "usize"
                | "isize"
                | "f32"
                | "f64"
                | "char"
                | "i8"
                | "i16"
                | "i32"
                | "i64"
                | "i128"
                | "u8"
                | "u16"
                | "u32"
                | "u64"
                | "u128"
                | "c_char"
                | "c_int"
                | "c_void"
                | "c_uint"
                | "c_long"
                | "c_ulong"
                | "passwd"
        );
    let nominal = !ty.ends_with('!')
        && (initializer || rest.starts_with([',', ')', ';', '{', '`']))
        && (ty.starts_with(|c: char| c.is_ascii_uppercase()) || ty.starts_with("__"))
        && ident(ty);
    (complex || path || primitive || nominal).then_some(rest)
}

pub(super) fn alias(prefix: &str, rhs: &str) -> bool {
    matches!(prefix.trim(), "type" | "pub type" | "using")
        && (after_type(rhs).is_some() || function_pointer(rhs))
}

// A trailing comma alone is weak evidence: the value may be data in a
// document. For ambiguous, high-entropy paths require an actual declaration.
pub(super) fn explicit_type(prefix: &str, ty: &str) -> bool {
    ty.contains(['<', '[', '&', '|', '(', '+'])
        || ty.starts_with('*')
        || matches!(
            prefix.split_whitespace().next_back(),
            Some("pub" | "const" | "let" | "trait" | "var" | "mut" | "readonly")
        )
        || prefix.trim_end().ends_with(['(', '{', ',', '`'])
        || prefix.trim_end().ends_with("::")
        || ["(mut", "(ref", "(ref mut"]
            .iter()
            .any(|op| prefix.trim_end().ends_with(op))
        || (prefix.ends_with("    ")
            || prefix.ends_with('\t')
            || prefix.trim_end().ends_with(')')
            || matches!(prefix.trim(), "///" | "//!"))
            && (ty.ends_with("Key")
                || ty.bytes().all(|c| !c.is_ascii_lowercase())
                || !super::high_entropy(ty))
}

// Only an ABI string in the exact function-pointer position is metadata.
// Reject embedded quoted defaults, extra assignments, and truncated aliases.
fn function_pointer(rhs: &str) -> bool {
    let Some(decl) = rhs
        .lines()
        .next()
        .and_then(|line| line.trim_end().strip_suffix(';'))
    else {
        return false;
    };
    let decl = decl.strip_prefix("::").unwrap_or(decl);
    let decl = if let Some(inner) = decl
        .strip_prefix("core::option::Option<")
        .or_else(|| decl.strip_prefix("Option<"))
    {
        let Some(inner) = inner.strip_suffix('>') else {
            return false;
        };
        inner
    } else {
        decl
    };
    let Some(body) = decl
        .strip_prefix("unsafe extern \"system\" fn(")
        .or_else(|| decl.strip_prefix("unsafe extern \"C\" fn("))
    else {
        return false;
    };
    let Some((_, tail)) = body.rsplit_once(')') else {
        return false;
    };
    (tail.is_empty() || tail.trim_start().starts_with("-> "))
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_ :*<>[],&()-".contains(&b))
}

pub(super) fn associated_type(prefix: &str, name: &str, rhs: &str) -> bool {
    if !name.starts_with(char::is_uppercase) {
        return false;
    }
    let Some(head) = prefix.trim_end().strip_suffix('<') else {
        return false;
    };
    let Some((_, bound)) = head.rsplit_once(": ") else {
        return false;
    };
    if !bound.split(" + ").all(|path| path.split("::").all(ident)) {
        return false;
    }
    let Some((ty, tail)) = rhs.split_once('>') else {
        return false;
    };
    ty.len() <= 128
        && ty.trim_end().split("::").all(ident)
        && (tail.starts_with([',', '>', '(', ')', ';', '\n', '\r']) || tail.starts_with(" + "))
}
