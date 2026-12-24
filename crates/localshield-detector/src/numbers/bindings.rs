//! Generated bindings contain thousands of 32-bit error codes and masks.
//! Match only the numeric literal of a complete, corroborated declaration.
//! A header, type, checksum collision or content hint alone is insufficient.

use crate::Scan;
use localshield_core::EntityType;

mod ordinals;
mod series;

struct Constant<'a> {
    name: &'a str,
    ty: &'a str,
    digits: &'a str,
    annotated: bool,
}

fn constant(line: &str) -> Option<Constant<'_>> {
    let decl = line.trim().strip_prefix("pub const ")?.strip_suffix(';')?;
    let (name, rest) = decl.split_once(": ")?;
    if !name.starts_with(|c: char| c.is_ascii_uppercase())
        || !name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return None;
    }
    let (ty, literal) = rest.split_once(" = ")?;
    let (digits, suffix) = literal
        .strip_suffix("i32")
        .map(|v| (v, "i32"))
        .or_else(|| literal.strip_suffix("u32").map(|v| (v, "u32")))
        .unwrap_or((literal, ""));
    let signed = match ty {
        "i32" | "c_int" if suffix != "u32" => true,
        "u32" | "c_uint" if suffix != "i32" => false,
        _ if !suffix.is_empty()
            && ty
                .strip_prefix("::windows_sys::core::")
                .unwrap_or(ty)
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b == b'_' || b.is_ascii_digit())
            && ty.starts_with(|c: char| c == ':' || c.is_ascii_uppercase()) =>
        {
            suffix == "i32"
        }
        _ => return None,
    };
    let negative = digits.starts_with('-');
    let digits = digits.strip_prefix('-').unwrap_or(digits);
    let value = super::decimal(digits)?;
    if (!signed && negative) || (signed && value > i32::MAX as u32 + u32::from(negative)) {
        return None;
    }
    Some(Constant {
        name,
        ty,
        digits,
        annotated: !suffix.is_empty() || matches!(ty, "c_int" | "c_uint"),
    })
}

pub(super) fn data_name(name: &str) -> bool {
    name.split('_').any(|word| {
        matches!(
            word,
            "ID" | "NUMBER"
                | "VALUE"
                | "CUSTOMER"
                | "PERSON"
                | "PATIENT"
                | "USER"
                | "ACCOUNT"
                | "PIN"
                | "SVNR"
                | "SOCIAL"
                | "INSURANCE"
                | "KUNDE"
                | "VERSICHERUNG"
                | "PASSWORD"
                | "TOKEN"
                | "SECRET"
                | "CARD"
                | "DATA"
                | "SSN"
        )
    })
}

fn binding(before: &str, line: &str, after: &str, digits: &str, generated: bool) -> bool {
    let Some(current) = constant(line) else {
        return false;
    };
    if !std::ptr::eq(current.digits, digits)
        || data_name(current.name)
        || (!generated && !current.annotated)
    {
        return false;
    }
    // Preserve plausible birth dates even in apparently generated source.
    // Outside this specific source shape we never require an actual date.
    let Some(n) = super::decimal(digits) else {
        return false;
    };
    if digits.len() != 10
        || ((1..=31).contains(&(n / 10_000 % 100)) && (1..=12).contains(&(n / 100 % 100)))
    {
        return false;
    }
    let family = current.name.split_once('_').map(|(family, _)| family);
    let matching = |row: &Constant<'_>| {
        row.ty == current.ty
            && row.name != current.name
            && !data_name(row.name)
            && (generated
                || row.annotated
                    && (matches!(current.ty, "c_int" | "c_uint")
                        || family.is_some()
                            && row.name.split_once('_').map(|(family, _)| family) == family))
    };
    let previous = before
        .lines()
        .rev()
        .take(2)
        .map_while(constant)
        .take_while(matching);
    let next = after
        .lines()
        .take(2)
        .map_while(constant)
        .take_while(matching);
    let mut neighbors = previous.chain(next);
    matches!((neighbors.next(), neighbors.next()), (Some(a),Some(b)) if a.name != b.name)
}

// An integer encoded in a generated type name can look like a card number.
// Require a binary boundary and an exact, independent witness of the value.
fn type_level(before: &str, line: &str, after: &str, digits: &str) -> bool {
    let Ok(mut n) = digits.parse::<u64>() else {
        return false;
    };
    if digits.starts_with('0') || !(n.is_power_of_two() || n.wrapping_add(1).is_power_of_two()) {
        return false;
    }
    let decl = |row: &str| {
        row.trim()
            .strip_prefix("impl ToUInt for Const<")
            .and_then(|s| s.strip_prefix(digits))
            == Some("> {")
    };
    let output = |row: &str| {
        row.trim()
            .strip_prefix("type Output = U")
            .and_then(|s| s.strip_prefix(digits))
            == Some(";")
    };
    let mut next = after.lines();
    if decl(line) {
        return next.next().is_some_and(output) && next.next().map(str::trim) == Some("}");
    }
    if output(line) {
        return before.lines().next_back().is_some_and(decl)
            && next.next().map(str::trim) == Some("}");
    }
    let Some(alias) = line
        .trim()
        .strip_prefix("pub type ")
        .and_then(|s| s.strip_suffix(';'))
    else {
        return false;
    };
    for (sign, wrapper) in [("P", " = PInt<U"), ("N", " = NInt<U")] {
        if alias
            .strip_prefix(sign)
            .and_then(|s| s.strip_prefix(digits))
            .and_then(|s| s.strip_prefix(wrapper))
            .and_then(|s| s.strip_prefix(digits))
            == Some(">")
        {
            return true;
        }
    }
    let Some(mut value) = alias
        .strip_prefix('U')
        .and_then(|s| s.strip_prefix(digits))
        .and_then(|s| s.strip_prefix(" = "))
    else {
        return false;
    };
    while n != 0 {
        let bit = if n & 1 == 0 { ", B0>" } else { ", B1>" };
        let Some(rest) = value
            .strip_prefix("UInt<")
            .and_then(|s| s.strip_suffix(bit))
        else {
            return false;
        };
        value = rest;
        n >>= 1;
    }
    value == "UTerm"
}

// Bound work per match even on a single, very long minified source line.
// Never interpret an incomplete line at a window edge as a declaration.
fn context(text: &str, at: usize) -> Option<(&str, &str, &str)> {
    let mut lo = at.saturating_sub(1024);
    let mut hi = (at + 1024).min(text.len());
    if lo > 0 {
        lo += text.as_bytes()[lo..at].iter().position(|&b| b == b'\n')? + 1;
    }
    if hi < text.len() {
        hi = at + text.as_bytes()[at..hi].iter().rposition(|&b| b == b'\n')?;
    }
    let start = text[lo..at].rfind('\n').map_or(lo, |i| lo + i + 1);
    let (line, after) = text[start..hi]
        .split_once('\n')
        .unwrap_or((&text[start..hi], ""));
    Some((&text[lo..start], line, after))
}

pub(super) fn filter(scan: &mut Scan<'_>) {
    ordinals::feedback(scan);
    let generated = scan
        .text
        .strip_prefix("/* automatically generated by rust-bindgen ")
        .and_then(|s| s.lines().next())
        .and_then(|s| s.strip_suffix(" */"))
        .is_some_and(|version| {
            version.split('.').count() == 3
                && version.split('.').all(|n| super::decimal(n).is_some())
        });
    scan.findings.retain(|f| {
        if !matches!(f.entity_type, EntityType::SvnrAt | EntityType::CreditCard) {
            return true;
        }
        let Some((before, line, after)) = context(scan.text, f.span.start()) else {
            return true;
        };
        let digits = &scan.text[f.span.start()..f.span.end()];
        !(generated && series::verified(before, line, after, digits)
            || f.entity_type == EntityType::SvnrAt
                && binding(before, line, after, digits, generated)
            || type_level(before, line, after, digits))
    });
}

// Platform errors, bit masks and syscall numbers can end in PASSWORD or
// SECRET. A single isolated value or an unrelated declaration is ambiguous.
struct Code<'a> {
    family: &'a str,
    role: &'a str,
    ty: &'a str,
    value: u32,
    hex: bool,
    suffix: &'a str,
}

fn platform_code(line: &str) -> Option<Code<'_>> {
    let (name, rest) = line
        .trim()
        .strip_prefix("pub const ")?
        .strip_suffix(';')?
        .split_once(": ")?;
    let (family, suffix) = name.strip_prefix("__").unwrap_or(name).split_once('_')?;
    if family.is_empty()
        || suffix.is_empty()
        || !family
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return None;
    }
    let (ty, literal) = rest.split_once(" = ")?;
    let role = suffix;
    let (raw, suffix) = ["i32", "u32", "u16"]
        .iter()
        .find_map(|s| literal.strip_suffix(s).map(|v| (v, *s)))
        .unwrap_or((literal, ""));
    let hex = raw.starts_with("0x");
    let value = if let Some((base, offset)) = raw.split_once(" + ") {
        super::decimal(base)?.checked_add(super::decimal(offset)?)?
    } else if let Some(h) = raw.strip_prefix("0x") {
        u32::from_str_radix(h, 16).ok()?
    } else {
        super::decimal(raw)?
    };
    Some(Code {
        family,
        role,
        ty,
        value,
        hex,
        suffix,
    })
}

fn generated_codes(text: &str) -> bool {
    // Both code generators put the function declaration after the ABI,
    // sometimes with a doc attribute between them. Bound all lookahead.
    let end = text.len().min(8192);
    let Some(end) = (end.saturating_sub(3)..=end)
        .rev()
        .find(|&n| text.is_char_boundary(n))
    else {
        return false;
    };
    text[..end].lines().take(32).any(|line| {
        let line = line.trim();
        let line = line.strip_prefix("::").unwrap_or(line);
        let Some((library, declaration)) = line
            .strip_prefix("windows_link::link!(\"")
            .or_else(|| line.strip_prefix("windows_targets::link!(\""))
            .and_then(|s| s.strip_suffix(");"))
            .and_then(|s| s.split_once(".dll\" \"system\" "))
        else {
            return false;
        };
        let declaration = declaration
            .strip_prefix("#[doc = \"")
            .and_then(|s| s.split_once("\"] "))
            .map_or(declaration, |(_, decl)| decl);
        !library.is_empty()
            && library
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            && declaration
                .strip_prefix("fn ")
                .and_then(|decl| decl.split_once('('))
                .is_some_and(|(name, _)| {
                    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                })
    })
}

// Require the declaration itself to describe a status, flag or selector.
// Neither a generated-file header nor a group of similar numeric constants
// justifies ignoring an unrelated password, PIN or token.
fn status_role(code: &Code<'_>) -> bool {
    matches!(code.family, "ERROR" | "STATUS")
        || code.role.split('_').any(|word| {
            matches!(
                word,
                "NO" | "NOT"
                    | "BAD"
                    | "INVALID"
                    | "MISSING"
                    | "ERROR"
                    | "EXPIRED"
                    | "DENIED"
                    | "INSUFFICIENT"
                    | "FAILED"
                    | "UNSUPPORTED"
                    | "REQUIRED"
                    | "HAS"
                    | "ENABLE"
                    | "DISABLE"
                    | "ATTR"
                    | "FLAG"
                    | "FLAGS"
                    | "REQ"
            )
        })
}

// For names without an explicit status label, require a second, more
// specific relation. A high-bit HRESULT needs nearby errors from the same
// facility; bit masks need other single bits; selectors and relocations
// need matching roles. Ordinary integers in a shared range do not qualify.
fn related_codes(row: &Code<'_>, other: &Code<'_>, generated: bool) -> bool {
    let bits = row.value.is_power_of_two() && other.value.is_power_of_two();
    let distance = row.value.abs_diff(other.value);
    if status_role(row) {
        return bits || distance < if generated { 256 } else { 32 };
    }
    if matches!(row.ty, "NTSTATUS" | "HRESULT") && row.hex {
        return row.value >= 0x8000_0000 && row.value >> 16 == other.value >> 16 && distance < 32;
    }
    if row.ty == "ACCESS_MASK"
        || row.ty.ends_with("_FLAGS")
        || row.ty.ends_with("_FLAG_ENUM")
        || matches!(row.ty, "DWORD" | "ULONG") && row.role.contains("DONT_EXPIRE_")
    {
        return bits;
    }
    if distance >= 32 {
        return false;
    }
    match row.ty {
        "WORD" => row.role.starts_with("REL_") && other.role.starts_with("REL_"),
        "BYTE" => row.role.starts_with("SYM_") && other.role.starts_with("SYM_"),
        "DWORD" | "u32" => row.role.starts_with("OPTION_") && other.role.starts_with("OPTION_"),
        "UErrorCode" => row.role.starts_with("UNEXPECTED_"),
        _ => false,
    }
}

pub(crate) fn platform_sequence(text: &str, at: usize) -> bool {
    let Some((before, line, after)) = context(text, at) else {
        return false;
    };
    let Some(row) = platform_code(line) else {
        return false;
    };
    let same = |other: &Code<'_>| {
        other.family == row.family
            && other.ty == row.ty
            && row.suffix == other.suffix
            && row.hex == other.hex
            && row.role != other.role
            && row.value != other.value
    };
    let prev = before
        .lines()
        .next_back()
        .and_then(platform_code)
        .filter(same);
    let next = after.lines().next().and_then(platform_code).filter(same);
    if let (Some(a), Some(b)) = (&prev, &next) {
        if matches!(
            (row.family, row.ty),
            ("NR", "u32") | ("SYS", "c_long") | ("ERROR", "DWORD") | ("ERROR", "WIN32_ERROR")
        ) && a.role != b.role
            && a.value.checked_add(1) == Some(row.value)
            && row.value.checked_add(1) == Some(b.value)
        {
            return true;
        }
    }

    // Hexadecimal ABI constants have explicitly sized Win32 types. Require
    // either a run of flags or related constants in the same numeric range.
    let native_int = row.hex
        && matches!(
            row.ty,
            "NTSTATUS"
                | "HRESULT"
                | "DWORD"
                | "ULONG"
                | "c_ulong"
                | "ACCESS_MASK"
                | "WORD"
                | "BYTE"
        );
    let generated = !row.suffix.is_empty()
        && !row.hex
        && !matches!(
            row.family,
            "APP" | "USER" | "CUSTOMER" | "DATA" | "DB" | "TEST" | "API" | "CONFIG"
        )
        && (row.ty == row.suffix || row.ty.starts_with(char::is_uppercase))
        && generated_codes(text);
    if !(native_int || generated) {
        return false;
    }
    if native_int && ordinals::flag_run(before, &row, after)
        || generated && ordinals::bounded_enum(before, line, after, &row)
    {
        return true;
    }
    let mut witnesses = before
        .lines()
        .rev()
        .take(8)
        .chain(after.lines().take(8))
        .filter_map(platform_code)
        .filter(same)
        .filter(|other| related_codes(&row, other, generated));
    let Some(first) = witnesses.next() else {
        return false;
    };
    witnesses.any(|entry| entry.value != first.value && entry.role != first.role)
}
