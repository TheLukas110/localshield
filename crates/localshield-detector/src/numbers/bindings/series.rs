//! Some bindgen files contain long runs of shifted flags or indexed system
//! calls. Match only a literal that is fully determined by adjacent rows.
use super::data_name;

struct Row<'a> {
    name: &'a str,
    ty: &'a str,
    digits: &'a str,
    value: u64,
}

fn row(line: &str) -> Option<Row<'_>> {
    let line = line.trim();
    let (name, ty, digits) = if let Some(decl) = line.strip_prefix("pub const ") {
        let (name, rest) = decl.strip_suffix(';')?.split_once(": ")?;
        let (ty, digits) = rest.split_once(" = ")?;
        (name, ty, digits)
    } else {
        let (name, digits) = line.strip_suffix(',')?.split_once(" = ")?;
        (name, "enum", digits)
    };
    if digits.starts_with('0')
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || name.is_empty()
        || data_name(name)
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return None;
    }
    let value = digits.parse().ok()?;
    match ty {
        "u32" | "enum" if value <= u64::from(u32::MAX) => (),
        "u64" => (),
        _ => return None,
    }
    Some(Row {
        name,
        ty,
        digits,
        value,
    })
}

fn family(name: &str) -> Option<&str> {
    if name.bytes().any(|b| b.is_ascii_lowercase()) {
        return None;
    }
    if let Some((prefix, _)) = name.trim_start_matches('_').split_once('_') {
        return (!prefix.is_empty()).then_some(prefix);
    }
    // Some generated families use two underscores and a one-letter prefix.
    name.starts_with("__").then(|| name.get(..3)).flatten()
}

fn related(a: &Row<'_>, b: &Row<'_>, c: &Row<'_>) -> bool {
    if a.ty != b.ty || a.ty != c.ty || a.name == b.name || a.name == c.name || b.name == c.name {
        return false;
    }
    // The x32 system call ABI adds bit 30 to the ordinary call index.
    const BASE: u64 = 1 << 30;
    if a.ty == "u32"
        && (BASE..BASE + 65536).contains(&a.value)
        && [a, b, c].iter().all(|r| {
            r.name
                .strip_prefix("__NR_")
                .is_some_and(|s| s.starts_with(|c: char| c.is_ascii_lowercase()))
        })
    {
        return a.value + 1 == b.value && b.value + 1 == c.value;
    }
    let Some(prefix) = family(a.name) else {
        return false;
    };
    if family(b.name) != Some(prefix) || family(c.name) != Some(prefix) {
        return false;
    }
    let mut bits = [a.value, b.value, c.value];
    bits.sort_unstable();
    bits[0].is_power_of_two()
        && bits[0].checked_mul(2) == Some(bits[1])
        && bits[1].checked_mul(2) == Some(bits[2])
}

pub(super) fn verified(before: &str, line: &str, after: &str, digits: &str) -> bool {
    let Some(current) = row(line).filter(|r| std::ptr::eq(r.digits, digits)) else {
        return false;
    };
    let mut left = before.lines().rev().map_while(row);
    let mut right = after.lines().map_while(row);
    let previous = left.next();
    let next = right.next();
    if let (Some(a), Some(b)) = (&previous, &next) {
        if related(a, &current, b) {
            return true;
        }
    }
    previous.is_some_and(|b| left.next().is_some_and(|a| related(&a, &b, &current)))
        || next.is_some_and(|b| right.next().is_some_and(|c| related(&current, &b, &c)))
}
