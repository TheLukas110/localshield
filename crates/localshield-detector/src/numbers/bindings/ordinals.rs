//! Numeric evidence for individual declarations, never for a whole module.
//! Keep checks for short contiguous runs local. Only the graphics feedback
//! table is interleaved with unrelated constants in generated bindings.

use super::{Code, Scan, context, data_name, generated_codes, platform_code};
use localshield_core::{EntityType, Span};
use std::collections::{HashMap, HashSet};

fn data_family(family: &str) -> bool {
    data_name(family)
        || matches!(
            family,
            "API"
                | "APP"
                | "AUTH"
                | "CLIENT"
                | "CONFIG"
                | "DB"
                | "LOGIN"
                | "OAUTH"
                | "SESSION"
                | "TEST"
        )
}

// Six neighboring, individually sized native flags in declaration order.
// Every name must differ, including the sensitive-looking name itself.
pub(super) fn flag_run(before: &str, row: &Code<'_>, after: &str) -> bool {
    if !matches!(row.ty, "DWORD" | "ULONG")
        || !row.hex
        || !row.value.is_power_of_two()
        || !row.suffix.is_empty()
        || data_family(row.family)
    {
        return false;
    }
    let mut names = vec![row.role];
    for left in [true, false] {
        let mut bit = row.value;
        let mut prior = before.lines().rev();
        let mut following = after.lines();
        while let Some(other) =
            (if left { prior.next() } else { following.next() }).and_then(platform_code)
        {
            if other.ty != row.ty
                || other.family != row.family
                || !other.hex
                || !other.suffix.is_empty()
                || !other.value.is_power_of_two()
                || (if left {
                    other.value.checked_mul(2) != Some(bit)
                } else {
                    bit.checked_mul(2) != Some(other.value)
                })
                || names.contains(&other.role)
            {
                break;
            }
            bit = other.value;
            names.push(other.role);
            if names.len() == 6 {
                return true;
            }
        }
    }
    false
}

// A bounded enum declares its own first and last sentinel. Require the
// complete interval, including those sentinels, with no aliases or gaps.
pub(super) fn bounded_enum(before: &str, line: &str, after: &str, row: &Code<'_>) -> bool {
    let Some(prefix) = row
        .ty
        .strip_suffix("_ENUM")
        .and_then(|ty| ty.strip_prefix(row.family))
        .and_then(|s| s.strip_prefix('_'))
    else {
        return false;
    };
    if row.suffix != "i32"
        || data_family(row.family)
        || prefix.is_empty()
        || !row.role.ends_with("_TOKEN")
    {
        return false;
    }
    let mut names = HashSet::new();
    let mut values = HashSet::new();
    let (mut low, mut high) = (None, None);
    for other in before
        .lines()
        .chain([line])
        .chain(after.lines())
        .filter_map(platform_code)
        .filter(|other| other.ty == row.ty)
    {
        let Some(role) = other
            .role
            .strip_prefix(prefix)
            .and_then(|s| s.strip_prefix('_'))
        else {
            return false;
        };
        if other.family != row.family
            || other.suffix != row.suffix
            || other.hex
            || !names.insert(role)
            || !values.insert(other.value)
        {
            return false;
        }
        match role {
            "BEFORE__" => low = Some(other.value),
            "AFTER__" => high = Some(other.value),
            _ => {}
        }
    }
    matches!((low,high), (Some(a),Some(b)) if a < b && values.len() >= 8
        && b - a == values.len() as u32 - 1 && values.iter().all(|n| (a..=b).contains(n)))
}

// Graphics feedback tokens describe primitives rather than credentials.
// Check the entire alphabetically sorted table and each primitive's offset
// from the aligned base. The base and API namespace are not hardcoded.
const FEEDBACK: [(&str, u32); 8] = [
    ("BITMAP_TOKEN", 4),
    ("COPY_PIXEL_TOKEN", 6),
    ("DRAW_PIXEL_TOKEN", 5),
    ("LINE_RESET_TOKEN", 7),
    ("LINE_TOKEN", 2),
    ("PASS_THROUGH_TOKEN", 0),
    ("POINT_TOKEN", 1),
    ("POLYGON_TOKEN", 3),
];

pub(super) fn feedback(scan: &mut Scan<'_>) {
    if scan.findings.len() < FEEDBACK.len()
        || !scan.text.contains("_POINT_TOKEN: u32 = ")
        || !generated_codes(scan.text)
    {
        return;
    }
    let mut groups: HashMap<_, Vec<(&str, u32, Span)>> = HashMap::new();
    for f in &scan.findings {
        if f.entity_type != EntityType::EnvSecret {
            continue;
        }
        let Some((_, line, _)) = context(scan.text, f.span.start()) else {
            continue;
        };
        let Some(row) = platform_code(line) else {
            continue;
        };
        let raw = &scan.text[f.span.start()..f.span.end()];
        if row.ty == "u32"
            && row.suffix == "u32"
            && !row.hex
            && row.value <= u16::MAX.into()
            && !data_family(row.family)
            && line
                .trim()
                .strip_prefix("pub const ")
                .and_then(|s| s.strip_suffix(';'))
                .is_some_and(|s| std::ptr::eq(s, raw))
            && FEEDBACK.iter().any(|&(role, _)| role == row.role)
        {
            groups
                .entry(row.family)
                .or_default()
                .push((row.role, row.value, f.span));
        }
    }
    let mut verified = HashSet::new();
    for rows in groups.into_values().filter(|v| v.len() == FEEDBACK.len()) {
        let base = rows[0].1 & !7;
        if rows
            .iter()
            .zip(FEEDBACK)
            .all(|(&(name, n, _), (role, offset))| name == role && n == base + offset)
        {
            verified.extend(rows.iter().map(|r| r.2));
        }
    }
    scan.findings
        .retain(|f| f.entity_type != EntityType::EnvSecret || !verified.contains(&f.span));
}
