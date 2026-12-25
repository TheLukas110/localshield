//! Some namespace paths are valid compressed IPv6 spellings. Only reject a
//! match with local evidence of a source reference. The same bytes elsewhere,
//! including in an adjacent address field, must still be inspected.

fn identifier(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn name_byte(c: char) -> bool {
    c == '_' || c.is_ascii_alphanumeric()
}

fn address_label(before: &str) -> bool {
    let name = before
        .rsplit(|c: char| !c.is_ascii_alphanumeric())
        .find(|s| !s.is_empty())
        .unwrap_or_default();
    [
        "ip",
        "ipv6",
        "address",
        "addr",
        "peer",
        "remote",
        "server",
        "host",
        "gateway",
        "endpoint",
        "socket",
        "client",
        "src",
        "source",
        "dst",
        "dest",
        "destination",
        "origin",
    ]
    .iter()
    .any(|label| name.eq_ignore_ascii_case(label))
}

// In "IPv6:dead::beef" or "src:2a01:04f8:...", the tokenizer may consume
// trailing hex letters/digits of the label. An unlabelled leading '::' is
// part of the address itself.
pub(super) fn compact_label(text: &str, start: usize, raw: &str) -> Option<usize> {
    if !raw.contains("::") && raw.matches(':').count() < 7 {
        return None;
    }
    let colon = raw.find(':')?;
    let before = &text[..start + colon];
    (before.ends_with(name_byte) && address_label(before)).then_some(colon + 1)
}

fn ffi_path(head: &str, tail: &str, before: &str, right: &str) -> bool {
    let line = before.rsplit('\n').next().unwrap_or_default().trim();
    let suffix = right.split(|c| !name_byte(c)).next().unwrap_or_default();
    let rest = &right[suffix.len()..];
    let quoted = line.ends_with(['"', '\'']);
    if address_label(line) || quoted {
        return false;
    }
    let doc = matches!(line, "///" | "//!");
    if doc
        && head.len() == 1
        && tail.len() == 1
        && head.starts_with(char::is_uppercase)
        && tail.starts_with(char::is_uppercase)
        && (right.starts_with('(') && right.split('\n').next().is_some_and(|s| s.contains(')'))
            || (right.starts_with(" { ") || right.starts_with("{ "))
                && right.split('\n').next().is_some_and(|s| s.contains('}')))
    {
        return true;
    }
    if tail.is_empty()
        && head.len() == 1
        && head.starts_with(char::is_uppercase)
        && line.ends_with('<')
        && suffix.starts_with('_')
        && rest
            .strip_prefix(" as ")
            .and_then(|s| s.split_once(">::"))
            .is_some_and(|(ty, field)| identifier(ty) && field.starts_with(name_byte))
    {
        return true;
    }
    let ty = tail == "c"
        && matches!(
            suffix,
            "_char"
                | "_uchar"
                | "_schar"
                | "_int"
                | "_uint"
                | "_long"
                | "_ulong"
                | "_short"
                | "_ushort"
                | "_longlong"
                | "_ulonglong"
                | "_float"
                | "_double"
                | "_void"
        );
    if ty {
        return line.ends_with(['[', '(', ','])
            || rest.starts_with("::") && line.ends_with(['=', '|'])
            || line.ends_with("*mut")
            || line.ends_with("*const")
            || line.ends_with(')') && rest.starts_with(')')
            || line.is_empty()
                && (rest.starts_with("::") || before.trim_end().ends_with(['(', ',']))
            || line.ends_with('`') && rest.starts_with('`') && line.starts_with("///");
    }
    if head == "c" && tail.is_empty() {
        return (right.starts_with('$') && line.contains("!("))
            || right.starts_with('$')
                && line.starts_with("let ")
                && line.ends_with('=')
                && right
                    .split_once(" {")
                    .is_some_and(|(name, _)| identifier(&name[1..]))
            || suffix.starts_with("__")
                && suffix.ends_with("_t")
                && line
                    .strip_prefix("pub ")
                    .unwrap_or(line)
                    .starts_with("type ")
                && line.ends_with('=')
                && rest.starts_with(';')
            || suffix.starts_with('_') && line.ends_with("sysconf(") && rest.starts_with(')')
            || suffix.starts_with('_')
                && rest.starts_with('(')
                && (line.is_empty() || line.ends_with(['=', '{', '(']));
    }
    if head == "c"
        && (tail == "cc" && suffix == "_t" && line.ends_with('[') && rest.starts_with(';')
            || tail == "AF"
                && suffix.starts_with('_')
                && line.ends_with('(')
                && rest.starts_with(" as _)"))
    {
        return true;
    }
    let constant = tail.starts_with(char::is_uppercase)
        && tail
            .bytes()
            .chain(suffix.bytes())
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    if !constant {
        return false;
    }
    if line.starts_with("pub const ") && line.ends_with('=') && rest.starts_with(';') {
        return !suffix.is_empty() && line.contains(':');
    }
    head == "c"
        && (rest.starts_with(" =>")
            || rest.starts_with(" as ")
            || !suffix.is_empty()
                && line.starts_with("const ")
                && line.ends_with('=')
                && rest.starts_with(';')
            || line.ends_with(';') && line.contains('[') && rest.starts_with(']')
            || line.is_empty() && before.trim_end().ends_with('(') && rest.starts_with(',')
            || line.ends_with(['(', ',']) && rest.starts_with([')', ','])
            || line.ends_with("==")
            || line.ends_with("!="))
}

fn constant_path(prefix: &str, right: &str) -> bool {
    let before = prefix.trim_end();
    let after = right.trim_start_matches([' ', '\t']);
    if address_label(before) {
        return false;
    }
    if before.ends_with("==") || before.ends_with("!=") || after.starts_with("=>") {
        return true;
    }
    if before.ends_with("!(")
        || before.ends_with("![")
        || before
            .rsplit_once("![")
            .is_some_and(|(_, args)| !args.contains(']') && before.ends_with(','))
        || before
            .rsplit_once("!(")
            .is_some_and(|(_, args)| !args.contains(')') && before.ends_with(','))
    {
        return true;
    }
    if let Some(target) = before.strip_suffix('=') {
        let target = target.trim_end();
        return after.starts_with(';')
            && (target.starts_with("let ") || target.ends_with(']') || target.contains('.'));
    }
    false
}

fn module_path(left: &str, raw: &str, right: &str) -> bool {
    let Some((head, tail)) = raw.split_once("::") else {
        return false;
    };
    if head.contains(':') || tail.contains(':') || raw.contains('.') {
        return false;
    }
    // The address tokenizer can split an identifier at an underscore, e.g.
    // the '64' in x86_64::abc. Recover the start of the identifier first.
    let prefix = left.trim_end_matches(name_byte);
    let module = &left[prefix.len()..];
    if head.is_empty()
        && prefix.ends_with('>')
        && identifier(tail)
        && prefix
            .rsplit_once("::<")
            .is_some_and(|(_, s)| !s.contains(['\n', ';']))
    {
        return true;
    }
    if ffi_path(head, tail, prefix.trim_end_matches([' ', '\t']), right) {
        return true;
    }
    if !identifier(if module.is_empty() { head } else { module }) {
        return false;
    }
    if tail.is_empty() {
        return right.starts_with(['{', '*'])
            || right.starts_with('<')
                && right
                    .split(['\n', ';'])
                    .next()
                    .is_some_and(|s| s.contains('>'))
            || right.starts_with('_') && (!module.is_empty() || prefix.ends_with("::"));
    }
    if !identifier(tail) {
        return false;
    }
    let prefix = prefix.trim_end_matches([' ', '\t']);
    if right
        .strip_prefix('_')
        .is_some_and(|s| s.starts_with(name_byte))
    {
        let line = prefix.rsplit('\n').next().unwrap_or_default().trim_start();
        let context = line.split_whitespace().next_back().unwrap_or_default();
        // The tokenizer ended inside a qualified type such as c::c_int.
        // A data field or quoted address followed by '_' stays visible.
        if matches!(context, "as" | "use" | "*mut" | "*const" | "->" | "mut")
            || line.ends_with(['<', '&'])
            || line.ends_with("::")
            || line.ends_with(':')
                && (!address_label(line) || line.contains("fn ") || line.contains("pub "))
            || line.ends_with('=')
                && line
                    .strip_prefix("pub ")
                    .unwrap_or(line)
                    .starts_with("type ")
        {
            return true;
        }
    }
    if right.starts_with('(') && prefix.ends_with(['=', '(', ',', '{']) {
        return true;
    }
    let line = prefix.rsplit('\n').next().unwrap_or_default().trim_start();
    // Rustdoc can quote a path whose *suffix* is a complete address.
    // Require a word-size qualifier and a documented reference. Neither
    // a bare address nor an address following a field label qualifies.
    if matches!(module, "x86_" | "wasm_")
        && matches!(head, "32" | "64")
        && line.starts_with("//")
        && !address_label(line)
        && (line.ends_with(" in") && right.starts_with('.')
            || line.ends_with('`') && right.starts_with('`')
            || line.ends_with("::arch::") && right.starts_with('`') && line.contains('`'))
    {
        return true;
    }
    let statement = line.rsplit([';', '{']).next().unwrap_or_default().trim();
    if right.starts_with(';')
        && matches!(
            statement,
            "use" | "pub use" | "pub(crate) use" | "using namespace"
        )
    {
        return true;
    }
    let doc = line.starts_with("///") || line.starts_with("//!");
    if doc && head.len() == 1 && tail.len() == 1 && line.contains('"') {
        // A custom punctuation token separates two paths in a parser example.
        let mut tokens = right.split_whitespace();
        if tokens
            .next()
            .is_some_and(|op| op.len() > 1 && op.bytes().all(|c| b"<>=/+-*".contains(&c)))
            && tokens.next().is_some_and(|path| {
                path.split("::").count() >= 3 && path.split("::").all(identifier)
            })
        {
            return true;
        }
    }
    if !tail.bytes().all(|b| b.is_ascii_uppercase()) {
        return false;
    }
    let alias = head.eq_ignore_ascii_case(tail);
    if line.ends_with('`')
        && right.starts_with('`')
        && (doc || line.ends_with("[`"))
        && !address_label(line)
    {
        return true;
    }
    if alias
        && (right.starts_with([',', '}']) && (doc || line.is_empty() || line.contains("::{"))
            || doc && right.starts_with('.')
            || right.starts_with('(') && line.ends_with('"') && line.contains("!("))
    {
        return true;
    }
    (head.bytes().all(|b| b.is_ascii_uppercase()) || !module.is_empty())
        && constant_path(line, right)
}

// Standards references have an explicit document number and section
// label. Neither an isolated version-like address nor a URL host qualifies.
fn section_number(left: &str, right: &str) -> bool {
    if right
        .strip_prefix([':', '/'])
        .is_some_and(|s| s.starts_with(|c: char| c.is_ascii_digit()))
    {
        return false;
    }
    let reference = if let Some(link) = left.strip_suffix("#section-") {
        link.strip_suffix(".html").unwrap_or(link)
    } else if let Some(prefix) = left
        .strip_suffix(" Section ")
        .or_else(|| left.strip_suffix(" section "))
    {
        prefix
    } else if let Some(prefix) = left.trim_end_matches(' ').strip_suffix(" §") {
        // A second nearby reference can share the document number,
        // as in "RFC 1234 §4.1.1, §4.1.2.3".
        if let Some((document, previous)) =
            prefix.strip_suffix(',').and_then(|s| s.rsplit_once(" §"))
        {
            if !previous
                .split('.')
                .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
            {
                return false;
            }
            document
        } else {
            prefix
                .strip_suffix(" Section")
                .or_else(|| prefix.strip_suffix(" section"))
                .unwrap_or(prefix)
        }
    } else {
        return false;
    };
    let before = reference.trim_end_matches(|c: char| c.is_ascii_digit());
    if !(1..=6).contains(&(reference.len() - before.len())) {
        return false;
    }
    let standard = before.trim_end_matches(' ');
    ["RFC", "rfc"].iter().any(|tag| {
        standard
            .strip_suffix(tag)
            .is_some_and(|prefix| !prefix.ends_with(name_byte))
    })
}

// An isolated dotted number is ambiguous. Require a typed object identifier
// declaration or an explicit certificate extension label and its OID arc.
fn object_identifier(left: &str, raw: &str, right: &str) -> bool {
    let line = left.rsplit('\n').next().unwrap_or_default().trim_start();
    if line == "/// OBJECT_IDENTIFIER { " && right.lines().next().is_some_and(|s| s.trim() == "}")
        || line == "// OID " && right.starts_with(" -- ")
    {
        return valid_oid(raw);
    }
    if let Some(label) = line.strip_prefix("// id-ce-") {
        return raw.starts_with("2.5.29.")
            && identifier(label.trim_end())
            && (right.is_empty() || right.starts_with(['.', '\n', '\r', ' ']));
    }
    typed_oid(line, raw, right)
}

// The same declarations also contain names ending in TOKEN or PASSWORD.
// Check the complete value and matching constructor before exempting it.
pub(crate) fn typed_oid(left: &str, raw: &str, right: &str) -> bool {
    let line = left.rsplit('\n').next().unwrap_or_default().trim_start();
    let Some((name, ty)) = line
        .strip_prefix("pub const szOID_")
        .and_then(|s| s.split_once(':'))
    else {
        return false;
    };
    let end = match ty.trim() {
        "&'static str = \"" => "\";",
        "::windows_sys::core::PCSTR = ::windows_sys::core::s!(\""
        | "windows_sys::core::PCSTR = windows_sys::core::s!(\"" => "\");",
        _ => return false,
    };
    identifier(name) && right.starts_with(end) && valid_oid(raw)
}

fn valid_oid(raw: &str) -> bool {
    if raw.split('.').count() < 4
        || !raw.split('.').all(|part| {
            !part.is_empty()
                && (part.len() == 1 || !part.starts_with('0'))
                && part.bytes().all(|b| b.is_ascii_digit())
        })
    {
        return false;
    }
    let mut parts = raw.split('.');
    match (parts.next(), parts.next()) {
        (Some("2"), Some(_)) => true,
        (Some("0" | "1"), Some(second)) => second.parse::<u8>().is_ok_and(|n| n < 40),
        _ => false,
    }
}

// A numeric validator can start part-way through an OID. Reconstruct the
// complete quoted value and prove its type. A match in a single arc is
// intentionally retained, as is any number in an untyped string.
pub(crate) fn across_oid_arcs(text: &str, start: usize, end: usize) -> bool {
    let tail = &text[..start];
    let digits = |&&b: &&u8| b == b'.' || b.is_ascii_digit();
    let offset = tail
        .as_bytes()
        .iter()
        .rev()
        .take(256)
        .take_while(digits)
        .count();
    if offset == 256 || !text[start..end].contains('.') {
        return false;
    }
    let at = start - offset;
    let from = (at.saturating_sub(256)..=at)
        .find(|&n| text.is_char_boundary(n))
        .unwrap_or(at);
    typed_oid(&text[from..at], &text[at..end], &text[end..])
}

// Four-part version numbers such as `assemblyVersion = "1.2.3.4"` or
// `Microsoft.NETCore.App 8.0.13.1`, never an IPv4 with port or CIDR.
fn version_number(left: &str, right: &str) -> bool {
    if right
        .strip_prefix([':', '/'])
        .is_some_and(|s| s.starts_with(|c: char| c.is_ascii_digit()))
    {
        return false;
    }
    let trimmed = left.trim_end_matches([' ', '\t', '"', '\'']);
    if let Some(before_op) = trimmed
        .strip_suffix(['=', ':', '('])
        .map(|s| s.trim_end_matches([' ', '\t', '"', '\'']))
    {
        let key = before_op
            .rsplit(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '-'))
            .next()
            .unwrap_or_default();
        if crate::numbers::is_version_key(key) {
            return true;
        }
    }
    // Dotted PascalCase assembly/framework name directly before a space:
    // e.g. `Microsoft.NETCore.App 8.0.13.1`.
    if left.ends_with([' ', '\t']) {
        let package = left
            .trim_end_matches([' ', '\t'])
            .rsplit(char::is_whitespace)
            .next()
            .unwrap_or_default();
        let mut segments = package.split('.');
        let count = segments.clone().count();
        if count >= 3
            && segments.all(|seg| {
                seg.starts_with(|c: char| c.is_ascii_uppercase())
                    && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            })
        {
            return true;
        }
    }
    false
}

pub(super) fn source_reference(left: &str, raw: &str, right: &str) -> bool {
    // All suffix checks need just the local statement. Keep scanning linear
    // even on long, minified input containing many ambiguous path segments.
    let start = (left.len().saturating_sub(256)..=left.len())
        .find(|&at| left.is_char_boundary(at))
        .unwrap_or(left.len());
    let left = &left[start..];
    if raw.contains(':') {
        module_path(left, raw, right)
    } else {
        section_number(left, right)
            || object_identifier(left, raw, right)
            || version_number(left, right)
    }
}
