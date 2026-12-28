//! Format-specific credentials take precedence over a wrapping assignment.
mod assignment;
pub use assignment::{
    cli_flag_key, credential_field, is_auth_container_key, is_credential_key, is_entry_value_key,
    is_login_key, is_pair_collection, is_tokenizer_sentinel, is_value_key, names_credential,
};

use aho_corasick::AhoCorasick;
use localshield_core::{DetectorError, EntityType, SensitiveString};
use serde::Deserialize;
use std::sync::OnceLock;

use crate::{Scan, failure};

fn token_byte(b: &u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

fn api_key(text: &str) -> Option<(&'static str, usize)> {
    let (prefix, rule) = [
        ("sk-ant-", "secret.anthropic"),
        ("sk-proj-", "secret.openai_project"),
        ("sk-", "secret.openai"),
        ("AKIA", "secret.aws"),
        ("ASIA", "secret.aws"),
        ("AIza", "secret.google"),
        ("sk_live_", "secret.stripe"),
        ("rk_live_", "secret.stripe"),
        ("ghp_", "secret.github"),
        ("github_pat_", "secret.github_pat"),
        ("glpat-", "secret.gitlab"),
        ("xoxb-", "secret.slack"),
        ("xoxp-", "secret.slack"),
        ("hf_", "secret.huggingface"),
    ]
    .into_iter()
    .find(|(prefix, _)| text.starts_with(prefix))?;
    let suffix = &text.as_bytes()[prefix.len()..];
    let len = suffix.iter().take_while(|b| token_byte(b)).count();
    let has_upper_or_digit = suffix[..len]
        .iter()
        .any(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
    let kebab_or_snake_words = !has_upper_or_digit
        && suffix[..len].iter().any(|b| matches!(b, b'-' | b'_'))
        && suffix[..len]
            .split(|b| matches!(b, b'-' | b'_'))
            .all(|seg| !seg.is_empty());
    let valid = match prefix {
        "AKIA" | "ASIA" => {
            len == 16
                && suffix[..len]
                    .iter()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        }
        "AIza" => len == 35,
        _ => len >= 16 && !kebab_or_snake_words,
    };
    valid.then_some((rule, prefix.len() + len))
}

fn decode(segment: &str) -> Option<SensitiveString> {
    let mut buffer = 0u16;
    let mut bits = 0;
    let mut bytes = Vec::with_capacity(segment.len());
    for b in segment.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        buffer = (buffer << 6) | u16::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push((buffer >> bits) as u8);
        }
    }
    let decoded = match String::from_utf8(bytes) {
        Ok(s) => SensitiveString::new(s),
        Err(e) => {
            e.into_bytes().fill(0);
            return None;
        }
    };
    (bits < 6 && buffer & ((1 << bits) - 1) == 0).then_some(decoded)
}

// Only recognize complete compact tokens with JSON objects. Invalid candidates
// in free text are non-matches, just like identifiers with a bad checksum.
fn jwt(text: &str) -> Option<usize> {
    #[derive(Deserialize)]
    struct Header<'a> {
        alg: &'a str,
    }
    #[derive(Deserialize)]
    struct Claims {}

    let mut tail = text;
    let mut segment = || {
        let len = tail.bytes().take_while(token_byte).count();
        let value = tail.get(..len)?;
        tail = tail[len..].strip_prefix('.')?;
        Some(value)
    };
    let header = decode(segment()?)?;
    let payload = decode(segment()?)?;
    let signature = tail.bytes().take_while(token_byte).count();
    if signature == 0
        || !header.expose().trim_start().starts_with('{')
        || !payload.expose().trim_start().starts_with('{')
    {
        return None;
    }
    let header: Header<'_> = serde_json::from_str(header.expose()).ok()?;
    if header.alg.is_empty() {
        return None;
    }
    serde_json::from_str::<Claims>(payload.expose()).ok()?;
    Some(text.len() - tail.len() + signature)
}

fn is_pem_doc_placeholder(prefix: &str) -> bool {
    matches!(prefix, "..." | "…" | "*")
        || (prefix.starts_with('<')
            && prefix.ends_with('>')
            && prefix.len() > 2
            && prefix[1..prefix.len() - 1]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b' ' | b'.')))
}

fn looks_like_pem_body_after(after_header: &str) -> bool {
    if after_header.contains("-----END ") {
        return true;
    }
    let Some((_, tail)) = after_header.split_once('\n') else {
        return false;
    };
    let next_line = tail.lines().next().unwrap_or_default().trim();
    next_line.len() >= 32
        && next_line
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
}

fn private_key(text: &str) -> Result<Option<usize>, DetectorError> {
    let Some(rest) = text.strip_prefix("-----BEGIN ") else {
        return Ok(None);
    };
    let label = rest
        .split("-----")
        .next()
        .unwrap_or_default()
        .split(['\r', '\n'])
        .next()
        .unwrap_or_default();
    if !label.ends_with("PRIVATE KEY") {
        return Ok(None);
    }
    if !label
        .bytes()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || matches!(b, b' ' | b'-'))
    {
        let prefix = label.strip_suffix("PRIVATE KEY").unwrap_or_default().trim();
        if let Some((header_label, after_header)) = rest.split_once("-----") {
            if header_label == label
                && is_pem_doc_placeholder(prefix)
                && !looks_like_pem_body_after(after_header)
            {
                return Ok(None);
            }
        }
        return Err(failure("invalid private key label"));
    }
    let footer = format!("-----END {label}-----");
    let end = rest
        .find(&footer)
        .ok_or_else(|| failure("unterminated private key"))?;
    Ok(Some(text.len() - rest.len() + end + footer.len()))
}

fn symbolic_uri_password(
    text: &str,
    scheme_start: usize,
    pass: &str,
    enclosing: Option<char>,
) -> bool {
    let dotted_ident = |s: &str| {
        !s.is_empty()
            && s.split('.').all(|seg| {
                seg.starts_with(|c: char| c == '_' || c.is_ascii_alphabetic())
                    && seg.bytes().all(|b| b == b'_' || b.is_ascii_alphanumeric())
            })
    };
    let before = &text[..scheme_start];
    // JS template literal: `https://${user}:${pass}@${host}/`
    if enclosing == Some('`')
        && before.strip_suffix('`').is_some_and(|s| {
            let head = s.trim_end();
            head.ends_with('=') && !head.ends_with(":=")
        })
    {
        if let Some(inner) = pass.strip_prefix("${").and_then(|s| s.strip_suffix('}')) {
            return dotted_ident(inner);
        }
    }
    // Python f-string: f"https://{user}:{password}@{host}/"
    if matches!(enclosing, Some('"' | '\''))
        && before
            .strip_suffix(['"', '\''])
            .is_some_and(|p| p.ends_with(['f', 'F']))
    {
        if let Some(inner) = pass.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            let expr = inner.split_once(':').map_or(inner, |(name, _)| name);
            return dotted_ident(expr);
        }
    }
    // A standalone URL, including a decoded JSON scalar, is literal.
    // Require a recognizable command and an actual argument boundary.
    let prefix = before.strip_suffix('"').unwrap_or(before);
    let line = prefix.rsplit('\n').next().unwrap_or_default().trim_start();
    let command = line
        .split_ascii_whitespace()
        .next()
        .and_then(|s| s.rsplit('/').next());
    matches!(enclosing, None | Some('"'))
        && line.ends_with([' ', '\t'])
        && matches!(
            command,
            Some("psql" | "curl" | "wget" | "redis-cli" | "mongosh" | "mysql")
        )
        && !line.contains(['"', '\'', '`', ';', '|', '&'])
        && pass
            .strip_prefix("${")
            .and_then(|s| s.strip_suffix('}'))
            .or_else(|| pass.strip_prefix('$'))
            .is_some_and(|name| !name.contains('.') && dotted_ident(name))
}

// A Rust formatting field can contain URL separators in its specification,
// e.g. `{:?}` or `{:#x}`. Ignore them only in a recognized format string.
// In a literal URL, braces never hide a user/password separator.
fn uri_authority<'a>(prefix: &str, rest: &'a str, single: bool) -> (&'a str, Option<usize>) {
    let mut formatted = None;
    let mut in_field = false;
    let mut colon = None;
    let mut chars = rest.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' | '`' => return (&rest[..i], colon),
            // Doubled braces are literal text, even inside format!().
            '{' if chars.next_if(|&(_, ch)| ch == '{').is_some() => (),
            '{' => in_field = *formatted.get_or_insert_with(|| assignment::rust_template(prefix)),
            '}' => in_field = false,
            _ if in_field => continue,
            ':' if colon.is_none() => colon = Some(i),
            // RFC 3986 permits apostrophes in userinfo.
            _ if c.is_whitespace()
                || matches!(c, '<' | '>' | '/' | '?' | '#')
                || (c == '\'' && single) =>
            {
                return (&rest[..i], colon);
            }
            _ => (),
        }
    }
    (rest, colon)
}

fn uri(scan: &mut Scan<'_>, colon: usize) -> Result<(), DetectorError> {
    let scheme = scan.text[..colon]
        .rsplit(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '+' | '-' | '.'))
        .next()
        .unwrap_or_default();
    let (kind, rule) = if [
        "postgres",
        "postgresql",
        "mysql",
        "mongodb",
        "mongodb+srv",
        "redis",
        "rediss",
        "mariadb",
        "mssql",
    ]
    .iter()
    .any(|s| scheme.eq_ignore_ascii_case(s))
    {
        (EntityType::DatabaseUri, "secret.db_uri")
    } else if scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http") {
        (EntityType::BasicAuthUrl, "secret.basic_auth")
    } else {
        return Ok(());
    };
    let start = colon - scheme.len();
    let enclosing = scan.text[..start]
        .chars()
        .next_back()
        .filter(|c| matches!(c, '"' | '\'' | '`'));
    let line_before = scan.text[..start].rsplit('\n').next().unwrap_or_default();
    let in_single_quote = enclosing == Some('\'') || line_before.matches('\'').count() % 2 == 1;
    let rest = &scan.text[colon + 3..];
    let (authority, separator) = uri_authority(&scan.text[..start], rest, in_single_quote);
    if let Some((info, host_part)) = authority.rsplit_once('@') {
        let delimiter = |c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '`');
        let after_at = &rest[info.len() + 1..];
        let host_and_path = after_at
            .split(delimiter)
            .next()
            .unwrap_or_default()
            .trim_end_matches(['.', ',', ';', ')', '}']);
        let host = host_part.split(delimiter).next().unwrap_or_default();
        if !host.is_empty() {
            if let Some(split) = separator.filter(|&pos| pos < info.len()) {
                let pass = &info[split + 1..];
                if !pass.is_empty() {
                    let pass_offset = colon + 3 + split + 1;
                    if symbolic_uri_password(scan.text, start, pass, enclosing)
                        || assignment::formatted_password(scan, pass_offset, pass, &kind, rule)?
                    {
                        scan.template_host_separators
                            .insert(pass_offset + pass.len());
                        return Ok(());
                    }
                    let end = colon + 3 + info.len() + 1 + host_and_path.len();
                    scan.push(kind, rule, start, end, &scan.text[start..end])?;
                }
            }
        }
    }
    Ok(())
}

// Go `go-sql-driver/mysql` DSN: `user:password@tcp(host:port)/dbname` (or `@unix(...)`).
fn go_mysql_dsn(scan: &mut Scan<'_>, at: usize) -> Result<(), DetectorError> {
    let tail = &scan.text[at + 1..];
    let Some(proto) = ["tcp(", "tcp4(", "tcp6(", "unix(", "udp("]
        .iter()
        .find(|p| {
            tail.get(..p.len())
                .is_some_and(|s| s.eq_ignore_ascii_case(p))
        })
    else {
        return Ok(());
    };
    let after_open = &tail[proto.len()..];
    let Some((addr, after_close)) = after_open.split_once(')') else {
        return Ok(());
    };
    if addr.is_empty()
        || addr.contains(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '`'))
        || !after_close.starts_with('/')
    {
        return Ok(());
    }
    let before = &scan.text[..at];
    let userinfo = before
        .rsplit(|c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    '"' | '\'' | '<' | '>' | '`' | ';' | ',' | '(' | ')' | '{' | '}'
                )
        })
        .next()
        .unwrap_or_default();
    let Some((user, pass)) = userinfo.split_once(':') else {
        return Ok(());
    };
    if user.is_empty() || pass.is_empty() {
        return Ok(());
    }
    if assignment::formatted_password(
        scan,
        at - pass.len(),
        pass,
        &EntityType::DatabaseUri,
        "secret.db_uri",
    )? {
        return Ok(());
    }
    let rest_delim = |c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '`');
    let path = after_close
        .split(rest_delim)
        .next()
        .unwrap_or_default()
        .trim_end_matches(['.', ',', ';', ')', '}']);
    let start = at - userinfo.len();
    let end = at + 1 + proto.len() + addr.len() + 1 + path.len();
    scan.push(
        EntityType::DatabaseUri,
        "secret.db_uri",
        start,
        end,
        &scan.text[start..end],
    )
}

fn high_entropy(value: &str) -> bool {
    if value.len() < 20 {
        return false;
    }
    let mut counts = [0usize; 256];
    for b in value.bytes() {
        counts[usize::from(b)] += 1;
    }
    let entropy: f64 = counts
        .iter()
        .filter(|&&c| c != 0)
        .map(|&c| {
            let p = c as f64 / value.len() as f64;
            -p * p.log2()
        })
        .sum();
    entropy >= 4.0
}

fn secret_prefix_matcher() -> Option<&'static AhoCorasick> {
    static MATCHER: OnceLock<Option<AhoCorasick>> = OnceLock::new();
    MATCHER
        .get_or_init(|| {
            AhoCorasick::new([
                "sk-",
                "AKIA",
                "ASIA",
                "AIza",
                "sk_live_",
                "rk_live_",
                "ghp_",
                "github_pat_",
                "glpat-",
                "xoxb-",
                "xoxp-",
                "hf_",
                "eyJ",
                "://",
                "-----BEGIN ",
            ])
            .ok()
        })
        .as_ref()
}

pub(super) fn scan(scan: &mut Scan<'_>) -> Result<(), DetectorError> {
    let text = scan.text;
    let bytes = text.as_bytes();
    if let Some(ac) = secret_prefix_matcher() {
        let mut token_end = 0usize;
        for m in ac.find_iter(text) {
            let i = m.start();
            if i < token_end {
                continue;
            }
            let pid = m.pattern().as_usize();
            match pid {
                0..=11 => {
                    let boundary = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
                    if boundary {
                        if let Some((rule, len)) = api_key(&text[i..]) {
                            token_end = i + len;
                            scan.push(EntityType::ApiKey, rule, i, i + len, &text[i..i + len])?;
                            continue;
                        }
                    }
                    // Handle an overlapping trailing `-` that begins `-----BEGIN ` (e.g. `sk-----BEGIN `).
                    if matches!(pid, 0 | 8 | 9 | 10) {
                        let dash = m.end() - 1;
                        if text[dash..].starts_with("-----BEGIN ") {
                            if let Some(len) = private_key(&text[dash..])? {
                                scan.push(
                                    EntityType::PrivateKey,
                                    "secret.private_key",
                                    dash,
                                    dash + len,
                                    &text[dash..dash + len],
                                )?;
                            }
                        }
                    }
                }
                12 => {
                    let boundary = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
                    if boundary {
                        if let Some(len) = jwt(&text[i..]) {
                            scan.push(
                                EntityType::Jwt,
                                "secret.jwt",
                                i,
                                i + len,
                                &text[i..i + len],
                            )?;
                        }
                    }
                }
                13 => {
                    uri(scan, i)?;
                }
                14 => {
                    if let Some(len) = private_key(&text[i..])? {
                        scan.push(
                            EntityType::PrivateKey,
                            "secret.private_key",
                            i,
                            i + len,
                            &text[i..i + len],
                        )?;
                    }
                }
                _ => {}
            }
        }
        for i in memchr::memchr_iter(b'@', bytes) {
            go_mysql_dsn(scan, i)?;
        }
    } else {
        let mut token_end = 0;
        for (i, &b) in bytes.iter().enumerate() {
            if i < token_end {
                continue;
            }
            let boundary = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            let (kind, rule, len) = match b {
                b's' | b'A' | b'r' | b'g' | b'x' | b'h' if boundary => {
                    let Some((rule, len)) = api_key(&text[i..]) else {
                        continue;
                    };
                    token_end = i + len;
                    (EntityType::ApiKey, rule, len)
                }
                b'e' if boundary && text[i..].starts_with("eyJ") => {
                    let Some(len) = jwt(&text[i..]) else {
                        continue;
                    };
                    (EntityType::Jwt, "secret.jwt", len)
                }
                b'-' => {
                    let Some(len) = private_key(&text[i..])? else {
                        continue;
                    };
                    (EntityType::PrivateKey, "secret.private_key", len)
                }
                b':' if text[i..].starts_with("://") => {
                    uri(scan, i)?;
                    continue;
                }
                b'@' => {
                    go_mysql_dsn(scan, i)?;
                    continue;
                }
                _ => continue,
            };
            scan.push(kind, rule, i, i + len, &text[i..i + len])?;
        }
    }
    let known = scan
        .findings
        .iter()
        .map(|f| (f.span.start(), f.span.end()))
        .collect();
    assignment::scan(scan, &known)
}
