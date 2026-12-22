//! Format-specific credentials take precedence over a wrapping assignment.
use std::collections::HashSet;

use localshield_core::{DetectorError, EntityType, SensitiveString};
use serde::Deserialize;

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
    let valid = match prefix {
        "AKIA" | "ASIA" => {
            len == 16
                && suffix[..len]
                    .iter()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        }
        "AIza" => len == 35,
        _ => len >= 16,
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
        return Err(failure("invalid private key label"));
    }
    let footer = format!("-----END {label}-----");
    let end = rest
        .find(&footer)
        .ok_or_else(|| failure("unterminated private key"))?;
    Ok(Some(text.len() - rest.len() + end + footer.len()))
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
    let rest = &scan.text[colon + 3..];
    let delimiter = |c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '`');
    let authority = rest
        .split(|c| delimiter(c) || matches!(c, '/' | '?' | '#'))
        .next()
        .unwrap_or_default();
    if let Some((info, host)) = authority.rsplit_once('@') {
        if !host.is_empty()
            && info
                .split_once(':')
                .is_some_and(|(_, pass)| !pass.is_empty())
        {
            let rest = rest
                .split(delimiter)
                .next()
                .unwrap_or_default()
                .trim_end_matches(['.', ',', ';', ')', '}']);
            let start = colon - scheme.len();
            let end = colon + 3 + rest.len();
            scan.push(kind, rule, start, end, &scan.text[start..end])?;
        }
    }
    Ok(())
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

// Secret context must match a whole component (including camelCase).
fn keyword_suffix(key: &str, suffix: &str) -> bool {
    let cut = key.len().saturating_sub(suffix.len());
    let (prefix, word) = key.split_at(cut);
    word.eq_ignore_ascii_case(suffix)
        && (prefix.is_empty()
            || prefix.ends_with(['_', '-'])
            || (prefix.ends_with(|c: char| c.is_ascii_lowercase())
                && word.starts_with(|c: char| c.is_ascii_uppercase())))
}

// Return the value without its delimiters and the width of one delimiter.
fn assignment_value(tail: &str) -> Result<(&str, usize), DetectorError> {
    let Some(quote @ ('"' | '\'' | '`')) = tail.chars().next() else {
        return Ok((
            tail.split(char::is_whitespace).next().unwrap_or_default(),
            0,
        ));
    };
    let mut escaped = false;
    for (offset, c) in tail[1..].char_indices() {
        if c == quote && !escaped {
            return Ok((&tail[1..1 + offset], 1));
        }
        escaped = c == '\\' && !escaped;
    }
    Err(failure("unterminated credential assignment"))
}

fn assignment(
    scan: &mut Scan<'_>,
    i: usize,
    known: &HashSet<(usize, usize)>,
) -> Result<(), DetectorError> {
    let before = scan.text[..i].trim_end_matches([' ', '\t', '"', '\'']);
    let key = before
        .rsplit(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '-'))
        .next()
        .unwrap_or_default();
    let from = before.len() - key.len();
    let aws = key.eq_ignore_ascii_case("aws_secret_access_key")
        || key.eq_ignore_ascii_case("secret_access_key");
    let env = scan.text.as_bytes()[i] == b'='
        && ["secret", "token", "password", "api_key", "database_url"]
            .iter()
            .any(|suffix| keyword_suffix(key, suffix))
        && (key.bytes().all(|b| !b.is_ascii_lowercase())
            || before[..from]
                .rsplit('\n')
                .next()
                .is_some_and(|s| matches!(s.trim(), "" | "export")));
    let context = [
        "key",
        "secret",
        "password",
        "token",
        "credential",
        "authorization",
    ]
    .iter()
    .any(|suffix| keyword_suffix(key, suffix));
    if !(aws || env || context) {
        return Ok(());
    }

    let mut tail = scan.text[i + 1..].trim_start_matches([' ', '\t']);
    if key.eq_ignore_ascii_case("authorization")
        && tail
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("bearer "))
    {
        tail = tail[7..].trim_start_matches([' ', '\t']);
    }
    let (value, quote) = assignment_value(tail)?;
    let start = scan.text.len() - tail.len() + quote;
    let end = start + value.len();
    if value.is_empty() || known.contains(&(start, end)) {
        return Ok(());
    }
    if aws {
        scan.push(EntityType::ApiKey, "secret.aws_secret", start, end, value)?;
    } else if env {
        let to = end + quote;
        scan.push(
            EntityType::EnvSecret,
            "secret.env",
            from,
            to,
            &scan.text[from..to],
        )?;
    } else if high_entropy(value) {
        scan.push(
            EntityType::HighEntropySecret,
            "secret.entropy",
            start,
            end,
            value,
        )?;
    }
    Ok(())
}

pub(super) fn scan(scan: &mut Scan<'_>) -> Result<(), DetectorError> {
    let text = scan.text;
    let mut token_end = 0;
    for (i, &b) in text.as_bytes().iter().enumerate() {
        if i < token_end {
            continue;
        }
        let boundary = i == 0 || !text.as_bytes()[i - 1].is_ascii_alphanumeric();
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
            _ => continue,
        };
        scan.push(kind, rule, i, i + len, &text[i..i + len])?;
    }
    let known = scan
        .findings
        .iter()
        .map(|f| (f.span.start(), f.span.end()))
        .collect();
    for (i, _) in text.match_indices(['=', ':']) {
        assignment(scan, i, &known)?;
    }
    Ok(())
}
