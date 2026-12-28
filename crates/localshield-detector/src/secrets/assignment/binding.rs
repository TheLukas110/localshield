//! Classify a field, distinguish declarations from assignments and locate
//! the initializer. All positions are relative to the original UTF-8 input.
//! The HTTP and MCP adapters reuse the same label classification.

use super::{SPACE, command, connection, scalar, sql, starts_literal, structured, syntax, types};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Key {
    Aws,
    Credential,
    AuthAlias,
    ConnectionPassword,
    Authorization,
    Generic,
}

fn keyword_suffix(key: &str, suffix: &str, extended: bool) -> bool {
    let key = if extended {
        key.strip_suffix(|c: char| c.is_ascii_digit())
            .map(|rest| rest.strip_suffix(['_', '-']).unwrap_or(rest))
            .unwrap_or(key)
    } else {
        key
    };
    let Some((prefix, word)) = key.split_at_checked(key.len().saturating_sub(suffix.len())) else {
        return false;
    };
    word.eq_ignore_ascii_case(suffix)
        && (prefix.is_empty()
            || prefix.ends_with(['_', '-'])
            || (prefix.ends_with(|c: char| c.is_ascii_lowercase())
                && word.starts_with(|c: char| c.is_ascii_uppercase()))
            || (extended
                && (prefix.ends_with(|c: char| c.is_ascii_uppercase())
                    || prefix.ends_with(|c: char| c.is_ascii_digit())
                        && prefix.bytes().any(|b| b.is_ascii_alphabetic()))
                && word.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
                && word.as_bytes().get(1).is_some_and(u8::is_ascii_lowercase)))
}

fn classify_credential_by_last(key: &str, last: u8) -> Option<Key> {
    let suffixes: &[&str] = match last {
        b't' => &["secret", "passwort"],
        b'n' => &["token"],
        b'd' => &["password", "passwd", "pgpassword"],
        b's' => &[
            "passwords",
            "passphrases",
            "api_keys",
            "api-keys",
            "apikeys",
            "private_keys",
            "private-keys",
            "privatekeys",
        ],
        b'e' => &["passphrase"],
        b'h' => &["rediscli_auth"],
        b'y' => &[
            "api_key",
            "api-key",
            "apikey",
            "private_key",
            "private-key",
            "privatekey",
        ],
        b'l' => &["database_url", "database-url", "databaseurl"],
        _ => return None,
    };
    suffixes
        .iter()
        .any(|suffix| keyword_suffix(key, suffix, true))
        .then_some(Key::Credential)
}

pub(super) fn classify(key: &str) -> Option<Key> {
    let last = key.as_bytes().last()?.to_ascii_lowercase();
    if last.is_ascii_digit() {
        // Only `Key::Credential` (`extended = true`) strips a trailing ASCII digit.
        let stripped = key
            .strip_suffix(|c: char| c.is_ascii_digit())
            .map(|rest| rest.strip_suffix(['_', '-']).unwrap_or(rest))
            .unwrap_or(key);
        let stripped_last = stripped.as_bytes().last()?.to_ascii_lowercase();
        return classify_credential_by_last(key, stripped_last);
    }
    match last {
        b'y' => {
            if key.len() >= 15
                && [
                    "aws_secret_access_key",
                    "secret_access_key",
                    "awsSecretAccessKey",
                    "secretAccessKey",
                    "aws-secret-access-key",
                    "secret-access-key",
                ]
                .iter()
                .any(|label| key.eq_ignore_ascii_case(label))
            {
                return Some(Key::Aws);
            }
            if let Some(found) = classify_credential_by_last(key, b'y') {
                return Some(found);
            }
            keyword_suffix(key, "key", false).then_some(Key::Generic)
        }
        b'n' => {
            if keyword_suffix(key, "token", true) {
                Some(Key::Credential)
            } else if keyword_suffix(key, "authorization", false) {
                Some(Key::Authorization)
            } else {
                None
            }
        }
        b'l' => {
            if let Some(found) = classify_credential_by_last(key, b'l') {
                return Some(found);
            }
            keyword_suffix(key, "credential", false).then_some(Key::Generic)
        }
        b't' | b'd' | b's' | b'e' | b'h' => classify_credential_by_last(key, last),
        _ => None,
    }
}

/// Whether a field should also be checked together with its decoded value.
/// Structured protocol adapters must use the same boundaries as raw text.
pub fn is_credential_key(name: &str) -> bool {
    credential_field(name).is_some()
}

/// Return the contextual field name without a config namespace. Never
/// interpolate a path or untrusted delimiters into a synthetic assignment.
pub fn credential_field(name: &str) -> Option<&str> {
    let field = name.rsplit(['.', ':']).next()?;
    classify(field).map(|_| field)
}

pub(super) struct Binding<'a> {
    pub(super) key: Key,
    pub(super) name: &'a str,
    pub(super) from: usize,
    pub(super) prefix: &'a str,
    pub(super) rhs: &'a str,
    pub(super) annotation: &'a str,
    pub(super) enclosing: Option<char>,
    pub(super) env: bool,
    pub(super) query: bool,
    pub(super) code: bool,
    pub(super) field: bool,
    pub(super) json_field: bool,
}

impl<'a> Binding<'a> {
    pub(super) fn parse(text: &'a str, i: usize, comments: &mut syntax::Comments) -> Option<Self> {
        let colon = text.as_bytes()[i] == b':';
        let tail = &text[i + 1..];
        if colon && (tail.starts_with(':') || text[..i].ends_with(':')) {
            return None;
        }
        let mut left = comments.before_operator(&text[..i]);
        // JSON permits line breaks on either side of the colon. Do not
        // join unrelated lines of source code for an unquoted label.
        if colon && left.ends_with(['\n', '\r']) {
            left = left.trim_end_matches([' ', '\t', '\n', '\r']);
            if !left.ends_with('"') {
                return None;
            }
        }
        let compound = !colon
            && ["??", "||", "&&", "+"].iter().any(|op| {
                if let Some(head) = left.strip_suffix(op) {
                    left = head.trim_end_matches(SPACE);
                    true
                } else {
                    false
                }
            });
        if !colon && !compound {
            left = left
                .strip_suffix('?')
                .unwrap_or(left)
                .trim_end_matches(SPACE);
        }
        let bracket = left.ends_with(']');
        let left = left.strip_suffix(']').map(str::trim_end).unwrap_or(left);
        let quoted = left.ends_with(['"', '\'']);
        let before = if quoted {
            &left[..left.len() - 1]
        } else {
            left
        };
        let json_field = colon && left.ends_with('"') && !bracket;
        let (name, key, from) = if bracket && quoted {
            let (prefix, label) = before.rsplit_once(&left[left.len() - 1..])?;
            let name = label.rsplit([':', '.']).next()?;
            (name, classify(name)?, prefix.len())
        } else if json_field {
            structured::label(left)?
        } else {
            let name = before
                .rsplit(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '-'))
                .next()?;
            let mut from = before.len() - name.len();
            if quoted {
                from = text[..from].strip_suffix(&left[left.len() - 1..])?.len();
            }
            let key = if !colon && !quoted {
                connection::key(name, &text[..from], tail).or_else(|| classify(name))?
            } else {
                classify(name)?
            };
            (name, key, from)
        };
        if bracket && !(quoted && text[..from].trim_end().ends_with('[')) {
            return None;
        }
        // Prefix decisions are local, including on minified single-line data.
        let prefix = &text[..from];
        let offset = prefix
            .char_indices()
            .rev()
            .take(128)
            .find_map(|(i, c)| (c == '\n' || from - i >= 128).then_some(i + c.len_utf8()))
            .unwrap_or(0);
        let prefix = &prefix[offset..];
        // The colon belongs to a Vue binding, not to the immediately
        // preceding quoted type attribute.
        if colon && quoted && prefix.trim_end().ends_with("type=") && tail.starts_with("value=") {
            return None;
        }
        let query = prefix.ends_with(['?', '&']);
        let enclosing = if quoted {
            None
        } else {
            prefix
                .chars()
                .next_back()
                .filter(|c| matches!(c, '"' | '\'' | '`'))
                .or_else(|| (prefix.matches('`').count() % 2 == 1).then_some('`'))
                .or_else(|| {
                    ['"', '\''].into_iter().find(|&q| {
                        prefix.matches(q).count() % 2 == 1
                            && (query
                                || prefix.rsplit_once(q).is_some_and(|(head, body)| {
                                    body.ends_with(SPACE)
                                        && body
                                            .chars()
                                            .all(|c| c.is_alphabetic() || SPACE.contains(&c))
                                        && (head.is_empty()
                                            || head.trim_end().ends_with(['(', '=', ',', ':', '[']))
                                }))
                    })
                })
        };
        if !colon && !query && syntax::operator(prefix, tail, left.len() < i) {
            return None;
        }
        let define = colon && tail.starts_with('=');
        let source = !query && (define || compound || bracket || syntax::declaration(prefix, name));
        let mut rhs = if define { &tail[1..] } else { tail }.trim_start_matches(SPACE);
        if !colon && !query {
            rhs = command::continuation(rhs);
        }
        let mut annotation = "";
        if colon
            && !define
            && !quoted
            && !query
            && !(key == Key::Authorization && authorization_value(rhs, enclosing).is_some())
            && !(scalar::column(prefix).is_some() && scalar::node_property(rhs))
        {
            let typed = if source { rhs.trim_start() } else { rhs };
            if let Some(after) = types::after_type(typed) {
                let after = if source { after.trim_start() } else { after };
                let ty = &rhs[..rhs.len() - after.len()];
                if let Some(initializer) = after.strip_prefix('=').filter(|_| {
                    !prefix.trim().is_empty() || ty.ends_with(SPACE) || starts_literal(&after[1..])
                }) {
                    annotation = ty;
                    rhs = initializer.trim_start_matches(SPACE);
                } else if !after.starts_with('=') && types::explicit_type(prefix, ty.trim()) {
                    return None;
                }
            }
        }
        if rhs.starts_with(['\r', '\n']) {
            let next = rhs.trim_start();
            let plain = !source
                && annotation.is_empty()
                && !json_field
                && !starts_literal(next)
                && !next.starts_with(['[', '{']);
            if !plain {
                rhs = next;
            } else if !colon || key == Key::Generic || scalar::column(prefix).is_none() {
                return None;
            }
        }
        if rhs.is_empty() {
            return None;
        }
        if colon
            && (syntax::condition(prefix, rhs)
                || key == Key::Credential && sql::parameter(&text[..i], tail))
        {
            return None;
        }
        // A reStructuredText parameter description needs a full directive
        // and prose. A literal or a nested assignment still gets inspected.
        if colon
            && prefix.trim().trim_start_matches(['"', '\'']) == ":param"
            && rhs
                .split_whitespace()
                .take(3)
                .filter(|s| s.chars().all(char::is_alphabetic))
                .count()
                == 3
        {
            return None;
        }
        let lead = prefix.trim();
        let code =
            source || !annotation.is_empty() || !query && colon && lead.ends_with(['{', ',']);
        let env = key == Key::Credential
            && !colon
            && !query
            && !code
            && (name.bytes().all(|b| !b.is_ascii_lowercase())
                || lead.is_empty()
                || lead == "export");
        Some(Self {
            key,
            name,
            from,
            prefix,
            rhs,
            annotation,
            enclosing,
            env,
            query,
            code,
            field: colon && !define,
            json_field: json_field && !define,
        })
    }
}

pub(super) fn known_scheme(word: &str) -> bool {
    [
        "Bearer",
        "Basic",
        "Token",
        "ApiKey",
        "DPoP",
        "NTLM",
        "Negotiate",
        "SharedKey",
    ]
    .iter()
    .any(|scheme| word.eq_ignore_ascii_case(scheme))
}

pub(super) fn authorization_value(rhs: &str, enclosing: Option<char>) -> Option<&str> {
    // Scheme names are extensible. Recognize the separator and avoid
    // mistaking a type, initializer or a following header for the payload.
    let n = rhs
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'))
        .count();
    let tail = &rhs[n..];
    if n == 0 || !tail.starts_with(SPACE) {
        return None;
    }
    let payload = tail.trim_start_matches(SPACE);
    if payload.is_empty()
        || payload.starts_with(['\n', '\r', '=', '|', '}', ',', ';'])
        || payload.starts_with("+ ")
        || payload.starts_with("/*")
        || payload.starts_with("// ")
    {
        return None;
    }
    // A quoted header builder can end immediately after a known scheme.
    // Treat other single words as opaque credentials even before spaces.
    if enclosing.is_some_and(|q| payload.starts_with(q)) && !known_scheme(&rhs[..n]) {
        return None;
    }
    Some(payload)
}
