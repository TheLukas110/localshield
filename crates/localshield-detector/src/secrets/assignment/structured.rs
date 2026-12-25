//! A quoted JSON key can label a number, a list, or an explicit value
//! wrapper. Inspect the complete value without building another JSON tree
//! or allocating copies of the credentials. The enclosing assignment is
//! protected as a unit, as for string-valued environment credentials.

use localshield_core::DetectorError;
use serde::de::{Deserialize, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use std::fmt;
use zeroize::Zeroizing;

use super::{Binding, Key, Value, failure};

/// Container labels shared by raw JSON and decoded protocol fields.
pub fn is_auth_container_key(key: &str) -> bool {
    ["credentials", "credential", "auth", "authentication"]
        .iter()
        .any(|name| key.eq_ignore_ascii_case(name))
}

/// A direct sibling can disambiguate a short password label.
pub fn is_login_key(key: &str) -> bool {
    ["username", "user", "login"]
        .iter()
        .any(|name| key.eq_ignore_ascii_case(name))
}

fn decode_label(left: &str) -> Option<(&str, &str, Option<Zeroizing<String>>)> {
    let (prefix, name) = left.strip_suffix('"')?.rsplit_once('"')?;
    let decoded = if name.contains(r"\u") {
        Some(Zeroizing::new(
            serde_json::from_str::<String>(&left[prefix.len()..]).ok()?,
        ))
    } else {
        None
    };
    Some((prefix, name, decoded))
}

// Walk direct members only, skipping nested values and escaped braces.
// Do not deserialize or retain the contents of any sibling value.
pub(super) fn in_auth_object(
    text: &str,
    from: usize,
    budget: &mut usize,
) -> Result<bool, DetectorError> {
    let start = super::pairs::object_start(&text[..from], budget)?;
    let Some(head) = text[..start].strip_suffix('{') else {
        return Ok(false);
    };
    if let Some((_, name, decoded)) = head
        .trim_end()
        .strip_suffix(':')
        .and_then(|s| decode_label(s.trim_end()))
    {
        if is_auth_container_key(decoded.as_ref().map_or(name, |v| v.as_str())) {
            return Ok(true);
        }
    }
    let mut fields = &text[start..];
    let invalid = || failure("invalid credential object");
    let mut login = false;
    loop {
        let (value, key) = super::pairs::json_field(fields.trim_start())?;
        login |= is_login_key(&key);
        let mut stream = serde_json::Deserializer::from_str(value).into_iter::<IgnoredAny>();
        stream.next().and_then(Result::ok).ok_or_else(invalid)?;
        let rest = value[stream.byte_offset()..].trim_start();
        *budget = budget
            .checked_sub(fields.len() - rest.len())
            .ok_or_else(|| failure("credential object budget exceeded"))?;
        if rest.starts_with('}') {
            return Ok(login);
        }
        fields = rest.strip_prefix(',').ok_or_else(invalid)?;
    }
}

// Decode only the label for classification. Offsets and replacement always
// refer to the unmodified source, even for an entirely escaped field name.
pub(super) fn label(left: &str) -> Option<(&str, Key, usize)> {
    let (prefix, name, decoded) = decode_label(left)?;
    let field = decoded
        .as_ref()
        .map_or(name, |v| v.as_str())
        .rsplit(['.', ':'])
        .next()?;
    let key = super::classify(field).or_else(|| {
        (field.eq_ignore_ascii_case("pass") || field.eq_ignore_ascii_case("pwd"))
            .then_some(Key::AuthAlias)
    })?;
    Some((name, key, prefix.len()))
}

/// Wrapper keys that carry a field's actual content. Schema metadata such
/// as "description" or "format" must not inherit a credential label.
pub fn is_value_key(key: &str) -> bool {
    is_entry_value_key(key)
        || [
            "literal",
            "raw",
            "data",
            "bytes",
            "content",
            "text",
            "plainText",
            "plain_text",
            "plain-text",
            "secretString",
            "secret_string",
            "secret-string",
        ]
        .iter()
        .any(|name| key.eq_ignore_ascii_case(name))
}

/// Direct slots in environment or header entries. A tool's description
/// and text do not acquire a credential context from its name.
pub fn is_entry_value_key(key: &str) -> bool {
    [
        "value",
        "values",
        "default",
        "defaultValue",
        "default_value",
        "default-value",
    ]
    .iter()
    .any(|slot| key.eq_ignore_ascii_case(slot))
}

/// Whether a sibling declares an explicit credential name, e.g.
/// `{"name":"APP_TOKEN","value":null}`.
pub fn names_credential(key: &str, name: &str) -> bool {
    selector(key) && named_key(name).is_some()
}

pub(super) fn selector(key: &str) -> bool {
    key.eq_ignore_ascii_case("name")
        || key.eq_ignore_ascii_case("key")
        || key.eq_ignore_ascii_case("header")
}

pub(super) fn named_key(name: &str) -> Option<Key> {
    super::classify(name.rsplit(['.', ':']).next()?).filter(|key| *key != Key::Generic)
}

struct Field(bool);

impl<'de> Deserialize<'de> for Field {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_identifier(Field(false))
    }
}

impl<'de> Visitor<'de> for Field {
    type Value = Self;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON field name")
    }
    fn visit_str<E>(self, key: &str) -> Result<Self, E> {
        Ok(Self(is_value_key(key)))
    }
}

struct Data(bool);

impl<'de> Deserialize<'de> for Data {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(Data(false))
    }
}

impl<'de> Visitor<'de> for Data {
    type Value = Self;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON field value")
    }
    fn visit_bool<E>(self, _: bool) -> Result<Self, E> {
        Ok(Self(false))
    }
    fn visit_unit<E>(self) -> Result<Self, E> {
        Ok(Self(false))
    }
    fn visit_str<E>(self, value: &str) -> Result<Self, E> {
        Ok(Self(!value.is_empty()))
    }
    fn visit_u64<E>(self, _: u64) -> Result<Self, E> {
        Ok(Self(true))
    }
    fn visit_i64<E>(self, _: i64) -> Result<Self, E> {
        Ok(Self(true))
    }
    fn visit_f64<E>(self, _: f64) -> Result<Self, E> {
        Ok(Self(true))
    }
    fn visit_seq<S: SeqAccess<'de>>(mut self, mut items: S) -> Result<Self, S::Error> {
        while let Some(Data(present)) = items.next_element()? {
            self.0 |= present;
        }
        Ok(self)
    }
    fn visit_map<M: MapAccess<'de>>(mut self, mut fields: M) -> Result<Self, M::Error> {
        while let Some(Field(value)) = fields.next_key::<Field>()? {
            if value {
                self.0 |= fields.next_value::<Data>()?.0;
            } else {
                fields.next_value::<IgnoredAny>()?;
            }
        }
        Ok(self)
    }
}

pub(super) fn applies(text: &str, binding: &Binding<'_>) -> bool {
    if !binding.json_field || binding.key == Key::Generic {
        return false;
    }
    match binding.rhs.as_bytes() {
        [b'{' | b'[' | b'0'..=b'9', ..] | [b'-', b'0'..=b'9', ..] => true,
        // A log or YAML label can precede a dash-prefixed plain string.
        // Inside an object, parse it strictly and reject invalid numbers.
        [b'-', ..] => text[..binding.from].trim_end().ends_with(['{', ',']),
        _ => false,
    }
}

pub(super) fn read_value<'a>(
    text: &'a str,
    rhs: &'a str,
) -> Result<(&'a str, Option<Value<'a>>), DetectorError> {
    let mut stream = serde_json::Deserializer::from_str(rhs).into_iter::<Data>();
    let Data(present) = stream
        .next()
        .and_then(Result::ok)
        .ok_or_else(|| failure("invalid structured credential field"))?;
    let len = stream.byte_offset();
    Ok((&rhs[len..], present.then(|| Value::span(text, rhs, len))))
}

// Only called on a complete JSON token returned by read_value. Preserve
// the source escapes, as spans are applied before decoding the snippet.
pub(super) fn unquote<'a>(text: &'a str, mut value: Value<'a>) -> Value<'a> {
    if value.raw.starts_with('"') {
        value.start += 1;
        value.end -= 1;
        value.after = value.end;
        value.raw = &text[value.start..value.end];
    }
    value
}
