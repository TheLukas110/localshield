//! A quoted JSON key can label a number, a list, or an explicit value
//! wrapper. Inspect the complete value without building another JSON tree
//! or allocating copies of the credentials. The enclosing assignment is
//! protected as a unit, as for string-valued environment credentials.

use localshield_core::DetectorError;
use serde::de::{Deserialize, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use std::fmt;
use zeroize::Zeroizing;

use super::{Binding, Key, Value, failure};

// Decode only the label for classification. Offsets and replacement always
// refer to the unmodified source, even for an entirely escaped field name.
pub(super) fn label(left: &str) -> Option<(&str, Key, usize)> {
    let (prefix, name) = left.strip_suffix('"')?.rsplit_once('"')?;
    let key = if name.contains("\\u") {
        let decoded = Zeroizing::new(serde_json::from_str::<String>(&left[prefix.len()..]).ok()?);
        super::classify(decoded.rsplit(['.', ':']).next()?)?
    } else {
        super::classify(name.rsplit(['.', ':']).next()?)?
    };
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
    key.eq_ignore_ascii_case("name") || key.eq_ignore_ascii_case("key")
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
