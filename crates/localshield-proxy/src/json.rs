//! Borrow the original wire slices so edits preserve whitespace, field order,
//! number spelling and escape sequences outside replaced string tokens.
use std::collections::HashSet;
use std::fmt;
use std::ops::Range;

use localshield_core::SensitiveString;
use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::value::RawValue;

use crate::{LIMIT, Result, malformed};

type Members<'a> = Vec<(SensitiveString, Node<'a>)>;

/// A strict, duplicate-free JSON tree retaining original token spans.
pub enum Node<'a> {
    Object(Members<'a>),
    Array(Vec<Node<'a>>),
    Text(&'a str, SensitiveString),
    Literal(&'a str),
}

impl fmt::Debug for Node<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JsonNode(<redacted>)")
    }
}

// serde_json::Value would silently collapse duplicate fields.
struct Fields<'a>(Vec<(SensitiveString, &'a RawValue)>);

impl<'de> Deserialize<'de> for Fields<'de> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct Object;
        impl<'de> Visitor<'de> for Object {
            type Value = Fields<'de>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<M: MapAccess<'de>>(
                self,
                mut map: M,
            ) -> std::result::Result<Self::Value, M::Error> {
                let mut fields = Vec::new();
                while let Some((key, raw)) = map.next_entry::<String, &RawValue>()? {
                    fields.push((SensitiveString::from(key), raw));
                }
                Ok(Fields(fields))
            }
        }
        d.deserialize_map(Object)
    }
}

fn decode<'a, T: Deserialize<'a>>(raw: &'a str) -> Result<T> {
    serde_json::from_str(raw).map_err(|_| malformed())
}

impl<'a> Node<'a> {
    pub fn parse(input: &'a str) -> Result<Self> {
        Self::read(decode(input)?, 0, &mut 100_000)
    }

    fn read(value: &'a RawValue, depth: usize, remaining: &mut usize) -> Result<Self> {
        if depth > 64 || *remaining == 0 {
            return Err(malformed());
        }
        *remaining -= 1;
        let raw = value.get();
        Ok(match raw.as_bytes().first() {
            Some(b'{') => {
                let Fields(fields) = decode(raw)?;
                let mut keys = HashSet::new();
                if fields.iter().any(|(key, _)| !keys.insert(key.expose())) {
                    return Err(malformed());
                }
                let mut object = Vec::with_capacity(fields.len());
                for (key, field) in fields {
                    object.push((key, Self::read(field, depth + 1, remaining)?));
                }
                Self::Object(object)
            }
            Some(b'[') => {
                let items: Vec<&RawValue> = decode(raw)?;
                Self::Array(
                    items
                        .into_iter()
                        .map(|item| Self::read(item, depth + 1, remaining))
                        .collect::<Result<_>>()?,
                )
            }
            Some(b'"') => Self::Text(raw, SensitiveString::from(decode::<String>(raw)?)),
            _ => Self::Literal(raw),
        })
    }

    pub fn get(&self, key: &str) -> Option<&Self> {
        let Self::Object(fields) = self else {
            return None;
        };
        fields
            .iter()
            .find(|(k, _)| k.expose() == key)
            .map(|(_, v)| v)
    }

    pub fn require(&self, key: &str) -> Result<&Self> {
        self.get(key).ok_or_else(malformed)
    }

    pub fn array(&self) -> Result<&[Self]> {
        match self {
            Self::Array(items) => Ok(items),
            _ => Err(malformed()),
        }
    }

    pub fn text(&self) -> Result<&str> {
        match self {
            Self::Text(_, text) => Ok(text.expose()),
            _ => Err(malformed()),
        }
    }

    pub fn kind(&self) -> Result<&str> {
        self.require("type")?.text()
    }
}

pub(crate) struct Edits<'a> {
    input: &'a str,
    changes: Vec<(Range<usize>, SensitiveString)>,
    size: usize,
}

impl<'a> Edits<'a> {
    pub fn new(input: &'a str) -> Self {
        Self {
            input,
            changes: Vec::new(),
            size: input.len(),
        }
    }

    pub fn replace(&mut self, field: &Node<'_>, replacement: &str) -> Result<()> {
        let Node::Text(raw, original) = field else {
            return Err(malformed());
        };
        if original.expose() == replacement {
            return Ok(());
        }
        let start = (raw.as_ptr() as usize)
            .checked_sub(self.input.as_ptr() as usize)
            .ok_or_else(malformed)?;
        let range = start..start + raw.len();
        if self.input.get(range.clone()) != Some(*raw) {
            return Err(malformed());
        }
        let quoted =
            SensitiveString::from(serde_json::to_string(replacement).map_err(|_| malformed())?);
        self.size = self.size.checked_sub(raw.len()).ok_or_else(malformed)? + quoted.len();
        if self.size > LIMIT {
            return Err(malformed());
        }
        self.changes.push((range, quoted));
        Ok(())
    }

    pub fn apply(mut self) -> Result<SensitiveString> {
        self.changes.sort_unstable_by_key(|(range, _)| range.start);
        let mut output = String::with_capacity(self.size);
        let mut pos = 0;
        for (range, value) in self.changes {
            output.push_str(self.input.get(pos..range.start).ok_or_else(malformed)?);
            output.push_str(value.expose());
            pos = range.end;
        }
        output.push_str(&self.input[pos..]);
        Ok(output.into())
    }
}
