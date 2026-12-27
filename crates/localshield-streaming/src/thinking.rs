//! Session replay keys for signed or opaque Anthropic assistant blocks.
//! Hash decoded fields independently so boundaries and SSE splits are unambiguous.

use std::{collections::BTreeMap, fmt};

use localshield_core::SensitiveString;
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};

use super::{Result, malformed};

/// Opaque SHA-256 digest of one provider block. Contains no recoverable text.
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct ThinkingDigest([u8; 32]);

impl fmt::Debug for ThinkingDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ThinkingDigest(<redacted>)")
    }
}

impl ThinkingDigest {
    /// Hash both fields, including the signature, of a signed thinking block.
    pub fn signed(text: &str, signature: &str) -> Option<Self> {
        let mut partial = PartialBlock::default();
        partial.text.update(text);
        partial.signature.update(signature);
        partial.has_signature = !signature.is_empty();
        partial.finish()
    }

    /// Hash the opaque data of a redacted thinking block under its own domain.
    pub fn redacted(data: &str) -> Option<Self> {
        (!data.is_empty()).then(|| {
            Self(
                Sha256::new()
                    .chain_update(b"redacted_thinking\0")
                    .chain_update(data)
                    .finalize()
                    .into(),
            )
        })
    }
}

#[derive(Default)]
struct PartialBlock {
    text: Sha256,
    signature: Sha256,
    has_signature: bool,
    redacted: Option<ThinkingDigest>,
}

impl PartialBlock {
    fn finish(self) -> Option<ThinkingDigest> {
        self.redacted.or_else(|| {
            self.has_signature.then(|| {
                ThinkingDigest(
                    Sha256::new()
                        .chain_update(b"thinking\0")
                        .chain_update(self.text.finalize())
                        .chain_update(self.signature.finalize())
                        .finalize()
                        .into(),
                )
            })
        })
    }
}

type Observer<'a> = dyn Fn(ThinkingDigest) -> Result<()> + Send + Sync + 'a;

#[derive(Default)]
pub(super) struct ThinkingStream<'a> {
    pub observer: Option<Box<Observer<'a>>>,
    blocks: BTreeMap<u64, PartialBlock>,
}

fn decode(field: &RawValue) -> Result<SensitiveString> {
    serde_json::from_str::<String>(field.get())
        .map(SensitiveString::from)
        .map_err(|_| malformed("invalid thinking block field"))
}

impl ThinkingStream<'_> {
    pub fn start(
        &mut self,
        index: u64,
        text: Option<&RawValue>,
        signature: Option<&RawValue>,
        data: Option<&RawValue>,
    ) -> Result<()> {
        if self.observer.is_none() {
            return Ok(());
        }
        if self.blocks.len() >= 256 || self.blocks.contains_key(&index) {
            return Err(malformed("duplicate or excessive thinking block"));
        }
        let mut block = PartialBlock::default();
        if let Some(data) = data {
            block.redacted = ThinkingDigest::redacted(decode(data)?.expose());
        }
        self.blocks.insert(index, block);
        self.update(index, text, signature)
    }

    pub fn update(
        &mut self,
        index: u64,
        text: Option<&RawValue>,
        signature: Option<&RawValue>,
    ) -> Result<()> {
        if let Some(block) = self.blocks.get_mut(&index) {
            if let Some(text) = text {
                block.text.update(decode(text)?.expose());
            }
            if let Some(signature) = signature {
                let value = decode(signature)?;
                block.has_signature |= !value.is_empty();
                block.signature.update(value.expose());
            }
        }
        Ok(())
    }

    pub fn stop(&mut self, index: u64) -> Result<()> {
        if let (Some(observer), Some(key)) = (
            &self.observer,
            self.blocks.remove(&index).and_then(PartialBlock::finish),
        ) {
            observer(key)?;
        }
        Ok(())
    }
}
