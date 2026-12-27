//! Exact replay of assistant blocks issued by the configured provider.
//! The history is bounded per session and stores only SHA-256 digests.
use std::collections::VecDeque;
use std::sync::Mutex;

use localshield_streaming::ThinkingDigest;

use crate::{Result, json::Node, malformed};

const MAX_BLOCKS: usize = 1024;

#[derive(Default)]
pub(super) struct History(Mutex<VecDeque<ThinkingDigest>>);

impl History {
    pub fn remember(&self, digest: ThinkingDigest) -> Result<()> {
        let mut history = self.0.lock().map_err(|_| malformed())?;
        if !history.contains(&digest) {
            if history.len() == MAX_BLOCKS {
                history.pop_front();
            }
            history.push_back(digest);
        }
        Ok(())
    }

    pub fn contains(&self, digest: ThinkingDigest) -> Result<bool> {
        Ok(self.0.lock().map_err(|_| malformed())?.contains(&digest))
    }
}

// Duplicate keys are already rejected by Node. No extra field may ride along
// with an approved digest, regardless of key order or JSON escape spelling.
pub(super) fn digest(block: &Node<'_>) -> Result<Option<ThinkingDigest>> {
    let Node::Object(fields) = block else {
        return Err(malformed());
    };
    Ok(match (block.kind()?, fields.len()) {
        ("thinking", 3) if block.get("signature").is_some() => ThinkingDigest::signed(
            block.require("thinking")?.text()?,
            block.require("signature")?.text()?,
        ),
        ("redacted_thinking", 2) => ThinkingDigest::redacted(block.require("data")?.text()?),
        _ => None,
    })
}
