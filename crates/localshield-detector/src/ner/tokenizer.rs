//! HuggingFace-compatible WordPiece tokenizer with exact UTF-8 byte-offset tracking.

use std::collections::BTreeMap;
use std::fmt;
use zeroize::Zeroizing;

use serde::{Deserialize, Serialize};

const MAX_VOCAB_SIZE: usize = 500_000;

/// One encoded WordPiece subword token mapped back to its exact UTF-8 byte span.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubwordToken {
    /// Vocabulary token ID.
    pub id: i64,
    /// Inclusive UTF-8 start byte offset in the scanned text.
    pub byte_start: usize,
    /// Exclusive UTF-8 end byte offset in the scanned text.
    pub byte_end: usize,
    /// Index of the pre-tokenized word this subword belongs to.
    pub word_idx: usize,
    /// `true` if this is a continuation subword (`##...`).
    pub is_continuation: bool,
}

#[derive(Debug, Deserialize)]
struct HfTokenizerJsonDe {
    #[serde(default)]
    normalizer: Option<HfNormalizer>,
    model: HfWordPieceModelDe,
}

#[derive(Debug, Serialize)]
struct HfTokenizerJsonSer {
    normalizer: Option<HfNormalizer>,
    model: HfWordPieceModelSer,
}

#[derive(Debug, Deserialize, Serialize)]
struct HfNormalizer {
    #[serde(default)]
    lowercase: bool,
}

#[derive(Debug, Deserialize)]
struct HfWordPieceModelDe {
    #[serde(rename = "type", default = "default_model_type")]
    model_type: String,
    #[serde(default = "default_unk")]
    unk_token: String,
    #[serde(default = "default_prefix")]
    continuing_subword_prefix: String,
    #[serde(default = "default_max_chars")]
    max_input_chars_per_word: usize,
    vocab: std::collections::HashMap<String, u32>,
}

#[derive(Debug, Serialize)]
struct HfWordPieceModelSer {
    #[serde(rename = "type")]
    model_type: String,
    unk_token: String,
    continuing_subword_prefix: String,
    max_input_chars_per_word: usize,
    vocab: BTreeMap<String, u32>,
}

fn default_model_type() -> String {
    "WordPiece".to_owned()
}

fn default_unk() -> String {
    "[UNK]".to_owned()
}

fn default_prefix() -> String {
    "##".to_owned()
}

const fn default_max_chars() -> usize {
    100
}

/// Compact flat byte trie for zero-allocation greedy longest-match WordPiece lookup.
#[derive(Clone)]
struct ByteTrie {
    /// Direct first-byte transition from root (`0` means no child).
    root_next: [u32; 256],
    nodes: Vec<TrieNode>,
    edges: Vec<(u8, u32)>,
}

#[derive(Clone, Copy)]
struct TrieNode {
    /// Vocabulary ID, or `-1` if this node is not a complete token.
    token_id: i64,
    edge_start: u32,
    edge_len: u16,
}

impl ByteTrie {
    fn from_entries<'a>(entries: impl Iterator<Item = (&'a [u8], i64)>) -> Self {
        struct BuildNode {
            token_id: i64,
            children: Vec<(u8, u32)>,
        }
        let mut build = vec![BuildNode {
            token_id: -1,
            children: Vec::new(),
        }];
        for (bytes, id) in entries {
            if bytes.is_empty() {
                continue;
            }
            let mut cur = 0usize;
            for &b in bytes {
                if let Some(&(_, next)) = build[cur].children.iter().find(|&&(eb, _)| eb == b) {
                    cur = next as usize;
                } else {
                    let next = build.len() as u32;
                    build[cur].children.push((b, next));
                    build.push(BuildNode {
                        token_id: -1,
                        children: Vec::new(),
                    });
                    cur = next as usize;
                }
            }
            build[cur].token_id = id;
        }

        let mut root_next = [0u32; 256];
        for &(b, next) in &build[0].children {
            root_next[usize::from(b)] = next;
        }

        let total_edges: usize = build[1..].iter().map(|n| n.children.len()).sum();
        let mut nodes = Vec::with_capacity(build.len());
        let mut edges = Vec::with_capacity(total_edges);
        nodes.push(TrieNode {
            token_id: -1,
            edge_start: 0,
            edge_len: 0,
        });
        for node in build.into_iter().skip(1) {
            let mut children = node.children;
            children.sort_unstable_by_key(|&(b, _)| b);
            let edge_start = edges.len() as u32;
            let edge_len = children.len() as u16;
            edges.extend_from_slice(&children);
            nodes.push(TrieNode {
                token_id: node.token_id,
                edge_start,
                edge_len,
            });
        }
        Self {
            root_next,
            nodes,
            edges,
        }
    }

    /// Returns `(end_offset, token_id)` for the longest matching prefix of `bytes[from..]`.
    #[inline]
    fn longest_match(&self, bytes: &[u8], from: usize) -> Option<(usize, i64)> {
        let first = *bytes.get(from)?;
        let mut node_idx = self.root_next[usize::from(first)] as usize;
        if node_idx == 0 {
            return None;
        }
        let mut pos = from + 1;
        let mut best = None;
        loop {
            let node = self.nodes[node_idx];
            if node.token_id >= 0 {
                best = Some((pos, node.token_id));
            }
            let Some(&next_b) = bytes.get(pos) else {
                break;
            };
            let start = node.edge_start as usize;
            let len = usize::from(node.edge_len);
            if len == 0 {
                break;
            }
            let slice = &self.edges[start..start + len];
            let child = if len <= 8 {
                slice
                    .iter()
                    .find_map(|&(eb, idx)| (eb == next_b).then_some(idx))
            } else {
                slice
                    .binary_search_by_key(&next_b, |&(eb, _)| eb)
                    .ok()
                    .map(|k| slice[k].1)
            };
            let Some(next_idx) = child else {
                break;
            };
            node_idx = next_idx as usize;
            pos += 1;
        }
        best
    }
}

/// Validated WordPiece tokenizer loaded from a HuggingFace `tokenizer.json`.
#[derive(Clone)]
pub struct WordPieceTokenizer {
    init_trie: ByteTrie,
    cont_trie: ByteTrie,
    vocab_size: usize,
    pad_id: i64,
    unk_id: i64,
    cls_id: i64,
    sep_id: i64,
    max_chars_per_word: usize,
    lowercase: bool,
}

impl fmt::Debug for WordPieceTokenizer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WordPieceTokenizer")
            .field("vocab_size", &self.vocab_size)
            .field("lowercase", &self.lowercase)
            .finish()
    }
}

impl WordPieceTokenizer {
    /// Parses and validates a HuggingFace `tokenizer.json` string.
    pub fn from_json_str(raw: &str) -> Result<Self, &'static str> {
        let parsed: HfTokenizerJsonDe =
            serde_json::from_str(raw).map_err(|_| "invalid WordPiece tokenizer.json format")?;
        if !parsed.model.model_type.eq_ignore_ascii_case("WordPiece") {
            return Err("unsupported tokenizer model type (expected WordPiece)");
        }
        let vocab_len = parsed.model.vocab.len();
        if !(4..=MAX_VOCAB_SIZE).contains(&vocab_len) {
            return Err("WordPiece vocabulary size out of valid bounds");
        }
        if parsed.model.continuing_subword_prefix.is_empty() {
            return Err("continuing_subword_prefix must not be empty");
        }
        if parsed.model.max_input_chars_per_word == 0 || parsed.model.max_input_chars_per_word > 512
        {
            return Err("max_input_chars_per_word out of bounds");
        }

        let mut ids = vec![false; vocab_len];
        for (tok, &id) in &parsed.model.vocab {
            let seen = ids
                .get_mut(id as usize)
                .ok_or("non-contiguous WordPiece vocabulary")?;
            if *seen || tok.is_empty() {
                return Err("duplicate WordPiece id or empty token");
            }
            *seen = true;
        }
        let unk_id = i64::from(
            *parsed
                .model
                .vocab
                .get(&parsed.model.unk_token)
                .ok_or("WordPiece vocabulary missing unk_token")?,
        );
        let pad_id = i64::from(
            *parsed
                .model
                .vocab
                .get("[PAD]")
                .or_else(|| parsed.model.vocab.get("<pad>"))
                .ok_or("WordPiece vocabulary missing [PAD] token")?,
        );
        let cls_id = i64::from(
            *parsed
                .model
                .vocab
                .get("[CLS]")
                .or_else(|| parsed.model.vocab.get("<s>"))
                .ok_or("WordPiece vocabulary missing [CLS] token")?,
        );
        let sep_id = i64::from(
            *parsed
                .model
                .vocab
                .get("[SEP]")
                .or_else(|| parsed.model.vocab.get("</s>"))
                .ok_or("WordPiece vocabulary missing [SEP] token")?,
        );
        let lowercase = parsed.normalizer.is_some_and(|n| n.lowercase);
        let prefix = parsed.model.continuing_subword_prefix.as_str();

        let init_trie = ByteTrie::from_entries(
            parsed
                .model
                .vocab
                .iter()
                .map(|(tok, &id)| (tok.as_bytes(), i64::from(id))),
        );
        let cont_trie =
            ByteTrie::from_entries(parsed.model.vocab.iter().filter_map(|(tok, &id)| {
                tok.strip_prefix(prefix)
                    .filter(|piece| !piece.is_empty())
                    .map(|piece| (piece.as_bytes(), i64::from(id)))
            }));

        Ok(Self {
            init_trie,
            cont_trie,
            vocab_size: vocab_len,
            pad_id,
            unk_id,
            cls_id,
            sep_id,
            max_chars_per_word: parsed.model.max_input_chars_per_word,
            lowercase,
        })
    }

    /// Serializes a vocabulary mapping into HuggingFace `tokenizer.json` format.
    pub fn to_json_string(
        vocab_ordered: &[String],
        lowercase: bool,
    ) -> Result<String, &'static str> {
        let mut vocab = BTreeMap::new();
        for (idx, tok) in vocab_ordered.iter().enumerate() {
            let id = u32::try_from(idx).map_err(|_| "vocab size overflow")?;
            vocab.insert(tok.clone(), id);
        }
        let doc = HfTokenizerJsonSer {
            normalizer: Some(HfNormalizer { lowercase }),
            model: HfWordPieceModelSer {
                model_type: "WordPiece".to_owned(),
                unk_token: "[UNK]".to_owned(),
                continuing_subword_prefix: "##".to_owned(),
                max_input_chars_per_word: 100,
                vocab,
            },
        };
        serde_json::to_string_pretty(&doc).map_err(|_| "failed to serialize tokenizer.json")
    }

    pub const fn vocab_size(&self) -> usize {
        self.vocab_size
    }

    pub const fn pad_id(&self) -> i64 {
        self.pad_id
    }

    pub const fn unk_id(&self) -> i64 {
        self.unk_id
    }

    pub const fn cls_id(&self) -> i64 {
        self.cls_id
    }

    pub const fn sep_id(&self) -> i64 {
        self.sep_id
    }

    /// Tokenizes `text` into WordPiece subwords with guaranteed-valid UTF-8 byte spans.
    pub fn tokenize(&self, text: &str) -> Vec<SubwordToken> {
        self.pieces(text, usize::MAX).collect()
    }

    /// Keep only one word of lookahead, even for megabytes of dense punctuation.
    pub(super) fn pieces<'a>(&'a self, text: &'a str, window: usize) -> PiecesIter<'a> {
        self.pieces_range(text, 0, text.len(), window)
    }

    /// Tokenizes `&text[start..end]` while emitting original byte offsets in `text`.
    pub(super) fn pieces_range<'a>(
        &'a self,
        text: &'a str,
        start: usize,
        end: usize,
        window: usize,
    ) -> PiecesIter<'a> {
        PiecesIter {
            tok: self,
            text: &text[start..end],
            base_offset: start,
            pos: 0,
            word_idx: 0,
            window,
            buf: Vec::with_capacity(16),
            buf_pos: 0,
        }
    }

    /// Encodes a single pre-tokenized word directly into `out` without per-word heap allocations
    /// on the fast path (cased UTF-8 or ASCII uncased).
    fn encode_word_into(
        &self,
        word: &str,
        start: usize,
        end: usize,
        word_idx: usize,
        window: usize,
        out: &mut Vec<SubwordToken>,
    ) {
        let base_len = out.len();
        let push_unk = |out: &mut Vec<SubwordToken>| {
            out.truncate(base_len);
            out.push(SubwordToken {
                id: self.unk_id,
                word_idx,
                byte_start: start,
                byte_end: end,
                is_continuation: false,
            });
        };

        let is_ascii = word.is_ascii();
        if is_ascii {
            if word.len() > self.max_chars_per_word {
                push_unk(out);
                return;
            }
        } else if word.len() > self.max_chars_per_word
            && word.chars().nth(self.max_chars_per_word).is_some()
        {
            push_unk(out);
            return;
        }

        // Fast path: 1:1 byte offset correspondence (all cased models + all ASCII words).
        if !self.lowercase || is_ascii {
            let mut ascii_lower = [0u8; 512];
            let bytes: &[u8] = if self.lowercase {
                let dst = &mut ascii_lower[..word.len()];
                for (d, &b) in dst.iter_mut().zip(word.as_bytes()) {
                    *d = b.to_ascii_lowercase();
                }
                dst
            } else {
                word.as_bytes()
            };
            let mut from = 0usize;
            while from < bytes.len() {
                if out.len() - base_len == window {
                    push_unk(out);
                    return;
                }
                let trie = if from == 0 {
                    &self.init_trie
                } else {
                    &self.cont_trie
                };
                let Some((to, id)) = trie.longest_match(bytes, from) else {
                    push_unk(out);
                    return;
                };
                out.push(SubwordToken {
                    id,
                    word_idx,
                    byte_start: start + from,
                    byte_end: start + to,
                    is_continuation: from != 0,
                });
                from = to;
            }
            return;
        }

        // Slow path: lowercase + non-ASCII (preserves original UTF-8 byte spans even if
        // lowercasing changes UTF-8 byte length, e.g. Turkish dotted İ).
        let mut lower = Zeroizing::new(String::with_capacity(word.len()));
        let mut orig_offsets = Vec::with_capacity(word.len() + 1);
        let mut low_offsets = Vec::with_capacity(word.len() + 1);
        for (i, ch) in word.char_indices() {
            orig_offsets.push(i);
            low_offsets.push(lower.len());
            lower.extend(ch.to_lowercase());
        }
        orig_offsets.push(word.len());
        low_offsets.push(lower.len());

        let lookup = lower.as_bytes();
        let mut from_char = 0usize;
        while from_char + 1 < low_offsets.len() {
            if out.len() - base_len == window {
                push_unk(out);
                return;
            }
            let trie = if from_char == 0 {
                &self.init_trie
            } else {
                &self.cont_trie
            };
            let from_low = low_offsets[from_char];
            let Some((to_low, id)) = trie.longest_match(lookup, from_low) else {
                push_unk(out);
                return;
            };
            // Match must end on an original character boundary (never splitting a multi-char
            // expansion). If the longest match lands mid-expansion, back off char-by-char.
            let to_char = match low_offsets[from_char + 1..].binary_search(&to_low) {
                Ok(rel) => from_char + 1 + rel,
                Err(_) => {
                    // Rare: lowercased expansion partially matched inside trie.
                    let mut chosen = None;
                    for cand in (from_char + 1..low_offsets.len()).rev() {
                        if let Some((matched, mid)) =
                            trie.longest_match(&lookup[..low_offsets[cand]], from_low)
                        {
                            if matched == low_offsets[cand] {
                                chosen = Some((cand, mid));
                                break;
                            }
                        }
                    }
                    let Some((cand, mid)) = chosen else {
                        push_unk(out);
                        return;
                    };
                    out.push(SubwordToken {
                        id: mid,
                        word_idx,
                        byte_start: start + orig_offsets[from_char],
                        byte_end: start + orig_offsets[cand],
                        is_continuation: from_char != 0,
                    });
                    from_char = cand;
                    continue;
                }
            };
            out.push(SubwordToken {
                id,
                word_idx,
                byte_start: start + orig_offsets[from_char],
                byte_end: start + orig_offsets[to_char],
                is_continuation: from_char != 0,
            });
            from_char = to_char;
        }
    }
}

/// Zero-per-word-allocation WordPiece subword iterator.
pub(super) struct PiecesIter<'a> {
    tok: &'a WordPieceTokenizer,
    text: &'a str,
    base_offset: usize,
    pos: usize,
    word_idx: usize,
    window: usize,
    buf: Vec<SubwordToken>,
    buf_pos: usize,
}

impl Iterator for PiecesIter<'_> {
    type Item = SubwordToken;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.buf_pos < self.buf.len() {
            let item = self.buf[self.buf_pos].clone();
            self.buf_pos += 1;
            return Some(item);
        }
        let (start, end) = next_word_span(self.text, &mut self.pos)?;
        let word_idx = self.word_idx;
        self.word_idx += 1;
        self.buf.clear();
        self.buf_pos = 0;
        self.tok.encode_word_into(
            &self.text[start..end],
            self.base_offset + start,
            self.base_offset + end,
            word_idx,
            self.window,
            &mut self.buf,
        );
        if self.buf.is_empty() {
            return None;
        }
        let item = self.buf[0].clone();
        self.buf_pos = 1;
        Some(item)
    }
}

/// ASCII byte classification table for `pre_tokenize`:
/// `0` = whitespace or control, `1` = BERT punctuation, `2` = word byte.
const ASCII_CLASS: [u8; 128] = {
    let mut t = [2u8; 128];
    let mut i = 0usize;
    while i < 128 {
        let b = i as u8;
        if b <= 0x20 || b == 0x7f {
            t[i] = 0;
        } else if b.is_ascii_punctuation() {
            t[i] = 1;
        }
        i += 1;
    }
    t
};

#[inline]
fn is_bert_punctuation(ch: char) -> bool {
    if ch.is_ascii_punctuation() {
        return true;
    }
    matches!(
        ch,
        '–' | '—'
            | '―'
            | '„'
            | '“'
            | '”'
            | '‚'
            | '‘'
            | '’'
            | '«'
            | '»'
            | '•'
            | '·'
            | '…'
            | '§'
    )
}

#[inline]
fn next_word_span(text: &str, pos: &mut usize) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = *pos;

    // Skip whitespace and control characters.
    let first_is_punct = loop {
        if i >= len {
            *pos = len;
            return None;
        }
        let b = bytes[i];
        if b < 128 {
            match ASCII_CLASS[usize::from(b)] {
                0 => i += 1,
                1 => break true,
                _ => break false,
            }
        } else {
            let ch = text[i..].chars().next()?;
            if ch.is_whitespace() || ch.is_control() {
                i += ch.len_utf8();
            } else {
                break is_bert_punctuation(ch);
            }
        }
    };

    let start = i;
    if first_is_punct {
        let b = bytes[i];
        i += if b < 128 {
            1
        } else {
            text[i..].chars().next()?.len_utf8()
        };
        *pos = i;
        return Some((start, i));
    }

    // Consume contiguous non-whitespace, non-control, non-punctuation characters.
    while i < len {
        let b = bytes[i];
        if b < 128 {
            if ASCII_CLASS[usize::from(b)] == 2 {
                i += 1;
            } else {
                break;
            }
        } else {
            let Some(ch) = text[i..].chars().next() else {
                break;
            };
            if ch.is_whitespace() || ch.is_control() || is_bert_punctuation(ch) {
                break;
            }
            i += ch.len_utf8();
        }
    }
    *pos = i;
    Some((start, i))
}

/// Splits `text` on whitespace and isolates punctuation characters, preserving exact UTF-8 byte spans.
#[cfg(test)]
pub(crate) fn pre_tokenize(text: &str) -> impl Iterator<Item = (usize, usize)> + '_ {
    let mut pos = 0usize;
    std::iter::from_fn(move || next_word_span(text, &mut pos))
}
