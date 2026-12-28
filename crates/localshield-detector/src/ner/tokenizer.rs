//! HuggingFace-compatible WordPiece tokenizer with exact UTF-8 byte-offset tracking.

use std::collections::{BTreeMap, HashMap};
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

#[derive(Debug, Deserialize, Serialize)]
struct HfTokenizerJson {
    #[serde(default)]
    normalizer: Option<HfNormalizer>,
    model: HfWordPieceModel,
}

#[derive(Debug, Deserialize, Serialize)]
struct HfNormalizer {
    #[serde(default)]
    lowercase: bool,
}

#[derive(Debug, Deserialize, Serialize)]
struct HfWordPieceModel {
    #[serde(rename = "type", default = "default_model_type")]
    model_type: String,
    #[serde(default = "default_unk")]
    unk_token: String,
    #[serde(default = "default_prefix")]
    continuing_subword_prefix: String,
    #[serde(default = "default_max_chars")]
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

/// Validated WordPiece tokenizer loaded from a HuggingFace `tokenizer.json`.
#[derive(Clone)]
pub struct WordPieceTokenizer {
    vocab: HashMap<String, i64>,
    vocab_size: usize,
    pad_id: i64,
    unk_id: i64,
    cls_id: i64,
    sep_id: i64,
    continuation: HashMap<String, i64>,
    max_piece_chars: usize,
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
        let parsed: HfTokenizerJson =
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
        let mut vocab = HashMap::with_capacity(vocab_len);
        let mut continuation = HashMap::new();
        let mut max_piece_chars = 0;
        for (tok, id) in parsed.model.vocab {
            let seen = ids
                .get_mut(id as usize)
                .ok_or("non-contiguous WordPiece vocabulary")?;
            if *seen || tok.is_empty() {
                return Err("duplicate WordPiece id or empty token");
            }
            *seen = true;
            max_piece_chars = max_piece_chars.max(tok.chars().count());
            if let Some(piece) = tok.strip_prefix(&parsed.model.continuing_subword_prefix) {
                continuation.insert(piece.to_owned(), i64::from(id));
            }
            vocab.insert(tok, i64::from(id));
        }
        let unk_id = *vocab
            .get(&parsed.model.unk_token)
            .ok_or("WordPiece vocabulary missing unk_token")?;
        let pad_id = *vocab
            .get("[PAD]")
            .or_else(|| vocab.get("<pad>"))
            .ok_or("WordPiece vocabulary missing [PAD] token")?;
        let cls_id = *vocab
            .get("[CLS]")
            .or_else(|| vocab.get("<s>"))
            .ok_or("WordPiece vocabulary missing [CLS] token")?;
        let sep_id = *vocab
            .get("[SEP]")
            .or_else(|| vocab.get("</s>"))
            .ok_or("WordPiece vocabulary missing [SEP] token")?;
        let lowercase = parsed.normalizer.is_some_and(|n| n.lowercase);

        Ok(Self {
            vocab,
            vocab_size: vocab_len,
            pad_id,
            unk_id,
            cls_id,
            sep_id,
            continuation,
            max_piece_chars,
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
        let doc = HfTokenizerJson {
            normalizer: Some(HfNormalizer { lowercase }),
            model: HfWordPieceModel {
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
    pub(super) fn pieces<'a>(
        &'a self,
        text: &'a str,
        window: usize,
    ) -> impl Iterator<Item = SubwordToken> + 'a {
        pre_tokenize(text)
            .enumerate()
            .flat_map(move |(word_idx, (start, end))| {
                let word = &text[start..end];
                let unknown = || {
                    vec![SubwordToken {
                        id: self.unk_id,
                        word_idx,
                        byte_start: start,
                        byte_end: end,
                        is_continuation: false,
                    }]
                };
                if word.len() > self.max_chars_per_word
                    && word.chars().nth(self.max_chars_per_word).is_some()
                {
                    return unknown();
                }
                // Greedy WordPiece tries the entire word first. For an
                // exact match we need neither an offset table nor a copy.
                if !self.lowercase && window > 0 && word.len() <= self.max_piece_chars {
                    if let Some(&id) = self.vocab.get(word) {
                        return vec![SubwordToken {
                            id,
                            word_idx,
                            byte_start: start,
                            byte_end: end,
                            is_continuation: false,
                        }];
                    }
                }

                // Preserve original byte offsets even when lowercasing expands a character.
                let mut lower = Zeroizing::new(String::new());
                let mut offsets = Vec::with_capacity(word.len() + 1);
                for (i, ch) in word.char_indices() {
                    offsets.push((i, if self.lowercase { lower.len() } else { i }));
                    if self.lowercase {
                        lower.extend(ch.to_lowercase());
                    }
                }
                let lookup = if self.lowercase { lower.as_str() } else { word };
                offsets.push((word.len(), lookup.len()));
                let mut out = Vec::new();
                let mut from = 0;
                while from + 1 < offsets.len() {
                    if out.len() == window {
                        // WordPiece cannot split one word across two inference windows.
                        return unknown();
                    }
                    let vocab = if from == 0 {
                        &self.vocab
                    } else {
                        &self.continuation
                    };
                    let limit = (from + self.max_piece_chars).min(offsets.len() - 1);
                    let found = (from + 1..=limit).rev().find_map(|to| {
                        let piece = &lookup[offsets[from].1..offsets[to].1];
                        vocab.get(piece).map(|&id| (to, id))
                    });
                    let Some((to, id)) = found else {
                        return unknown();
                    };
                    out.push(SubwordToken {
                        id,
                        word_idx,
                        byte_start: start + offsets[from].0,
                        byte_end: start + offsets[to].0,
                        is_continuation: from != 0,
                    });
                    from = to;
                }
                out
            })
    }
}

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

/// Splits `text` on whitespace and isolates punctuation characters, preserving exact UTF-8 byte spans.
pub(crate) fn pre_tokenize(text: &str) -> impl Iterator<Item = (usize, usize)> + '_ {
    let mut chars = text.char_indices().peekable();
    std::iter::from_fn(move || {
        let (start, first) = chars.find(|(_, ch)| !ch.is_whitespace() && !ch.is_control())?;
        if !is_bert_punctuation(first) {
            while chars
                .next_if(|(_, ch)| {
                    !ch.is_whitespace() && !ch.is_control() && !is_bert_punctuation(*ch)
                })
                .is_some()
            {}
        }
        Some((start, chars.peek().map_or(text.len(), |&(i, _)| i)))
    })
}
