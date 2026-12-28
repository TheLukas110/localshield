//! Stage 2 CPU-only ONNX Named Entity Recognition (`PERSON`, `KUNDE`, `ADRESSE`).
//!
//! Features (`HANDOFF.md` §2, §4.3 Stufe 2, §5 ADR-004, §6 P2.2, §7):
//! * CPU ONNX Runtime via `ort` executing quantized INT8/UINT8 token-classification
//!   `ModelProto` graphs offline with zero GPU and zero network access.
//! * Mandatory constant-time SHA-256 integrity verification before parsing any `.onnx` bytes.
//! * Optional disable flag (`NerMode::Disabled` / `Stage2NerDetector::disabled()`) for
//!   ultra-low-latency Stage-1-only mode.
//! * Multi-layer Code-Awareness filter preventing false positives on programming
//!   identifiers, code syntax, ADR-003 `<TYPE_N>` placeholders and tech-ecosystem names.

pub mod code_awareness;
mod export;
mod native;
mod onnx;
mod phrases;
mod proto;
pub mod sha256;
pub mod tokenizer;
mod values;
pub use values::{is_address_key, is_contact_key, is_ui_kind, is_ui_label};

#[cfg(test)]
pub(crate) mod model_builder;

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use localshield_core::{
    Confidence, Detector, DetectorError, DetectorStage, EntityType, Finding, RuleId, ScanInput,
    SensitiveString, Span, validate_findings,
};
use sha2::{Digest, Sha256};

use self::code_awareness::{
    CodeContext, collapse_whitespace, default_ner_tech_allowlist, is_valid_ner_candidate,
};
use self::proto::MAX_ONNX_MODEL_BYTES;
use self::sha256::{bytes_to_hex, verify_sha256};
use self::tokenizer::{SubwordToken, WordPieceTokenizer};
use ort::session::Session;
use zeroize::{Zeroize, Zeroizing};

type WorkerResults<T> = Vec<Vec<(usize, Result<T, DetectorError>)>>;
type WindowMiss = (usize, Zeroizing<Vec<i64>>, Option<[u8; 32]>);

const ID: &str = "stage2.ner";
const MAX_TOKENIZER_BYTES: usize = 32 * 1024 * 1024;
const MAX_SCAN_INPUT_BYTES: usize = 8 * 1024 * 1024;

/// Embedded INT8-quantized multilingual (DE/EN) ONNX `ModelProto` bytes.
const BUNDLED_ONNX_BYTES: &[u8] = include_bytes!("../../assets/multilingual_ner_int8.pb");

/// Embedded HuggingFace-format WordPiece `tokenizer.json` for the bundled ONNX model.
const BUNDLED_TOKENIZER_JSON: &str = include_str!("../../assets/multilingual_ner_tokenizer.json");

const BUNDLED_TOKENIZER_SHA256: &str =
    "e03fcc80ae8bfd8d78f58ea54dec4533ca24e1029c064778ba9471dc2391de85";

/// Expected SHA-256 hex digest of the bundled INT8 ONNX NER model.
pub const BUNDLED_NER_MODEL_SHA256: &str =
    "a0334caaf86dd582e15bb6890ebefa248d3775d10e4b5672ae8df589760ddfcf";

/// Operating mode of the Stage 2 CPU ONNX NER engine.
#[derive(Clone, PartialEq, Eq, Default)]
pub enum NerMode {
    /// Use the bundled INT8-quantized multilingual (DE/EN) ONNX model.
    #[default]
    Bundled,
    /// Disable Stage 2 NER (ultra-low-latency Stage-1-only mode).
    Disabled,
    /// Load a custom local `.onnx` model and `tokenizer.json` verified by SHA-256.
    CustomFile {
        /// Path to the local `.onnx` model file.
        model_path: PathBuf,
        /// Path to the local HuggingFace `tokenizer.json` file.
        tokenizer_path: PathBuf,
        /// Mandatory 64-character hexadecimal SHA-256 digest of `model_path`.
        expected_sha256: String,
    },
}

impl fmt::Debug for NerMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Bundled => "Bundled",
            Self::Disabled => "Disabled",
            Self::CustomFile { .. } => "CustomFile(..)",
        })
    }
}

/// Configuration for [`Stage2NerDetector`].
#[derive(Clone, PartialEq, Eq)]
pub struct NerConfig {
    /// Model loading or disable mode.
    pub mode: NerMode,
    /// Minimum Stage 2 confidence in prose/structured text (default: `0.58` / `5_800 bp`).
    pub min_confidence: Confidence,
    /// Stricter minimum Stage 2 confidence inside code comments/strings (default: `0.80` / `8_000 bp`).
    pub min_code_confidence: Confidence,
    /// Maximum subword sequence length per ONNX inference window (`16..=1024`, default: `192`).
    pub max_seq_len: usize,
    /// Enable multi-layer Code-Awareness false-positive protection (default: `true`).
    pub code_awareness: bool,
    /// Case-insensitive developer/tech terms suppressed from NER redaction.
    pub tech_allowlist: BTreeSet<String>,
}

impl fmt::Debug for NerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NerConfig")
            .field("mode", &self.mode)
            .field("max_seq_len", &self.max_seq_len)
            .field("code_awareness", &self.code_awareness)
            .finish_non_exhaustive()
    }
}

impl Default for NerConfig {
    fn default() -> Self {
        Self {
            mode: NerMode::Bundled,
            // 5800 and 8000 are <= 10_000 so construction is infallible.
            min_confidence: Confidence::from_basis_points(5_800).unwrap_or(Confidence::CERTAIN),
            min_code_confidence: Confidence::from_basis_points(8_000)
                .unwrap_or(Confidence::CERTAIN),
            max_seq_len: 192,
            code_awareness: true,
            tech_allowlist: default_ner_tech_allowlist(),
        }
    }
}

impl NerConfig {
    /// Configuration with Stage 2 NER disabled (ultra-low-latency mode).
    pub fn disabled() -> Self {
        Self {
            mode: NerMode::Disabled,
            ..Self::default()
        }
    }

    /// Toggles Stage 2 NER on or off while preserving other settings.
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        if !enabled {
            self.mode = NerMode::Disabled;
        } else if self.mode == NerMode::Disabled {
            self.mode = NerMode::Bundled;
        }
        self
    }

    /// Configures a custom local `.onnx` model + `tokenizer.json` with mandatory SHA-256 check.
    pub fn custom_file(
        model_path: impl Into<PathBuf>,
        tokenizer_path: impl Into<PathBuf>,
        expected_sha256: impl Into<String>,
    ) -> Self {
        Self {
            mode: NerMode::CustomFile {
                model_path: model_path.into(),
                tokenizer_path: tokenizer_path.into(),
                expected_sha256: expected_sha256.into(),
            },
            ..Self::default()
        }
    }

    /// Sets the minimum confidence threshold for prose/structured text.
    pub const fn with_min_confidence(mut self, confidence: Confidence) -> Self {
        self.min_confidence = confidence;
        self
    }

    /// Sets the minimum confidence threshold for code comments and string literals.
    pub const fn with_min_code_confidence(mut self, confidence: Confidence) -> Self {
        self.min_code_confidence = confidence;
        self
    }

    /// Sets the maximum token window length (`16..=1024`).
    pub const fn with_max_seq_len(mut self, max_seq_len: usize) -> Self {
        self.max_seq_len = max_seq_len;
        self
    }

    /// Enables or disables the multi-layer Code-Awareness filter.
    pub const fn with_code_awareness(mut self, enabled: bool) -> Self {
        self.code_awareness = enabled;
        self
    }

    /// Adds a custom term to the NER tech-ecosystem allowlist.
    pub fn with_tech_allowlist_term(mut self, term: impl Into<String>) -> Self {
        let t = term.into();
        let trimmed = t.trim();
        if !trimmed.is_empty() {
            self.tech_allowlist.insert(trimmed.to_lowercase());
        }
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum BioLabel {
    Outside,
    Begin(EntityType),
    Inside(EntityType),
}

enum InferenceBackend {
    Bundled(Arc<native::BundledModel>),
    Onnx(Session),
}

struct LoadedModel {
    cache: crate::cache::ScanCache,
    backend: InferenceBackend,
    tokenizer: Arc<WordPieceTokenizer>,
    labels: Vec<BioLabel>,
    verified_sha256: String,
}

/// Stage 2 CPU-only ONNX Named Entity Recognition detector (`localshield_core::Detector`).
pub struct Stage2NerDetector {
    model: Option<LoadedModel>,
    config: NerConfig,
    tech_allowlist_lower: BTreeSet<String>,
}

impl fmt::Debug for Stage2NerDetector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Stage2NerDetector")
            .field("enabled", &self.model.is_some())
            .field(
                "model_sha256",
                &self.model.as_ref().map(|m| m.verified_sha256.as_str()),
            )
            .field("max_seq_len", &self.config.max_seq_len)
            .field("code_awareness", &self.config.code_awareness)
            .finish()
    }
}

impl Stage2NerDetector {
    /// Loads the bundled INT8-quantized multilingual ONNX NER model, verifying its SHA-256 digest.
    pub fn bundled() -> Result<Self, DetectorError> {
        Self::new(NerConfig::default())
    }

    /// Constructs a disabled Stage 2 detector for ultra-low-latency Stage-1-only mode.
    pub fn disabled() -> Self {
        Self {
            model: None,
            config: NerConfig::disabled(),
            tech_allowlist_lower: BTreeSet::new(),
        }
    }

    /// Constructs a [`Stage2NerDetector`] from `config` (fail-closed on any integrity or ONNX error).
    pub fn new(config: NerConfig) -> Result<Self, DetectorError> {
        validate_config(&config)?;
        match &config.mode {
            NerMode::Disabled => Ok(Self {
                model: None,
                tech_allowlist_lower: normalize_allowlist(&config.tech_allowlist),
                config,
            }),
            NerMode::Bundled => Self::from_onnx_bytes(
                BUNDLED_ONNX_BYTES,
                BUNDLED_TOKENIZER_JSON,
                BUNDLED_NER_MODEL_SHA256,
                config,
            ),
            NerMode::CustomFile {
                model_path,
                tokenizer_path,
                expected_sha256,
            } => {
                let mp = model_path.clone();
                let tp = tokenizer_path.clone();
                let sha = expected_sha256.clone();
                Self::from_onnx_file(&mp, &tp, &sha, config)
            }
        }
    }

    /// Loads an ONNX NER model and WordPiece `tokenizer.json` from local files,
    /// enforcing SHA-256 verification before protobuf parsing.
    pub fn from_onnx_file(
        model_path: &Path,
        tokenizer_path: &Path,
        expected_sha256: &str,
        config: NerConfig,
    ) -> Result<Self, DetectorError> {
        validate_config(&config)?;
        let onnx_bytes = read_bounded_file(
            model_path,
            MAX_ONNX_MODEL_BYTES,
            "cannot open or read ONNX model file",
            "ONNX model file exceeds 300 MiB size limit",
        )?;
        let tok_bytes = read_bounded_file(
            tokenizer_path,
            MAX_TOKENIZER_BYTES,
            "cannot open or read WordPiece tokenizer.json file",
            "tokenizer.json exceeds maximum size limit",
        )?;
        let tok_str = std::str::from_utf8(&tok_bytes)
            .map_err(|_| unavailable("tokenizer.json is not valid UTF-8"))?;
        Self::from_onnx_bytes(&onnx_bytes, tok_str, expected_sha256, config)
    }

    /// Loads an ONNX NER model and WordPiece `tokenizer.json` from memory buffers,
    /// verifying `expected_sha256` in constant time prior to parsing `onnx_bytes`.
    pub fn from_onnx_bytes(
        onnx_bytes: &[u8],
        tokenizer_json: &str,
        expected_sha256: &str,
        config: NerConfig,
    ) -> Result<Self, DetectorError> {
        validate_config(&config)?;
        if tokenizer_json.len() > MAX_TOKENIZER_BYTES || onnx_bytes.len() > MAX_ONNX_MODEL_BYTES {
            return Err(unavailable("NER asset exceeds size limit"));
        }
        let digest = verify_sha256(onnx_bytes, expected_sha256).map_err(unavailable)?;
        let verified_sha256 = bytes_to_hex(&digest);

        let is_bundled = verified_sha256 == BUNDLED_NER_MODEL_SHA256;
        if is_bundled {
            verify_sha256(tokenizer_json.as_bytes(), BUNDLED_TOKENIZER_SHA256)
                .map_err(|_| unavailable("WordPiece tokenizer SHA-256 integrity check failed"))?;
        }
        let tokenizer = if is_bundled {
            static BUNDLED_TOK: OnceLock<Arc<WordPieceTokenizer>> = OnceLock::new();
            if let Some(tok) = BUNDLED_TOK.get() {
                Arc::clone(tok)
            } else {
                let parsed = Arc::new(
                    WordPieceTokenizer::from_json_str(tokenizer_json).map_err(unavailable)?,
                );
                let _ = BUNDLED_TOK.set(Arc::clone(&parsed));
                parsed
            }
        } else {
            Arc::new(WordPieceTokenizer::from_json_str(tokenizer_json).map_err(unavailable)?)
        };
        let metadata = proto::preflight(onnx_bytes).map_err(unavailable)?;
        let labels = parse_id2label(metadata)?;
        let backend = if is_bundled {
            InferenceBackend::Bundled(native::load_verified_bundled(onnx_bytes)?)
        } else {
            InferenceBackend::Onnx(onnx::load(onnx_bytes)?)
        };

        // Dry-run a 2-token `[CLS], [SEP]` probe at load time to verify graph/shape health fail-closed.
        let loaded = LoadedModel {
            cache: crate::cache::ScanCache::default(),
            backend,
            tokenizer,
            labels,
            verified_sha256,
        };
        let probe_ids = [loaded.tokenizer.cls_id(), loaded.tokenizer.sep_id()];
        let mut scratch = native::Scratch::default();
        let probe_logits = run_model_chunk(&loaded, &probe_ids, &mut scratch).map_err(|_| {
            unavailable("ONNX NER graph failed startup dry-run shape/logit verification")
        })?;
        if probe_logits.len() != probe_ids.len() * loaded.labels.len() {
            return Err(unavailable(
                "ONNX NER output logit dimension does not match id2label count",
            ));
        }

        let tech_allowlist_lower = normalize_allowlist(&config.tech_allowlist);
        Ok(Self {
            model: Some(loaded),
            config,
            tech_allowlist_lower,
        })
    }

    /// Returns `true` when Stage 2 ONNX NER is active.
    pub const fn is_enabled(&self) -> bool {
        self.model.is_some()
    }

    /// Returns the verified 64-character lowercase SHA-256 hex digest of the loaded ONNX model.
    pub fn model_sha256(&self) -> Option<&str> {
        self.model.as_ref().map(|m| m.verified_sha256.as_str())
    }

    /// Prewarms the bundled batched ORT runtime and serialized dynamic-batch graph so
    /// multi-file scan waves do not stall on initialization on the critical path.
    pub fn prewarm_scan_backend(&self) -> Result<(), DetectorError> {
        if let Some(loaded) = &self.model {
            if let InferenceBackend::Bundled(bm) = &loaded.backend {
                bm.prewarm_batched_ort()?;
            }
        }
        Ok(())
    }

    /// Runs Stage 2 NER using an ephemeral, scan-scoped RAM-only [`ScanNerCache`]
    /// to reuse deterministic bundled-model predictions across identical windows
    /// within a single CLI scan.
    pub fn detect_with_scan_cache(
        &self,
        input: &ScanInput<'_>,
        cache: &ScanNerCache,
    ) -> Result<Vec<Finding>, DetectorError> {
        self.detect_impl(input, &|| Ok(()), Some(cache))
    }

    /// Runs Stage 2 NER across a wave of inputs using an ephemeral scan-scoped RAM cache.
    ///
    /// For the bundled model under `code_awareness`, candidate windows across the entire
    /// wave are deduplicated once before batched inference and length-sorted globally into
    /// L2-cache-friendly mini-batches. This eliminates cross-thread duplicate work on
    /// repeated templates and pools small files into full SIMD batches while producing
    /// identical per-file findings.
    pub fn detect_batch_with_scan_cache(
        &self,
        inputs: &[ScanInput<'_>],
        cache: &ScanNerCache,
        workers: usize,
    ) -> Result<Vec<Vec<Finding>>, DetectorError> {
        if inputs.is_empty() {
            return Ok(Vec::new());
        }
        let Some(loaded) = &self.model else {
            return Ok(vec![Vec::new(); inputs.len()]);
        };
        let bundled_bm = match &loaded.backend {
            InferenceBackend::Bundled(bm)
                if self.config.code_awareness && self.config.mode == NerMode::Bundled =>
            {
                Some(bm)
            }
            _ => None,
        };
        let Some(bm) = bundled_bm else {
            let mut out = Vec::with_capacity(inputs.len());
            for input in inputs {
                out.push(self.detect_impl(input, &|| Ok(()), Some(cache))?);
            }
            return Ok(out);
        };

        let workers = workers.max(1).min(inputs.len());
        let max_subwords = self.config.max_seq_len - 2;
        enum PrepSlot {
            Cached(CachedWindowPreds),
            Miss(usize),
        }

        struct LocalMiss {
            chunk_idx: usize,
            key: [u8; 32],
            ids: Zeroizing<Vec<i64>>,
        }

        struct FilePrep {
            code_ctx: CodeContext,
            chunks: Vec<Vec<SubwordToken>>,
            slots: Vec<PrepSlot>,
            misses: Vec<LocalMiss>,
        }

        // Phase 1: Parallel CodeContext analysis, candidate slicing, tokenization, and cache lookup.
        // Schedule the longest inputs first. Results and errors are still
        // collected in input order, including when a worker fails.
        let mut schedule: Vec<_> = (0..inputs.len()).collect();
        schedule.sort_unstable_by_key(|&fi| std::cmp::Reverse(inputs[fi].text.len()));
        let prep_idx = AtomicUsize::new(0);
        let prep_err = AtomicUsize::new(usize::MAX);
        let prep_batches: WorkerResults<Option<FilePrep>> = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers);
            for _ in 0..workers {
                handles.push(scope.spawn(|| {
                    let mut local = Vec::new();
                    let mut window = Vec::with_capacity(max_subwords + 1);
                    while let Some(&fi) = schedule.get(prep_idx.fetch_add(1, Ordering::Relaxed)) {
                        if fi > prep_err.load(Ordering::Relaxed) {
                            continue;
                        }
                        let input = &inputs[fi];
                        let res = (|| -> Result<Option<FilePrep>, DetectorError> {
                            if input.text.len() > MAX_SCAN_INPUT_BYTES {
                                return Err(failed("input exceeds 8 MiB Stage 2 NER scan limit"));
                            }
                            if input.text.trim().is_empty() {
                                return Ok(None);
                            }
                            let code_ctx = CodeContext::analyze(input.text, input.hint);
                            if code_ctx.syntax_only(0, input.text.len()) {
                                return Ok(None);
                            }
                            let slices =
                                code_ctx.candidate_slices(input.text, &self.tech_allowlist_lower);
                            let mut chunks: Vec<Vec<SubwordToken>> =
                                Vec::with_capacity(slices.len());
                            for (slice_start, slice_end) in slices {
                                let mut tokens = loaded.tokenizer.pieces_range(
                                    input.text,
                                    slice_start,
                                    slice_end,
                                    max_subwords,
                                );
                                window.clear();
                                loop {
                                    let remaining = max_subwords + 1 - window.len();
                                    window.extend(tokens.by_ref().take(remaining));
                                    if window.is_empty() {
                                        break;
                                    }
                                    let (end, advance) =
                                        window_boundary(&window, input.text, max_subwords)?;
                                    let chunk_sw = &window[..end];
                                    let chunk_start = chunk_sw[0].byte_start;
                                    let chunk_end = chunk_sw[end - 1].byte_end;
                                    if !code_ctx.syntax_only(chunk_start, chunk_end)
                                        && input.text[chunk_start..chunk_end]
                                            .contains(char::is_alphanumeric)
                                    {
                                        chunks.push(chunk_sw.to_vec());
                                    }
                                    window.drain(..advance);
                                }
                            }
                            let mut slots = Vec::with_capacity(chunks.len());
                            let mut local_dedup: HashMap<[u8; 32], usize> = HashMap::new();
                            let mut misses: Vec<LocalMiss> = Vec::new();
                            for (ci, chunk_sw) in chunks.iter().enumerate() {
                                let key = cache.key_for(chunk_sw);
                                if let Some(hit) = cache.get(&key) {
                                    slots.push(PrepSlot::Cached(hit));
                                    continue;
                                }
                                if let Some(&mi) = local_dedup.get(&key) {
                                    slots.push(PrepSlot::Miss(mi));
                                } else {
                                    let mut ids_vec = Vec::with_capacity(chunk_sw.len() + 2);
                                    ids_vec.push(loaded.tokenizer.cls_id());
                                    ids_vec.extend(chunk_sw.iter().map(|sw| sw.id));
                                    ids_vec.push(loaded.tokenizer.sep_id());
                                    let mi = misses.len();
                                    local_dedup.insert(key, mi);
                                    misses.push(LocalMiss {
                                        chunk_idx: ci,
                                        key,
                                        ids: Zeroizing::new(ids_vec),
                                    });
                                    slots.push(PrepSlot::Miss(mi));
                                }
                            }
                            Ok(Some(FilePrep {
                                code_ctx,
                                chunks,
                                slots,
                                misses,
                            }))
                        })();
                        if res.is_err() {
                            prep_err.fetch_min(fi, Ordering::Relaxed);
                        }
                        local.push((fi, res));
                    }
                    local
                }));
            }
            handles
                .into_iter()
                .map(|h| {
                    h.join().unwrap_or_else(|_| {
                        vec![(0, Err(failed("worker panic during Stage 2 preparation")))]
                    })
                })
                .collect()
        });

        let mut preps: Vec<Option<FilePrep>> = (0..inputs.len()).map(|_| None).collect();
        let mut prep_ordered: Vec<Option<Result<Option<FilePrep>, DetectorError>>> =
            (0..inputs.len()).map(|_| None).collect();
        for batch in prep_batches {
            for (fi, res) in batch {
                if let Some(slot) = prep_ordered.get_mut(fi) {
                    if slot.as_ref().is_none_or(Result::is_ok) {
                        *slot = Some(res);
                    }
                }
            }
        }
        for (fi, slot) in prep_ordered.into_iter().enumerate() {
            match slot {
                Some(Ok(prep)) => preps[fi] = prep,
                Some(Err(err)) => return Err(err),
                None => return Err(failed("missing Stage 2 preparation result")),
            }
        }

        // Phase 2: Wave-wide deduplication by salted SHA-256 key and global length sort.
        struct GlobalMiss {
            file_idx: usize,
            chunk_idx: usize,
            key: [u8; 32],
            ids: Zeroizing<Vec<i64>>,
        }

        let mut wave_map: HashMap<[u8; 32], usize> = HashMap::new();
        let mut global_misses: Vec<GlobalMiss> = Vec::new();
        let mut local_to_global: Vec<Vec<usize>> = Vec::with_capacity(inputs.len());
        for (fi, prep_opt) in preps.iter_mut().enumerate() {
            let Some(prep) = prep_opt.as_mut() else {
                local_to_global.push(Vec::new());
                continue;
            };
            let mut map_vec = Vec::with_capacity(prep.misses.len());
            for miss in prep.misses.drain(..) {
                if let Some(&gid) = wave_map.get(&miss.key) {
                    map_vec.push(gid);
                } else {
                    let gid = global_misses.len();
                    wave_map.insert(miss.key, gid);
                    global_misses.push(GlobalMiss {
                        file_idx: fi,
                        chunk_idx: miss.chunk_idx,
                        key: miss.key,
                        ids: miss.ids,
                    });
                    map_vec.push(gid);
                }
            }
            local_to_global.push(map_vec);
        }
        for (mut k, _) in wave_map.drain() {
            k.zeroize();
        }
        // Phase 3: Parallel batched neural inference over unique wave misses.
        let mut global_results: Vec<CachedWindowPreds> =
            vec![CachedWindowPreds::AllOutside; global_misses.len()];
        let total_tokens: usize = global_misses.iter().map(|m| m.ids.len()).sum();
        if !global_misses.is_empty() {
            let use_batched =
                global_misses.len() >= 2 && (total_tokens >= 192 || bm.has_batched_session_ready());
            if use_batched {
                let mut order: Vec<usize> = (0..global_misses.len()).collect();
                order.sort_unstable_by_key(|&g| global_misses[g].ids.len());
                let sorted_lens: Vec<usize> =
                    order.iter().map(|&g| global_misses[g].ids.len()).collect();
                let batch_ranges = native::plan_mini_batches(&sorted_lens);
                let next_batch = AtomicUsize::new(0);
                let batch_workers = workers.min(batch_ranges.len());

                let infer_outs: Vec<Result<Vec<(usize, CachedWindowPreds)>, DetectorError>> =
                    std::thread::scope(|scope| {
                        let mut handles = Vec::with_capacity(batch_workers);
                        for _ in 0..batch_workers {
                            handles.push(scope.spawn(
                                || -> Result<Vec<(usize, CachedWindowPreds)>, DetectorError> {
                                    let mut local_res = Vec::new();
                                    loop {
                                        let bi = next_batch.fetch_add(1, Ordering::Relaxed);
                                        if bi >= batch_ranges.len() {
                                            break;
                                        }
                                        let (bs, be) = batch_ranges[batch_ranges.len() - 1 - bi];
                                        let group = &order[bs..be];
                                        let seq_refs: Vec<&[i64]> = group
                                            .iter()
                                            .map(|&g| global_misses[g].ids.as_slice())
                                            .collect();
                                        let batch_logits = bm.infer_batch_inner(&seq_refs)?;
                                        if batch_logits.len() != group.len() {
                                            return Err(failed("incomplete NER inference batch"));
                                        }
                                        for (&g, logits) in group.iter().zip(batch_logits) {
                                            let logits = Zeroizing::new(logits);
                                            let gm = &global_misses[g];
                                            let Some(prep) = preps[gm.file_idx].as_ref() else {
                                                return Err(failed(
                                                    "missing prepared file for wave chunk",
                                                ));
                                            };
                                            let compact = loaded.compact_word_predictions_inner(
                                                &prep.chunks[gm.chunk_idx],
                                                &logits,
                                            );
                                            cache.insert(gm.key, compact.clone());
                                            local_res.push((g, compact));
                                        }
                                    }
                                    Ok(local_res)
                                },
                            ));
                        }
                        handles
                            .into_iter()
                            .map(|h| {
                                h.join().unwrap_or_else(|_| {
                                    Err(failed("worker panic during Stage 2 batched inference"))
                                })
                            })
                            .collect()
                    });

                for part in infer_outs {
                    for (g, compact) in part? {
                        global_results[g] = compact;
                    }
                }
            } else {
                let mut scratch = native::Scratch::default();
                for (g, gm) in global_misses.iter().enumerate() {
                    let logits = Zeroizing::new(bm.infer(&gm.ids, &mut scratch)?);
                    let Some(prep) = preps[gm.file_idx].as_ref() else {
                        return Err(failed("missing prepared file for wave chunk"));
                    };
                    let compact =
                        loaded.compact_word_predictions(&prep.chunks[gm.chunk_idx], &logits);
                    cache.insert(gm.key, compact.clone());
                    global_results[g] = compact;
                }
            }
        }

        // Phase 4: Parallel entity decoding, structured value recovery, validation, and overlap resolution.
        let dec_idx = AtomicUsize::new(0);
        let dec_err = AtomicUsize::new(usize::MAX);
        let dec_batches: WorkerResults<Vec<Finding>> = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers);
            for _ in 0..workers {
                handles.push(scope.spawn(|| {
                    let mut local = Vec::new();
                    let mut scratch = native::Scratch::default();
                    while let Some(&fi) = schedule.get(dec_idx.fetch_add(1, Ordering::Relaxed)) {
                        if fi > dec_err.load(Ordering::Relaxed) {
                            continue;
                        }
                        let res = (|| -> Result<Vec<Finding>, DetectorError> {
                            let Some(prep) = preps[fi].as_ref() else {
                                return Ok(Vec::new());
                            };
                            let input = &inputs[fi];
                            let mut raw_findings = Vec::new();
                            for (ci, slot) in prep.slots.iter().enumerate() {
                                let compact = match slot {
                                    PrepSlot::Cached(c) => c,
                                    PrepSlot::Miss(mi) => &global_results[local_to_global[fi][*mi]],
                                };
                                if let Some(word_preds) =
                                    materialize_word_preds(&prep.chunks[ci], compact)?
                                {
                                    let chunk_findings = decode_chunk_entities(
                                        input.text,
                                        word_preds,
                                        &prep.code_ctx,
                                        &self.config,
                                        &self.tech_allowlist_lower,
                                    )?;
                                    raw_findings.extend(chunk_findings);
                                }
                            }
                            values::recover(
                                self,
                                loaded,
                                input.text,
                                &prep.code_ctx,
                                &mut raw_findings,
                                &mut scratch,
                                Some(cache),
                                &|| Ok(()),
                            )?;
                            validate_findings(self, input, &raw_findings)?;
                            super::resolve_overlaps(raw_findings)
                        })();
                        if res.is_err() {
                            dec_err.fetch_min(fi, Ordering::Relaxed);
                        }
                        local.push((fi, res));
                    }
                    local
                }));
            }
            handles
                .into_iter()
                .map(|h| {
                    h.join().unwrap_or_else(|_| {
                        vec![(0, Err(failed("worker panic during Stage 2 decoding")))]
                    })
                })
                .collect()
        });

        let mut ordered: Vec<Option<Result<Vec<Finding>, DetectorError>>> =
            (0..inputs.len()).map(|_| None).collect();
        for batch in dec_batches {
            for (fi, res) in batch {
                if let Some(slot) = ordered.get_mut(fi) {
                    if slot.as_ref().is_none_or(Result::is_ok) {
                        *slot = Some(res);
                    }
                }
            }
        }
        let mut results = Vec::with_capacity(inputs.len());
        for slot in ordered {
            match slot {
                Some(Ok(findings)) => results.push(findings),
                Some(Err(err)) => return Err(err),
                None => return Err(failed("missing Stage 2 decoding result")),
            }
        }
        Ok(results)
    }

    fn detect_impl(
        &self,
        input: &ScanInput<'_>,
        check: &dyn Fn() -> Result<(), DetectorError>,
        scan_cache: Option<&ScanNerCache>,
    ) -> Result<Vec<Finding>, DetectorError> {
        check()?;
        let Some(loaded) = &self.model else {
            return Ok(Vec::new());
        };
        if input.text.len() > MAX_SCAN_INPUT_BYTES {
            return Err(failed("input exceeds 8 MiB Stage 2 NER scan limit"));
        }
        if input.text.trim().is_empty() {
            return Ok(Vec::new());
        }
        let bundled = loaded.verified_sha256 == BUNDLED_NER_MODEL_SHA256
            && self.config.mode == NerMode::Bundled;
        if bundled && self.config.code_awareness {
            loaded.cache.detect(self, input, check, || {
                self.scan(loaded, input, check, true, scan_cache)
            })
        } else {
            self.scan(loaded, input, check, false, scan_cache)
        }
    }
}

impl Stage2NerDetector {
    fn scan(
        &self,
        loaded: &LoadedModel,
        input: &ScanInput<'_>,
        check: &dyn Fn() -> Result<(), DetectorError>,
        prune_syntax: bool,
        scan_cache: Option<&ScanNerCache>,
    ) -> Result<Vec<Finding>, DetectorError> {
        let code_ctx = CodeContext::analyze(input.text, input.hint);
        // Both model output and structured recovery pass through
        // checked_finding, which rejects any overlap with CodeSyntax.
        // Mixed fields retain the original tokenization and windows.
        if prune_syntax && code_ctx.syntax_only(0, input.text.len()) {
            check()?;
            return Ok(Vec::new());
        }
        let max_subwords = self.config.max_seq_len - 2;
        let mut window = Vec::with_capacity(max_subwords + 1);
        let mut scratch = native::Scratch::default();
        let mut raw_findings = Vec::new();

        if self.config.code_awareness && self.config.mode == NerMode::Bundled {
            let slices = code_ctx.candidate_slices(input.text, &self.tech_allowlist_lower);
            let mut chunks: Vec<Vec<SubwordToken>> = Vec::with_capacity(slices.len());
            for (slice_start, slice_end) in slices {
                check()?;
                let mut tokens =
                    loaded
                        .tokenizer
                        .pieces_range(input.text, slice_start, slice_end, max_subwords);
                window.clear();
                loop {
                    check()?;
                    let remaining = max_subwords + 1 - window.len();
                    window.extend(tokens.by_ref().take(remaining));
                    if window.is_empty() {
                        break;
                    }
                    let (end, advance) = window_boundary(&window, input.text, max_subwords)?;
                    let chunk_sw = &window[..end];
                    let chunk_start = chunk_sw[0].byte_start;
                    let chunk_end = chunk_sw[end - 1].byte_end;
                    if !(prune_syntax && code_ctx.syntax_only(chunk_start, chunk_end))
                        && input.text[chunk_start..chunk_end].contains(char::is_alphanumeric)
                    {
                        chunks.push(chunk_sw.to_vec());
                    }
                    window.drain(..advance);
                }
            }

            if !chunks.is_empty() {
                enum ChunkSlot {
                    Cached(CachedWindowPreds),
                    Unique(usize),
                }

                let mut slots: Vec<ChunkSlot> = Vec::with_capacity(chunks.len());
                let mut local_dedup = HashMap::new();
                let mut miss_chunks: Vec<WindowMiss> = Vec::new();

                for (ci, chunk_sw) in chunks.iter().enumerate() {
                    let key = window_key(scan_cache.map_or(&[], |c| &c.salt[..]), chunk_sw);
                    let cache_key = scan_cache.map(|_| key);
                    if let Some(cache) = scan_cache {
                        if let Some(hit) = cache.get(&key) {
                            slots.push(ChunkSlot::Cached(hit));
                            continue;
                        }
                    }
                    let mut ids_vec = Vec::with_capacity(chunk_sw.len() + 2);
                    ids_vec.push(loaded.tokenizer.cls_id());
                    ids_vec.extend(chunk_sw.iter().map(|sw| sw.id));
                    ids_vec.push(loaded.tokenizer.sep_id());

                    if let Some(&uidx) = local_dedup.get(&key) {
                        slots.push(ChunkSlot::Unique(uidx));
                    } else {
                        let uidx = miss_chunks.len();
                        local_dedup.insert(key, uidx);
                        miss_chunks.push((ci, Zeroizing::new(ids_vec), cache_key));
                        slots.push(ChunkSlot::Unique(uidx));
                    }
                }
                for (mut k, _) in local_dedup.drain() {
                    k.zeroize();
                }

                let mut unique_results: Vec<CachedWindowPreds> =
                    vec![CachedWindowPreds::AllOutside; miss_chunks.len()];

                if !miss_chunks.is_empty() {
                    let total_miss_tokens: usize =
                        miss_chunks.iter().map(|(_, ids, _)| ids.len()).sum();
                    let use_batched = match &loaded.backend {
                        InferenceBackend::Bundled(bm) => {
                            miss_chunks.len() >= 2
                                && (total_miss_tokens >= 192 || bm.has_batched_session_ready())
                        }
                        InferenceBackend::Onnx(_) => false,
                    };

                    if use_batched {
                        if let InferenceBackend::Bundled(ref bm) = loaded.backend {
                            let mut order: Vec<usize> = (0..miss_chunks.len()).collect();
                            order.sort_unstable_by_key(|&u| miss_chunks[u].1.len());
                            let sorted_lens: Vec<usize> =
                                order.iter().map(|&u| miss_chunks[u].1.len()).collect();
                            for (bs, be) in native::plan_mini_batches(&sorted_lens) {
                                check()?;
                                let group = &order[bs..be];
                                let seq_refs: Vec<&[i64]> =
                                    group.iter().map(|&u| miss_chunks[u].1.as_slice()).collect();
                                #[cfg(test)]
                                MODEL_CALLS.set(MODEL_CALLS.get() + group.len());
                                let batch_logits = bm.infer_batch(&seq_refs)?;
                                if batch_logits.len() != group.len() {
                                    return Err(failed("incomplete NER inference batch"));
                                }
                                for (&u, logits) in group.iter().zip(batch_logits) {
                                    let logits = Zeroizing::new(logits);
                                    let ci = miss_chunks[u].0;
                                    let compact =
                                        loaded.compact_word_predictions(&chunks[ci], &logits);
                                    if let (Some(cache), Some(key)) = (scan_cache, miss_chunks[u].2)
                                    {
                                        cache.insert(key, compact.clone());
                                    }
                                    unique_results[u] = compact;
                                }
                            }
                        }
                    } else {
                        for (u, (ci, ids, cache_key)) in miss_chunks.iter().enumerate() {
                            check()?;
                            #[cfg(test)]
                            MODEL_CALLS.set(MODEL_CALLS.get() + 1);
                            let logits =
                                Zeroizing::new(run_model_chunk(loaded, ids, &mut scratch)?);
                            let compact = loaded.compact_word_predictions(&chunks[*ci], &logits);
                            if let (Some(cache), Some(key)) = (scan_cache, *cache_key) {
                                cache.insert(key, compact.clone());
                            }
                            unique_results[u] = compact;
                        }
                    }
                }

                for (ci, slot) in slots.into_iter().enumerate() {
                    let compact = match slot {
                        ChunkSlot::Cached(c) => c,
                        ChunkSlot::Unique(u) => unique_results[u].clone(),
                    };
                    if let Some(word_preds) = materialize_word_preds(&chunks[ci], &compact)? {
                        let chunk_findings = decode_chunk_entities(
                            input.text,
                            word_preds,
                            &code_ctx,
                            &self.config,
                            &self.tech_allowlist_lower,
                        )?;
                        raw_findings.extend(chunk_findings);
                    }
                }
            }
        } else {
            let mut recent = (self.config.mode == NerMode::Bundled).then(VecDeque::new);
            let mut tokens = loaded.tokenizer.pieces(input.text, max_subwords);
            loop {
                check()?;
                let remaining = max_subwords + 1 - window.len();
                window.extend(tokens.by_ref().take(remaining));
                if window.is_empty() {
                    break;
                }
                let (end, advance) = window_boundary(&window, input.text, max_subwords)?;
                let chunk_sw = &window[..end];
                let chunk_start = chunk_sw[0].byte_start;
                let chunk_end = chunk_sw[end - 1].byte_end;
                // finalize_candidate trims standalone punctuation at both ends, and
                // under code_awareness every valid finding must originate in a
                // non-CodeSyntax span containing a structurally eligible candidate.
                if !input.text[chunk_start..chunk_end].contains(char::is_alphanumeric)
                    || (self.config.code_awareness
                        && !code_ctx.window_has_ner_candidate(input.text, chunk_start, chunk_end))
                {
                    window.drain(..advance);
                    continue;
                }
                let chunk_findings = decode_chunk_entities(
                    input.text,
                    loaded.predict_words(chunk_sw, recent.as_mut(), &mut scratch, scan_cache)?,
                    &code_ctx,
                    &self.config,
                    &self.tech_allowlist_lower,
                )?;
                raw_findings.extend(chunk_findings);
                window.drain(..advance);
            }
        }

        if self.config.code_awareness {
            values::recover(
                self,
                loaded,
                input.text,
                &code_ctx,
                &mut raw_findings,
                &mut scratch,
                scan_cache,
                check,
            )?;
        }
        check()?;
        validate_findings(self, input, &raw_findings)?;
        super::resolve_overlaps(raw_findings)
    }
}

impl Detector for Stage2NerDetector {
    fn id(&self) -> &str {
        ID
    }

    fn stage(&self) -> DetectorStage {
        DetectorStage::Ner
    }

    fn detect(&self, input: &ScanInput<'_>) -> Result<Vec<Finding>, DetectorError> {
        self.detect_impl(input, &|| Ok(()), None)
    }

    fn detect_guarded(
        &self,
        input: &ScanInput<'_>,
        check: &dyn Fn() -> Result<(), DetectorError>,
    ) -> Result<Vec<Finding>, DetectorError> {
        self.detect_impl(input, check, None)
    }
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn unavailable(reason: &'static str) -> DetectorError {
    DetectorError::Unavailable {
        detector: ID.to_owned(),
        reason: Cow::Borrowed(reason),
    }
}

fn failed(reason: &'static str) -> DetectorError {
    DetectorError::Failed {
        detector: ID.to_owned(),
        reason: Cow::Borrowed(reason),
    }
}

fn validate_config(config: &NerConfig) -> Result<(), DetectorError> {
    if !(16..=1024).contains(&config.max_seq_len) {
        return Err(unavailable(
            "NerConfig max_seq_len must be within 16..=1024",
        ));
    }
    Ok(())
}

fn normalize_allowlist(raw: &BTreeSet<String>) -> BTreeSet<String> {
    raw.iter()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

fn read_bounded_file(
    path: &Path,
    max_bytes: usize,
    open_err: &'static str,
    size_err: &'static str,
) -> Result<Vec<u8>, DetectorError> {
    let meta = std::fs::metadata(path).map_err(|_| unavailable(open_err))?;
    if !meta.is_file() {
        return Err(unavailable(open_err));
    }
    if usize::try_from(meta.len()).unwrap_or(usize::MAX) > max_bytes {
        return Err(unavailable(size_err));
    }
    let file = File::open(path).map_err(|_| unavailable(open_err))?;
    let cap = (max_bytes as u64).saturating_add(1);
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(cap)
        .read_to_end(&mut buf)
        .map_err(|_| unavailable(open_err))?;
    if buf.is_empty() {
        return Err(unavailable("model or tokenizer file is empty"));
    }
    if buf.len() > max_bytes {
        return Err(unavailable(size_err));
    }
    Ok(buf)
}

fn parse_id2label(raw: &str) -> Result<Vec<BioLabel>, DetectorError> {
    let map: BTreeMap<String, String> = serde_json::from_str(raw)
        .map_err(|_| unavailable("invalid JSON in ONNX id2label metadata"))?;
    if map.len() < 2 || map.len() > 256 {
        return Err(unavailable("ONNX id2label count out of bounds"));
    }
    let mut out = vec![BioLabel::Outside; map.len()];
    for (k, v) in map {
        let idx: usize = k
            .parse()
            .map_err(|_| unavailable("non-integer label id in ONNX id2label"))?;
        if idx >= out.len() || idx.to_string() != k {
            return Err(unavailable("non-contiguous label id in ONNX id2label"));
        }
        out[idx] =
            classify_label_name(&v).ok_or_else(|| unavailable("unsupported ONNX entity label"))?;
    }
    if !out.contains(&BioLabel::Outside)
        || [
            EntityType::Person,
            EntityType::Organization,
            EntityType::Location,
        ]
        .into_iter()
        .any(|kind| !out.contains(&BioLabel::Begin(kind)))
    {
        return Err(unavailable("incomplete ONNX NER label set"));
    }
    Ok(out)
}

fn classify_label_name(label: &str) -> Option<BioLabel> {
    let up = label.trim().to_ascii_uppercase();
    if up == "O" || up == "OUTSIDE" {
        return Some(BioLabel::Outside);
    }
    let (prefix, rest) = match up.split_once('-') {
        Some((p, r)) => (p, r),
        None => ("B", up.as_str()),
    };
    let entity = match rest {
        "PER" | "PERSON" => Some(EntityType::Person),
        "ORG" | "ORGANIZATION" | "COMPANY" | "KUNDE" => Some(EntityType::Organization),
        "LOC" | "LOCATION" | "ADDR" | "ADDRESS" | "ADRESSE" => Some(EntityType::Location),
        _ => None,
    };
    match (prefix, entity) {
        ("B" | "U" | "S", Some(e)) => Some(BioLabel::Begin(e)),
        ("I" | "L" | "E", Some(e)) => Some(BioLabel::Inside(e)),
        _ => None,
    }
}

fn run_model_chunk(
    loaded: &LoadedModel,
    ids: &[i64],
    scratch: &mut native::Scratch,
) -> Result<Vec<f32>, DetectorError> {
    match &loaded.backend {
        InferenceBackend::Bundled(model) => model.infer(ids, scratch),
        InferenceBackend::Onnx(session) => onnx::infer(session, ids, loaded.labels.len()),
    }
}

/// Choose a whole-word boundary, preferring newlines. Otherwise retain
/// overlapping context and always advance by at least one full word.
fn window_boundary(
    tokens: &[SubwordToken],
    text: &str,
    max: usize,
) -> Result<(usize, usize), DetectorError> {
    if tokens.len() <= max {
        return Ok((tokens.len(), tokens.len()));
    }
    let end = (1..=max)
        .rev()
        .find(|&i| !tokens[i].is_continuation)
        .ok_or_else(|| failed("no word boundary in NER window"))?;
    for i in ((end / 2).max(1)..=end).rev() {
        if !tokens[i].is_continuation
            && text[tokens[i - 1].byte_end..tokens[i].byte_start].contains('\n')
        {
            return Ok((i, i));
        }
    }
    let overlap = (max / 6).clamp(8, 32);
    let advance = (end.saturating_sub(overlap).max(1)..end)
        .find(|&i| !tokens[i].is_continuation)
        .unwrap_or(end);
    Ok((end, advance))
}

fn softmax_row(logits: &[f32], out: &mut [f32]) {
    let mut max_v = f32::NEG_INFINITY;
    for &v in logits {
        if v > max_v {
            max_v = v;
        }
    }
    let mut sum = 0.0f32;
    for (dst, &v) in out.iter_mut().zip(logits.iter()) {
        let e = (v - max_v).exp();
        *dst = e;
        sum += e;
    }
    if sum > 0.0 {
        let inv = 1.0 / sum;
        for dst in out.iter_mut() {
            *dst *= inv;
        }
    }
}

#[derive(Clone)]
struct WordPred {
    word_idx: usize,
    byte_start: usize,
    byte_end: usize,
    label: BioLabel,
    prob: f32,
    entity_prob: f32,
}

/// Resolve fragmented BIO tags inside a single title-cased phrase. Only use
/// strong boundary cues and never join across punctuation, columns or lines.
fn repair_boundaries(text: &str, preds: &mut [WordPred], tech_terms: &BTreeSet<String>) {
    let word = |p: &WordPred| &text[p.byte_start..p.byte_end];
    let titled = |p: &WordPred| {
        let w = word(p);
        w.starts_with(char::is_uppercase) && w.chars().all(char::is_alphabetic)
    };
    let mut i = 0;
    while i < preds.len() {
        let start = i;
        i += 1;
        if !titled(&preds[start]) {
            continue;
        }
        while i < preds.len()
            && titled(&preds[i])
            && text[preds[i - 1].byte_end..preds[i].byte_start]
                .chars()
                .all(|c| c == ' ')
        {
            i += 1;
        }
        // Preserve the same organization span in a labelled sentence and
        // in an isolated tool field, e.g. "Mandant Example GmbH".
        let start = (start..i)
            .find(|&j| {
                let w = word(&preds[j]);
                !code_awareness::is_non_entity_german_label(w)
                    && !matches!(w, "Customer" | "Client" | "Contact" | "Company" | "Please")
            })
            .unwrap_or(i);
        if !(2..=6).contains(&(i - start)) {
            continue;
        }
        let last = &preds[i - 1];
        let phrase = &text[preds[start].byte_start..last.byte_end];
        let normalized = SensitiveString::new(collapse_whitespace(phrase));
        let lower = SensitiveString::new(normalized.expose().to_lowercase());
        if tech_terms.contains(lower.expose()) {
            for p in &mut preds[start..i] {
                p.label = BioLabel::Outside;
            }
            continue;
        }
        let suffix = word(last);
        if matches!(
            suffix,
            "GmbH"
                | "GesmbH"
                | "AG"
                | "KG"
                | "OHG"
                | "UG"
                | "GbR"
                | "Inc"
                | "Ltd"
                | "Limited"
                | "Corp"
                | "LLC"
                | "LLP"
                | "PLC"
                | "Sàrl"
                | "SàRL"
                | "Sarl"
        ) && matches!(
            last.label,
            BioLabel::Inside(EntityType::Organization) | BioLabel::Begin(EntityType::Organization)
        ) {
            // The legal form anchors the organization. Keep the confidence
            // of that prediction for connected words the model left outside.
            let anchor = last.prob;
            for (index, p) in preds[start..i].iter_mut().enumerate() {
                if p.label == BioLabel::Outside {
                    p.prob = anchor;
                }
                p.label = if index == 0 {
                    BioLabel::Begin(EntityType::Organization)
                } else {
                    BioLabel::Inside(EntityType::Organization)
                };
            }
        } else if i - start == 2 && !matches!(suffix, "GmbH" | "AG" | "Ltd" | "Inc") {
            let prefix = text[..preds[start].byte_start]
                .trim_end_matches(' ')
                .trim_end_matches(':');
            let cue = prefix.split_whitespace().next_back().unwrap_or_default();
            if matches!(
                cue,
                "Kontakt" | "Ansprechpartner" | "Ansprechpartnerin" | "Contact" | "contact"
            ) && preds[start..i].iter().any(|p| p.label != BioLabel::Outside)
            {
                // Here the cue selects the type, so score the probability
                // of a named entity across all competing BIO tags.
                for p in &mut preds[start..i] {
                    p.prob = p.entity_prob;
                }
                preds[start].label = BioLabel::Begin(EntityType::Person);
                preds[start + 1].label = BioLabel::Inside(EntityType::Person);
            }
        }
    }
}

#[cfg(test)]
thread_local! {
    static MODEL_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

// Only cache the bundled model's deterministic function of the complete
// token sequence. Recompute word boundaries, offsets and context on each hit.
// Both IDs and scores are bounded to eight windows and wiped within detect().
struct Inference {
    ids: Zeroizing<Vec<i64>>,
    logits: Zeroizing<Vec<f32>>,
}

#[derive(Clone)]
struct CompactWordPred {
    label: BioLabel,
    prob: f32,
    entity_prob: f32,
}

#[derive(Clone)]
enum CachedWindowPreds {
    AllOutside,
    Words(Arc<[CompactWordPred]>),
}

const SCAN_CACHE_SHARDS: usize = 16;
const SCAN_CACHE_SHARD_CAP: usize = 1_024;
static SCAN_CACHE_SALT_SEQ: AtomicU64 = AtomicU64::new(1);

/// Ephemeral, RAM-only, bounded, zeroized-on-drop prediction cache scoped to one
/// CLI `localshield scan` invocation. Keys are per-scan salted SHA-256 digests of
/// subword IDs (never storing plaintext or token IDs) and values hold only compact
/// BIO label predictions.
pub struct ScanNerCache {
    salt: [u8; 16],
    shards: [Mutex<HashMap<[u8; 32], CachedWindowPreds>>; SCAN_CACHE_SHARDS],
}

impl fmt::Debug for ScanNerCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ScanNerCache { .. }")
    }
}

impl Default for ScanNerCache {
    fn default() -> Self {
        Self::new()
    }
}

// A compact prediction is per word. Equal token IDs alone are insufficient
// when the tokenizer grouped the pieces into different words.
fn window_key(salt: &[u8], chunk_sw: &[SubwordToken]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(salt);
    hasher.update((chunk_sw.len() as u32).to_le_bytes());
    let mut prev_word_idx = usize::MAX;
    for sw in chunk_sw {
        hasher.update((sw.id as u32).to_le_bytes());
        let same_word = u8::from(sw.word_idx == prev_word_idx);
        hasher.update([same_word]);
        prev_word_idx = sw.word_idx;
    }
    hasher.finalize().into()
}

impl ScanNerCache {
    /// Creates a fresh ephemeral cache with a unique per-scan salt.
    pub fn new() -> Self {
        let seq = SCAN_CACHE_SALT_SEQ.fetch_add(1, Ordering::Relaxed);
        let mut hasher = Sha256::new();
        hasher.update(b"localshield-scan-ner-cache-v1");
        hasher.update(seq.to_le_bytes());
        hasher.update(std::process::id().to_le_bytes());
        let digest = hasher.finalize();
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&digest[..16]);
        let shards = std::array::from_fn(|_| Mutex::new(HashMap::new()));
        Self { salt, shards }
    }

    fn key_for(&self, chunk_sw: &[SubwordToken]) -> [u8; 32] {
        window_key(&self.salt, chunk_sw)
    }

    fn get(&self, key: &[u8; 32]) -> Option<CachedWindowPreds> {
        let shard = &self.shards[(key[0] as usize) & (SCAN_CACHE_SHARDS - 1)];
        let guard = shard.lock().ok()?;
        guard.get(key).cloned()
    }

    fn insert(&self, key: [u8; 32], val: CachedWindowPreds) {
        let shard = &self.shards[(key[0] as usize) & (SCAN_CACHE_SHARDS - 1)];
        if let Ok(mut guard) = shard.lock() {
            if guard.len() < SCAN_CACHE_SHARD_CAP {
                guard.entry(key).or_insert(val);
            }
        }
    }
}

impl Drop for ScanNerCache {
    fn drop(&mut self) {
        self.salt.zeroize();
        for shard in &self.shards {
            if let Ok(mut guard) = shard.lock() {
                for (mut k, _) in guard.drain() {
                    k.zeroize();
                }
            }
        }
    }
}

fn materialize_word_preds(
    chunk_sw: &[SubwordToken],
    compact: &CachedWindowPreds,
) -> Result<Option<Vec<WordPred>>, DetectorError> {
    let CachedWindowPreds::Words(entries) = compact else {
        return Ok(None);
    };
    let mut out = Vec::with_capacity(entries.len());
    let mut i = 0usize;
    let mut wi = 0usize;
    while i < chunk_sw.len() && wi < entries.len() {
        let ws = chunk_sw[i].byte_start;
        let w_idx = chunk_sw[i].word_idx;
        while i < chunk_sw.len() && chunk_sw[i].word_idx == w_idx {
            i += 1;
        }
        let we = chunk_sw[i - 1].byte_end;
        let c = &entries[wi];
        out.push(WordPred {
            word_idx: w_idx,
            byte_start: ws,
            byte_end: we,
            label: c.label.clone(),
            prob: c.prob,
            entity_prob: c.entity_prob,
        });
        wi += 1;
    }
    if i != chunk_sw.len() || wi != entries.len() {
        return Err(failed("inconsistent cached NER word count"));
    }
    Ok(Some(out))
}

impl LoadedModel {
    fn predict_words(
        &self,
        chunk_sw: &[SubwordToken],
        recent: Option<&mut VecDeque<Inference>>,
        scratch: &mut native::Scratch,
        scan_cache: Option<&ScanNerCache>,
    ) -> Result<Vec<WordPred>, DetectorError> {
        let cache_key = if matches!(self.backend, InferenceBackend::Bundled(_)) {
            scan_cache.map(|c| c.key_for(chunk_sw))
        } else {
            None
        };
        if let (Some(cache), Some(key)) = (scan_cache, cache_key) {
            if let Some(hit) = cache.get(&key) {
                return Ok(materialize_word_preds(chunk_sw, &hit)?
                    .unwrap_or_else(|| all_outside_word_preds(chunk_sw)));
            }
        }
        let mut ids = Zeroizing::new(Vec::with_capacity(chunk_sw.len() + 2));
        ids.push(self.tokenizer.cls_id());
        ids.extend(chunk_sw.iter().map(|sw| sw.id));
        ids.push(self.tokenizer.sep_id());
        if let Some(hit) = recent
            .as_ref()
            .and_then(|entries| entries.iter().find(|e| e.ids == ids))
        {
            return Ok(self.word_predictions(chunk_sw, &hit.logits));
        }
        #[cfg(test)]
        MODEL_CALLS.set(MODEL_CALLS.get() + 1);
        let logits = Zeroizing::new(run_model_chunk(self, &ids, scratch)?);
        let predictions = self.word_predictions(chunk_sw, &logits);
        if let (Some(cache), Some(key)) = (scan_cache, cache_key) {
            cache.insert(key, to_compact_preds(&predictions));
        }
        if let Some(entries) = recent {
            if entries.len() == 8 {
                entries.pop_back();
            }
            entries.push_front(Inference { ids, logits });
        }
        Ok(predictions)
    }

    fn compact_word_predictions(
        &self,
        chunk_sw: &[SubwordToken],
        logits: &[f32],
    ) -> CachedWindowPreds {
        self.compact_word_predictions_offset(chunk_sw, logits, 1)
    }

    fn compact_word_predictions_inner(
        &self,
        chunk_sw: &[SubwordToken],
        logits: &[f32],
    ) -> CachedWindowPreds {
        self.compact_word_predictions_offset(chunk_sw, logits, 0)
    }

    fn compact_word_predictions_offset(
        &self,
        chunk_sw: &[SubwordToken],
        logits: &[f32],
        token_offset: usize,
    ) -> CachedWindowPreds {
        let labels = &self.labels;
        let num_labels = labels.len();
        let mut probs_buf = [0.0f32; 8];
        let mut avg_probs = [0.0f32; 8];
        let mut heap_probs;
        let mut heap_avg;
        let (probs_slice, avg_slice): (&mut [f32], &mut [f32]) = if num_labels <= 8 {
            (&mut probs_buf[..num_labels], &mut avg_probs[..num_labels])
        } else {
            heap_probs = vec![0.0f32; num_labels];
            heap_avg = vec![0.0f32; num_labels];
            (&mut heap_probs[..], &mut heap_avg[..])
        };

        let mut compact: Option<Vec<CompactWordPred>> = None;
        let mut outside_prefix = 0usize;
        let mut i = 0usize;
        while i < chunk_sw.len() {
            let w_idx = chunk_sw[i].word_idx;
            avg_slice.fill(0.0);
            let mut count = 0usize;
            while i < chunk_sw.len() && chunk_sw[i].word_idx == w_idx {
                let row_off = (i + token_offset) * num_labels;
                softmax_row(&logits[row_off..row_off + num_labels], probs_slice);
                for c in 0..num_labels {
                    avg_slice[c] += probs_slice[c];
                }
                count += 1;
                i += 1;
            }
            let inv = 1.0 / (count as f32);
            let mut best_c = 0usize;
            let mut best_p = -1.0f32;
            for (c, p) in avg_slice.iter_mut().enumerate() {
                *p *= inv;
                if *p > best_p {
                    best_p = *p;
                    best_c = c;
                }
            }
            let label = &labels[best_c];
            if compact.is_none() && *label == BioLabel::Outside {
                outside_prefix += 1;
                continue;
            }
            let vec = compact.get_or_insert_with(|| Vec::with_capacity(outside_prefix + 4));
            if vec.is_empty() && outside_prefix > 0 {
                // Fall back to full word_predictions to preserve exact `prob`/`entity_prob` on
                // prefix Outside words when repair_boundaries runs on a window containing entities.
                return self.compact_word_predictions_full(chunk_sw, logits, token_offset);
            }
            vec.push(CompactWordPred {
                label: label.clone(),
                prob: best_p.clamp(0.0, 1.0),
                entity_prob: labels
                    .iter()
                    .zip(avg_slice.iter())
                    .filter(|(l, _)| **l != BioLabel::Outside)
                    .map(|(_, p)| *p)
                    .sum::<f32>()
                    .clamp(0.0, 1.0),
            });
        }
        match compact {
            None => CachedWindowPreds::AllOutside,
            Some(v) => CachedWindowPreds::Words(Arc::from(v)),
        }
    }

    fn compact_word_predictions_full(
        &self,
        chunk_sw: &[SubwordToken],
        logits: &[f32],
        token_offset: usize,
    ) -> CachedWindowPreds {
        let labels = &self.labels;
        let num_labels = labels.len();
        let mut probs_buf = vec![0.0f32; num_labels];
        let mut avg_probs = vec![0.0f32; num_labels];
        let mut out = Vec::with_capacity(chunk_sw.len());
        let mut i = 0usize;
        while i < chunk_sw.len() {
            let w_idx = chunk_sw[i].word_idx;
            avg_probs.fill(0.0);
            let mut count = 0usize;
            while i < chunk_sw.len() && chunk_sw[i].word_idx == w_idx {
                let row_off = (i + token_offset) * num_labels;
                softmax_row(&logits[row_off..row_off + num_labels], &mut probs_buf);
                for c in 0..num_labels {
                    avg_probs[c] += probs_buf[c];
                }
                count += 1;
                i += 1;
            }
            let inv = 1.0 / (count as f32);
            let mut best_c = 0usize;
            let mut best_p = -1.0f32;
            for (c, p) in avg_probs.iter_mut().enumerate() {
                *p *= inv;
                if *p > best_p {
                    best_p = *p;
                    best_c = c;
                }
            }
            out.push(CompactWordPred {
                label: labels[best_c].clone(),
                prob: best_p.clamp(0.0, 1.0),
                entity_prob: labels
                    .iter()
                    .zip(&avg_probs)
                    .filter(|(label, _)| **label != BioLabel::Outside)
                    .map(|(_, p)| p)
                    .sum::<f32>()
                    .clamp(0.0, 1.0),
            });
        }
        CachedWindowPreds::Words(Arc::from(out))
    }

    fn word_predictions(&self, chunk_sw: &[SubwordToken], logits: &[f32]) -> Vec<WordPred> {
        let labels = &self.labels;
        let num_labels = labels.len();
        let mut probs_buf = vec![0.0f32; num_labels];
        let mut avg_probs = vec![0.0f32; num_labels];

        // Group subwords by `word_idx` and average softmax probabilities across each word's subwords.
        let mut word_preds: Vec<WordPred> = Vec::with_capacity(chunk_sw.len());
        let mut i = 0usize;
        while i < chunk_sw.len() {
            let ws = chunk_sw[i].byte_start;
            let w_idx = chunk_sw[i].word_idx;
            avg_probs.fill(0.0);
            let mut count = 0usize;
            while i < chunk_sw.len() && chunk_sw[i].word_idx == w_idx {
                // +1 offset in `logits` because index 0 is `[CLS]`.
                let row_off = (i + 1) * num_labels;
                softmax_row(&logits[row_off..row_off + num_labels], &mut probs_buf);
                for c in 0..num_labels {
                    avg_probs[c] += probs_buf[c];
                }
                count += 1;
                i += 1;
            }
            let inv = 1.0 / (count as f32);
            let mut best_c = 0usize;
            let mut best_p = -1.0f32;
            for (c, p) in avg_probs.iter_mut().enumerate() {
                *p *= inv;
                if *p > best_p {
                    best_p = *p;
                    best_c = c;
                }
            }
            let we = chunk_sw[i - 1].byte_end;
            word_preds.push(WordPred {
                word_idx: w_idx,
                byte_start: ws,
                byte_end: we,
                label: labels[best_c].clone(),
                prob: best_p.clamp(0.0, 1.0),
                entity_prob: labels
                    .iter()
                    .zip(&avg_probs)
                    .filter(|(label, _)| **label != BioLabel::Outside)
                    .map(|(_, p)| p)
                    .sum::<f32>()
                    .clamp(0.0, 1.0),
            });
        }

        word_preds
    }
}

fn to_compact_preds(preds: &[WordPred]) -> CachedWindowPreds {
    if preds.iter().all(|p| p.label == BioLabel::Outside) {
        return CachedWindowPreds::AllOutside;
    }
    let compact: Vec<CompactWordPred> = preds
        .iter()
        .map(|p| CompactWordPred {
            label: p.label.clone(),
            prob: p.prob,
            entity_prob: p.entity_prob,
        })
        .collect();
    CachedWindowPreds::Words(Arc::from(compact))
}

fn all_outside_word_preds(chunk_sw: &[SubwordToken]) -> Vec<WordPred> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < chunk_sw.len() {
        let ws = chunk_sw[i].byte_start;
        let w_idx = chunk_sw[i].word_idx;
        while i < chunk_sw.len() && chunk_sw[i].word_idx == w_idx {
            i += 1;
        }
        let we = chunk_sw[i - 1].byte_end;
        out.push(WordPred {
            word_idx: w_idx,
            byte_start: ws,
            byte_end: we,
            label: BioLabel::Outside,
            prob: 1.0,
            entity_prob: 0.0,
        });
    }
    out
}

fn decode_chunk_entities(
    text: &str,
    mut word_preds: Vec<WordPred>,
    code_ctx: &CodeContext,
    config: &NerConfig,
    tech_allowlist_lower: &BTreeSet<String>,
) -> Result<Vec<Finding>, DetectorError> {
    if config.code_awareness {
        repair_boundaries(text, &mut word_preds, tech_allowlist_lower);
    }

    // Group consecutive word predictions into candidate BIO entity spans.
    let mut findings = Vec::new();
    let mut active_type: Option<EntityType> = None;
    let mut active_start_idx = 0usize;

    let flush_span = |start_i: usize,
                      end_i: usize,
                      ent_type: EntityType,
                      findings: &mut Vec<Finding>|
     -> Result<(), DetectorError> {
        let mut adj_start = start_i;
        if ent_type == EntityType::Person {
            while adj_start >= 2 {
                let title_wp = &word_preds[adj_start - 2];
                let dot_wp = &word_preds[adj_start - 1];
                let cur_wp = &word_preds[adj_start];
                let title_tok = &text[title_wp.byte_start..title_wp.byte_end];
                let dot_tok = &text[dot_wp.byte_start..dot_wp.byte_end];
                let gap = &text[dot_wp.byte_end..cur_wp.byte_start];
                let not_taken = findings
                    .last()
                    .is_none_or(|prev| prev.span.end() <= title_wp.byte_start);
                if not_taken
                    && matches!(title_tok, "Dr" | "Prof")
                    && dot_tok == "."
                    && dot_wp.byte_start == title_wp.byte_end
                    && !gap.contains('\n')
                    && cur_wp.word_idx == dot_wp.word_idx + 1
                    && dot_wp.word_idx == title_wp.word_idx + 1
                {
                    adj_start -= 2;
                } else {
                    break;
                }
            }
        }
        if let Some(finding) = finalize_candidate(
            text,
            &word_preds[adj_start..end_i],
            ent_type,
            code_ctx,
            config,
            tech_allowlist_lower,
        )? {
            findings.push(finding);
        }
        Ok(())
    };

    for idx in 0..word_preds.len() {
        let wp = &word_preds[idx];
        let w_text = &text[wp.byte_start..wp.byte_end];

        // Hard span-boundary delimiters: newline between words, parentheses, pipe, colon, quote
        if let Some(cur_type) = active_type.clone() {
            let prev = &word_preds[idx - 1];
            let gap = &text[prev.byte_end..wp.byte_start];
            let hard_delimiter = gap.contains('\n')
                || wp.word_idx != prev.word_idx + 1
                || matches!(
                    w_text,
                    "(" | ")" | "|" | ";" | ":" | "\"" | "{" | "}" | "[" | "]"
                );
            if hard_delimiter {
                flush_span(active_start_idx, idx, cur_type, &mut findings)?;
                active_type = None;
                if matches!(
                    w_text,
                    "(" | ")" | "|" | ";" | ":" | "\"" | "{" | "}" | "[" | "]"
                ) {
                    continue;
                }
            }
        }

        match &wp.label {
            BioLabel::Outside => {
                if let Some(cur_type) = active_type.take() {
                    flush_span(active_start_idx, idx, cur_type, &mut findings)?;
                }
            }
            BioLabel::Begin(next_type) => {
                if let Some(cur_type) = active_type.take() {
                    flush_span(active_start_idx, idx, cur_type, &mut findings)?;
                }
                if !is_hard_delimiter_token(w_text) {
                    active_type = Some(next_type.clone());
                    active_start_idx = idx;
                }
            }
            BioLabel::Inside(next_type) => match &active_type {
                Some(cur_type) if cur_type == next_type => {}
                Some(cur_type) => {
                    let prev_type = cur_type.clone();
                    active_type = None;
                    flush_span(active_start_idx, idx, prev_type, &mut findings)?;
                    if !is_hard_delimiter_token(w_text) {
                        active_type = Some(next_type.clone());
                        active_start_idx = idx;
                    }
                }
                None => {
                    if !is_hard_delimiter_token(w_text) {
                        active_type = Some(next_type.clone());
                        active_start_idx = idx;
                    }
                }
            },
        }
    }

    if let Some(cur_type) = active_type {
        flush_span(active_start_idx, word_preds.len(), cur_type, &mut findings)?;
    }

    Ok(findings)
}

fn is_hard_delimiter_token(tok: &str) -> bool {
    matches!(
        tok,
        "(" | ")" | "|" | ";" | ":" | "\"" | "{" | "}" | "[" | "]" | "<" | ">"
    )
}

fn finalize_candidate(
    text: &str,
    slice: &[WordPred],
    entity_type: EntityType,
    code_ctx: &CodeContext,
    config: &NerConfig,
    tech_allowlist_lower: &BTreeSet<String>,
) -> Result<Option<Finding>, DetectorError> {
    if slice.is_empty() {
        return Ok(None);
    }

    let mut lo = 0usize;
    let mut hi = slice.len();

    // Trim leading standalone punctuation
    while lo < hi {
        let tok = &text[slice[lo].byte_start..slice[lo].byte_end];
        if tok
            .chars()
            .all(|c| c.is_ascii_punctuation() || !c.is_alphanumeric())
        {
            lo += 1;
        } else {
            break;
        }
    }

    // Trim trailing standalone punctuation, preserving abbreviation dots (`S.L.`, `Inc.`, `Co.`, `e.K.`)
    while hi > lo {
        let tok = &text[slice[hi - 1].byte_start..slice[hi - 1].byte_end];
        if tok == "." {
            if hi >= 2 && keeps_trailing_abbreviation_dot(text, &slice[lo..hi]) {
                break;
            }
            hi -= 1;
        } else if tok
            .chars()
            .all(|c| c.is_ascii_punctuation() || !c.is_alphanumeric())
        {
            hi -= 1;
        } else {
            break;
        }
    }

    if entity_type == EntityType::Person
        && hi > lo + 1
        && code_awareness::salutation(&text[slice[lo].byte_start..slice[lo].byte_end])
    {
        lo += 1;
        if &text[slice[lo].byte_start..slice[lo].byte_end] == "." {
            lo += 1;
        }
    }

    if lo >= hi {
        return Ok(None);
    }

    let trimmed_slice = &slice[lo..hi];
    let byte_start = trimmed_slice[0].byte_start;
    let byte_end = trimmed_slice[trimmed_slice.len() - 1].byte_end;
    let byte_end = if config.code_awareness && entity_type == EntityType::Location {
        values::address_end(text, byte_start, byte_end)
    } else if config.code_awareness
        && entity_type == EntityType::Organization
        && text[byte_end..].starts_with(" (haftungsbeschränkt)")
    {
        byte_end + " (haftungsbeschränkt)".len()
    } else {
        byte_end
    };
    let span = Span::within(text, byte_start, byte_end).map_err(|_| failed("invalid NER span"))?;

    let mean_prob =
        trimmed_slice.iter().map(|w| w.prob).sum::<f32>() / (trimmed_slice.len() as f32);
    let confidence = Confidence::from_probability(mean_prob.clamp(0.0, 1.0))
        .map_err(|_| failed("invalid NER confidence probability"))?;

    checked_finding(
        text,
        span,
        entity_type,
        confidence,
        code_ctx,
        config,
        tech_allowlist_lower,
    )
}

// The same region, threshold, placeholder, allowlist and normalization
// rules apply to both neural spans and explicitly structured fields.
fn checked_finding(
    text: &str,
    span: Span,
    entity_type: EntityType,
    confidence: Confidence,
    code_ctx: &CodeContext,
    config: &NerConfig,
    tech_allowlist_lower: &BTreeSet<String>,
) -> Result<Option<Finding>, DetectorError> {
    let (span, entity_type) = if config.code_awareness {
        let surface = span.slice(text).ok_or_else(|| failed("invalid NER span"))?;
        let prefix = &text[..span.start()];
        let entity = values::named_entity(prefix, surface, entity_type);
        let span = if entity == EntityType::Organization {
            Span::within(text, values::company_start(prefix, surface), span.end())
                .map_err(|_| failed("invalid organization span"))?
        } else {
            span
        };
        (span, entity)
    } else {
        (span, entity_type)
    };

    if config.code_awareness {
        if !is_valid_ner_candidate(
            text,
            span,
            &entity_type,
            confidence,
            code_ctx,
            tech_allowlist_lower,
            config.min_confidence,
            config.min_code_confidence,
        ) {
            return Ok(None);
        }
    } else if code_ctx.overlaps_placeholder(span) || confidence < config.min_confidence {
        return Ok(None);
    }

    let raw_surface = span
        .slice(text)
        .ok_or_else(|| failed("NER span slice out of bounds"))?;
    let canonical = collapse_whitespace(raw_surface);
    if canonical.is_empty() {
        return Ok(None);
    }

    let rule_name = match entity_type {
        EntityType::Person => "ner.person",
        EntityType::Organization => "ner.organization",
        EntityType::Location => "ner.location",
        _ => "ner.entity",
    };
    let rule_id = RuleId::new(rule_name).map_err(|_| failed("invalid NER rule id"))?;

    Ok(Some(Finding {
        entity_type,
        span,
        stage: DetectorStage::Ner,
        confidence,
        rule_id,
        normalized: SensitiveString::new(canonical),
    }))
}

fn keeps_trailing_abbreviation_dot(text: &str, slice: &[WordPred]) -> bool {
    if slice.len() < 2 {
        return false;
    }
    let prev = &text[slice[slice.len() - 2].byte_start..slice[slice.len() - 2].byte_end];
    // Single-letter dotted legal abbreviations (`S.L.`, `S.A.`, `e.K.`, `e.V.`, `B.V.`, `N.V.`, `H.`)
    if prev.chars().count() == 1
        && prev.chars().all(char::is_alphabetic)
        && slice.len() >= 4
        && &text[slice[slice.len() - 3].byte_start..slice[slice.len() - 3].byte_end] == "."
    {
        return true;
    }
    matches!(prev, "Inc" | "Ltd" | "Corp" | "Co" | "St")
}

#[cfg(test)]
mod generator_tests {
    use super::*;

    #[test]
    #[ignore = "regenerates bundled INT8 ONNX model assets on demand"]
    fn regenerate_bundled_int8_onnx_assets() {
        let (onnx_bytes, tok_json) =
            model_builder::train_and_export_multilingual_ner().expect("train & export");
        let sha = sha256::sha256_hex(&onnx_bytes);
        println!(
            "TOKENIZER SHA-256: {}",
            sha256::sha256_hex(tok_json.as_bytes())
        );
        let assets_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("assets");
        std::fs::write(assets_dir.join("multilingual_ner_int8.pb"), &onnx_bytes).unwrap();
        std::fs::write(
            assets_dir.join("multilingual_ner_tokenizer.json"),
            &tok_json,
        )
        .unwrap();
        println!(
            "GENERATED ONNX BYTES: {} bytes, SHA-256: {sha}",
            onnx_bytes.len()
        );
        let det =
            Stage2NerDetector::from_onnx_bytes(&onnx_bytes, &tok_json, &sha, NerConfig::default())
                .expect("load generated ONNX model");
        let sample = ScanInput::new(
            "Aussteller: Musterwerk Software GmbH, Friedrichstraße 114a, 10117 Berlin. Kontakt: Dr. Hannah Bergmann.",
            localshield_core::Gate::UserPrompt,
        );
        let found = det.detect(&sample).expect("detect sample");
        println!("SMOKE FINDINGS ({}): {found:?}", found.len());
        assert_eq!(found.len(), 3);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use localshield_core::ContentHint;

    #[test]
    fn syntax_pruning_matches_full_inference_in_mixed_windows() {
        use localshield_core::Gate;
        let det = Stage2NerDetector::new(NerConfig::default().with_max_seq_len(64)).unwrap();
        let model = det.model.as_ref().unwrap();
        let code = "pub fn add(value: usize) -> usize { value + 1 }\n".repeat(12);
        let clean = ScanInput::new(&code, Gate::RagChunk);
        let expected = det.scan(model, &clean, &|| Ok(()), false, None).unwrap();
        MODEL_CALLS.set(0);
        assert_eq!(det.detect(&clean).unwrap(), expected);
        assert_eq!(MODEL_CALLS.get(), 0);
        let cache = ScanNerCache::new();
        for hint in [
            ContentHint::Unknown,
            ContentHint::Code,
            ContentHint::Structured,
        ] {
            for data in [
                "// Kontakt: Dr. Hannah Bergmann",
                "const LABEL: &str = \"Hannah Bergmann\";",
                "Firma: Musterwerk Software GmbH",
                "Kontakt: Dr. Hannah Bergmann",
                "/* Dr. Hannah Bergmann */",
            ] {
                let text = format!("{code}{data}\n{code}");
                let input = ScanInput::new(&text, Gate::ToolResult).with_hint(hint);
                let reference = det.scan(model, &input, &|| Ok(()), false, None).unwrap();
                if data.starts_with("Kontakt:") {
                    assert!(
                        reference
                            .iter()
                            .any(|f| f.entity_type == EntityType::Person)
                    );
                }
                assert_eq!(det.detect(&input).unwrap(), reference);
                // Repeated proxy fields and CLI batches must agree on spans and order.
                MODEL_CALLS.set(0);
                assert_eq!(det.detect(&input).unwrap(), reference);
                assert_eq!(MODEL_CALLS.get(), 0);
                let batch = det
                    .detect_batch_with_scan_cache(&[clean, input], &cache, 2)
                    .unwrap();
                assert_eq!(batch, [expected.clone(), reference]);
            }
        }
        let plain =
            Stage2NerDetector::new(NerConfig::default().with_code_awareness(false)).unwrap();
        MODEL_CALLS.set(0);
        plain.detect(&clean).unwrap();
        assert!(MODEL_CALLS.get() > 0);
    }

    #[test]
    fn repeated_windows_reuse_inference_but_keep_offsets_and_unique_tail() {
        let detector = Stage2NerDetector::new(
            NerConfig::default()
                .with_max_seq_len(64)
                .with_code_awareness(false),
        )
        .unwrap();
        let line = "Kontakt: Dr. Hannah Bergmann\n";
        let mut text = line.repeat(300);
        text.push_str("Firma: Musterwerk Software GmbH\n");
        for _ in 0..2 {
            MODEL_CALLS.set(0);
            let findings = detector
                .detect(&ScanInput::new(&text, localshield_core::Gate::UserPrompt))
                .unwrap();
            let offsets: Vec<_> = findings
                .iter()
                .filter(|f| f.span.slice(&text) == Some("Dr. Hannah Bergmann"))
                .map(|f| f.span.start())
                .collect();
            let expected: Vec<_> = text
                .match_indices("Dr. Hannah Bergmann")
                .map(|(i, _)| i)
                .collect();
            assert_eq!(offsets, expected);
            assert!(
                findings
                    .iter()
                    .any(|f| f.span.slice(&text) == Some("Musterwerk Software GmbH"))
            );
            assert!(
                (2..=4).contains(&MODEL_CALLS.get()),
                "model calls: {}",
                MODEL_CALLS.get()
            );
        }
    }

    #[test]
    fn shipping_dense_punctuation_does_not_hide_following_entities() {
        let detector = Stage2NerDetector::bundled().unwrap();
        let mut text = String::new();
        for width in 1..900 {
            text.extend(std::iter::repeat_n('`', width));
            text.push(' ');
        }
        text.push_str("\nKontakt: Dr. Hannah Bergmann");
        let start = std::time::Instant::now();
        let found = detector
            .detect(&ScanInput::new(&text, localshield_core::Gate::UserPrompt))
            .unwrap();
        assert!(start.elapsed() < std::time::Duration::from_secs(4));
        assert!(
            found
                .iter()
                .any(|f| f.span.slice(&text) == Some("Dr. Hannah Bergmann"))
        );
    }

    #[test]
    fn embedded_tokenizer_matches_the_synthetic_exporter() {
        let vocab = model_builder::build_multilingual_vocab();
        let exported = WordPieceTokenizer::to_json_string(&vocab, false).unwrap();
        assert_eq!(
            sha256::sha256_hex(exported.as_bytes()),
            BUNDLED_TOKENIZER_SHA256
        );
        assert_eq!(exported, BUNDLED_TOKENIZER_JSON);
    }

    #[test]
    fn debug_omits_custom_paths_and_terms() {
        let config = NerConfig::custom_file("fixture-model", "fixture-tokenizer", "fixture-digest")
            .with_tech_allowlist_term("fixture-term");
        assert!(!format!("{config:?} {:?}", config.mode).contains("fixture-"));
    }

    #[test]
    fn placeholders_are_reserved_even_without_code_awareness() {
        let text = "<PERSON_1>";
        let context = CodeContext::analyze(text, ContentHint::Prose);
        let token = WordPred {
            word_idx: 1,
            byte_start: 1,
            byte_end: 7,
            label: BioLabel::Begin(EntityType::Person),
            prob: 1.0,
            entity_prob: 1.0,
        };
        let result = finalize_candidate(
            text,
            &[token],
            EntityType::Person,
            &context,
            &NerConfig::default().with_code_awareness(false),
            &BTreeSet::new(),
        )
        .unwrap();
        assert!(result.is_none());
    }
}

#[cfg(test)]
mod scan_regression {
    use super::*;
    use localshield_core::{ContentHint, Gate};

    #[test]
    fn incomplete_prediction_cache_blocks_the_wave() {
        let detector = Stage2NerDetector::bundled().unwrap();
        let cache = ScanNerCache::new();
        let text = "Hannah Bergmann";
        let input = ScanInput::new(text, Gate::RagChunk).with_hint(ContentHint::Prose);
        let tokens: Vec<_> = detector
            .model
            .as_ref()
            .unwrap()
            .tokenizer
            .pieces_range(text, 0, text.len(), detector.config.max_seq_len - 2)
            .collect();
        cache.insert(
            cache.key_for(&tokens),
            CachedWindowPreds::Words(Arc::from([CompactWordPred {
                label: BioLabel::Outside,
                prob: 1.0,
                entity_prob: 0.0,
            }])),
        );
        assert!(
            detector
                .detect_batch_with_scan_cache(&[input], &cache, 1)
                .is_err()
        );
    }

    #[test]
    fn prose_list_preserves_context_after_comma() {
        let text = concat!(
            "  nur als ganzer Zeichenkettenwert von der IP-Erkennung ausgenommen.\n",
            "  Ein Port, ein Netzpräfix oder ein Wert in einer Liste fällt nicht darunter.\n",
        );
        let at = text.find("Ein Port,").unwrap();
        let input = ScanInput::new(text, Gate::RagChunk).with_hint(ContentHint::Prose);
        let detector = Stage2NerDetector::bundled().unwrap();
        assert!(
            !detector
                .detect(&input)
                .unwrap()
                .iter()
                .any(|f| f.span.start() == at)
        );
    }

    #[test]
    fn escaped_invoice_keeps_addressee_after_postal_address() {
        let text = include_str!("../../../../testdata/dach-corpus/business_docs.json");
        let at = text.find("Herrn Lukas Lindner").unwrap() + "Herrn ".len();
        let input = ScanInput::new(text, Gate::RagChunk).with_hint(ContentHint::Structured);
        let detector = Stage2NerDetector::bundled().unwrap();
        let found = detector.detect(&input).unwrap();
        assert!(found.iter().any(|f| f.entity_type == EntityType::Person
            && f.span.start() == at
            && f.span.end() == at + "Lukas Lindner".len()));
    }
}
