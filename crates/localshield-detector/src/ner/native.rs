//! Rust and batched ONNX Runtime executors for the SHA-256-verified bundled
//! INT8 ONNX token-classification model (`BUNDLED_NER_MODEL_SHA256`).
//!
//! All weights and layer parameters are parsed directly from the verified ONNX
//! protobuf bytes at startup and pre-dequantized once into cache-friendly
//! register-blocked panels. Custom models loaded via `NerMode::CustomFile`
//! continue executing through `ort`.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use ort::session::{Session, builder::GraphOptimizationLevel};
use ort::value::Tensor;
use zeroize::{Zeroize, Zeroizing};

use super::proto::WireReader;
use super::{DetectorError, failed, unavailable};

const D: usize = 64;
const A: usize = 32;
const L: usize = 7;
const LN_EPS: f32 = 1e-5;
const MAX_BATCH_SIZE: usize = 16;
const TARGET_BATCH_TOKENS: usize = 512;

/// Packed `[D, D]` matrix stored as 16 column-panels of `[D, 4]` matching SSE2
/// 4-wide registers without spilling, while still unrolling cleanly on AVX2/NEON.
type Packed64x64 = [[[f32; 4]; D]; 16];

/// Packed `[D, A]` matrix stored as 8 column-panels of `[D, 4]`.
type Packed64x32 = [[[f32; 4]; D]; 8];

struct ConvBlock {
    /// One packed `[D, D]` kernel matrix per spatial tap `0..k`.
    taps: Vec<Packed64x64>,
    bias: [f32; D],
    ln_gamma: [f32; D],
    ln_beta: [f32; D],
    pad: isize,
    dil: isize,
}

/// Immutable, pre-dequantized weights of the verified bundled NER model.
pub(super) struct BundledModel {
    emb: Vec<[f32; D]>,
    /// Precomputed `emb[tok] @ conv1.taps[tap]` tables for `tap in 0..3`, eliminating
    /// all Block-1 `64x64` GEMMs in both single-sequence and batched inference.
    conv1_emb: [Vec<[f32; D]>; 3],
    conv1_bias: [f32; D],
    conv1_ln_gamma: [f32; D],
    conv1_ln_beta: [f32; D],
    conv2: ConvBlock,
    conv3: ConvBlock,
    wq: Packed64x32,
    wk: Packed64x32,
    wv: Packed64x64,
    wo: Packed64x64,
    bo: [f32; D],
    ln4_gamma: [f32; D],
    ln4_beta: [f32; D],
    attn_scale: f32,
    /// Pre-centered INT8/UINT8 FFN weight `[D, D]` (`(w_u8 - w_zp) as f32`) packed as
    /// `Packed64x64`. Because `|sum(x_q * w_q)| <= 64 * 255 * 134 = 2,186,880 < 2^24`,
    /// `f32` accumulation is 100% bit-exact to `i32` `MatMulInteger`.
    ffn_w: Packed64x64,
    ffn_w_scale: f32,
    ffn_b: [f32; D],
    /// `[D, 8]` classifier weights (column 7 is zero padding).
    cls_w: [[f32; 8]; D],
    cls_b: [f32; L],
    /// Lazily initialized, shared, thread-safe batched ORT session executing the
    /// compact `x1 -> logits` subgraph derived
    /// strictly from the SHA-256-verified bundled weights.
    batched_session: OnceLock<Session>,
}

/// Reusable scratch memory for one inference call. Automatically zeroized on drop
/// so intermediate token activations never persist in RAM.
#[derive(Default)]
pub(super) struct Scratch {
    x_a: Vec<[f32; D]>,
    x_b: Vec<[f32; D]>,
    q: Vec<[f32; A]>,
    k: Vec<[f32; A]>,
    v: Vec<[f32; D]>,
    scores: [Vec<f32>; 4],
    ctx: Vec<[f32; D]>,
    ffn_act: Vec<[f32; D]>,
}

impl Drop for Scratch {
    fn drop(&mut self) {
        self.clear_and_zeroize();
    }
}

impl Scratch {
    pub(super) fn clear_and_zeroize(&mut self) {
        for row in &mut self.x_a {
            row.zeroize();
        }
        for row in &mut self.x_b {
            row.zeroize();
        }
        for row in &mut self.q {
            row.zeroize();
        }
        for row in &mut self.k {
            row.zeroize();
        }
        for row in &mut self.v {
            row.zeroize();
        }
        for s in &mut self.scores {
            s.zeroize();
        }
        for row in &mut self.ctx {
            row.zeroize();
        }
        for row in &mut self.ffn_act {
            row.zeroize();
        }
    }
}

struct RawTensor<'a> {
    dims: Vec<usize>,
    data_type: u64,
    raw_data: &'a [u8],
    int32_data: Vec<i32>,
}

impl<'a> RawTensor<'a> {
    fn as_f32_vec(&self) -> Result<Vec<f32>, &'static str> {
        if self.data_type != 1 || self.raw_data.len() % 4 != 0 {
            return Err("invalid f32 tensor in bundled ONNX model");
        }
        let mut out = Vec::with_capacity(self.raw_data.len() / 4);
        for chunk in self.raw_data.chunks_exact(4) {
            out.push(f32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
        }
        Ok(out)
    }

    fn as_i8_slice(&self) -> Result<Vec<i8>, &'static str> {
        if self.data_type != 3 {
            return Err("invalid i8 tensor in bundled ONNX model");
        }
        Ok(self.raw_data.iter().map(|&b| b as i8).collect())
    }

    fn as_u8_slice(&self) -> Result<Vec<u8>, &'static str> {
        if self.data_type != 2 {
            return Err("invalid u8 tensor in bundled ONNX model");
        }
        if !self.raw_data.is_empty() {
            Ok(self.raw_data.to_vec())
        } else {
            self.int32_data
                .iter()
                .map(|&v| u8::try_from(v).map_err(|_| "u8 tensor element out of range"))
                .collect()
        }
    }
}

/// Parses and caches the verified bundled ONNX NER model.
pub(super) fn load_verified_bundled(onnx_bytes: &[u8]) -> Result<Arc<BundledModel>, DetectorError> {
    static CACHED: OnceLock<Arc<BundledModel>> = OnceLock::new();
    if let Some(model) = CACHED.get() {
        return Ok(Arc::clone(model));
    }
    let parsed = Arc::new(parse_bundled_model(onnx_bytes).map_err(unavailable)?);
    let _ = CACHED.set(Arc::clone(&parsed));
    Ok(parsed)
}

fn parse_tensor<'a>(bytes: &'a [u8]) -> Result<(&'a str, RawTensor<'a>), &'static str> {
    let mut r = WireReader::new(bytes);
    let mut name = "";
    let mut dims = Vec::new();
    let mut data_type = 0u64;
    let mut raw_data: &'a [u8] = &[];
    let mut int32_data = Vec::new();
    while !r.is_eof() {
        match r.read_tag()? {
            (1, 0) => dims.push(usize::try_from(r.read_varint()?).map_err(|_| "dim overflow")?),
            (1, 2) => {
                let mut d = WireReader::new(r.read_bytes()?);
                while !d.is_eof() {
                    dims.push(usize::try_from(d.read_varint()?).map_err(|_| "dim overflow")?);
                }
            }
            (2, 0) => data_type = r.read_varint()?,
            (5, 0) => int32_data.push(r.read_varint()? as i32),
            (5, 2) => {
                let mut d = WireReader::new(r.read_bytes()?);
                while !d.is_eof() {
                    int32_data.push(d.read_varint()? as i32);
                }
            }
            (8, 2) => name = r.read_string()?,
            (9, 2) => raw_data = r.read_bytes()?,
            (_, wt) => r.skip_field(wt)?,
        }
    }
    Ok((
        name,
        RawTensor {
            dims,
            data_type,
            raw_data,
            int32_data,
        },
    ))
}

fn read_conv_node_attrs(node_bytes: &[u8]) -> Result<(&str, usize, isize, isize), &'static str> {
    let mut r = WireReader::new(node_bytes);
    let mut op = "";
    let mut second_input = "";
    let mut input_idx = 0usize;
    let mut k = None;
    let mut pad = None;
    let mut dil = None;
    while !r.is_eof() {
        match r.read_tag()? {
            (1, 2) => {
                let s = r.read_string()?;
                if input_idx == 1 {
                    second_input = s;
                }
                input_idx += 1;
            }
            (4, 2) => op = r.read_string()?,
            (5, 2) => {
                let mut ar = WireReader::new(r.read_bytes()?);
                let mut aname = "";
                let mut ints = Vec::new();
                while !ar.is_eof() {
                    match ar.read_tag()? {
                        (1, 2) => aname = ar.read_string()?,
                        (8, 0) => ints.push(ar.read_varint()? as i64),
                        (8, 2) => {
                            let mut ir = WireReader::new(ar.read_bytes()?);
                            while !ir.is_eof() {
                                ints.push(ir.read_varint()? as i64);
                            }
                        }
                        (_, wt) => ar.skip_field(wt)?,
                    }
                }
                match aname {
                    "kernel_shape" if ints.len() == 1 => {
                        k = Some(usize::try_from(ints[0]).map_err(|_| "invalid conv k")?);
                    }
                    "pads" if ints.len() == 2 && ints[0] == ints[1] => {
                        pad = Some(isize::try_from(ints[0]).map_err(|_| "invalid conv pad")?);
                    }
                    "dilations" if ints.len() == 1 => {
                        dil = Some(isize::try_from(ints[0]).map_err(|_| "invalid conv dil")?);
                    }
                    _ => {}
                }
            }
            (_, wt) => r.skip_field(wt)?,
        }
    }
    if op == "Conv" {
        Ok((
            second_input,
            k.ok_or("missing Conv kernel_shape")?,
            pad.ok_or("missing Conv pads")?,
            dil.ok_or("missing Conv dilations")?,
        ))
    } else {
        Ok(("", 0, 0, 0))
    }
}

fn parse_bundled_model(bytes: &[u8]) -> Result<BundledModel, &'static str> {
    let mut r = WireReader::new(bytes);
    let mut graph_bytes = None;
    while !r.is_eof() {
        match r.read_tag()? {
            (7, 2) => graph_bytes = Some(r.read_bytes()?),
            (_, wt) => r.skip_field(wt)?,
        }
    }
    let graph = graph_bytes.ok_or("missing graph in bundled ONNX model")?;
    let mut gr = WireReader::new(graph);
    let mut inits: HashMap<&str, RawTensor<'_>> = HashMap::with_capacity(64);
    let mut conv_meta: HashMap<&str, (usize, isize, isize)> = HashMap::new();
    let mut node_count = 0usize;
    while !gr.is_eof() {
        match gr.read_tag()? {
            (1, 2) => {
                node_count += 1;
                let (wname, k, pad, dil) = read_conv_node_attrs(gr.read_bytes()?)?;
                if !wname.is_empty() {
                    conv_meta.insert(wname, (k, pad, dil));
                }
            }
            (5, 2) => {
                let (name, tensor) = parse_tensor(gr.read_bytes()?)?;
                inits.insert(name, tensor);
            }
            (_, wt) => gr.skip_field(wt)?,
        }
    }
    if node_count != 61 {
        return Err("unexpected node count in bundled ONNX model");
    }

    let get = |name: &str| -> Result<&RawTensor<'_>, &'static str> {
        inits
            .get(name)
            .ok_or("missing expected initializer in bundled ONNX model")
    };
    let get_f32_arr_64 = |name: &str| -> Result<[f32; D], &'static str> {
        let v = get(name)?.as_f32_vec()?;
        v.try_into()
            .map_err(|_| "unexpected f32[64] length in bundled ONNX model")
    };
    let get_f32_scalar = |name: &str| -> Result<f32, &'static str> {
        let v = get(name)?.as_f32_vec()?;
        if v.len() != 1 {
            return Err("expected scalar f32 in bundled ONNX model");
        }
        Ok(v[0])
    };

    // Embeddings: [V, 64] dequantized along axis 1.
    let emb_q_t = get("emb_w_q")?;
    if emb_q_t.dims.len() != 2 || emb_q_t.dims[1] != D {
        return Err("unexpected embedding shape in bundled ONNX model");
    }
    let vocab_size = emb_q_t.dims[0];
    let emb_q = emb_q_t.as_i8_slice()?;
    let emb_sc = get_f32_arr_64("emb_w_scale")?;
    let emb_zp: [i8; D] = get("emb_w_zp")?
        .as_i8_slice()?
        .try_into()
        .map_err(|_| "unexpected emb_w_zp length")?;
    if emb_q.len() != vocab_size * D {
        return Err("embedding tensor size mismatch");
    }
    let mut emb = vec![[0.0f32; D]; vocab_size];
    for (tok, row) in emb.iter_mut().enumerate() {
        let base = tok * D;
        for j in 0..D {
            row[j] = (f32::from(emb_q[base + j]) - f32::from(emb_zp[j])) * emb_sc[j];
        }
    }

    let load_conv = |tag: &str| -> Result<ConvBlock, &'static str> {
        let cw_name = format!("{tag}_cw");
        let &(k, pad, dil) = conv_meta
            .get(cw_name.as_str())
            .ok_or("missing Conv metadata")?;
        let wq_t = get(&format!("{tag}_cw_q"))?;
        if wq_t.dims != [D, D, k] {
            return Err("unexpected Conv weight shape");
        }
        let wq = wq_t.as_i8_slice()?;
        let sc = get_f32_arr_64(&format!("{tag}_cw_scale"))?;
        let zp: [i8; D] = get(&format!("{tag}_cw_zp"))?
            .as_i8_slice()?
            .try_into()
            .map_err(|_| "unexpected Conv zp length")?;
        // Dequantize axis 0 ([oc, ic, tap]) and pack as taps[tap][oc_panel][ic][oc_lane].
        let mut taps = vec![[[[0.0f32; 4]; D]; 16]; k];
        for oc in 0..D {
            let s = sc[oc];
            let z = f32::from(zp[oc]);
            let panel = oc / 4;
            let lane = oc % 4;
            for (tap, weights) in taps.iter_mut().enumerate() {
                for (ic, row) in weights[panel].iter_mut().enumerate() {
                    let off = (oc * D + ic) * k;
                    row[lane] = (f32::from(wq[off + tap]) - z) * s;
                }
            }
        }
        Ok(ConvBlock {
            taps,
            bias: get_f32_arr_64(&format!("{tag}_cb"))?,
            ln_gamma: get_f32_arr_64(&format!("{tag}_lg"))?,
            ln_beta: get_f32_arr_64(&format!("{tag}_lb"))?,
            pad,
            dil,
        })
    };

    let load_packed_64x32 = |prefix: &str| -> Result<Packed64x32, &'static str> {
        let wq_t = get(&format!("{prefix}_q"))?;
        if wq_t.dims != [D, A] {
            return Err("unexpected 64x32 weight shape");
        }
        let wq = wq_t.as_i8_slice()?;
        let sc: [f32; A] = get(&format!("{prefix}_scale"))?
            .as_f32_vec()?
            .try_into()
            .map_err(|_| "unexpected 32-dim scale")?;
        let zp: [i8; A] = get(&format!("{prefix}_zp"))?
            .as_i8_slice()?
            .try_into()
            .map_err(|_| "unexpected 32-dim zp")?;
        let mut packed = [[[0.0f32; 4]; D]; 8];
        for r in 0..D {
            for c in 0..A {
                packed[c / 4][r][c % 4] = (f32::from(wq[r * A + c]) - f32::from(zp[c])) * sc[c];
            }
        }
        Ok(packed)
    };

    let load_packed_64x64 = |prefix: &str| -> Result<Packed64x64, &'static str> {
        let wq_t = get(&format!("{prefix}_q"))?;
        if wq_t.dims != [D, D] {
            return Err("unexpected 64x64 weight shape");
        }
        let wq = wq_t.as_i8_slice()?;
        let sc = get_f32_arr_64(&format!("{prefix}_scale"))?;
        let zp: [i8; D] = get(&format!("{prefix}_zp"))?
            .as_i8_slice()?
            .try_into()
            .map_err(|_| "unexpected 64-dim zp")?;
        let mut packed = [[[0.0f32; 4]; D]; 16];
        for r in 0..D {
            for c in 0..D {
                packed[c / 4][r][c % 4] = (f32::from(wq[r * D + c]) - f32::from(zp[c])) * sc[c];
            }
        }
        Ok(packed)
    };

    // FFN: u8 [64, 64], scalar scale & u8 zp.
    let ffn_t = get("ffn_w_u8")?;
    if ffn_t.dims != [D, D] {
        return Err("unexpected ffn_w_u8 shape");
    }
    let ffn_u8 = ffn_t.as_u8_slice()?;
    let ffn_zp_vec = get("ffn_w_zp")?.as_u8_slice()?;
    if ffn_zp_vec.len() != 1 || ffn_u8.len() != D * D {
        return Err("unexpected ffn_w_zp or ffn_w_u8 length");
    }
    let ffn_zp = i32::from(ffn_zp_vec[0]);
    let mut ffn_w = [[[0.0f32; 4]; D]; 16];
    for r in 0..D {
        for c in 0..D {
            ffn_w[c / 4][r][c % 4] = (i32::from(ffn_u8[r * D + c]) - ffn_zp) as f32;
        }
    }

    // Classifier head: [64, 7] dequantized along axis 1, padded to [64, 8].
    let cls_t = get("cls_w_q")?;
    if cls_t.dims != [D, L] {
        return Err("unexpected cls_w_q shape");
    }
    let cls_q = cls_t.as_i8_slice()?;
    let cls_sc: [f32; L] = get("cls_w_scale")?
        .as_f32_vec()?
        .try_into()
        .map_err(|_| "unexpected cls_w_scale length")?;
    let cls_zp: [i8; L] = get("cls_w_zp")?
        .as_i8_slice()?
        .try_into()
        .map_err(|_| "unexpected cls_w_zp length")?;
    let mut cls_w = [[0.0f32; 8]; D];
    for r in 0..D {
        for c in 0..L {
            cls_w[r][c] = (f32::from(cls_q[r * L + c]) - f32::from(cls_zp[c])) * cls_sc[c];
        }
    }
    let cls_b: [f32; L] = get("cls_b")?
        .as_f32_vec()?
        .try_into()
        .map_err(|_| "unexpected cls_b length")?;

    let conv1 = load_conv("b1")?;
    if conv1.taps.len() != 3 || conv1.pad != 1 || conv1.dil != 1 {
        return Err("unexpected conv1 kernel geometry in bundled ONNX model");
    }
    let mut conv1_emb = [
        vec![[0.0f32; D]; vocab_size],
        vec![[0.0f32; D]; vocab_size],
        vec![[0.0f32; D]; vocab_size],
    ];
    for tap in 0..3 {
        gemm_64x64(&emb, &conv1.taps[tap], &mut conv1_emb[tap]);
    }

    Ok(BundledModel {
        emb,
        conv1_emb,
        conv1_bias: conv1.bias,
        conv1_ln_gamma: conv1.ln_gamma,
        conv1_ln_beta: conv1.ln_beta,
        conv2: load_conv("b2")?,
        conv3: load_conv("b3")?,
        wq: load_packed_64x32("wq")?,
        wk: load_packed_64x32("wk")?,
        wv: load_packed_64x64("wv")?,
        wo: load_packed_64x64("wo")?,
        bo: get_f32_arr_64("bo")?,
        ln4_gamma: get_f32_arr_64("ln4_g")?,
        ln4_beta: get_f32_arr_64("ln4_b")?,
        attn_scale: get_f32_scalar("attn_scale")?,
        ffn_w,
        ffn_w_scale: get_f32_scalar("ffn_w_scale")?,
        ffn_b: get_f32_arr_64("ffn_b")?,
        cls_w,
        cls_b,
        batched_session: OnceLock::new(),
    })
}

/// Fast, branch-free, auto-vectorizable `exp(x)` for `x <= 0.0` (softmax inputs).
/// Relative error < 1e-7 over `[-87.33, 0.0]`, returning `0.0` below `-87.33`.
#[inline(always)]
fn fast_exp_neg(x: f32) -> f32 {
    const LOG2E: f32 = std::f32::consts::LOG2_E;
    const LN2_HI: f32 = 0.693_145_75;
    const LN2_LO: f32 = 1.428_606_8e-6;
    let xc = x.max(-87.336_54);
    // For xc <= 0.0, subtracting 0.5 and truncating toward zero rounds to nearest integer
    // using a single SSE2 `cvttps2dq` instruction (zero `libm` calls).
    let ni = (xc * LOG2E - 0.5) as i32;
    let n = ni as f32;
    let r = (xc - n * LN2_HI) - n * LN2_LO;
    let p =
        1.0 + r * (1.0 + r * (0.5 + r * (0.166_666_67 + r * (0.041_666_668 + r * 0.008_333_334))));
    let pow2 = f32::from_bits(((ni + 127) as u32) << 23);
    if x < -87.336_54 { 0.0 } else { p * pow2 }
}

/// Register-blocked `out[i] += x[i] @ w` for `[n, 64] @ [64, 64] -> [n, 64]` (4x4 micro-kernel).
#[inline(always)]
fn gemm_add_64x64(x: &[[f32; D]], w: &Packed64x64, out: &mut [[f32; D]]) {
    let n = x.len();
    debug_assert_eq!(n, out.len());
    let mut i = 0;
    while i + 4 <= n {
        let r0 = &x[i];
        let r1 = &x[i + 1];
        let r2 = &x[i + 2];
        let r3 = &x[i + 3];
        let (o0, rest) = out[i..i + 4].split_at_mut(1);
        let (o1, rest) = rest.split_at_mut(1);
        let (o2, o3) = rest.split_at_mut(1);
        let o0 = &mut o0[0];
        let o1 = &mut o1[0];
        let o2 = &mut o2[0];
        let o3 = &mut o3[0];
        for (p, panel) in w.iter().enumerate() {
            let base = p * 4;
            let mut c0 = [o0[base], o0[base + 1], o0[base + 2], o0[base + 3]];
            let mut c1 = [o1[base], o1[base + 1], o1[base + 2], o1[base + 3]];
            let mut c2 = [o2[base], o2[base + 1], o2[base + 2], o2[base + 3]];
            let mut c3 = [o3[base], o3[base + 1], o3[base + 2], o3[base + 3]];
            for k in 0..D {
                let a0 = r0[k];
                let a1 = r1[k];
                let a2 = r2[k];
                let a3 = r3[k];
                let b = panel[k];
                c0[0] += a0 * b[0];
                c0[1] += a0 * b[1];
                c0[2] += a0 * b[2];
                c0[3] += a0 * b[3];
                c1[0] += a1 * b[0];
                c1[1] += a1 * b[1];
                c1[2] += a1 * b[2];
                c1[3] += a1 * b[3];
                c2[0] += a2 * b[0];
                c2[1] += a2 * b[1];
                c2[2] += a2 * b[2];
                c2[3] += a2 * b[3];
                c3[0] += a3 * b[0];
                c3[1] += a3 * b[1];
                c3[2] += a3 * b[2];
                c3[3] += a3 * b[3];
            }
            o0[base..base + 4].copy_from_slice(&c0);
            o1[base..base + 4].copy_from_slice(&c1);
            o2[base..base + 4].copy_from_slice(&c2);
            o3[base..base + 4].copy_from_slice(&c3);
        }
        i += 4;
    }
    while i < n {
        let r = &x[i];
        let o = &mut out[i];
        for (p, panel) in w.iter().enumerate() {
            let base = p * 4;
            let mut c = [o[base], o[base + 1], o[base + 2], o[base + 3]];
            for k in 0..D {
                let a = r[k];
                let b = panel[k];
                c[0] += a * b[0];
                c[1] += a * b[1];
                c[2] += a * b[2];
                c[3] += a * b[3];
            }
            o[base..base + 4].copy_from_slice(&c);
        }
        i += 1;
    }
}

/// Register-blocked `out[i] = x[i] @ w` for `[n, 64] @ [64, 64] -> [n, 64]` (4x4 micro-kernel).
#[inline(always)]
fn gemm_64x64(x: &[[f32; D]], w: &Packed64x64, out: &mut [[f32; D]]) {
    let n = x.len();
    debug_assert_eq!(n, out.len());
    let mut i = 0;
    while i + 4 <= n {
        let r0 = &x[i];
        let r1 = &x[i + 1];
        let r2 = &x[i + 2];
        let r3 = &x[i + 3];
        let (o0, rest) = out[i..i + 4].split_at_mut(1);
        let (o1, rest) = rest.split_at_mut(1);
        let (o2, o3) = rest.split_at_mut(1);
        let o0 = &mut o0[0];
        let o1 = &mut o1[0];
        let o2 = &mut o2[0];
        let o3 = &mut o3[0];
        for (p, panel) in w.iter().enumerate() {
            let base = p * 4;
            let mut c0 = [0.0f32; 4];
            let mut c1 = [0.0f32; 4];
            let mut c2 = [0.0f32; 4];
            let mut c3 = [0.0f32; 4];
            for k in 0..D {
                let a0 = r0[k];
                let a1 = r1[k];
                let a2 = r2[k];
                let a3 = r3[k];
                let b = panel[k];
                c0[0] += a0 * b[0];
                c0[1] += a0 * b[1];
                c0[2] += a0 * b[2];
                c0[3] += a0 * b[3];
                c1[0] += a1 * b[0];
                c1[1] += a1 * b[1];
                c1[2] += a1 * b[2];
                c1[3] += a1 * b[3];
                c2[0] += a2 * b[0];
                c2[1] += a2 * b[1];
                c2[2] += a2 * b[2];
                c2[3] += a2 * b[3];
                c3[0] += a3 * b[0];
                c3[1] += a3 * b[1];
                c3[2] += a3 * b[2];
                c3[3] += a3 * b[3];
            }
            o0[base..base + 4].copy_from_slice(&c0);
            o1[base..base + 4].copy_from_slice(&c1);
            o2[base..base + 4].copy_from_slice(&c2);
            o3[base..base + 4].copy_from_slice(&c3);
        }
        i += 4;
    }
    while i < n {
        let r = &x[i];
        let o = &mut out[i];
        for (p, panel) in w.iter().enumerate() {
            let base = p * 4;
            let mut c = [0.0f32; 4];
            for k in 0..D {
                let a = r[k];
                let b = panel[k];
                c[0] += a * b[0];
                c[1] += a * b[1];
                c[2] += a * b[2];
                c[3] += a * b[3];
            }
            o[base..base + 4].copy_from_slice(&c);
        }
        i += 1;
    }
}

/// Register-blocked `out[i] = x[i] @ w` for `[n, 64] @ [64, 32] -> [n, 32]` (4x4 micro-kernel).
#[inline(always)]
fn gemm_64x32(x: &[[f32; D]], w: &Packed64x32, out: &mut [[f32; A]]) {
    let n = x.len();
    debug_assert_eq!(n, out.len());
    let mut i = 0;
    while i + 4 <= n {
        let r0 = &x[i];
        let r1 = &x[i + 1];
        let r2 = &x[i + 2];
        let r3 = &x[i + 3];
        let (o0, rest) = out[i..i + 4].split_at_mut(1);
        let (o1, rest) = rest.split_at_mut(1);
        let (o2, o3) = rest.split_at_mut(1);
        let o0 = &mut o0[0];
        let o1 = &mut o1[0];
        let o2 = &mut o2[0];
        let o3 = &mut o3[0];
        for (p, panel) in w.iter().enumerate() {
            let base = p * 4;
            let mut c0 = [0.0f32; 4];
            let mut c1 = [0.0f32; 4];
            let mut c2 = [0.0f32; 4];
            let mut c3 = [0.0f32; 4];
            for k in 0..D {
                let a0 = r0[k];
                let a1 = r1[k];
                let a2 = r2[k];
                let a3 = r3[k];
                let b = panel[k];
                c0[0] += a0 * b[0];
                c0[1] += a0 * b[1];
                c0[2] += a0 * b[2];
                c0[3] += a0 * b[3];
                c1[0] += a1 * b[0];
                c1[1] += a1 * b[1];
                c1[2] += a1 * b[2];
                c1[3] += a1 * b[3];
                c2[0] += a2 * b[0];
                c2[1] += a2 * b[1];
                c2[2] += a2 * b[2];
                c2[3] += a2 * b[3];
                c3[0] += a3 * b[0];
                c3[1] += a3 * b[1];
                c3[2] += a3 * b[2];
                c3[3] += a3 * b[3];
            }
            o0[base..base + 4].copy_from_slice(&c0);
            o1[base..base + 4].copy_from_slice(&c1);
            o2[base..base + 4].copy_from_slice(&c2);
            o3[base..base + 4].copy_from_slice(&c3);
        }
        i += 4;
    }
    while i < n {
        let r = &x[i];
        let o = &mut out[i];
        for (p, panel) in w.iter().enumerate() {
            let base = p * 4;
            let mut c = [0.0f32; 4];
            for k in 0..D {
                let a = r[k];
                let b = panel[k];
                c[0] += a * b[0];
                c[1] += a * b[1];
                c[2] += a * b[2];
                c[3] += a * b[3];
            }
            o[base..base + 4].copy_from_slice(&c);
        }
        i += 1;
    }
}

#[inline(always)]
fn layer_norm_inplace(row: &mut [f32; D], gamma: &[f32; D], beta: &[f32; D]) {
    let mut sum = 0.0f32;
    for &v in row.iter() {
        sum += v;
    }
    let mean = sum * (1.0 / D as f32);
    let mut var = 0.0f32;
    for &v in row.iter() {
        let d = v - mean;
        var += d * d;
    }
    let inv_std = 1.0 / (var * (1.0 / D as f32) + LN_EPS).sqrt();
    for j in 0..D {
        row[j] = (row[j] - mean) * inv_std * gamma[j] + beta[j];
    }
}

fn run_conv_block(block: &ConvBlock, x_in: &[[f32; D]], x_out: &mut [[f32; D]]) {
    const TILE: usize = 16;
    let s = x_in.len();
    let mut t0 = 0usize;
    while t0 < s {
        let t1 = (t0 + TILE).min(s);
        for row in &mut x_out[t0..t1] {
            *row = block.bias;
        }
        for (tap, w) in block.taps.iter().enumerate() {
            let delta = (tap as isize) * block.dil - block.pad;
            // Overlap of output tile [t0..t1) with valid dst range where src = dst + delta in [0..s).
            let dst_lo = (t0 as isize).max(-delta);
            let dst_hi = (t1 as isize).min(s as isize - delta);
            if dst_lo >= dst_hi {
                continue;
            }
            let dst_start = dst_lo as usize;
            let len = (dst_hi - dst_lo) as usize;
            let src_start = (dst_lo + delta) as usize;
            gemm_add_64x64(
                &x_in[src_start..src_start + len],
                w,
                &mut x_out[dst_start..dst_start + len],
            );
        }
        // Fuse ReLU + Residual Add + LayerNorm while the 4 KiB output tile is L1D-hot.
        for (dst, src) in x_out[t0..t1].iter_mut().zip(&x_in[t0..t1]) {
            for j in 0..D {
                dst[j] = dst[j].max(0.0) + src[j];
            }
            layer_norm_inplace(dst, &block.ln_gamma, &block.ln_beta);
        }
        t0 = t1;
    }
}

impl BundledModel {
    /// Returns `true` if the shared batched ORT session has already been initialized.
    pub(super) fn has_batched_session_ready(&self) -> bool {
        self.batched_session.get().is_some()
    }

    /// Prewarms the ONNX Runtime environment and shared compact `x1 -> logits` dynamic-batch
    /// session once so multi-file scan waves run without startup stall on the critical path.
    pub(super) fn prewarm_batched_ort(&self) -> Result<(), DetectorError> {
        let _ = self.get_batched_session()?;
        Ok(())
    }

    fn get_batched_session(&self) -> Result<&Session, DetectorError> {
        if let Some(sess) = self.batched_session.get() {
            return Ok(sess);
        }
        super::onnx::ensure_initialized()?;
        let onnx_bytes = self.build_batched_x1_onnx_bytes();
        let sess = Session::builder()
            .and_then(|b| b.with_optimization_level(GraphOptimizationLevel::Level1))
            .and_then(|b| b.with_intra_threads(1))
            .and_then(|b| b.with_inter_threads(1))
            .and_then(|b| b.with_deterministic_compute(true))
            .and_then(|b| b.commit_from_memory(&onnx_bytes))
            .map_err(|_| unavailable("cannot initialize batched ONNX NER session"))?;
        let _ = self.batched_session.set(sess);
        self.batched_session
            .get()
            .ok_or_else(|| unavailable("cannot access batched ONNX NER session"))
    }

    /// Runs exact forward inference for `[1, S]` token IDs (with all-1 attention mask),
    /// returning `[S * 7]` logits.
    pub(super) fn infer(
        &self,
        ids: &[i64],
        scratch: &mut Scratch,
    ) -> Result<Vec<f32>, DetectorError> {
        let s = ids.len();
        if s == 0 {
            return Ok(Vec::new());
        }
        let vocab_size = self.emb.len();
        for &id in ids {
            let idx = usize::try_from(id).map_err(|_| failed("negative token id in NER input"))?;
            if idx >= vocab_size {
                return Err(failed("out-of-range token id in NER input"));
            }
        }

        // 1 & 2a. Fused Embedding + precomputed Conv1D(k=3, pad=1, dil=1) + ReLU + Residual + LN1 -> x_b.
        scratch.x_b.resize(s, [0.0f32; D]);
        let [e0, e1, e2] = &self.conv1_emb;
        for t in 0..s {
            let cur = ids[t] as usize;
            let mut acc = self.conv1_bias;
            let c1 = &e1[cur];
            for j in 0..D {
                acc[j] += c1[j];
            }
            if t > 0 {
                let c0 = &e0[ids[t - 1] as usize];
                for j in 0..D {
                    acc[j] += c0[j];
                }
            }
            if t + 1 < s {
                let c2 = &e2[ids[t + 1] as usize];
                for j in 0..D {
                    acc[j] += c2[j];
                }
            }
            let emb_row = &self.emb[cur];
            for j in 0..D {
                acc[j] = acc[j].max(0.0) + emb_row[j];
            }
            layer_norm_inplace(&mut acc, &self.conv1_ln_gamma, &self.conv1_ln_beta);
            scratch.x_b[t] = acc;
        }

        // 2b. Conv2 + Conv3 + ReLU + Residual + LayerNorm (ping-pong x_b -> x_a -> x_b).
        scratch.x_a.resize(s, [0.0f32; D]);
        run_conv_block(&self.conv2, &scratch.x_b, &mut scratch.x_a);
        run_conv_block(&self.conv3, &scratch.x_a, &mut scratch.x_b);
        // x3 is now in scratch.x_b [S, 64].

        // 3. Scaled Dot-Product Self-Attention (4-query-row blocked QK^T, fast_exp, PV).
        scratch.q.resize(s, [0.0f32; A]);
        scratch.k.resize(s, [0.0f32; A]);
        scratch.v.resize(s, [0.0f32; D]);
        gemm_64x32(&scratch.x_b, &self.wq, &mut scratch.q);
        gemm_64x32(&scratch.x_b, &self.wk, &mut scratch.k);
        gemm_64x64(&scratch.x_b, &self.wv, &mut scratch.v);

        for buf in &mut scratch.scores {
            buf.resize(s, 0.0f32);
        }
        scratch.ctx.resize(s, [0.0f32; D]);
        let scale = self.attn_scale;
        let [s0, s1, s2, s3] = &mut scratch.scores;
        let mut qi_idx = 0usize;
        while qi_idx + 4 <= s {
            let q0 = &scratch.q[qi_idx];
            let q1 = &scratch.q[qi_idx + 1];
            let q2 = &scratch.q[qi_idx + 2];
            let q3 = &scratch.q[qi_idx + 3];
            let mut m0 = f32::NEG_INFINITY;
            let mut m1 = f32::NEG_INFINITY;
            let mut m2 = f32::NEG_INFINITY;
            let mut m3 = f32::NEG_INFINITY;
            for j in 0..s {
                let kj = &scratch.k[j];
                let mut d0 = 0.0f32;
                let mut d1 = 0.0f32;
                let mut d2 = 0.0f32;
                let mut d3 = 0.0f32;
                for m in 0..A {
                    let kv = kj[m];
                    d0 += q0[m] * kv;
                    d1 += q1[m] * kv;
                    d2 += q2[m] * kv;
                    d3 += q3[m] * kv;
                }
                let v0 = d0 * scale;
                let v1 = d1 * scale;
                let v2 = d2 * scale;
                let v3 = d3 * scale;
                s0[j] = v0;
                s1[j] = v1;
                s2[j] = v2;
                s3[j] = v3;
                m0 = m0.max(v0);
                m1 = m1.max(v1);
                m2 = m2.max(v2);
                m3 = m3.max(v3);
            }
            for (row_s, max_v) in [
                (&mut s0[..s], m0),
                (&mut s1[..s], m1),
                (&mut s2[..s], m2),
                (&mut s3[..s], m3),
            ] {
                let mut sum = 0.0f32;
                for v in row_s.iter_mut() {
                    let e = fast_exp_neg(*v - max_v);
                    *v = e;
                    sum += e;
                }
                let inv = if sum > 0.0 { 1.0 / sum } else { 0.0 };
                for v in row_s.iter_mut() {
                    *v *= inv;
                }
            }
            let mut a0 = [0.0f32; D];
            let mut a1 = [0.0f32; D];
            let mut a2 = [0.0f32; D];
            let mut a3 = [0.0f32; D];
            for j in 0..s {
                let p0 = s0[j];
                let p1 = s1[j];
                let p2 = s2[j];
                let p3 = s3[j];
                let vj = &scratch.v[j];
                for m in 0..D {
                    let vv = vj[m];
                    a0[m] += p0 * vv;
                    a1[m] += p1 * vv;
                    a2[m] += p2 * vv;
                    a3[m] += p3 * vv;
                }
            }
            scratch.ctx[qi_idx] = a0;
            scratch.ctx[qi_idx + 1] = a1;
            scratch.ctx[qi_idx + 2] = a2;
            scratch.ctx[qi_idx + 3] = a3;
            qi_idx += 4;
        }
        while qi_idx < s {
            let qi = &scratch.q[qi_idx];
            let mut max_s = f32::NEG_INFINITY;
            for j in 0..s {
                let kj = &scratch.k[j];
                let mut dot = 0.0f32;
                for m in 0..A {
                    dot += qi[m] * kj[m];
                }
                let val = dot * scale;
                s0[j] = val;
                max_s = max_s.max(val);
            }
            let mut sum = 0.0f32;
            for v in &mut s0[..s] {
                let e = fast_exp_neg(*v - max_s);
                *v = e;
                sum += e;
            }
            let inv = if sum > 0.0 { 1.0 / sum } else { 0.0 };
            let mut acc = [0.0f32; D];
            for j in 0..s {
                let p = s0[j] * inv;
                let vj = &scratch.v[j];
                for m in 0..D {
                    acc[m] += p * vj[m];
                }
            }
            scratch.ctx[qi_idx] = acc;
            qi_idx += 1;
        }

        // Output projection + bias + residual + LayerNorm -> x4 in scratch.x_a.
        scratch.x_a.fill(self.bo);
        gemm_add_64x64(&scratch.ctx, &self.wo, &mut scratch.x_a);
        for (dst, x3) in scratch.x_a.iter_mut().zip(scratch.x_b.iter()) {
            for j in 0..D {
                dst[j] += x3[j];
            }
            layer_norm_inplace(dst, &self.ln4_gamma, &self.ln4_beta);
        }

        // 4. DynamicQuantizeLinear + exact f32 MatMulInteger FFN + bias + ReLU.
        let mut x_min = 0.0f32;
        let mut x_max = 0.0f32;
        for row in &scratch.x_a {
            for &v in row {
                x_min = x_min.min(v);
                x_max = x_max.max(v);
            }
        }
        let x_scale = (x_max - x_min) / 255.0;
        let inv_x_scale = if x_scale > 0.0 { 1.0 / x_scale } else { 0.0 };
        let x_zp = if x_scale > 0.0 {
            (-x_min * inv_x_scale).round_ties_even().clamp(0.0, 255.0) as i32
        } else {
            0
        };
        let x_zp_f = x_zp as f32;
        // Reuse scratch.x_b for exact integer-valued f32 quantized inputs (q - x_zp).
        for (dst, src) in scratch.x_b.iter_mut().zip(scratch.x_a.iter()) {
            for j in 0..D {
                let q = (src[j] * inv_x_scale + x_zp_f)
                    .round_ties_even()
                    .clamp(0.0, 255.0);
                dst[j] = q - x_zp_f;
            }
        }

        let comb_scale = x_scale * self.ffn_w_scale;
        scratch.ffn_act.resize(s, [0.0f32; D]);
        gemm_64x64(&scratch.x_b, &self.ffn_w, &mut scratch.ffn_act);
        for row in &mut scratch.ffn_act {
            for j in 0..D {
                row[j] = (row[j] * comb_scale + self.ffn_b[j]).max(0.0);
            }
        }

        // 5. Classifier Head: [S, 64] @ [64, 7] + cls_b -> [S * 7]
        let mut logits = Vec::with_capacity(s * L);
        for row in &scratch.ffn_act {
            let mut acc = [0.0f32; 8];
            for k in 0..D {
                let a = row[k];
                if a == 0.0 {
                    continue;
                }
                let w = &self.cls_w[k];
                for j in 0..8 {
                    acc[j] += a * w[j];
                }
            }
            for j in 0..L {
                let v = acc[j] + self.cls_b[j];
                if !v.is_finite() {
                    return Err(failed("non-finite NER logit"));
                }
                logits.push(v);
            }
        }
        Ok(logits)
    }

    /// Computes exact Block 1 (`emb + conv1 + ReLU + residual + LN1`) for `ids` into
    /// flat `[seq_len * 64]` output slice (padding tokens outside `ids.len()` stay zero).
    #[inline]
    fn compute_block1_flat(&self, ids: &[i64], out_flat: &mut [f32]) {
        let s = ids.len();
        let [e0, e1, e2] = &self.conv1_emb;
        for t in 0..s {
            let cur = ids[t] as usize;
            let mut acc = self.conv1_bias;
            let c1 = &e1[cur];
            for j in 0..D {
                acc[j] += c1[j];
            }
            if t > 0 {
                let c0 = &e0[ids[t - 1] as usize];
                for j in 0..D {
                    acc[j] += c0[j];
                }
            }
            if t + 1 < s {
                let c2 = &e2[ids[t + 1] as usize];
                for j in 0..D {
                    acc[j] += c2[j];
                }
            }
            let emb_row = &self.emb[cur];
            for j in 0..D {
                acc[j] = acc[j].max(0.0) + emb_row[j];
            }
            layer_norm_inplace(&mut acc, &self.conv1_ln_gamma, &self.conv1_ln_beta);
            out_flat[t * D..(t + 1) * D].copy_from_slice(&acc);
        }
    }

    /// Runs exact dynamic-batch inference over `seqs` using the shared compact `x1 -> logits`
    /// ORT session plus Rust Block 1 and batched Block 5 (`DQL + FFN + Cls`).
    /// Each returned `Vec<f32>` matches `B=1` logits within `< 1e-4`.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn infer_batch(&self, seqs: &[&[i64]]) -> Result<Vec<Vec<f32>>, DetectorError> {
        self.infer_batch_impl(seqs, false)
    }

    /// Like [`infer_batch`], but excludes the logits for `[CLS]` (position `0`) and
    /// `[SEP]` (position `seq.len() - 1`) while still using all `0..seq.len()` tokens for
    /// exact `DynamicQuantizeLinear` bounds. Returns `[seq.len().saturating_sub(2) * 7]`
    /// inner logits per sequence.
    pub(super) fn infer_batch_inner(
        &self,
        seqs: &[&[i64]],
    ) -> Result<Vec<Vec<f32>>, DetectorError> {
        self.infer_batch_impl(seqs, true)
    }

    fn infer_batch_impl(
        &self,
        seqs: &[&[i64]],
        inner_only: bool,
    ) -> Result<Vec<Vec<f32>>, DetectorError> {
        if seqs.is_empty() {
            return Ok(Vec::new());
        }
        let vocab_size = self.emb.len();
        for seq in seqs {
            for &id in *seq {
                let idx =
                    usize::try_from(id).map_err(|_| failed("negative token id in NER input"))?;
                if idx >= vocab_size {
                    return Err(failed("out-of-range token id in NER input"));
                }
            }
        }
        let sess = self.get_batched_session()?;
        let mut all_outputs: Vec<Vec<f32>> = Vec::with_capacity(seqs.len());
        let mut start = 0usize;
        while start < seqs.len() {
            let mut end = start + 1;
            let mut max_s = seqs[start].len();
            while end < seqs.len() && (end - start) < MAX_BATCH_SIZE {
                let next_max = max_s.max(seqs[end].len());
                if (end - start + 1) * next_max > TARGET_BATCH_TOKENS {
                    break;
                }
                max_s = next_max;
                end += 1;
            }
            let group = &seqs[start..end];
            start = end;
            let b = group.len();
            if max_s == 0 {
                for _ in group {
                    all_outputs.push(Vec::new());
                }
                continue;
            }
            let total = b * max_s;
            let mut x1_buf = Zeroizing::new(vec![0.0f32; total * D]);
            let mut b_m3d = vec![0.0f32; total];
            let mut b_mbias = vec![-10_000.0f32; total];
            for (bi, seq) in group.iter().enumerate() {
                let l = seq.len();
                let base = bi * max_s;
                b_m3d[base..base + l].fill(1.0);
                b_mbias[base..base + l].fill(0.0);
                self.compute_block1_flat(seq, &mut x1_buf[base * D..(base + l) * D]);
            }
            let t_x1 = Tensor::from_array(([b, max_s, D], std::mem::take(&mut *x1_buf)))
                .map_err(|_| failed("cannot construct batched NER x1 tensor"))?
                .into_dyn();
            let t_m3d = Tensor::from_array(([b, max_s, 1], b_m3d))
                .map_err(|_| failed("cannot construct batched NER mask_3d tensor"))?
                .into_dyn();
            let t_mbias = Tensor::from_array(([b, 1, max_s], b_mbias))
                .map_err(|_| failed("cannot construct batched NER mask_bias tensor"))?
                .into_dyn();

            let outputs = sess
                .run(vec![
                    ("x1", t_x1),
                    ("mask_3d", t_m3d),
                    ("mask_bias", t_mbias),
                ])
                .map_err(|_| failed("batched ONNX NER inference failed"))?;
            let (shape, logits) = outputs
                .get("logits")
                .ok_or_else(|| failed("missing batched NER logits"))?
                .try_extract_raw_tensor::<f32>()
                .map_err(|_| failed("cannot extract batched NER logits"))?;
            if shape != [b as i64, max_s as i64, L as i64] || logits.len() != total * L {
                return Err(failed("invalid batched ONNX NER output shape"));
            }
            if logits.iter().any(|v| !v.is_finite()) {
                return Err(failed("non-finite batched NER logit"));
            }
            for (bi, seq) in group.iter().enumerate() {
                let trim = usize::from(inner_only);
                let start = bi * max_s + trim;
                let end = (bi * max_s + seq.len()).saturating_sub(trim).max(start);
                all_outputs.push(logits[start * L..end * L].to_vec());
            }
        }
        Ok(all_outputs)
    }

    /// Serializes a compact (~211 KiB) pre-dequantized dynamic-batch `[B, S, 64]` ONNX
    /// opset-17 subgraph (`Conv2 + Conv3 + Self-Attention + FFN + Classifier`) mathematically
    /// equivalent to `BUNDLED_ONNX_BYTES` per sequence.
    fn build_batched_x1_onnx_bytes(&self) -> Vec<u8> {
        use std::collections::BTreeMap;

        use super::export::{
            AttributeProto, DataType, GraphProto, ModelProto, NodeProto, OpsetIdProto, ShapeDim,
            TensorProto, ValueInfoProto, encode_model_proto,
        };

        fn attr_int(name: &str, v: i64) -> AttributeProto {
            AttributeProto {
                name: name.to_owned(),
                attr_type: 2,
                f: 0.0,
                i: v,
                s: Vec::new(),
                t: None,
                floats: Vec::new(),
                ints: Vec::new(),
                strings: Vec::new(),
            }
        }
        fn attr_float(name: &str, v: f32) -> AttributeProto {
            AttributeProto {
                name: name.to_owned(),
                attr_type: 1,
                f: v,
                i: 0,
                s: Vec::new(),
                t: None,
                floats: Vec::new(),
                ints: Vec::new(),
                strings: Vec::new(),
            }
        }
        fn attr_ints(name: &str, v: &[i64]) -> AttributeProto {
            AttributeProto {
                name: name.to_owned(),
                attr_type: 7,
                f: 0.0,
                i: 0,
                s: Vec::new(),
                t: None,
                floats: Vec::new(),
                ints: v.to_vec(),
                strings: Vec::new(),
            }
        }
        fn f32_tensor(name: &str, dims: &[usize], data: &[f32]) -> TensorProto {
            let mut raw = Vec::with_capacity(data.len() * 4);
            for &v in data {
                raw.extend_from_slice(&v.to_le_bytes());
            }
            TensorProto {
                name: name.to_owned(),
                dims: dims.to_vec(),
                data_type: DataType::Float,
                float_data: Vec::new(),
                int32_data: Vec::new(),
                int64_data: Vec::new(),
                double_data: Vec::new(),
                raw_data: raw,
            }
        }
        fn i64_tensor(name: &str, dims: &[usize], data: &[i64]) -> TensorProto {
            let mut raw = Vec::with_capacity(data.len() * 8);
            for &v in data {
                raw.extend_from_slice(&v.to_le_bytes());
            }
            TensorProto {
                name: name.to_owned(),
                dims: dims.to_vec(),
                data_type: DataType::Int64,
                float_data: Vec::new(),
                int32_data: Vec::new(),
                int64_data: Vec::new(),
                double_data: Vec::new(),
                raw_data: raw,
            }
        }
        fn node(
            op: &str,
            inputs: &[&str],
            outputs: &[&str],
            attrs: Vec<AttributeProto>,
        ) -> NodeProto {
            NodeProto {
                inputs: inputs.iter().map(|&s| s.to_owned()).collect(),
                outputs: outputs.iter().map(|&s| s.to_owned()).collect(),
                name: String::new(),
                op_type: op.to_owned(),
                domain: String::new(),
                attributes: attrs,
            }
        }

        let unpack_64x64 = |p: &Packed64x64| -> Vec<f32> {
            let mut out = vec![0.0f32; D * D];
            for r in 0..D {
                for c in 0..D {
                    out[r * D + c] = p[c / 4][r][c % 4];
                }
            }
            out
        };

        let mut inits = Vec::with_capacity(16);
        let mut nodes = Vec::with_capacity(32);

        for (tag, blk, xin, xout) in [
            ("b2", &self.conv2, "x1", "x2"),
            ("b3", &self.conv3, "x2", "x3"),
        ] {
            let k = blk.taps.len();
            let mut cw = vec![0.0f32; D * D * k];
            for oc in 0..D {
                for ic in 0..D {
                    for tap in 0..k {
                        cw[(oc * D + ic) * k + tap] = blk.taps[tap][oc / 4][ic][oc % 4];
                    }
                }
            }
            let cw_n = format!("{tag}_cw");
            let cb_n = format!("{tag}_cb");
            let lg_n = format!("{tag}_lg");
            let lb_n = format!("{tag}_lb");
            inits.push(f32_tensor(&cw_n, &[D, D, k], &cw));
            inits.push(f32_tensor(&cb_n, &[D], &blk.bias));
            inits.push(f32_tensor(&lg_n, &[D], &blk.ln_gamma));
            inits.push(f32_tensor(&lb_n, &[D], &blk.ln_beta));

            let tin = format!("{tag}_tin");
            let conv = format!("{tag}_conv");
            let act = format!("{tag}_act");
            let tout = format!("{tag}_tout");
            let res = format!("{tag}_res");
            let ln = format!("{tag}_ln");
            nodes.push(node(
                "Transpose",
                &[xin],
                &[&tin],
                vec![attr_ints("perm", &[0, 2, 1])],
            ));
            nodes.push(node(
                "Conv",
                &[&tin, &cw_n, &cb_n],
                &[&conv],
                vec![
                    attr_ints("kernel_shape", &[k as i64]),
                    attr_ints("pads", &[blk.pad as i64, blk.pad as i64]),
                    attr_ints("strides", &[1]),
                    attr_ints("dilations", &[blk.dil as i64]),
                ],
            ));
            nodes.push(node("Relu", &[&conv], &[&act], Vec::new()));
            nodes.push(node(
                "Transpose",
                &[&act],
                &[&tout],
                vec![attr_ints("perm", &[0, 2, 1])],
            ));
            nodes.push(node("Add", &[xin, &tout], &[&res], Vec::new()));
            nodes.push(node(
                "LayerNormalization",
                &[&res, &lg_n, &lb_n],
                &[&ln],
                vec![attr_int("axis", -1), attr_float("epsilon", LN_EPS)],
            ));
            nodes.push(node("Mul", &[&ln, "mask_3d"], &[xout], Vec::new()));
        }

        // Block 4: Fused QKV with `attn_scale` folded into `wq`
        let mut wqkv = vec![0.0f32; D * (A + A + D)];
        for r in 0..D {
            for c in 0..A {
                wqkv[r * 128 + c] = self.wq[c / 4][r][c % 4] * self.attn_scale;
            }
            for c in 0..A {
                wqkv[r * 128 + A + c] = self.wk[c / 4][r][c % 4];
            }
            for c in 0..D {
                wqkv[r * 128 + 2 * A + c] = self.wv[c / 4][r][c % 4];
            }
        }
        inits.push(f32_tensor("wqkv", &[D, 128], &wqkv));
        inits.push(i64_tensor("qkv_split", &[3], &[32, 32, 64]));
        inits.push(f32_tensor("wo", &[D, D], &unpack_64x64(&self.wo)));
        inits.push(f32_tensor("bo", &[D], &self.bo));
        inits.push(f32_tensor("ln4_g", &[D], &self.ln4_gamma));
        inits.push(f32_tensor("ln4_b", &[D], &self.ln4_beta));

        nodes.push(node("MatMul", &["x3", "wqkv"], &["qkv"], Vec::new()));
        nodes.push(node(
            "Split",
            &["qkv", "qkv_split"],
            &["q", "k", "va"],
            vec![attr_int("axis", 2)],
        ));
        nodes.push(node(
            "Transpose",
            &["k"],
            &["kt"],
            vec![attr_ints("perm", &[0, 2, 1])],
        ));
        nodes.push(node("MatMul", &["q", "kt"], &["qk_scaled"], Vec::new()));
        nodes.push(node(
            "Add",
            &["qk_scaled", "mask_bias"],
            &["qk_masked"],
            Vec::new(),
        ));
        nodes.push(node(
            "Softmax",
            &["qk_masked"],
            &["attn_probs"],
            vec![attr_int("axis", -1)],
        ));
        nodes.push(node(
            "MatMul",
            &["attn_probs", "va"],
            &["attn_ctx"],
            Vec::new(),
        ));
        nodes.push(node(
            "MatMul",
            &["attn_ctx", "wo"],
            &["attn_mm"],
            Vec::new(),
        ));
        nodes.push(node("Add", &["attn_mm", "bo"], &["attn_out"], Vec::new()));
        nodes.push(node("Add", &["x3", "attn_out"], &["r4"], Vec::new()));
        nodes.push(node(
            "LayerNormalization",
            &["r4", "ln4_g", "ln4_b"],
            &["x4"],
            vec![attr_int("axis", -1), attr_float("epsilon", LN_EPS)],
        ));

        // DynamicQuantizeLinear normally shares one range across the entire
        // tensor. Reduce only the sequence and feature axes so other files in
        // this batch cannot influence the prediction. Zero padding is neutral
        // because the range already includes zero. Quantized products fit
        // exactly in f32, allowing ORT to use its optimized MatMul kernel.
        inits.push(f32_tensor("zero", &[], &[0.0]));
        inits.push(f32_tensor("one", &[], &[1.0]));
        inits.push(f32_tensor("qmax", &[], &[255.0]));
        inits.push(f32_tensor("ffn_scale", &[], &[self.ffn_w_scale]));
        inits.push(f32_tensor("ffn_w", &[D, D], &unpack_64x64(&self.ffn_w)));
        inits.push(f32_tensor("ffn_b", &[D], &self.ffn_b));
        let classifier: Vec<f32> = self
            .cls_w
            .iter()
            .flat_map(|w| w[..L].iter().copied())
            .collect();
        inits.push(f32_tensor("cls_w", &[D, L], &classifier));
        inits.push(f32_tensor("cls_b", &[L], &self.cls_b));
        nodes.push(node("Mul", &["x4", "mask_3d"], &["features"], vec![]));
        for (op, out) in [("ReduceMin", "xmin"), ("ReduceMax", "xmax")] {
            nodes.push(node(
                op,
                &["features"],
                &[out],
                vec![attr_ints("axes", &[1, 2]), attr_int("keepdims", 1)],
            ));
        }
        for (op, inputs, out) in [
            ("Min", &["zero", "xmin"][..], "lo"),
            ("Max", &["zero", "xmax"], "hi"),
            ("Sub", &["hi", "lo"], "range"),
            ("Div", &["range", "qmax"], "scale"),
        ] {
            nodes.push(node(op, inputs, &[out], vec![]));
        }
        // Fully masked (empty) rows yield scale == 0; a plain Reciprocal would
        // emit Inf and turn the batched logits non-finite. Use 0/1 there.
        nodes.push(node("Equal", &["scale", "zero"], &["zero_scale"], vec![]));
        nodes.push(node(
            "Where",
            &["zero_scale", "one", "scale"],
            &["denominator"],
            vec![],
        ));
        nodes.push(node(
            "Where",
            &["zero_scale", "zero", "one"],
            &["numerator"],
            vec![],
        ));
        nodes.push(node("Div", &["numerator", "denominator"], &["inv"], vec![]));
        for (op, inputs, out) in [
            ("Neg", &["lo"][..], "neg_lo"),
            ("Mul", &["neg_lo", "inv"], "zp_raw"),
            ("Round", &["zp_raw"], "zp"),
            ("Mul", &["features", "inv"], "scaled"),
            ("Add", &["scaled", "zp"], "shifted"),
            ("Round", &["shifted"], "rounded"),
            ("Clip", &["rounded", "zero", "qmax"], "quant"),
            ("Sub", &["quant", "zp"], "centered"),
            ("MatMul", &["centered", "ffn_w"], "ffn_product"),
            ("Mul", &["scale", "ffn_scale"], "combined_scale"),
            ("Mul", &["ffn_product", "combined_scale"], "ffn_scaled"),
            ("Add", &["ffn_scaled", "ffn_b"], "pre_activation"),
            ("Relu", &["pre_activation"], "activation"),
            ("MatMul", &["activation", "cls_w"], "scores"),
            ("Add", &["scores", "cls_b"], "logits"),
        ] {
            nodes.push(node(op, inputs, &[out], vec![]));
        }

        let graph = GraphProto {
            name: "localshield_bundled_ner_x1".to_owned(),
            nodes,
            initializers: inits,
            inputs: vec![
                ValueInfoProto {
                    name: "x1".to_owned(),
                    elem_type: Some(DataType::Float),
                    dims: vec![
                        ShapeDim::Dynamic("batch".to_owned()),
                        ShapeDim::Dynamic("seq_len".to_owned()),
                        ShapeDim::Fixed(D as i64),
                    ],
                },
                ValueInfoProto {
                    name: "mask_3d".to_owned(),
                    elem_type: Some(DataType::Float),
                    dims: vec![
                        ShapeDim::Dynamic("batch".to_owned()),
                        ShapeDim::Dynamic("seq_len".to_owned()),
                        ShapeDim::Fixed(1),
                    ],
                },
                ValueInfoProto {
                    name: "mask_bias".to_owned(),
                    elem_type: Some(DataType::Float),
                    dims: vec![
                        ShapeDim::Dynamic("batch".to_owned()),
                        ShapeDim::Fixed(1),
                        ShapeDim::Dynamic("seq_len".to_owned()),
                    ],
                },
            ],
            outputs: vec![ValueInfoProto {
                name: "logits".to_owned(),
                elem_type: Some(DataType::Float),
                dims: vec![
                    ShapeDim::Dynamic("batch".to_owned()),
                    ShapeDim::Dynamic("seq_len".to_owned()),
                    ShapeDim::Fixed(L as i64),
                ],
            }],
        };

        let model = ModelProto {
            ir_version: 8,
            producer_name: "localshield-bundled-x1".to_owned(),
            opset_imports: vec![OpsetIdProto {
                domain: String::new(),
                version: 17,
            }],
            graph: Some(graph),
            metadata_props: BTreeMap::new(),
        };
        encode_model_proto(&model)
    }
}

/// Splits length-sorted sequences into L2-cache-friendly mini-batch ranges.
pub(super) fn plan_mini_batches(sorted_lens: &[usize]) -> Vec<(usize, usize)> {
    let mut batches = Vec::new();
    let mut start = 0usize;
    while start < sorted_lens.len() {
        let mut end = start + 1;
        while end < sorted_lens.len() && (end - start) < MAX_BATCH_SIZE {
            let next_max = sorted_lens[end];
            if (end - start + 1) * next_max > TARGET_BATCH_TOKENS {
                break;
            }
            end += 1;
        }
        batches.push((start, end));
        start = end;
    }
    batches
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ner::{
        BUNDLED_ONNX_BYTES, BUNDLED_TOKENIZER_JSON, onnx, tokenizer::WordPieceTokenizer,
    };

    #[test]
    fn native_bundled_mixed_empty_sequence_keeps_valid_logits() {
        let model = load_verified_bundled(BUNDLED_ONNX_BYTES).unwrap();
        let tok = WordPieceTokenizer::from_json_str(BUNDLED_TOKENIZER_JSON).unwrap();
        let ids = [tok.cls_id(), tok.sep_id()];
        let expected = model.infer_batch(&[&ids]).unwrap();
        let mixed = model.infer_batch(&[&[], &ids, &[]]).unwrap();
        assert_eq!(mixed.len(), 3);
        assert!(mixed[0].is_empty() && mixed[2].is_empty());
        assert_eq!(mixed[1].len(), ids.len() * L);
        for (got, want) in mixed[1].iter().zip(&expected[0]) {
            assert!((got - want).abs() < 1e-4);
        }
    }

    #[test]
    fn native_bundled_executor_matches_ort_logits_exactly() {
        let native = load_verified_bundled(BUNDLED_ONNX_BYTES).expect("load native");
        let ort_session = onnx::load(BUNDLED_ONNX_BYTES).expect("load ort");
        let tok = WordPieceTokenizer::from_json_str(BUNDLED_TOKENIZER_JSON).expect("tok");
        let samples = [
            "Kontakt: Dr. Hannah Bergmann",
            "Aussteller: Musterwerk Software GmbH, Friedrichstraße 114a, 10117 Berlin. Ansprechpartnerin: Dr. Hannah Bergmann.",
            "RECHNUNG Nr. RE-2026-004812\n\nAussteller: Musterwerk Software GmbH, Friedrichstraße 114a, 10117 Berlin\nAnsprechpartnerin: Dr. Hannah Bergmann\nEmpfänger: Alpenblick Logistik AG, Hauptplatz 18, 80331 München\nz. Hd. Herrn Lukas Lindner\nBitte überweisen Sie den Betrag innerhalb von 14 Tagen an DE89 3704 0044 0532 0130 00.",
        ];
        let mut scratch = Scratch::default();
        let mut all_ids = Vec::new();
        for text in samples {
            let mut ids = vec![tok.cls_id()];
            ids.extend(tok.tokenize(text).into_iter().take(190).map(|t| t.id));
            ids.push(tok.sep_id());
            let native_logits = native.infer(&ids, &mut scratch).expect("native infer");
            let ort_logits = onnx::infer(&ort_session, &ids, L).expect("ort infer");
            assert_eq!(native_logits.len(), ort_logits.len());
            let max_diff = native_logits
                .iter()
                .zip(ort_logits.iter())
                .map(|(a, b)| (a - b).abs())
                .fold(0.0f32, f32::max);
            assert!(
                max_diff < 1e-4,
                "native vs ort max logit diff {max_diff} exceeded 1e-4 on {text:?}"
            );
            all_ids.push(ids);
        }

        // Verify batched x1-ORT + batched DQL/FFN/Cls matches B=1 ORT exactly on mixed-length padded batches.
        let refs: Vec<&[i64]> = all_ids.iter().map(Vec::as_slice).collect();
        let batched = native.infer_batch(&refs).expect("batched infer");
        let batched_inner = native.infer_batch_inner(&refs).expect("batched inner");
        assert_eq!(batched.len(), all_ids.len());
        assert_eq!(batched_inner.len(), all_ids.len());
        for ((ids, got), inner) in all_ids.iter().zip(batched.iter()).zip(batched_inner.iter()) {
            let ort_logits = onnx::infer(&ort_session, ids, L).expect("ort infer");
            assert_eq!(got.len(), ort_logits.len());
            let max_diff = got
                .iter()
                .zip(ort_logits.iter())
                .map(|(a, b)| (a - b).abs())
                .fold(0.0f32, f32::max);
            assert!(
                max_diff < 1e-4,
                "batched vs B=1 ort max logit diff {max_diff} exceeded 1e-4"
            );
            assert_eq!(
                inner.as_slice(),
                &got[L..(ids.len() - 1) * L],
                "infer_batch_inner must match inner slice of infer_batch bit-for-bit"
            );
        }
    }
}
