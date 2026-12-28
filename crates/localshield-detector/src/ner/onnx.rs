//! CPU-only ONNX Runtime. Static CPU library. No network access or GPU providers at runtime.
use std::sync::OnceLock;

use ort::{session::Session, value::Tensor};

use super::{DetectorError, failed, unavailable};

pub(super) const SUPPORTED_OPS: &[&str] = &[
    "Add",
    "And",
    "Cast",
    "Clip",
    "Concat",
    "Constant",
    "Conv",
    "ConvInteger",
    "DequantizeLinear",
    "Div",
    "DynamicQuantizeLinear",
    "Equal",
    "Erf",
    "Expand",
    "Flatten",
    "Gather",
    "Gelu",
    "Gemm",
    "Greater",
    "Identity",
    "LayerNormalization",
    "Less",
    "MatMul",
    "MatMulInteger",
    "Mul",
    "Neg",
    "Not",
    "Pow",
    "QLinearMatMul",
    "QuantizeLinear",
    "ReduceMax",
    "ReduceMean",
    "ReduceSum",
    "Relu",
    "Reshape",
    "Shape",
    "Sigmoid",
    "Slice",
    "Softmax",
    "Sqrt",
    "Squeeze",
    "Sub",
    "Tanh",
    "Transpose",
    "Unsqueeze",
    "Where",
];

fn initialize() -> Result<(), &'static str> {
    ort::init()
        .with_telemetry(false)
        .commit()
        .map_err(|_| "cannot initialize CPU ONNX Runtime")?;
    Ok(())
}

pub(super) fn ensure_initialized() -> Result<(), DetectorError> {
    static INITIALIZED: OnceLock<Result<(), &'static str>> = OnceLock::new();
    INITIALIZED.get_or_init(initialize).map_err(unavailable)?;
    Ok(())
}

pub(super) fn load(bytes: &[u8]) -> Result<Session, DetectorError> {
    ensure_initialized()?;
    let session = Session::builder()
        .and_then(|b| b.with_intra_threads(1))
        .and_then(|b| b.with_inter_threads(1))
        .and_then(|b| b.with_deterministic_compute(true))
        .and_then(|b| b.commit_from_memory(bytes))
        .map_err(|_| unavailable("cannot create ONNX token classifier"))?;
    if !session.inputs.iter().any(|i| i.name == "input_ids")
        || session.inputs.iter().any(|i| {
            !matches!(
                i.name.as_str(),
                "input_ids" | "attention_mask" | "token_type_ids"
            )
        })
        || session.outputs.len() != 1
        || session.outputs[0].name != "logits"
    {
        return Err(unavailable(
            "unsupported ONNX token classifier inputs or outputs",
        ));
    }
    Ok(session)
}

pub(super) fn infer(
    session: &Session,
    ids: &[i64],
    labels: usize,
) -> Result<Vec<f32>, DetectorError> {
    let mut inputs = Vec::with_capacity(session.inputs.len());
    for input in &session.inputs {
        let data = match input.name.as_str() {
            "input_ids" => ids.to_vec(),
            "attention_mask" => vec![1; ids.len()],
            "token_type_ids" => vec![0; ids.len()],
            _ => return Err(failed("unknown ONNX input")),
        };
        let tensor = Tensor::from_array(([1, ids.len()], data))
            .map_err(|_| failed("cannot construct ONNX input tensor"))?;
        inputs.push((input.name.as_str(), tensor));
    }
    let outputs = session
        .run(inputs)
        .map_err(|_| failed("ONNX inference failed"))?;
    let (shape, logits) = outputs
        .get("logits")
        .ok_or_else(|| failed("missing ONNX logits"))?
        .try_extract_raw_tensor::<f32>()
        .map_err(|_| failed("cannot extract ONNX logits"))?;
    let expected = [ids.len() as i64, labels as i64];
    if (shape != expected && shape != [1, expected[0], expected[1]])
        || logits.len() != ids.len() * labels
        || logits.iter().any(|v| !v.is_finite())
    {
        return Err(failed("invalid ONNX logit shape or non-finite value"));
    }
    Ok(logits.to_vec())
}
