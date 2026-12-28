//! Test-only ONNX protobuf writer for the synthetic model trainer.

use std::collections::BTreeMap;

/// ONNX `TensorProto.DataType` enum values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataType {
    Float, // 1
    #[cfg(test)]
    Uint8, // 2
    #[cfg(test)]
    Int8, // 3
    Int64, // 7
}

impl DataType {
    pub(crate) const fn to_i32(self) -> i32 {
        match self {
            Self::Float => 1,
            #[cfg(test)]
            Self::Uint8 => 2,
            #[cfg(test)]
            Self::Int8 => 3,
            Self::Int64 => 7,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ModelProto {
    pub ir_version: i64,
    pub producer_name: String,
    pub opset_imports: Vec<OpsetIdProto>,
    pub graph: Option<GraphProto>,
    pub metadata_props: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub(crate) struct OpsetIdProto {
    pub domain: String,
    pub version: i64,
}

#[derive(Debug, Clone)]
pub(crate) struct GraphProto {
    pub name: String,
    pub nodes: Vec<NodeProto>,
    pub initializers: Vec<TensorProto>,
    pub inputs: Vec<ValueInfoProto>,
    pub outputs: Vec<ValueInfoProto>,
}

#[derive(Debug, Clone)]
pub(crate) struct ValueInfoProto {
    pub name: String,
    pub elem_type: Option<DataType>,
    pub dims: Vec<ShapeDim>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ShapeDim {
    Fixed(i64),
    Dynamic(String),
}

#[derive(Debug, Clone)]
pub(crate) struct NodeProto {
    pub inputs: Vec<String>,
    pub outputs: Vec<String>,
    pub name: String,
    pub op_type: String,
    pub domain: String,
    pub attributes: Vec<AttributeProto>,
}

#[derive(Debug, Clone)]
pub(crate) struct AttributeProto {
    pub name: String,
    pub attr_type: i32,
    pub f: f32,
    pub i: i64,
    pub s: Vec<u8>,
    pub t: Option<TensorProto>,
    pub floats: Vec<f32>,
    pub ints: Vec<i64>,
    pub strings: Vec<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub(crate) struct TensorProto {
    pub name: String,
    pub dims: Vec<usize>,
    pub data_type: DataType,
    pub float_data: Vec<f32>,
    pub int32_data: Vec<i32>,
    pub int64_data: Vec<i64>,
    pub double_data: Vec<f64>,
    pub raw_data: Vec<u8>,
}

// Wire Writer (used for deterministic ONNX model serialization & tests)
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
pub(crate) struct WireWriter {
    buf: Vec<u8>,
}

impl WireWriter {
    pub(crate) fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub(crate) fn write_varint(&mut self, mut val: u64) {
        loop {
            let mut byte = (val & 0x7f) as u8;
            val >>= 7;
            if val != 0 {
                byte |= 0x80;
            }
            self.buf.push(byte);
            if val == 0 {
                break;
            }
        }
    }

    pub(crate) fn write_tag(&mut self, field_num: u32, wire_type: u8) {
        self.write_varint((u64::from(field_num) << 3) | u64::from(wire_type));
    }

    pub(crate) fn write_varint_field(&mut self, field_num: u32, val: u64) {
        self.write_tag(field_num, 0);
        self.write_varint(val);
    }

    pub(crate) fn write_i64_field(&mut self, field_num: u32, val: i64) {
        self.write_varint_field(field_num, val as u64);
    }

    pub(crate) fn write_f32_field(&mut self, field_num: u32, val: f32) {
        self.write_tag(field_num, 5);
        self.buf.extend_from_slice(&val.to_le_bytes());
    }

    pub(crate) fn write_bytes_field(&mut self, field_num: u32, bytes: &[u8]) {
        self.write_tag(field_num, 2);
        self.write_varint(bytes.len() as u64);
        self.buf.extend_from_slice(bytes);
    }

    pub(crate) fn write_str_field(&mut self, field_num: u32, s: &str) {
        self.write_bytes_field(field_num, s.as_bytes());
    }
}

pub(crate) fn encode_model_proto(model: &ModelProto) -> Vec<u8> {
    let mut w = WireWriter::new();
    w.write_i64_field(1, model.ir_version);
    if !model.producer_name.is_empty() {
        w.write_str_field(2, &model.producer_name);
    }
    for opset in &model.opset_imports {
        let mut ow = WireWriter::new();
        if !opset.domain.is_empty() {
            ow.write_str_field(1, &opset.domain);
        }
        ow.write_i64_field(2, opset.version);
        w.write_bytes_field(8, &ow.into_bytes());
    }
    if let Some(graph) = &model.graph {
        w.write_bytes_field(7, &encode_graph_proto(graph));
    }
    for (k, v) in &model.metadata_props {
        let mut mw = WireWriter::new();
        mw.write_str_field(1, k);
        mw.write_str_field(2, v);
        w.write_bytes_field(14, &mw.into_bytes());
    }
    w.into_bytes()
}

fn encode_graph_proto(graph: &GraphProto) -> Vec<u8> {
    let mut w = WireWriter::new();
    for node in &graph.nodes {
        w.write_bytes_field(1, &encode_node_proto(node));
    }
    if !graph.name.is_empty() {
        w.write_str_field(2, &graph.name);
    }
    for init in &graph.initializers {
        w.write_bytes_field(5, &encode_tensor_proto(init));
    }
    for inp in &graph.inputs {
        w.write_bytes_field(11, &encode_value_info_proto(inp));
    }
    for out in &graph.outputs {
        w.write_bytes_field(12, &encode_value_info_proto(out));
    }
    w.into_bytes()
}

fn encode_value_info_proto(vi: &ValueInfoProto) -> Vec<u8> {
    let mut w = WireWriter::new();
    w.write_str_field(1, &vi.name);
    if let Some(et) = vi.elem_type {
        let mut sw = WireWriter::new();
        for d in &vi.dims {
            let mut dw = WireWriter::new();
            match d {
                ShapeDim::Fixed(v) => dw.write_i64_field(1, *v),
                ShapeDim::Dynamic(p) => dw.write_str_field(2, p),
            }
            sw.write_bytes_field(1, &dw.into_bytes());
        }
        let mut ttw = WireWriter::new();
        ttw.write_i64_field(1, i64::from(et.to_i32()));
        ttw.write_bytes_field(2, &sw.into_bytes());
        let mut tw = WireWriter::new();
        tw.write_bytes_field(1, &ttw.into_bytes());
        w.write_bytes_field(2, &tw.into_bytes());
    }
    w.into_bytes()
}

fn encode_node_proto(node: &NodeProto) -> Vec<u8> {
    let mut w = WireWriter::new();
    for inp in &node.inputs {
        w.write_str_field(1, inp);
    }
    for out in &node.outputs {
        w.write_str_field(2, out);
    }
    if !node.name.is_empty() {
        w.write_str_field(3, &node.name);
    }
    w.write_str_field(4, &node.op_type);
    for attr in &node.attributes {
        w.write_bytes_field(5, &encode_attribute_proto(attr));
    }
    if !node.domain.is_empty() {
        w.write_str_field(7, &node.domain);
    }
    w.into_bytes()
}

fn encode_attribute_proto(attr: &AttributeProto) -> Vec<u8> {
    let mut w = WireWriter::new();
    w.write_str_field(1, &attr.name);
    w.write_i64_field(20, i64::from(attr.attr_type));
    match attr.attr_type {
        1 => w.write_f32_field(2, attr.f),
        2 => w.write_i64_field(3, attr.i),
        3 => w.write_bytes_field(4, &attr.s),
        4 => {
            if let Some(t) = &attr.t {
                w.write_bytes_field(5, &encode_tensor_proto(t));
            }
        }
        6 => {
            for &f in &attr.floats {
                w.write_f32_field(7, f);
            }
        }
        7 => {
            for &v in &attr.ints {
                w.write_i64_field(8, v);
            }
        }
        8 => {
            for s in &attr.strings {
                w.write_bytes_field(9, s);
            }
        }
        _ => {}
    }
    w.into_bytes()
}

pub(crate) fn encode_tensor_proto(t: &TensorProto) -> Vec<u8> {
    let mut w = WireWriter::new();
    for &d in &t.dims {
        w.write_i64_field(1, d as i64);
    }
    w.write_i64_field(2, i64::from(t.data_type.to_i32()));
    if !t.name.is_empty() {
        w.write_str_field(8, &t.name);
    }
    if !t.raw_data.is_empty() {
        w.write_bytes_field(9, &t.raw_data);
    } else {
        for &f in &t.float_data {
            w.write_f32_field(4, f);
        }
        for &v in &t.int32_data {
            w.write_i64_field(5, i64::from(v));
        }
        for &v in &t.int64_data {
            w.write_i64_field(7, v);
        }
        for &d in &t.double_data {
            w.write_tag(10, 1);
            w.buf.extend_from_slice(&d.to_le_bytes());
        }
    }
    w.into_bytes()
}
