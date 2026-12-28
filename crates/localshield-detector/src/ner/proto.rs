//! Read only the protobuf envelope needed to exclude external files, custom
//! operators and nested graphs before creating an in-memory CPU session.
//! ONNX Runtime validates the graph and its tensors.
/// Upper bound on ONNX model size (300 MiB per ADR-004).
pub const MAX_ONNX_MODEL_BYTES: usize = 300 * 1024 * 1024;

/// Upper bound on elements in a single tensor to prevent allocation bombs.
pub const MAX_TENSOR_ELEMENTS: usize = 64 * 1024 * 1024;

/// Upper bound on nodes in a graph.
const MAX_GRAPH_NODES: usize = 65_536;

pub(super) struct WireReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    pub(super) const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub(super) const fn is_eof(&self) -> bool {
        self.pos >= self.buf.len()
    }

    pub(super) fn read_varint(&mut self) -> Result<u64, &'static str> {
        let mut result = 0u64;
        let mut shift = 0u32;
        for idx in 0..10 {
            let Some(&byte) = self.buf.get(self.pos) else {
                return Err("truncated protobuf varint");
            };
            self.pos += 1;
            if idx == 9 && byte > 1 {
                return Err("protobuf varint overflow");
            }
            result |= u64::from(byte & 0x7f) << shift;
            if (byte & 0x80) == 0 {
                return Ok(result);
            }
            shift += 7;
        }
        Err("malformed protobuf varint")
    }

    pub(super) fn read_tag(&mut self) -> Result<(u32, u8), &'static str> {
        let raw = self.read_varint()?;
        let wire_type = (raw & 0x07) as u8;
        let field_num = u32::try_from(raw >> 3).map_err(|_| "protobuf field number overflow")?;
        if field_num == 0 {
            return Err("invalid protobuf field number 0");
        }
        Ok((field_num, wire_type))
    }

    pub(super) fn read_fixed32(&mut self) -> Result<[u8; 4], &'static str> {
        let end = self
            .pos
            .checked_add(4)
            .ok_or("protobuf fixed32 offset overflow")?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or("truncated protobuf fixed32")?;
        self.pos = end;
        Ok([slice[0], slice[1], slice[2], slice[3]])
    }

    pub(super) fn read_fixed64(&mut self) -> Result<[u8; 8], &'static str> {
        let end = self
            .pos
            .checked_add(8)
            .ok_or("protobuf fixed64 offset overflow")?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or("truncated protobuf fixed64")?;
        self.pos = end;
        Ok([
            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
        ])
    }

    pub(super) fn read_bytes(&mut self) -> Result<&'a [u8], &'static str> {
        let len_u64 = self.read_varint()?;
        let len = usize::try_from(len_u64).map_err(|_| "protobuf length overflow")?;
        let end = self
            .pos
            .checked_add(len)
            .ok_or("protobuf length bounds overflow")?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or("truncated protobuf length-delimited field")?;
        self.pos = end;
        Ok(slice)
    }

    pub(super) fn read_string(&mut self) -> Result<&'a str, &'static str> {
        let bytes = self.read_bytes()?;
        std::str::from_utf8(bytes).map_err(|_| "invalid UTF-8 string in ONNX protobuf")
    }

    pub(super) fn skip_field(&mut self, wire_type: u8) -> Result<(), &'static str> {
        match wire_type {
            0 => {
                let _ = self.read_varint()?;
                Ok(())
            }
            1 => {
                let _ = self.read_fixed64()?;
                Ok(())
            }
            2 => {
                let _ = self.read_bytes()?;
                Ok(())
            }
            5 => {
                let _ = self.read_fixed32()?;
                Ok(())
            }
            _ => Err("unsupported protobuf wire type in ONNX model"),
        }
    }
}

/// Return the classifier's label map, borrowing directly from the signed-off model bytes.
pub(super) fn preflight(bytes: &[u8]) -> Result<&str, &'static str> {
    if bytes.is_empty() || bytes.len() > MAX_ONNX_MODEL_BYTES {
        return Err("invalid ONNX model size");
    }
    let mut r = WireReader::new(bytes);
    let mut graph = false;
    let mut opset = false;
    let mut labels = None;
    while !r.is_eof() {
        match r.read_tag()? {
            (7, 2) if !graph => {
                check_graph(r.read_bytes()?)?;
                graph = true;
            }
            (8, 2) if !opset => {
                let mut op = WireReader::new(r.read_bytes()?);
                let mut version = None;
                while !op.is_eof() {
                    match op.read_tag()? {
                        (1, 2) => check_domain(op.read_string()?)?,
                        (2, 0) => version = Some(op.read_varint()?),
                        (_, wt) => op.skip_field(wt)?,
                    }
                }
                if !matches!(version, Some(7..=21)) {
                    return Err("unsupported ONNX opset version");
                }
                opset = true;
            }
            (14, 2) => {
                let mut entry = WireReader::new(r.read_bytes()?);
                let (mut key, mut value) = ("", "");
                while !entry.is_eof() {
                    match entry.read_tag()? {
                        (1, 2) => key = entry.read_string()?,
                        (2, 2) => value = entry.read_string()?,
                        (_, wt) => entry.skip_field(wt)?,
                    }
                }
                if key == "id2label" && (value.len() > 16384 || labels.replace(value).is_some()) {
                    return Err("oversized or duplicate ONNX label map");
                }
            }
            (7 | 8 | 20 | 25, _) => {
                return Err("unexpected graph, opset, training data or function");
            }
            (_, wt) => r.skip_field(wt)?,
        }
    }
    if !graph || !opset {
        return Err("missing ONNX graph or opset");
    }
    labels.ok_or("missing ONNX id2label metadata")
}

fn check_domain(name: &str) -> Result<(), &'static str> {
    match name {
        "" | "ai.onnx" => Ok(()),
        _ => Err("unsupported custom ONNX domain"),
    }
}

fn check_graph(bytes: &[u8]) -> Result<(), &'static str> {
    let mut r = WireReader::new(bytes);
    let mut nodes = 0;
    while !r.is_eof() {
        match r.read_tag()? {
            (1, 2) => {
                nodes += 1;
                if nodes > MAX_GRAPH_NODES {
                    return Err("too many ONNX nodes");
                }
                let mut node = WireReader::new(r.read_bytes()?);
                while !node.is_eof() {
                    match node.read_tag()? {
                        (4, 2) => {
                            if !super::onnx::SUPPORTED_OPS.contains(&node.read_string()?) {
                                return Err("unsupported ONNX operator");
                            }
                        }
                        (5, 2) => check_attribute(node.read_bytes()?)?,
                        (7, 2) => check_domain(node.read_string()?)?,
                        (_, wt) => node.skip_field(wt)?,
                    }
                }
            }
            (5, 2) => check_tensor(r.read_bytes()?)?,
            (15, _) => return Err("unsupported sparse ONNX initializer"),
            (_, wt) => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn check_attribute(bytes: &[u8]) -> Result<(), &'static str> {
    let mut r = WireReader::new(bytes);
    while !r.is_eof() {
        match r.read_tag()? {
            (5 | 10, 2) => check_tensor(r.read_bytes()?)?,
            (6 | 11 | 22 | 23, _) => return Err("unsupported nested graph or sparse tensor"),
            (_, wt) => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn check_tensor(bytes: &[u8]) -> Result<(), &'static str> {
    let mut elements = 1u64;
    let mut rank = 0;
    let mut dimension = |d: u64| {
        rank += 1;
        elements = elements.saturating_mul(d);
        if d == 0 || elements > MAX_TENSOR_ELEMENTS as u64 || rank > 32 {
            return Err("invalid ONNX tensor dimensions");
        }
        Ok(())
    };
    let mut r = WireReader::new(bytes);
    while !r.is_eof() {
        match r.read_tag()? {
            (1, 0) => dimension(r.read_varint()?)?,
            (1, 2) => {
                let mut dims = WireReader::new(r.read_bytes()?);
                while !dims.is_eof() {
                    dimension(dims.read_varint()?)?;
                }
            }
            (3, _) => return Err("unsupported segmented tensor"),
            (14, 0) if r.read_varint()? == 0 => (),
            (13 | 14, _) => return Err("external ONNX tensor data is forbidden"),
            (_, wt) => r.skip_field(wt)?,
        }
    }
    Ok(())
}
