//! SHA-256 integrity verification for local NER assets.
use sha2::{Digest, Sha256};

/// Computes the raw 32-byte SHA-256 digest of `data`.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Computes the 64-character lowercase hexadecimal SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    bytes_to_hex(&sha256_bytes(data))
}

pub(crate) fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parses a 64-character hexadecimal SHA-256 digest.
pub fn parse_sha256_hex(raw: &str) -> Result<[u8; 32], &'static str> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return Err("expected 64-character hexadecimal SHA-256 digest");
    }
    let bytes = trimmed.as_bytes();
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[idx * 2]).ok_or("invalid hexadecimal character in SHA-256")?;
        let lo =
            hex_nibble(bytes[idx * 2 + 1]).ok_or("invalid hexadecimal character in SHA-256")?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

/// Verifies `data` against an expected 64-character hexadecimal SHA-256 digest
/// in constant time before any model bytes are parsed.
pub fn verify_sha256(data: &[u8], expected_hex: &str) -> Result<[u8; 32], &'static str> {
    let expected = parse_sha256_hex(expected_hex)?;
    let actual = sha256_bytes(data);
    let mut diff = 0u8;
    for (&a, &b) in actual.iter().zip(expected.iter()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return Err("ONNX model SHA-256 integrity check failed");
    }
    Ok(actual)
}
