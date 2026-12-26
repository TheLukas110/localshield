//! Ed25519 cryptographic signing and verification for compliance evidence.
//!
//! Private key material ([`SigningKey`]) never implements `Serialize`, redacts
//! its `Debug` output, and is zeroized in memory on drop.

use std::borrow::Cow;
use std::fmt;

use localshield_core::AuditError;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use zeroize::Zeroize;

use crate::sha256::{bytes_to_hex, sha256_hex};

/// Domain separator for computing deterministic key fingerprints (`key_id`).
const KEY_ID_DOMAIN: &[u8] = b"localshield-compliance-key-v1\0";

/// Length of an Ed25519 seed / public key in bytes.
pub const ED25519_KEY_LEN: usize = 32;

/// Length of an Ed25519 signature in bytes.
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// Length of a deterministic key fingerprint (`key_id`) in lowercase hex characters.
pub const KEY_ID_HEX_LEN: usize = 16;

/// Ed25519 signing key for generating cryptographically verifiable compliance
/// reports.
///
/// The raw 32-byte seed is zeroized on drop and is never serialized or printed
/// in debug/error output.
pub struct SigningKey {
    seed: [u8; ED25519_KEY_LEN],
    public_key: VerifyingKey,
}

impl Drop for SigningKey {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("key_id", &self.public_key.key_id())
            .field("seed", &"[REDACTED]")
            .finish()
    }
}

impl SigningKey {
    /// Generates a fresh Ed25519 signing key using the OS cryptographic RNG.
    pub fn generate() -> Result<Self, AuditError> {
        let rng = SystemRandom::new();
        let mut seed = [0u8; ED25519_KEY_LEN];
        rng.fill(&mut seed).map_err(|_| AuditError::Io {
            reason: Cow::Borrowed("failed to obtain cryptographic randomness for signing key"),
        })?;
        let key = Self::from_seed(seed);
        seed.zeroize();
        key
    }

    /// Constructs a signing key from a 32-byte RFC 8032 Ed25519 private seed.
    pub fn from_seed(mut seed: [u8; ED25519_KEY_LEN]) -> Result<Self, AuditError> {
        let pair = Ed25519KeyPair::from_seed_unchecked(&seed).map_err(|_| {
            seed.zeroize();
            AuditError::Serialization {
                reason: Cow::Borrowed("failed to initialize Ed25519 signing key from seed"),
            }
        })?;
        let pub_bytes: [u8; ED25519_KEY_LEN] =
            pair.public_key().as_ref().try_into().map_err(|_| {
                seed.zeroize();
                AuditError::Serialization {
                    reason: Cow::Borrowed("unexpected Ed25519 public key length"),
                }
            })?;
        let stored_seed = seed;
        seed.zeroize();
        Ok(Self {
            seed: stored_seed,
            public_key: VerifyingKey { bytes: pub_bytes },
        })
    }

    /// Decodes a 64-character lowercase hexadecimal Ed25519 seed.
    ///
    /// Never echoes the input string in error messages.
    pub fn from_hex_seed(hex: &str) -> Result<Self, AuditError> {
        let mut seed = decode_hex_fixed::<ED25519_KEY_LEN>(hex, "Ed25519 signing seed")?;
        let res = Self::from_seed(seed);
        seed.zeroize();
        res
    }

    /// Returns the corresponding public [`VerifyingKey`].
    pub fn verifying_key(&self) -> VerifyingKey {
        self.public_key
    }

    /// Returns the deterministic 16-character lowercase hex key fingerprint.
    pub fn key_id(&self) -> String {
        self.public_key.key_id()
    }

    /// Signs `domain || payload` with Ed25519 and returns a 128-character lowercase
    /// hexadecimal signature.
    pub fn sign(&self, domain: &[u8], payload: &[u8]) -> Result<String, AuditError> {
        let pair = Ed25519KeyPair::from_seed_unchecked(&self.seed).map_err(|_| {
            AuditError::Serialization {
                reason: Cow::Borrowed("failed to reconstruct Ed25519 key pair for signing"),
            }
        })?;
        let mut message = Vec::with_capacity(domain.len() + payload.len());
        message.extend_from_slice(domain);
        message.extend_from_slice(payload);
        let sig = pair.sign(&message);
        Ok(bytes_to_hex(sig.as_ref()))
    }
}

/// Public Ed25519 verifying key distributed to Data Protection Officers (DPOs)
/// or auditors to verify signed monthly compliance reports offline.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct VerifyingKey {
    bytes: [u8; ED25519_KEY_LEN],
}

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyingKey")
            .field("key_id", &self.key_id())
            .field("public_key_hex", &self.to_hex())
            .finish()
    }
}

impl VerifyingKey {
    /// Constructs a verifying key from raw 32-byte Ed25519 public key bytes.
    pub const fn from_bytes(bytes: [u8; ED25519_KEY_LEN]) -> Self {
        Self { bytes }
    }

    /// Parses a 64-character lowercase hexadecimal Ed25519 public key.
    pub fn from_hex(hex: &str) -> Result<Self, AuditError> {
        let bytes = decode_hex_fixed::<ED25519_KEY_LEN>(hex, "Ed25519 public key")?;
        Ok(Self { bytes })
    }

    /// Returns the raw 32-byte public key.
    pub const fn as_bytes(&self) -> &[u8; ED25519_KEY_LEN] {
        &self.bytes
    }

    /// Encodes the public key as 64 lowercase hexadecimal characters.
    pub fn to_hex(&self) -> String {
        bytes_to_hex(&self.bytes)
    }

    /// Computes the deterministic 16-character lowercase hex fingerprint of this key.
    pub fn key_id(&self) -> String {
        let mut input = Vec::with_capacity(KEY_ID_DOMAIN.len() + ED25519_KEY_LEN);
        input.extend_from_slice(KEY_ID_DOMAIN);
        input.extend_from_slice(&self.bytes);
        let digest = sha256_hex(&input);
        digest[..KEY_ID_HEX_LEN].to_owned()
    }

    /// Verifies a 128-character lowercase hexadecimal Ed25519 signature over
    /// `domain || payload`. Fails closed with [`AuditError::ChainBroken`] on any mismatch.
    pub fn verify(
        &self,
        domain: &[u8],
        payload: &[u8],
        signature_hex: &str,
    ) -> Result<(), AuditError> {
        let sig_bytes =
            decode_hex_fixed::<ED25519_SIGNATURE_LEN>(signature_hex, "Ed25519 signature").map_err(
                |_| AuditError::ChainBroken {
                    reason: Cow::Borrowed("invalid Ed25519 signature encoding"),
                },
            )?;
        let mut message = Vec::with_capacity(domain.len() + payload.len());
        message.extend_from_slice(domain);
        message.extend_from_slice(payload);
        let verifier = UnparsedPublicKey::new(&ED25519, &self.bytes);
        verifier
            .verify(&message, &sig_bytes)
            .map_err(|_| AuditError::ChainBroken {
                reason: Cow::Borrowed("Ed25519 signature verification failed"),
            })
    }
}

/// Returns `true` if `hex` is a 128-character lowercase hexadecimal Ed25519 signature.
pub fn is_valid_ed25519_sig_hex(hex: &str) -> bool {
    hex.len() == ED25519_SIGNATURE_LEN * 2
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Returns `true` if `hex` is a 64-character lowercase hexadecimal Ed25519 public key.
pub fn is_valid_ed25519_pubkey_hex(hex: &str) -> bool {
    hex.len() == ED25519_KEY_LEN * 2
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn decode_hex_fixed<const N: usize>(hex: &str, label: &'static str) -> Result<[u8; N], AuditError> {
    if hex.len() != N * 2 {
        return Err(AuditError::Serialization {
            reason: Cow::Owned(format!(
                "invalid {label} length (expected {} lowercase hex characters)",
                N * 2
            )),
        });
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; N];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = decode_lower_nibble(bytes[i * 2]).ok_or_else(|| AuditError::Serialization {
            reason: Cow::Owned(format!("invalid lowercase hex character in {label}")),
        })?;
        let lo =
            decode_lower_nibble(bytes[i * 2 + 1]).ok_or_else(|| AuditError::Serialization {
                reason: Cow::Owned(format!("invalid lowercase hex character in {label}")),
            })?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

const fn decode_lower_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_roundtrip_and_redacted_debug() {
        let seed_hex = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
        let key = SigningKey::from_hex_seed(seed_hex).unwrap();
        let pubkey = key.verifying_key();

        // Debug must never expose seed bytes or hex.
        let dbg = format!("{key:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("9d61b19d"));
        assert!(!dbg.contains("1cae7f60"));

        // RFC 8032 test vector 1 public key for seed 9d61b19d...
        assert_eq!(
            pubkey.to_hex(),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
        assert_eq!(key.key_id(), pubkey.key_id());
        assert_eq!(pubkey.key_id().len(), KEY_ID_HEX_LEN);

        let domain = b"test-domain\0";
        let payload = b"compliance-payload";
        let sig = key.sign(domain, payload).unwrap();
        assert!(is_valid_ed25519_sig_hex(&sig));
        pubkey.verify(domain, payload, &sig).unwrap();

        // Wrong payload, wrong domain, wrong key, mutated signature all fail closed.
        assert!(pubkey.verify(domain, b"tampered", &sig).is_err());
        assert!(pubkey.verify(b"other-domain\0", payload, &sig).is_err());
        let other = SigningKey::generate().unwrap();
        assert!(other.verifying_key().verify(domain, payload, &sig).is_err());
        let mut bad_sig = sig.clone();
        bad_sig.replace_range(0..2, if sig.starts_with("00") { "ff" } else { "00" });
        assert!(pubkey.verify(domain, payload, &bad_sig).is_err());
    }

    #[test]
    fn rejects_invalid_hex_and_uppercase_without_echoing_input() {
        let secret_like = "DEADBEEF_SECRET_VALUE";
        let err = SigningKey::from_hex_seed(secret_like).unwrap_err();
        assert!(!err.to_string().contains("DEADBEEF"));
        assert!(!err.to_string().contains("SECRET"));

        // Uppercase hex is rejected for canonical lowercase enforcement.
        let upper = "9D61B19DEFFD5A60BA844AF492EC2CC44449C5697B326919703BAC031CAE7F60";
        assert!(SigningKey::from_hex_seed(upper).is_err());
        assert!(VerifyingKey::from_hex(upper).is_err());
    }
}
