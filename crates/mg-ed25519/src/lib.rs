//! # mg-ed25519
//!
//! Strict RFC 8032 Ed25519 digital signature operations with domain-separated framing.
//! Provides constant-time verification, rejection of non-canonical points / malleability,
//! and context-bound framing for Moonglade cryptographic envelopes.

#![forbid(unsafe_code)]

use core::fmt;
pub use ed25519_dalek::{
    Signature, SigningKey, VerifyingKey,
    SIGNATURE_LENGTH, PUBLIC_KEY_LENGTH, SECRET_KEY_LENGTH,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ed25519Error {
    InvalidKeyBytes,
    InvalidSignatureBytes,
    VerificationFailed,
    InvalidFraming(&'static str),
}

impl fmt::Display for Ed25519Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKeyBytes => write!(f, "Invalid 32-byte Ed25519 public or secret key"),
            Self::InvalidSignatureBytes => write!(f, "Invalid 64-byte Ed25519 signature format"),
            Self::VerificationFailed => write!(f, "Ed25519 signature verification failed"),
            Self::InvalidFraming(reason) => write!(f, "Domain framing invalid: {reason}"),
        }
    }
}

impl std::error::Error for Ed25519Error {}

/// Standard domain separator prefix for Moonglade V2 envelopes
pub const V2_DOMAIN_PREFIX: &[u8] = b"MOONGLADE-ED25519-V2\x00";

/// Generate a new keypair from 32 bytes of cryptographic randomness.
pub fn keypair_from_seed(seed: &[u8; 32]) -> (SigningKey, VerifyingKey) {
    let signing_key = SigningKey::from_bytes(seed);
    let verifying_key = signing_key.verifying_key();
    (signing_key, verifying_key)
}

/// Sign a raw message using pure RFC 8032 Ed25519 (Ed25519pure).
pub fn sign_pure(signing_key: &SigningKey, message: &[u8]) -> Signature {
    use ed25519_dalek::Signer;
    signing_key.sign(message)
}

/// Verify a raw message signature using pure RFC 8032 Ed25519 (Ed25519pure).
pub fn verify_pure(
    verifying_key: &VerifyingKey,
    message: &[u8],
    signature: &Signature,
) -> Result<(), Ed25519Error> {
    use ed25519_dalek::Verifier;
    verifying_key
        .verify(message, signature)
        .map_err(|_| Ed25519Error::VerificationFailed)
}

/// Construct a domain-separated payload: `PREFIX || SCOPE_LEN (u16 BE) || SCOPE || PAYLOAD`
pub fn frame_payload(scope: &str, payload: &[u8]) -> Result<Vec<u8>, Ed25519Error> {
    if scope.len() > 65535 {
        return Err(Ed25519Error::InvalidFraming("scope string exceeds 65535 bytes"));
    }
    let mut framed = Vec::with_capacity(V2_DOMAIN_PREFIX.len() + 2 + scope.len() + payload.len());
    framed.extend_from_slice(V2_DOMAIN_PREFIX);
    framed.extend_from_slice(&(scope.len() as u16).to_be_bytes());
    framed.extend_from_slice(scope.as_bytes());
    framed.extend_from_slice(payload);
    Ok(framed)
}

/// Sign a message bounded by a domain scope string.
pub fn sign_scoped(
    signing_key: &SigningKey,
    scope: &str,
    message: &[u8],
) -> Result<Signature, Ed25519Error> {
    let framed = frame_payload(scope, message)?;
    Ok(sign_pure(signing_key, &framed))
}

/// Verify a message signature bounded by a domain scope string.
pub fn verify_scoped(
    verifying_key: &VerifyingKey,
    scope: &str,
    message: &[u8],
    signature: &Signature,
) -> Result<(), Ed25519Error> {
    let framed = frame_payload(scope, message)?;
    verify_pure(verifying_key, &framed, signature)
}

/// Parse a 32-byte public key slice into a typed `VerifyingKey`.
pub fn parse_public_key(bytes: &[u8]) -> Result<VerifyingKey, Ed25519Error> {
    if bytes.len() != PUBLIC_KEY_LENGTH {
        return Err(Ed25519Error::InvalidKeyBytes);
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(bytes);
    VerifyingKey::from_bytes(&arr).map_err(|_| Ed25519Error::InvalidKeyBytes)
}

/// Parse a 64-byte signature slice into a typed `Signature`.
pub fn parse_signature(bytes: &[u8]) -> Result<Signature, Ed25519Error> {
    if bytes.len() != SIGNATURE_LENGTH {
        return Err(Ed25519Error::InvalidSignatureBytes);
    }
    let mut arr = [0u8; 64];
    arr.copy_from_slice(bytes);
    Ok(Signature::from_bytes(&arr))
}
