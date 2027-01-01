//! Domain-separated NIST FIPS 205 (`SLH-DSA`, formerly SPHINCS+) wrapper traits.
//!
//! This module implements **no** custom hash-based cryptography.
//! Experimental interfaces only. Callers bind their own FIPS 205 backends (e.g., RustCrypto `slh-dsa`) via
//! [`SlhSigner`] and [`SlhVerifier`].

#![forbid(unsafe_code)]

use crate::PqcError;

/// Domain separator preventing cross-protocol SLH-DSA signature replay.
pub const SLH_DOMAIN_PREFIX: &[u8] = b"MOONGLADE-PQC-SLH-V1\0";

/// Exact signature length for SLH-DSA-SHA2-128s (bytes).
pub const SLH_DSA_SHA2_128S_SIG_LEN: usize = 7856;
/// Exact signature length for SLH-DSA-SHAKE-128f (bytes).
pub const SLH_DSA_SHAKE_128F_SIG_LEN: usize = 17088;

/// Supported FIPS 205 stateless hash-based signature parameter sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlhAlgorithm {
    /// NIST FIPS 205 SLH-DSA-SHA2-128s (compact, ideal for archival release tags).
    SlhDsaSha2_128s,
    /// NIST FIPS 205 SLH-DSA-SHAKE-128f (fast signing, larger signature).
    SlhDsaShake128f,
}

impl SlhAlgorithm {
    pub const fn signature_len(self) -> usize {
        match self {
            Self::SlhDsaSha2_128s => SLH_DSA_SHA2_128S_SIG_LEN,
            Self::SlhDsaShake128f => SLH_DSA_SHAKE_128F_SIG_LEN,
        }
    }
}

/// Frames a message with [`SLH_DOMAIN_PREFIX`] prior to signing or verification.
pub fn frame_slh_message(message: &[u8]) -> Vec<u8> {
    let mut framed = Vec::with_capacity(SLH_DOMAIN_PREFIX.len() + message.len());
    framed.extend_from_slice(SLH_DOMAIN_PREFIX);
    framed.extend_from_slice(message);
    framed
}

/// Trait implemented by FIPS 205 signing backends.
pub trait SlhSigner {
    fn algorithm(&self) -> SlhAlgorithm;
    fn sign(&self, framed_message: &[u8]) -> Result<Vec<u8>, PqcError>;
}

/// Trait implemented by FIPS 205 verification backends.
pub trait SlhVerifier {
    fn algorithm(&self) -> SlhAlgorithm;
    fn verify(&self, framed_message: &[u8], signature: &[u8]) -> bool;
}

/// Validates an SLH-DSA signature byte length strictly before verification.
pub fn validate_slh_signature(algorithm: SlhAlgorithm, signature: &[u8]) -> Result<(), PqcError> {
    let expected = algorithm.signature_len();
    if signature.len() != expected {
        return Err(PqcError::InvalidLength {
            field: "slh_dsa_signature",
            expected,
            got: signature.len(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_with_domain_prefix_and_validates_lengths() {
        let framed = frame_slh_message(b"release-v3.1.0");
        assert!(framed.starts_with(SLH_DOMAIN_PREFIX));
        assert!(framed.ends_with(b"release-v3.1.0"));

        assert!(validate_slh_signature(SlhAlgorithm::SlhDsaSha2_128s, &[0u8; SLH_DSA_SHA2_128S_SIG_LEN]).is_ok());
        assert!(validate_slh_signature(SlhAlgorithm::SlhDsaSha2_128s, &[0u8; 64]).is_err());
        assert!(validate_slh_signature(SlhAlgorithm::SlhDsaShake128f, &[0u8; SLH_DSA_SHAKE_128F_SIG_LEN]).is_ok());
    }
}
