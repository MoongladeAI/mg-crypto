//! Domain-separated post-quantum and hybrid (`Ed25519 + ML-DSA-65`) signature wrapper traits.
//!
//! This crate intentionally implements **no** custom lattice cryptography.
//! Use [`hybrid_v2`] for new signatures. The optional backend is RustCrypto `ml-dsa`,
//! which has **never been independently audited**, and neither has this crate.

#![forbid(unsafe_code)]
// The deprecated V1 items are still implemented here.
#![allow(deprecated)]

#[cfg(feature = "hybrid-v2")]
pub mod hybrid_v2;
// Interfaces only: no ML-KEM implementation is included.
#[cfg(feature = "experimental")]
pub mod kem;
// Interfaces only: no SLH-DSA implementation is included.
#[cfg(feature = "experimental")]
pub mod slh;

/// Domain separator preventing cross-protocol hybrid signature replay.
#[deprecated(note = "Hybrid V1 does not bind signatures to public keys. Use hybrid_v2 for new signatures.")]
pub const HYBRID_DOMAIN_PREFIX: &[u8] = b"MOONGLADE-PQC-HYBRID-V1\0";

/// Expected size of a classical Ed25519 signature (RFC 8032).
pub const ED25519_SIG_LEN: usize = 64;

/// Maximum accepted ML-DSA-65 signature length (FIPS 204 specifies 3,309 bytes).
pub const ML_DSA_65_SIG_LEN: usize = 3309;

/// Supported post-quantum signature algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqcAlgorithm {
    /// NIST FIPS 204 ML-DSA-65 (formerly CRYSTALS-Dilithium3).
    MlDsa65,
}

/// Errors returned by hybrid framing and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PqcError {
    /// Message framing or signature size failed validation.
    InvalidLength { field: &'static str, expected: usize, got: usize },
    /// Classical signature component failed verification.
    ClassicalVerificationFailed,
    /// Post-quantum signature component failed verification.
    PostQuantumVerificationFailed,
    /// Underlying backend error message.
    BackendError(&'static str),
}

/// Trait implemented by classical Ed25519 verifiers.
pub trait ClassicalVerifier {
    fn verify_ed25519(&self, framed_message: &[u8], signature: &[u8; ED25519_SIG_LEN]) -> bool;
}

/// Trait implemented by post-quantum signers (e.g., RustCrypto `ml-dsa`).
pub trait PqcSigner {
    fn algorithm(&self) -> PqcAlgorithm;
    fn sign(&self, framed_message: &[u8]) -> Result<Vec<u8>, PqcError>;
}

/// Trait implemented by post-quantum verifiers (e.g., RustCrypto `ml-dsa`).
pub trait PqcVerifier {
    fn algorithm(&self) -> PqcAlgorithm;
    fn verify(&self, framed_message: &[u8], signature: &[u8]) -> bool;
}

/// Combined classical + post-quantum hybrid signature envelope.
#[deprecated(note = "Hybrid V1 does not bind signatures to public keys. Use hybrid_v2 for new signatures.")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridSignature {
    pub algorithm: PqcAlgorithm,
    pub ed25519: [u8; ED25519_SIG_LEN],
    pub pqc: Vec<u8>,
}

/// Frame an arbitrary payload with the immutable hybrid domain separator.
#[deprecated(note = "Hybrid V1 does not bind signatures to public keys. Use hybrid_v2 for new signatures.")]
pub fn frame_hybrid_message(message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HYBRID_DOMAIN_PREFIX.len() + message.len());
    out.extend_from_slice(HYBRID_DOMAIN_PREFIX);
    out.extend_from_slice(message);
    out
}

/// Verify that **both** the classical Ed25519 and post-quantum signatures succeed.
///
/// Fails closed if either component is invalid or has an unexpected length.
#[deprecated(note = "Hybrid V1 does not bind signatures to public keys. Use hybrid_v2 for new signatures.")]
pub fn verify_hybrid(
    message: &[u8],
    sig: &HybridSignature,
    classical: &impl ClassicalVerifier,
    pqc: &impl PqcVerifier,
) -> Result<(), PqcError> {
    if sig.algorithm != pqc.algorithm() {
        return Err(PqcError::PostQuantumVerificationFailed);
    }
    if sig.pqc.len() != ML_DSA_65_SIG_LEN {
        return Err(PqcError::InvalidLength {
            field: "ml_dsa_65",
            expected: ML_DSA_65_SIG_LEN,
            got: sig.pqc.len(),
        });
    }
    let framed = frame_hybrid_message(message);
    if !classical.verify_ed25519(&framed, &sig.ed25519) {
        return Err(PqcError::ClassicalVerificationFailed);
    }
    if !pqc.verify(&framed, &sig.pqc) {
        return Err(PqcError::PostQuantumVerificationFailed);
    }
    Ok(())
}

/// Optional pure-Rust FIPS 204 (`ML-DSA-65`) backend adapter (enabled via `--features ml-dsa`).
#[cfg(feature = "ml-dsa")]
pub mod ml_dsa_backend {
    use super::*;
    use ml_dsa::{
        signature::{Signer, Verifier},
        EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey,
    };

    pub struct MlDsa65Verifier {
        key: VerifyingKey<MlDsa65>,
    }

    impl MlDsa65Verifier {
        pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqcError> {
            let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(bytes)
                .map_err(|_| PqcError::BackendError("invalid ML-DSA-65 verifying key length"))?;
            Ok(Self {
                key: VerifyingKey::<MlDsa65>::decode(&encoded),
            })
        }
    }

    impl PqcVerifier for MlDsa65Verifier {
        fn algorithm(&self) -> PqcAlgorithm {
            PqcAlgorithm::MlDsa65
        }

        fn verify(&self, framed_message: &[u8], signature: &[u8]) -> bool {
            let Ok(encoded) = EncodedSignature::<MlDsa65>::try_from(signature) else {
                return false;
            };
            let Some(sig) = Signature::<MlDsa65>::decode(&encoded) else {
                return false;
            };
            self.key.verify(framed_message, &sig).is_ok()
        }
    }

    pub struct MlDsa65Signer {
        key: ml_dsa::SigningKey<MlDsa65>,
    }

    impl MlDsa65Signer {
        pub fn new(key: ml_dsa::SigningKey<MlDsa65>) -> Self {
            Self { key }
        }
    }

    impl PqcSigner for MlDsa65Signer {
        fn algorithm(&self) -> PqcAlgorithm {
            PqcAlgorithm::MlDsa65
        }

        fn sign(&self, framed_message: &[u8]) -> Result<Vec<u8>, PqcError> {
            let sig = self.key.sign(framed_message);
            Ok(sig.encode().to_vec())
        }
    }
}

#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use super::*;

    struct StubClassical {
        expect_sig: [u8; ED25519_SIG_LEN],
    }
    impl ClassicalVerifier for StubClassical {
        fn verify_ed25519(&self, framed_message: &[u8], signature: &[u8; ED25519_SIG_LEN]) -> bool {
            framed_message.starts_with(HYBRID_DOMAIN_PREFIX) && signature == &self.expect_sig
        }
    }

    struct StubPqc {
        expect_sig: Vec<u8>,
    }
    impl PqcVerifier for StubPqc {
        fn algorithm(&self) -> PqcAlgorithm {
            PqcAlgorithm::MlDsa65
        }
        fn verify(&self, framed_message: &[u8], signature: &[u8]) -> bool {
            framed_message.starts_with(HYBRID_DOMAIN_PREFIX) && signature == self.expect_sig.as_slice()
        }
    }

    #[test]
    fn domain_prefix_is_prepended() {
        let framed = frame_hybrid_message(b"moonglade");
        assert!(framed.starts_with(HYBRID_DOMAIN_PREFIX));
        assert!(framed.ends_with(b"moonglade"));
    }

    #[test]
    fn hybrid_verify_passes_when_both_components_match() {
        let ed = [0xAAu8; ED25519_SIG_LEN];
        let pq = vec![0xBBu8; ML_DSA_65_SIG_LEN];
        let sig = HybridSignature {
            algorithm: PqcAlgorithm::MlDsa65,
            ed25519: ed,
            pqc: pq.clone(),
        };
        let res = verify_hybrid(
            b"settlement-root",
            &sig,
            &StubClassical { expect_sig: ed },
            &StubPqc { expect_sig: pq },
        );
        assert_eq!(res, Ok(()));
    }

    #[test]
    fn hybrid_verify_rejects_bad_pqc_length() {
        let ed = [0xAAu8; ED25519_SIG_LEN];
        let sig = HybridSignature {
            algorithm: PqcAlgorithm::MlDsa65,
            ed25519: ed,
            pqc: vec![0xBBu8; 64],
        };
        let res = verify_hybrid(
            b"settlement-root",
            &sig,
            &StubClassical { expect_sig: ed },
            &StubPqc { expect_sig: vec![0xBBu8; 64] },
        );
        assert_eq!(
            res,
            Err(PqcError::InvalidLength {
                field: "ml_dsa_65",
                expected: ML_DSA_65_SIG_LEN,
                got: 64,
            })
        );
    }

    #[test]
    fn hybrid_verify_fails_closed_if_classical_fails() {
        let ed = [0xAAu8; ED25519_SIG_LEN];
        let pq = vec![0xBBu8; ML_DSA_65_SIG_LEN];
        let sig = HybridSignature {
            algorithm: PqcAlgorithm::MlDsa65,
            ed25519: [0x01u8; ED25519_SIG_LEN],
            pqc: pq.clone(),
        };
        let res = verify_hybrid(
            b"settlement-root",
            &sig,
            &StubClassical { expect_sig: ed },
            &StubPqc { expect_sig: pq },
        );
        assert_eq!(res, Err(PqcError::ClassicalVerificationFailed));
    }
}
