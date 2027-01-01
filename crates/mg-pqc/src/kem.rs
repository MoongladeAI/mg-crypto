//! Domain-separated NIST FIPS 203 (`ML-KEM`, formerly CRYSTALS-Kyber) wrapper traits.
//!
//! This module implements **no** custom lattice cryptography.
//! Experimental interfaces only. Callers bind their own FIPS 203 backends (e.g., RustCrypto `ml-kem`) via
//! [`KemEncapsulator`] and [`KemDecapsulator`].

#![forbid(unsafe_code)]

use crate::PqcError;

/// Domain separator preventing cross-protocol KEM envelope confusion.
pub const KEM_DOMAIN_PREFIX: &[u8] = b"MOONGLADE-PQC-KEM-V1\0";

/// Shared secret length for all FIPS 203 ML-KEM parameter sets.
pub const ML_KEM_SS_LEN: usize = 32;

/// Encapsulation key length for ML-KEM-768 (bytes).
pub const ML_KEM_768_EK_LEN: usize = 1184;
/// Ciphertext length for ML-KEM-768 (bytes).
pub const ML_KEM_768_CT_LEN: usize = 1088;

/// Encapsulation key length for ML-KEM-1024 (bytes).
pub const ML_KEM_1024_EK_LEN: usize = 1568;
/// Ciphertext length for ML-KEM-1024 (bytes).
pub const ML_KEM_1024_CT_LEN: usize = 1568;

/// Supported FIPS 203 key-encapsulation parameter sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KemAlgorithm {
    /// NIST FIPS 203 ML-KEM-768 (formerly CRYSTALS-Kyber768).
    MlKem768,
    /// NIST FIPS 203 ML-KEM-1024 (formerly CRYSTALS-Kyber1024).
    MlKem1024,
}

impl KemAlgorithm {
    pub const fn encapsulation_key_len(self) -> usize {
        match self {
            Self::MlKem768 => ML_KEM_768_EK_LEN,
            Self::MlKem1024 => ML_KEM_1024_EK_LEN,
        }
    }

    pub const fn ciphertext_len(self) -> usize {
        match self {
            Self::MlKem768 => ML_KEM_768_CT_LEN,
            Self::MlKem1024 => ML_KEM_1024_CT_LEN,
        }
    }
}

/// Framed FIPS 203 ciphertext envelope ready for `PqcSecretVault` storage or transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KemEnvelope {
    pub algorithm: KemAlgorithm,
    pub ciphertext: Vec<u8>,
}

impl KemEnvelope {
    pub fn new(algorithm: KemAlgorithm, ciphertext: Vec<u8>) -> Result<Self, PqcError> {
        let expected = algorithm.ciphertext_len();
        if ciphertext.len() != expected {
            return Err(PqcError::InvalidLength {
                field: "ml_kem_ciphertext",
                expected,
                got: ciphertext.len(),
            });
        }
        Ok(Self { algorithm, ciphertext })
    }
}

/// Trait implemented by FIPS 203 encapsulation backends.
pub trait KemEncapsulator {
    fn algorithm(&self) -> KemAlgorithm;
    fn encapsulate(&self, encapsulation_key: &[u8]) -> Result<(KemEnvelope, [u8; ML_KEM_SS_LEN]), PqcError>;
}

/// Trait implemented by FIPS 203 decapsulation backends.
pub trait KemDecapsulator {
    fn algorithm(&self) -> KemAlgorithm;
    fn decapsulate(&self, envelope: &KemEnvelope) -> Result<[u8; ML_KEM_SS_LEN], PqcError>;
}

/// Validates an encapsulation key byte length strictly before invoking a backend.
pub fn validate_encapsulation_key(algorithm: KemAlgorithm, ek: &[u8]) -> Result<(), PqcError> {
    let expected = algorithm.encapsulation_key_len();
    if ek.len() != expected {
        return Err(PqcError::InvalidLength {
            field: "ml_kem_encapsulation_key",
            expected,
            got: ek.len(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_ciphertext_and_key_lengths() {
        assert_eq!(
            KemEnvelope::new(KemAlgorithm::MlKem768, vec![0u8; 10]),
            Err(PqcError::InvalidLength {
                field: "ml_kem_ciphertext",
                expected: ML_KEM_768_CT_LEN,
                got: 10,
            })
        );
        assert!(KemEnvelope::new(KemAlgorithm::MlKem768, vec![0u8; ML_KEM_768_CT_LEN]).is_ok());
        assert!(validate_encapsulation_key(KemAlgorithm::MlKem1024, &[0u8; ML_KEM_1024_EK_LEN]).is_ok());
        assert!(validate_encapsulation_key(KemAlgorithm::MlKem1024, &[0u8; 32]).is_err());
    }
}
