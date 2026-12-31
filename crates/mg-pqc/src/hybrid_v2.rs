//! Hybrid V2: the RFC 10073 composite signature `id-MLDSA65-Ed25519-SHA512`,
//! with a Moonglade context that binds every signature to both public keys.
//!
//! Both components sign the same representative:
//!
//! ```text
//! M' = Prefix || Label || len(ctx) || ctx || SHA-512(message)
//! ```
//!
//! ML-DSA additionally receives `Label` as its own context string. The generic
//! functions ([`sign_composite`], [`verify_composite`]) follow the RFC exactly.
//! The Moonglade profile ([`sign`], [`verify`]) fixes `ctx` to
//!
//! ```text
//! "MOONGLADE-PQC-HYBRID-V2\0" || SHA-256(ML-DSA public key || Ed25519 public key)
//! ```
//!
//! so halves made under two different identities never verify together (RT-09).
//! The key digest is a Moonglade addition: an RFC 10073 verifier accepts these
//! signatures only when it is given the same `ctx`.
//!
//! Keys used here MUST NOT be used for any other signature (RFC 10073, Key Reuse).

use ed25519_dalek::Signer as _;
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, Keypair as _, MlDsa65, Signature as MlDsaSignature,
    SigningKey as MlDsaSigningKey, VerifyingKey as MlDsaVerifyingKey,
};
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

use crate::{ED25519_SIG_LEN, ML_DSA_65_SIG_LEN, PqcError};

/// RFC 10073 fixed prefix.
pub const COMPOSITE_PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
/// RFC 10073 label for `id-MLDSA65-Ed25519-SHA512`.
pub const COMPOSITE_LABEL: &[u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";
/// Moonglade profile tag that opens the context string.
pub const CONTEXT_TAG: &[u8] = b"MOONGLADE-PQC-HYBRID-V2\0";

/// ML-DSA-65 public key length.
pub const ML_DSA_65_PK_LEN: usize = 1952;
/// Ed25519 public key length.
pub const ED25519_PK_LEN: usize = 32;
/// Serialized public key: ML-DSA-65 key, then Ed25519 key.
pub const PUBLIC_KEY_LEN: usize = ML_DSA_65_PK_LEN + ED25519_PK_LEN;
/// Serialized signature: ML-DSA-65 signature, then Ed25519 signature.
pub const SIGNATURE_LEN: usize = ML_DSA_65_SIG_LEN + ED25519_SIG_LEN;
/// Serialized secret: ML-DSA-65 seed, then Ed25519 seed.
pub const SECRET_LEN: usize = 64;
/// Longest context RFC 10073 allows.
pub const MAX_CONTEXT_LEN: usize = 255;

/// Verifying half of a hybrid V2 key pair.
#[derive(Clone)]
pub struct PublicKey {
    bytes: [u8; PUBLIC_KEY_LEN],
    ml_dsa: MlDsaVerifyingKey<MlDsa65>,
    ed25519: ed25519_dalek::VerifyingKey,
}

impl PublicKey {
    /// Parse `ML-DSA-65 key || Ed25519 key`. Rejects weak Ed25519 points.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqcError> {
        let bytes: [u8; PUBLIC_KEY_LEN] =
            bytes.try_into().map_err(|_| PqcError::InvalidLength {
                field: "hybrid_v2_public_key",
                expected: PUBLIC_KEY_LEN,
                got: bytes.len(),
            })?;
        let (pq, ed) = bytes.split_at(ML_DSA_65_PK_LEN);
        let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(pq)
            .map_err(|_| PqcError::BackendError("invalid ML-DSA-65 verifying key"))?;
        let ed: [u8; ED25519_PK_LEN] = ed
            .try_into()
            .map_err(|_| PqcError::BackendError("invalid Ed25519 verifying key"))?;
        let ed25519 = ed25519_dalek::VerifyingKey::from_bytes(&ed)
            .map_err(|_| PqcError::BackendError("invalid Ed25519 verifying key"))?;
        if ed25519.is_weak() {
            return Err(PqcError::BackendError("weak Ed25519 verifying key"));
        }
        Ok(Self { bytes, ml_dsa: MlDsaVerifyingKey::<MlDsa65>::decode(&encoded), ed25519 })
    }

    /// `ML-DSA-65 key || Ed25519 key`.
    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.bytes
    }

    /// Moonglade context binding a signature to both component keys.
    pub fn bound_context(&self) -> Vec<u8> {
        let mut ctx = CONTEXT_TAG.to_vec();
        ctx.extend_from_slice(&Sha256::digest(self.bytes));
        ctx
    }
}

/// Signing half of a hybrid V2 key pair. Seeds are wiped by the backends on drop.
pub struct SecretKey {
    ml_dsa: MlDsaSigningKey<MlDsa65>,
    ed25519: ed25519_dalek::SigningKey,
    public: PublicKey,
}

impl SecretKey {
    /// Load from `ML-DSA-65 seed || Ed25519 seed`.
    ///
    /// Both halves must be fresh, independent CSPRNG output. Equal halves are refused.
    pub fn from_seeds(secret: &[u8; SECRET_LEN]) -> Result<Self, PqcError> {
        let mut pq = Zeroizing::new([0u8; 32]);
        let mut ed = Zeroizing::new([0u8; 32]);
        pq.copy_from_slice(&secret[..32]);
        ed.copy_from_slice(&secret[32..]);
        if *pq == *ed {
            return Err(PqcError::BackendError("component seeds must be independent"));
        }
        let ml_dsa = MlDsaSigningKey::<MlDsa65>::from_seed(&(*pq).into());
        let ed25519 = ed25519_dalek::SigningKey::from_bytes(&ed);
        let mut public = Vec::with_capacity(PUBLIC_KEY_LEN);
        public.extend_from_slice(&ml_dsa.verifying_key().encode());
        public.extend_from_slice(ed25519.verifying_key().as_bytes());
        let public = PublicKey::from_bytes(&public)?;
        Ok(Self { ml_dsa, ed25519, public })
    }

    /// Matching public key.
    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }
}

fn message_representative(message: &[u8], ctx: &[u8]) -> Result<Vec<u8>, PqcError> {
    let ctx_len = u8::try_from(ctx.len()).map_err(|_| PqcError::InvalidLength {
        field: "context",
        expected: MAX_CONTEXT_LEN,
        got: ctx.len(),
    })?;
    let mut out =
        Vec::with_capacity(COMPOSITE_PREFIX.len() + COMPOSITE_LABEL.len() + 1 + ctx.len() + 64);
    out.extend_from_slice(COMPOSITE_PREFIX);
    out.extend_from_slice(COMPOSITE_LABEL);
    out.push(ctx_len);
    out.extend_from_slice(ctx);
    out.extend_from_slice(&Sha512::digest(message));
    Ok(out)
}

/// RFC 10073 `Composite-ML-DSA.Sign` with a caller-chosen context.
pub fn sign_composite(key: &SecretKey, message: &[u8], ctx: &[u8]) -> Result<Vec<u8>, PqcError> {
    let framed = message_representative(message, ctx)?;
    let pq = key
        .ml_dsa
        .expanded_key()
        .sign_deterministic(&framed, COMPOSITE_LABEL)
        .map_err(|_| PqcError::BackendError("ML-DSA-65 signing failed"))?;
    let mut out = Vec::with_capacity(SIGNATURE_LEN);
    out.extend_from_slice(&pq.encode());
    out.extend_from_slice(&key.ed25519.sign(&framed).to_bytes());
    Ok(out)
}

/// RFC 10073 `Composite-ML-DSA.Verify` with a caller-chosen context.
///
/// Fails closed unless both components verify.
pub fn verify_composite(
    key: &PublicKey,
    message: &[u8],
    signature: &[u8],
    ctx: &[u8],
) -> Result<(), PqcError> {
    if signature.len() != SIGNATURE_LEN {
        return Err(PqcError::InvalidLength {
            field: "hybrid_v2_signature",
            expected: SIGNATURE_LEN,
            got: signature.len(),
        });
    }
    let framed = message_representative(message, ctx)?;
    let (pq, ed) = signature.split_at(ML_DSA_65_SIG_LEN);

    let ed = ed25519_dalek::Signature::from_slice(ed)
        .map_err(|_| PqcError::ClassicalVerificationFailed)?;
    key.ed25519
        .verify_strict(&framed, &ed)
        .map_err(|_| PqcError::ClassicalVerificationFailed)?;

    let pq = EncodedSignature::<MlDsa65>::try_from(pq)
        .ok()
        .and_then(|encoded| MlDsaSignature::<MlDsa65>::decode(&encoded))
        .ok_or(PqcError::PostQuantumVerificationFailed)?;
    if !key.ml_dsa.verify_with_context(&framed, COMPOSITE_LABEL, &pq) {
        return Err(PqcError::PostQuantumVerificationFailed);
    }
    Ok(())
}

/// Sign under the Moonglade profile. The context is derived, never supplied.
pub fn sign(key: &SecretKey, message: &[u8]) -> Result<Vec<u8>, PqcError> {
    sign_composite(key, message, &key.public.bound_context())
}

/// Verify under the Moonglade profile. Fails closed unless both components verify.
pub fn verify(key: &PublicKey, message: &[u8], signature: &[u8]) -> Result<(), PqcError> {
    verify_composite(key, message, signature, &key.bound_context())
}
