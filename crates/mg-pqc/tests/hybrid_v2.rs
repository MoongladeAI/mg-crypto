//! Hybrid V2 against the RFC 10073 authors' vector, plus the RT-09 regressions.

// Checks that V1 signatures are not accepted as V2, so it names V1.
#![allow(deprecated)]

use std::collections::HashMap;

use ed25519_dalek::Signer as _;
use mg_pqc::hybrid_v2::{self as v2, PublicKey, SecretKey};
use mg_pqc::{HYBRID_DOMAIN_PREFIX, ML_DSA_65_SIG_LEN, PqcError};
use sha2::{Digest, Sha512};

fn vectors() -> HashMap<&'static str, Vec<u8>> {
    include_str!("vectors/rfc10073_mldsa65_ed25519_sha512.txt")
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| {
            let (k, v) = l.split_once('=').expect("key=value");
            (k, hex::decode(v).expect("hex"))
        })
        .collect()
}

fn key(n: u8) -> SecretKey {
    let mut s = [n; 64];
    s[32..].fill(n.wrapping_add(100));
    SecretKey::from_seeds(&s).unwrap()
}

#[test]
fn rfc_vector_verifies_with_and_without_context() {
    let v = vectors();
    let pk = PublicKey::from_bytes(&v["pk"]).unwrap();
    v2::verify_composite(&pk, &v["m"], &v["sig"], b"").unwrap();
    v2::verify_composite(&pk, &v["m"], &v["sig_ctx"], &v["ctx"]).unwrap();
    assert!(v2::verify_composite(&pk, &v["m"], &v["sig_ctx"], b"").is_err());
    assert!(v2::verify_composite(&pk, &v["m"], &v["sig"], &v["ctx"]).is_err());
}

#[test]
fn rfc_secret_key_gives_the_rfc_public_key_and_ed25519_half() {
    let v = vectors();
    let sk = SecretKey::from_seeds(v["sk"].as_slice().try_into().unwrap()).unwrap();
    assert_eq!(sk.public_key().as_bytes().as_slice(), v["pk"].as_slice());
    // The vector's ML-DSA half is randomized; Ed25519 is deterministic, so it must match exactly.
    let ours = v2::sign_composite(&sk, &v["m"], &v["ctx"]).unwrap();
    assert_eq!(ours[ML_DSA_65_SIG_LEN..], v["sig_ctx"][ML_DSA_65_SIG_LEN..]);
    v2::verify_composite(sk.public_key(), &v["m"], &ours, &v["ctx"]).unwrap();
}

#[test]
fn profile_round_trip_and_tampering() {
    let sk = key(1);
    let sig = v2::sign(&sk, b"post").unwrap();
    assert_eq!(sig.len(), v2::SIGNATURE_LEN);
    v2::verify(sk.public_key(), b"post", &sig).unwrap();
    assert!(v2::verify(sk.public_key(), b"Post", &sig).is_err());
    assert!(v2::verify(key(2).public_key(), b"post", &sig).is_err());

    let mut bad = sig.clone();
    bad[10] ^= 1;
    assert_eq!(
        v2::verify(sk.public_key(), b"post", &bad),
        Err(PqcError::PostQuantumVerificationFailed)
    );
    let mut bad = sig.clone();
    bad[ML_DSA_65_SIG_LEN + 3] ^= 1;
    assert_eq!(
        v2::verify(sk.public_key(), b"post", &bad),
        Err(PqcError::ClassicalVerificationFailed)
    );
}

/// RT-09 (a): halves signed by two identities must not form a hybrid for the mixed pair.
#[test]
fn halves_from_two_identities_do_not_combine() {
    let (a, b) = (key(1), key(2));
    let (sa, sb) = (v2::sign(&a, b"post").unwrap(), v2::sign(&b, b"post").unwrap());
    let sig = [&sb[..ML_DSA_65_SIG_LEN], &sa[ML_DSA_65_SIG_LEN..]].concat();
    let pk = [
        &b.public_key().as_bytes()[..v2::ML_DSA_65_PK_LEN],
        &a.public_key().as_bytes()[v2::ML_DSA_65_PK_LEN..],
    ]
    .concat();
    let mixed = PublicKey::from_bytes(&pk).unwrap();
    assert!(v2::verify(&mixed, b"post", &sig).is_err());

    // Control: without the key binding, the same splice is accepted. The context is what stops it.
    let (ca, cb) = (
        v2::sign_composite(&a, b"post", b"").unwrap(),
        v2::sign_composite(&b, b"post", b"").unwrap(),
    );
    let unbound = [&cb[..ML_DSA_65_SIG_LEN], &ca[ML_DSA_65_SIG_LEN..]].concat();
    v2::verify_composite(&mixed, b"post", &unbound, b"").unwrap();
}

/// RT-09 (b): an ML-DSA signature made outside the composite, even over the exact
/// representative, must not serve as a hybrid half.
#[test]
fn standalone_ml_dsa_signature_is_not_a_hybrid_half() {
    let sk = key(1);
    let ctx = sk.public_key().bound_context();
    let mut framed = [v2::COMPOSITE_PREFIX, v2::COMPOSITE_LABEL].concat();
    framed.push(ctx.len() as u8);
    framed.extend_from_slice(&ctx);
    framed.extend_from_slice(&Sha512::digest(b"post"));

    let raw = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&[1u8; 32].into());
    let pq = raw.expanded_key().sign_deterministic(&framed, b"").unwrap().encode();
    let ed = ed25519_dalek::SigningKey::from_bytes(&[101u8; 32]).sign(&framed).to_bytes();
    let sig = [pq.as_slice(), &ed].concat();
    assert_eq!(
        v2::verify(sk.public_key(), b"post", &sig),
        Err(PqcError::PostQuantumVerificationFailed)
    );
}

#[test]
fn v1_signatures_are_not_v2_signatures() {
    let sk = key(1);
    let framed = [HYBRID_DOMAIN_PREFIX, b"post"].concat();
    let raw = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&[1u8; 32].into());
    let pq = raw.expanded_key().sign_deterministic(&framed, b"").unwrap().encode();
    let ed = ed25519_dalek::SigningKey::from_bytes(&[101u8; 32]).sign(&framed).to_bytes();
    assert!(v2::verify(sk.public_key(), b"post", &[pq.as_slice(), &ed].concat()).is_err());
}

#[test]
fn bad_inputs_are_refused() {
    let sk = key(1);
    let sig = v2::sign(&sk, b"post").unwrap();
    for len in [0, 64, ML_DSA_65_SIG_LEN, v2::SIGNATURE_LEN - 1] {
        assert!(v2::verify(sk.public_key(), b"post", &sig[..len]).is_err());
    }
    assert!(v2::verify(sk.public_key(), b"post", &[sig.as_slice(), &[0]].concat()).is_err());
    assert!(PublicKey::from_bytes(&sk.public_key().as_bytes()[1..]).is_err());
    assert!(SecretKey::from_seeds(&[7u8; 64]).is_err(), "equal seeds");
    assert!(v2::sign_composite(&sk, b"post", &[0u8; 255]).is_ok());
    assert!(v2::sign_composite(&sk, b"post", &[0u8; 256]).is_err());

    let mut weak = *sk.public_key().as_bytes();
    weak[v2::ML_DSA_65_PK_LEN..].fill(0);
    weak[v2::ML_DSA_65_PK_LEN] = 1; // identity point
    assert!(PublicKey::from_bytes(&weak).is_err());
}
