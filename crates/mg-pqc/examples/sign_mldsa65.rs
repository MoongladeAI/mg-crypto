//! Sign a canonicalized (CRLF -> LF) file with a local FIPS 204 `ML-DSA-65` secret seed.
//!
//! Usage:
//!   cargo run -p mg-pqc --features ml-dsa --example sign_mldsa65 -- <sk_path> <file_path> <out_sig_hex_path>
//!
//! Never prints private key or seed material.

// Exercises the deprecated V1 framing.
#![allow(deprecated)]

use std::env;
use std::fs;
use std::path::PathBuf;

use mg_pqc::{
    frame_hybrid_message,
    ml_dsa_backend::{MlDsa65Signer, MlDsa65Verifier},
    PqcSigner, PqcVerifier,
};
use ml_dsa::{Keypair, MlDsa65, SigningKey};

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn main() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    if args.len() != 4 {
        return Err("Usage: sign_mldsa65 <sk_path> <file_path> <out_sig_hex_path>".to_string());
    }
    let sk_path = PathBuf::from(&args[1]);
    let file_path = PathBuf::from(&args[2]);
    let out_path = PathBuf::from(&args[3]);

    let seed_bytes = fs::read(&sk_path).map_err(|e| format!("read sk failed: {e}"))?;
    let seed: [u8; 32] = seed_bytes
        .try_into()
        .map_err(|_| "Expected exactly 32-byte ML-DSA-65 seed file".to_string())?;

    let raw = fs::read_to_string(&file_path).map_err(|e| format!("read target failed: {e}"))?;
    let canonical = raw.replace("\r\n", "\n");
    let framed = frame_hybrid_message(canonical.as_bytes());

    let sk = SigningKey::<MlDsa65>::from_seed(&seed.into());
    let vk_bytes = sk.verifying_key().encode();
    let signer = MlDsa65Signer::new(sk);
    let sig = signer.sign(&framed).map_err(|e| format!("sign failed: {e:?}"))?;

    let verifier = MlDsa65Verifier::from_bytes(&vk_bytes).map_err(|e| format!("vk failed: {e:?}"))?;
    if !verifier.verify(&framed, &sig) {
        return Err("Self-verification failed — aborting".to_string());
    }

    fs::write(&out_path, to_hex(&sig)).map_err(|e| format!("write sig failed: {e}"))?;
    println!("Signed & self-verified FIPS 204 ML-DSA-65 ({} B) -> {}", sig.len(), out_path.display());
    Ok(())
}
