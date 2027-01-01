//! Real FIPS 204 (`ML-DSA-65`) sign & verify benchmark using RustCrypto `ml-dsa v0.1.3`.
//!
//! Run in release mode:
//! ```powershell
//! cargo run --release --manifest-path Cargo.toml -p mg-pqc --features ml-dsa --example bench_ml_dsa_real
//! ```

// Exercises the deprecated V1 framing.
#![allow(deprecated)]

use std::time::Instant;

use mg_pqc::{
    frame_hybrid_message, ml_dsa_backend::{MlDsa65Signer, MlDsa65Verifier},
    PqcSigner, PqcVerifier,
};
use ml_dsa::{Keypair, MlDsa65, SigningKey};

fn percentile(sorted: &[f64], p: f64) -> f64 {
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn main() {
    let payload = b"moonglade-merkle-root-0123456789abcdef0123456789abcdef0123456789";
    let framed = frame_hybrid_message(payload);

    let t_kg = Instant::now();
    let sk = SigningKey::<MlDsa65>::from_seed(&rand_core_seed());
    let vk = sk.verifying_key();
    let keygen_us = t_kg.elapsed().as_nanos() as f64 / 1_000.0;

    let signer = MlDsa65Signer::new(sk);
    let vk_bytes = vk.encode();
    let verifier = MlDsa65Verifier::from_bytes(&vk_bytes).expect("valid verifying key");

    let warmups = 20usize;
    let iters = 200usize;

    for _ in 0..warmups {
        let s = signer.sign(&framed).expect("sign ok");
        assert!(verifier.verify(&framed, &s));
    }

    let mut sign_us = Vec::with_capacity(iters);
    let mut verify_us = Vec::with_capacity(iters);
    let mut last_sig_len = 0usize;

    for _ in 0..iters {
        let t0 = Instant::now();
        let s = signer.sign(&framed).expect("sign ok");
        sign_us.push(t0.elapsed().as_nanos() as f64 / 1_000.0);
        last_sig_len = s.len();

        let t1 = Instant::now();
        let ok = verifier.verify(&framed, &s);
        verify_us.push(t1.elapsed().as_nanos() as f64 / 1_000.0);
        assert!(ok, "ML-DSA-65 verification must pass");
    }

    // Negative check: 1-byte flip must fail closed.
    let mut bad_sig = signer.sign(&framed).expect("sign ok");
    bad_sig[0] ^= 0x01;
    assert!(!verifier.verify(&framed, &bad_sig), "tampered signature must fail closed");

    sign_us.sort_by(f64::total_cmp);
    verify_us.sort_by(f64::total_cmp);

    let sp50 = percentile(&sign_us, 0.50);
    let sp95 = percentile(&sign_us, 0.95);
    let sp99 = percentile(&sign_us, 0.99);
    let vp50 = percentile(&verify_us, 0.50);
    let vp95 = percentile(&verify_us, 0.95);
    let vp99 = percentile(&verify_us, 0.99);

    println!("{{");
    println!("  \"suite\": \"mg-pqc-real-ml-dsa-65-fips204\",");
    println!("  \"backend\": \"RustCrypto ml-dsa v0.1.3\",");
    println!("  \"conditions\": {{");
    println!("    \"arch\": \"{}\",", std::env::consts::ARCH);
    println!("    \"os\": \"{}\",", std::env::consts::OS);
    println!("    \"debug_assertions\": {},", cfg!(debug_assertions));
    println!("    \"warmups\": {warmups},");
    println!("    \"iterations\": {iters}");
    println!("  }},");
    println!("  \"sizes\": {{");
    println!("    \"verifying_key_bytes\": {},", vk_bytes.len());
    println!("    \"signature_bytes\": {last_sig_len}");
    println!("  }},");
    println!("  \"timings_us\": {{");
    println!("    \"keygen_us\": {:.2},", keygen_us);
    println!("    \"keygen_s\": {:.6},", keygen_us / 1e6);
    println!("    \"sign_p50_us\": {:.2}, \"sign_p50_s\": {:.6},", sp50, sp50 / 1e6);
    println!("    \"sign_p95_us\": {:.2}, \"sign_p95_s\": {:.6},", sp95, sp95 / 1e6);
    println!("    \"sign_p99_us\": {:.2}, \"sign_p99_s\": {:.6},", sp99, sp99 / 1e6);
    println!("    \"verify_p50_us\": {:.2}, \"verify_p50_s\": {:.6},", vp50, vp50 / 1e6);
    println!("    \"verify_p95_us\": {:.2}, \"verify_p95_s\": {:.6},", vp95, vp95 / 1e6);
    println!("    \"verify_p99_us\": {:.2}, \"verify_p99_s\": {:.6}", vp99, vp99 / 1e6);
    println!("  }},");
    println!("  \"assertions\": {{");
    println!("    \"valid_sig_verified\": true,");
    println!("    \"one_byte_tamper_rejected\": true");
    println!("  }}");
    println!("}}");
}

fn rand_core_seed() -> ml_dsa::B32 {
    ml_dsa::B32::from([0x42u8; 32])
}
