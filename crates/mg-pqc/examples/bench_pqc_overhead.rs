//! Reproducible overhead & hybrid verification harness for `mg-pqc`.
//!
//! Run in release mode for realistic timings:
//! ```powershell
//! cargo run --release --manifest-path Cargo.toml -p mg-pqc --example bench_pqc_overhead --offline
//! ```

// Exercises the deprecated V1 framing.
#![allow(deprecated)]

use std::time::Instant;

use mg_pqc::{
    ClassicalVerifier, HybridSignature, PqcAlgorithm, PqcVerifier, ED25519_SIG_LEN,
    ML_DSA_65_SIG_LEN, frame_hybrid_message, verify_hybrid,
};

struct StubClassical {
    sig: [u8; ED25519_SIG_LEN],
}
impl ClassicalVerifier for StubClassical {
    fn verify_ed25519(&self, _framed: &[u8], sig: &[u8; ED25519_SIG_LEN]) -> bool {
        sig == &self.sig
    }
}

struct StubPqc {
    sig: Vec<u8>,
}
impl PqcVerifier for StubPqc {
    fn algorithm(&self) -> PqcAlgorithm {
        PqcAlgorithm::MlDsa65
    }
    fn verify(&self, _framed: &[u8], sig: &[u8]) -> bool {
        sig == self.sig.as_slice()
    }
}

fn main() {
    let payload = b"moonglade-merkle-root-0123456789abcdef0123456789abcdef0123456789";
    let ed = [0xAAu8; ED25519_SIG_LEN];
    let pq = vec![0xBBu8; ML_DSA_65_SIG_LEN];
    let sig = HybridSignature {
        algorithm: PqcAlgorithm::MlDsa65,
        ed25519: ed,
        pqc: pq.clone(),
    };
    let classical = StubClassical { sig: ed };
    let pqc = StubPqc { sig: pq };

    let warmups = 1_000usize;
    let iters = 100_000usize;

    for _ in 0..warmups {
        let _ = frame_hybrid_message(payload);
        let _ = verify_hybrid(payload, &sig, &classical, &pqc);
    }

    let t0 = Instant::now();
    for _ in 0..iters {
        let framed = frame_hybrid_message(payload);
        std::hint::black_box(framed);
    }
    let frame_ns = t0.elapsed().as_nanos() as f64 / iters as f64;

    let t1 = Instant::now();
    for _ in 0..iters {
        let res = verify_hybrid(payload, &sig, &classical, &pqc);
        std::hint::black_box(res).expect("hybrid verify must succeed");
    }
    let verify_ns = t1.elapsed().as_nanos() as f64 / iters as f64;

    let hybrid_bytes = ED25519_SIG_LEN + ML_DSA_65_SIG_LEN;
    println!("{{");
    println!("  \"suite\": \"mg-pqc-framing-overhead-stub\",");
    println!("  \"note\": \"Stub backend measures framing + envelope verification overhead only (not lattice math).\",");
    println!("  \"conditions\": {{");
    println!("    \"arch\": \"{}\",", std::env::consts::ARCH);
    println!("    \"os\": \"{}\",", std::env::consts::OS);
    println!("    \"debug_assertions\": {},", cfg!(debug_assertions));
    println!("    \"warmups\": {warmups},");
    println!("    \"iterations\": {iters}");
    println!("  }},");
    println!("  \"timings\": {{");
    println!("    \"frame_hybrid_message_ns\": {:.2},", frame_ns);
    println!("    \"frame_hybrid_message_s\": {:.9},", frame_ns / 1e9);
    println!("    \"verify_hybrid_envelope_stub_ns\": {:.2},", verify_ns);
    println!("    \"verify_hybrid_envelope_stub_s\": {:.9}", verify_ns / 1e9);
    println!("  }},");
    println!("  \"sizes\": {{");
    println!("    \"ed25519_sig_bytes\": {ED25519_SIG_LEN},");
    println!("    \"ml_dsa_65_sig_bytes\": {ML_DSA_65_SIG_LEN},");
    println!("    \"hybrid_total_bytes\": {hybrid_bytes},");
    println!("    \"bytes_per_row_150k\": {:.6},", hybrid_bytes as f64 / 150_000.0);
    println!("    \"bytes_per_row_1m\": {:.6},", hybrid_bytes as f64 / 1_000_000.0);
    println!("    \"bytes_per_row_10m\": {:.6}", hybrid_bytes as f64 / 10_000_000.0);
    println!("  }}");
    println!("}}");
}
