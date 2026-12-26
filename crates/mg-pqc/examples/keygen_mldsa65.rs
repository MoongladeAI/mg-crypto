//! Provision a local OS-CSPRNG FIPS 204 `ML-DSA-65` keypair outside the repository.
//!
//! Usage:
//!   <pipe 64-hex seed to stdin> | cargo run -p mg-pqc --features ml-dsa --example keygen_mldsa65 -- <label> <out_dir>
//!
//! Never prints private key or seed material to stdout/stderr or CLI argv.

use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::PathBuf;

use ml_dsa::{Keypair, MlDsa65, SigningKey};

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn from_hex_32(s: &str) -> Result<[u8; 32], String> {
    let s = s.trim_start_matches('\u{feff}').trim();
    if s.len() != 64 {
        return Err(format!("Expected 64 hex chars (32-byte OS CSPRNG seed), got {}", s.len()));
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
            .map_err(|e| format!("Invalid hex at byte {i}: {e}"))?;
    }
    Ok(out)
}

fn main() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    if args.len() != 3 {
        return Err("Usage: keygen_mldsa65 <label> <out_dir> (reads 64-hex seed from stdin)".to_string());
    }
    let label = &args[1];
    let out_dir = PathBuf::from(&args[2]);
    let mut seed_input = String::new();
    io::stdin().read_to_string(&mut seed_input).map_err(|e| format!("stdin read failed: {e}"))?;
    let seed = from_hex_32(&seed_input)?;
    fs::create_dir_all(&out_dir).map_err(|e| format!("create_dir_all failed: {e}"))?;

    let sk_path = out_dir.join(format!("{label}.mldsa65.sk"));
    let pk_path = out_dir.join(format!("{label}.mldsa65.pk.hex"));
    if sk_path.exists() {
        return Err(format!(
            "Refusing to overwrite existing secret key: {}",
            sk_path.display()
        ));
    }

    let sk = SigningKey::<MlDsa65>::from_seed(&seed.into());
    let vk_bytes = sk.verifying_key().encode();

    fs::write(&sk_path, &seed).map_err(|e| format!("write sk failed: {e}"))?;
    fs::write(&pk_path, to_hex(&vk_bytes)).map_err(|e| format!("write pk failed: {e}"))?;

    println!("Generated FIPS 204 ML-DSA-65 keypair for '{label}':");
    println!("  Secret seed written to: {} (do NOT commit or share)", sk_path.display());
    println!("  Public key ({} B) hex: {}", vk_bytes.len(), pk_path.display());
    Ok(())
}
