//! Hybrid V2 key generation, signing and verification for a human operator.
//!
//! ```text
//! <128 hex chars of CSPRNG output on stdin> | hybrid_v2 keygen <label> <out_dir>
//! hybrid_v2 sign   <secret_file> <file> <out_sig_hex>
//! hybrid_v2 verify <public_hex_file> <file> <sig_hex_file>
//! ```
//!
//! `sign` and `verify` canonicalize CRLF to LF. Secrets are never printed.

use std::{env, error::Error, fs, io::Read, io::Write, path::Path};

use mg_pqc::hybrid_v2::{self as v2, PublicKey, SECRET_LEN, SecretKey};
use zeroize::Zeroizing;

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(s: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let s = s.trim_start_matches('\u{feff}').trim();
    if !s.is_ascii() || !s.len().is_multiple_of(2) {
        return Err("expected an even number of hex characters".into());
    }
    (0..s.len()).step_by(2).map(|i| Ok(u8::from_str_radix(&s[i..i + 2], 16)?)).collect()
}

fn canonical(path: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    Ok(fs::read_to_string(path)?.replace("\r\n", "\n").into_bytes())
}

fn create_new(path: &Path, bytes: &[u8]) -> Result<(), Box<dyn Error>> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(file.write_all(bytes)?)
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["keygen", label, dir] => {
            let mut input = Zeroizing::new(String::new());
            std::io::stdin().read_to_string(&mut input)?;
            let bytes = Zeroizing::new(from_hex(&input)?);
            let secret: Zeroizing<[u8; SECRET_LEN]> = Zeroizing::new(
                bytes.as_slice().try_into().map_err(|_| "expected 128 hex characters")?,
            );
            let key = SecretKey::from_seeds(&secret).map_err(|e| format!("{e:?}"))?;
            fs::create_dir_all(dir)?;
            let dir = Path::new(dir);
            create_new(&dir.join(format!("{label}.hybrid-v2.sk")), secret.as_slice())?;
            let public = dir.join(format!("{label}.hybrid-v2.pk.hex"));
            create_new(&public, to_hex(key.public_key().as_bytes()).as_bytes())?;
            println!("Created hybrid V2 key pair for '{label}'. Public key: {}", public.display());
        }
        ["sign", secret, file, out] => {
            let bytes = Zeroizing::new(fs::read(secret)?);
            let secret: Zeroizing<[u8; SECRET_LEN]> =
                Zeroizing::new(bytes.as_slice().try_into().map_err(|_| "expected a 64-byte key")?);
            let key = SecretKey::from_seeds(&secret).map_err(|e| format!("{e:?}"))?;
            let message = canonical(file)?;
            let sig = v2::sign(&key, &message).map_err(|e| format!("{e:?}"))?;
            v2::verify(key.public_key(), &message, &sig).map_err(|e| format!("{e:?}"))?;
            fs::write(out, to_hex(&sig))?;
            println!("Signed and self-verified: {out}");
        }
        ["verify", public, file, sig] => {
            let key = PublicKey::from_bytes(&from_hex(&fs::read_to_string(public)?)?)
                .map_err(|e| format!("{e:?}"))?;
            let sig = from_hex(&fs::read_to_string(sig)?)?;
            v2::verify(&key, &canonical(file)?, &sig).map_err(|e| format!("INVALID: {e:?}"))?;
            println!("VALID: both signatures verify");
        }
        _ => return Err("usage: hybrid_v2 keygen|sign|verify (see the header comment)".into()),
    }
    Ok(())
}
