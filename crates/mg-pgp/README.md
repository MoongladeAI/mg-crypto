# mg-pgp

Zero-dependency, high-assurance parser for **RFC 4880** and **RFC 9580** OpenPGP v4 Ed25519 detached signatures and ASCII armor.

---

## 1. Official RFC Specification & Normative Requirements

RFC 4880 and RFC 9580 specify OpenPGP message formats, packet headers, and Radix-64 ASCII armor:

| RFC Section | Requirement | Invariant Behavior |
| :--- | :--- | :--- |
| **Section 6.1** | **Radix-64 CRC-24 Checksum** | ASCII armor ends with a 24-bit CRC initialized to `0x00B704CE` using polynomial `0x01864CFB` (`D^24 + D^23 + ... + 1`). |
| **Section 4.2** | **Packet Headers (CTB)** | Supports Old Format (`0x80 | (tag << 2) | length_type`) and New Format (`0xC0 | tag`). Tag 2 indicates Signature Packet. |
| **Section 5.2.3** | **Signature Packet Version 4** | Parses Version 4 signature packets containing public-key algorithm (Algorithm 22 / EdDSA), hash algorithm (SHA-512), hashed/unhashed subpackets, and MPI scalars. |
| **Section 3.2** | **Multiprecision Integers (MPI)** | Two-octet scalar length in bits, followed by raw integer bytes. Variable bitlengths (255-bit, 256-bit) MUST be normalized. |

---

## 2. Moonglade Implementation & Compliance Map

### Requirement A: CRC-24 Calculation & Validation (Section 6.1)
Armor verification strictly verifies the checksum before decoding signature packets:
```rust
// Exact RFC 4880 Section 6.1 specification implementation in src/lib.rs
pub fn compute_pgp_crc24(data: &[u8]) -> u32 {
    const CRC24_INIT: u32 = 0x00b704ce;
    const CRC24_POLY: u32 = 0x01864cfb;

    let mut crc = CRC24_INIT;
    for &b in data {
        crc ^= (b as u32) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if (crc & 0x01000000) != 0 {
                crc ^= CRC24_POLY;
            }
        }
    }
    crc & 0x00ffffff
}
```
*Validated against RFC 4880 Section 6.1 golden test vector: `b"123456789"` -> `0x0021cf02`.*

### Requirement B: Ed25519 MPI Normalization (Section 3.2 & Section 5.2.3)
Ed25519 signatures in OpenPGP contain two MPI scalars: `R` and `S`. Because Ed25519 scalars can have leading zero bits, the MPI bit length can be 255 or 254 bits instead of 256. `mg-pgp` normalizes these into 32-byte canonical fixed-length arrays:
```rust
// Left-pads short scalars to exactly 32 bytes
let mut scalar = [0u8; 32];
scalar[32 - byte_len..].copy_from_slice(&slice[..byte_len]);
```

---

## 3. Quickstart & Usage

```rust
use mg_pgp::{compute_pgp_crc24, parse_armored_openpgp_ed25519_sig};

let armored_sig = b"-----BEGIN PGP SIGNATURE-----\n\n\
                    wkEEABYIAAYFAmcWEAAACgkQ8E1H/D28Z2Q=...\n\
                    =xxxx\n\
                    -----END PGP SIGNATURE-----\n";

// Parse raw ASCII armor: verifies CRC-24 and extracts raw 64-byte Ed25519 signature (R || S)
let raw_sig_64 = parse_armored_openpgp_ed25519_sig(armored_sig).expect("Valid signature packet");

assert_eq!(raw_sig_64.len(), 64);
```

---

## 4. Conformance & Verification Tests

Run the RFC 4880 test suite:
```bash
cargo test -p mg-pgp
```

---

## License

Dual-licensed under the [MIT License](../../LICENSE) or Apache-2.0.
