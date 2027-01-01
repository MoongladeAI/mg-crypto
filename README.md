# mg-crypto

Modular, RFC-conformant snap-in cryptographic primitives in Rust adhering strictly to international standards.

Every component in this repository is built under three foundational engineering constraints:
1. **`#![forbid(unsafe_code)]`**: Zero unsafe code blocks across all crate implementations, relying on Rust's type system and borrow checker.
2. **Strict RFC Conformance**: Verified against official IETF test vectors with zero proprietary deviations.
3. **Bounded Adversarial Safety**: Explicit defenses against parser traps, duplicate-key smuggling, and non-canonical serialization.

---

## Crate Ecosystem

| Crate | Standard | Scope & Capabilities | Formal Verification |
| :--- | :--- | :--- | :--- |
| [`mg-jcs`](crates/mg-jcs) | **RFC 8785** | JSON Canonicalization Scheme; UTF-16 code unit key sorting; duplicate key rejection visitor; finite float formatting. | Specification Model |
| [`mg-ed25519`](crates/mg-ed25519) | **RFC 8032** | Pure Ed25519 signing/verification; domain-separated envelope framing; non-canonical point rejection. | Specification Model |
| [`mg-merkle`](crates/mg-merkle) | **RFC 6962 / 9162** | Certificate Transparency Merkle trees; domain-separated leaf (`0x00`) and node (`0x01`) hashing; audit path inclusion proofs. | **Lean 4 (`proofs/MerkleProof.lean`)** |
| [`mg-rfc3161`](crates/mg-rfc3161) | **RFC 3161 / 5816** | Zero-allocation ASN.1 DER parser; Time-Stamp Protocol request builder and token verifier; constant-time digest matching. | Specification Model |
| [`mg-pgp`](crates/mg-pgp) | **RFC 4880 / 9580** | OpenPGP v4 Ed25519 detached signature parser; Radix-64 ASCII armor decoding; CRC-24 checksum verification. | Specification Model |
| [`mg-pqc`](crates/mg-pqc) | **FIPS 204 / RFC 10073** | Hybrid Ed25519 + ML-DSA-65 signatures (`hybrid-v2` feature); both must verify. Preliminary ML-KEM and SLH-DSA traits. | RFC 10073 known-answer test |

---

## Verification & Security Status

- **Zero Unsafe Rust**: `#![forbid(unsafe_code)]` enforced at the crate root.
- **Specification Conformance**: 100% test pass rate against official IETF RFC test vectors (25/25 conformance tests passing).
- **Formal Verification**: Machine-checked mathematical proofs in **Lean 4** (`crates/mg-merkle/proofs/MerkleProof.lean`) proving wire-level prefix collision freedom and structural inclusion soundness without axioms (`sorry`-free).
- **External Audit Status**: This is an independent open-source release. It has not yet undergone a third-party commercial security audit. It is engineered specifically for building verifiable audit trails, tamper-evident logs, and deterministic state registries.
- **Toolchain**: Pinned to Rust 2024 Edition.
- **WASM Compatibility**: Core primitives compile cleanly to `wasm32-unknown-unknown` for edge and in-browser verification.

---

## Legal & Standard Attribution

All cryptographic algorithms and serialization formats implemented in this repository are based on published Requests for Comments (RFCs) managed by the **IETF Trust**. See [NOTICE.md](NOTICE.md) for full citations, document DOIs, and copyright attributions under the IETF Trust Legal Provisions.

---

## License

Licensed under the permissive **MIT License**. See [LICENSE](LICENSE) for details.


## Quick Start (`crates.io`)

```bash
cargo add mg-jcs mg-ed25519 mg-merkle mg-pgp mg-rfc3161

# Hybrid post-quantum signatures
cargo add mg-pqc --git https://github.com/MoongladeAI/mg-crypto --features hybrid-v2
```
