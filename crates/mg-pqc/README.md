# `mg-pqc`

Domain-separated wrapper traits and hybrid envelope framing (`Ed25519` + `FIPS 204 ML-DSA-65`) for `mg-crypto`.

- **Zero custom lattice math:** Callers plug in audited backends (e.g., RustCrypto `ml-dsa` or hardware/HSM providers) via `PqcSigner` / `PqcVerifier`.
- **Hybrid invariant:** Both the classical Ed25519 signature *and* the post-quantum ML-DSA-65 signature must verify.
- **Hybrid V2** (feature `hybrid-v2`): use this for new signatures. It follows RFC 10073 and ties each signature to both public keys. See [HYBRID_V2.md](../../docs/HYBRID_V2.md).
- **Hybrid V1** (`MOONGLADE-PQC-HYBRID-V1\0 || message`): kept only so existing signatures can be checked.
- `#![forbid(unsafe_code)]` enforced.
