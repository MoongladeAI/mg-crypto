# `mg-pqc`

Domain-separated wrapper traits and hybrid envelope framing (`Ed25519` + `FIPS 204 ML-DSA-65`) for `mg-crypto`.

- **Zero custom lattice math:** Callers plug in audited backends (e.g., RustCrypto `ml-dsa` or hardware/HSM providers) via `PqcSigner` / `PqcVerifier`.
- **Hybrid invariant:** Both the classical Ed25519 signature *and* the post-quantum ML-DSA-65 signature must verify over the domain-separated message `MOONGLADE-PQC-HYBRID-V1\0 || message`.
- `#![forbid(unsafe_code)]` enforced.
