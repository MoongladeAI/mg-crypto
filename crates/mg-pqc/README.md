# `mg-pqc`

Hybrid `Ed25519` + `FIPS 204 ML-DSA-65` signatures for `mg-crypto`.

**Beta. Not independently audited.** The ML-DSA backend, RustCrypto `ml-dsa`, has never been independently audited either. The API and formats may change.

```bash
cargo add mg-pqc@0.1.0-beta.1
```

- **Zero custom lattice math:** Signing uses RustCrypto `ml-dsa`; other backends (such as an HSM) can plug in via `PqcSigner` / `PqcVerifier`.
- **Hybrid invariant:** Both the classical Ed25519 signature *and* the post-quantum ML-DSA-65 signature must verify.
- **Hybrid V2** (feature `hybrid-v2`, on by default): use this for new signatures. It follows RFC 10073 and ties each signature to both public keys. See [HYBRID_V2.md](https://github.com/MoongladeAI/mg-crypto/blob/main/docs/HYBRID_V2.md).
- **Hybrid V1** (`MOONGLADE-PQC-HYBRID-V1\0 || message`): deprecated, and kept only so existing signatures can be checked.
- **ML-KEM and SLH-DSA** (feature `experimental`): interfaces only. No working implementation is included.
- `#![forbid(unsafe_code)]` enforced.
