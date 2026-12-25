# AGENTS.md — `mg-crypto`

Operational instructions for AI coding and verification agents working in this repository.

## Key Docs
- Overview: `README.md`
- Onboarding & Key Hygiene: `docs/ONBOARDING.md`
- Security Policy: `SECURITY.md`
- Contribution Rules: `CONTRIBUTING.md`

## Build & Verify
```bash
cargo test --workspace
# Post-quantum hybrid backend (mg-pqc):
cargo check -p mg-pqc --features ml-dsa
cargo test -p mg-pqc --features ml-dsa
```

## Non-Negotiable Invariants
- **Zero `unsafe`:** Preserve `#![forbid(unsafe_code)]` across workspace crates.
- **No custom crypto:** Wrap audited, standards-aligned crates only (SHA-256, Ed25519, RFC 8785, RFC 6962/9162, RFC 3161, FIPS 204 `ml-dsa`).
- **Fail closed:** In hybrid mode (`mg-pqc`), verify exact signature lengths, domain prefix `MOONGLADE-PQC-HYBRID-V1\0`, and require **both** classical and post-quantum verifiers to succeed.
- **Key hygiene:** Never use fixed benchmark seeds (e.g., `0x42`) in production code; never expose raw private keys.

## Reporting & Issues
- **Security vulnerabilities:** **Never** open a public GitHub issue. Follow `SECURITY.md` (email `moongladeai@gmail.com`, subject `[SECURITY] mg-crypto: <summary>`).
- **Bugs & enhancements:** Open a public GitHub issue at `https://github.com/MoongladeAI/mg-crypto/issues` with affected crate(s), feature flags, reproduction steps, and **no** secrets or private keys.
