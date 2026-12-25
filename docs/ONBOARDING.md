# Onboarding & Key Management Guide (Human Users & AI Agents)

This guide covers safe, local-first onboarding for **`mg-crypto`** (`mg-jcs`, `mg-ed25519`, `mg-merkle`, `mg-pgp`, `mg-pqc`, `mg-rfc3161`).

## 1. Human Developer Onboarding

### Verify Workspace Locally
```bash
cargo test --workspace
```

### Enable Opt-In Post-Quantum Hybrid Signing (`mg-pqc`)
```bash
cargo check -p mg-pqc --features ml-dsa
cargo test -p mg-pqc --features ml-dsa
```

### Key Hygiene Rules
- Use **OS CSPRNG** for all production key generation (managed via `mg-keybroker` / OS keychain).
- Fixed seeds (such as `0x42` in `bench_ml_dsa_real`) are **strictly for reproducible benchmarks** — never use them in production.
- Never commit private keys, recovery bundles, or live credentials to Git.
- Maintain per-device keys; when rotating or upgrading to hybrid `Ed25519 + ML-DSA-65`, keep old public keys as verify-only for historical proofs.

## 2. AI Agent Onboarding
- **Never expose raw secrets:** Do not read, log, print, or transmit private keys or seed bytes.
- **Respect crate invariants:** Preserve `#![forbid(unsafe_code)]`, domain separation (`MOONGLADE-PQC-HYBRID-V1\0`), and fail-closed verification (both classical and post-quantum verifiers must pass in hybrid mode).
- **No custom crypto:** Wrap audited, standards-aligned crates only — never hand-roll primitives.
- **Report exact results:** Always surface exact algorithm names, test outcomes, and failing checks without softening.
