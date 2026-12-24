# Security Policy

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities.

Report vulnerabilities privately to:
- **Email:** `moongladeai@gmail.com`
- **Subject:** `[SECURITY] mg-crypto: <short summary>`

Include:
1. Affected crate(s) and version (`mg-jcs`, `mg-ed25519`, `mg-merkle`, `mg-pgp`, `mg-pqc`, `mg-rfc3161`).
2. Steps to reproduce or a minimal proof-of-concept.
3. Impact assessment and suggested remediation (if known).

## Response Targets
- **Initial acknowledgment:** within 72 hours.
- **Triage & status update:** within 7 days.
- **Coordinated disclosure:** once a patched release is available.

## Scope Notes
- `crates/mg-pqc` wraps RustCrypto's FIPS 204 (`ml-dsa`) implementation behind an opt-in feature flag; report issues in upstream cryptographic primitives to both us and the upstream maintainers.
- Benchmark examples may use fixed seeds strictly for reproducible measurements and are not intended for production key generation.
