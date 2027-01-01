# Changelog

Crates are at 0.1.0 except where noted.

## mg-pqc 0.2.0-beta.1 (not yet published)

- 0.1.0 was published from `main` before these changes; yank it after this release.
- `hybrid-v2` is on by default.
- Hybrid V1 items are deprecated.
- The ML-KEM and SLH-DSA interfaces moved behind the `experimental` feature.
- Documentation states that neither this crate nor its ML-DSA backend has been independently audited.

## mg-rfc3161 0.1.1 (not yet published)

- 0.1.0 requires a yanked `serde` release and cannot be newly installed. `main` already uses a normal version range.

## Unreleased

Changes on `main` since the 0.1.0 release.

### Added
- `mg-pqc` crate: hybrid Ed25519 + ML-DSA-65 wrapper traits and benchmarks.
- `mg-pqc` feature `hybrid-v2`: the RFC 10073 `id-MLDSA65-Ed25519-SHA512` composite, bound to both public keys (`docs/HYBRID_V2.md`). It replaces V1 for new signatures; V1 remains so existing signatures can be checked.
- `mg-pqc`: preliminary traits for FIPS 203 (ML-KEM) and FIPS 205 (SLH-DSA).
- `mg-pqc`: examples for ML-DSA-65 key generation and file signing.
- CI, CodeQL, OpenSSF Scorecard, Dependabot and release workflows; `SECURITY.md`, `CONTRIBUTING.md` and onboarding guides.

### Changed
- `mg-jcs` is at 0.1.1, with a relaxed `serde` pin.
- `mg-merkle`: Lean 4.36.0 proof fixes.

### Security
- Strict Ed25519 verification and an ASCII guard on `GeneralizedTime`.
- Relaxed the `serde_json` pin to resolve RUSTSEC-2026-0659.

## 0.1.0, 2026-11-30

First release: `mg-jcs`, `mg-ed25519`, `mg-merkle`, `mg-rfc3161` and `mg-pgp`.
