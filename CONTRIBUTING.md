# Contributing to `mg-crypto`

Thanks for contributing to `mg-crypto`! All contributions are licensed under the repository's **MIT License**.

## Local Verification
Run the full workspace test suite before opening a pull request:

```bash
cargo test --workspace
```

For post-quantum (`mg-pqc`) feature changes:

```bash
cargo check -p mg-pqc --features ml-dsa
cargo test -p mg-pqc --features ml-dsa
```

## Guidelines
- Keep changes focused and minimal; avoid introducing `#![allow(unsafe_code)]`.
- Do not add custom hand-rolled cryptographic primitives—wrap audited, standards-aligned crates.
- Include unit tests or deterministic test vectors for any canonicalization, signing, or verification changes.
- Report security issues privately via `SECURITY.md` instead of public issues or PRs.
