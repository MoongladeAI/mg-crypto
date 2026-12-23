# RFC Conformance & Threat Model (`mg-crypto` v0.1.0)

## 1. Conformance Matrix

| Crate | Standard | Verified Scope | Known Vulnerabilities Mitigated | Open Gaps / Verification Status |
| :--- | :--- | :--- | :--- | :--- |
| `mg-jcs` | **RFC 8785 (JCS)** | UTF-16 key ordering, deterministic UTF-8 serialization, strict duplicate-key rejection, bounded depth/size (`6/6` tests); **`v0.1.1`** relaxed `serde` pin (`562efe1`) | Duplicate-key JSON smuggling, parser-differential attacks, unbounded nesting DoS | Complete in-crate |
| `mg-ed25519` | **RFC 8032 (Ed25519)** | Pure Ed25519 + domain-separated V2 framing (`MOONGLADE-ED25519-V2\0`), strict constant-time verification (`d82cde9`, `4/4` tests) | Cross-domain signature replay, malleable/non-canonical point acceptance | Complete in-crate |
| `mg-merkle` | **RFC 6962 (Merkle)** | `0x00` leaf / `0x01` node domain-separated SHA-256 trees & inclusion proof verification (`4/4` tests) | Second-preimage leaf/internal-node confusion | `proofs/MerkleProof.lean` **verified with Lean 4.36.0** (`4912c30`) |
| `mg-rfc3161` | **RFC 3161 (TSP)** | Zero-allocation ASN.1/DER TimeStampResp/TSTInfo parsing, ASCII `GeneralizedTime` guard (`d82cde9`), messageImprint binding (`8/8` tests) | Unsigned host-clock spoofing, malformed DER / non-ASCII time panics | Full X.509 TSA chain & revocation checking delegated to caller trust anchors |
| `mg-pgp` | **RFC 4880 (OpenPGP)** | Armored packet framing, Ed25519 signature extraction & verification (`3/3` tests) | Weak hash downgrade, malformed packet panic | Full keyring/Web-of-Trust management intentionally out of scope |

## 2. Workspace Guarantees
- `#![forbid(unsafe_code)]` enforced across all 5 crates.
- `clippy::all = "deny"` enforced across all targets.
- `cargo test --workspace --offline`: **25/25 passing**.
