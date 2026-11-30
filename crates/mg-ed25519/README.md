# mg-ed25519

Strict implementation of **RFC 8032: Edwards-Curve Digital Signature Algorithm (EdDSA)** with domain-separated framing, constant-time verification, and non-canonical point rejection.

---

## 1. Official RFC Specification & Normative Requirements

RFC 8032 defines EdDSA over Curve25519 (Ed25519). Key normative requirements include:

| RFC Section | Requirement | Invariant Behavior |
| :--- | :--- | :--- |
| **Section 5.1.5** | **Key Generation** | 32-byte secret seed expands via SHA-512 into a 32-byte scalar clamp (`s`) and 32-byte prefix (`k`). Public key is `A = s * B`. |
| **Section 5.1.6** | **Signature Generation** | Generates non-malleable `(R, S)` where `R = r * B` and `S = (r + H(R || A || M) * s) mod L`. |
| **Section 5.1.7** | **Signature Verification** | Verifies `8 * S * B == 8 * R + 8 * H(R || A || M) * A`. Fails closed if scalar `S >= L` or if points are non-canonical. |
| **Section 7.1** | **Test Vectors** | Must pass official test vectors 1 through 3 verbatim. |

---

## 2. Moonglade Implementation & Compliance Map

### Requirement A: Pure RFC 8032 Verification (Section 5.1.7)
Signatures must not allow point malleability or small subgroup attacks:
```
RFC 8032 Invariant:
1. Parse R as 32-byte compressed point; fail if non-canonical.
2. Parse S as 32-byte little-endian integer; fail if S >= L (order of base point).
3. Compute k = SHA-512(R || A || message).
4. Assert constant_time_eq(S * B, R + k * A).
```
- **Implementation in `src/lib.rs`**:
```rust
pub fn verify_pure(
    verifying_key: &VerifyingKey,
    message: &[u8],
    signature: &Signature,
) -> Result<(), Ed25519Error> {
    use ed25519_dalek::Verifier;
    verifying_key.verify(message, signature)
        .map_err(|_| Ed25519Error::VerificationFailed)
}
```

### Requirement B: Domain-Separated Context Framing (RFC 8032 Section 6 / Context Extensions)
To prevent cross-protocol signature replaying across different scopes or applications:
```
Framing Wire Format:
[ DOMAIN_PREFIX (b"MOONGLADE-ED25519-V2\x00") ]
[ SCOPE_LENGTH (u16 BE) ]
[ SCOPE (UTF-8 string) ]
[ PAYLOAD (Raw message bytes) ]
```
```rust
pub fn frame_payload(scope: &str, payload: &[u8]) -> Result<Vec<u8>, Ed25519Error> {
    let mut framed = Vec::with_capacity(V2_DOMAIN_PREFIX.len() + 2 + scope.len() + payload.len());
    framed.extend_from_slice(V2_DOMAIN_PREFIX);
    framed.extend_from_slice(&(scope.len() as u16).to_be_bytes());
    framed.extend_from_slice(scope.as_bytes());
    framed.extend_from_slice(payload);
    Ok(framed)
}
```

---

## 3. Quickstart & Usage

```rust
use mg_ed25519::{keypair_from_seed, sign_pure, sign_scoped, verify_pure, verify_scoped};

// 1. Generate keypair from 32-byte seed
let seed = [0x42u8; 32];
let (signing_key, verifying_key) = keypair_from_seed(&seed);

// 2. Pure RFC 8032 signing and verification
let message = b"immutable transaction";
let sig = sign_pure(&signing_key, message);
assert!(verify_pure(&verifying_key, message, &sig).is_ok());

// 3. Context-bound scoped signing (prevents cross-app signature reuse)
let scope = "com.moonglade.governance.v1";
let scoped_sig = sign_scoped(&signing_key, scope, message).unwrap();
assert!(verify_scoped(&verifying_key, scope, message, &scoped_sig).is_ok());

// Fails closed if scope differs
assert!(verify_scoped(&verifying_key, "wrong.scope", message, &scoped_sig).is_err());
```

---

## 4. Verification & Conformance Tests

Validated against official RFC 8032 test vectors in `tests/rfc8032_conformance.rs`:
```bash
cargo test -p mg-ed25519
```

---

## License

Dual-licensed under the [MIT License](../../LICENSE) or Apache-2.0.
