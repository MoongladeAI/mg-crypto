# Hybrid V2 signatures

`mg_pqc::hybrid_v2` (feature `hybrid-v2`, on by default) signs a message with ML-DSA-65 and Ed25519 together. Both must verify.

It replaces the V1 format (`MOONGLADE-PQC-HYBRID-V1\0 || message`), which did not tie a signature to its two public keys. V1 stays in the crate so existing signatures can be checked. Do not create new ones.

## Format

The construction is `id-MLDSA65-Ed25519-SHA512` from [RFC 10073](https://datatracker.ietf.org/doc/html/rfc10073):

```text
M'  = Prefix || Label || len(ctx) || ctx || SHA-512(message)
ctx = "MOONGLADE-PQC-HYBRID-V2\0" || SHA-256(public key)
```

| Item | Value | Bytes |
| :--- | :--- | ---: |
| Prefix | `CompositeAlgorithmSignatures2025` | 32 |
| Label | `COMPSIG-MLDSA65-Ed25519-SHA512`, also the ML-DSA context | 30 |
| Public key | ML-DSA-65 key, then Ed25519 key | 1,984 |
| Signature | ML-DSA-65 signature, then Ed25519 signature | 3,373 |
| Secret | ML-DSA-65 seed, then Ed25519 seed | 64 |

The key digest in `ctx` is a Moonglade addition. Another RFC 10073 implementation can check these signatures if it is given the same `ctx`.

## Key rule

Use a hybrid key pair for hybrid signatures only. RFC 10073 forbids reusing either half, including an Ed25519 key that already signs something else.

## Tests

`cargo test -p mg-pqc --features hybrid-v2` checks the RFC authors' known-answer vector, tampering, spliced identities, standalone signatures passed off as hybrid halves, and malformed input.
