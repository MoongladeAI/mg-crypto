# mg-rfc3161

Strict, zero-allocation ASN.1 DER parser, Time-Stamp Protocol (TSP) request builder, and token verifier adhering to **RFC 3161** and **RFC 5816**.

---

## 1. Official RFC Specification & Normative Requirements

RFC 3161 defines Internet X.509 Public Key Infrastructure Time-Stamp Protocol (TSP). Key normative requirements enforced:

| RFC Section | Requirement | Invariant Behavior |
| :--- | :--- | :--- |
| **Section 2.4.1** | **`TimeStampReq` Structure** | Requires DER-encoded `version`, `messageImprint` (AlgorithmIdentifier + hashedMessage), optional `nonce` (for replay defense), and `certReq`. |
| **Section 2.4.2** | **`TimeStampResp` Structure** | Consists of `PKIStatusInfo` and optional `TimeStampToken`. If `status != 0` (Granted) or `1` (GrantedWithMods), token MUST NOT be accepted. |
| **RFC 5652 / 3161** | **CMS SignedData / TSTInfo** | Encapsulated content type MUST be `id-ct-TSTInfo` (`1.2.840.113549.1.9.16.1.4`). `eContent` MUST be primitive `OCTET STRING` (tag `0x04`). Constructed `0x24` BER traps are rejected. |
| **ITU-T X.690** | **Strict Minimal DER Length** | Rejects indefinite-length encoding (`0x80`) and non-minimal multi-byte length forms. Trailing garbage bytes trigger fail-closed error. |
| **RFC 3161 Section 2.4.2** | **GeneralizedTime Syntax** | Zulu time (`Z`) format required. Fractional seconds with non-minimal trailing zeros are rejected. |

---

## 2. Moonglade Implementation & Compliance Map

### Requirement A: BER constructed Octet String Rejection (Security Trap Defense)
Constructed `0x24` OCTET STRINGs allow attackers to bypass simple byte scanners by fragmenting imprints. `mg-rfc3161` enforces primitive tag `0x04`:
```rust
// Parser assertion in src/lib.rs
if tag == 0x24 {
    return Err(Rfc3161Error::UnexpectedTag("BER constructed OCTET STRING rejected in DER"));
}
```

### Requirement B: Replay-Resistant Request & Token Nonce Echoing
To prevent man-in-the-middle token replay attacks:
```rust
pub fn build_timestamp_request(digest: &[u8; 32], nonce: Option<u64>) -> Vec<u8> {
    // Encodes TimeStampReq SEQUENCE with SHA-256 OID 2.16.840.1.101.3.4.2.1
    // and random 64-bit cryptographic nonce
}
```

### Requirement C: Constant-Time Digest Verification
Verification of the `messageImprint` against expected document digest uses constant-time equivalence:
```rust
use subtle::ConstantTimeEq;

pub fn verify_rfc3161_imprint(tsr_der: &[u8], expected_digest: &[u8; 32]) -> Result<TstInfo, Rfc3161Error> {
    let tst = parse_and_validate_tsr(tsr_der)?;
    if tst.message_imprint.ct_eq(expected_digest).unwrap_u8() != 1 {
        return Err(Rfc3161Error::DigestMismatch);
    }
    Ok(tst)
}
```

---

## 3. Quickstart & Usage

```rust
use mg_rfc3161::{build_timestamp_request, verify_rfc3161_imprint, PkiStatus};

let doc_digest = [0x55u8; 32]; // SHA-256 digest of target artifact

// 1. Construct DER TimeStampReq to send to TSA
let req_der = build_timestamp_request(&doc_digest, Some(123456789));

// 2. Receive DER TimeStampResp from TSA and verify message imprint
let tsr_response_bytes: &[u8] = &fetch_from_tsa(&req_der);
let tst_info = verify_rfc3161_imprint(tsr_response_bytes, &doc_digest).expect("TSA token must be valid");

println!("Artifact timestamped at: {}", tst_info.gen_time);
```

---

## 4. Conformance Tests & RFC Traps

Tested against synthetic and production DER tokens (DigiCert, FreeTSA, Sectigo) in `src/lib.rs::tests`:
- Rejection of indefinite length (`0x80`).
- Rejection of non-minimal length encodings.
- Rejection of trailing unconsumed garbage bytes.
- Rejection of constructed `0x24` octet string BER traps.

```bash
cargo test -p mg-rfc3161
```

---

## License

Dual-licensed under the [MIT License](../../LICENSE) or Apache-2.0.
