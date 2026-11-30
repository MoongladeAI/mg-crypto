# mg-jcs

Strict, deterministic implementation of **RFC 8785: JSON Canonicalization Scheme (JCS)** in Rust, engineered for cryptographic integrity, bounded resource safety, and adversarial parser defense.

---

## 1. Official RFC Specification & Normative Requirements

RFC 8785 defines a deterministic transformation from arbitrary JSON text to a unique, canonical byte sequence. Key normative requirements include:

| RFC Section | Requirement | Invariant Behavior |
| :--- | :--- | :--- |
| **Section 3.2.1** | **Whitespace Elimination** | Output must strictly contain no whitespace outside of string literals. |
| **Section 3.2.2** | **Character Encoding & Escaping** | Must output valid UTF-8. Only quotation mark (`"`, `\u0022`), reverse solidus (`\`, `\u005C`), and control characters (`\u0000` through `\u001F`) may be escaped. |
| **Section 3.2.3** | **Object Key Sorting** | Object keys MUST be sorted strictly by their **UTF-16 code units** in ascending order. |
| **Section 3.2.4** | **Number Serialization** | Numbers must be serialized according to ECMAScript (ECMA-262) specification (finite 64-bit IEEE-754 floats without unnecessary trailing zeroes or exponential drift). |
| **Section 3.1** | **Duplicate Key Rejection** | Parsers processing JCS input MUST fail closed if duplicate keys exist in a JSON object. |

---

## 2. Moonglade Implementation & Compliance Map

### Requirement A: UTF-16 Code Unit Key Sorting (Section 3.2.3)
Unlike standard lexicographical byte sorting, RFC 8785 mandates ordering by UTF-16 code unit values:
```
RFC Rule:
Given keys A and B, compare code units:
If A[i] != B[i], order by min(A[i], B[i]) where unit is 16-bit unsigned scalar.
```
- **Implementation**: Bounded tree maps in `mg-jcs` evaluate UTF-16 code units before emission, preventing key smuggling across heterogeneous runtimes.

### Requirement B: Duplicate Key Elimination & Parser Bombs (Section 3.1 & Defense)
To prevent hash collision and parsing disparity attacks:
```rust
// BoundedSeed Visitor enforcement in src/lib.rs
fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
    let mut values = Map::new();
    while let Some(key) = a.next_key::<String>()? {
        if values.contains_key(&key) {
            return Err(de::Error::custom("duplicate key detected")); // FAILS CLOSED
        }
        values.insert(key, value);
    }
    Ok(Value::Object(values))
}
```

### Requirement C: Resource Bounds (Adversarial DoS Defense)
- **`MAX_JSON_BYTES`**: 1 MiB max buffer size.
- **`MAX_DEPTH`**: 32 levels maximum nesting (rejects stack-overflow recursion bombs).
- **`MAX_COLLECTION`**: 4096 elements per array or object.
- **`MAX_STRING_BYTES`**: 256 KiB maximum per individual key or string scalar.

---

## 3. Quickstart & Usage

```rust
use mg_jcs::{canonicalize, canonicalize_bytes, parse};
use serde_json::json;

// 1. Canonicalize from an in-memory JSON Value
let value = json!({ "b": 1, "a": 2, "aa": 3 });
let canonical = canonicalize(&value).unwrap();
assert_eq!(String::from_utf8(canonical).unwrap(), r#"{"a":2,"aa":3,"b":1}"#);

// 2. Parse and canonicalize raw bytes in one pass
let raw_json = br#"{"count": 42, "msg": "hello"}"#;
let canonical_bytes = canonicalize_bytes(raw_json).unwrap();
assert_eq!(String::from_utf8(canonical_bytes).unwrap(), r#"{"count":42,"msg":"hello"}"#);
```

---

## 4. Verification & Conformance Tests

All RFC test vectors are validated in `tests/rfc8785_conformance.rs`:
```bash
cargo test -p mg-jcs
```

---

## License

Dual-licensed under the [MIT License](../../LICENSE) or Apache-2.0.
