use mg_jcs::{canonicalize, canonicalize_bytes, parse, JcsError};
use serde_json::json;

#[test]
fn test_rfc8785_key_sorting() {
    // RFC 8785 Section 3.2.3: Keys sorted by UTF-16 code units
    let input = r#"{"b": 1, "a": 2, "aa": 3}"#;
    let canonical = canonicalize_bytes(input.as_bytes()).unwrap();
    assert_eq!(String::from_utf8(canonical).unwrap(), r#"{"a":2,"aa":3,"b":1}"#);
}

#[test]
fn test_rfc8785_whitespace_elimination() {
    let input = "{\n  \"message\": \"hello world\",\n  \"count\": 42\n}";
    let canonical = canonicalize_bytes(input.as_bytes()).unwrap();
    assert_eq!(String::from_utf8(canonical).unwrap(), r#"{"count":42,"message":"hello world"}"#);
}

#[test]
fn test_rfc8785_duplicate_key_rejected() {
    let input = r#"{"duplicate": 1, "other": 2, "duplicate": 3}"#;
    let err = parse(input.as_bytes()).unwrap_err();
    match err {
        JcsError::DuplicateKey(k) => assert!(k.contains("duplicate")),
        other => panic!("Expected DuplicateKey error, got {other:?}"),
    }
}

#[test]
#[allow(clippy::approx_constant)]
fn test_rfc8785_numbers_and_floats() {
    let val = json!({
        "integer": 100,
        "negative": -50,
        "zero": 0,
        "decimal": 3.14159,
        "exp": 1e6
    });
    let canonical = canonicalize(&val).unwrap();
    let s = String::from_utf8(canonical).unwrap();
    assert!(s.contains(r#""decimal":3.14159"#));
    assert!(s.contains(r#""integer":100"#));
    assert!(s.contains(r#""negative":-50"#));
}

#[test]
fn test_rfc8785_nested_structures() {
    let val = json!({
        "z": [3, 2, 1],
        "a": {
            "sub_b": "value_b",
            "sub_a": "value_a"
        }
    });
    let canonical = canonicalize(&val).unwrap();
    assert_eq!(
        String::from_utf8(canonical).unwrap(),
        r#"{"a":{"sub_a":"value_a","sub_b":"value_b"},"z":[3,2,1]}"#
    );
}

#[test]
fn test_rfc8785_depth_limit() {
    // Generate JSON deeper than MAX_DEPTH (32)
    let mut deep_json = String::new();
    for _ in 0..40 {
        deep_json.push_str(r#"{"nested":"#);
    }
    deep_json.push('1');
    for _ in 0..40 {
        deep_json.push('}');
    }
    assert!(parse(deep_json.as_bytes()).is_err());
}
