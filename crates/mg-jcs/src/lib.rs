//! # mg-jcs
//!
//! Pure, robust RFC 8785 JSON Canonicalization Scheme (JCS) implementation.
//! Provides deterministic UTF-8 encoding, key sorting by UTF-16 code units,
//! strict duplicate key rejection, and bounded resource limits for adversarial defense.

#![forbid(unsafe_code)]

use core::fmt;
use serde::{
    de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor},
    Deserialize, Serialize,
};
use serde_json::{Map, Value};
use std::io::{self, Write};

/// Operational Resource Limits
pub const MAX_JSON_BYTES: usize = 1024 * 1024;      // 1 MiB
pub const MAX_DEPTH: usize = 32;                     // 32 levels of nesting
pub const MAX_COLLECTION: usize = 4096;              // 4096 elements per array/object
pub const MAX_STRING_BYTES: usize = 256 * 1024;      // 256 KiB per string key/value

/// Errors emitted during parsing or canonicalization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JcsError {
    /// Input or output exceeded configured safety limits.
    LimitExceeded(&'static str),
    /// Input JSON is syntactically invalid, malformed, or contains non-finite numbers.
    JsonRejected,
    /// Duplicate key detected in a JSON object.
    DuplicateKey(String),
    /// Invalid field or forbidden type encountered.
    InvalidField(&'static str),
}

impl fmt::Display for JcsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LimitExceeded(limit) => write!(f, "JCS limit exceeded: {limit}"),
            Self::JsonRejected => write!(f, "Invalid or non-canonical JSON rejected"),
            Self::DuplicateKey(key) => write!(f, "Duplicate key rejected in JSON object: '{key}'"),
            Self::InvalidField(field) => write!(f, "Invalid field in JSON value: {field}"),
        }
    }
}

impl std::error::Error for JcsError {}

struct BoundedSeed {
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for BoundedSeed {
    type Value = Value;

    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        if self.depth > MAX_DEPTH {
            return Err(de::Error::custom("depth limit exceeded"));
        }
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for BoundedSeed {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("bounded, duplicate-key-free JSON value")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite numbers (NaN/Infinity) are forbidden in RFC 8785"))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        if v.len() > MAX_STRING_BYTES {
            return Err(E::custom("string byte length limit exceeded"));
        }
        Ok(v.into())
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Value, E> {
        self.visit_str(&v)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(value) = a.next_element_seed(BoundedSeed {
            depth: self.depth + 1,
        })? {
            if values.len() == MAX_COLLECTION {
                return Err(de::Error::custom("array element collection limit exceeded"));
            }
            values.push(value);
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let mut values = Map::new();
        while let Some(key) = a.next_key::<String>()? {
            if key.len() > MAX_STRING_BYTES || values.len() == MAX_COLLECTION {
                return Err(de::Error::custom("object member limit exceeded"));
            }
            if values.contains_key(&key) {
                return Err(de::Error::custom(format!("duplicate key detected: {key}")));
            }
            let value = a.next_value_seed(BoundedSeed {
                depth: self.depth + 1,
            })?;
            values.insert(key, value);
        }
        Ok(Value::Object(values))
    }
}

/// Parse raw UTF-8 JSON bytes with bounds checking and strict duplicate-key rejection.
pub fn parse(bytes: &[u8]) -> Result<Value, JcsError> {
    if bytes.len() > MAX_JSON_BYTES {
        return Err(JcsError::LimitExceeded("json_bytes"));
    }
    let mut decoder = serde_json::Deserializer::from_slice(bytes);
    let value = BoundedSeed { depth: 0 }
        .deserialize(&mut decoder)
        .map_err(|e| {
            let msg = e.to_string();
            if msg.contains("duplicate key") {
                JcsError::DuplicateKey(msg)
            } else if msg.contains("limit") {
                JcsError::LimitExceeded("parser_bound")
            } else {
                JcsError::JsonRejected
            }
        })?;
    decoder.end().map_err(|_| JcsError::JsonRejected)?;
    Ok(value)
}

struct BoundedWriter(Vec<u8>);

impl Write for BoundedWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_JSON_BYTES.saturating_sub(self.0.len()) {
            return Err(io::Error::other("output buffer limit exceeded"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Canonicalize a `serde_json::Value` into RFC 8785 canonical UTF-8 bytes.
pub fn canonicalize(value: &Value) -> Result<Vec<u8>, JcsError> {
    validate(value, 0, false)?;
    let mut writer = BoundedWriter(Vec::new());
    serde_jcs::to_writer(&mut writer, value).map_err(|_| JcsError::JsonRejected)?;
    Ok(writer.0)
}

/// Validate depth, collection sizes, and string lengths of an in-memory JSON Value.
pub fn validate(value: &Value, depth: usize, no_numbers: bool) -> Result<(), JcsError> {
    if depth > MAX_DEPTH {
        return Err(JcsError::LimitExceeded("depth"));
    }
    match value {
        Value::Number(_) if no_numbers => return Err(JcsError::InvalidField("json_number")),
        Value::String(s) if s.len() > MAX_STRING_BYTES => {
            return Err(JcsError::LimitExceeded("string"));
        }
        Value::Array(values) => {
            if values.len() > MAX_COLLECTION {
                return Err(JcsError::LimitExceeded("array"));
            }
            for v in values {
                validate(v, depth + 1, no_numbers)?;
            }
        }
        Value::Object(values) => {
            if values.len() > MAX_COLLECTION {
                return Err(JcsError::LimitExceeded("object"));
            }
            for (k, v) in values {
                if k.len() > MAX_STRING_BYTES {
                    return Err(JcsError::LimitExceeded("key"));
                }
                validate(v, depth + 1, no_numbers)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Decode raw JSON bytes into a typed struct after verifying RFC 8785 bounds.
pub fn decode<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, JcsError> {
    serde_json::from_value(parse(bytes)?).map_err(|_| JcsError::JsonRejected)
}

/// Encode any serializable type into bounded canonical JSON Value.
pub fn encode<T: Serialize>(value: &T) -> Result<Value, JcsError> {
    let mut writer = BoundedWriter(Vec::new());
    serde_json::to_writer(&mut writer, value)
        .map_err(|_| JcsError::LimitExceeded("serialized_json"))?;
    parse(&writer.0)
}

/// Direct helper: parse raw bytes and return canonicalized RFC 8785 bytes in one pass.
pub fn canonicalize_bytes(bytes: &[u8]) -> Result<Vec<u8>, JcsError> {
    let val = parse(bytes)?;
    canonicalize(&val)
}
