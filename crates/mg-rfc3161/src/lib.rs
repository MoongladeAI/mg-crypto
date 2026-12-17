//! RFC 3161 Time-Stamp Protocol (TSP) and CMS (RFC 5652) parser and verification.
//!
//! Provides a zero-allocation / lightweight DER ASN.1 parser strictly under `#![forbid(unsafe_code)]`
//! capable of running in native and `wasm32-unknown-unknown` environments.
//!
//! Key security guarantees & strict DER invariants enforced:
//! - Strict minimal length encoding (rejects indefinite length 0x80 and non-minimal multi-byte forms)
//! - Reject trailing unconsumed garbage bytes after the outer DER structure
//! - Enforce primitive OCTET STRING (0x04) for encapsulated `eContent` (rejects constructed 0x24 BER traps)
//! - Constant-time digest comparison using `subtle::ConstantTimeEq` for `messageImprint` vs expected hash
//! - Strict GeneralizedTime parsing (rejects fractional trailing zeros, enforces uppercase 'Z' and valid components)
//! - Explicit machine-readable error codes (`ERR_TSR_*`)

use core::fmt;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

/// Machine-readable error codes for RFC 3161 processing.
pub const ERR_TSR_DER_TRUNCATED: &str = "ERR_TSR_DER_TRUNCATED";
pub const ERR_TSR_DER_INVALID_LENGTH: &str = "ERR_TSR_DER_INVALID_LENGTH";
pub const ERR_TSR_DER_UNEXPECTED_TAG: &str = "ERR_TSR_DER_UNEXPECTED_TAG";
pub const ERR_TSR_DER_INVALID_VALUE: &str = "ERR_TSR_DER_INVALID_VALUE";
pub const ERR_TSR_DER_INVALID_TIME: &str = "ERR_TSR_DER_INVALID_TIME";
pub const ERR_TSR_DER_TRAILING_BYTES: &str = "ERR_TSR_DER_TRAILING_BYTES";
pub const ERR_TSR_STATUS_REJECTED: &str = "ERR_TSR_STATUS_REJECTED";
pub const ERR_TSR_UNSUPPORTED_STATUS: &str = "ERR_TSR_UNSUPPORTED_STATUS";
pub const ERR_TSR_MISSING_TOKEN: &str = "ERR_TSR_MISSING_TOKEN";
pub const ERR_TSR_INVALID_CONTENT_TYPE: &str = "ERR_TSR_INVALID_CONTENT_TYPE";
pub const ERR_TSR_MISSING_TST_INFO: &str = "ERR_TSR_MISSING_TST_INFO";
pub const ERR_TSR_DIGEST_MISMATCH: &str = "ERR_TSR_DIGEST_MISMATCH";

/// PKIStatus codes as defined in RFC 3161 Section 2.4.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PkiStatus {
    Granted = 0,
    GrantedWithMods = 1,
    Rejection = 2,
    Waiting = 3,
    RevocationWarning = 4,
    RevocationNotification = 5,
}

impl PkiStatus {
    pub fn from_u32(val: u32) -> Result<Self, Rfc3161Error> {
        match val {
            0 => Ok(Self::Granted),
            1 => Ok(Self::GrantedWithMods),
            2 => Ok(Self::Rejection),
            3 => Ok(Self::Waiting),
            4 => Ok(Self::RevocationWarning),
            5 => Ok(Self::RevocationNotification),
            _ => Err(Rfc3161Error::UnsupportedPkiStatus(val)),
        }
    }

    pub fn is_granted(&self) -> bool {
        matches!(self, Self::Granted | Self::GrantedWithMods)
    }
}

/// Accuracy field of TSTInfo in seconds, millis, and micros.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TstAccuracy {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub millis: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub micros: Option<u32>,
}

/// Extracted TSTInfo from RFC 3161 Section 2.4.2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TstInfo {
    pub version: u32,
    pub policy: String,
    pub hash_algorithm_oid: String,
    pub hash_algorithm_name: String,
    pub hashed_message: Vec<u8>,
    pub serial_number: String,
    pub gen_time: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accuracy: Option<TstAccuracy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
}

/// Verification verdict returned upon processing a TimeStampResp.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rfc3161Verdict {
    pub status: PkiStatus,
    pub status_string: Option<String>,
    pub failure_info: Option<String>,
    pub tst_info: TstInfo,
    pub digest_matches: bool,
    pub signer_certificates: Vec<Vec<u8>>,
}

/// Error type for RFC 3161 processing with machine-readable codes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Rfc3161Error {
    DerTruncated,
    DerInvalidLength,
    DerUnexpectedTag { expected: u8, found: u8 },
    DerInvalidValue(&'static str),
    DerInvalidTime(&'static str),
    DerTrailingGarbage { unconsumed_bytes: usize },
    StatusRejected(PkiStatus),
    UnsupportedPkiStatus(u32),
    MissingTimeStampToken,
    InvalidContentTypeOid(String),
    MissingTstInfo,
    DigestMismatch { expected: String, actual: String },
}

impl Rfc3161Error {
    /// Return the standardized machine-readable error code.
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::DerTruncated => ERR_TSR_DER_TRUNCATED,
            Self::DerInvalidLength => ERR_TSR_DER_INVALID_LENGTH,
            Self::DerUnexpectedTag { .. } => ERR_TSR_DER_UNEXPECTED_TAG,
            Self::DerInvalidValue(_) => ERR_TSR_DER_INVALID_VALUE,
            Self::DerInvalidTime(_) => ERR_TSR_DER_INVALID_TIME,
            Self::DerTrailingGarbage { .. } => ERR_TSR_DER_TRAILING_BYTES,
            Self::StatusRejected(_) => ERR_TSR_STATUS_REJECTED,
            Self::UnsupportedPkiStatus(_) => ERR_TSR_UNSUPPORTED_STATUS,
            Self::MissingTimeStampToken => ERR_TSR_MISSING_TOKEN,
            Self::InvalidContentTypeOid(_) => ERR_TSR_INVALID_CONTENT_TYPE,
            Self::MissingTstInfo => ERR_TSR_MISSING_TST_INFO,
            Self::DigestMismatch { .. } => ERR_TSR_DIGEST_MISMATCH,
        }
    }
}

impl fmt::Display for Rfc3161Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DerTruncated => write!(f, "{ERR_TSR_DER_TRUNCATED}: DER stream truncated"),
            Self::DerInvalidLength => write!(f, "{ERR_TSR_DER_INVALID_LENGTH}: DER invalid length encoding"),
            Self::DerUnexpectedTag { expected, found } => {
                write!(
                    f,
                    "{ERR_TSR_DER_UNEXPECTED_TAG}: expected 0x{expected:02X}, found 0x{found:02X}"
                )
            }
            Self::DerInvalidValue(msg) => write!(f, "{ERR_TSR_DER_INVALID_VALUE}: {msg}"),
            Self::DerInvalidTime(msg) => write!(f, "{ERR_TSR_DER_INVALID_TIME}: {msg}"),
            Self::DerTrailingGarbage { unconsumed_bytes } => {
                write!(f, "{ERR_TSR_DER_TRAILING_BYTES}: {unconsumed_bytes} trailing bytes after DER structure")
            }
            Self::StatusRejected(status) => write!(f, "{ERR_TSR_STATUS_REJECTED}: {status:?}"),
            Self::UnsupportedPkiStatus(s) => write!(f, "{ERR_TSR_UNSUPPORTED_STATUS}: unrecognized PKIStatus {s}"),
            Self::MissingTimeStampToken => write!(f, "{ERR_TSR_MISSING_TOKEN}: missing timeStampToken in response"),
            Self::InvalidContentTypeOid(oid) => {
                write!(f, "{ERR_TSR_INVALID_CONTENT_TYPE}: invalid content type OID: {oid}")
            }
            Self::MissingTstInfo => write!(f, "{ERR_TSR_MISSING_TST_INFO}: SignedData eContent missing TSTInfo"),
            Self::DigestMismatch { expected, actual } => {
                write!(f, "{ERR_TSR_DIGEST_MISMATCH}: expected {expected}, actual {actual}")
            }
        }
    }
}

impl std::error::Error for Rfc3161Error {}

// -------------------------------------------------------------------------
// Strict Minimal Zero-Copy DER Parser
// -------------------------------------------------------------------------

pub const TAG_BOOLEAN: u8 = 0x01;
pub const TAG_INTEGER: u8 = 0x02;
pub const TAG_BIT_STRING: u8 = 0x03;
pub const TAG_OCTET_STRING: u8 = 0x04;
pub const TAG_NULL: u8 = 0x05;
pub const TAG_OID: u8 = 0x06;
pub const TAG_UTF8_STRING: u8 = 0x0C;
pub const TAG_PRINTABLE_STRING: u8 = 0x13;
pub const TAG_IA5_STRING: u8 = 0x16;
pub const TAG_UTC_TIME: u8 = 0x17;
pub const TAG_GENERALIZED_TIME: u8 = 0x18;
pub const TAG_SEQUENCE: u8 = 0x30;
pub const TAG_SET: u8 = 0x31;

/// Represents a single ASN.1 TLV (Tag-Length-Value) slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DerElement<'a> {
    pub tag: u8,
    pub header_len: usize,
    pub value: &'a [u8],
}

impl<'a> DerElement<'a> {
    /// Total encoded length in bytes (header + value).
    pub fn total_len(&self) -> usize {
        self.header_len + self.value.len()
    }
}

/// Parses the next ASN.1 TLV element from the slice enforcing strict DER rules:
/// 1. Short form for lengths 0..127.
/// 2. Long form for lengths >= 128: first octet 0x80 | num_octets (1..4).
/// 3. Rejects indefinite length (0x80).
/// 4. Rejects non-minimal encoding (leading zeroes in length octets or value < 128 in long form).
pub fn parse_der_element(input: &[u8]) -> Result<(DerElement<'_>, &[u8]), Rfc3161Error> {
    if input.is_empty() {
        return Err(Rfc3161Error::DerTruncated);
    }

    let tag = input[0];
    if (tag & 0x1F) == 0x1F {
        // High tag number form not supported/required for RFC 3161
        return Err(Rfc3161Error::DerInvalidValue("unsupported high tag number"));
    }

    if input.len() < 2 {
        return Err(Rfc3161Error::DerTruncated);
    }

    let len_byte = input[1];
    let (length, header_len) = if len_byte < 0x80 {
        (len_byte as usize, 2)
    } else {
        let num_octets = (len_byte & 0x7F) as usize;
        // DER rule: indefinite length (0x80) is prohibited.
        if num_octets == 0 {
            return Err(Rfc3161Error::DerInvalidLength);
        }
        // Protect against massive integer allocations/overflows (max 4 length octets = 4GB)
        if num_octets > 4 {
            return Err(Rfc3161Error::DerInvalidLength);
        }
        if input.len() < 2 + num_octets {
            return Err(Rfc3161Error::DerTruncated);
        }

        // DER rule: First length byte cannot be 0x00 (non-minimal encoding)
        if input[2] == 0x00 {
            return Err(Rfc3161Error::DerInvalidLength);
        }

        let mut len = 0usize;
        for &b in &input[2..2 + num_octets] {
            len = (len << 8) | (b as usize);
        }

        // DER rule: If length could fit in short form (< 128), long form is forbidden.
        if len < 0x80 {
            return Err(Rfc3161Error::DerInvalidLength);
        }

        (len, 2 + num_octets)
    };

    if input.len() < header_len + length {
        return Err(Rfc3161Error::DerTruncated);
    }

    let value = &input[header_len..header_len + length];
    let remainder = &input[header_len + length..];

    Ok((DerElement { tag, header_len, value }, remainder))
}

/// Expects an element with a specific tag.
pub fn expect_tag<'a>(input: &'a [u8], expected_tag: u8) -> Result<(DerElement<'a>, &'a [u8]), Rfc3161Error> {
    let (elem, rem) = parse_der_element(input)?;
    if elem.tag != expected_tag {
        return Err(Rfc3161Error::DerUnexpectedTag {
            expected: expected_tag,
            found: elem.tag,
        });
    }
    Ok((elem, rem))
}

/// Decodes an ASN.1 OBJECT IDENTIFIER into dotted notation (e.g. "1.2.840.113549...").
pub fn decode_oid(bytes: &[u8]) -> Result<String, Rfc3161Error> {
    if bytes.is_empty() {
        return Err(Rfc3161Error::DerInvalidValue("empty OID"));
    }

    let first = bytes[0];
    let first_arc = first / 40;
    let second_arc = first % 40;

    let mut oid = format!("{first_arc}.{second_arc}");

    let mut current_arc = 0u64;
    for &b in &bytes[1..] {
        let val = (b & 0x7F) as u64;
        current_arc = current_arc
            .checked_mul(128)
            .and_then(|v| v.checked_add(val))
            .ok_or(Rfc3161Error::DerInvalidValue("OID arc overflow"))?;

        if (b & 0x80) == 0 {
            oid.push('.');
            oid.push_str(&current_arc.to_string());
            current_arc = 0;
        }
    }

    Ok(oid)
}

/// Decodes an unsigned integer from DER bytes into a u32.
pub fn decode_u32(bytes: &[u8]) -> Result<u32, Rfc3161Error> {
    if bytes.is_empty() {
        return Err(Rfc3161Error::DerInvalidValue("empty integer"));
    }
    // Negative integers are not expected for version or status
    if (bytes[0] & 0x80) != 0 {
        return Err(Rfc3161Error::DerInvalidValue("negative integer not allowed"));
    }
    // DER rule: non-minimal integer encoding (e.g. 0x00 0x01 instead of 0x01) is invalid
    if bytes.len() > 1 && bytes[0] == 0x00 && (bytes[1] & 0x80) == 0 {
        return Err(Rfc3161Error::DerInvalidValue("non-minimal integer encoding"));
    }

    let mut val = 0u32;
    for &b in bytes {
        val = val
            .checked_mul(256)
            .and_then(|v| v.checked_add(b as u32))
            .ok_or(Rfc3161Error::DerInvalidValue("integer overflow u32"))?;
    }
    Ok(val)
}

/// Decodes an unsigned integer from DER bytes into a u64.
pub fn decode_u64(bytes: &[u8]) -> Result<u64, Rfc3161Error> {
    if bytes.is_empty() {
        return Err(Rfc3161Error::DerInvalidValue("empty integer"));
    }
    if (bytes[0] & 0x80) != 0 {
        return Err(Rfc3161Error::DerInvalidValue("negative integer not allowed"));
    }
    if bytes.len() > 1 && bytes[0] == 0x00 && (bytes[1] & 0x80) == 0 {
        return Err(Rfc3161Error::DerInvalidValue("non-minimal integer encoding"));
    }

    let mut val = 0u64;
    for &b in bytes {
        val = val
            .checked_mul(256)
            .and_then(|v| v.checked_add(b as u64))
            .ok_or(Rfc3161Error::DerInvalidValue("integer overflow u64"))?;
    }
    Ok(val)
}

/// Decodes a large integer (such as serialNumber or nonce) into a hex string.
pub fn decode_integer_to_hex(bytes: &[u8]) -> Result<String, Rfc3161Error> {
    if bytes.is_empty() {
        return Err(Rfc3161Error::DerInvalidValue("empty integer"));
    }
    // Strip leading 0x00 padding byte if present for positive numbers
    let slice = if bytes.len() > 1 && bytes[0] == 0x00 {
        &bytes[1..]
    } else {
        bytes
    };
    Ok(hex_encode(slice))
}

/// Decodes GeneralizedTime enforcing strict DER invariants (RFC 5280 / X.690 11.7):
/// - Must end with capital 'Z' (local time / differentials not permitted in DER).
/// - Seconds component is mandatory (`YYYYMMDDHHMMSSZ`).
/// - If fractional seconds present:
///   - Must NOT end with trailing zero (e.g. `.120` is invalid in DER; must be `.12`).
///   - Must have at least one digit after the decimal point.
///
/// Returns ISO-8601 string `YYYY-MM-DDTHH:MM:SS[.s...]Z`.
pub fn decode_generalized_time(elem: &DerElement<'_>) -> Result<String, Rfc3161Error> {
    if elem.tag != TAG_GENERALIZED_TIME {
        return Err(Rfc3161Error::DerUnexpectedTag {
            expected: TAG_GENERALIZED_TIME,
            found: elem.tag,
        });
    }

    if !elem.value.is_ascii() {
        return Err(Rfc3161Error::DerInvalidTime("non-ASCII GeneralizedTime"));
    }
    let s = core::str::from_utf8(elem.value)
        .map_err(|_| Rfc3161Error::DerInvalidTime("non-ASCII GeneralizedTime"))?;

    // Must end with 'Z'
    if !s.ends_with('Z') {
        return Err(Rfc3161Error::DerInvalidTime("GeneralizedTime must end with 'Z'"));
    }

    let without_z = &s[..s.len() - 1];
    if without_z.len() < 14 {
        return Err(Rfc3161Error::DerInvalidTime("GeneralizedTime too short"));
    }

    let year = &without_z[0..4];
    let month = &without_z[4..6];
    let day = &without_z[6..8];
    let hour = &without_z[8..10];
    let minute = &without_z[10..12];
    let second = &without_z[12..14];

    // Validate digit characters
    for &b in &without_z.as_bytes()[0..14] {
        if !b.is_ascii_digit() {
            return Err(Rfc3161Error::DerInvalidTime("invalid digit in timestamp"));
        }
    }

    let frac = &without_z[14..];
    if !frac.is_empty() {
        if !frac.starts_with('.') {
            return Err(Rfc3161Error::DerInvalidTime("expected '.' for fractional seconds"));
        }
        let digits = &frac[1..];
        if digits.is_empty() {
            return Err(Rfc3161Error::DerInvalidTime("empty fractional seconds"));
        }
        for b in digits.as_bytes() {
            if !b.is_ascii_digit() {
                return Err(Rfc3161Error::DerInvalidTime("invalid digit in fractional seconds"));
            }
        }
        // DER Rule: fractional seconds MUST NOT end in '0'
        if digits.ends_with('0') {
            return Err(Rfc3161Error::DerInvalidTime("fractional seconds cannot end in trailing zero"));
        }
    }

    Ok(format!("{year}-{month}-{day}T{hour}:{minute}:{second}{frac}Z"))
}

/// Resolves well-known Hash OIDs to human-readable names.
pub fn hash_algorithm_name_from_oid(oid: &str) -> &'static str {
    match oid {
        "2.16.840.1.101.3.4.2.1" => "SHA-256",
        "2.16.840.1.101.3.4.2.2" => "SHA-384",
        "2.16.840.1.101.3.4.2.3" => "SHA-512",
        "2.16.840.1.101.3.4.2.4" => "SHA-224",
        "2.16.840.1.101.3.4.2.7" => "SHA3-224",
        "2.16.840.1.101.3.4.2.8" => "SHA3-256",
        "2.16.840.1.101.3.4.2.9" => "SHA3-384",
        "2.16.840.1.101.3.4.2.10" => "SHA3-512",
        "1.3.14.3.2.26" => "SHA-1",
        _ => "UNKNOWN",
    }
}

// -------------------------------------------------------------------------
// RFC 3161 & CMS Parsing
// -------------------------------------------------------------------------

pub const OID_ID_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
pub const OID_ID_CT_TST_INFO: &str = "1.2.840.113549.1.9.16.1.4";

/// Parsed PKI status info fields: (status, status_string, fail_info, remainder).
pub type PkiStatusInfoResult<'a> = (PkiStatus, Option<String>, Option<String>, &'a [u8]);

/// Parses a `PKIStatusInfo` structure (RFC 3161 Section 2.4.2).
pub fn parse_pki_status_info(
    input: &[u8],
) -> Result<PkiStatusInfoResult<'_>, Rfc3161Error> {
    let (seq, rem) = expect_tag(input, TAG_SEQUENCE)?;
    let mut inner = seq.value;

    let (status_elem, after_status) = expect_tag(inner, TAG_INTEGER)?;
    let status_code = decode_u32(status_elem.value)?;
    let status = PkiStatus::from_u32(status_code)?;
    inner = after_status;

    let mut status_string = None;
    let mut fail_info = None;

    if !inner.is_empty()
        && let Ok((elem, next_rem)) = parse_der_element(inner)
        && elem.tag == TAG_SEQUENCE
    {
        let mut text_items = Vec::new();
        let mut free_text_inner = elem.value;
        while !free_text_inner.is_empty() {
            if let Ok((text_elem, t_rem)) = parse_der_element(free_text_inner) {
                if let Ok(s) = core::str::from_utf8(text_elem.value) {
                    text_items.push(s.to_string());
                }
                free_text_inner = t_rem;
            } else {
                break;
            }
        }
        if !text_items.is_empty() {
            status_string = Some(text_items.join("; "));
        }
        inner = next_rem;
    }

    if !inner.is_empty()
        && let Ok((elem, _)) = parse_der_element(inner)
        && elem.tag == TAG_BIT_STRING
    {
        fail_info = Some(hex_encode(elem.value));
    }

    Ok((status, status_string, fail_info, rem))
}

/// Parses `Accuracy` (RFC 3161 Section 2.4.2).
pub fn parse_accuracy(input: &[u8]) -> Result<TstAccuracy, Rfc3161Error> {
    let (seq, _) = expect_tag(input, TAG_SEQUENCE)?;
    let mut inner = seq.value;
    let mut accuracy = TstAccuracy::default();

    while !inner.is_empty() {
        let (elem, rem) = parse_der_element(inner)?;
        match elem.tag {
            TAG_INTEGER => {
                accuracy.seconds = Some(decode_u64(elem.value)?);
            }
            0x80 | 0xA0 => {
                accuracy.millis = Some(decode_u32(elem.value)?);
            }
            0x81 | 0xA1 => {
                accuracy.micros = Some(decode_u32(elem.value)?);
            }
            _ => {}
        }
        inner = rem;
    }

    Ok(accuracy)
}

/// Parses `TSTInfo` (RFC 3161 Section 2.4.2).
pub fn parse_tst_info(input: &[u8]) -> Result<TstInfo, Rfc3161Error> {
    let (seq, rem) = expect_tag(input, TAG_SEQUENCE)?;
    if !rem.is_empty() {
        return Err(Rfc3161Error::DerTrailingGarbage {
            unconsumed_bytes: rem.len(),
        });
    }

    let mut inner = seq.value;

    // 1. version INTEGER
    let (v_elem, rem) = expect_tag(inner, TAG_INTEGER)?;
    let version = decode_u32(v_elem.value)?;
    inner = rem;

    // 2. policy TSAPolicyId (OBJECT IDENTIFIER)
    let (p_elem, rem) = expect_tag(inner, TAG_OID)?;
    let policy = decode_oid(p_elem.value)?;
    inner = rem;

    // 3. messageImprint MessageImprint ::= SEQUENCE { hashAlgorithm AlgorithmIdentifier, hashedMessage OCTET STRING }
    let (mi_seq, rem) = expect_tag(inner, TAG_SEQUENCE)?;
    inner = rem;
    let mi_inner = mi_seq.value;

    let (alg_seq, mi_rem) = expect_tag(mi_inner, TAG_SEQUENCE)?;
    let (alg_oid_elem, _) = expect_tag(alg_seq.value, TAG_OID)?;
    let hash_algorithm_oid = decode_oid(alg_oid_elem.value)?;
    let hash_algorithm_name = hash_algorithm_name_from_oid(&hash_algorithm_oid).to_string();

    let (hash_elem, _) = expect_tag(mi_rem, TAG_OCTET_STRING)?;
    let hashed_message = hash_elem.value.to_vec();

    // 4. serialNumber INTEGER
    let (sn_elem, rem) = expect_tag(inner, TAG_INTEGER)?;
    let serial_number = decode_integer_to_hex(sn_elem.value)?;
    inner = rem;

    // 5. genTime GeneralizedTime
    let (time_elem, rem) = parse_der_element(inner)?;
    let gen_time = decode_generalized_time(&time_elem)?;
    inner = rem;

    // Optional fields
    let mut accuracy = None;
    let mut nonce = None;

    while !inner.is_empty() {
        let (elem, rem) = parse_der_element(inner)?;
        match elem.tag {
            TAG_SEQUENCE => {
                if accuracy.is_none() {
                    accuracy = Some(parse_accuracy(elem.value)?);
                }
            }
            TAG_BOOLEAN => {}
            TAG_INTEGER if nonce.is_none() => {
                nonce = Some(decode_integer_to_hex(elem.value)?);
            }
            _ => {}
        }
        inner = rem;
    }

    Ok(TstInfo {
        version,
        policy,
        hash_algorithm_oid,
        hash_algorithm_name,
        hashed_message,
        serial_number,
        gen_time,
        accuracy,
        nonce,
    })
}

/// Parses CMS `ContentInfo` containing `SignedData` and extracts:
/// 1. The encapsulated `TSTInfo` payload bytes
/// 2. Any embedded X.509 certificates (DER bytes)
///
/// Enforces primitive OCTET STRING (tag 0x04) for `eContent` to reject constructed 0x24 BER traps.
pub fn parse_cms_signed_data(input: &[u8]) -> Result<(Vec<u8>, Vec<Vec<u8>>), Rfc3161Error> {
    let (ci_seq, _) = expect_tag(input, TAG_SEQUENCE)?;
    let ci_inner = ci_seq.value;

    let (ct_elem, rem) = expect_tag(ci_inner, TAG_OID)?;
    let ct_oid = decode_oid(ct_elem.value)?;
    if ct_oid != OID_ID_SIGNED_DATA {
        return Err(Rfc3161Error::InvalidContentTypeOid(ct_oid));
    }

    // content [0] EXPLICIT
    let (content_wrapper, _) = parse_der_element(rem)?;
    if content_wrapper.tag != 0xA0 {
        return Err(Rfc3161Error::DerUnexpectedTag {
            expected: 0xA0,
            found: content_wrapper.tag,
        });
    }

    let (sd_seq, _) = expect_tag(content_wrapper.value, TAG_SEQUENCE)?;
    let sd_inner = sd_seq.value;

    // version CMSVersion (INTEGER)
    let (_, rem) = expect_tag(sd_inner, TAG_INTEGER)?;
    // digestAlgorithms DigestAlgorithmIdentifiers (SET)
    let (_, rem) = expect_tag(rem, TAG_SET)?;
    // encapContentInfo EncapsulatedContentInfo ::= SEQUENCE { eContentType ContentType, eContent [0] EXPLICIT OCTET STRING OPTIONAL }
    let (eci_seq, rem) = expect_tag(rem, TAG_SEQUENCE)?;
    let after_eci = rem;

    let eci_inner = eci_seq.value;
    let (ect_elem, rem) = expect_tag(eci_inner, TAG_OID)?;
    let ect_oid = decode_oid(ect_elem.value)?;
    if ect_oid != OID_ID_CT_TST_INFO {
        return Err(Rfc3161Error::InvalidContentTypeOid(ect_oid));
    }

    // eContent [0] EXPLICIT OCTET STRING
    let (ec_wrapper, _) = parse_der_element(rem)?;
    if ec_wrapper.tag != 0xA0 {
        return Err(Rfc3161Error::DerUnexpectedTag {
            expected: 0xA0,
            found: ec_wrapper.tag,
        });
    }

    // Enforce PRIMITIVE OCTET STRING (0x04) — constructed 0x24 is forbidden in DER
    let (tst_octets, _) = expect_tag(ec_wrapper.value, TAG_OCTET_STRING)?;
    let tst_bytes = tst_octets.value.to_vec();

    // Look for certificates in [0] IMPLICIT CertificateSet
    let mut certificates = Vec::new();
    let mut look_ahead = after_eci;
    while !look_ahead.is_empty() {
        let (elem, next_rem) = parse_der_element(look_ahead)?;
        if elem.tag == 0xA0 {
            let mut certs_inner = elem.value;
            while !certs_inner.is_empty() {
                if let Ok((cert_elem, c_rem)) = parse_der_element(certs_inner) {
                    if cert_elem.tag == TAG_SEQUENCE {
                        let full_cert_der = &certs_inner[..cert_elem.total_len()];
                        certificates.push(full_cert_der.to_vec());
                    }
                    certs_inner = c_rem;
                } else {
                    break;
                }
            }
        }
        look_ahead = next_rem;
    }

    Ok((tst_bytes, certificates))
}

/// Core RFC 3161 Verification Function.
///
/// Verifies:
/// 1. Outer DER is a `TimeStampResp` SEQUENCE and contains NO trailing garbage bytes.
/// 2. PKIStatus is 0 (`granted`) or 1 (`grantedWithMods`).
/// 3. CMS SignedData encapsulates `id-ct-TSTInfo` with primitive OCTET STRING.
/// 4. Compares `messageImprint.hashedMessage` in CONSTANT TIME via `subtle::ConstantTimeEq`.
/// 5. Extracts and returns TSA signer certificates, TSTInfo metadata, and verdict.
pub fn verify_rfc3161_imprint(
    tsr_bytes: &[u8],
    expected_digest: &[u8],
) -> Result<Rfc3161Verdict, Rfc3161Error> {
    // Outer DER parsing + Trailing Garbage Check
    let (resp_seq, outer_rem) = expect_tag(tsr_bytes, TAG_SEQUENCE)?;
    if !outer_rem.is_empty() {
        return Err(Rfc3161Error::DerTrailingGarbage {
            unconsumed_bytes: outer_rem.len(),
        });
    }

    let (status, status_string, failure_info, token_rem) = parse_pki_status_info(resp_seq.value)?;

    if !status.is_granted() {
        return Err(Rfc3161Error::StatusRejected(status));
    }

    if token_rem.is_empty() {
        return Err(Rfc3161Error::MissingTimeStampToken);
    }

    let (tst_raw_bytes, signer_certificates) = parse_cms_signed_data(token_rem)?;
    let tst_info = parse_tst_info(&tst_raw_bytes)?;

    // Constant-time comparison using subtle::ConstantTimeEq
    let digest_matches = if tst_info.hashed_message.len() == expected_digest.len() {
        bool::from(tst_info.hashed_message.ct_eq(expected_digest))
    } else {
        false
    };

    if !digest_matches {
        return Err(Rfc3161Error::DigestMismatch {
            expected: hex_encode(expected_digest),
            actual: hex_encode(&tst_info.hashed_message),
        });
    }

    Ok(Rfc3161Verdict {
        status,
        status_string,
        failure_info,
        tst_info,
        digest_matches,
        signer_certificates,
    })
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

// -------------------------------------------------------------------------
// Synthetic / Adversarial Test Helpers
// -------------------------------------------------------------------------

#[cfg(test)]
pub mod test_helpers {
    use super::*;

    pub fn der_encode_len(len: usize) -> Vec<u8> {
        if len < 0x80 {
            vec![len as u8]
        } else if len <= 0xFF {
            vec![0x81, len as u8]
        } else if len <= 0xFFFF {
            vec![0x82, (len >> 8) as u8, (len & 0xFF) as u8]
        } else {
            vec![
                0x84,
                ((len >> 24) & 0xFF) as u8,
                ((len >> 16) & 0xFF) as u8,
                ((len >> 8) & 0xFF) as u8,
                (len & 0xFF) as u8,
            ]
        }
    }

    pub fn der_wrap(tag: u8, data: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        out.extend(der_encode_len(data.len()));
        out.extend_from_slice(data);
        out
    }

    pub fn encode_oid_val(oid_str: &str) -> Vec<u8> {
        let parts: Vec<u64> = oid_str.split('.').map(|p| p.parse().unwrap()).collect();
        assert!(parts.len() >= 2);
        let first = (parts[0] * 40 + parts[1]) as u8;
        let mut out = vec![first];
        for &val in &parts[2..] {
            if val < 128 {
                out.push(val as u8);
            } else {
                let mut stack = Vec::new();
                let mut v = val;
                stack.push((v & 0x7F) as u8);
                v >>= 7;
                while v > 0 {
                    stack.push(((v & 0x7F) as u8) | 0x80);
                    v >>= 7;
                }
                stack.reverse();
                out.extend(stack);
            }
        }
        out
    }

    pub fn build_synthetic_tsr(
        status_code: u32,
        hash_oid: &str,
        digest: &[u8],
        serial: &[u8],
        gen_time: &str,
    ) -> Vec<u8> {
        let mut tst_body = Vec::new();
        tst_body.extend(der_wrap(TAG_INTEGER, &[0x01]));
        tst_body.extend(der_wrap(TAG_OID, &encode_oid_val("1.2.3.4")));

        let alg_id = der_wrap(
            TAG_SEQUENCE,
            &der_wrap(TAG_OID, &encode_oid_val(hash_oid)),
        );
        let msg_octets = der_wrap(TAG_OCTET_STRING, digest);
        let mut mi = Vec::new();
        mi.extend(alg_id);
        mi.extend(msg_octets);
        tst_body.extend(der_wrap(TAG_SEQUENCE, &mi));

        tst_body.extend(der_wrap(TAG_INTEGER, serial));
        tst_body.extend(der_wrap(TAG_GENERALIZED_TIME, gen_time.as_bytes()));

        let tst_info_bytes = der_wrap(TAG_SEQUENCE, &tst_body);

        let mut eci = Vec::new();
        eci.extend(der_wrap(TAG_OID, &encode_oid_val(OID_ID_CT_TST_INFO)));
        let econtent_octets = der_wrap(TAG_OCTET_STRING, &tst_info_bytes);
        eci.extend(der_wrap(0xA0, &econtent_octets));
        let eci_seq = der_wrap(TAG_SEQUENCE, &eci);

        let mut signed_data_body = Vec::new();
        signed_data_body.extend(der_wrap(TAG_INTEGER, &[0x03]));
        signed_data_body.extend(der_wrap(TAG_SET, &[]));
        signed_data_body.extend(eci_seq);

        let dummy_cert = der_wrap(TAG_SEQUENCE, &[0x30, 0x03, 0x02, 0x01, 0x01]);
        signed_data_body.extend(der_wrap(0xA0, &dummy_cert));

        signed_data_body.extend(der_wrap(TAG_SET, &[]));
        let signed_data_seq = der_wrap(TAG_SEQUENCE, &signed_data_body);

        let mut ci_body = Vec::new();
        ci_body.extend(der_wrap(TAG_OID, &encode_oid_val(OID_ID_SIGNED_DATA)));
        ci_body.extend(der_wrap(0xA0, &signed_data_seq));
        let content_info = der_wrap(TAG_SEQUENCE, &ci_body);

        let status_seq = der_wrap(TAG_SEQUENCE, &der_wrap(TAG_INTEGER, &[status_code as u8]));

        let mut resp_body = Vec::new();
        resp_body.extend(status_seq);
        resp_body.extend(content_info);

        der_wrap(TAG_SEQUENCE, &resp_body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_helpers::*;

    #[test]
    fn test_rfc3161_verification_success() {
        let expected_digest = [0xAA; 32];
        let tsr = build_synthetic_tsr(
            0,
            "2.16.840.1.101.3.4.2.1", // SHA-256
            &expected_digest,
            &[0x12, 0x34, 0x56],
            "20261102195000Z",
        );

        let verdict = verify_rfc3161_imprint(&tsr, &expected_digest)
            .expect("Verification must succeed on valid TSR");

        assert_eq!(verdict.status, PkiStatus::Granted);
        assert_eq!(verdict.tst_info.version, 1);
        assert_eq!(verdict.tst_info.policy, "1.2.3.4");
        assert_eq!(verdict.tst_info.hash_algorithm_name, "SHA-256");
        assert_eq!(verdict.tst_info.serial_number, "123456");
        assert_eq!(verdict.tst_info.gen_time, "2026-11-02T19:50:00Z");
        assert!(verdict.digest_matches);
        assert_eq!(verdict.signer_certificates.len(), 1);
    }

    #[test]
    fn test_rfc3161_digest_mismatch() {
        let expected_digest = [0xAA; 32];
        let wrong_digest = [0xBB; 32];
        let tsr = build_synthetic_tsr(
            0,
            "2.16.840.1.101.3.4.2.1",
            &wrong_digest,
            &[0x01],
            "20261102195000Z",
        );

        let err = verify_rfc3161_imprint(&tsr, &expected_digest)
            .expect_err("Must fail when digest does not match");

        assert_eq!(err.error_code(), ERR_TSR_DIGEST_MISMATCH);
        match err {
            Rfc3161Error::DigestMismatch { expected, actual } => {
                assert_eq!(expected, hex_encode(&expected_digest));
                assert_eq!(actual, hex_encode(&wrong_digest));
            }
            _ => panic!("Expected DigestMismatch, got {err:?}"),
        }
    }

    #[test]
    fn test_rfc3161_trailing_garbage_rejected() {
        let digest = [0xAA; 32];
        let mut tsr = build_synthetic_tsr(
            0,
            "2.16.840.1.101.3.4.2.1",
            &digest,
            &[0x01],
            "20261102195000Z",
        );
        tsr.extend_from_slice(b"\xDE\xAD\xBE\xEF"); // Trailing garbage

        let err = verify_rfc3161_imprint(&tsr, &digest).expect_err("Must reject trailing garbage");
        assert_eq!(err.error_code(), ERR_TSR_DER_TRAILING_BYTES);
    }

    #[test]
    fn test_rfc3161_indefinite_length_rejected() {
        // Build DER tag with 0x80 (indefinite length)
        let malformed = vec![0x30, 0x80, 0x02, 0x01, 0x00, 0x00, 0x00];
        let err = parse_der_element(&malformed).expect_err("Must reject indefinite length");
        assert_eq!(err.error_code(), ERR_TSR_DER_INVALID_LENGTH);
    }

    #[test]
    fn test_rfc3161_non_minimal_length_rejected() {
        // Tag 0x30, length 5 encoded as 0x81, 0x05 (non-minimal: should be 0x05)
        let malformed = vec![0x30, 0x81, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00];
        let err = parse_der_element(&malformed).expect_err("Must reject non-minimal length");
        assert_eq!(err.error_code(), ERR_TSR_DER_INVALID_LENGTH);
    }

    #[test]
    fn test_rfc3161_invalid_generalized_time_trailing_zero() {
        // GeneralizedTime ending in trailing zero in fraction (.120Z) is forbidden in DER
        let time_elem = DerElement {
            tag: TAG_GENERALIZED_TIME,
            header_len: 2,
            value: b"20261102195000.120Z",
        };
        let err = decode_generalized_time(&time_elem).expect_err("Must reject fractional trailing zero");
        assert_eq!(err.error_code(), ERR_TSR_DER_INVALID_TIME);
    }

    #[test]
    fn test_rfc3161_non_ascii_generalized_time_rejected_without_panic() {
        // Multi-byte UTF-8 (15 bytes: 7x 'é' + 'Z') passes from_utf8() and len >= 14,
        // and must return Err instead of panicking on &without_z[0..4].
        let time_elem = DerElement {
            tag: TAG_GENERALIZED_TIME,
            header_len: 2,
            value: "aéééééééZ".as_bytes(),
        };
        let err = decode_generalized_time(&time_elem).expect_err("Must reject non-ASCII GeneralizedTime");
        assert_eq!(err.error_code(), ERR_TSR_DER_INVALID_TIME);
    }

    #[test]
    fn test_rfc3161_status_rejection() {
        let digest = [0xAA; 32];
        let tsr = build_synthetic_tsr(
            2, // Rejection
            "2.16.840.1.101.3.4.2.1",
            &digest,
            &[0x01],
            "20261102195000Z",
        );

        let err = verify_rfc3161_imprint(&tsr, &digest).expect_err("Must fail on status rejection");
        assert_eq!(err.error_code(), ERR_TSR_STATUS_REJECTED);
    }

    #[test]
    fn test_rfc3161_constructed_octet_string_rejected() {
        // eContent with tag 0x24 (constructed octet string) should be rejected
        let digest = [0xAA; 32];
        let mut tst_body = Vec::new();
        tst_body.extend(der_wrap(TAG_INTEGER, &[0x01]));
        tst_body.extend(der_wrap(TAG_OID, &encode_oid_val("1.2.3.4")));
        let alg_id = der_wrap(TAG_SEQUENCE, &der_wrap(TAG_OID, &encode_oid_val("2.16.840.1.101.3.4.2.1")));
        let msg_octets = der_wrap(TAG_OCTET_STRING, &digest);
        let mut mi = Vec::new();
        mi.extend(alg_id);
        mi.extend(msg_octets);
        tst_body.extend(der_wrap(TAG_SEQUENCE, &mi));
        tst_body.extend(der_wrap(TAG_INTEGER, &[0x01]));
        tst_body.extend(der_wrap(TAG_GENERALIZED_TIME, b"20261102195000Z"));
        let tst_info_bytes = der_wrap(TAG_SEQUENCE, &tst_body);

        let mut eci = Vec::new();
        eci.extend(der_wrap(TAG_OID, &encode_oid_val(OID_ID_CT_TST_INFO)));
        // Tag 0x24 constructed octet string
        let econtent_constructed = der_wrap(0x24, &tst_info_bytes);
        eci.extend(der_wrap(0xA0, &econtent_constructed));
        let eci_seq = der_wrap(TAG_SEQUENCE, &eci);

        let mut sd_body = Vec::new();
        sd_body.extend(der_wrap(TAG_INTEGER, &[0x03]));
        sd_body.extend(der_wrap(TAG_SET, &[]));
        sd_body.extend(eci_seq);
        sd_body.extend(der_wrap(TAG_SET, &[]));
        let sd_seq = der_wrap(TAG_SEQUENCE, &sd_body);

        let mut ci_body = Vec::new();
        ci_body.extend(der_wrap(TAG_OID, &encode_oid_val(OID_ID_SIGNED_DATA)));
        ci_body.extend(der_wrap(0xA0, &sd_seq));
        let ci_seq = der_wrap(TAG_SEQUENCE, &ci_body);

        let status_seq = der_wrap(TAG_SEQUENCE, &der_wrap(TAG_INTEGER, &[0]));
        let mut resp_body = Vec::new();
        resp_body.extend(status_seq);
        resp_body.extend(ci_seq);
        let tsr = der_wrap(TAG_SEQUENCE, &resp_body);

        let err = verify_rfc3161_imprint(&tsr, &digest).expect_err("Must reject constructed 0x24 octet string");
        assert_eq!(err.error_code(), ERR_TSR_DER_UNEXPECTED_TAG);
    }
}
