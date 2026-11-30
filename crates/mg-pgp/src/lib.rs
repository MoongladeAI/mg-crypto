//! Moonglade AI • OpenPGP WASM Micro-Runtime Signature Parser (`mgc-wasm` `verify_armored`)
//! Governing Substrate: Phoenix Core Agentic Substrate v22.0
//! Card 42: In-Browser OpenPGP Armored Verification (RFC 4880 / RFC 9580 / Ed25519)
//!
//! Provides a zero-dependency, self-contained parser for ASCII-armored OpenPGP V4 Ed25519
//! detached signatures (`.asc`), Radix-64 Base64 decoding, RFC 4880 Section 6.1 CRC-24
//! checksum verification (`poly 0x1864cfb`, `init 0xb704ce`), and variable-bit MPI scalar
//! normalization (256-bit, 255-bit, 248-bit) with left-padding to 32 bytes.

#[repr(u8)]
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum PgpParseError {
    EmptyPayload = 1,
    MalformedPacketHeader = 2,
    UnsupportedVersion = 3,
    UnsupportedKeyAlgorithm = 4,
    InvalidSubpacketLength = 5,
    BufferUnderflow = 6,
    InvalidMpiLength = 7,
    CrcMismatch = 8,
    InvalidArmorFormat = 9,
    InvalidBase64 = 10,
}

impl core::fmt::Display for PgpParseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            PgpParseError::EmptyPayload => write!(f, "Payload is empty"),
            PgpParseError::MalformedPacketHeader => write!(f, "Malformed OpenPGP packet header"),
            PgpParseError::UnsupportedVersion => write!(f, "Unsupported OpenPGP version (expected V4)"),
            PgpParseError::UnsupportedKeyAlgorithm => write!(f, "Unsupported public-key algorithm (expected EdDSA/22)"),
            PgpParseError::InvalidSubpacketLength => write!(f, "Invalid subpacket length"),
            PgpParseError::BufferUnderflow => write!(f, "Unexpected buffer underflow"),
            PgpParseError::InvalidMpiLength => write!(f, "Invalid MPI bit/byte length"),
            PgpParseError::CrcMismatch => write!(f, "Radix-64 CRC-24 mismatch"),
            PgpParseError::InvalidArmorFormat => write!(f, "Invalid OpenPGP ASCII armor envelope"),
            PgpParseError::InvalidBase64 => write!(f, "Invalid Radix-64 character or padding"),
        }
    }
}

/// Computes the RFC 4880 Section 6.1 CRC-24 checksum over raw octets.
///
/// CRC-24 polynomial: 0x864cfb (D^24 + D^23 + D^18 + D^17 + D^14 + D^11 + D^10 + D^7 + D^6 + D^5 + D^4 + D^2 + 1)
/// Initial value: 0xb704ce
pub fn compute_pgp_crc24(data: &[u8]) -> u32 {
    const CRC24_INIT: u32 = 0x00b704ce;
    const CRC24_POLY: u32 = 0x01864cfb;

    let mut crc = CRC24_INIT;
    for &b in data {
        crc ^= (b as u32) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if (crc & 0x01000000) != 0 {
                crc ^= CRC24_POLY;
            }
        }
    }
    crc & 0x00ffffff
}

/// Maps a single Radix-64 ASCII byte to its 6-bit value (0..63), or 0xFE for '=', 0xFF for invalid.
#[inline]
fn b64_val(b: u8) -> u8 {
    match b {
        b'A'..=b'Z' => b - b'A',
        b'a'..=b'z' => b - b'a' + 26,
        b'0'..=b'9' => b - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        b'=' => 0xFE,
        _ => 0xFF,
    }
}

/// Decodes Radix-64 (Base64) input (ignoring ASCII whitespace) into `out`.
/// Returns the number of decoded bytes written to `out`.
pub fn decode_radix64(input: &[u8], out: &mut [u8]) -> Result<usize, PgpParseError> {
    let mut quad = [0u8; 4];
    let mut q_idx = 0usize;
    let mut out_idx = 0usize;
    let mut pad_seen = false;

    for &b in input {
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            continue;
        }
        let v = b64_val(b);
        if v == 0xFF {
            return Err(PgpParseError::InvalidBase64);
        }
        if v == 0xFE {
            pad_seen = true;
        } else if pad_seen {
            return Err(PgpParseError::InvalidBase64);
        }
        quad[q_idx] = v;
        q_idx += 1;

        if q_idx == 4 {
            if quad[0] == 0xFE || quad[1] == 0xFE {
                return Err(PgpParseError::InvalidBase64);
            }
            if out_idx >= out.len() {
                return Err(PgpParseError::BufferUnderflow);
            }
            out[out_idx] = (quad[0] << 2) | (quad[1] >> 4);
            out_idx += 1;

            if quad[2] != 0xFE {
                if out_idx >= out.len() {
                    return Err(PgpParseError::BufferUnderflow);
                }
                out[out_idx] = (quad[1] << 4) | (quad[2] >> 2);
                out_idx += 1;

                if quad[3] != 0xFE {
                    if out_idx >= out.len() {
                        return Err(PgpParseError::BufferUnderflow);
                    }
                    out[out_idx] = (quad[2] << 6) | quad[3];
                    out_idx += 1;
                }
            } else if quad[3] != 0xFE {
                return Err(PgpParseError::InvalidBase64);
            }
            q_idx = 0;
        }
    }

    if q_idx != 0 {
        return Err(PgpParseError::InvalidBase64);
    }

    Ok(out_idx)
}

/// Reads a Multiprecision Integer (MPI) scalar representing an Ed25519 point/scalar.
/// Output is strictly normalized to a fixed 32-byte big-endian buffer (left-padded with zeros if needed).
pub fn read_mpi_scalar(slice: &[u8]) -> Result<([u8; 32], usize), PgpParseError> {
    if slice.len() < 2 {
        return Err(PgpParseError::BufferUnderflow);
    }
    let bit_len = u16::from_be_bytes([slice[0], slice[1]]) as usize;
    let byte_len = bit_len.div_ceil(8);
    let total = 2 + byte_len;

    if bit_len == 0 || slice.len() < total || byte_len > 32 {
        return Err(PgpParseError::InvalidMpiLength);
    }

    let mut out = [0u8; 32];
    let offset = 32 - byte_len;
    out[offset..32].copy_from_slice(&slice[2..total]);
    Ok((out, total))
}

/// Parses an OpenPGP V4 detached signature packet and extracts the 64-byte Ed25519 signature (R || S).
pub fn parse_openpgp_v4_ed25519_sig(payload: &[u8]) -> Result<[u8; 64], PgpParseError> {
    if payload.is_empty() {
        return Err(PgpParseError::EmptyPayload);
    }
    let mut cursor = 0;

    let tag_byte = payload[cursor];
    cursor += 1;
    if (tag_byte & 0x80) == 0 {
        return Err(PgpParseError::MalformedPacketHeader);
    }

    let is_new_format = (tag_byte & 0x40) != 0;
    let packet_tag = if is_new_format {
        tag_byte & 0x3f
    } else {
        (tag_byte >> 2) & 0x0f
    };

    if packet_tag != 2 {
        return Err(PgpParseError::MalformedPacketHeader);
    }

    if is_new_format {
        if cursor >= payload.len() {
            return Err(PgpParseError::BufferUnderflow);
        }
        let len_byte = payload[cursor] as usize;
        cursor += 1;
        if len_byte < 192 {
            // Single byte length
        } else if len_byte < 224 {
            if cursor >= payload.len() {
                return Err(PgpParseError::BufferUnderflow);
            }
            cursor += 1;
        } else if len_byte == 255 {
            if cursor + 4 > payload.len() {
                return Err(PgpParseError::BufferUnderflow);
            }
            cursor += 4;
        } else {
            return Err(PgpParseError::MalformedPacketHeader);
        }
    } else {
        let len_type = tag_byte & 0x03;
        let len_bytes = match len_type {
            0 => 1,
            1 => 2,
            2 => 4,
            _ => 0,
        };
        if cursor + len_bytes > payload.len() {
            return Err(PgpParseError::BufferUnderflow);
        }
        cursor += len_bytes;
    }

    if cursor >= payload.len() || payload[cursor] != 4 {
        return Err(PgpParseError::UnsupportedVersion);
    }
    cursor += 1;

    if cursor + 3 > payload.len() {
        return Err(PgpParseError::BufferUnderflow);
    }
    let pubkey_algo = payload[cursor + 1];
    if pubkey_algo != 22 {
        return Err(PgpParseError::UnsupportedKeyAlgorithm);
    }
    cursor += 3;

    if cursor + 2 > payload.len() {
        return Err(PgpParseError::BufferUnderflow);
    }
    let hashed_len = u16::from_be_bytes([payload[cursor], payload[cursor + 1]]) as usize;
    cursor += 2;
    if cursor + hashed_len > payload.len() {
        return Err(PgpParseError::InvalidSubpacketLength);
    }
    cursor += hashed_len;

    if cursor + 2 > payload.len() {
        return Err(PgpParseError::BufferUnderflow);
    }
    let unhashed_len = u16::from_be_bytes([payload[cursor], payload[cursor + 1]]) as usize;
    cursor += 2;
    if cursor + unhashed_len > payload.len() {
        return Err(PgpParseError::InvalidSubpacketLength);
    }
    cursor += unhashed_len;

    if cursor + 2 > payload.len() {
        return Err(PgpParseError::BufferUnderflow);
    }
    cursor += 2;

    let mut sig_bytes = [0u8; 64];
    let (r_val, r_len) = read_mpi_scalar(&payload[cursor..])?;
    sig_bytes[0..32].copy_from_slice(&r_val);
    cursor += r_len;

    let (s_val, _s_len) = read_mpi_scalar(&payload[cursor..])?;
    sig_bytes[32..64].copy_from_slice(&s_val);

    Ok(sig_bytes)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let limit = haystack.len() - needle.len();
    let mut i = 0;
    while i <= limit {
        if &haystack[i..i + needle.len()] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Parses a complete ASCII-armored OpenPGP detached signature (`-----BEGIN PGP SIGNATURE-----`),
/// verifies its RFC 4880 Section 6.1 CRC-24 checksum (`=XXXX`), and extracts the 64-byte Ed25519 signature.
pub fn parse_armored_openpgp_ed25519_sig(armored: &[u8]) -> Result<[u8; 64], PgpParseError> {
    const BEGIN_MARKER: &[u8] = b"-----BEGIN PGP SIGNATURE-----";
    const END_MARKER: &[u8] = b"-----END PGP SIGNATURE-----";

    let start_idx = find_subslice(armored, BEGIN_MARKER).ok_or(PgpParseError::InvalidArmorFormat)?;
    let after_begin = &armored[start_idx + BEGIN_MARKER.len()..];
    let end_rel = find_subslice(after_begin, END_MARKER).ok_or(PgpParseError::InvalidArmorFormat)?;
    let inner = &after_begin[..end_rel];

    let body_start = if let Some(idx) = find_subslice(inner, b"\r\n\r\n") {
        idx + 4
    } else if let Some(idx) = find_subslice(inner, b"\n\n") {
        idx + 2
    } else {
        return Err(PgpParseError::InvalidArmorFormat);
    };

    let body_and_crc = &inner[body_start..];

    let mut crc_pos: Option<usize> = None;
    let mut i = 0;
    while i < body_and_crc.len() {
        if body_and_crc[i] == b'=' && (i == 0 || body_and_crc[i - 1] == b'\n' || body_and_crc[i - 1] == b'\r') {
            crc_pos = Some(i);
            break;
        }
        i += 1;
    }

    let crc_offset = crc_pos.ok_or(PgpParseError::InvalidArmorFormat)?;
    let b64_payload = &body_and_crc[..crc_offset];
    let crc_slice = &body_and_crc[crc_offset + 1..];

    let mut crc_b64 = [0u8; 4];
    let mut c_idx = 0;
    for &b in crc_slice {
        if b == b'\r' || b == b'\n' || b == b' ' || b == b'\t' {
            if c_idx == 4 {
                break;
            }
            continue;
        }
        if c_idx < 4 {
            crc_b64[c_idx] = b;
            c_idx += 1;
        }
    }
    if c_idx != 4 {
        return Err(PgpParseError::InvalidArmorFormat);
    }

    let mut crc_bytes = [0u8; 3];
    let crc_len = decode_radix64(&crc_b64, &mut crc_bytes)?;
    if crc_len != 3 {
        return Err(PgpParseError::InvalidArmorFormat);
    }
    let expected_crc = ((crc_bytes[0] as u32) << 16) | ((crc_bytes[1] as u32) << 8) | (crc_bytes[2] as u32);

    let mut decoded_packet = [0u8; 1024];
    let decoded_len = decode_radix64(b64_payload, &mut decoded_packet)?;
    let packet_slice = &decoded_packet[..decoded_len];

    let computed_crc = compute_pgp_crc24(packet_slice);
    if computed_crc != expected_crc {
        return Err(PgpParseError::CrcMismatch);
    }

    parse_openpgp_v4_ed25519_sig(packet_slice)
}
