use mg_pgp::{compute_pgp_crc24, parse_armored_openpgp_ed25519_sig, PgpParseError};

#[test]
fn test_rfc4880_crc24_conformance() {
    // RFC 4880 Section 6.1 test vector: "123456789" -> 0x21cf02 (2215682)
    let input = b"123456789";
    let crc = compute_pgp_crc24(input);
    assert_eq!(crc, 0x0021cf02);
}

#[test]
fn test_malformed_armor_rejected() {
    let bad_armor = b"not valid armor";
    assert_eq!(
        parse_armored_openpgp_ed25519_sig(bad_armor).unwrap_err(),
        PgpParseError::InvalidArmorFormat
    );
}

#[test]
fn test_crc_mismatch_fails_closed() {
    // Valid armor header and payload but intentionally invalid CRC (=AAAA)
    let armored = b"-----BEGIN PGP SIGNATURE-----\n\nwkEEABYIAAYFAmcWEAAACgkQ8E1H/D28Z2Q=\n=AAAA\n-----END PGP SIGNATURE-----\n";
    assert_eq!(
        parse_armored_openpgp_ed25519_sig(armored).unwrap_err(),
        PgpParseError::CrcMismatch
    );
}
