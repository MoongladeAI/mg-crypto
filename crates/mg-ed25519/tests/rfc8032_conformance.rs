use mg_ed25519::{
    keypair_from_seed, parse_signature,
    sign_pure, sign_scoped, verify_pure, verify_scoped, Ed25519Error,
};

#[test]
fn test_rfc8032_test_vector_1() {
    // RFC 8032 Section 7.1 Test Vector 1 (empty message)
    let secret_seed_hex = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    let expected_pub_hex = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    let expected_sig_hex = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";

    let mut seed = [0u8; 32];
    hex::decode_to_slice(secret_seed_hex, &mut seed).unwrap();
    let (sk, pk) = keypair_from_seed(&seed);

    assert_eq!(hex::encode(pk.as_bytes()), expected_pub_hex);

    let sig = sign_pure(&sk, b"");
    assert_eq!(hex::encode(sig.to_bytes()), expected_sig_hex);

    assert!(verify_pure(&pk, b"", &sig).is_ok());
}

#[test]
fn test_rfc8032_test_vector_2() {
    // RFC 8032 Section 7.1 Test Vector 2 (1-byte message 0x72)
    let secret_seed_hex = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb";
    let expected_pub_hex = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
    let expected_sig_hex = "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00";

    let mut seed = [0u8; 32];
    hex::decode_to_slice(secret_seed_hex, &mut seed).unwrap();
    let (sk, pk) = keypair_from_seed(&seed);

    assert_eq!(hex::encode(pk.as_bytes()), expected_pub_hex);

    let msg = [0x72u8];
    let sig = sign_pure(&sk, &msg);
    assert_eq!(hex::encode(sig.to_bytes()), expected_sig_hex);

    assert!(verify_pure(&pk, &msg, &sig).is_ok());
}

#[test]
fn test_scoped_framing_integrity() {
    let seed = [42u8; 32];
    let (sk, pk) = keypair_from_seed(&seed);

    let scope = "com.moonglade.test.scope";
    let payload = b"canonical message payload";

    let sig = sign_scoped(&sk, scope, payload).unwrap();
    assert!(verify_scoped(&pk, scope, payload, &sig).is_ok());

    // Fails closed if scope is mutated
    assert!(verify_scoped(&pk, "wrong.scope", payload, &sig).is_err());

    // Fails closed if payload is mutated
    assert!(verify_scoped(&pk, scope, b"mutated payload", &sig).is_err());
}

#[test]
fn test_tampered_signature_rejected() {
    let seed = [99u8; 32];
    let (sk, pk) = keypair_from_seed(&seed);

    let msg = b"immutable statement";
    let mut sig_bytes = sign_pure(&sk, msg).to_bytes();
    sig_bytes[0] ^= 0x01; // flip 1 bit

    let tampered_sig = parse_signature(&sig_bytes).unwrap();
    assert_eq!(
        verify_pure(&pk, msg, &tampered_sig).unwrap_err(),
        Ed25519Error::VerificationFailed
    );
}

#[test]
fn test_small_order_public_key_rejected() {
    // Identity point on Curve25519 (order 1): (x=0, y=1) -> little-endian 0x01 followed by 31 zero bytes.
    // Under non-strict verify(), R = identity, s = 0 satisfies [s]B = R + [k]A (0 = 0 + 0).
    let mut identity_bytes = [0u8; 32];
    identity_bytes[0] = 0x01;
    let pk = mg_ed25519::parse_public_key(&identity_bytes).unwrap();

    let mut sig_bytes = [0u8; 64];
    sig_bytes[0] = 0x01; // R = identity, s = 0
    let sig = parse_signature(&sig_bytes).unwrap();

    assert_eq!(
        verify_pure(&pk, b"forged message", &sig).unwrap_err(),
        Ed25519Error::VerificationFailed
    );
}
