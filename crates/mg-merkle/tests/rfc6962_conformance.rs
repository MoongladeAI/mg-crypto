use mg_merkle::{
    generate_audit_path, hash_leaf, root_hash, verify_inclusion, MerkleError,
};

#[test]
fn test_rfc6962_single_leaf() {
    let leaf = b"single leaf payload";
    let root = root_hash(&[leaf]).unwrap();
    let expected = hash_leaf(leaf);
    assert_eq!(root, expected);

    let proof = generate_audit_path(&[leaf], 0).unwrap();
    assert!(proof.is_empty());
    assert!(verify_inclusion(leaf, &proof, &root).is_ok());
}

#[test]
fn test_rfc6962_power_of_two_tree() {
    let leaves: Vec<&[u8]> = vec![b"leaf_0", b"leaf_1", b"leaf_2", b"leaf_3"];
    let root = root_hash(&leaves).unwrap();

    // Verify all 4 leaves with their generated inclusion paths
    for (i, leaf) in leaves.iter().enumerate() {
        let proof = generate_audit_path(&leaves, i).unwrap();
        assert_eq!(proof.len(), 2);
        assert!(verify_inclusion(leaf, &proof, &root).is_ok());
    }
}

#[test]
fn test_rfc6962_unbalanced_tree() {
    // 5 leaves (tests split at k = 4)
    let leaves: Vec<&[u8]> = vec![b"a", b"b", b"c", b"d", b"e"];
    let root = root_hash(&leaves).unwrap();

    for (i, leaf) in leaves.iter().enumerate() {
        let proof = generate_audit_path(&leaves, i).unwrap();
        assert!(verify_inclusion(leaf, &proof, &root).is_ok());
    }

    // Tampered leaf fails closed
    let proof_0 = generate_audit_path(&leaves, 0).unwrap();
    assert_eq!(
        verify_inclusion(b"tampered", &proof_0, &root).unwrap_err(),
        MerkleError::VerificationFailed
    );
}

#[test]
fn test_merkle_empty_tree_rejected() {
    assert_eq!(root_hash(&[]).unwrap_err(), MerkleError::EmptyTree);
}
