//! # mg-merkle
//!
//! Strict RFC 6962 / RFC 9162 Merkle Tree implementations.
//! Provides domain-separated leaf hashing (`0x00 || leaf`), node hashing (`0x01 || left || right`),
//! deterministic tree computation, and verifiable audit path inclusion proofs.

#![forbid(unsafe_code)]

use core::fmt;
use sha2::{Digest, Sha256};

pub const LEAF_PREFIX: u8 = 0x00;
pub const NODE_PREFIX: u8 = 0x01;
pub const HASH_SIZE: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MerkleError {
    EmptyTree,
    IndexOutOfBounds(usize, usize),
    InvalidProofLength,
    VerificationFailed,
}

impl fmt::Display for MerkleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyTree => write!(f, "Cannot generate proof or root for empty Merkle tree"),
            Self::IndexOutOfBounds(idx, size) => write!(f, "Leaf index {idx} out of bounds for tree of size {size}"),
            Self::InvalidProofLength => write!(f, "Merkle inclusion proof has invalid length"),
            Self::VerificationFailed => write!(f, "Merkle inclusion proof verification failed"),
        }
    }
}

impl std::error::Error for MerkleError {}

/// Calculate RFC 6962 leaf hash: `SHA-256(0x00 || data)`
pub fn hash_leaf(data: &[u8]) -> [u8; HASH_SIZE] {
    let mut hasher = Sha256::new();
    hasher.update([LEAF_PREFIX]);
    hasher.update(data);
    hasher.finalize().into()
}

/// Calculate RFC 6962 intermediate node hash: `SHA-256(0x01 || left || right)`
pub fn hash_children(left: &[u8; HASH_SIZE], right: &[u8; HASH_SIZE]) -> [u8; HASH_SIZE] {
    let mut hasher = Sha256::new();
    hasher.update([NODE_PREFIX]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// Compute the Merkle tree root hash from a slice of leaf data blocks according to RFC 6962.
pub fn root_hash(leaves: &[&[u8]]) -> Result<[u8; HASH_SIZE], MerkleError> {
    if leaves.is_empty() {
        return Err(MerkleError::EmptyTree);
    }
    let leaf_hashes: Vec<[u8; HASH_SIZE]> = leaves.iter().map(|l| hash_leaf(l)).collect();
    Ok(compute_subroot(&leaf_hashes))
}

/// Internal recursive helper to calculate subroot for slice of leaf hashes.
fn compute_subroot(hashes: &[[u8; HASH_SIZE]]) -> [u8; HASH_SIZE] {
    let n = hashes.len();
    if n == 1 {
        return hashes[0];
    }
    let k = largest_power_of_two_less_than(n);
    let left = compute_subroot(&hashes[..k]);
    let right = compute_subroot(&hashes[k..]);
    hash_children(&left, &right)
}

/// Largest power of two less than n (for binary splits in RFC 6962).
pub fn largest_power_of_two_less_than(n: usize) -> usize {
    if n <= 1 {
        return 0;
    }
    1 << (usize::BITS - 1 - (n - 1).leading_zeros())
}

/// Audit path element: (sibling_hash, is_left_sibling)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditStep {
    pub sibling_hash: [u8; HASH_SIZE],
    pub is_left: bool,
}

/// Generate an RFC 6962 audit path (inclusion proof) for leaf at `leaf_index` in tree of `leaves`.
pub fn generate_audit_path(leaves: &[&[u8]], leaf_index: usize) -> Result<Vec<AuditStep>, MerkleError> {
    let n = leaves.len();
    if n == 0 {
        return Err(MerkleError::EmptyTree);
    }
    if leaf_index >= n {
        return Err(MerkleError::IndexOutOfBounds(leaf_index, n));
    }
    let leaf_hashes: Vec<[u8; HASH_SIZE]> = leaves.iter().map(|l| hash_leaf(l)).collect();
    let mut path = Vec::new();
    path_subroot(&leaf_hashes, leaf_index, &mut path);
    Ok(path)
}

fn path_subroot(hashes: &[[u8; HASH_SIZE]], m: usize, path: &mut Vec<AuditStep>) {
    let n = hashes.len();
    if n <= 1 {
        return;
    }
    let k = largest_power_of_two_less_than(n);
    if m < k {
        path_subroot(&hashes[..k], m, path);
        let right_hash = compute_subroot(&hashes[k..]);
        path.push(AuditStep {
            sibling_hash: right_hash,
            is_left: false,
        });
    } else {
        path_subroot(&hashes[k..], m - k, path);
        let left_hash = compute_subroot(&hashes[..k]);
        path.push(AuditStep {
            sibling_hash: left_hash,
            is_left: true,
        });
    }
}

/// Verify that `leaf_data` is part of tree rooted at `expected_root` using `audit_path`.
pub fn verify_inclusion(
    leaf_data: &[u8],
    audit_path: &[AuditStep],
    expected_root: &[u8; HASH_SIZE],
) -> Result<(), MerkleError> {
    let mut current = hash_leaf(leaf_data);
    for step in audit_path {
        if step.is_left {
            current = hash_children(&step.sibling_hash, &current);
        } else {
            current = hash_children(&current, &step.sibling_hash);
        }
    }
    if &current == expected_root {
        Ok(())
    } else {
        Err(MerkleError::VerificationFailed)
    }
}
