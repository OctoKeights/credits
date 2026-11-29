//! SHA-256 Merkle commitments to rows of evaluations.
//!
//! Hash-based, so a quantum computer only gains Grover/BHT speedups: about 128-bit preimage and
//! 85-bit collision resistance against a quantum attacker.

use xcr_crypto::domain_hash;
use xcr_types::Hash32;

const LEAF_TAG: &str = "XCR.STARK.MERKLE.LEAF.V1";
const NODE_TAG: &str = "XCR.STARK.MERKLE.NODE.V1";

pub fn hash_leaf(bytes: &[u8]) -> Hash32 {
    domain_hash(LEAF_TAG, &[bytes])
}

fn hash_node(left: &Hash32, right: &Hash32) -> Hash32 {
    domain_hash(NODE_TAG, &[left.as_bytes(), right.as_bytes()])
}

/// A complete binary tree over a power-of-two number of leaves.
pub struct MerkleTree {
    /// `layers[0]` holds the leaf hashes, the last layer the root.
    layers: Vec<Vec<Hash32>>,
}

impl MerkleTree {
    pub fn new(leaves: Vec<Hash32>) -> Self {
        assert!(
            leaves.len().is_power_of_two(),
            "leaf count must be a power of two"
        );
        let mut layers = vec![leaves];
        while layers.last().unwrap().len() > 1 {
            let prev = layers.last().unwrap();
            let next = prev.chunks(2).map(|p| hash_node(&p[0], &p[1])).collect();
            layers.push(next);
        }
        Self { layers }
    }

    pub fn root(&self) -> Hash32 {
        self.layers.last().unwrap()[0]
    }

    /// The sibling hashes from leaf `index` up to (not including) the root.
    pub fn prove(&self, mut index: usize) -> Vec<Hash32> {
        let mut path = Vec::with_capacity(self.layers.len() - 1);
        for layer in &self.layers[..self.layers.len() - 1] {
            path.push(layer[index ^ 1]);
            index >>= 1;
        }
        path
    }
}

/// Checks that `leaf_bytes` is leaf `index` of a tree of depth `path.len()` with this root.
pub fn verify_path(root: &Hash32, mut index: usize, leaf_bytes: &[u8], path: &[Hash32]) -> bool {
    if path.len() >= usize::BITS as usize || index >> path.len() != 0 {
        return false;
    }
    let mut acc = hash_leaf(leaf_bytes);
    for sibling in path {
        acc = if index & 1 == 0 {
            hash_node(&acc, sibling)
        } else {
            hash_node(sibling, &acc)
        };
        index >>= 1;
    }
    acc == *root
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_verify_only_for_their_leaf() {
        let leaves: Vec<Vec<u8>> = (0..8u8).map(|i| vec![i; 5]).collect();
        let tree = MerkleTree::new(leaves.iter().map(|l| hash_leaf(l)).collect());
        for (i, leaf) in leaves.iter().enumerate() {
            let path = tree.prove(i);
            assert_eq!(path.len(), 3);
            assert!(verify_path(&tree.root(), i, leaf, &path));
            assert!(!verify_path(&tree.root(), i ^ 1, leaf, &path));
            assert!(!verify_path(&tree.root(), i, &[9; 5], &path));
            assert!(!verify_path(&tree.root(), i + 8, leaf, &path));
        }
    }
}
