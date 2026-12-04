// ============================================================================================== //
//                          ..::-----::..                                                         //
//                    ..::--=============--::..                     CREDITS (XCR)                 //
//              ..::--=========================--::..               ----------------------------- //
//        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  //
//  ..::--==================-------------==================--::..                                 //
// :==================-------------------------==================:  INTEGRITY                     //
// :==============---------------------------------==============:  INNOVATION                    //
// :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           //
// :=========--------###---------------------###--------=========:                                //
// :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      //
// :=========--------#####-----------------#####--------=========:  Apache-2.0                    //
// :=================#####=================#####=================:  Copyright (c) 2026 Credits    //
// :---------======###############################======---------:                                //
// :---------======###############################======---------:  ----------------------------- //
// :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci //
// :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy //
//  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe //
//  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs //
//  :----------=============######+######=============----------:   xgdo xgfu                     //
//   :----------=============###########=============----------:    ----------------------------- //
//    :----------=============#########=============----------:                                   //
//     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  //
//      :-----------============#####============-----------:                                     //
//        :-----------===========###===========-----------:                                       //
//         :------------==========#==========------------:                                        //
//           :-------------===============-------------:                                          //
//             ::---------------=====---------------::                                            //
//                ::-------------------------------::                                             //
//                   ::-------------------------::                                                //
//                       :::---------------:::                                                    //
//                            :::::::::::                                                         //
// ============================================================================================== //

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

    /// One proof for several leaves (`indices` sorted and distinct): the sibling hashes not
    /// computable from the opened leaves themselves, level by level, left to right.
    pub fn prove_batch(&self, indices: &[usize]) -> Vec<Hash32> {
        let mut proof = Vec::new();
        let mut level: Vec<usize> = indices.to_vec();
        for layer in &self.layers[..self.layers.len() - 1] {
            let mut next = Vec::with_capacity(level.len());
            let mut i = 0;
            while i < level.len() {
                let idx = level[i];
                if idx & 1 == 0 && level.get(i + 1) == Some(&(idx + 1)) {
                    i += 2;
                } else {
                    proof.push(layer[idx ^ 1]);
                    i += 1;
                }
                next.push(idx >> 1);
            }
            level = next;
        }
        proof
    }
}

/// Checks a [`MerkleTree::prove_batch`] proof: `leaves` are `(index, leaf bytes)` sorted by
/// distinct index, in a tree of the given depth.
pub fn verify_batch(
    root: &Hash32,
    depth: usize,
    leaves: &[(usize, &[u8])],
    proof: &[Hash32],
) -> bool {
    if depth >= usize::BITS as usize
        || leaves.is_empty()
        || !leaves.windows(2).all(|w| w[0].0 < w[1].0)
        || leaves.last().unwrap().0 >> depth != 0
    {
        return false;
    }
    let mut level: Vec<(usize, Hash32)> = leaves.iter().map(|(i, b)| (*i, hash_leaf(b))).collect();
    let mut siblings = proof.iter();
    for _ in 0..depth {
        let mut next = Vec::with_capacity(level.len());
        let mut i = 0;
        while i < level.len() {
            let (idx, h) = level[i];
            let parent = if idx & 1 == 0 {
                match level.get(i + 1) {
                    Some(&(j, right)) if j == idx + 1 => {
                        i += 1;
                        hash_node(&h, &right)
                    }
                    _ => match siblings.next() {
                        Some(s) => hash_node(&h, s),
                        None => return false,
                    },
                }
            } else {
                match siblings.next() {
                    Some(s) => hash_node(s, &h),
                    None => return false,
                }
            };
            i += 1;
            next.push((idx >> 1, parent));
        }
        level = next;
    }
    siblings.next().is_none() && level.len() == 1 && level[0].1 == *root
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
        for set in [
            vec![0usize],
            vec![1, 2],
            vec![0, 1, 6, 7],
            vec![3, 4, 5],
            (0..8).collect(),
        ] {
            let proof = tree.prove_batch(&set);
            let opened: Vec<(usize, &[u8])> = set.iter().map(|&i| (i, &leaves[i][..])).collect();
            assert!(verify_batch(&tree.root(), 3, &opened, &proof));
            // Shared siblings are sent once: 8 leaves need no siblings at all.
            if set.len() == 8 {
                assert!(proof.is_empty());
            }
            let mut wrong = opened.clone();
            wrong[0].1 = &[9; 5];
            assert!(!verify_batch(&tree.root(), 3, &wrong, &proof));
            if !proof.is_empty() {
                assert!(!verify_batch(&tree.root(), 3, &opened, &proof[1..]));
            }
            let mut longer = proof.clone();
            longer.push(tree.root());
            assert!(!verify_batch(&tree.root(), 3, &opened, &longer));
        }
    }
}
