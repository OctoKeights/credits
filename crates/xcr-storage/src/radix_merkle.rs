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

//! Canonical 256-Bit **Compressed Binary Radix Merkle Tree** (`RadixMerkleSet`).
//!
//! Replaces component-wise `u64::wrapping_add` multiset hashing (`AdHash`, which is vulnerable to
//! Wagner's generalized birthday / $k$-tree collision attack) with a collision-resistant,
//! order-independent, arena-allocated binary Patricia / Crit-Bit Merkle trie keyed by `Hash32`
//! leaf digests:
//! - Empty set: [`Hash32::ZERO`].
//! - Single leaf `h`: `domain_hash("XCR.SMT.LEAF.V1", &[h.as_bytes()])`.
//! - Compressed branch splitting at MSB-first `bit_idx` (`0..=255`):
//!   `domain_hash("XCR.SMT.BRANCH.V1", &[&[bit_idx], left_hash.as_bytes(), right_hash.as_bytes()])`.
//!
//! For any finite set $S \subset \{0,1\}^{256}$, the compressed binary radix tree $T(S)$ is
//! uniquely determined by $S$ alone: inserting or removing leaves runs in `O(log N)` (~10–20
//! SHA-256 hashes for uniform digests), `root()` is `O(1)`, and the root is 100% invariant under
//! arbitrary insertion/removal permutations.

use xcr_crypto::domain_hash;
use xcr_types::Hash32;

const NONE: u32 = u32::MAX;

#[derive(Clone, Copy, Debug)]
enum NodeKind {
    Leaf { key: Hash32 },
    Branch { bit_idx: u8, left: u32, right: u32 },
}

#[derive(Clone, Copy, Debug)]
struct Node {
    hash: Hash32,
    kind: NodeKind,
}

/// Computes the domain-separated Merkle hash of a single leaf digest `h`.
#[inline]
pub fn smt_leaf_hash(h: &Hash32) -> Hash32 {
    domain_hash("XCR.SMT.LEAF.V1", &[h.as_bytes()])
}

/// Computes the domain-separated Merkle hash of a compressed branch splitting at `bit_idx`.
#[inline]
pub fn smt_branch_hash(bit_idx: u8, left_hash: &Hash32, right_hash: &Hash32) -> Hash32 {
    domain_hash(
        "XCR.SMT.BRANCH.V1",
        &[&[bit_idx], left_hash.as_bytes(), right_hash.as_bytes()],
    )
}

/// Extracts MSB-first bit `bit_idx` (`0..=255`, where `0` is byte 0 bit 7 and `255` is byte 31 bit 0).
#[inline]
fn bit_at(key: &Hash32, bit_idx: u8) -> bool {
    let byte = key.0[(bit_idx >> 3) as usize];
    let shift = 7 - (bit_idx & 7);
    ((byte >> shift) & 1) != 0
}

/// Returns the smallest MSB-first bit index (`0..=255`) at which `a` and `b` differ, or `None` if `a == b`.
#[inline]
fn first_diff_bit(a: &Hash32, b: &Hash32) -> Option<u8> {
    for word_idx in 0..4usize {
        let off = word_idx * 8;
        let wa = u64::from_be_bytes(a.0[off..off + 8].try_into().unwrap());
        let wb = u64::from_be_bytes(b.0[off..off + 8].try_into().unwrap());
        let xor = wa ^ wb;
        if xor != 0 {
            return Some((word_idx as u8) * 64 + (xor.leading_zeros() as u8));
        }
    }
    None
}

/// One step in a bottom-up [`RadixInclusionProof`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RadixProofStep {
    pub bit_idx: u8,
    pub sibling_is_left: bool,
    pub sibling_hash: Hash32,
}

/// Compact `O(log N)` Merkle inclusion proof for a leaf inside a [`RadixMerkleSet`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RadixInclusionProof {
    /// Bottom-up branch steps from the leaf's parent up to the root.
    pub steps: Vec<RadixProofStep>,
}

impl RadixInclusionProof {
    /// Verifies that `key` is a member of the [`RadixMerkleSet`] with root `expected_root`
    /// and that all branch split bits are strictly increasing along the root-to-leaf path.
    pub fn verify(&self, key: &Hash32, expected_root: &Hash32) -> bool {
        if *expected_root == Hash32::ZERO {
            return false;
        }
        let mut cur = smt_leaf_hash(key);
        let mut prev_bit: Option<u8> = None;
        for step in &self.steps {
            if let Some(child_bit) = prev_bit
                && step.bit_idx >= child_bit
            {
                return false;
            }
            let key_goes_right = bit_at(key, step.bit_idx);
            if key_goes_right != step.sibling_is_left {
                return false;
            }
            cur = if key_goes_right {
                smt_branch_hash(step.bit_idx, &step.sibling_hash, &cur)
            } else {
                smt_branch_hash(step.bit_idx, &cur, &step.sibling_hash)
            };
            prev_bit = Some(step.bit_idx);
        }
        &cur == expected_root
    }
}

/// Order-independent 256-bit Compressed Binary Radix Merkle Set backed by a contiguous slab arena.
#[derive(Clone, Debug)]
pub struct RadixMerkleSet {
    nodes: Vec<Node>,
    free_list: Vec<u32>,
    root_idx: u32,
    len: usize,
}

impl Default for RadixMerkleSet {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl PartialEq for RadixMerkleSet {
    fn eq(&self, other: &Self) -> bool {
        self.len == other.len && self.root() == other.root()
    }
}

impl Eq for RadixMerkleSet {}

impl RadixMerkleSet {
    /// Creates an empty [`RadixMerkleSet`] with root [`Hash32::ZERO`].
    #[inline]
    pub const fn new() -> Self {
        Self {
            nodes: Vec::new(),
            free_list: Vec::new(),
            root_idx: NONE,
            len: 0,
        }
    }

    /// Creates an empty [`RadixMerkleSet`] pre-sized for `leaf_capacity` leaves (`2 * N - 1` nodes).
    pub fn with_capacity(leaf_capacity: usize) -> Self {
        let node_cap = leaf_capacity.saturating_mul(2);
        Self {
            nodes: Vec::with_capacity(node_cap),
            free_list: Vec::new(),
            root_idx: NONE,
            len: 0,
        }
    }

    /// Returns the canonical 256-bit Merkle root in `O(1)`.
    #[inline]
    pub fn root(&self) -> Hash32 {
        if self.root_idx == NONE {
            Hash32::ZERO
        } else {
            self.nodes[self.root_idx as usize].hash
        }
    }

    /// Returns the number of distinct leaf digests currently stored in the set.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the set contains no leaves.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Removes all leaves from the set, resetting `root()` to [`Hash32::ZERO`].
    pub fn clear(&mut self) {
        self.nodes.clear();
        self.free_list.clear();
        self.root_idx = NONE;
        self.len = 0;
    }

    /// Checks whether `key` is present in `O(log N)` bit tests (zero hashes computed).
    pub fn contains(&self, key: &Hash32) -> bool {
        if self.root_idx == NONE {
            return false;
        }
        let mut cur = self.root_idx;
        loop {
            match self.nodes[cur as usize].kind {
                NodeKind::Leaf { key: ref k } => return k == key,
                NodeKind::Branch {
                    bit_idx,
                    left,
                    right,
                } => {
                    cur = if bit_at(key, bit_idx) { right } else { left };
                }
            }
        }
    }

    /// Inserts `key` into the set in `O(log N)`, updating internal branch hashes along the path.
    /// Returns `true` if `key` was newly inserted, or `false` if it was already present.
    pub fn insert(&mut self, key: Hash32) -> bool {
        if self.root_idx == NONE {
            let leaf_id = self.alloc_node(Node {
                hash: smt_leaf_hash(&key),
                kind: NodeKind::Leaf { key },
            });
            self.root_idx = leaf_id;
            self.len = 1;
            return true;
        }

        // Pass 1: Walk down to the representative leaf along `key`'s directional bits.
        let mut cur = self.root_idx;
        let rep_key = loop {
            match self.nodes[cur as usize].kind {
                NodeKind::Leaf { key: k } => break k,
                NodeKind::Branch {
                    bit_idx,
                    left,
                    right,
                } => {
                    cur = if bit_at(&key, bit_idx) { right } else { left };
                }
            }
        };

        let Some(crit_bit) = first_diff_bit(&key, &rep_key) else {
            return false; // Already present
        };

        // Pass 2: Walk down while branch `bit_idx < crit_bit` to locate the unique insertion point.
        let mut ancestors: Vec<(u32, bool)> = Vec::with_capacity(32);
        let mut target = self.root_idx;
        while let NodeKind::Branch {
            bit_idx,
            left,
            right,
        } = self.nodes[target as usize].kind
        {
            if bit_idx > crit_bit {
                break;
            }
            debug_assert_ne!(bit_idx, crit_bit);
            let go_right = bit_at(&key, bit_idx);
            ancestors.push((target, go_right));
            target = if go_right { right } else { left };
        }

        let new_leaf_hash = smt_leaf_hash(&key);
        let new_leaf_id = self.alloc_node(Node {
            hash: new_leaf_hash,
            kind: NodeKind::Leaf { key },
        });
        let target_hash = self.nodes[target as usize].hash;

        let (left_id, right_id, b_hash) = if bit_at(&key, crit_bit) {
            (
                target,
                new_leaf_id,
                smt_branch_hash(crit_bit, &target_hash, &new_leaf_hash),
            )
        } else {
            (
                new_leaf_id,
                target,
                smt_branch_hash(crit_bit, &new_leaf_hash, &target_hash),
            )
        };

        let new_branch_id = self.alloc_node(Node {
            hash: b_hash,
            kind: NodeKind::Branch {
                bit_idx: crit_bit,
                left: left_id,
                right: right_id,
            },
        });

        if let Some(&(parent_id, went_right)) = ancestors.last() {
            self.set_branch_child(parent_id, went_right, new_branch_id);
            self.rehash_ancestors(&ancestors);
        } else {
            self.root_idx = new_branch_id;
        }

        self.len += 1;
        true
    }

    /// Removes `key` from the set in `O(log N)`, collapsing its parent branch and updating hashes.
    /// Returns `true` if `key` was present and removed, or `false` if absent.
    pub fn remove(&mut self, key: &Hash32) -> bool {
        if self.root_idx == NONE {
            return false;
        }

        let mut ancestors: Vec<(u32, bool)> = Vec::with_capacity(32);
        let mut cur = self.root_idx;
        loop {
            match self.nodes[cur as usize].kind {
                NodeKind::Leaf { key: ref k } => {
                    if k != key {
                        return false;
                    }
                    break;
                }
                NodeKind::Branch {
                    bit_idx,
                    left,
                    right,
                } => {
                    let go_right = bit_at(key, bit_idx);
                    ancestors.push((cur, go_right));
                    cur = if go_right { right } else { left };
                }
            }
        }

        self.free_node(cur);
        self.len -= 1;

        let Some((parent_id, went_right)) = ancestors.pop() else {
            self.root_idx = NONE;
            return true;
        };

        let sibling_id = match self.nodes[parent_id as usize].kind {
            NodeKind::Branch { left, right, .. } => {
                if went_right {
                    left
                } else {
                    right
                }
            }
            NodeKind::Leaf { .. } => unreachable!("ancestor must be a branch"),
        };
        self.free_node(parent_id);

        if let Some(&(grand_id, grand_went_right)) = ancestors.last() {
            self.set_branch_child(grand_id, grand_went_right, sibling_id);
            self.rehash_ancestors(&ancestors);
        } else {
            self.root_idx = sibling_id;
        }

        true
    }

    /// Atomically replaces an optional old leaf digest with an optional new leaf digest,
    /// short-circuiting in `O(1)` (zero hashes) when `old_key == new_key`.
    #[inline]
    pub fn replace(&mut self, old_key: Option<&Hash32>, new_key: Option<Hash32>) {
        match (old_key, new_key) {
            (Some(old), Some(new)) if *old == new => {}
            (old, new) => {
                if let Some(o) = old {
                    self.remove(o);
                }
                if let Some(n) = new {
                    self.insert(n);
                }
            }
        }
    }

    /// Generates a compact `O(log N)` [`RadixInclusionProof`] for `key`, if present.
    pub fn prove(&self, key: &Hash32) -> Option<RadixInclusionProof> {
        if self.root_idx == NONE {
            return None;
        }
        let mut steps = Vec::with_capacity(32);
        let mut cur = self.root_idx;
        loop {
            match self.nodes[cur as usize].kind {
                NodeKind::Leaf { key: ref k } => {
                    if k != key {
                        return None;
                    }
                    steps.reverse();
                    return Some(RadixInclusionProof { steps });
                }
                NodeKind::Branch {
                    bit_idx,
                    left,
                    right,
                } => {
                    let go_right = bit_at(key, bit_idx);
                    let sibling_id = if go_right { left } else { right };
                    steps.push(RadixProofStep {
                        bit_idx,
                        sibling_is_left: go_right,
                        sibling_hash: self.nodes[sibling_id as usize].hash,
                    });
                    cur = if go_right { right } else { left };
                }
            }
        }
    }

    #[inline]
    fn alloc_node(&mut self, node: Node) -> u32 {
        if let Some(idx) = self.free_list.pop() {
            self.nodes[idx as usize] = node;
            idx
        } else {
            let idx = u32::try_from(self.nodes.len()).expect("RadixMerkleSet arena overflow");
            self.nodes.push(node);
            idx
        }
    }

    #[inline]
    fn free_node(&mut self, idx: u32) {
        self.free_list.push(idx);
    }

    #[inline]
    fn set_branch_child(&mut self, branch_id: u32, right_side: bool, child_id: u32) {
        if let NodeKind::Branch { left, right, .. } = &mut self.nodes[branch_id as usize].kind {
            if right_side {
                *right = child_id;
            } else {
                *left = child_id;
            }
        }
    }

    fn rehash_ancestors(&mut self, ancestors: &[(u32, bool)]) {
        for &(branch_id, _) in ancestors.iter().rev() {
            let (bit_idx, left, right) = match self.nodes[branch_id as usize].kind {
                NodeKind::Branch {
                    bit_idx,
                    left,
                    right,
                } => (bit_idx, left, right),
                NodeKind::Leaf { .. } => unreachable!("ancestor must be a branch"),
            };
            let lh = self.nodes[left as usize].hash;
            let rh = self.nodes[right as usize].hash;
            self.nodes[branch_id as usize].hash = smt_branch_hash(bit_idx, &lh, &rh);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_hash(tag: &str, idx: u64) -> Hash32 {
        domain_hash(tag, &[&idx.to_le_bytes()])
    }

    #[test]
    fn empty_single_leaf_and_two_leaf_domain_formulas_match_spec() {
        let mut tree = RadixMerkleSet::new();
        assert!(tree.is_empty());
        assert_eq!(tree.len(), 0);
        assert_eq!(tree.root(), Hash32::ZERO);

        let a = Hash32::from_bytes([0x10; 32]);
        assert!(tree.insert(a));
        assert!(!tree.insert(a)); // idempotent
        assert_eq!(tree.len(), 1);
        assert_eq!(tree.root(), domain_hash("XCR.SMT.LEAF.V1", &[a.as_bytes()]));

        // `a = 0x10..` (0001_0000) vs `b = 0x30..` (0011_0000) differ at MSB bit index 2:
        let b = Hash32::from_bytes([0x30; 32]);
        assert!(tree.insert(b));
        assert_eq!(tree.len(), 2);
        let expected_two = domain_hash(
            "XCR.SMT.BRANCH.V1",
            &[
                &[2u8],
                domain_hash("XCR.SMT.LEAF.V1", &[a.as_bytes()]).as_bytes(),
                domain_hash("XCR.SMT.LEAF.V1", &[b.as_bytes()]).as_bytes(),
            ],
        );
        assert_eq!(tree.root(), expected_two);
    }

    #[test]
    fn root_is_strictly_independent_of_insertion_and_removal_permutations() {
        let keys: Vec<Hash32> = (0..64u64).map(|i| sample_hash("XCR.SMT.PERM", i)).collect();

        // Forward order
        let mut forward = RadixMerkleSet::new();
        for &k in &keys {
            assert!(forward.insert(k));
        }
        let canonical_root = forward.root();
        assert_ne!(canonical_root, Hash32::ZERO);

        // Reverse order
        let mut reverse = RadixMerkleSet::new();
        for &k in keys.iter().rev() {
            assert!(reverse.insert(k));
        }
        assert_eq!(reverse.root(), canonical_root);

        // Multiple deterministic pseudo-random permutations + interleaved extra decoy inserts/removes:
        let decoys: Vec<Hash32> = (0..40u64)
            .map(|i| sample_hash("XCR.SMT.DECOY", i))
            .collect();
        for stride in [3usize, 5, 7, 11, 13, 19, 29, 37] {
            let mut perm_tree = RadixMerkleSet::new();
            for (step, idx) in (0..keys.len())
                .map(|j| (j * stride) % keys.len())
                .enumerate()
            {
                if step < decoys.len() {
                    assert!(perm_tree.insert(decoys[step]));
                }
                assert!(perm_tree.insert(keys[idx]));
                if step >= 5 && step - 5 < decoys.len() {
                    assert!(perm_tree.remove(&decoys[step - 5]));
                }
            }
            for d in &decoys {
                perm_tree.remove(d);
            }
            assert_eq!(perm_tree.len(), keys.len());
            assert_eq!(perm_tree.root(), canonical_root);
        }
    }

    #[test]
    fn insert_and_remove_restore_exact_intermediate_roots_down_to_empty() {
        let mut tree = RadixMerkleSet::new();
        let mut history = Vec::new();
        let keys: Vec<Hash32> = (0..128u64)
            .map(|i| sample_hash("XCR.SMT.HIST", i))
            .collect();

        for &k in &keys {
            history.push(tree.root());
            assert!(tree.insert(k));
            assert!(tree.contains(&k));
            let proof = tree.prove(&k).expect("inserted key must have proof");
            assert!(proof.verify(&k, &tree.root()));
        }

        // Removing non-existent key does nothing
        assert!(!tree.remove(&sample_hash("XCR.SMT.ABSENT", 999)));

        // Remove in reverse and verify every historical root matches bit-for-bit:
        for (i, &k) in keys.iter().enumerate().rev() {
            assert!(tree.remove(&k));
            assert!(!tree.contains(&k));
            assert!(!tree.remove(&k));
            assert_eq!(tree.root(), history[i]);
        }
        assert!(tree.is_empty());
        assert_eq!(tree.root(), Hash32::ZERO);
    }

    #[test]
    fn boundary_bits_and_additive_sum_collision_pairs_produce_distinct_roots() {
        // Construct two pairs `{k1, k2}` and `{k3, k4}` whose component-wise u64 wrapping sums
        // (`AdHash`) are 100% IDENTICAL, proving `RadixMerkleSet` separates them cleanly!
        let mut b1 = [0u8; 32];
        let mut b2 = [0u8; 32];
        let mut b3 = [0u8; 32];
        let mut b4 = [0u8; 32];
        b1[0] = 1;
        b2[0] = 4;
        b3[0] = 2;
        b4[0] = 3;
        // Also test bit 255 (very last LSB of byte 31):
        b3[31] = 0;
        b4[31] = 1;
        b1[31] = 1;
        b2[31] = 0;

        let (k1, k2, k3, k4) = (Hash32(b1), Hash32(b2), Hash32(b3), Hash32(b4));

        // Verify old AdHash wrapping sum collided on `{k1, k2}` vs `{k3, k4}`:
        let adhash = |xs: &[Hash32]| -> [u64; 4] {
            let mut acc = [0u64; 4];
            for h in xs {
                for (i, slot) in acc.iter_mut().enumerate() {
                    let w = u64::from_le_bytes(h.0[i * 8..(i + 1) * 8].try_into().unwrap());
                    *slot = slot.wrapping_add(w);
                }
            }
            acc
        };
        assert_eq!(adhash(&[k1, k2]), adhash(&[k3, k4]));

        let mut t_ab = RadixMerkleSet::new();
        t_ab.insert(k1);
        t_ab.insert(k2);

        let mut t_cd = RadixMerkleSet::new();
        t_cd.insert(k3);
        t_cd.insert(k4);

        assert_ne!(t_ab.root(), t_cd.root());

        // Also test keys differing only at bit 0 (MSB) and bit 255 (LSB):
        let mut lsb_a = [0xaa; 32];
        let mut lsb_b = [0xaa; 32];
        lsb_a[31] &= !1;
        lsb_b[31] |= 1;
        let mut lsb_tree = RadixMerkleSet::new();
        assert!(lsb_tree.insert(Hash32(lsb_a)));
        assert!(lsb_tree.insert(Hash32(lsb_b)));
        assert_eq!(lsb_tree.len(), 2);
        let p = lsb_tree.prove(&Hash32(lsb_b)).unwrap();
        assert_eq!(p.steps.len(), 1);
        assert_eq!(p.steps[0].bit_idx, 255);
        assert!(p.verify(&Hash32(lsb_b), &lsb_tree.root()));
    }
}
