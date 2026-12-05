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

//! **Post-Lattice Pure-Hash Stateless Signature Escape Hatch (`ForsStateless`) & Decoupled Key Rotation**
//! (`docs/LONG_TERM_SUSTAINABILITY.md` #4).
//!
//! Provides two century-scale cryptographic survival primitives built strictly from `SHA-256` and
//! `SHAKE256` (zero elliptic curves, zero lattices, zero mutable leaf counters):
//! 1. **[`ForsStatelessKeypair`] (`FORS-SHA256-32x8`):** `K = 32` independent height-8 (`256`-leaf)
//!    Merkle preimage trees (`8,192` leaves hashed under a per-key `pub_seed`). Signing hashes
//!    `(pk_root || pub_seed || message)` via `SHAKE256` into 32 leaf indices (`0..256`), revealing
//!    one 32-byte preimage + 8 Merkle siblings per tree (`9,248` bytes total). Security rests
//!    **exclusively on SHA-256 / SHAKE256 preimage & second-preimage resistance**, surviving even a
//!    hypothetical algebraic break of both Curve25519 and Module-LWE (`ML-DSA-65`).
//! 2. **[`KeyRotationCert`]:** Cryptographically rotates an account's active spending [`PublicKey`]
//!    in-place (`generation = 1, 2, ...`) without changing its permanent `address:` [`Address`],
//!    verified by dual signatures from both the outgoing key (or pre-committed `ForsStateless`
//!    escape root) and the incoming key (preventing accidental rotation to an unowned address).

use xcr_types::{Address, ChainDomain, EpochId, Hash32};

use crate::{
    PublicKey, Shake256, Signature, chain_domain_hash, ct_eq_slice, domain_hash, zeroize_bytes,
};

/// Number of independent binary preimage trees in `ForsStateless` (`32`).
pub const FORS_TREES: usize = 32;
/// Height of each binary preimage tree (`8` -> `256` leaves per tree).
pub const FORS_TREE_HEIGHT: usize = 8;
/// Leaves per tree (`2^8 = 256`).
pub const FORS_LEAVES_PER_TREE: usize = 1 << FORS_TREE_HEIGHT;
/// Encoded byte length of a [`ForsStatelessSignature`]:
/// `32B pub_seed + 32 * (32B leaf_secret + 8 * 32B auth_path) = 9,248 bytes`.
pub const FORS_SIGNATURE_BYTES: usize = 32 + FORS_TREES * (32 + FORS_TREE_HEIGHT * 32);

const FORS_PUB_SEED_DOMAIN: &str = "XCR.FORS.PUB_SEED.V1";
const FORS_SK_LEAF_DOMAIN: &str = "XCR.FORS.SK_LEAF.V1";
const FORS_LEAF_HASH_DOMAIN: &str = "XCR.FORS.LEAF.V1";
const FORS_NODE_HASH_DOMAIN: &str = "XCR.FORS.NODE.V1";
const FORS_ROOT_HASH_DOMAIN: &str = "XCR.FORS.ROOT.V1";
const FORS_MSG_INDEX_DOMAIN: &[u8] = b"XCR.FORS.MSG_INDEX.V1";
const KEY_ROTATION_DOMAIN: &str = "XCR.ACCOUNT.KEY_ROTATION.V2";

#[inline]
fn fors_secret_leaf(sk_seed: &[u8; 32], pub_seed: &[u8; 32], tree: u8, leaf_idx: u8) -> [u8; 32] {
    domain_hash(FORS_SK_LEAF_DOMAIN, &[sk_seed, pub_seed, &[tree, leaf_idx]]).0
}

#[inline]
fn fors_leaf_node(pub_seed: &[u8; 32], tree: u8, leaf_idx: u8, secret_leaf: &[u8; 32]) -> Hash32 {
    domain_hash(
        FORS_LEAF_HASH_DOMAIN,
        &[pub_seed, &[tree, leaf_idx], secret_leaf],
    )
}

#[inline]
fn fors_branch_node(
    pub_seed: &[u8; 32],
    tree: u8,
    level: u8,
    left: &Hash32,
    right: &Hash32,
) -> Hash32 {
    domain_hash(
        FORS_NODE_HASH_DOMAIN,
        &[pub_seed, &[tree, level], left.as_bytes(), right.as_bytes()],
    )
}

fn fors_message_indices(pk_root: &Hash32, pub_seed: &[u8; 32], message: &[u8]) -> [u8; FORS_TREES] {
    let mut xof = Shake256::new();
    xof.update(&(FORS_MSG_INDEX_DOMAIN.len() as u32).to_le_bytes());
    xof.update(FORS_MSG_INDEX_DOMAIN);
    xof.update(pk_root.as_bytes());
    xof.update(pub_seed);
    xof.update(&(message.len() as u64).to_le_bytes());
    xof.update(message);
    let mut reader = xof.finalize_xof();
    let mut indices = [0u8; FORS_TREES];
    reader.squeeze(&mut indices);
    indices
}

/// Compact 32-byte commitment to a pure-hash `ForsStateless` public key (`pk_root`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForsStatelessPublicKey {
    pub root: Hash32,
}

/// Pure-hash `FORS-SHA256-32x8` signature (`9,248` bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForsStatelessSignature {
    pub pub_seed: [u8; 32],
    pub trees: Vec<([u8; 32], [Hash32; FORS_TREE_HEIGHT])>,
}

impl ForsStatelessSignature {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(FORS_SIGNATURE_BYTES);
        out.extend_from_slice(&self.pub_seed);
        for (sk_leaf, path) in &self.trees {
            out.extend_from_slice(sk_leaf);
            for sib in path {
                out.extend_from_slice(sib.as_bytes());
            }
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != FORS_SIGNATURE_BYTES {
            return None;
        }
        let mut pub_seed = [0u8; 32];
        pub_seed.copy_from_slice(&bytes[..32]);
        let mut pos = 32usize;
        let mut trees = Vec::with_capacity(FORS_TREES);
        for _ in 0..FORS_TREES {
            let mut sk_leaf = [0u8; 32];
            sk_leaf.copy_from_slice(&bytes[pos..pos + 32]);
            pos += 32;
            let mut path = [Hash32::ZERO; FORS_TREE_HEIGHT];
            for sib in &mut path {
                *sib = Hash32::from_bytes(bytes[pos..pos + 32].try_into().ok()?);
                pos += 32;
            }
            trees.push((sk_leaf, path));
        }
        Some(Self { pub_seed, trees })
    }
}

/// Pure-hash post-lattice escape-hatch keypair (`FORS-SHA256-32x8`).
#[derive(Clone)]
pub struct ForsStatelessKeypair {
    sk_seed: [u8; 32],
    pub_seed: [u8; 32],
    /// Cached 9 levels (`256 -> 128 -> ... -> 1`) for each of the 32 trees so signing is `< 50 µs`.
    tree_levels: Vec<Vec<Vec<Hash32>>>,
    public: ForsStatelessPublicKey,
}

impl Drop for ForsStatelessKeypair {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.sk_seed);
    }
}

impl ForsStatelessKeypair {
    pub fn from_seed(master_seed: [u8; 32]) -> Self {
        let pub_seed = domain_hash(FORS_PUB_SEED_DOMAIN, &[&master_seed]).0;
        let mut tree_levels = Vec::with_capacity(FORS_TREES);
        let mut root_bytes = Vec::with_capacity(32 + FORS_TREES * 32);
        root_bytes.extend_from_slice(&pub_seed);

        for t in 0..FORS_TREES {
            let mut lvl0 = Vec::with_capacity(FORS_LEAVES_PER_TREE);
            for idx in 0..FORS_LEAVES_PER_TREE {
                let mut sk_leaf = fors_secret_leaf(&master_seed, &pub_seed, t as u8, idx as u8);
                let leaf_h = fors_leaf_node(&pub_seed, t as u8, idx as u8, &sk_leaf);
                zeroize_bytes(&mut sk_leaf);
                lvl0.push(leaf_h);
            }
            let mut levels = Vec::with_capacity(FORS_TREE_HEIGHT + 1);
            levels.push(lvl0);
            for h in 0..FORS_TREE_HEIGHT {
                let prev = levels.last().unwrap();
                let mut next = Vec::with_capacity(prev.len() / 2);
                for pair in prev.as_chunks::<2>().0 {
                    next.push(fors_branch_node(
                        &pub_seed, t as u8, h as u8, &pair[0], &pair[1],
                    ));
                }
                levels.push(next);
            }
            root_bytes.extend_from_slice(levels[FORS_TREE_HEIGHT][0].as_bytes());
            tree_levels.push(levels);
        }

        let root = domain_hash(FORS_ROOT_HASH_DOMAIN, &[&root_bytes]);
        Self {
            sk_seed: master_seed,
            pub_seed,
            tree_levels,
            public: ForsStatelessPublicKey { root },
        }
    }

    #[inline]
    pub const fn public_key(&self) -> ForsStatelessPublicKey {
        self.public
    }

    pub fn sign(&self, message: &[u8]) -> ForsStatelessSignature {
        let indices = fors_message_indices(&self.public.root, &self.pub_seed, message);
        let mut trees = Vec::with_capacity(FORS_TREES);
        for (t, &leaf_idx) in indices.iter().enumerate() {
            let sk_leaf = fors_secret_leaf(&self.sk_seed, &self.pub_seed, t as u8, leaf_idx);
            let mut path = [Hash32::ZERO; FORS_TREE_HEIGHT];
            let mut idx = leaf_idx as usize;
            for (h, sib_slot) in path.iter_mut().enumerate() {
                *sib_slot = self.tree_levels[t][h][idx ^ 1];
                idx >>= 1;
            }
            trees.push((sk_leaf, path));
        }
        ForsStatelessSignature {
            pub_seed: self.pub_seed,
            trees,
        }
    }
}

impl ForsStatelessPublicKey {
    pub fn verify(&self, message: &[u8], sig: &ForsStatelessSignature) -> bool {
        if sig.trees.len() != FORS_TREES {
            return false;
        }
        let indices = fors_message_indices(&self.root, &sig.pub_seed, message);
        let mut root_bytes = Vec::with_capacity(32 + FORS_TREES * 32);
        root_bytes.extend_from_slice(&sig.pub_seed);

        for (t, ((sk_leaf, path), &leaf_idx)) in sig.trees.iter().zip(indices.iter()).enumerate() {
            let mut cur = fors_leaf_node(&sig.pub_seed, t as u8, leaf_idx, sk_leaf);
            let mut idx = leaf_idx as usize;
            for (h, sib) in path.iter().enumerate() {
                cur = if (idx & 1) == 0 {
                    fors_branch_node(&sig.pub_seed, t as u8, h as u8, &cur, sib)
                } else {
                    fors_branch_node(&sig.pub_seed, t as u8, h as u8, sib, &cur)
                };
                idx >>= 1;
            }
            root_bytes.extend_from_slice(cur.as_bytes());
        }
        let expected = domain_hash(FORS_ROOT_HASH_DOMAIN, &[&root_bytes]);
        ct_eq_slice(expected.as_bytes(), self.root.as_bytes())
    }
}

/// Authorisation mode of a [`KeyRotationCert`]: signed either by the account's outgoing spending
/// key (routine rotation) or by a pre-committed post-lattice [`ForsStatelessPublicKey`] escape root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RotationAuth {
    OutgoingSpendKey(Signature),
    PostLatticeEscape {
        escape_pubkey: ForsStatelessPublicKey,
        escape_sig: ForsStatelessSignature,
    },
}

/// Decoupled in-place account key-rotation certificate (`docs/LONG_TERM_SUSTAINABILITY.md` #4):
/// rotates `account` (`address:...`) to `new_pubkey` at `generation` without changing `account`'s
/// address, requiring proof of possession from `new_pubkey` plus authorisation from either the
/// outgoing spend key or a pre-registered `ForsStateless` post-lattice escape root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRotationCert {
    pub account: Address,
    pub generation: u32,
    pub previous_pubkey: PublicKey,
    pub new_pubkey: PublicKey,
    pub effective_epoch: EpochId,
    pub auth: RotationAuth,
    pub new_key_pop_sig: Signature,
}

impl KeyRotationCert {
    /// What both keys sign: this rotation on the network `chain`.
    pub fn signing_digest(
        chain: &ChainDomain,
        account: &Address,
        generation: u32,
        previous_pubkey: &PublicKey,
        new_pubkey: &PublicKey,
        effective_epoch: EpochId,
    ) -> Hash32 {
        chain_domain_hash(
            KEY_ROTATION_DOMAIN,
            chain,
            &[
                account.as_bytes(),
                &generation.to_le_bytes(),
                &[previous_pubkey.scheme as u8],
                previous_pubkey.merkle_root.as_bytes(),
                &[new_pubkey.scheme as u8],
                new_pubkey.merkle_root.as_bytes(),
                &effective_epoch.0.to_le_bytes(),
            ],
        )
    }

    /// Verifies monotonic `generation == expected_generation`, `previous_pubkey == current_pubkey`,
    /// distinct `new_pubkey`, proof-of-possession by `new_pubkey`, and authorisation by either
    /// `current_pubkey` or `registered_escape_root`.
    pub fn verify(
        &self,
        chain: &ChainDomain,
        expected_generation: u32,
        current_pubkey: &PublicKey,
        registered_escape_root: Option<&Hash32>,
    ) -> bool {
        if self.generation == 0
            || self.generation != expected_generation
            || &self.previous_pubkey != current_pubkey
            || self.new_pubkey == self.previous_pubkey
        {
            return false;
        }
        let digest = Self::signing_digest(
            chain,
            &self.account,
            self.generation,
            &self.previous_pubkey,
            &self.new_pubkey,
            self.effective_epoch,
        );
        if !self
            .new_pubkey
            .verify(digest.as_bytes(), &self.new_key_pop_sig)
        {
            return false;
        }
        match &self.auth {
            RotationAuth::OutgoingSpendKey(sig) => current_pubkey.verify(digest.as_bytes(), sig),
            RotationAuth::PostLatticeEscape {
                escape_pubkey,
                escape_sig,
            } => {
                registered_escape_root
                    .is_some_and(|r| ct_eq_slice(r.as_bytes(), escape_pubkey.root.as_bytes()))
                    && escape_pubkey.verify(digest.as_bytes(), escape_sig)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Keypair, SignatureScheme};

    #[test]
    fn fors_pure_hash_stateless_signature_and_post_lattice_key_rotation_verify() {
        let escape_kp = ForsStatelessKeypair::from_seed([0x42; 32]);
        let pk = escape_kp.public_key();
        let sig = escape_kp.sign(b"century-escape-payload");
        let encoded = sig.to_bytes();
        assert_eq!(encoded.len(), FORS_SIGNATURE_BYTES);
        let decoded = ForsStatelessSignature::from_bytes(&encoded).unwrap();
        assert!(pk.verify(b"century-escape-payload", &decoded));
        assert!(!pk.verify(b"tampered-payload", &decoded));

        // Decoupled key rotation preserves `account` Address across key/algorithm generations:
        let mut old_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x11; 32]);
        let mut new_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x22; 32]);
        let permanent_addr = old_kp.address();

        let digest1 = KeyRotationCert::signing_digest(
            &crate::TEST_CHAIN,
            &permanent_addr,
            1,
            &old_kp.public_key(),
            &new_kp.public_key(),
            EpochId(100),
        );
        let cert_routine = KeyRotationCert {
            account: permanent_addr,
            generation: 1,
            previous_pubkey: old_kp.public_key(),
            new_pubkey: new_kp.public_key(),
            effective_epoch: EpochId(100),
            auth: RotationAuth::OutgoingSpendKey(
                old_kp
                    .sign_publishing_key_bundle(digest1.as_bytes())
                    .unwrap(),
            ),
            new_key_pop_sig: new_kp
                .sign_publishing_key_bundle(digest1.as_bytes())
                .unwrap(),
        };
        assert!(cert_routine.verify(&crate::TEST_CHAIN, 1, &old_kp.public_key(), None));

        // Post-lattice escape rotation (`generation = 2`) using `ForsStateless` root alone:
        let mut third_kp =
            Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x33; 32]);
        let digest2 = KeyRotationCert::signing_digest(
            &crate::TEST_CHAIN,
            &permanent_addr,
            2,
            &new_kp.public_key(),
            &third_kp.public_key(),
            EpochId(500_000),
        );
        let cert_escape = KeyRotationCert {
            account: permanent_addr,
            generation: 2,
            previous_pubkey: new_kp.public_key(),
            new_pubkey: third_kp.public_key(),
            effective_epoch: EpochId(500_000),
            auth: RotationAuth::PostLatticeEscape {
                escape_pubkey: pk,
                escape_sig: escape_kp.sign(digest2.as_bytes()),
            },
            new_key_pop_sig: third_kp
                .sign_publishing_key_bundle(digest2.as_bytes())
                .unwrap(),
        };
        assert!(cert_escape.verify(&crate::TEST_CHAIN, 2, &new_kp.public_key(), Some(&pk.root)));
        // Wrong escape root must fail:
        assert!(!cert_escape.verify(
            &crate::TEST_CHAIN,
            2,
            &new_kp.public_key(),
            Some(&Hash32::from_bytes([9; 32]))
        ));
    }
}
