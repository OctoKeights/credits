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

//! **Zero-knowledge Proof of Innocence for pool payments** (`docs/ZK_COMPLIANCE.md` §4).
//!
//! A [`PoolInnocence`] travels with a shielded-pool payment from the payer's wallet to the
//! recipient. It holds one [`CleanOriginProof`] per note the transaction spends. Each proof shows,
//! in zero knowledge, that the note is a leaf of a published clean-deposit set (the
//! `association_root`) and that its pool spend nullifier is the transaction's nullifier, and it
//! is bound to the transaction by `tx_binding = PoolTx::tx_id`.
//!
//! What the recipient checks ([`verify_pool_innocence`]):
//! - the transaction spends at least one note, and there is exactly one proof per nullifier, in
//!   order, each naming that nullifier: a proof about another note vouches for nothing here;
//! - every proof's `tx_binding` is this transaction's id: a proof made for another transaction
//!   is refused;
//! - every proof's root is one the recipient accepts;
//! - the transaction's own spend proof verifies (so its nullifiers really open notes in the
//!   pool), and every clean-origin proof verifies.
//!
//! A note's nullifier can be spent once, so one clean note vouches for one payment. The
//! recipient also needs the network to accept this very transaction (see the wallet's
//! `accept_pool_payment`), or a payer could show this transaction and settle another one.
//!
//! The recipient learns the clean-set root, the nullifiers (already public in the transaction),
//! an exclusion nullifier per input and the STARK proofs. It learns no Merkle path, leaf, leaf
//! position, note commitment, value or owner.

use core::fmt;
use std::collections::BTreeMap;

use xcr_crypto::domain_hash;
use xcr_types::ChainDomain;

use crate::clean_origin::{
    CleanOriginProof, CleanOriginStatement, CleanOriginWitness, prove_clean_origin,
    verify_clean_origin,
};
use crate::pool::{NoteTree, digest_bytes, digest_from_bytes, nullifier};
use crate::pool_air::SpendInput;
use crate::pool_tx::PoolTx;
use crate::proof::MAX_PROOF_BYTES;
use crate::rpo::Digest;
use crate::{StarkError, VerifyError};

/// Wire tag and version of an encoded [`PoolInnocence`].
const MAGIC: [u8; 4] = *b"XPI2";
/// A pool transaction spends at most two notes.
pub const MAX_POI_INPUTS: usize = 2;
/// Largest encoded [`PoolInnocence`].
pub const MAX_POI_BYTES: usize =
    MAGIC.len() + 1 + MAX_POI_INPUTS * (CleanOriginStatement::WIRE_BYTES + 4 + 1 + MAX_PROOF_BYTES);

/// A published clean-deposit set: note commitments in leaf order, as an RPO Merkle tree of the
/// same shape as the pool's note tree. Its wire form is the leaves, 32 bytes each.
#[derive(Clone)]
pub struct CleanSet {
    tree: NoteTree,
    leaves: BTreeMap<[u8; 32], u32>,
}

impl CleanSet {
    pub fn from_leaves(leaves: &[Digest]) -> Self {
        let mut tree = NoteTree::new();
        let mut index = BTreeMap::new();
        for leaf in leaves {
            let pos = tree.append(*leaf);
            index.entry(digest_bytes(leaf)).or_insert(pos);
        }
        Self {
            tree,
            leaves: index,
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let (chunks, rest) = bytes.as_chunks::<32>();
        if !rest.is_empty() || chunks.len() > u32::MAX as usize {
            return None;
        }
        let leaves = chunks
            .iter()
            .map(|c| digest_from_bytes(c))
            .collect::<Option<Vec<_>>>()?;
        Some(Self::from_leaves(&leaves))
    }

    pub fn root(&self) -> Digest {
        self.tree.root()
    }

    /// Where `cm` sits in the set, if it is clean.
    pub fn leaf(&self, cm: &Digest) -> Option<CleanLeaf> {
        let position = *self.leaves.get(&digest_bytes(cm))?;
        Some(CleanLeaf {
            position,
            siblings: self.tree.path(position)?,
        })
    }
}

/// Where one spent note sits in the clean-deposit set: its leaf position and Merkle siblings.
/// The wallet keeps these; they never leave it.
#[derive(Clone, Debug)]
pub struct CleanLeaf {
    pub position: u32,
    pub siblings: Vec<Digest>,
}

/// The Proof of Innocence for one pool transaction: one clean-origin proof per spent note, in
/// the order of the transaction's nullifiers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolInnocence {
    pub proofs: Vec<(CleanOriginStatement, CleanOriginProof)>,
}

impl PoolInnocence {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&MAGIC);
        out.push(self.proofs.len() as u8);
        for (st, pf) in &self.proofs {
            let pf = pf.to_bytes();
            out.extend_from_slice(&st.to_bytes());
            out.extend_from_slice(&(pf.len() as u32).to_le_bytes());
            out.extend_from_slice(&pf);
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_POI_BYTES || bytes.get(..MAGIC.len())? != MAGIC {
            return None;
        }
        let n = *bytes.get(MAGIC.len())? as usize;
        if !(1..=MAX_POI_INPUTS).contains(&n) {
            return None;
        }
        let mut pos = MAGIC.len() + 1;
        let mut take = |len: usize| -> Option<&[u8]> {
            let s = bytes.get(pos..pos.checked_add(len)?)?;
            pos += len;
            Some(s)
        };
        let mut proofs = Vec::with_capacity(n);
        for _ in 0..n {
            let st = CleanOriginStatement::from_bytes(take(CleanOriginStatement::WIRE_BYTES)?)?;
            let len = u32::from_le_bytes(take(4)?.try_into().ok()?) as usize;
            let pf = CleanOriginProof::from_bytes(take(len)?)?;
            proofs.push((st, pf));
        }
        (pos == bytes.len()).then_some(Self { proofs })
    }

    /// The clean-deposit set the proofs are against, if they all name the same one.
    pub fn association_root(&self) -> Option<Digest> {
        let first = self.proofs.first()?.0.association_root;
        self.proofs
            .iter()
            .all(|(st, _)| st.association_root == first)
            .then_some(first)
    }
}

/// Why a recipient refuses a Proof of Innocence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InnocenceError {
    /// The transaction spends no pool note (a deposit's source is a public Pocket).
    NoShieldedInputs,
    /// There is not exactly one proof per spent note.
    WrongProofCount,
    /// A proof is about a note this transaction does not spend.
    NullifierNotCovered,
    /// A proof was made for another transaction.
    NotThisTransaction,
    /// A proof is against a clean-deposit set the recipient does not accept.
    RootNotAccepted,
    /// The transaction's own spend proof does not verify.
    SpendProof(VerifyError),
    /// A clean-origin proof does not verify.
    CleanOrigin(VerifyError),
}

impl fmt::Display for InnocenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoShieldedInputs => f.write_str("the payment spends no shielded note"),
            Self::WrongProofCount => f.write_str("the proof does not cover every spent note"),
            Self::NullifierNotCovered => {
                f.write_str("the proof is about a note this payment does not spend")
            }
            Self::NotThisTransaction => f.write_str("the proof was made for another payment"),
            Self::RootNotAccepted => f.write_str("the clean-deposit set is not one you accept"),
            Self::SpendProof(e) => write!(f, "the payment's spend proof is invalid: {e}"),
            Self::CleanOrigin(e) => write!(f, "the clean-origin proof is invalid: {e}"),
        }
    }
}

/// Proves that every note `tx` spends is in the clean-deposit set `association_root`, bound to
/// `tx` on the network `chain`. `inputs` are the transaction's inputs in order and `leaves` where
/// each sits in the clean set.
pub fn prove_pool_innocence(
    chain: &ChainDomain,
    tx: &PoolTx,
    inputs: &[SpendInput],
    leaves: &[CleanLeaf],
    association_root: Digest,
    seed: [u8; 32],
) -> Result<PoolInnocence, StarkError> {
    if inputs.is_empty()
        || inputs.len() > MAX_POI_INPUTS
        || inputs.len() != tx.nullifiers.len()
        || leaves.len() != inputs.len()
    {
        return Err(StarkError::InvalidTrace(
            "one clean leaf per input, and the inputs must be the transaction's",
        ));
    }
    let tx_binding = tx.tx_id(chain).0;
    let mut proofs = Vec::with_capacity(inputs.len());
    for (i, ((input, leaf), nf)) in inputs.iter().zip(leaves).zip(&tx.nullifiers).enumerate() {
        if nullifier(&input.note.commitment(), &input.nk, input.position) != *nf {
            return Err(StarkError::InvalidTrace(
                "input does not match the transaction's nullifier",
            ));
        }
        let witness = CleanOriginWitness::from_note(
            &input.note,
            input.ask,
            input.nk,
            input.position,
            leaf.position,
            leaf.siblings.clone(),
        );
        let input_seed = domain_hash("XCR.POOL.POI.SEED.V1", &[&seed, &[i as u8]]).0;
        proofs.push(prove_clean_origin(
            association_root,
            &witness,
            tx_binding,
            input_seed,
        )?);
    }
    Ok(PoolInnocence { proofs })
}

/// The recipient's check of a Proof of Innocence for `tx` on the network `chain`, against the
/// clean-deposit sets it accepts. See the module documentation for what it establishes.
pub fn verify_pool_innocence(
    chain: &ChainDomain,
    tx: &PoolTx,
    poi: &PoolInnocence,
    accepted_roots: &[Digest],
) -> Result<(), InnocenceError> {
    if tx.nullifiers.is_empty() {
        return Err(InnocenceError::NoShieldedInputs);
    }
    if poi.proofs.len() != tx.nullifiers.len() {
        return Err(InnocenceError::WrongProofCount);
    }
    let tx_binding = tx.tx_id(chain).0;
    for ((st, _), nf) in poi.proofs.iter().zip(&tx.nullifiers) {
        if st.spend_nullifier != *nf {
            return Err(InnocenceError::NullifierNotCovered);
        }
        if st.tx_binding != tx_binding {
            return Err(InnocenceError::NotThisTransaction);
        }
        if !accepted_roots.contains(&st.association_root) {
            return Err(InnocenceError::RootNotAccepted);
        }
    }
    tx.verify_proof(chain).map_err(InnocenceError::SpendProof)?;
    for (st, pf) in &poi.proofs {
        verify_clean_origin(st, pf).map_err(InnocenceError::CleanOrigin)?;
    }
    Ok(())
}
