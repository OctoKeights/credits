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
//! A set publisher carries proofs forward ([`CleanSet::carry_forward`]): with the same checks
//! against its own published roots, it adds a proven payment's outputs to its set, so received
//! money and change can prove clean again.
//!
//! The recipient learns the clean-set root, the nullifiers (already public in the transaction),
//! an exclusion nullifier per input and the STARK proofs. It learns no Merkle path, leaf, leaf
//! position, note commitment, value or owner.

use core::fmt;
use std::collections::BTreeMap;

use xcr_crypto::domain_hash;
use xcr_types::ChainDomain;

use crate::clean_origin::{
    CleanOriginProof, CleanOriginStatement, CleanOriginWitness, clean_leaf_in_era,
    prove_clean_origin, verify_clean_origin,
};
use crate::pool::{NoteTree, digest_bytes, digest_from_bytes, nullifier_in_era};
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

/// A published clean set (`docs/ZK_COMPLIANCE.md` §4): pool notes named at their positions
/// (`clean_leaf(cm, position)`), as an RPO Merkle tree of the same shape as the pool's note tree,
/// with every root the publisher has published. A proof against any of those roots counts.
#[derive(Clone)]
pub struct CleanSet {
    tree: NoteTree,
    leaves: BTreeMap<[u8; 32], u32>,
    roots: Vec<Digest>,
}

/// Wire tag and version of an encoded [`CleanSet`].
const CLEAN_SET_MAGIC: [u8; 4] = *b"XCS1";

impl Default for CleanSet {
    fn default() -> Self {
        Self::new()
    }
}

impl CleanSet {
    /// An empty set, with nothing published yet.
    pub fn new() -> Self {
        Self {
            tree: NoteTree::new(),
            leaves: BTreeMap::new(),
            roots: Vec::new(),
        }
    }

    /// A set of the pool notes `(cm, position)` (checked deposits, say), published at once.
    pub fn from_notes(notes: &[(Digest, u32)]) -> Self {
        let mut set = Self::new();
        set.add_notes(notes);
        set
    }

    /// Adds the notes not already in the set and, if any were new, publishes the new root.
    /// Returns how many were added. Positions are in note-tree era 0; see
    /// [`CleanSet::add_notes_in_era`].
    pub fn add_notes(&mut self, notes: &[(Digest, u32)]) -> usize {
        self.add_notes_in_era(0, notes)
    }

    /// [`CleanSet::add_notes`] for notes at `(cm, index)` in note-tree era `era`.
    pub fn add_notes_in_era(&mut self, era: u32, notes: &[(Digest, u32)]) -> usize {
        let mut added = 0;
        for (cm, position) in notes {
            let leaf = clean_leaf_in_era(cm, era, *position);
            if let std::collections::btree_map::Entry::Vacant(e) =
                self.leaves.entry(digest_bytes(&leaf))
            {
                e.insert(self.tree.append(leaf));
                added += 1;
            }
        }
        if added > 0 {
            self.roots.push(self.tree.root());
        }
        added
    }

    /// The current root.
    pub fn root(&self) -> Digest {
        self.tree.root()
    }

    /// Every root published so far, oldest first.
    pub fn roots(&self) -> &[Digest] {
        &self.roots
    }

    pub fn len(&self) -> usize {
        self.tree.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tree.is_empty()
    }

    /// Whether the pool note `cm` at `position` (in era 0) is clean.
    pub fn contains(&self, cm: &Digest, position: u32) -> bool {
        self.contains_in_era(cm, 0, position)
    }

    /// Whether the pool note `cm` at `index` of note-tree era `era` is clean.
    pub fn contains_in_era(&self, cm: &Digest, era: u32, index: u32) -> bool {
        self.leaves
            .contains_key(&digest_bytes(&clean_leaf_in_era(cm, era, index)))
    }

    /// Where the pool note `cm` at `position` (in era 0) sits in the set, if it is clean.
    pub fn leaf(&self, cm: &Digest, position: u32) -> Option<CleanLeaf> {
        self.leaf_in_era(cm, 0, position)
    }

    /// Where the pool note `cm` at `index` of note-tree era `era` sits in the set, if clean.
    pub fn leaf_in_era(&self, cm: &Digest, era: u32, index: u32) -> Option<CleanLeaf> {
        let at = *self
            .leaves
            .get(&digest_bytes(&clean_leaf_in_era(cm, era, index)))?;
        Some(CleanLeaf {
            position: at,
            siblings: self.tree.path(at)?,
        })
    }

    /// Wire form: tag, the published roots, then the leaves (32 bytes each).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = CLEAN_SET_MAGIC.to_vec();
        out.extend_from_slice(&(self.roots.len() as u32).to_le_bytes());
        for r in &self.roots {
            out.extend_from_slice(&digest_bytes(r));
        }
        out.extend_from_slice(&(self.tree.len() as u32).to_le_bytes());
        for pos in 0..self.tree.len() as u32 {
            if let Some(leaf) = self.tree.leaf(pos) {
                out.extend_from_slice(&digest_bytes(&leaf));
            }
        }
        out
    }

    /// Parses [`CleanSet::to_bytes`]. Refused unless the last published root is the root of the
    /// leaves.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let rest = bytes.strip_prefix(&CLEAN_SET_MAGIC)?;
        let digests = |b: &[u8], n: usize| -> Option<Vec<Digest>> {
            let (chunks, tail) = b.get(..n.checked_mul(32)?)?.as_chunks::<32>();
            debug_assert!(tail.is_empty());
            chunks.iter().map(|c| digest_from_bytes(c)).collect()
        };
        let n_roots = u32::from_le_bytes(rest.get(..4)?.try_into().ok()?) as usize;
        let roots = digests(rest.get(4..)?, n_roots)?;
        let rest = rest.get(4 + 32 * n_roots..)?;
        let n_leaves = u32::from_le_bytes(rest.get(..4)?.try_into().ok()?) as usize;
        if rest.len() != 4 + 32 * n_leaves {
            return None;
        }
        let mut tree = NoteTree::new();
        let mut leaves = BTreeMap::new();
        for leaf in digests(&rest[4..], n_leaves)? {
            let pos = tree.append(leaf);
            if leaves.insert(digest_bytes(&leaf), pos).is_some() {
                return None;
            }
        }
        if roots.last().copied().unwrap_or(tree.root()) != tree.root()
            || (n_leaves > 0) == roots.is_empty()
        {
            return None;
        }
        Some(Self {
            tree,
            leaves,
            roots,
        })
    }

    /// **Carry-forward** (`docs/ZK_COMPLIANCE.md` §4 item 6): adds the outputs of `tx` to the set
    /// when every note it spends carries a valid proof against one of this set's published roots,
    /// bound to `tx`, and each output commitment appears exactly once in `pool` (the pool's note
    /// commitments in order, as any node serves them), at the position that is then added.
    ///
    /// The caller must first have the network accept this very transaction (the wallet's
    /// `admit_innocent_payment` does), or a payer could carry forward outputs it then settles
    /// from another payment. Adding a payment's outputs a second time adds nothing. Returns how
    /// many outputs were added.
    pub fn carry_forward(
        &mut self,
        chain: &ChainDomain,
        tx: &PoolTx,
        poi: &PoolInnocence,
        pool: &[Digest],
    ) -> Result<usize, CarryError> {
        verify_pool_innocence(chain, tx, poi, &self.roots).map_err(CarryError::Innocence)?;
        let mut outputs = Vec::with_capacity(tx.outputs.len());
        for out in &tx.outputs {
            let mut at = pool.iter().enumerate().filter(|(_, cm)| **cm == out.cm);
            match (at.next(), at.next()) {
                (Some((pos, _)), None) => outputs.push((out.cm, pos as u32)),
                (None, _) => return Err(CarryError::OutputNotInPool),
                (Some(_), Some(_)) => return Err(CarryError::AmbiguousOutput),
            }
        }
        Ok(self.add_notes(&outputs))
    }
}

/// Why a publisher does not carry a payment's proofs forward.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CarryError {
    /// The proofs don't hold against this set for this payment.
    Innocence(InnocenceError),
    /// An output is not in the pool: the network has not settled this payment.
    OutputNotInPool,
    /// An output commitment appears more than once in the pool, so its position is ambiguous.
    AmbiguousOutput,
}

impl fmt::Display for CarryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Innocence(e) => e.fmt(f),
            Self::OutputNotInPool => f.write_str("the payment's outputs are not in the pool"),
            Self::AmbiguousOutput => {
                f.write_str("an output commitment appears more than once in the pool")
            }
        }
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
        if nullifier_in_era(&input.note.commitment(), &input.nk, tx.era, input.position) != *nf {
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
        )
        .in_pool_era(tx.era);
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
