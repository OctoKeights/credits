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

//! **Private holder signals** (`docs/UPGRADES.md` §12 item 3): a coin holder's yes or no on a
//! proposed rule change, weighted by coins they already held at the **snapshot**, proven in zero
//! knowledge.
//!
//! The snapshot set is a Merkle tree of the shielded pool's notes at the snapshot epoch, each
//! leaf naming a note at its pool position ([`crate::clean_origin::clean_leaf_in_era`]). A
//! signal proves, without revealing the note, its owner or either position, that the signer
//! knows the spending key of a note in that set, and states:
//!
//! - the note's **value**, which is the signal's weight;
//! - the **proposal** (32 bytes) and the **choice**, yes or no, both bound into the proof's
//!   transcript, so neither can be changed after proving;
//! - a **signal nullifier** `H(H(cm, nk), H(proposal))` in domains of its own. A note gives one
//!   nullifier per proposal whatever the choice, so it signals once; it is unlinkable to the
//!   note's spend nullifier and to its nullifier for any other proposal.
//!
//! The note must also have been **unspent at the snapshot**, or a holder could send coins to
//! themselves before it and signal with both the old note and the new one. The proof computes
//! the note's spend nullifier privately and shows that its first element (its *key*) lies
//! strictly inside a gap `(low, next)` of the snapshot's **spent-key gap tree**
//! ([`SpentKeyGaps`]): a Merkle tree over the sorted keys of every nullifier spent by the
//! snapshot, one leaf per gap between neighbours. Every node builds the same tree from its
//! ledger; the statement names its root. (A note whose key happens to equal a spent key's
//! cannot signal; with 64-bit keys that is negligible.)
//!
//! There is no spend nullifier in the statement: a signal never reveals which note, or which
//! later spend, it came from. Coins that entered the pool after the snapshot are not in the
//! set, so coins bought, borrowed or lent after it carry no weight.
//!
//! The proof is the clean-origin AIR ([`crate::clean_origin`]) with the spend nullifier kept
//! private, the gap check added and the value boundary-constrained to the statement, in the
//! domains below.

use crate::clean_origin::{
    CleanOriginAir, CleanOriginProof, CleanOriginStatement, CleanOriginWitness, GapWitness,
    MAX_CLEAN_ASSOC_DEPTH, Variant, bound_nullifier, build_trace, clean_leaf_in_era,
};
use crate::field::P;
use crate::pool::{
    MAX_NOTE_ERA, MAX_NOTE_VALUE, NoteTree, digest_bytes, digest_from_bytes, note_commitment,
    nullifier_in_era, nullifier_key_commitment, owner_of, root_from_path, spend_auth_key,
};
use crate::rpo::{self, Digest};
use crate::{Fp, StarkError, StarkParams, VerifyError};

/// Domain tags of the holder signal's hashes, apart from every clean-origin and pool domain.
pub const SIGNAL_CM_NK_DOMAIN: u64 = 0x5349_4731;
pub const SIGNAL_BIND_DOMAIN: u64 = 0x5349_4732;
pub const SIGNAL_NF_DOMAIN: u64 = 0x5349_4733;
pub const GAP_LEAF_DOMAIN: u64 = 0x5349_4734;

/// The spent-key gap tree always holds these keys, so no gap is wider than `2^61`: `0`, every
/// multiple of this step below the field modulus, and `p - 1`.
pub const GAP_SENTINEL_STEP: u64 = 1 << 61;

/// The leaf of the gap `(low, next)`.
pub fn gap_leaf(low: u64, next: u64) -> Digest {
    rpo::merge_in_domain(
        &[Fp::new(low), Fp::new(next), Fp::ZERO, Fp::ZERO],
        &[Fp::ZERO; 4],
        Fp::new(GAP_LEAF_DOMAIN),
    )
}

/// The key of a spend nullifier in the gap tree: its first element.
pub fn spent_key(nullifier: &Digest) -> u64 {
    nullifier[0].value()
}

/// The spent-key gap tree of a snapshot: the sorted keys of every nullifier spent by then, with
/// the sentinels, and a Merkle tree (depth 32) with one leaf per gap between neighbours.
pub struct SpentKeyGaps {
    keys: Vec<u64>,
    tree: NoteTree,
}

impl SpentKeyGaps {
    /// The tree for these spent keys. Keys of `p` or more (bytes that are no field element) can
    /// equal no nullifier's key and are left out.
    pub fn new(spent_keys: impl IntoIterator<Item = u64>) -> Self {
        let mut keys: Vec<u64> = spent_keys.into_iter().filter(|&k| k < P).collect();
        keys.extend((0..=(P - 1) / GAP_SENTINEL_STEP).map(|i| i * GAP_SENTINEL_STEP));
        keys.push(P - 1);
        keys.sort_unstable();
        keys.dedup();
        let mut tree = NoteTree::new();
        for w in keys.windows(2) {
            tree.append(gap_leaf(w[0], w[1]));
        }
        Self { keys, tree }
    }

    /// The tree for a ledger's spent nullifiers, as stored (32 bytes, little-endian elements).
    pub fn from_spent_nullifiers<'a>(spent: impl IntoIterator<Item = &'a [u8; 32]>) -> Self {
        Self::new(spent.into_iter().map(|b| {
            let mut first = [0u8; 8];
            first.copy_from_slice(&b[..8]);
            u64::from_le_bytes(first)
        }))
    }

    pub fn root(&self) -> Digest {
        self.tree.root()
    }

    /// The gap strictly holding `key`, or `None` if `key` is spent (or a sentinel).
    pub(crate) fn gap_of(&self, key: u64) -> Option<GapWitness> {
        let i = match self.keys.binary_search(&key) {
            Ok(_) => return None,
            Err(i) => i.checked_sub(1)?,
        };
        let next = *self.keys.get(i + 1)?;
        let position = u32::try_from(i).ok()?;
        Some(GapWitness {
            low: self.keys[i],
            next,
            position,
            siblings: self.tree.path(position)?,
        })
    }
}

/// A holder's choice on a proposal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HolderChoice {
    /// Refuse the change.
    No,
    /// Accept the change.
    Yes,
}

impl HolderChoice {
    /// The byte the proof binds.
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::No => 0,
            Self::Yes => 1,
        }
    }

    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::No),
            1 => Some(Self::Yes),
            _ => None,
        }
    }
}

/// What a holder signal states publicly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HolderSignalStatement {
    /// The root of the pool's note set at the snapshot.
    pub snapshot_root: Digest,
    /// The root of the snapshot's spent-key gap tree ([`SpentKeyGaps::root`]).
    pub unspent_root: Digest,
    /// The proposal signalled on (for example the hash of its release or rule entry).
    pub proposal: [u8; 32],
    pub choice: HolderChoice,
    /// The signal's weight: the note's value, in bits.
    pub value: u64,
    /// One per note and proposal, whatever the choice.
    pub signal_nullifier: Digest,
}

impl HolderSignalStatement {
    pub const WIRE_BYTES: usize = 32 + 32 + 32 + 1 + 8 + 32;

    pub fn to_bytes(&self) -> [u8; Self::WIRE_BYTES] {
        let mut out = [0u8; Self::WIRE_BYTES];
        out[0..32].copy_from_slice(&digest_bytes(&self.snapshot_root));
        out[32..64].copy_from_slice(&digest_bytes(&self.unspent_root));
        out[64..96].copy_from_slice(&self.proposal);
        out[96] = self.choice.to_byte();
        out[97..105].copy_from_slice(&self.value.to_le_bytes());
        out[105..137].copy_from_slice(&digest_bytes(&self.signal_nullifier));
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::WIRE_BYTES {
            return None;
        }
        let value = u64::from_le_bytes(bytes[97..105].try_into().ok()?);
        if value > MAX_NOTE_VALUE {
            return None;
        }
        Some(Self {
            snapshot_root: digest_from_bytes(&bytes[0..32])?,
            unspent_root: digest_from_bytes(&bytes[32..64])?,
            proposal: bytes[64..96].try_into().ok()?,
            choice: HolderChoice::from_byte(bytes[96])?,
            value,
            signal_nullifier: digest_from_bytes(&bytes[105..137])?,
        })
    }

    fn variant(&self) -> Variant {
        Variant::HolderSignal {
            value: self.value,
            choice: self.choice.to_byte(),
            unspent_root: self.unspent_root,
        }
    }

    fn as_air_statement(&self) -> CleanOriginStatement {
        CleanOriginStatement {
            association_root: self.snapshot_root,
            spend_nullifier: [Fp::ZERO; 4],
            exclusion_nullifier: self.signal_nullifier,
            tx_binding: self.proposal,
        }
    }
}

/// A holder signal's proof: the snapshot tree's depth and the STARK.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HolderSignalProof(pub CleanOriginProof);

impl HolderSignalProof {
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes()
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        CleanOriginProof::from_bytes(bytes).map(Self)
    }
}

/// The signal nullifier of the note `cm` with nullifier key `nk` on `proposal`.
pub fn signal_nullifier(cm: &Digest, nk: &[Fp; 4], proposal: &[u8; 32]) -> Digest {
    bound_nullifier(
        Variant::HolderSignal {
            value: 0,
            choice: 0,
            unspent_root: [Fp::ZERO; 4],
        },
        cm,
        nk,
        proposal,
    )
}

/// Proves a signal of `choice` on `proposal` by the note `witness` opens in the snapshot set
/// `snapshot_root` (the witness's `position` and `merkle_siblings` are its place in that set,
/// and `pool_position` and `pool_era` its place in the pool), unspent in `spent` at the
/// snapshot.
pub fn prove_holder_signal(
    snapshot_root: Digest,
    spent: &SpentKeyGaps,
    witness: &CleanOriginWitness,
    proposal: [u8; 32],
    choice: HolderChoice,
    seed: [u8; 32],
) -> Result<(HolderSignalStatement, HolderSignalProof), StarkError> {
    let depth = witness.merkle_siblings.len();
    if !(1..=MAX_CLEAN_ASSOC_DEPTH).contains(&depth) {
        return Err(StarkError::InvalidTrace(
            "holder-signal Merkle path depth must be between 1 and 32",
        ));
    }
    if depth < 32 && (witness.position >> depth) != 0 {
        return Err(StarkError::InvalidTrace(
            "leaf position exceeds snapshot tree depth",
        ));
    }
    if witness.value > MAX_NOTE_VALUE {
        return Err(StarkError::InvalidTrace("note value exceeds 60-bit range"));
    }
    if witness.pool_era > MAX_NOTE_ERA {
        return Err(StarkError::InvalidTrace("note era out of range"));
    }
    let ak = spend_auth_key(&witness.ask);
    let nkc = nullifier_key_commitment(&witness.nk);
    let owner = owner_of(&ak, &nkc);
    let cm = note_commitment(&owner, witness.value, &witness.rcv);
    let leaf = clean_leaf_in_era(&cm, witness.pool_era, witness.pool_position);
    if root_from_path(&leaf, witness.position, &witness.merkle_siblings) != snapshot_root {
        return Err(StarkError::ConstraintsNotSatisfied);
    }
    let spend_nf = nullifier_in_era(&cm, &witness.nk, witness.pool_era, witness.pool_position);
    let gap = spent
        .gap_of(spent_key(&spend_nf))
        .ok_or(StarkError::InvalidTrace(
            "the note was spent by the snapshot",
        ))?;
    let statement = HolderSignalStatement {
        snapshot_root,
        unspent_root: spent.root(),
        proposal,
        choice,
        value: witness.value,
        signal_nullifier: signal_nullifier(&cm, &witness.nk, &proposal),
    };
    let air = CleanOriginAir::for_variant(statement.as_air_statement(), depth, statement.variant())
        .ok_or(StarkError::InvalidParams(
            "invalid holder-signal tree depth",
        ))?;
    let trace = build_trace(&air, witness, Some(&gap));
    let stark_proof = crate::prove(&air, &trace, &StarkParams::DEFAULT, seed)?;
    Ok((
        statement,
        HolderSignalProof(CleanOriginProof {
            tree_depth: depth as u8,
            stark_proof,
        }),
    ))
}

/// Verifies a holder signal against its statement under `StarkParams::DEFAULT`.
pub fn verify_holder_signal(
    statement: &HolderSignalStatement,
    proof: &HolderSignalProof,
) -> Result<(), VerifyError> {
    if statement.value > MAX_NOTE_VALUE {
        return Err(VerifyError::BadStatement);
    }
    let air = CleanOriginAir::for_variant(
        statement.as_air_statement(),
        proof.0.tree_depth as usize,
        statement.variant(),
    )
    .ok_or(VerifyError::BadStatement)?;
    crate::verify(&air, &proof.0.stark_proof, &StarkParams::DEFAULT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clean_origin::{clean_leaf, compute_exclusion_nullifier};
    use crate::pool::{SpendingKey, create_note, nullifier};

    /// Holder signals of every snapshot-tree depth have at least 100 bits of proven soundness.
    #[test]
    fn every_holder_signal_depth_has_100_proven_bits() {
        let st = HolderSignalStatement {
            snapshot_root: [Fp::ONE; 4],
            unspent_root: [Fp::ONE; 4],
            proposal: [0; 32],
            choice: HolderChoice::No,
            value: 1,
            signal_nullifier: [Fp::ONE; 4],
        };
        for depth in 1..=MAX_CLEAN_ASSOC_DEPTH {
            let air =
                CleanOriginAir::for_variant(st.as_air_statement(), depth, st.variant()).unwrap();
            let r = StarkParams::DEFAULT.proven_security(&air).unwrap();
            assert!(r.proven_bits >= 100.0, "depth {depth}: {r:?}");
        }
    }

    /// No gap of the spent-key tree is wider than the sentinels allow, so honest range checks
    /// always fit, and a spent key has no gap.
    #[test]
    fn the_gap_tree_bounds_every_gap_and_has_none_for_a_spent_key() {
        let spent = SpentKeyGaps::new([5, 1 << 40, P - 2, P + 3]);
        for w in spent.keys.windows(2) {
            assert!(w[1] - w[0] <= GAP_SENTINEL_STEP, "{w:?}");
        }
        assert!(spent.gap_of(5).is_none());
        assert!(spent.gap_of(1 << 40).is_none());
        assert!(spent.gap_of(0).is_none());
        let g = spent.gap_of(6).unwrap();
        assert_eq!((g.low, g.next), (5, 1 << 40));
        assert_eq!(
            root_from_path(&gap_leaf(g.low, g.next), g.position, &g.siblings),
            spent.root()
        );
    }

    struct Pool {
        alice: SpendingKey,
        snapshot: NoteTree,
        notes: Vec<(crate::pool::Note, Digest)>,
    }

    impl Pool {
        /// Alice's notes of these values, all in the pool at the snapshot.
        fn new(values: &[u64]) -> Self {
            let alice = SpendingKey::from_seed(&[0x51; 32]);
            let mut snapshot = NoteTree::new();
            let mut notes = Vec::new();
            for (i, &v) in values.iter().enumerate() {
                let (note, enc) =
                    create_note(&alice.address(), v, b"held", &[0x20 + i as u8; 32]).unwrap();
                snapshot.append(clean_leaf(&enc.cm, i as u32));
                notes.push((note, enc.cm));
            }
            Self {
                alice,
                snapshot,
                notes,
            }
        }

        fn witness(&self, i: usize) -> CleanOriginWitness {
            let pos = i as u32;
            CleanOriginWitness::from_note(
                &self.notes[i].0,
                self.alice.ask,
                self.alice.nk,
                pos,
                pos,
                self.snapshot.path(pos).unwrap(),
            )
        }

        fn spend_key(&self, i: usize) -> u64 {
            spent_key(&nullifier(&self.notes[i].1, &self.alice.nk, i as u32))
        }
    }

    /// A holder proves a signal over a note held, unspent, at the snapshot, weighted by its value
    /// and revealing nothing else; the choice, value, proposal and roots can't be changed after
    /// proving, and a note gives one nullifier per proposal whatever it chooses.
    #[test]
    fn a_holder_signals_privately_once_per_note_with_the_value_held_at_the_snapshot() {
        let pool = Pool::new(&[700, 42_000]);
        let root = pool.snapshot.root();
        let spent = SpentKeyGaps::new([pool.spend_key(0)]);
        let witness = pool.witness(1);
        let proposal = [0xa1; 32];
        let (st, proof) =
            prove_holder_signal(root, &spent, &witness, proposal, HolderChoice::No, [9; 32])
                .unwrap();
        assert_eq!(st.value, 42_000);
        assert_eq!(st.choice, HolderChoice::No);
        assert_eq!(st.unspent_root, spent.root());
        verify_holder_signal(&st, &proof).unwrap();
        let st2 = HolderSignalStatement::from_bytes(&st.to_bytes()).unwrap();
        let proof2 = HolderSignalProof::from_bytes(&proof.to_bytes()).unwrap();
        verify_holder_signal(&st2, &proof2).unwrap();

        // Nothing in the statement is the note, its spend nullifier or its clean-origin one.
        let cm = pool.notes[1].1;
        let public = st.to_bytes();
        for secret in [
            digest_bytes(&cm),
            digest_bytes(&nullifier(&cm, &pool.alice.nk, 1)),
            digest_bytes(&compute_exclusion_nullifier(&cm, &pool.alice.nk, &proposal)),
        ] {
            assert!(!public.windows(32).any(|w| w == secret));
        }

        // Neither the choice, the weight, the proposal nor either root can be changed.
        let mut flipped = st.clone();
        flipped.choice = HolderChoice::Yes;
        assert!(verify_holder_signal(&flipped, &proof).is_err());
        let mut heavier = st.clone();
        heavier.value += 1;
        assert!(verify_holder_signal(&heavier, &proof).is_err());
        let mut elsewhere = st.clone();
        elsewhere.proposal[0] ^= 1;
        assert!(verify_holder_signal(&elsewhere, &proof).is_err());
        let mut other_root = st.clone();
        other_root.snapshot_root[0] += Fp::ONE;
        assert!(verify_holder_signal(&other_root, &proof).is_err());
        let mut other_spent = st.clone();
        other_spent.unspent_root = SpentKeyGaps::new([]).root();
        assert!(verify_holder_signal(&other_spent, &proof).is_err());

        // The same note on the same proposal gives the same nullifier whatever it chooses, so
        // it is counted once; on another proposal it gives an unrelated one.
        let (yes, _) = prove_holder_signal(
            root,
            &spent,
            &witness,
            proposal,
            HolderChoice::Yes,
            [10; 32],
        )
        .unwrap();
        assert_eq!(yes.signal_nullifier, st.signal_nullifier);
        let (next, _) = prove_holder_signal(
            root,
            &spent,
            &witness,
            [0xa2; 32],
            HolderChoice::Yes,
            [11; 32],
        )
        .unwrap();
        assert_ne!(next.signal_nullifier, st.signal_nullifier);

        // Nor can someone without the spending key signal with another's note.
        let bob = SpendingKey::from_seed(&[0x52; 32]);
        let mut thief = pool.witness(1);
        thief.ask = bob.ask;
        thief.nk = bob.nk;
        assert!(
            prove_holder_signal(root, &spent, &thief, proposal, HolderChoice::No, [13; 32])
                .is_err()
        );
    }

    /// Coins sent to oneself before the snapshot weigh once: the note they left was spent by the
    /// snapshot and can't signal, even with a forged gap, and a note that entered the pool after
    /// the snapshot is not in its set.
    #[test]
    fn coins_moved_before_the_snapshot_signal_only_once() {
        // Note 0 was spent by the snapshot into note 1, the same coins.
        let pool = Pool::new(&[5_000, 5_000]);
        let root = pool.snapshot.root();
        let spent = SpentKeyGaps::new([pool.spend_key(0), 77, 1 << 50]);
        let proposal = [0xb1; 32];
        assert!(
            prove_holder_signal(
                root,
                &spent,
                &pool.witness(0),
                proposal,
                HolderChoice::No,
                [1; 32]
            )
            .is_err()
        );
        prove_holder_signal(
            root,
            &spent,
            &pool.witness(1),
            proposal,
            HolderChoice::No,
            [2; 32],
        )
        .unwrap();

        // Forcing the proof with a gap that does not hold the spent key fails: either range
        // check is out of bounds whichever gap is used.
        let key = pool.spend_key(0);
        let w = pool.witness(0);
        let ak = spend_auth_key(&w.ask);
        let cm = note_commitment(
            &owner_of(&ak, &nullifier_key_commitment(&w.nk)),
            w.value,
            &w.rcv,
        );
        for (i, pair) in spent.keys.windows(2).enumerate() {
            let gap = GapWitness {
                low: pair[0],
                next: pair[1],
                position: i as u32,
                siblings: spent.tree.path(i as u32).unwrap(),
            };
            let st = HolderSignalStatement {
                snapshot_root: root,
                unspent_root: spent.root(),
                proposal,
                choice: HolderChoice::No,
                value: w.value,
                signal_nullifier: signal_nullifier(&cm, &w.nk, &proposal),
            };
            let air = CleanOriginAir::for_variant(
                st.as_air_statement(),
                w.merkle_siblings.len(),
                st.variant(),
            )
            .unwrap();
            let trace = build_trace(&air, &w, Some(&gap));
            let forged = crate::prove(&air, &trace, &StarkParams::DEFAULT, [3; 32]).and_then(|p| {
                verify_holder_signal(
                    &st,
                    &HolderSignalProof(CleanOriginProof {
                        tree_depth: w.merkle_siblings.len() as u8,
                        stark_proof: p,
                    }),
                )
                .map_err(|_| StarkError::ConstraintsNotSatisfied)
            });
            assert!(forged.is_err(), "gap {pair:?} vouched for spent key {key}");
        }

        // A note that entered the pool after the snapshot is not in the set.
        let later = Pool::new(&[5_000, 5_000, 9_000]);
        assert!(
            prove_holder_signal(
                root,
                &spent,
                &later.witness(2),
                proposal,
                HolderChoice::No,
                [4; 32]
            )
            .is_err()
        );
    }
}
