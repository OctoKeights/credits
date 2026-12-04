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
//! There is no spend nullifier in the statement: a signal never reveals which note, or which
//! later spend, it came from. Coins that entered the pool after the snapshot are not in the
//! set, so coins bought, borrowed or lent after it carry no weight.
//!
//! The proof is the clean-origin AIR ([`crate::clean_origin`]) without its spend-nullifier step,
//! with the value boundary-constrained to the statement, in the domains below.

use crate::clean_origin::{
    CleanOriginAir, CleanOriginProof, CleanOriginStatement, CleanOriginWitness,
    MAX_CLEAN_ASSOC_DEPTH, Variant, bound_nullifier, build_trace, clean_leaf_in_era,
};
use crate::pool::{
    MAX_NOTE_ERA, MAX_NOTE_VALUE, digest_bytes, digest_from_bytes, note_commitment,
    nullifier_key_commitment, owner_of, root_from_path, spend_auth_key,
};
use crate::rpo::Digest;
use crate::{Fp, StarkError, StarkParams, VerifyError};

/// Domain tags of the holder signal's hashes, apart from every clean-origin and pool domain.
pub const SIGNAL_CM_NK_DOMAIN: u64 = 0x5349_4731;
pub const SIGNAL_BIND_DOMAIN: u64 = 0x5349_4732;
pub const SIGNAL_NF_DOMAIN: u64 = 0x5349_4733;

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
    /// The proposal signalled on (for example the hash of its release or rule entry).
    pub proposal: [u8; 32],
    pub choice: HolderChoice,
    /// The signal's weight: the note's value, in bits.
    pub value: u64,
    /// One per note and proposal, whatever the choice.
    pub signal_nullifier: Digest,
}

impl HolderSignalStatement {
    pub const WIRE_BYTES: usize = 32 + 32 + 1 + 8 + 32;

    pub fn to_bytes(&self) -> [u8; Self::WIRE_BYTES] {
        let mut out = [0u8; Self::WIRE_BYTES];
        out[0..32].copy_from_slice(&digest_bytes(&self.snapshot_root));
        out[32..64].copy_from_slice(&self.proposal);
        out[64] = self.choice.to_byte();
        out[65..73].copy_from_slice(&self.value.to_le_bytes());
        out[73..105].copy_from_slice(&digest_bytes(&self.signal_nullifier));
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::WIRE_BYTES {
            return None;
        }
        let value = u64::from_le_bytes(bytes[65..73].try_into().ok()?);
        if value > MAX_NOTE_VALUE {
            return None;
        }
        Some(Self {
            snapshot_root: digest_from_bytes(&bytes[0..32])?,
            proposal: bytes[32..64].try_into().ok()?,
            choice: HolderChoice::from_byte(bytes[64])?,
            value,
            signal_nullifier: digest_from_bytes(&bytes[73..105])?,
        })
    }

    fn variant(&self) -> Variant {
        Variant::HolderSignal {
            value: self.value,
            choice: self.choice.to_byte(),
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
        },
        cm,
        nk,
        proposal,
    )
}

/// Proves a signal of `choice` on `proposal` by the note `witness` opens in the snapshot set
/// `snapshot_root` (the witness's `position` and `merkle_siblings` are its place in that set,
/// and `pool_position` and `pool_era` its place in the pool).
pub fn prove_holder_signal(
    snapshot_root: Digest,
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
    let statement = HolderSignalStatement {
        snapshot_root,
        proposal,
        choice,
        value: witness.value,
        signal_nullifier: signal_nullifier(&cm, &witness.nk, &proposal),
    };
    let air = CleanOriginAir::for_variant(statement.as_air_statement(), depth, statement.variant())
        .ok_or(StarkError::InvalidParams(
            "invalid holder-signal tree depth",
        ))?;
    let trace = build_trace(&air, witness);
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
    use crate::pool::{NoteTree, SpendingKey, create_note, nullifier};

    /// Holder signals of every snapshot-tree depth have at least 100 bits of proven soundness.
    #[test]
    fn every_holder_signal_depth_has_100_proven_bits() {
        let st = HolderSignalStatement {
            snapshot_root: [Fp::ONE; 4],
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

    /// A holder proves a signal over a note held at the snapshot, weighted by its value and
    /// revealing nothing else; the choice, value, proposal and snapshot can't be changed after
    /// proving, a note gives one nullifier per proposal whatever it chooses, and a note that
    /// came after the snapshot can't signal.
    #[test]
    fn a_holder_signals_privately_once_per_note_with_the_value_held_at_the_snapshot() {
        let alice = SpendingKey::from_seed(&[0x51; 32]);
        let bob = SpendingKey::from_seed(&[0x52; 32]);
        let (_, other) = create_note(&bob.address(), 700, b"other", &[0x20; 32]).unwrap();
        let (held, held_enc) = create_note(&alice.address(), 42_000, b"held", &[0x21; 32]).unwrap();
        let (late, late_enc) = create_note(&alice.address(), 9_000, b"late", &[0x22; 32]).unwrap();

        // The snapshot set: the pool's notes at the snapshot, at their pool positions.
        let mut snapshot = NoteTree::new();
        snapshot.append(clean_leaf(&other.cm, 0));
        let pos = snapshot.append(clean_leaf(&held_enc.cm, 1));
        let root = snapshot.root();
        let witness = CleanOriginWitness::from_note(
            &held,
            alice.ask,
            alice.nk,
            pos,
            pos,
            snapshot.path(pos).unwrap(),
        );
        let proposal = [0xa1; 32];
        let (st, proof) =
            prove_holder_signal(root, &witness, proposal, HolderChoice::No, [9; 32]).unwrap();
        assert_eq!(st.value, 42_000);
        assert_eq!(st.choice, HolderChoice::No);
        verify_holder_signal(&st, &proof).unwrap();
        let st2 = HolderSignalStatement::from_bytes(&st.to_bytes()).unwrap();
        let proof2 = HolderSignalProof::from_bytes(&proof.to_bytes()).unwrap();
        verify_holder_signal(&st2, &proof2).unwrap();

        // Nothing in the statement is the note, its pool nullifier or its clean-origin one.
        let public = st.to_bytes();
        for secret in [
            digest_bytes(&held_enc.cm),
            digest_bytes(&nullifier(&held_enc.cm, &alice.nk, pos)),
            digest_bytes(&compute_exclusion_nullifier(
                &held_enc.cm,
                &alice.nk,
                &proposal,
            )),
        ] {
            assert!(!public.windows(32).any(|w| w == secret));
        }

        // Neither the choice, the weight, the proposal nor the snapshot can be changed.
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

        // The same note on the same proposal gives the same nullifier whatever it chooses, so
        // it is counted once; on another proposal it gives an unrelated one.
        let (yes, _) =
            prove_holder_signal(root, &witness, proposal, HolderChoice::Yes, [10; 32]).unwrap();
        assert_eq!(yes.signal_nullifier, st.signal_nullifier);
        let (next, _) =
            prove_holder_signal(root, &witness, [0xa2; 32], HolderChoice::Yes, [11; 32]).unwrap();
        assert_ne!(next.signal_nullifier, st.signal_nullifier);

        // A note that entered the pool after the snapshot is not in the set and can't signal.
        let mut later = NoteTree::new();
        later.append(clean_leaf(&other.cm, 0));
        later.append(clean_leaf(&held_enc.cm, 1));
        let late_pos = later.append(clean_leaf(&late_enc.cm, 2));
        let late_witness = CleanOriginWitness::from_note(
            &late,
            alice.ask,
            alice.nk,
            late_pos,
            late_pos,
            later.path(late_pos).unwrap(),
        );
        assert!(
            prove_holder_signal(root, &late_witness, proposal, HolderChoice::No, [12; 32]).is_err()
        );
        // Nor can someone without the spending key signal with another's note.
        let mut thief = CleanOriginWitness::from_note(
            &held,
            bob.ask,
            bob.nk,
            pos,
            pos,
            snapshot.path(pos).unwrap(),
        );
        thief.value = held.value;
        assert!(prove_holder_signal(root, &thief, proposal, HolderChoice::No, [13; 32]).is_err());
    }
}
