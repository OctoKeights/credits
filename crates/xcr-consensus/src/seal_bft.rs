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

//! **Byzantine fault tolerant agreement on epoch seals** (audit findings XCR-01 and XCR-18).
//!
//! An epoch is sealed only when validators holding at least [`QuorumCommittee::quorum_threshold`]
//! (`floor(2W/3) + 1`) of the epoch committee's weight have signed a precommit for the same seal.
//! Those precommits form a [`SealCertificate`], which every node checks before it applies a seal.
//! There is no smaller quorum and no time-based step-down: if more than a third of the committee
//! weight is unreachable, sealing waits until it returns.
//!
//! The protocol is the Tendermint agreement algorithm (Buchman, Kwon, Milosevic, "The latest
//! gossip on BFT consensus", Algorithm 1) with weighted votes:
//!
//! 1. Each round has one proposer, taken in turn from a seeded ordering of the committee. The
//!    proposer names a seal by its id in a signed [`SealProposal`].
//! 2. Validators **prevote** the seal if they judge it valid and are not locked on another one,
//!    otherwise they prevote nil.
//! 3. A validator that sees a quorum of prevotes for a valid seal **locks** on it and
//!    **precommits** it. A quorum of precommits for one seal decides the epoch.
//! 4. Rounds that don't decide time out and the next proposer tries, re-proposing a seal that
//!    already gathered a prevote quorum if there is one.
//!
//! Safety (no two different seals are ever certified for one epoch) holds while validators with
//! less than a third of the weight are faulty, whatever the network does. Liveness needs the
//! network to deliver messages eventually and more than two thirds of the weight to be online.
//!
//! [`SealEngine`] is a pure state machine: it performs no I/O, reads no clock and holds no keys.
//! The host feeds it messages and expired timeouts, and carries out the [`SealAction`]s it
//! returns (sign and gossip a vote, build a proposal, arm a timeout, apply the decided seal).
//! The host has two duties the engine can't perform itself:
//!
//! - **Durability.** Write [`SealEngine::safety_state`] to disk **before** gossiping a vote, and
//!   pass it back through [`SealEngine::resume`] after a restart, so a restarted validator can
//!   never sign two different votes for the same round.
//! - **Gossip.** Relay every proposal and vote it accepts, and re-send
//!   [`SealEngine::gossip_messages`] at intervals. A round's timeouts only start once a quorum
//!   has been heard from, so validators that can't hear a quorum simply wait.

use std::collections::{BTreeMap, BTreeSet};

use xcr_crypto::{Signature, SignatureScheme, chain_domain_hash, domain_hash};
use xcr_types::{Address, ChainDomain, EpochId, Hash32};

use crate::QuorumCommittee;

const PROPOSAL_TAG: &str = "XCR.CONSENSUS.SEAL_PROPOSAL.V2";
const VOTE_TAG: &str = "XCR.CONSENSUS.SEAL_VOTE.V2";
const PROPOSER_ORDER_TAG: &str = "XCR.CONSENSUS.SEAL_PROPOSER_ORDER.V1";

/// Longest accepted signature on a seal message (a hybrid validator signature).
pub const MAX_SEAL_SIGNATURE_BYTES: usize = xcr_crypto::HYBRID_SIGNATURE_WITH_KEY_BYTES;

/// How many rounds ahead of its own round an engine keeps one validator's votes. A validator
/// only ever moves forward, so its latest rounds are the ones that matter; older future-round
/// votes are dropped, which bounds memory against a member that signs votes for endless rounds.
pub const MAX_FUTURE_VOTE_ROUNDS_PER_VALIDATOR: usize = 2;

/// How many rounds ahead of its own round an engine keeps proposals.
pub const MAX_PROPOSAL_ROUNDS_AHEAD: u32 = 8;

/// Longest timeout the engine ever asks for (rounds lengthen their timeouts up to this).
pub const MAX_SEAL_TIMEOUT_MS: u64 = 60_000;

/// Largest vote record accepted when decoding a [`SealSafetyState`].
const MAX_SAFETY_STATE_VOTES: usize = 4_096;

/// The two voting steps of a round.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum SealVoteKind {
    Prevote = 1,
    Precommit = 2,
}

impl SealVoteKind {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Prevote),
            2 => Some(Self::Precommit),
            _ => None,
        }
    }
}

/// Where an engine is within its current round.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SealStep {
    Propose,
    Prevote,
    Precommit,
    Decided,
}

/// The message a proposer signs: bound to the network and its genesis, the epoch, the round,
/// the round in which the seal earlier gathered a prevote quorum (if any) and the seal itself.
pub fn seal_proposal_message(
    chain: &ChainDomain,
    epoch: EpochId,
    round: u32,
    valid_round: Option<u32>,
    seal_id: &Hash32,
) -> Hash32 {
    let (flag, vr) = match valid_round {
        Some(vr) => (1u8, vr),
        None => (0u8, 0),
    };
    chain_domain_hash(
        PROPOSAL_TAG,
        chain,
        &[
            &epoch.0.to_le_bytes(),
            &round.to_le_bytes(),
            &[flag],
            &vr.to_le_bytes(),
            seal_id.as_bytes(),
        ],
    )
}

/// The message a validator signs for a prevote or precommit, bound to the network and its
/// genesis. `seal_id` is `None` for a nil vote. `state_root` is the state root the validator's
/// ledger had right after it applied the previous seal (zero if it holds none): a certificate's
/// precommits therefore also say which ledger state their signers held when the epoch opened,
/// which is what lets a node that catches up check a peer's snapshot (`docs/CONSENSUS_PONC.md`
/// §4.2.3).
pub fn seal_vote_message(
    chain: &ChainDomain,
    epoch: EpochId,
    round: u32,
    kind: SealVoteKind,
    seal_id: Option<&Hash32>,
    state_root: &Hash32,
) -> Hash32 {
    let zero = Hash32::from_bytes([0u8; 32]);
    let (flag, id) = match seal_id {
        Some(id) => (1u8, id),
        None => (0u8, &zero),
    };
    chain_domain_hash(
        VOTE_TAG,
        chain,
        &[
            &epoch.0.to_le_bytes(),
            &round.to_le_bytes(),
            &[kind as u8],
            &[flag],
            id.as_bytes(),
            state_root.as_bytes(),
        ],
    )
}

/// Checks `signature` over `message` against committee member `validator` and returns the
/// member's weight. Hybrid members verify through the committee's key bundle registry.
fn verify_member_signature(
    committee: &QuorumCommittee,
    validator: &Address,
    message: &Hash32,
    signature: &[u8],
) -> Option<u64> {
    let member = committee.get_member(validator)?;
    if signature.len() > MAX_SEAL_SIGNATURE_BYTES {
        return None;
    }
    let sig = Signature::from_bytes(signature)?;
    let valid = if member.public_key.scheme == SignatureScheme::HybridSchnorr25519MlDsa65 {
        committee.key_bundle(validator).is_some_and(|bundle| {
            member
                .public_key
                .verify_with_key_bundle(message.as_bytes(), &sig, bundle)
        })
    } else {
        member.public_key.verify(message.as_bytes(), &sig)
    };
    valid.then_some(member.weight)
}

mod engine;
mod engine_rounds;
mod handover;
mod messages;
mod state;

pub use engine::*;
pub use handover::*;
pub use messages::*;
pub use state::*;

#[cfg(test)]
#[path = "seal_bft_tests.rs"]
mod tests;
