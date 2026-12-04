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

//! A proposed seal as a validator holds it, and its verdict on it (the rules are
//! `xcr_kernel::seal::judge_seal`).

use super::*;

pub(in crate::mesh_node) use xcr_kernel::seal::SupplyBeforeSeal;
pub(super) use xcr_kernel::seal::Verdict;
use xcr_kernel::seal::{SealToJudge, ValidatorView, seal_header, seal_outcome};

/// A proposed seal whose shares have all been verified.
pub(super) struct SealBody {
    /// The first signed proposal seen for these contents.
    pub(super) proposal: SealProposal,
    pub(super) time_unix: u64,
    /// The contract operations the seal runs, in order.
    pub(super) ops: Vec<Hash32>,
    /// The Pockets and stealth outputs those operations may spend from, as they must stand
    /// when the operations run.
    pub(super) reserves: SealReserves,
    pub(super) settled_fees: Amount,
    pub(super) shares: SealShares,
    pub(super) verified: VerifiedSeal,
    pub(super) authors: BTreeMap<Address, AuthorShares>,
    /// What the seal's id commits to, its outcome as this node computed it included.
    pub(super) header: SealHeader,
    /// The committee the seal elects for the next epoch.
    pub(super) next_committee: QuorumCommittee,
}

impl SealBody {
    pub(super) fn message(&self) -> P2pMessage {
        P2pMessage::SealProposal {
            proposal: self.proposal.clone(),
            time_unix: self.time_unix,
            settled_fees: self.settled_fees,
            shares: self.shares.clone(),
            ops: self.ops.clone(),
            reserves: self.reserves.clone(),
            next_epoch_seed: self.header.next_epoch_seed,
            next_committee_root: self.header.next_committee_root,
            endurance_after: self.header.endurance_after,
        }
    }

    /// The seal as the chain of applied seals records it, with its certificate.
    pub(super) fn link(&self, certificate: SealCertificate) -> SealLink {
        SealLink {
            header: self.header.clone(),
            proof: SealProof::Certified(certificate),
            next_committee: SealLink::seats_of(&self.next_committee),
        }
    }
}

/// Where a seal sits: its epoch and seed, the seal before it, and the Security Endurance Pool
/// before it.
pub(in crate::mesh_node) struct SealPlace<'a> {
    pub(in crate::mesh_node) rules: &'a RuleSchedule,
    pub(in crate::mesh_node) epoch: EpochId,
    pub(in crate::mesh_node) epoch_seed: Hash32,
    pub(in crate::mesh_node) prev_seal_id: Hash32,
    pub(in crate::mesh_node) endurance: SecurityEndurancePool,
    /// The money supply before the seal ([`SupplyBeforeSeal`]).
    pub(in crate::mesh_node) supply: SupplyBeforeSeal,
}

/// The header of a seal with these verified contents at `place`, and the committee it elects:
/// what this node itself computes the seal leads to.
pub(in crate::mesh_node) fn header_of(
    place: &SealPlace<'_>,
    time_unix: u64,
    ops: &[Hash32],
    reserves: &SealReserves,
    settled_fees: Amount,
    shares: &[(ComputeShare, PublicKey, PublicKey)],
    verified: &VerifiedSeal,
) -> (SealHeader, QuorumCommittee) {
    let outcome = seal_outcome(
        place.rules,
        place.epoch,
        &place.epoch_seed,
        settled_fees,
        place.supply,
        verified,
        place.endurance,
    );
    let header = seal_header(
        place.epoch,
        &place.epoch_seed,
        &place.prev_seal_id,
        time_unix,
        ops,
        reserves,
        settled_fees,
        shares,
        &outcome,
    );
    (header, outcome.next_committee)
}

/// An epoch length in whole milliseconds, as the seal-time floor and cap take it.
pub(in crate::mesh_node) fn epoch_interval_ms(epoch_interval: Duration) -> u64 {
    u64::try_from(epoch_interval.as_millis()).unwrap_or(u64::MAX)
}

/// A validator's verdict on a seal whose shares already verified (`xcr_kernel::seal::judge_seal`).
#[allow(clippy::too_many_arguments)]
pub(super) fn judge_seal(
    body: &SealBody,
    first_proposal: bool,
    now_unix: u64,
    last_seal_time_unix: u64,
    seal_time_cap_epoch: Option<Duration>,
    known: &KnownWork,
    dag: &EpochShareDag,
    share_meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
    unsettled_fee_bits: i64,
) -> Verdict {
    let seal = SealToJudge {
        time_unix: body.time_unix,
        settled_fees: body.settled_fees,
        verified: &body.verified,
        authors: &body.authors,
    };
    let view = ValidatorView {
        now_unix,
        last_seal_time_unix,
        seal_time_cap_epoch_ms: seal_time_cap_epoch.map(epoch_interval_ms),
        settled_work: &known.settled(),
        dag,
        share_meta,
        unsettled_fee_bits,
    };
    xcr_kernel::seal::judge_seal(&seal, first_proposal, &view)
}

/// A node's verdict on Epoch 0's seal from a peer while the node itself is still in Epoch 0
/// with no committee, which it would otherwise follow at once. Unless the seal was made before
/// this node's Epoch 0 opened (`opened_unix`), when this node joined a network already under way
/// and takes the seal by its work, it is judged as a committee member judges any seal: dated
/// close to this node's clock, and crediting every author this node has itself known of for a
/// while with at least the work it knows of. So a minority that seals an Epoch 0 of its own
/// first, leaving out the miners this node hears, does not take the node with it.
#[allow(clippy::too_many_arguments)]
pub(super) fn judge_genesis_seal(
    time_unix: u64,
    verified: &VerifiedSeal,
    authors: &BTreeMap<Address, AuthorShares>,
    now_unix: u64,
    opened_unix: u64,
    known: &KnownWork,
    dag: &EpochShareDag,
    share_meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
) -> Verdict {
    if time_unix < opened_unix {
        return if time_unix > now_unix.saturating_add(SEAL_TIME_MAX_AHEAD_SECS) {
            Verdict::Invalid
        } else {
            Verdict::Valid
        };
    }
    let seal = SealToJudge {
        time_unix,
        settled_fees: Amount::ZERO,
        verified,
        authors,
    };
    let view = ValidatorView {
        now_unix,
        last_seal_time_unix: 0,
        // No previous seal, so no floor or cap applies.
        seal_time_cap_epoch_ms: None,
        settled_work: &known.settled(),
        dag,
        share_meta,
        unsettled_fee_bits: 0,
    };
    xcr_kernel::seal::judge_seal(&seal, true, &view)
}
