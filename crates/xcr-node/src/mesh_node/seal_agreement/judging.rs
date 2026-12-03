// SPDX-License-Identifier: Apache-2.0

//! A validator's verdict on a proposed seal: its shares, its time, the work it credits and the
//! fees it settles.

use super::*;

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
        }
    }
}

/// Whether `body` credits every author in `known` with at least the work this node has known
/// of for the grace period, leaving an author out only where the seal had no room for it.
pub(super) fn covers_known_work(
    known: &KnownWork,
    dag: &EpochShareDag,
    share_meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
    body: &SealBody,
) -> bool {
    let mut mine: Option<BTreeMap<Address, AuthorShares>> = None;
    for (author, work) in &known.authors {
        if work.settled == 0 {
            continue;
        }
        let credited = body.verified.author_weight(author);
        if credited >= work.settled {
            continue;
        }
        if credited > 0 {
            return false;
        }
        let mine = mine.get_or_insert_with(|| {
            author_shares(&dag_shares(dag, share_meta), |a| dag.worker_weight(a))
        });
        let Some(own) = mine.get(author) else {
            continue;
        };
        let omitted = AuthorShares {
            weight: work.settled,
            ..*own
        };
        if !omission_is_justified(&body.authors, author, omitted) {
            return false;
        }
    }
    true
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Verdict {
    Valid,
    Invalid,
    /// Everything checks out except that the seal settles fees this node hasn't seen paid yet.
    AwaitingFees,
    /// The seal lists contract operations this node does not hold yet.
    AwaitingOps,
    /// The seal reserves Pockets or stealth outputs whose payments have not all reached this
    /// node yet.
    AwaitingReserves,
}

/// A validator's verdict on a seal whose shares already verified.
#[allow(clippy::too_many_arguments)]
pub(super) fn judge_seal(
    body: &SealBody,
    first_proposal: bool,
    now_unix: u64,
    last_seal_time_unix: u64,
    known: &KnownWork,
    dag: &EpochShareDag,
    share_meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
    unsettled_fee_bits: i64,
) -> Verdict {
    if body.time_unix < last_seal_time_unix
        || body.time_unix > now_unix.saturating_add(SEAL_TIME_MAX_AHEAD_SECS)
    {
        return Verdict::Invalid;
    }
    // A seal proposed again in a later round was dated when it was first proposed, and a quorum
    // of the committee accepted its time then.
    if first_proposal && body.time_unix.saturating_add(SEAL_TIME_MAX_BEHIND_SECS) < now_unix {
        return Verdict::Invalid;
    }
    if body.verified.voting_author_count() == 0 {
        return Verdict::Invalid;
    }
    if !covers_known_work(known, dag, share_meta, body) {
        return Verdict::Invalid;
    }
    let seen_fees = unsettled_fee_bits.max(0) as u64;
    if body.settled_fees.bits() > seen_fees {
        return Verdict::AwaitingFees;
    }
    Verdict::Valid
}
