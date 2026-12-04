// SPDX-License-Identifier: Apache-2.0

//! A proposed seal as a validator holds it, and its verdict on it (the rules are
//! `xcr_kernel::seal::judge_seal`).

use super::*;

pub(super) use xcr_kernel::seal::Verdict;
use xcr_kernel::seal::{SealToJudge, ValidatorView};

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

/// A validator's verdict on a seal whose shares already verified (`xcr_kernel::seal::judge_seal`).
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
    let seal = SealToJudge {
        time_unix: body.time_unix,
        settled_fees: body.settled_fees,
        verified: &body.verified,
        authors: &body.authors,
    };
    let view = ValidatorView {
        now_unix,
        last_seal_time_unix,
        settled_work: &known.settled(),
        dag,
        share_meta,
        unsettled_fee_bits,
    };
    xcr_kernel::seal::judge_seal(&seal, first_proposal, &view)
}
