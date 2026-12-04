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

//! **Milestone pledges: a group pledge paid out in tranches, with a backer veto.**
//!
//! A plain group pledge ([`crate::group_pledges`]) hands the whole pot to the beneficiary the
//! moment the goal is met. A milestone pledge releases it in two to four scheduled tranches,
//! and the backers can stop the tranches that have not been released yet:
//!
//! - **Schedule.** The creator fixes the tranches when the pledge is created: each is a share
//!   of the pot in basis points and an unlock time. The shares sum to exactly 10,000. The
//!   first tranche unlocks when the pledge is funded; the later ones unlock at their times,
//!   which are strictly increasing, all after the deadline and at most
//!   [`MAX_TRANCHE_HORIZON_SECS`] after it ([`validate_schedule`]).
//! - **Amounts.** A tranche is `pot * share / 10,000` rounded down, and the last tranche is
//!   whatever is left, so the tranches sum to the pot to the bit ([`tranche_amounts`]).
//! - **Veto.** Each backer weighs what they pledged. When the backers who vetoed weigh
//!   strictly more than half of everything pledged ([`veto_passes`]), every tranche not yet
//!   released is cancelled and the unreleased money goes back to all backers in proportion to
//!   what each pledged ([`pro_rata_refund`]).
//!
//! Everything here is integer arithmetic on the arguments. Time reaches these functions as an
//! argument; a node passes the time of the seal it is applying.

use xcr_crypto::{PublicKey, chain_domain_hash};
use xcr_types::{Address, Amount, ChainDomain, Hash32};

/// The fewest tranches a milestone pledge has. One tranche would be a plain pledge.
pub const MIN_TRANCHES: usize = 2;
/// The most tranches a milestone pledge has.
pub const MAX_TRANCHES: usize = 4;
/// What the tranche shares must sum to: the whole pot, in basis points.
pub const TOTAL_SHARE_BPS: u32 = 10_000;
/// The latest a tranche may unlock, counted from the pledge's deadline: two years.
///
/// The unreleased money is held by the protocol for the whole schedule, and every node keeps
/// the pledge with its list of backers until the last tranche. Two years covers a project
/// with yearly milestones, and keeps a creator from parking backers' money, and state on
/// every node, for decades.
pub const MAX_TRANCHE_HORIZON_SECS: u64 = 2 * 365 * 86_400;
/// The furthest ahead a deadline may be set, counted from the seal that creates the pledge:
/// one year. Creating a pledge is free, so without a bound an open pledge could sit in every
/// node's state for as long as its creator liked.
pub const MAX_DEADLINE_AHEAD_SECS: u64 = 365 * 86_400;
/// The most backers one milestone pledge takes. It is the cap a plain pledge has on its
/// contributions; here a backer who pledges again adds to their one entry.
pub const MAX_PLEDGE_BACKERS: usize = 500;
/// The unlock time written for the first tranche: it unlocks when the pledge is funded.
pub const UNLOCKS_WHEN_FUNDED: u64 = 0;

/// One scheduled release: a share of the pot and the time from which it may be paid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tranche {
    /// The share of the pot, in basis points (1 to 9,999).
    pub share_bps: u16,
    /// The seal time from which the tranche is due. [`UNLOCKS_WHEN_FUNDED`] for the first.
    pub unlock_unix: u64,
}

/// Why a schedule, a pledge or a refund was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MilestoneError {
    /// Fewer than [`MIN_TRANCHES`] or more than [`MAX_TRANCHES`] tranches.
    TrancheCount,
    /// A tranche with a share of zero.
    ZeroShare,
    /// The shares do not sum to exactly [`TOTAL_SHARE_BPS`].
    ShareSum,
    /// The first tranche names a time; it must be [`UNLOCKS_WHEN_FUNDED`].
    FirstTrancheTimed,
    /// A later tranche unlocks at or before the deadline.
    UnlockNotAfterDeadline,
    /// A tranche does not unlock strictly after the one before it.
    UnlockOrder,
    /// A tranche unlocks more than [`MAX_TRANCHE_HORIZON_SECS`] after the deadline.
    BeyondHorizon,
    /// The deadline is not after the time the pledge is created at.
    DeadlinePassed,
    /// The deadline is more than [`MAX_DEADLINE_AHEAD_SECS`] away.
    DeadlineTooFar,
    /// The pledge already has [`MAX_PLEDGE_BACKERS`] backers.
    TooManyBackers,
    /// An amount of zero, or a sum that does not fit an amount.
    Amount,
    /// The list of backers is not in strictly increasing address order.
    BackersNotSorted,
    /// More would be refunded than was pledged.
    RefundAbovePledged,
}

impl core::fmt::Display for MilestoneError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::TrancheCount => "a milestone pledge has 2 to 4 tranches",
            Self::ZeroShare => "every tranche needs a share above zero",
            Self::ShareSum => "the tranche shares must sum to exactly 10000 basis points",
            Self::FirstTrancheTimed => "the first tranche unlocks when the pledge is funded",
            Self::UnlockNotAfterDeadline => "later tranches must unlock after the deadline",
            Self::UnlockOrder => "each tranche must unlock after the one before it",
            Self::BeyondHorizon => "a tranche may unlock at most two years after the deadline",
            Self::DeadlinePassed => "the deadline has already passed",
            Self::DeadlineTooFar => "the deadline may be at most one year away",
            Self::TooManyBackers => "the pledge has its 500 backers",
            Self::Amount => "the amount is zero or too large",
            Self::BackersNotSorted => "the backers are not in address order",
            Self::RefundAbovePledged => "the refund is above what was pledged",
        })
    }
}

/// Checks a creator's schedule against the pledge's deadline.
///
/// Accepted: [`MIN_TRANCHES`] to [`MAX_TRANCHES`] tranches; every share above zero and the
/// shares summing to exactly [`TOTAL_SHARE_BPS`]; the first tranche unlocking at funding;
/// every later tranche unlocking strictly after the deadline, strictly after the tranche
/// before it, and no later than [`MAX_TRANCHE_HORIZON_SECS`] after the deadline.
pub fn validate_schedule(tranches: &[Tranche], deadline_unix: u64) -> Result<(), MilestoneError> {
    if !(MIN_TRANCHES..=MAX_TRANCHES).contains(&tranches.len()) {
        return Err(MilestoneError::TrancheCount);
    }
    if tranches.iter().any(|t| t.share_bps == 0) {
        return Err(MilestoneError::ZeroShare);
    }
    let sum: u32 = tranches.iter().map(|t| u32::from(t.share_bps)).sum();
    if sum != TOTAL_SHARE_BPS {
        return Err(MilestoneError::ShareSum);
    }
    if tranches[0].unlock_unix != UNLOCKS_WHEN_FUNDED {
        return Err(MilestoneError::FirstTrancheTimed);
    }
    // A deadline so late that the horizon does not fit a u64 has no valid later tranche.
    let latest = deadline_unix
        .checked_add(MAX_TRANCHE_HORIZON_SECS)
        .ok_or(MilestoneError::BeyondHorizon)?;
    let mut previous = deadline_unix;
    for (index, tranche) in tranches.iter().enumerate().skip(1) {
        if tranche.unlock_unix <= deadline_unix {
            return Err(MilestoneError::UnlockNotAfterDeadline);
        }
        if index > 1 && tranche.unlock_unix <= previous {
            return Err(MilestoneError::UnlockOrder);
        }
        if tranche.unlock_unix > latest {
            return Err(MilestoneError::BeyondHorizon);
        }
        previous = tranche.unlock_unix;
    }
    Ok(())
}

/// Checks a new pledge's deadline at `now_unix`, the time of the seal that creates it: the
/// deadline is after that time and at most [`MAX_DEADLINE_AHEAD_SECS`] after it.
pub const fn validate_deadline(deadline_unix: u64, now_unix: u64) -> Result<(), MilestoneError> {
    if deadline_unix <= now_unix {
        return Err(MilestoneError::DeadlinePassed);
    }
    if deadline_unix - now_unix > MAX_DEADLINE_AHEAD_SECS {
        return Err(MilestoneError::DeadlineTooFar);
    }
    Ok(())
}

/// What each tranche of `pot` pays, in schedule order.
///
/// Every tranche but the last is `pot * share_bps / 10,000` rounded down. The last is the pot
/// less the others, so the amounts sum to `pot` exactly whatever the shares are. `tranches`
/// is a schedule [`validate_schedule`] accepted.
pub fn tranche_amounts(pot: Amount, tranches: &[Tranche]) -> Vec<Amount> {
    let mut out = Vec::with_capacity(tranches.len());
    let mut paid = 0u64;
    for (index, tranche) in tranches.iter().enumerate() {
        let bits = if index + 1 == tranches.len() {
            pot.bits().saturating_sub(paid)
        } else {
            // A share is below 10,000, so the result is below the pot and fits a u64.
            (u128::from(pot.bits()) * u128::from(tranche.share_bps) / u128::from(TOTAL_SHARE_BPS))
                as u64
        };
        paid = paid.saturating_add(bits);
        out.push(Amount::from_bits(bits));
    }
    out
}

/// What the first `released` tranches of `pot` paid in total.
pub fn released_amount(pot: Amount, tranches: &[Tranche], released: usize) -> Amount {
    let bits = tranche_amounts(pot, tranches)
        .iter()
        .take(released)
        .map(|a| a.bits())
        .sum();
    Amount::from_bits(bits)
}

/// How many tranches of a funded pledge are due at `now_unix`: the first always, and each
/// later one from its unlock time on. Tranches fall due in schedule order.
pub fn tranches_due(tranches: &[Tranche], now_unix: u64) -> usize {
    tranches
        .iter()
        .enumerate()
        .take_while(|(index, t)| *index == 0 || t.unlock_unix <= now_unix)
        .count()
}

/// Everything pledged, or `None` if it does not fit an amount.
pub fn total_pledged(pledges: &[(Address, Amount)]) -> Option<Amount> {
    let sum: u128 = pledges.iter().map(|(_, a)| u128::from(a.bits())).sum();
    u64::try_from(sum).ok().map(Amount::from_bits)
}

/// Adds `amount` to what `backer` pledged. The list is kept in strictly increasing address
/// order with one entry a backer, so every node holds the same list whatever order the
/// pledges came in. Refused for a zero amount, for a new backer beyond
/// [`MAX_PLEDGE_BACKERS`], and when the pledge's total would not fit an amount.
pub fn add_pledge(
    pledges: &mut Vec<(Address, Amount)>,
    backer: Address,
    amount: Amount,
) -> Result<(), MilestoneError> {
    if amount.is_zero() {
        return Err(MilestoneError::Amount);
    }
    let total = total_pledged(pledges).ok_or(MilestoneError::Amount)?;
    total.checked_add(amount).ok_or(MilestoneError::Amount)?;
    match pledges.binary_search_by(|(a, _)| a.as_bytes().cmp(backer.as_bytes())) {
        Ok(at) => {
            pledges[at].1 = pledges[at]
                .1
                .checked_add(amount)
                .ok_or(MilestoneError::Amount)?;
        }
        Err(at) => {
            if pledges.len() >= MAX_PLEDGE_BACKERS {
                return Err(MilestoneError::TooManyBackers);
            }
            pledges.insert(at, (backer, amount));
        }
    }
    Ok(())
}

/// What `backer` pledged, if they are a backer.
pub fn pledged_by(pledges: &[(Address, Amount)], backer: &Address) -> Option<Amount> {
    pledges
        .binary_search_by(|(a, _)| a.as_bytes().cmp(backer.as_bytes()))
        .ok()
        .map(|at| pledges[at].1)
}

/// The pledged weight of the backers in `vetoes`, in bits. An address that is not a backer
/// weighs nothing.
pub fn vetoed_weight(pledges: &[(Address, Amount)], vetoes: &[Address]) -> u128 {
    vetoes
        .iter()
        .filter_map(|v| pledged_by(pledges, v))
        .map(|a| u128::from(a.bits()))
        .sum()
}

/// Whether a veto passes: the vetoing backers weigh **strictly more than half** of everything
/// pledged, that is `2 * vetoed > total`. Exactly half does not pass. Both weights are sums of
/// 64-bit amounts, so doubling one cannot overflow 128 bits.
pub const fn veto_passes(vetoed_weight_bits: u128, total_pledged_bits: u128) -> bool {
    vetoed_weight_bits.saturating_mul(2) > total_pledged_bits
}

/// Splits `unreleased` among the backers in proportion to what each pledged.
///
/// Each backer first gets `unreleased * pledged / total` rounded down. That leaves fewer bits
/// over than there are backers; they go one bit each to the backers in increasing address
/// order, starting from the lowest address. The result is in the order of `pledges` and sums
/// to `unreleased` exactly. `pledges` must be in strictly increasing address order
/// ([`add_pledge`] keeps it so), which is what makes the split the same on every node.
pub fn pro_rata_refund(
    unreleased: Amount,
    pledges: &[(Address, Amount)],
) -> Result<Vec<(Address, Amount)>, MilestoneError> {
    if pledges
        .windows(2)
        .any(|w| w[0].0.as_bytes() >= w[1].0.as_bytes())
    {
        return Err(MilestoneError::BackersNotSorted);
    }
    let total = total_pledged(pledges).ok_or(MilestoneError::Amount)?;
    if unreleased > total {
        return Err(MilestoneError::RefundAbovePledged);
    }
    if total.is_zero() {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(pledges.len());
    let mut given = 0u64;
    for (backer, pledged) in pledges {
        // The quotient is at most `pledged`, so it fits a u64, and the shares sum to at most
        // `unreleased`.
        let share = (u128::from(unreleased.bits()) * u128::from(pledged.bits())
            / u128::from(total.bits())) as u64;
        given += share;
        out.push((*backer, share));
    }
    let mut left = unreleased.bits() - given;
    for entry in &mut out {
        if left == 0 {
            break;
        }
        entry.1 += 1;
        left -= 1;
    }
    debug_assert_eq!(left, 0, "fewer bits are left over than there are backers");
    Ok(out
        .into_iter()
        .map(|(backer, bits)| (backer, Amount::from_bits(bits)))
        .collect())
}

/// The id of a milestone pledge: the digest its creator signs. It binds the whole schedule,
/// so a tranche cannot be changed after backers have joined.
#[allow(clippy::too_many_arguments)]
pub fn milestone_pledge_create_digest(
    chain: &ChainDomain,
    creator: &Address,
    beneficiary: &Address,
    title: &str,
    goal_amount: Amount,
    deadline_unix: u64,
    tranches: &[Tranche],
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    let mut schedule = Vec::with_capacity(1 + tranches.len() * 10);
    schedule.push(u8::try_from(tranches.len()).unwrap_or(u8::MAX));
    for tranche in tranches {
        schedule.extend_from_slice(&tranche.share_bps.to_le_bytes());
        schedule.extend_from_slice(&tranche.unlock_unix.to_le_bytes());
    }
    chain_domain_hash(
        "XCR.GROUP_PLEDGE.MILESTONE_CREATE.V3",
        chain,
        &[
            creator.as_bytes(),
            beneficiary.as_bytes(),
            &u32::try_from(title.len()).unwrap_or(u32::MAX).to_le_bytes(),
            title.as_bytes(),
            &goal_amount.bits().to_le_bytes(),
            &deadline_unix.to_le_bytes(),
            &schedule,
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

/// Signs the creation of a milestone pledge with the creator's Pocket key. Returns the
/// creator, their key, the pledge's id and the signature.
#[allow(clippy::type_complexity)]
#[allow(clippy::too_many_arguments)]
pub fn sign_milestone_pledge_create(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    beneficiary: &Address,
    title: &str,
    goal_amount: Amount,
    deadline_unix: u64,
    tranches: &[Tranche],
    fee: Amount,
    salt: [u8; 16],
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    if title.is_empty() || title.len() > 48 || goal_amount.is_zero() {
        return Err("group pledge title must be 1..=48 bytes and goal_amount > 0");
    }
    let mut kp = crate::keys::pocket_keypair(master_seed);
    let creator = kp.address();
    let id = milestone_pledge_create_digest(
        chain,
        &creator,
        beneficiary,
        title,
        goal_amount,
        deadline_unix,
        tranches,
        fee,
        &salt,
    );
    let sig = crate::keys::sign_self_contained(&mut kp, id.as_bytes());
    Ok((creator, kp.public_key(), id, sig))
}

/// The digest a backer signs to veto the unreleased tranches of a pledge. It binds the
/// pledge, the backer and the fee; the salt lets a backer who withdrew a veto cast a new one,
/// and makes each signed veto usable once.
pub fn group_pledge_veto_digest(
    chain: &ChainDomain,
    group_pledge_id: &Hash32,
    backer: &Address,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.GROUP_PLEDGE.VETO.V2",
        chain,
        &[
            group_pledge_id.as_bytes(),
            backer.as_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

/// The digest a backer signs to withdraw their veto. Its own domain, so a veto can never be
/// read as a withdrawal or the other way round.
pub fn group_pledge_veto_withdraw_digest(
    chain: &ChainDomain,
    group_pledge_id: &Hash32,
    backer: &Address,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.GROUP_PLEDGE.VETO_WITHDRAW.V2",
        chain,
        &[
            group_pledge_id.as_bytes(),
            backer.as_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

/// The digest of a veto (`withdraw` false) or of its withdrawal (`withdraw` true).
pub fn veto_action_digest(
    chain: &ChainDomain,
    group_pledge_id: &Hash32,
    backer: &Address,
    withdraw: bool,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    if withdraw {
        group_pledge_veto_withdraw_digest(chain, group_pledge_id, backer, fee, salt)
    } else {
        group_pledge_veto_digest(chain, group_pledge_id, backer, fee, salt)
    }
}

/// Signs a veto, or its withdrawal, with the backer's Pocket key. Returns the backer, their
/// key, the signed id and the signature.
pub fn sign_group_pledge_veto(
    chain: &ChainDomain,
    backer_master_seed: &[u8; 32],
    group_pledge_id: &Hash32,
    withdraw: bool,
    fee: Amount,
    salt: [u8; 16],
) -> (Address, PublicKey, Hash32, Vec<u8>) {
    let mut kp = crate::keys::pocket_keypair(backer_master_seed);
    let backer = kp.address();
    let id = veto_action_digest(chain, group_pledge_id, &backer, withdraw, fee, &salt);
    let sig = crate::keys::sign_self_contained(&mut kp, id.as_bytes());
    (backer, kp.public_key(), id, sig)
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::Signature;

    const DEADLINE: u64 = 1_900_000_000;
    const DAY: u64 = 86_400;

    fn tranche(share_bps: u16, unlock_unix: u64) -> Tranche {
        Tranche {
            share_bps,
            unlock_unix,
        }
    }

    fn three() -> Vec<Tranche> {
        vec![
            tranche(2_500, UNLOCKS_WHEN_FUNDED),
            tranche(3_500, DEADLINE + 30 * DAY),
            tranche(4_000, DEADLINE + 90 * DAY),
        ]
    }

    fn addr(n: u8) -> Address {
        Address::from_bytes([n; 32])
    }

    fn bits(n: u64) -> Amount {
        Amount::from_bits(n)
    }

    #[test]
    fn a_schedule_has_two_to_four_tranches() {
        assert_eq!(validate_schedule(&three(), DEADLINE), Ok(()));
        assert_eq!(
            validate_schedule(&[], DEADLINE),
            Err(MilestoneError::TrancheCount)
        );
        assert_eq!(
            validate_schedule(&[tranche(10_000, UNLOCKS_WHEN_FUNDED)], DEADLINE),
            Err(MilestoneError::TrancheCount)
        );
        let two = [
            tranche(1, UNLOCKS_WHEN_FUNDED),
            tranche(9_999, DEADLINE + 1),
        ];
        assert_eq!(validate_schedule(&two, DEADLINE), Ok(()));
        let four = [
            tranche(2_500, UNLOCKS_WHEN_FUNDED),
            tranche(2_500, DEADLINE + 1),
            tranche(2_500, DEADLINE + 2),
            tranche(2_500, DEADLINE + 3),
        ];
        assert_eq!(validate_schedule(&four, DEADLINE), Ok(()));
        let five = [
            tranche(2_000, UNLOCKS_WHEN_FUNDED),
            tranche(2_000, DEADLINE + 1),
            tranche(2_000, DEADLINE + 2),
            tranche(2_000, DEADLINE + 3),
            tranche(2_000, DEADLINE + 4),
        ];
        assert_eq!(
            validate_schedule(&five, DEADLINE),
            Err(MilestoneError::TrancheCount)
        );
    }

    #[test]
    fn the_shares_sum_to_exactly_ten_thousand_and_none_is_zero() {
        let mut t = three();
        t[2].share_bps = 3_999;
        assert_eq!(
            validate_schedule(&t, DEADLINE),
            Err(MilestoneError::ShareSum)
        );
        t[2].share_bps = 4_001;
        assert_eq!(
            validate_schedule(&t, DEADLINE),
            Err(MilestoneError::ShareSum)
        );
        let zero = [
            tranche(10_000, UNLOCKS_WHEN_FUNDED),
            tranche(0, DEADLINE + 1),
        ];
        assert_eq!(
            validate_schedule(&zero, DEADLINE),
            Err(MilestoneError::ZeroShare)
        );
        // Shares that would wrap a u16 sum are still counted in full.
        let wrap = [
            tranche(u16::MAX, UNLOCKS_WHEN_FUNDED),
            tranche(10_001, DEADLINE + 1),
        ];
        assert_eq!(
            validate_schedule(&wrap, DEADLINE),
            Err(MilestoneError::ShareSum)
        );
    }

    #[test]
    fn unlock_times_are_ordered_after_the_deadline_and_inside_the_horizon() {
        let mut t = three();
        t[0].unlock_unix = DEADLINE + 1;
        assert_eq!(
            validate_schedule(&t, DEADLINE),
            Err(MilestoneError::FirstTrancheTimed)
        );

        let mut t = three();
        t[1].unlock_unix = DEADLINE;
        assert_eq!(
            validate_schedule(&t, DEADLINE),
            Err(MilestoneError::UnlockNotAfterDeadline)
        );
        t[1].unlock_unix = DEADLINE + 1;
        assert_eq!(validate_schedule(&t, DEADLINE), Ok(()));

        let mut t = three();
        t[2].unlock_unix = t[1].unlock_unix;
        assert_eq!(
            validate_schedule(&t, DEADLINE),
            Err(MilestoneError::UnlockOrder)
        );
        t[2].unlock_unix = t[1].unlock_unix - 1;
        assert_eq!(
            validate_schedule(&t, DEADLINE),
            Err(MilestoneError::UnlockOrder)
        );

        let mut t = three();
        t[2].unlock_unix = DEADLINE + MAX_TRANCHE_HORIZON_SECS;
        assert_eq!(validate_schedule(&t, DEADLINE), Ok(()));
        t[2].unlock_unix = DEADLINE + MAX_TRANCHE_HORIZON_SECS + 1;
        assert_eq!(
            validate_schedule(&t, DEADLINE),
            Err(MilestoneError::BeyondHorizon)
        );
        // A deadline at the end of time leaves no room for a later tranche.
        let late = [
            tranche(5_000, UNLOCKS_WHEN_FUNDED),
            tranche(5_000, u64::MAX),
        ];
        assert_eq!(
            validate_schedule(&late, u64::MAX - 5),
            Err(MilestoneError::BeyondHorizon)
        );
    }

    #[test]
    fn a_deadline_is_ahead_and_at_most_a_year_away() {
        let now = DEADLINE - 1_000;
        assert_eq!(validate_deadline(DEADLINE, now), Ok(()));
        assert_eq!(validate_deadline(now + 1, now), Ok(()));
        assert_eq!(
            validate_deadline(now, now),
            Err(MilestoneError::DeadlinePassed)
        );
        assert_eq!(
            validate_deadline(now - 1, now),
            Err(MilestoneError::DeadlinePassed)
        );
        assert_eq!(
            validate_deadline(now + MAX_DEADLINE_AHEAD_SECS, now),
            Ok(())
        );
        assert_eq!(
            validate_deadline(now + MAX_DEADLINE_AHEAD_SECS + 1, now),
            Err(MilestoneError::DeadlineTooFar)
        );
        assert_eq!(
            validate_deadline(u64::MAX, 0),
            Err(MilestoneError::DeadlineTooFar)
        );
    }

    #[test]
    fn tranche_amounts_sum_to_the_pot_for_awkward_pots() {
        let schedules = [
            three(),
            vec![tranche(1, 0), tranche(9_999, DEADLINE + 1)],
            vec![
                tranche(3_333, 0),
                tranche(3_333, DEADLINE + 1),
                tranche(3_334, DEADLINE + 2),
            ],
            vec![
                tranche(1, 0),
                tranche(1, DEADLINE + 1),
                tranche(1, DEADLINE + 2),
                tranche(9_997, DEADLINE + 3),
            ],
        ];
        for schedule in &schedules {
            for pot in [
                0u64,
                1,
                2,
                3,
                7,
                9_999,
                10_000,
                10_001,
                123_456_789,
                u64::MAX - 1,
                u64::MAX,
            ] {
                let amounts = tranche_amounts(bits(pot), schedule);
                assert_eq!(amounts.len(), schedule.len());
                let sum: u128 = amounts.iter().map(|a| u128::from(a.bits())).sum();
                assert_eq!(sum, u128::from(pot), "pot {pot}");
                assert_eq!(
                    released_amount(bits(pot), schedule, schedule.len()),
                    bits(pot)
                );
                assert_eq!(released_amount(bits(pot), schedule, 0), Amount::ZERO);
            }
        }
        // Rounding down, with the last tranche taking what is left.
        assert_eq!(
            tranche_amounts(bits(10), &three()),
            vec![bits(2), bits(3), bits(5)]
        );
        assert_eq!(
            tranche_amounts(bits(3), &three()),
            vec![bits(0), bits(1), bits(2)]
        );
        assert_eq!(released_amount(bits(10), &three(), 2), bits(5));
    }

    #[test]
    fn tranches_fall_due_in_order_at_their_times() {
        let t = three();
        assert_eq!(tranches_due(&t, 0), 1);
        assert_eq!(tranches_due(&t, DEADLINE + 30 * DAY - 1), 1);
        assert_eq!(tranches_due(&t, DEADLINE + 30 * DAY), 2);
        assert_eq!(tranches_due(&t, DEADLINE + 90 * DAY - 1), 2);
        assert_eq!(tranches_due(&t, DEADLINE + 90 * DAY), 3);
        assert_eq!(tranches_due(&t, u64::MAX), 3);
    }

    #[test]
    fn a_veto_passes_strictly_above_half_and_not_at_half() {
        assert!(!veto_passes(0, 0));
        assert!(!veto_passes(0, 100));
        assert!(!veto_passes(49, 100));
        assert!(!veto_passes(50, 100));
        assert!(veto_passes(51, 100));
        // An odd total has no exact half: the smaller part fails and the larger passes.
        assert!(!veto_passes(50, 101));
        assert!(veto_passes(51, 101));
        assert!(veto_passes(1, 1));
        // The largest weights there can be: 500 backers of the largest amount each.
        let total = 500 * u128::from(u64::MAX);
        assert!(!veto_passes(total / 2, total));
        assert!(veto_passes(total / 2 + 1, total));
        assert!(veto_passes(total, total));
    }

    #[test]
    fn pledges_stay_in_address_order_with_one_entry_a_backer() {
        let mut pledges = Vec::new();
        add_pledge(&mut pledges, addr(5), bits(10)).unwrap();
        add_pledge(&mut pledges, addr(2), bits(7)).unwrap();
        add_pledge(&mut pledges, addr(9), bits(1)).unwrap();
        add_pledge(&mut pledges, addr(5), bits(5)).unwrap();
        assert_eq!(
            pledges,
            vec![(addr(2), bits(7)), (addr(5), bits(15)), (addr(9), bits(1))]
        );
        assert_eq!(total_pledged(&pledges), Some(bits(23)));
        assert_eq!(pledged_by(&pledges, &addr(5)), Some(bits(15)));
        assert_eq!(pledged_by(&pledges, &addr(6)), None);
        assert_eq!(vetoed_weight(&pledges, &[addr(2), addr(9), addr(6)]), 8);
        assert_eq!(
            add_pledge(&mut pledges, addr(1), Amount::ZERO),
            Err(MilestoneError::Amount)
        );
        assert_eq!(
            add_pledge(&mut pledges, addr(1), bits(u64::MAX - 22)),
            Err(MilestoneError::Amount)
        );
        assert_eq!(pledges.len(), 3);
    }

    #[test]
    fn a_pledge_takes_five_hundred_backers_and_no_more() {
        let mut pledges = Vec::new();
        for n in 0..MAX_PLEDGE_BACKERS as u16 {
            let mut a = [0u8; 32];
            a[..2].copy_from_slice(&n.to_be_bytes());
            add_pledge(&mut pledges, Address::from_bytes(a), bits(1)).unwrap();
        }
        assert_eq!(
            add_pledge(&mut pledges, addr(0xFF), bits(1)),
            Err(MilestoneError::TooManyBackers)
        );
        // A backer already in the list may still add to their pledge.
        let first = pledges[0].0;
        add_pledge(&mut pledges, first, bits(4)).unwrap();
        assert_eq!(pledges[0].1, bits(5));
        assert_eq!(pledges.len(), MAX_PLEDGE_BACKERS);
    }

    #[test]
    fn a_pro_rata_refund_conserves_every_bit() {
        let cases: &[(&[u64], u64)] = &[
            (&[1, 1, 1], 2),
            (&[1, 1, 1], 3),
            (&[1, 1, 1], 0),
            (&[3, 5, 7], 14),
            (&[3, 5, 7], 15),
            (&[3, 5, 7], 1),
            (&[1, 1_000_000_007, 999_999_937], 1_234_567_891),
            (&[u64::MAX / 3, u64::MAX / 3, u64::MAX / 3], u64::MAX - 7),
            (&[10], 9),
            (&[7, 7], 13),
        ];
        for (amounts, unreleased) in cases {
            let pledges: Vec<_> = amounts
                .iter()
                .enumerate()
                .map(|(i, a)| (addr(i as u8 + 1), bits(*a)))
                .collect();
            let refund = pro_rata_refund(bits(*unreleased), &pledges).unwrap();
            assert_eq!(refund.len(), pledges.len());
            let sum: u128 = refund.iter().map(|(_, a)| u128::from(a.bits())).sum();
            assert_eq!(sum, u128::from(*unreleased), "{amounts:?} {unreleased}");
            let total: u128 = amounts.iter().map(|a| u128::from(*a)).sum();
            for ((backer, got), (pledger, pledged)) in refund.iter().zip(&pledges) {
                assert_eq!(backer, pledger);
                // Nobody gets more than they pledged, and nobody is more than one bit away
                // from their exact share.
                assert!(got <= pledged);
                let floor = (u128::from(*unreleased) * u128::from(pledged.bits()) / total) as u64;
                assert!(got.bits() == floor || got.bits() == floor + 1);
            }
        }
    }

    #[test]
    fn the_remainder_goes_one_bit_each_in_address_order() {
        // 10 bits among three equal backers: 3 each and one bit over, to the lowest address.
        let pledges = vec![(addr(1), bits(5)), (addr(2), bits(5)), (addr(3), bits(5))];
        assert_eq!(
            pro_rata_refund(bits(10), &pledges).unwrap(),
            vec![(addr(1), bits(4)), (addr(2), bits(3)), (addr(3), bits(3))]
        );
        // Two bits over: the two lowest addresses, whatever they pledged.
        assert_eq!(
            pro_rata_refund(bits(11), &pledges).unwrap(),
            vec![(addr(1), bits(4)), (addr(2), bits(4)), (addr(3), bits(3))]
        );
        // The same input always gives the same split.
        assert_eq!(
            pro_rata_refund(bits(11), &pledges),
            pro_rata_refund(bits(11), &pledges)
        );
        // A full refund is each backer's own pledge.
        let uneven = vec![
            (addr(1), bits(1)),
            (addr(2), bits(22)),
            (addr(3), bits(333)),
        ];
        assert_eq!(pro_rata_refund(bits(356), &uneven).unwrap(), uneven);
    }

    #[test]
    fn a_refund_is_refused_for_an_unsorted_list_or_more_than_was_pledged() {
        let unsorted = vec![(addr(2), bits(5)), (addr(1), bits(5))];
        assert_eq!(
            pro_rata_refund(bits(1), &unsorted),
            Err(MilestoneError::BackersNotSorted)
        );
        let twice = vec![(addr(1), bits(5)), (addr(1), bits(5))];
        assert_eq!(
            pro_rata_refund(bits(1), &twice),
            Err(MilestoneError::BackersNotSorted)
        );
        let sorted = vec![(addr(1), bits(5)), (addr(2), bits(5))];
        assert_eq!(
            pro_rata_refund(bits(11), &sorted),
            Err(MilestoneError::RefundAbovePledged)
        );
        assert_eq!(pro_rata_refund(Amount::ZERO, &[]), Ok(Vec::new()));
    }

    #[test]
    fn the_create_digest_binds_the_schedule_and_signatures_verify() {
        let beneficiary = addr(0x44);
        let goal = Amount::from_credits(500).unwrap();
        let (creator, pk, id, sig) = sign_milestone_pledge_create(
            &crate::TEST_CHAIN,
            &[0x19; 32],
            &beneficiary,
            "Open Hardware NFC Wallet",
            goal,
            DEADLINE,
            &three(),
            bits(500),
            [2u8; 16],
        )
        .unwrap();
        assert!(pk.verify(id.as_bytes(), &Signature::from_bytes(&sig).unwrap()));
        let digest = |tranches: &[Tranche]| {
            milestone_pledge_create_digest(
                &crate::TEST_CHAIN,
                &creator,
                &beneficiary,
                "Open Hardware NFC Wallet",
                goal,
                DEADLINE,
                tranches,
                bits(500),
                &[2u8; 16],
            )
        };
        assert_eq!(digest(&three()), id);
        let mut other = three();
        other[1].share_bps += 1;
        other[2].share_bps -= 1;
        assert_ne!(digest(&other), id);
        let mut other = three();
        other[2].unlock_unix += 1;
        assert_ne!(digest(&other), id);
        assert_ne!(digest(&three()[..2]), id);
        // A plain pledge with the same terms has another id.
        assert_ne!(
            crate::group_pledges::group_pledge_create_digest(
                &crate::TEST_CHAIN,
                &creator,
                &beneficiary,
                "Open Hardware NFC Wallet",
                goal,
                DEADLINE,
                bits(500),
                &[2u8; 16],
            ),
            id
        );
    }

    #[test]
    fn a_veto_and_its_withdrawal_sign_different_digests() {
        let pledge = Hash32::from_bytes([7; 32]);
        let fee = bits(500);
        let (backer, pk, veto_id, sig) = sign_group_pledge_veto(
            &crate::TEST_CHAIN,
            &[0x29; 32],
            &pledge,
            false,
            fee,
            [3u8; 16],
        );
        assert!(pk.verify(veto_id.as_bytes(), &Signature::from_bytes(&sig).unwrap()));
        assert_eq!(
            veto_id,
            group_pledge_veto_digest(&crate::TEST_CHAIN, &pledge, &backer, fee, &[3u8; 16])
        );
        let (_, _, withdraw_id, _) = sign_group_pledge_veto(
            &crate::TEST_CHAIN,
            &[0x29; 32],
            &pledge,
            true,
            fee,
            [3u8; 16],
        );
        assert_ne!(veto_id, withdraw_id);
        assert_eq!(
            withdraw_id,
            group_pledge_veto_withdraw_digest(
                &crate::TEST_CHAIN,
                &pledge,
                &backer,
                fee,
                &[3u8; 16]
            )
        );
        // The pledge, the backer, the fee and the salt are each bound.
        assert_ne!(
            group_pledge_veto_digest(
                &crate::TEST_CHAIN,
                &Hash32::from_bytes([8; 32]),
                &backer,
                fee,
                &[3u8; 16]
            ),
            veto_id
        );
        assert_ne!(
            group_pledge_veto_digest(&crate::TEST_CHAIN, &pledge, &addr(1), fee, &[3u8; 16]),
            veto_id
        );
        assert_ne!(
            group_pledge_veto_digest(&crate::TEST_CHAIN, &pledge, &backer, bits(501), &[3u8; 16]),
            veto_id
        );
        assert_ne!(
            group_pledge_veto_digest(&crate::TEST_CHAIN, &pledge, &backer, fee, &[4u8; 16]),
            veto_id
        );
    }
}
