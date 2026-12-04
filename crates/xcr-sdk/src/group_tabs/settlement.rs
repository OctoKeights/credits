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

//! Settling the balances with as few payments as possible.

use super::*;

/// One payment that settles part of a tab.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettlementTransfer {
    pub from: Address,
    pub to: Address,
    pub amount: Amount,
}

/// How a settlement was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettlementMethod {
    /// The fewest payments possible, found by exhaustive search.
    Exact,
    /// Greedy pairing, for groups too large to search: at most one payment fewer than the
    /// number of members with a non-zero balance, but not always the fewest possible.
    Greedy,
}

/// The payments that bring every balance to zero.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettlementPlan {
    /// In ascending order of payer, then recipient.
    pub transfers: Vec<SettlementTransfer>,
    pub method: SettlementMethod,
}

/// Turns net balances into payments that bring every one of them to zero.
///
/// With up to [`EXACT_SETTLEMENT_MAX_MEMBERS`] non-zero balances the plan has the fewest
/// payments possible; above that it is a greedy plan (see the module docs). The result is the
/// same for the same balances in any order. Refused if a member is listed twice, the balances
/// don't sum to zero, or one is too large to pay.
pub fn settle_balances(balances: &[Balance]) -> Result<SettlementPlan, TabError> {
    let mut seen = BTreeSet::new();
    let mut total: i128 = 0;
    let mut open: Vec<(Address, i128)> = Vec::new();
    for b in balances {
        if !seen.insert(b.member) {
            return Err(TabError::DuplicateParticipant);
        }
        total = total.checked_add(b.net_bits).ok_or(TabError::Overflow)?;
        if b.net_bits != 0 {
            if b.net_bits.unsigned_abs() > u128::from(u64::MAX) {
                return Err(TabError::Overflow);
            }
            open.push((b.member, b.net_bits));
        }
    }
    if total != 0 {
        return Err(TabError::Unbalanced);
    }
    open.sort_by_key(|(a, _)| *a);

    let (groups, method) = if open.len() <= EXACT_SETTLEMENT_MAX_MEMBERS {
        let values: Vec<i128> = open.iter().map(|(_, v)| *v).collect();
        (zero_sum_partition(&values), SettlementMethod::Exact)
    } else {
        (vec![(0..open.len()).collect()], SettlementMethod::Greedy)
    };
    let mut transfers = Vec::new();
    for group in groups {
        let members: Vec<(Address, i128)> = group.iter().map(|i| open[*i]).collect();
        greedy_transfers(&members, &mut transfers);
    }
    transfers.sort_by_key(|t| (t.from, t.to));
    Ok(SettlementPlan { transfers, method })
}

/// Divides `values` (non-zero, summing to zero, at most [`EXACT_SETTLEMENT_MAX_MEMBERS`] of
/// them) into the largest possible number of groups that each sum to zero, and returns each
/// group's indices.
///
/// `best[mask]` is the most zero-sum sets met while removing the members of `mask` one at a
/// time, ending at the empty set and counting `mask` itself. A division into `g` zero-sum groups
/// gives such a removal order with `g` zero-sum sets (remove one group after another), and the
/// members removed between two consecutive zero-sum sets sum to zero, so the largest count for
/// the full set is the largest `g`. Ties are broken by the lowest index, which makes the result
/// depend only on the values.
pub(super) fn zero_sum_partition(values: &[i128]) -> Vec<Vec<usize>> {
    let n = values.len();
    if n == 0 {
        return Vec::new();
    }
    let full = (1usize << n) - 1;
    // Each value fits in 65 bits and there are at most 16, so these sums cannot overflow.
    let mut sum = vec![0i128; full + 1];
    let mut best = vec![0u8; full + 1];
    for mask in 1..=full {
        let low = mask.trailing_zeros() as usize;
        sum[mask] = sum[mask & (mask - 1)] + values[low];
        let mut most = 0u8;
        let mut rest = mask;
        while rest != 0 {
            most = most.max(best[mask & !rest.isolate_lowest_one()]);
            rest &= rest - 1;
        }
        best[mask] = most + u8::from(sum[mask] == 0);
    }
    let mut groups: Vec<Vec<usize>> = Vec::new();
    let mut mask = full;
    while mask != 0 {
        let closes = sum[mask] == 0;
        if closes || groups.is_empty() {
            groups.push(Vec::new());
        }
        let want = best[mask] - u8::from(closes);
        let i = (0..n)
            .find(|i| mask & (1 << i) != 0 && best[mask & !(1 << i)] == want)
            .unwrap_or(mask.trailing_zeros() as usize);
        if let Some(group) = groups.last_mut() {
            group.push(i);
        }
        mask &= !(1 << i);
    }
    for group in &mut groups {
        group.sort_unstable();
    }
    groups.sort();
    groups
}

/// Settles `members` (balances summing to zero) by having the largest debtor pay the largest
/// creditor until nothing is owed. Every payment clears at least one member and the last clears
/// two, so `k` members take at most `k - 1` payments. Ties go to the lower address.
pub(super) fn greedy_transfers(members: &[(Address, i128)], out: &mut Vec<SettlementTransfer>) {
    // Callers have checked that every balance fits in 64 bits.
    let side = |negative: bool| -> Vec<(Address, u64)> {
        members
            .iter()
            .filter(|(_, v)| *v != 0 && (*v < 0) == negative)
            .map(|(a, v)| (*a, u64::try_from(v.unsigned_abs()).unwrap_or(u64::MAX)))
            .collect()
    };
    let largest = |list: &[(Address, u64)]| -> Option<usize> {
        let mut pick: Option<usize> = None;
        for (i, (address, amount)) in list.iter().enumerate() {
            if *amount == 0 {
                continue;
            }
            let better = pick.is_none_or(|p| {
                let (best_address, best_amount) = list[p];
                *amount > best_amount || (*amount == best_amount && *address < best_address)
            });
            if better {
                pick = Some(i);
            }
        }
        pick
    };
    let mut debtors = side(true);
    let mut creditors = side(false);
    while let (Some(d), Some(c)) = (largest(&debtors), largest(&creditors)) {
        let pay = debtors[d].1.min(creditors[c].1);
        out.push(SettlementTransfer {
            from: debtors[d].0,
            to: creditors[c].0,
            amount: Amount::from_bits(pay),
        });
        debtors[d].1 -= pay;
        creditors[c].1 -= pay;
    }
}
