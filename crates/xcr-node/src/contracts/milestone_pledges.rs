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

//! Milestone pledges: a group pledge released in tranches, with a backer veto
//! (`xcr_contracts::milestone_pledges`).
//!
//! Three operations change a milestone pledge, each one WAL record that lowers at most the
//! one Pocket that pays for it:
//!
//! 1. **Create** ([`NodeRpcRequest::CreateMilestonePledge`]): the creator signs the terms and
//!    the tranche schedule. Free, like a plain pledge.
//! 2. **Join** ([`NodeRpcRequest::JoinGroupPledge`], the plain pledge's request): a backer
//!    pays in before the deadline. The join that brings the total to the goal marks the
//!    pledge funded, and it takes no more.
//! 3. **Veto** ([`NodeRpcRequest::VetoGroupPledge`]): a backer of a funded pledge casts a
//!    veto or withdraws theirs, for the minimum fee. When the backers who vetoed have pledged
//!    strictly more than half of the pot, the pledge ends as vetoed and the unreleased part
//!    is split among all backers pro rata. The record only decides the refunds; it pays
//!    nobody.
//!
//! Money leaves a milestone pledge in one place only, [`settle_milestone_pledges`], which
//! every node runs at each seal after the seal's operations, at the seal's time. It credits
//! and never debits: tranches that have fallen due go to the beneficiary, refunds that are
//! owed go to the backers, and a pledge that reached its deadline below its goal is refunded.
//! A credit whose Pocket does not exist (it may have been archived) is not made: the money
//! stays held by the pledge and is tried again at every later seal.

use super::*;
use xcr_contracts::milestone_pledges::{
    Tranche, add_pledge, milestone_pledge_create_digest, pledged_by, pro_rata_refund,
    tranche_amounts, tranches_due, validate_deadline, validate_schedule, veto_action_digest,
    veto_passes, vetoed_weight,
};
use xcr_storage::{
    MILESTONE_COMPLETED, MILESTONE_FUNDED, MILESTONE_OPEN, MILESTONE_REFUNDED, MILESTONE_VETOED,
    StoredMilestonePledge,
};
use xcr_types::Address;
use xcr_types::ChainDomain;

fn receipt(
    ledger: &PersistentLedger,
    accepted: bool,
    id: Hash32,
    amount: Amount,
    message: String,
) -> NodeRpcResponse {
    NodeRpcResponse::ContractReceipt {
        accepted,
        contract_id: id,
        amount,
        new_state_root: ledger.state_merkle_root(),
        message,
    }
}

pub(super) fn handle_create_milestone_pledge(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let NodeRpcRequest::CreateMilestonePledge {
        group_pledge_id,
        creator,
        creator_pubkey,
        beneficiary,
        title,
        goal_amount,
        deadline_unix,
        tranches,
        fee,
        salt,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    let id = *group_pledge_id;
    if ledger.milestone_pledges.contains_key(&id) {
        return Ok((
            receipt(
                ledger,
                true,
                id,
                *goal_amount,
                "milestone pledge already created".to_owned(),
            ),
            false,
        ));
    }
    // A finished pledge is cleared away in time; its id stays recorded so the signed request
    // that created it cannot create it again.
    if ledger.spent_nullifiers.contains(&id) {
        return Ok((
            reject(
                ledger,
                id,
                "this milestone pledge was created before and has since finished",
            ),
            false,
        ));
    }
    let schedule: Vec<Tranche> = tranches
        .iter()
        .map(|&(share_bps, unlock_unix)| Tranche {
            share_bps,
            unlock_unix,
        })
        .collect();
    let expected = milestone_pledge_create_digest(
        chain,
        creator,
        beneficiary,
        title,
        *goal_amount,
        *deadline_unix,
        &schedule,
        *fee,
        salt,
    );
    let sig_ok = Signature::from_bytes(sig65)
        .is_some_and(|s| creator_pubkey.verify(expected.as_bytes(), &s));
    if creator_pubkey.to_address() != *creator
        || expected != id
        || !sig_ok
        || goal_amount.is_zero()
        || title.is_empty()
        || title.len() > 48
        || !ledger.pockets.contains_key(beneficiary)
    {
        return Ok((
            reject(
                ledger,
                id,
                "invalid milestone pledge signature or beneficiary",
            ),
            false,
        ));
    }
    if let Err(e) = validate_schedule(&schedule, *deadline_unix) {
        return Ok((reject(ledger, id, &e.to_string()), false));
    }
    if let Err(e) = validate_deadline(*deadline_unix, ctx.now_unix) {
        return Ok((reject(ledger, id, &e.to_string()), false));
    }
    if *fee < ctx.min_fee {
        return Ok((reject(ledger, id, "fee below the network minimum"), false));
    }
    let Some(new_balance) = ledger
        .pockets
        .get(creator)
        .and_then(|p| p.state.balance.checked_sub(*fee))
    else {
        return Ok((
            reject(ledger, id, "creator Pocket missing or short of the fee"),
            false,
        ));
    };
    let split = crate::charge_split(ctx.supply_floor_bps, *fee);
    crate::add_unsettled_fee(unsettled_fee_bits, &split);
    // This one record takes the fee from the creator and stores the pledge.
    ledger.append_nosync(WalRecord::UpsertMilestonePledge {
        tx_id: id,
        pledge: StoredMilestonePledge {
            group_pledge_id: id,
            creator: *creator,
            beneficiary: *beneficiary,
            title: title.clone(),
            goal_amount: *goal_amount,
            deadline_unix: *deadline_unix,
            status: MILESTONE_OPEN,
            tranches: schedule,
            released_tranches: 0,
            pledges: Vec::new(),
            vetoes: Vec::new(),
            owed: Vec::new(),
            closed_unix: 0,
        },
        pocket_updates: vec![(*creator, new_balance)],
        fee_burned: split.burned,
    })?;
    ledger.flush_wal()?;
    Ok((
        receipt(
            ledger,
            true,
            id,
            *goal_amount,
            format!(
                "created milestone pledge `{title}` (goal {}, {} tranches)",
                goal_amount.format_symbolic(),
                tranches.len()
            ),
        ),
        true,
    ))
}

/// A [`NodeRpcRequest::JoinGroupPledge`] whose pledge is a milestone pledge.
pub(super) fn handle_join_milestone_pledge(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let NodeRpcRequest::JoinGroupPledge {
        pledge_id,
        group_pledge_id,
        backer,
        backer_pubkey,
        amount,
        fee,
        salt,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    if ledger.spent_nullifiers.contains(pledge_id) {
        return Ok((
            receipt(
                ledger,
                false,
                *pledge_id,
                *amount,
                "pledge already recorded".to_owned(),
            ),
            false,
        ));
    }
    let Some(mut pledge) = ledger.milestone_pledges.get(group_pledge_id).cloned() else {
        return Ok((
            reject(ledger, *group_pledge_id, "group pledge not found"),
            false,
        ));
    };
    let expected = group_pledge_join_digest(chain, group_pledge_id, backer, *amount, *fee, salt);
    let sig_ok =
        Signature::from_bytes(sig65).is_some_and(|s| backer_pubkey.verify(expected.as_bytes(), &s));
    if backer_pubkey.to_address() != *backer
        || expected != *pledge_id
        || !sig_ok
        || amount.is_zero()
        || *fee < ctx.min_fee
    {
        return Ok((
            reject(ledger, *pledge_id, "invalid contribution to a group pledge"),
            false,
        ));
    }
    if pledge.status != MILESTONE_OPEN {
        return Ok((
            reject(
                ledger,
                *pledge_id,
                "this pledge is no longer taking contributions",
            ),
            false,
        ));
    }
    if ctx.now_unix >= pledge.deadline_unix {
        return Ok((
            reject(ledger, *pledge_id, "the pledge's deadline has passed"),
            false,
        ));
    }
    let Some(total_cost) = amount.checked_add(*fee) else {
        return Ok((reject(ledger, *pledge_id, "overflow"), false));
    };
    let Some(balance) = ledger.pockets.get(backer).map(|p| p.state.balance) else {
        return Ok((reject(ledger, *pledge_id, "backer Pocket not found"), false));
    };
    let Some(new_balance) = balance.checked_sub(total_cost) else {
        return Ok((
            reject(ledger, *pledge_id, "insufficient backer balance"),
            false,
        ));
    };
    if let Err(e) = add_pledge(&mut pledge.pledges, *backer, *amount) {
        return Ok((reject(ledger, *pledge_id, &e.to_string()), false));
    }
    let total_now = pledge.total_pledged();
    // The join that reaches the goal funds the pledge. From here on the pot is fixed: no more
    // joins, and the tranches are worked out on exactly this total.
    let funded = total_now >= pledge.goal_amount;
    if funded {
        pledge.status = MILESTONE_FUNDED;
    }
    let message = format!(
        "pledged {} -> `{}` ({} / {}){}",
        amount.format_symbolic(),
        pledge.title,
        total_now.format_symbolic(),
        pledge.goal_amount.format_symbolic(),
        if funded {
            ": funded, the first tranche is released at this seal"
        } else {
            ""
        }
    );
    let split = crate::charge_split(ctx.supply_floor_bps, *fee);
    crate::add_unsettled_fee(unsettled_fee_bits, &split);
    // This one record takes the pledge and the fee from the backer and stores the pledge.
    ledger.append_nosync(WalRecord::UpsertMilestonePledge {
        tx_id: *pledge_id,
        pledge,
        pocket_updates: vec![(*backer, new_balance)],
        fee_burned: split.burned,
    })?;
    ledger.flush_wal()?;
    Ok((
        receipt(ledger, true, *group_pledge_id, total_now, message),
        true,
    ))
}

pub(super) fn handle_veto_group_pledge(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let NodeRpcRequest::VetoGroupPledge {
        veto_id,
        group_pledge_id,
        backer,
        backer_pubkey,
        withdraw,
        fee,
        salt,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    let id = *veto_id;
    // Each signed veto or withdrawal counts once, also after the pledge has been cleared away.
    if ledger.spent_nullifiers.contains(&id) {
        return Ok((
            receipt(
                ledger,
                false,
                id,
                Amount::ZERO,
                "veto already recorded".to_owned(),
            ),
            false,
        ));
    }
    let Some(mut pledge) = ledger.milestone_pledges.get(group_pledge_id).cloned() else {
        let reason = if ledger.group_pledges.contains_key(group_pledge_id) {
            "a plain group pledge has no veto"
        } else {
            "milestone pledge not found"
        };
        return Ok((reject(ledger, id, reason), false));
    };
    let expected = veto_action_digest(chain, group_pledge_id, backer, *withdraw, *fee, salt);
    let sig_ok =
        Signature::from_bytes(sig65).is_some_and(|s| backer_pubkey.verify(expected.as_bytes(), &s));
    if backer_pubkey.to_address() != *backer || expected != id || !sig_ok {
        return Ok((reject(ledger, id, "invalid veto signature"), false));
    }
    if *fee < ctx.min_fee {
        return Ok((reject(ledger, id, "fee below the network minimum"), false));
    }
    match pledge.status {
        MILESTONE_FUNDED => {}
        MILESTONE_OPEN => {
            return Ok((
                reject(ledger, id, "the pledge is not funded yet: nothing to veto"),
                false,
            ));
        }
        _ => {
            return Ok((
                reject(
                    ledger,
                    id,
                    "the pledge has ended: there is nothing left to veto",
                ),
                false,
            ));
        }
    }
    if pledged_by(&pledge.pledges, backer).is_none() {
        return Ok((
            reject(ledger, id, "only a backer of this pledge may veto it"),
            false,
        ));
    }
    let standing = pledge
        .vetoes
        .binary_search_by(|v| v.as_bytes().cmp(backer.as_bytes()));
    match (standing, *withdraw) {
        (Ok(_), false) => {
            return Ok((
                reject(ledger, id, "you have already vetoed this pledge"),
                false,
            ));
        }
        (Err(_), true) => {
            return Ok((reject(ledger, id, "you have no veto to withdraw"), false));
        }
        (Ok(at), true) => {
            pledge.vetoes.remove(at);
        }
        (Err(at), false) => pledge.vetoes.insert(at, *backer),
    }
    let Some(balance) = ledger.pockets.get(backer).map(|p| p.state.balance) else {
        return Ok((reject(ledger, id, "backer Pocket not found"), false));
    };
    let Some(new_balance) = balance.checked_sub(*fee) else {
        return Ok((
            reject(ledger, id, "insufficient balance for the fee"),
            false,
        ));
    };
    let pot = pledge.total_pledged();
    let weight = vetoed_weight(&pledge.pledges, &pledge.vetoes);
    let unreleased = Amount::from_bits(pot.bits() - pledge.released_amount().bits());
    let passes = veto_passes(weight, u128::from(pot.bits()));
    let message = if passes {
        // Every tranche not yet released is cancelled, one that was due and waiting for the
        // beneficiary's Pocket included. The refunds are decided here and paid by the
        // settlement that follows this seal's operations.
        let refunds = match pro_rata_refund(unreleased, &pledge.pledges) {
            Ok(refunds) => refunds,
            Err(e) => return Ok((reject(ledger, id, &e.to_string()), false)),
        };
        pledge.status = MILESTONE_VETOED;
        pledge.owed = refunds.into_iter().filter(|(_, a)| !a.is_zero()).collect();
        pledge.closed_unix = ctx.now_unix;
        format!(
            "veto passed: `{}` is stopped and {} goes back to its backers",
            pledge.title,
            unreleased.format_symbolic()
        )
    } else if *withdraw {
        format!("veto withdrawn from `{}`", pledge.title)
    } else {
        format!(
            "veto recorded on `{}`: {} of {} pledged has vetoed; more than half stops it",
            pledge.title,
            Amount::from_bits(weight.min(u128::from(u64::MAX)) as u64).format_symbolic(),
            pot.format_symbolic()
        )
    };
    let split = crate::charge_split(ctx.supply_floor_bps, *fee);
    crate::add_unsettled_fee(unsettled_fee_bits, &split);
    // This one record takes the fee from the backer and stores the veto. It credits nobody.
    ledger.append_nosync(WalRecord::UpsertMilestonePledge {
        tx_id: id,
        pledge,
        pocket_updates: vec![(*backer, new_balance)],
        fee_burned: split.burned,
    })?;
    ledger.flush_wal()?;
    let refunded = if passes { unreleased } else { Amount::ZERO };
    Ok((
        receipt(ledger, true, *group_pledge_id, refunded, message),
        true,
    ))
}

/// The reply to [`NodeRpcRequest::GetMilestonePledge`].
pub(super) fn milestone_pledge_status(
    ledger: &PersistentLedger,
    group_pledge_id: &Hash32,
    backer: Option<&Address>,
) -> NodeRpcResponse {
    let Some(p) = ledger.milestone_pledges.get(group_pledge_id) else {
        return NodeRpcResponse::MilestonePledgeStatus {
            found: false,
            title: String::new(),
            creator: Address::from_bytes([0; 32]),
            beneficiary: Address::from_bytes([0; 32]),
            goal_amount: Amount::ZERO,
            deadline_unix: 0,
            status: 0,
            tranches: Vec::new(),
            released_tranches: 0,
            total_pledged: Amount::ZERO,
            released_amount: Amount::ZERO,
            held_amount: Amount::ZERO,
            backer_count: 0,
            veto_count: 0,
            veto_weight: Amount::ZERO,
            veto_refund: Amount::ZERO,
            backer_pledged: Amount::ZERO,
            backer_vetoed: false,
            backer_refund: Amount::ZERO,
            backer_owed: Amount::ZERO,
        };
    };
    let pot = p.total_pledged();
    let released = p.released_amount();
    let amounts = tranche_amounts(pot, &p.tranches);
    let veto_refund = if p.status == MILESTONE_FUNDED {
        Amount::from_bits(pot.bits().saturating_sub(released.bits()))
    } else {
        Amount::ZERO
    };
    let backer_refund = backer
        .filter(|_| p.status == MILESTONE_FUNDED)
        .and_then(|b| {
            pro_rata_refund(veto_refund, &p.pledges)
                .ok()?
                .into_iter()
                .find(|(a, _)| a == b)
        })
        .map_or(Amount::ZERO, |(_, a)| a);
    NodeRpcResponse::MilestonePledgeStatus {
        found: true,
        title: p.title.clone(),
        creator: p.creator,
        beneficiary: p.beneficiary,
        goal_amount: p.goal_amount,
        deadline_unix: p.deadline_unix,
        status: p.status,
        tranches: p
            .tranches
            .iter()
            .zip(amounts)
            .map(|(t, amount)| (t.share_bps, t.unlock_unix, amount))
            .collect(),
        released_tranches: p.released_tranches,
        total_pledged: pot,
        released_amount: released,
        held_amount: Amount::from_bits(p.held_bits().min(u128::from(u64::MAX)) as u64),
        backer_count: p.pledges.len() as u16,
        veto_count: p.vetoes.len() as u16,
        veto_weight: Amount::from_bits(
            vetoed_weight(&p.pledges, &p.vetoes).min(u128::from(u64::MAX)) as u64,
        ),
        veto_refund,
        backer_pledged: backer
            .and_then(|b| pledged_by(&p.pledges, b))
            .unwrap_or(Amount::ZERO),
        backer_vetoed: backer.is_some_and(|b| p.vetoes.contains(b)),
        backer_refund,
        backer_owed: backer
            .and_then(|b| p.owed.iter().find(|(a, _)| a == b))
            .map_or(Amount::ZERO, |(_, a)| *a),
    }
}

/// Pays out of every milestone pledge what has fallen due by `time_unix`, and returns how
/// many pledges changed. `time_unix` is a seal's time, and this runs after the operations the
/// seal lists, so every node pays the same things at the same point in the order.
///
/// - An open pledge whose deadline has come is refunded: each backer is owed their pledge.
/// - A funded pledge's due tranches go to the beneficiary: the first at once, each later one
///   from its unlock time. After the last, the pledge is completed.
/// - Refunds owed after a missed goal or a veto go to their backers.
///
/// Everything here is a credit. A credit to an address that has no Pocket, or that would
/// overflow one, is not made: the tranche stays unreleased, or the refund stays owed, the
/// money stays held by the pledge, and the next seal tries again. One backer without a Pocket
/// therefore never holds up the others. Settlement records are written under the pledge's own
/// id, which is already spent, so they add no nullifier.
pub fn settle_milestone_pledges(
    ledger: &mut PersistentLedger,
    time_unix: u64,
) -> io::Result<usize> {
    let live: Vec<Hash32> = ledger
        .milestone_pledges
        .values()
        .filter(|p| p.is_live())
        .map(|p| p.group_pledge_id)
        .collect();
    let mut changed = 0;
    for id in live {
        let Some(mut pledge) = ledger.milestone_pledges.get(&id).cloned() else {
            continue;
        };
        let mut credits: Vec<(Address, Amount)> = Vec::new();
        let mut dirty = false;
        if pledge.status == MILESTONE_OPEN && time_unix >= pledge.deadline_unix {
            // A join that reaches the goal funds the pledge at once, so an open pledge at its
            // deadline is below its goal.
            pledge.status = MILESTONE_REFUNDED;
            pledge.owed = pledge.pledges.clone();
            dirty = true;
        }
        match pledge.status {
            MILESTONE_FUNDED => {
                let released = usize::from(pledge.released_tranches);
                let due = tranches_due(&pledge.tranches, time_unix);
                if due > released {
                    let pay: u64 = tranche_amounts(pledge.total_pledged(), &pledge.tranches)
                        [released..due]
                        .iter()
                        .map(|a| a.bits())
                        .sum();
                    let credited = ledger
                        .pockets
                        .get(&pledge.beneficiary)
                        .and_then(|p| p.state.balance.checked_add(Amount::from_bits(pay)));
                    if let Some(new_balance) = credited {
                        credits.push((pledge.beneficiary, new_balance));
                        pledge.released_tranches = due as u8;
                        if due == pledge.tranches.len() {
                            pledge.status = MILESTONE_COMPLETED;
                        }
                        dirty = true;
                    }
                }
            }
            MILESTONE_REFUNDED | MILESTONE_VETOED => {
                let mut still_owed = Vec::new();
                for (backer, amount) in std::mem::take(&mut pledge.owed) {
                    let credited = ledger
                        .pockets
                        .get(&backer)
                        .and_then(|p| p.state.balance.checked_add(amount));
                    match credited {
                        Some(new_balance) => {
                            credits.push((backer, new_balance));
                            dirty = true;
                        }
                        None => still_owed.push((backer, amount)),
                    }
                }
                pledge.owed = still_owed;
            }
            _ => {}
        }
        if !dirty {
            continue;
        }
        if !pledge.is_live() {
            pledge.closed_unix = time_unix;
        }
        ledger.append_nosync(WalRecord::UpsertMilestonePledge {
            tx_id: id,
            pledge,
            pocket_updates: credits,
            fee_burned: Amount::ZERO,
        })?;
        changed += 1;
    }
    if changed > 0 {
        ledger.flush_wal()?;
    }
    Ok(changed)
}

/// The reply to [`NodeRpcRequest::ListMilestonePledges`]: every milestone pledge the node
/// holds that `address` created, receives or backs, open and funded ones first, at most
/// [`xcr_net::MAX_MILESTONE_PLEDGE_LIST`].
pub(super) fn milestone_pledge_list(
    ledger: &PersistentLedger,
    address: &Address,
) -> NodeRpcResponse {
    let mut found: Vec<(Hash32, String, u8, u8)> = ledger
        .milestone_pledges
        .values()
        .filter_map(|p| {
            let relation = u8::from(p.creator == *address)
                | (u8::from(p.beneficiary == *address) << 1)
                | (u8::from(p.pledges.iter().any(|(b, _)| b == address)) << 2);
            (relation != 0).then(|| (p.group_pledge_id, p.title.clone(), p.status, relation))
        })
        .collect();
    // Live first (open, then funded), then the ones that ended; by id within each.
    found.sort_by_key(|(id, _, status, _)| {
        (
            !matches!(*status, MILESTONE_OPEN | MILESTONE_FUNDED),
            *status,
            *id,
        )
    });
    let truncated = found.len() > xcr_net::MAX_MILESTONE_PLEDGE_LIST;
    found.truncate(xcr_net::MAX_MILESTONE_PLEDGE_LIST);
    NodeRpcResponse::MilestonePledgeList {
        pledges: found,
        truncated,
    }
}
