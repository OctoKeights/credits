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
//! 1. **Create** (`CreateMilestonePledge`): the creator signs the terms and
//!    the tranche schedule. Free, like a plain pledge.
//! 2. **Join** (`JoinGroupPledge`, the plain pledge's request): a backer
//!    pays in before the deadline. The join that brings the total to the goal marks the
//!    pledge funded, and it takes no more.
//! 3. **Veto** (`VetoGroupPledge`): a backer of a funded pledge casts a
//!    veto or withdraws theirs, for the minimum fee. When the backers who vetoed have pledged
//!    strictly more than half of the pot, the pledge ends as vetoed and the unreleased part
//!    is split among all backers pro rata. The record only decides the refunds; it pays
//!    nobody.
//!
//! Money leaves a milestone pledge in one place only, [`settle`], which
//! every node runs at each seal after the seal's operations, at the seal's time. It credits
//! and never debits: tranches that have fallen due go to the beneficiary, refunds that are
//! owed go to the backers, and a pledge that reached its deadline below its goal is refunded.
//! A credit whose Pocket does not exist (it may have been archived) is not made: the money
//! stays held by the pledge and is tried again at every later seal.

use std::collections::BTreeMap;

use xcr_contracts::group_pledges::group_pledge_join_digest;
use xcr_contracts::key_rotation::may_act;
use xcr_contracts::milestone_pledges::{
    Tranche, add_pledge, milestone_pledge_create_digest, pledged_by, pro_rata_refund,
    tranche_amounts, tranches_due, validate_deadline, validate_schedule, veto_action_digest,
    veto_passes, vetoed_weight,
};
use xcr_crypto::Signature;
use xcr_state::{
    LedgerState, MILESTONE_COMPLETED, MILESTONE_FUNDED, MILESTONE_OPEN, MILESTONE_REFUNDED,
    MILESTONE_VETOED, StoredMilestonePledge, WalRecord,
};
use xcr_types::{Address, Amount, ChainDomain, Hash32};
use xcr_wire::rpc::{MAX_MILESTONE_PLEDGE_LIST, NodeRpcRequest, NodeRpcResponse};

use crate::{Change, Ctx, Outcome, charge_split, reject, unchanged};

/// A receipt that is not accepted and not prefixed "rejected:" (a repeated request).
fn refused(state: &LedgerState, id: Hash32, amount: Amount, message: &str) -> Outcome {
    Outcome::Answer(NodeRpcResponse::ContractReceipt {
        accepted: false,
        contract_id: id,
        amount,
        new_state_root: state.state_merkle_root(),
        message: message.to_owned(),
    })
}

/// `CreateMilestonePledge`: records the pledge and its tranche schedule; the creator pays the
/// fee.
pub fn create(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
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
    if state.milestone_pledges.contains_key(&id) {
        return unchanged(state, id, *goal_amount, "milestone pledge already created");
    }
    // A finished pledge is cleared away in time; its id stays recorded so the signed request
    // that created it cannot create it again.
    if state.spent_nullifiers.contains(&id) {
        return reject(
            state,
            id,
            "this milestone pledge was created before and has since finished",
        );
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
    if !may_act(state, creator, creator_pubkey)
        || expected != id
        || !sig_ok
        || goal_amount.is_zero()
        || title.is_empty()
        || title.len() > 48
        || !state.pockets.contains_key(beneficiary)
    {
        return reject(
            state,
            id,
            "invalid milestone pledge signature or beneficiary",
        );
    }
    if let Err(e) = validate_schedule(&schedule, *deadline_unix) {
        return reject(state, id, &e.to_string());
    }
    if let Err(e) = validate_deadline(*deadline_unix, ctx.now_unix) {
        return reject(state, id, &e.to_string());
    }
    if *fee < ctx.min_fee {
        return reject(state, id, "fee below the network minimum");
    }
    let Some(new_balance) = state
        .pockets
        .get(creator)
        .and_then(|p| p.state.balance.checked_sub(*fee))
    else {
        return reject(state, id, "creator Pocket missing or short of the fee");
    };
    let split = charge_split(ctx.supply_floor_bps, *fee);
    // This one record takes the fee from the creator and stores the pledge.
    Change::receipt(
        vec![WalRecord::UpsertMilestonePledge {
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
        }],
        Some(split),
        id,
        *goal_amount,
        format!(
            "created milestone pledge `{title}` (goal {}, {} tranches)",
            goal_amount.format_symbolic(),
            tranches.len()
        ),
    )
}

/// A `JoinGroupPledge` whose pledge is a milestone pledge.
pub fn join(chain: &ChainDomain, req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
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
    if state.spent_nullifiers.contains(pledge_id) {
        return refused(state, *pledge_id, *amount, "pledge already recorded");
    }
    let Some(pledge) = state.milestone_pledges.get(group_pledge_id) else {
        return reject(state, *group_pledge_id, "group pledge not found");
    };
    let expected = group_pledge_join_digest(chain, group_pledge_id, backer, *amount, *fee, salt);
    let sig_ok =
        Signature::from_bytes(sig65).is_some_and(|s| backer_pubkey.verify(expected.as_bytes(), &s));
    if !may_act(state, backer, backer_pubkey)
        || expected != *pledge_id
        || !sig_ok
        || amount.is_zero()
        || *fee < ctx.min_fee
    {
        return reject(state, *pledge_id, "invalid contribution to a group pledge");
    }
    if pledge.status != MILESTONE_OPEN {
        return reject(
            state,
            *pledge_id,
            "this pledge is no longer taking contributions",
        );
    }
    if ctx.now_unix >= pledge.deadline_unix {
        return reject(state, *pledge_id, "the pledge's deadline has passed");
    }
    let Some(total_cost) = amount.checked_add(*fee) else {
        return reject(state, *pledge_id, "overflow");
    };
    let Some(balance) = state.pockets.get(backer).map(|p| p.state.balance) else {
        return reject(state, *pledge_id, "backer Pocket not found");
    };
    let Some(new_balance) = balance.checked_sub(total_cost) else {
        return reject(state, *pledge_id, "insufficient backer balance");
    };
    let mut pledge = pledge.clone();
    if let Err(e) = add_pledge(&mut pledge.pledges, *backer, *amount) {
        return reject(state, *pledge_id, &e.to_string());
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
    let split = charge_split(ctx.supply_floor_bps, *fee);
    // This one record takes the pledge and the fee from the backer and stores the pledge.
    Change::receipt(
        vec![WalRecord::UpsertMilestonePledge {
            tx_id: *pledge_id,
            pledge,
            pocket_updates: vec![(*backer, new_balance)],
            fee_burned: split.burned,
        }],
        Some(split),
        *group_pledge_id,
        total_now,
        message,
    )
}

/// A `FinalizeGroupPledge` whose pledge is a milestone pledge: refused, because a milestone
/// pledge settles by itself at each seal ([`settle`]).
pub fn finalize(req: &NodeRpcRequest, state: &LedgerState) -> Outcome {
    let NodeRpcRequest::FinalizeGroupPledge { group_pledge_id } = req else {
        unreachable!("dispatched by request type")
    };
    reject(
        state,
        *group_pledge_id,
        "a milestone pledge settles by itself at each seal",
    )
}

/// `VetoGroupPledge`: a backer of a funded milestone pledge casts or withdraws a veto, for the
/// minimum fee. A veto that passes decides the refunds, which [`settle`] pays.
pub fn veto(chain: &ChainDomain, req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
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
    if state.spent_nullifiers.contains(&id) {
        return refused(state, id, Amount::ZERO, "veto already recorded");
    }
    let Some(pledge) = state.milestone_pledges.get(group_pledge_id) else {
        let reason = if state.group_pledges.contains_key(group_pledge_id) {
            "a plain group pledge has no veto"
        } else {
            "milestone pledge not found"
        };
        return reject(state, id, reason);
    };
    let expected = veto_action_digest(chain, group_pledge_id, backer, *withdraw, *fee, salt);
    let sig_ok =
        Signature::from_bytes(sig65).is_some_and(|s| backer_pubkey.verify(expected.as_bytes(), &s));
    if !may_act(state, backer, backer_pubkey) || expected != id || !sig_ok {
        return reject(state, id, "invalid veto signature");
    }
    if *fee < ctx.min_fee {
        return reject(state, id, "fee below the network minimum");
    }
    match pledge.status {
        MILESTONE_FUNDED => {}
        MILESTONE_OPEN => {
            return reject(state, id, "the pledge is not funded yet: nothing to veto");
        }
        _ => {
            return reject(
                state,
                id,
                "the pledge has ended: there is nothing left to veto",
            );
        }
    }
    if pledged_by(&pledge.pledges, backer).is_none() {
        return reject(state, id, "only a backer of this pledge may veto it");
    }
    let mut pledge = pledge.clone();
    let standing = pledge
        .vetoes
        .binary_search_by(|v| v.as_bytes().cmp(backer.as_bytes()));
    match (standing, *withdraw) {
        (Ok(_), false) => {
            return reject(state, id, "you have already vetoed this pledge");
        }
        (Err(_), true) => {
            return reject(state, id, "you have no veto to withdraw");
        }
        (Ok(at), true) => {
            pledge.vetoes.remove(at);
        }
        (Err(at), false) => pledge.vetoes.insert(at, *backer),
    }
    let Some(balance) = state.pockets.get(backer).map(|p| p.state.balance) else {
        return reject(state, id, "backer Pocket not found");
    };
    let Some(new_balance) = balance.checked_sub(*fee) else {
        return reject(state, id, "insufficient balance for the fee");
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
            Err(e) => return reject(state, id, &e.to_string()),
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
    let split = charge_split(ctx.supply_floor_bps, *fee);
    let refunded = if passes { unreleased } else { Amount::ZERO };
    // This one record takes the fee from the backer and stores the veto. It credits nobody.
    Change::receipt(
        vec![WalRecord::UpsertMilestonePledge {
            tx_id: id,
            pledge,
            pocket_updates: vec![(*backer, new_balance)],
            fee_burned: split.burned,
        }],
        Some(split),
        *group_pledge_id,
        refunded,
        message,
    )
}

/// `GetMilestonePledge`: a pledge's terms and state, and `backer`'s part in it.
pub fn status(req: &NodeRpcRequest, state: &LedgerState) -> Outcome {
    let NodeRpcRequest::GetMilestonePledge {
        group_pledge_id,
        backer,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    Outcome::Answer(milestone_pledge_status(
        state,
        group_pledge_id,
        backer.as_ref(),
    ))
}

fn milestone_pledge_status(
    state: &LedgerState,
    group_pledge_id: &Hash32,
    backer: Option<&Address>,
) -> NodeRpcResponse {
    let Some(p) = state.milestone_pledges.get(group_pledge_id) else {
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

/// `ListMilestonePledges`: every milestone pledge that `address` created, receives or backs,
/// open and funded ones first, at most [`MAX_MILESTONE_PLEDGE_LIST`].
pub fn list(req: &NodeRpcRequest, state: &LedgerState) -> Outcome {
    let NodeRpcRequest::ListMilestonePledges { address } = req else {
        unreachable!("dispatched by request type")
    };
    let mut found: Vec<(Hash32, String, u8, u8)> = state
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
    let truncated = found.len() > MAX_MILESTONE_PLEDGE_LIST;
    found.truncate(MAX_MILESTONE_PLEDGE_LIST);
    Outcome::Answer(NodeRpcResponse::MilestonePledgeList {
        pledges: found,
        truncated,
    })
}

/// What every milestone pledge pays out at a seal at `time_unix`: the records to write, in
/// order, one for each pledge that changed. `time_unix` is the seal's time, and the node runs
/// this after the operations the seal lists, so every node pays the same things at the same
/// point in the order.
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
///
/// Each pledge's credits are worked out on the balances as the records before it leave them
/// (a Pocket paid by two pledges at one seal is credited twice), exactly as if each record
/// were written before the next pledge is looked at.
pub fn settle(state: &LedgerState, time_unix: u64) -> Vec<WalRecord> {
    // Balances the records already returned set, over the state's own.
    let mut written: BTreeMap<Address, Amount> = BTreeMap::new();
    let balance = |written: &BTreeMap<Address, Amount>, addr: &Address| {
        state
            .pockets
            .get(addr)
            .map(|p| written.get(addr).copied().unwrap_or(p.state.balance))
    };
    let mut records = Vec::new();
    for pledge in state.milestone_pledges.values().filter(|p| p.is_live()) {
        let id = pledge.group_pledge_id;
        let mut pledge = pledge.clone();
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
                    let credited = balance(&written, &pledge.beneficiary)
                        .and_then(|b| b.checked_add(Amount::from_bits(pay)));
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
                    let credited = balance(&written, &backer).and_then(|b| b.checked_add(amount));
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
        // Writing the record sets these balances, in this order.
        for (addr, new_balance) in &credits {
            written.insert(*addr, *new_balance);
        }
        records.push(WalRecord::UpsertMilestonePledge {
            tx_id: id,
            pledge,
            pocket_updates: credits,
            fee_burned: Amount::ZERO,
        });
    }
    records
}
