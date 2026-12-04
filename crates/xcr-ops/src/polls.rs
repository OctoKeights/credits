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

//! Advisory polls (practice network only): open a poll, delegate voting weight, vote, and the
//! summary query.

use std::collections::{BTreeMap, BTreeSet};

use xcr_contracts::polls_and_deposit_filter::{
    check_poll_parameter, poll_create_digest, poll_delegate_digest, poll_vote_digest,
    verify_gov_or_shield_sig_in,
};
use xcr_state::{LedgerState, StoredPoll, WalRecord};
use xcr_types::{Address, Amount, ChainDomain};
use xcr_wire::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::{Change, Ctx, Outcome, charge_split, reject, unchanged};

/// Why a network without polls (mainnet) refuses polls, votes and vote
/// delegation. See `docs/UPGRADES.md`.
pub const POLLS_NOT_ON_THIS_NETWORK: &str = "polls are not part of this network: rule changes go through compute-signalled upgrades (docs/UPGRADES.md)";

/// `PollAction`: opens a poll for the minimum fee (`kind` 0), delegates the actor's voting
/// weight (1) or records the actor's vote (2). One `UpsertGovOrShield` record. Refused where
/// [`Ctx::polls_enabled`] is off.
pub fn action(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let NodeRpcRequest::PollAction {
        kind,
        tx_id,
        actor,
        actor_pubkey,
        target_id,
        title,
        param_key,
        param_value,
        deadline_unix,
        choice,
        salt,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    if !ctx.polls_enabled {
        return reject(state, *tx_id, POLLS_NOT_ON_THIS_NETWORK);
    }
    if state.spent_nullifiers.contains(tx_id) {
        return unchanged(state, *tx_id, Amount::ZERO, "poll action already recorded");
    }
    if !state.pockets.contains_key(actor) {
        return reject(state, *tx_id, "actor Pocket not found");
    }
    match *kind {
        0 => {
            if let Err(unconst) = check_poll_parameter(param_key, *param_value) {
                return reject(state, *tx_id, unconst);
            }
            let expected = poll_create_digest(
                chain,
                actor,
                title,
                param_key,
                *param_value,
                *deadline_unix,
                salt,
            );
            if expected != *tx_id
                || title.is_empty()
                || !verify_gov_or_shield_sig_in(state, actor_pubkey, actor, tx_id, sig65)
            {
                return reject(state, *tx_id, "invalid poll signature");
            }
            if *deadline_unix <= ctx.now_unix {
                return reject(state, *tx_id, "the poll's deadline has already passed");
            }
            let cur_bal = state.pockets[actor].state.balance;
            let Some(new_bal) = cur_bal.checked_sub(ctx.min_fee) else {
                return reject(state, *tx_id, "insufficient fee balance");
            };
            let fs = charge_split(ctx.supply_floor_bps, ctx.min_fee);
            Change::receipt(
                vec![WalRecord::UpsertGovOrShield {
                    tx_id: *tx_id,
                    poll: Some(StoredPoll {
                        poll_id: *tx_id,
                        proposer: *actor,
                        title: title.clone(),
                        param_key: param_key.clone(),
                        param_value: *param_value,
                        deadline_unix: *deadline_unix,
                        votes: Vec::new(),
                    }),
                    delegate_update: None,
                    shield: None,
                    pocket_updates: vec![(*actor, new_bal)],
                    fee_burned: fs.burned,
                }],
                Some(fs),
                *tx_id,
                Amount::ZERO,
                format!("constitutional poll `{title}` ({param_key}={param_value}) opened"),
            )
        }
        1 => {
            let delegate = Address::from_bytes(target_id.0);
            let expected = poll_delegate_digest(chain, actor, &delegate, salt);
            if expected != *tx_id
                || !verify_gov_or_shield_sig_in(state, actor_pubkey, actor, tx_id, sig65)
            {
                return reject(state, *tx_id, "invalid delegate delegate sig");
            }
            // The record moves no XCR, so the actor's balance after it is the balance now.
            Change::receipt(
                vec![WalRecord::UpsertGovOrShield {
                    tx_id: *tx_id,
                    poll: None,
                    delegate_update: Some((*actor, delegate)),
                    shield: None,
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                }],
                None,
                *tx_id,
                state.pockets[actor].state.balance,
                format!(
                    "liquid delegate voting power delegated to {} (0 XCR locked)",
                    delegate.short_hex()
                ),
            )
        }
        2 => {
            let Some(mut prop) = state.polls.get(target_id).cloned() else {
                return reject(state, *target_id, "poll not found");
            };
            let expected = poll_vote_digest(chain, target_id, actor, *choice);
            if *choice > 2
                || expected != *tx_id
                || !verify_gov_or_shield_sig_in(state, actor_pubkey, actor, tx_id, sig65)
            {
                return reject(state, *tx_id, "invalid poll vote signature");
            }
            // A poll closes at its deadline: votes after it are not counted.
            if ctx.now_unix >= prop.deadline_unix {
                return reject(state, *tx_id, "this poll has closed");
            }
            if let Some(slot) = prop.votes.iter_mut().find(|(v, _)| v == actor) {
                slot.1 = *choice;
            } else {
                prop.votes.push((*actor, *choice));
            }
            let label = match *choice {
                1 => "YES",
                0 => "NO",
                _ => "ABSTAIN",
            };
            // The record moves no XCR, so the actor's balance after it is the balance now.
            Change::receipt(
                vec![WalRecord::UpsertGovOrShield {
                    tx_id: *tx_id,
                    poll: Some(prop),
                    delegate_update: None,
                    shield: None,
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                }],
                None,
                *target_id,
                state.pockets[actor].state.balance,
                format!("recorded `{label}` vote on poll"),
            )
        }
        _ => reject(state, *tx_id, "unknown poll action"),
    }
}

/// `GetPollSummary`: the 16 newest polls with their weighted tallies, and how many distinct
/// delegates hold delegated weight. A direct vote overrides its voter's delegate's vote.
///
/// The tallies are sums, so they do not depend on the order voters are visited in; ordered
/// maps keep this crate free of a randomly seeded hasher.
pub fn summary(req: &NodeRpcRequest, state: &LedgerState) -> Outcome {
    let NodeRpcRequest::GetPollSummary = req else {
        unreachable!("dispatched by request type")
    };
    let mut distinct_delegates = BTreeSet::new();
    let mut delegate_weight_sum: BTreeMap<Address, u128> = BTreeMap::new();
    for (&delegator, &delegate) in &state.poll_delegations {
        distinct_delegates.insert(delegate);
        if let Some(sp) = state.pockets.get(&delegator) {
            *delegate_weight_sum.entry(delegate).or_insert(0) += sp.state.balance.bits() as u128;
        }
    }
    let choice_bucket = |ch: u8| -> usize {
        match ch {
            0 => 0,
            1 => 1,
            _ => 2,
        }
    };
    let polls = state
        .polls
        .values()
        .rev()
        .take(16)
        .map(|p| {
            let direct_map: BTreeMap<Address, u8> = p.votes.iter().copied().collect();
            let mut tallies = [0u128; 3];
            for (&voter, &ch) in &direct_map {
                let own_w = state
                    .pockets
                    .get(&voter)
                    .map_or(0u128, |sp| sp.state.balance.bits() as u128);
                let del_w = delegate_weight_sum.get(&voter).copied().unwrap_or(0);
                tallies[choice_bucket(ch)] += own_w + del_w;
            }
            // Direct vote overrides delegate vote (also handles self-delegation `delegate == voter`):
            for &voter in direct_map.keys() {
                if let Some(&delegate) = state.poll_delegations.get(&voter)
                    && let Some(&delegate_ch) = direct_map.get(&delegate)
                    && let Some(sp) = state.pockets.get(&voter)
                {
                    tallies[choice_bucket(delegate_ch)] -= sp.state.balance.bits() as u128;
                }
            }
            let no_bits = tallies[0].min(u64::MAX as u128) as u64;
            let yes_bits = tallies[1].min(u64::MAX as u128) as u64;
            let abs_bits = tallies[2].min(u64::MAX as u128) as u64;
            (
                p.poll_id,
                p.title.clone(),
                p.param_key.clone(),
                p.param_value,
                yes_bits,
                no_bits,
                abs_bits,
                p.deadline_unix,
            )
        })
        .collect();
    Outcome::Answer(NodeRpcResponse::PollSnapshot {
        polls,
        total_delegates: distinct_delegates.len() as u32,
    })
}
