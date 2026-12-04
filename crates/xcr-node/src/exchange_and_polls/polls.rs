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

//! Polls: actions and the summary query.

use super::*;
use xcr_types::ChainDomain;

pub(super) fn handle_poll_action(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx {
        min_fee,
        polls_enabled,
        now_unix,
        ..
    } = *ctx;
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
    if !polls_enabled {
        return Ok((reject(ledger, *tx_id, POLLS_NOT_ON_THIS_NETWORK), false));
    }
    {
        if ledger.spent_nullifiers.contains(tx_id) {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: *tx_id,
                    amount: Amount::ZERO,
                    new_state_root: ledger.state_merkle_root(),
                    message: "poll action already recorded".to_owned(),
                },
                false,
            ));
        }
        if !ledger.pockets.contains_key(actor) {
            return Ok((reject(ledger, *tx_id, "actor Pocket not found"), false));
        }
        match *kind {
            0 => {
                if let Err(unconst) = check_poll_parameter(param_key, *param_value) {
                    return Ok((reject(ledger, *tx_id, unconst), false));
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
                    || !verify_gov_or_shield_sig(actor_pubkey, actor, tx_id, sig65)
                {
                    return Ok((reject(ledger, *tx_id, "invalid poll signature"), false));
                }
                if *deadline_unix <= now_unix {
                    return Ok((
                        reject(ledger, *tx_id, "the poll's deadline has already passed"),
                        false,
                    ));
                }
                let cur_bal = ledger.pockets[actor].state.balance;
                let Some(new_bal) = cur_bal.checked_sub(min_fee) else {
                    return Ok((reject(ledger, *tx_id, "insufficient fee balance"), false));
                };
                let fs = crate::charge_split(ctx.supply_floor_bps, min_fee);
                crate::add_unsettled_fee(unsettled_fee_bits, &fs);
                ledger.append_nosync(WalRecord::UpsertGovOrShield {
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
                })?;
                ledger.flush_wal()?;
                Ok((
                    NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        contract_id: *tx_id,
                        amount: Amount::ZERO,
                        new_state_root: ledger.state_merkle_root(),
                        message: format!(
                            "constitutional poll `{title}` ({param_key}={param_value}) opened"
                        ),
                    },
                    true,
                ))
            }
            1 => {
                let delegate = Address::from_bytes(target_id.0);
                let expected = poll_delegate_digest(chain, actor, &delegate, salt);
                if expected != *tx_id
                    || !verify_gov_or_shield_sig(actor_pubkey, actor, tx_id, sig65)
                {
                    return Ok((
                        reject(ledger, *tx_id, "invalid delegate delegate sig"),
                        false,
                    ));
                }
                ledger.append_nosync(WalRecord::UpsertGovOrShield {
                    tx_id: *tx_id,
                    poll: None,
                    delegate_update: Some((*actor, delegate)),
                    shield: None,
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
                ledger.flush_wal()?;
                Ok((
                    NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        contract_id: *tx_id,
                        amount: ledger.pockets[actor].state.balance,
                        new_state_root: ledger.state_merkle_root(),
                        message: format!(
                            "liquid delegate voting power delegated to {} (0 XCR locked)",
                            delegate.short_hex()
                        ),
                    },
                    true,
                ))
            }
            2 => {
                let Some(mut prop) = ledger.polls.get(target_id).cloned() else {
                    return Ok((reject(ledger, *target_id, "poll not found"), false));
                };
                let expected = poll_vote_digest(chain, target_id, actor, *choice);
                if *choice > 2
                    || expected != *tx_id
                    || !verify_gov_or_shield_sig(actor_pubkey, actor, tx_id, sig65)
                {
                    return Ok((reject(ledger, *tx_id, "invalid poll vote signature"), false));
                }
                // A poll closes at its deadline: votes after it are not counted.
                if now_unix >= prop.deadline_unix {
                    return Ok((reject(ledger, *tx_id, "this poll has closed"), false));
                }
                if let Some(slot) = prop.votes.iter_mut().find(|(v, _)| v == actor) {
                    slot.1 = *choice;
                } else {
                    prop.votes.push((*actor, *choice));
                }
                ledger.append_nosync(WalRecord::UpsertGovOrShield {
                    tx_id: *tx_id,
                    poll: Some(prop),
                    delegate_update: None,
                    shield: None,
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
                ledger.flush_wal()?;
                let label = match *choice {
                    1 => "YES",
                    0 => "NO",
                    _ => "ABSTAIN",
                };
                Ok((
                    NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        contract_id: *target_id,
                        amount: ledger.pockets[actor].state.balance,
                        new_state_root: ledger.state_merkle_root(),
                        message: format!("recorded `{label}` vote on poll"),
                    },
                    true,
                ))
            }
            _ => Ok((reject(ledger, *tx_id, "unknown poll action"), false)),
        }
    }
}

pub(super) fn handle_get_poll_summary(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _unsettled_fee_bits: &mut i64,
) -> io::Result<(NodeRpcResponse, bool)> {
    let NodeRpcRequest::GetPollSummary = req else {
        unreachable!("dispatched by request type")
    };
    {
        let mut distinct_delegates = BTreeSet::new();
        let mut delegate_weight_sum: HashMap<Address, u128> =
            HashMap::with_capacity(ledger.poll_delegations.len());
        for (&delegator, &delegate) in &ledger.poll_delegations {
            distinct_delegates.insert(delegate);
            if let Some(sp) = ledger.pockets.get(&delegator) {
                *delegate_weight_sum.entry(delegate).or_insert(0) +=
                    sp.state.balance.bits() as u128;
            }
        }
        let choice_bucket = |ch: u8| -> usize {
            match ch {
                0 => 0,
                1 => 1,
                _ => 2,
            }
        };
        let polls = ledger
            .polls
            .values()
            .rev()
            .take(16)
            .map(|p| {
                let direct_map: HashMap<Address, u8> = p.votes.iter().copied().collect();
                let mut tallies = [0u128; 3];
                for (&voter, &ch) in &direct_map {
                    let own_w = ledger
                        .pockets
                        .get(&voter)
                        .map_or(0u128, |sp| sp.state.balance.bits() as u128);
                    let del_w = delegate_weight_sum.get(&voter).copied().unwrap_or(0);
                    tallies[choice_bucket(ch)] += own_w + del_w;
                }
                // Direct vote overrides delegate vote (also handles self-delegation `delegate == voter`):
                for &voter in direct_map.keys() {
                    if let Some(&delegate) = ledger.poll_delegations.get(&voter)
                        && let Some(&delegate_ch) = direct_map.get(&delegate)
                        && let Some(sp) = ledger.pockets.get(&voter)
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
        Ok((
            NodeRpcResponse::PollSnapshot {
                polls,
                total_delegates: distinct_delegates.len() as u32,
            },
            false,
        ))
    }
}
