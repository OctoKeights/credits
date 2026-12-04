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

//! Group pledges: create, join and finalize.

use super::*;
use xcr_types::ChainDomain;

pub(super) fn handle_create_group_pledge(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx {
        min_fee, now_unix, ..
    } = *ctx;
    let NodeRpcRequest::CreateGroupPledge {
        group_pledge_id,
        creator,
        creator_pubkey,
        beneficiary,
        title,
        goal_amount,
        deadline_unix,
        fee,
        salt,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        if ledger.group_pledges.contains_key(group_pledge_id) {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: *group_pledge_id,
                    amount: *goal_amount,
                    new_state_root: ledger.state_merkle_root(),
                    message: "group pledge already created".to_owned(),
                },
                false,
            ));
        }
        // A finished pledge is cleared away in time; its id stays recorded so the signed
        // request that created it cannot create it again.
        if ledger.spent_nullifiers.contains(group_pledge_id) {
            return Ok((
                reject(
                    ledger,
                    *group_pledge_id,
                    "this group pledge was created before and has since finished",
                ),
                false,
            ));
        }
        let expected = group_pledge_create_digest(
            chain,
            creator,
            beneficiary,
            title,
            *goal_amount,
            *deadline_unix,
            *fee,
            salt,
        );
        let sig_ok = Signature::from_bytes(sig65)
            .is_some_and(|s| creator_pubkey.verify(expected.as_bytes(), &s));
        if creator_pubkey.to_address() != *creator
            || expected != *group_pledge_id
            || !sig_ok
            || goal_amount.is_zero()
            || title.is_empty()
            || title.len() > 48
            || !ledger.pockets.contains_key(beneficiary)
        {
            return Ok((
                reject(
                    ledger,
                    *group_pledge_id,
                    "invalid group pledge signature or beneficiary",
                ),
                false,
            ));
        }
        if !group_pledge_deadline_ok(now_unix, *deadline_unix) {
            return Ok((
                reject(
                    ledger,
                    *group_pledge_id,
                    "a group pledge's deadline must be in the future and at most a year away",
                ),
                false,
            ));
        }
        if *fee < min_fee {
            return Ok((
                reject(ledger, *group_pledge_id, "fee below the network minimum"),
                false,
            ));
        }
        let Some(c_bal) = ledger.pockets.get(creator).map(|p| p.state.balance) else {
            return Ok((
                reject(ledger, *group_pledge_id, "creator Pocket not found"),
                false,
            ));
        };
        let Some(new_c_bal) = c_bal.checked_sub(*fee) else {
            return Ok((
                reject(
                    ledger,
                    *group_pledge_id,
                    "insufficient creator balance for the fee",
                ),
                false,
            ));
        };
        let fs = crate::charge_split(ctx.supply_floor_bps, *fee);
        crate::add_unsettled_fee(unsettled_fee_bits, &fs);
        ledger.append_nosync(WalRecord::UpsertGroupPledge {
            tx_id: *group_pledge_id,
            group_pledge: StoredGroupPledge {
                group_pledge_id: *group_pledge_id,
                creator: *creator,
                beneficiary: *beneficiary,
                title: title.clone(),
                goal_amount: *goal_amount,
                deadline_unix: *deadline_unix,
                status: 0,
                pledges: Vec::new(),
            },
            pocket_updates: vec![(*creator, new_c_bal)],
            fee_burned: fs.burned,
        })?;
        ledger.flush_wal()?;
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *group_pledge_id,
                amount: *goal_amount,
                new_state_root: ledger.state_merkle_root(),
                message: format!(
                    "created group pledge `{title}` (goal {})",
                    goal_amount.format_symbolic()
                ),
            },
            true,
        ))
    }
}

pub(super) fn handle_join_group_pledge(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx {
        min_fee, now_unix, ..
    } = *ctx;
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
    {
        if ledger.spent_nullifiers.contains(pledge_id) {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    contract_id: *pledge_id,
                    amount: *amount,
                    new_state_root: ledger.state_merkle_root(),
                    message: "pledge already recorded".to_owned(),
                },
                false,
            ));
        }
        let Some(mut camp) = ledger.group_pledges.get(group_pledge_id).cloned() else {
            return Ok((
                reject(ledger, *group_pledge_id, "group pledge not found"),
                false,
            ));
        };
        // From the deadline on the total is final. A pledge that missed its goal can only be
        // refunded; a late backer must not be able to push it over the goal so that the
        // beneficiary is paid money whose backers were promised it back.
        if now_unix >= camp.deadline_unix {
            return Ok((
                reject(
                    ledger,
                    *pledge_id,
                    "this pledge's deadline has passed, so it takes no more backers",
                ),
                false,
            ));
        }
        let expected =
            group_pledge_join_digest(chain, group_pledge_id, backer, *amount, *fee, salt);
        let sig_ok = Signature::from_bytes(sig65)
            .is_some_and(|s| backer_pubkey.verify(expected.as_bytes(), &s));
        if camp.status != 0
            || backer_pubkey.to_address() != *backer
            || expected != *pledge_id
            || !sig_ok
            || amount.is_zero()
            || *fee < min_fee
            || camp.pledges.len() >= 500
        {
            return Ok((
                reject(ledger, *pledge_id, "invalid contribution to a group pledge"),
                false,
            ));
        }
        let Some(tot) = amount.checked_add(*fee) else {
            return Ok((reject(ledger, *pledge_id, "overflow"), false));
        };
        let Some(b_bal) = ledger.pockets.get(backer).map(|p| p.state.balance) else {
            return Ok((reject(ledger, *pledge_id, "backer Pocket not found"), false));
        };
        let Some(new_b_bal) = b_bal.checked_sub(tot) else {
            return Ok((
                reject(ledger, *pledge_id, "insufficient backer balance"),
                false,
            ));
        };
        camp.pledges.push((*backer, *amount));
        let Some(total_now) = group_pledge_total(&camp.pledges) else {
            return Ok((
                reject(ledger, *pledge_id, "the pledged total would overflow"),
                false,
            ));
        };
        let fs = crate::charge_split(ctx.supply_floor_bps, *fee);
        crate::add_unsettled_fee(unsettled_fee_bits, &fs);
        ledger.append_nosync(WalRecord::UpsertGroupPledge {
            tx_id: *pledge_id,
            group_pledge: camp.clone(),
            pocket_updates: vec![(*backer, new_b_bal)],
            fee_burned: fs.burned,
        })?;
        ledger.flush_wal()?;
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *group_pledge_id,
                amount: total_now,
                new_state_root: ledger.state_merkle_root(),
                message: format!(
                    "pledged {} -> `{}` ({} / {})",
                    amount.format_symbolic(),
                    camp.title,
                    total_now.format_symbolic(),
                    camp.goal_amount.format_symbolic()
                ),
            },
            true,
        ))
    }
}

pub(super) fn handle_finalize_group_pledge(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    _unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { now_unix, .. } = *ctx;
    let NodeRpcRequest::FinalizeGroupPledge { group_pledge_id } = req else {
        unreachable!("dispatched by request type")
    };
    {
        let Some(mut camp) = ledger.group_pledges.get(group_pledge_id).cloned() else {
            return Ok((
                reject(ledger, *group_pledge_id, "group pledge not found"),
                false,
            ));
        };
        if camp.status != 0 {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: *group_pledge_id,
                    amount: Amount::ZERO,
                    new_state_root: ledger.state_merkle_root(),
                    message: "group pledge already finalized".to_owned(),
                },
                false,
            ));
        }
        let Some(total_pledged) = group_pledge_total(&camp.pledges) else {
            return Ok((
                reject(ledger, *group_pledge_id, "the pledged total overflows"),
                false,
            ));
        };
        let fin_tx = xcr_crypto::domain_hash(
            "XCR.GROUP_PLEDGE.FINALIZE.V1",
            &[group_pledge_id.as_bytes()],
        );
        if total_pledged >= camp.goal_amount {
            // The pledges stay locked until the beneficiary has a Pocket to receive them.
            let Some(ben_bal) = ledger
                .pockets
                .get(&camp.beneficiary)
                .map(|p| p.state.balance)
            else {
                return Ok((
                    reject(
                        ledger,
                        *group_pledge_id,
                        "the beneficiary has no Pocket to be paid into",
                    ),
                    false,
                ));
            };
            let Some(new_ben_bal) = ben_bal.checked_add(total_pledged) else {
                return Ok((reject(ledger, *group_pledge_id, "overflow"), false));
            };
            camp.status = 1;
            ledger.append_nosync(WalRecord::UpsertGroupPledge {
                tx_id: fin_tx,
                group_pledge: camp.clone(),
                pocket_updates: vec![(camp.beneficiary, new_ben_bal)],
                fee_burned: Amount::ZERO,
            })?;
            ledger.flush_wal()?;
            Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: *group_pledge_id,
                    amount: total_pledged,
                    new_state_root: ledger.state_merkle_root(),
                    message: format!(
                        "group pledge `{}` FUNDED! Released {} to beneficiary",
                        camp.title,
                        total_pledged.format_symbolic()
                    ),
                },
                true,
            ))
        } else if now_unix >= camp.deadline_unix {
            camp.status = 2;
            let mut refund_map: BTreeMap<xcr_types::Address, Amount> = BTreeMap::new();
            for (backer, amt) in &camp.pledges {
                let held = refund_map
                    .get(backer)
                    .copied()
                    .or_else(|| ledger.pockets.get(backer).map(|p| p.state.balance));
                let Some(cur) = held else {
                    return Ok((
                        reject(
                            ledger,
                            *group_pledge_id,
                            "a backer has no Pocket to be refunded into",
                        ),
                        false,
                    ));
                };
                let Some(refunded) = cur.checked_add(*amt) else {
                    return Ok((reject(ledger, *group_pledge_id, "overflow"), false));
                };
                refund_map.insert(*backer, refunded);
            }
            let updates: Vec<_> = refund_map.into_iter().collect();
            ledger.append_nosync(WalRecord::UpsertGroupPledge {
                tx_id: fin_tx,
                group_pledge: camp.clone(),
                pocket_updates: updates,
                fee_burned: Amount::ZERO,
            })?;
            ledger.flush_wal()?;
            Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: *group_pledge_id,
                    amount: total_pledged,
                    new_state_root: ledger.state_merkle_root(),
                    message: format!(
                        "group pledge `{}` missed goal — refunded 100% ({}) to all backers",
                        camp.title,
                        total_pledged.format_symbolic()
                    ),
                },
                true,
            ))
        } else {
            Ok((
                reject(
                    ledger,
                    *group_pledge_id,
                    "goal not yet met and deadline has not expired",
                ),
                false,
            ))
        }
    }
}
