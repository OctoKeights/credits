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

//! Signed checks (cash or cancel) and posted swap offers.

use super::*;
use xcr_types::ChainDomain;

pub(super) fn handle_cash_or_cancel_check(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx {
        now_unix,
        min_fee,
        hybrid_accounts_only,
        ..
    } = *ctx;
    let NodeRpcRequest::CashOrCancelCheck {
        is_cancel,
        check_bytes,
        check_id,
        actor_pubkey,
        actual_amount,
        actor_sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        if ledger.spent_nullifiers.contains(check_id) {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    contract_id: *check_id,
                    amount: Amount::ZERO,
                    new_state_root: ledger.state_merkle_root(),
                    message: "digital check already cashed or cancelled".to_owned(),
                },
                false,
            ));
        }
        let Some(chk) = DigitalCheck::from_bytes(chain, check_bytes) else {
            return Ok((
                reject(
                    ledger,
                    *check_id,
                    "invalid or tampered DigitalCheck signature",
                ),
                false,
            ));
        };
        if chk.check_id != *check_id {
            return Ok((reject(ledger, *check_id, "check_id mismatch"), false));
        }
        let Some(actor_sig) = Signature::from_bytes(actor_sig65) else {
            return Ok((
                reject(ledger, *check_id, "malformed actor signature"),
                false,
            ));
        };

        if *is_cancel {
            if actor_pubkey.to_address() != chk.drawer
                || !actor_pubkey.verify(check_cancel_digest(chain, check_id).as_bytes(), &actor_sig)
            {
                return Ok((
                    reject(ledger, *check_id, "only check drawer can cancel check"),
                    false,
                ));
            }
            // A cancel writes state (the spent id) like any other operation, so it pays the
            // network's minimum fee, taken from the drawer by the one record it writes.
            let Some(new_drawer_bal) = ledger
                .pockets
                .get(&chk.drawer)
                .and_then(|sp| sp.state.balance.checked_sub(min_fee))
            else {
                return Ok((
                    reject(
                        ledger,
                        *check_id,
                        "the drawer's Pocket cannot pay the fee to cancel",
                    ),
                    false,
                ));
            };
            let fs = crate::charge_split(ctx.supply_floor_bps, min_fee);
            crate::add_unsettled_fee(unsettled_fee_bits, &fs);
            ledger.append_nosync(WalRecord::SettleCheck {
                check_id: *check_id,
                pocket_updates: vec![(chk.drawer, new_drawer_bal)],
                fee_burned: fs.burned,
                auto_onboard_pocket: None,
            })?;
            // The marker that tells a cancelled cheque from a cashed one on chain.
            ledger.append_nosync(WalRecord::RecordSpentNullifiers {
                nullifiers: vec![check_cancelled_marker(check_id)],
            })?;
            ledger.flush_wal()?;
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: *check_id,
                    amount: Amount::ZERO,
                    new_state_root: ledger.state_merkle_root(),
                    message: format!(
                        "digital check cancelled on-chain (fee {})",
                        min_fee.format_symbolic()
                    ),
                },
                true,
            ));
        }

        if now_unix > chk.expiry_unix {
            return Ok((
                reject(ledger, *check_id, "digital check has expired"),
                false,
            ));
        }
        if actual_amount.is_zero()
            || *actual_amount > chk.max_amount
            || actor_pubkey.to_address() != chk.payee
            || !actor_pubkey.verify(
                check_cash_digest(chain, check_id, *actual_amount).as_bytes(),
                &actor_sig,
            )
        {
            return Ok((
                reject(
                    ledger,
                    *check_id,
                    "invalid payee signature or actual_amount exceeds check max_amount",
                ),
                false,
            ));
        }
        let Some(total_debit) = actual_amount.checked_add(min_fee) else {
            return Ok((reject(ledger, *check_id, "check amount overflow"), false));
        };
        let Some(drawer_cur_bal) = ledger.pockets.get(&chk.drawer).map(|sp| sp.state.balance)
        else {
            return Ok((reject(ledger, *check_id, "drawer Pocket not found"), false));
        };
        let Some(new_drawer_bal) = drawer_cur_bal.checked_sub(total_debit) else {
            return Ok((
                reject(ledger, *check_id, "insufficient drawer Pocket balance"),
                false,
            ));
        };
        let payee_is_new = !ledger.pockets.contains_key(&chk.payee);
        if payee_is_new && hybrid_accounts_only && !actor_pubkey.scheme.is_quantum_safe_account() {
            return Ok((
                reject(
                    ledger,
                    *check_id,
                    "mainnet accounts must use quantum-safe hybrid keys",
                ),
                false,
            ));
        }
        let mut updates = Vec::new();
        let mut auto_onboard_pocket = None;
        if chk.drawer == chk.payee {
            let net = drawer_cur_bal.checked_sub(min_fee).unwrap_or(Amount::ZERO);
            updates.push((chk.drawer, net));
        } else {
            updates.push((chk.drawer, new_drawer_bal));
            match ledger.pockets.get(&chk.payee) {
                Some(payee) => {
                    let Some(payee_after) = payee.state.balance.checked_add(*actual_amount) else {
                        return Ok((reject(ledger, *check_id, "payee balance overflow"), false));
                    };
                    updates.push((chk.payee, payee_after));
                }
                // A payee with no Pocket is given one, holding the amount, by the same record
                // that takes the drawer's money.
                None => {
                    auto_onboard_pocket = Some((
                        chk.payee,
                        *actor_pubkey,
                        PocketState::new(*actual_amount, xcr_types::DEFAULT_POCKET_DAILY_LIMIT),
                    ));
                }
            }
        }
        let fs = crate::charge_split(ctx.supply_floor_bps, min_fee);
        crate::add_unsettled_fee(unsettled_fee_bits, &fs);
        // One record: it takes the drawer's money (so it is the one a seal must have reserved
        // the drawer's Pocket for), pays the payee, and opens the payee's Pocket if need be.
        ledger.append_nosync(WalRecord::SettleCheck {
            check_id: *check_id,
            pocket_updates: updates,
            fee_burned: fs.burned,
            auto_onboard_pocket,
        })?;
        ledger.flush_wal()?;
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *check_id,
                amount: *actual_amount,
                new_state_root: ledger.state_merkle_root(),
                message: format!(
                    "digital check cashed for {} (authorized max {})",
                    actual_amount.format_symbolic(),
                    chk.max_amount.format_symbolic()
                ),
            },
            true,
        ))
    }
}

pub(super) fn handle_post_swap_offer(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    _unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { now_unix, .. } = *ctx;
    let NodeRpcRequest::PostSwapOffer { offer_bytes } = req else {
        unreachable!("dispatched by request type")
    };
    {
        let Some(offer) = AtomicSwapOffer::from_bytes(chain, offer_bytes) else {
            return Ok((
                reject(ledger, Hash32::ZERO, "invalid signed AtomicSwapOffer"),
                false,
            ));
        };
        if offer.expiry_unix <= now_unix {
            return Ok((
                reject(ledger, offer.offer_id, "swap offer expiry is in the past"),
                false,
            ));
        }
        if swap_offers.contains_key(&offer.offer_id) {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: offer.offer_id,
                    amount: offer.xcr_amount,
                    new_state_root: ledger.state_merkle_root(),
                    message: "swap offer already published".to_owned(),
                },
                false,
            ));
        }
        if swap_offers.len() >= 256
            && let Some(&first_key) = swap_offers.keys().next()
        {
            swap_offers.remove(&first_key);
        }
        swap_offers.insert(offer.offer_id, (offer.expiry_unix, offer_bytes.clone()));
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: offer.offer_id,
                amount: offer.xcr_amount,
                new_state_root: ledger.state_merkle_root(),
                message: format!(
                    "published signed P2P atomic swap offer ({} <-> {} {})",
                    offer.xcr_amount.format_symbolic(),
                    offer.counter_amount,
                    offer.counter_asset
                ),
            },
            true,
        ))
    }
}
