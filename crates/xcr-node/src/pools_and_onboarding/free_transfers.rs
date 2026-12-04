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

//! The free daily transfer.

use super::*;
use xcr_types::ChainDomain;

pub(super) fn handle_free_transfer(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { now_unix, .. } = *ctx;
    let NodeRpcRequest::FreeDailyTransfer {
        tx_id,
        sender,
        sender_pubkey,
        recipient,
        utc_day,
        slot_index,
        amount,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        if ledger.spent_nullifiers.contains(tx_id) {
            return Ok((
                already_ok(ledger, *tx_id, *amount, "free transfer settled"),
                false,
            ));
        }
        let expected =
            free_transfer_digest(chain, sender, recipient, *utc_day, *slot_index, *amount);
        if expected != *tx_id
            || !verify_free_transfer_sig(sender_pubkey, sender, tx_id, sig65)
            || *slot_index >= FREE_TRANSFERS_PER_DAY
            || amount.is_zero()
        {
            return Ok((
                reject(ledger, *tx_id, "invalid FreeDailyTransfer signature"),
                false,
            ));
        }
        let cur_day = now_unix / 86_400;
        if utc_day.abs_diff(cur_day) > 1 {
            return Ok((
                reject(ledger, *tx_id, "utc_day outside active window"),
                false,
            ));
        }
        let used = ledger
            .free_transfers_used_today
            .get(&(*sender, *utc_day))
            .copied()
            .unwrap_or(0);
        if *slot_index != used || used >= FREE_TRANSFERS_PER_DAY {
            return Ok((
                reject(
                    ledger,
                    *tx_id,
                    "all 3 free transfers used today; pay the normal fee",
                ),
                false,
            ));
        }
        if let Err(reason) = ledger.check_deposit_filter_allowed(sender, recipient, *amount) {
            return Ok((reject(ledger, *tx_id, reason), false));
        }
        let Some(s_cur) = ledger.pockets.get(sender).map(|p| p.state.balance) else {
            return Ok((reject(ledger, *tx_id, "sender Pocket not found"), false));
        };
        let Some(s_new) = s_cur.checked_sub(*amount) else {
            return Ok((reject(ledger, *tx_id, "insufficient sender balance"), false));
        };
        // The minimum is what the Pocket keeps, not what it had: a Pocket cannot spend its way
        // below it with fee-free transfers.
        if s_new.bits() < FREE_TRANSFER_MIN_BALANCE_BITS {
            return Ok((
                reject(
                    ledger,
                    *tx_id,
                    "a free transfer must leave at least 1.000000 XCR in the Pocket; \
                     pay the normal fee to send more",
                ),
                false,
            ));
        }
        let pocket_updates = if sender == recipient {
            vec![(*sender, s_cur)]
        } else {
            let Some(r_cur) = ledger.pockets.get(recipient).map(|p| p.state.balance) else {
                return Ok((reject(ledger, *tx_id, "recipient Pocket not found"), false));
            };
            let Some(r_new) = r_cur.checked_add(*amount) else {
                return Ok((reject(ledger, *tx_id, "recipient overflow"), false));
            };
            vec![(*sender, s_new), (*recipient, r_new)]
        };
        ledger.append_nosync(WalRecord::UpsertPriceOrFreeTransfer {
            tx_id: *tx_id,
            oracle_report: None,
            free_slot: Some((*sender, *utc_day, used + 1)),
            pocket_updates,
            fee_burned: Amount::ZERO,
        })?;
        ledger.flush_wal()?;
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *tx_id,
                amount: *amount,
                new_state_root: ledger.state_merkle_root(),
                message: format!(
                    "settled {} with ∀ 0.000000 XCR fee (free transfer {}/{FREE_TRANSFERS_PER_DAY})",
                    amount.format_symbolic(),
                    used + 1
                ),
            },
            true,
        ))
    }
}
