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

//! **Free daily transfers**: [`NodeRpcRequest::FreeDailyTransfer`] moves coins between
//! Pockets with no fee, up to [`FREE_TRANSFERS_PER_DAY`] a day for each sender, taken in slot
//! order, and never below the balance a Pocket must keep. The day it was signed for must be
//! within one day of the seal's.

use xcr_contracts::free_transfers::{
    FREE_TRANSFER_MIN_BALANCE_BITS, FREE_TRANSFERS_PER_DAY, free_transfer_digest,
    verify_free_transfer_sig_in,
};
use xcr_state::{LedgerState, WalRecord};
use xcr_types::{Amount, ChainDomain};
use xcr_wire::rpc::NodeRpcRequest;

use crate::{Change, Ctx, Outcome, reject, unchanged};

/// Runs a [`NodeRpcRequest::FreeDailyTransfer`] at the seal's time.
pub fn transfer(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let mut records: Vec<WalRecord> = Vec::new();
    let now_unix = ctx.now_unix;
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
        if state.spent_nullifiers.contains(tx_id) {
            return unchanged(state, *tx_id, *amount, "free transfer settled");
        }
        let expected =
            free_transfer_digest(chain, sender, recipient, *utc_day, *slot_index, *amount);
        if expected != *tx_id
            || !verify_free_transfer_sig_in(state, sender_pubkey, sender, tx_id, sig65)
            || *slot_index >= FREE_TRANSFERS_PER_DAY
            || amount.is_zero()
        {
            return reject(state, *tx_id, "invalid FreeDailyTransfer signature");
        }
        let cur_day = now_unix / 86_400;
        if utc_day.abs_diff(cur_day) > 1 {
            return reject(state, *tx_id, "utc_day outside active window");
        }
        let used = state
            .free_transfers_used_today
            .get(&(*sender, *utc_day))
            .copied()
            .unwrap_or(0);
        if *slot_index != used || used >= FREE_TRANSFERS_PER_DAY {
            return reject(
                state,
                *tx_id,
                "all 3 free transfers used today; pay the normal fee",
            );
        }
        if let Err(reason) = state.check_deposit_filter_allowed(sender, recipient, *amount) {
            return reject(state, *tx_id, reason);
        }
        let Some(s_cur) = state.pockets.get(sender).map(|p| p.state.balance) else {
            return reject(state, *tx_id, "sender Pocket not found");
        };
        let Some(s_new) = s_cur.checked_sub(*amount) else {
            return reject(state, *tx_id, "insufficient sender balance");
        };
        // The minimum is what the Pocket keeps, not what it had: a Pocket cannot spend its way
        // below it with fee-free transfers.
        if s_new.bits() < FREE_TRANSFER_MIN_BALANCE_BITS {
            return reject(
                state,
                *tx_id,
                "a free transfer must leave at least 1.000000 XCR in the Pocket; \
                     pay the normal fee to send more",
            );
        }
        let pocket_updates = if sender == recipient {
            vec![(*sender, s_cur)]
        } else {
            let Some(r_cur) = state.pockets.get(recipient).map(|p| p.state.balance) else {
                return reject(state, *tx_id, "recipient Pocket not found");
            };
            let Some(r_new) = r_cur.checked_add(*amount) else {
                return reject(state, *tx_id, "recipient overflow");
            };
            vec![(*sender, s_new), (*recipient, r_new)]
        };
        records.push(WalRecord::UpsertPriceOrFreeTransfer {
            tx_id: *tx_id,
            oracle_report: None,
            free_slot: Some((*sender, *utc_day, used + 1)),
            pocket_updates,
            fee_burned: Amount::ZERO,
        });
        Change::receipt(
            records,
            None,
            *tx_id,
            *amount,
            format!(
                "settled {} with ∀ 0.000000 XCR fee (free transfer {}/{FREE_TRANSFERS_PER_DAY})",
                amount.format_symbolic(),
                used + 1
            ),
        )
    }
}
