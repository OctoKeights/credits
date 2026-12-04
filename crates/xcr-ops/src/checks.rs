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

//! Signed digital checks: the payee cashes one for up to its maximum, or the drawer cancels
//! it. Either way its id is spent, so it can be used once.

use xcr_contracts::checks::{
    DigitalCheck, check_cancel_digest, check_cancelled_marker, check_cash_digest,
};
use xcr_contracts::key_rotation::may_act;
use xcr_crypto::Signature;
use xcr_state::{LedgerState, WalRecord};
use xcr_types::{Amount, ChainDomain, DEFAULT_POCKET_DAILY_LIMIT, PocketState};
use xcr_wire::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::{Change, Ctx, Outcome, charge_split, reject};

/// `CashOrCancelCheck`. A cancel takes the network's minimum fee from the drawer and writes the
/// spent check, then the marker that tells a cancelled check from a cashed one. A cash takes
/// the amount and the minimum fee from the drawer and pays the payee, opening the payee's
/// Pocket if need be, all in one record.
pub fn cash_or_cancel(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let min_fee = ctx.min_fee;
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
    if state.spent_nullifiers.contains(check_id) {
        // Not accepted, and not prefixed "rejected:" either.
        return Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            contract_id: *check_id,
            amount: Amount::ZERO,
            new_state_root: state.state_merkle_root(),
            message: "digital check already cashed or cancelled".to_owned(),
        });
    }
    let Some(chk) = DigitalCheck::from_bytes_in(state, chain, check_bytes) else {
        return reject(
            state,
            *check_id,
            "invalid or tampered DigitalCheck signature",
        );
    };
    if chk.check_id != *check_id {
        return reject(state, *check_id, "check_id mismatch");
    }
    let Some(actor_sig) = Signature::from_bytes(actor_sig65) else {
        return reject(state, *check_id, "malformed actor signature");
    };

    if *is_cancel {
        if !may_act(state, &chk.drawer, actor_pubkey)
            || !actor_pubkey.verify(check_cancel_digest(chain, check_id).as_bytes(), &actor_sig)
        {
            return reject(state, *check_id, "only check drawer can cancel check");
        }
        // A cancel writes state (the spent id) like any other operation, so it pays the
        // network's minimum fee, taken from the drawer by the one record it writes.
        let Some(new_drawer_bal) = state
            .pockets
            .get(&chk.drawer)
            .and_then(|sp| sp.state.balance.checked_sub(min_fee))
        else {
            return reject(
                state,
                *check_id,
                "the drawer's Pocket cannot pay the fee to cancel",
            );
        };
        let fs = charge_split(ctx.supply_floor_bps, min_fee);
        return Change::receipt(
            vec![
                WalRecord::SettleCheck {
                    check_id: *check_id,
                    pocket_updates: vec![(chk.drawer, new_drawer_bal)],
                    fee_burned: fs.burned,
                    auto_onboard_pocket: None,
                },
                // The marker that tells a cancelled cheque from a cashed one on chain.
                WalRecord::RecordSpentNullifiers {
                    nullifiers: vec![check_cancelled_marker(check_id)],
                },
            ],
            Some(fs),
            *check_id,
            Amount::ZERO,
            format!(
                "digital check cancelled on-chain (fee {})",
                min_fee.format_symbolic()
            ),
        );
    }

    if ctx.now_unix > chk.expiry_unix {
        return reject(state, *check_id, "digital check has expired");
    }
    if actual_amount.is_zero()
        || *actual_amount > chk.max_amount
        || !may_act(state, &chk.payee, actor_pubkey)
        || !actor_pubkey.verify(
            check_cash_digest(chain, check_id, *actual_amount).as_bytes(),
            &actor_sig,
        )
    {
        return reject(
            state,
            *check_id,
            "invalid payee signature or actual_amount exceeds check max_amount",
        );
    }
    let Some(total_debit) = actual_amount.checked_add(min_fee) else {
        return reject(state, *check_id, "check amount overflow");
    };
    let Some(drawer_cur_bal) = state.pockets.get(&chk.drawer).map(|sp| sp.state.balance) else {
        return reject(state, *check_id, "drawer Pocket not found");
    };
    let Some(new_drawer_bal) = drawer_cur_bal.checked_sub(total_debit) else {
        return reject(state, *check_id, "insufficient drawer Pocket balance");
    };
    let payee_is_new = !state.pockets.contains_key(&chk.payee);
    if payee_is_new && ctx.hybrid_accounts_only && !actor_pubkey.scheme.is_quantum_safe_account() {
        return reject(
            state,
            *check_id,
            "mainnet accounts must use quantum-safe hybrid keys",
        );
    }
    let mut updates = Vec::new();
    let mut auto_onboard_pocket = None;
    if chk.drawer == chk.payee {
        let net = drawer_cur_bal.checked_sub(min_fee).unwrap_or(Amount::ZERO);
        updates.push((chk.drawer, net));
    } else {
        updates.push((chk.drawer, new_drawer_bal));
        match state.pockets.get(&chk.payee) {
            Some(payee) => {
                let Some(payee_after) = payee.state.balance.checked_add(*actual_amount) else {
                    return reject(state, *check_id, "payee balance overflow");
                };
                updates.push((chk.payee, payee_after));
            }
            // A payee with no Pocket is given one, holding the amount, by the same record
            // that takes the drawer's money.
            None => {
                auto_onboard_pocket = Some((
                    chk.payee,
                    *actor_pubkey,
                    PocketState::new(*actual_amount, DEFAULT_POCKET_DAILY_LIMIT),
                ));
            }
        }
    }
    let fs = charge_split(ctx.supply_floor_bps, min_fee);
    // One record: it takes the drawer's money (so it is the one a seal must have reserved
    // the drawer's Pocket for), pays the payee, and opens the payee's Pocket if need be.
    Change::receipt(
        vec![WalRecord::SettleCheck {
            check_id: *check_id,
            pocket_updates: updates,
            fee_burned: fs.burned,
            auto_onboard_pocket,
        }],
        Some(fs),
        *check_id,
        *actual_amount,
        format!(
            "digital check cashed for {} (authorized max {})",
            actual_amount.format_symbolic(),
            chk.max_amount.format_symbolic()
        ),
    )
}

/// `GetCheckStatus`: whether a check is open, cashed or cancelled.
pub fn status(req: &NodeRpcRequest, state: &LedgerState) -> Outcome {
    let NodeRpcRequest::GetCheckStatus { check_id } = req else {
        unreachable!("dispatched by request type")
    };
    Outcome::Answer(NodeRpcResponse::CheckStatus {
        check_id: *check_id,
        status: xcr_contracts::checks::check_status(
            |id| state.spent_nullifiers.contains(id),
            check_id,
        ),
    })
}
