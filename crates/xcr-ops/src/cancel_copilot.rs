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

//! Registering a co-pilot for cancellable sends, and reading an owner's co-pilot.
//!
//! An owner may register one other key as their co-pilot, which can cancel the owner's
//! cancellable sends while their window is open and do nothing else. A registration takes the
//! ordinary fee from the owner. Adding a co-pilot where there is none takes effect at the seal
//! that runs the registration; removing or replacing the one in force waits for the network's
//! longest cancel window (`check_copilot_registration` decides). The co-pilot's cancel itself
//! still runs in the node (`xcr-node/src/cancel_copilot.rs`), with the cancellable sends it
//! pays back.

use xcr_consensus::ProtocolRules;
use xcr_contracts::cancel_copilot::{
    CopilotChange, check_copilot_registration, copilot_register_digest, effective_copilot,
};
use xcr_contracts::held_payments_and_drops::verify_gift_or_burn_sig;
use xcr_state::{LedgerState, StoredCopilot, WalRecord};
use xcr_types::{Address, Amount, ChainDomain};
use xcr_wire::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::{Change, Ctx, Outcome, charge_split, reject, unchanged};

/// `RegisterCopilot`: sets, replaces or removes the owner's co-pilot, judged at the seal's
/// time, in one record that also takes the fee from the owner.
pub fn register(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let NodeRpcRequest::RegisterCopilot {
        tx_id,
        owner,
        owner_pubkey,
        copilot,
        effective_from_unix,
        fee,
        salt,
        sig,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    let id = *tx_id;
    if state.spent_nullifiers.contains(&id) {
        return unchanged(state, id, Amount::ZERO, "co-pilot change already recorded");
    }
    let change = match copilot {
        Some(key) => CopilotChange::Set(*key),
        None => CopilotChange::Remove,
    };
    let expected = copilot_register_digest(chain, owner, &change, *effective_from_unix, *fee, salt);
    if expected != id || !verify_gift_or_burn_sig(owner_pubkey, owner, &id, sig) {
        return reject(state, id, "invalid co-pilot registration signature");
    }
    if *fee < ctx.min_fee {
        return reject(state, id, "fee below the network minimum");
    }
    let Some(balance) = state.pockets.get(owner).map(|p| p.state.balance) else {
        return reject(state, id, "owner Pocket not found");
    };
    let Some(new_balance) = balance.checked_sub(*fee) else {
        return reject(state, id, "insufficient balance for the fee");
    };
    let record = match check_copilot_registration(
        owner,
        state.copilot_record(owner).as_ref(),
        &change,
        *effective_from_unix,
        ctx.now_unix,
        ctx.cancel_window_max_secs,
    ) {
        Ok(record) => record,
        Err(e) => return reject(state, id, &e.to_string()),
    };
    let message = match (&record.pending, &change) {
        (None, CopilotChange::Set(_)) => "your co-pilot is set and in force now".to_owned(),
        (None, CopilotChange::Remove) => "you have no co-pilot now".to_owned(),
        (Some(_), _) => format!(
            "recorded: the change takes effect in {} s; until then your co-pilot stays as it is",
            record.pending_effective_unix.saturating_sub(ctx.now_unix)
        ),
    };
    let split = charge_split(ctx.supply_floor_bps, *fee);
    // This one record takes the fee from the owner and stores the new co-pilot record.
    Change::receipt(
        vec![WalRecord::UpsertCopilot {
            tx_id: id,
            copilot: StoredCopilot::from_record(*owner, &record),
            pocket_updates: vec![(*owner, new_balance)],
            fee_burned: split.burned,
        }],
        Some(split),
        id,
        Amount::ZERO,
        message,
    )
}

/// The reply to `GetCopilot`: `owner`'s co-pilot record, and the key in force at `now_unix`
/// (the asking node's clock: this is a read, not an operation).
pub fn copilot_status_reply(
    state: &LedgerState,
    owner: &Address,
    rules: &ProtocolRules,
    now_unix: u64,
) -> NodeRpcResponse {
    let record = state.copilot_record(owner);
    let stored = record.map(|r| StoredCopilot::from_record(*owner, &r));
    NodeRpcResponse::CopilotStatus {
        now_unix,
        change_delay_secs: rules.cancel_window.max_secs,
        in_force: effective_copilot(record.as_ref(), now_unix),
        current: stored.and_then(|s| s.current),
        pending: stored.and_then(|s| s.pending),
    }
}
