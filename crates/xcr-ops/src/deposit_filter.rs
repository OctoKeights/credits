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

//! The deposit filter an owner sets on incoming payments: set it, and read it.

use xcr_contracts::polls_and_deposit_filter::{deposit_filter_digest, verify_gov_or_shield_sig_in};
use xcr_state::{LedgerState, StoredDepositFilter, WalRecord};
use xcr_types::{Amount, ChainDomain};
use xcr_wire::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::{Change, Outcome, reject, unchanged};

/// `SetDepositFilter`: the owner's minimum deposit and sender allowlist (at most 16). Free. One
/// `UpsertGovOrShield` record.
pub fn set(chain: &ChainDomain, req: &NodeRpcRequest, state: &LedgerState) -> Outcome {
    let NodeRpcRequest::SetDepositFilter {
        tx_id,
        owner,
        owner_pubkey,
        min_deposit,
        strict_allowlist_only,
        allowlist,
        salt,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    if state.spent_nullifiers.contains(tx_id) {
        return unchanged(state, *tx_id, *min_deposit, "deposit filter already set");
    }
    let expected = deposit_filter_digest(
        chain,
        owner,
        *min_deposit,
        *strict_allowlist_only,
        allowlist,
        salt,
    );
    if expected != *tx_id
        || allowlist.len() > 16
        || !state.pockets.contains_key(owner)
        || !verify_gov_or_shield_sig_in(state, owner_pubkey, owner, tx_id, sig65)
    {
        return reject(state, *tx_id, "invalid deposit filter signature");
    }
    Change::receipt(
        vec![WalRecord::UpsertGovOrShield {
            tx_id: *tx_id,
            poll: None,
            delegate_update: None,
            shield: Some(StoredDepositFilter {
                owner: *owner,
                min_deposit: *min_deposit,
                strict_allowlist_only: *strict_allowlist_only,
                allowlist: allowlist.clone(),
            }),
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        }],
        None,
        *tx_id,
        *min_deposit,
        format!(
            "deposit filter set (minimum {}, {} approved senders)",
            min_deposit.format_symbolic(),
            allowlist.len()
        ),
    )
}

/// `GetDepositFilter`: an account's deposit filter. A filter set to "no minimum, no allowlist"
/// is reported as inactive, since it refuses nothing: that is how a filter is cleared.
pub fn get(req: &NodeRpcRequest, state: &LedgerState) -> Outcome {
    let NodeRpcRequest::GetDepositFilter { owner } = req else {
        unreachable!("dispatched by request type")
    };
    Outcome::Answer(match state.deposit_filters.get(owner) {
        Some(f) => NodeRpcResponse::DepositFilterRecord {
            owner: *owner,
            active: !f.min_deposit.is_zero() || f.strict_allowlist_only,
            min_deposit: f.min_deposit,
            strict_allowlist_only: f.strict_allowlist_only,
            allowlist: f.allowlist.clone(),
        },
        None => NodeRpcResponse::DepositFilterRecord {
            owner: *owner,
            active: false,
            min_deposit: Amount::ZERO,
            strict_allowlist_only: false,
            allowlist: Vec::new(),
        },
    })
}
