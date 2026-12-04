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

//! The deposit filter an owner sets on incoming payments.

use super::*;
use xcr_types::ChainDomain;

pub(super) fn handle_set_deposit_filter(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _unsettled_fee_bits: &mut i64,
) -> io::Result<(NodeRpcResponse, bool)> {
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
    {
        if ledger.spent_nullifiers.contains(tx_id) {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: *tx_id,
                    amount: *min_deposit,
                    new_state_root: ledger.state_merkle_root(),
                    message: "deposit filter already set".to_owned(),
                },
                false,
            ));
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
            || !ledger.pockets.contains_key(owner)
            || !verify_gov_or_shield_sig(owner_pubkey, owner, tx_id, sig65)
        {
            return Ok((
                reject(ledger, *tx_id, "invalid deposit filter signature"),
                false,
            ));
        }
        ledger.append_nosync(WalRecord::UpsertGovOrShield {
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
        })?;
        ledger.flush_wal()?;
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *tx_id,
                amount: *min_deposit,
                new_state_root: ledger.state_merkle_root(),
                message: format!(
                    "deposit filter set (minimum {}, {} approved senders)",
                    min_deposit.format_symbolic(),
                    allowlist.len()
                ),
            },
            true,
        ))
    }
}

/// An account's deposit filter. A filter set to "no minimum, no allowlist" is reported as
/// inactive, since it refuses nothing: that is how a filter is cleared.
pub(super) fn deposit_filter_record(ledger: &PersistentLedger, owner: &Address) -> NodeRpcResponse {
    match ledger.deposit_filters.get(owner) {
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
    }
}
