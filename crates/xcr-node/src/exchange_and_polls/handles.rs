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

//! On-chain names: register, transfer and resolve.

use super::*;
use xcr_types::ChainDomain;

pub(super) fn handle_register_or_transfer_handle(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { min_fee, .. } = *ctx;
    let NodeRpcRequest::RegisterOrTransferHandle {
        is_transfer,
        tx_id,
        normalized_name,
        actor,
        actor_pubkey,
        target_owner,
        stealth_uri,
        fee,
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
                    amount: Amount::ZERO,
                    new_state_root: ledger.state_merkle_root(),
                    message: "handle update already finalized".to_owned(),
                },
                false,
            ));
        }
        let Some(clean) = normalize_xcr_handle(normalized_name) else {
            return Ok((reject(ledger, *tx_id, "invalid @name.xcr format"), false));
        };
        if clean != *normalized_name || stealth_uri.len() > xcr_crypto::STEALTH_URI_MAX_LEN {
            return Ok((
                reject(ledger, *tx_id, "non-canonical handle payload"),
                false,
            ));
        }

        let (new_owner, new_pubkey) = if !*is_transfer {
            if ledger.handles.contains_key(&clean) {
                return Ok((
                    reject(ledger, *tx_id, "handle @name.xcr is already registered"),
                    false,
                ));
            }
            let req_fee = registration_fee_for_handle(&clean);
            let expected = handle_register_digest(chain, &clean, actor, stealth_uri, *fee);
            if *fee < req_fee
                || expected != *tx_id
                || !verify_handle_sig(actor_pubkey, actor, tx_id, sig65)
            {
                return Ok((
                    reject(
                        ledger,
                        *tx_id,
                        "invalid handle registration signature or fee",
                    ),
                    false,
                ));
            }
            (*actor, *actor_pubkey)
        } else {
            let Some(cur_h) = ledger.handles.get(&clean) else {
                return Ok((reject(ledger, *tx_id, "handle not registered"), false));
            };
            let expected =
                handle_transfer_digest(chain, &clean, actor, target_owner, stealth_uri, *fee, salt);
            if cur_h.owner != *actor
                || *fee < min_fee
                || expected != *tx_id
                || !verify_handle_sig(actor_pubkey, actor, tx_id, sig65)
                || !ledger.pockets.contains_key(target_owner)
            {
                return Ok((reject(ledger, *tx_id, "invalid handle transfer"), false));
            }
            (*target_owner, ledger.pockets[target_owner].public_key)
        };

        let Some(cur_bal) = ledger.pockets.get(actor).map(|p| p.state.balance) else {
            return Ok((reject(ledger, *tx_id, "actor Pocket not found"), false));
        };
        let Some(new_bal) = cur_bal.checked_sub(*fee) else {
            return Ok((
                reject(ledger, *tx_id, "insufficient XCR for handle fee"),
                false,
            ));
        };

        let fs = FeeSplit::compute(*fee);
        crate::add_unsettled_fee(unsettled_fee_bits, &fs);
        let reg_epoch = ledger.latest_epoch.0;
        ledger.append_nosync(WalRecord::UpsertHandle {
            tx_id: *tx_id,
            handle: StoredOnchainHandle {
                name: clean.clone(),
                owner: new_owner,
                owner_pubkey: new_pubkey,
                stealth_uri: stealth_uri.clone(),
                registered_epoch: reg_epoch,
            },
            pocket_updates: vec![(*actor, new_bal)],
            fee_burned: fs.burned,
        })?;
        ledger.flush_wal()?;
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *tx_id,
                amount: *fee,
                new_state_root: ledger.state_merkle_root(),
                message: format!(
                    "on-chain handle `{}` bound to {}",
                    format_xcr_handle(&clean),
                    new_owner.short_hex()
                ),
            },
            true,
        ))
    }
}

pub(super) fn handle_resolve_handle(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _unsettled_fee_bits: &mut i64,
) -> io::Result<(NodeRpcResponse, bool)> {
    let NodeRpcRequest::ResolveHandle { name } = req else {
        unreachable!("dispatched by request type")
    };
    {
        let Some(clean) = normalize_xcr_handle(name) else {
            return Ok((
                NodeRpcResponse::HandleResolution {
                    found: false,
                    normalized_name: String::new(),
                    owner: Address::default(),
                    stealth_uri: String::new(),
                    registered_epoch: 0,
                },
                false,
            ));
        };
        if let Some(h) = ledger.handles.get(&clean) {
            Ok((
                NodeRpcResponse::HandleResolution {
                    found: true,
                    normalized_name: h.name.clone(),
                    owner: h.owner,
                    stealth_uri: h.stealth_uri.clone(),
                    registered_epoch: h.registered_epoch,
                },
                false,
            ))
        } else {
            Ok((
                NodeRpcResponse::HandleResolution {
                    found: false,
                    normalized_name: clean,
                    owner: Address::default(),
                    stealth_uri: String::new(),
                    registered_epoch: 0,
                },
                false,
            ))
        }
    }
}
