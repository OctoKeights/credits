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

//! On-chain names: register, transfer, release and resolve, and freeing the handles of
//! abandoned wallets at a seal (`docs/LONG_TERM_SUSTAINABILITY.md` #9).

use super::*;
use xcr_types::ChainDomain;

pub(super) fn handle_register_or_transfer_handle(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx {
        min_fee,
        handle_expiry,
        ..
    } = *ctx;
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
        let now_epoch = ledger.latest_epoch.0;
        // Once handles can change hands by release and expiry, the epoch marks when the current
        // owner took the handle: an owner who only moves it to a new stealth address keeps it.
        let owner_since_epoch = match ledger.handles.get(&clean) {
            Some(h) if handle_expiry.is_on() && h.owner == new_owner => h.owner_since_epoch,
            _ => now_epoch,
        };
        ledger.append_nosync(WalRecord::UpsertHandle {
            tx_id: *tx_id,
            handle: StoredOnchainHandle {
                name: clean.clone(),
                owner: new_owner,
                owner_pubkey: new_pubkey,
                stealth_uri: stealth_uri.clone(),
                owner_since_epoch,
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

/// The owner gives a handle back to the open namespace, paying at least the base fee. Refused
/// before the rule table turns handle release on.
pub(super) fn handle_release_handle(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let NodeRpcRequest::ReleaseHandle {
        tx_id,
        normalized_name,
        owner,
        owner_pubkey,
        fee,
        salt,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    if ledger.spent_nullifiers.contains(tx_id) {
        return Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *tx_id,
                amount: Amount::ZERO,
                new_state_root: ledger.state_merkle_root(),
                message: "handle release already finalized".to_owned(),
            },
            false,
        ));
    }
    if !ctx.handle_expiry.is_on() {
        return Ok((
            reject(
                ledger,
                *tx_id,
                "handle release is not active on this network yet",
            ),
            false,
        ));
    }
    if normalize_xcr_handle(normalized_name).as_deref() != Some(normalized_name.as_str()) {
        return Ok((reject(ledger, *tx_id, "invalid @name.xcr format"), false));
    }
    let Some(held) = ledger.handles.get(normalized_name) else {
        return Ok((reject(ledger, *tx_id, "handle not registered"), false));
    };
    let expected = handle_release_digest(chain, normalized_name, owner, *fee, salt);
    if held.owner != *owner
        || expected != *tx_id
        || !verify_handle_sig(owner_pubkey, owner, tx_id, sig65)
    {
        return Ok((
            reject(
                ledger,
                *tx_id,
                "only the handle's owner can release it: invalid release signature",
            ),
            false,
        ));
    }
    if *fee < ctx.min_fee {
        return Ok((reject(ledger, *tx_id, "fee below the base fee"), false));
    }
    let Some(new_bal) = ledger
        .pockets
        .get(owner)
        .and_then(|p| p.state.balance.checked_sub(*fee))
    else {
        return Ok((
            reject(ledger, *tx_id, "insufficient XCR for handle fee"),
            false,
        ));
    };
    let fs = FeeSplit::compute(*fee);
    crate::add_unsettled_fee(unsettled_fee_bits, &fs);
    ledger.append_nosync(WalRecord::ReleaseHandle {
        tx_id: *tx_id,
        name: normalized_name.clone(),
        pocket_updates: vec![(*owner, new_bal)],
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
                "released `{}`: anyone may register it now",
                format_xcr_handle(normalized_name)
            ),
        },
        true,
    ))
}

/// How often, in epochs, a seal looks for handles to free: once a day. A handle is freed at the
/// first such seal after its wallet's dormancy and grace periods have both run out.
pub const HANDLE_SWEEP_EVERY_EPOCHS: u64 = 1_440;

/// Frees the handles of abandoned wallets ([`PersistentLedger::abandoned_handles`]) at the seal
/// that moves the network to `next_epoch`, at the seal's own time. Called by every node applying
/// the seal, so all free the same handles; it does nothing before the rule table turns handle
/// expiry on. Returns the names freed.
pub fn release_abandoned_handles_at_epoch(
    rules: &ProtocolRules,
    ledger: &mut PersistentLedger,
    next_epoch: u64,
    seal_time_unix: u64,
) -> io::Result<Vec<String>> {
    if !rules.handle_expiry.is_on() || !next_epoch.is_multiple_of(HANDLE_SWEEP_EVERY_EPOCHS) {
        return Ok(Vec::new());
    }
    let due = ledger.abandoned_handles(
        next_epoch,
        seal_time_unix,
        rules.handle_expiry.total_epochs(),
    );
    for name in &due {
        let tx_id = xcr_crypto::domain_hash(
            "XCR.HANDLE.FREED.V1",
            &[name.as_bytes(), &next_epoch.to_le_bytes()],
        );
        ledger.append_nosync(WalRecord::ReleaseHandle {
            tx_id,
            name: name.clone(),
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })?;
    }
    Ok(due)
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
                    owner_since_epoch: 0,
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
                    owner_since_epoch: h.owner_since_epoch,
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
                    owner_since_epoch: 0,
                },
                false,
            ))
        }
    }
}
