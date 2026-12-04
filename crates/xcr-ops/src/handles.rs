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

//! On-chain names: register, transfer, release and resolve an `@name.xcr` handle.
//!
//! Handle fees are split by [`charge_split`], so on a network with a supply floor they burn
//! nothing when charged and the seal takes the burn (`docs/CLAIMS.md`, CLAIM-SAFE-16).

use xcr_contracts::onchain_names::{
    format_xcr_handle, handle_register_digest, handle_release_digest, handle_transfer_digest,
    normalize_xcr_handle, registration_fee_for_handle, verify_handle_sig_in,
};
use xcr_state::{LedgerState, StoredOnchainHandle, WalRecord};
use xcr_types::{Address, Amount, ChainDomain};
use xcr_wire::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::{Change, Ctx, Outcome, charge_split, reject, unchanged};

/// `RegisterOrTransferHandle`: registers a free handle to the actor for its registration fee,
/// or moves the actor's handle to another registered Pocket. One `UpsertHandle` record.
pub fn register_or_transfer(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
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
    if state.spent_nullifiers.contains(tx_id) {
        return unchanged(
            state,
            *tx_id,
            Amount::ZERO,
            "handle update already finalized",
        );
    }
    let Some(clean) = normalize_xcr_handle(normalized_name) else {
        return reject(state, *tx_id, "invalid @name.xcr format");
    };
    if clean != *normalized_name || stealth_uri.len() > xcr_crypto::STEALTH_URI_MAX_LEN {
        return reject(state, *tx_id, "non-canonical handle payload");
    }

    let (new_owner, new_pubkey) = if !*is_transfer {
        if state.handles.contains_key(&clean) {
            return reject(state, *tx_id, "handle @name.xcr is already registered");
        }
        let req_fee = registration_fee_for_handle(&clean);
        let expected = handle_register_digest(chain, &clean, actor, stealth_uri, *fee);
        if *fee < req_fee
            || expected != *tx_id
            || !verify_handle_sig_in(state, actor_pubkey, actor, tx_id, sig65)
        {
            return reject(
                state,
                *tx_id,
                "invalid handle registration signature or fee",
            );
        }
        (*actor, *actor_pubkey)
    } else {
        let Some(cur_h) = state.handles.get(&clean) else {
            return reject(state, *tx_id, "handle not registered");
        };
        let expected =
            handle_transfer_digest(chain, &clean, actor, target_owner, stealth_uri, *fee, salt);
        if cur_h.owner != *actor
            || *fee < ctx.min_fee
            || expected != *tx_id
            || !verify_handle_sig_in(state, actor_pubkey, actor, tx_id, sig65)
            || !state.pockets.contains_key(target_owner)
        {
            return reject(state, *tx_id, "invalid handle transfer");
        }
        (*target_owner, state.pockets[target_owner].public_key)
    };

    let Some(cur_bal) = state.pockets.get(actor).map(|p| p.state.balance) else {
        return reject(state, *tx_id, "actor Pocket not found");
    };
    let Some(new_bal) = cur_bal.checked_sub(*fee) else {
        return reject(state, *tx_id, "insufficient XCR for handle fee");
    };

    let fs = charge_split(ctx.supply_floor_bps, *fee);
    let now_epoch = state.latest_epoch.0;
    // Once handles can change hands by release and expiry, the epoch marks when the current
    // owner took the handle: an owner who only moves it to a new stealth address keeps it.
    let owner_since_epoch = match state.handles.get(&clean) {
        Some(h) if ctx.handle_expiry.is_on() && h.owner == new_owner => h.owner_since_epoch,
        _ => now_epoch,
    };
    let message = format!(
        "on-chain handle `{}` bound to {}",
        format_xcr_handle(&clean),
        new_owner.short_hex()
    );
    Change::receipt(
        vec![WalRecord::UpsertHandle {
            tx_id: *tx_id,
            handle: StoredOnchainHandle {
                name: clean,
                owner: new_owner,
                owner_pubkey: new_pubkey,
                stealth_uri: stealth_uri.clone(),
                owner_since_epoch,
            },
            pocket_updates: vec![(*actor, new_bal)],
            fee_burned: fs.burned,
        }],
        Some(fs),
        *tx_id,
        *fee,
        message,
    )
}

/// `ReleaseHandle`: the owner gives a handle back to the open namespace, paying at least the
/// base fee. Refused before the rule table turns handle release on. One `ReleaseHandle` record.
pub fn release(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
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
    if state.spent_nullifiers.contains(tx_id) {
        return unchanged(
            state,
            *tx_id,
            Amount::ZERO,
            "handle release already finalized",
        );
    }
    if !ctx.handle_expiry.is_on() {
        return reject(
            state,
            *tx_id,
            "handle release is not active on this network yet",
        );
    }
    if normalize_xcr_handle(normalized_name).as_deref() != Some(normalized_name.as_str()) {
        return reject(state, *tx_id, "invalid @name.xcr format");
    }
    let Some(held) = state.handles.get(normalized_name) else {
        return reject(state, *tx_id, "handle not registered");
    };
    let expected = handle_release_digest(chain, normalized_name, owner, *fee, salt);
    if held.owner != *owner
        || expected != *tx_id
        || !verify_handle_sig_in(state, owner_pubkey, owner, tx_id, sig65)
    {
        return reject(
            state,
            *tx_id,
            "only the handle's owner can release it: invalid release signature",
        );
    }
    if *fee < ctx.min_fee {
        return reject(state, *tx_id, "fee below the base fee");
    }
    let Some(new_bal) = state
        .pockets
        .get(owner)
        .and_then(|p| p.state.balance.checked_sub(*fee))
    else {
        return reject(state, *tx_id, "insufficient XCR for handle fee");
    };
    let fs = charge_split(ctx.supply_floor_bps, *fee);
    Change::receipt(
        vec![WalRecord::ReleaseHandle {
            tx_id: *tx_id,
            name: normalized_name.clone(),
            pocket_updates: vec![(*owner, new_bal)],
            fee_burned: fs.burned,
        }],
        Some(fs),
        *tx_id,
        *fee,
        format!(
            "released `{}`: anyone may register it now",
            format_xcr_handle(normalized_name)
        ),
    )
}

/// `ResolveHandle`: who holds a handle, if anyone.
pub fn resolve(req: &NodeRpcRequest, state: &LedgerState) -> Outcome {
    let NodeRpcRequest::ResolveHandle { name } = req else {
        unreachable!("dispatched by request type")
    };
    let Some(clean) = normalize_xcr_handle(name) else {
        return Outcome::Answer(NodeRpcResponse::HandleResolution {
            found: false,
            normalized_name: String::new(),
            owner: Address::default(),
            stealth_uri: String::new(),
            owner_since_epoch: 0,
        });
    };
    Outcome::Answer(match state.handles.get(&clean) {
        Some(h) => NodeRpcResponse::HandleResolution {
            found: true,
            normalized_name: h.name.clone(),
            owner: h.owner,
            stealth_uri: h.stealth_uri.clone(),
            owner_since_epoch: h.owner_since_epoch,
        },
        None => NodeRpcResponse::HandleResolution {
            found: false,
            normalized_name: clean,
            owner: Address::default(),
            stealth_uri: String::new(),
            owner_since_epoch: 0,
        },
    })
}
