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

//! Changing an account's key without changing its address (RPC tags 213-215,
//! `docs/KEY_ROTATION_PLAN.md`, `docs/FORMAL_SPECIFICATION.md` §8.5).
//!
//! - `RotateAccountKey`: runs a key rotation certificate
//!   ([`xcr_contracts::key_rotation::check_key_rotation`]) in the seal of its epoch and stores
//!   the account's new key record. The seal reserves the account's Pocket (a key change spends
//!   from it), so no payment signed by the old key is voted on across the change, and from this
//!   seal on every check of "may this key act for this account" takes the new key only. The
//!   change charges the network's base fee from the Pocket and counts as a sign of life for the
//!   account's inheritance plan.
//! - `RegisterEscapeKey`: registers the account's hash-only escape key, once
//!   ([`xcr_contracts::key_rotation::check_escape_root_registration`]), optionally accepting
//!   only escape-signed key changes from then on.
//! - `GetKeyRecord`: read-only.
//!
//! Both operations are refused, with [`NOT_ACTIVE`], until a signalled upgrade switches key
//! rotation on (`xcr_consensus::KeyRotationRules::enabled`). Refused too, for now: accounts
//! whose key is a multisig policy (`docs/KEY_ROTATION_PLAN.md` §4, problem 12), and accounts
//! whose Pocket is archived (revive it first).

use xcr_contracts::key_rotation::{
    RotationLimits, check_escape_root_registration, check_key_rotation,
};
use xcr_contracts::keys::ACCOUNT_SCHEME;
use xcr_crypto::{KeyRotationCert, SignatureScheme};
use xcr_state::{LedgerState, WalRecord};
use xcr_types::{Amount, ChainDomain, EpochId, Hash32};
use xcr_wire::rpc::{NodeRpcRequest, NodeRpcResponse};
use xcr_wire::rpc_key_rotation::{EscapeKeyRegistrationWire, KeyRotationWire};

use crate::legacy_policy::touch_owner_liveness;
use crate::{Change, Ctx, Outcome, charge_split, reject, unchanged};

/// What a node answers to a key change or escape key registration before key rotation is
/// switched on.
pub const NOT_ACTIVE: &str = "key rotation is built but not active on this network: it \
    switches on only through a signalled upgrade (docs/UPGRADES.md section 3); until then \
    move funds to a new wallet to retire an exposed key (docs/GETTING_STARTED.md section 6)";

/// The schemes an account may rotate to: an ordinary hybrid account key.
const ALLOWED_NEW_SCHEMES: &[SignatureScheme] = &[ACCOUNT_SCHEME];

/// A key rotation request run in the seal of `epoch`, or `None` for any other request.
pub fn execute_at_epoch(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
    epoch: EpochId,
) -> Option<Outcome> {
    Some(match req {
        NodeRpcRequest::RotateAccountKey(w) => rotate(chain, w, state, ctx, epoch),
        NodeRpcRequest::RegisterEscapeKey(r) => register_escape_key(chain, r, state, ctx, epoch),
        NodeRpcRequest::GetKeyRecord { account } => {
            Outcome::Answer(NodeRpcResponse::KeyRecordInfo {
                account: *account,
                record: state.key_records.get(account).copied(),
            })
        }
        _ => return None,
    })
}

/// The id of a key change: the digest both its keys signed.
pub fn rotation_id(chain: &ChainDomain, w: &KeyRotationWire) -> Hash32 {
    KeyRotationCert::signing_digest(
        chain,
        &w.account,
        w.generation,
        &w.previous_pubkey,
        &w.new_pubkey,
        w.effective_epoch,
    )
}

/// `RotateAccountKey`: one `SetKeyRecord` record, and the plan's heartbeat if it has one.
pub fn rotate(
    chain: &ChainDomain,
    w: &KeyRotationWire,
    state: &LedgerState,
    ctx: &Ctx,
    epoch: EpochId,
) -> Outcome {
    let id = rotation_id(chain, w);
    if !ctx.key_rotation.enabled {
        return reject(state, id, NOT_ACTIVE);
    }
    let Some(cert) = w.to_cert() else {
        return reject(state, id, "malformed key change certificate");
    };
    let account = cert.account;
    let Some(pocket) = state.pockets.get(&account) else {
        return reject(
            state,
            id,
            "the account has no Pocket here: revive an archived Pocket before changing its key",
        );
    };
    if pocket.public_key.scheme == SignatureScheme::HybridMultisig {
        return reject(
            state,
            id,
            "a multisig account can't change its key yet: change the policy by moving to a new \
             multisig account",
        );
    }
    let limits = RotationLimits {
        max_future_epochs: ctx.key_rotation.max_future_epochs,
        max_age_epochs: ctx.key_rotation.max_age_epochs,
        allowed_new_schemes: ALLOWED_NEW_SCHEMES,
        escape_signed_only: ctx.key_rotation.escape_signed_only,
    };
    let record = match check_key_rotation(
        chain,
        &account,
        state.key_records.get(&account),
        &cert,
        epoch,
        &limits,
    ) {
        Ok(record) => record,
        Err(e) => return reject(state, id, &e.to_string()),
    };
    let fee = ctx.min_fee;
    let Some(new_bal) = pocket.state.balance.checked_sub(fee) else {
        return reject(state, id, "insufficient XCR for the key change fee");
    };
    let fs = charge_split(ctx.supply_floor_bps, fee);
    let mut records = vec![WalRecord::SetKeyRecord {
        tx_id: Some(id),
        address: account,
        record,
        fee_burned: fs.burned,
        pocket_updates: vec![(account, new_bal)],
    }];
    // The owner acting is a sign of life for their inheritance plan (`docs/KEY_ROTATION_PLAN.md`
    // §3).
    records.extend(touch_owner_liveness(state, &account, epoch));
    Change::receipt(
        records,
        Some(fs),
        id,
        fee,
        format!(
            "account key changed (change {}): from this seal only the new key can act for {}",
            record.generation,
            account.short_hex()
        ),
    )
}

/// `RegisterEscapeKey`: one `SetKeyRecord` record.
pub fn register_escape_key(
    chain: &ChainDomain,
    r: &EscapeKeyRegistrationWire,
    state: &LedgerState,
    ctx: &Ctx,
    epoch: EpochId,
) -> Outcome {
    if !ctx.key_rotation.enabled {
        return reject(state, r.tx_id, NOT_ACTIVE);
    }
    if state.spent_nullifiers.contains(&r.tx_id) {
        return unchanged(
            state,
            r.tx_id,
            Amount::ZERO,
            "escape key already registered",
        );
    }
    let Some(pocket) = state.pockets.get(&r.account) else {
        return reject(state, r.tx_id, "account not found");
    };
    if pocket.public_key.scheme == SignatureScheme::HybridMultisig {
        return reject(
            state,
            r.tx_id,
            "a multisig account can't register an escape key yet",
        );
    }
    if r.fee < ctx.min_fee {
        return reject(state, r.tx_id, "fee below the base fee");
    }
    let expected = xcr_contracts::key_rotation::escape_root_register_digest_for(
        chain,
        &r.account,
        &r.pubkey,
        &r.escape_root,
        r.fee,
        r.escape_signed_only,
    );
    if expected != r.tx_id {
        return reject(state, r.tx_id, "escape key registration id mismatch");
    }
    let record = match check_escape_root_registration(
        chain,
        &r.account,
        state.key_records.get(&r.account),
        &r.pubkey,
        &r.escape_root,
        r.fee,
        r.escape_signed_only,
        &r.sig,
    ) {
        Ok(record) => record,
        Err(e) => return reject(state, r.tx_id, &e.to_string()),
    };
    let Some(new_bal) = pocket.state.balance.checked_sub(r.fee) else {
        return reject(state, r.tx_id, "insufficient XCR for the registration fee");
    };
    let fs = charge_split(ctx.supply_floor_bps, r.fee);
    let mut records = vec![WalRecord::SetKeyRecord {
        tx_id: Some(r.tx_id),
        address: r.account,
        record,
        fee_burned: fs.burned,
        pocket_updates: vec![(r.account, new_bal)],
    }];
    records.extend(touch_owner_liveness(state, &r.account, epoch));
    Change::receipt(
        records,
        Some(fs),
        r.tx_id,
        r.fee,
        if r.escape_signed_only {
            "escape key registered; this account now accepts only key changes it signs"
        } else {
            "escape key registered"
        },
    )
}
