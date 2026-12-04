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

//! Guardian key registrations and Family Pockets (RPC tags 120-123).
//!
//! - `RegisterGuardianKey`: an account registers a fresh vault guardian key, signed by its
//!   hybrid account key. The first key is in force at once; a replacement waits
//!   [`GUARDIAN_ROTATION_DELAY_SECS`] (`xcr_sdk::guardian_keys`).
//! - `AdjustLimitedKey`: a limited key's owner changes its cap and end date. Spends are then
//!   checked against the new values ([`crate::limited_keys::effective_limits`]).
//! - `GetGuardianKey` and `GetFamilyPocket`: read-only queries.

#[cfg(doc)]
use xcr_contracts::guardian_keys::GUARDIAN_ROTATION_DELAY_SECS;
use xcr_contracts::guardian_keys::{
    GuardianRecord, guardian_register_digest, verify_guardian_registration_sig_in,
};
use xcr_contracts::limited_keys::{
    LimitedKeyGrant, limited_key_adjust_digest, verify_limited_key_adjust_sig_in,
};
use xcr_state::{LedgerState, StoredGuardianKey, StoredLimitedKeyLimits, WalRecord};
use xcr_types::{Address, Amount, ChainDomain, Hash32};
use xcr_wire::rpc::{NodeRpcRequest, NodeRpcResponse};
use xcr_wire::rpc_family_guardian::{
    FamilyPocketWire, GuardianKeyWire, GuardianRegistrationWire, LimitedKeyAdjustWire,
    MAX_FAMILY_POCKET_SPENDS,
};

use crate::{Change, Ctx, Outcome, reject, unchanged};

/// Furthest ahead a limited key's end date may be moved: a year (like a new limited key).
pub const MAX_LIMITED_KEY_LIFETIME_SECS: u64 = 366 * 86_400;

/// The four guardian and Family Pocket requests.
pub fn execute(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    match req {
        NodeRpcRequest::RegisterGuardianKey(r) => register_guardian_key(chain, r, state, ctx),
        NodeRpcRequest::GetGuardianKey { owner } => {
            Outcome::Answer(guardian_key_record(state, owner))
        }
        NodeRpcRequest::AdjustLimitedKey(a) => adjust_limited_key(chain, a, state, ctx),
        NodeRpcRequest::GetFamilyPocket { session_id } => {
            Outcome::Answer(family_pocket_record(state, session_id))
        }
        _ => unreachable!("dispatched by request type"),
    }
}

/// The guardian record a stored guardian key stands for.
pub const fn to_record(k: &StoredGuardianKey) -> GuardianRecord {
    GuardianRecord {
        generation: k.generation,
        root: k.root,
        active_from_unix: k.active_from_unix,
        previous_root: k.previous_root,
    }
}

/// Answers `GetGuardianKey`.
pub fn guardian_key_record(state: &LedgerState, owner: &Address) -> NodeRpcResponse {
    let wire = match state.guardian_key(owner) {
        Some(k) => GuardianKeyWire {
            owner: *owner,
            registered: true,
            generation: k.generation,
            root: k.root,
            active_from_unix: k.active_from_unix,
            previous_root: k.previous_root,
        },
        None => GuardianKeyWire {
            owner: *owner,
            ..GuardianKeyWire::default()
        },
    };
    NodeRpcResponse::GuardianKeyRecord(wire)
}

fn register_guardian_key(
    chain: &ChainDomain,
    r: &GuardianRegistrationWire,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    if state.spent_nullifiers.contains(&r.tx_id) {
        return unchanged(
            state,
            r.tx_id,
            Amount::ZERO,
            "guardian key already registered",
        );
    }
    let expected = guardian_register_digest(
        chain,
        &r.owner,
        r.generation,
        &r.new_root,
        r.active_from_unix,
    );
    // Only the account's own hybrid key may register: never a guardian key, so a stolen
    // guardian key can't replace the guardian.
    if expected != r.tx_id
        || !verify_guardian_registration_sig_in(state, &r.owner, &r.owner_pubkey, &r.tx_id, &r.sig)
    {
        return reject(
            state,
            r.tx_id,
            "guardian key registration must be signed by the account key",
        );
    }
    if !state.pockets.contains_key(&r.owner) {
        return reject(state, r.tx_id, "account not found");
    }
    let prev = state.guardian_key(&r.owner).map(to_record);
    if let Err(e) =
        GuardianRecord::check_start_time(prev.as_ref(), r.active_from_unix, ctx.now_unix)
    {
        return reject(state, r.tx_id, &e.to_string());
    }
    let next = match GuardianRecord::after_registration(
        prev.as_ref(),
        r.generation,
        r.new_root,
        r.active_from_unix,
    ) {
        Ok(n) => n,
        Err(e) => return reject(state, r.tx_id, &e.to_string()),
    };
    let msg = if prev.is_none() {
        format!("guardian key {} registered and in force", next.generation)
    } else {
        format!(
            "guardian key {} registered; it takes over at {} (unix)",
            next.generation, next.active_from_unix
        )
    };
    Change::receipt(
        vec![WalRecord::UpsertGuardianKey {
            tx_id: r.tx_id,
            key: StoredGuardianKey {
                owner: r.owner,
                generation: next.generation,
                root: next.root,
                active_from_unix: next.active_from_unix,
                previous_root: next.previous_root,
            },
        }],
        None,
        r.tx_id,
        Amount::ZERO,
        msg,
    )
}

fn adjust_limited_key(
    chain: &ChainDomain,
    a: &LimitedKeyAdjustWire,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    if state.spent_nullifiers.contains(&a.tx_id) {
        return unchanged(
            state,
            a.tx_id,
            Amount::ZERO,
            "limited key change already applied",
        );
    }
    let Some(grant) = LimitedKeyGrant::from_bytes_in(state, chain, &a.grant_bytes) else {
        return reject(state, a.tx_id, "invalid limited key grant");
    };
    let expected = limited_key_adjust_digest(
        chain,
        &grant.session_id,
        a.version,
        a.max_spend,
        a.expiry_unix,
    );
    if expected != a.tx_id
        || !verify_limited_key_adjust_sig_in(state, &grant, &a.owner_pubkey, &a.tx_id, &a.sig)
    {
        return reject(state, a.tx_id, "only the limited key's owner can change it");
    }
    if a.max_spend.is_zero() {
        return reject(
            state,
            a.tx_id,
            "the cap must be more than zero (revoke the key to end it)",
        );
    }
    if state
        .session_states
        .get(&grant.session_id)
        .is_some_and(|s| s.revoked)
    {
        return reject(state, a.tx_id, "limited key was revoked");
    }
    let current = state
        .limited_key_limits
        .get(&grant.session_id)
        .map_or(0, |l| l.version);
    if a.version <= current {
        return reject(
            state,
            a.tx_id,
            &format!("an older change (newest is version {current})"),
        );
    }
    if a.expiry_unix > ctx.now_unix.saturating_add(MAX_LIMITED_KEY_LIFETIME_SECS) {
        return reject(state, a.tx_id, "end date more than a year away");
    }
    Change::receipt(
        vec![WalRecord::UpsertLimitedKeyLimits {
            tx_id: a.tx_id,
            limits: StoredLimitedKeyLimits {
                session_id: grant.session_id,
                max_spend: a.max_spend,
                expiry_unix: a.expiry_unix,
                version: a.version,
            },
        }],
        None,
        a.tx_id,
        Amount::ZERO,
        format!(
            "limited key cap now {} until {} (unix)",
            a.max_spend.format_symbolic(),
            a.expiry_unix
        ),
    )
}

/// Answers `GetFamilyPocket`.
pub fn family_pocket_record(state: &LedgerState, session_id: &Hash32) -> NodeRpcResponse {
    let (spent, revoked) = state
        .session_states
        .get(session_id)
        .map_or((Amount::ZERO, false), |s| (s.cumulative_spent, s.revoked));
    let limits = state
        .limited_key_limits
        .get(session_id)
        .map(|l| (l.max_spend, l.expiry_unix, l.version));
    let recent = state
        .limited_key_recent_spends(session_id)
        .map(|notes| {
            notes
                .iter()
                .take(MAX_FAMILY_POCKET_SPENDS)
                .map(|n| (n.spend_id, n.recipient, n.amount, n.fee, n.unix))
                .collect()
        })
        .unwrap_or_default();
    NodeRpcResponse::FamilyPocketRecord(FamilyPocketWire {
        session_id: *session_id,
        spent,
        revoked,
        limits,
        recent,
    })
}
