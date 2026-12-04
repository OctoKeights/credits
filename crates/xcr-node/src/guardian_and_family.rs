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

//! Node rules for guardian key registrations and Family Pockets (RPC tags 120-123).
//!
//! - `RegisterGuardianKey`: an account registers a fresh vault guardian key, signed by its
//!   hybrid account key. The first key is in force at once; a replacement waits
//!   [`GUARDIAN_ROTATION_DELAY_SECS`] (`xcr_sdk::guardian_keys`).
//! - `AdjustLimitedKey`: a limited key's owner changes its cap and end date. Spends are then
//!   checked against the new values ([`effective_limits`]).
//! - `GetGuardianKey` and `GetFamilyPocket`: read-only queries.

use std::io;
use std::time::{SystemTime, UNIX_EPOCH};
use xcr_types::ChainDomain;

#[cfg(doc)]
use xcr_contracts::guardian_keys::GUARDIAN_ROTATION_DELAY_SECS;
use xcr_contracts::guardian_keys::{
    GuardianRecord, guardian_register_digest, verify_guardian_registration_sig,
};
use xcr_contracts::limited_keys::LimitedKeyGrant;
use xcr_contracts::limited_keys::{limited_key_adjust_digest, verify_limited_key_adjust_sig};
use xcr_net::{
    FamilyPocketWire, GuardianKeyWire, GuardianRegistrationWire, LimitedKeyAdjustWire,
    MAX_FAMILY_POCKET_SPENDS, NodeRpcRequest, NodeRpcResponse,
};
use xcr_storage::{PersistentLedger, StoredGuardianKey, StoredLimitedKeyLimits, WalRecord};
use xcr_types::{Address, Amount, Hash32};

/// Furthest ahead a limited key's end date may be moved: a year (like a new limited key).
pub const MAX_LIMITED_KEY_LIFETIME_SECS: u64 = 366 * 86_400;

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn receipt(ledger: &PersistentLedger, accepted: bool, id: Hash32, msg: String) -> NodeRpcResponse {
    NodeRpcResponse::ContractReceipt {
        accepted,
        contract_id: id,
        amount: Amount::ZERO,
        new_state_root: ledger.state_merkle_root(),
        message: if accepted {
            msg
        } else {
            format!("rejected: {msg}")
        },
    }
}

/// A limited key's cap and end date: the owner's latest change if there is one, else the
/// grant's own.
pub fn effective_limits(ledger: &PersistentLedger, grant: &LimitedKeyGrant) -> (Amount, u64) {
    match ledger.limited_key_limits.get(&grant.session_id) {
        Some(l) => (l.max_spend, l.expiry_unix),
        None => (grant.max_spend, grant.expiry_unix),
    }
}

/// Handles the four guardian and Family Pocket requests. Returns `(reply, changed_state)`.
pub fn execute_guardian_and_family_rpc(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
) -> io::Result<(NodeRpcResponse, bool)> {
    execute_guardian_and_family_rpc_at(chain, req, ledger, now_unix())
}

pub fn execute_guardian_and_family_rpc_at(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    now: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    match req {
        NodeRpcRequest::RegisterGuardianKey(r) => register_guardian_key(chain, r, ledger, now),
        NodeRpcRequest::GetGuardianKey { owner } => Ok((guardian_key_record(ledger, owner), false)),
        NodeRpcRequest::AdjustLimitedKey(a) => adjust_limited_key(chain, a, ledger, now),
        NodeRpcRequest::GetFamilyPocket { session_id } => {
            Ok((family_pocket_record(ledger, session_id), false))
        }
        _ => unreachable!("dispatched by request type"),
    }
}

fn to_record(k: &StoredGuardianKey) -> GuardianRecord {
    GuardianRecord {
        generation: k.generation,
        root: k.root,
        active_from_unix: k.active_from_unix,
        previous_root: k.previous_root,
    }
}

/// Answers `GetGuardianKey`.
pub fn guardian_key_record(ledger: &PersistentLedger, owner: &Address) -> NodeRpcResponse {
    let wire = match ledger.guardian_key(owner) {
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
    ledger: &mut PersistentLedger,
    now: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    if ledger.spent_nullifiers.contains(&r.tx_id) {
        let msg = String::from("guardian key already registered");
        return Ok((receipt(ledger, true, r.tx_id, msg), false));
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
        || !verify_guardian_registration_sig(&r.owner, &r.owner_pubkey, &r.tx_id, &r.sig)
    {
        let msg = String::from("guardian key registration must be signed by the account key");
        return Ok((receipt(ledger, false, r.tx_id, msg), false));
    }
    if !ledger.pockets.contains_key(&r.owner) {
        let msg = String::from("account not found");
        return Ok((receipt(ledger, false, r.tx_id, msg), false));
    }
    let prev = ledger.guardian_key(&r.owner).map(to_record);
    if let Err(e) = GuardianRecord::check_start_time(prev.as_ref(), r.active_from_unix, now) {
        return Ok((receipt(ledger, false, r.tx_id, e.to_string()), false));
    }
    let next = match GuardianRecord::after_registration(
        prev.as_ref(),
        r.generation,
        r.new_root,
        r.active_from_unix,
    ) {
        Ok(n) => n,
        Err(e) => return Ok((receipt(ledger, false, r.tx_id, e.to_string()), false)),
    };
    ledger.append_nosync(WalRecord::UpsertGuardianKey {
        tx_id: r.tx_id,
        key: StoredGuardianKey {
            owner: r.owner,
            generation: next.generation,
            root: next.root,
            active_from_unix: next.active_from_unix,
            previous_root: next.previous_root,
        },
    })?;
    ledger.flush_wal()?;
    let msg = if prev.is_none() {
        format!("guardian key {} registered and in force", next.generation)
    } else {
        format!(
            "guardian key {} registered; it takes over at {} (unix)",
            next.generation, next.active_from_unix
        )
    };
    Ok((receipt(ledger, true, r.tx_id, msg), true))
}

fn adjust_limited_key(
    chain: &ChainDomain,
    a: &LimitedKeyAdjustWire,
    ledger: &mut PersistentLedger,
    now: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    if ledger.spent_nullifiers.contains(&a.tx_id) {
        let msg = String::from("limited key change already applied");
        return Ok((receipt(ledger, true, a.tx_id, msg), false));
    }
    let Some(grant) = LimitedKeyGrant::from_bytes(chain, &a.grant_bytes) else {
        return Ok((
            receipt(ledger, false, a.tx_id, "invalid limited key grant".into()),
            false,
        ));
    };
    let expected = limited_key_adjust_digest(
        chain,
        &grant.session_id,
        a.version,
        a.max_spend,
        a.expiry_unix,
    );
    if expected != a.tx_id
        || !verify_limited_key_adjust_sig(&grant, &a.owner_pubkey, &a.tx_id, &a.sig)
    {
        let msg = String::from("only the limited key's owner can change it");
        return Ok((receipt(ledger, false, a.tx_id, msg), false));
    }
    if a.max_spend.is_zero() {
        let msg = String::from("the cap must be more than zero (revoke the key to end it)");
        return Ok((receipt(ledger, false, a.tx_id, msg), false));
    }
    if ledger
        .session_states
        .get(&grant.session_id)
        .is_some_and(|s| s.revoked)
    {
        let msg = String::from("limited key was revoked");
        return Ok((receipt(ledger, false, a.tx_id, msg), false));
    }
    let current = ledger
        .limited_key_limits
        .get(&grant.session_id)
        .map_or(0, |l| l.version);
    if a.version <= current {
        let msg = format!("an older change (newest is version {current})");
        return Ok((receipt(ledger, false, a.tx_id, msg), false));
    }
    if a.expiry_unix > now.saturating_add(MAX_LIMITED_KEY_LIFETIME_SECS) {
        let msg = String::from("end date more than a year away");
        return Ok((receipt(ledger, false, a.tx_id, msg), false));
    }
    ledger.append_nosync(WalRecord::UpsertLimitedKeyLimits {
        tx_id: a.tx_id,
        limits: StoredLimitedKeyLimits {
            session_id: grant.session_id,
            max_spend: a.max_spend,
            expiry_unix: a.expiry_unix,
            version: a.version,
        },
    })?;
    ledger.flush_wal()?;
    let msg = format!(
        "limited key cap now {} until {} (unix)",
        a.max_spend.format_symbolic(),
        a.expiry_unix
    );
    Ok((receipt(ledger, true, a.tx_id, msg), true))
}

/// Answers `GetFamilyPocket`.
pub fn family_pocket_record(ledger: &PersistentLedger, session_id: &Hash32) -> NodeRpcResponse {
    let (spent, revoked) = ledger
        .session_states
        .get(session_id)
        .map_or((Amount::ZERO, false), |s| (s.cumulative_spent, s.revoked));
    let limits = ledger
        .limited_key_limits
        .get(session_id)
        .map(|l| (l.max_spend, l.expiry_unix, l.version));
    let recent = ledger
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

#[cfg(test)]
#[path = "guardian_and_family_tests.rs"]
mod tests;
