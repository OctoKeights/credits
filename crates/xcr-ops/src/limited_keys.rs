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

//! Limited keys: spending within an owner's grant, revoking it, and reading its state.

use std::collections::BTreeMap;

use xcr_contracts::key_rotation::may_act;
use xcr_contracts::limited_keys::{
    LimitedKeyGrant, covered_fee_digest, limited_key_revoke_digest, limited_key_spend_digest,
};
use xcr_crypto::Signature;
use xcr_state::{LedgerState, StoredLimitedKeySpend, StoredSessionState, WalRecord};
use xcr_types::{Address, Amount, ChainDomain, Hash32};
use xcr_wire::rpc::{MAX_LIMITED_KEY_QUERY, NodeRpcRequest, NodeRpcResponse};

use crate::{Change, Ctx, Outcome, charge_split, reject, unchanged};

/// Most an uncovered limited-key spend may pay in fees, as a multiple of the minimum fee.
pub const LIMITED_KEY_MAX_FEE_MULTIPLE: u64 = 4;

/// Answers `GetLimitedKeyStates`: how much of each limited key has been spent and whether it
/// was revoked. Read-only. A key the ledger has never seen reports nothing spent.
pub fn limited_key_states(state: &LedgerState, session_ids: &[Hash32]) -> NodeRpcResponse {
    let states = session_ids
        .iter()
        .take(MAX_LIMITED_KEY_QUERY)
        .map(|id| match state.session_states.get(id) {
            Some(s) => (*id, s.cumulative_spent, s.revoked),
            None => (*id, Amount::ZERO, false),
        })
        .collect();
    NodeRpcResponse::LimitedKeyStates { states }
}

/// A limited key's cap and end date: the owner's latest change if there is one, else the
/// grant's own.
pub fn effective_limits(state: &LedgerState, grant: &LimitedKeyGrant) -> (Amount, u64) {
    match state.limited_key_limits.get(&grant.session_id) {
        Some(l) => (l.max_spend, l.expiry_unix),
        None => (grant.max_spend, grant.expiry_unix),
    }
}

/// `ExecuteLimitedKey`: the owner revokes a limited key, or the key spends from the owner's
/// Pocket within its cap and end date. A spend writes the key's new state and balances, then a
/// note of the payment for the owner.
pub fn execute(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let NodeRpcRequest::ExecuteLimitedKey {
        is_revoke,
        grant_bytes,
        session_id,
        spend_id,
        recipient,
        amount,
        fee,
        spend_salt,
        actor_pubkey,
        actor_sig65,
        sponsor,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    let Some(grant) = LimitedKeyGrant::from_bytes_in(state, chain, grant_bytes) else {
        return reject(state, *session_id, "invalid LimitedKeyGrant");
    };
    if grant.session_id != *session_id {
        return reject(state, *session_id, "session_id mismatch");
    }
    let Some(actor_sig) = Signature::from_bytes(actor_sig65) else {
        return reject(state, *session_id, "malformed signature");
    };
    let cur_state = state
        .session_states
        .get(session_id)
        .cloned()
        .unwrap_or(StoredSessionState {
            session_id: *session_id,
            cumulative_spent: Amount::ZERO,
            revoked: false,
        });

    if *is_revoke {
        if cur_state.revoked {
            return unchanged(
                state,
                *session_id,
                Amount::ZERO,
                "limited key already revoked",
            );
        }
        if !may_act(state, &grant.owner, actor_pubkey)
            || !actor_pubkey.verify(
                limited_key_revoke_digest(chain, session_id).as_bytes(),
                &actor_sig,
            )
        {
            return reject(
                state,
                *session_id,
                "only Pocket owner can revoke limited key",
            );
        }
        let mut rev = cur_state;
        rev.revoked = true;
        let rev_tx = limited_key_revoke_digest(chain, session_id);
        return Change::receipt(
            vec![WalRecord::UpsertSessionState {
                tx_id: rev_tx,
                state: rev,
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            }],
            None,
            *session_id,
            Amount::ZERO,
            "limited key revoked in 1-RTT",
        );
    }

    if state.spent_nullifiers.contains(spend_id) {
        // Not accepted, and not prefixed "rejected:" either.
        return Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            contract_id: *spend_id,
            amount: *amount,
            new_state_root: state.state_merkle_root(),
            message: "session spend already finalized".to_owned(),
        });
    }
    // The owner may have changed the cap and end date since issuing the key.
    let (max_spend, expiry_unix) = effective_limits(state, &grant);
    if cur_state.revoked || ctx.now_unix > expiry_unix {
        return reject(state, *spend_id, "limited key revoked or expired");
    }
    if let Some(allowed) = grant.allowed_recipient
        && allowed != *recipient
    {
        return reject(state, *spend_id, "recipient violates session policy");
    }
    let expected_spend =
        limited_key_spend_digest(chain, session_id, recipient, *amount, spend_salt);
    if amount.is_zero()
        || *fee < ctx.min_fee
        || *actor_pubkey != grant.session_pubkey
        || expected_spend != *spend_id
        || !actor_pubkey.verify(expected_spend.as_bytes(), &actor_sig)
    {
        return reject(state, *spend_id, "invalid limited key spend signature");
    }
    // The key's signature doesn't cover the fee, so whoever relays a spend could pick it.
    // Unless someone covers it (their signature binds the fee), the fee comes out of the
    // key's limit and may be at most a few times the minimum. Otherwise a relayer could
    // charge the owner any fee, outside the limit they agreed to.
    if sponsor.is_none()
        && fee.bits()
            > ctx
                .min_fee
                .bits()
                .saturating_mul(LIMITED_KEY_MAX_FEE_MULTIPLE)
    {
        return reject(state, *spend_id, "limited key spend fee too high");
    }
    let charged = if sponsor.is_some() {
        Some(*amount)
    } else {
        amount.checked_add(*fee)
    };
    let Some(new_cum) = charged.and_then(|c| cur_state.cumulative_spent.checked_add(c)) else {
        return reject(state, *spend_id, "cumulative spend overflow");
    };
    if new_cum > max_spend {
        return reject(state, *spend_id, "exceeds limited key max_spend allowance");
    }
    if !state.pockets.contains_key(recipient) {
        return reject(state, *spend_id, "recipient Pocket not found");
    }

    let mut bal_map: BTreeMap<Address, Amount> = BTreeMap::new();
    let Some(owner_cur) = state.pockets.get(&grant.owner).map(|p| p.state.balance) else {
        return reject(state, *spend_id, "owner Pocket not found");
    };

    if let Some((sp_addr, sp_pk, sp_sig_bytes)) = sponsor {
        let Some(sp_sig) = Signature::from_bytes(sp_sig_bytes) else {
            return reject(state, *spend_id, "malformed sponsor sig");
        };
        if !may_act(state, sp_addr, sp_pk)
            || !sp_pk.verify(
                covered_fee_digest(chain, spend_id, *fee).as_bytes(),
                &sp_sig,
            )
        {
            return reject(state, *spend_id, "invalid covered-fee signature");
        }
        let Some(new_owner_bal) = owner_cur.checked_sub(*amount) else {
            return reject(state, *spend_id, "insufficient owner balance");
        };
        bal_map.insert(grant.owner, new_owner_bal);
        let sp_cur = bal_map
            .get(sp_addr)
            .copied()
            .or_else(|| state.pockets.get(sp_addr).map(|p| p.state.balance))
            .unwrap_or(Amount::ZERO);
        let Some(new_sp_bal) = sp_cur.checked_sub(*fee) else {
            return reject(state, *spend_id, "fee coverer has insufficient balance");
        };
        bal_map.insert(*sp_addr, new_sp_bal);
    } else {
        let Some(tot) = amount.checked_add(*fee) else {
            return reject(state, *spend_id, "overflow");
        };
        let Some(new_owner_bal) = owner_cur.checked_sub(tot) else {
            return reject(state, *spend_id, "insufficient owner balance");
        };
        bal_map.insert(grant.owner, new_owner_bal);
    }

    let held = bal_map
        .get(recipient)
        .copied()
        .or_else(|| state.pockets.get(recipient).map(|p| p.state.balance));
    let Some(rcv_cur) = held else {
        return reject(
            state,
            *spend_id,
            "the recipient has no Pocket to be paid into",
        );
    };
    bal_map.insert(*recipient, rcv_cur.saturating_add(*amount));

    let fs = charge_split(ctx.supply_floor_bps, *fee);
    let sponsored_tag = if sponsor.is_some() {
        " [fee covered]"
    } else {
        ""
    };
    Change::receipt(
        vec![
            WalRecord::UpsertSessionState {
                tx_id: *spend_id,
                state: StoredSessionState {
                    session_id: *session_id,
                    cumulative_spent: new_cum,
                    revoked: false,
                },
                pocket_updates: bal_map.into_iter().collect(),
                fee_burned: fs.burned,
            },
            // A note of the payment, so the key's owner can see what it was spent on.
            WalRecord::LimitedKeySpendNote(StoredLimitedKeySpend {
                session_id: *session_id,
                spend_id: *spend_id,
                recipient: *recipient,
                amount: *amount,
                fee: if sponsor.is_some() {
                    Amount::ZERO
                } else {
                    *fee
                },
                unix: ctx.now_unix,
            }),
        ],
        Some(fs),
        *spend_id,
        *amount,
        format!(
            "scoped session spend settled ({} / {} used){sponsored_tag}",
            new_cum.format_symbolic(),
            max_spend.format_symbolic()
        ),
    )
}
