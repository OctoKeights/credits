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

//! **Offline allowances** (`docs/OFFLINE.md`): money an account locks while online so that only
//! payments its owner signs offline can spend it.
//!
//! 1. **Open** (`OpenOfflineAllowance`, tag 130): the owner locks `amount` (at most the rule
//!    table's `max_offline_allowance_bits`) until `pay_until_unix`.
//! 2. **Claim** (`ClaimOfflinePayment`, tag 131): anyone hands in a payment the owner signed
//!    offline; it can only pay its recipient. A payment whose slice and counter overlap no other
//!    payment of the allowance is **paid at once**. One that overlaps another (the owner signed
//!    the same money twice) is **held**, the allowance is marked double-spent, and every later
//!    payment is held too.
//! 3. **Close** (`CloseOfflineAllowance`, tag 132): from an hour after the claim window ends,
//!    anyone may close it. Held payments are paid from what's left, in full if it covers them
//!    and otherwise in proportion to their amounts (the odd bits left over are burned); then
//!    whatever remains goes back to the owner.
//!
//! **Order.** Claims are contract operations, so every node runs them in the order the epoch's
//! seal lists them (`docs/CONSENSUS_PONC.md` §4.2.1). When the owner has signed conflicting
//! payments, the one listed first is paid and the other is held, on every node alike.

use std::collections::BTreeMap;
use std::io;
use std::time::{SystemTime, UNIX_EPOCH};
use xcr_types::ChainDomain;

use xcr_consensus::ProtocolRules;
use xcr_contracts::offline_allowance::{
    MAX_OFFLINE_PAY_WINDOW_SECS, OfflineAllowanceTerms, OfflinePayment, slices_conflict,
    verify_allowance_open,
};
use xcr_crypto::domain_hash;
use xcr_net::{NodeRpcRequest, NodeRpcResponse, OfflineAllowanceWire, OfflineClaimWire};
use xcr_storage::offline_allowances::{
    CLAIM_HELD, CLAIM_PAID, CLAIM_SETTLED_AT_CLOSE, MAX_STORED_OFFLINE_CLAIMS,
};
use xcr_storage::{PersistentLedger, StoredOfflineAllowance, StoredOfflineClaim, WalRecord};
use xcr_types::{Address, Amount, Hash32, PocketState};

/// Daily limit of an account the network opens for a recipient with none yet (as for held
/// payments).
const ONBOARD_DAILY_LIMIT_CREDITS: u64 = 25;

/// The id under which an allowance's close is recorded.
pub fn offline_close_tx_id(allowance_id: &Hash32) -> Hash32 {
    domain_hash("XCR.OFFLINE.CLOSE.V1", &[allowance_id.as_bytes()])
}

/// Runs an offline allowance request that changes state. `None` for any other request.
pub fn execute_offline_allowance_rpc(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    rules: &ProtocolRules,
) -> io::Result<Option<(NodeRpcResponse, bool)>> {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    execute_at(chain, req, ledger, unsettled_fee_bits, rules, now_unix)
}

/// [`execute_offline_allowance_rpc`] at a given time, for tests.
pub fn execute_at(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<Option<(NodeRpcResponse, bool)>> {
    let out = match req {
        NodeRpcRequest::OpenOfflineAllowance { .. } => {
            open(chain, req, ledger, unsettled_fee_bits, rules, now_unix)?
        }
        NodeRpcRequest::ClaimOfflinePayment { .. } => claim(chain, req, ledger, rules, now_unix)?,
        NodeRpcRequest::CloseOfflineAllowance { allowance_id } => {
            close(allowance_id, ledger, now_unix)?
        }
        _ => return Ok(None),
    };
    Ok(Some(out))
}

fn receipt(
    ledger: &PersistentLedger,
    accepted: bool,
    id: Hash32,
    amount: Amount,
    msg: String,
) -> NodeRpcResponse {
    NodeRpcResponse::ContractReceipt {
        accepted,
        contract_id: id,
        amount,
        new_state_root: ledger.state_merkle_root(),
        message: msg,
    }
}

fn refuse(ledger: &PersistentLedger, id: Hash32, msg: &str) -> io::Result<(NodeRpcResponse, bool)> {
    Ok((
        receipt(ledger, false, id, Amount::ZERO, format!("rejected: {msg}")),
        false,
    ))
}

fn open(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    let NodeRpcRequest::OpenOfflineAllowance {
        allowance_id,
        owner,
        owner_pubkey,
        amount,
        pay_until_unix,
        fee,
        salt,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    if ledger.offline_allowances.contains_key(allowance_id)
        || ledger.spent_nullifiers.contains(allowance_id)
    {
        return Ok((
            receipt(
                ledger,
                true,
                *allowance_id,
                *amount,
                "offline allowance already set aside".into(),
            ),
            false,
        ));
    }
    let cap = Amount::from_bits(rules.max_offline_allowance_bits);
    if cap.is_zero() {
        return refuse(
            ledger,
            *allowance_id,
            "offline allowances are not enabled on this network",
        );
    }
    let terms = OfflineAllowanceTerms {
        owner: *owner,
        owner_pubkey: *owner_pubkey,
        amount: *amount,
        pay_until_unix: *pay_until_unix,
        fee: *fee,
        salt: *salt,
    };
    if terms.id(chain) != *allowance_id || !verify_allowance_open(chain, &terms, sig65) {
        return refuse(ledger, *allowance_id, "invalid offline allowance signature");
    }
    if amount.is_zero() || *amount > cap {
        return refuse(
            ledger,
            *allowance_id,
            &format!(
                "an offline allowance must be more than 0 and at most {}",
                cap.format_symbolic()
            ),
        );
    }
    if fee.bits() < rules.min_base_fee_bits {
        return refuse(ledger, *allowance_id, "fee below the network minimum");
    }
    let latest = now_unix.saturating_add(MAX_OFFLINE_PAY_WINDOW_SECS);
    if *pay_until_unix > latest || *pay_until_unix <= now_unix {
        return refuse(
            ledger,
            *allowance_id,
            "an offline allowance must end in the future and within 30 days",
        );
    }
    let Some(total) = amount.checked_add(*fee) else {
        return refuse(ledger, *allowance_id, "overflow");
    };
    let Some(balance) = ledger.pockets.get(owner).map(|p| p.state.balance) else {
        return refuse(ledger, *allowance_id, "owner account not found");
    };
    let Some(new_balance) = balance.checked_sub(total) else {
        return refuse(
            ledger,
            *allowance_id,
            "insufficient balance for the allowance and its fee",
        );
    };
    let fs = crate::charge_split(rules.supply_floor_bps, *fee);
    crate::add_unsettled_fee(unsettled_fee_bits, &fs);
    let allowance = StoredOfflineAllowance {
        allowance_id: *allowance_id,
        owner: *owner,
        owner_pubkey: *owner_pubkey,
        amount: *amount,
        pay_until_unix: *pay_until_unix,
        claims_until_unix: terms.claims_until_unix(),
        paid_out: Amount::ZERO,
        double_spent: false,
        closed: false,
        claims: Vec::new(),
    };
    ledger.append_nosync(WalRecord::UpsertOfflineAllowance {
        tx_id: *allowance_id,
        allowance,
        auto_onboard_pocket: None,
        pocket_updates: vec![(*owner, new_balance)],
        fee_burned: fs.burned,
    })?;
    ledger.flush_wal()?;
    Ok((
        receipt(
            ledger,
            true,
            *allowance_id,
            *amount,
            format!(
                "set aside {} for offline payments",
                amount.format_symbolic()
            ),
        ),
        true,
    ))
}

fn claim(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    let NodeRpcRequest::ClaimOfflinePayment {
        payment_bytes,
        recipient_pubkey,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    let Some(p) = OfflinePayment::decode(payment_bytes) else {
        return refuse(ledger, Hash32::ZERO, "malformed offline payment");
    };
    let payment_id = p.payment_id(chain);
    let allowance_id = p.allowance_id(chain);
    let Some(mut a) = ledger.offline_allowances.get(&allowance_id).cloned() else {
        return refuse(
            ledger,
            payment_id,
            "offline allowance not found: it was never set aside, or hasn't reached this node yet",
        );
    };
    if let Some(c) = a.claim(&payment_id) {
        let msg = claim_status_message(&a, c);
        return Ok((receipt(ledger, true, payment_id, c.paid, msg), false));
    }
    if a.closed {
        return refuse(
            ledger,
            payment_id,
            "this offline allowance has already closed",
        );
    }
    if !p.verify_signature(chain) || p.terms.owner_pubkey != a.owner_pubkey {
        return refuse(ledger, payment_id, "invalid offline payment signature");
    }
    if !p.is_within_allowance() {
        return refuse(
            ledger,
            payment_id,
            "offline payment is outside its allowance",
        );
    }
    if now_unix > a.claims_until_unix {
        return refuse(
            ledger,
            payment_id,
            "too late: this allowance's claim window has ended",
        );
    }
    if a.claims.len() >= MAX_STORED_OFFLINE_CLAIMS {
        return refuse(
            ledger,
            payment_id,
            "this offline allowance has recorded all the payments it can",
        );
    }
    if let Err(e) = ledger.check_deposit_filter_allowed(&a.owner, &p.recipient, p.amount) {
        return refuse(ledger, payment_id, e);
    }
    let conflict = a.double_spent
        || a.claims.iter().any(|c| {
            slices_conflict(
                (c.counter, c.slice_start, c.amount),
                (p.counter, p.slice_start, p.amount),
            )
        });
    let paid_now = if conflict { Amount::ZERO } else { p.amount };

    // The recipient's account: credit it, or open one for a new recipient.
    let mut onboard = None;
    let mut pocket_updates = Vec::new();
    if let Some(sp) = ledger.pockets.get(&p.recipient) {
        if !paid_now.is_zero() {
            let Some(nb) = sp.state.balance.checked_add(paid_now) else {
                return refuse(ledger, payment_id, "overflow");
            };
            pocket_updates.push((p.recipient, nb));
        }
    } else {
        let Some(pk) = recipient_pubkey.filter(|pk| pk.to_address() == p.recipient) else {
            return refuse(
                ledger,
                payment_id,
                "the recipient has no account yet: hand it in from the recipient's wallet",
            );
        };
        if rules.hybrid_accounts_only && !pk.scheme.is_quantum_safe_account() {
            return refuse(
                ledger,
                payment_id,
                "accounts on this network must use quantum-safe keys",
            );
        }
        let daily = Amount::from_credits(ONBOARD_DAILY_LIMIT_CREDITS).unwrap_or(Amount::ZERO);
        onboard = Some((p.recipient, pk, PocketState::new(paid_now, daily)));
    }

    if conflict {
        a.double_spent = true;
    } else {
        a.paid_out = a.paid_out.saturating_add(paid_now);
    }
    a.insert_claim(StoredOfflineClaim {
        payment_id,
        recipient: p.recipient,
        counter: p.counter,
        slice_start: p.slice_start,
        amount: p.amount,
        status: if conflict { CLAIM_HELD } else { CLAIM_PAID },
        paid: paid_now,
    });
    let msg = match a.claim(&payment_id) {
        Some(c) => claim_status_message(&a, c),
        None => String::new(),
    };
    ledger.append_nosync(WalRecord::UpsertOfflineAllowance {
        tx_id: payment_id,
        allowance: a,
        auto_onboard_pocket: onboard,
        pocket_updates,
        fee_burned: Amount::ZERO,
    })?;
    ledger.flush_wal()?;
    Ok((receipt(ledger, true, payment_id, paid_now, msg), true))
}

fn claim_status_message(a: &StoredOfflineAllowance, c: &StoredOfflineClaim) -> String {
    match c.status {
        CLAIM_PAID => format!("offline payment of {} paid", c.paid.format_symbolic()),
        CLAIM_HELD => format!(
            "held: the payer signed conflicting offline payments, so this one is paid when the \
             allowance closes (after unix time {}), in full if what's left covers it",
            a.claims_until_unix
        ),
        _ => format!(
            "settled when the allowance closed: {} of {} paid",
            c.paid.format_symbolic(),
            c.amount.format_symbolic()
        ),
    }
}

/// Splits `remaining` between held payments: each in full if it covers them all, otherwise in
/// proportion to their amounts, rounded down. Returns each payment's share and the bits left
/// over by rounding (only when it doesn't cover them).
pub fn share_remaining(remaining: Amount, held: &[Amount]) -> (Vec<Amount>, Amount) {
    let total: u128 = held.iter().map(|a| a.bits() as u128).sum();
    if total <= remaining.bits() as u128 {
        return (held.to_vec(), Amount::ZERO);
    }
    let r = remaining.bits() as u128;
    let shares: Vec<Amount> = held
        .iter()
        .map(|a| Amount::from_bits((a.bits() as u128 * r / total) as u64))
        .collect();
    let given: u128 = shares.iter().map(|s| s.bits() as u128).sum();
    (shares, Amount::from_bits((r - given) as u64))
}

fn close(
    allowance_id: &Hash32,
    ledger: &mut PersistentLedger,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    let Some(mut a) = ledger.offline_allowances.get(allowance_id).cloned() else {
        return refuse(ledger, *allowance_id, "offline allowance not found");
    };
    if a.closed {
        return Ok((
            receipt(
                ledger,
                true,
                *allowance_id,
                Amount::ZERO,
                "offline allowance already closed".into(),
            ),
            false,
        ));
    }
    let closes_from = a
        .claims_until_unix
        .saturating_add(xcr_contracts::offline_allowance::OFFLINE_CLOSE_DELAY_SECS);
    if now_unix < closes_from {
        return refuse(
            ledger,
            *allowance_id,
            &format!("too early: this allowance can close from unix time {closes_from}"),
        );
    }
    let remaining = a.amount.checked_sub(a.paid_out).unwrap_or(Amount::ZERO);
    let held_idx: Vec<usize> = (0..a.claims.len())
        .filter(|&i| a.claims[i].status == CLAIM_HELD)
        .collect();
    let held_amounts: Vec<Amount> = held_idx.iter().map(|&i| a.claims[i].amount).collect();
    let (shares, dust) = share_remaining(remaining, &held_amounts);

    let mut credits: BTreeMap<Address, u128> = BTreeMap::new();
    let mut burned = dust;
    let mut paid_to_held = Amount::ZERO;
    for (&i, share) in held_idx.iter().zip(&shares) {
        let c = &mut a.claims[i];
        c.status = CLAIM_SETTLED_AT_CLOSE;
        c.paid = *share;
        if ledger.pockets.contains_key(&c.recipient) {
            *credits.entry(c.recipient).or_default() += share.bits() as u128;
            paid_to_held = paid_to_held.saturating_add(*share);
        } else {
            // Every recipient got an account when its payment was handed in; this can't
            // happen, but money with nowhere to go is burned rather than created twice.
            burned = burned.saturating_add(*share);
        }
    }
    let given: u128 = shares.iter().map(|s| s.bits() as u128).sum();
    let back_to_owner = (remaining.bits() as u128).saturating_sub(given + dust.bits() as u128);
    if back_to_owner > 0 {
        if ledger.pockets.contains_key(&a.owner) {
            *credits.entry(a.owner).or_default() += back_to_owner;
        } else {
            burned = burned.saturating_add(Amount::from_bits(back_to_owner as u64));
        }
    }
    let mut pocket_updates = Vec::with_capacity(credits.len());
    for (addr, add) in credits {
        let Some(cur) = ledger.pockets.get(&addr).map(|p| p.state.balance) else {
            continue;
        };
        let Some(nb) = cur.checked_add(Amount::from_bits(add as u64)) else {
            return refuse(ledger, *allowance_id, "overflow");
        };
        pocket_updates.push((addr, nb));
    }
    a.paid_out = a.paid_out.saturating_add(paid_to_held);
    a.closed = true;
    let tx_id = offline_close_tx_id(allowance_id);
    let msg = format!(
        "offline allowance closed: {} paid to held payments, {} back to its owner",
        paid_to_held.format_symbolic(),
        Amount::from_bits(back_to_owner as u64).format_symbolic()
    );
    ledger.append_nosync(WalRecord::UpsertOfflineAllowance {
        tx_id,
        allowance: a,
        auto_onboard_pocket: None,
        pocket_updates,
        fee_burned: burned,
    })?;
    ledger.flush_wal()?;
    Ok((
        receipt(
            ledger,
            true,
            *allowance_id,
            Amount::from_bits(back_to_owner as u64),
            msg,
        ),
        true,
    ))
}

/// The allowances `owner` has: open ones first, then recently closed, each group with the
/// latest last day first, at most [`xcr_net::MAX_OFFLINE_ALLOWANCE_QUERY`] (for
/// `ListOfflineAllowances`).
pub fn allowances_of(ledger: &PersistentLedger, owner: &Address) -> Vec<Hash32> {
    let mut mine: Vec<&StoredOfflineAllowance> = ledger
        .offline_allowances
        .values()
        .filter(|a| a.owner == *owner)
        .collect();
    mine.sort_by_key(|a| (a.closed, std::cmp::Reverse(a.pay_until_unix)));
    mine.iter()
        .take(xcr_net::MAX_OFFLINE_ALLOWANCE_QUERY)
        .map(|a| a.allowance_id)
        .collect()
}

/// Answers `GetOfflineAllowances`.
pub fn offline_allowance_states(ledger: &PersistentLedger, ids: &[Hash32]) -> NodeRpcResponse {
    let states = ids
        .iter()
        .take(xcr_net::MAX_OFFLINE_ALLOWANCE_QUERY)
        .map(|id| match ledger.offline_allowances.get(id) {
            None => OfflineAllowanceWire::not_found(*id),
            Some(a) => OfflineAllowanceWire {
                allowance_id: *id,
                found: true,
                owner: a.owner,
                amount: a.amount,
                paid_out: a.paid_out,
                pay_until_unix: a.pay_until_unix,
                claims_until_unix: a.claims_until_unix,
                double_spent: a.double_spent,
                closed: a.closed,
                claims: a
                    .claims
                    .iter()
                    .map(|c| OfflineClaimWire {
                        payment_id: c.payment_id,
                        recipient: c.recipient,
                        counter: c.counter,
                        amount: c.amount,
                        status: c.status,
                        paid: c.paid,
                    })
                    .collect(),
            },
        })
        .collect();
    NodeRpcResponse::OfflineAllowanceStates { states }
}

#[cfg(test)]
mod tests;
