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

//! **Safety Vaults** with a guardian's emergency cancel (`docs/CONSENSUS_PONC.md` §4.2).
//!
//! An owner deposits coins from the Pocket into the vault ([`deposit`]) and takes them out only
//! by queueing a withdrawal ([`queue_withdrawal`]), which waits out the vault's cooling timelock.
//! Until it matures, the owner or the guardian key in force may cancel it ([`emergency_cancel`]),
//! and the amount goes back into the vault. At each seal, [`settle_matured`] pays out every
//! withdrawal whose timelock has passed. Each vault operation also counts as the owner being
//! alive for their inheritance plan ([`crate::legacy_policy`]).
//!
//! The operations take the seal's epoch, which is not in [`Ctx`], so the node calls them
//! through [`crate::legacy_policy::execute_at_epoch`] rather than [`crate::execute`].

use std::collections::BTreeMap;

use xcr_contracts::guardian_keys::verify_guardian_authorization;
use xcr_contracts::legacy_and_vault::{
    DEFAULT_SAFETY_VAULT_TIMELOCK_MS, vault_deposit_digest, vault_emergency_cancel_digest,
    vault_queue_withdrawal_digest, verify_owner_or_guardian_sig_in,
};
use xcr_crypto::{PublicKey, Signature, SignatureScheme, domain_hash};
use xcr_state::{LedgerState, WalRecord};
use xcr_types::{Address, Amount, ChainDomain, EpochId, Hash32, VaultState};
use xcr_wire::rpc::NodeRpcResponse;
use xcr_wire::rpc_vault_and_legacy::{
    MAX_VAULT_PENDING_WIRE, VaultCancelWire, VaultDepositWire, VaultInfoWire, VaultQueueWire,
};

use crate::legacy_policy::{receipt, touch_owner_liveness};
use crate::{Change, Ctx, Outcome, charge_split};

/// Minimum Safety Vault timelock on public networks (`10 minutes` = `600,000 ms`).
pub const MIN_PUBLIC_VAULT_TIMELOCK_MS: u64 = 600_000;
/// Minimum Safety Vault timelock on local devnets (`1 second` = `1,000 ms`).
pub const MIN_LOCAL_VAULT_TIMELOCK_MS: u64 = 1_000;
/// Maximum Safety Vault timelock (`30 days` = `2,592,000,000 ms`).
pub const MAX_VAULT_TIMELOCK_MS: u64 = 30 * 86_400_000;

/// Returns the WOTS+ `GuardianKey` Merkle root currently in force for `owner` at `now_unix`.
///
/// During the 7-day rotation delay (`now_unix < active_from_unix`), the *previous* Guardian key
/// stays active so an attacker who steals the hot account key cannot rotate the Guardian key to
/// immediately disable emergency cancels.
pub fn active_guardian_root_at(
    state: &LedgerState,
    owner: &Address,
    now_unix: u64,
) -> Option<Hash32> {
    let k = state.guardian_key(owner)?;
    let root = if now_unix >= k.active_from_unix {
        k.root
    } else {
        k.previous_root
    };
    (root != Hash32::ZERO).then_some(root)
}

/// Whether `sig` is `owner`'s authorization of `digest` at the seal's time: by the account key
/// itself, or (`is_guardian`) by the guardian key in force for `owner` then. A guardian may
/// sign with a stateful `WOTS+` key, or, where the rules allow it
/// ([`Ctx::stateless_guardian_keys`]), with a stateless hybrid key (`StatelessGuardianKey`),
/// checked by `verify_guardian_authorization` (`docs/LONG_TERM_SUSTAINABILITY.md` #20).
/// `actor_pubkey` must name the key in force.
pub fn owner_or_guardian_authorizes(
    state: &LedgerState,
    owner: &Address,
    actor_pubkey: &PublicKey,
    is_guardian: bool,
    digest: &Hash32,
    sig: &[u8],
    ctx: &Ctx,
) -> bool {
    let now_unix = ctx.now_unix;
    if !is_guardian || !ctx.stateless_guardian_keys {
        let active_root = active_guardian_root_at(state, owner, now_unix);
        return verify_owner_or_guardian_sig_in(
            state,
            owner,
            actor_pubkey,
            is_guardian,
            active_root,
            digest,
            sig,
        );
    }
    let (Some(stored), Some(signature)) = (state.guardian_key(owner), Signature::from_bytes(sig))
    else {
        return false;
    };
    let record = crate::guardian_and_family::to_record(stored);
    let scheme_matches = matches!(
        (&signature, actor_pubkey.scheme),
        (Signature::PqWots { .. }, SignatureScheme::WotsPlusMerkle)
            | (
                Signature::Hybrid { .. },
                SignatureScheme::HybridSchnorr25519MlDsa65
            )
    );
    scheme_matches
        && record.key_in_force(now_unix) == Some(actor_pubkey.merkle_root)
        && verify_guardian_authorization(&record, now_unix, digest.as_bytes(), &signature)
}

/// Runs a `NodeRpcRequest::VaultDeposit` in the seal of `epoch`.
pub fn deposit(
    chain: &ChainDomain,
    v: &VaultDepositWire,
    state: &LedgerState,
    ctx: &Ctx,
    epoch: EpochId,
) -> Outcome {
    let now_unix = ctx.now_unix;
    let mut records = Vec::new();
    if state.spent_nullifiers.contains(&v.tx_id) {
        return Outcome::Answer(receipt(
            state,
            true,
            v.tx_id,
            v.amount,
            "Safety Vault deposit already recorded".to_owned(),
        ));
    }
    let expected = vault_deposit_digest(chain, &v.owner, v.amount, v.timelock_ms, v.fee, &v.salt);
    if expected != v.tx_id
        || !verify_owner_or_guardian_sig_in(
            state,
            &v.owner,
            &v.owner_pubkey,
            false,
            None,
            &v.tx_id,
            &v.sig,
        )
    {
        return Outcome::Answer(receipt(
            state,
            false,
            v.tx_id,
            Amount::ZERO,
            "invalid Safety Vault deposit signature".to_owned(),
        ));
    }
    if v.amount.is_zero() || v.fee.bits() < ctx.min_fee.bits() {
        return Outcome::Answer(receipt(
            state,
            false,
            v.tx_id,
            Amount::ZERO,
            "deposit amount must be positive and fee must meet network minimum".to_owned(),
        ));
    }
    let min_tl = if ctx.legacy_window.min_inactivity_epochs <= 100 {
        MIN_LOCAL_VAULT_TIMELOCK_MS
    } else {
        MIN_PUBLIC_VAULT_TIMELOCK_MS
    };
    let requested_tl = if v.timelock_ms == 0 {
        DEFAULT_SAFETY_VAULT_TIMELOCK_MS
    } else {
        v.timelock_ms
    };
    if !(min_tl..=MAX_VAULT_TIMELOCK_MS).contains(&requested_tl) {
        return Outcome::Answer(receipt(
            state,
            false,
            v.tx_id,
            Amount::ZERO,
            format!(
                "Safety Vault timelock must be between {min_tl} ms and {MAX_VAULT_TIMELOCK_MS} ms"
            ),
        ));
    }
    let Some(total_debit) = v.amount.checked_add(v.fee) else {
        return Outcome::Answer(receipt(
            state,
            false,
            v.tx_id,
            Amount::ZERO,
            "amount overflow".to_owned(),
        ));
    };
    let Some(pocket_bal) = state.pockets.get(&v.owner).map(|p| p.state.balance) else {
        return Outcome::Answer(receipt(
            state,
            false,
            v.tx_id,
            Amount::ZERO,
            "owner Pocket not found".to_owned(),
        ));
    };
    let Some(new_pocket_bal) = pocket_bal.checked_sub(total_debit) else {
        return Outcome::Answer(receipt(
            state,
            false,
            v.tx_id,
            Amount::ZERO,
            "insufficient Pocket balance for Safety Vault deposit".to_owned(),
        ));
    };

    let guardian_root = active_guardian_root_at(state, &v.owner, now_unix).unwrap_or(Hash32::ZERO);
    let mut vault = state.vaults.get(&v.owner).cloned().unwrap_or_else(|| {
        VaultState::new(
            Amount::ZERO,
            requested_tl,
            u8::from(guardian_root != Hash32::ZERO),
            guardian_root,
        )
    });
    let Some(next_vault_bal) = vault.balance.checked_add(v.amount) else {
        return Outcome::Answer(receipt(
            state,
            false,
            v.tx_id,
            Amount::ZERO,
            "Safety Vault balance overflow".to_owned(),
        ));
    };
    vault.balance = next_vault_bal;
    // Never let a subsequent deposit shorten an existing vault's cooling timelock.
    vault.timelock_ms = vault.timelock_ms.max(requested_tl);
    if guardian_root != Hash32::ZERO {
        vault.pq_guardian_root = guardian_root;
        vault.guardian_threshold = 1;
    }

    let fs = charge_split(ctx.supply_floor_bps, v.fee);
    records.push(WalRecord::UpsertVaultState {
        tx_id: Some(v.tx_id),
        owner: v.owner,
        vault: vault.clone(),
        pocket_updates: vec![(v.owner, new_pocket_bal)],
        fee_burned: fs.burned,
    });
    records.extend(touch_owner_liveness(state, &v.owner, epoch));

    Change::receipt(
        records,
        Some(fs),
        v.tx_id,
        v.amount,
        format!(
            "deposited {} into Safety Vault (balance {}, cooling {}s)",
            v.amount.format_symbolic(),
            vault.balance.format_symbolic(),
            vault.timelock_ms / 1_000
        ),
    )
}

/// Runs a `NodeRpcRequest::VaultQueueWithdrawal` in the seal of `epoch`.
pub fn queue_withdrawal(
    chain: &ChainDomain,
    v: &VaultQueueWire,
    state: &LedgerState,
    ctx: &Ctx,
    epoch: EpochId,
) -> Outcome {
    let now_unix = ctx.now_unix;
    let mut records = Vec::new();
    if state.spent_nullifiers.contains(&v.tx_id) {
        return Outcome::Answer(receipt(
            state,
            true,
            v.tx_id,
            v.amount,
            "Safety Vault withdrawal already queued".to_owned(),
        ));
    }
    let expected =
        vault_queue_withdrawal_digest(chain, &v.owner, &v.destination, v.amount, v.fee, &v.salt);
    if expected != v.tx_id
        || !verify_owner_or_guardian_sig_in(
            state,
            &v.owner,
            &v.owner_pubkey,
            false,
            None,
            &v.tx_id,
            &v.sig,
        )
    {
        return Outcome::Answer(receipt(
            state,
            false,
            v.tx_id,
            Amount::ZERO,
            "invalid Safety Vault withdrawal signature".to_owned(),
        ));
    }
    if v.amount.is_zero() || v.fee.bits() < ctx.min_fee.bits() {
        return Outcome::Answer(receipt(
            state,
            false,
            v.tx_id,
            Amount::ZERO,
            "withdrawal amount must be positive and fee must meet minimum".to_owned(),
        ));
    }
    if !state.pockets.contains_key(&v.destination) {
        return Outcome::Answer(receipt(
            state,
            false,
            v.tx_id,
            Amount::ZERO,
            "destination Pocket must be registered".to_owned(),
        ));
    }
    let Some(mut vault) = state.vaults.get(&v.owner).cloned() else {
        return Outcome::Answer(receipt(
            state,
            false,
            v.tx_id,
            Amount::ZERO,
            "no Safety Vault found for owner".to_owned(),
        ));
    };
    if vault.pending.len() >= MAX_VAULT_PENDING_WIRE {
        return Outcome::Answer(receipt(
            state,
            false,
            v.tx_id,
            Amount::ZERO,
            "too many pending Safety Vault withdrawals".to_owned(),
        ));
    }

    // Pay fee from Pocket if available; otherwise allow deducting fee from Vault balance so an
    // account with 0 XCR in Pocket and funds in Vault is never stranded.
    let pocket_bal = state.pockets.get(&v.owner).map(|p| p.state.balance);
    let pocket_updates = if let Some(pbal) = pocket_bal
        && let Some(next_pbal) = pbal.checked_sub(v.fee)
    {
        vec![(v.owner, next_pbal)]
    } else if let Some(after_fee) = vault.balance.checked_sub(v.fee) {
        vault.balance = after_fee;
        Vec::new()
    } else {
        return Outcome::Answer(receipt(
            state,
            false,
            v.tx_id,
            Amount::ZERO,
            "insufficient balance for fee".to_owned(),
        ));
    };

    let now_ms = now_unix.saturating_mul(1_000);
    let wid = match vault.queue_withdrawal(v.destination, v.amount, now_ms) {
        Ok(id) => id,
        Err(e) => {
            return Outcome::Answer(receipt(state, false, v.tx_id, Amount::ZERO, e.to_string()));
        }
    };

    let fs = charge_split(ctx.supply_floor_bps, v.fee);
    records.push(WalRecord::UpsertVaultState {
        tx_id: Some(v.tx_id),
        owner: v.owner,
        vault: vault.clone(),
        pocket_updates,
        fee_burned: fs.burned,
    });
    records.extend(touch_owner_liveness(state, &v.owner, epoch));

    Change::receipt(
        records,
        Some(fs),
        v.tx_id,
        v.amount,
        format!(
            "queued Safety Vault withdrawal #{wid} for {} (unlocks in {}s)",
            v.amount.format_symbolic(),
            vault.timelock_ms / 1_000
        ),
    )
}

/// Runs a `NodeRpcRequest::VaultEmergencyCancel` by the owner or the guardian in force, in
/// the seal of `epoch`.
pub fn emergency_cancel(
    chain: &ChainDomain,
    v: &VaultCancelWire,
    state: &LedgerState,
    ctx: &Ctx,
    epoch: EpochId,
) -> Outcome {
    let mut records = Vec::new();
    if state.spent_nullifiers.contains(&v.tx_id) {
        return Outcome::Answer(receipt(
            state,
            true,
            v.tx_id,
            Amount::ZERO,
            "Safety Vault withdrawal already cancelled".to_owned(),
        ));
    }
    let expected = vault_emergency_cancel_digest(
        chain,
        &v.owner,
        v.withdrawal_id,
        v.is_guardian_wots,
        &v.salt,
    );
    if expected != v.tx_id
        || !owner_or_guardian_authorizes(
            state,
            &v.owner,
            &v.actor_pubkey,
            v.is_guardian_wots,
            &v.tx_id,
            &v.sig,
            ctx,
        )
    {
        return Outcome::Answer(receipt(
            state,
            false,
            v.tx_id,
            Amount::ZERO,
            "invalid owner or Guardian emergency cancel signature".to_owned(),
        ));
    }
    let Some(mut vault) = state.vaults.get(&v.owner).cloned() else {
        return Outcome::Answer(receipt(
            state,
            false,
            v.tx_id,
            Amount::ZERO,
            "no Safety Vault found for owner".to_owned(),
        ));
    };
    let restored = match vault.emergency_cancel(v.withdrawal_id) {
        Ok(amt) => amt,
        Err(e) => {
            return Outcome::Answer(receipt(state, false, v.tx_id, Amount::ZERO, e.to_string()));
        }
    };

    records.push(WalRecord::UpsertVaultState {
        tx_id: Some(v.tx_id),
        owner: v.owner,
        vault: vault.clone(),
        pocket_updates: Vec::new(),
        fee_burned: Amount::ZERO,
    });
    records.extend(touch_owner_liveness(state, &v.owner, epoch));

    let signer_kind = if v.is_guardian_wots {
        "Guardian key"
    } else {
        "account key"
    };
    Change::receipt(
        records,
        None,
        v.tx_id,
        restored,
        format!(
            "cancelled queued withdrawal #{} via {signer_kind}; {} restored to Safety Vault",
            v.withdrawal_id,
            restored.format_symbolic()
        ),
    )
}

/// Answers a `NodeRpcRequest::GetVaultState` at `now_unix`.
pub fn state_info(owner: &Address, state: &LedgerState, now_unix: u64) -> NodeRpcResponse {
    let now_ms = now_unix.saturating_mul(1_000);
    let has_active_guardian = active_guardian_root_at(state, owner, now_unix).is_some();
    let info = match state.vaults.get(owner) {
        Some(v) => VaultInfoWire {
            owner: *owner,
            balance: v.balance,
            timelock_ms: v.timelock_ms,
            now_ms,
            has_active_guardian,
            pending: v
                .pending
                .iter()
                .take(MAX_VAULT_PENDING_WIRE)
                .map(|w| (w.id, w.destination, w.amount, w.unlock_at_ms))
                .collect(),
            next_withdrawal_id: v.next_withdrawal_id,
        },
        None => VaultInfoWire {
            owner: *owner,
            balance: Amount::ZERO,
            timelock_ms: DEFAULT_SAFETY_VAULT_TIMELOCK_MS,
            now_ms,
            has_active_guardian,
            pending: Vec::new(),
            next_withdrawal_id: 1,
        },
    };
    NodeRpcResponse::VaultInfo(info)
}

/// The records that release every queued Safety Vault withdrawal whose cooling window has
/// elapsed (`unlock_at_ms <= now_ms`), and how many withdrawals they pay into a Pocket. Owners
/// are released in address order, and each reads a destination's balance as the releases
/// before it left it.
pub fn settle_matured(state: &LedgerState, now_ms: u64) -> (Vec<WalRecord>, usize) {
    let mut records = Vec::new();
    let mut written: BTreeMap<Address, Amount> = BTreeMap::new();
    let mut released_total = 0usize;
    let due = state
        .vaults
        .iter()
        .filter(|(_, v)| v.pending.iter().any(|w| w.unlock_at_ms <= now_ms));
    for (&owner, vault) in due {
        let mut vault = vault.clone();
        let matured = vault.release_matured(now_ms);
        if matured.is_empty() {
            continue;
        }
        let mut bal_map: BTreeMap<Address, Amount> = BTreeMap::new();
        let mut ids_bytes = Vec::with_capacity(matured.len() * 8);
        for w in &matured {
            ids_bytes.extend_from_slice(&w.id.to_le_bytes());
            if let Some(cur) = bal_map.get(&w.destination).copied().or_else(|| {
                written
                    .get(&w.destination)
                    .copied()
                    .or_else(|| state.pockets.get(&w.destination).map(|p| p.state.balance))
            }) {
                bal_map.insert(w.destination, cur.saturating_add(w.amount));
                released_total += 1;
            } else {
                // Destination Pocket disappeared: return safely to Vault balance so zero XCR is lost.
                vault.balance = vault.balance.saturating_add(w.amount);
            }
        }
        let release_tx = domain_hash(
            "XCR.VAULT.RELEASE_MATURED.V1",
            &[owner.as_bytes(), &ids_bytes],
        );
        if state.spent_nullifiers.contains(&release_tx) {
            continue;
        }
        written.extend(bal_map.iter().map(|(a, b)| (*a, *b)));
        records.push(WalRecord::UpsertVaultState {
            tx_id: Some(release_tx),
            owner,
            vault,
            pocket_updates: bal_map.into_iter().collect(),
            fee_burned: Amount::ZERO,
        });
    }
    (records, released_total)
}
