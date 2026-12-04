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

//! The savings vault: deposit, queue a withdrawal, emergency cancel, read state and settle matured withdrawals.

use super::*;
use xcr_types::ChainDomain;

pub(super) fn handle_vault_deposit(
    chain: &ChainDomain,
    v: &VaultDepositWire,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    active_epoch: EpochId,
    now_unix: u64,
    rules: &ProtocolRules,
) -> io::Result<(NodeRpcResponse, bool)> {
    if ledger.spent_nullifiers.contains(&v.tx_id) {
        return Ok((
            receipt(
                ledger,
                true,
                v.tx_id,
                v.amount,
                "Safety Vault deposit already recorded".to_owned(),
            ),
            false,
        ));
    }
    let expected = vault_deposit_digest(chain, &v.owner, v.amount, v.timelock_ms, v.fee, &v.salt);
    if expected != v.tx_id
        || !verify_owner_or_guardian_sig(&v.owner, &v.owner_pubkey, false, None, &v.tx_id, &v.sig)
    {
        return Ok((
            receipt(
                ledger,
                false,
                v.tx_id,
                Amount::ZERO,
                "invalid Safety Vault deposit signature".to_owned(),
            ),
            false,
        ));
    }
    if v.amount.is_zero() || v.fee.bits() < rules.min_base_fee_bits {
        return Ok((
            receipt(
                ledger,
                false,
                v.tx_id,
                Amount::ZERO,
                "deposit amount must be positive and fee must meet network minimum".to_owned(),
            ),
            false,
        ));
    }
    let min_tl = if rules.legacy_window.min_inactivity_epochs <= 100 {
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
        return Ok((
            receipt(
                ledger,
                false,
                v.tx_id,
                Amount::ZERO,
                format!(
                    "Safety Vault timelock must be between {min_tl} ms and {MAX_VAULT_TIMELOCK_MS} ms"
                ),
            ),
            false,
        ));
    }
    let Some(total_debit) = v.amount.checked_add(v.fee) else {
        return Ok((
            receipt(
                ledger,
                false,
                v.tx_id,
                Amount::ZERO,
                "amount overflow".to_owned(),
            ),
            false,
        ));
    };
    let Some(pocket_bal) = ledger.pockets.get(&v.owner).map(|p| p.state.balance) else {
        return Ok((
            receipt(
                ledger,
                false,
                v.tx_id,
                Amount::ZERO,
                "owner Pocket not found".to_owned(),
            ),
            false,
        ));
    };
    let Some(new_pocket_bal) = pocket_bal.checked_sub(total_debit) else {
        return Ok((
            receipt(
                ledger,
                false,
                v.tx_id,
                Amount::ZERO,
                "insufficient Pocket balance for Safety Vault deposit".to_owned(),
            ),
            false,
        ));
    };

    let guardian_root = active_guardian_root_at(ledger, &v.owner, now_unix).unwrap_or(Hash32::ZERO);
    let mut vault = ledger.vaults.get(&v.owner).cloned().unwrap_or_else(|| {
        VaultState::new(
            Amount::ZERO,
            requested_tl,
            u8::from(guardian_root != Hash32::ZERO),
            guardian_root,
        )
    });
    let Some(next_vault_bal) = vault.balance.checked_add(v.amount) else {
        return Ok((
            receipt(
                ledger,
                false,
                v.tx_id,
                Amount::ZERO,
                "Safety Vault balance overflow".to_owned(),
            ),
            false,
        ));
    };
    vault.balance = next_vault_bal;
    // Never let a subsequent deposit shorten an existing vault's cooling timelock.
    vault.timelock_ms = vault.timelock_ms.max(requested_tl);
    if guardian_root != Hash32::ZERO {
        vault.pq_guardian_root = guardian_root;
        vault.guardian_threshold = 1;
    }

    let fs = crate::charge_split(rules.supply_floor_bps, v.fee);
    crate::add_unsettled_fee(unsettled_fee_bits, &fs);
    ledger.append_nosync(WalRecord::UpsertVaultState {
        tx_id: Some(v.tx_id),
        owner: v.owner,
        vault: vault.clone(),
        pocket_updates: vec![(v.owner, new_pocket_bal)],
        fee_burned: fs.burned,
    })?;
    touch_owner_liveness(ledger, &v.owner, active_epoch)?;

    Ok((
        receipt(
            ledger,
            true,
            v.tx_id,
            v.amount,
            format!(
                "deposited {} into Safety Vault (balance {}, cooling {}s)",
                v.amount.format_symbolic(),
                vault.balance.format_symbolic(),
                vault.timelock_ms / 1_000
            ),
        ),
        true,
    ))
}

pub(super) fn handle_vault_queue_withdrawal(
    chain: &ChainDomain,
    v: &VaultQueueWire,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    active_epoch: EpochId,
    now_unix: u64,
    rules: &ProtocolRules,
) -> io::Result<(NodeRpcResponse, bool)> {
    if ledger.spent_nullifiers.contains(&v.tx_id) {
        return Ok((
            receipt(
                ledger,
                true,
                v.tx_id,
                v.amount,
                "Safety Vault withdrawal already queued".to_owned(),
            ),
            false,
        ));
    }
    let expected =
        vault_queue_withdrawal_digest(chain, &v.owner, &v.destination, v.amount, v.fee, &v.salt);
    if expected != v.tx_id
        || !verify_owner_or_guardian_sig(&v.owner, &v.owner_pubkey, false, None, &v.tx_id, &v.sig)
    {
        return Ok((
            receipt(
                ledger,
                false,
                v.tx_id,
                Amount::ZERO,
                "invalid Safety Vault withdrawal signature".to_owned(),
            ),
            false,
        ));
    }
    if v.amount.is_zero() || v.fee.bits() < rules.min_base_fee_bits {
        return Ok((
            receipt(
                ledger,
                false,
                v.tx_id,
                Amount::ZERO,
                "withdrawal amount must be positive and fee must meet minimum".to_owned(),
            ),
            false,
        ));
    }
    if !ledger.pockets.contains_key(&v.destination) {
        return Ok((
            receipt(
                ledger,
                false,
                v.tx_id,
                Amount::ZERO,
                "destination Pocket must be registered".to_owned(),
            ),
            false,
        ));
    }
    let Some(mut vault) = ledger.vaults.get(&v.owner).cloned() else {
        return Ok((
            receipt(
                ledger,
                false,
                v.tx_id,
                Amount::ZERO,
                "no Safety Vault found for owner".to_owned(),
            ),
            false,
        ));
    };
    if vault.pending.len() >= MAX_VAULT_PENDING_WIRE {
        return Ok((
            receipt(
                ledger,
                false,
                v.tx_id,
                Amount::ZERO,
                "too many pending Safety Vault withdrawals".to_owned(),
            ),
            false,
        ));
    }

    // Pay fee from Pocket if available; otherwise allow deducting fee from Vault balance so an
    // account with 0 XCR in Pocket and funds in Vault is never stranded.
    let pocket_bal = ledger.pockets.get(&v.owner).map(|p| p.state.balance);
    let pocket_updates = if let Some(pbal) = pocket_bal
        && let Some(next_pbal) = pbal.checked_sub(v.fee)
    {
        vec![(v.owner, next_pbal)]
    } else if let Some(after_fee) = vault.balance.checked_sub(v.fee) {
        vault.balance = after_fee;
        Vec::new()
    } else {
        return Ok((
            receipt(
                ledger,
                false,
                v.tx_id,
                Amount::ZERO,
                "insufficient balance for fee".to_owned(),
            ),
            false,
        ));
    };

    let now_ms = now_unix.saturating_mul(1_000);
    let wid = match vault.queue_withdrawal(v.destination, v.amount, now_ms) {
        Ok(id) => id,
        Err(e) => {
            return Ok((
                receipt(ledger, false, v.tx_id, Amount::ZERO, e.to_string()),
                false,
            ));
        }
    };

    let fs = crate::charge_split(rules.supply_floor_bps, v.fee);
    crate::add_unsettled_fee(unsettled_fee_bits, &fs);
    ledger.append_nosync(WalRecord::UpsertVaultState {
        tx_id: Some(v.tx_id),
        owner: v.owner,
        vault: vault.clone(),
        pocket_updates,
        fee_burned: fs.burned,
    })?;
    touch_owner_liveness(ledger, &v.owner, active_epoch)?;

    Ok((
        receipt(
            ledger,
            true,
            v.tx_id,
            v.amount,
            format!(
                "queued Safety Vault withdrawal #{wid} for {} (unlocks in {}s)",
                v.amount.format_symbolic(),
                vault.timelock_ms / 1_000
            ),
        ),
        true,
    ))
}

pub(super) fn handle_vault_emergency_cancel(
    chain: &ChainDomain,
    v: &VaultCancelWire,
    ledger: &mut PersistentLedger,
    active_epoch: EpochId,
    now_unix: u64,
    rules: &ProtocolRules,
) -> io::Result<(NodeRpcResponse, bool)> {
    if ledger.spent_nullifiers.contains(&v.tx_id) {
        return Ok((
            receipt(
                ledger,
                true,
                v.tx_id,
                Amount::ZERO,
                "Safety Vault withdrawal already cancelled".to_owned(),
            ),
            false,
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
            ledger,
            &v.owner,
            &v.actor_pubkey,
            v.is_guardian_wots,
            &v.tx_id,
            &v.sig,
            now_unix,
            rules,
        )
    {
        return Ok((
            receipt(
                ledger,
                false,
                v.tx_id,
                Amount::ZERO,
                "invalid owner or Guardian emergency cancel signature".to_owned(),
            ),
            false,
        ));
    }
    let Some(mut vault) = ledger.vaults.get(&v.owner).cloned() else {
        return Ok((
            receipt(
                ledger,
                false,
                v.tx_id,
                Amount::ZERO,
                "no Safety Vault found for owner".to_owned(),
            ),
            false,
        ));
    };
    let restored = match vault.emergency_cancel(v.withdrawal_id) {
        Ok(amt) => amt,
        Err(e) => {
            return Ok((
                receipt(ledger, false, v.tx_id, Amount::ZERO, e.to_string()),
                false,
            ));
        }
    };

    ledger.append_nosync(WalRecord::UpsertVaultState {
        tx_id: Some(v.tx_id),
        owner: v.owner,
        vault: vault.clone(),
        pocket_updates: Vec::new(),
        fee_burned: Amount::ZERO,
    })?;
    touch_owner_liveness(ledger, &v.owner, active_epoch)?;

    let signer_kind = if v.is_guardian_wots {
        "Guardian key"
    } else {
        "account key"
    };
    Ok((
        receipt(
            ledger,
            true,
            v.tx_id,
            restored,
            format!(
                "cancelled queued withdrawal #{} via {signer_kind}; {} restored to Safety Vault",
                v.withdrawal_id,
                restored.format_symbolic()
            ),
        ),
        true,
    ))
}

pub(super) fn handle_get_vault_state(
    owner: &Address,
    ledger: &PersistentLedger,
    now_unix: u64,
) -> NodeRpcResponse {
    let now_ms = now_unix.saturating_mul(1_000);
    let has_active_guardian = active_guardian_root_at(ledger, owner, now_unix).is_some();
    let info = match ledger.vaults.get(owner) {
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

/// Releases any queued Safety Vault withdrawals whose cooling window has elapsed (`unlock_at_ms <= now_ms`).
pub fn settle_matured_vault_withdrawals(
    ledger: &mut PersistentLedger,
    now_ms: u64,
) -> io::Result<usize> {
    let due_owners: Vec<Address> = ledger
        .vaults
        .iter()
        .filter(|(_, v)| v.pending.iter().any(|w| w.unlock_at_ms <= now_ms))
        .map(|(&owner, _)| owner)
        .collect();
    let mut released_total = 0usize;
    for owner in due_owners {
        let Some(mut vault) = ledger.vaults.get(&owner).cloned() else {
            continue;
        };
        let matured = vault.release_matured(now_ms);
        if matured.is_empty() {
            continue;
        }
        let mut bal_map: BTreeMap<Address, Amount> = BTreeMap::new();
        let mut ids_bytes = Vec::with_capacity(matured.len() * 8);
        for w in &matured {
            ids_bytes.extend_from_slice(&w.id.to_le_bytes());
            if let Some(cur) = bal_map
                .get(&w.destination)
                .copied()
                .or_else(|| ledger.pockets.get(&w.destination).map(|p| p.state.balance))
            {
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
        if ledger.spent_nullifiers.contains(&release_tx) {
            continue;
        }
        ledger.append_nosync(WalRecord::UpsertVaultState {
            tx_id: Some(release_tx),
            owner,
            vault,
            pocket_updates: bal_map.into_iter().collect(),
            fee_burned: Amount::ZERO,
        })?;
    }
    Ok(released_total)
}
