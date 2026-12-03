// SPDX-License-Identifier: Apache-2.0

//! **On-Chain Safety Vaults (`VaultState` + WOTS+ Guardian Cancel)**,
//! **Protocol-Native Multi-Recipient Heartbeat Legacy Splits (`LegacySplitPolicy`)**, and
//! **Zero-Server Bitcoin P2P `:8333` Genesis Header Fetcher**.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::Duration;

use xcr_consensus::{BitcoinGenesisProof, MAINNET_GENESIS_UNIX, ProtocolRules};
use xcr_crypto::{STEALTH_KEM_CT_BYTES, domain_hash, sha256};
use xcr_net::{
    FinalizedLegacyEntryWire, HeartbeatPingWire, LegacyCancelClaimWire, LegacyOwnerStatusWire,
    LegacySetPolicyWire, MAX_FINALIZED_LEGACY_PAGE, MAX_VAULT_PENDING_WIRE, NodeRpcRequest,
    NodeRpcResponse, VaultCancelWire, VaultDepositWire, VaultInfoWire, VaultQueueWire,
};
use xcr_sdk::{
    DEFAULT_SAFETY_VAULT_TIMELOCK_MS, heartbeat_ping_digest, legacy_cancel_claim_digest,
    legacy_set_policy_digest, vault_deposit_digest, vault_emergency_cancel_digest,
    vault_queue_withdrawal_digest, verify_owner_or_guardian_sig,
};
use xcr_storage::{PersistentLedger, StoredHeldPayment, StoredLegacyState, WalRecord};
use xcr_types::{
    Address, Amount, EpochId, FeeSplit, Hash32, LegacyAllocation, VaultState, split_bits_by_bps,
};

use crate::mesh_node::{StealthAnnouncement, append_stealth_announcement};

/// Minimum Safety Vault timelock on public networks (`10 minutes` = `600,000 ms`).
pub const MIN_PUBLIC_VAULT_TIMELOCK_MS: u64 = 600_000;
/// Minimum Safety Vault timelock on local devnets (`1 second` = `1,000 ms`).
pub const MIN_LOCAL_VAULT_TIMELOCK_MS: u64 = 1_000;
/// Maximum Safety Vault timelock (`30 days` = `2,592,000,000 ms`).
pub const MAX_VAULT_TIMELOCK_MS: u64 = 30 * 86_400_000;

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
        message: if accepted {
            msg
        } else {
            format!("rejected: {msg}")
        },
    }
}

/// Returns the WOTS+ `GuardianKey` Merkle root currently in force for `owner` at `now_unix`.
///
/// During the 7-day rotation delay (`now_unix < active_from_unix`), the *previous* Guardian key
/// stays active so an attacker who steals the hot account key cannot rotate the Guardian key to
/// immediately disable emergency cancels.
pub fn active_guardian_root_at(
    ledger: &PersistentLedger,
    owner: &Address,
    now_unix: u64,
) -> Option<Hash32> {
    let k = ledger.guardian_key(owner)?;
    let root = if now_unix >= k.active_from_unix {
        k.root
    } else {
        k.previous_root
    };
    (root != Hash32::ZERO).then_some(root)
}

/// Returns `true` if `req` is a read-only Vault or Legacy query (safe to serve without BFT ordering).
pub fn is_vault_or_legacy_read_rpc(req: &NodeRpcRequest) -> bool {
    matches!(
        req,
        NodeRpcRequest::GetVaultState { .. } | NodeRpcRequest::GetLegacyStatus { .. }
    )
}

/// Executes an On-Chain Safety Vault or Heartbeat Legacy Split RPC at deterministic `(active_epoch, now_unix)`.
///
/// Returns `(response, newly_mutated, new_stealth_announcements)`.
pub type VaultLegacyRpcOutcome = (NodeRpcResponse, bool, Vec<(Address, StealthAnnouncement)>);

#[allow(clippy::too_many_arguments)]
pub fn execute_vault_and_legacy_rpc(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    data_dir: Option<&Path>,
    unsettled_fee_bits: &mut i64,
    active_epoch: EpochId,
    now_unix: u64,
    rules: &ProtocolRules,
) -> io::Result<Option<VaultLegacyRpcOutcome>> {
    let out = match req {
        NodeRpcRequest::VaultDeposit(v) => {
            let (resp, mutated) =
                handle_vault_deposit(v, ledger, unsettled_fee_bits, active_epoch, now_unix, rules)?;
            (resp, mutated, Vec::new())
        }
        NodeRpcRequest::VaultQueueWithdrawal(v) => {
            let (resp, mutated) = handle_vault_queue_withdrawal(
                v,
                ledger,
                unsettled_fee_bits,
                active_epoch,
                now_unix,
                rules,
            )?;
            (resp, mutated, Vec::new())
        }
        NodeRpcRequest::VaultEmergencyCancel(v) => {
            let (resp, mutated) = handle_vault_emergency_cancel(v, ledger, active_epoch, now_unix)?;
            (resp, mutated, Vec::new())
        }
        NodeRpcRequest::GetVaultState { owner } => (
            handle_get_vault_state(owner, ledger, now_unix),
            false,
            Vec::new(),
        ),
        NodeRpcRequest::SetLegacySplitPolicy(s) => {
            let (resp, mutated) =
                handle_set_legacy_policy(s, ledger, unsettled_fee_bits, active_epoch, rules)?;
            (resp, mutated, Vec::new())
        }
        NodeRpcRequest::HeartbeatPing(p) => {
            let (resp, mutated) = handle_heartbeat_ping(p, ledger, active_epoch)?;
            (resp, mutated, Vec::new())
        }
        NodeRpcRequest::BeginLegacyClaim { target_owner } => {
            let (resp, mutated) = handle_begin_legacy_claim(target_owner, ledger, active_epoch)?;
            (resp, mutated, Vec::new())
        }
        NodeRpcRequest::CancelLegacyClaim(c) => {
            let (resp, mutated) = handle_cancel_legacy_claim(c, ledger, active_epoch, now_unix)?;
            (resp, mutated, Vec::new())
        }
        NodeRpcRequest::FinalizeLegacyDistribution { target_owner } => {
            handle_finalize_legacy_distribution(
                target_owner,
                ledger,
                stealth_announcements,
                data_dir,
                active_epoch,
            )?
        }
        NodeRpcRequest::GetLegacyStatus {
            owner,
            finalized_start_index,
        } => (
            handle_get_legacy_status(*owner, *finalized_start_index, ledger, active_epoch),
            false,
            Vec::new(),
        ),
        _ => return Ok(None),
    };
    Ok(Some(out))
}

// =============================================================================================
// 1. On-Chain 24-Hour Safety Vault + WOTS+ Guardian Emergency Cancel
// =============================================================================================

fn handle_vault_deposit(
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
    let expected = vault_deposit_digest(&v.owner, v.amount, v.timelock_ms, v.fee, &v.salt);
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

    let fs = FeeSplit::compute(v.fee);
    *unsettled_fee_bits = unsettled_fee_bits.saturating_add(fs.worker_reward.bits() as i64);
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

fn handle_vault_queue_withdrawal(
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
        vault_queue_withdrawal_digest(&v.owner, &v.destination, v.amount, v.fee, &v.salt);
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

    let fs = FeeSplit::compute(v.fee);
    *unsettled_fee_bits = unsettled_fee_bits.saturating_add(fs.worker_reward.bits() as i64);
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

fn handle_vault_emergency_cancel(
    v: &VaultCancelWire,
    ledger: &mut PersistentLedger,
    active_epoch: EpochId,
    now_unix: u64,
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
    let active_root = active_guardian_root_at(ledger, &v.owner, now_unix);
    let expected =
        vault_emergency_cancel_digest(&v.owner, v.withdrawal_id, v.is_guardian_wots, &v.salt);
    if expected != v.tx_id
        || !verify_owner_or_guardian_sig(
            &v.owner,
            &v.actor_pubkey,
            v.is_guardian_wots,
            active_root,
            &v.tx_id,
            &v.sig,
        )
    {
        return Ok((
            receipt(
                ledger,
                false,
                v.tx_id,
                Amount::ZERO,
                "invalid owner or WOTS+ Guardian emergency cancel signature".to_owned(),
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
        "WOTS+ Guardian key"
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

fn handle_get_vault_state(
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
        },
        None => VaultInfoWire {
            owner: *owner,
            balance: Amount::ZERO,
            timelock_ms: DEFAULT_SAFETY_VAULT_TIMELOCK_MS,
            now_ms,
            has_active_guardian,
            pending: Vec::new(),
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

// =============================================================================================
// 2. Protocol-Native Multi-Recipient Heartbeat Legacy Splits (`LegacySplitPolicy`)
// =============================================================================================

fn touch_owner_liveness(
    ledger: &mut PersistentLedger,
    owner: &Address,
    active_epoch: EpochId,
) -> io::Result<()> {
    if let Some(mut st) = ledger.legacy_states.get(owner).cloned()
        && st.record_heartbeat(active_epoch.0)
    {
        ledger.append_nosync(WalRecord::UpsertLegacyState {
            owner: *owner,
            state: st,
        })?;
    }
    Ok(())
}

fn handle_set_legacy_policy(
    s: &LegacySetPolicyWire,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    active_epoch: EpochId,
    rules: &ProtocolRules,
) -> io::Result<(NodeRpcResponse, bool)> {
    if ledger.spent_nullifiers.contains(&s.tx_id) {
        return Ok((
            receipt(
                ledger,
                true,
                s.tx_id,
                Amount::ZERO,
                "Legacy Split policy update already recorded".to_owned(),
            ),
            false,
        ));
    }
    let expected = legacy_set_policy_digest(&s.owner, s.clear, s.policy.as_ref(), s.fee, &s.salt);
    if expected != s.tx_id
        || !verify_owner_or_guardian_sig(&s.owner, &s.owner_pubkey, false, None, &s.tx_id, &s.sig)
    {
        return Ok((
            receipt(
                ledger,
                false,
                s.tx_id,
                Amount::ZERO,
                "invalid Legacy Split policy signature".to_owned(),
            ),
            false,
        ));
    }
    if ledger
        .legacy_states
        .get(&s.owner)
        .is_some_and(StoredLegacyState::is_finalized)
    {
        return Ok((
            receipt(
                ledger,
                false,
                s.tx_id,
                Amount::ZERO,
                "estate Legacy Split has already finalized".to_owned(),
            ),
            false,
        ));
    }
    if s.fee.bits() < rules.min_base_fee_bits {
        return Ok((
            receipt(
                ledger,
                false,
                s.tx_id,
                Amount::ZERO,
                "fee below network minimum".to_owned(),
            ),
            false,
        ));
    }
    let next_policy = if s.clear {
        None
    } else {
        let Some(pol) = s.policy.clone() else {
            return Ok((
                receipt(
                    ledger,
                    false,
                    s.tx_id,
                    Amount::ZERO,
                    "missing LegacySplitPolicy payload".to_owned(),
                ),
                false,
            ));
        };
        if pol.owner != s.owner {
            return Ok((
                receipt(
                    ledger,
                    false,
                    s.tx_id,
                    Amount::ZERO,
                    "policy owner does not match signer".to_owned(),
                ),
                false,
            ));
        }
        if let Err(err) = pol.validate(
            rules.legacy_window.min_inactivity_epochs,
            rules.legacy_window.max_inactivity_epochs,
            rules.legacy_window.min_grace_epochs,
            rules.legacy_window.max_grace_epochs,
        ) {
            return Ok((
                receipt(
                    ledger,
                    false,
                    s.tx_id,
                    Amount::ZERO,
                    format!("invalid LegacySplitPolicy: {err}"),
                ),
                false,
            ));
        }
        Some(pol)
    };

    let Some(pocket_bal) = ledger.pockets.get(&s.owner).map(|p| p.state.balance) else {
        return Ok((
            receipt(
                ledger,
                false,
                s.tx_id,
                Amount::ZERO,
                "owner Pocket not found".to_owned(),
            ),
            false,
        ));
    };
    let Some(new_pocket_bal) = pocket_bal.checked_sub(s.fee) else {
        return Ok((
            receipt(
                ledger,
                false,
                s.tx_id,
                Amount::ZERO,
                "insufficient Pocket balance for fee".to_owned(),
            ),
            false,
        ));
    };

    let fs = FeeSplit::compute(s.fee);
    *unsettled_fee_bits = unsettled_fee_bits.saturating_add(fs.worker_reward.bits() as i64);
    ledger.append_nosync(WalRecord::UpsertPriceOrFreeTransfer {
        tx_id: s.tx_id,
        oracle_report: None,
        free_slot: None,
        pocket_updates: vec![(s.owner, new_pocket_bal)],
        fee_burned: fs.burned,
    })?;
    let count = next_policy.as_ref().map_or(0, |p| p.allocations.len());
    let state = StoredLegacyState::new(next_policy, active_epoch.0);
    ledger.append_nosync(WalRecord::UpsertLegacyState {
        owner: s.owner,
        state,
    })?;

    let msg = if s.clear {
        "cleared Heartbeat Legacy Split plan".to_owned()
    } else {
        format!(
            "configured Heartbeat Legacy Split plan ({count} stealth-blinded recipient(s), 100.00%)"
        )
    };
    Ok((receipt(ledger, true, s.tx_id, Amount::ZERO, msg), true))
}

fn handle_heartbeat_ping(
    p: &HeartbeatPingWire,
    ledger: &mut PersistentLedger,
    active_epoch: EpochId,
) -> io::Result<(NodeRpcResponse, bool)> {
    if ledger.spent_nullifiers.contains(&p.tx_id) {
        return Ok((
            receipt(
                ledger,
                true,
                p.tx_id,
                Amount::ZERO,
                "heartbeat check-in already recorded".to_owned(),
            ),
            false,
        ));
    }
    let expected = heartbeat_ping_digest(&p.owner, p.epoch, &p.salt);
    if expected != p.tx_id
        || !verify_owner_or_guardian_sig(&p.owner, &p.owner_pubkey, false, None, &p.tx_id, &p.sig)
    {
        return Ok((
            receipt(
                ledger,
                false,
                p.tx_id,
                Amount::ZERO,
                "invalid HeartbeatPing signature".to_owned(),
            ),
            false,
        ));
    }
    // Bound replay window around current epoch (`-60..=+4` epochs).
    if p.epoch.0 > active_epoch.0.saturating_add(4) || active_epoch.0.saturating_sub(p.epoch.0) > 60
    {
        return Ok((
            receipt(
                ledger,
                false,
                p.tx_id,
                Amount::ZERO,
                "HeartbeatPing epoch outside active window".to_owned(),
            ),
            false,
        ));
    }
    let Some(mut st) = ledger.legacy_states.get(&p.owner).cloned() else {
        return Ok((
            receipt(
                ledger,
                false,
                p.tx_id,
                Amount::ZERO,
                "no Heartbeat Legacy Split configured for account".to_owned(),
            ),
            false,
        ));
    };
    if st.is_finalized() {
        return Ok((
            receipt(
                ledger,
                false,
                p.tx_id,
                Amount::ZERO,
                "Legacy Split has already finalized".to_owned(),
            ),
            false,
        ));
    }
    st.last_active_epoch = active_epoch.0.max(st.last_active_epoch);
    st.claim_started_epoch = None;
    ledger.append_nosync(WalRecord::RecordSpentNullifiers {
        nullifiers: vec![p.tx_id],
    })?;
    ledger.append_nosync(WalRecord::UpsertLegacyState {
        owner: p.owner,
        state: st,
    })?;
    Ok((
        receipt(
            ledger,
            true,
            p.tx_id,
            Amount::ZERO,
            format!("heartbeat recorded at epoch {} (0 XCR fee)", active_epoch.0),
        ),
        true,
    ))
}

fn handle_begin_legacy_claim(
    target_owner: &Address,
    ledger: &mut PersistentLedger,
    active_epoch: EpochId,
) -> io::Result<(NodeRpcResponse, bool)> {
    let claim_id = domain_hash(
        "XCR.LEGACY.BEGIN_CLAIM.V1",
        &[target_owner.as_bytes(), &active_epoch.0.to_le_bytes()],
    );
    let Some(mut st) = ledger.legacy_states.get(target_owner).cloned() else {
        return Ok((
            receipt(
                ledger,
                false,
                claim_id,
                Amount::ZERO,
                "no Legacy Split policy found for account".to_owned(),
            ),
            false,
        ));
    };
    if st.is_claim_in_grace() {
        return Ok((
            receipt(
                ledger,
                true,
                claim_id,
                Amount::ZERO,
                "Legacy Split grace countdown already active".to_owned(),
            ),
            false,
        ));
    }
    if !st.can_start_claim(active_epoch.0) {
        return Ok((
            receipt(
                ledger,
                false,
                claim_id,
                Amount::ZERO,
                "inactivity window has not elapsed yet".to_owned(),
            ),
            false,
        ));
    }
    let grace = st.policy.as_ref().map_or(0, |p| p.grace_epochs);
    st.claim_started_epoch = Some(active_epoch.0);
    ledger.append_nosync(WalRecord::UpsertLegacyState {
        owner: *target_owner,
        state: st,
    })?;
    Ok((
        receipt(
            ledger,
            true,
            claim_id,
            Amount::ZERO,
            format!(
                "started Legacy Split grace window at epoch {} ({grace} epochs for live owner veto)",
                active_epoch.0
            ),
        ),
        true,
    ))
}

fn handle_cancel_legacy_claim(
    c: &LegacyCancelClaimWire,
    ledger: &mut PersistentLedger,
    active_epoch: EpochId,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    if ledger.spent_nullifiers.contains(&c.tx_id) {
        return Ok((
            receipt(
                ledger,
                true,
                c.tx_id,
                Amount::ZERO,
                "Legacy Split claim already cancelled".to_owned(),
            ),
            false,
        ));
    }
    let active_root = active_guardian_root_at(ledger, &c.owner, now_unix);
    let expected = legacy_cancel_claim_digest(&c.owner, c.is_guardian_wots, c.epoch, &c.salt);
    if expected != c.tx_id
        || !verify_owner_or_guardian_sig(
            &c.owner,
            &c.actor_pubkey,
            c.is_guardian_wots,
            active_root,
            &c.tx_id,
            &c.sig,
        )
    {
        return Ok((
            receipt(
                ledger,
                false,
                c.tx_id,
                Amount::ZERO,
                "invalid owner or WOTS+ Guardian cancel signature".to_owned(),
            ),
            false,
        ));
    }
    if c.epoch.0 > active_epoch.0.saturating_add(4)
        || active_epoch.0.saturating_sub(c.epoch.0) > 1_440
    {
        return Ok((
            receipt(
                ledger,
                false,
                c.tx_id,
                Amount::ZERO,
                "CancelLegacyClaim epoch outside 24h replay window".to_owned(),
            ),
            false,
        ));
    }
    let Some(mut st) = ledger.legacy_states.get(&c.owner).cloned() else {
        return Ok((
            receipt(
                ledger,
                false,
                c.tx_id,
                Amount::ZERO,
                "no Legacy Split state found".to_owned(),
            ),
            false,
        ));
    };
    if st.is_finalized() {
        return Ok((
            receipt(
                ledger,
                false,
                c.tx_id,
                Amount::ZERO,
                "Legacy Split has already finalized".to_owned(),
            ),
            false,
        ));
    }
    st.last_active_epoch = active_epoch.0.max(st.last_active_epoch);
    st.claim_started_epoch = None;
    ledger.append_nosync(WalRecord::RecordSpentNullifiers {
        nullifiers: vec![c.tx_id],
    })?;
    ledger.append_nosync(WalRecord::UpsertLegacyState {
        owner: c.owner,
        state: st,
    })?;
    let actor_label = if c.is_guardian_wots {
        "WOTS+ Guardian key"
    } else {
        "account key"
    };
    Ok((
        receipt(
            ledger,
            true,
            c.tx_id,
            Amount::ZERO,
            format!(
                "Legacy Split claim vetoed via {actor_label}; timer reset at epoch {}",
                active_epoch.0
            ),
        ),
        true,
    ))
}

/// Credits `payout_amount` across `allocations` by exact `share_bps` (`sum == 10,000`), recording
/// stealth UTXOs + announcements for stealth-blinded recipients and Pocket/HeldPayment credits for
/// direct recipients. Preserves `total_live_accounted_bits` to the single micro-credit.
pub fn distribute_amount_to_legacy_allocations(
    tx_anchor: Hash32,
    deceased_owner: Address,
    allocations: &[LegacyAllocation],
    splits: Vec<(Address, Amount)>,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    data_dir: Option<&Path>,
) -> io::Result<Vec<(Address, StealthAnnouncement)>> {
    let mut new_announcements = Vec::new();
    let mut direct_pocket_credits: BTreeMap<Address, Amount> = BTreeMap::new();
    let mut held_onboards: Vec<(Hash32, StoredHeldPayment)> = Vec::new();

    for (idx, (alloc, (_dest_addr, share_amt))) in allocations.iter().zip(splits).enumerate() {
        if share_amt.is_zero() {
            continue;
        }
        if alloc.kem_ciphertext.len() == STEALTH_KEM_CT_BYTES {
            let sub_tx = domain_hash(
                "XCR.LEGACY.STEALTH_PAYOUT.V1",
                &[tx_anchor.as_bytes(), &(idx as u32).to_le_bytes()],
            );
            ledger.append_nosync(WalRecord::RecordFastFinality {
                tx_id: sub_tx,
                sender: Address::from_bytes([0u8; 32]),
                new_nonce: 0,
                new_balance: Amount::ZERO,
                new_daily_spent: Amount::ZERO,
                day_index: 0,
                recipient_stealth: alloc.destination,
                stealth_amount: share_amt,
                fee_worker: Amount::ZERO,
                fee_burned: Amount::ZERO,
                nullifier: None,
            })?;
            let ann = (
                alloc.ephemeral_pub,
                alloc.view_tag,
                alloc.kem_ciphertext.clone(),
            );
            stealth_announcements.insert(alloc.destination, ann.clone());
            if let Some(dir) = data_dir {
                append_stealth_announcement(
                    dir,
                    &alloc.destination,
                    &alloc.ephemeral_pub,
                    alloc.view_tag,
                    &alloc.kem_ciphertext,
                );
            }
            new_announcements.push((alloc.destination, ann));
        } else if let Some(cur) = direct_pocket_credits
            .get(&alloc.destination)
            .copied()
            .or_else(|| {
                ledger
                    .pockets
                    .get(&alloc.destination)
                    .map(|p| p.state.balance)
            })
        {
            direct_pocket_credits.insert(alloc.destination, cur.saturating_add(share_amt));
        } else {
            let claim_id = domain_hash(
                "XCR.LEGACY.HELD_PAYOUT.V1",
                &[tx_anchor.as_bytes(), &(idx as u32).to_le_bytes()],
            );
            held_onboards.push((
                claim_id,
                StoredHeldPayment {
                    claim_id,
                    sender: deceased_owner,
                    recipient: alloc.destination,
                    amount: share_amt,
                    expiry_unix: u64::MAX,
                    closed: false,
                },
            ));
        }
    }

    let _ = allocations;
    if !direct_pocket_credits.is_empty() {
        let credit_tx = domain_hash("XCR.LEGACY.DIRECT_POCKETS.V1", &[tx_anchor.as_bytes()]);
        ledger.append_nosync(WalRecord::UpsertPriceOrFreeTransfer {
            tx_id: credit_tx,
            oracle_report: None,
            free_slot: None,
            pocket_updates: direct_pocket_credits.into_iter().collect(),
            fee_burned: Amount::ZERO,
        })?;
    }
    for (claim_id, hp) in held_onboards {
        ledger.append_nosync(WalRecord::UpsertHeldGiftOrBurn {
            tx_id: claim_id,
            held_payment: Some(hp),
            drop_entry: None,
            auto_onboard_pocket: None,
            asset_supply_update: None,
            asset_updates: Vec::new(),
            pocket_updates: Vec::new(),
            total_burned_delta: Amount::ZERO,
        })?;
    }

    Ok(new_announcements)
}

fn handle_finalize_legacy_distribution(
    target_owner: &Address,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    data_dir: Option<&Path>,
    active_epoch: EpochId,
) -> io::Result<VaultLegacyRpcOutcome> {
    let Some(mut st) = ledger.legacy_states.get(target_owner).cloned() else {
        let id = domain_hash("XCR.LEGACY.FINALIZE.V1", &[target_owner.as_bytes()]);
        return Ok((
            receipt(
                ledger,
                false,
                id,
                Amount::ZERO,
                "no Legacy Split state found for account".to_owned(),
            ),
            false,
            Vec::new(),
        ));
    };
    let Some(policy) = st.policy.clone() else {
        let id = domain_hash("XCR.LEGACY.FINALIZE.V1", &[target_owner.as_bytes()]);
        return Ok((
            receipt(
                ledger,
                false,
                id,
                Amount::ZERO,
                "account has no active LegacySplitPolicy".to_owned(),
            ),
            false,
            Vec::new(),
        ));
    };

    // Allow both initial finalization (once `grace_epochs` completes) AND late-inflow sweeps if
    // already finalized and new XCR arrived in `target_owner`'s Pocket!
    let pocket_bal = ledger
        .pockets
        .get(target_owner)
        .map_or(Amount::ZERO, |p| p.state.balance);
    let vault_total = ledger.vaults.get(target_owner).map_or(Amount::ZERO, |v| {
        v.pending
            .iter()
            .fold(v.balance, |acc, w| acc.saturating_add(w.amount))
    });
    let total_xcr = pocket_bal.saturating_add(vault_total);

    if st.is_finalized() && total_xcr.is_zero() {
        let id = domain_hash(
            "XCR.LEGACY.FINALIZE.V1",
            &[
                target_owner.as_bytes(),
                &st.finalized_epoch.unwrap_or(0).to_le_bytes(),
            ],
        );
        return Ok((
            receipt(
                ledger,
                true,
                id,
                Amount::ZERO,
                "Legacy Split distribution already finalized".to_owned(),
            ),
            false,
            Vec::new(),
        ));
    }
    if !st.is_finalized() && !st.can_finalize(active_epoch.0) {
        let id = domain_hash("XCR.LEGACY.FINALIZE.V1", &[target_owner.as_bytes()]);
        return Ok((
            receipt(
                ledger,
                false,
                id,
                Amount::ZERO,
                "grace window has not completed yet".to_owned(),
            ),
            false,
            Vec::new(),
        ));
    }

    let first_finalization = !st.is_finalized();
    if first_finalization {
        st.finalized_epoch = Some(active_epoch.0);
        ledger.append_nosync(WalRecord::UpsertLegacyState {
            owner: *target_owner,
            state: st.clone(),
        })?;
    }

    let dist_tx_id = domain_hash(
        "XCR.LEGACY.FINALIZE_EXEC.V1",
        &[
            target_owner.as_bytes(),
            &active_epoch.0.to_le_bytes(),
            &total_xcr.bits().to_le_bytes(),
        ],
    );

    // 1. Zero out deceased owner's Pocket and Safety Vault (including any queued withdrawals).
    if ledger.vaults.contains_key(target_owner) {
        let tl = ledger.vaults[target_owner].timelock_ms;
        let cleared_vault = VaultState::new(Amount::ZERO, tl, 0, Hash32::ZERO);
        let pocket_updates = if ledger.pockets.contains_key(target_owner) {
            vec![(*target_owner, Amount::ZERO)]
        } else {
            Vec::new()
        };
        ledger.append_nosync(WalRecord::UpsertVaultState {
            tx_id: Some(dist_tx_id),
            owner: *target_owner,
            vault: cleared_vault,
            pocket_updates,
            fee_burned: Amount::ZERO,
        })?;
    } else if !pocket_bal.is_zero() {
        ledger.append_nosync(WalRecord::UpsertPriceOrFreeTransfer {
            tx_id: dist_tx_id,
            oracle_report: None,
            free_slot: None,
            pocket_updates: vec![(*target_owner, Amount::ZERO)],
            fee_burned: Amount::ZERO,
        })?;
    }

    // 2. Distribute 100% of divisible XCR (`Pocket + Safety Vault`) by exact basis points.
    let mut new_announcements = Vec::new();
    if !total_xcr.is_zero()
        && let Some(splits) = policy.split_amount(total_xcr)
    {
        new_announcements = distribute_amount_to_legacy_allocations(
            dist_tx_id,
            *target_owner,
            &policy.allocations,
            splits,
            ledger,
            stealth_announcements,
            data_dir,
        )?;
    }

    // 3. Distribute 100% of native Token balances (`asset_balances`) by exact basis points.
    let bps_vec: Vec<u16> = policy.allocations.iter().map(|a| a.share_bps).collect();
    let owned_assets: Vec<(Hash32, u64)> = ledger
        .asset_balances
        .iter()
        .filter(|&(&(owner, _), &units)| owner == *target_owner && units > 0)
        .map(|(&(_, asset_id), &units)| (asset_id, units))
        .collect();
    for (asset_id, units) in owned_assets {
        let Some(shares) = split_bits_by_bps(units, &bps_vec) else {
            continue;
        };
        let mut updates_map: BTreeMap<Address, u64> = BTreeMap::from([(*target_owner, 0)]);
        for (alloc, share_units) in policy.allocations.iter().zip(shares) {
            if share_units == 0 {
                continue;
            }
            let cur = updates_map
                .get(&alloc.destination)
                .copied()
                .or_else(|| {
                    ledger
                        .asset_balances
                        .get(&(alloc.destination, asset_id))
                        .copied()
                })
                .unwrap_or(0);
            updates_map.insert(alloc.destination, cur.saturating_add(share_units));
        }
        let balance_updates: Vec<(Address, Hash32, u64)> = updates_map
            .into_iter()
            .map(|(addr, u)| (addr, asset_id, u))
            .collect();
        let tok_tx = domain_hash(
            "XCR.LEGACY.TOKEN_SPLIT.V1",
            &[dist_tx_id.as_bytes(), asset_id.as_bytes()],
        );
        ledger.append_nosync(WalRecord::UpsertToken {
            tx_id: tok_tx,
            asset: None,
            balance_updates,
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })?;
    }

    // 4. Transfer indivisible 1-of-1 `Deed`s to `policy.deeds_recipient_index`.
    if first_finalization
        && let Some(deed_recipient) = policy
            .allocations
            .get(policy.deeds_recipient_index as usize)
            .map(|a| a.destination)
    {
        let owned_deeds: Vec<_> = ledger
            .deeds
            .values()
            .filter(|d| d.owner == *target_owner)
            .cloned()
            .collect();
        for mut deed in owned_deeds {
            deed.owner = deed_recipient;
            let deed_tx = domain_hash(
                "XCR.LEGACY.DEED_TRANSFER.V1",
                &[dist_tx_id.as_bytes(), deed.deed_id.as_bytes()],
            );
            ledger.append_nosync(WalRecord::UpsertDeedOrEndorsement {
                tx_id: deed_tx,
                deed: Some(deed),
                endorsement: None,
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })?;
        }
    }

    Ok((
        receipt(
            ledger,
            true,
            dist_tx_id,
            total_xcr,
            format!(
                "finalized Legacy Split distribution of {} across {} recipient(s)",
                total_xcr.format_symbolic(),
                policy.allocations.len()
            ),
        ),
        true,
        new_announcements,
    ))
}

fn handle_get_legacy_status(
    owner: Option<Address>,
    finalized_start_index: u32,
    ledger: &PersistentLedger,
    active_epoch: EpochId,
) -> NodeRpcResponse {
    if let Some(owner_addr) = owner {
        let status = match ledger.legacy_states.get(&owner_addr) {
            Some(st) => LegacyOwnerStatusWire {
                owner: owner_addr,
                has_policy: st.policy.is_some(),
                recipient_count: st.policy.as_ref().map_or(0, |p| p.allocations.len() as u8),
                inactivity_epochs: st.policy.as_ref().map_or(0, |p| p.inactivity_epochs),
                grace_epochs: st.policy.as_ref().map_or(0, |p| p.grace_epochs),
                last_active_epoch: st.last_active_epoch,
                claim_started_epoch: st.claim_started_epoch,
                finalized_epoch: st.finalized_epoch,
                active_epoch: active_epoch.0,
            },
            None => LegacyOwnerStatusWire {
                owner: owner_addr,
                active_epoch: active_epoch.0,
                ..LegacyOwnerStatusWire::default()
            },
        };
        return NodeRpcResponse::LegacyOwnerStatus(status);
    }

    // Strict "Never Inform While Alive" Consensus & RPC Rule:
    // ONLY policies where `finalized_epoch.is_some()` are ever returned in recipient scan pages!
    let finalized = ledger.finalized_legacies();
    let total_finalized = finalized.len().min(u32::MAX as usize) as u32;
    let start = (finalized_start_index as usize).min(finalized.len());
    let mut entries = Vec::with_capacity(MAX_FINALIZED_LEGACY_PAGE);
    for st in finalized
        .into_iter()
        .skip(start)
        .take(MAX_FINALIZED_LEGACY_PAGE)
    {
        let (Some(fin_ep), Some(pol)) = (st.finalized_epoch, &st.policy) else {
            continue;
        };
        entries.push(FinalizedLegacyEntryWire {
            deceased_owner: pol.owner,
            finalized_epoch: fin_ep,
            pool_owner_commitment: pol.pool_owner_commitment,
            allocations: pol.allocations.clone(),
        });
    }
    NodeRpcResponse::FinalizedLegacyPage {
        total_finalized,
        start_index: start as u32,
        entries,
    }
}

/// Deterministically advances due `StoredLegacyState` timers at epoch boundary `next_epoch`.
///
/// Called inside `apply_epoch_seal` on every peer so that even if an owner left 100% to charities,
/// foundations, or friends who had zero prior knowledge of the plan, the grace window begins and
/// finalizes automatically once `inactivity_epochs + grace_epochs` elapses!
pub fn advance_legacy_policies_at_epoch(
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    data_dir: Option<&Path>,
    next_epoch: EpochId,
) -> io::Result<()> {
    let due_claims: Vec<Address> = ledger
        .legacy_states
        .iter()
        .filter(|(_, st)| st.can_start_claim(next_epoch.0))
        .map(|(&owner, _)| owner)
        .collect();
    for owner in due_claims {
        let _ = handle_begin_legacy_claim(&owner, ledger, next_epoch)?;
    }

    let due_finalizations: Vec<Address> = ledger
        .legacy_states
        .iter()
        .filter(|(_, st)| st.can_finalize(next_epoch.0))
        .map(|(&owner, _)| owner)
        .collect();
    for owner in due_finalizations {
        let _ = handle_finalize_legacy_distribution(
            &owner,
            ledger,
            stealth_announcements,
            data_dir,
            next_epoch,
        )?;
    }
    Ok(())
}

// =============================================================================================
// 3. Zero-Server Native Bitcoin P2P `:8333` Genesis Header Fetcher
// =============================================================================================

const BTC_MAINNET_MAGIC: [u8; 4] = [0xf9, 0xbe, 0xb4, 0xd9];

/// Public Bitcoin DNS seeds (`:8333`) queried directly by any laptop/desktop node after
/// `2027-01-01T00:00:00Z` to fetch the 160-byte `parent < MAINNET_GENESIS_UNIX <= child` header
/// proof with zero Credits servers and zero Python scripts.
pub const BITCOIN_DNS_SEEDS: &[&str] = &[
    "seed.bitcoin.sipa.be:8333",
    "dnsseed.bluematt.me:8333",
    "seed.bitcoinstats.com:8333",
];

/// Recent pre-2027 Bitcoin Mainnet checkpoint header hash (Block `840,000` halving anchor, internal
/// little-endian SHA-256d order: `0000000000000000000320283a032748cef8227873ff4872689bf23f1cda83a5`)
/// used as the starting locator for `getheaders` (`2,000` headers = `160 KB` per round).
const BTC_CHECKPOINT_840000_INTERNAL: [u8; 32] = [
    0xa5, 0x83, 0xda, 0x1c, 0x3f, 0xf2, 0x9b, 0x68, 0x72, 0x48, 0xff, 0x73, 0x78, 0x22, 0xf8, 0xce,
    0x48, 0x27, 0x03, 0x3a, 0x28, 0x20, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

fn write_btc_msg(stream: &mut TcpStream, command: &[u8], payload: &[u8]) -> io::Result<()> {
    let mut hdr = [0u8; 24];
    hdr[0..4].copy_from_slice(&BTC_MAINNET_MAGIC);
    let n = command.len().min(12);
    hdr[4..4 + n].copy_from_slice(&command[..n]);
    hdr[16..20].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    let csum = sha256(&sha256(payload));
    hdr[20..24].copy_from_slice(&csum[..4]);
    stream.write_all(&hdr)?;
    stream.write_all(payload)?;
    stream.flush()
}

fn read_btc_msg(stream: &mut TcpStream) -> io::Result<([u8; 12], Vec<u8>)> {
    let mut hdr = [0u8; 24];
    stream.read_exact(&mut hdr)?;
    if hdr[0..4] != BTC_MAINNET_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Bitcoin P2P magic mismatch",
        ));
    }
    let mut cmd = [0u8; 12];
    cmd.copy_from_slice(&hdr[4..16]);
    let len = u32::from_le_bytes(hdr[16..20].try_into().unwrap()) as usize;
    if len > 4 * 1024 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Bitcoin P2P message too large",
        ));
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload)?;
    let csum = sha256(&sha256(&payload));
    if csum[..4] != hdr[20..24] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Bitcoin P2P checksum mismatch",
        ));
    }
    Ok((cmd, payload))
}

fn read_btc_varint(bytes: &[u8], pos: &mut usize) -> Option<usize> {
    let b = *bytes.get(*pos)?;
    *pos += 1;
    match b {
        0..=0xfc => Some(b as usize),
        0xfd => {
            let v = u16::from_le_bytes(bytes.get(*pos..*pos + 2)?.try_into().ok()?);
            *pos += 2;
            Some(v as usize)
        }
        0xfe => {
            let v = u32::from_le_bytes(bytes.get(*pos..*pos + 4)?.try_into().ok()?);
            *pos += 4;
            Some(v as usize)
        }
        0xff => None,
    }
}

/// Attempts to fetch and cryptographically verify the 160-byte `BitcoinGenesisProof` directly from
/// random public Bitcoin `:8333` peers. Safe to run in a background thread; returns `None` cleanly
/// if offline or before the first post-`2027-01-01T00:00:00Z` Bitcoin block is mined.
pub fn try_fetch_mainnet_bitcoin_genesis_proof(min_zero_bits: u32) -> Option<BitcoinGenesisProof> {
    for &seed_host in BITCOIN_DNS_SEEDS {
        let Ok(addrs) = seed_host.to_socket_addrs() else {
            continue;
        };
        for peer_addr in addrs.take(3) {
            if let Some(proof) = fetch_from_single_btc_peer(peer_addr, min_zero_bits) {
                return Some(proof);
            }
        }
    }
    None
}

fn fetch_from_single_btc_peer(
    peer_addr: std::net::SocketAddr,
    min_zero_bits: u32,
) -> Option<BitcoinGenesisProof> {
    let mut stream = TcpStream::connect_timeout(&peer_addr, Duration::from_secs(3)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(4)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(4)));

    // Minimal 86-byte Bitcoin `version` handshake (`70016`, `NODE_NONE`, `relay = false`).
    let mut ver = Vec::with_capacity(86);
    ver.extend_from_slice(&70016i32.to_le_bytes()); // protocol version
    ver.extend_from_slice(&0u64.to_le_bytes()); // services
    ver.extend_from_slice(&(MAINNET_GENESIS_UNIX as i64).to_le_bytes()); // timestamp
    ver.extend_from_slice(&[0u8; 26]); // addr_recv
    ver.extend_from_slice(&[0u8; 26]); // addr_from
    ver.extend_from_slice(&0x5843_5234_2027_0001u64.to_le_bytes()); // nonce
    ver.push(0); // empty user-agent var_str
    ver.extend_from_slice(&0i32.to_le_bytes()); // start_height
    ver.push(0); // relay = false
    write_btc_msg(&mut stream, b"version", &ver).ok()?;

    let mut verack_done = false;
    for _ in 0..8 {
        let (cmd, payload) = read_btc_msg(&mut stream).ok()?;
        if &cmd[..7] == b"version" {
            write_btc_msg(&mut stream, b"verack", &[]).ok()?;
        } else if &cmd[..6] == b"verack" {
            verack_done = true;
            break;
        } else if &cmd[..4] == b"ping" && payload.len() == 8 {
            let _ = write_btc_msg(&mut stream, b"pong", &payload);
        }
    }
    if !verack_done {
        return None;
    }

    let mut locator = BTC_CHECKPOINT_840000_INTERNAL;
    let mut prev_header: Option<[u8; 80]> = None;

    // Walk forward in 2,000-header batches (`~140,000` blocks from 840,000 to Jan 2027 = ~70 rounds).
    for _round in 0..120 {
        let mut gh = Vec::with_capacity(69);
        gh.extend_from_slice(&70016u32.to_le_bytes());
        gh.push(1); // 1 hash locator
        gh.extend_from_slice(&locator);
        gh.extend_from_slice(&[0u8; 32]); // hash_stop = 0
        write_btc_msg(&mut stream, b"getheaders", &gh).ok()?;

        let headers_payload = loop {
            let (cmd, payload) = read_btc_msg(&mut stream).ok()?;
            if &cmd[..7] == b"headers" {
                break payload;
            } else if &cmd[..4] == b"ping" && payload.len() == 8 {
                let _ = write_btc_msg(&mut stream, b"pong", &payload);
            }
        };

        let mut pos = 0usize;
        let count = read_btc_varint(&headers_payload, &mut pos)?;
        if count == 0 {
            return None;
        }
        for _ in 0..count {
            let hdr_slice = headers_payload.get(pos..pos + 80)?;
            pos += 80;
            let _tx_count = read_btc_varint(&headers_payload, &mut pos)?;
            let mut hdr = [0u8; 80];
            hdr.copy_from_slice(hdr_slice);
            let ts = u32::from_le_bytes([hdr[68], hdr[69], hdr[70], hdr[71]]) as u64;
            if ts >= MAINNET_GENESIS_UNIX
                && let Some(parent_header) = prev_header
            {
                let candidate = BitcoinGenesisProof {
                    parent_header,
                    child_header: hdr,
                };
                if candidate
                    .verify_at(MAINNET_GENESIS_UNIX, min_zero_bits)
                    .is_ok()
                {
                    return Some(candidate);
                }
            }
            locator = xcr_consensus::bitcoin_sha256d(&hdr);
            prev_header = Some(hdr);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::{EphemeralLeafStore, Keypair, SignatureScheme, StealthKeypair};
    use xcr_sdk::{
        build_direct_legacy_allocation, build_stealth_legacy_allocation, open_legacy_note_512,
        scan_finalized_legacy_allocation, sign_guardian_cancel,
    };
    use xcr_storage::{StoredGuardianKey, StoredPocket, StoredToken};
    use xcr_types::{LegacySplitPolicy, MIN_BASE_FEE_BITS, PocketState};

    fn temp_ledger(tag: &str) -> (std::path::PathBuf, PersistentLedger) {
        let dir =
            std::env::temp_dir().join(format!("xcr_vault_legacy_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
        (dir, ledger)
    }

    fn sign_hybrid(kp: &mut Keypair, digest: &Hash32) -> Vec<u8> {
        xcr_sdk::sign_vault_or_legacy_owner(kp, digest)
    }

    #[test]
    fn safety_vault_deposit_queue_and_wots_guardian_emergency_cancel_conserve_supply() {
        let (dir, mut ledger) = temp_ledger("vault_wots");
        let rules = crate::test_genesis_rules();
        let mut owner_kp =
            Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x11; 32]);
        let thief_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x22; 32]);
        let mut guardian_kp = Keypair::from_seed(SignatureScheme::WotsPlusMerkle, [0x33; 32]);
        let mut leaf_store = EphemeralLeafStore::default();

        let minted = Amount::from_credits(1_000).unwrap();
        ledger
            .append(WalRecord::RecordEpochSettlement {
                epoch: EpochId(0),
                minted_emission: minted,
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: Vec::new(),
            })
            .unwrap();
        ledger
            .append(WalRecord::UpsertPocket {
                address: owner_kp.address(),
                public_key: owner_kp.public_key(),
                state: PocketState::new(minted, Amount::from_credits(25).unwrap()),
            })
            .unwrap();
        ledger
            .append(WalRecord::UpsertPocket {
                address: thief_kp.address(),
                public_key: thief_kp.public_key(),
                state: PocketState::new(Amount::ZERO, Amount::from_credits(25).unwrap()),
            })
            .unwrap();
        ledger
            .append(WalRecord::UpsertGuardianKey {
                tx_id: Hash32([0x99; 32]),
                key: StoredGuardianKey {
                    owner: owner_kp.address(),
                    generation: 1,
                    root: guardian_kp.public_key().merkle_root,
                    active_from_unix: 100,
                    previous_root: Hash32::ZERO,
                },
            })
            .unwrap();

        let mut anns = BTreeMap::new();
        let mut fees = 0i64;
        let fee = Amount::from_bits(MIN_BASE_FEE_BITS);

        // 1. Deposit 800 XCR into Safety Vault (even though Pocket daily_limit is 25 XCR!).
        let dep_amt = Amount::from_credits(800).unwrap();
        let dep_salt = [1u8; 16];
        let dep_id = vault_deposit_digest(
            &owner_kp.address(),
            dep_amt,
            DEFAULT_SAFETY_VAULT_TIMELOCK_MS,
            fee,
            &dep_salt,
        );
        let (_, m1, _) = execute_vault_and_legacy_rpc(
            &NodeRpcRequest::VaultDeposit(VaultDepositWire {
                tx_id: dep_id,
                owner: owner_kp.address(),
                owner_pubkey: owner_kp.public_key(),
                amount: dep_amt,
                timelock_ms: DEFAULT_SAFETY_VAULT_TIMELOCK_MS,
                fee,
                salt: dep_salt,
                sig: sign_hybrid(&mut owner_kp, &dep_id),
            }),
            &mut ledger,
            &mut anns,
            None,
            &mut fees,
            EpochId(1),
            1_000,
            &rules,
        )
        .unwrap()
        .unwrap();
        assert!(m1);
        assert_eq!(ledger.vaults[&owner_kp.address()].balance, dep_amt);

        // 2. Queue a 500 XCR withdrawal to thief_kp.
        let q_amt = Amount::from_credits(500).unwrap();
        let q_salt = [2u8; 16];
        let q_id = vault_queue_withdrawal_digest(
            &owner_kp.address(),
            &thief_kp.address(),
            q_amt,
            fee,
            &q_salt,
        );
        let (_, m2, _) = execute_vault_and_legacy_rpc(
            &NodeRpcRequest::VaultQueueWithdrawal(VaultQueueWire {
                tx_id: q_id,
                owner: owner_kp.address(),
                owner_pubkey: owner_kp.public_key(),
                destination: thief_kp.address(),
                amount: q_amt,
                fee,
                salt: q_salt,
                sig: sign_hybrid(&mut owner_kp, &q_id),
            }),
            &mut ledger,
            &mut anns,
            None,
            &mut fees,
            EpochId(1),
            1_010,
            &rules,
        )
        .unwrap()
        .unwrap();
        assert!(m2);
        assert_eq!(
            ledger.vaults[&owner_kp.address()].balance,
            Amount::from_credits(300).unwrap()
        );
        assert_eq!(ledger.vaults[&owner_kp.address()].pending.len(), 1);

        // 3. WOTS+ Guardian key emergency-cancels withdrawal #1 with 0 fee!
        let c_salt = [3u8; 16];
        let c_id = vault_emergency_cancel_digest(&owner_kp.address(), 1, true, &c_salt);
        let (g_pk, g_sig) = sign_guardian_cancel(&mut guardian_kp, &mut leaf_store, &c_id).unwrap();
        let (_, m3, _) = execute_vault_and_legacy_rpc(
            &NodeRpcRequest::VaultEmergencyCancel(VaultCancelWire {
                tx_id: c_id,
                owner: owner_kp.address(),
                withdrawal_id: 1,
                actor_pubkey: g_pk,
                is_guardian_wots: true,
                salt: c_salt,
                sig: g_sig,
            }),
            &mut ledger,
            &mut anns,
            None,
            &mut fees,
            EpochId(1),
            1_020,
            &rules,
        )
        .unwrap()
        .unwrap();
        assert!(m3);
        assert_eq!(ledger.vaults[&owner_kp.address()].balance, dep_amt);
        assert!(ledger.vaults[&owner_kp.address()].pending.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn multi_recipient_legacy_splits_hide_living_plans_veto_premature_claims_and_split_exact_bps() {
        let (dir, mut ledger) = temp_ledger("legacy_splits");
        let rules = crate::test_genesis_rules();
        let mut owner_kp =
            Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x41; 32]);
        let charity_pocket_kp =
            Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x42; 32]);
        let spouse_stealth = StealthKeypair::from_seed(&[0x43; 32]);
        let friend_stealth = StealthKeypair::from_seed(&[0x44; 32]);

        let minted = Amount::from_credits(1_000).unwrap();
        ledger
            .append(WalRecord::RecordEpochSettlement {
                epoch: EpochId(0),
                minted_emission: minted,
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: Vec::new(),
            })
            .unwrap();
        ledger
            .append(WalRecord::UpsertPocket {
                address: owner_kp.address(),
                public_key: owner_kp.public_key(),
                state: StoredPocket {
                    public_key: owner_kp.public_key(),
                    state: PocketState::new(
                        Amount::from_credits(400).unwrap(),
                        Amount::from_credits(50).unwrap(),
                    ),
                }
                .state,
            })
            .unwrap();
        ledger
            .append(WalRecord::UpsertVaultState {
                tx_id: None,
                owner: owner_kp.address(),
                vault: VaultState::new(
                    Amount::from_credits(600).unwrap(),
                    DEFAULT_SAFETY_VAULT_TIMELOCK_MS,
                    0,
                    Hash32::ZERO,
                ),
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })
            .unwrap();
        ledger
            .append(WalRecord::UpsertPocket {
                address: charity_pocket_kp.address(),
                public_key: charity_pocket_kp.public_key(),
                state: PocketState::new(Amount::ZERO, Amount::from_credits(25).unwrap()),
            })
            .unwrap();
        let asset_id = Hash32([0x77; 32]);
        ledger
            .append(WalRecord::UpsertToken {
                tx_id: asset_id,
                asset: Some(StoredToken {
                    asset_id,
                    issuer: owner_kp.address(),
                    ticker: "FOUND".to_owned(),
                    total_supply: 10_000,
                    decimals: 2,
                }),
                balance_updates: vec![(owner_kp.address(), asset_id, 10_000)],
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })
            .unwrap();

        // 50% spouse (stealth + personal note), 30% friend (stealth + personal note), 20% charity (direct Pocket):
        let a_spouse = build_stealth_legacy_allocation(
            &spouse_stealth.meta_address(),
            5_000,
            "All my love forever.",
            &[0x81; 32],
        )
        .unwrap();
        let a_friend = build_stealth_legacy_allocation(
            &friend_stealth.meta_address(),
            3_000,
            "Build the workshop we talked about.",
            &[0x82; 32],
        )
        .unwrap();
        let a_charity = build_direct_legacy_allocation(charity_pocket_kp.address(), 2_000).unwrap();

        let policy = LegacySplitPolicy {
            owner: owner_kp.address(),
            allocations: vec![a_spouse, a_friend, a_charity],
            inactivity_epochs: 5,
            grace_epochs: 3,
            deeds_recipient_index: 0,
            pool_owner_commitment: Hash32([0xAB; 32]),
        };
        let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
        let salt = [9u8; 16];
        let set_id =
            legacy_set_policy_digest(&owner_kp.address(), false, Some(&policy), fee, &salt);
        let mut anns = BTreeMap::new();
        let mut fees = 0i64;

        let (_, mutated, _) = execute_vault_and_legacy_rpc(
            &NodeRpcRequest::SetLegacySplitPolicy(LegacySetPolicyWire {
                tx_id: set_id,
                owner: owner_kp.address(),
                owner_pubkey: owner_kp.public_key(),
                clear: false,
                policy: Some(policy),
                fee,
                salt,
                sig: sign_hybrid(&mut owner_kp, &set_id),
            }),
            &mut ledger,
            &mut anns,
            Some(&dir),
            &mut fees,
            EpochId(10),
            2_000,
            &rules,
        )
        .unwrap()
        .unwrap();
        assert!(mutated);

        // STRICT "NEVER INFORM WHILE ALIVE" CHECK:
        // Recipient scan (`owner: None`) MUST return 0 entries while alive AND during grace!
        let scan_alive = handle_get_legacy_status(None, 0, &ledger, EpochId(10));
        assert_eq!(
            scan_alive,
            NodeRpcResponse::FinalizedLegacyPage {
                total_finalized: 0,
                start_index: 0,
                entries: Vec::new(),
            }
        );

        // Premature claim at epoch 15 (`10 + 5`) enters grace...
        advance_legacy_policies_at_epoch(&mut ledger, &mut anns, Some(&dir), EpochId(15)).unwrap();
        assert!(ledger.legacy_states[&owner_kp.address()].is_claim_in_grace());
        // Still invisible to recipients during grace!
        let scan_grace = handle_get_legacy_status(None, 0, &ledger, EpochId(15));
        assert_eq!(
            scan_grace,
            NodeRpcResponse::FinalizedLegacyPage {
                total_finalized: 0,
                start_index: 0,
                entries: Vec::new(),
            }
        );

        // Owner vetoes in 1 tap at epoch 16!
        let veto_salt = [10u8; 16];
        let veto_id =
            legacy_cancel_claim_digest(&owner_kp.address(), false, EpochId(16), &veto_salt);
        let (_, veto_ok, _) = execute_vault_and_legacy_rpc(
            &NodeRpcRequest::CancelLegacyClaim(LegacyCancelClaimWire {
                tx_id: veto_id,
                owner: owner_kp.address(),
                actor_pubkey: owner_kp.public_key(),
                is_guardian_wots: false,
                epoch: EpochId(16),
                salt: veto_salt,
                sig: sign_hybrid(&mut owner_kp, &veto_id),
            }),
            &mut ledger,
            &mut anns,
            Some(&dir),
            &mut fees,
            EpochId(16),
            2_100,
            &rules,
        )
        .unwrap()
        .unwrap();
        assert!(veto_ok);
        assert!(!ledger.legacy_states[&owner_kp.address()].is_claim_in_grace());

        // Now genuine inactivity (`16 + 5 = 21` begins claim, `21 + 3 = 24` finalizes automatically!):
        advance_legacy_policies_at_epoch(&mut ledger, &mut anns, Some(&dir), EpochId(21)).unwrap();
        assert!(ledger.legacy_states[&owner_kp.address()].is_claim_in_grace());
        advance_legacy_policies_at_epoch(&mut ledger, &mut anns, Some(&dir), EpochId(24)).unwrap();
        assert!(ledger.legacy_states[&owner_kp.address()].is_finalized());

        // Verify exact 50% / 30% / 20% split of remaining XCR (`1,000 XCR - fee`) and 10,000 `FOUND` tokens!
        let distributable = minted.checked_sub(fee).unwrap();
        let expected_spouse =
            Amount::from_bits((distributable.bits() as u128 * 5_000 / 10_000) as u64);
        let expected_friend =
            Amount::from_bits((distributable.bits() as u128 * 3_000 / 10_000) as u64);
        let expected_charity =
            Amount::from_bits((distributable.bits() as u128 * 2_000 / 10_000) as u64);
        let rem = distributable
            .checked_sub(expected_spouse)
            .unwrap()
            .checked_sub(expected_friend)
            .unwrap()
            .checked_sub(expected_charity)
            .unwrap();

        let NodeRpcResponse::FinalizedLegacyPage { entries, .. } =
            handle_get_legacy_status(None, 0, &ledger, EpochId(24))
        else {
            panic!("expected FinalizedLegacyPage");
        };
        assert_eq!(entries.len(), 1);
        let entry = &entries[0];

        let (sp_dest, sp_bps, sp_kdf, sp_msg) =
            scan_finalized_legacy_allocation(&spouse_stealth, &entry.allocations[0]).unwrap();
        assert_eq!(sp_bps, 5_000);
        assert_eq!(sp_msg, "All my love forever.");
        assert_eq!(
            ledger.stealth_utxos[&sp_dest],
            expected_spouse.checked_add(rem).unwrap()
        );
        // Friend cannot decrypt spouse's sealed note:
        assert_eq!(
            open_legacy_note_512(&[0x55; 32], &sp_dest, &entry.allocations[0].sealed_note),
            None
        );

        let (fr_dest, fr_bps, _, fr_msg) =
            scan_finalized_legacy_allocation(&friend_stealth, &entry.allocations[1]).unwrap();
        let _ = sp_kdf;
        assert_eq!(fr_bps, 3_000);
        assert_eq!(fr_msg, "Build the workshop we talked about.");
        assert_eq!(ledger.stealth_utxos[&fr_dest], expected_friend);

        assert_eq!(
            ledger.pockets[&charity_pocket_kp.address()].state.balance,
            expected_charity
        );
        assert_eq!(ledger.asset_balances[&(sp_dest, asset_id)], 5_000);
        assert_eq!(ledger.asset_balances[&(fr_dest, asset_id)], 3_000);
        assert_eq!(
            ledger.asset_balances[&(charity_pocket_kp.address(), asset_id)],
            2_000
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
