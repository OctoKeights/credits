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

//! Shared wallet-side logic for **On-Chain Safety Vaults (`VaultState` + WOTS+ Guardian Cancel)**,
//! **Protocol-Native Multi-Recipient Heartbeat Legacy Splits (`LegacySplitPolicy`)**, and
//! **Bitcoin Header-Chain Genesis Proofs**, shared across `xcr-cli`, `xcr-desktop`,
//! and `xcr-mobile`.
//!
//! ### Privacy Invariant ("Never Inform While Alive")
//! Recipient scanning ([`scan_and_optionally_claim_finalized_legacies_with_seed`]) queries
//! `NodeRpcRequest::GetFinalizedLegacies { start_index }`, which strictly returns **only**
//! finalized distributions (`finalized_epoch.is_some()`). Living policies and policies in their
//! 30-day grace window are never surfaced to beneficiaries, and a plan's own status
//! ([`fetch_legacy_owner_status_with_seed`]) is answered only to a query its owner signed.
//! Claims begin and distributions finalize at the epoch seal on every node; nobody sends a
//! request for either.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use xcr_consensus::{MAX_GENESIS_CHAIN_HEADERS, MIN_GENESIS_CHAIN_HEADERS};

use crate::node_rpc::rpc_call;
use xcr_crypto::{StealthMetaAddress, os_random_16, os_random_32};
use xcr_net::{
    FinalizedLegacyEntryWire, HeartbeatPingWire, LegacyCancelClaimWire, LegacyOwnerStatusWire,
    LegacySetPolicyWire, LegacyStatusQueryWire, NodeRpcRequest, NodeRpcResponse, VaultCancelWire,
    VaultDepositWire, VaultInfoWire, VaultQueueWire,
};
use xcr_sdk::{
    DEFAULT_SAFETY_VAULT_TIMELOCK_MS, EncryptedActivityLog, MAX_LEGACY_NOTE_TEXT_BYTES,
    build_direct_legacy_allocation, build_stealth_legacy_allocation, heartbeat_ping_digest,
    heir_escrow_claim_id, hex_decode, legacy_cancel_claim_digest, legacy_set_policy_digest,
    legacy_status_query_digest, scan_finalized_legacy_allocation, sign_held_payment_claim,
    sign_vault_or_legacy_owner, vault_deposit_digest, vault_emergency_cancel_digest,
    vault_queue_withdrawal_digest,
};
use xcr_types::{
    Address, Amount, EpochId, LEGACY_BPS_TOTAL, LegacySplitPolicy, MAX_LEGACY_RECIPIENTS,
    MIN_BASE_FEE_BITS,
};

use crate::guardian::authorize_vault_recovery_with_pubkey;
use crate::payments::PaymentsCtx;
use crate::pq_wallet::{
    cli_pool_legacy_sweep, export_legacy_sweep_key_with_seed, pool_spending_key,
};
use crate::{
    cli_resolve_pocket_address, cli_sidecar_path, load_wallet_seed, resolve_recipient_destination,
};

const RPC_TIMEOUT: Duration = Duration::from_secs(8);

/// Most waves of one estate share a scan claims (`heir_escrow_claim_id`): a payout tops up the
/// first wave not yet claimed, so there is one more wave only for each earlier claim.
const MAX_HEIR_ESCROW_WAVES: u32 = 256;

fn bad_input(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

// ============================================================================
// 1. On-Chain Safety Vault (`VaultState` + WOTS+ Guardian Emergency Cancel)
// ============================================================================

/// Queries the live on-chain `VaultState` for `owner`.
pub fn fetch_vault_state(node: SocketAddr, owner: &Address) -> io::Result<VaultInfoWire> {
    match rpc_call(
        node,
        &NodeRpcRequest::GetVaultState { owner: *owner },
        RPC_TIMEOUT,
    )? {
        NodeRpcResponse::VaultInfo(info) => Ok(info),
        NodeRpcResponse::Error(e) => Err(io::Error::other(e)),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected GetVaultState response: {other:?}"),
        )),
    }
}

pub fn cli_vault_status(wallet_path: &WalletFile, node: SocketAddr) -> io::Result<VaultInfoWire> {
    let seed = load_wallet_seed(wallet_path)?;
    let owner = xcr_sdk::pocket_keypair(&seed).address();
    fetch_vault_state(node, &owner)
}

/// Deposits `amount` from `seed`'s Spending Pocket into its on-chain Safety Vault.
pub fn vault_deposit_with_seed(
    seed: &[u8; 32],
    amount: Amount,
    timelock_ms: u64,
    fee: Amount,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let mut kp = xcr_sdk::pocket_keypair(seed);
    let owner = kp.address();
    let tl = if timelock_ms == 0 {
        DEFAULT_SAFETY_VAULT_TIMELOCK_MS
    } else {
        timelock_ms
    };
    let salt = os_random_16();
    let tx_id = vault_deposit_digest(&crate::cli_chain(), &owner, amount, tl, fee, &salt);
    let sig = sign_vault_or_legacy_owner(&mut kp, &tx_id);
    rpc_call(
        node,
        &NodeRpcRequest::VaultDeposit(VaultDepositWire {
            tx_id,
            owner,
            owner_pubkey: kp.public_key(),
            amount,
            timelock_ms: tl,
            fee,
            salt,
            sig,
        }),
        RPC_TIMEOUT,
    )
}

pub fn cli_vault_deposit(
    wallet_path: &WalletFile,
    amount: Amount,
    timelock_ms: u64,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let resp = vault_deposit_with_seed(&seed, amount, timelock_ms, fee, node)?;
    if let NodeRpcResponse::ContractReceipt {
        accepted: true,
        contract_id,
        ..
    } = &resp
    {
        EncryptedActivityLog::append_and_persist(
            &cli_sidecar_path(wallet_path, "history"),
            &seed,
            "moved_out",
            amount,
            contract_id.to_hex(),
            "Safety Vault deposit",
        );
    }
    Ok(resp)
}

/// Queues a time-locked withdrawal of `amount` from `seed`'s Safety Vault to `destination`.
pub fn vault_queue_withdrawal_with_seed(
    seed: &[u8; 32],
    destination: Address,
    amount: Amount,
    fee: Amount,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let mut kp = xcr_sdk::pocket_keypair(seed);
    let owner = kp.address();
    let salt = os_random_16();
    let tx_id = vault_queue_withdrawal_digest(
        &crate::cli_chain(),
        &owner,
        &destination,
        amount,
        fee,
        &salt,
    );
    let sig = sign_vault_or_legacy_owner(&mut kp, &tx_id);
    rpc_call(
        node,
        &NodeRpcRequest::VaultQueueWithdrawal(VaultQueueWire {
            tx_id,
            owner,
            owner_pubkey: kp.public_key(),
            destination,
            amount,
            fee,
            salt,
            sig,
        }),
        RPC_TIMEOUT,
    )
}

pub fn cli_vault_withdraw(
    wallet_path: &WalletFile,
    destination_opt: Option<&str>,
    amount: Amount,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let self_addr = xcr_sdk::pocket_keypair(&seed).address();
    let destination = match destination_opt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(dest) if dest != "merchant-default" => cli_resolve_pocket_address(dest, node)?,
        _ => self_addr,
    };
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    vault_queue_withdrawal_with_seed(&seed, destination, amount, fee, node)
}

/// Immediately cancels queued withdrawal `withdrawal_id` (zero network fee!), signed either by
/// the device's WOTS+ Guardian key (`guardian_ctx: Some(...)`) OR by the owner's hybrid account key.
pub fn vault_emergency_cancel_with_seed(
    seed: &[u8; 32],
    withdrawal_id: u64,
    guardian_ctx: Option<&PaymentsCtx<'_>>,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let mut kp = xcr_sdk::pocket_keypair(seed);
    let owner = kp.address();
    let salt = os_random_16();
    let is_guardian_wots = guardian_ctx.is_some();
    let tx_id = vault_emergency_cancel_digest(
        &crate::cli_chain(),
        &owner,
        withdrawal_id,
        is_guardian_wots,
        &salt,
    );
    let (actor_pubkey, sig) = if let Some(ctx) = guardian_ctx {
        let (g_pk, g_sig) =
            authorize_vault_recovery_with_pubkey(ctx, tx_id.as_bytes()).map_err(bad_input)?;
        (g_pk, g_sig.to_bytes())
    } else {
        (kp.public_key(), sign_vault_or_legacy_owner(&mut kp, &tx_id))
    };
    rpc_call(
        node,
        &NodeRpcRequest::VaultEmergencyCancel(VaultCancelWire {
            tx_id,
            owner,
            withdrawal_id,
            actor_pubkey,
            is_guardian_wots,
            salt,
            sig,
        }),
        RPC_TIMEOUT,
    )
}

pub fn cli_vault_cancel(
    wallet_path: &WalletFile,
    withdrawal_id: u64,
    use_guardian_wots: bool,
    now_unix: u64,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    if use_guardian_wots {
        let dir = wallet_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let net_tag = match crate::cli_network() {
            xcr_consensus::NetworkProfile::Mainnet => "mainnet",
            xcr_consensus::NetworkProfile::TestnetBeta => "practice",
            xcr_consensus::NetworkProfile::LocalDevnet => "devnet",
        };
        let ctx = PaymentsCtx {
            seed: Some(seed),
            node,
            dir,
            network: net_tag,
            now_unix,
        };
        vault_emergency_cancel_with_seed(&seed, withdrawal_id, Some(&ctx), node)
    } else {
        vault_emergency_cancel_with_seed(&seed, withdrawal_id, None, node)
    }
}

// ============================================================================
// 2. Multi-Recipient Heartbeat Legacy Splits (`LegacySplitPolicy`)
// ============================================================================

/// Human-friendly specification of one Legacy beneficiary (spouse, child, friend, charity,
/// foundation, or organisation) before stealth blinding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyRecipientSpec {
    pub recipient: String,
    /// Exact basis points (`1..=10_000`, where `10_000 == 100.00%`).
    pub share_bps: u16,
    /// Optional personal message (up to `512` UTF-8 bytes), encrypted exclusively for stealth
    /// recipients using ML-KEM-768 + ChaCha20-Poly1305 (`540` constant bytes on-chain).
    pub personal_note: String,
}

/// Parses a percentage string such as `"50"`, `"33.33"`, `"12.5%"`, or `"100.00"` into basis
/// points (`1..=10_000`).
pub fn parse_percent_to_bps(pct_str: &str) -> Result<u16, String> {
    let clean = pct_str.trim().trim_end_matches('%').trim();
    if clean.is_empty() {
        return Err("missing recipient percentage".to_owned());
    }
    let (whole_s, frac_s) = match clean.split_once('.') {
        Some((w, f)) => (w, f),
        None => (clean, ""),
    };
    if frac_s.len() > 2 || !frac_s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "percentage `{pct_str}` may have at most 2 decimal places (basis points, e.g. 33.33)"
        ));
    }
    if whole_s.is_empty() || !whole_s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid percentage `{pct_str}`"));
    }
    let whole: u32 = whole_s
        .parse()
        .map_err(|_| format!("invalid percentage `{pct_str}`"))?;
    let frac: u32 = match frac_s.len() {
        0 => 0,
        1 => frac_s.parse::<u32>().unwrap() * 10,
        2 => frac_s.parse::<u32>().unwrap(),
        _ => unreachable!(),
    };
    let bps = whole.saturating_mul(100).saturating_add(frac);
    if !(1..=LEGACY_BPS_TOTAL as u32).contains(&bps) {
        return Err(format!(
            "each recipient percentage must be between 0.01% and 100.00% (got `{pct_str}`)"
        ));
    }
    Ok(bps as u16)
}

/// Splits one `recipient:percent[:note]` entry from the right so `address/private:…` recipients
/// keep their colons.
fn split_legacy_recipient_entry(entry: &str) -> Option<(&str, &str, &str)> {
    let mut parts3 = entry.rsplitn(3, ':');
    let last = parts3.next()?.trim();
    let mid = parts3.next()?.trim();
    if let Some(rec) = parts3.next().map(str::trim).filter(|s| !s.is_empty())
        && parse_percent_to_bps(mid).is_ok()
    {
        return Some((rec, mid, last));
    }
    let mut parts2 = entry.rsplitn(2, ':');
    let pct = parts2.next()?.trim();
    let rec = parts2.next().map(str::trim).filter(|s| !s.is_empty())?;
    parse_percent_to_bps(pct).ok()?;
    Some((rec, pct, ""))
}

/// Parses semicolon- or newline-separated beneficiary entries of the form:
/// `<recipient>:<percent>[:<optional personal message>]`
///
/// Example:
/// `"address/private:...:50:All my love forever;address/private:...:30:Build the workshop;charity_hex:20"`
pub fn parse_legacy_recipient_specs(raw: &str) -> Result<Vec<LegacyRecipientSpec>, String> {
    let mut specs = Vec::new();
    for entry in raw
        .split([';', '\n'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        // Recipients may contain `:` (`address/private:…`), so percent and note are split from
        // the right and the percent token is checked before accepting a three-part split.
        let (rec, pct_s, note) = split_legacy_recipient_entry(entry).ok_or_else(|| {
            format!("entry `{entry}` must specify `<recipient>:<percent>[:<optional note>]`")
        })?;
        if note.len() > MAX_LEGACY_NOTE_TEXT_BYTES {
            return Err(format!(
                "personal message for `{rec}` is {} bytes (maximum is {MAX_LEGACY_NOTE_TEXT_BYTES} UTF-8 bytes)",
                note.len()
            ));
        }
        let share_bps = parse_percent_to_bps(pct_s)?;
        specs.push(LegacyRecipientSpec {
            recipient: rec.to_owned(),
            share_bps,
            personal_note: note.to_owned(),
        });
    }
    if specs.is_empty() {
        return Err("add at least one recipient".to_owned());
    }
    if specs.len() > MAX_LEGACY_RECIPIENTS {
        return Err(format!(
            "at most {MAX_LEGACY_RECIPIENTS} recipients are supported in one Legacy Split plan"
        ));
    }
    let total_bps: u32 = specs.iter().map(|s| u32::from(s.share_bps)).sum();
    if total_bps != u32::from(LEGACY_BPS_TOTAL) {
        return Err(format!(
            "recipient percentages must add up to exactly 100.00% (currently {}.{:02}%)",
            total_bps / 100,
            total_bps % 100
        ));
    }
    Ok(specs)
}

/// Blinds each recipient into a [`LegacySplitPolicy`] and binds `pool_owner_commitment` from
/// `seed`'s private STARK `pq_pool` key so shielded pool notes sweep into the exact same split.
pub fn build_legacy_policy_from_specs(
    seed: &[u8; 32],
    wallet_path_opt: Option<&Path>,
    specs: &[LegacyRecipientSpec],
    inactivity_epochs: u64,
    grace_epochs: u64,
    deeds_recipient_index: u8,
    node: SocketAddr,
) -> io::Result<LegacySplitPolicy> {
    if specs.is_empty() || specs.len() > MAX_LEGACY_RECIPIENTS {
        return Err(bad_input("invalid Legacy Split recipient count"));
    }
    let owner = xcr_sdk::pocket_keypair(seed).address();
    let pool_owner_commitment = pool_spending_key(seed).legacy_pool_commitment();
    let mut allocations = Vec::with_capacity(specs.len());
    for spec in specs {
        let trimmed = spec.recipient.trim();
        let maybe_stealth: Option<StealthMetaAddress> =
            if let Some(meta) = StealthMetaAddress::from_uri(trimmed) {
                Some(meta)
            } else if trimmed.starts_with('@')
                || trimmed.starts_with("xcrsid1_")
                || trimmed.contains('@')
            {
                let (meta, _, _) = resolve_recipient_destination(wallet_path_opt, trimmed, node)?;
                Some(meta)
            } else {
                None
            };
        if let Some(meta) = maybe_stealth {
            let alloc = build_stealth_legacy_allocation(
                &meta,
                spec.share_bps,
                &spec.personal_note,
                &os_random_32(),
            )
            .ok_or_else(|| bad_input("invalid stealth allocation parameters or personal note"))?;
            allocations.push(alloc);
        } else {
            if !spec.personal_note.is_empty() {
                return Err(bad_input(format!(
                    "recipient `{trimmed}` is a public Pocket address, not a stealth address (`address/private:...` or `@handle`): use their stealth address to attach an encrypted personal message"
                )));
            }
            let addr = cli_resolve_pocket_address(trimmed, node)?;
            let alloc = build_direct_legacy_allocation(addr, spec.share_bps)
                .ok_or_else(|| bad_input("invalid direct allocation share_bps"))?;
            allocations.push(alloc);
        }
    }
    let policy = LegacySplitPolicy {
        owner,
        allocations,
        inactivity_epochs,
        grace_epochs,
        deeds_recipient_index: deeds_recipient_index.min((specs.len() - 1) as u8),
        pool_owner_commitment,
    };
    Ok(policy)
}

/// Saves or clears (`policy == None`) the owner's Heartbeat Legacy Split plan on-chain.
pub fn set_legacy_policy_with_seed(
    seed: &[u8; 32],
    policy: Option<LegacySplitPolicy>,
    fee: Amount,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let mut kp = xcr_sdk::pocket_keypair(seed);
    let owner = kp.address();
    let clear = policy.is_none();
    let salt = os_random_16();
    let tx_id = legacy_set_policy_digest(
        &crate::cli_chain(),
        &owner,
        clear,
        policy.as_ref(),
        fee,
        &salt,
    );
    let sig = sign_vault_or_legacy_owner(&mut kp, &tx_id);
    rpc_call(
        node,
        &NodeRpcRequest::SetLegacySplitPolicy(LegacySetPolicyWire {
            tx_id,
            owner,
            owner_pubkey: kp.public_key(),
            clear,
            policy,
            fee,
            salt,
            sig,
        }),
        RPC_TIMEOUT,
    )
}

/// The node's current epoch, which signed Legacy requests name.
fn node_epoch(node: SocketAddr) -> io::Result<EpochId> {
    match rpc_call(node, &NodeRpcRequest::GetStatus, RPC_TIMEOUT)? {
        NodeRpcResponse::Status { epoch, .. } => Ok(epoch),
        NodeRpcResponse::Error(e) => Err(io::Error::other(e)),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected GetStatus response: {other:?}"),
        )),
    }
}

/// Fetches the metadata-only status of `seed`'s own Legacy Split plan (never recipient
/// ciphertexts), with a query signed by the owner for the node's current epoch: a node tells
/// nobody else whether a living account has a plan.
pub fn fetch_legacy_owner_status_with_seed(
    seed: &[u8; 32],
    node: SocketAddr,
) -> io::Result<LegacyOwnerStatusWire> {
    let mut kp = xcr_sdk::pocket_keypair(seed);
    let owner = kp.address();
    let epoch = node_epoch(node)?;
    let digest = legacy_status_query_digest(&crate::cli_chain(), &owner, epoch);
    let sig = sign_vault_or_legacy_owner(&mut kp, &digest);
    match rpc_call(
        node,
        &NodeRpcRequest::GetOwnLegacyStatus(LegacyStatusQueryWire {
            owner,
            owner_pubkey: kp.public_key(),
            epoch,
            sig,
        }),
        RPC_TIMEOUT,
    )? {
        NodeRpcResponse::LegacyOwnerStatus(st) => Ok(st),
        NodeRpcResponse::Error(e) => Err(io::Error::other(e)),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected GetOwnLegacyStatus response: {other:?}"),
        )),
    }
}

/// The epoch at which `owner`'s plan finalized, or `None` while it hasn't (or there is no
/// plan): read from the public list of finalized plans, the only thing a node tells anyone
/// but the owner.
pub fn fetch_finalized_legacy_epoch(owner: &Address, node: SocketAddr) -> io::Result<Option<u64>> {
    Ok(fetch_finalized_legacies(node)?
        .into_iter()
        .find(|e| e.deceased_owner == *owner)
        .map(|e| e.finalized_epoch))
}

/// Every finalized plan `node` lists, a page at a time (at most 4,096).
fn fetch_finalized_legacies(node: SocketAddr) -> io::Result<Vec<FinalizedLegacyEntryWire>> {
    let mut all_entries: Vec<FinalizedLegacyEntryWire> = Vec::new();
    let mut cursor = 0u32;
    loop {
        match rpc_call(
            node,
            &NodeRpcRequest::GetFinalizedLegacies {
                start_index: cursor,
            },
            RPC_TIMEOUT,
        )? {
            NodeRpcResponse::FinalizedLegacyPage {
                total_finalized,
                entries,
                ..
            } => {
                if entries.is_empty() {
                    break;
                }
                let page_len = entries.len();
                cursor = cursor.saturating_add(page_len as u32);
                all_entries.extend(entries);
                // A page may hold fewer entries than the most a page can (the node also
                // ends a page at a byte budget), so only the total says when to stop.
                if cursor >= total_finalized || all_entries.len() >= 4_096 {
                    break;
                }
            }
            NodeRpcResponse::Error(e) => return Err(io::Error::other(e)),
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected FinalizedLegacyPage response: {other:?}"),
                ));
            }
        }
    }
    Ok(all_entries)
}

/// Sends a zero-fee signed `HeartbeatPing` resetting `last_active_epoch` (and cancelling any
/// pending claim).
pub fn heartbeat_ping_with_seed(seed: &[u8; 32], node: SocketAddr) -> io::Result<NodeRpcResponse> {
    let mut kp = xcr_sdk::pocket_keypair(seed);
    let owner = kp.address();
    let epoch = node_epoch(node)?;
    let salt = os_random_16();
    let tx_id = heartbeat_ping_digest(&crate::cli_chain(), &owner, epoch, &salt);
    let sig = sign_vault_or_legacy_owner(&mut kp, &tx_id);
    rpc_call(
        node,
        &NodeRpcRequest::HeartbeatPing(HeartbeatPingWire {
            tx_id,
            owner,
            owner_pubkey: kp.public_key(),
            epoch,
            salt,
            sig,
        }),
        RPC_TIMEOUT,
    )
}

/// 1-tap live owner (or WOTS+ Guardian) veto cancelling a pending Legacy claim during its grace
/// window with zero network fee.
pub fn cancel_legacy_claim_with_seed(
    seed: &[u8; 32],
    guardian_ctx: Option<&PaymentsCtx<'_>>,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let mut kp = xcr_sdk::pocket_keypair(seed);
    let owner = kp.address();
    let epoch = node_epoch(node)?;
    let salt = os_random_16();
    let is_guardian_wots = guardian_ctx.is_some();
    let tx_id =
        legacy_cancel_claim_digest(&crate::cli_chain(), &owner, is_guardian_wots, epoch, &salt);
    let (actor_pubkey, sig) = if let Some(ctx) = guardian_ctx {
        let (g_pk, g_sig) =
            authorize_vault_recovery_with_pubkey(ctx, tx_id.as_bytes()).map_err(bad_input)?;
        (g_pk, g_sig.to_bytes())
    } else {
        (kp.public_key(), sign_vault_or_legacy_owner(&mut kp, &tx_id))
    };
    rpc_call(
        node,
        &NodeRpcRequest::CancelLegacyClaim(LegacyCancelClaimWire {
            tx_id,
            owner,
            actor_pubkey,
            is_guardian_wots,
            epoch,
            salt,
            sig,
        }),
        RPC_TIMEOUT,
    )
}

/// A finalized Legacy Split share addressed to this wallet, discovered *strictly after*
/// its plan finalized at an epoch seal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredFinalizedLegacy {
    pub deceased_owner: Address,
    pub finalized_epoch: u64,
    pub one_time_address: Address,
    pub share_bps: u16,
    pub personal_note: String,
    pub claimed_amount: Amount,
    pub claimed: bool,
}

/// Pages through **finalized** estates (`GetFinalizedLegacies { start_index }`),
/// trial-decrypts stealth allocations addressed to `seed`'s `StealthKeypair`, opens any 512-byte
/// encrypted personal message, and (when `claim_now == true`) claims any unclaimed stealth XCR
/// directly into `seed`'s Pocket! A share left to `seed`'s Pocket address waits in a held
/// payment while the heirs' claim window is open (`heir_escrow_claim_id`), and is claimed too.
/// Claiming is how an heir shows they are alive: shares nobody claims within the window go to
/// the heirs who did (`docs/LONG_TERM_SUSTAINABILITY.md` #19).
pub fn scan_and_optionally_claim_finalized_legacies_with_seed(
    seed: &[u8; 32],
    wallet_path_opt: Option<&Path>,
    claim_now: bool,
    node: SocketAddr,
) -> io::Result<Vec<DiscoveredFinalizedLegacy>> {
    let pocket_kp = xcr_sdk::pocket_keypair(seed);
    let pocket_addr = pocket_kp.address();
    let stealth_kp = xcr_sdk::stealth_keypair(seed);

    let all_entries = fetch_finalized_legacies(node)?;

    let mut found = Vec::new();
    for entry in &all_entries {
        for (idx, alloc) in entry.allocations.iter().enumerate() {
            if alloc.kem_ciphertext.is_empty() && alloc.destination == pocket_addr {
                let mut claimed_amount = Amount::ZERO;
                let mut claimed = false;
                // Each wave in turn, until one that does not exist: one already claimed
                // answers as done, with nothing more to pay.
                for wave in 0..MAX_HEIR_ESCROW_WAVES {
                    if !claim_now {
                        break;
                    }
                    let claim_id = heir_escrow_claim_id(&entry.deceased_owner, idx, wave);
                    let (actor, actor_pubkey, _, sig65) =
                        sign_held_payment_claim(&crate::cli_chain(), seed, &claim_id);
                    let Ok(NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        amount,
                        ..
                    }) = rpc_call(
                        node,
                        &NodeRpcRequest::ClaimOrReclaimHeldPayment {
                            claim_id,
                            actor,
                            actor_pubkey,
                            sig65,
                        },
                        RPC_TIMEOUT,
                    )
                    else {
                        break;
                    };
                    claimed_amount = claimed_amount.saturating_add(amount);
                    claimed = true;
                }
                found.push(DiscoveredFinalizedLegacy {
                    deceased_owner: entry.deceased_owner,
                    finalized_epoch: entry.finalized_epoch,
                    one_time_address: pocket_addr,
                    share_bps: alloc.share_bps,
                    personal_note: String::new(),
                    claimed_amount,
                    claimed,
                });
                continue;
            }
            if let Some((one_time_address, share_bps, kdf, personal_note)) =
                scan_finalized_legacy_allocation(&stealth_kp, alloc)
            {
                let mut claimed_amount = Amount::ZERO;
                let mut claimed = false;
                if claim_now {
                    let claim_sig =
                        stealth_kp.sign_claim(&crate::cli_chain(), &one_time_address, &pocket_addr);
                    if let Ok(NodeRpcResponse::StealthClaimReceipt {
                        accepted: true,
                        claimed_amount: amt,
                        ..
                    }) = rpc_call(
                        node,
                        &NodeRpcRequest::ClaimStealthUtxo {
                            one_time_address,
                            claimant_pocket: pocket_addr,
                            claimant_pubkey: pocket_kp.public_key(),
                            spend_pub: stealth_kp.meta_address().spend_pub,
                            kdf,
                            claim_signature: claim_sig,
                        },
                        RPC_TIMEOUT,
                    ) {
                        claimed_amount = amt;
                        claimed = true;
                        if let Some(wp) = wallet_path_opt {
                            let memo = if personal_note.is_empty() {
                                format!("Legacy gift ({}.{:02}%)", share_bps / 100, share_bps % 100)
                            } else {
                                format!(
                                    "Legacy gift ({}.{:02}%): {}",
                                    share_bps / 100,
                                    share_bps % 100,
                                    personal_note
                                )
                            };
                            EncryptedActivityLog::append_and_persist(
                                &cli_sidecar_path(wp, "history"),
                                seed,
                                "received",
                                amt,
                                one_time_address.short_hex(),
                                &memo,
                            );
                        }
                    }
                }
                found.push(DiscoveredFinalizedLegacy {
                    deceased_owner: entry.deceased_owner,
                    finalized_epoch: entry.finalized_epoch,
                    one_time_address,
                    share_bps,
                    personal_note,
                    claimed_amount,
                    claimed,
                });
            }
        }
    }
    Ok(found)
}

/// Exports `(owner_pocket_address, xcrlegacy1_...)` so an estate executor or family lawyer can
/// sweep private STARK shielded pool notes into the finalized `LegacySplitPolicy` router without
/// ever holding spend authority (`ask`).
pub fn export_executor_card(seed: &[u8; 32]) -> (Address, String) {
    export_legacy_sweep_key_with_seed(seed)
}

/// Sweeps all unspent shielded pool notes covered by `legacy_key_uri` (`xcrlegacy1_...`) into
/// `deceased_account`'s finalized `LegacySplitPolicy` percentage router.
pub fn sweep_legacy_pool(
    legacy_key_uri: &str,
    deceased_account: Address,
    node: SocketAddr,
) -> io::Result<Vec<(Amount, NodeRpcResponse)>> {
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    cli_pool_legacy_sweep(legacy_key_uri, deceased_account, fee, node)
}

// ============================================================================
// 3. Bitcoin Header-Chain Genesis Proof (`UnlockGenesisWithHeaders`)
// ============================================================================

/// Splits raw bytes into the 80-byte Bitcoin headers of a genesis proof, refusing anything that
/// is not a whole number of headers within the proof's size limits.
fn genesis_header_chain_from_bytes(raw: &[u8]) -> io::Result<Vec<[u8; 80]>> {
    let (headers, rest) = raw.as_chunks::<80>();
    if !rest.is_empty() {
        return Err(bad_input(format!(
            "Bitcoin header chain must be a whole number of 80-byte headers, got {} bytes",
            raw.len()
        )));
    }
    if !(MIN_GENESIS_CHAIN_HEADERS..=MAX_GENESIS_CHAIN_HEADERS).contains(&headers.len()) {
        return Err(bad_input(format!(
            "Bitcoin header chain must hold {MIN_GENESIS_CHAIN_HEADERS} to {MAX_GENESIS_CHAIN_HEADERS} headers (every header from the block after the pinned checkpoint up to the 6th confirmation of the first block of 2027), got {}",
            headers.len()
        )));
    }
    Ok(headers.to_vec())
}

/// Parses a genesis proof written as hexadecimal: the 80-byte Bitcoin headers back to back, 160
/// hex characters each, starting with the block after the release's pinned checkpoint. Spaces
/// and line breaks between headers are ignored.
pub fn parse_genesis_header_chain_hex(headers_hex: &str) -> io::Result<Vec<[u8; 80]>> {
    let compact: String = headers_hex.split_whitespace().collect();
    // Checked before decoding so an oversized argument is refused without being parsed.
    if compact.len() > 2 * 80 * MAX_GENESIS_CHAIN_HEADERS {
        return Err(bad_input(format!(
            "Bitcoin header chain is too long: at most {MAX_GENESIS_CHAIN_HEADERS} headers ({} hex characters)",
            2 * 80 * MAX_GENESIS_CHAIN_HEADERS
        )));
    }
    let raw = hex_decode(&compact).ok_or_else(|| {
        bad_input("Bitcoin header chain must be hexadecimal, 160 characters per header")
    })?;
    genesis_header_chain_from_bytes(&raw)
}

/// Reads a genesis proof from a file: either the raw headers (the node's own
/// `genesis_headers.bin`) or the same bytes as hexadecimal text.
pub fn read_genesis_header_chain_file(path: &Path) -> io::Result<Vec<[u8; 80]>> {
    let len = std::fs::metadata(path)?.len();
    // Hex text with a line break after every header is the largest form accepted.
    if len > (2 * 80 + 2) as u64 * MAX_GENESIS_CHAIN_HEADERS as u64 {
        return Err(bad_input(format!(
            "{} is too large to be a Bitcoin header chain of at most {MAX_GENESIS_CHAIN_HEADERS} headers",
            path.display()
        )));
    }
    let raw = std::fs::read(path)?;
    match std::str::from_utf8(&raw) {
        Ok(text)
            if text
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b.is_ascii_whitespace()) =>
        {
            parse_genesis_header_chain_hex(text)
        }
        _ => genesis_header_chain_from_bytes(&raw),
    }
}

/// Submits `UnlockGenesisWithHeaders` to `node`. The node verifies the chain against the
/// checkpoint compiled into it; nothing the caller sends can change that.
pub fn unlock_genesis_with_headers(
    headers: Vec<[u8; 80]>,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    // The node would not even decode a chain outside the size limits; say so here instead.
    if !(MIN_GENESIS_CHAIN_HEADERS..=MAX_GENESIS_CHAIN_HEADERS).contains(&headers.len()) {
        return Err(bad_input(format!(
            "Bitcoin header chain must hold {MIN_GENESIS_CHAIN_HEADERS} to {MAX_GENESIS_CHAIN_HEADERS} headers, got {}",
            headers.len()
        )));
    }
    let req = crate::wrap_admin_rpc(node, NodeRpcRequest::UnlockGenesisWithHeaders { headers })?;
    rpc_call(node, &req, RPC_TIMEOUT)
}

/// Parses `headers_hex` ([`parse_genesis_header_chain_hex`]) and submits it to `node`.
pub fn unlock_genesis_with_headers_hex(
    headers_hex: &str,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    unlock_genesis_with_headers(parse_genesis_header_chain_hex(headers_hex)?, node)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn genesis_header_chain_input_is_bounded_and_the_old_header_pair_is_refused() {
        let hex_of = |n: usize| "ab".repeat(80 * n);

        assert_eq!(
            parse_genesis_header_chain_hex(&hex_of(MIN_GENESIS_CHAIN_HEADERS))
                .unwrap()
                .len(),
            MIN_GENESIS_CHAIN_HEADERS
        );
        assert_eq!(
            parse_genesis_header_chain_hex(&hex_of(MAX_GENESIS_CHAIN_HEADERS))
                .unwrap()
                .len(),
            MAX_GENESIS_CHAIN_HEADERS
        );
        // One header per line, as an operator would paste it.
        let lines = vec!["cd".repeat(80); 9].join("\n");
        assert_eq!(
            parse_genesis_header_chain_hex(&lines).unwrap(),
            vec![[0xcd; 80]; 9]
        );

        // The 320-character parent+child pair of the old command, and other short input.
        for n in [0, 1, 2, MIN_GENESIS_CHAIN_HEADERS - 1] {
            assert!(
                parse_genesis_header_chain_hex(&hex_of(n)).is_err(),
                "{n} headers"
            );
        }
        assert!(parse_genesis_header_chain_hex(&hex_of(MAX_GENESIS_CHAIN_HEADERS + 1)).is_err());
        assert!(parse_genesis_header_chain_hex(&"ab".repeat(80 * 8 + 1)).is_err());
        assert!(parse_genesis_header_chain_hex(&"zz".repeat(80 * 8)).is_err());
        assert!(parse_genesis_header_chain_hex(&"a".repeat(10_000_000)).is_err());

        // Files: raw headers or hex text, with the same limits.
        let dir =
            std::env::temp_dir().join(format!("xcr_genesis_chain_cli_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let raw_path = dir.join("genesis_headers.bin");
        std::fs::write(&raw_path, vec![0x9c; 80 * 10]).unwrap();
        assert_eq!(
            read_genesis_header_chain_file(&raw_path).unwrap(),
            vec![[0x9c; 80]; 10]
        );
        let hex_path = dir.join("headers.hex");
        std::fs::write(&hex_path, format!("{lines}\n")).unwrap();
        assert_eq!(
            read_genesis_header_chain_file(&hex_path).unwrap(),
            vec![[0xcd; 80]; 9]
        );
        std::fs::write(&raw_path, vec![0x9c; 160]).unwrap();
        assert!(read_genesis_header_chain_file(&raw_path).is_err());
        std::fs::write(&raw_path, vec![0x9c; 80 * 10 + 1]).unwrap();
        assert!(read_genesis_header_chain_file(&raw_path).is_err());
        std::fs::write(&raw_path, vec![0x9c; 80 * (MAX_GENESIS_CHAIN_HEADERS + 1)]).unwrap();
        assert!(read_genesis_header_chain_file(&raw_path).is_err());
        std::fs::write(&raw_path, vec![0x9c; 4 * 80 * MAX_GENESIS_CHAIN_HEADERS]).unwrap();
        assert!(read_genesis_header_chain_file(&raw_path).is_err());
        assert!(read_genesis_header_chain_file(&dir.join("missing")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_multi_recipient_percentages_and_personal_messages() {
        let specs = parse_legacy_recipient_specs(
            "address/private:aaa:50:All my love forever; address/private:bbb:33.33:Build the workshop; 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef:16.67%",
        )
        .unwrap();
        assert_eq!(specs.len(), 3);
        assert_eq!(specs[0].share_bps, 5_000);
        assert_eq!(specs[0].personal_note, "All my love forever");
        assert_eq!(specs[1].share_bps, 3_333);
        assert_eq!(specs[1].personal_note, "Build the workshop");
        assert_eq!(specs[2].share_bps, 1_667);
        assert_eq!(specs[2].personal_note, "");

        // Rejects splits that don't sum to 100.00%:
        let err = parse_legacy_recipient_specs("address/private:aaa:60;address/private:bbb:30")
            .unwrap_err();
        assert!(err.contains("100.00%"), "{err}");
    }
}
