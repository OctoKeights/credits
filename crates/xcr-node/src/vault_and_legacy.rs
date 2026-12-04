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

//! **On-Chain Safety Vaults (`VaultState` + WOTS+ Guardian Cancel)**,
//! **Protocol-Native Multi-Recipient Heartbeat Legacy Splits (`LegacySplitPolicy`)**, and
//! **Zero-Server Bitcoin P2P `:8333` Genesis Header Fetcher**.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::Duration;
use xcr_types::ChainDomain;

use xcr_consensus::{
    BitcoinCheckpoint, BitcoinGenesisChainProof, MAINNET_BTC_GENESIS_CHECKPOINT,
    MAINNET_GENESIS_UNIX, ProtocolRules, VerifiableGenesisBeacon,
};
use xcr_contracts::guardian_keys::verify_guardian_authorization;
use xcr_contracts::legacy_and_vault::{
    DEFAULT_SAFETY_VAULT_TIMELOCK_MS, LEGACY_STATUS_QUERY_EPOCH_SLACK, heartbeat_ping_digest,
    legacy_cancel_claim_digest, legacy_set_policy_digest, legacy_status_query_digest,
    vault_deposit_digest, vault_emergency_cancel_digest, vault_queue_withdrawal_digest,
    verify_owner_or_guardian_sig,
};
use xcr_crypto::{
    PublicKey, STEALTH_KEM_CT_BYTES, Signature, SignatureScheme, domain_hash, sha256,
};
use xcr_net::{
    FinalizedLegacyEntryWire, HeartbeatPingWire, LegacyCancelClaimWire, LegacyOwnerStatusWire,
    LegacySetPolicyWire, LegacyStatusQueryWire, MAX_FINALIZED_LEGACY_PAGE,
    MAX_FINALIZED_LEGACY_PAGE_BYTES, MAX_VAULT_PENDING_WIRE, NodeRpcRequest, NodeRpcResponse,
    VaultCancelWire, VaultDepositWire, VaultInfoWire, VaultQueueWire,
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

/// Whether `sig` is `owner`'s authorization of `digest` at `now_unix`: by the account key itself,
/// or (`is_guardian`) by the guardian key in force for `owner` then. A guardian may sign with a
/// stateful `WOTS+` key, or, where the rules allow it, with a stateless hybrid key
/// (`StatelessGuardianKey`), checked by `verify_guardian_authorization`
/// (`docs/LONG_TERM_SUSTAINABILITY.md` #20). `actor_pubkey` must name the key in force.
#[allow(clippy::too_many_arguments)]
pub(crate) fn owner_or_guardian_authorizes(
    ledger: &PersistentLedger,
    owner: &Address,
    actor_pubkey: &PublicKey,
    is_guardian: bool,
    digest: &Hash32,
    sig: &[u8],
    now_unix: u64,
    rules: &ProtocolRules,
) -> bool {
    if !is_guardian || !rules.stateless_guardian_keys {
        let active_root = active_guardian_root_at(ledger, owner, now_unix);
        return verify_owner_or_guardian_sig(
            owner,
            actor_pubkey,
            is_guardian,
            active_root,
            digest,
            sig,
        );
    }
    let (Some(stored), Some(signature)) = (ledger.guardian_key(owner), Signature::from_bytes(sig))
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

/// Returns `true` if `req` is a read-only Vault or Legacy query (safe to serve without BFT ordering).
pub fn is_vault_or_legacy_read_rpc(req: &NodeRpcRequest) -> bool {
    matches!(
        req,
        NodeRpcRequest::GetVaultState { .. }
            | NodeRpcRequest::GetFinalizedLegacies { .. }
            | NodeRpcRequest::GetOwnLegacyStatus(_)
    )
}

/// Executes an On-Chain Safety Vault or Heartbeat Legacy Split RPC at deterministic `(active_epoch, now_unix)`.
///
/// Returns `(response, newly_mutated, new_stealth_announcements)`.
pub type VaultLegacyRpcOutcome = (NodeRpcResponse, bool, Vec<(Address, StealthAnnouncement)>);

#[allow(clippy::too_many_arguments)]
pub fn execute_vault_and_legacy_rpc(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    active_epoch: EpochId,
    now_unix: u64,
    rules: &ProtocolRules,
) -> io::Result<Option<VaultLegacyRpcOutcome>> {
    crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
        execute_vault_and_legacy_rpc_unchecked(
            chain,
            req,
            ledger,
            unsettled_fee_bits,
            active_epoch,
            now_unix,
            rules,
        )
    })
}

#[allow(clippy::too_many_arguments)]
fn execute_vault_and_legacy_rpc_unchecked(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    active_epoch: EpochId,
    now_unix: u64,
    rules: &ProtocolRules,
) -> io::Result<Option<VaultLegacyRpcOutcome>> {
    let out = match req {
        NodeRpcRequest::VaultDeposit(v) => {
            let (resp, mutated) = handle_vault_deposit(
                chain,
                v,
                ledger,
                unsettled_fee_bits,
                active_epoch,
                now_unix,
                rules,
            )?;
            (resp, mutated, Vec::new())
        }
        NodeRpcRequest::VaultQueueWithdrawal(v) => {
            let (resp, mutated) = handle_vault_queue_withdrawal(
                chain,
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
            let (resp, mutated) =
                handle_vault_emergency_cancel(chain, v, ledger, active_epoch, now_unix, rules)?;
            (resp, mutated, Vec::new())
        }
        NodeRpcRequest::GetVaultState { owner } => (
            handle_get_vault_state(owner, ledger, now_unix),
            false,
            Vec::new(),
        ),
        NodeRpcRequest::SetLegacySplitPolicy(s) => {
            let (resp, mutated) = handle_set_legacy_policy(
                chain,
                s,
                ledger,
                unsettled_fee_bits,
                active_epoch,
                rules,
            )?;
            (resp, mutated, Vec::new())
        }
        NodeRpcRequest::HeartbeatPing(p) => {
            let (resp, mutated) = handle_heartbeat_ping(chain, p, ledger, active_epoch)?;
            (resp, mutated, Vec::new())
        }
        NodeRpcRequest::CancelLegacyClaim(c) => {
            let (resp, mutated) =
                handle_cancel_legacy_claim(chain, c, ledger, active_epoch, now_unix, rules)?;
            (resp, mutated, Vec::new())
        }
        NodeRpcRequest::GetFinalizedLegacies { start_index } => (
            handle_get_finalized_legacies(*start_index, ledger),
            false,
            Vec::new(),
        ),
        NodeRpcRequest::GetOwnLegacyStatus(q) => (
            handle_get_own_legacy_status(chain, q, ledger, active_epoch),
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

mod btc_genesis_fetch;
mod estate_cascade;
mod legacy_distribution;
mod legacy_policy;
mod vault;

pub use btc_genesis_fetch::*;
use estate_cascade::open_estate_escrow;
pub use estate_cascade::{close_due_estate_windows, heir_escrow_claim_id, pay_estate};
pub use legacy_distribution::*;
use legacy_policy::*;
pub use vault::*;

#[cfg(test)]
mod estate_cascade_tests;
#[cfg(test)]
mod stateless_guardian_tests;
#[cfg(test)]
mod tests;
