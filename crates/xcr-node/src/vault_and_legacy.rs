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
use xcr_crypto::{STEALTH_KEM_CT_BYTES, domain_hash, sha256};
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_storage::{PersistentLedger, StoredHeldPayment, WalRecord};
use xcr_types::{
    Address, Amount, EpochId, Hash32, LegacyAllocation, VaultState, split_bits_by_bps,
};

use crate::mesh_node::{StealthAnnouncement, append_stealth_announcement};

// For the tests, which `use super::*`.
#[cfg(test)]
use xcr_contracts::legacy_and_vault::{
    DEFAULT_SAFETY_VAULT_TIMELOCK_MS, legacy_cancel_claim_digest, legacy_set_policy_digest,
    legacy_status_query_digest, vault_deposit_digest, vault_emergency_cancel_digest,
    vault_queue_withdrawal_digest,
};
#[cfg(test)]
use xcr_crypto::PublicKey;
#[cfg(test)]
use xcr_net::{
    FinalizedLegacyEntryWire, LegacyCancelClaimWire, LegacySetPolicyWire, LegacyStatusQueryWire,
    MAX_FINALIZED_LEGACY_PAGE, VaultCancelWire, VaultDepositWire, VaultQueueWire,
};
#[cfg(test)]
use xcr_ops::legacy_policy::{
    finalized_legacies as handle_get_finalized_legacies, finalized_legacy_page,
    own_status as handle_get_own_legacy_status,
};
#[cfg(test)]
use xcr_storage::StoredLegacyState;

pub use xcr_ops::vault::{
    MAX_VAULT_TIMELOCK_MS, MIN_LOCAL_VAULT_TIMELOCK_MS, MIN_PUBLIC_VAULT_TIMELOCK_MS,
    active_guardian_root_at,
};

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
    let ctx = xcr_ops::Ctx::new(rules, now_unix);
    // Key changes run here too: like the plans they need the seal's epoch, and a key change
    // touches the owner's plan (it is a sign of life).
    let Some(outcome) =
        xcr_ops::legacy_policy::execute_at_epoch(chain, req, ledger, &ctx, active_epoch).or_else(
            || xcr_ops::key_rotation::execute_at_epoch(chain, req, ledger, &ctx, active_epoch),
        )
    else {
        return Ok(None);
    };
    let (resp, mutated) = crate::contracts::write_outcome(ledger, unsettled_fee_bits, outcome)?;
    Ok(Some((resp, mutated, Vec::new())))
}

/// Releases any queued Safety Vault withdrawals whose cooling window has elapsed
/// (`xcr_ops::vault::settle_matured`), and returns how many it paid into a Pocket.
pub fn settle_matured_vault_withdrawals(
    ledger: &mut PersistentLedger,
    now_ms: u64,
) -> io::Result<usize> {
    let (records, released) = xcr_ops::vault::settle_matured(ledger, now_ms);
    for record in records {
        ledger.append_nosync(record)?;
    }
    Ok(released)
}

// The Safety Vault and the inheritance plan operations are `xcr_ops::vault` and
// `xcr_ops::legacy_policy`. The node keeps paying estates out, which also writes the heirs'
// stealth announcements, and the Bitcoin genesis header fetch.

mod btc_genesis_fetch;
mod estate_cascade;
mod legacy_distribution;

pub use btc_genesis_fetch::*;
use estate_cascade::open_estate_escrow;
pub use estate_cascade::{close_due_estate_windows, heir_escrow_claim_id, pay_estate};
pub use legacy_distribution::*;

#[cfg(test)]
mod estate_cascade_tests;
#[cfg(test)]
mod stateless_guardian_tests;
#[cfg(test)]
mod tests;
