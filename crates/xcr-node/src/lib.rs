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

//! Unified Laptop-to-Server Participant Node and WAL Daemon.

mod account_ops;
pub mod cancel_copilot;
pub mod cancellable_sends;
pub mod contracts;
pub mod exchange_and_polls;
mod genesis_unlock;
pub mod guardian_and_family;
pub mod mesh_node;
pub mod offline_allowance;
pub mod pools_and_onboarding;
pub mod pq_pool;
pub mod self_update;
pub mod vault_and_legacy;

pub use self_update::{
    AutoUpdateMode, RELEASE_AUTHORITY_ENV, active_release_authority, check_startup_boot_watchdog,
    current_node_auto_update_mode, execute_local_self_check, parse_release_authority,
    run_preflight_self_check, set_node_auto_update_mode, set_node_release_authority_override,
};

pub use mesh_node::{
    GpuZkBatchProver, MeshPeerConfig, NETWORK_FILE, PEERS_FILE, check_data_folder_network,
    current_ponc_miner_threads, gpu_zk_device_name, is_gpu_zk_boost_enabled,
    local_gpu_zk_evals_per_sec, local_ponc_epoch_weight, local_ponc_hashrate_hps,
    register_gpu_zk_prover, run_mesh_peer, run_mesh_peer_with_reward_pubkey,
    set_aside_refused_data_folder, set_gpu_zk_boost_enabled, set_ponc_miner_threads,
};
pub use xcr_consensus::{NetworkProfile, ProtocolRules, RuleSchedule};

/// The local devnet's genesis rules, which unit tests run contract handlers under.
#[cfg(test)]
pub(crate) fn test_genesis_rules() -> ProtocolRules {
    *RuleSchedule::for_network(NetworkProfile::LocalDevnet).rules_at(xcr_types::EpochId(0))
}

/// The network unit tests sign for: the local devnet's.
#[cfg(test)]
pub(crate) fn test_chain() -> xcr_types::ChainDomain {
    NetworkProfile::LocalDevnet.chain_domain()
}

/// Runs a single-node development network (`xcr-node daemon`).
///
/// This is a mesh node with no seed peers and a quorum of one, so it runs exactly the same
/// request handling, validation and storage code as a full network node. (It used to be a
/// separate implementation, which drifted from the mesh node; see
/// `docs/CODE_EFFICIENCY_AND_QUALITY.md`.)
pub fn run_node_daemon(bind_addr: SocketAddr, data_dir: &std::path::Path) -> std::io::Result<()> {
    run_mesh_peer(MeshPeerConfig {
        network: NetworkProfile::LocalDevnet,
        bind_addr,
        data_dir: data_dir.to_path_buf(),
        seed_peers: Vec::new(),
        min_quorum_peers: 1,
        // Contract operations run when an epoch is sealed, so a development network seals
        // every second: an operation is confirmed about as fast as a developer can ask.
        epoch_interval: Duration::from_secs(1),
        rules: None,
    })
}

/// How a fee is split when it is charged, under rules whose supply floor is `supply_floor_bps`
/// (`ProtocolRules::supply_floor_bps`). Without a supply floor the
/// record that charges it burns its burned share at once ([`xcr_types::FeeSplit::compute`]);
/// with one (`supply_floor_bps`) nothing burns yet and the whole fee waits for the seal, which
/// takes the burn or, below the floor, sends it to the Endurance Pool
/// ([`xcr_types::FeeSplit::charged_for_seal`], `docs/LONG_TERM_SUSTAINABILITY.md` #16). Every
/// handler that charges a fee splits it here, so the rule is the same on every path.
pub(crate) fn charge_split(supply_floor_bps: u16, fee: xcr_types::Amount) -> xcr_types::FeeSplit {
    if supply_floor_bps == 0 {
        xcr_types::FeeSplit::compute(fee)
    } else {
        xcr_types::FeeSplit::charged_for_seal(fee)
    }
}

/// Counts a fee that a ledger record has just charged, split by [`charge_split`]. The record
/// burned the fee's burned share (its `fee_burned`, zero where the seal takes the burn); the
/// rest waits here until the epoch's seal settles it (`xcr_kernel::seal::seal_outcome`). Every
/// fee a handler charges goes through here, so the seal settles exactly what the fees left
/// unburned and supply is conserved to the bit.
pub(crate) fn add_unsettled_fee(unsettled_fee_bits: &mut i64, split: &xcr_types::FeeSplit) {
    *unsettled_fee_bits = unsettled_fee_bits.saturating_add(split.unburned().bits() as i64);
}

/// Everything a node accounts for: the money in the ledger (Pockets, stealth outputs, money
/// locked in contracts, archived Pockets), every burned bit and the fees waiting for the seal.
/// An operation moves money among these and never changes their sum: a fee leaves a Pocket and
/// becomes part burned, part unsettled, to the bit.
pub(crate) fn conserved_bits(ledger: &PersistentLedger, unsettled_fee_bits: i64) -> u128 {
    ledger.total_live_accounted_bits()
        + ledger.total_burned.bits() as u128
        + unsettled_fee_bits.max(0) as u128
}

/// Runs the contract operation `op`, and makes sure the fees it charged are counted only if
/// it wrote something: a handler counts its fee before it appends its first record, so an
/// operation the ledger refused whole (a dry run's stop, a Pocket over its daily limit, a
/// spender its seal did not reserve) has its fee taken back here. In debug builds (every test)
/// it then checks that the operation conserved [`conserved_bits`] to the bit, so every
/// fee-charging operation every test runs is a conservation test.
pub(crate) fn conserving<T>(
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    op: impl FnOnce(&mut PersistentLedger, &mut i64) -> std::io::Result<T>,
) -> std::io::Result<T> {
    let fees_before = *unsettled_fee_bits;
    let records_before = ledger.record_count();
    let before = conserved_bits(ledger, fees_before);
    let out = op(ledger, unsettled_fee_bits);
    if out.is_err() && ledger.record_count() == records_before {
        *unsettled_fee_bits = fees_before;
    }
    debug_assert_eq!(
        conserved_bits(ledger, *unsettled_fee_bits),
        before,
        "an operation created or destroyed money"
    );
    out
}

/// The most a new test-network account may start with, in whole XCR.
pub const MAX_TESTNET_STARTING_GRANT_XCR: u64 = 25;

/// The starting balance a node grants a newly registered account.
///
/// A registration asks for a starting balance, but that request comes from the
/// wallet and must never be trusted: an uncapped grant lets anyone create money.
/// Mainnet accounts always start empty and earn or receive every unit. Test
/// networks allow a small faucet grant, capped at
/// [`MAX_TESTNET_STARTING_GRANT_XCR`].
pub fn capped_starting_grant(network: NetworkProfile, requested: Amount) -> Amount {
    if network == NetworkProfile::Mainnet {
        Amount::ZERO
    } else {
        requested.min(Amount::from_credits(MAX_TESTNET_STARTING_GRANT_XCR).unwrap_or(Amount::ZERO))
    }
}

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use xcr_net::NodeRpcResponse;
use xcr_storage::PersistentLedger;
use xcr_types::{Address, Amount, EpochId, Hash32};
use xcr_zk::{AuthenticatedStateTree, StateLeaf};

type CachedStateTree = (usize, EpochId, Hash32, Arc<AuthenticatedStateTree>);

static STATE_TREE_CACHE: OnceLock<Mutex<Option<CachedStateTree>>> = OnceLock::new();

/// Builds a compact `O(log2 N)` Merkle `LightAccountProof` RPC reply from `ledger.pockets`.
pub fn build_light_account_proof(ledger: &PersistentLedger, address: &Address) -> NodeRpcResponse {
    let key = (
        ledger.pockets.len(),
        ledger.latest_epoch,
        ledger.state_merkle_root(),
    );
    let cache_mutex = STATE_TREE_CACHE.get_or_init(|| Mutex::new(None));
    let cached_tree = cache_mutex.lock().ok().and_then(|g| {
        g.as_ref()
            .filter(|(len, ep, root, _)| (*len, *ep, *root) == key)
            .map(|(_, _, _, t)| Arc::clone(t))
    });

    let expected_sp = ledger.pockets.get(address);
    if let Some(tree) = cached_tree {
        let proof = tree.prove(address);
        let consistent = match (&proof, expected_sp) {
            (Some((leaf, _)), Some(sp)) => *leaf == StateLeaf::of_pocket(*address, &sp.state),
            (None, None) => true,
            _ => false,
        };
        if consistent {
            return light_account_proof_reply(tree.root(), proof);
        }
    }

    let leaves = ledger
        .pockets
        .iter()
        .map(|(&addr, sp)| StateLeaf::of_pocket(addr, &sp.state))
        .collect();
    let tree = Arc::new(AuthenticatedStateTree::build(leaves));
    let authenticated_root = tree.root();
    let proof = tree.prove(address);
    if let Ok(mut g) = cache_mutex.lock() {
        *g = Some((key.0, key.1, key.2, tree));
    }
    light_account_proof_reply(authenticated_root, proof)
}

fn light_account_proof_reply(
    authenticated_root: Hash32,
    proof: Option<(StateLeaf, xcr_zk::StateInclusionProof)>,
) -> NodeRpcResponse {
    let (found, leaf, branch) = match proof {
        Some((leaf, branch)) => (true, Some(leaf), branch.to_bytes()),
        None => (false, None, Vec::new()),
    };
    NodeRpcResponse::LightAccountProof {
        found,
        authenticated_root,
        balance: leaf.map_or(Amount::ZERO, |l| l.balance),
        nonce: leaf.map_or(0, |l| l.nonce),
        daily_limit: leaf.map_or(Amount::ZERO, |l| l.daily_limit),
        daily_spent: leaf.map_or(Amount::ZERO, |l| l.daily_spent),
        current_day: leaf.map_or(0, |l| l.current_day),
        inclusion_proof_bytes: branch,
    }
}

/// An `InspectResult` for `address`'s Pocket with its light-client proof, if it has one.
fn pocket_inspect_result(
    ledger: &PersistentLedger,
    address: Address,
    target_hex: String,
    epoch: EpochId,
) -> Option<NodeRpcResponse> {
    let NodeRpcResponse::LightAccountProof {
        found: true,
        authenticated_root,
        balance,
        nonce,
        daily_limit,
        daily_spent,
        current_day,
        inclusion_proof_bytes,
    } = build_light_account_proof(ledger, &address)
    else {
        return None;
    };
    Some(NodeRpcResponse::InspectResult {
        kind: 1,
        target_hex,
        address,
        balance,
        nonce,
        daily_limit,
        daily_spent,
        current_day,
        epoch,
        authenticated_root,
        inclusion_proof_bytes,
    })
}

/// An `InspectResult` that names no Pocket: `kind` 2 for a finalized transaction, 0 for
/// nothing found.
fn bare_inspect_result(
    ledger: &PersistentLedger,
    kind: u8,
    target_hex: String,
    epoch: EpochId,
) -> NodeRpcResponse {
    NodeRpcResponse::InspectResult {
        kind,
        target_hex,
        address: Address::default(),
        balance: Amount::ZERO,
        nonce: 0,
        daily_limit: Amount::ZERO,
        daily_spent: Amount::ZERO,
        current_day: 0,
        epoch,
        authenticated_root: ledger.state_merkle_root(),
        inclusion_proof_bytes: Vec::new(),
    }
}

#[inline]
fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Computes inclusive `[low..=high]` 32-byte range bounds matching any `Hash32`/`Address`
/// whose lowercase 64-char hex encoding starts with `hex_part`.
fn hex_prefix_bounds_32(hex_part: &str) -> Option<([u8; 32], [u8; 32])> {
    let raw = hex_part.as_bytes();
    if raw.is_empty() || raw.len() > 64 {
        return None;
    }
    let mut low = [0x00u8; 32];
    let mut high = [0xffu8; 32];
    let full_bytes = raw.len() / 2;
    for i in 0..full_bytes {
        let hi = decode_hex_nibble(raw[2 * i])?;
        let lo = decode_hex_nibble(raw[2 * i + 1])?;
        let byte = (hi << 4) | lo;
        low[i] = byte;
        high[i] = byte;
    }
    if raw.len() % 2 == 1 {
        let hi = decode_hex_nibble(raw[raw.len() - 1])?;
        low[full_bytes] = hi << 4;
        high[full_bytes] = (hi << 4) | 0x0f;
    }
    Some((low, high))
}

/// Resolves an Explorer/CLI `InspectQuery` (`xcr1_<prefix>` Pocket or `64-hex` `Tx ID`) into a
/// cryptographically verifiable `<256B` Merkle account proof or finalized transaction confirmation.
pub fn handle_inspect_query(
    ledger: &PersistentLedger,
    active_epoch: EpochId,
    raw_query: &str,
) -> NodeRpcResponse {
    if let Some(norm) = xcr_contracts::onchain_names::normalize_xcr_handle(raw_query)
        && let Some(h) = ledger.handles.get(&norm)
        && let Some(result) = pocket_inspect_result(
            ledger,
            h.owner,
            format!("@{}.xcr ({})", h.name, h.owner.short_hex()),
            active_epoch,
        )
    {
        return result;
    }

    let q = raw_query.trim().to_ascii_lowercase();
    let hex_part = q.strip_prefix("xcr1_").unwrap_or(&q);
    if hex_part.len() >= 6
        && let Some((low, high)) = hex_prefix_bounds_32(hex_part)
    {
        if let Some((&found_addr, _)) = ledger
            .pockets
            .range(Address::from_bytes(low)..=Address::from_bytes(high))
            .next()
            && let Some(result) =
                pocket_inspect_result(ledger, found_addr, found_addr.short_hex(), active_epoch)
        {
            return result;
        }

        if !q.starts_with("xcr1_")
            && hex_part.len() >= 12
            && let Some(&tx_id) = ledger
                .finalized_txs
                .range(Hash32::from_bytes(low)..=Hash32::from_bytes(high))
                .next()
        {
            return bare_inspect_result(ledger, 2, tx_id.to_hex(), active_epoch);
        }
    }

    bare_inspect_result(ledger, 0, String::new(), active_epoch)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starting_grant_is_capped_and_zero_on_mainnet() {
        let huge = Amount::from_bits(u64::MAX / 2);
        let cap = Amount::from_credits(MAX_TESTNET_STARTING_GRANT_XCR).unwrap();
        let small = Amount::from_credits(5).unwrap();
        assert_eq!(
            capped_starting_grant(NetworkProfile::Mainnet, huge),
            Amount::ZERO
        );
        assert_eq!(
            capped_starting_grant(NetworkProfile::Mainnet, small),
            Amount::ZERO
        );
        for net in [NetworkProfile::TestnetBeta, NetworkProfile::LocalDevnet] {
            assert_eq!(capped_starting_grant(net, huge), cap);
            assert_eq!(capped_starting_grant(net, small), small);
        }
    }
}
