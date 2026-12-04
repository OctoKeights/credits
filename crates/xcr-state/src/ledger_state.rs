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

//! The ledger state every node holds, and builds only by applying records.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::OnceLock;

use xcr_crypto::{HybridKeyBundle, PublicKey};
use xcr_types::{Address, Amount, EpochId, Hash32, VaultState};

use crate::archival::ArchivedPocketStub;
use crate::cancel_copilots::StoredCopilot;
use crate::cancellable_sends::StoredCancellableSend;
use crate::guardian_and_family::{
    StoredGuardianKey, StoredLimitedKeyLimits, StoredLimitedKeySpend,
};
use crate::legacy_splits::StoredLegacyState;
use crate::offline_allowances::StoredOfflineAllowance;
use crate::radix_merkle::RadixMerkleSet;
use crate::records::{
    StoredDeed, StoredDepositFilter, StoredDrop, StoredEndorsement, StoredGroupPledge,
    StoredHeldPayment, StoredHtlc, StoredLiquidityPool, StoredOnchainHandle, StoredOrder,
    StoredPayChannel, StoredPocket, StoredPoll, StoredScriptVault, StoredSessionState, StoredToken,
};
use crate::state_root::StateRootCacheKey;

/// Everything a node holds about the ledger: every account and contract, the totals, and the
/// state tree behind its root. Records change it only through [`LedgerState::apply_in_memory`],
/// so every node that applies the same records holds the same state.
pub struct LedgerState {
    /// The seal whose operations are being applied ([`WalRecord::OpenSeal`]): the day their
    /// spends are charged to and the epoch they show their owners alive at
    /// (`pocket_spending`). Not part of the state root: every seal sets it before it is used.
    pub seal_clock: Option<crate::pocket_spending::SealClock>,
    pub state_tree: RadixMerkleSet,
    pub cached_state_root: OnceLock<(StateRootCacheKey, Hash32)>,
    pub pockets_total_bits: u128,
    pub stealth_utxos_total_bits: u128,
    pub locked_contracts_total_bits: u128,
    pub open_script_vaults_count: u32,
    pub max_order_seq: u64,
    pub latest_epoch: EpochId,
    pub circulating_supply: Amount,
    pub total_burned: Amount,
    pub pockets: BTreeMap<Address, StoredPocket>,
    /// Published hybrid key bundles (D4), keyed by account. Each one hashes to the commitment in
    /// that account's `PublicKey`, so the state root already covers it.
    pub key_bundles: BTreeMap<Address, HybridKeyBundle>,
    pub stealth_utxos: BTreeMap<Address, Amount>,
    pub miner_balances: BTreeMap<Address, Amount>,
    pub vaults: BTreeMap<Address, VaultState>,
    pub htlcs: BTreeMap<Hash32, StoredHtlc>,
    pub pay_channels: BTreeMap<Hash32, StoredPayChannel>,
    pub script_vaults: BTreeMap<Hash32, StoredScriptVault>,
    pub session_states: BTreeMap<Hash32, StoredSessionState>,
    pub tokens: BTreeMap<Hash32, StoredToken>,
    pub asset_balances: BTreeMap<(Address, Hash32), u64>,
    pub group_pledges: BTreeMap<Hash32, StoredGroupPledge>,
    pub book_orders: BTreeMap<Hash32, StoredOrder>,
    pub handles: BTreeMap<String, StoredOnchainHandle>,
    pub lane_nonces: BTreeMap<(Address, u32), u64>,
    pub deeds: BTreeMap<Hash32, StoredDeed>,
    pub endorsements: BTreeMap<Hash32, StoredEndorsement>,
    pub polls: BTreeMap<Hash32, StoredPoll>,
    pub poll_delegations: BTreeMap<Address, Address>,
    pub deposit_filters: BTreeMap<Address, StoredDepositFilter>,
    /// Quantum-safe pool: encoded encrypted notes in tree order.
    pub pq_pool_notes: Vec<Vec<u8>>,
    /// Every note-tree root the pool has had (valid spend anchors).
    pub pq_pool_roots: BTreeSet<Hash32>,
    /// Total value held by the quantum-safe pool (the turnstile).
    pub pq_pool_balance: Amount,
    /// The note tree's current frontier (encoded `xcr_stark::pool::NoteFrontier`).
    pub pq_pool_frontier: Vec<u8>,
    /// The pool fast path's anchors and frozen nullifiers (`docs/CONSENSUS_PONC.md` §4.3.1).
    pub pq_pool_fast: crate::PqPoolFastState,
    /// The upgrade-signalling tally (`docs/UPGRADES.md` §3). Empty until a window begins.
    pub signal_tally: crate::SignalTallyState,
    pub liquidity_pools: BTreeMap<Hash32, StoredLiquidityPool>,
    pub amm_lp_shares: BTreeMap<(Address, Hash32), u64>,
    pub price_feeds: BTreeMap<String, BTreeMap<Address, (u64, u64)>>,
    pub free_transfers_used_today: BTreeMap<(Address, u64), u8>,
    pub held_payments: BTreeMap<Hash32, StoredHeldPayment>,
    pub drops: BTreeMap<Hash32, StoredDrop>,
    /// Offline allowances, open and recently closed (`offline_allowances`).
    pub offline_allowances: BTreeMap<Hash32, StoredOfflineAllowance>,
    /// Cancellable sends: pending ones, and closed ones until they are pruned.
    pub cancellable_sends: BTreeMap<Hash32, StoredCancellableSend>,
    /// Milestone pledges, by id (`milestone_pledges`).
    pub milestone_pledges: BTreeMap<Hash32, crate::milestone_pledges::StoredMilestonePledge>,
    /// Registered co-pilots for cancellable sends, by owner (`cancel_copilots`).
    pub cancel_copilots: BTreeMap<Address, StoredCopilot>,
    /// Protocol-native Heartbeat Legacy Split states, keyed by owner account.
    pub legacy_states: BTreeMap<Address, StoredLegacyState>,
    /// Key records of accounts that changed their key or registered an escape key
    /// (`key_records`). Committed through each Pocket's `aux_commitment`; kept when a Pocket is
    /// archived.
    pub key_records: BTreeMap<Address, xcr_contracts::key_rotation::KeyRecord>,
    /// The release handover: the measurement and, once they retired, the epoch the release
    /// keys retired at (`release_handover`).
    pub release_handover: crate::release_handover::ReleaseHandoverState,
    pub finalized_legacy_owners: BTreeSet<Address>,
    /// Heirs' claim windows of distributed estates, keyed by the deceased owner
    /// (`legacy_splits::CascadingEstateEscrow`).
    pub estate_escrows: BTreeMap<Address, crate::legacy_splits::CascadingEstateEscrow>,
    /// Addresses with archived pockets not yet revived, each with its nonce floor (`archival`).
    pub archived_stubs: BTreeMap<Address, ArchivedPocketStub>,
    /// Archive roots that still have pockets to revive, with how many.
    pub archive_roots: BTreeMap<Hash32, u32>,
    pub archived_total_bits: u128,
    /// Restricted keys in force, by `(owner, delegate)`: the key, its role and the id of the
    /// bind that put it in force (its bind generation, which every use signs).
    pub role_proxies: BTreeMap<(Address, Address), (PublicKey, u8, Hash32)>,
    /// The limits and daily usage of each trade-only restricted key, by `(owner, delegate)`
    /// (`trade_keys`).
    pub trade_keys: BTreeMap<(Address, Address), crate::trade_keys::StoredTradeKey>,
    /// Registered vault guardian keys, by account (`guardian_and_family`).
    pub guardian_keys: BTreeMap<Address, StoredGuardianKey>,
    /// Owners' changes to limited keys' caps and end dates, by key.
    pub limited_key_limits: BTreeMap<Hash32, StoredLimitedKeyLimits>,
    /// Each limited key's latest payments, newest first (a query index, not state).
    pub limited_key_spends: BTreeMap<Hash32, VecDeque<StoredLimitedKeySpend>>,
    pub spent_nullifiers: BTreeSet<Hash32>,
    pub finalized_txs: BTreeSet<Hash32>,
}

impl LedgerState {
    /// An empty ledger.
    pub fn new() -> Self {
        Self {
            seal_clock: None,
            state_tree: RadixMerkleSet::new(),
            cached_state_root: OnceLock::new(),
            pockets_total_bits: 0,
            stealth_utxos_total_bits: 0,
            locked_contracts_total_bits: 0,
            open_script_vaults_count: 0,
            max_order_seq: 0,
            latest_epoch: EpochId(0),
            circulating_supply: Amount::ZERO,
            total_burned: Amount::ZERO,
            pockets: BTreeMap::new(),
            key_bundles: BTreeMap::new(),
            stealth_utxos: BTreeMap::new(),
            miner_balances: BTreeMap::new(),
            vaults: BTreeMap::new(),
            htlcs: BTreeMap::new(),
            pay_channels: BTreeMap::new(),
            script_vaults: BTreeMap::new(),
            session_states: BTreeMap::new(),
            tokens: BTreeMap::new(),
            asset_balances: BTreeMap::new(),
            group_pledges: BTreeMap::new(),
            book_orders: BTreeMap::new(),
            handles: BTreeMap::new(),
            lane_nonces: BTreeMap::new(),
            deeds: BTreeMap::new(),
            endorsements: BTreeMap::new(),
            polls: BTreeMap::new(),
            poll_delegations: BTreeMap::new(),
            deposit_filters: BTreeMap::new(),
            pq_pool_notes: Vec::new(),
            pq_pool_roots: BTreeSet::new(),
            pq_pool_balance: Amount::ZERO,
            pq_pool_frontier: Vec::new(),
            pq_pool_fast: crate::PqPoolFastState::default(),
            signal_tally: crate::SignalTallyState::default(),
            liquidity_pools: BTreeMap::new(),
            amm_lp_shares: BTreeMap::new(),
            price_feeds: BTreeMap::new(),
            free_transfers_used_today: BTreeMap::new(),
            held_payments: BTreeMap::new(),
            drops: BTreeMap::new(),
            offline_allowances: BTreeMap::new(),
            cancellable_sends: BTreeMap::new(),
            milestone_pledges: BTreeMap::new(),
            cancel_copilots: BTreeMap::new(),
            legacy_states: BTreeMap::new(),
            key_records: BTreeMap::new(),
            estate_escrows: BTreeMap::new(),
            release_handover: Default::default(),
            finalized_legacy_owners: BTreeSet::new(),
            archived_stubs: BTreeMap::new(),
            archive_roots: BTreeMap::new(),
            archived_total_bits: 0,
            role_proxies: BTreeMap::new(),
            trade_keys: BTreeMap::new(),
            guardian_keys: BTreeMap::new(),
            limited_key_limits: BTreeMap::new(),
            limited_key_spends: BTreeMap::new(),
            spent_nullifiers: BTreeSet::new(),
            finalized_txs: BTreeSet::new(),
        }
    }
}

impl Default for LedgerState {
    fn default() -> Self {
        Self::new()
    }
}
