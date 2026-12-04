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

//! The ledger store: opening and replaying the log, and appending records to it.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{BufReader, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::{fs, io};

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
use crate::wal_codec::{
    MAX_WAL_PAYLOAD_LEN, read_exact_or_torn, record_mac_16, undecodable_wal_frame,
};
use crate::wal_record::{WAL_MAGIC, WalRecord};
use crate::wal_scrub;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StateRootCacheKey {
    pub(crate) latest_epoch: u64,
    pub(crate) circulating_supply_bits: u64,
    pub(crate) total_burned_bits: u64,
    pub(crate) tree_root: Hash32,
}

/// The error an append returns while [`PersistentLedger::check_only`] is running.
#[derive(Debug)]
pub(crate) struct CheckOnlyStop;

impl std::fmt::Display for CheckOnlyStop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the ledger is only being checked: nothing may be appended")
    }
}

impl std::error::Error for CheckOnlyStop {}

/// Whether `error` is an append refused because the ledger was only being checked
/// ([`PersistentLedger::check_only`]).
pub fn is_check_only_stop(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.is::<CheckOnlyStop>())
}

/// The error an append returns when it would lower the balance of a Pocket, or change how a
/// Pocket may spend, and the ledger was told that Pocket is not to be spent from
/// ([`PersistentLedger::allow_spenders`]).
#[derive(Debug)]
pub(crate) struct UndeclaredSpender(Address);

impl std::fmt::Display for UndeclaredSpender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Pocket {} is not among the Pockets this may spend from",
            self.0.short_hex()
        )
    }
}

impl std::error::Error for UndeclaredSpender {}

/// The Pocket an append was refused for because it was not among the Pockets the ledger was
/// allowed to spend from ([`PersistentLedger::allow_spenders`]), if `error` is such a refusal.
pub fn undeclared_spender(error: &io::Error) -> Option<Address> {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<UndeclaredSpender>())
        .map(|refused| refused.0)
}

/// The error an append returns when the record would set the balance of a Pocket the ledger
/// does not hold. Applying such a record would change nothing for that address, so whatever
/// the record meant to pay there would be lost.
#[derive(Debug)]
pub(crate) struct UnknownPocket(Address);

impl std::fmt::Display for UnknownPocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "there is no Pocket {} to set a balance for",
            self.0.short_hex()
        )
    }
}

impl std::error::Error for UnknownPocket {}

/// The address an append was refused for because the record set a balance for it and the
/// ledger holds no Pocket there, if `error` is such a refusal.
pub fn unknown_pocket(error: &io::Error) -> Option<Address> {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<UnknownPocket>())
        .map(|refused| refused.0)
}

/// Which Pockets appended records may spend from, and which they did
/// ([`PersistentLedger::watch_spenders`], [`PersistentLedger::allow_spenders`]).
#[derive(Debug, Default)]
pub(crate) struct SpendGuard {
    /// The only Pockets that may be spent from; `None` lets any be.
    allowed: Option<BTreeSet<Address>>,
    /// The Pockets records spent from, or tried to, since the guard was set.
    spent: BTreeSet<Address>,
}

/// Crash-safe WAL-backed materialized state store for a Credits node.
pub struct PersistentLedger {
    pub(crate) wal_path: PathBuf,
    pub(crate) wal_file: File,
    pub(crate) write_buf: Vec<u8>,
    pub(crate) next_seq: u64,
    pub(crate) unflushed_count: usize,
    /// Set while a caller only wants to know whether an operation would change the ledger
    /// ([`Self::check_only`]): appends are refused, and counted.
    pub(crate) check_only_records: Option<usize>,
    /// The frames of the group being built ([`Self::begin_group`]), not yet written.
    pub(crate) group: Option<Vec<u8>>,
    /// The time last given to [`Self::prune_closed_contracts`].
    pub(crate) pruned_at_unix: u64,
    /// Set while the Pockets that appended records spend from are watched or limited.
    pub(crate) spend_guard: Option<SpendGuard>,
    /// The seal whose operations are being applied ([`WalRecord::OpenSeal`]): the day their
    /// spends are charged to and the epoch they show their owners alive at
    /// (`pocket_spending`). Not part of the state root: every seal sets it before it is used.
    pub(crate) seal_clock: Option<crate::pocket_spending::SealClock>,
    pub(crate) state_tree: RadixMerkleSet,
    pub(crate) cached_state_root: OnceLock<(StateRootCacheKey, Hash32)>,
    pub(crate) pockets_total_bits: u128,
    pub(crate) stealth_utxos_total_bits: u128,
    pub(crate) locked_contracts_total_bits: u128,
    pub(crate) open_script_vaults_count: u32,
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
    pub(crate) finalized_legacy_owners: BTreeSet<Address>,
    /// Addresses with archived pockets not yet revived, each with its nonce floor (`archival`).
    pub(crate) archived_stubs: BTreeMap<Address, ArchivedPocketStub>,
    /// Archive roots that still have pockets to revive, with how many.
    pub(crate) archive_roots: BTreeMap<Hash32, u32>,
    pub(crate) archived_total_bits: u128,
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
    pub limited_key_spends: BTreeMap<Hash32, std::collections::VecDeque<StoredLimitedKeySpend>>,
    pub spent_nullifiers: BTreeSet<Hash32>,
    pub finalized_txs: BTreeSet<Hash32>,
}

impl PersistentLedger {
    /// Opens or creates a WAL file at `wal_path`, replaying all verified frames and automatically
    /// truncating any trailing torn write at EOF.
    ///
    /// # Errors
    ///
    /// Besides I/O errors and a bad header, this returns [`io::ErrorKind::InvalidData`] when a
    /// frame's MAC verifies but this build cannot decode it: either its tag is unknown (the WAL
    /// was written by a newer version of Credits) or its payload does not parse. Such a frame was
    /// written whole, so the file is left exactly as it is rather than truncated.
    pub fn open(wal_path: impl AsRef<Path>) -> io::Result<Self> {
        let wal_path = wal_path.as_ref().to_path_buf();
        if let Some(parent) = wal_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        if wal_path.exists() {
            let _ = wal_scrub::verify_and_heal_wal_file(&wal_path);
        }

        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&wal_path)?;

        let file_len = file.metadata()?.len();
        file.seek(SeekFrom::Start(0))?;

        let mut ledger = Self {
            wal_path,
            wal_file: file,
            write_buf: Vec::with_capacity(512),
            next_seq: 1,
            unflushed_count: 0,
            check_only_records: None,
            group: None,
            pruned_at_unix: 0,
            spend_guard: None,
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
        };

        if file_len == 0 {
            ledger.wal_file.write_all(&WAL_MAGIC)?;
            ledger.wal_file.sync_data()?;
            // A new log's folder entry must reach the disk too, or a power cut can lose the
            // whole file along with every record later synced into it.
            xcr_durable_fs::sync_parent_dir(&ledger.wal_path)?;
            return Ok(ledger);
        }

        if file_len < WAL_MAGIC.len() as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid XCRWAL01 header magic",
            ));
        }

        let mut valid_offset = 8u64;
        {
            let mut replay_file = ledger.wal_file.try_clone()?;
            replay_file.seek(SeekFrom::Start(0))?;
            let mut reader = BufReader::with_capacity(64 * 1024, &mut replay_file);
            let mut magic = [0u8; 8];
            if !read_exact_or_torn(&mut reader, &mut magic)? || magic != WAL_MAGIC {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid XCRWAL01 header magic",
                ));
            }

            let mut hdr = [0u8; 13];
            let mut mac = [0u8; 16];
            let mut payload_buf: Vec<u8> = Vec::with_capacity(512);

            while valid_offset < file_len {
                // Frame header: 8B seq + 4B len + 1B tag = 13B, plus payload, plus 16B MAC.
                if valid_offset.saturating_add(29) > file_len {
                    break; // Torn trailing frame header -> truncate cleanly
                }
                if !read_exact_or_torn(&mut reader, &mut hdr)? {
                    break;
                }
                let seq = u64::from_le_bytes(hdr[0..8].try_into().unwrap());
                let payload_len = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as usize;
                let tag = hdr[12];
                if payload_len > MAX_WAL_PAYLOAD_LEN {
                    break; // Untrusted / corrupted length -> truncate cleanly
                }
                let frame_len = 13u64 + (payload_len as u64) + 16u64;
                if valid_offset.saturating_add(frame_len) > file_len {
                    break; // Torn trailing payload -> truncate cleanly
                }
                payload_buf.resize(payload_len, 0);
                if !read_exact_or_torn(&mut reader, &mut payload_buf)? {
                    break;
                }
                if !read_exact_or_torn(&mut reader, &mut mac)? {
                    break;
                }
                if mac != record_mac_16(seq, tag, &payload_buf) {
                    break; // Corrupted trailing write -> truncate cleanly
                }
                // The MAC verifies, so this frame was written whole: it is not a torn tail and
                // must never be cut off. A record this build cannot read stops the node instead.
                let Some(record) = WalRecord::decode(tag, &payload_buf) else {
                    return Err(undecodable_wal_frame(
                        &ledger.wal_path,
                        valid_offset,
                        seq,
                        tag,
                    ));
                };
                // A record that would create money in the shielded pool stops the node: the
                // WAL is damaged or was written by a faulty build (E18).
                ledger.check_pq_pool_record(&record).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "WAL {} record seq {seq} (byte offset {valid_offset}): {e}; the file \
                             has been left untouched",
                            ledger.wal_path.display()
                        ),
                    )
                })?;
                ledger.apply_in_memory(record, false);
                ledger.next_seq = seq + 1;
                valid_offset += frame_len;
            }
        }

        ledger.recompute_state_tree();

        if valid_offset < file_len {
            ledger.wal_file.set_len(valid_offset)?;
        }
        ledger.wal_file.seek(SeekFrom::End(0))?;
        ledger.wal_file.sync_data()?;
        Ok(ledger)
    }

    /// Runs `operation` against the ledger without letting it change anything. The first
    /// record the operation tries to append stops it: the append fails with an error that
    /// [`is_check_only_stop`] recognises, which the operation is expected to pass up. Returns
    /// what the operation returned and whether it tried to append.
    ///
    /// Stopping at the first append matters: an operation that carried on would read the
    /// ledger back expecting to find what it had just written.
    pub fn check_only<T>(&mut self, operation: impl FnOnce(&mut Self) -> T) -> (T, bool) {
        let outer = self.check_only_records.replace(0);
        let out = operation(self);
        let stopped = self.check_only_records.take().unwrap_or(0);
        self.check_only_records = outer.map(|n| n + stopped);
        (out, stopped > 0)
    }

    /// Refuses an append while [`Self::check_only`] is running.
    pub(crate) fn stop_if_check_only(&mut self) -> io::Result<()> {
        match self.check_only_records.as_mut() {
            Some(stopped) => {
                *stopped += 1;
                Err(io::Error::other(CheckOnlyStop))
            }
            None => Ok(()),
        }
    }

    /// From now until [`Self::end_spend_guard`], notes every Pocket an appended record spends
    /// from. Used with [`Self::check_only`] to learn which Pockets an operation would spend
    /// from without running it.
    pub fn watch_spenders(&mut self) {
        self.spend_guard = Some(SpendGuard::default());
    }

    /// From now until [`Self::end_spend_guard`], refuses any record that spends from a Pocket
    /// outside `allowed`, with an error [`undeclared_spender`] recognises. Nothing of a refused
    /// record is applied.
    ///
    /// A node sets this while it runs the operations of a seal, to the Pockets the seal
    /// reserves. Those Pockets stand exactly alike on every node when the seal runs; any other
    /// Pocket may have an instant payment on its way that some nodes have applied and others
    /// have not, so an operation that took money from it would succeed on one node and fail on
    /// another. Refusing it everywhere keeps every node the same.
    pub fn allow_spenders(&mut self, allowed: BTreeSet<Address>) {
        self.spend_guard = Some(SpendGuard {
            allowed: Some(allowed),
            spent: BTreeSet::new(),
        });
    }

    /// Stops watching or limiting spenders and returns the Pockets that were spent from, or
    /// that a refused record tried to spend from, since the guard was set.
    pub fn end_spend_guard(&mut self) -> BTreeSet<Address> {
        self.spend_guard
            .take()
            .map(|guard| guard.spent)
            .unwrap_or_default()
    }

    /// The number of records appended to this ledger since it was created.
    pub fn record_count(&self) -> u64 {
        self.next_seq
    }

    /// The Pockets `record` spends from: those whose balance it lowers, and one it replaces
    /// with anything but the same Pocket holding more.
    pub(crate) fn spenders_of(&self, record: &WalRecord) -> Vec<Address> {
        let mut out: Vec<Address> = record
            .pocket_updates()
            .iter()
            .filter(|(address, new_balance)| {
                self.pockets
                    .get(address)
                    .is_some_and(|held| *new_balance < held.state.balance)
            })
            .map(|(address, _)| *address)
            .collect();
        if let WalRecord::UpsertPocket {
            address,
            public_key,
            state,
        } = record
            && let Some(held) = self.pockets.get(address)
        {
            let only_credited = *public_key == held.public_key
                && state.balance >= held.state.balance
                && state.nonce == held.state.nonce
                && state.daily_spent == held.state.daily_spent
                && state.daily_limit == held.state.daily_limit
                && state.current_day == held.state.current_day
                && state.aux_commitment == held.state.aux_commitment;
            if !only_credited {
                out.push(*address);
            }
        }
        out
    }

    /// Refuses `record` if it sets the balance of a Pocket this ledger does not hold. A record
    /// read back from the WAL is not checked: it was checked when it was appended.
    fn refuse_unknown_pockets(&self, record: &WalRecord) -> io::Result<()> {
        match record
            .pocket_updates()
            .iter()
            .find(|(address, _)| !self.pockets.contains_key(address))
        {
            Some((address, _)) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                UnknownPocket(*address),
            )),
            None => Ok(()),
        }
    }

    /// Applies the spend guard to `record` before it is appended.
    fn guard_spending(&mut self, record: &WalRecord) -> io::Result<()> {
        if self.spend_guard.is_none() {
            return Ok(());
        }
        let spenders = self.spenders_of(record);
        let Some(guard) = self.spend_guard.as_mut() else {
            return Ok(());
        };
        let refused = spenders.iter().copied().find(|address| {
            guard
                .allowed
                .as_ref()
                .is_some_and(|allowed| !allowed.contains(address))
        });
        guard.spent.extend(spenders);
        match refused {
            Some(address) => Err(io::Error::other(UndeclaredSpender(address))),
            None => Ok(()),
        }
    }

    /// Starts a group: until [`Self::commit_group`], appended records change the ledger in
    /// memory at once but are written to the WAL together, in one write and one `fsync`. A
    /// node applies a seal this way (the operations it runs, what falls due, the payouts), so
    /// a seal costs one `fsync` however much it does, and a node that stops part-way through
    /// has written none of it.
    pub fn begin_group(&mut self) {
        debug_assert!(self.group.is_none(), "a group is already open");
        self.group.get_or_insert_with(Vec::new);
    }

    /// Writes the open group's records to the WAL and waits for them to reach the disk.
    pub fn commit_group(&mut self) -> io::Result<()> {
        let Some(frames) = self.group.take() else {
            return Ok(());
        };
        if frames.is_empty() {
            return Ok(());
        }
        self.wal_file.write_all(&frames)?;
        self.wal_file.sync_data()?;
        self.unflushed_count = 0;
        Ok(())
    }

    /// Encodes `record`'s frame where it will be written from: the open group if there is one,
    /// otherwise the (cleared) write buffer. Returns its sequence number and whether it went to
    /// a group. A record that could not be read back is refused here, before it has changed
    /// anything (`WalRecord::encode_frame_into`).
    fn stage_frame(&mut self, record: &WalRecord) -> io::Result<(u64, bool)> {
        let seq = self.next_seq;
        match self.group.as_mut() {
            Some(frames) => record.encode_frame_into(seq, frames).map(|()| (seq, true)),
            None => {
                self.write_buf.clear();
                record
                    .encode_frame_into(seq, &mut self.write_buf)
                    .map(|()| (seq, false))
            }
        }
    }

    /// Appends `record` to the WAL, waits for it to reach the disk (`fsync`), and updates the
    /// materialized state.
    pub fn append(&mut self, record: WalRecord) -> io::Result<u64> {
        self.refuse_unknown_pockets(&record)?;
        self.check_pq_pool_record(&record)?;
        self.guard_spending(&record)?;
        self.refuse_over_daily_limit(&record)?;
        self.stop_if_check_only()?;
        let (seq, grouped) = self.stage_frame(&record)?;
        if !grouped {
            self.wal_file.write_all(&self.write_buf)?;
            self.wal_file.sync_data()?;
            self.unflushed_count = 0;
        }
        self.apply_in_memory(record, true);
        self.next_seq += 1;
        Ok(seq)
    }

    /// Appends `record` to the OS kernel WAL buffer (`~5 us`) and updates materialized state
    /// immediately; pair with periodic `flush_wal()` for high-throughput group-commit `fsync`.
    pub fn append_nosync(&mut self, record: WalRecord) -> io::Result<u64> {
        self.refuse_unknown_pockets(&record)?;
        self.check_pq_pool_record(&record)?;
        self.guard_spending(&record)?;
        self.refuse_over_daily_limit(&record)?;
        self.stop_if_check_only()?;
        let (seq, grouped) = self.stage_frame(&record)?;
        if !grouped {
            self.wal_file.write_all(&self.write_buf)?;
            self.unflushed_count += 1;
        }
        self.apply_in_memory(record, true);
        self.next_seq += 1;
        Ok(seq)
    }

    /// Issues a single hardware `sync_data()` (`fsync`) if any group-commit records are buffered.
    pub fn flush_wal(&mut self) -> io::Result<()> {
        if self.unflushed_count > 0 {
            self.wal_file.sync_data()?;
            self.unflushed_count = 0;
        }
        Ok(())
    }

    /// Appends a batch of WAL records in a single buffered write + single `sync_data()` (`fsync`).
    /// All of the batch is written or none of it: every frame is encoded, and so checked, before
    /// the first one is written or applied.
    pub fn append_batch(&mut self, records: Vec<WalRecord>) -> io::Result<()> {
        if records.is_empty() {
            return Ok(());
        }
        let mut opened: BTreeSet<Address> = BTreeSet::new();
        for rec in &records {
            if let Some((address, _)) = rec.pocket_updates().iter().find(|(address, _)| {
                !self.pockets.contains_key(address) && !opened.contains(address)
            }) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    UnknownPocket(*address),
                ));
            }
            if let WalRecord::UpsertPocket { address, .. } = rec {
                opened.insert(*address);
            }
            self.refuse_over_daily_limit(rec)?;
        }
        self.stop_if_check_only()?;
        self.write_buf.clear();
        let total_hint: usize = records.iter().map(|r| 29 + r.payload_size_hint()).sum();
        self.write_buf.reserve(total_hint);
        let mut seq = self.next_seq;
        for rec in &records {
            rec.encode_frame_into(seq, &mut self.write_buf)?;
            seq += 1;
        }
        match self.group.as_mut() {
            Some(frames) => frames.extend_from_slice(&self.write_buf),
            None => {
                self.wal_file.write_all(&self.write_buf)?;
                self.wal_file.sync_data()?;
                self.unflushed_count = 0;
            }
        }
        for rec in records {
            self.apply_in_memory(rec, true);
        }
        self.next_seq = seq;
        Ok(())
    }
}
