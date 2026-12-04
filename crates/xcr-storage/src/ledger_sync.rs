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

//! Importing state from peers, pruning closed contracts, snapshots and checkpoint
//! compaction.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io;
use std::io::{BufWriter, Seek, SeekFrom, Write};
use std::path::Path;

use xcr_crypto::{HybridKeyBundle, domain_hash};
use xcr_types::{Address, Amount, EpochId, Hash32};

use crate::ledger::PersistentLedger;
use crate::ledger_queries::key_bundle_matches;
use crate::records::{StoredOrder, StoredPocket};
use crate::wal_codec::write_buffered_frame;
use crate::wal_record::{MAX_NULLIFIERS_PER_RECORD, WAL_MAGIC, WalRecord};
use crate::wal_scrub;

impl PersistentLedger {
    /// Atomically imports a verified catch-up snapshot streamed via `<1,200B` WAN sync chunks and
    /// persists it to `XCRWAL01` with a single `sync_all()`.
    #[allow(clippy::too_many_arguments)]
    pub fn import_synced_state(
        &mut self,
        latest_epoch: EpochId,
        circulating_supply: Amount,
        total_burned: Amount,
        pockets: BTreeMap<Address, StoredPocket>,
        stealth_utxos: BTreeMap<Address, Amount>,
        spent_nullifiers: BTreeSet<Hash32>,
        finalized_txs: BTreeSet<Hash32>,
    ) -> io::Result<()> {
        // Keep only key bundles that still match an imported account, and re-record them in the
        // rewritten WAL so they survive a restart.
        let retained_bundles: BTreeMap<Address, HybridKeyBundle> = self
            .key_bundles
            .iter()
            .filter(|(addr, bundle)| {
                pockets
                    .get(addr)
                    .is_some_and(|p| key_bundle_matches(&p.public_key, bundle))
            })
            .map(|(&addr, bundle)| (addr, bundle.clone()))
            .collect();
        let tmp_path = self.wal_path.with_extension("wal.sync.tmp");
        {
            let mut tmp = BufWriter::with_capacity(64 * 1024, File::create(&tmp_path)?);
            tmp.write_all(&WAL_MAGIC)?;
            let mut seq = 1u64;

            let minted_total = circulating_supply
                .checked_add(total_burned)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "synced circulating_supply + total_burned overflows Amount",
                    )
                })?;
            let epoch_rec = WalRecord::RecordEpochSettlement {
                epoch: latest_epoch,
                minted_emission: minted_total,
                worker_fees: Amount::ZERO,
                burned_fees: total_burned,
                payouts: Vec::new(),
            };
            write_buffered_frame(&mut tmp, &mut self.write_buf, seq, &epoch_rec)?;
            seq += 1;

            for (&address, stored) in &pockets {
                let rec = WalRecord::UpsertPocket {
                    address,
                    public_key: stored.public_key,
                    state: stored.state.clone(),
                };
                write_buffered_frame(&mut tmp, &mut self.write_buf, seq, &rec)?;
                seq += 1;
            }
            for (&address, bundle) in &retained_bundles {
                let rec = WalRecord::PublishKeyBundle {
                    address,
                    bundle: bundle.clone(),
                };
                write_buffered_frame(&mut tmp, &mut self.write_buf, seq, &rec)?;
                seq += 1;
            }

            let mut null_iter = spent_nullifiers.iter().copied();
            let mut tx_iter = finalized_txs.iter().copied();
            for (&recipient_stealth, &stealth_amount) in &stealth_utxos {
                let tx_id = tx_iter.next().unwrap_or_else(|| {
                    domain_hash("XCR.SYNC.UTXO_TX.V1", &[recipient_stealth.as_bytes()])
                });
                let rec = WalRecord::RecordFastFinality {
                    tx_id,
                    sender: Address::from_bytes([0u8; 32]),
                    new_nonce: 0,
                    new_balance: Amount::ZERO,
                    new_daily_spent: Amount::ZERO,
                    day_index: 0,
                    recipient_stealth,
                    stealth_amount,
                    fee_worker: Amount::ZERO,
                    fee_burned: Amount::ZERO,
                    nullifier: null_iter.next(),
                    epoch: xcr_types::EpochId(0),
                };
                write_buffered_frame(&mut tmp, &mut self.write_buf, seq, &rec)?;
                seq += 1;
            }
            for tx_id in tx_iter {
                let rec = WalRecord::RecordFastFinality {
                    tx_id,
                    sender: Address::from_bytes([0u8; 32]),
                    new_nonce: 0,
                    new_balance: Amount::ZERO,
                    new_daily_spent: Amount::ZERO,
                    day_index: 0,
                    recipient_stealth: Address::from_bytes([0u8; 32]),
                    stealth_amount: Amount::ZERO,
                    fee_worker: Amount::ZERO,
                    fee_burned: Amount::ZERO,
                    nullifier: null_iter.next(),
                    epoch: xcr_types::EpochId(0),
                };
                write_buffered_frame(&mut tmp, &mut self.write_buf, seq, &rec)?;
                seq += 1;
            }
            // Nullifiers left over once every payment record carries one (private-pool spends
            // and other contract nullifiers have no payment record of their own).
            let leftover: Vec<Hash32> = null_iter.collect();
            for chunk in leftover.chunks(MAX_NULLIFIERS_PER_RECORD) {
                let rec = WalRecord::RecordSpentNullifiers {
                    nullifiers: chunk.to_vec(),
                };
                write_buffered_frame(&mut tmp, &mut self.write_buf, seq, &rec)?;
                seq += 1;
            }
            tmp.flush()?;
            tmp.into_inner().map_err(|e| e.into_error())?.sync_all()?;
            self.next_seq = seq;
        }
        xcr_durable_fs::rename_durably(&tmp_path, &self.wal_path)?;
        // Reload from the file just written, so memory holds exactly what the log holds. The
        // rewritten log has no reward tallies or contract records (the caller appends the
        // peer's), and keeping the old in-memory copies let them drift from the disk: a joiner
        // that synced twice counted its tallies twice in memory and lost them on restart.
        let wal_path = self.wal_path.clone();
        *self = Self::open(wal_path)?;
        debug_assert_eq!(self.latest_epoch, latest_epoch);
        debug_assert_eq!(self.circulating_supply, circulating_supply);
        Ok(())
    }

    /// Atomically and durably replaces this ledger's WAL with a pre-verified staging WAL
    /// (`staged_path`) and reloads in-memory state from it. The staged file is `fsync`ed before
    /// the rename and its folder after it, whatever the caller already synced.
    pub fn adopt_staged_wal(&mut self, staged_path: &Path) -> io::Result<()> {
        OpenOptions::new()
            .write(true)
            .open(staged_path)?
            .sync_all()?;
        xcr_durable_fs::rename_durably(staged_path, &self.wal_path)?;
        // The pending file belongs to the log just replaced. Left in place, the next open
        // would read it as this log's unfinished group.
        let _ = std::fs::remove_file(crate::ledger::group_pending_path(&self.wal_path));
        let wal_path = self.wal_path.clone();
        *self = Self::open(wal_path)?;
        Ok(())
    }

    /// Evicts settled/expired contract records (`closed orders`, `closed PayChans`, `spent
    /// ScriptVaults`, `finalized GroupPledges`, `0-unit AssetBalances`, and `settled HTLCs` past
    /// `htlc_preimage_grace_secs`) from hot RAM while preserving the exact 256-bit
    /// `state_merkle_root()` so validator memory remains strictly `O(currently open contracts)`.
    pub fn prune_closed_contracts(
        &mut self,
        now_unix: u64,
        htlc_preimage_grace_secs: u64,
    ) -> usize {
        self.pruned_at_unix = self.pruned_at_unix.max(now_unix);
        let mut evicted = 0usize;

        let before = self.htlcs.len();
        self.htlcs.retain(|_, h| {
            h.status == 0 || now_unix < h.expiry_unix.saturating_add(htlc_preimage_grace_secs)
        });
        evicted += before - self.htlcs.len();

        let before = self.pay_channels.len();
        // A closed channel or pledge stays a month past its end date: wallets can still show
        // how it ended, and its id cannot be opened again in that time.
        const CLOSED_KEPT_SECS: u64 = 30 * 86_400;
        self.pay_channels.retain(|_, ch| {
            !ch.closed || now_unix < ch.expiry_unix.saturating_add(CLOSED_KEPT_SECS)
        });
        evicted += before - self.pay_channels.len();

        let before = self.script_vaults.len();
        self.script_vaults.retain(|_, sv| !sv.spent);
        evicted += before - self.script_vaults.len();

        let before = self.asset_balances.len();
        self.asset_balances.retain(|_, &mut u| u > 0);
        evicted += before - self.asset_balances.len();

        let before = self.group_pledges.len();
        self.group_pledges.retain(|_, c| {
            c.status == 0 || now_unix < c.deadline_unix.saturating_add(CLOSED_KEPT_SECS)
        });
        evicted += before - self.group_pledges.len();
        evicted += self.prune_milestone_pledges(now_unix, CLOSED_KEPT_SECS);

        let before = self.book_orders.len();
        let mut pruned_dex_escrow = 0u128;
        self.book_orders.retain(|_, o| {
            let keep = !o.closed && o.remaining_units > 0;
            if !keep && !o.closed {
                pruned_dex_escrow += o.escrowed_xcr.bits() as u128;
            }
            keep
        });
        self.locked_contracts_total_bits -= pruned_dex_escrow;
        let dex_evicted = before - self.book_orders.len();
        if dex_evicted > 0 {
            self.max_order_seq = self
                .book_orders
                .values()
                .map(|o| o.seq_priority)
                .max()
                .unwrap_or(0);
        }
        evicted += dex_evicted;

        let before = self.amm_lp_shares.len();
        self.amm_lp_shares.retain(|_, &mut s| s > 0);
        evicted += before - self.amm_lp_shares.len();

        let cur_day = now_unix / 86_400;
        let before = self.free_transfers_used_today.len();
        self.free_transfers_used_today
            .retain(|&(_, day), _| day >= cur_day);
        evicted += before - self.free_transfers_used_today.len();

        let before = self.held_payments.len();
        self.held_payments.retain(|_, c| !c.closed);
        evicted += before - self.held_payments.len();

        let before = self.drops.len();
        self.drops.retain(|_, rp| rp.remaining_claims > 0);
        evicted += before - self.drops.len();

        // Closed allowances stay a month for wallets checking on their payments.
        evicted += self.prune_offline_allowances(now_unix, 30 * 86_400);
        let before = self.cancellable_sends.len();
        self.cancellable_sends.retain(|_, s| s.is_pending());
        evicted += before - self.cancellable_sends.len();

        evicted
    }

    /// Atomically compacts the WAL into a minimal lossless checkpoint snapshot (`<wal>.tmp` -> rename)
    /// preserving the exact 256-bit `state_merkle_root()`, stealth UTXO set, nullifier set, and
    /// active open contracts while discarding all historical closed/settled contract frames.
    /// Every contract's state as WAL records (vaults, HTLCs, payment channels, script vaults,
    /// and, anchored to the already-spent transaction id `anchor`, sessions, assets, group_pledges,
    /// order book, handles, lanes, deeds, polls, the shielded pool, liquidity pools, prices, held payments
    /// and proxies). Applying them to a ledger that already has the accounts and nullifiers
    /// rebuilds the contract state exactly. WAL compaction writes them, and catch-up sync sends
    /// them to late-joining peers, so the two can't drift apart.
    pub fn contract_snapshot_records(&self, anchor: Option<Hash32>) -> Vec<WalRecord> {
        let mut out = Vec::new();
        for (&owner, vault) in &self.vaults {
            if vault.pending.is_empty() && vault.next_withdrawal_id == 1 {
                out.push(WalRecord::UpsertVault {
                    owner,
                    timelock_ms: vault.timelock_ms,
                    balance: vault.balance,
                    guardian_threshold: vault.guardian_threshold,
                    pq_guardian_root: vault.pq_guardian_root,
                });
            } else {
                out.push(WalRecord::UpsertVaultState {
                    tx_id: None,
                    owner,
                    vault: vault.clone(),
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                });
            }
        }
        for htlc in self.htlcs.values() {
            let rec = WalRecord::UpsertHtlc {
                htlc: htlc.clone(),
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            };
            out.push(rec);
        }
        for ch in self.pay_channels.values().filter(|c| !c.closed) {
            let rec = WalRecord::UpsertPayChan {
                channel: ch.clone(),
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            };
            out.push(rec);
        }
        for sv in self.script_vaults.values().filter(|v| !v.spent) {
            let rec = WalRecord::UpsertScriptVault {
                vault: sv.clone(),
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            };
            out.push(rec);
        }
        // The pool fast path's anchors and frozen nullifiers name no transaction, so they go
        // whether or not the snapshot has one to anchor the other records to.
        if !self.pq_pool_fast.is_empty() {
            out.push(self.pq_pool_fast.to_record());
        }
        // The signalling tally names no transaction, so a snapshot carries it on its own.
        if !self.signal_tally.is_empty() {
            out.push(self.signal_tally.to_record());
        }
        if let Some(anchor_tx) = anchor {
            for st in self.session_states.values() {
                let rec = WalRecord::UpsertSessionState {
                    tx_id: anchor_tx,
                    state: st.clone(),
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                };
                out.push(rec);
            }
            for a in self.tokens.values() {
                let rec = WalRecord::UpsertToken {
                    tx_id: anchor_tx,
                    asset: Some(a.clone()),
                    balance_updates: Vec::new(),
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                };
                out.push(rec);
            }
            let live_asset_bals: Vec<(Address, Hash32, u64)> = self
                .asset_balances
                .iter()
                .filter(|&(_, &u)| u > 0)
                .map(|(&(o, aid), &u)| (o, aid, u))
                .collect();
            for chunk in live_asset_bals.chunks(32) {
                let rec = WalRecord::UpsertToken {
                    tx_id: anchor_tx,
                    asset: None,
                    balance_updates: chunk.to_vec(),
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                };
                out.push(rec);
            }
            for c in self.group_pledges.values().filter(|c| c.status == 0) {
                let rec = WalRecord::UpsertGroupPledge {
                    tx_id: anchor_tx,
                    group_pledge: c.clone(),
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                };
                out.push(rec);
            }
            let live_orders: Vec<StoredOrder> = self
                .book_orders
                .values()
                .filter(|o| !o.closed && o.remaining_units > 0)
                .cloned()
                .collect();
            for chunk in live_orders.chunks(32) {
                let rec = WalRecord::UpsertOrderBook {
                    tx_id: anchor_tx,
                    order_updates: chunk.to_vec(),
                    asset_updates: Vec::new(),
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                };
                out.push(rec);
            }
            for h in self.handles.values() {
                let rec = WalRecord::UpsertHandle {
                    tx_id: anchor_tx,
                    handle: h.clone(),
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                };
                out.push(rec);
            }
            for (&(owner, lid), &lseq) in &self.lane_nonces {
                let rec = WalRecord::UpsertLaneOrBundle {
                    tx_id: anchor_tx,
                    lane_update: Some((owner, lid, lseq)),
                    order_updates: Vec::new(),
                    asset_updates: Vec::new(),
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                };
                out.push(rec);
            }
            for art in self.deeds.values() {
                let rec = WalRecord::UpsertDeedOrEndorsement {
                    tx_id: anchor_tx,
                    deed: Some(art.clone()),
                    endorsement: None,
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                };
                out.push(rec);
            }
            for att in self.endorsements.values() {
                let rec = WalRecord::UpsertDeedOrEndorsement {
                    tx_id: anchor_tx,
                    deed: None,
                    endorsement: Some(att.clone()),
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                };
                out.push(rec);
            }
            for prop in self.polls.values() {
                let rec = WalRecord::UpsertGovOrShield {
                    tx_id: anchor_tx,
                    poll: Some(prop.clone()),
                    delegate_update: None,
                    shield: None,
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                };
                out.push(rec);
            }
            for (&del, &delegate) in &self.poll_delegations {
                let rec = WalRecord::UpsertGovOrShield {
                    tx_id: anchor_tx,
                    poll: None,
                    delegate_update: Some((del, delegate)),
                    shield: None,
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                };
                out.push(rec);
            }
            for sh in self.deposit_filters.values() {
                let rec = WalRecord::UpsertGovOrShield {
                    tx_id: anchor_tx,
                    poll: None,
                    delegate_update: None,
                    shield: Some(sh.clone()),
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                };
                out.push(rec);
            }
            if !self.pq_pool_notes.is_empty()
                || !self.pq_pool_balance.is_zero()
                || !self.pq_pool_frontier.is_empty()
                || !self.pq_pool_roots.is_empty()
            {
                let roots: Vec<Hash32> = self.pq_pool_roots.iter().copied().collect();
                let note_chunks: Vec<&[Vec<u8>]> = self.pq_pool_notes.chunks(16).collect();
                let root_chunks: Vec<&[Hash32]> = roots.chunks(1024).collect();
                let records = note_chunks.len().max(root_chunks.len()).max(1);
                for i in 0..records {
                    let rec = WalRecord::UpsertPqPool {
                        tx_id: anchor_tx,
                        nullifiers: Vec::new(),
                        notes: note_chunks.get(i).map_or(Vec::new(), |c| c.to_vec()),
                        roots: root_chunks.get(i).map_or(Vec::new(), |c| c.to_vec()),
                        frontier: self.pq_pool_frontier.clone(),
                        new_pool_balance: self.pq_pool_balance,
                        pocket_updates: Vec::new(),
                        fee_burned: Amount::ZERO,
                    };
                    out.push(rec);
                }
            }
            for pool in self.liquidity_pools.values() {
                if pool.total_lp_shares > 0 || !pool.reserve_xcr.is_zero() || pool.reserve_asset > 0
                {
                    let rec = WalRecord::UpsertLiquidityPool {
                        tx_id: anchor_tx,
                        pool: Some(pool.clone()),
                        lp_updates: Vec::new(),
                        order_updates: Vec::new(),
                        asset_updates: Vec::new(),
                        pocket_updates: Vec::new(),
                        fee_burned: Amount::ZERO,
                    };
                    out.push(rec);
                }
            }
            let live_lp: Vec<(Address, Hash32, u64)> = self
                .amm_lp_shares
                .iter()
                .filter(|&(_, &s)| s > 0)
                .map(|(&(o, aid), &s)| (o, aid, s))
                .collect();
            for chunk in live_lp.chunks(32) {
                let rec = WalRecord::UpsertLiquidityPool {
                    tx_id: anchor_tx,
                    pool: None,
                    lp_updates: chunk.to_vec(),
                    order_updates: Vec::new(),
                    asset_updates: Vec::new(),
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                };
                out.push(rec);
            }
            for (feed, reps) in &self.price_feeds {
                for (&rep, &(price, ts)) in reps {
                    let rec = WalRecord::UpsertPriceOrFreeTransfer {
                        tx_id: anchor_tx,
                        oracle_report: Some((feed.clone(), rep, price, ts)),
                        free_slot: None,
                        pocket_updates: Vec::new(),
                        fee_burned: Amount::ZERO,
                    };
                    out.push(rec);
                }
            }
            for (&(snd, day), &used) in &self.free_transfers_used_today {
                let rec = WalRecord::UpsertPriceOrFreeTransfer {
                    tx_id: anchor_tx,
                    oracle_report: None,
                    free_slot: Some((snd, day, used)),
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                };
                out.push(rec);
            }
            for cl in self.held_payments.values().filter(|c| !c.closed) {
                let rec = WalRecord::UpsertHeldGiftOrBurn {
                    tx_id: anchor_tx,
                    held_payment: Some(cl.clone()),
                    drop_entry: None,
                    auto_onboard_pocket: None,
                    asset_supply_update: None,
                    asset_updates: Vec::new(),
                    pocket_updates: Vec::new(),
                    total_burned_delta: Amount::ZERO,
                };
                out.push(rec);
            }
            self.offline_allowance_snapshot(anchor_tx, &mut out);
            for rp in self.drops.values().filter(|r| r.remaining_claims > 0) {
                let rec = WalRecord::UpsertHeldGiftOrBurn {
                    tx_id: anchor_tx,
                    held_payment: None,
                    drop_entry: Some(rp.clone()),
                    auto_onboard_pocket: None,
                    asset_supply_update: None,
                    asset_updates: Vec::new(),
                    pocket_updates: Vec::new(),
                    total_burned_delta: Amount::ZERO,
                };
                out.push(rec);
            }
            for (&(owner, _), &(pk, role, bind_id)) in &self.role_proxies {
                if role > 0 {
                    let rec = WalRecord::UpsertRestrictedKey {
                        tx_id: anchor_tx,
                        proxy_bind: Some((owner, pk, role, bind_id)),
                        poll: None,
                        order_updates: Vec::new(),
                        asset_updates: Vec::new(),
                        pocket_updates: Vec::new(),
                        fee_burned: Amount::ZERO,
                    };
                    out.push(rec);
                }
            }
            out.extend(self.trade_key_snapshot(anchor_tx));
            out.extend(self.cancellable_send_snapshot(anchor_tx));
            self.push_copilot_snapshot(anchor_tx, &mut out);
            self.push_milestone_pledge_snapshot(anchor_tx, &mut out);
        }
        self.push_guardian_and_family_snapshot(anchor, &mut out);
        self.push_legacy_snapshot(&mut out);
        self.push_estate_escrow_snapshot(&mut out);
        self.push_key_record_snapshot(&mut out);
        self.push_archive_snapshot(&mut out);
        self.push_release_handover_snapshot(&mut out);

        out
    }

    pub fn compact_checkpoint(&mut self) -> io::Result<()> {
        debug_assert!(self.group.is_none(), "compaction inside a group");
        // Closed contracts go at the time the node last pruned them, which is a seal's time:
        // the node's own clock must not decide what the ledger holds.
        let _ = self.prune_closed_contracts(self.pruned_at_unix, 3_600);

        let anchor_tx = self
            .finalized_txs
            .iter()
            .find(|tx| self.state.spent_nullifiers.contains(tx))
            .copied()
            .or_else(|| self.state.spent_nullifiers.iter().next().copied());
        let tmp_path = self.wal_path.with_extension("wal.tmp");
        {
            let mut tmp = BufWriter::with_capacity(64 * 1024, File::create(&tmp_path)?);
            tmp.write_all(&WAL_MAGIC)?;
            let mut seq = 1u64;

            if self.state.latest_epoch.0 > 0
                || !self.state.circulating_supply.is_zero()
                || !self.state.total_burned.is_zero()
                || !self.state.miner_balances.is_empty()
            {
                let payouts: Vec<(Address, Amount)> = self
                    .miner_balances
                    .iter()
                    .map(|(&a, &amt)| (a, amt))
                    .collect();
                let rec = WalRecord::RecordEpochSettlement {
                    epoch: self.state.latest_epoch,
                    minted_emission: self
                        .state
                        .circulating_supply
                        .saturating_add(self.state.total_burned),
                    worker_fees: Amount::ZERO,
                    burned_fees: self.state.total_burned,
                    payouts,
                };
                write_buffered_frame(&mut tmp, &mut self.write_buf, seq, &rec)?;
                seq += 1;
            }

            let mut utxo_iter = self.state.stealth_utxos.iter().map(|(&a, &amt)| (a, amt));
            let mut null_iter = self.state.spent_nullifiers.iter().copied();
            let mut tx_iter = self.state.finalized_txs.iter().copied();
            let mut synth_idx = 0u64;
            loop {
                let next_utxo = utxo_iter.next();
                let next_tx = tx_iter.next();
                if next_utxo.is_none() && next_tx.is_none() {
                    break;
                }
                let (recipient_stealth, stealth_amount) =
                    next_utxo.unwrap_or((Address::from_bytes([0u8; 32]), Amount::ZERO));
                let tx_id = next_tx.unwrap_or_else(|| {
                    synth_idx += 1;
                    domain_hash(
                        "XCR.COMPACT.SYNTH_TX.V1",
                        &[recipient_stealth.as_bytes(), &synth_idx.to_le_bytes()],
                    )
                });
                let rec = WalRecord::RecordFastFinality {
                    tx_id,
                    sender: Address::from_bytes([0u8; 32]),
                    new_nonce: 0,
                    new_balance: Amount::ZERO,
                    new_daily_spent: Amount::ZERO,
                    day_index: 0,
                    recipient_stealth,
                    stealth_amount,
                    fee_worker: Amount::ZERO,
                    fee_burned: Amount::ZERO,
                    nullifier: null_iter.next(),
                    epoch: xcr_types::EpochId(0),
                };
                write_buffered_frame(&mut tmp, &mut self.write_buf, seq, &rec)?;
                seq += 1;
            }
            let leftover_nullifiers: Vec<Hash32> = null_iter.collect();
            for chunk in leftover_nullifiers.chunks(MAX_NULLIFIERS_PER_RECORD) {
                let rec = WalRecord::RecordSpentNullifiers {
                    nullifiers: chunk.to_vec(),
                };
                write_buffered_frame(&mut tmp, &mut self.write_buf, seq, &rec)?;
                seq += 1;
            }

            for (&address, stored) in &self.state.pockets {
                let rec = WalRecord::UpsertPocket {
                    address,
                    public_key: stored.public_key,
                    state: stored.state.clone(),
                };
                write_buffered_frame(&mut tmp, &mut self.write_buf, seq, &rec)?;
                seq += 1;
            }
            for (&address, bundle) in &self.state.key_bundles {
                let rec = WalRecord::PublishKeyBundle {
                    address,
                    bundle: bundle.clone(),
                };
                write_buffered_frame(&mut tmp, &mut self.write_buf, seq, &rec)?;
                seq += 1;
            }
            for rec in self.contract_snapshot_records(anchor_tx) {
                write_buffered_frame(&mut tmp, &mut self.write_buf, seq, &rec)?;
                seq += 1;
            }

            tmp.flush()?;
            tmp.into_inner().map_err(|e| e.into_error())?.sync_all()?;
            self.next_seq = seq;
        }
        xcr_durable_fs::rename_durably(&tmp_path, &self.wal_path)?;
        let _ = wal_scrub::write_wal_parity_sidecar(&self.wal_path);
        self.wal_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.wal_path)?;
        self.wal_file.seek(SeekFrom::End(0))?;
        self.unflushed_count = 0;
        Ok(())
    }
}
