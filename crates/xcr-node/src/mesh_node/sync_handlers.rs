// SPDX-License-Identifier: Apache-2.0

//! Serving and receiving ledger sync chunks.

use super::*;

impl NodeState {
    pub(super) fn on_sync_chunk_request(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::SyncChunkRequest { snapshot_id, page } = msg else {
            unreachable!("dispatched by message type")
        };
        {
            let served = self.sync_snapshots.serve(
                snapshot_id,
                Instant::now(),
                || {
                    let share_weight_sum: u64 = self
                        .share_dag
                        .shares()
                        .iter()
                        .fold(0u64, |acc, s| acc.wrapping_add(s.verified_weight));
                    (
                        self.active_epoch,
                        self.ledger.state_merkle_root(),
                        self.share_dag.shares().len(),
                        share_weight_sum,
                        self.committee.is_some(),
                        self.unsettled_fee_bits,
                        self.endurance_pool.balance.bits(),
                        self.ledger.spent_nullifiers.len(),
                        self.ledger.finalized_txs.len(),
                        self.ledger.key_bundles.len(),
                    )
                },
                || {
                    SyncPages::new(build_sync_items(
                        self.active_epoch,
                        self.active_epoch_seed,
                        &self.endurance_pool,
                        self.unsettled_fee_bits,
                        self.seal.last_seal_time_unix,
                        &self.committee,
                        &self.share_dag,
                        &self.share_meta,
                        &self.ledger,
                        self.cumulative_ponc_work,
                        &self.last_seal_shares,
                    ))
                },
            );
            let page = if served.restart { 0 } else { page };
            let Some(items) = served.items.page(page) else {
                return Ok(Flow::Continue);
            };
            let resp = P2pMessage::SyncChunkResponse {
                snapshot_id: served.id,
                page,
                total_pages: served.items.page_count(),
                items: items.to_vec(),
            };
            let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, src, &resp);
        }
        Ok(Flow::Continue)
    }

    pub(super) fn on_sync_chunk_response(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::SyncChunkResponse {
            snapshot_id,
            page,
            total_pages,
            items,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        {
            if self.standby_locked || self.wan_sync.peer != Some(src) {
                return Ok(Flow::Continue);
            }
            let now_page = Instant::now();
            match self
                .wan_sync
                .accept(snapshot_id, page, total_pages, items, now_page)
            {
                SyncProgress::Ignored => return Ok(Flow::Continue),
                SyncProgress::Progress => {
                    for request in self.wan_sync.requests_due(now_page) {
                        let _ =
                            send_encrypted(&mut self.endpoint, &mut self.sessions, src, &request);
                    }
                    return Ok(Flow::Continue);
                }
                SyncProgress::Complete => {}
            }
            {
                // Every page is in: validate and import the snapshot.
                let finished = std::mem::take(&mut self.wan_sync);
                if let Some(tag) = finished.unrecognized_critical_tag {
                    eprintln!(
                        "[upgrade] UPGRADE REQUIRED: {src} sent catch-up state (sync item tag {tag}) that this release can't read, so none of it was imported. Update this node (docs/UPGRADES.md)."
                    );
                    self.failed_sync_peers.insert(src, Instant::now());
                    return Ok(Flow::Continue);
                }
                let Some(contract_records) = parse_synced_contracts(&finished.contract_records)
                else {
                    eprintln!(
                        "[upgrade] UPGRADE REQUIRED: {src} sent contract state this release can't read, so none of its catch-up state was imported. Update this node (docs/UPGRADES.md)."
                    );
                    self.failed_sync_peers.insert(src, Instant::now());
                    return Ok(Flow::Continue);
                };
                // Verify every synced Pocket's public_key hashes to its address (and meets quantum-safe rules).
                let target_rules = self.rules.rules_at(finished.active_epoch);
                if finished.pockets.iter().any(|(addr, sp)| {
                    sp.public_key.to_address() != *addr
                        || (target_rules.hybrid_accounts_only
                            && !sp.public_key.scheme.is_quantum_safe_account())
                }) {
                    self.failed_sync_peers.insert(src, Instant::now());
                    return Ok(Flow::Continue);
                }
                let peer_is_ahead = finished.active_epoch > self.active_epoch
                    || (finished.active_epoch == self.active_epoch
                        && (self.ledger.circulating_supply.is_zero()
                            || (self.committee.is_none()
                                && !finished.committee_members.is_empty())));
                let Some((expected_root, peer_work, seal_shares)) = finished.epoch_proof else {
                    self.failed_sync_peers.insert(src, Instant::now());
                    return Ok(Flow::Continue);
                };
                let root_plausible = expected_root != Hash32::ZERO
                    || (finished.active_epoch == EpochId(0) && finished.pockets.is_empty());
                let seal_quorum_ok = if finished.active_epoch > EpochId(0) {
                    !seal_shares.is_empty()
                        && seal_shares
                            .iter()
                            .all(|(sh, _, _)| sh.epoch.0 + 1 == finished.active_epoch.0)
                        && seal_shares
                            .iter()
                            .map(|(s, _, _)| s.author)
                            .collect::<BTreeSet<_>>()
                            .len()
                            >= self.cfg.min_quorum_peers
                } else {
                    true
                };
                let shares_valid = seal_shares.iter().all(|(sh, vpk, rpk)| {
                    share_pow_and_author_plausible(&self.rules, sh, vpk, rpk)
                });
                let seal_work_sum: u128 = seal_shares
                    .iter()
                    .map(|(s, _, _)| u128::from(s.verified_weight.max(1)))
                    .sum();
                let max_plausible_work = u128::from(finished.active_epoch.0.max(1))
                    .saturating_mul(seal_work_sum.max(1).saturating_mul(64));
                let capped_peer_work = peer_work.min(max_plausible_work);
                let work_ok = root_plausible
                    && seal_quorum_ok
                    && shares_valid
                    && (capped_peer_work > self.cumulative_ponc_work
                        || (capped_peer_work == self.cumulative_ponc_work && peer_is_ahead)
                        || self.ledger.circulating_supply.is_zero());
                if !work_ok && peer_is_ahead {
                    self.failed_sync_peers.insert(src, Instant::now());
                    return Ok(Flow::Continue);
                }
                if peer_is_ahead
                    && work_ok
                    && (finished.active_epoch > EpochId(0)
                        || !finished.circulating_supply.is_zero())
                {
                    // Stage the peer's snapshot into a temporary WAL and verify its Merkle state
                    // root BEFORE modifying `self.ledger` (`credit.wal`).
                    let stage_wal = self.cfg.data_dir.join("credit.sync_stage.wal");
                    let _ = fs::remove_file(&stage_wal);
                    let stage_result = (|| -> io::Result<PersistentLedger> {
                        let mut staged = PersistentLedger::open(&stage_wal)?;
                        for (&addr, bundle) in &self.ledger.key_bundles {
                            staged.key_bundles.insert(addr, bundle.clone());
                        }
                        staged.import_synced_state(
                            finished.settled_epoch,
                            finished.circulating_supply,
                            finished.total_burned,
                            finished.pockets,
                            finished.stealth_utxos,
                            finished.spent_nullifiers,
                            finished.finalized_txs,
                        )?;
                        for (address, bundle) in finished.key_bundles {
                            if staged.key_bundle_fits(&address, &bundle) {
                                staged.append_nosync(WalRecord::PublishKeyBundle {
                                    address,
                                    bundle,
                                })?;
                            }
                        }
                        import_synced_contracts(&mut staged, contract_records)?;
                        let deltas = tally_deltas(&staged.miner_balances, &finished.miner_balances);
                        if !deltas.is_empty() {
                            staged.append_nosync(WalRecord::RecordEpochSettlement {
                                epoch: staged.latest_epoch,
                                minted_emission: Amount::ZERO,
                                worker_fees: Amount::ZERO,
                                burned_fees: Amount::ZERO,
                                payouts: deltas,
                            })?;
                        }
                        staged.flush_wal()?;
                        Ok(staged)
                    })();
                    let staged = match stage_result {
                        Ok(s) => s,
                        Err(e) => {
                            eprintln!("[sync] quarantining {src}: invalid synced state ({e})");
                            let _ = fs::remove_file(&stage_wal);
                            self.failed_sync_peers.insert(src, Instant::now());
                            return Ok(Flow::Continue);
                        }
                    };
                    let staged_root = staged.state_merkle_root();
                    drop(staged);
                    if expected_root != Hash32::ZERO && staged_root != expected_root {
                        eprintln!(
                            "[sync] quarantining {src}: EpochProof state_root mismatch (expected {}, staged {})",
                            expected_root, staged_root
                        );
                        let _ = fs::remove_file(&stage_wal);
                        self.failed_sync_peers.insert(src, Instant::now());
                        return Ok(Flow::Continue);
                    }
                    self.ledger.adopt_staged_wal(&stage_wal)?;
                    // Repopulate stealth announcements for any finalized Legacy Splits so recipients
                    // on catching-up nodes can scan and claim their stealth UTXOs too!
                    for st in self.ledger.finalized_legacies() {
                        if let Some(pol) = &st.policy {
                            for alloc in &pol.allocations {
                                if alloc.kem_ciphertext.len() == STEALTH_KEM_CT_BYTES
                                    && self
                                        .ledger
                                        .stealth_utxos
                                        .get(&alloc.destination)
                                        .is_some_and(|a| !a.is_zero())
                                {
                                    self.stealth_announcements
                                        .entry(alloc.destination)
                                        .or_insert((
                                            alloc.ephemeral_pub,
                                            alloc.view_tag,
                                            alloc.kem_ciphertext.clone(),
                                        ));
                                }
                            }
                        }
                    }
                    save_last_seal_shares(
                        &self.cfg.data_dir,
                        finished.settled_epoch,
                        finished.seal_time_unix,
                        &seal_shares,
                    );
                    self.seal.reset_after_sync(finished.seal_time_unix);
                    self.prune_payment_guards();
                    self.commit_tracker
                        .note_epoch_opened(finished.active_epoch, finished.seal_time_unix);
                    self.cumulative_ponc_work = capped_peer_work;
                    self.last_seal_shares = seal_shares;
                    // Committee members' validator bundles, attached once the committee is set.
                    for bundle in &finished.validator_bundles {
                        let addr = PublicKey {
                            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
                            merkle_root: bundle.commitment(),
                        }
                        .to_address();
                        self.validator_bundles
                            .entry(addr)
                            .or_insert_with(|| bundle.clone());
                    }
                    self.active_epoch = finished.active_epoch;
                    self.active_epoch_seed = finished.active_epoch_seed;
                    self.endurance_pool.balance = finished.endurance_balance;
                    self.unsettled_fee_bits = finished.unsettled_fee_bits;
                    if !finished.committee_members.is_empty() {
                        self.committee = Some(QuorumCommittee::new(
                            self.active_epoch,
                            finished.committee_members,
                        ));
                    }
                    self.stealth_announcements.retain(|addr, _| {
                        self.ledger
                            .stealth_utxos
                            .get(addr)
                            .is_some_and(|a| !a.is_zero())
                    });
                    self.stealth_memos.retain(|addr, _| {
                        self.ledger
                            .stealth_utxos
                            .get(addr)
                            .is_some_and(|a| !a.is_zero())
                    });
                    self.share_dag = new_share_dag_with_history(
                        &self.rules,
                        self.active_epoch,
                        self.active_epoch_seed,
                        &self.last_seal_shares,
                    );
                    self.share_meta.clear();
                    self.has_mined_current_epoch = false;
                    self.epoch_started_at = Instant::now();
                }
                for (sh, val_pk, rew_pk) in finished.active_shares {
                    if take_peer_share(
                        &self.rules,
                        self.active_epoch,
                        &mut self.share_dag,
                        &mut self.share_meta,
                        &sh,
                        val_pk,
                        rew_pk,
                    ) && sh.author == self.local_address
                    {
                        self.has_mined_current_epoch = true;
                    }
                }
                self.awaiting_initial_sync = false;
            }
        }
        Ok(Flow::Continue)
    }
}
