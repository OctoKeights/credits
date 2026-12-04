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

//! Serving and receiving ledger sync chunks.

use super::*;
use xcr_kernel::seal::seal_body_digest;
use xcr_kernel::seal_chain::{
    ChainRejected, ChainTip, backs_rival_genesis, check_certified_snapshot,
};

impl NodeState {
    pub(super) fn on_sync_chunk_request(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::SyncChunkRequest { snapshot_id, page } = msg else {
            unreachable!("dispatched by message type")
        };
        if self.standby_locked {
            return Ok(Flow::Continue);
        }
        // Only a snapshot whose root the next seal's certificate attests is served: a joiner
        // adopts nothing else. A node that has none yet says so with an empty answer, and the
        // joiner asks again a little later.
        let Some((at, root, items)) = self.attested_seal_snapshot() else {
            let not_ready = P2pMessage::SyncChunkResponse {
                snapshot_id: 0,
                page: 0,
                total_pages: 0,
                items: Vec::new(),
            };
            let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, src, &not_ready);
            return Ok(Flow::Continue);
        };
        // The chain through the seal after the snapshot's, whose certificate attests it: from
        // Epoch 0 one checkpoint at a time as far as handovers reach, then seal by seal.
        let Some(links) = self.seal_chain.chain_for(at) else {
            return Ok(Flow::Continue);
        };
        let chain_key = links.len();
        let served = self.sync_snapshots.serve(
            snapshot_id,
            Instant::now(),
            || (at, root, chain_key),
            || {
                let mut all = Vec::with_capacity(links.len() + items.len() + 32);
                let mut named = BTreeSet::new();
                for link in &links {
                    named.extend(link.next_committee.iter().map(|(address, _, _)| *address));
                    all.push(seal_chain_store::link_item(link));
                }
                for address in named {
                    if let Some(bundle) = self.seal_chain.bundles.get(&address) {
                        all.push(SyncItem::ValidatorKeyBundle(bundle.clone()));
                    }
                }
                all.extend(items.iter().cloned());
                SyncPages::new(all)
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
        Ok(Flow::Continue)
    }

    /// The newest snapshot this node keeps whose root the certificate of the next seal attests:
    /// the epoch of the seal it was taken after, its root and its items.
    fn attested_seal_snapshot(&self) -> Option<(EpochId, Hash32, Arc<Vec<SyncItem>>)> {
        self.seal_snapshots.iter().rev().find_map(|snapshot| {
            let next = self.seal_chain.get(EpochId(snapshot.epoch.0 + 1))?;
            let at = self.seal_chain.get(snapshot.epoch)?;
            let SealProof::Certified(certificate) = &next.proof else {
                return None;
            };
            certificate
                .attests_state_root(&at.elected_committee(), &snapshot.root)
                .then(|| (snapshot.epoch, snapshot.root, Arc::clone(&snapshot.items)))
        })
    }

    /// Keeps the ledger as it stands right after the seal of `epoch` (just applied, with these
    /// contents), to serve joiners once the next seal's certificate attests it, and returns the
    /// root this node's precommits attest: the ledger's state root `ledger_root` together with
    /// every other value the snapshot carries ([`attested_snapshot_root`]).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn pin_seal_snapshot(
        &mut self,
        epoch: EpochId,
        ledger_root: Hash32,
        time_unix: u64,
        ops: &[Hash32],
        reserves: &SealReserves,
        settled_fees: Amount,
        shares: &[(ComputeShare, PublicKey, PublicKey)],
    ) -> Hash32 {
        let body = SyncItem::SealBody {
            epoch,
            ops: ops.to_vec(),
            reserves: reserves.clone(),
            settled_fees,
            shares: shares.to_vec(),
        };
        let items = build_sync_items(
            self.active_epoch,
            self.active_epoch_seed,
            &self.endurance_pool,
            self.unsettled_fee_bits,
            time_unix,
            &self.ledger,
            body,
        );
        let mut digest = SnapshotDigest::new();
        for item in &items {
            digest.add(item);
        }
        let root = attested_snapshot_root(&ledger_root, &digest.finish());
        self.seal_snapshots.push_back(SealSnapshot {
            epoch,
            root,
            items: Arc::new(items),
        });
        while self.seal_snapshots.len() > SEAL_SNAPSHOTS_KEPT {
            self.seal_snapshots.pop_front();
        }
        // Certified payments this sealed state has passed are dropped once every snapshot
        // served holds them.
        let ledger = &self.ledger;
        self.commit_tracker
            .note_sealed_state(|sender| ledger.pockets.get(sender).map(|p| p.state.nonce));
        if let Some(pinned) = self.seal_snapshots.back() {
            self.seal_snapshot_writer.save(pinned, &self.seal_snapshots);
        }
        root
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
            if snapshot_id == 0 && total_pages == 0 {
                // The peer has no attested snapshot yet: ask again in a while.
                self.wan_sync = InFlightWanSync::default();
                let retry = self
                    .cfg
                    .epoch_interval
                    .clamp(Duration::from_secs(1), Duration::from_secs(30));
                self.back_off_sync_peer(src, retry);
                return Ok(Flow::Continue);
            }
            let now_page = Instant::now();
            match self
                .wan_sync
                .accept(snapshot_id, page, total_pages, items, now_page)
            {
                SyncProgress::Ignored => return Ok(Flow::Continue),
                SyncProgress::OverLimit => {
                    eprintln!(
                        "[sync] not adopting the state {src} sent: it is larger than this node will hold before a certificate proves it"
                    );
                    self.failed_sync_peers.insert(src, Instant::now());
                    self.wan_sync = InFlightWanSync::default();
                    return Ok(Flow::Continue);
                }
                SyncProgress::Progress => {
                    for request in self.wan_sync.requests_due(now_page) {
                        let _ =
                            send_encrypted(&mut self.endpoint, &mut self.sessions, src, &request);
                    }
                    return Ok(Flow::Continue);
                }
                SyncProgress::Complete => {}
            }
            // Every page is in: check the snapshot and adopt it only if certified seals prove it.
            let finished = std::mem::take(&mut self.wan_sync);
            let r = self.adopt_certified_snapshot(finished);
            match r {
                Ok(()) | Err(SyncRefused::NotNewer) => {}
                Err(SyncRefused::Invalid(reason)) => {
                    eprintln!("[sync] not adopting the state {src} sent: {reason}");
                    self.failed_sync_peers.insert(src, Instant::now());
                }
            }
            self.awaiting_initial_sync = false;
        }
        Ok(Flow::Continue)
    }

    /// Keeps catch-up from `peer` from starting again for `wait`.
    fn back_off_sync_peer(&mut self, peer: SocketAddr, wait: Duration) {
        let quarantine = Duration::from_secs(120);
        let since = Instant::now()
            .checked_sub(quarantine.saturating_sub(wait))
            .unwrap_or_else(Instant::now);
        self.failed_sync_peers.insert(peer, since);
    }

    /// Checks a complete snapshot and adopts it if, and only if, certified seals prove it
    /// (`xcr_kernel::seal_chain::check_certified_snapshot`): the chain of seals it comes with
    /// must lead, certificate by certificate, from the last seal this node trusts (its own
    /// latest, or Epoch 0) to the seal after the snapshot's; the snapshot's state must have the
    /// root that seal's certificate attests; and the seal the snapshot was taken after must
    /// have the contents its header names. The peer's word decides nothing: not the epoch, nor
    /// its seed, nor its committee, nor how much work lies behind it.
    fn adopt_certified_snapshot(&mut self, finished: InFlightWanSync) -> Result<(), SyncRefused> {
        if let Some(tag) = finished.unrecognized_critical_tag {
            eprintln!(
                "[upgrade] UPGRADE REQUIRED: a peer sent catch-up state (sync item tag {tag}) that this release can't read, so none of it was imported. Update this node (docs/UPGRADES.md)."
            );
            return Err(SyncRefused::Invalid("state this release can't read"));
        }
        // Nothing newer than what this node holds: no need to look further.
        let from = self.seal_chain.tip(&self.chain, self.epoch0_seed);
        let mut trusted = self.seal_chain.trusted_tips(&self.chain, self.epoch0_seed);
        // A node whose only seal is an Epoch 0 that no certificate has followed may take a chain
        // from another Epoch 0, checked from Epoch 0 on, but only one that members of its own
        // committee holding more than a third of its weight have signed.
        if let Some(own) = self.provisional_committee(&finished.validator_bundles)
            && finished.links.first().is_some_and(|first| {
                first.header.epoch == EpochId(0)
                    && Some(first.seal_id(&self.chain))
                        != self
                            .seal_chain
                            .get(EpochId(0))
                            .map(|l| l.seal_id(&self.chain))
            })
            && backs_rival_genesis(&self.chain, &own, &finished.links)
        {
            trusted = vec![ChainTip::genesis(self.epoch0_seed)];
        }
        let newer = finished.active_epoch > self.active_epoch
            || (self.committee.is_none() && finished.active_epoch >= self.active_epoch);
        if !newer || finished.active_epoch <= from.next_epoch {
            return Err(SyncRefused::NotNewer);
        }
        let Some(contract_records) = parse_synced_contracts(&finished.contract_records) else {
            eprintln!(
                "[upgrade] UPGRADE REQUIRED: a peer sent contract state this release can't read, so none of its catch-up state was imported. Update this node (docs/UPGRADES.md)."
            );
            return Err(SyncRefused::Invalid(
                "contract state this release can't read",
            ));
        };
        // Every synced Pocket's key must be the one that may act for its address (and meet
        // quantum-safe rules): the key that hashes to it, or, for an account that changed its
        // key, the active key of the key record synced with it. Its reserved slot must hold
        // that record's commitment (zero without one), so the root the certificate attests
        // commits to who may spend (`docs/KEY_ROTATION_PLAN.md` §4, problem 2).
        let target_rules = self.rules.rules_at(finished.active_epoch);
        let synced_key_records: BTreeMap<Address, xcr_contracts::key_rotation::KeyRecord> =
            contract_records
                .iter()
                .filter_map(|rec| match rec {
                    WalRecord::SetKeyRecord {
                        address, record, ..
                    } => Some((*address, *record)),
                    _ => None,
                })
                .collect();
        if finished.pockets.iter().any(|(addr, sp)| {
            let record = synced_key_records.get(addr);
            !xcr_contracts::key_rotation::authorised_spend_key(addr, record, &sp.public_key)
                || sp.state.aux_commitment
                    != xcr_contracts::key_rotation::key_record_commitment(addr, record)
                || (target_rules.hybrid_accounts_only
                    && !sp.public_key.scheme.is_quantum_safe_account())
        }) {
            return Err(SyncRefused::Invalid("a Pocket whose key is not its own"));
        }
        let Some((body_epoch, ops, reserves, settled_fees, body_shares)) =
            finished.seal_body.clone()
        else {
            return Err(SyncRefused::Invalid("no seal contents"));
        };

        // Stage the peer's state into a temporary WAL and compute its root BEFORE touching
        // `self.ledger` (`credit.wal`).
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
                    staged.append_nosync(WalRecord::PublishKeyBundle { address, bundle })?;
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
        let staged_root = match stage_result {
            Ok(staged) => attested_snapshot_root(&staged.state_merkle_root(), &finished.digest),
            Err(e) => {
                eprintln!("[sync] invalid synced state ({e})");
                let _ = fs::remove_file(&stage_wal);
                return Err(SyncRefused::Invalid("state that does not import"));
            }
        };
        let checked = check_certified_snapshot(
            &self.chain,
            &self.rules,
            self.cfg.min_quorum_peers,
            &trusted,
            &finished.links,
            &finished.validator_bundles,
            &staged_root,
        )
        .and_then(|(at, _)| {
            let link = finished
                .links
                .iter()
                .find(|link| link.header.epoch.0 + 1 == at.next_epoch.0)
                .ok_or(ChainRejected("the snapshot's seal is not in its chain"))?;
            if body_epoch.0 + 1 != at.next_epoch.0
                || seal_body_digest(&ops, &reserves, settled_fees, &body_shares)
                    != link.header.body_digest
            {
                return Err(ChainRejected(
                    "the seal the snapshot follows is not the one its header names",
                ));
            }
            if at.next_epoch != finished.active_epoch {
                return Err(ChainRejected(
                    "the snapshot is not of the epoch its chain leads to",
                ));
            }
            Ok(at)
        });
        let at = match checked {
            Ok(at) => at,
            Err(rejected) => {
                let _ = fs::remove_file(&stage_wal);
                return Err(SyncRefused::Invalid(rejected.0));
            }
        };

        // Proven: record the chain first (a crash before the ledger is adopted drops the
        // links past the ledger again), then adopt the state.
        let mut links = finished.links;
        links.retain(|link| link.header.epoch < at.next_epoch);
        if let Err(e) = self.seal_chain.adopt(
            &self.cfg.data_dir,
            links,
            staged_root,
            &finished.validator_bundles,
        ) {
            eprintln!("[sync] could not record the chain of seals ({e})");
            let _ = fs::remove_file(&stage_wal);
            return Err(SyncRefused::NotNewer);
        }
        self.ledger
            .adopt_staged_wal(&stage_wal)
            .map_err(|_| SyncRefused::Invalid("the staged state could not be adopted"))?;
        install_persisted_signal_tally(&mut self.rules, &self.ledger);
        // A snapshot taken after the handover says so: the release keys retire here too.
        self.swarm_updater
            .adopt_ledger_handover(self.ledger.release_keys_retired_at_epoch());
        // Repopulate stealth announcements for any finalized Legacy Splits so recipients on
        // catching-up nodes can scan and claim their stealth UTXOs too.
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
        save_last_seal_shares(&self.cfg.data_dir, body_epoch, at.time_unix, &body_shares);
        self.seal.reset_after_sync(at.time_unix);
        self.seal_snapshots.clear();
        self.seal_snapshot_writer.clear();
        self.prune_payment_guards();
        // Payments certified in the epoch the snapshot's seal closed are dated by the seal
        // before it.
        if let Some(before) = body_epoch
            .0
            .checked_sub(1)
            .and_then(|e| self.seal_chain.get(EpochId(e)))
        {
            self.commit_tracker
                .note_epoch_opened(body_epoch, before.header.time_unix);
        }
        self.commit_tracker
            .note_epoch_opened(at.next_epoch, at.time_unix);
        self.last_seal_shares = body_shares;
        for (address, bundle) in &finished.validator_bundles {
            self.validator_bundles
                .entry(*address)
                .or_insert_with(|| bundle.clone());
        }
        self.active_epoch = at.next_epoch;
        self.active_epoch_seed = at.next_epoch_seed;
        self.endurance_pool.balance = at.endurance;
        // The fees paid since the last seal that the next one may settle: part of the attested
        // root like everything else the snapshot carries.
        self.unsettled_fee_bits = finished.unsettled_fee_bits;
        let mut committee = at.committee.clone();
        if let Some(committee) = committee.as_mut() {
            for member in committee.members_missing_key_bundles() {
                if let Some(bundle) = self.validator_bundles.get(&member) {
                    committee.attach_key_bundle(bundle);
                }
            }
        }
        self.committee = committee;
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
        Ok(())
    }
}

/// Why a complete snapshot was not adopted.
enum SyncRefused {
    /// It is not newer than the state this node holds.
    NotNewer,
    /// It is not proven by certified seals, or does not import.
    Invalid(&'static str),
}
