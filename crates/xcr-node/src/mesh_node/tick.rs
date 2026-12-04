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

//! One turn of the node's main loop and its housekeeping: verified work, log flushes, self-update, due contracts, dialing and sync.

use super::*;

impl NodeState {
    /// One pass of the event loop: finish verified work, flush the log, run the periodic
    /// maintenance, sign queued votes, then handle at most one incoming packet.
    pub(super) fn step(&mut self) -> io::Result<Flow> {
        self.drain_verified_work()?;

        self.flush_log()?;

        if let Some(new_exe) = self.maintenance()? {
            return Ok(Flow::UpgradeRestart(new_exe));
        }

        self.sign_votes()?;

        let (src, pkt) = match self.endpoint.recv_packet() {
            Ok(pair) => pair,
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                return Ok(Flow::Continue);
            }
            Err(e) => return Err(e),
        };

        let frame = pkt.frame;

        match frame.channel {
            ChannelTag::P2pHandshake => self.on_handshake(src, frame),
            ChannelTag::P2pEncryptedMesh => self.on_mesh_frame(src, frame),
            ChannelTag::ClientRpcRequest => self.on_client_rpc(src, frame),
            _ => Ok(Flow::Continue),
        }
    }

    /// Finish payments and votes whose signature and Bulletproof checks came back from the verifier pool.
    pub(super) fn drain_verified_work(&mut self) -> io::Result<()> {
        // Drain completed parallel 64-bit Curve25519 Bulletproof verifications from worker pool:
        while let Ok((completed_task, verdict)) = self.bp_pool.done_rx.try_recv() {
            match completed_task {
                VerifyTask::ClientFastPay {
                    client_addr,
                    tx,
                    value_commitment,
                    bulletproof_672,
                    ..
                } => {
                    self.in_flight_client_txs.remove(&tx.id);
                    if let Err(reason) = verdict {
                        let _ = send_rpc_reply(
                            &mut self.endpoint,
                            client_addr,
                            &NodeRpcResponse::FastPayReceipt {
                                accepted: false,
                                tx_id: tx.id,
                                finality_latency_ms: 0,
                                fee_worker: Amount::ZERO,
                                fee_burned: Amount::ZERO,
                                new_state_root: self.ledger.state_merkle_root(),
                                message: reason.to_string(),
                            },
                        );
                        continue;
                    }
                    if self.verified_cache.len() >= 2048 {
                        self.verified_cache.clear();
                    }
                    self.verified_cache
                        .insert(tx.id, verified_key(&tx, &value_commitment));

                    if self.ledger.finalized_txs.contains(&tx.id) {
                        let fs = crate::charge_split(
                            self.rules.rules_at(self.active_epoch).supply_floor_bps,
                            tx.fee(),
                        );
                        let _ = send_rpc_reply(
                            &mut self.endpoint,
                            client_addr,
                            &NodeRpcResponse::FastPayReceipt {
                                accepted: true,
                                tx_id: tx.id,
                                finality_latency_ms: 1,
                                fee_worker: fs.worker_reward,
                                fee_burned: fs.burned,
                                new_state_root: self.ledger.state_merkle_root(),
                                message: "already finalized (idempotent receipt)".to_owned(),
                            },
                        );
                        continue;
                    }
                    let Some(comm) = &self.committee else {
                        let _ = send_rpc_reply(
                            &mut self.endpoint,
                            client_addr,
                            &NodeRpcResponse::FastPayReceipt {
                                accepted: false,
                                tx_id: tx.id,
                                finality_latency_ms: 0,
                                fee_worker: Amount::ZERO,
                                fee_burned: Amount::ZERO,
                                new_state_root: self.ledger.state_merkle_root(),
                                message: "mesh quorum still bootstrapping".to_owned(),
                            },
                        );
                        continue;
                    };
                    if let Err(reason) = validate_fast_transfer_state(
                        &self.chain,
                        &tx,
                        &value_commitment,
                        &self.ledger,
                        &mut self.non_equivocation_locks,
                        true,
                        self.rules.rules_at(self.active_epoch).min_base_fee_bits,
                        self.seal.last_seal_time_unix / 86_400,
                        self.payment_guards.frozen_in(self.active_epoch),
                    ) {
                        let _ = send_rpc_reply(
                            &mut self.endpoint,
                            client_addr,
                            &NodeRpcResponse::FastPayReceipt {
                                accepted: false,
                                tx_id: tx.id,
                                finality_latency_ms: 0,
                                fee_worker: Amount::ZERO,
                                fee_burned: Amount::ZERO,
                                new_state_root: self.ledger.state_merkle_root(),
                                message: reason.to_string(),
                            },
                        );
                        continue;
                    }
                    let votes_itself = comm.get_member(&self.local_address).is_some();
                    let votes_epoch = comm.epoch;
                    let has_peers = comm
                        .members()
                        .iter()
                        .any(|m| m.address != self.local_address);
                    self.remember_locked_payment(&tx, value_commitment, &bulletproof_672);
                    let req_id = self.next_vote_req_id;
                    self.next_vote_req_id += 1;
                    // Our own vote is a real signature like everyone else's (§3.3): queue it
                    // for the next batch instead of counting our weight unsigned.
                    if votes_itself {
                        self.vote_queue.push(QueuedVote {
                            reply_to: None,
                            request_id: req_id,
                            tx_id: tx.id,
                        });
                        self.vote_queue_since.get_or_insert_with(Instant::now);
                    }
                    if has_peers {
                        broadcast_encrypted(
                            &mut self.endpoint,
                            &mut self.sessions,
                            None,
                            &P2pMessage::QuorumVoteRequest {
                                request_id: req_id,
                                tx: tx.clone(),
                                value_commitment,
                                bulletproof_672: bulletproof_672.clone(),
                            },
                        );
                    }
                    let now_inst = Instant::now();
                    self.pending_votes.insert(
                        req_id,
                        PendingQuorumRequest {
                            client_addr,
                            tx,
                            value_commitment,
                            bulletproof_672,
                            votes: Vec::new(),
                            signed_weight: 0,
                            votes_epoch,
                            started_at: now_inst,
                            last_retry: now_inst,
                        },
                    );
                }
                VerifyTask::PeerVote {
                    peer_addr,
                    request_id,
                    tx,
                    value_commitment,
                    bulletproof_672,
                    ..
                } => {
                    let mut waiters = self.in_flight_peer_votes.remove(&tx.id).unwrap_or_default();
                    if !waiters.contains(&(peer_addr, request_id)) {
                        waiters.push((peer_addr, request_id));
                    }
                    if verdict.is_err() {
                        continue;
                    }
                    if self.verified_cache.len() >= 2048 {
                        self.verified_cache.clear();
                    }
                    self.verified_cache
                        .insert(tx.id, verified_key(&tx, &value_commitment));
                    if self.committee.is_none() {
                        continue;
                    }
                    let applied = self.ledger.finalized_txs.contains(&tx.id);
                    let votable = !applied
                        && validate_fast_transfer_state(
                            &self.chain,
                            &tx,
                            &value_commitment,
                            &self.ledger,
                            &mut self.non_equivocation_locks,
                            true,
                            self.rules.rules_at(self.active_epoch).min_base_fee_bits,
                            self.seal.last_seal_time_unix / 86_400,
                            self.payment_guards.frozen_in(self.active_epoch),
                        )
                        .is_ok();
                    if votable {
                        self.remember_locked_payment(&tx, value_commitment, &bulletproof_672);
                    }
                    if applied || votable {
                        for (wait_peer, wait_req_id) in waiters {
                            self.vote_queue.push(QueuedVote {
                                reply_to: Some(wait_peer),
                                request_id: wait_req_id,
                                tx_id: tx.id,
                            });
                        }
                        self.vote_queue_since.get_or_insert_with(Instant::now);
                    }
                }
            }
        }

        Ok(())
    }

    /// Flush the write-ahead log every 25 ms, and save the epoch state with it.
    pub(super) fn flush_log(&mut self) -> io::Result<()> {
        // Group-commit WAL durability flush every 25ms (eliminates per-tx fsync bottlenecks):
        if self.last_wal_flush.elapsed() >= Duration::from_millis(25) {
            self.last_wal_flush = Instant::now();
            self.ledger.flush_wal()?;
            let now_state = EpochStateSnapshot::capture(
                self.active_epoch,
                self.active_epoch_seed,
                &self.endurance_pool,
                self.unsettled_fee_bits,
                &self.committee,
                &self.validator_bundles,
            );
            if self.saved_epoch_state.as_ref() != Some(&now_state) {
                self.epoch_state_writer.save(now_state.clone());
                self.saved_epoch_state = Some(now_state);
            }
        }

        Ok(())
    }

    /// The periodic work, every 75 ms: retries, dialling, sync, mining, sealing, anti-entropy, gossip, and P2P self-update.
    pub(super) fn maintenance(&mut self) -> io::Result<Option<PathBuf>> {
        if self.last_maintenance.elapsed() >= Duration::from_millis(75) {
            self.last_maintenance = Instant::now();
            self.check_peer_versions();
            self.dial_peers()?;
            self.drive_sync()?;
            self.mine_and_seal()?;
            self.tend_handovers()?;
            self.gossip_peers()?;
            self.reconcile_and_retry()?;
            self.tend_contract_ops();
            if let Some(new_exe) = self.drive_self_update()? {
                return Ok(Some(new_exe));
            }
        }

        Ok(None)
    }

    /// Streams missing `32 KiB` binary chunks from peers and triggers atomic binary swap when ready.
    pub(super) fn drive_self_update(&mut self) -> io::Result<Option<PathBuf>> {
        let connected: Vec<(SocketAddr, u64)> = self
            .sessions
            .iter()
            .filter_map(|(&addr, p)| p.hello.map(|(_, _, b)| (addr, b)))
            .collect();
        for (peer_addr, req_msg) in self.swarm_updater.poll_swarm_requests(&connected) {
            let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, peer_addr, &req_msg);
        }

        if self.awaiting_initial_sync || self.wan_sync.peer.is_some() {
            return Ok(None);
        }
        // A release this node switched to that made seals or confirmations clearly slower is
        // put back by the node itself, before any new rule of its activates (§12).
        if let Some(why) = self.swarm_updater.health_rollback_due(self.active_epoch.0) {
            self.ledger.flush_wal()?;
            let previous = self.swarm_updater.roll_back_to_previous(&why)?;
            return Ok(Some(previous));
        }
        let wal_path = self.cfg.data_dir.join("credit.wal");
        self.swarm_updater
            .drive_safeguards(self.active_epoch.0, &wal_path);
        let peer_hellos: Vec<(u16, u16, u64)> =
            self.sessions.values().filter_map(|p| p.hello).collect();
        if let Some((staged_path, manifest)) =
            self.swarm_updater
                .ready_to_apply(self.active_epoch.0, &self.rules, &peer_hellos)
        {
            eprintln!(
                "[self-update] Applying verified release {} (build {}) via P2P swarm...",
                manifest.version, manifest.build_number
            );
            self.ledger.flush_wal()?;
            let snap = EpochStateSnapshot::capture(
                self.active_epoch,
                self.active_epoch_seed,
                &self.endurance_pool,
                self.unsettled_fee_bits,
                &self.committee,
                &self.validator_bundles,
            );
            let _ = save_epoch_state(&self.cfg.data_dir, &snap);
            let first_new_rule = self
                .swarm_updater
                .first_new_rule_epoch(manifest.build_number);
            if let Err(e) = self.swarm_updater.arm_health_watch(
                manifest.build_number,
                self.active_epoch.0,
                first_new_rule,
            ) {
                eprintln!("[upgrade] could not write the health watch for the switch: {e}");
            }
            let new_exe = crate::self_update::stage_atomic_binary_swap(
                self.cfg.network,
                &self.cfg.data_dir,
                &staged_path,
                &manifest,
            )?;
            return Ok(Some(new_exe));
        }
        Ok(None)
    }

    pub(super) fn on_post_epoch_sealed(&mut self, sealed_epoch: EpochId) {
        xcr_kernel::seal::record_seal_signals(
            &mut self.rules,
            sealed_epoch,
            &self.last_seal_shares,
        );
        let authors = super::seal_apply::seal_compute_by_author(&self.last_seal_shares);
        self.swarm_updater.on_epoch_sealed(
            sealed_epoch.0,
            &authors,
            self.ledger.release_keys_retired_at_epoch(),
        );
    }

    /// Pays out what has fallen due by `time_unix`: cancellable sends whose window has passed,
    /// held payments that expired unclaimed (back to their senders), Safety Vault withdrawals
    /// that have matured, and milestone pledges' due tranches and refunds. `time_unix` is a
    /// seal's time, so every node pays out the same things at the same point in the order.
    pub(super) fn settle_due_contracts(&mut self, time_unix: u64) -> io::Result<()> {
        if !self.ledger.cancellable_sends.is_empty() {
            crate::cancellable_sends::settle_due_cancellable_sends(
                &mut self.ledger,
                self.rules.rules_at(self.active_epoch),
                time_unix,
            )?;
        }
        if !self.ledger.held_payments.is_empty() {
            crate::pools_and_onboarding::refund_expired_held_payments(
                &self.chain,
                &mut self.ledger,
                time_unix,
            )?;
        }
        if !self.ledger.vaults.is_empty() {
            crate::vault_and_legacy::settle_matured_vault_withdrawals(
                &mut self.ledger,
                time_unix.saturating_mul(1_000),
            )?;
        }
        if !self.ledger.milestone_pledges.is_empty() {
            crate::contracts::settle_milestone_pledges(&mut self.ledger, time_unix)?;
        }
        Ok(())
    }

    /// Re-send unacknowledged state gossip, and dial discovered peers.
    pub(super) fn dial_peers(&mut self) -> io::Result<()> {
        // 0. Send again any state gossip a peer hasn't acknowledged.
        for (peer, msg) in self.gossip_outbox.due(self.last_maintenance) {
            let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, peer, &msg);
        }

        // 1. Dial discovered DHT peers not yet connected (expiring unanswered handshakes after 1.5s):
        self.pending_handshakes
            .retain(|_, (_, t)| t.elapsed() < Duration::from_millis(1_500));
        let targets: Vec<SocketAddr> = self.known_targets.iter().copied().collect();
        for target_addr in targets {
            // Only a unicast address of a family this node's socket speaks (IPv6 sockets reach
            // IPv4 peers too): a multicast or unspecified address would never be a peer, and
            // an unspecified one would reach this very host.
            if target_addr != self.actual_bind
                && self.endpoint.can_dial(&target_addr)
                && !self.sessions.contains_key(&target_addr)
                && !self.pending_handshakes.contains_key(&target_addr)
                && !self
                    .inbound_handshakes
                    .contains(&target_addr, Instant::now())
                && !self.hello_backoff.contains_key(&target_addr)
            {
                let _ = initiate_handshake(
                    &mut self.endpoint,
                    &self.identity,
                    self.inbound_handshakes.network_id(),
                    target_addr,
                    &mut self.pending_handshakes,
                    &mut self.handshake_counter,
                );
            }
        }

        Ok(())
    }

    /// Keep catch-up sync moving: re-ask for late pages, and give up on stalled peers.
    pub(super) fn drive_sync(&mut self) -> io::Result<()> {
        // 2. Retry in-flight `<1,200B` WAN sync cursor, and quarantine stalled/outdated sync peers:
        if let (Some(stalled_peer), Some(last_prog)) =
            (self.wan_sync.peer, self.wan_sync.last_progress_at)
            && last_prog.elapsed() >= Duration::from_millis(2_000)
        {
            // Try the next peer; initial sync only gives up (below) once no untried peer is left.
            self.failed_sync_peers.insert(stalled_peer, Instant::now());
            self.wan_sync = InFlightWanSync::default();
        }
        if self.awaiting_initial_sync {
            if self.wan_sync.peer.is_none()
                && let Some(&first_peer) = self.sessions.iter().find_map(|(addr, p)| {
                    (p.hello.is_some()
                        && !self
                            .failed_sync_peers
                            .get(addr)
                            .is_some_and(|t| t.elapsed() < Duration::from_secs(120)))
                    .then_some(addr)
                })
            {
                self.wan_sync.begin(first_peer);
                let _ = send_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    first_peer,
                    &P2pMessage::SyncChunkRequest {
                        snapshot_id: 0,
                        page: 0,
                    },
                );
            } else if self.boot_instant.elapsed() >= Duration::from_millis(1_500)
                && self.wan_sync.peer.is_none()
            {
                // Every peer was tried, and none answered with a snapshot (at start-up, before
                // Epoch 0 is sealed, none has one). Those peers are no worse for it: left set
                // aside, none of them could bring this node back for two minutes if it then
                // found itself behind them, or on another Epoch 0 seal than theirs.
                self.awaiting_initial_sync = false;
                self.failed_sync_peers.clear();
            }
        }
        if let Some(sync_peer) = self.wan_sync.peer {
            for request in self.wan_sync.requests_due(Instant::now()) {
                let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, sync_peer, &request);
            }
        }

        Ok(())
    }
}
