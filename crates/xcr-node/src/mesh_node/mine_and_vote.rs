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

//! Mining and sealing an epoch, retrying unfinished work and signing queued votes.

use super::*;

impl NodeState {
    /// Mine this epoch's shares and seal the epoch when it is due.
    pub(super) fn mine_and_seal(&mut self) -> io::Result<()> {
        // 3. Continuous multi-epoch PoNC mining and epoch sealing:
        if self.standby_locked
            && let Some(rx) = &self.btc_proof_rx
            && let Ok(proof) = rx.try_recv()
        {
            // Fetched from Bitcoin peers by the background thread; checked again here like a
            // proof from anywhere else.
            let _ = self.apply_genesis_proof(&proof, None);
        }

        let prev_tracked_epoch = lock_or_recover(&self.bg_gpu_zk_pool.state).epoch;
        if prev_tracked_epoch != self.active_epoch {
            self.epoch_start_tx_count = self.ledger.finalized_txs.len();
        }
        let epoch_tx_delta = self
            .ledger
            .finalized_txs
            .len()
            .saturating_sub(self.epoch_start_tx_count) as u32;
        let mining_active =
            !self.standby_locked && !self.awaiting_initial_sync && self.wan_sync.peer.is_none();
        let active_rules = self.rules.rules_at(self.active_epoch);
        let base_q8 = derive_epoch_difficulty_q8(active_rules, &self.last_seal_shares);
        let active_min_q8 = if active_rules.dynamic_ponc_difficulty
            && self.share_meta.len() < self.cfg.min_quorum_peers
        {
            let interval_ms = self.cfg.epoch_interval.as_millis().max(1) as u64;
            let elapsed_ms = self.epoch_started_at.elapsed().as_millis() as u64;
            let silent_extra = (elapsed_ms / interval_ms).saturating_sub(1);
            let emergency_floor = EMERGENCY_MIN_DIFFICULTY_Q8.min(
                active_rules
                    .min_cpu_zero_bits
                    .saturating_mul(DIFFICULTY_Q8_ONE_BIT),
            );
            let decay = (silent_extra.min(256) as u32).saturating_mul(DIFFICULTY_Q8_ONE_BIT);
            base_q8.saturating_sub(decay).max(emergency_floor)
        } else {
            base_q8
        };
        if self.share_dag.min_difficulty_q8 != active_min_q8 {
            self.share_dag.set_min_difficulty_q8(active_min_q8);
        }
        self.bg_ponc_pool.sync_epoch(
            self.active_epoch,
            self.active_epoch_seed,
            own_share_reward(active_rules, &self.local_reward_pk),
            self.rules.share_signal_bits_at(self.active_epoch),
            active_min_q8,
            active_rules,
            mining_active,
        );
        self.bg_gpu_zk_pool.sync_state(
            self.active_epoch,
            self.active_epoch_seed,
            own_share_reward(active_rules, &self.local_reward_pk),
            self.ledger.state_merkle_root(),
            epoch_tx_delta,
            mining_active,
        );

        if mining_active {
            if !self.has_mined_current_epoch && !self.share_meta.contains_key(&self.local_address) {
                if self.main_loop_mine_epoch != self.active_epoch {
                    self.main_loop_mine_epoch = self.active_epoch;
                    self.main_loop_mine_nonce =
                        self.active_epoch.0.wrapping_mul(131).wrapping_add(1);
                }
                let r = self.rules.rules_at(self.active_epoch);
                let sig_bits = self.rules.share_signal_bits_at(self.active_epoch);
                let (maybe_own_share, next_nonce) = ComputeShare::try_mine_cpu_share_budget(
                    self.active_epoch,
                    &self.active_epoch_seed,
                    self.local_address,
                    own_share_reward(r, &self.local_reward_pk),
                    Vec::new(),
                    self.main_loop_mine_nonce,
                    32,
                    sig_bits,
                    active_min_q8,
                    &r.ponc_vm,
                );
                self.main_loop_mine_nonce = next_nonce;
                if let Some(own_share) = maybe_own_share
                    && self.share_dag.upsert_best_cpu_share(own_share.clone()) == Ok(true)
                {
                    self.share_meta.insert(
                        self.local_address,
                        (self.local_val_pk, self.local_reward_pk),
                    );
                    self.has_mined_current_epoch = true;
                    PONC_LOCAL_EPOCH_WEIGHT.store(
                        self.share_dag.worker_weight(&self.local_address),
                        Ordering::Relaxed,
                    );
                    broadcast_encrypted(
                        &mut self.endpoint,
                        &mut self.sessions,
                        None,
                        &P2pMessage::GossipShare {
                            share: own_share,
                            author_pubkey: self.local_val_pk,
                            reward_pubkey: self.local_reward_pk,
                        },
                    );
                }
            }

            // Drain stronger PoNC shares discovered by background multi-core CPU worker threads:
            while let Ok(upgraded_share) = self.bg_ponc_pool.rx.try_recv() {
                if upgraded_share.epoch == self.active_epoch
                    && self.share_dag.upsert_best_cpu_share(upgraded_share.clone()) == Ok(true)
                {
                    self.share_meta.insert(
                        self.local_address,
                        (self.local_val_pk, self.local_reward_pk),
                    );
                    self.has_mined_current_epoch = true;
                    PONC_LOCAL_EPOCH_WEIGHT.store(
                        self.share_dag.worker_weight(&self.local_address),
                        Ordering::Relaxed,
                    );
                    broadcast_encrypted(
                        &mut self.endpoint,
                        &mut self.sessions,
                        None,
                        &P2pMessage::GossipShare {
                            share: upgraded_share,
                            author_pubkey: self.local_val_pk,
                            reward_pubkey: self.local_reward_pk,
                        },
                    );
                }
            }

            // Drain Tier-2 GPU `RecursiveZkState` shares produced when real epoch transactions flow:
            while let Ok(zk_share) = self.bg_gpu_zk_pool.rx.try_recv() {
                if zk_share.epoch == self.active_epoch
                    && self.share_dag.upsert_best_zk_share(zk_share.clone()) == Ok(true)
                {
                    self.share_meta.insert(
                        self.local_address,
                        (self.local_val_pk, self.local_reward_pk),
                    );
                    self.has_mined_current_epoch = true;
                    PONC_LOCAL_EPOCH_WEIGHT.store(
                        self.share_dag.worker_weight(&self.local_address),
                        Ordering::Relaxed,
                    );
                    broadcast_encrypted(
                        &mut self.endpoint,
                        &mut self.sessions,
                        None,
                        &P2pMessage::GossipShare {
                            share: zk_share,
                            author_pubkey: self.local_val_pk,
                            reward_pubkey: self.local_reward_pk,
                        },
                    );
                }
            }

            // Sealing: Epoch 0 by work alone, every later epoch by its committee's vote.
            self.drive_seal()?;
        }

        Ok(())
    }

    /// Reconcile finalised commits with peers, and retry votes that are overdue.
    pub(super) fn reconcile_and_retry(&mut self) -> io::Result<()> {
        // 5. Anti-entropy commit reconciliation every 350ms + WAN-safe 450ms vote retries:
        if self.last_anti_entropy.elapsed() >= Duration::from_millis(350) {
            self.last_anti_entropy = Instant::now();
            let summary = self.commit_tracker.recent_summary(24);
            if !summary.is_empty() {
                broadcast_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    None,
                    &P2pMessage::CommitSummary {
                        recent_tx_ids: summary,
                    },
                );
            }
            let deferred_senders: BTreeSet<Address> = self
                .commit_tracker
                .deferred
                .keys()
                .map(|&(s, _)| s)
                .collect();
            for sender in deferred_senders {
                let from_nonce = self
                    .ledger
                    .pockets
                    .get(&sender)
                    .map_or(0, |sp| sp.state.nonce);
                broadcast_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    None,
                    &P2pMessage::RequestSenderCommits { sender, from_nonce },
                );
            }
        }

        // This node's own vote on requests whose epoch closed before they gathered a quorum.
        let mut vote_again = Vec::new();
        for (&req_id, pending) in &mut self.pending_votes {
            if pending.last_retry.elapsed() >= Duration::from_millis(450) {
                pending.last_retry = Instant::now();
                if let Some(comm) = &self.committee
                    && pending.votes_epoch != comm.epoch
                {
                    pending.keep_votes_of(comm.epoch);
                    if comm.get_member(&self.local_address).is_some() {
                        vote_again.push((req_id, pending.tx.clone(), pending.value_commitment));
                    }
                }
                let missing_peers: Vec<SocketAddr> = self
                    .sessions
                    .iter()
                    .filter(|(_, p)| !pending.votes.iter().any(|(v, _)| v.validator == p.address))
                    .map(|(&addr, _)| addr)
                    .collect();
                if let TransactionKind::FastTransfer { from, nonce, .. } = &pending.tx.kind
                    && let Some(prev_nonce) = nonce.checked_sub(1)
                    && let Some(&prev_id) = self
                        .commit_tracker
                        .by_sender_nonce
                        .get(&(*from, prev_nonce))
                    && let Some(prev) = self.commit_tracker.by_id.get(&prev_id)
                {
                    let msg = prev.to_message();
                    for &peer_addr in &missing_peers {
                        let _ =
                            send_encrypted(&mut self.endpoint, &mut self.sessions, peer_addr, &msg);
                    }
                }
                for peer_addr in missing_peers {
                    let _ = send_encrypted(
                        &mut self.endpoint,
                        &mut self.sessions,
                        peer_addr,
                        &P2pMessage::QuorumVoteRequest {
                            request_id: req_id,
                            tx: pending.tx.clone(),
                            value_commitment: pending.value_commitment,
                            bulletproof_672: pending.bulletproof_672.clone(),
                        },
                    );
                }
            }
        }

        for (request_id, tx, value_commitment) in vote_again {
            // The same checks as for any vote: the payment must still be good as the ledger
            // stands in the new epoch.
            if validate_fast_transfer_state(
                &self.chain,
                &tx,
                &value_commitment,
                &self.ledger,
                &mut self.non_equivocation_locks,
                false,
                self.rules.rules_at(self.active_epoch).min_base_fee_bits,
                self.seal.last_seal_time_unix / 86_400,
                self.payment_guards.frozen_in(self.active_epoch),
            )
            .is_ok()
            {
                self.vote_queue.push(QueuedVote {
                    reply_to: None,
                    request_id,
                    tx_id: tx.id,
                });
                self.vote_queue_since.get_or_insert_with(Instant::now);
            }
        }

        // Forget peers that went away, so the peer counts mean "online now" and "seen today".
        if self.last_peer_sweep.elapsed() > Duration::from_secs(30) {
            self.last_peer_sweep = Instant::now();
            self.sessions
                .retain(|_, p| p.last_heard.elapsed() < PEER_SESSION_IDLE_DROP);
            self.hello_backoff
                .retain(|_, t| t.elapsed() < HELLO_BACKOFF);
            self.refresh_anchors();
            let worth_saving = self.peers_worth_saving();
            if !worth_saving.is_empty() && worth_saving != self.saved_peers {
                save_peers(&self.cfg.data_dir, &worth_saving);
                self.saved_peers = worth_saving;
            }
            self.peers_seen
                .retain(|_, t| t.elapsed() < PEER_SEEN_WINDOW);
        }
        // A peer that hasn't said `Hello` in time is on another release or run: drop it, and
        // don't dial it again for a while.
        // Still waiting for a peer's `Hello`: send ours again, in case it was lost.
        let waiting: Vec<SocketAddr> = self
            .sessions
            .iter()
            .filter(|(_, p)| p.hello.is_none() && p.hello_sent_at.elapsed() > HELLO_RESEND)
            .map(|(a, _)| *a)
            .collect();
        for addr in waiting {
            if let Some(p) = self.sessions.get_mut(&addr) {
                p.hello_sent = false;
            }
            self.send_hello(addr);
        }
        let silent: Vec<SocketAddr> = self
            .sessions
            .iter()
            .filter(|(_, p)| p.hello.is_none() && p.since.elapsed() > HELLO_DEADLINE)
            .map(|(a, _)| *a)
            .collect();
        for addr in silent {
            self.sessions.remove(&addr);
            self.hello_backoff.insert(addr, Instant::now());
        }

        let expired: Vec<u64> = self
            .pending_votes
            .iter()
            .filter(|(_, p)| p.started_at.elapsed() > Duration::from_millis(6_000))
            .map(|(&id, _)| id)
            .collect();
        for id in expired {
            if let Some(p) = self.pending_votes.remove(&id) {
                // A validator's vote for a payment binds it until the payment is applied
                // (`payment_guards`), so a request that ran out of time releases nothing.
                if !Self::is_real_client(p.client_addr) {
                    continue;
                }
                let resp = NodeRpcResponse::FastPayReceipt {
                    accepted: false,
                    tx_id: p.tx.id,
                    finality_latency_ms: 0,
                    fee_worker: Amount::ZERO,
                    fee_burned: Amount::ZERO,
                    new_state_root: self.ledger.state_merkle_root(),
                    message: "timed out awaiting distributed P2P quorum".to_owned(),
                };
                let _ = send_rpc_reply(&mut self.endpoint, p.client_addr, &resp);
            }
        }
        Ok(())
    }

    /// Attach known key bundles to the committee, keep recent committees, and sign queued votes.
    pub(super) fn sign_votes(&mut self) -> io::Result<()> {
        // Give the committee every member key bundle we know, so their votes can be checked.
        if let Some(c) = &mut self.committee {
            for addr in c.members_missing_key_bundles() {
                if let Some(bundle) = self.validator_bundles.get(&addr) {
                    c.attach_key_bundle(bundle);
                }
            }
        }
        // Keep recent committees so certificates from just before an epoch rotation still verify.
        if let Some(c) = &self.committee
            && self.committee_history.back().map(|h| h.epoch) != Some(c.epoch)
        {
            self.committee_history.push_back(c.clone());
            while self.committee_history.len() > COMMITTEE_HISTORY {
                self.committee_history.pop_front();
            }
        }

        // Adaptive batched voting (D6): sign queued votes as soon as nothing else is waiting, so
        // an idle validator signs a batch of one at once. While requests keep arriving, let them
        // join the batch for up to VOTE_BATCH_WINDOW, so one signature covers many transactions.
        if !self.vote_queue.is_empty()
            && (self.vote_queue.len() >= MAX_VOTE_BATCH
                || self
                    .vote_queue_since
                    .is_some_and(|t| t.elapsed() >= VOTE_BATCH_WINDOW)
                || !self.endpoint.has_pending_datagram())
        {
            self.vote_queue_since = None;
            // A vote binds this validator's later seal votes, so the record of it is on disk
            // before the vote is signed (`payment_guards`).
            if let Err(e) = self.save_payment_guards() {
                eprintln!("[guards] not voting: the payment votes could not be saved ({e})");
                self.vote_queue.clear();
            }
            if let Some(comm) = &self.committee {
                let signed = sign_vote_queue(
                    &mut self.vote_queue,
                    comm,
                    self.identity.validator_keypair_mut(),
                    &self.chain,
                );
                for sv in signed {
                    match sv.reply_to {
                        Some(peer) => {
                            let reply = P2pMessage::QuorumVoteReply {
                                request_id: sv.request_id,
                                tx_id: sv.tx_id,
                                validator: self.local_address,
                                epoch: sv.epoch,
                                proof: sv.proof,
                                vote_signature: sv.signature,
                            };
                            let _ = send_encrypted(
                                &mut self.endpoint,
                                &mut self.sessions,
                                peer,
                                &reply,
                            );
                        }
                        None => record_vote(
                            sv.request_id,
                            sv.tx_id,
                            BatchVote {
                                validator: self.local_address,
                                proof: sv.proof,
                                signature: sv.signature,
                            },
                            sv.epoch,
                            &self.chain,
                            &self.committee,
                            &mut self.pending_votes,
                            &mut self.vote_cache,
                            &mut self.commit_tracker,
                            &mut self.ledger,
                            &mut self.non_equivocation_locks,
                            &mut self.unsettled_fee_bits,
                            &mut self.endpoint,
                            &mut self.sessions,
                            &self.rules,
                        )?,
                    }
                }
            } else {
                self.vote_queue.clear();
            }
        }

        Ok(())
    }
}
