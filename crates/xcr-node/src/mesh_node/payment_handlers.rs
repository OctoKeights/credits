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

//! Handlers for shares, quorum votes, validator key bundles and payment commits from peers.

use super::*;

impl NodeState {
    pub(super) fn on_gossip_share(&mut self, src: SocketAddr, msg: P2pMessage) -> io::Result<Flow> {
        let P2pMessage::GossipShare {
            share,
            author_pubkey,
            reward_pubkey,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        {
            if self.standby_locked {
                return Ok(Flow::Continue);
            }
            if share.epoch > self.active_epoch {
                // Work for a later epoch: the network may have sealed epochs this node hasn't.
                // Its work can't be checked without that epoch's seed, so it proves nothing:
                // this only asks the peer for the missed seal. A whole-state sync starts only
                // once a peer proves with certified seals that this node is behind.
                if self.wan_sync.peer.is_none() && author_pubkey.to_address() == share.author {
                    self.catch_up_with(src, share.epoch);
                }
                return Ok(Flow::Continue);
            }
            let tx_claim_plausible = match &share.work {
                WorkProof::RecursiveZkState {
                    verified_tx_count, ..
                } => (*verified_tx_count as usize) <= self.ledger.finalized_txs.len().max(1),
                _ => true,
            };
            if tx_claim_plausible
                && take_peer_share(
                    &self.rules,
                    self.active_epoch,
                    &mut self.share_dag,
                    &mut self.share_meta,
                    &share,
                    author_pubkey,
                    reward_pubkey,
                )
            {
                broadcast_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    Some(src),
                    &P2pMessage::GossipShare {
                        share,
                        author_pubkey,
                        reward_pubkey,
                    },
                );
            }
        }
        Ok(Flow::Continue)
    }

    pub(super) fn on_quorum_vote_request(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::QuorumVoteRequest {
            request_id,
            tx,
            value_commitment,
            bulletproof_672,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        {
            if self.committee.is_some() {
                if self.ledger.finalized_txs.contains(&tx.id) {
                    self.vote_queue.push(QueuedVote {
                        reply_to: Some(src),
                        request_id,
                        tx_id: tx.id,
                    });
                    self.vote_queue_since.get_or_insert_with(Instant::now);
                } else if let TransactionKind::FastTransfer { from, nonce, .. } = &tx.kind {
                    let local_nonce = self.ledger.pockets.get(from).map(|sp| sp.state.nonce);
                    if local_nonce.is_none_or(|cur| cur < *nonce) {
                        let _ = send_encrypted(
                            &mut self.endpoint,
                            &mut self.sessions,
                            src,
                            &P2pMessage::RequestSenderCommits {
                                sender: *from,
                                from_nonce: local_nonce.unwrap_or(0),
                            },
                        );
                    } else if validate_fast_transfer_state(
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
                        if self.verified_cache.get(&tx.id)
                            == Some(&verified_key(&tx, &value_commitment))
                        {
                            self.non_equivocation_locks.insert((*from, *nonce), tx.id);
                            self.remember_locked_payment(&tx, value_commitment, &bulletproof_672);
                            self.vote_queue.push(QueuedVote {
                                reply_to: Some(src),
                                request_id,
                                tx_id: tx.id,
                            });
                            self.vote_queue_since.get_or_insert_with(Instant::now);
                        } else if let Some(waiters) = self.in_flight_peer_votes.get_mut(&tx.id) {
                            if !waiters.contains(&(src, request_id)) {
                                waiters.push((src, request_id));
                            }
                        } else if let Some(sender) = SenderKey::of(&tx, &self.ledger) {
                            self.in_flight_peer_votes
                                .insert(tx.id, vec![(src, request_id)]);
                            let _ = self.bp_pool.job_tx.send(VerifyTask::PeerVote {
                                peer_addr: src,
                                request_id,
                                tx,
                                sender,
                                value_commitment,
                                bulletproof_672,
                            });
                        }
                    }
                }
            }
        }
        Ok(Flow::Continue)
    }

    pub(super) fn on_quorum_vote_reply(
        &mut self,
        _src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::QuorumVoteReply {
            request_id,
            tx_id,
            validator,
            epoch,
            proof,
            vote_signature,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        {
            let vote = BatchVote {
                validator,
                proof,
                signature: vote_signature,
            };
            // A vote for a pool spend this node collects (`pool_spend_handlers.rs`).
            if request_id & POOL_REQUEST_BIT != 0 {
                self.record_pool_vote(request_id, tx_id, vote, epoch);
                return Ok(Flow::Continue);
            }
            record_vote(
                request_id,
                tx_id,
                vote,
                epoch,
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
            )?;
        }
        Ok(Flow::Continue)
    }

    pub(super) fn on_validator_key_bundle(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::ValidatorKeyBundle { bundle } = msg else {
            unreachable!("dispatched by message type")
        };
        {
            // Answer the first bundle on a session with ours, so both sides have both.
            if self.bundle_sent_to.insert(src) {
                let _ = send_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    src,
                    &P2pMessage::ValidatorKeyBundle {
                        bundle: self.identity.validator_key_bundle().clone(),
                    },
                );
            }
            // A bundle determines its own address; keep it if that validator is known
            // (has a share or sits on a committee), or while there's room.
            let pk = PublicKey {
                scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
                merkle_root: bundle.commitment(),
            };
            let addr = pk.to_address();
            let known = self.share_meta.get(&addr).is_some_and(|(v, _)| *v == pk)
                || self
                    .committee
                    .as_ref()
                    .is_some_and(|c| c.get_member(&addr).is_some());
            if !self.validator_bundles.contains_key(&addr)
                && (known || self.validator_bundles.len() < MAX_VALIDATOR_BUNDLES)
            {
                if let Some(c) = &mut self.committee {
                    c.attach_key_bundle(&bundle);
                }
                for h in &mut self.committee_history {
                    h.attach_key_bundle(&bundle);
                }
                self.seal_chain.learn_bundle(&bundle);
                self.validator_bundles.insert(addr, bundle.clone());
                broadcast_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    Some(src),
                    &P2pMessage::ValidatorKeyBundle { bundle },
                );
            }
        }
        Ok(Flow::Continue)
    }

    pub(super) fn on_finality_commit(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::FinalityCommit {
            tx,
            fee_worker,
            fee_burned,
            certificate,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        {
            if self.standby_locked {
                return Ok(Flow::Continue);
            }
            let commit = CertifiedCommit {
                tx,
                fee_worker,
                fee_burned,
                certificate,
            };
            // Commits are relayed, so most nodes hear each one more than once.
            // A copy already applied, or already waiting for an earlier nonce,
            // needs no second certificate check.
            if self.ledger.finalized_txs.contains(&commit.tx.id)
                || self.commit_tracker.is_deferred(&commit.tx)
            {
                return Ok(Flow::Continue);
            }
            // Only a quorum certificate makes a transaction final: never apply a
            // commit on a peer's word alone.
            if verify_certified_commit(
                &commit,
                &self.chain,
                &self.committee,
                &self.committee_history,
                &mut self.vote_cache,
                &self.rules,
            ) && self.commit_tracker.apply_or_defer(
                &commit,
                &mut self.ledger,
                &mut self.non_equivocation_locks,
                &mut self.unsettled_fee_bits,
                &self.rules,
            )? {
                broadcast_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    Some(src),
                    &commit.to_message(),
                );
            }
        }
        Ok(Flow::Continue)
    }

    pub(super) fn on_commit_summary(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::CommitSummary { recent_tx_ids } = msg else {
            unreachable!("dispatched by message type")
        };
        {
            let missing: Vec<Hash32> = recent_tx_ids
                .into_iter()
                .filter(|id| !self.ledger.finalized_txs.contains(id))
                .take(24)
                .collect();
            if !missing.is_empty() {
                let _ = send_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    src,
                    &P2pMessage::RequestCommits {
                        missing_tx_ids: missing,
                    },
                );
            }
        }
        Ok(Flow::Continue)
    }

    pub(super) fn on_request_commits(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::RequestCommits { missing_tx_ids } = msg else {
            unreachable!("dispatched by message type")
        };
        {
            for id in missing_tx_ids.into_iter().take(24) {
                if let Some(stored) = self.commit_tracker.by_id.get(&id).cloned() {
                    let _ = send_encrypted(
                        &mut self.endpoint,
                        &mut self.sessions,
                        src,
                        &stored.to_message(),
                    );
                }
            }
        }
        Ok(Flow::Continue)
    }

    pub(super) fn on_request_sender_commits(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::RequestSenderCommits { sender, from_nonce } = msg else {
            unreachable!("dispatched by message type")
        };
        {
            for n in from_nonce..from_nonce.saturating_add(16) {
                if let Some(&id) = self.commit_tracker.by_sender_nonce.get(&(sender, n))
                    && let Some(stored) = self.commit_tracker.by_id.get(&id)
                {
                    let _ = send_encrypted(
                        &mut self.endpoint,
                        &mut self.sessions,
                        src,
                        &stored.to_message(),
                    );
                } else {
                    break;
                }
            }
        }
        Ok(Flow::Continue)
    }
}
