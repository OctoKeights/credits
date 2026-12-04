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

//! The node's side of private payments (`docs/CONSENSUS_PONC.md` §4.3.1): a wallet's pool
//! spend, the committee's votes and certificates, and the lists seals carry. The rules are in
//! `pool_spends.rs`.

use super::*;

use xcr_kernel::seal::Verdict as SealVerdict;
use xcr_net::{MAX_REQUESTED_POOL_SPENDS, SealPoolSpendList};
use xcr_stark::pool_tx::note_bytes;

/// A pool spend this node is collecting votes for.
pub(super) struct PendingPoolSpend {
    pub(super) spend_id: Hash32,
    pub(super) digest: Hash32,
    pub(super) epoch: EpochId,
    pub(super) client: Option<SocketAddr>,
    pub(super) votes: Vec<(BatchVote, u64)>,
    pub(super) signed_weight: u64,
}

/// Most pool spends one node collects votes for at once.
const MAX_PENDING_POOL_SPENDS: usize = 4_096;

fn pool_receipt(
    ledger: &PersistentLedger,
    id: Hash32,
    accepted: bool,
    msg: &str,
) -> NodeRpcResponse {
    NodeRpcResponse::ContractReceipt {
        accepted,
        contract_id: id,
        amount: Amount::ZERO,
        new_state_root: ledger.state_merkle_root(),
        message: if accepted {
            msg.to_owned()
        } else {
            format!("rejected: {msg}")
        },
    }
}

impl NodeState {
    /// Whether pool spends go through the committee's vote in the active epoch.
    pub(super) fn fast_pool_spends(&self) -> bool {
        self.rules.rules_at(self.active_epoch).fast_pool_spends
    }

    fn pool_min_fee(&self) -> u64 {
        self.rules.rules_at(self.active_epoch).min_base_fee_bits
    }

    /// Whether `tx_bytes` is a pool spend this node confirms by committee vote, rather than run
    /// as a contract operation.
    pub(super) fn takes_fast_pool_spend(&self, tx_bytes: &[u8]) -> bool {
        self.fast_pool_spends()
            && xcr_stark::pool_tx::PoolTx::from_bytes(tx_bytes).is_some_and(|tx| is_fast_spend(&tx))
    }

    /// A wallet's pool spend: checks it, keeps it and asks the committee to vote for it. The
    /// wallet is answered once a quorum has certified it, or at once if it is refused.
    pub(super) fn rpc_pool_spend(&mut self, src: SocketAddr, tx_bytes: &[u8]) -> io::Result<Flow> {
        let reply = |node: &mut Self, id: Hash32, ok: bool, msg: &str| {
            let answer = pool_receipt(&node.ledger, id, ok, msg);
            let _ = send_rpc_reply(&mut node.endpoint, src, &answer);
        };
        if self.standby_locked || self.committee.is_none() {
            reply(
                self,
                Hash32::ZERO,
                false,
                "no committee yet: try again shortly",
            );
            return Ok(Flow::Continue);
        }
        let Some(spend) = PoolSpend::decode(&self.chain, tx_bytes) else {
            reply(self, Hash32::ZERO, false, "malformed pool spend");
            return Ok(Flow::Continue);
        };
        if self.ledger.spent_nullifiers.contains(&spend.id) {
            reply(self, spend.id, true, "pool spend already settled");
            return Ok(Flow::Continue);
        }
        if self.pool_book.certs.contains_key(&spend.id) {
            reply(
                self,
                spend.id,
                true,
                "pool spend final (certified by the committee)",
            );
            return Ok(Flow::Continue);
        }
        if self.pool_book.conflicts_with_final(&spend) {
            reply(
                self,
                spend.id,
                false,
                "double spend: another spend of this note is already final",
            );
            return Ok(Flow::Continue);
        }
        // A spend held already had its proof verified here.
        let held = self.pool_book.held.contains_key(&spend.id);
        if let Err(why) = check_spend(
            &self.chain,
            &spend,
            &self.ledger,
            self.pool_min_fee(),
            &self.ledger.pq_pool_fast.anchors,
            !held,
        ) {
            reply(self, spend.id, false, why);
            return Ok(Flow::Continue);
        }
        if !held {
            self.pool_book.hold(spend.clone(), self.active_epoch);
        }
        if self.pending_pool_votes.len() >= MAX_PENDING_POOL_SPENDS {
            reply(
                self,
                spend.id,
                false,
                "this node is busy: send again shortly",
            );
            return Ok(Flow::Continue);
        }
        self.next_vote_req_id = self.next_vote_req_id.wrapping_add(1);
        let request_id = POOL_REQUEST_BIT | (self.next_vote_req_id & !POOL_REQUEST_BIT);
        self.pending_pool_votes.insert(
            request_id,
            PendingPoolSpend {
                spend_id: spend.id,
                digest: pool_spend_vote_digest(&self.chain, &spend.id),
                epoch: self.active_epoch,
                client: Some(src),
                votes: Vec::new(),
                signed_weight: 0,
            },
        );
        broadcast_encrypted(
            &mut self.endpoint,
            &mut self.sessions,
            None,
            &P2pMessage::PoolSpendVoteRequest {
                request_id,
                tx_bytes: spend.bytes.clone(),
            },
        );
        self.vote_pool_spend(None, request_id, &spend)
    }

    /// This member's vote for `spend`, if it may give one: recorded on disk, signed for the
    /// active epoch's committee, and sent to `reply_to` (or counted here).
    pub(super) fn vote_pool_spend(
        &mut self,
        reply_to: Option<SocketAddr>,
        request_id: u64,
        spend: &PoolSpend,
    ) -> io::Result<Flow> {
        let epoch = self.active_epoch;
        let Some(committee) = self.committee.as_ref().filter(|c| c.epoch == epoch) else {
            return Ok(Flow::Continue);
        };
        if committee.get_member(&self.local_address).is_none() {
            return Ok(Flow::Continue);
        }
        let cap = member_vote_cap(self.rules.rules_at(epoch).max_committee_members);
        if self.pool_book.may_vote(epoch, spend, cap).is_err() {
            return Ok(Flow::Continue);
        }
        // The vote binds this member's seal vote: it is on disk before it is signed.
        if let Err(e) = self.pool_book.record_vote(epoch, spend) {
            eprintln!("[pool] not voting: the vote could not be saved ({e})");
            return Ok(Flow::Continue);
        }
        let digest = pool_spend_vote_digest(&self.chain, &spend.id);
        let Some(batch) = VoteBatch::new(vec![digest]) else {
            return Ok(Flow::Continue);
        };
        let signature = batch.sign(self.identity.validator_keypair_mut(), &self.chain, epoch);
        let Some(proof) = batch.proof(0) else {
            return Ok(Flow::Continue);
        };
        match reply_to {
            Some(peer) => {
                let _ = send_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    peer,
                    &P2pMessage::QuorumVoteReply {
                        request_id,
                        tx_id: digest,
                        validator: self.local_address,
                        epoch,
                        proof,
                        vote_signature: signature,
                    },
                );
            }
            None => self.record_pool_vote(
                request_id,
                digest,
                BatchVote {
                    validator: self.local_address,
                    proof,
                    signature,
                },
                epoch,
            ),
        }
        Ok(Flow::Continue)
    }

    /// Counts one member's vote for a pool spend this node collects; at a quorum the spend is
    /// certified, sent to every node and the wallet is told it is final.
    pub(super) fn record_pool_vote(
        &mut self,
        request_id: u64,
        digest: Hash32,
        vote: BatchVote,
        epoch: EpochId,
    ) {
        let (Some(committee), Some(pending)) = (
            self.committee.as_ref(),
            self.pending_pool_votes.get_mut(&request_id),
        ) else {
            return;
        };
        if committee.epoch != epoch || pending.epoch != epoch || pending.digest != digest {
            return;
        }
        if pending
            .votes
            .iter()
            .any(|(v, _)| v.validator == vote.validator)
        {
            return;
        }
        let Some(weight) = vote.verify(&self.chain, committee, &digest, Some(&mut self.vote_cache))
        else {
            return;
        };
        pending.votes.push((vote, weight));
        pending.signed_weight = pending.signed_weight.saturating_add(weight);
        if pending.signed_weight < committee.quorum_threshold() {
            return;
        }
        let threshold = committee.quorum_threshold();
        let Some(done) = self.pending_pool_votes.remove(&request_id) else {
            return;
        };
        let certificate = QuorumCertificate::minimal(epoch, done.votes, threshold);
        self.pool_book.certify(done.spend_id, certificate.clone());
        broadcast_encrypted(
            &mut self.endpoint,
            &mut self.sessions,
            None,
            &P2pMessage::PoolSpendCommit {
                tx_id: done.spend_id,
                certificate,
            },
        );
        if let Some(client) = done.client {
            let answer = pool_receipt(
                &self.ledger,
                done.spend_id,
                true,
                "private payment final: certified by the committee; it settles at the next seal",
            );
            let _ = send_rpc_reply(&mut self.endpoint, client, &answer);
        }
    }

    /// A peer asks this member to vote for a pool spend, or passes one on.
    pub(super) fn on_pool_spend_vote_request(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::PoolSpendVoteRequest {
            request_id,
            tx_bytes,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        if self.standby_locked || !self.fast_pool_spends() {
            return Ok(Flow::Continue);
        }
        let Some(spend) = PoolSpend::decode(&self.chain, &tx_bytes) else {
            return Ok(Flow::Continue);
        };
        if !self.pool_book.held.contains_key(&spend.id) {
            let frozen_candidate = spend.nullifiers.iter().any(|nf| {
                self.ledger
                    .pq_pool_fast
                    .frozen_candidates(nf)
                    .is_some_and(|(_, c)| c.contains(&spend.id))
            });
            // A frozen spend is kept (a certificate may release it) once its proof verifies.
            let fine = if frozen_candidate {
                spend.tx.verify_proof(&self.chain).is_ok()
            } else {
                check_spend(
                    &self.chain,
                    &spend,
                    &self.ledger,
                    self.pool_min_fee(),
                    &self.ledger.pq_pool_fast.anchors,
                    true,
                )
                .is_ok()
            };
            if !fine || !self.pool_book.hold(spend.clone(), self.active_epoch) {
                return Ok(Flow::Continue);
            }
            // Pass it on once, so every node, and the next seal's proposer, holds it.
            broadcast_encrypted(
                &mut self.endpoint,
                &mut self.sessions,
                Some(src),
                &P2pMessage::PoolSpendVoteRequest {
                    request_id: 0,
                    tx_bytes: spend.bytes.clone(),
                },
            );
        }
        if request_id != 0 {
            return self.vote_pool_spend(Some(src), request_id, &spend);
        }
        Ok(Flow::Continue)
    }

    /// A pool spend's certificate from a peer: kept once it verifies against the committee of
    /// its epoch, and passed on.
    pub(super) fn on_pool_spend_commit(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::PoolSpendCommit { tx_id, certificate } = msg else {
            unreachable!("dispatched by message type")
        };
        if self.standby_locked || self.pool_book.certs.contains_key(&tx_id) {
            return Ok(Flow::Continue);
        }
        let digest = pool_spend_vote_digest(&self.chain, &tx_id);
        let verified =
            committee_for_epoch(&self.committee, &self.committee_history, certificate.epoch)
                .is_some_and(|c| {
                    certificate.verify(&self.chain, c, &digest, Some(&mut self.vote_cache))
                });
        if !verified || !self.pool_book.certify(tx_id, certificate.clone()) {
            return Ok(Flow::Continue);
        }
        broadcast_encrypted(
            &mut self.endpoint,
            &mut self.sessions,
            Some(src),
            &P2pMessage::PoolSpendCommit { tx_id, certificate },
        );
        if !self.pool_book.held.contains_key(&tx_id) {
            let _ = send_encrypted(
                &mut self.endpoint,
                &mut self.sessions,
                src,
                &P2pMessage::RequestPoolSpends { ids: vec![tx_id] },
            );
        }
        Ok(Flow::Continue)
    }

    /// A seal's pool-spend list.
    pub(super) fn on_seal_pool_spends(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::SealPoolSpends { spends, releases } = msg else {
            unreachable!("dispatched by message type")
        };
        let list = SealPoolSpendList { spends, releases };
        if self.fast_pool_spends() && self.pool_book.keep_list(list.clone()) {
            let missing = self.pool_book.missing(&list);
            self.request_pool_spends(&missing, Some(src));
        }
        Ok(Flow::Continue)
    }

    /// Answers a request for a seal's pool-spend list.
    pub(super) fn on_request_seal_pool_spends(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::RequestSealPoolSpends { digest } = msg else {
            unreachable!("dispatched by message type")
        };
        if let Some(list) = self.pool_book.lists.get(&digest) {
            let _ = send_encrypted(
                &mut self.endpoint,
                &mut self.sessions,
                src,
                &P2pMessage::SealPoolSpends {
                    spends: list.spends.clone(),
                    releases: list.releases.clone(),
                },
            );
        }
        Ok(Flow::Continue)
    }

    /// Answers a request for pool spends this node holds, with their certificates.
    pub(super) fn on_request_pool_spends(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::RequestPoolSpends { ids } = msg else {
            unreachable!("dispatched by message type")
        };
        for id in ids.into_iter().take(MAX_REQUESTED_POOL_SPENDS) {
            if let Some((spend, _)) = self.pool_book.held.get(&id) {
                let message = P2pMessage::PoolSpendVoteRequest {
                    request_id: 0,
                    tx_bytes: spend.bytes.clone(),
                };
                let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, src, &message);
            }
            if let Some(certificate) = self.pool_book.certs.get(&id) {
                let message = P2pMessage::PoolSpendCommit {
                    tx_id: id,
                    certificate: certificate.clone(),
                };
                let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, src, &message);
            }
        }
        Ok(Flow::Continue)
    }

    /// Asks `from` (or every peer) for pool spends this node lacks.
    pub(super) fn request_pool_spends(&mut self, ids: &[Hash32], from: Option<SocketAddr>) {
        for chunk in ids.chunks(MAX_REQUESTED_POOL_SPENDS) {
            let message = P2pMessage::RequestPoolSpends {
                ids: chunk.to_vec(),
            };
            match from {
                Some(peer) => {
                    let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, peer, &message);
                }
                None => broadcast_encrypted(&mut self.endpoint, &mut self.sessions, None, &message),
            }
        }
    }

    /// Asks for the pool-spend list a seal's reserves name.
    pub(super) fn request_seal_pool_list(&mut self, digest: Hash32, from: Option<SocketAddr>) {
        let message = P2pMessage::RequestSealPoolSpends { digest };
        match from {
            Some(peer) => {
                let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, peer, &message);
            }
            None => broadcast_encrypted(&mut self.endpoint, &mut self.sessions, None, &message),
        }
    }

    /// The pool-spend list a seal's reserves name, if this node holds it: `Some(empty)` for a
    /// seal with none.
    pub(super) fn seal_pool_list(&self, reserves: &SealReserves) -> Option<SealPoolSpendList> {
        match &reserves.pool {
            None => Some(SealPoolSpendList::default()),
            Some(named) => self.pool_book.lists.get(&named.digest).cloned(),
        }
    }

    /// What a member makes of a proposed seal's pool spends (`docs/CONSENSUS_PONC.md` §4.3.1).
    /// `None` when it may vote for the seal as far as they go; otherwise the verdict.
    pub(super) fn judge_seal_pool_spends(
        &mut self,
        reserves: &SealReserves,
        from: Option<SocketAddr>,
    ) -> Option<SealVerdict> {
        let epoch = self.active_epoch;
        if !self.rules.rules_at(epoch).fast_pool_spends {
            return reserves.pool.is_some().then_some(SealVerdict::Invalid);
        }
        // From now on this member votes for no pool spend of this epoch.
        if let Err(e) = self.pool_book.begin_seal(epoch) {
            eprintln!("[pool] not judging the seal: could not save that its vote began ({e})");
            return Some(SealVerdict::Invalid);
        }
        let Some(list) = self.seal_pool_list(reserves) else {
            if let Some(named) = reserves.pool {
                self.request_seal_pool_list(named.digest, from);
            }
            return Some(SealVerdict::AwaitingOps);
        };
        match self
            .pool_book
            .judge_list(epoch, &list, &self.ledger.pq_pool_fast)
        {
            ListVerdict::Fine => None,
            ListVerdict::Missing(ids) => {
                self.request_pool_spends(&ids, from);
                Some(SealVerdict::AwaitingOps)
            }
            ListVerdict::Refused(why) => {
                eprintln!("[pool] refusing a seal for epoch {}: {why}", epoch.0);
                // Pass on the spends this member voted for, so the next proposer lists them.
                let mine: Vec<Vec<u8>> = self
                    .pool_book
                    .my_votes
                    .keys()
                    .filter_map(|id| self.pool_book.held.get(id))
                    .map(|(spend, _)| spend.bytes.clone())
                    .collect();
                for tx_bytes in mine {
                    broadcast_encrypted(
                        &mut self.endpoint,
                        &mut self.sessions,
                        None,
                        &P2pMessage::PoolSpendVoteRequest {
                            request_id: 0,
                            tx_bytes,
                        },
                    );
                }
                Some(SealVerdict::Invalid)
            }
        }
    }

    /// Applies the pool spends a decided seal lists, before its contract operations.
    pub(super) fn apply_sealed_pool_spends(
        &mut self,
        epoch: EpochId,
        reserves: &SealReserves,
    ) -> io::Result<()> {
        let rules = *self.rules.rules_at(epoch);
        if !rules.fast_pool_spends {
            return Ok(());
        }
        // A decided seal is held back until its list and every listed spend are here, so a
        // missing list is never read as an empty one.
        let Some(list) = self.seal_pool_list(reserves) else {
            return Err(io::Error::other(
                "a decided seal's pool-spend list is not here",
            ));
        };
        if list.is_empty() {
            return Ok(());
        }
        let held = &self.pool_book.held;
        let lookup = |id: &Hash32| held.get(id).map(|(spend, _)| spend.clone());
        let outcomes = apply_seal_pool_spends(
            &self.chain,
            epoch,
            &list,
            &lookup,
            &mut self.ledger,
            &mut self.stealth_announcements,
            Some(&self.cfg.data_dir),
            &mut self.unsettled_fee_bits,
            &rules,
        )?;
        for (id, state) in outcomes {
            self.pool_book.note_status_now(id, state, epoch.0);
        }
        Ok(())
    }

    /// After a seal: the next anchor, and what the book no longer needs.
    pub(super) fn after_seal_pool_spends(&mut self, sealed: EpochId) -> io::Result<()> {
        if self.rules.rules_at(EpochId(sealed.0 + 1)).fast_pool_spends {
            record_seal_anchor(&mut self.ledger)?;
        }
        Ok(())
    }

    /// Tidies up once a seal is applied: votes collected for the epoch it closed can no longer
    /// form a certificate, so their wallets are told to send again.
    pub(super) fn tidy_pool_spends(&mut self, sealed: EpochId) {
        self.pool_book.after_seal(&self.ledger, sealed);
        let expired: Vec<u64> = self
            .pending_pool_votes
            .iter()
            .filter(|(_, p)| p.epoch <= sealed)
            .map(|(id, _)| *id)
            .collect();
        for id in expired {
            let Some(pending) = self.pending_pool_votes.remove(&id) else {
                continue;
            };
            if let Some(client) = pending.client {
                let settled = self.ledger.spent_nullifiers.contains(&pending.spend_id);
                let msg = if settled {
                    "private payment settled by the seal"
                } else {
                    "not certified before the seal: send the same transaction again"
                };
                let answer = pool_receipt(&self.ledger, pending.spend_id, settled, msg);
                let _ = send_rpc_reply(&mut self.endpoint, client, &answer);
            }
        }
    }

    /// Where a pool spend stands, for a wallet.
    pub(super) fn rpc_pool_spend_status(&mut self, src: SocketAddr, tx_id: Hash32) {
        let (mut state, epoch) = self
            .pool_book
            .status
            .get(&tx_id)
            .copied()
            .unwrap_or((xcr_net::POOL_SPEND_UNKNOWN, 0));
        if self.ledger.spent_nullifiers.contains(&tx_id) {
            state = xcr_net::POOL_SPEND_SETTLED;
        } else if self.pool_book.certs.contains_key(&tx_id) {
            state = xcr_net::POOL_SPEND_FINAL;
        }
        let notes = match state {
            xcr_net::POOL_SPEND_FINAL | xcr_net::POOL_SPEND_SETTLED => self
                .pool_book
                .held
                .get(&tx_id)
                .map(|(spend, _)| spend.tx.outputs.iter().map(note_bytes).collect())
                .or_else(|| self.pool_book.settled_outputs.get(&tx_id).cloned())
                .unwrap_or_default(),
            _ => Vec::new(),
        };
        let answer = NodeRpcResponse::PoolSpendStatus {
            tx_id,
            state,
            epoch,
            notes,
        };
        let _ = send_rpc_reply(&mut self.endpoint, src, &answer);
    }
}
