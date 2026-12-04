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

//! Seal proposals, votes and decisions arriving from peers.

use super::*;

impl NodeState {
    /// Gives the engine a proposal whose contents this node holds, with its verdict on them.
    pub(super) fn feed_seal_proposal(
        &mut self,
        proposal: SealProposal,
        from: Option<SocketAddr>,
    ) -> io::Result<()> {
        let now_unix = current_unix_secs();
        let Some(state) = self.seal.round.as_ref() else {
            return Ok(());
        };
        // What a member makes of the seal's pool spends (`docs/CONSENSUS_PONC.md` §4.3.1).
        let pool_reserves = state
            .bodies
            .get(&proposal.seal_id)
            .filter(|_| state.engine.is_validator() && !state.rejected.contains(&proposal.seal_id))
            .map(|body| body.reserves.clone());
        let pool_verdict = match pool_reserves {
            Some(reserves) => self.judge_seal_pool_spends(&reserves, from),
            None => None,
        };
        let Some(state) = self.seal.round.as_ref() else {
            return Ok(());
        };
        let mut reserve_check = None;
        let mut reserves = None;
        let verdict = if state.rejected.contains(&proposal.seal_id) {
            Verdict::Invalid
        } else if let Some(body) = state.bodies.get(&proposal.seal_id) {
            if !state.engine.is_validator() {
                Verdict::Valid
            } else if !self.contract_ops.missing(&body.ops).is_empty() {
                Verdict::AwaitingOps
            } else if let Some(pool_verdict) = pool_verdict {
                pool_verdict
            } else {
                let check = check_reserves(&body.reserves, &self.ledger);
                if check.pocket_ahead.is_some() {
                    // A payment from a reserved Pocket became final after the seal was built.
                    Verdict::Invalid
                } else if !check.ready() {
                    reserve_check = Some(check);
                    Verdict::AwaitingReserves
                } else {
                    reserves = Some(body.reserves.clone());
                    judge_seal(
                        body,
                        proposal.valid_round.is_none(),
                        now_unix,
                        self.seal.last_seal_time_unix,
                        self.seal_time_cap_epoch(),
                        &self.seal.known_work,
                        &self.share_dag,
                        &self.share_meta,
                        self.unsettled_fee_bits,
                    )
                }
            }
        } else {
            return Ok(());
        };
        // A validator that finds a seal valid may go on to vote for it, in this round or a
        // later one, so its promise about the Pockets the seal reserves is made now.
        let verdict = match (verdict, reserves) {
            (Verdict::Valid, Some(reserves)) if !self.bind_to_seal(&reserves) => Verdict::Invalid,
            (verdict, _) => verdict,
        };
        if matches!(
            verdict,
            Verdict::AwaitingFees | Verdict::AwaitingOps | Verdict::AwaitingReserves
        ) {
            let Some(state) = self.seal.round.as_mut() else {
                return Ok(());
            };
            let ops = match verdict {
                Verdict::AwaitingOps => state
                    .bodies
                    .get(&proposal.seal_id)
                    .map(|body| body.ops.clone()),
                _ => None,
            };
            let held = state
                .awaiting_fees
                .iter()
                .any(|p| p.round == proposal.round && p.seal_id == proposal.seal_id);
            if !held && state.awaiting_fees.len() < MAX_AWAITING_FEES {
                state.awaiting_fees.push(proposal);
            }
            if let Some(ops) = ops {
                self.request_missing_ops(&ops, from);
            }
            if let Some(check) = reserve_check {
                self.request_reserved_inputs(&check, from);
            }
            return Ok(());
        }
        let Some(state) = self.seal.round.as_mut() else {
            return Ok(());
        };
        let actions = state
            .engine
            .on_proposal(proposal, verdict == Verdict::Valid);
        self.run_seal_actions(actions, from)
    }

    /// A member's proposal for the active epoch's seal, with the seal's contents.
    pub(in crate::mesh_node) fn on_seal_proposal(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::SealProposal {
            proposal,
            time_unix,
            settled_fees,
            shares,
            ops,
            reserves,
            next_epoch_seed,
            next_committee_root,
            endurance_after,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        if self.standby_locked || self.wan_sync.peer.is_some() {
            return Ok(Flow::Continue);
        }
        if proposal.epoch > self.active_epoch {
            self.request_missed_seal(src);
            return Ok(Flow::Continue);
        }
        if proposal.epoch < self.active_epoch {
            return Ok(Flow::Continue);
        }
        self.ensure_seal_round();
        let chain = self.chain;
        let prev_seal_id = self.seal_chain.last_seal_id(&chain);
        let Some(state) = self.seal.round.as_mut() else {
            return Ok(Flow::Continue);
        };
        // Peers send a round's proposal again at intervals; one this node has already checked
        // needs nothing more.
        if state.relayed.contains(&(proposal.round, proposal.seal_id)) {
            return Ok(Flow::Continue);
        }
        let decided_on_it = state
            .certificate
            .as_ref()
            .is_some_and(|certificate| certificate.seal_id == proposal.seal_id);
        // A proposal for a round far ahead of this node's waits until the node gets there
        // (peers send it again), unless the committee has already decided on that very seal.
        let near = proposal.round
            <= state
                .engine
                .round()
                .saturating_add(xcr_consensus::MAX_PROPOSAL_ROUNDS_AHEAD);
        if !near && !decided_on_it {
            return Ok(Flow::Continue);
        }
        // Cheap checks first: the proposer's turn and signature, then that the contents and the
        // outcome the proposer claims are the ones the proposal names. Only then is the work in
        // the shares verified, and the outcome computed again here.
        if proposal.proposer != state.engine.proposer(proposal.round)
            || !proposal.verify_signature(&chain, state.engine.committee())
        {
            return Ok(Flow::Continue);
        }
        let claimed = SealHeader {
            epoch: proposal.epoch,
            epoch_seed: self.active_epoch_seed,
            prev_seal_id,
            time_unix,
            body_digest: seal_body_digest(&ops, &reserves, settled_fees, &shares),
            next_epoch_seed,
            next_committee_root,
            endurance_after,
        };
        let id = seal_header_id(&chain, &claimed);
        if id != proposal.seal_id {
            return Ok(Flow::Continue);
        }
        if !state.bodies.contains_key(&id) && !state.rejected.contains(&id) {
            // One seal per round is examined, plus whichever seal the committee has decided
            // on. A second, different seal from a round's proposer is only evidence against it.
            if state.engine.proposal(proposal.round).is_some() && !decided_on_it {
                state.relayed.insert((proposal.round, id));
                let actions = state.engine.on_proposal(proposal, false);
                self.run_seal_actions(actions, Some(src))?;
                return Ok(Flow::Continue);
            }
            // Keep a bounded number of seals: the one from the oldest round goes first, never
            // the one this validator is locked on.
            if state.bodies.len() >= MAX_SEAL_BODIES {
                let locked = state.engine.locked().map(|(_, locked_id)| locked_id);
                let oldest = state
                    .bodies
                    .iter()
                    .filter(|(held, _)| Some(**held) != locked)
                    .min_by_key(|(_, body)| body.proposal.round)
                    .map(|(held, _)| *held);
                if let Some(oldest) = oldest {
                    state.bodies.remove(&oldest);
                    state.relayed.retain(|(_, seen)| *seen != oldest);
                }
            }
            match verify_seal_shares(
                &self.rules,
                proposal.epoch,
                &self.active_epoch_seed,
                &self.last_seal_shares,
                &shares,
            ) {
                Ok(verified) => {
                    let place = SealPlace {
                        rules: &self.rules,
                        epoch: proposal.epoch,
                        epoch_seed: self.active_epoch_seed,
                        prev_seal_id,
                        endurance: self.endurance_pool,
                        supply: supply_before_seal(&self.ledger),
                    };
                    let (header, next_committee) = header_of(
                        &place,
                        time_unix,
                        &ops,
                        &reserves,
                        settled_fees,
                        &shares,
                        &verified,
                    );
                    if header == claimed {
                        let authors =
                            author_shares(&shares, |author| verified.author_weight(author));
                        state.bodies.insert(
                            id,
                            SealBody {
                                proposal: proposal.clone(),
                                time_unix,
                                ops: ops.clone(),
                                reserves: reserves.clone(),
                                settled_fees,
                                shares: shares.clone(),
                                verified,
                                authors,
                                header,
                                next_committee,
                            },
                        );
                    } else {
                        // The proposer named a next committee, seed or Endurance Pool that the
                        // seal does not lead to.
                        state.rejected.insert(id);
                    }
                }
                Err(_) => {
                    state.rejected.insert(id);
                }
            }
        }
        if state.relayed.insert((proposal.round, id)) && !decided_on_it {
            broadcast_encrypted(
                &mut self.endpoint,
                &mut self.sessions,
                Some(src),
                &P2pMessage::SealProposal {
                    proposal: proposal.clone(),
                    time_unix,
                    settled_fees,
                    shares,
                    ops,
                    reserves,
                    next_epoch_seed,
                    next_committee_root,
                    endurance_after,
                },
            );
        }
        if decided_on_it {
            if let Some(certificate) = self
                .seal
                .round
                .as_mut()
                .and_then(|state| state.certificate.take())
            {
                self.on_seal_decided(certificate, Some(src))?;
            }
            return Ok(Flow::Continue);
        }
        self.feed_seal_proposal(proposal, Some(src))?;
        Ok(Flow::Continue)
    }

    /// A member's prevote or precommit.
    pub(in crate::mesh_node) fn on_seal_vote(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::SealVote { vote } = msg else {
            unreachable!("dispatched by message type")
        };
        if self.standby_locked || self.wan_sync.peer.is_some() {
            return Ok(Flow::Continue);
        }
        if vote.epoch > self.active_epoch {
            self.request_missed_seal(src);
            return Ok(Flow::Continue);
        }
        if vote.epoch < self.active_epoch {
            return Ok(Flow::Continue);
        }
        self.ensure_seal_round();
        let Some(state) = self.seal.round.as_mut() else {
            return Ok(Flow::Continue);
        };
        let held = state.engine.holds_vote(&vote);
        let actions = state.engine.on_vote(vote.clone());
        if !held && state.engine.holds_vote(&vote) {
            // New here, so pass it on: votes must reach every member.
            broadcast_encrypted(
                &mut self.endpoint,
                &mut self.sessions,
                Some(src),
                &P2pMessage::SealVote { vote },
            );
        }
        self.run_seal_actions(actions, Some(src))?;
        Ok(Flow::Continue)
    }

    /// The committee's decision, as a certificate of its members' precommits.
    pub(in crate::mesh_node) fn on_seal_commit(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::SealCommit { certificate } = msg else {
            unreachable!("dispatched by message type")
        };
        if self.standby_locked || self.wan_sync.peer.is_some() {
            return Ok(Flow::Continue);
        }
        if certificate.epoch > self.active_epoch {
            self.request_missed_seal(src);
            return Ok(Flow::Continue);
        }
        if certificate.epoch < self.active_epoch {
            return Ok(Flow::Continue);
        }
        self.ensure_seal_round();
        if self
            .seal
            .round
            .as_ref()
            .is_some_and(|round| certificate.verify(&self.chain, round.engine.committee()))
        {
            self.note_proven_behind(certificate.epoch, src);
        } else if self.holds_provisional_genesis() {
            // A decision this node's committee did not make: the seal may follow another
            // Epoch 0 than this node's.
            self.on_rival_genesis_seal(src, &SealProof::Certified(certificate));
            return Ok(Flow::Continue);
        }
        let Some(state) = self.seal.round.as_mut() else {
            return Ok(Flow::Continue);
        };
        let actions = state.engine.on_certificate(certificate);
        self.run_seal_actions(actions, Some(src))?;
        Ok(Flow::Continue)
    }
}
