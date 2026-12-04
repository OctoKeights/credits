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

//! This node's own part in the vote: proposing a seal, binding its ledger to one, voting, and
//! acting on the decision.

use super::*;

impl NodeState {
    /// This node's turn to propose: builds a seal from the work it holds (or takes up again the
    /// seal the engine names), signs the proposal and sends it.
    pub(super) fn propose_seal(
        &mut self,
        round: u32,
        valid_round: Option<u32>,
        reuse: Option<Hash32>,
    ) -> Vec<SealAction> {
        let epoch = self.active_epoch;
        // A new seal is built from the work this node holds; a seal the committee came close
        // to deciding in an earlier round is proposed again as it was.
        let fresh = match reuse {
            Some(_) => None,
            None => {
                let shares = select_seal_shares(&self.share_dag, &self.share_meta);
                let Ok(verified) = verify_seal_shares(
                    &self.rules,
                    epoch,
                    &self.active_epoch_seed,
                    &self.last_seal_shares,
                    &shares,
                ) else {
                    return Vec::new();
                };
                if verified.voting_author_count() == 0 {
                    return Vec::new();
                }
                // The clock, kept within the floor and cap from the last seal (§4.2.4): after a
                // halt the seal is dated at the cap and consensus time catches up seal by seal.
                let time_unix = xcr_kernel::seal::proposed_seal_time(
                    current_unix_secs(),
                    self.seal.last_seal_time_unix,
                    self.seal_time_cap_epoch().map(epoch_interval_ms),
                );
                let settled_fees = Amount::from_bits(self.unsettled_fee_bits.max(0) as u64);
                let (ops, mut reserves) = self.choose_seal_ops();
                // Every pool spend this node holds for the epoch, its own votes first
                // (`docs/CONSENSUS_PONC.md` §4.3.1). Proposing is voting: from now on it votes
                // for no more pool spends of this epoch.
                if self.rules.rules_at(epoch).fast_pool_spends {
                    if self.pool_book.begin_seal(epoch).is_err() {
                        return Vec::new();
                    }
                    let list = self.pool_book.build_list(
                        &self.chain,
                        epoch,
                        &self.ledger,
                        self.rules.rules_at(epoch).min_base_fee_bits,
                    );
                    reserves.pool = list.reference();
                    if !list.is_empty() {
                        broadcast_encrypted(
                            &mut self.endpoint,
                            &mut self.sessions,
                            None,
                            &P2pMessage::SealPoolSpends {
                                spends: list.spends.clone(),
                                releases: list.releases.clone(),
                            },
                        );
                        self.pool_book.keep_list(list);
                    }
                }
                let (header, next_committee) = header_of(
                    &self.seal_place(),
                    time_unix,
                    &ops,
                    &reserves,
                    settled_fees,
                    &shares,
                    &verified,
                );
                Some((
                    time_unix,
                    ops,
                    reserves,
                    settled_fees,
                    shares,
                    verified,
                    header,
                    next_committee,
                ))
            }
        };
        let id = match (&fresh, reuse) {
            (Some((.., header, _)), _) => seal_header_id(&self.chain, header),
            (None, Some(id)) => id,
            (None, None) => return Vec::new(),
        };
        let signature = self.sign_seal_message(&seal_proposal_message(
            &self.chain,
            epoch,
            round,
            valid_round,
            &id,
        ));
        let proposal = SealProposal {
            epoch,
            round,
            valid_round,
            seal_id: id,
            proposer: self.local_address,
            signature,
        };
        // Proposing a seal is voting for it: the same promise not to vote for payments from
        // the Pockets it reserves comes first.
        let reserves = match &fresh {
            Some((_, _, reserves, ..)) => Some(reserves.clone()),
            None => self
                .seal
                .round
                .as_ref()
                .and_then(|state| state.bodies.get(&id))
                .map(|body| body.reserves.clone()),
        };
        if !reserves.is_some_and(|reserves| self.bind_to_seal(&reserves)) {
            return Vec::new();
        }
        let Some(state) = self.seal.round.as_mut() else {
            return Vec::new();
        };
        if let Some((
            time_unix,
            ops,
            reserves,
            settled_fees,
            shares,
            verified,
            header,
            next_committee,
        )) = fresh
        {
            let authors = author_shares(&shares, |author| verified.author_weight(author));
            state.bodies.entry(id).or_insert(SealBody {
                proposal: proposal.clone(),
                time_unix,
                ops,
                reserves,
                settled_fees,
                shares,
                verified,
                authors,
                header,
                next_committee,
            });
        }
        let Some(body) = state.bodies.get(&id) else {
            return Vec::new();
        };
        // The body keeps the proposal first seen for it; this round's is the one sent.
        let mut message = body.message();
        if let P2pMessage::SealProposal { proposal: sent, .. } = &mut message {
            *sent = proposal.clone();
        }
        state.relayed.insert((round, id));
        let actions = state.engine.on_proposal(proposal, true);
        broadcast_encrypted(&mut self.endpoint, &mut self.sessions, None, &message);
        actions
    }

    /// Binds this validator to a seal it is about to accept as valid, and so may vote for
    /// (`payment_guards`). Refuses if it has voted for a payment from a Pocket the seal
    /// reserves and has not seen that payment applied: the payment may already be final, and
    /// the seal's operations would run ahead of it. Otherwise records, on disk, that it will
    /// vote for no payment from those Pockets until the epoch is sealed. Returns whether the
    /// validator may accept the seal.
    pub(super) fn bind_to_seal(&mut self, reserves: &SealReserves) -> bool {
        if let Some((pocket, number)) = self.reserve_blocked_by_payment(reserves) {
            self.adopt_unfinished_payment(pocket, number);
            return false;
        }
        match self.freeze_reserved_pockets(reserves.pockets.iter().map(|(pocket, _)| *pocket)) {
            Ok(()) => true,
            Err(e) => {
                eprintln!(
                    "[seal] not accepting a seal in epoch {}: the Pockets it reserves could \
                     not be saved ({e})",
                    self.active_epoch.0
                );
                false
            }
        }
    }

    /// Signs and sends a vote the engine decided on, after putting it on disk: a validator that
    /// restarts must never sign a second, different vote for the same round.
    pub(super) fn cast_seal_vote(
        &mut self,
        round: u32,
        kind: SealVoteKind,
        seal_id: Option<Hash32>,
    ) -> Vec<SealAction> {
        let epoch = self.active_epoch;
        // A member that votes on the seal votes for no more pool spends of the epoch, and that
        // is on disk first (`docs/CONSENSUS_PONC.md` §4.3.1).
        if self.rules.rules_at(epoch).fast_pool_spends
            && let Err(e) = self.pool_book.begin_seal(epoch)
        {
            eprintln!(
                "[seal] not voting in epoch {}: could not save that its vote began ({e})",
                epoch.0
            );
            return Vec::new();
        }
        // This validator attests the state it held right after the seal that opened the epoch.
        let state_root = self.seal_chain.last_root();
        let Some(state) = self.seal.round.as_ref() else {
            return Vec::new();
        };
        if let Err(e) = save_seal_safety_state(&self.cfg.data_dir, &state.engine.safety_state()) {
            eprintln!(
                "[seal] not voting in epoch {}: the vote could not be saved ({e})",
                epoch.0
            );
            return Vec::new();
        }
        let signature = self.sign_seal_message(&seal_vote_message(
            &self.chain,
            epoch,
            round,
            kind,
            seal_id.as_ref(),
            &state_root,
        ));
        let vote = SealVote {
            epoch,
            round,
            kind,
            seal_id,
            state_root,
            validator: self.local_address,
            signature,
        };
        broadcast_encrypted(
            &mut self.endpoint,
            &mut self.sessions,
            None,
            &P2pMessage::SealVote { vote: vote.clone() },
        );
        self.seal
            .round
            .as_mut()
            .map(|state| state.engine.on_vote(vote))
            .unwrap_or_default()
    }

    /// The committee decided. Applies the seal if this node holds it and every contract
    /// operation it lists, and otherwise asks for what is missing.
    pub(super) fn on_seal_decided(
        &mut self,
        certificate: SealCertificate,
        from: Option<SocketAddr>,
    ) -> io::Result<()> {
        let Some(mut state) = self.seal.round.take() else {
            return Ok(());
        };
        let Some(body) = state.bodies.remove(&certificate.seal_id) else {
            let request = P2pMessage::RequestSeal {
                epoch: certificate.epoch,
                seal_id: certificate.seal_id,
            };
            state.certificate = Some(certificate);
            self.seal.round = Some(state);
            match from {
                Some(peer) => {
                    let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, peer, &request);
                }
                None => broadcast_encrypted(&mut self.endpoint, &mut self.sessions, None, &request),
            }
            return Ok(());
        };
        // The seal's operations run only on the Pockets and stealth outputs it reserves, as
        // they stood when the committee voted: wait for payments this node has yet to apply.
        let mut held_back = self.request_missing_ops(&body.ops, from);
        // And every pool spend it lists, and the list itself.
        if self.rules.rules_at(certificate.epoch).fast_pool_spends {
            match self.seal_pool_list(&body.reserves) {
                None => {
                    if let Some(named) = body.reserves.pool {
                        self.request_seal_pool_list(named.digest, from);
                    }
                    held_back = true;
                }
                Some(list) => {
                    let missing = self.pool_book.missing(&list);
                    if !missing.is_empty() {
                        self.request_pool_spends(&missing, from);
                        held_back = true;
                    }
                }
            }
        }
        if !held_back {
            let check = check_reserves(&body.reserves, &self.ledger);
            if let Some(pocket) = check.pocket_ahead {
                // More than two thirds of the committee would have had to break their word for
                // this. The node cannot run the seal on its ledger; it stays here until it
                // syncs the state the rest of the network holds.
                if state.complained.insert(certificate.seal_id) {
                    eprintln!(
                        "[seal] the seal decided for epoch {} reserves Pocket {} at an earlier \
                         payment than this node has applied; waiting to sync",
                        certificate.epoch.0,
                        pocket.short_hex()
                    );
                }
                held_back = true;
            } else if !check.ready() {
                self.request_reserved_inputs(&check, from);
                held_back = true;
            }
        }
        if held_back {
            // `drive_seal` comes back to this once what is missing is here.
            state.bodies.insert(certificate.seal_id, body);
            state.certificate = Some(certificate);
            self.seal.round = Some(state);
            return Ok(());
        }
        let epoch = certificate.epoch;
        let commit = P2pMessage::SealCommit {
            certificate: certificate.clone(),
        };
        let proposal = body.message();
        let link = body.link(certificate.clone());
        self.apply_seal(
            epoch,
            body.settled_fees,
            body.time_unix,
            &body.ops,
            &body.reserves,
            &body.shares,
            &body.verified,
            link,
        )?;
        self.seal.remember(DecidedSeal {
            epoch,
            seal_id: certificate.seal_id,
            body: proposal,
            commit: Some(commit.clone()),
        });
        // Tell everyone: a member that missed the last votes learns the decision from this.
        broadcast_encrypted(&mut self.endpoint, &mut self.sessions, None, &commit);
        Ok(())
    }
}
