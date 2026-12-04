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

//! Moving the vote along: starting a round, running what the engine asks for, and applying the
//! seal the committee decided.

use super::*;

impl NodeState {
    /// Moves sealing along: seals Epoch 0 when this node's turn comes, and otherwise takes this
    /// node's part in the committee's vote on the active epoch's seal.
    pub(in crate::mesh_node) fn drive_seal(&mut self) -> io::Result<()> {
        let now = Instant::now();
        self.seal.known_work.refresh(
            self.active_epoch,
            &self.share_dag,
            &self.share_meta,
            now,
            known_work_grace(self.cfg.epoch_interval),
        );
        if self.active_epoch == EpochId(0) && self.committee.is_none() {
            return self.try_genesis_seal();
        }
        self.ensure_seal_round();

        // Begin voting once this node's own epoch timer has run out.
        let epoch_over = self.epoch_started_at.elapsed() >= self.cfg.epoch_interval;
        if let Some(round) = self.seal.round.as_mut()
            && !round.started
            && epoch_over
        {
            round.started = true;
            // From here on this member votes for no more pool spends of the epoch.
            if self.rules.rules_at(self.active_epoch).fast_pool_spends
                && let Err(e) = self.pool_book.begin_seal(self.active_epoch)
            {
                eprintln!("[pool] could not save that the seal vote began ({e})");
            }
            let Some(round) = self.seal.round.as_mut() else {
                return Ok(());
            };
            let actions = match load_seal_safety_state(&self.cfg.data_dir) {
                Some(state) if state.epoch == round.engine.epoch() => round.engine.resume(&state),
                _ => round.engine.start(),
            };
            self.run_seal_actions(actions, None)?;
        }

        // Timeouts the engine asked for.
        let mut due = Vec::new();
        if let Some(round) = self.seal.round.as_mut() {
            round.timers.retain(|&(at, timer_round, step)| {
                if at <= now {
                    due.push((at, timer_round, step));
                    false
                } else {
                    true
                }
            });
        }
        // One vote interval of grace, and only while a datagram is already waiting. A socket
        // that stays full past that still times out, so a silent proposer is replaced.
        let hold_ms = seal_timeouts(self.cfg.epoch_interval).prevote_ms;
        let defer = !due.is_empty()
            && self.endpoint.has_pending_datagram()
            && self.seal.round.as_ref().is_some_and(|round| {
                round
                    .timeout_hold_until
                    .is_none_or(|until| now < until)
            });
        if defer {
            if let Some(round) = self.seal.round.as_mut() {
                round
                    .timeout_hold_until
                    .get_or_insert_with(|| now + Duration::from_millis(hold_ms));
                round.timers.extend(due);
            }
        } else {
            if let Some(round) = self.seal.round.as_mut() {
                round.timeout_hold_until = None;
            }
            for (_, timer_round, step) in due {
                let Some(round) = self.seal.round.as_mut() else {
                    break;
                };
                let actions = round.engine.on_timeout(timer_round, step);
                self.run_seal_actions(actions, None)?;
            }
        }

        // Proposals held until the fees they settle were seen here.
        let waiting = self
            .seal
            .round
            .as_mut()
            .map(|round| std::mem::take(&mut round.awaiting_fees))
            .unwrap_or_default();
        for proposal in waiting {
            let current = self
                .seal
                .round
                .as_ref()
                .is_some_and(|round| proposal.round >= round.engine.round());
            if current {
                self.feed_seal_proposal(proposal, None)?;
            }
        }

        // A decided seal held back for the contract operations it lists, or for payments of
        // the Pockets it reserves.
        let decided_held = self.seal.round.as_ref().is_some_and(|round| {
            round
                .certificate
                .as_ref()
                .is_some_and(|certificate| round.bodies.contains_key(&certificate.seal_id))
        });
        if decided_held
            && let Some(certificate) = self
                .seal
                .round
                .as_mut()
                .and_then(|round| round.certificate.take())
        {
            self.on_seal_decided(certificate, None)?;
            if self.seal.round.is_none() {
                return Ok(());
            }
        }

        // Send this round's messages again at intervals: the vote only stays live if what one
        // honest member has seen reaches them all, including a member that was briefly cut off.
        let gossip_every =
            (self.cfg.epoch_interval / 4).clamp(Duration::from_millis(100), Duration::from_secs(1));
        if let Some(round) = self.seal.round.as_mut()
            && now.saturating_duration_since(round.last_gossip) >= gossip_every
        {
            round.last_gossip = now;
            let (proposal, votes) = round.engine.gossip_messages();
            let mut messages = Vec::with_capacity(votes.len() + 2);
            if let Some(body) = proposal.and_then(|p| round.bodies.get(&p.seal_id)) {
                if let Some(list) = body
                    .reserves
                    .pool
                    .and_then(|named| self.pool_book.lists.get(&named.digest))
                {
                    messages.push(P2pMessage::SealPoolSpends {
                        spends: list.spends.clone(),
                        releases: list.releases.clone(),
                    });
                }
                messages.push(body.message());
            }
            messages.extend(votes.into_iter().map(|vote| P2pMessage::SealVote { vote }));
            if let Some(certificate) = &round.certificate {
                messages.push(P2pMessage::RequestSeal {
                    epoch: certificate.epoch,
                    seal_id: certificate.seal_id,
                });
            }
            for message in &messages {
                broadcast_encrypted(&mut self.endpoint, &mut self.sessions, None, message);
            }
        }
        Ok(())
    }
}

impl NodeState {
    /// Applies a seal and moves this node to the next epoch: runs the contract operations it
    /// lists, in order and at its time, pays out what has fallen due by then, then pays the
    /// epoch's rewards. All of it is written to the WAL together. `link` is the seal with what
    /// proves it; it is recorded in the chain of applied seals first, so the record is never
    /// behind the ledger.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_seal(
        &mut self,
        epoch: EpochId,
        settled_fees: Amount,
        time_unix: u64,
        ops: &[Hash32],
        reserves: &SealReserves,
        shares: &[(ComputeShare, PublicKey, PublicKey)],
        verified: &VerifiedSeal,
        link: SealLink,
    ) -> io::Result<()> {
        let elects = link.header.next_committee_root;
        self.seal_chain.append(link, &self.validator_bundles)?;
        // The supply the seal's outcome was computed with: before its own operations.
        let supply = supply_before_seal(&self.ledger);
        self.ledger.begin_group();
        // Pool spends first: a certified spend is applied before any operation could touch its
        // nullifiers (`docs/CONSENSUS_PONC.md` §4.3.1).
        self.apply_sealed_pool_spends(epoch, reserves)?;
        self.run_sealed_contract_ops(epoch, time_unix, ops, reserves)?;
        apply_verified_seal(
            &mut self.rules,
            epoch,
            settled_fees,
            supply,
            time_unix,
            shares,
            verified,
            reserves,
            &mut self.active_epoch,
            &mut self.active_epoch_seed,
            &mut self.share_dag,
            &mut self.share_meta,
            &mut self.unsettled_fee_bits,
            &mut self.endurance_pool,
            &mut self.ledger,
            &mut self.stealth_announcements,
            Some(&self.cfg.data_dir),
            &mut self.committee,
            &mut self.last_seal_shares,
            &mut self.epoch_started_at,
            &mut self.has_mined_current_epoch,
        )?;
        self.after_seal_pool_spends(epoch)?;
        self.ledger.commit_group()?;
        tidy_ledger_after_seal(&mut self.ledger, epoch, time_unix);
        self.tidy_pool_spends(epoch);
        self.on_post_epoch_sealed(epoch);
        debug_assert!(
            self.committee
                .as_ref()
                .is_some_and(|c| xcr_kernel::seal::committee_root(c) == elects),
            "a seal elected another committee than its id commits to"
        );
        let _ = elects;
        // The state this node holds right after the seal, before any payment of the new epoch:
        // its precommits in the next seal attest this root, and joiners are served this state
        // once that seal's certificate does.
        let ledger_root = self.ledger.state_merkle_root();
        let root = self.pin_seal_snapshot(
            epoch,
            ledger_root,
            time_unix,
            ops,
            reserves,
            settled_fees,
            shares,
        );
        self.seal_chain.note_root(&self.cfg.data_dir, root);
        self.seal.round = None;
        self.seal.last_seal_time_unix = time_unix;
        // The seal opened an epoch and may have created or funded Pockets: certified payments
        // that waited for either can be applied now.
        self.commit_tracker
            .note_epoch_opened(self.active_epoch, time_unix);
        self.commit_tracker.retry_deferred(
            &mut self.ledger,
            &mut self.non_equivocation_locks,
            &mut self.unsettled_fee_bits,
            &self.rules,
        )?;
        // The epoch this validator's seal votes froze Pockets in is over, and payments it voted
        // for may have been applied.
        self.prune_payment_guards();
        self.seal.behind_since = None;
        self.seal.proven_behind = None;
        self.awaiting_initial_sync = false;
        Ok(())
    }

    /// Makes sure the vote for the active epoch exists, once the epoch's committee is known.
    pub(super) fn ensure_seal_round(&mut self) {
        let Some(committee) = self
            .committee
            .as_ref()
            .filter(|committee| committee.epoch == self.active_epoch)
        else {
            self.seal.round = None;
            return;
        };
        if self
            .seal
            .round
            .as_ref()
            .is_none_or(|round| round.engine.epoch() != self.active_epoch)
        {
            self.seal.round = SealEngine::new(
                self.chain,
                committee.clone(),
                &self.active_epoch_seed,
                Some(self.local_address),
                seal_timeouts(self.cfg.epoch_interval),
            )
            .map(|engine| SealRound {
                engine,
                started: false,
                bodies: BTreeMap::new(),
                rejected: BTreeSet::new(),
                awaiting_fees: Vec::new(),
                relayed: BTreeSet::new(),
                timers: Vec::new(),
                timeout_hold_until: None,
                last_gossip: Instant::now(),
                certificate: None,
                complained: BTreeSet::new(),
            });
        }
        // Members' quantum-safe keys may arrive after the committee is known.
        if let Some(round) = self.seal.round.as_mut() {
            for member in round.engine.committee().members_missing_key_bundles() {
                if let Some(bundle) = self.validator_bundles.get(&member) {
                    round.engine.attach_key_bundle(bundle);
                }
            }
        }
    }

    pub(in crate::mesh_node) fn sign_seal_message(&mut self, message: &Hash32) -> Vec<u8> {
        self.identity
            .validator_keypair_mut()
            .sign(message.as_bytes())
            .to_bytes()
    }

    /// Carries out what the engine asks for. `from` is the peer whose message led to it.
    pub(super) fn run_seal_actions(
        &mut self,
        actions: Vec<SealAction>,
        from: Option<SocketAddr>,
    ) -> io::Result<()> {
        let mut queue: VecDeque<SealAction> = actions.into();
        while let Some(action) = queue.pop_front() {
            match action {
                SealAction::Propose {
                    round,
                    valid_round,
                    seal_id,
                } => queue.extend(self.propose_seal(round, valid_round, seal_id)),
                SealAction::Vote {
                    round,
                    kind,
                    seal_id,
                } => queue.extend(self.cast_seal_vote(round, kind, seal_id)),
                SealAction::ScheduleTimeout {
                    round,
                    step,
                    after_ms,
                } => {
                    if let Some(state) = self.seal.round.as_mut() {
                        state.timers.push((
                            Instant::now() + Duration::from_millis(after_ms),
                            round,
                            step,
                        ));
                    }
                }
                SealAction::Decided(certificate) => {
                    // Whatever else was queued belongs to the vote this decision ends.
                    return self.on_seal_decided(certificate, from);
                }
                SealAction::Equivocation(evidence) => {
                    if let Some(state) = self.seal.round.as_ref()
                        && let Some(member) = evidence.verify(&self.chain, state.engine.committee())
                    {
                        eprintln!(
                            "[seal] committee member {member:?} signed two conflicting messages in epoch {}",
                            self.active_epoch.0
                        );
                    }
                }
            }
        }
        Ok(())
    }
}
