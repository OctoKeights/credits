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

//! Inside the engine: starting a round, casting this validator's vote, counting weight, and
//! deciding.

use super::*;

impl SealEngine {
    pub(super) fn schedule(&self, round: u32, step: SealStep, actions: &mut Vec<SealAction>) {
        actions.push(SealAction::ScheduleTimeout {
            round,
            step,
            after_ms: self.timeouts.for_step(step, round),
        });
    }

    pub(super) fn start_round(&mut self, round: u32, actions: &mut Vec<SealAction>) {
        self.round = round;
        self.step = SealStep::Propose;
        for rounds in self.future_rounds.values_mut() {
            rounds.retain(|r| *r > round);
        }
        self.future_rounds.retain(|_, rounds| !rounds.is_empty());
        let Some(me) = self.me else {
            return;
        };
        if self.proposer(round) == me && !self.proposals.contains_key(&round) {
            actions.push(SealAction::Propose {
                round,
                valid_round: self.valid.map(|(r, _)| r),
                seal_id: self.valid.map(|(_, id)| id),
            });
        }
        self.schedule(round, SealStep::Propose, actions);
    }

    /// Emits a vote for the current round unless this validator already signed a different one
    /// for the same round and step (which it must never do).
    pub(super) fn cast(
        &mut self,
        kind: SealVoteKind,
        seal_id: Option<Hash32>,
        actions: &mut Vec<SealAction>,
    ) {
        if self.me.is_none() {
            return;
        }
        let key = (self.round, kind);
        match self.signed.get(&key) {
            Some(previous) if *previous != seal_id => return,
            _ => {}
        }
        self.signed.insert(key, seal_id);
        actions.push(SealAction::Vote {
            round: self.round,
            kind,
            seal_id,
        });
    }

    /// Decides whether to hold `validator`'s vote for a round ahead of ours, keeping only its
    /// latest [`MAX_FUTURE_VOTE_ROUNDS_PER_VALIDATOR`] future rounds.
    pub(super) fn admit_future_round(&mut self, validator: &Address, round: u32) -> bool {
        let weight = self
            .committee
            .get_member(validator)
            .map_or(0, |member| member.weight);
        let rounds = self.future_rounds.entry(*validator).or_default();
        if rounds.contains(&round) {
            return true;
        }
        if rounds.len() >= MAX_FUTURE_VOTE_ROUNDS_PER_VALIDATOR {
            let oldest = *rounds.iter().next().expect("non-empty");
            if round < oldest {
                return false;
            }
            rounds.remove(&oldest);
            for kind in [SealVoteKind::Prevote, SealVoteKind::Precommit] {
                if let Some(set) = self.votes.get_mut(&(oldest, kind)) {
                    set.remove(validator, weight);
                }
            }
        }
        rounds.insert(round);
        true
    }

    pub(super) fn weight_for(
        &self,
        round: u32,
        kind: SealVoteKind,
        seal_id: &Option<Hash32>,
    ) -> u64 {
        self.votes
            .get(&(round, kind))
            .map_or(0, |set| set.weight_for(seal_id))
    }

    pub(super) fn total_weight_in(&self, round: u32, kind: SealVoteKind) -> u64 {
        self.votes.get(&(round, kind)).map_or(0, |set| set.total)
    }

    /// A seal that has a quorum of precommits in some round, with the smallest certificate.
    pub(super) fn find_decision(&self) -> Option<SealCertificate> {
        let threshold = self.committee.quorum_threshold();
        for ((round, kind), set) in &self.votes {
            if *kind != SealVoteKind::Precommit {
                continue;
            }
            let Some(seal_id) = set
                .weight_for
                .iter()
                .find_map(|(id, weight)| id.filter(|_| *weight >= threshold))
            else {
                continue;
            };
            let mut signers: Vec<(u64, Address, Hash32, &Vec<u8>)> = set
                .votes
                .iter()
                .filter(|(_, (id, _, _))| *id == Some(seal_id))
                .filter_map(|(validator, (_, root, sig))| {
                    let member = self.committee.get_member(validator)?;
                    Some((member.weight, *validator, *root, sig))
                })
                .collect();
            signers.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
            let mut precommits = Vec::new();
            let mut weight = 0u64;
            for (w, validator, state_root, sig) in signers {
                if weight >= threshold {
                    break;
                }
                weight = weight.saturating_add(w);
                precommits.push(SealPrecommit {
                    validator,
                    state_root,
                    signature: sig.clone(),
                });
            }
            if weight >= threshold {
                return Some(SealCertificate {
                    epoch: self.committee.epoch,
                    round: *round,
                    seal_id,
                    precommits,
                });
            }
        }
        None
    }

    /// The highest round above ours in which members holding more than a third of the weight
    /// have voted. At least one of them is honest, so that round has really begun.
    pub(super) fn round_to_skip_to(&self) -> Option<u32> {
        let total = u128::from(self.committee.total_weight());
        let mut ahead: Vec<(u32, u64)> = self
            .highest_round
            .iter()
            .filter(|(_, round)| **round > self.round)
            .filter_map(|(validator, round)| {
                Some((*round, self.committee.get_member(validator)?.weight))
            })
            .collect();
        ahead.sort_by_key(|(round, _)| std::cmp::Reverse(*round));
        let mut weight = 0u128;
        for (round, w) in ahead {
            weight += u128::from(w);
            if weight * 3 > total {
                return Some(round);
            }
        }
        None
    }

    /// Applies every rule of the algorithm that the current state enables, until none does.
    pub(super) fn evaluate(&mut self, actions: &mut Vec<SealAction>) {
        loop {
            if self.decided.is_some() {
                return;
            }
            if let Some(certificate) = self.find_decision() {
                self.step = SealStep::Decided;
                self.decided = Some(certificate.clone());
                actions.push(SealAction::Decided(certificate));
                return;
            }
            if !self.started || self.me.is_none() {
                return;
            }
            if let Some(round) = self.round_to_skip_to() {
                self.start_round(round, actions);
                continue;
            }

            let round = self.round;
            let threshold = self.committee.quorum_threshold();
            let proposal = self.proposals.get(&round).map(|entry| {
                (
                    entry.proposal.seal_id,
                    entry.proposal.valid_round,
                    entry.valid,
                )
            });

            // A proposal arrives while we wait for one: prevote it, or nil.
            if self.step == SealStep::Propose
                && let Some((seal_id, valid_round, valid)) = proposal
                && valid_round.is_none_or(|vr| {
                    self.weight_for(vr, SealVoteKind::Prevote, &Some(seal_id)) >= threshold
                })
            {
                let lock_allows = match (self.locked, valid_round) {
                    (None, _) => true,
                    (Some((_, locked_id)), None) => locked_id == seal_id,
                    (Some((locked_round, locked_id)), Some(vr)) => {
                        locked_round <= vr || locked_id == seal_id
                    }
                };
                let choice = (valid && lock_allows).then_some(seal_id);
                self.cast(SealVoteKind::Prevote, choice, actions);
                self.step = SealStep::Prevote;
                continue;
            }

            // A quorum has prevoted something: don't wait for the rest forever.
            if self.step == SealStep::Prevote
                && self.total_weight_in(round, SealVoteKind::Prevote) >= threshold
                && self.prevote_timeout_armed.insert(round)
            {
                self.schedule(round, SealStep::Prevote, actions);
            }

            // A quorum has prevoted the round's valid proposal: lock and precommit it.
            if matches!(self.step, SealStep::Prevote | SealStep::Precommit)
                && !self.quorum_prevote_handled.contains(&round)
                && let Some((seal_id, _, true)) = proposal
                && self.weight_for(round, SealVoteKind::Prevote, &Some(seal_id)) >= threshold
            {
                self.quorum_prevote_handled.insert(round);
                self.valid = Some((round, seal_id));
                if self.step == SealStep::Prevote {
                    self.locked = Some((round, seal_id));
                    self.cast(SealVoteKind::Precommit, Some(seal_id), actions);
                    self.step = SealStep::Precommit;
                }
                continue;
            }

            // A quorum has prevoted nil: this round can't decide.
            if self.step == SealStep::Prevote
                && self.weight_for(round, SealVoteKind::Prevote, &None) >= threshold
            {
                self.cast(SealVoteKind::Precommit, None, actions);
                self.step = SealStep::Precommit;
                continue;
            }

            // A quorum has precommitted without agreeing: move on after a short wait.
            if self.total_weight_in(round, SealVoteKind::Precommit) >= threshold
                && self.precommit_timeout_armed.insert(round)
            {
                self.schedule(round, SealStep::Precommit, actions);
            }
            return;
        }
    }
}
