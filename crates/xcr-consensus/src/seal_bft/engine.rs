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

//! The seal engine: one epoch's vote, driven by the proposals, votes, timeouts and certificates
//! its host feeds it.

use super::*;

#[derive(Clone, Debug, Default)]
pub(super) struct VoteSet {
    /// Each validator's vote: the seal (or nil), the state root it signed with, its signature.
    pub(super) votes: BTreeMap<Address, (Option<Hash32>, Hash32, Vec<u8>)>,
    pub(super) weight_for: BTreeMap<Option<Hash32>, u64>,
    pub(super) total: u64,
}

impl VoteSet {
    pub(super) fn insert(
        &mut self,
        validator: Address,
        seal_id: Option<Hash32>,
        state_root: Hash32,
        sig: Vec<u8>,
        weight: u64,
    ) {
        if self
            .votes
            .insert(validator, (seal_id, state_root, sig))
            .is_none()
        {
            let entry = self.weight_for.entry(seal_id).or_insert(0);
            *entry = entry.saturating_add(weight);
            self.total = self.total.saturating_add(weight);
        }
    }

    pub(super) fn remove(&mut self, validator: &Address, weight: u64) {
        if let Some((seal_id, _, _)) = self.votes.remove(validator) {
            if let Some(entry) = self.weight_for.get_mut(&seal_id) {
                *entry = entry.saturating_sub(weight);
                if *entry == 0 {
                    self.weight_for.remove(&seal_id);
                }
            }
            self.total = self.total.saturating_sub(weight);
        }
    }

    pub(super) fn weight_for(&self, seal_id: &Option<Hash32>) -> u64 {
        self.weight_for.get(seal_id).copied().unwrap_or(0)
    }
}

#[derive(Clone, Debug)]
pub(super) struct ProposalEntry {
    pub(super) proposal: SealProposal,
    pub(super) valid: bool,
}

/// The agreement state machine for one epoch's seal. See the module documentation.
#[derive(Clone, Debug)]
pub struct SealEngine {
    pub(super) chain: ChainDomain,
    pub(super) committee: QuorumCommittee,
    pub(super) proposer_order: Vec<Address>,
    /// This node's validator address, if it is a member of the committee.
    pub(super) me: Option<Address>,
    pub(super) timeouts: SealTimeouts,
    pub(super) started: bool,
    pub(super) round: u32,
    pub(super) step: SealStep,
    pub(super) locked: Option<(u32, Hash32)>,
    pub(super) valid: Option<(u32, Hash32)>,
    pub(super) proposals: BTreeMap<u32, ProposalEntry>,
    pub(super) votes: BTreeMap<(u32, SealVoteKind), VoteSet>,
    /// Highest round each member has been seen voting in.
    pub(super) highest_round: BTreeMap<Address, u32>,
    /// Rounds ahead of ours for which each member's votes are held.
    pub(super) future_rounds: BTreeMap<Address, BTreeSet<u32>>,
    pub(super) signed: BTreeMap<(u32, SealVoteKind), Option<Hash32>>,
    pub(super) prevote_timeout_armed: BTreeSet<u32>,
    pub(super) precommit_timeout_armed: BTreeSet<u32>,
    pub(super) quorum_prevote_handled: BTreeSet<u32>,
    pub(super) decided: Option<SealCertificate>,
}

impl SealEngine {
    /// Creates the engine for the epoch `committee` serves. `proposer_seed` fixes the order in
    /// which members take the proposer's turn (every node must use the same seed, normally the
    /// previous seal's id). `me` is this node's validator address; a node that isn't a member
    /// only follows the votes and learns the decision. Every message is bound to `chain`, the
    /// network and its genesis. Returns `None` for an empty committee, which can never certify
    /// anything.
    pub fn new(
        chain: ChainDomain,
        committee: QuorumCommittee,
        proposer_seed: &Hash32,
        me: Option<Address>,
        timeouts: SealTimeouts,
    ) -> Option<Self> {
        if committee.members().is_empty() || committee.total_weight() == 0 {
            return None;
        }
        let mut keyed: Vec<(Hash32, Address)> = committee
            .members()
            .iter()
            .map(|m| {
                (
                    domain_hash(
                        PROPOSER_ORDER_TAG,
                        &[
                            proposer_seed.as_bytes(),
                            &committee.epoch.0.to_le_bytes(),
                            m.address.as_bytes(),
                        ],
                    ),
                    m.address,
                )
            })
            .collect();
        keyed.sort();
        keyed.dedup_by_key(|(_, address)| *address);
        let proposer_order = keyed.into_iter().map(|(_, address)| address).collect();
        let me = me.filter(|address| committee.get_member(address).is_some());
        Some(Self {
            chain,
            committee,
            proposer_order,
            me,
            timeouts,
            started: false,
            round: 0,
            step: SealStep::Propose,
            locked: None,
            valid: None,
            proposals: BTreeMap::new(),
            votes: BTreeMap::new(),
            highest_round: BTreeMap::new(),
            future_rounds: BTreeMap::new(),
            signed: BTreeMap::new(),
            prevote_timeout_armed: BTreeSet::new(),
            precommit_timeout_armed: BTreeSet::new(),
            quorum_prevote_handled: BTreeSet::new(),
            decided: None,
        })
    }

    #[inline]
    pub const fn epoch(&self) -> EpochId {
        self.committee.epoch
    }

    #[inline]
    pub const fn round(&self) -> u32 {
        self.round
    }

    #[inline]
    pub const fn step(&self) -> SealStep {
        self.step
    }

    #[inline]
    pub const fn committee(&self) -> &QuorumCommittee {
        &self.committee
    }

    #[inline]
    pub const fn is_validator(&self) -> bool {
        self.me.is_some()
    }

    /// The seal this validator is locked on, with the round it locked in.
    #[inline]
    pub const fn locked(&self) -> Option<(u32, Hash32)> {
        self.locked
    }

    /// The decision, once reached.
    #[inline]
    pub const fn decided(&self) -> Option<&SealCertificate> {
        self.decided.as_ref()
    }

    /// The member whose turn it is to propose in `round`.
    pub fn proposer(&self, round: u32) -> Address {
        self.proposer_order[round as usize % self.proposer_order.len()]
    }

    /// Records a hybrid member's key bundle so its votes can be verified.
    pub fn attach_key_bundle(&mut self, bundle: &xcr_crypto::HybridKeyBundle) -> bool {
        self.committee.attach_key_bundle(bundle)
    }

    /// What must be on disk before a vote from this engine is gossiped.
    pub fn safety_state(&self) -> SealSafetyState {
        SealSafetyState {
            epoch: self.committee.epoch,
            locked: self.locked,
            signed: self.signed.clone(),
        }
    }

    /// `true` if this exact vote (same validator, round, step and seal) is already held. A host
    /// relays a vote only when this turns from `false` to `true` across [`SealEngine::on_vote`].
    pub fn holds_vote(&self, vote: &SealVote) -> bool {
        self.votes
            .get(&(vote.round, vote.kind))
            .and_then(|set| set.votes.get(&vote.validator))
            .is_some_and(|(seal_id, _, _)| *seal_id == vote.seal_id)
    }

    /// The proposal held for `round`, if one from that round's proposer has arrived.
    pub fn proposal(&self, round: u32) -> Option<&SealProposal> {
        self.proposals.get(&round).map(|entry| &entry.proposal)
    }

    /// The messages peers need in order to follow this engine's current round: the round's
    /// proposal, every vote held for the round, and the prevotes that back the seal this
    /// validator would re-propose. The host gossips them again at intervals, because the
    /// protocol only stays live if a message one honest validator has seen eventually reaches
    /// them all (a validator that was offline, or cut off, catches up this way).
    pub fn gossip_messages(&self) -> (Option<SealProposal>, Vec<SealVote>) {
        let proposal = self
            .proposals
            .get(&self.round)
            .map(|entry| entry.proposal.clone());
        let mut keys = vec![
            (self.round, SealVoteKind::Prevote),
            (self.round, SealVoteKind::Precommit),
        ];
        if let Some((valid_round, _)) = self.valid
            && valid_round != self.round
        {
            keys.push((valid_round, SealVoteKind::Prevote));
        }
        let mut votes = Vec::new();
        for (round, kind) in keys {
            let Some(set) = self.votes.get(&(round, kind)) else {
                continue;
            };
            for (validator, (seal_id, state_root, signature)) in &set.votes {
                votes.push(SealVote {
                    epoch: self.committee.epoch,
                    round,
                    kind,
                    seal_id: *seal_id,
                    state_root: *state_root,
                    validator: *validator,
                    signature: signature.clone(),
                });
            }
        }
        (proposal, votes)
    }

    /// Begins round 0. Call once, when the epoch is ready to be sealed.
    pub fn start(&mut self) -> Vec<SealAction> {
        if self.started {
            return Vec::new();
        }
        self.started = true;
        let mut actions = Vec::new();
        self.start_round(0, &mut actions);
        self.evaluate(&mut actions);
        actions
    }

    /// Begins from the state a previous run of this validator persisted, instead of
    /// [`SealEngine::start`]. The engine re-enters the last round it signed in, keeps its lock,
    /// asks for its already-signed votes of that round to be gossiped again, and will never
    /// sign a vote that differs from one in `state`. A state for another epoch is ignored.
    pub fn resume(&mut self, state: &SealSafetyState) -> Vec<SealAction> {
        if self.started {
            return Vec::new();
        }
        if state.epoch != self.committee.epoch || self.me.is_none() {
            return self.start();
        }
        self.started = true;
        self.locked = state.locked;
        self.signed = state.signed.clone();
        let round = self.signed.keys().map(|(r, _)| *r).max().unwrap_or(0);
        let mut actions = Vec::new();
        self.round = round;
        let prevote = self.signed.get(&(round, SealVoteKind::Prevote)).copied();
        let precommit = self.signed.get(&(round, SealVoteKind::Precommit)).copied();
        self.step = if precommit.is_some() {
            SealStep::Precommit
        } else if prevote.is_some() {
            SealStep::Prevote
        } else {
            SealStep::Propose
        };
        for (kind, seal_id) in [
            (SealVoteKind::Prevote, prevote),
            (SealVoteKind::Precommit, precommit),
        ] {
            if let Some(seal_id) = seal_id {
                actions.push(SealAction::Vote {
                    round,
                    kind,
                    seal_id,
                });
            }
        }
        // Whatever step we stopped in, make sure the round can't wait forever on messages that
        // were sent while this validator was down.
        match self.step {
            SealStep::Propose => {
                if self.proposer(round) == self.me.expect("validator") {
                    actions.push(SealAction::Propose {
                        round,
                        valid_round: None,
                        seal_id: None,
                    });
                }
                self.schedule(round, SealStep::Propose, &mut actions);
            }
            SealStep::Prevote => {
                self.prevote_timeout_armed.insert(round);
                self.schedule(round, SealStep::Prevote, &mut actions);
            }
            SealStep::Precommit | SealStep::Decided => {
                self.precommit_timeout_armed.insert(round);
                self.schedule(round, SealStep::Precommit, &mut actions);
            }
        }
        self.evaluate(&mut actions);
        actions
    }

    /// Handles a proposal. `valid` is the host's verdict on the proposed seal's contents (the
    /// host calls this only once it has the contents and has checked them). Proposals from
    /// anyone but the round's proposer, or with a bad signature, are ignored.
    pub fn on_proposal(&mut self, proposal: SealProposal, valid: bool) -> Vec<SealAction> {
        let mut actions = Vec::new();
        if self.decided.is_some()
            || proposal.epoch != self.committee.epoch
            || proposal.proposer != self.proposer(proposal.round)
            || proposal.valid_round.is_some_and(|vr| vr >= proposal.round)
            || proposal.round > self.round.saturating_add(MAX_PROPOSAL_ROUNDS_AHEAD)
        {
            return actions;
        }
        if let Some(existing) = self.proposals.get(&proposal.round) {
            if existing.proposal.seal_id == proposal.seal_id
                && existing.proposal.valid_round == proposal.valid_round
            {
                return actions;
            }
            if proposal.verify_signature(&self.chain, &self.committee) {
                actions.push(SealAction::Equivocation(SealEquivocation::Proposal {
                    first: existing.proposal.clone(),
                    second: proposal,
                }));
            }
            return actions;
        }
        if !proposal.verify_signature(&self.chain, &self.committee) {
            return actions;
        }
        self.proposals
            .insert(proposal.round, ProposalEntry { proposal, valid });
        self.evaluate(&mut actions);
        actions
    }

    /// Handles a prevote or precommit, including this validator's own once the host has signed
    /// it. Votes from non-members, or with a bad signature, are ignored.
    pub fn on_vote(&mut self, vote: SealVote) -> Vec<SealAction> {
        let mut actions = Vec::new();
        if self.decided.is_some() || vote.epoch != self.committee.epoch {
            return actions;
        }
        let key = (vote.round, vote.kind);
        if let Some((existing_id, existing_root, existing_sig)) = self
            .votes
            .get(&key)
            .and_then(|set| set.votes.get(&vote.validator))
        {
            if *existing_id == vote.seal_id {
                return actions;
            }
            if vote.verify(&self.chain, &self.committee).is_some() {
                let first = SealVote {
                    epoch: vote.epoch,
                    round: vote.round,
                    kind: vote.kind,
                    seal_id: *existing_id,
                    state_root: *existing_root,
                    validator: vote.validator,
                    signature: existing_sig.clone(),
                };
                actions.push(SealAction::Equivocation(SealEquivocation::Vote {
                    first,
                    second: vote,
                }));
            }
            return actions;
        }
        let Some(weight) = vote.verify(&self.chain, &self.committee) else {
            return actions;
        };
        if vote.round > self.round && !self.admit_future_round(&vote.validator, vote.round) {
            return actions;
        }
        let highest = self.highest_round.entry(vote.validator).or_insert(0);
        *highest = (*highest).max(vote.round);
        self.votes.entry(key).or_default().insert(
            vote.validator,
            vote.seal_id,
            vote.state_root,
            vote.signature,
            weight,
        );
        self.evaluate(&mut actions);
        actions
    }

    /// Handles a timeout armed by an earlier [`SealAction::ScheduleTimeout`].
    pub fn on_timeout(&mut self, round: u32, step: SealStep) -> Vec<SealAction> {
        let mut actions = Vec::new();
        if self.decided.is_some() || !self.started || self.me.is_none() || round != self.round {
            return actions;
        }
        match step {
            SealStep::Propose if self.step == SealStep::Propose => {
                self.cast(SealVoteKind::Prevote, None, &mut actions);
                self.step = SealStep::Prevote;
            }
            SealStep::Prevote if self.step == SealStep::Prevote => {
                self.cast(SealVoteKind::Precommit, None, &mut actions);
                self.step = SealStep::Precommit;
            }
            SealStep::Precommit => {
                self.start_round(round.saturating_add(1), &mut actions);
            }
            _ => return actions,
        }
        self.evaluate(&mut actions);
        actions
    }

    /// Accepts a certificate produced elsewhere (a node that fell behind learns the decision
    /// this way). Returns [`SealAction::Decided`] if the certificate verifies.
    pub fn on_certificate(&mut self, certificate: SealCertificate) -> Vec<SealAction> {
        if self.decided.is_some() || !certificate.verify(&self.chain, &self.committee) {
            return Vec::new();
        }
        self.step = SealStep::Decided;
        self.decided = Some(certificate.clone());
        vec![SealAction::Decided(certificate)]
    }
}
