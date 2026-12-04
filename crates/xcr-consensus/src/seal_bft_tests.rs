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

//! Tests for [`super::SealEngine`]: a small simulated network of validators with real keys,
//! which can lose validators, split, reorder messages and contain a faulty member.

use std::collections::{BTreeSet, VecDeque};

use xcr_crypto::{Keypair, SignatureScheme, domain_hash};
use xcr_types::{Address, EpochId, Hash32};

use super::*;
use crate::{QuorumCommittee, QuorumMember};

const CHAIN: ChainDomain = ChainDomain::new("xcr-seal-test", Hash32::ZERO);
const EPOCH: EpochId = EpochId(7);

fn keypair(i: usize) -> Keypair {
    let mut seed = [0u8; 32];
    seed[0] = i as u8 + 1;
    seed[31] = 0xA5;
    Keypair::from_seed(SignatureScheme::Ed25519, seed)
}

fn seal(tag: &str) -> Hash32 {
    domain_hash("XCR.TEST.SEAL", &[tag.as_bytes()])
}

fn committee_of(keys: &[Keypair], weights: &[u64]) -> QuorumCommittee {
    let members = keys
        .iter()
        .zip(weights)
        .map(|(kp, weight)| QuorumMember {
            address: kp.address(),
            public_key: kp.public_key(),
            weight: *weight,
            wan_rtt_ms: 20,
        })
        .collect();
    QuorumCommittee::new(EPOCH, members)
}

fn sign_vote(
    kp: &mut Keypair,
    round: u32,
    kind: SealVoteKind,
    seal_id: Option<Hash32>,
) -> SealVote {
    let msg = seal_vote_message(&CHAIN, EPOCH, round, kind, seal_id.as_ref(), &Hash32::ZERO);
    SealVote {
        epoch: EPOCH,
        round,
        kind,
        seal_id,
        state_root: Hash32::ZERO,
        validator: kp.address(),
        signature: kp.sign(msg.as_bytes()).to_bytes(),
    }
}

fn sign_proposal(
    kp: &mut Keypair,
    round: u32,
    valid_round: Option<u32>,
    seal_id: Hash32,
) -> SealProposal {
    let msg = seal_proposal_message(&CHAIN, EPOCH, round, valid_round, &seal_id);
    SealProposal {
        epoch: EPOCH,
        round,
        valid_round,
        seal_id,
        proposer: kp.address(),
        signature: kp.sign(msg.as_bytes()).to_bytes(),
    }
}

#[derive(Clone, Debug)]
enum Wire {
    Proposal(SealProposal),
    Vote(SealVote),
    /// A validator that decides announces the certified seal, as the node does.
    Certificate(SealCertificate),
}

/// A simulated network. Honest validators run a [`SealEngine`]; a validator whose engine is
/// `None` is driven by the test (a faulty or silent member).
struct Sim {
    keys: Vec<Keypair>,
    committee: QuorumCommittee,
    engines: Vec<Option<SealEngine>>,
    online: Vec<bool>,
    /// Network side of each validator. Messages between different sides are held until `heal`.
    side: Vec<u8>,
    queue: VecDeque<(usize, Wire)>,
    held: Vec<(usize, Wire)>,
    timers: Vec<(u64, usize, u32, SealStep)>,
    now: u64,
    decided: Vec<Option<SealCertificate>>,
    evidence: Vec<SealEquivocation>,
    cast: Vec<Vec<(u32, SealVoteKind, Option<Hash32>)>>,
    invalid: BTreeSet<Hash32>,
    /// What each validator has already received (it relays a message the first time only).
    seen: Vec<BTreeSet<Hash32>>,
    /// Pseudo-random delivery order when set.
    shuffle: Option<u64>,
    highest_round: u32,
}

impl Sim {
    fn new(weights: &[u64], faulty: &[usize]) -> Self {
        let keys: Vec<Keypair> = (0..weights.len()).map(keypair).collect();
        let committee = committee_of(&keys, weights);
        let seed = seal("proposer-seed");
        let engines = keys
            .iter()
            .enumerate()
            .map(|(i, kp)| {
                (!faulty.contains(&i)).then(|| {
                    SealEngine::new(
                        CHAIN,
                        committee.clone(),
                        &seed,
                        Some(kp.address()),
                        SealTimeouts::default(),
                    )
                    .expect("engine")
                })
            })
            .collect();
        let n = weights.len();
        Self {
            keys,
            committee,
            engines,
            online: vec![true; n],
            side: vec![0; n],
            queue: VecDeque::new(),
            held: Vec::new(),
            timers: Vec::new(),
            now: 0,
            decided: vec![None; n],
            evidence: Vec::new(),
            cast: vec![Vec::new(); n],
            invalid: BTreeSet::new(),
            seen: vec![BTreeSet::new(); n],
            shuffle: None,
            highest_round: 0,
        }
    }

    fn n(&self) -> usize {
        self.keys.len()
    }

    fn addr(&self, i: usize) -> Address {
        self.keys[i].address()
    }

    fn index_of(&self, address: &Address) -> usize {
        (0..self.n())
            .find(|i| self.addr(*i) == *address)
            .expect("member")
    }

    /// The validator whose turn it is to propose in `round`.
    fn proposer(&self, round: u32) -> usize {
        let any = self.engines.iter().flatten().next().expect("an engine");
        self.index_of(&any.proposer(round))
    }

    fn next_random(&mut self) -> u64 {
        let state = self.shuffle.as_mut().expect("shuffle on");
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    fn start_all(&mut self) {
        for i in 0..self.n() {
            self.start(i);
        }
    }

    fn start(&mut self, i: usize) {
        if !self.online[i] {
            return;
        }
        if let Some(engine) = self.engines[i].as_mut() {
            let actions = engine.start();
            self.apply(i, actions);
        }
    }

    fn send(&mut self, from: usize, to: usize, wire: Wire) {
        if self.side[from] != self.side[to] {
            self.held.push((to, wire));
        } else {
            self.queue.push_back((to, wire));
        }
    }

    fn broadcast(&mut self, from: usize, wire: Wire) {
        for to in 0..self.n() {
            self.send(from, to, wire.clone());
        }
    }

    fn split(&mut self, sides: &[u8]) {
        self.side = sides.to_vec();
    }

    fn heal(&mut self) {
        self.side = vec![0; self.n()];
        for (to, wire) in std::mem::take(&mut self.held) {
            self.queue.push_back((to, wire));
        }
    }

    fn apply(&mut self, node: usize, actions: Vec<SealAction>) {
        for action in actions {
            match action {
                SealAction::Propose {
                    round,
                    valid_round,
                    seal_id,
                } => {
                    let id = seal_id.unwrap_or_else(|| seal(&format!("seal-{node}-{round}")));
                    let proposal = sign_proposal(&mut self.keys[node], round, valid_round, id);
                    self.broadcast(node, Wire::Proposal(proposal));
                }
                SealAction::Vote {
                    round,
                    kind,
                    seal_id,
                } => {
                    self.highest_round = self.highest_round.max(round);
                    self.cast[node].push((round, kind, seal_id));
                    let vote = sign_vote(&mut self.keys[node], round, kind, seal_id);
                    self.broadcast(node, Wire::Vote(vote));
                }
                SealAction::ScheduleTimeout {
                    round,
                    step,
                    after_ms,
                } => self.timers.push((self.now + after_ms, node, round, step)),
                SealAction::Decided(certificate) => {
                    assert!(certificate.verify(&CHAIN, &self.committee));
                    self.decided[node] = Some(certificate.clone());
                    self.broadcast(node, Wire::Certificate(certificate));
                }
                SealAction::Equivocation(evidence) => {
                    assert!(evidence.verify(&CHAIN, &self.committee).is_some());
                    self.evidence.push(evidence);
                }
            }
        }
    }

    fn deliver(&mut self, to: usize, wire: Wire) {
        if !self.online[to] || self.engines[to].is_none() {
            return;
        }
        let mut bytes = Vec::new();
        match &wire {
            Wire::Proposal(proposal) => proposal.encode_into(&mut bytes),
            Wire::Vote(vote) => vote.encode_into(&mut bytes),
            Wire::Certificate(certificate) => certificate.encode_into(&mut bytes),
        }
        if !self.seen[to].insert(domain_hash("XCR.TEST.WIRE", &[&bytes])) {
            return;
        }
        let engine = self.engines[to].as_mut().expect("checked");
        let actions = match wire.clone() {
            Wire::Proposal(proposal) => {
                let valid = !self.invalid.contains(&proposal.seal_id);
                engine.on_proposal(proposal, valid)
            }
            Wire::Vote(vote) => engine.on_vote(vote),
            Wire::Certificate(certificate) => engine.on_certificate(certificate),
        };
        self.apply(to, actions);
        // Gossip: pass on what was new to this validator.
        for other in (0..self.n()).filter(|other| *other != to) {
            self.send(to, other, wire.clone());
        }
    }

    /// Every honest online validator re-sends what it holds for its current round.
    fn regossip(&mut self) {
        for from in self.honest_online() {
            let (proposal, votes) = self.engines[from]
                .as_ref()
                .expect("honest")
                .gossip_messages();
            for wire in proposal
                .into_iter()
                .map(Wire::Proposal)
                .chain(votes.into_iter().map(Wire::Vote))
            {
                for to in (0..self.n()).filter(|to| *to != from) {
                    self.send(from, to, wire.clone());
                }
            }
        }
    }

    /// Delivers one message, or if none is waiting fires the next timeout. `false` when the
    /// network is completely idle.
    fn step(&mut self) -> bool {
        if !self.queue.is_empty() {
            let index = if self.shuffle.is_some() {
                (self.next_random() % self.queue.len() as u64) as usize
            } else {
                0
            };
            let (to, wire) = self.queue.remove(index).expect("in range");
            self.deliver(to, wire);
            return true;
        }
        let Some(position) = (0..self.timers.len()).min_by_key(|i| self.timers[*i].0) else {
            return false;
        };
        let (due, node, round, step) = self.timers.remove(position);
        self.now = self.now.max(due);
        if self.online[node]
            && let Some(engine) = self.engines[node].as_mut()
        {
            let actions = engine.on_timeout(round, step);
            self.apply(node, actions);
        }
        true
    }

    fn honest_online(&self) -> Vec<usize> {
        (0..self.n())
            .filter(|i| self.online[*i] && self.engines[*i].is_some())
            .collect()
    }

    fn all_decided(&self) -> bool {
        self.honest_online()
            .iter()
            .all(|i| self.decided[*i].is_some())
    }

    /// Runs until every honest online validator has decided, or `max_steps` pass.
    fn run(&mut self, max_steps: usize) -> bool {
        for _ in 0..max_steps {
            if self.all_decided() {
                return true;
            }
            if !self.step() {
                break;
            }
        }
        self.all_decided()
    }

    /// Runs for `steps` events whatever happens.
    fn run_for(&mut self, steps: usize) {
        for _ in 0..steps {
            if !self.step() {
                break;
            }
        }
    }

    /// Every decision reached so far is for the same seal; returns it.
    fn agreed_seal(&self) -> Option<Hash32> {
        let ids: BTreeSet<Hash32> = self.decided.iter().flatten().map(|c| c.seal_id).collect();
        assert!(
            ids.len() <= 1,
            "validators decided different seals: {ids:?}"
        );
        ids.into_iter().next()
    }
}

#[test]
fn four_honest_validators_decide_in_the_first_round() {
    let mut sim = Sim::new(&[1, 1, 1, 1], &[]);
    sim.start_all();
    assert!(sim.run(10_000));
    let proposer = sim.proposer(0);
    assert_eq!(sim.agreed_seal(), Some(seal(&format!("seal-{proposer}-0"))));
    for certificate in sim.decided.iter().flatten() {
        assert_eq!(certificate.round, 0);
        assert!(certificate.verify(&CHAIN, &sim.committee));
        // The smallest certificate that reaches the threshold: three of four equal members.
        assert_eq!(certificate.precommits.len(), 3);
    }
    assert!(sim.evidence.is_empty());
}

#[test]
fn an_offline_proposer_costs_one_round() {
    let mut sim = Sim::new(&[1, 1, 1, 1], &[]);
    let first = sim.proposer(0);
    sim.online[first] = false;
    sim.start_all();
    assert!(sim.run(10_000));
    let second = sim.proposer(1);
    assert_ne!(first, second);
    assert_eq!(sim.agreed_seal(), Some(seal(&format!("seal-{second}-1"))));
    assert!(sim.decided.iter().flatten().all(|c| c.round == 1));
}

/// Proves CLAIM-SAFE-12.
/// XCR-18: the quorum never steps down. With half the committee gone the survivors vote, hear
/// no quorum and wait: there is no timer that lets them seal on their own, however long the
/// outage lasts. Sealing resumes when enough weight returns.
#[test]
fn survivors_below_quorum_never_seal() {
    let mut sim = Sim::new(&[1, 1, 1, 1], &[]);
    sim.online[2] = false;
    sim.online[3] = false;
    sim.start_all();
    sim.run_for(5_000);
    assert!(sim.decided.iter().all(Option::is_none));
    // Nothing is left to happen: no message in flight and no timeout armed.
    assert!(!sim.step());
    for i in [0, 1] {
        let engine = sim.engines[i].as_ref().expect("engine");
        assert_eq!(engine.round(), 0);
        assert!(engine.decided().is_none());
    }

    sim.online[2] = true;
    sim.start(2);
    sim.regossip();
    assert!(sim.run(20_000));
    assert!(sim.agreed_seal().is_some());
    assert!(sim.decided[..3].iter().all(Option::is_some));
    assert!(sim.decided[3].is_none());
}

#[test]
fn quorum_is_by_weight_not_by_head_count() {
    // Total 9, threshold 7. Three small members (3) can't seal without the heavy ones.
    let mut sim = Sim::new(&[3, 3, 1, 1, 1], &[]);
    sim.online[0] = false;
    sim.online[1] = false;
    sim.start_all();
    sim.run_for(3_000);
    assert!(sim.decided.iter().all(Option::is_none));

    // Both heavy members and one small one (7) can.
    let mut sim = Sim::new(&[3, 3, 1, 1, 1], &[]);
    sim.online[3] = false;
    sim.online[4] = false;
    sim.start_all();
    assert!(sim.run(20_000));
    let certificate = sim.decided[0].clone().expect("decided");
    assert_eq!(certificate.precommits.len(), 3);
}

#[test]
fn a_single_validator_committee_seals_alone() {
    let mut sim = Sim::new(&[5], &[]);
    sim.start_all();
    assert!(sim.run(100));
    assert_eq!(
        sim.decided[0].as_ref().expect("decided").precommits.len(),
        1
    );
}

#[test]
fn a_split_network_seals_nothing_until_it_heals() {
    let mut sim = Sim::new(&[1, 1, 1, 1], &[]);
    sim.split(&[0, 0, 1, 1]);
    sim.start_all();
    sim.run_for(3_000);
    assert!(sim.decided.iter().all(Option::is_none));
    sim.heal();
    assert!(sim.run(50_000));
    assert!(sim.agreed_seal().is_some());
    assert!(sim.decided.iter().all(Option::is_some));
}

/// A proposer that shows different seals to different validators can't get both certified.
#[test]
fn an_equivocating_proposer_cannot_split_the_committee() {
    let probe = Sim::new(&[1, 1, 1, 1], &[]);
    let faulty = probe.proposer(0);
    let mut sim = Sim::new(&[1, 1, 1, 1], &[faulty]);
    sim.start_all();
    let honest = sim.honest_online();
    let a = sign_proposal(&mut sim.keys[faulty], 0, None, seal("fork-a"));
    let b = sign_proposal(&mut sim.keys[faulty], 0, None, seal("fork-b"));
    sim.send(faulty, honest[0], Wire::Proposal(a.clone()));
    sim.send(faulty, honest[1], Wire::Proposal(a.clone()));
    sim.send(faulty, honest[2], Wire::Proposal(b.clone()));
    // The faulty member also votes for both.
    for id in [seal("fork-a"), seal("fork-b")] {
        for kind in [SealVoteKind::Prevote, SealVoteKind::Precommit] {
            let vote = sign_vote(&mut sim.keys[faulty], 0, kind, Some(id));
            let targets = if id == seal("fork-a") {
                [honest[0], honest[1]]
            } else {
                [honest[2], honest[2]]
            };
            for to in targets {
                sim.send(faulty, to, Wire::Vote(vote.clone()));
            }
        }
    }
    assert!(sim.run(50_000));
    // Whatever was decided, all three honest validators decided the same seal...
    sim.agreed_seal().expect("decided");
    assert_eq!(sim.decided.iter().flatten().count(), 3);
    // ...and the gossip that carried both versions around exposed the faulty member.
    assert!(!sim.evidence.is_empty());
    for evidence in &sim.evidence {
        assert_eq!(
            evidence.verify(&CHAIN, &sim.committee),
            Some(sim.addr(faulty))
        );
    }

    // Anyone shown both proposals holds proof against the proposer.
    let mut fresh = SealEngine::new(
        CHAIN,
        sim.committee.clone(),
        &seal("proposer-seed"),
        None,
        SealTimeouts::default(),
    )
    .expect("engine");
    assert!(fresh.on_proposal(a, true).is_empty());
    let actions = fresh.on_proposal(b, true);
    let [SealAction::Equivocation(evidence)] = actions.as_slice() else {
        panic!("expected evidence, got {actions:?}");
    };
    assert_eq!(
        evidence.verify(&CHAIN, &sim.committee),
        Some(sim.addr(faulty))
    );
    // A decided engine ignores further traffic.
    let mut done = sim.engines[honest[0]].clone().expect("engine");
    assert!(
        done.on_timeout(done.round(), SealStep::Precommit)
            .is_empty()
    );
}

/// One validator's engine driven by hand: the test plays every other member of the committee.
struct Driver {
    engine: SealEngine,
    me: usize,
    keys: Vec<Keypair>,
    /// Members other than `me`.
    others: Vec<usize>,
    votes: Vec<(u32, SealVoteKind, Option<Hash32>)>,
    decided: Option<SealCertificate>,
}

impl Driver {
    /// A committee of `n` equal members; this validator proposes only in round `n - 1`.
    fn new(n: usize) -> Self {
        let keys: Vec<Keypair> = (0..n).map(keypair).collect();
        let committee = committee_of(&keys, &vec![1; n]);
        let seed = seal("proposer-seed");
        let probe = SealEngine::new(
            CHAIN,
            committee.clone(),
            &seed,
            None,
            SealTimeouts::default(),
        )
        .expect("engine");
        let last = probe.proposer(n as u32 - 1);
        let me = keys
            .iter()
            .position(|kp| kp.address() == last)
            .expect("member");
        let engine = SealEngine::new(CHAIN, committee, &seed, Some(last), SealTimeouts::default())
            .expect("engine");
        let others = (0..n).filter(|i| *i != me).collect();
        let mut driver = Self {
            engine,
            me,
            keys,
            others,
            votes: Vec::new(),
            decided: None,
        };
        let actions = driver.engine.start();
        driver.absorb(actions);
        driver
    }

    /// Signs and feeds back this validator's own votes, as the host would.
    fn absorb(&mut self, actions: Vec<SealAction>) {
        let mut pending: VecDeque<SealAction> = actions.into();
        while let Some(action) = pending.pop_front() {
            match action {
                SealAction::Vote {
                    round,
                    kind,
                    seal_id,
                } => {
                    self.votes.push((round, kind, seal_id));
                    let vote = sign_vote(&mut self.keys[self.me], round, kind, seal_id);
                    pending.extend(self.engine.on_vote(vote));
                }
                SealAction::Decided(certificate) => self.decided = Some(certificate),
                _ => {}
            }
        }
    }

    fn proposer(&self, round: u32) -> usize {
        let address = self.engine.proposer(round);
        self.keys
            .iter()
            .position(|kp| kp.address() == address)
            .expect("member")
    }

    fn propose(&mut self, round: u32, valid_round: Option<u32>, id: Hash32) {
        let proposer = self.proposer(round);
        assert_ne!(proposer, self.me);
        let proposal = sign_proposal(&mut self.keys[proposer], round, valid_round, id);
        let actions = self.engine.on_proposal(proposal, true);
        self.absorb(actions);
    }

    /// `count` of the other members cast the same vote.
    fn others_vote(&mut self, count: usize, round: u32, kind: SealVoteKind, id: Option<Hash32>) {
        for i in self.others.clone().into_iter().take(count) {
            let vote = sign_vote(&mut self.keys[i], round, kind, id);
            let actions = self.engine.on_vote(vote);
            self.absorb(actions);
        }
    }

    fn timeout(&mut self, round: u32, step: SealStep) {
        let actions = self.engine.on_timeout(round, step);
        self.absorb(actions);
    }

    /// What this validator voted in `round`.
    fn my_vote(&self, round: u32, kind: SealVoteKind) -> Option<Option<Hash32>> {
        let cast: Vec<_> = self
            .votes
            .iter()
            .filter(|(r, k, _)| *r == round && *k == kind)
            .map(|(_, _, id)| *id)
            .collect();
        assert!(cast.len() <= 1, "voted twice in round {round}: {cast:?}");
        cast.first().copied()
    }

    /// The rest of the committee gives up on `round`, and this validator follows.
    fn abandon_round(&mut self, round: u32) {
        let quorum = self.others.len() - 1;
        self.others_vote(quorum, round, SealVoteKind::Precommit, None);
        self.timeout(round, SealStep::Precommit);
        assert_eq!(self.engine.round(), round + 1);
    }
}

/// The locking rules that make the protocol safe. A validator that has precommitted a seal keeps
/// voting only for that seal in later rounds, because it may already be certified somewhere. It
/// moves to another seal only on proof that a quorum prevoted that seal in a later round, which
/// can't exist if the first one was certified.
#[test]
fn a_lock_yields_only_to_a_later_prevote_quorum() {
    // Seven equal members: the quorum is five.
    let mut d = Driver::new(7);
    let (v0, v1, x, w) = (seal("v0"), seal("v1"), seal("x"), seal("w"));

    // Round 0: a quorum prevotes v0, so this validator locks on it and precommits it.
    d.propose(0, None, v0);
    assert_eq!(d.my_vote(0, SealVoteKind::Prevote), Some(Some(v0)));
    d.others_vote(4, 0, SealVoteKind::Prevote, Some(v0));
    assert_eq!(d.engine.locked(), Some((0, v0)));
    assert_eq!(d.my_vote(0, SealVoteKind::Precommit), Some(Some(v0)));
    // The others' precommits don't arrive in time and the round is abandoned.
    d.abandon_round(0);

    // Round 1: a different seal is proposed. Locked, so the prevote is nil.
    d.propose(1, None, v1);
    assert_eq!(d.my_vote(1, SealVoteKind::Prevote), Some(None));
    d.abandon_round(1);

    // Round 2: a seal is proposed with a claim that it had a prevote quorum in round 1. No such
    // quorum was seen, so the proposal isn't voted on at all, and the timeout prevotes nil.
    d.propose(2, Some(1), x);
    assert_eq!(d.my_vote(2, SealVoteKind::Prevote), None);
    d.timeout(2, SealStep::Propose);
    assert_eq!(d.my_vote(2, SealVoteKind::Prevote), Some(None));
    d.abandon_round(2);

    // Round 3: w is proposed. Still locked on v0: nil. The round is abandoned, and only then do
    // the others' prevotes for w arrive: a quorum did prevote w in round 3.
    d.propose(3, None, w);
    assert_eq!(d.my_vote(3, SealVoteKind::Prevote), Some(None));
    d.abandon_round(3);
    d.others_vote(5, 3, SealVoteKind::Prevote, Some(w));
    assert_eq!(
        d.engine.locked(),
        Some((0, v0)),
        "a past round never moves the lock by itself"
    );

    // Round 4: w is proposed again, citing its round-3 quorum, which is newer than the lock.
    // Now, and only now, this validator may prevote something other than v0.
    d.propose(4, Some(3), w);
    assert_eq!(d.my_vote(4, SealVoteKind::Prevote), Some(Some(w)));
    d.others_vote(4, 4, SealVoteKind::Prevote, Some(w));
    assert_eq!(d.engine.locked(), Some((4, w)));
    assert_eq!(d.my_vote(4, SealVoteKind::Precommit), Some(Some(w)));
    d.others_vote(4, 4, SealVoteKind::Precommit, Some(w));
    let certificate = d.decided.clone().expect("decided");
    assert_eq!((certificate.round, certificate.seal_id), (4, w));
    assert!(certificate.verify(&CHAIN, d.engine.committee()));

    // Across the whole run it never signed two votes for one round and step.
    let mut seen = BTreeSet::new();
    assert!(
        d.votes
            .iter()
            .all(|(round, kind, _)| seen.insert((*round, *kind)))
    );
}

/// A locked validator does prevote its own locked seal when that seal is proposed again.
#[test]
fn a_locked_validator_votes_again_for_its_locked_seal() {
    let mut d = Driver::new(7);
    let v0 = seal("v0");
    d.propose(0, None, v0);
    d.others_vote(4, 0, SealVoteKind::Prevote, Some(v0));
    assert_eq!(d.engine.locked(), Some((0, v0)));
    d.abandon_round(0);
    d.propose(1, Some(0), v0);
    assert_eq!(d.my_vote(1, SealVoteKind::Prevote), Some(Some(v0)));
    d.abandon_round(1);
    // Even when the proposer doesn't cite the earlier quorum.
    d.propose(2, None, v0);
    assert_eq!(d.my_vote(2, SealVoteKind::Prevote), Some(Some(v0)));
}

/// A proposer that has seen a prevote quorum for a seal proposes that seal again.
#[test]
fn a_proposer_re_proposes_the_seal_with_a_prevote_quorum() {
    let mut d = Driver::new(4);
    let v0 = seal("v0");
    d.propose(0, None, v0);
    d.others_vote(2, 0, SealVoteKind::Prevote, Some(v0));
    assert_eq!(d.engine.locked(), Some((0, v0)));
    d.abandon_round(0);
    d.timeout(1, SealStep::Propose);
    d.abandon_round(1);
    d.timeout(2, SealStep::Propose);
    // This validator proposes in round 3 (the last of four).
    d.others_vote(2, 2, SealVoteKind::Precommit, None);
    let actions = d.engine.on_timeout(2, SealStep::Precommit);
    assert!(
        actions.contains(&SealAction::Propose {
            round: 3,
            valid_round: Some(0),
            seal_id: Some(v0)
        }),
        "{actions:?}"
    );
}

#[test]
fn an_invalid_seal_is_never_certified() {
    let mut sim = Sim::new(&[1, 1, 1, 1], &[]);
    let p0 = sim.proposer(0);
    sim.invalid.insert(seal(&format!("seal-{p0}-0")));
    sim.start_all();
    assert!(sim.run(50_000));
    let p1 = sim.proposer(1);
    assert_eq!(sim.agreed_seal(), Some(seal(&format!("seal-{p1}-1"))));
}

/// Random delivery order with one faulty member that equivocates constantly: honest validators
/// never certify two different seals, and always finish.
#[test]
fn agreement_holds_under_random_scheduling_with_a_faulty_member() {
    for run in 0..40u64 {
        let faulty = (run % 4) as usize;
        let mut sim = Sim::new(&[1, 1, 1, 1], &[faulty]);
        sim.shuffle = Some(0x9E37_79B9_7F4A_7C15 ^ (run + 1).wrapping_mul(0xD6E8_FEB8_6659_FD93));
        sim.start_all();
        let honest = sim.honest_online();
        for step in 0..60_000usize {
            if sim.all_decided() {
                break;
            }
            // For a while the faulty member sprays conflicting messages at random validators.
            if step < 400 && step % 3 == 0 {
                let round = (sim.next_random() % (u64::from(sim.highest_round) + 2)) as u32;
                let ids = [
                    Some(seal(&format!("seal-{}-{round}", sim.proposer(round)))),
                    Some(seal(&format!("byz-{}", sim.next_random() % 2))),
                    None,
                ];
                let id = ids[(sim.next_random() % 3) as usize];
                let kind = if sim.next_random().is_multiple_of(2) {
                    SealVoteKind::Prevote
                } else {
                    SealVoteKind::Precommit
                };
                let to = honest[(sim.next_random() % 3) as usize];
                let vote = sign_vote(&mut sim.keys[faulty], round, kind, id);
                sim.send(faulty, to, Wire::Vote(vote));
                if sim.proposer(round) == faulty {
                    let fork = seal(&format!("byz-{}", sim.next_random() % 2));
                    let proposal = sign_proposal(&mut sim.keys[faulty], round, None, fork);
                    let to = honest[(sim.next_random() % 3) as usize];
                    sim.send(faulty, to, Wire::Proposal(proposal));
                }
            }
            if !sim.step() {
                break;
            }
            sim.agreed_seal();
        }
        assert!(sim.all_decided(), "run {run} did not finish");
        assert!(sim.agreed_seal().is_some());
    }
}

#[test]
fn a_node_outside_the_committee_follows_the_votes_and_the_certificate() {
    let mut sim = Sim::new(&[1, 1, 1, 1], &[]);
    let seed = seal("proposer-seed");
    let mut follower = SealEngine::new(
        CHAIN,
        sim.committee.clone(),
        &seed,
        None,
        SealTimeouts::default(),
    )
    .expect("engine");
    assert!(!follower.is_validator());
    assert!(follower.start().is_empty());
    sim.start_all();
    assert!(sim.run(10_000));
    let certificate = sim.decided[0].clone().expect("decided");

    // From the precommits themselves.
    let mut from_votes = follower.clone();
    let mut decided = None;
    for precommit in &certificate.precommits {
        let vote = SealVote {
            epoch: EPOCH,
            round: certificate.round,
            kind: SealVoteKind::Precommit,
            seal_id: Some(certificate.seal_id),
            state_root: precommit.state_root,
            validator: precommit.validator,
            signature: precommit.signature.clone(),
        };
        for action in from_votes.on_vote(vote) {
            if let SealAction::Decided(c) = action {
                decided = Some(c);
            }
        }
    }
    assert_eq!(decided.expect("decided").seal_id, certificate.seal_id);

    // Or from the finished certificate.
    let actions = follower.on_certificate(certificate.clone());
    assert_eq!(actions, vec![SealAction::Decided(certificate)]);
    assert_eq!(follower.step(), SealStep::Decided);
}

#[test]
fn a_certificate_must_carry_a_real_quorum() {
    let mut sim = Sim::new(&[1, 1, 1, 1], &[]);
    sim.start_all();
    assert!(sim.run(10_000));
    let good = sim.decided[0].clone().expect("decided");
    assert!(good.verify(&CHAIN, &sim.committee));

    // Round trip.
    let mut bytes = Vec::new();
    good.encode_into(&mut bytes);
    assert_eq!(bytes.len(), good.encoded_len());
    let mut pos = 0;
    assert_eq!(
        SealCertificate::decode_from(&bytes, &mut pos),
        Some(good.clone())
    );
    assert_eq!(pos, bytes.len());

    // Too little weight.
    let mut short = good.clone();
    short.precommits.pop();
    assert!(!short.verify(&CHAIN, &sim.committee));

    // One member counted twice.
    let mut doubled = short.clone();
    doubled.precommits.push(doubled.precommits[0].clone());
    assert!(!doubled.verify(&CHAIN, &sim.committee));

    // Another seal, round, chain or epoch.
    let mut other_seal = good.clone();
    other_seal.seal_id = seal("something else");
    assert!(!other_seal.verify(&CHAIN, &sim.committee));
    let mut other_round = good.clone();
    other_round.round += 1;
    assert!(!other_round.verify(&CHAIN, &sim.committee));
    assert!(!good.verify(
        &ChainDomain::new("another-chain", Hash32::ZERO),
        &sim.committee
    ));
    let mut other_epoch = good.clone();
    other_epoch.epoch = EpochId(EPOCH.0 + 1);
    assert!(!other_epoch.verify(&CHAIN, &sim.committee));

    // Prevotes are not precommits.
    let prevotes = SealCertificate {
        epoch: EPOCH,
        round: 0,
        seal_id: good.seal_id,
        precommits: (0..3)
            .map(|i| {
                let vote = sign_vote(
                    &mut sim.keys[i],
                    0,
                    SealVoteKind::Prevote,
                    Some(good.seal_id),
                );
                SealPrecommit {
                    validator: vote.validator,
                    state_root: vote.state_root,
                    signature: vote.signature,
                }
            })
            .collect(),
    };
    assert!(!prevotes.verify(&CHAIN, &sim.committee));

    // Signers from outside the committee.
    let mut outsiders: Vec<Keypair> = (10..14).map(keypair).collect();
    let forged = SealCertificate {
        epoch: EPOCH,
        round: 0,
        seal_id: good.seal_id,
        precommits: outsiders
            .iter_mut()
            .map(|kp| {
                let vote = sign_vote(kp, 0, SealVoteKind::Precommit, Some(good.seal_id));
                SealPrecommit {
                    validator: vote.validator,
                    state_root: vote.state_root,
                    signature: vote.signature,
                }
            })
            .collect(),
    };
    assert!(!forged.verify(&CHAIN, &sim.committee));

    // An empty certificate, and an engine handed a bad one.
    let empty = SealCertificate {
        precommits: Vec::new(),
        ..good.clone()
    };
    assert!(!empty.verify(&CHAIN, &sim.committee));
    let mut follower = SealEngine::new(
        CHAIN,
        sim.committee.clone(),
        &seal("proposer-seed"),
        None,
        SealTimeouts::default(),
    )
    .expect("engine");
    assert!(follower.on_certificate(short).is_empty());
    assert!(follower.decided().is_none());
}

#[test]
fn messages_round_trip_and_reject_malformed_bytes() {
    let mut kp = keypair(0);
    let proposal = sign_proposal(&mut kp, 3, Some(1), seal("x"));
    let mut bytes = Vec::new();
    proposal.encode_into(&mut bytes);
    assert_eq!(bytes.len(), proposal.encoded_len());
    let mut pos = 0;
    assert_eq!(SealProposal::decode_from(&bytes, &mut pos), Some(proposal));
    assert_eq!(pos, bytes.len());

    for seal_id in [Some(seal("x")), None] {
        let vote = sign_vote(&mut kp, 2, SealVoteKind::Precommit, seal_id);
        let mut bytes = Vec::new();
        vote.encode_into(&mut bytes);
        assert_eq!(bytes.len(), vote.encoded_len());
        let mut pos = 0;
        assert_eq!(SealVote::decode_from(&bytes, &mut pos), Some(vote));
        // Truncated input never decodes.
        for len in 0..bytes.len() {
            let mut pos = 0;
            assert!(SealVote::decode_from(&bytes[..len], &mut pos).is_none());
        }
    }

    // A nil vote must not smuggle a seal id, and the vote kind must be known.
    let vote = sign_vote(&mut kp, 2, SealVoteKind::Prevote, None);
    let mut bytes = Vec::new();
    vote.encode_into(&mut bytes);
    let mut smuggled = bytes.clone();
    smuggled[14] = 0xFF;
    assert!(SealVote::decode_from(&smuggled, &mut 0).is_none());
    let mut bad_kind = bytes.clone();
    bad_kind[12] = 9;
    assert!(SealVote::decode_from(&bad_kind, &mut 0).is_none());
}

#[test]
fn votes_from_strangers_and_forged_votes_are_ignored() {
    let sim = Sim::new(&[1, 1, 1, 1], &[]);
    let mut engine = sim.engines[0].clone().expect("engine");
    engine.start();
    let id = seal("x");

    let mut stranger = keypair(42);
    for _ in 0..3 {
        assert!(
            engine
                .on_vote(sign_vote(
                    &mut stranger,
                    0,
                    SealVoteKind::Precommit,
                    Some(id)
                ))
                .is_empty()
        );
    }
    // A member's address on a stranger's signature.
    let mut forged = sign_vote(&mut stranger, 0, SealVoteKind::Precommit, Some(id));
    forged.validator = sim.addr(1);
    assert!(engine.on_vote(forged).is_empty());
    // A vote for another epoch.
    let mut member = keypair(1);
    let mut wrong_epoch = sign_vote(&mut member, 0, SealVoteKind::Precommit, Some(id));
    wrong_epoch.epoch = EpochId(EPOCH.0 + 1);
    assert!(engine.on_vote(wrong_epoch).is_empty());
    assert!(engine.decided().is_none());

    // A proposal from a member whose turn it isn't.
    let not_proposer = (0..4).find(|i| *i != sim.proposer(0)).expect("some");
    let mut kp = keypair(not_proposer);
    let before = engine.step();
    assert!(
        engine
            .on_proposal(sign_proposal(&mut kp, 0, None, id), true)
            .is_empty()
    );
    assert_eq!(engine.step(), before);
}

#[test]
fn a_double_vote_is_reported_and_counted_once() {
    let sim = Sim::new(&[1, 1, 1, 1], &[]);
    let mut engine = sim.engines[0].clone().expect("engine");
    engine.start();
    let mut kp = keypair(1);
    let first = sign_vote(&mut kp, 0, SealVoteKind::Precommit, Some(seal("a")));
    let second = sign_vote(&mut kp, 0, SealVoteKind::Precommit, Some(seal("b")));
    engine.on_vote(first.clone());
    // The same vote again is not evidence.
    assert!(engine.on_vote(first.clone()).is_empty());
    let actions = engine.on_vote(second.clone());
    assert_eq!(
        actions,
        vec![SealAction::Equivocation(SealEquivocation::Vote {
            first: first.clone(),
            second: second.clone()
        })]
    );
    let SealAction::Equivocation(evidence) = &actions[0] else {
        unreachable!()
    };
    assert_eq!(evidence.verify(&CHAIN, &sim.committee), Some(kp.address()));

    // Evidence must be two genuinely conflicting, genuinely signed votes.
    let same = SealEquivocation::Vote {
        first: first.clone(),
        second: first.clone(),
    };
    assert_eq!(same.verify(&CHAIN, &sim.committee), None);
    let mut tampered = second;
    tampered.seal_id = Some(seal("c"));
    let fake = SealEquivocation::Vote {
        first,
        second: tampered,
    };
    assert_eq!(fake.verify(&CHAIN, &sim.committee), None);
}

/// A validator that restarts in the middle of a round must not sign a second, different vote.
#[test]
fn a_restarted_validator_never_signs_a_conflicting_vote() {
    let mut sim = Sim::new(&[1, 1, 1, 1], &[]);
    let p0 = sim.proposer(0);
    let victim = (0..4).find(|i| *i != p0).expect("some");
    let first = seal(&format!("seal-{p0}-0"));
    sim.start_all();
    // Run until the victim has locked and precommitted the first seal.
    for _ in 0..10_000 {
        if sim.engines[victim]
            .as_ref()
            .expect("engine")
            .locked()
            .is_some()
        {
            break;
        }
        sim.step();
    }
    let state = sim.engines[victim].as_ref().expect("engine").safety_state();
    assert_eq!(state.locked, Some((0, first)));
    assert_eq!(
        state.signed.get(&(0, SealVoteKind::Precommit)),
        Some(&Some(first))
    );
    let restored = SealSafetyState::decode(&state.encode()).expect("decodes");
    assert_eq!(restored, state);

    // Restart: a new engine resumed from disk.
    let mut engine = SealEngine::new(
        CHAIN,
        sim.committee.clone(),
        &seal("proposer-seed"),
        Some(sim.addr(victim)),
        SealTimeouts::default(),
    )
    .expect("engine");
    let actions = engine.resume(&restored);
    assert_eq!(engine.round(), 0);
    assert_eq!(engine.step(), SealStep::Precommit);
    assert_eq!(engine.locked(), Some((0, first)));
    // It re-announces exactly what it signed before.
    let votes: Vec<_> = actions
        .iter()
        .filter_map(|a| match a {
            SealAction::Vote {
                round,
                kind,
                seal_id,
            } => Some((*round, *kind, *seal_id)),
            _ => None,
        })
        .collect();
    assert_eq!(
        votes,
        vec![
            (0, SealVoteKind::Prevote, Some(first)),
            (0, SealVoteKind::Precommit, Some(first)),
        ]
    );
    // Timeouts for the round it already voted in can't make it vote nil there.
    assert!(
        engine
            .on_timeout(0, SealStep::Propose)
            .iter()
            .chain(engine.on_timeout(0, SealStep::Prevote).iter())
            .all(|a| !matches!(a, SealAction::Vote { .. }))
    );
    // In round 1 a different seal is proposed: the lock makes it prevote nil.
    let mut next = Vec::new();
    next.extend(engine.on_timeout(0, SealStep::Precommit));
    assert_eq!(engine.round(), 1);
    let p1 = sim.proposer(1);
    let other = sign_proposal(&mut sim.keys[p1], 1, None, seal("other"));
    next.extend(engine.on_proposal(other, true));
    let prevotes: Vec<_> = next
        .iter()
        .filter_map(|a| match a {
            SealAction::Vote {
                round: 1,
                kind: SealVoteKind::Prevote,
                seal_id,
            } => Some(*seal_id),
            _ => None,
        })
        .collect();
    if p1 == victim {
        // As proposer it has no valid seal to re-propose from disk, so it builds a new one,
        // but its own lock still stops it prevoting anything except the locked seal.
        assert!(prevotes.iter().all(Option::is_none));
    } else {
        assert_eq!(prevotes, vec![None]);
    }

    // A state file from another epoch is not applied.
    let mut stale = state.clone();
    stale.epoch = EpochId(EPOCH.0 - 1);
    let mut engine = SealEngine::new(
        CHAIN,
        sim.committee.clone(),
        &seal("proposer-seed"),
        Some(sim.addr(victim)),
        SealTimeouts::default(),
    )
    .expect("engine");
    engine.resume(&stale);
    assert_eq!(engine.locked(), None);

    // Damaged state files don't decode.
    let bytes = state.encode();
    assert!(SealSafetyState::decode(&bytes[..bytes.len() - 1]).is_none());
    let mut extra = bytes.clone();
    extra.push(0);
    assert!(SealSafetyState::decode(&extra).is_none());
}

/// The last line of defence: whatever state the engine is in, it never emits a vote that
/// differs from one it has already signed for the same round and step.
#[test]
fn the_engine_never_emits_a_second_different_vote_for_a_round() {
    let sim = Sim::new(&[1, 1, 1, 1], &[]);
    let proposer = sim.proposer(0);
    let me = (0..4).find(|i| *i != proposer).expect("some");
    let mut engine = sim.engines[me].clone().expect("engine");
    engine.start();
    // As if a prevote for another seal had been signed in this round already.
    engine
        .signed
        .insert((0, SealVoteKind::Prevote), Some(seal("signed-earlier")));
    let mut kp = keypair(proposer);
    let actions = engine.on_proposal(sign_proposal(&mut kp, 0, None, seal("b")), true);
    assert!(
        actions
            .iter()
            .all(|a| !matches!(a, SealAction::Vote { .. })),
        "{actions:?}"
    );
    assert_eq!(engine.step(), SealStep::Prevote);
    assert_eq!(
        engine
            .safety_state()
            .signed
            .get(&(0, SealVoteKind::Prevote)),
        Some(&Some(seal("signed-earlier")))
    );
}

/// A member that signs votes for thousands of future rounds can't make an engine hold them all.
#[test]
fn future_round_votes_are_bounded_per_validator() {
    let sim = Sim::new(&[1, 1, 1, 1], &[]);
    let mut engine = sim.engines[0].clone().expect("engine");
    engine.start();
    let mut kp = keypair(1);
    for round in 1..200u32 {
        engine.on_vote(sign_vote(&mut kp, round, SealVoteKind::Prevote, None));
    }
    let held: usize = engine.votes.values().map(|set| set.votes.len()).sum();
    assert!(
        held <= MAX_FUTURE_VOTE_ROUNDS_PER_VALIDATOR,
        "held {held} votes"
    );
    // One member (a quarter of the weight) can't drag the engine to a later round on its own.
    assert_eq!(engine.round(), 0);
    // A second member can: together they hold more than a third.
    let mut kp2 = keypair(2);
    engine.on_vote(sign_vote(&mut kp2, 150, SealVoteKind::Prevote, None));
    assert_eq!(engine.round(), 150);
}

#[test]
fn an_empty_committee_has_no_engine() {
    let committee = QuorumCommittee::new(EPOCH, Vec::new());
    assert!(SealEngine::new(CHAIN, committee, &seal("s"), None, SealTimeouts::default()).is_none());
}

#[test]
fn every_member_gets_a_turn_as_proposer() {
    let sim = Sim::new(&[1, 1, 1, 1, 1, 1, 1], &[]);
    let turns: BTreeSet<usize> = (0..7).map(|round| sim.proposer(round)).collect();
    assert_eq!(turns.len(), 7);
    assert_eq!(sim.proposer(0), sim.proposer(7));
    // A different seed gives a different order (with overwhelming probability for 7 members).
    let other = SealEngine::new(
        CHAIN,
        sim.committee.clone(),
        &seal("another-seed"),
        None,
        SealTimeouts::default(),
    )
    .expect("engine");
    let order_a: Vec<Address> = (0..7)
        .map(|r| sim.engines[0].as_ref().expect("e").proposer(r))
        .collect();
    let order_b: Vec<Address> = (0..7).map(|r| other.proposer(r)).collect();
    assert_ne!(order_a, order_b);
}

#[test]
fn timeouts_grow_with_the_round_and_are_capped() {
    let t = SealTimeouts::default();
    assert_eq!(t.for_step(SealStep::Propose, 0), 3_000);
    assert_eq!(t.for_step(SealStep::Propose, 4), 5_000);
    assert_eq!(t.for_step(SealStep::Prevote, 2), 2_000);
    assert_eq!(
        t.for_step(SealStep::Precommit, u32::MAX),
        MAX_SEAL_TIMEOUT_MS
    );
}

/// Quantum-safe (hybrid) validators: votes verify through the committee's key bundles, and a
/// member whose bundle is unknown can't be counted.
#[test]
fn hybrid_validator_precommits_need_their_key_bundle() {
    let mut keys: Vec<Keypair> = (0..3)
        .map(|i| {
            let mut seed = [0u8; 32];
            seed[0] = i as u8 + 1;
            seed[1] = 0x51;
            Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, seed)
        })
        .collect();
    let mut committee = committee_of(&keys, &[1, 1, 1]);
    let id = seal("hybrid");
    let precommits: Vec<SealPrecommit> = keys
        .iter_mut()
        .map(|kp| {
            let vote = sign_vote(kp, 0, SealVoteKind::Precommit, Some(id));
            SealPrecommit {
                validator: vote.validator,
                state_root: vote.state_root,
                signature: vote.signature,
            }
        })
        .collect();
    let certificate = SealCertificate {
        epoch: EPOCH,
        round: 0,
        seal_id: id,
        precommits,
    };
    assert!(!certificate.verify(&CHAIN, &committee));
    for kp in &keys {
        assert!(committee.attach_key_bundle(kp.hybrid_key_bundle().expect("hybrid")));
    }
    assert!(certificate.verify(&CHAIN, &committee));
    let mut bytes = Vec::new();
    certificate.encode_into(&mut bytes);
    assert_eq!(
        SealCertificate::decode_from(&bytes, &mut 0),
        Some(certificate)
    );
}

fn precommit_with_root(
    kp: &mut Keypair,
    chain: &ChainDomain,
    seal_id: &Hash32,
    root: Hash32,
) -> SealPrecommit {
    let msg = seal_vote_message(
        chain,
        EPOCH,
        0,
        SealVoteKind::Precommit,
        Some(seal_id),
        &root,
    );
    SealPrecommit {
        validator: kp.address(),
        state_root: root,
        signature: kp.sign(msg.as_bytes()).to_bytes(),
    }
}

/// A certificate signed for another network, or for another genesis of this one, proves
/// nothing here, and changing the state root a precommit names breaks its signature.
#[test]
fn seal_certificates_are_bound_to_the_network_its_genesis_and_each_state_root() {
    let mut keys: Vec<Keypair> = (0..4).map(keypair).collect();
    let committee = committee_of(&keys, &[1, 1, 1, 1]);
    let id = seal("domain");
    let root = seal("root");
    let other_genesis = ChainDomain::new(CHAIN.chain_id, seal("another run"));
    let other_network = ChainDomain::new("xcr-other", Hash32::ZERO);
    for (chain, valid) in [
        (CHAIN, true),
        (other_genesis, false),
        (other_network, false),
    ] {
        let certificate = SealCertificate {
            epoch: EPOCH,
            round: 0,
            seal_id: id,
            precommits: keys
                .iter_mut()
                .map(|kp| precommit_with_root(kp, &chain, &id, root))
                .collect(),
        };
        assert_eq!(certificate.verify(&CHAIN, &committee), valid);
    }
    let mut certificate = SealCertificate {
        epoch: EPOCH,
        round: 0,
        seal_id: id,
        precommits: keys
            .iter_mut()
            .map(|kp| precommit_with_root(kp, &CHAIN, &id, root))
            .collect(),
    };
    assert!(certificate.verify(&CHAIN, &committee));
    certificate.precommits[0].state_root = seal("a state its signer never held");
    assert!(!certificate.verify(&CHAIN, &committee));
}

/// A state root is attested only by precommits holding more than a third of the committee's
/// weight: fewer could all come from faulty members.
#[test]
fn a_state_root_is_attested_only_by_more_than_a_third_of_the_weight() {
    let mut keys: Vec<Keypair> = (0..6).map(keypair).collect();
    let committee = committee_of(&keys, &[1, 1, 1, 1, 1, 1]);
    let id = seal("attest");
    let (honest, other) = (seal("honest"), seal("other"));
    let roots = [honest, honest, honest, other, other, Hash32::ZERO];
    let precommits: Vec<SealPrecommit> = keys
        .iter_mut()
        .zip(roots)
        .map(|(kp, root)| precommit_with_root(kp, &CHAIN, &id, root))
        .collect();
    let certificate = SealCertificate {
        epoch: EPOCH,
        round: 0,
        seal_id: id,
        precommits,
    };
    assert!(certificate.verify(&CHAIN, &committee));
    // Three of six is a half: attested. Two of six is exactly a third: not attested.
    assert!(certificate.attests_state_root(&committee, &honest));
    assert!(!certificate.attests_state_root(&committee, &other));
    assert!(!certificate.attests_state_root(&committee, &Hash32::ZERO));
    assert!(!certificate.attests_state_root(&committee, &seal("never named")));
}
