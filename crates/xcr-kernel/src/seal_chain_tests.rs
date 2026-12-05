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

//! Tests for [`crate::seal_chain`]: a node that catches up adopts a peer's chain and ledger only
//! when certified seals prove them (audit finding XCR-04).

use std::collections::BTreeMap;

use xcr_consensus::{
    HandoverCertificate, HandoverVote, NetworkProfile, QuorumCommittee, RuleSchedule,
    SealCertificate, SealPrecommit, SealVoteKind, seal_handover_message, seal_vote_message,
};
use xcr_crypto::{HybridKeyBundle, Keypair, SignatureScheme, domain_hash};
use xcr_ponc::{ComputeShare, WorkProof};
use xcr_types::{Address, Amount, ChainDomain, EpochId, Hash32, SecurityEndurancePool};
use xcr_wire::p2p::{SealHeader, SealReserves};

use crate::seal::{SealShares, committee_root, seal_header, seal_outcome, verify_seal_shares};
use crate::seal_chain::{
    ChainRejected, ChainTip, SealLink, SealProof, backs_rival_genesis, check_certified_snapshot,
    check_seal_chain, checkpoint_interval,
};

const CHAIN: ChainDomain = ChainDomain::new("xcr-chain-test", Hash32::ZERO);
const MIN_AUTHORS: usize = 3;

fn hash(tag: &str) -> Hash32 {
    domain_hash("XCR.TEST.SEAL_CHAIN", &[tag.as_bytes()])
}

fn keypair(i: u8) -> Keypair {
    Keypair::from_seed(SignatureScheme::Ed25519, [0x40 + i; 32])
}

/// A chain built honestly: Epoch 0's seal mined by four authors, then certified seals whose
/// committee is the one Epoch 0 elected.
struct Fixture {
    rules: RuleSchedule,
    epoch0_seed: Hash32,
    keys: BTreeMap<Address, Keypair>,
    links: Vec<SealLink>,
    bundles: BTreeMap<Address, HybridKeyBundle>,
}

fn mine_shares(rules: &RuleSchedule, seed: &Hash32, keys: &[Keypair]) -> SealShares {
    let r0 = rules.rules_at(EpochId(0));
    keys.iter()
        .map(|kp| {
            let share = ComputeShare::mine_cpu_share(
                EpochId(0),
                seed,
                kp.address(),
                None,
                vec![],
                0,
                r0.min_cpu_zero_bits,
                &r0.ponc_vm,
            );
            (share, kp.public_key(), kp.public_key())
        })
        .collect()
}

fn genesis_link(rules: &RuleSchedule, seed: &Hash32, shares: SealShares) -> SealLink {
    let verified =
        verify_seal_shares(rules, EpochId(0), seed, &[], &shares).expect("honest shares verify");
    let outcome = seal_outcome(
        rules,
        EpochId(0),
        seed,
        Amount::ZERO,
        crate::seal::SupplyBeforeSeal::default(),
        &verified,
        SecurityEndurancePool::new(),
    );
    let header = seal_header(
        EpochId(0),
        seed,
        &Hash32::ZERO,
        1_000,
        &[],
        &SealReserves::default(),
        Amount::ZERO,
        &shares,
        &outcome,
    );
    SealLink {
        header,
        next_committee: SealLink::seats_of(&outcome.next_committee),
        proof: SealProof::Genesis(shares),
    }
}

/// Signs a certificate for `link` by `signers`, each precommit naming `root`.
fn certify(
    keys: &mut BTreeMap<Address, Keypair>,
    signers: &[Address],
    link: &SealLink,
    roots: &[Hash32],
) -> SealCertificate {
    let id = link.seal_id(&CHAIN);
    let epoch = link.header.epoch;
    SealCertificate {
        epoch,
        round: 0,
        seal_id: id,
        precommits: signers
            .iter()
            .zip(roots.iter().cycle())
            .map(|(address, root)| {
                let kp = keys.get_mut(address).expect("a signer's key");
                let msg =
                    seal_vote_message(&CHAIN, epoch, 0, SealVoteKind::Precommit, Some(&id), root);
                SealPrecommit {
                    validator: *address,
                    state_root: *root,
                    signature: kp.sign(msg.as_bytes()).to_bytes(),
                }
            })
            .collect(),
    }
}

/// A certified seal for `tip.next_epoch` that keeps the same committee, with every member's
/// precommit naming `root`.
fn certified_link(keys: &mut BTreeMap<Address, Keypair>, tip: &ChainTip, root: Hash32) -> SealLink {
    let committee = tip.committee.as_ref().expect("a committee");
    let epoch = tip.next_epoch;
    let mut link = SealLink {
        header: SealHeader {
            epoch,
            epoch_seed: tip.next_epoch_seed,
            prev_seal_id: tip.seal_id,
            time_unix: tip.time_unix + 60,
            body_digest: hash(&format!("body {}", epoch.0)),
            next_epoch_seed: hash(&format!("seed {}", epoch.0 + 1)),
            next_committee_root: Hash32::ZERO,
            endurance_after: tip.endurance,
        },
        proof: SealProof::Genesis(Vec::new()),
        next_committee: SealLink::seats_of(committee),
    };
    link.header.next_committee_root = committee_root(&link.elected_committee());
    let signers: Vec<Address> = committee.members().iter().map(|m| m.address).collect();
    link.proof = SealProof::Certified(certify(keys, &signers, &link, &[root]));
    link
}

/// Epoch 0's seal and `certified` certified seals after it; the last one's precommits name
/// `root`, the others a root of their own.
fn fixture(certified: usize, root: Hash32) -> Fixture {
    let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let epoch0_seed = hash("epoch 0");
    let miners: Vec<Keypair> = (0..4).map(keypair).collect();
    let shares = mine_shares(&rules, &epoch0_seed, &miners);
    let mut keys: BTreeMap<Address, Keypair> =
        miners.into_iter().map(|kp| (kp.address(), kp)).collect();
    let mut links = vec![genesis_link(&rules, &epoch0_seed, shares)];
    let mut tip = ChainTip::after(&CHAIN, &links[0]);
    for i in 0..certified {
        let named = if i + 1 == certified {
            root
        } else {
            hash(&format!("root {i}"))
        };
        let link = certified_link(&mut keys, &tip, named);
        tip = ChainTip::after(&CHAIN, &link);
        links.push(link);
    }
    Fixture {
        rules,
        epoch0_seed,
        keys,
        links,
        bundles: BTreeMap::new(),
    }
}

impl Fixture {
    fn genesis(&self) -> ChainTip {
        ChainTip::genesis(self.epoch0_seed)
    }

    fn chain(&self, from: &ChainTip, links: &[SealLink]) -> Result<Vec<ChainTip>, ChainRejected> {
        self.chain_from(std::slice::from_ref(from), links)
    }

    fn chain_from(
        &self,
        trusted: &[ChainTip],
        links: &[SealLink],
    ) -> Result<Vec<ChainTip>, ChainRejected> {
        check_seal_chain(
            &CHAIN,
            &self.rules,
            MIN_AUTHORS,
            trusted,
            links,
            &self.bundles,
        )
    }

    fn snapshot(
        &self,
        from: &ChainTip,
        links: &[SealLink],
        root: &Hash32,
    ) -> Result<(ChainTip, Vec<ChainTip>), ChainRejected> {
        check_certified_snapshot(
            &CHAIN,
            &self.rules,
            MIN_AUTHORS,
            std::slice::from_ref(from),
            links,
            &self.bundles,
            root,
        )
    }

    fn committee(&self) -> QuorumCommittee {
        self.links[0].elected_committee()
    }
}

#[cfg_attr(test, test)]
fn an_honest_chain_from_genesis_and_its_snapshot_are_adopted() {
    let root = hash("the ledger after seal 1");
    let f = fixture(2, root);
    let tips = f.chain(&f.genesis(), &f.links).expect("an honest chain");
    assert_eq!(tips.len(), 3);
    assert_eq!(tips[2].next_epoch, EpochId(3));
    assert_eq!(tips[2].seal_id, f.links[2].seal_id(&CHAIN));
    let (at, tips) = f
        .snapshot(&f.genesis(), &f.links, &root)
        .expect("the attested snapshot");
    assert_eq!(at.next_epoch, EpochId(2));
    assert_eq!(at.seal_id, f.links[1].seal_id(&CHAIN));
    assert_eq!(tips.len(), 3);
}

#[cfg_attr(test, test)]
fn a_node_checks_the_chain_from_its_own_latest_seal() {
    let root = hash("root");
    let f = fixture(3, root);
    let own = ChainTip::after(&CHAIN, &f.links[0]);
    let tips = f
        .chain(&own, &f.links)
        .expect("the chain past its own seal");
    assert_eq!(tips.len(), 3);
    let (at, _) = f.snapshot(&own, &f.links, &root).expect("attested");
    assert_eq!(at.next_epoch, EpochId(3));

    // A chain that forks from the seal it applied is refused, as is one that never reaches it.
    let forked = ChainTip {
        seal_id: hash("another seal 0"),
        ..own.clone()
    };
    assert_eq!(
        f.chain(&forked, &f.links).unwrap_err(),
        ChainRejected("the chain forks from the seals this node has applied")
    );
    let ahead = ChainTip {
        next_epoch: EpochId(9),
        ..own.clone()
    };
    assert_eq!(
        f.chain(&ahead, &f.links).unwrap_err(),
        ChainRejected("the chain does not reach the last seal this node trusts")
    );
    // Nothing past the node's own tip: nothing to adopt.
    let tip = ChainTip::after(&CHAIN, &f.links[3]);
    assert!(f.snapshot(&tip, &f.links, &root).is_err());
    let one_past = ChainTip::after(&CHAIN, &f.links[2]);
    assert_eq!(
        f.snapshot(&one_past, &f.links, &root).unwrap_err(),
        ChainRejected("the chain does not reach past the seals this node has applied")
    );
}

/// A forged Epoch 0 seal is refused whatever work it claims: invented digests, inflated
/// weight, too few authors, or an outcome its shares do not lead to.
#[cfg_attr(test, test)]
fn a_forged_genesis_seal_is_refused_whatever_work_it_claims() {
    let root = hash("root");
    let f = fixture(1, root);
    let SealProof::Genesis(shares) = &f.links[0].proof else {
        unreachable!("Epoch 0 is proven by work")
    };

    let refused = |shares: SealShares| {
        let mut links = f.links.clone();
        links[0].proof = SealProof::Genesis(shares);
        f.chain(&f.genesis(), &links).is_err()
    };
    // An invented work digest.
    let mut forged = shares.clone();
    if let WorkProof::CpuVm { digest, .. } = &mut forged[0].0.work {
        *digest = hash("invented work");
    }
    assert!(refused(forged));
    // Any amount of claimed work.
    let mut forged = shares.clone();
    for (share, _, _) in &mut forged {
        share.verified_weight = u64::MAX / 8;
    }
    assert!(refused(forged));
    // A share from a different author than its key.
    let mut forged = shares.clone();
    forged[1].1 = keypair(9).public_key();
    assert!(refused(forged));

    // Honest work from too few authors: refused, even with a header that matches it.
    let few = mine_shares(&f.rules, &f.epoch0_seed, &[keypair(0), keypair(1)]);
    let link = genesis_link(&f.rules, &f.epoch0_seed, few);
    assert_eq!(
        f.chain(&f.genesis(), &[link]).unwrap_err(),
        ChainRejected("Epoch 0's seal carries work from too few authors")
    );

    // Honest shares, but a header electing the forger's own committee.
    let mut link = f.links[0].clone();
    let outsiders: Vec<Keypair> = (20..24).map(keypair).collect();
    let committee = QuorumCommittee::new(
        EpochId(1),
        outsiders
            .iter()
            .map(|kp| xcr_consensus::QuorumMember {
                address: kp.address(),
                public_key: kp.public_key(),
                weight: 1,
                wan_rtt_ms: 165,
            })
            .collect(),
    );
    link.next_committee = SealLink::seats_of(&committee);
    link.header.next_committee_root = committee_root(&link.elected_committee());
    assert_eq!(
        f.chain(&f.genesis(), &[link.clone()]).unwrap_err(),
        ChainRejected("Epoch 0's seal does not lead where its header says")
    );
    // Or a different next seed, or a different body.
    let mut link = f.links[0].clone();
    link.header.next_epoch_seed = hash("a seed the forger likes");
    assert!(f.chain(&f.genesis(), &[link]).is_err());
    let mut link = f.links[0].clone();
    link.header.body_digest = hash("another body");
    assert!(f.chain(&f.genesis(), &[link]).is_err());
}

#[cfg_attr(test, test)]
fn only_epoch_0_is_proven_by_work() {
    let root = hash("root");
    let f = fixture(2, root);
    let mut links = f.links.clone();
    links[1].proof = f.links[0].proof.clone();
    assert_eq!(
        f.chain(&f.genesis(), &links).unwrap_err(),
        ChainRejected("only Epoch 0's seal is proven by work")
    );
    // And Epoch 0 cannot be certified instead.
    let mut links = f.links.clone();
    links[0].proof = f.links[1].proof.clone();
    assert_eq!(
        f.chain(&f.genesis(), &links).unwrap_err(),
        ChainRejected("Epoch 0's seal must be proven by its work")
    );
}

#[cfg_attr(test, test)]
fn a_certificate_signed_by_keys_outside_the_committee_is_refused() {
    let root = hash("root");
    let mut f = fixture(2, root);
    let outsiders: Vec<Keypair> = (20..24).map(keypair).collect();
    let addresses: Vec<Address> = outsiders.iter().map(Keypair::address).collect();
    f.keys
        .extend(outsiders.into_iter().map(|kp| (kp.address(), kp)));
    let mut links = f.links.clone();
    links[2].proof = SealProof::Certified(certify(&mut f.keys, &addresses, &links[2], &[root]));
    assert_eq!(
        f.chain(&f.genesis(), &links).unwrap_err(),
        ChainRejected("a seal's certificate is not signed by a quorum of its committee")
    );
    assert!(f.snapshot(&f.genesis(), &links, &root).is_err());

    // Members short of a quorum are refused too.
    let members: Vec<Address> = f.committee().members().iter().map(|m| m.address).collect();
    let committee = f.committee();
    let mut weight = 0;
    let short: Vec<Address> = members
        .iter()
        .copied()
        .take_while(|a| {
            weight += committee.get_member(a).expect("member").weight;
            weight < committee.quorum_threshold()
        })
        .collect();
    let mut links = f.links.clone();
    links[2].proof = SealProof::Certified(certify(&mut f.keys, &short, &links[2], &[root]));
    assert!(f.chain(&f.genesis(), &links).is_err());

    // A valid certificate of another seal is refused.
    let mut links = f.links.clone();
    links[2].proof = f.links[1].proof.clone();
    assert_eq!(
        f.chain(&f.genesis(), &links).unwrap_err(),
        ChainRejected("a certificate is for another seal")
    );
}

#[cfg_attr(test, test)]
fn a_gap_or_a_broken_link_refuses_the_chain() {
    let root = hash("root");
    let mut f = fixture(3, root);
    // A missing seal.
    let mut gap = f.links.clone();
    gap.remove(2);
    assert_eq!(
        f.chain(&f.genesis(), &gap).unwrap_err(),
        ChainRejected("a seal is missing from the chain")
    );
    // Links out of order.
    let mut swapped = f.links.clone();
    swapped.swap(1, 2);
    assert!(f.chain(&f.genesis(), &swapped).is_err());

    // A seal re-certified by the committee but following another seal.
    let mut broken = f.links.clone();
    broken[2].header.prev_seal_id = hash("a seal that never was");
    let signers: Vec<Address> = f.committee().members().iter().map(|m| m.address).collect();
    broken[2].proof =
        SealProof::Certified(certify(&mut f.keys, &signers, &broken[2], &[hash("x")]));
    assert_eq!(
        f.chain(&f.genesis(), &broken).unwrap_err(),
        ChainRejected("a seal does not follow the seal before it")
    );
    // Or naming another epoch seed.
    let mut broken = f.links.clone();
    broken[2].header.epoch_seed = hash("a seed of its own");
    broken[2].proof =
        SealProof::Certified(certify(&mut f.keys, &signers, &broken[2], &[hash("x")]));
    assert_eq!(
        f.chain(&f.genesis(), &broken).unwrap_err(),
        ChainRejected("a seal names the wrong epoch seed")
    );

    // Any header field changed after certification breaks the certificate.
    let mut changed = f.links.clone();
    changed[2].header.endurance_after = Amount::from_bits(1);
    assert_eq!(
        f.chain(&f.genesis(), &changed).unwrap_err(),
        ChainRejected("a certificate is for another seal")
    );
    // A committee swapped in without changing the header's root.
    let mut swapped = f.links.clone();
    swapped[1].next_committee[0].2 += 1_000;
    assert_eq!(
        f.chain(&f.genesis(), &swapped).unwrap_err(),
        ChainRejected("the committee a seal elects is not the one its header names")
    );
    // A committee whose keys do not match its addresses.
    let mut mislabelled = f.links.clone();
    mislabelled[1].next_committee[0].1 = keypair(30).public_key();
    assert_eq!(
        f.chain(&f.genesis(), &mislabelled).unwrap_err(),
        ChainRejected("a seal elects a malformed committee")
    );
}

#[cfg_attr(test, test)]
fn a_state_whose_root_differs_from_the_certified_root_is_refused() {
    let root = hash("the honest ledger");
    let mut f = fixture(2, root);
    assert_eq!(
        f.snapshot(&f.genesis(), &f.links, &hash("a forged ledger"))
            .unwrap_err(),
        ChainRejected("the snapshot's state root is not the one the committee attests")
    );
    assert!(f.snapshot(&f.genesis(), &f.links, &Hash32::ZERO).is_err());

    // A third of the weight or less naming the root does not attest it: they may all be faulty.
    let committee = f.committee();
    let members: Vec<Address> = committee.members().iter().map(|m| m.address).collect();
    let forged = hash("a forged ledger");
    let total = committee.total_weight();
    let mut named = 0u64;
    let roots: Vec<Hash32> = members
        .iter()
        .map(|a| {
            let w = committee.get_member(a).expect("member").weight;
            if (named + w) * 3 <= total {
                named += w;
                forged
            } else {
                root
            }
        })
        .collect();
    assert!(
        named > 0,
        "the fixture's committee has a member below a third"
    );
    let mut links = f.links.clone();
    let last = links.len() - 1;
    links[last].proof = SealProof::Certified(certify(&mut f.keys, &members, &links[last], &roots));
    assert!(f.chain(&f.genesis(), &links).is_ok());
    assert!(f.snapshot(&f.genesis(), &links, &root).is_ok());
    assert!(f.snapshot(&f.genesis(), &links, &forged).is_err());

    // The snapshot must be attested by a certificate after it, not by Epoch 0's work alone.
    assert_eq!(
        f.snapshot(&f.genesis(), &f.links[..1], &root).unwrap_err(),
        ChainRejected("the chain does not reach past the seals this node has applied")
    );
}

/// The handover from checkpoint link `from` to checkpoint link `to`, signed by `signers`.
fn handover(
    keys: &mut BTreeMap<Address, Keypair>,
    signers: &[Address],
    from: &SealLink,
    to: &SealLink,
) -> HandoverCertificate {
    let votes: Vec<HandoverVote> = signers
        .iter()
        .map(|address| {
            let message = seal_handover_message(
                &CHAIN,
                from.header.epoch,
                &from.seal_id(&CHAIN),
                to.header.epoch,
                &to.seal_id(&CHAIN),
            );
            HandoverVote {
                from_epoch: from.header.epoch,
                from_seal_id: from.seal_id(&CHAIN),
                to_epoch: to.header.epoch,
                to_seal_id: to.seal_id(&CHAIN),
                validator: *address,
                signature: keys
                    .get_mut(address)
                    .expect("a signer's key")
                    .sign(message.as_bytes())
                    .to_bytes(),
            }
        })
        .collect();
    HandoverCertificate {
        from_epoch: votes[0].from_epoch,
        from_seal_id: votes[0].from_seal_id,
        to_epoch: votes[0].to_epoch,
        to_seal_id: votes[0].to_seal_id,
        signatures: votes
            .into_iter()
            .map(|vote| xcr_consensus::HandoverSignature {
                validator: vote.validator,
                signature: vote.signature,
            })
            .collect(),
    }
}

impl Fixture {
    /// The chain a server keeps once every checkpoint has its handover: Epoch 0's seal, one
    /// skip link per later checkpoint up to `last_checkpoint`, then every seal after it.
    fn skip_chain(&mut self, last_checkpoint: u64) -> Vec<SealLink> {
        let interval = checkpoint_interval(self.rules.network());
        let members: Vec<Address> = self
            .committee()
            .members()
            .iter()
            .map(|m| m.address)
            .collect();
        let mut out = vec![self.links[0].clone()];
        let mut at = interval;
        while at <= last_checkpoint {
            let from = self.links[(at - interval) as usize].clone();
            let mut to = self.links[at as usize].clone();
            to.proof = SealProof::Handover(handover(
                &mut self.keys,
                &members,
                &from,
                &self.links[at as usize],
            ));
            out.push(to);
            at += interval;
        }
        out.extend(self.links[last_checkpoint as usize + 1..].iter().cloned());
        out
    }
}

/// A node far behind, even a brand-new one starting from Epoch 0, checks one link per
/// checkpoint interval and the seals since the last checkpoint, not every seal.
#[cfg_attr(test, test)]
fn a_joiner_far_behind_checks_one_link_per_checkpoint() {
    let root = hash("the ledger after seal 42");
    let mut f = fixture(43, root);
    let interval = checkpoint_interval(f.rules.network());
    assert_eq!(interval, 8);
    let skip = f.skip_chain(40);
    assert_eq!(
        skip.len(),
        1 + 5 + 3,
        "Epoch 0, five checkpoints, seals 41 to 43"
    );
    assert!(skip.len() * 4 < f.links.len());

    let (at, tips) = f
        .snapshot(&f.genesis(), &skip, &root)
        .expect("the skip chain proves the snapshot");
    assert_eq!(at.next_epoch, EpochId(43));
    assert_eq!(at.seal_id, f.links[42].seal_id(&CHAIN));
    let full = f.chain(&f.genesis(), &f.links).expect("the full chain");
    let last = tips.last().expect("tips");
    let full_last = full.last().expect("tips");
    assert_eq!(
        (last.next_epoch, last.seal_id, last.next_epoch_seed),
        (
            full_last.next_epoch,
            full_last.seal_id,
            full_last.next_epoch_seed
        )
    );
    assert_eq!(
        last.committee.as_ref().map(committee_root),
        full_last.committee.as_ref().map(committee_root)
    );

    // A node that applied seal 19 itself, which the skip chain does not hold, checks it from
    // its last checkpoint (seal 16) instead, never from Epoch 0.
    let own = ChainTip::after(&CHAIN, &f.links[19]);
    let own_checkpoint = ChainTip::after(&CHAIN, &f.links[16]);
    let tips = f
        .chain_from(&[own.clone(), own_checkpoint, f.genesis()], &skip)
        .expect("from its own checkpoint");
    assert_eq!(tips.first().map(|t| t.next_epoch), Some(EpochId(25)));
    // A node whose own checkpoint seal differs from the chain's refuses it.
    let forked_checkpoint = ChainTip {
        seal_id: hash("another seal 16"),
        ..ChainTip::after(&CHAIN, &f.links[16])
    };
    assert_eq!(
        f.chain_from(&[own.clone(), forked_checkpoint, f.genesis()], &skip)
            .unwrap_err(),
        ChainRejected("the chain forks from the seals this node has applied")
    );
    // A node that applied seal 41 checks only the seals after it.
    let recent = ChainTip::after(&CHAIN, &f.links[41]);
    let tips = f
        .chain_from(&[recent, f.genesis()], &skip)
        .expect("from its own seal");
    assert_eq!(tips.len(), 2);
}

/// A skip link is refused unless a quorum of the committee the previous checkpoint elected
/// signed a handover to exactly that seal, from exactly that checkpoint.
#[cfg_attr(test, test)]
fn a_forged_skip_link_is_refused() {
    let root = hash("root");
    let mut f = fixture(27, root);
    let skip = f.skip_chain(24);
    assert!(f.snapshot(&f.genesis(), &skip, &root).is_ok());
    let members: Vec<Address> = f.committee().members().iter().map(|m| m.address).collect();

    // Signed by keys outside the checkpoint committee.
    let outsiders: Vec<Keypair> = (20..24).map(keypair).collect();
    let addresses: Vec<Address> = outsiders.iter().map(Keypair::address).collect();
    f.keys
        .extend(outsiders.into_iter().map(|kp| (kp.address(), kp)));
    let mut forged = skip.clone();
    forged[2].proof =
        SealProof::Handover(handover(&mut f.keys, &addresses, &f.links[8], &f.links[16]));
    assert_eq!(
        f.chain(&f.genesis(), &forged).unwrap_err(),
        ChainRejected("a handover is not signed by a quorum of the checkpoint committee")
    );

    // Members short of a quorum.
    let committee = f.committee();
    let mut weight = 0;
    let short: Vec<Address> = members
        .iter()
        .copied()
        .take_while(|a| {
            weight += committee.get_member(a).expect("member").weight;
            weight < committee.quorum_threshold()
        })
        .collect();
    let mut forged = skip.clone();
    forged[2].proof = SealProof::Handover(handover(&mut f.keys, &short, &f.links[8], &f.links[16]));
    assert!(f.chain(&f.genesis(), &forged).is_err());

    // A forged checkpoint seal: its header changed (another committee, another seed) after
    // the handover was signed, or a handover the committee signed for another seal.
    let mut forged = skip.clone();
    forged[2].header.next_epoch_seed = hash("a seed the forger likes");
    assert_eq!(
        f.chain(&f.genesis(), &forged).unwrap_err(),
        ChainRejected("a handover is for another seal")
    );
    let mut forged = skip.clone();
    let mut fake = f.links[16].clone();
    fake.header.body_digest = hash("a body the committee never decided");
    forged[2] = fake.clone();
    forged[2].proof =
        SealProof::Handover(handover(&mut f.keys, &members, &f.links[8], &f.links[16]));
    assert_eq!(
        f.chain(&f.genesis(), &forged).unwrap_err(),
        ChainRejected("a handover is for another seal")
    );
    // A handover from another checkpoint seal than the one the chain is at.
    let mut other_from = f.links[8].clone();
    other_from.header.time_unix += 1;
    let mut forged = skip.clone();
    forged[2].proof =
        SealProof::Handover(handover(&mut f.keys, &members, &other_from, &f.links[16]));
    assert_eq!(
        f.chain(&f.genesis(), &forged).unwrap_err(),
        ChainRejected("a handover is for another seal")
    );

    // A skip that does not go from one checkpoint to the next: over two intervals, or from a
    // seal that is not a checkpoint.
    let mut forged = vec![skip[0].clone(), skip[2].clone()];
    forged[1].proof =
        SealProof::Handover(handover(&mut f.keys, &members, &f.links[0], &f.links[16]));
    assert_eq!(
        f.chain(&f.genesis(), &forged).unwrap_err(),
        ChainRejected("a handover does not lead from one checkpoint to the next")
    );
    let mut forged: Vec<SealLink> = f.links[..=9].to_vec();
    let mut to = f.links[17].clone();
    to.proof = SealProof::Handover(handover(&mut f.keys, &members, &f.links[9], &f.links[17]));
    forged.push(to);
    assert_eq!(
        f.chain(&f.genesis(), &forged).unwrap_err(),
        ChainRejected("a handover does not lead from one checkpoint to the next")
    );
    // Epoch 0's seal cannot be replaced by a handover.
    let mut forged = skip.clone();
    forged[0].proof = forged[1].proof.clone();
    assert!(f.chain(&f.genesis(), &forged).is_err());
}

/// A chain from an Epoch 0 mined by `miners` (indexes for [`keypair`]), with `certified`
/// certified seals after it, each signed by the whole committee that Epoch 0 elected.
fn chain_mined_by(
    rules: &RuleSchedule,
    seed: &Hash32,
    miners: &[u8],
    certified: usize,
) -> Vec<SealLink> {
    let miners: Vec<Keypair> = miners.iter().map(|&i| keypair(i)).collect();
    let shares = mine_shares(rules, seed, &miners);
    let mut keys: BTreeMap<Address, Keypair> =
        miners.into_iter().map(|kp| (kp.address(), kp)).collect();
    let mut links = vec![genesis_link(rules, seed, shares)];
    let mut tip = ChainTip::after(&CHAIN, &links[0]);
    for i in 0..certified {
        let link = certified_link(&mut keys, &tip, hash(&format!("rival root {i}")));
        tip = ChainTip::after(&CHAIN, &link);
        links.push(link);
    }
    links
}

/// The weight in `committee` of the members among `miners`, as a share of its whole weight.
fn weight_of(committee: &QuorumCommittee, miners: &[u8]) -> (u128, u128) {
    let held: u128 = miners
        .iter()
        .filter_map(|&i| committee.get_member(&keypair(i).address()))
        .map(|m| u128::from(m.weight))
        .sum();
    (held, u128::from(committee.total_weight()))
}

/// Proves CLAIM-ATK-04: a node whose only seal is an Epoch 0 that no certificate has followed
/// leaves it for a chain from another Epoch 0 only when members of its own committee holding
/// more than a third of that committee's weight signed the chain's seals. A minority that sealed
/// an Epoch 0 of its own, and certified seals after it among itself, is refused even when one
/// member of the node's committee signs with it; the chain the node's committee went on with is
/// taken, checked from Epoch 0 like any chain.
#[cfg_attr(test, test)]
fn a_minority_epoch_0_cannot_pull_a_node_off_its_own() {
    let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let seed = hash("epoch 0");
    // The node's own Epoch 0, mined by miners 0 to 3: their committee is the node's.
    let own = chain_mined_by(&rules, &seed, &[0, 1, 2, 3], 0);
    let committee = own[0].elected_committee();

    // Most of the node's committee went on from an Epoch 0 that also credits miner 4.
    let majority = chain_mined_by(&rules, &seed, &[0, 1, 2, 4], 2);
    let (held, total) = weight_of(&committee, &[0, 1, 2]);
    assert!(
        held * 3 > total,
        "three of four members hold more than a third"
    );
    assert!(backs_rival_genesis(&CHAIN, &committee, &majority));
    // Checked from Epoch 0, the chain holds; from the node's own seal it is a fork, which is
    // why the node may start from Epoch 0 only when its committee backs the chain.
    let genesis = ChainTip::genesis(seed);
    let bundles = BTreeMap::new();
    let tips = check_seal_chain(
        &CHAIN,
        &rules,
        MIN_AUTHORS,
        std::slice::from_ref(&genesis),
        &majority,
        &bundles,
    )
    .expect("the majority's chain checks from Epoch 0");
    assert_eq!(tips.len(), 3);
    let own_tip = ChainTip::after(&CHAIN, &own[0]);
    assert_eq!(
        check_seal_chain(
            &CHAIN,
            &rules,
            MIN_AUTHORS,
            &[own_tip, genesis],
            &majority,
            &bundles
        )
        .unwrap_err(),
        ChainRejected("the chain forks from the seals this node has applied")
    );

    // A minority of its own: miners 7, 8 and 9 seal an Epoch 0 and certify seals after it.
    // Valid by work, certified by its own committee, and longer than the node's chain, yet none
    // of the node's committee signed it.
    let minority = chain_mined_by(&rules, &seed, &[7, 8, 9], 4);
    tips_check(&rules, &seed, &minority);
    assert!(!backs_rival_genesis(&CHAIN, &committee, &minority));

    // With one member of the node's committee among them, the minority still holds a third of
    // its weight or less (no member may hold more than a third).
    let with_one = chain_mined_by(&rules, &seed, &[3, 7, 8, 9], 4);
    let (held, total) = weight_of(&committee, &[3]);
    assert!(held * 3 <= total);
    assert!(!backs_rival_genesis(&CHAIN, &committee, &with_one));

    // Signatures that do not verify count for nothing: the majority's certificates with their
    // signatures swapped between members.
    let mut forged = majority.clone();
    for link in &mut forged {
        if let SealProof::Certified(certificate) = &mut link.proof {
            let first = certificate.precommits[0].signature.clone();
            let n = certificate.precommits.len();
            for i in 0..n {
                let next = if i + 1 < n {
                    certificate.precommits[i + 1].signature.clone()
                } else {
                    first.clone()
                };
                certificate.precommits[i].signature = next;
            }
        }
    }
    assert!(!backs_rival_genesis(&CHAIN, &committee, &forged));
}

/// The chain checks from Epoch 0.
fn tips_check(rules: &RuleSchedule, seed: &Hash32, links: &[SealLink]) {
    check_seal_chain(
        &CHAIN,
        rules,
        MIN_AUTHORS,
        &[ChainTip::genesis(*seed)],
        links,
        &BTreeMap::new(),
    )
    .expect("the chain checks from Epoch 0");
}

/// Every chain case, run by the pre-sign suite as well as by `cargo test`.
pub(crate) fn run_release_cases() -> Result<(), String> {
    let cases: &[(&str, fn())] = &[
        (
            "honest_chain",
            an_honest_chain_from_genesis_and_its_snapshot_are_adopted,
        ),
        (
            "from_own_seal",
            a_node_checks_the_chain_from_its_own_latest_seal,
        ),
        (
            "forged_genesis",
            a_forged_genesis_seal_is_refused_whatever_work_it_claims,
        ),
        ("only_epoch_0_by_work", only_epoch_0_is_proven_by_work),
        (
            "outside_committee",
            a_certificate_signed_by_keys_outside_the_committee_is_refused,
        ),
        (
            "gap_or_broken_link",
            a_gap_or_a_broken_link_refuses_the_chain,
        ),
        (
            "wrong_root",
            a_state_whose_root_differs_from_the_certified_root_is_refused,
        ),
        (
            "checkpoint_skip",
            a_joiner_far_behind_checks_one_link_per_checkpoint,
        ),
        ("forged_skip", a_forged_skip_link_is_refused),
        (
            "minority_epoch_0",
            a_minority_epoch_0_cannot_pull_a_node_off_its_own,
        ),
        (
            "rival_handover",
            handover_signatures_of_the_own_committee_back_a_rival_epoch_0,
        ),
    ];
    for (name, case) in cases {
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(case)).is_err() {
            return Err(format!("kernel.seal_chain {name} failed"));
        }
    }
    Ok(())
}

/// Proves CLAIM-ATK-04 for handovers: they count as signatures of the node's committee too. A
/// chain that keeps only a checkpoint link signed by members of the node's committee backs the
/// move; one signed only by others does not.
#[cfg_attr(test, test)]
fn handover_signatures_of_the_own_committee_back_a_rival_epoch_0() {
    let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let seed = hash("epoch 0");
    let own = chain_mined_by(&rules, &seed, &[0, 1, 2, 3], 0);
    let committee = own[0].elected_committee();
    let rival = chain_mined_by(&rules, &seed, &[0, 1, 2, 4], 1);
    let mut keys: BTreeMap<Address, Keypair> = [0u8, 1, 2, 4]
        .iter()
        .map(|&i| (keypair(i).address(), keypair(i)))
        .collect();
    let signers: Vec<Address> = [0u8, 1, 2].iter().map(|&i| keypair(i).address()).collect();
    let mut skip = rival[1].clone();
    skip.proof = SealProof::Handover(handover(&mut keys, &signers, &rival[0], &rival[1]));
    assert!(backs_rival_genesis(
        &CHAIN,
        &committee,
        &[rival[0].clone(), skip.clone()]
    ));
    let outsiders: Vec<Address> = [4u8].iter().map(|&i| keypair(i).address()).collect();
    skip.proof = SealProof::Handover(handover(&mut keys, &outsiders, &rival[0], &rival[1]));
    assert!(!backs_rival_genesis(
        &CHAIN,
        &committee,
        &[rival[0].clone(), skip]
    ));
}
