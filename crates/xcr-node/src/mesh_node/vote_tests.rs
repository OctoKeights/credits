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

use super::*;
use xcr_types::FeeSplit;

const CHAIN: &ChainDomain = &ChainDomain::new("xcr-vote-test", Hash32([0x5a; 32]));

fn committee(epoch: u64) -> (QuorumCommittee, Vec<Keypair>) {
    let kps: Vec<Keypair> = (1u8..=4)
        .map(|i| Keypair::from_seed(SignatureScheme::Ed25519, [i; 32]))
        .collect();
    let members = kps
        .iter()
        .map(|kp| QuorumMember {
            address: kp.address(),
            public_key: kp.public_key(),
            weight: 100,
            wan_rtt_ms: 150,
        })
        .collect();
    (QuorumCommittee::new(EpochId(epoch), members), kps)
}

fn transfer(nonce: u64) -> Transaction {
    let kind = TransactionKind::FastTransfer {
        from: Address::from_bytes([0x11; 32]),
        to_stealth: Address::from_bytes([0x22; 32]),
        stealth_view_tag: 7,
        amount: Amount::from_credits(1).unwrap(),
        fee: Amount::from_bits(1_000),
        nonce,
        commitment: Hash32::from_bytes([0x33; 32]),
        innocence_nullifier: None,
    };
    Transaction {
        id: tx_signing_digest(CHAIN, &kind),
        kind,
        signature_bytes: Vec::new(),
    }
}

fn certified(tx: &Transaction, comm: &QuorumCommittee, kps: &mut [Keypair]) -> CertifiedCommit {
    let votes = kps
        .iter_mut()
        .map(|kp| {
            let batch = VoteBatch::new(vec![tx.id]).unwrap();
            let sig = batch.sign(kp, CHAIN, comm.epoch);
            batch.vote(0, kp.address(), &sig).unwrap()
        })
        .collect();
    let fs = FeeSplit::compute(tx.fee());
    CertifiedCommit {
        tx: tx.clone(),
        fee_worker: fs.worker_reward,
        fee_burned: fs.burned,
        certificate: QuorumCertificate {
            epoch: comm.epoch,
            votes,
        },
    }
}

#[test]
fn commits_apply_only_with_a_valid_certificate_for_their_exact_content() {
    let (comm, mut kps) = committee(5);
    let current = Some(comm.clone());
    let history = VecDeque::new();
    let mut cache = VerifiedVoteCache::default();
    let tx = transfer(0);
    let good = certified(&tx, &comm, &mut kps[..3]);
    assert!(verify_certified_commit(
        &good,
        CHAIN,
        &current,
        &history,
        &mut cache,
        &RuleSchedule::for_network(NetworkProfile::LocalDevnet)
    ));

    // A peer's word alone (no votes) is not finality.
    let mut bare = good.clone();
    bare.certificate.votes.clear();
    assert!(!verify_certified_commit(
        &bare,
        CHAIN,
        &current,
        &history,
        &mut cache,
        &RuleSchedule::for_network(NetworkProfile::LocalDevnet)
    ));
    // Below quorum.
    let mut weak = good.clone();
    weak.certificate.votes.truncate(2);
    assert!(!verify_certified_commit(
        &weak,
        CHAIN,
        &current,
        &history,
        &mut cache,
        &RuleSchedule::for_network(NetworkProfile::LocalDevnet)
    ));
    // Same id and votes, different content (e.g. a bigger amount): rejected.
    let mut altered = good.clone();
    if let TransactionKind::FastTransfer { amount, .. } = &mut altered.tx.kind {
        *amount = Amount::from_credits(1_000).unwrap();
    }
    assert!(!verify_certified_commit(
        &altered,
        CHAIN,
        &current,
        &history,
        &mut cache,
        &RuleSchedule::for_network(NetworkProfile::LocalDevnet)
    ));
    // Fees that aren't the canonical split: rejected.
    let mut fees = good.clone();
    fees.fee_burned = Amount::ZERO;
    assert!(!verify_certified_commit(
        &fees,
        CHAIN,
        &current,
        &history,
        &mut cache,
        &RuleSchedule::for_network(NetworkProfile::LocalDevnet)
    ));
    // A certificate for another transaction doesn't carry over. Checked with a fresh cache:
    // the shared one already holds these validators' verified signatures over `tx`'s own
    // batch, which would rightly count as votes for `tx`.
    let mut swapped = certified(&transfer(1), &comm, &mut kps[..3]);
    swapped.tx = tx.clone();
    let mut fresh = VerifiedVoteCache::default();
    assert!(!verify_certified_commit(
        &swapped,
        CHAIN,
        &current,
        &history,
        &mut fresh,
        &RuleSchedule::for_network(NetworkProfile::LocalDevnet)
    ));
}

#[test]
fn certificates_from_a_recent_epoch_verify_against_history() {
    let (old, mut old_kps) = committee(5);
    let (new, _) = committee(6);
    let commit = certified(&transfer(0), &old, &mut old_kps[..3]);
    let mut cache = VerifiedVoteCache::default();
    let current = Some(new);
    assert!(!verify_certified_commit(
        &commit,
        CHAIN,
        &current,
        &VecDeque::new(),
        &mut cache,
        &RuleSchedule::for_network(NetworkProfile::LocalDevnet)
    ));
    let history = VecDeque::from([old]);
    assert!(verify_certified_commit(
        &commit,
        CHAIN,
        &current,
        &history,
        &mut cache,
        &RuleSchedule::for_network(NetworkProfile::LocalDevnet)
    ));
}

#[test]
fn a_queue_of_votes_is_signed_once_and_each_vote_verifies() {
    let (comm, mut kps) = committee(2);
    let peer: SocketAddr = "127.0.0.1:9000".parse().unwrap();
    let txs: Vec<Transaction> = (0..5).map(transfer).collect();
    let mut queue: Vec<QueuedVote> = txs
        .iter()
        .enumerate()
        .map(|(i, tx)| QueuedVote {
            reply_to: Some(peer),
            request_id: i as u64,
            tx_id: tx.id,
        })
        .collect();
    // The same transaction requested twice (e.g. a coordinator retry) and our own vote.
    queue.push(QueuedVote {
        reply_to: Some(peer),
        request_id: 99,
        tx_id: txs[0].id,
    });
    queue.push(QueuedVote {
        reply_to: None,
        request_id: 100,
        tx_id: txs[3].id,
    });
    let signed = sign_vote_queue(&mut queue, &comm, &mut kps[0], CHAIN);
    assert!(queue.is_empty());
    assert_eq!(signed.len(), 7);
    // One signature for the whole batch of 5 distinct transactions.
    assert!(signed.iter().all(|s| s.signature == signed[0].signature));
    assert!(signed.iter().all(|s| s.proof.leaf_count == 5));
    let mut cache = VerifiedVoteCache::default();
    for s in &signed {
        let vote = BatchVote {
            validator: kps[0].address(),
            proof: s.proof.clone(),
            signature: s.signature.clone(),
        };
        assert_eq!(
            vote.verify(CHAIN, &comm, &s.tx_id, Some(&mut cache)),
            Some(100)
        );
    }
    assert_eq!(cache.len(), 1, "the batch signature is checked once");

    // A lone vote is a batch of one: signed immediately, nothing extra to prove.
    let mut lone = vec![QueuedVote {
        reply_to: Some(peer),
        request_id: 1,
        tx_id: txs[1].id,
    }];
    let one = sign_vote_queue(&mut lone, &comm, &mut kps[1], CHAIN);
    assert_eq!(one[0].proof.leaf_count, 1);
    assert!(one[0].proof.siblings.is_empty());
}

#[test]
fn a_commit_certified_for_another_genesis_does_not_apply() {
    let (comm, mut kps) = committee(5);
    let current = Some(comm.clone());
    let mut cache = VerifiedVoteCache::default();
    let commit = certified(&transfer(0), &comm, &mut kps[..3]);
    assert!(verify_certified_commit(
        &commit,
        CHAIN,
        &current,
        &VecDeque::new(),
        &mut cache,
        &RuleSchedule::for_network(NetworkProfile::LocalDevnet)
    ));
    // Same chain id, another run: neither the payment id nor the votes carry over.
    let restarted = ChainDomain::new(CHAIN.chain_id, Hash32([0x5b; 32]));
    assert!(!verify_certified_commit(
        &commit,
        &restarted,
        &current,
        &VecDeque::new(),
        &mut VerifiedVoteCache::default(),
        &RuleSchedule::for_network(NetworkProfile::LocalDevnet)
    ));
}

/// Certified payments are kept on disk by sender and number: a node opened again on the same
/// directory still serves every one, far beyond the newest 512, and drops one only once
/// `SEAL_SNAPSHOTS_KEPT` sealed states in a row have passed its number (E4).
#[test]
fn certified_payments_survive_a_restart_until_sealed_states_pass_them() {
    let dir = std::env::temp_dir().join(format!("xcr_commits_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let (comm, mut kps) = committee(5);
    let sender = Address::from_bytes([0x11; 32]);
    let count = 600u64;
    {
        let mut tracker = CommitTracker::open(&dir);
        for nonce in 0..count {
            tracker.record_committed(&certified(&transfer(nonce), &comm, &mut kps[..3]));
        }
        assert_eq!(tracker.by_sender_nonce.len(), count as usize);
    }
    let mut tracker = CommitTracker::open(&dir);
    assert_eq!(tracker.by_sender_nonce.len(), count as usize);
    let first = tracker.by_sender_nonce[&(sender, 0)];
    assert_eq!(tracker.by_id[&first].tx.id, transfer(0).id);

    // A sealed state at number 100 passes payments 0..100; they stay while a snapshot that
    // may not hold them is still served.
    let at = |n: u64| move |a: &Address| (*a == sender).then_some(n);
    tracker.note_sealed_state(at(100));
    for _ in 1..SEAL_SNAPSHOTS_KEPT {
        tracker.note_sealed_state(at(100));
    }
    assert!(tracker.by_sender_nonce.contains_key(&(sender, 0)));
    tracker.note_sealed_state(at(100));
    assert!(!tracker.by_sender_nonce.contains_key(&(sender, 0)));
    assert!(!tracker.by_sender_nonce.contains_key(&(sender, 99)));
    assert!(tracker.by_sender_nonce.contains_key(&(sender, 100)));
    assert_eq!(tracker.by_id.len(), (count - 100) as usize);
    drop(tracker);
    let tracker = CommitTracker::open(&dir);
    assert_eq!(tracker.by_sender_nonce.len(), (count - 100) as usize);
    let _ = fs::remove_dir_all(&dir);
}
