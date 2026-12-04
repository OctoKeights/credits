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

//! Committee votes on payments: signing queued votes in batches, checking certificates and recording votes.

use super::*;

/// Longest a vote waits for others to share its signature while vote requests keep arriving.
/// When nothing else is waiting a vote is signed at once, so idle latency is unchanged.
pub(super) const VOTE_BATCH_WINDOW: Duration = Duration::from_millis(20);
/// Committees kept for checking certificates from recent epochs (commits re-sent to peers that
/// lag behind an epoch rotation).
pub(super) const COMMITTEE_HISTORY: usize = 4;
/// Validator key bundles kept for validators we don't yet know of; known ones are always kept.
pub(super) const MAX_VALIDATOR_BUNDLES: usize = 4_096;

/// A vote this validator owes: to a peer coordinating `request_id`, or to itself
/// (`reply_to: None`) for transactions it coordinates.
pub(super) struct QueuedVote {
    pub(super) reply_to: Option<SocketAddr>,
    pub(super) request_id: u64,
    pub(super) tx_id: Hash32,
}

/// A queued vote after its batch was signed.
pub(super) struct SignedVote {
    pub(super) reply_to: Option<SocketAddr>,
    pub(super) request_id: u64,
    pub(super) tx_id: Hash32,
    pub(super) epoch: EpochId,
    pub(super) proof: InclusionProof,
    pub(super) signature: Vec<u8>,
}

/// Signs everything in `queue` with one signature per [`MAX_VOTE_BATCH`] distinct transactions.
pub(super) fn sign_vote_queue(
    queue: &mut Vec<QueuedVote>,
    committee: &QuorumCommittee,
    validator_kp: &mut Keypair,
    chain: &ChainDomain,
) -> Vec<SignedVote> {
    let queued = std::mem::take(queue);
    let mut distinct: Vec<Hash32> = Vec::new();
    let mut seen = BTreeSet::new();
    for q in &queued {
        if seen.insert(q.tx_id) {
            distinct.push(q.tx_id);
        }
    }
    let mut signed_for: BTreeMap<Hash32, (InclusionProof, Vec<u8>)> = BTreeMap::new();
    for chunk in distinct.chunks(MAX_VOTE_BATCH) {
        let Some(batch) = VoteBatch::new(chunk.to_vec()) else {
            continue;
        };
        let signature = batch.sign(validator_kp, chain, committee.epoch);
        for (i, tx_id) in chunk.iter().enumerate() {
            if let Some(proof) = batch.proof(i) {
                signed_for.insert(*tx_id, (proof, signature.clone()));
            }
        }
    }
    queued
        .into_iter()
        .filter_map(|q| {
            let (proof, signature) = signed_for.get(&q.tx_id)?.clone();
            Some(SignedVote {
                reply_to: q.reply_to,
                request_id: q.request_id,
                tx_id: q.tx_id,
                epoch: committee.epoch,
                proof,
                signature,
            })
        })
        .collect()
}

/// The committee that a certificate for `epoch` must be checked against, if still known.
pub(super) fn committee_for_epoch<'a>(
    current: &'a Option<QuorumCommittee>,
    history: &'a VecDeque<QuorumCommittee>,
    epoch: EpochId,
) -> Option<&'a QuorumCommittee> {
    current
        .as_ref()
        .filter(|c| c.epoch == epoch)
        .or_else(|| history.iter().rev().find(|c| c.epoch == epoch))
}

/// `true` if `commit` may be applied: its transaction content matches its id, its fee split is
/// the canonical one, and its certificate proves a quorum of that epoch's committee.
pub(super) fn verify_certified_commit(
    commit: &CertifiedCommit,
    chain: &ChainDomain,
    current: &Option<QuorumCommittee>,
    history: &VecDeque<QuorumCommittee>,
    cache: &mut VerifiedVoteCache,
    rules: &RuleSchedule,
) -> bool {
    let fs = crate::charge_split(
        rules.rules_at(commit.certificate.epoch).supply_floor_bps,
        commit.tx.fee(),
    );
    commit.tx.id == tx_signing_digest(chain, &commit.tx.kind)
        && commit.fee_worker == fs.worker_reward
        && commit.fee_burned == fs.burned
        && committee_for_epoch(current, history, commit.certificate.epoch).is_some_and(|c| {
            commit
                .certificate
                .verify(chain, c, &commit.tx.id, Some(cache))
        })
}

/// Counts one verified vote towards `pending_votes[request_id]` and, once the quorum is reached,
/// applies the transaction, broadcasts it with its certificate, and answers the client.
#[allow(clippy::too_many_arguments)]
pub(super) fn record_vote(
    request_id: u64,
    tx_id: Hash32,
    vote: BatchVote,
    epoch: EpochId,
    chain: &ChainDomain,
    committee: &Option<QuorumCommittee>,
    pending_votes: &mut BTreeMap<u64, PendingQuorumRequest>,
    vote_cache: &mut VerifiedVoteCache,
    commit_tracker: &mut CommitTracker,
    ledger: &mut PersistentLedger,
    locks: &mut BTreeMap<(Address, u64), Hash32>,
    unsettled_fee_bits: &mut i64,
    endpoint: &mut UdpQuicEndpoint,
    sessions: &mut BTreeMap<SocketAddr, EstablishedPeer>,
    rules: &RuleSchedule,
) -> io::Result<()> {
    let (Some(comm), Some(pending)) = (committee, pending_votes.get_mut(&request_id)) else {
        return Ok(());
    };
    if comm.epoch != epoch || pending.tx.id != tx_id {
        return Ok(());
    }
    pending.keep_votes_of(comm.epoch);
    if pending
        .votes
        .iter()
        .any(|(v, _)| v.validator == vote.validator)
    {
        return Ok(());
    }
    let Some(weight) = vote.verify(chain, comm, &tx_id, Some(vote_cache)) else {
        return Ok(());
    };
    pending.votes.push((vote, weight));
    pending.signed_weight = pending.signed_weight.saturating_add(weight);
    if pending.signed_weight < comm.quorum_threshold() {
        return Ok(());
    }

    let completed = pending_votes
        .remove(&request_id)
        .expect("pending request present");
    let rtt_ms = (completed.started_at.elapsed().as_millis() as u16).max(1);
    crate::self_update::health::note_confirmation_ms(u64::from(rtt_ms));
    let voters = completed.votes.len();
    // Split as the rules of the certificate's epoch charge it, which is what every node checks
    // ([`verify_certified_commit`]).
    let fee_split = crate::charge_split(
        rules.rules_at(comm.epoch).supply_floor_bps,
        completed.tx.fee(),
    );
    let commit = CertifiedCommit {
        tx: completed.tx,
        fee_worker: fee_split.worker_reward,
        fee_burned: fee_split.burned,
        // Heaviest votes only: keeps hybrid certificates within one transport packet.
        certificate: QuorumCertificate::minimal(
            comm.epoch,
            completed.votes,
            comm.quorum_threshold(),
        ),
    };
    let _ = commit_tracker.apply_or_defer(&commit, ledger, locks, unsettled_fee_bits, rules)?;
    // The receipt says the payment is final. The log has to be on disk first: the apply
    // above writes without waiting, and a power cut in the gap would drop a payment the
    // client was told had finalized.
    ledger.flush_wal()?;
    broadcast_encrypted(endpoint, sessions, None, &commit.to_message());
    let client_reply = NodeRpcResponse::FastPayReceipt {
        accepted: true,
        tx_id: commit.tx.id,
        finality_latency_ms: rtt_ms,
        fee_worker: commit.fee_worker,
        fee_burned: commit.fee_burned,
        new_state_root: ledger.state_merkle_root(),
        message: format!("1-RTT P2P quorum finalized ({voters} independent validators)"),
    };
    let _ = send_rpc_reply(endpoint, completed.client_addr, &client_reply);
    Ok(())
}
