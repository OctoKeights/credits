//! How the mesh node seals an epoch.
//!
//! Every epoch after the first is sealed only by its committee. One member proposes a seal
//! (the time the epoch closes, the contract operations it runs, the fees it settles and the
//! shares it pays); the members vote on
//! it in two steps ([`xcr_consensus::SealEngine`]); and a node applies a seal only when it holds
//! precommits for it from members with more than two thirds of the committee's weight. There is
//! no other way to close an epoch: a committee that cannot reach that quorum waits, and nobody
//! outside the committee can seal in its place.
//!
//! Epoch 0 is the exception, because no committee exists before it. It is valid by work alone:
//! a seal for it must carry shares from at least the configured number of distinct authors.
//!
//! What a member checks before it votes for a proposed seal:
//!
//! - the proposal is signed by the member whose turn it is, and names exactly these contents;
//! - every share verifies for this epoch and its seed, and pays the key its miner chose;
//! - the seal's time is not earlier than the previous seal's and, when first proposed, is close
//!   to the member's own clock;
//! - the seal credits every author the member has itself known about for a while with at least
//!   the work it knows of, so a proposer cannot leave miners out to tilt the rewards or the
//!   next committee (an author may be left out only when the seal had no room for it);
//! - the fees it settles are fees the member has itself seen paid;
//! - the member holds every contract operation the seal lists, so the committee never decides
//!   on a seal whose operations nobody can produce;
//! - the Pockets and stealth outputs the seal reserves for those operations stand on the
//!   member's own ledger exactly as the seal says, and the member has voted for no payment from
//!   those Pockets that it has not seen applied (`payment_guards`).

use super::*;
use xcr_consensus::{
    SealAction, SealCertificate, SealEngine, SealProposal, SealSafetyState, SealStep, SealTimeouts,
    SealVote, SealVoteKind, seal_proposal_message, seal_vote_message,
};
use xcr_net::{MAX_SEAL_SHARES_WIRE_BYTES, SealReserves, seal_shares_wire_bytes};

type SealShares = Vec<(ComputeShare, PublicKey, PublicKey)>;

/// Where a validator keeps what it has voted for in the epoch being sealed.
const SEAL_VOTES_FILE: &str = "seal_votes.bin";
/// A newly proposed seal may be dated at most this far behind a validator's clock.
const SEAL_TIME_MAX_BEHIND_SECS: u64 = 30;
/// A seal may be dated at most this far ahead of a node's clock.
const SEAL_TIME_MAX_AHEAD_SECS: u64 = 10;
/// The longest a validator waits before it insists that work it knows of is in a seal.
const KNOWN_WORK_GRACE_MAX: Duration = Duration::from_secs(2);
/// At Epoch 0, how long each author in turn has to seal before the next one may.
const GENESIS_TURN_STAGGER_SECS: u64 = 12;
/// Decided seals kept for peers that missed them.
const DECIDED_SEALS_KEPT: usize = 8;
/// Proposed seals a node keeps the contents of in one epoch.
const MAX_SEAL_BODIES: usize = 32;
/// Proposals a validator holds at once while it waits to see the fees they settle.
const MAX_AWAITING_FEES: usize = 16;
/// How long a node that has fallen behind asks for the seals it missed before it syncs.
const CATCH_UP_PATIENCE: Duration = Duration::from_secs(3);
const CATCH_UP_REQUEST_EVERY: Duration = Duration::from_millis(500);
/// The shortest gap between two answers to one peer's requests for a seal.
const SEAL_REPLY_EVERY: Duration = Duration::from_millis(200);

/// What a seal's votes are cast on: the chain, the epoch and its seed, the time, the contract
/// operations in the order they run, what is reserved for them, the fees, and every share exactly as it is gossiped (its
/// work, weight and reward) with the keys named for it. Changing any of them gives a different
/// seal.
#[allow(clippy::too_many_arguments)]
pub(crate) fn seal_id(
    chain_id: &str,
    epoch: EpochId,
    epoch_seed: &Hash32,
    time_unix: u64,
    ops: &[Hash32],
    reserves: &SealReserves,
    settled_fees: Amount,
    shares: &[(ComputeShare, PublicKey, PublicKey)],
) -> Hash32 {
    let mut reserved = Vec::with_capacity(reserves.encoded_len());
    reserves.encode_into(&mut reserved);
    let mut op_ids = Vec::with_capacity(ops.len() * 32);
    for op in ops {
        op_ids.extend_from_slice(op.as_bytes());
    }
    let mut share_hashes = Vec::with_capacity(shares.len() * 32);
    for (share, author_pubkey, reward_pubkey) in shares {
        let encoded = P2pMessage::GossipShare {
            share: share.clone(),
            author_pubkey: *author_pubkey,
            reward_pubkey: *reward_pubkey,
        }
        .encode();
        share_hashes
            .extend_from_slice(domain_hash("XCR.MESH.SEAL.SHARE.V3", &[&encoded]).as_bytes());
    }
    domain_hash(
        "XCR.MESH.SEAL.V5",
        &[
            &(chain_id.len() as u32).to_le_bytes(),
            chain_id.as_bytes(),
            &epoch.0.to_le_bytes(),
            epoch_seed.as_bytes(),
            &time_unix.to_le_bytes(),
            &(ops.len() as u32).to_le_bytes(),
            &op_ids,
            &reserved,
            &settled_fees.bits().to_le_bytes(),
            &(shares.len() as u32).to_le_bytes(),
            &share_hashes,
        ],
    )
}

/// The round timeouts for an epoch of length `epoch_interval`. They only matter when a round
/// fails (a proposer is offline, say): a round that goes well moves on as soon as the votes are
/// in.
fn seal_timeouts(epoch_interval: Duration) -> SealTimeouts {
    let ms = epoch_interval.as_millis().min(u128::from(u64::MAX)) as u64;
    let vote_ms = (ms / 60).clamp(150, 1_000);
    SealTimeouts {
        propose_ms: (ms / 20).clamp(400, 3_000),
        prevote_ms: vote_ms,
        precommit_ms: vote_ms,
        round_delta_ms: vote_ms / 2,
    }
}

/// How long a validator must have known of an author's work before it insists a seal credits
/// it: long enough for gossip to have carried that work to an honest proposer.
fn known_work_grace(epoch_interval: Duration) -> Duration {
    (epoch_interval / 4).min(KNOWN_WORK_GRACE_MAX)
}

/// One author's shares within a seal or a Share-DAG.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct AuthorShares {
    weight: u64,
    count: usize,
    bytes: usize,
}

/// The work of each author as this node has seen it during the active epoch, and since when.
#[derive(Debug, Default)]
pub(crate) struct KnownWork {
    epoch: EpochId,
    authors: BTreeMap<Address, AuthorWork>,
}

#[derive(Clone, Copy, Debug)]
struct AuthorWork {
    /// The weight this node has known of for at least the grace period.
    settled: u64,
    latest: u64,
    latest_since: Instant,
}

impl KnownWork {
    /// Records each author's weight in `dag` at `now`. A weight counts as settled once it has
    /// been known for `grace`.
    fn refresh(
        &mut self,
        epoch: EpochId,
        dag: &EpochShareDag,
        share_meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
        now: Instant,
        grace: Duration,
    ) {
        if self.epoch != epoch {
            self.epoch = epoch;
            self.authors.clear();
        }
        self.authors
            .retain(|author, _| share_meta.contains_key(author));
        for author in share_meta.keys() {
            let weight = dag.worker_weight(author);
            let entry = self.authors.entry(*author).or_insert(AuthorWork {
                settled: 0,
                latest: weight,
                latest_since: now,
            });
            let aged = now.saturating_duration_since(entry.latest_since) >= grace;
            if aged {
                entry.settled = entry.settled.max(entry.latest);
            }
            if weight != entry.latest {
                entry.latest = weight;
                entry.latest_since = now;
            }
        }
    }
}

/// Each author's shares in `shares`, with the weight `weight_of` gives the author.
fn author_shares(
    shares: &[(ComputeShare, PublicKey, PublicKey)],
    weight_of: impl Fn(&Address) -> u64,
) -> BTreeMap<Address, AuthorShares> {
    let mut out: BTreeMap<Address, AuthorShares> = BTreeMap::new();
    for entry in shares {
        let author = entry.0.author;
        let per = out.entry(author).or_insert_with(|| AuthorShares {
            weight: weight_of(&author),
            ..AuthorShares::default()
        });
        per.count += 1;
        per.bytes += seal_shares_wire_bytes(std::slice::from_ref(entry));
    }
    out
}

/// Every share in `dag` with the keys named for its author, in the DAG's own order.
fn dag_shares(
    dag: &EpochShareDag,
    share_meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
) -> SealShares {
    dag.shares()
        .iter()
        .filter_map(|share| {
            let (author_pk, reward_pk) = share_meta.get(&share.author)?;
            Some((share.clone(), *author_pk, *reward_pk))
        })
        .collect()
}

/// The order a proposer considers authors in: most work first, then by address.
fn considered_before(a: (u64, &Address), b: (u64, &Address)) -> bool {
    a.0 > b.0 || (a.0 == b.0 && a.1 < b.1)
}

/// The authors a proposer's seal holds: all of them when their shares fit. When they don't,
/// authors are taken whole, heaviest first, and an author whose shares no longer fit is left
/// out. Every validator can check that rule against the seal ([`omission_is_justified`]).
fn choose_authors(per_author: &BTreeMap<Address, AuthorShares>) -> BTreeSet<Address> {
    let mut order: Vec<(&Address, &AuthorShares)> = per_author.iter().collect();
    order.sort_by(|a, b| b.1.weight.cmp(&a.1.weight).then(a.0.cmp(b.0)));
    let mut chosen: BTreeSet<Address> = BTreeSet::new();
    let (mut count, mut bytes) = (0usize, 0usize);
    for (author, per) in order {
        if count + per.count <= MAX_EPOCH_SEAL_SHARES
            && bytes + per.bytes <= MAX_SEAL_SHARES_WIRE_BYTES
        {
            chosen.insert(*author);
            count += per.count;
            bytes += per.bytes;
        }
    }
    chosen
}

/// The shares a proposer puts in its seal ([`choose_authors`]), in the DAG's own order.
fn select_seal_shares(
    dag: &EpochShareDag,
    share_meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
) -> SealShares {
    let all = dag_shares(dag, share_meta);
    let chosen = choose_authors(&author_shares(&all, |author| dag.worker_weight(author)));
    let mut out: SealShares = all
        .into_iter()
        .filter(|(share, _, _)| chosen.contains(&share.author))
        .collect();
    // A share is only verifiable with its parents in the same seal.
    loop {
        let ids: BTreeSet<Hash32> = out.iter().map(|(share, _, _)| share.id).collect();
        let before = out.len();
        out.retain(|(share, _, _)| share.parents.iter().all(|parent| ids.contains(parent)));
        if out.len() == before {
            break;
        }
    }
    out
}

/// Whether a seal holding `included` could rightly leave out an author with shares `omitted`:
/// only if those shares did not fit once every included author the proposer considered first
/// (heavier, or as heavy with a lower address) was in.
fn omission_is_justified(
    included: &BTreeMap<Address, AuthorShares>,
    author: &Address,
    omitted: AuthorShares,
) -> bool {
    let (mut count, mut bytes) = (0usize, 0usize);
    for (other, per) in included {
        if considered_before((per.weight, other), (omitted.weight, author)) {
            count += per.count;
            bytes += per.bytes;
        }
    }
    count + omitted.count > MAX_EPOCH_SEAL_SHARES
        || bytes + omitted.bytes > MAX_SEAL_SHARES_WIRE_BYTES
}

/// A proposed seal whose shares have all been verified.
struct SealBody {
    /// The first signed proposal seen for these contents.
    proposal: SealProposal,
    time_unix: u64,
    /// The contract operations the seal runs, in order.
    ops: Vec<Hash32>,
    /// The Pockets and stealth outputs those operations may spend from, as they must stand
    /// when the operations run.
    reserves: SealReserves,
    settled_fees: Amount,
    shares: SealShares,
    verified: VerifiedSeal,
    authors: BTreeMap<Address, AuthorShares>,
}

impl SealBody {
    fn message(&self) -> P2pMessage {
        P2pMessage::SealProposal {
            proposal: self.proposal.clone(),
            time_unix: self.time_unix,
            settled_fees: self.settled_fees,
            shares: self.shares.clone(),
            ops: self.ops.clone(),
            reserves: self.reserves.clone(),
        }
    }
}

/// Whether `body` credits every author in `known` with at least the work this node has known
/// of for the grace period, leaving an author out only where the seal had no room for it.
fn covers_known_work(
    known: &KnownWork,
    dag: &EpochShareDag,
    share_meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
    body: &SealBody,
) -> bool {
    let mut mine: Option<BTreeMap<Address, AuthorShares>> = None;
    for (author, work) in &known.authors {
        if work.settled == 0 {
            continue;
        }
        let credited = body.verified.author_weight(author);
        if credited >= work.settled {
            continue;
        }
        if credited > 0 {
            return false;
        }
        let mine = mine.get_or_insert_with(|| {
            author_shares(&dag_shares(dag, share_meta), |a| dag.worker_weight(a))
        });
        let Some(own) = mine.get(author) else {
            continue;
        };
        let omitted = AuthorShares {
            weight: work.settled,
            ..*own
        };
        if !omission_is_justified(&body.authors, author, omitted) {
            return false;
        }
    }
    true
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    Valid,
    Invalid,
    /// Everything checks out except that the seal settles fees this node hasn't seen paid yet.
    AwaitingFees,
    /// The seal lists contract operations this node does not hold yet.
    AwaitingOps,
    /// The seal reserves Pockets or stealth outputs whose payments have not all reached this
    /// node yet.
    AwaitingReserves,
}

/// A validator's verdict on a seal whose shares already verified.
#[allow(clippy::too_many_arguments)]
fn judge_seal(
    body: &SealBody,
    first_proposal: bool,
    now_unix: u64,
    last_seal_time_unix: u64,
    known: &KnownWork,
    dag: &EpochShareDag,
    share_meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
    unsettled_fee_bits: i64,
) -> Verdict {
    if body.time_unix < last_seal_time_unix
        || body.time_unix > now_unix.saturating_add(SEAL_TIME_MAX_AHEAD_SECS)
    {
        return Verdict::Invalid;
    }
    // A seal proposed again in a later round was dated when it was first proposed, and a quorum
    // of the committee accepted its time then.
    if first_proposal && body.time_unix.saturating_add(SEAL_TIME_MAX_BEHIND_SECS) < now_unix {
        return Verdict::Invalid;
    }
    if body.verified.voting_author_count() == 0 {
        return Verdict::Invalid;
    }
    if !covers_known_work(known, dag, share_meta, body) {
        return Verdict::Invalid;
    }
    let seen_fees = unsettled_fee_bits.max(0) as u64;
    if body.settled_fees.bits() > seen_fees {
        return Verdict::AwaitingFees;
    }
    Verdict::Valid
}

/// The agreement on the active epoch's seal.
struct SealRound {
    engine: SealEngine,
    /// Whether this node has begun voting (its own epoch timer has run out).
    started: bool,
    bodies: BTreeMap<Hash32, SealBody>,
    /// Seals whose shares did not verify.
    rejected: BTreeSet<Hash32>,
    /// Proposals held until this node has seen the fees they settle, holds the contract
    /// operations they list, and has applied the payments their reserves count.
    awaiting_fees: Vec<SealProposal>,
    /// Proposals (round and seal) already checked and passed on to peers.
    relayed: BTreeSet<(u32, Hash32)>,
    timers: Vec<(Instant, u32, SealStep)>,
    last_gossip: Instant,
    /// The committee's decision, held until the seal it names, and every contract operation
    /// that seal lists, has arrived.
    certificate: Option<SealCertificate>,
    /// Decided seals this node has already reported it cannot run.
    complained: BTreeSet<Hash32>,
}

/// A seal this node applied, kept for peers that missed it.
struct DecidedSeal {
    epoch: EpochId,
    seal_id: Hash32,
    body: P2pMessage,
    commit: Option<P2pMessage>,
}

/// Everything the node keeps about sealing: the vote on the active epoch's seal, the work it
/// expects that seal to credit, and the last few seals for peers that missed them.
pub(crate) struct SealAgreement {
    round: Option<SealRound>,
    known_work: KnownWork,
    /// The time carried by the last seal this node applied (0 if it has applied none).
    pub(crate) last_seal_time_unix: u64,
    decided: VecDeque<DecidedSeal>,
    behind_since: Option<Instant>,
    last_catch_up_request: Option<(EpochId, Instant)>,
    last_reply: BTreeMap<SocketAddr, Instant>,
}

impl SealAgreement {
    pub(crate) fn new(last_seal_time_unix: u64) -> Self {
        Self {
            round: None,
            known_work: KnownWork::default(),
            last_seal_time_unix,
            decided: VecDeque::new(),
            behind_since: None,
            last_catch_up_request: None,
            last_reply: BTreeMap::new(),
        }
    }

    /// Forgets the vote in progress after the node adopted a peer's state by sync.
    pub(crate) fn reset_after_sync(&mut self, seal_time_unix: u64) {
        self.round = None;
        self.last_seal_time_unix = seal_time_unix;
        self.behind_since = None;
        self.last_catch_up_request = None;
    }

    fn remember(&mut self, seal: DecidedSeal) {
        self.decided.push_back(seal);
        while self.decided.len() > DECIDED_SEALS_KEPT {
            self.decided.pop_front();
        }
    }
}

/// `author`'s place in the order in which authors take their turn to seal Epoch 0: address
/// order among the authors that run a node. Earn-only authors (phones) have no turn.
pub(super) fn genesis_seal_rank(
    author: &Address,
    dag: &EpochShareDag,
    share_meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
) -> Option<usize> {
    share_meta
        .keys()
        .filter(|a| !dag.is_earn_only_author(a))
        .position(|a| a == author)
}

/// Writes `state` so that it is on disk before the vote it records is sent.
fn save_seal_safety_state(data_dir: &Path, state: &SealSafetyState) -> io::Result<()> {
    let tmp = data_dir.join(format!("{SEAL_VOTES_FILE}.tmp"));
    let mut file = fs::File::create(&tmp)?;
    file.write_all(&state.encode())?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, data_dir.join(SEAL_VOTES_FILE))
}

fn load_seal_safety_state(data_dir: &Path) -> Option<SealSafetyState> {
    SealSafetyState::decode(&fs::read(data_dir.join(SEAL_VOTES_FILE)).ok()?)
}

impl NodeState {
    /// Moves sealing along: seals Epoch 0 when this node's turn comes, and otherwise takes this
    /// node's part in the committee's vote on the active epoch's seal.
    pub(super) fn drive_seal(&mut self) -> io::Result<()> {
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
                    due.push((timer_round, step));
                    false
                } else {
                    true
                }
            });
        }
        for (timer_round, step) in due {
            let Some(round) = self.seal.round.as_mut() else {
                break;
            };
            let actions = round.engine.on_timeout(timer_round, step);
            self.run_seal_actions(actions, None)?;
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

    /// Whether it is this node's turn to seal Epoch 0: authors take turns in address order, a
    /// few seconds apart, so that one seal is usually made and passed on before a second.
    fn genesis_seal_turn(&self) -> bool {
        let Some(rank) = genesis_seal_rank(&self.local_address, &self.share_dag, &self.share_meta)
        else {
            return false;
        };
        self.epoch_started_at.elapsed()
            >= Duration::from_secs((rank as u64).saturating_mul(GENESIS_TURN_STAGGER_SECS))
    }

    /// Seals Epoch 0 once this node holds work from enough distinct authors and its turn has
    /// come. Epoch 0 settles no fees.
    fn try_genesis_seal(&mut self) -> io::Result<()> {
        let needed = self.cfg.min_quorum_peers.max(1);
        if voting_author_count(&self.share_dag, &self.share_meta) < needed
            || !self.genesis_seal_turn()
        {
            return Ok(());
        }
        let shares = select_seal_shares(&self.share_dag, &self.share_meta);
        let verified = match verify_seal_shares(
            &self.rules,
            EpochId(0),
            &self.active_epoch_seed,
            &self.last_seal_shares,
            &shares,
        ) {
            Ok(verified) if verified.voting_author_count() >= needed => verified,
            _ => return Ok(()),
        };
        let time_unix = current_unix_secs();
        let message = P2pMessage::GenesisSeal {
            time_unix,
            shares: shares.clone(),
        };
        self.apply_genesis_seal(time_unix, &shares, &verified, message.clone())?;
        broadcast_encrypted(&mut self.endpoint, &mut self.sessions, None, &message);
        Ok(())
    }

    fn apply_genesis_seal(
        &mut self,
        time_unix: u64,
        shares: &[(ComputeShare, PublicKey, PublicKey)],
        verified: &VerifiedSeal,
        message: P2pMessage,
    ) -> io::Result<()> {
        let id = seal_id(
            self.cfg.network.chain_id(),
            EpochId(0),
            &self.active_epoch_seed,
            time_unix,
            &[],
            &SealReserves::default(),
            Amount::ZERO,
            shares,
        );
        // Epoch 0 runs no contract operations: no committee exists yet to order them.
        self.apply_seal(
            EpochId(0),
            Amount::ZERO,
            time_unix,
            &[],
            &SealReserves::default(),
            shares,
            verified,
        )?;
        self.seal.remember(DecidedSeal {
            epoch: EpochId(0),
            seal_id: id,
            body: message,
            commit: None,
        });
        Ok(())
    }

    /// Epoch 0's seal from a peer. Taken only by a node that is itself still at Epoch 0 with no
    /// committee, and only with work from the configured number of distinct authors: there is
    /// no smaller number it steps down to.
    pub(super) fn on_genesis_seal(&mut self, src: SocketAddr, msg: P2pMessage) -> io::Result<Flow> {
        let P2pMessage::GenesisSeal { time_unix, shares } = msg else {
            unreachable!("dispatched by message type")
        };
        if self.standby_locked
            || self.wan_sync.peer.is_some()
            || self.active_epoch != EpochId(0)
            || self.committee.is_some()
            || time_unix > current_unix_secs().saturating_add(SEAL_TIME_MAX_AHEAD_SECS)
        {
            return Ok(Flow::Continue);
        }
        let needed = self.cfg.min_quorum_peers.max(1);
        let Ok(verified) = verify_seal_shares(
            &self.rules,
            EpochId(0),
            &self.active_epoch_seed,
            &self.last_seal_shares,
            &shares,
        ) else {
            return Ok(Flow::Continue);
        };
        if verified.voting_author_count() < needed {
            return Ok(Flow::Continue);
        }
        let message = P2pMessage::GenesisSeal {
            time_unix,
            shares: shares.clone(),
        };
        self.apply_genesis_seal(time_unix, &shares, &verified, message.clone())?;
        broadcast_encrypted(&mut self.endpoint, &mut self.sessions, Some(src), &message);
        Ok(Flow::Continue)
    }

    /// Applies a seal and moves this node to the next epoch: runs the contract operations it
    /// lists, in order and at its time, pays out what has fallen due by then, then pays the
    /// epoch's rewards. All of it is written to the WAL together.
    #[allow(clippy::too_many_arguments)]
    fn apply_seal(
        &mut self,
        epoch: EpochId,
        settled_fees: Amount,
        time_unix: u64,
        ops: &[Hash32],
        reserves: &SealReserves,
        shares: &[(ComputeShare, PublicKey, PublicKey)],
        verified: &VerifiedSeal,
    ) -> io::Result<()> {
        self.ledger.begin_group();
        self.run_sealed_contract_ops(epoch, time_unix, ops, reserves)?;
        apply_verified_seal(
            self.cfg.network,
            &self.rules,
            epoch,
            settled_fees,
            time_unix,
            shares,
            verified,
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
            &mut self.cumulative_ponc_work,
            &mut self.last_seal_shares,
            &mut self.epoch_started_at,
            &mut self.has_mined_current_epoch,
        )?;
        self.ledger.commit_group()?;
        tidy_ledger_after_seal(&mut self.ledger, epoch, time_unix);
        self.on_post_epoch_sealed(epoch);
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
        )?;
        // The epoch this validator's seal votes froze Pockets in is over, and payments it voted
        // for may have been applied.
        self.prune_payment_guards();
        self.seal.behind_since = None;
        self.awaiting_initial_sync = false;
        Ok(())
    }

    /// Makes sure the vote for the active epoch exists, once the epoch's committee is known.
    fn ensure_seal_round(&mut self) {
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
                self.cfg.network.chain_id(),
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

    fn sign_seal_message(&mut self, message: &Hash32) -> Vec<u8> {
        self.identity
            .validator_keypair_mut()
            .sign(message.as_bytes())
            .to_bytes()
    }

    /// Carries out what the engine asks for. `from` is the peer whose message led to it.
    fn run_seal_actions(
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
                        && let Some(member) =
                            evidence.verify(self.cfg.network.chain_id(), state.engine.committee())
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

    /// This node's turn to propose: builds a seal from the work it holds (or takes up again the
    /// seal the engine names), signs the proposal and sends it.
    fn propose_seal(
        &mut self,
        round: u32,
        valid_round: Option<u32>,
        reuse: Option<Hash32>,
    ) -> Vec<SealAction> {
        let chain_id = self.cfg.network.chain_id();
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
                let time_unix = current_unix_secs().max(self.seal.last_seal_time_unix);
                let settled_fees = Amount::from_bits(self.unsettled_fee_bits.max(0) as u64);
                let (ops, reserves) = self.choose_seal_ops();
                Some((time_unix, ops, reserves, settled_fees, shares, verified))
            }
        };
        let id = match (&fresh, reuse) {
            (Some((time_unix, ops, reserves, settled_fees, shares, _)), _) => seal_id(
                chain_id,
                epoch,
                &self.active_epoch_seed,
                *time_unix,
                ops,
                reserves,
                *settled_fees,
                shares,
            ),
            (None, Some(id)) => id,
            (None, None) => return Vec::new(),
        };
        let signature = self.sign_seal_message(&seal_proposal_message(
            chain_id,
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
        if let Some((time_unix, ops, reserves, settled_fees, shares, verified)) = fresh {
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
            });
        }
        let Some(body) = state.bodies.get(&id) else {
            return Vec::new();
        };
        let message = P2pMessage::SealProposal {
            proposal: proposal.clone(),
            time_unix: body.time_unix,
            settled_fees: body.settled_fees,
            shares: body.shares.clone(),
            ops: body.ops.clone(),
            reserves: body.reserves.clone(),
        };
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
    fn bind_to_seal(&mut self, reserves: &SealReserves) -> bool {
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
    fn cast_seal_vote(
        &mut self,
        round: u32,
        kind: SealVoteKind,
        seal_id: Option<Hash32>,
    ) -> Vec<SealAction> {
        let chain_id = self.cfg.network.chain_id();
        let epoch = self.active_epoch;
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
            chain_id,
            epoch,
            round,
            kind,
            seal_id.as_ref(),
        ));
        let vote = SealVote {
            epoch,
            round,
            kind,
            seal_id,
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
    fn on_seal_decided(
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
        self.apply_seal(
            epoch,
            body.settled_fees,
            body.time_unix,
            &body.ops,
            &body.reserves,
            &body.shares,
            &body.verified,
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

    /// Gives the engine a proposal whose contents this node holds, with its verdict on them.
    fn feed_seal_proposal(
        &mut self,
        proposal: SealProposal,
        from: Option<SocketAddr>,
    ) -> io::Result<()> {
        let now_unix = current_unix_secs();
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
    pub(super) fn on_seal_proposal(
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
        let chain_id = self.cfg.network.chain_id();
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
        // Cheap checks first: the proposer's turn and signature, then that the contents are the
        // ones the proposal names. Only then is the work in the shares verified.
        if proposal.proposer != state.engine.proposer(proposal.round)
            || !proposal.verify_signature(chain_id, state.engine.committee())
        {
            return Ok(Flow::Continue);
        }
        let id = seal_id(
            chain_id,
            proposal.epoch,
            &self.active_epoch_seed,
            time_unix,
            &ops,
            &reserves,
            settled_fees,
            &shares,
        );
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
                    let authors = author_shares(&shares, |author| verified.author_weight(author));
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
                        },
                    );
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
    pub(super) fn on_seal_vote(&mut self, src: SocketAddr, msg: P2pMessage) -> io::Result<Flow> {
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
    pub(super) fn on_seal_commit(&mut self, src: SocketAddr, msg: P2pMessage) -> io::Result<Flow> {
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
        let Some(state) = self.seal.round.as_mut() else {
            return Ok(Flow::Continue);
        };
        let actions = state.engine.on_certificate(certificate);
        self.run_seal_actions(actions, Some(src))?;
        Ok(Flow::Continue)
    }

    /// A peer asks for a seal it missed: the decision and what was decided, if this node still
    /// keeps them.
    pub(super) fn on_request_seal(&mut self, src: SocketAddr, msg: P2pMessage) -> io::Result<Flow> {
        let P2pMessage::RequestSeal { epoch, seal_id } = msg else {
            unreachable!("dispatched by message type")
        };
        let now = Instant::now();
        self.seal
            .last_reply
            .retain(|_, at| now.saturating_duration_since(*at) < SEAL_REPLY_EVERY);
        if self.standby_locked || self.seal.last_reply.contains_key(&src) {
            return Ok(Flow::Continue);
        }
        let any = seal_id == Hash32::from_bytes([0u8; 32]);
        let mut replies = Vec::new();
        if let Some(seal) = self
            .seal
            .decided
            .iter()
            .find(|seal| seal.epoch == epoch && (any || seal.seal_id == seal_id))
        {
            // The decision first, so the peer knows which contents to keep.
            replies.extend(seal.commit.clone());
            replies.push(seal.body.clone());
        } else if epoch == self.active_epoch
            && let Some(body) = self
                .seal
                .round
                .as_ref()
                .and_then(|state| state.bodies.get(&seal_id))
        {
            replies.push(body.message());
        }
        if !replies.is_empty() {
            self.seal.last_reply.insert(src, now);
        }
        for reply in &replies {
            let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, src, reply);
        }
        Ok(Flow::Continue)
    }

    /// Asks `peer` for the seal of this node's active epoch, which the peer has moved past.
    fn request_missed_seal(&mut self, peer: SocketAddr) {
        let now = Instant::now();
        if self.seal.last_catch_up_request.is_some_and(|(epoch, at)| {
            epoch == self.active_epoch && now.saturating_duration_since(at) < CATCH_UP_REQUEST_EVERY
        }) {
            return;
        }
        self.seal.last_catch_up_request = Some((self.active_epoch, now));
        let _ = send_encrypted(
            &mut self.endpoint,
            &mut self.sessions,
            peer,
            &P2pMessage::RequestSeal {
                epoch: self.active_epoch,
                seal_id: Hash32::from_bytes([0u8; 32]),
            },
        );
    }

    /// `peer` holds real work for `their_epoch`, later than this node's. The node first asks
    /// for the seals it missed, which it can check for itself. Only if it is too far behind for
    /// that, or nobody answers, does it sync the whole state from the peer.
    pub(super) fn catch_up_with(&mut self, peer: SocketAddr, their_epoch: EpochId) {
        let since = *self.seal.behind_since.get_or_insert_with(Instant::now);
        let gap = their_epoch.0.saturating_sub(self.active_epoch.0);
        let can_check_seals = match &self.committee {
            Some(committee) => committee.epoch == self.active_epoch,
            None => self.active_epoch == EpochId(0),
        };
        if can_check_seals
            && gap <= DECIDED_SEALS_KEPT as u64
            && since.elapsed() < CATCH_UP_PATIENCE
        {
            self.request_missed_seal(peer);
            return;
        }
        if self
            .failed_sync_peers
            .get(&peer)
            .is_some_and(|t| t.elapsed() < Duration::from_secs(120))
        {
            return;
        }
        self.wan_sync.begin(peer);
        let _ = send_encrypted(
            &mut self.endpoint,
            &mut self.sessions,
            peer,
            &P2pMessage::SyncChunkRequest {
                snapshot_id: 0,
                page: 0,
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHAIN: &str = "xcr-test";

    struct Bench {
        rules: RuleSchedule,
        seed: Hash32,
        keys: Vec<Keypair>,
        dag: EpochShareDag,
        meta: BTreeMap<Address, (PublicKey, PublicKey)>,
    }

    fn mine(b: &Bench, author: Address, from_nonce: u64) -> ComputeShare {
        let r0 = b.rules.rules_at(EpochId(0));
        ComputeShare::mine_cpu_share(
            EpochId(0),
            &b.seed,
            author,
            None,
            vec![],
            from_nonce,
            r0.min_cpu_zero_bits,
            &r0.ponc_vm,
        )
    }

    fn nonce_of(share: &ComputeShare) -> u64 {
        match &share.work {
            WorkProof::CpuVm { nonce, .. } => *nonce,
            _ => unreachable!("a CPU share"),
        }
    }

    /// A Share-DAG for epoch 0 holding one share from each of `authors` miners.
    fn bench(authors: u8) -> Bench {
        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let seed = Hash32::from_bytes([0x5e; 32]);
        let keys: Vec<Keypair> = (0..authors)
            .map(|i| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x30 + i; 32]))
            .collect();
        let mut b = Bench {
            dag: new_share_dag(&rules, EpochId(0), seed),
            rules,
            seed,
            keys,
            meta: BTreeMap::new(),
        };
        for i in 0..b.keys.len() {
            let (address, pk) = (b.keys[i].address(), b.keys[i].public_key());
            let share = mine(&b, address, 0);
            assert_eq!(b.dag.upsert_best_cpu_share(share), Ok(true));
            b.meta.insert(address, (pk, pk));
        }
        b
    }

    fn body_of(b: &Bench, shares: SealShares, time_unix: u64, fees: u64) -> SealBody {
        let verified = verify_seal_shares(&b.rules, EpochId(0), &b.seed, &[], &shares)
            .expect("the bench's shares verify");
        let settled_fees = Amount::from_bits(fees);
        let id = seal_id(
            CHAIN,
            EpochId(0),
            &b.seed,
            time_unix,
            &[],
            &SealReserves::default(),
            settled_fees,
            &shares,
        );
        SealBody {
            proposal: SealProposal {
                epoch: EpochId(0),
                round: 0,
                valid_round: None,
                seal_id: id,
                proposer: b.keys[0].address(),
                signature: Vec::new(),
            },
            time_unix,
            ops: Vec::new(),
            reserves: SealReserves::default(),
            settled_fees,
            authors: author_shares(&shares, |a| verified.author_weight(a)),
            shares,
            verified,
        }
    }

    /// What a validator knows once it has held the bench's shares for longer than the grace.
    fn settled_knowledge(b: &Bench) -> KnownWork {
        let mut known = KnownWork::default();
        let t0 = Instant::now();
        let grace = Duration::from_millis(200);
        known.refresh(EpochId(0), &b.dag, &b.meta, t0, grace);
        known.refresh(EpochId(0), &b.dag, &b.meta, t0 + grace, grace);
        known
    }

    const NOW: u64 = 1_800_000_000;

    fn verdict(
        b: &Bench,
        known: &KnownWork,
        body: &SealBody,
        first: bool,
        fees_seen: i64,
    ) -> Verdict {
        judge_seal(
            body,
            first,
            NOW,
            NOW - 60,
            known,
            &b.dag,
            &b.meta,
            fees_seen,
        )
    }

    #[test]
    fn the_seal_id_changes_with_any_part_of_the_seal() {
        let b = bench(2);
        let shares = select_seal_shares(&b.dag, &b.meta);
        let fees = Amount::from_bits(7);
        // The contract operations a seal runs, and the order it runs them in, are part of it.
        let ops = [Hash32::from_bytes([1; 32]), Hash32::from_bytes([2; 32])];
        let swapped = [ops[1], ops[0]];
        // So is what the seal reserves for them.
        let none = SealReserves::default();
        let pocket = SealReserves {
            pockets: vec![(Address::from_bytes([4; 32]), 2)],
            stealth: Vec::new(),
        };
        let later = SealReserves {
            pockets: vec![(Address::from_bytes([4; 32]), 3)],
            stealth: Vec::new(),
        };
        let output = SealReserves {
            pockets: Vec::new(),
            stealth: vec![(Address::from_bytes([4; 32]), Amount::from_bits(2))],
        };
        let id = seal_id(CHAIN, EpochId(0), &b.seed, NOW, &ops, &none, fees, &shares);
        assert_eq!(
            id,
            seal_id(CHAIN, EpochId(0), &b.seed, NOW, &ops, &none, fees, &shares)
        );

        let other_seed = Hash32::from_bytes([0x5f; 32]);
        let mut reordered = shares.clone();
        reordered.reverse();
        let mut repaid = shares.clone();
        repaid[0].2 = repaid[1].2;
        let mut reweighted = shares.clone();
        reweighted[0].0.verified_weight += 1;
        for different in [
            seal_id(
                CHAIN,
                EpochId(0),
                &b.seed,
                NOW,
                &ops,
                &pocket,
                fees,
                &shares,
            ),
            seal_id(CHAIN, EpochId(0), &b.seed, NOW, &ops, &later, fees, &shares),
            seal_id(
                CHAIN,
                EpochId(0),
                &b.seed,
                NOW,
                &ops,
                &output,
                fees,
                &shares,
            ),
            seal_id(
                "xcr-other",
                EpochId(0),
                &b.seed,
                NOW,
                &ops,
                &none,
                fees,
                &shares,
            ),
            seal_id(CHAIN, EpochId(1), &b.seed, NOW, &ops, &none, fees, &shares),
            seal_id(
                CHAIN,
                EpochId(0),
                &other_seed,
                NOW,
                &ops,
                &none,
                fees,
                &shares,
            ),
            seal_id(
                CHAIN,
                EpochId(0),
                &b.seed,
                NOW + 1,
                &ops,
                &none,
                fees,
                &shares,
            ),
            seal_id(
                CHAIN,
                EpochId(0),
                &b.seed,
                NOW,
                &ops,
                &none,
                Amount::from_bits(8),
                &shares,
            ),
            seal_id(
                CHAIN,
                EpochId(0),
                &b.seed,
                NOW,
                &ops[..1],
                &none,
                fees,
                &shares,
            ),
            seal_id(
                CHAIN,
                EpochId(0),
                &b.seed,
                NOW,
                &swapped,
                &none,
                fees,
                &shares,
            ),
            seal_id(CHAIN, EpochId(0), &b.seed, NOW, &[], &none, fees, &shares),
            seal_id(
                CHAIN,
                EpochId(0),
                &b.seed,
                NOW,
                &ops,
                &none,
                fees,
                &shares[..1],
            ),
            seal_id(
                CHAIN,
                EpochId(0),
                &b.seed,
                NOW,
                &ops,
                &none,
                fees,
                &reordered,
            ),
            seal_id(CHAIN, EpochId(0), &b.seed, NOW, &ops, &none, fees, &repaid),
            seal_id(
                CHAIN,
                EpochId(0),
                &b.seed,
                NOW,
                &ops,
                &none,
                fees,
                &reweighted,
            ),
        ] {
            assert_ne!(id, different);
        }
        assert_ne!(
            seal_id(
                CHAIN,
                EpochId(0),
                &b.seed,
                NOW,
                &ops,
                &pocket,
                fees,
                &shares
            ),
            seal_id(CHAIN, EpochId(0), &b.seed, NOW, &ops, &later, fees, &shares)
        );
    }

    #[test]
    fn a_proposer_seals_every_share_it_holds_when_they_fit() {
        let b = bench(3);
        let shares = select_seal_shares(&b.dag, &b.meta);
        assert_eq!(shares.len(), 3);
        let authors: BTreeSet<Address> = shares.iter().map(|(s, _, _)| s.author).collect();
        assert_eq!(authors.len(), 3);
        for (share, author_pk, reward_pk) in &shares {
            assert_eq!(b.meta[&share.author], (*author_pk, *reward_pk));
        }
        assert!(verify_seal_shares(&b.rules, EpochId(0), &b.seed, &[], &shares).is_ok());
    }

    fn address(n: u8) -> Address {
        Address::from_bytes([n; 32])
    }

    /// When an epoch's shares don't all fit, the proposer's choice and the validators' check
    /// are the same rule: every author it leaves out is one a validator accepts as left out,
    /// and no author it included could have been dropped instead.
    #[test]
    fn an_author_is_left_out_only_when_its_shares_did_not_fit() {
        // 300 authors of two shares each: 600 shares against a limit of 512.
        let mut per_author = BTreeMap::new();
        for n in 0..300u16 {
            let mut bytes = [0u8; 32];
            bytes[..2].copy_from_slice(&n.to_be_bytes());
            per_author.insert(
                Address::from_bytes(bytes),
                AuthorShares {
                    weight: 1_000 + u64::from(n % 7),
                    count: 2,
                    bytes: 400,
                },
            );
        }
        let chosen = choose_authors(&per_author);
        assert_eq!(chosen.len(), MAX_EPOCH_SEAL_SHARES / 2);
        let included: BTreeMap<Address, AuthorShares> = per_author
            .iter()
            .filter(|(a, _)| chosen.contains(a))
            .map(|(a, per)| (*a, *per))
            .collect();
        let lightest_in = included.values().map(|per| per.weight).min().unwrap();
        for (author, per) in &per_author {
            if chosen.contains(author) {
                continue;
            }
            assert!(
                per.weight <= lightest_in,
                "only the lightest authors are left out"
            );
            assert!(omission_is_justified(&included, author, *per));
        }
        // A proposer that drops one of the heaviest authors to make room for anyone else is
        // caught: that author would have fitted when its turn came.
        let (heaviest, per) = included
            .iter()
            .max_by_key(|(_, per)| per.weight)
            .map(|(a, per)| (*a, *per))
            .unwrap();
        let mut censored = included.clone();
        censored.remove(&heaviest);
        assert!(!omission_is_justified(&censored, &heaviest, per));
    }

    #[test]
    fn a_seal_with_room_may_leave_nobody_out() {
        let mut included = BTreeMap::new();
        included.insert(
            address(1),
            AuthorShares {
                weight: 900,
                count: 2,
                bytes: 500,
            },
        );
        let light = AuthorShares {
            weight: 1,
            count: 1,
            bytes: 250,
        };
        assert!(!omission_is_justified(&included, &address(2), light));

        // Full by size rather than by count.
        included.insert(
            address(3),
            AuthorShares {
                weight: 800,
                count: 2,
                bytes: MAX_SEAL_SHARES_WIRE_BYTES - 600,
            },
        );
        assert!(omission_is_justified(&included, &address(2), light));
        // But an author heavier than those was considered first, when the seal was empty.
        let heavy = AuthorShares {
            weight: 5_000,
            ..light
        };
        assert!(!omission_is_justified(&included, &address(2), heavy));
    }

    #[test]
    fn work_counts_as_known_only_after_the_grace_period() {
        let mut b = bench(2);
        let grace = Duration::from_millis(200);
        let t0 = Instant::now();
        let mut known = KnownWork::default();
        known.refresh(EpochId(0), &b.dag, &b.meta, t0, grace);
        assert!(known.authors.values().all(|w| w.settled == 0));
        known.refresh(EpochId(0), &b.dag, &b.meta, t0 + grace / 2, grace);
        assert!(known.authors.values().all(|w| w.settled == 0));
        known.refresh(EpochId(0), &b.dag, &b.meta, t0 + grace, grace);
        let author = b.keys[0].address();
        let first_weight = b.dag.worker_weight(&author);
        assert_eq!(known.authors[&author].settled, first_weight);

        // More work from the author: the new total is not insisted on until it too has aged,
        // but the old one still is.
        let first = b
            .dag
            .shares()
            .iter()
            .find(|s| s.author == author)
            .unwrap()
            .clone();
        let second = mine(&b, author, nonce_of(&first) + 1);
        assert_eq!(b.dag.upsert_best_cpu_share(second), Ok(true));
        let more = b.dag.worker_weight(&author);
        assert!(more > first_weight);
        known.refresh(EpochId(0), &b.dag, &b.meta, t0 + grace * 2, grace);
        assert_eq!(known.authors[&author].settled, first_weight);
        known.refresh(EpochId(0), &b.dag, &b.meta, t0 + grace * 3, grace);
        assert_eq!(known.authors[&author].settled, more);

        // A new epoch starts from nothing.
        let next = new_share_dag(&b.rules, EpochId(1), b.seed);
        known.refresh(EpochId(1), &next, &BTreeMap::new(), t0 + grace * 4, grace);
        assert!(known.authors.is_empty());
    }

    #[test]
    fn a_validator_votes_for_a_seal_that_credits_all_the_work_it_knows() {
        let b = bench(3);
        let known = settled_knowledge(&b);
        let body = body_of(&b, select_seal_shares(&b.dag, &b.meta), NOW, 0);
        assert_eq!(verdict(&b, &known, &body, true, 0), Verdict::Valid);
    }

    #[test]
    fn a_validator_refuses_a_seal_that_leaves_out_a_miner_it_knows() {
        let b = bench(3);
        let known = settled_knowledge(&b);
        let censored_author = b.keys[2].address();
        let shares: SealShares = select_seal_shares(&b.dag, &b.meta)
            .into_iter()
            .filter(|(s, _, _)| s.author != censored_author)
            .collect();
        let body = body_of(&b, shares, NOW, 0);
        assert_eq!(verdict(&b, &known, &body, true, 0), Verdict::Invalid);

        // A miner this validator has only just heard of may be missing: the proposer may
        // honestly not have its share yet.
        let mut fresh = KnownWork::default();
        fresh.refresh(
            EpochId(0),
            &b.dag,
            &b.meta,
            Instant::now(),
            Duration::from_secs(2),
        );
        assert_eq!(verdict(&b, &fresh, &body, true, 0), Verdict::Valid);
    }

    #[test]
    fn a_validator_refuses_a_seal_that_credits_a_miner_with_less_than_it_knows() {
        let mut b = bench(2);
        let author = b.keys[1].address();
        let first = b
            .dag
            .shares()
            .iter()
            .find(|s| s.author == author)
            .unwrap()
            .clone();
        let second = mine(&b, author, nonce_of(&first) + 1);
        assert_eq!(b.dag.upsert_best_cpu_share(second.clone()), Ok(true));
        let known = settled_knowledge(&b);
        let shares: SealShares = select_seal_shares(&b.dag, &b.meta)
            .into_iter()
            .filter(|(s, _, _)| s.id != second.id)
            .collect();
        assert_eq!(shares.len(), 2);
        let body = body_of(&b, shares, NOW, 0);
        assert_eq!(verdict(&b, &known, &body, true, 0), Verdict::Invalid);
    }

    #[test]
    fn a_validator_checks_the_time_a_seal_carries() {
        let b = bench(2);
        let known = settled_knowledge(&b);
        let shares = select_seal_shares(&b.dag, &b.meta);
        let at = |time| body_of(&b, shares.clone(), time, 0);

        // Not earlier than the last seal (which `verdict` puts a minute ago), nor far ahead.
        assert_eq!(
            verdict(&b, &known, &at(NOW - 61), true, 0),
            Verdict::Invalid
        );
        assert_eq!(
            verdict(&b, &known, &at(NOW - 61), false, 0),
            Verdict::Invalid
        );
        assert_eq!(
            verdict(&b, &known, &at(NOW + SEAL_TIME_MAX_AHEAD_SECS + 1), true, 0),
            Verdict::Invalid
        );
        assert_eq!(
            verdict(&b, &known, &at(NOW + SEAL_TIME_MAX_AHEAD_SECS), true, 0),
            Verdict::Valid
        );
        // A new proposal must be recent. One proposed again in a later round keeps the time
        // the committee accepted when it was first proposed.
        let stale = at(NOW - SEAL_TIME_MAX_BEHIND_SECS - 1);
        assert_eq!(verdict(&b, &known, &stale, true, 0), Verdict::Invalid);
        assert_eq!(verdict(&b, &known, &stale, false, 0), Verdict::Valid);
        assert_eq!(
            verdict(&b, &known, &at(NOW - SEAL_TIME_MAX_BEHIND_SECS), true, 0),
            Verdict::Valid
        );
    }

    #[test]
    fn a_validator_only_settles_fees_it_has_seen_paid() {
        let b = bench(2);
        let known = settled_knowledge(&b);
        let body = body_of(&b, select_seal_shares(&b.dag, &b.meta), NOW, 500);
        assert_eq!(verdict(&b, &known, &body, true, 499), Verdict::AwaitingFees);
        assert_eq!(verdict(&b, &known, &body, true, -3), Verdict::AwaitingFees);
        assert_eq!(verdict(&b, &known, &body, true, 500), Verdict::Valid);
        assert_eq!(verdict(&b, &known, &body, true, 9_000), Verdict::Valid);
    }

    /// Whoever builds a seal can't credit an author (itself, say) with more shares than every
    /// node keeps for an author.
    #[test]
    fn a_seal_cannot_credit_an_author_with_more_shares_than_nodes_keep() {
        let b = bench(2);
        let (address, pk) = (b.keys[0].address(), b.keys[0].public_key());
        let mut shares = select_seal_shares(&b.dag, &b.meta);
        let mut last = shares
            .iter()
            .find(|(s, _, _)| s.author == address)
            .map(|(s, _, _)| s.clone())
            .unwrap();
        for extra in 1..=MAX_CPU_SHARES_PER_WORKER {
            last = mine(&b, address, nonce_of(&last) + 1);
            shares.push((last.clone(), pk, pk));
            let result = verify_seal_shares(&b.rules, EpochId(0), &b.seed, &[], &shares);
            assert_eq!(result.is_ok(), extra < MAX_CPU_SHARES_PER_WORKER);
        }
    }

    #[test]
    fn a_validators_votes_survive_a_restart() {
        let dir = std::env::temp_dir().join(format!("xcr_seal_votes_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_seal_safety_state(&dir), None);
        let id = Hash32::from_bytes([9; 32]);
        let mut state = SealSafetyState {
            epoch: EpochId(41),
            locked: Some((1, id)),
            signed: BTreeMap::new(),
        };
        state.signed.insert((0, SealVoteKind::Prevote), None);
        state.signed.insert((1, SealVoteKind::Prevote), Some(id));
        save_seal_safety_state(&dir, &state).unwrap();
        assert_eq!(load_seal_safety_state(&dir), Some(state.clone()));
        state.signed.insert((1, SealVoteKind::Precommit), Some(id));
        save_seal_safety_state(&dir, &state).unwrap();
        assert_eq!(load_seal_safety_state(&dir), Some(state));
        // A damaged file is not mistaken for a record of votes.
        fs::write(dir.join(SEAL_VOTES_FILE), [1, 2, 3]).unwrap();
        assert_eq!(load_seal_safety_state(&dir), None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn round_timeouts_follow_the_epoch_length() {
        let fast = seal_timeouts(Duration::from_millis(700));
        assert_eq!(
            (fast.propose_ms, fast.prevote_ms, fast.precommit_ms),
            (400, 150, 150)
        );
        let mainnet = seal_timeouts(Duration::from_secs(60));
        assert_eq!(
            (
                mainnet.propose_ms,
                mainnet.prevote_ms,
                mainnet.round_delta_ms
            ),
            (3_000, 1_000, 500)
        );
        assert_eq!(
            known_work_grace(Duration::from_secs(60)),
            Duration::from_secs(2)
        );
        assert_eq!(
            known_work_grace(Duration::from_millis(800)),
            Duration::from_millis(200)
        );
    }
}
