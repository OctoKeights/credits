// SPDX-License-Identifier: Apache-2.0

//! **Byzantine fault tolerant agreement on epoch seals** (audit findings XCR-01 and XCR-18).
//!
//! An epoch is sealed only when validators holding at least [`QuorumCommittee::quorum_threshold`]
//! (`floor(2W/3) + 1`) of the epoch committee's weight have signed a precommit for the same seal.
//! Those precommits form a [`SealCertificate`], which every node checks before it applies a seal.
//! There is no smaller quorum and no time-based step-down: if more than a third of the committee
//! weight is unreachable, sealing waits until it returns.
//!
//! The protocol is the Tendermint agreement algorithm (Buchman, Kwon, Milosevic, "The latest
//! gossip on BFT consensus", Algorithm 1) with weighted votes:
//!
//! 1. Each round has one proposer, taken in turn from a seeded ordering of the committee. The
//!    proposer names a seal by its id in a signed [`SealProposal`].
//! 2. Validators **prevote** the seal if they judge it valid and are not locked on another one,
//!    otherwise they prevote nil.
//! 3. A validator that sees a quorum of prevotes for a valid seal **locks** on it and
//!    **precommits** it. A quorum of precommits for one seal decides the epoch.
//! 4. Rounds that don't decide time out and the next proposer tries, re-proposing a seal that
//!    already gathered a prevote quorum if there is one.
//!
//! Safety (no two different seals are ever certified for one epoch) holds while validators with
//! less than a third of the weight are faulty, whatever the network does. Liveness needs the
//! network to deliver messages eventually and more than two thirds of the weight to be online.
//!
//! [`SealEngine`] is a pure state machine: it performs no I/O, reads no clock and holds no keys.
//! The host feeds it messages and expired timeouts, and carries out the [`SealAction`]s it
//! returns (sign and gossip a vote, build a proposal, arm a timeout, apply the decided seal).
//! The host has two duties the engine can't perform itself:
//!
//! - **Durability.** Write [`SealEngine::safety_state`] to disk **before** gossiping a vote, and
//!   pass it back through [`SealEngine::resume`] after a restart, so a restarted validator can
//!   never sign two different votes for the same round.
//! - **Gossip.** Relay every proposal and vote it accepts, and re-send
//!   [`SealEngine::gossip_messages`] at intervals. A round's timeouts only start once a quorum
//!   has been heard from, so validators that can't hear a quorum simply wait.

use std::collections::{BTreeMap, BTreeSet};

use xcr_crypto::{Signature, SignatureScheme, domain_hash};
use xcr_types::{Address, EpochId, Hash32};

use crate::QuorumCommittee;

const PROPOSAL_TAG: &str = "XCR.CONSENSUS.SEAL_PROPOSAL.V1";
const VOTE_TAG: &str = "XCR.CONSENSUS.SEAL_VOTE.V1";
const PROPOSER_ORDER_TAG: &str = "XCR.CONSENSUS.SEAL_PROPOSER_ORDER.V1";

/// Longest accepted signature on a seal message (a hybrid validator signature).
pub const MAX_SEAL_SIGNATURE_BYTES: usize = xcr_crypto::HYBRID_SIGNATURE_WITH_KEY_BYTES;

/// How many rounds ahead of its own round an engine keeps one validator's votes. A validator
/// only ever moves forward, so its latest rounds are the ones that matter; older future-round
/// votes are dropped, which bounds memory against a member that signs votes for endless rounds.
pub const MAX_FUTURE_VOTE_ROUNDS_PER_VALIDATOR: usize = 2;

/// How many rounds ahead of its own round an engine keeps proposals.
pub const MAX_PROPOSAL_ROUNDS_AHEAD: u32 = 8;

/// Longest timeout the engine ever asks for (rounds lengthen their timeouts up to this).
pub const MAX_SEAL_TIMEOUT_MS: u64 = 60_000;

/// Largest vote record accepted when decoding a [`SealSafetyState`].
const MAX_SAFETY_STATE_VOTES: usize = 4_096;

/// The two voting steps of a round.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum SealVoteKind {
    Prevote = 1,
    Precommit = 2,
}

impl SealVoteKind {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Prevote),
            2 => Some(Self::Precommit),
            _ => None,
        }
    }
}

/// Where an engine is within its current round.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SealStep {
    Propose,
    Prevote,
    Precommit,
    Decided,
}

/// The message a proposer signs: bound to the chain, the epoch, the round, the round in which
/// the seal earlier gathered a prevote quorum (if any) and the seal itself.
pub fn seal_proposal_message(
    chain_id: &str,
    epoch: EpochId,
    round: u32,
    valid_round: Option<u32>,
    seal_id: &Hash32,
) -> Hash32 {
    let (flag, vr) = match valid_round {
        Some(vr) => (1u8, vr),
        None => (0u8, 0),
    };
    domain_hash(
        PROPOSAL_TAG,
        &[
            &(chain_id.len() as u32).to_le_bytes(),
            chain_id.as_bytes(),
            &epoch.0.to_le_bytes(),
            &round.to_le_bytes(),
            &[flag],
            &vr.to_le_bytes(),
            seal_id.as_bytes(),
        ],
    )
}

/// The message a validator signs for a prevote or precommit. `seal_id` is `None` for a nil vote.
pub fn seal_vote_message(
    chain_id: &str,
    epoch: EpochId,
    round: u32,
    kind: SealVoteKind,
    seal_id: Option<&Hash32>,
) -> Hash32 {
    let zero = Hash32::from_bytes([0u8; 32]);
    let (flag, id) = match seal_id {
        Some(id) => (1u8, id),
        None => (0u8, &zero),
    };
    domain_hash(
        VOTE_TAG,
        &[
            &(chain_id.len() as u32).to_le_bytes(),
            chain_id.as_bytes(),
            &epoch.0.to_le_bytes(),
            &round.to_le_bytes(),
            &[kind as u8],
            &[flag],
            id.as_bytes(),
        ],
    )
}

/// Checks `signature` over `message` against committee member `validator` and returns the
/// member's weight. Hybrid members verify through the committee's key bundle registry.
fn verify_member_signature(
    committee: &QuorumCommittee,
    validator: &Address,
    message: &Hash32,
    signature: &[u8],
) -> Option<u64> {
    let member = committee.get_member(validator)?;
    if signature.len() > MAX_SEAL_SIGNATURE_BYTES {
        return None;
    }
    let sig = Signature::from_bytes(signature)?;
    let valid = if member.public_key.scheme == SignatureScheme::HybridSchnorr25519MlDsa65 {
        committee.key_bundle(validator).is_some_and(|bundle| {
            member
                .public_key
                .verify_with_key_bundle(message.as_bytes(), &sig, bundle)
        })
    } else {
        member.public_key.verify(message.as_bytes(), &sig)
    };
    valid.then_some(member.weight)
}

/// A proposer's signed nomination of one seal for one round.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealProposal {
    pub epoch: EpochId,
    pub round: u32,
    /// The earlier round in which this seal gathered a prevote quorum, when it is re-proposed.
    pub valid_round: Option<u32>,
    pub seal_id: Hash32,
    pub proposer: Address,
    pub signature: Vec<u8>,
}

impl SealProposal {
    pub fn signing_message(&self, chain_id: &str) -> Hash32 {
        seal_proposal_message(
            chain_id,
            self.epoch,
            self.round,
            self.valid_round,
            &self.seal_id,
        )
    }

    /// `true` if the proposer is a member of `committee` and signed this proposal.
    pub fn verify_signature(&self, chain_id: &str, committee: &QuorumCommittee) -> bool {
        committee.epoch == self.epoch
            && verify_member_signature(
                committee,
                &self.proposer,
                &self.signing_message(chain_id),
                &self.signature,
            )
            .is_some()
    }

    /// `epoch (8) ‖ round (4) ‖ has valid round (1) ‖ valid round (4) ‖ seal id (32) ‖
    /// proposer (32) ‖ signature length (2) ‖ signature`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.epoch.0.to_le_bytes());
        out.extend_from_slice(&self.round.to_le_bytes());
        out.push(u8::from(self.valid_round.is_some()));
        out.extend_from_slice(&self.valid_round.unwrap_or(0).to_le_bytes());
        out.extend_from_slice(self.seal_id.as_bytes());
        out.extend_from_slice(self.proposer.as_bytes());
        out.extend_from_slice(&(self.signature.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.signature);
    }

    pub fn encoded_len(&self) -> usize {
        8 + 4 + 1 + 4 + 32 + 32 + 2 + self.signature.len()
    }

    pub fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let epoch = EpochId(take_u64(bytes, pos)?);
        let round = take_u32(bytes, pos)?;
        let has_valid_round = take_flag(bytes, pos)?;
        let raw_valid_round = take_u32(bytes, pos)?;
        if !has_valid_round && raw_valid_round != 0 {
            return None;
        }
        let seal_id = Hash32::from_bytes(take_array::<32>(bytes, pos)?);
        let proposer = Address::from_bytes(take_array::<32>(bytes, pos)?);
        let signature = take_signature(bytes, pos)?;
        Some(Self {
            epoch,
            round,
            valid_round: has_valid_round.then_some(raw_valid_round),
            seal_id,
            proposer,
            signature,
        })
    }
}

/// One validator's signed prevote or precommit. `seal_id` is `None` for a nil vote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealVote {
    pub epoch: EpochId,
    pub round: u32,
    pub kind: SealVoteKind,
    pub seal_id: Option<Hash32>,
    pub validator: Address,
    pub signature: Vec<u8>,
}

impl SealVote {
    pub fn signing_message(&self, chain_id: &str) -> Hash32 {
        seal_vote_message(
            chain_id,
            self.epoch,
            self.round,
            self.kind,
            self.seal_id.as_ref(),
        )
    }

    /// The validator's weight if it is a member of `committee` and signed this vote.
    pub fn verify(&self, chain_id: &str, committee: &QuorumCommittee) -> Option<u64> {
        if committee.epoch != self.epoch {
            return None;
        }
        verify_member_signature(
            committee,
            &self.validator,
            &self.signing_message(chain_id),
            &self.signature,
        )
    }

    /// `epoch (8) ‖ round (4) ‖ kind (1) ‖ has seal id (1) ‖ seal id (32) ‖ validator (32) ‖
    /// signature length (2) ‖ signature`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.epoch.0.to_le_bytes());
        out.extend_from_slice(&self.round.to_le_bytes());
        out.push(self.kind as u8);
        encode_optional_id(self.seal_id.as_ref(), out);
        out.extend_from_slice(self.validator.as_bytes());
        out.extend_from_slice(&(self.signature.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.signature);
    }

    pub fn encoded_len(&self) -> usize {
        8 + 4 + 1 + 1 + 32 + 32 + 2 + self.signature.len()
    }

    pub fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let epoch = EpochId(take_u64(bytes, pos)?);
        let round = take_u32(bytes, pos)?;
        let kind = SealVoteKind::from_u8(take_array::<1>(bytes, pos)?[0])?;
        let seal_id = decode_optional_id(bytes, pos)?;
        let validator = Address::from_bytes(take_array::<32>(bytes, pos)?);
        let signature = take_signature(bytes, pos)?;
        Some(Self {
            epoch,
            round,
            kind,
            seal_id,
            validator,
            signature,
        })
    }
}

/// One member's precommit signature inside a [`SealCertificate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealPrecommit {
    pub validator: Address,
    pub signature: Vec<u8>,
}

/// Proof that the epoch committee decided one seal: precommits for `seal_id` in one `round`
/// from distinct members whose weight reaches the quorum threshold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealCertificate {
    pub epoch: EpochId,
    pub round: u32,
    pub seal_id: Hash32,
    pub precommits: Vec<SealPrecommit>,
}

impl SealCertificate {
    /// `true` if every precommit comes from a distinct member of `committee` (which must be the
    /// committee of the certificate's epoch), every signature verifies, and the signers' weight
    /// reaches [`QuorumCommittee::quorum_threshold`].
    pub fn verify(&self, chain_id: &str, committee: &QuorumCommittee) -> bool {
        if committee.epoch != self.epoch
            || self.precommits.is_empty()
            || self.precommits.len() > committee.members().len()
        {
            return false;
        }
        let message = seal_vote_message(
            chain_id,
            self.epoch,
            self.round,
            SealVoteKind::Precommit,
            Some(&self.seal_id),
        );
        let mut seen = BTreeSet::new();
        let mut weight = 0u64;
        for precommit in &self.precommits {
            if !seen.insert(precommit.validator) {
                return false;
            }
            match verify_member_signature(
                committee,
                &precommit.validator,
                &message,
                &precommit.signature,
            ) {
                Some(w) => weight = weight.saturating_add(w),
                None => return false,
            }
        }
        weight >= committee.quorum_threshold()
    }

    /// `epoch (8) ‖ round (4) ‖ seal id (32) ‖ count (2) ‖ precommits`, each `validator (32) ‖
    /// signature length (2) ‖ signature`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.epoch.0.to_le_bytes());
        out.extend_from_slice(&self.round.to_le_bytes());
        out.extend_from_slice(self.seal_id.as_bytes());
        out.extend_from_slice(&(self.precommits.len() as u16).to_le_bytes());
        for p in &self.precommits {
            out.extend_from_slice(p.validator.as_bytes());
            out.extend_from_slice(&(p.signature.len() as u16).to_le_bytes());
            out.extend_from_slice(&p.signature);
        }
    }

    pub fn encoded_len(&self) -> usize {
        8 + 4
            + 32
            + 2
            + self
                .precommits
                .iter()
                .map(|p| 32 + 2 + p.signature.len())
                .sum::<usize>()
    }

    pub fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let epoch = EpochId(take_u64(bytes, pos)?);
        let round = take_u32(bytes, pos)?;
        let seal_id = Hash32::from_bytes(take_array::<32>(bytes, pos)?);
        let count = take_u16(bytes, pos)? as usize;
        if count == 0 || count > crate::MAX_COMMITTEE_MEMBERS {
            return None;
        }
        let mut precommits = Vec::with_capacity(count);
        for _ in 0..count {
            let validator = Address::from_bytes(take_array::<32>(bytes, pos)?);
            let signature = take_signature(bytes, pos)?;
            precommits.push(SealPrecommit {
                validator,
                signature,
            });
        }
        Some(Self {
            epoch,
            round,
            seal_id,
            precommits,
        })
    }
}

/// Two conflicting messages signed by one committee member for the same round: proof that the
/// member is faulty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SealEquivocation {
    Proposal {
        first: SealProposal,
        second: SealProposal,
    },
    Vote {
        first: SealVote,
        second: SealVote,
    },
}

impl SealEquivocation {
    /// The faulty member, if both messages verify against `committee` and really conflict.
    pub fn verify(&self, chain_id: &str, committee: &QuorumCommittee) -> Option<Address> {
        match self {
            Self::Proposal { first, second } => {
                let conflicting = first.epoch == second.epoch
                    && first.round == second.round
                    && first.proposer == second.proposer
                    && (first.seal_id != second.seal_id || first.valid_round != second.valid_round);
                (conflicting
                    && first.verify_signature(chain_id, committee)
                    && second.verify_signature(chain_id, committee))
                .then_some(first.proposer)
            }
            Self::Vote { first, second } => {
                let conflicting = first.epoch == second.epoch
                    && first.round == second.round
                    && first.kind == second.kind
                    && first.validator == second.validator
                    && first.seal_id != second.seal_id;
                (conflicting
                    && first.verify(chain_id, committee).is_some()
                    && second.verify(chain_id, committee).is_some())
                .then_some(first.validator)
            }
        }
    }
}

/// Base timeouts for the three steps of a round. Each later round waits `round_delta_ms`
/// longer, so validators on a slow network eventually overlap in the same round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealTimeouts {
    pub propose_ms: u64,
    pub prevote_ms: u64,
    pub precommit_ms: u64,
    pub round_delta_ms: u64,
}

impl Default for SealTimeouts {
    fn default() -> Self {
        Self {
            propose_ms: 3_000,
            prevote_ms: 1_000,
            precommit_ms: 1_000,
            round_delta_ms: 500,
        }
    }
}

impl SealTimeouts {
    /// The timeout for `step` in `round`, capped at [`MAX_SEAL_TIMEOUT_MS`].
    pub fn for_step(&self, step: SealStep, round: u32) -> u64 {
        let base = match step {
            SealStep::Propose => self.propose_ms,
            SealStep::Prevote => self.prevote_ms,
            SealStep::Precommit | SealStep::Decided => self.precommit_ms,
        };
        base.saturating_add(self.round_delta_ms.saturating_mul(u64::from(round)))
            .clamp(1, MAX_SEAL_TIMEOUT_MS)
    }
}

/// What the host must do after feeding the engine an event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SealAction {
    /// This validator is the round's proposer. With `seal_id: None` the host builds a new seal
    /// candidate; with `Some` it re-proposes that seal, which it has already validated. Either
    /// way it signs a [`SealProposal`] with these fields, gossips it and feeds it back through
    /// [`SealEngine::on_proposal`].
    Propose {
        round: u32,
        valid_round: Option<u32>,
        seal_id: Option<Hash32>,
    },
    /// Sign this vote, persist [`SealEngine::safety_state`], gossip the vote and feed it back
    /// through [`SealEngine::on_vote`].
    Vote {
        round: u32,
        kind: SealVoteKind,
        seal_id: Option<Hash32>,
    },
    /// Call [`SealEngine::on_timeout`] with this round and step after `after_ms`.
    ScheduleTimeout {
        round: u32,
        step: SealStep,
        after_ms: u64,
    },
    /// The committee decided this seal. The engine takes no further part in the epoch.
    Decided(SealCertificate),
    /// A committee member signed conflicting messages.
    Equivocation(SealEquivocation),
}

/// The part of a validator's state that must survive a restart: what it is locked on and every
/// vote it has signed in this epoch.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SealSafetyState {
    pub epoch: EpochId,
    pub locked: Option<(u32, Hash32)>,
    pub signed: BTreeMap<(u32, SealVoteKind), Option<Hash32>>,
}

impl SealSafetyState {
    /// `epoch (8) ‖ locked (1) ‖ locked round (4) ‖ locked id (32) ‖ count (4) ‖ votes`, each
    /// `round (4) ‖ kind (1) ‖ has seal id (1) ‖ seal id (32)`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(49 + self.signed.len() * 38);
        out.extend_from_slice(&self.epoch.0.to_le_bytes());
        let zero = Hash32::from_bytes([0u8; 32]);
        let (flag, round, id) = match &self.locked {
            Some((round, id)) => (1u8, *round, id),
            None => (0u8, 0, &zero),
        };
        out.push(flag);
        out.extend_from_slice(&round.to_le_bytes());
        out.extend_from_slice(id.as_bytes());
        out.extend_from_slice(&(self.signed.len() as u32).to_le_bytes());
        for ((round, kind), id) in &self.signed {
            out.extend_from_slice(&round.to_le_bytes());
            out.push(*kind as u8);
            encode_optional_id(id.as_ref(), &mut out);
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut pos = 0usize;
        let epoch = EpochId(take_u64(bytes, &mut pos)?);
        let is_locked = take_flag(bytes, &mut pos)?;
        let locked_round = take_u32(bytes, &mut pos)?;
        let locked_id = Hash32::from_bytes(take_array::<32>(bytes, &mut pos)?);
        let count = take_u32(bytes, &mut pos)? as usize;
        if count > MAX_SAFETY_STATE_VOTES {
            return None;
        }
        let mut signed = BTreeMap::new();
        for _ in 0..count {
            let round = take_u32(bytes, &mut pos)?;
            let kind = SealVoteKind::from_u8(take_array::<1>(bytes, &mut pos)?[0])?;
            let id = decode_optional_id(bytes, &mut pos)?;
            if signed.insert((round, kind), id).is_some() {
                return None;
            }
        }
        if pos != bytes.len() {
            return None;
        }
        Some(Self {
            epoch,
            locked: is_locked.then_some((locked_round, locked_id)),
            signed,
        })
    }
}

#[derive(Clone, Debug, Default)]
struct VoteSet {
    votes: BTreeMap<Address, (Option<Hash32>, Vec<u8>)>,
    weight_for: BTreeMap<Option<Hash32>, u64>,
    total: u64,
}

impl VoteSet {
    fn insert(&mut self, validator: Address, seal_id: Option<Hash32>, sig: Vec<u8>, weight: u64) {
        if self.votes.insert(validator, (seal_id, sig)).is_none() {
            let entry = self.weight_for.entry(seal_id).or_insert(0);
            *entry = entry.saturating_add(weight);
            self.total = self.total.saturating_add(weight);
        }
    }

    fn remove(&mut self, validator: &Address, weight: u64) {
        if let Some((seal_id, _)) = self.votes.remove(validator) {
            if let Some(entry) = self.weight_for.get_mut(&seal_id) {
                *entry = entry.saturating_sub(weight);
                if *entry == 0 {
                    self.weight_for.remove(&seal_id);
                }
            }
            self.total = self.total.saturating_sub(weight);
        }
    }

    fn weight_for(&self, seal_id: &Option<Hash32>) -> u64 {
        self.weight_for.get(seal_id).copied().unwrap_or(0)
    }
}

#[derive(Clone, Debug)]
struct ProposalEntry {
    proposal: SealProposal,
    valid: bool,
}

/// The agreement state machine for one epoch's seal. See the module documentation.
#[derive(Clone, Debug)]
pub struct SealEngine {
    chain_id: String,
    committee: QuorumCommittee,
    proposer_order: Vec<Address>,
    /// This node's validator address, if it is a member of the committee.
    me: Option<Address>,
    timeouts: SealTimeouts,
    started: bool,
    round: u32,
    step: SealStep,
    locked: Option<(u32, Hash32)>,
    valid: Option<(u32, Hash32)>,
    proposals: BTreeMap<u32, ProposalEntry>,
    votes: BTreeMap<(u32, SealVoteKind), VoteSet>,
    /// Highest round each member has been seen voting in.
    highest_round: BTreeMap<Address, u32>,
    /// Rounds ahead of ours for which each member's votes are held.
    future_rounds: BTreeMap<Address, BTreeSet<u32>>,
    signed: BTreeMap<(u32, SealVoteKind), Option<Hash32>>,
    prevote_timeout_armed: BTreeSet<u32>,
    precommit_timeout_armed: BTreeSet<u32>,
    quorum_prevote_handled: BTreeSet<u32>,
    decided: Option<SealCertificate>,
}

impl SealEngine {
    /// Creates the engine for the epoch `committee` serves. `proposer_seed` fixes the order in
    /// which members take the proposer's turn (every node must use the same seed, normally the
    /// previous seal's id). `me` is this node's validator address; a node that isn't a member
    /// only follows the votes and learns the decision. Returns `None` for an empty committee,
    /// which can never certify anything.
    pub fn new(
        chain_id: impl Into<String>,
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
            chain_id: chain_id.into(),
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
            .is_some_and(|(seal_id, _)| *seal_id == vote.seal_id)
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
            for (validator, (seal_id, signature)) in &set.votes {
                votes.push(SealVote {
                    epoch: self.committee.epoch,
                    round,
                    kind,
                    seal_id: *seal_id,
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
            if proposal.verify_signature(&self.chain_id, &self.committee) {
                actions.push(SealAction::Equivocation(SealEquivocation::Proposal {
                    first: existing.proposal.clone(),
                    second: proposal,
                }));
            }
            return actions;
        }
        if !proposal.verify_signature(&self.chain_id, &self.committee) {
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
        if let Some((existing_id, existing_sig)) = self
            .votes
            .get(&key)
            .and_then(|set| set.votes.get(&vote.validator))
        {
            if *existing_id == vote.seal_id {
                return actions;
            }
            if vote.verify(&self.chain_id, &self.committee).is_some() {
                let first = SealVote {
                    epoch: vote.epoch,
                    round: vote.round,
                    kind: vote.kind,
                    seal_id: *existing_id,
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
        let Some(weight) = vote.verify(&self.chain_id, &self.committee) else {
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
        if self.decided.is_some() || !certificate.verify(&self.chain_id, &self.committee) {
            return Vec::new();
        }
        self.step = SealStep::Decided;
        self.decided = Some(certificate.clone());
        vec![SealAction::Decided(certificate)]
    }

    fn schedule(&self, round: u32, step: SealStep, actions: &mut Vec<SealAction>) {
        actions.push(SealAction::ScheduleTimeout {
            round,
            step,
            after_ms: self.timeouts.for_step(step, round),
        });
    }

    fn start_round(&mut self, round: u32, actions: &mut Vec<SealAction>) {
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
    fn cast(&mut self, kind: SealVoteKind, seal_id: Option<Hash32>, actions: &mut Vec<SealAction>) {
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
    fn admit_future_round(&mut self, validator: &Address, round: u32) -> bool {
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

    fn weight_for(&self, round: u32, kind: SealVoteKind, seal_id: &Option<Hash32>) -> u64 {
        self.votes
            .get(&(round, kind))
            .map_or(0, |set| set.weight_for(seal_id))
    }

    fn total_weight_in(&self, round: u32, kind: SealVoteKind) -> u64 {
        self.votes.get(&(round, kind)).map_or(0, |set| set.total)
    }

    /// A seal that has a quorum of precommits in some round, with the smallest certificate.
    fn find_decision(&self) -> Option<SealCertificate> {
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
            let mut signers: Vec<(u64, Address, &Vec<u8>)> = set
                .votes
                .iter()
                .filter(|(_, (id, _))| *id == Some(seal_id))
                .filter_map(|(validator, (_, sig))| {
                    let member = self.committee.get_member(validator)?;
                    Some((member.weight, *validator, sig))
                })
                .collect();
            signers.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
            let mut precommits = Vec::new();
            let mut weight = 0u64;
            for (w, validator, sig) in signers {
                if weight >= threshold {
                    break;
                }
                weight = weight.saturating_add(w);
                precommits.push(SealPrecommit {
                    validator,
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
    fn round_to_skip_to(&self) -> Option<u32> {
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
    fn evaluate(&mut self, actions: &mut Vec<SealAction>) {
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

fn encode_optional_id(id: Option<&Hash32>, out: &mut Vec<u8>) {
    match id {
        Some(id) => {
            out.push(1);
            out.extend_from_slice(id.as_bytes());
        }
        None => {
            out.push(0);
            out.extend_from_slice(&[0u8; 32]);
        }
    }
}

fn decode_optional_id(bytes: &[u8], pos: &mut usize) -> Option<Option<Hash32>> {
    let present = take_flag(bytes, pos)?;
    let raw = take_array::<32>(bytes, pos)?;
    if !present && raw != [0u8; 32] {
        return None;
    }
    Some(present.then_some(Hash32::from_bytes(raw)))
}

fn take_flag(bytes: &[u8], pos: &mut usize) -> Option<bool> {
    match take_array::<1>(bytes, pos)?[0] {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

fn take_signature(bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
    let len = take_u16(bytes, pos)? as usize;
    if len == 0 || len > MAX_SEAL_SIGNATURE_BYTES {
        return None;
    }
    let signature = bytes.get(*pos..pos.checked_add(len)?)?.to_vec();
    *pos += len;
    Some(signature)
}

fn take_array<const N: usize>(bytes: &[u8], pos: &mut usize) -> Option<[u8; N]> {
    let arr = bytes.get(*pos..pos.checked_add(N)?)?.try_into().ok()?;
    *pos += N;
    Some(arr)
}

fn take_u16(bytes: &[u8], pos: &mut usize) -> Option<u16> {
    take_array::<2>(bytes, pos).map(u16::from_le_bytes)
}

fn take_u32(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    take_array::<4>(bytes, pos).map(u32::from_le_bytes)
}

fn take_u64(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    take_array::<8>(bytes, pos).map(u64::from_le_bytes)
}

#[cfg(test)]
#[path = "seal_bft_tests.rs"]
mod tests;
