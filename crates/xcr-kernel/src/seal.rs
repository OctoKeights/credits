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

//! The rules of a seal: what its votes are cast on, which shares it may hold, and when a
//! validator may vote for it.

use std::collections::BTreeMap;

use xcr_consensus::{QuorumCommittee, RuleSchedule};
use xcr_crypto::{PublicKey, chain_domain_hash, domain_hash};
use xcr_ponc::{
    ComputeShare, EpochSettlement, EpochShareDag, MAX_CPU_SHARES_PER_WORKER, WorkProof,
};
use xcr_types::{Address, Amount, ChainDomain, EpochId, Hash32, SecurityEndurancePool};
use xcr_wire::p2p::{P2pMessage, SealHeader, SealReserves};

use crate::epoch::{
    derive_epoch_difficulty_q8, derive_epoch_seed, new_share_dag, share_reward_key_allowed,
};
use crate::seal_shares::{AuthorShares, author_shares, dag_shares, omission_is_justified};

/// A seal's shares, each with its author's key and the reward key its miner chose.
pub type SealShares = Vec<(ComputeShare, PublicKey, PublicKey)>;

/// A newly proposed seal may be dated at most this far behind a validator's clock.
pub const SEAL_TIME_MAX_BEHIND_SECS: u64 = 30;
/// A seal may be dated at most this far ahead of a node's clock.
pub const SEAL_TIME_MAX_AHEAD_SECS: u64 = 10;
/// How many epoch lengths a seal's time may move past the previous seal's
/// ([`seal_time_cap_secs`], `docs/CONSENSUS_PONC.md` §4.2.4). One is the seal's own epoch; the
/// second covers rounds that fail and a seal that is slow to spread (a whole epoch of failed
/// rounds, far more than the round timeouts of §4.2 add up to in practice); the third lets
/// consensus time, once it has fallen behind (after a halt, say), catch up with the clocks at
/// twice the speed they run, without ever jumping.
pub const SEAL_TIME_CAP_EPOCHS: u64 = 3;

/// The least a seal's time must move past the previous seal's: one second, the resolution of
/// seal times, so seal times strictly increase. Epochs shorter than a second (test networks
/// only) cannot each take a new second without running ahead of every clock, so there seal times
/// only may not go back.
pub const fn seal_time_floor_secs(epoch_interval_ms: u64) -> u64 {
    if epoch_interval_ms >= 1_000 { 1 } else { 0 }
}

/// The most a seal's time may move past the previous seal's: [`SEAL_TIME_CAP_EPOCHS`] epoch
/// lengths, in whole seconds rounded up, and never less than the floor. A quorum whose clocks are
/// all wrong (spoofed NTP, say) can move consensus time this far per seal and no further, so no
/// single seal makes every timelock expire at once.
pub const fn seal_time_cap_secs(epoch_interval_ms: u64) -> u64 {
    let cap = (SEAL_TIME_CAP_EPOCHS.saturating_mul(epoch_interval_ms)).div_ceil(1_000);
    let floor = seal_time_floor_secs(epoch_interval_ms);
    if cap > floor { cap } else { floor }
}

/// The time a proposer gives a new seal: its clock, kept between the floor and the cap from the
/// previous seal ([`seal_time_floor_secs`], [`seal_time_cap_secs`]) where the rules turn them on
/// (`seal_time_cap_epoch_ms` is the epoch length then, `None` otherwise: the clock, never
/// earlier than the previous seal). Epoch 0's seal, with no previous seal
/// (`last_seal_time_unix == 0`), takes the clock as it is.
pub fn proposed_seal_time(
    now_unix: u64,
    last_seal_time_unix: u64,
    seal_time_cap_epoch_ms: Option<u64>,
) -> u64 {
    let Some(epoch_interval_ms) = seal_time_cap_epoch_ms else {
        return now_unix.max(last_seal_time_unix);
    };
    if last_seal_time_unix == 0 {
        return now_unix;
    }
    let floor = last_seal_time_unix.saturating_add(seal_time_floor_secs(epoch_interval_ms));
    let cap = last_seal_time_unix.saturating_add(seal_time_cap_secs(epoch_interval_ms));
    now_unix.clamp(floor, cap)
}

/// The contents of a seal, as its id commits to them: the contract operations in the order they
/// run, what is reserved for them, the fees it settles, and every share exactly as it is
/// gossiped (its work, weight and reward) with the keys named for it.
pub fn seal_body_digest(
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
        "XCR.MESH.SEAL_BODY.V1",
        &[
            &(ops.len() as u32).to_le_bytes(),
            &op_ids,
            &reserved,
            &settled_fees.bits().to_le_bytes(),
            &(shares.len() as u32).to_le_bytes(),
            &share_hashes,
        ],
    )
}

/// A seal's id: what its votes are cast on. It commits, bound to the network and its genesis,
/// to everything in `header`: the epoch and its seed, the seal before it, the time, the
/// contents, and what applying the seal leads to (the next epoch's seed and committee and the
/// Security Endurance Pool). Changing any of them gives a different seal, so a certificate on
/// this id proves the whole header.
///
/// The ledger's state root is not in it. Instant payments are final when the committee
/// certifies them and are not ordered by seals, so two honest nodes can apply a seal on top of
/// different sets of payments; no root can be agreed on before the vote. What a node held when
/// an epoch opened is attested in the next seal's precommits instead
/// (`xcr_consensus::SealCertificate::attests_state_root`).
pub fn seal_header_id(chain: &ChainDomain, header: &SealHeader) -> Hash32 {
    let mut bytes = Vec::with_capacity(SealHeader::ENCODED_LEN);
    header.encode_into(&mut bytes);
    chain_domain_hash("XCR.MESH.SEAL.V6", chain, &[&bytes])
}

/// The root of a committee: its epoch and every member's address, key and voting weight, in
/// address order. A seal names the committee it elects by this root.
pub fn committee_root(committee: &QuorumCommittee) -> Hash32 {
    let members = committee.members();
    let mut bytes = Vec::with_capacity(members.len() * 73);
    for m in members {
        bytes.extend_from_slice(m.address.as_bytes());
        bytes.push(m.public_key.scheme as u8);
        bytes.extend_from_slice(m.public_key.merkle_root.as_bytes());
        bytes.extend_from_slice(&m.weight.to_le_bytes());
    }
    domain_hash(
        "XCR.MESH.COMMITTEE.V1",
        &[
            &committee.epoch.0.to_le_bytes(),
            &(members.len() as u32).to_le_bytes(),
            &bytes,
        ],
    )
}

/// What applying a seal leads to, which every node computes alike from the seal: the epoch's
/// payouts, the next epoch's committee and seed, and the Security Endurance Pool afterwards.
pub struct SealOutcome {
    pub settlement: EpochSettlement,
    pub next_committee: QuorumCommittee,
    pub next_epoch_seed: Hash32,
    pub endurance_after: SecurityEndurancePool,
}

/// The money supply as a seal finds it, before its own operations run: what circulates (the
/// ledger's `circulating_supply`, the Endurance Pool and fees waiting for a seal included) and
/// everything ever burned. Their sum is everything ever issued.
///
/// On a network whose seals take the fee burn (`supply_floor_bps`), nothing burns between seals
/// except in a seal's own operations, so every node that has applied the same seals holds the
/// same values here, whatever payments it has applied since.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SupplyBeforeSeal {
    pub circulating: Amount,
    pub burned: Amount,
}

impl SupplyBeforeSeal {
    /// `floor_bps` basis points of everything ever issued.
    pub fn floor(&self, floor_bps: u16) -> Amount {
        let issued = self.circulating.bits() as u128 + self.burned.bits() as u128;
        let floor = issued * floor_bps as u128 / 10_000;
        Amount::from_bits(floor.min(u64::MAX as u128) as u64)
    }
}

/// Computes what applying a seal for `sealing_epoch` leads to (see [`SealOutcome`]), from its
/// verified shares, the fees it settles, the supply before it and the Security Endurance Pool
/// before it. Validators compute it before they vote, since the seal's id commits to it; a node
/// applying the seal computes the same.
///
/// Where the rules set no supply floor, each fee's burn was taken when the ledger charged it and
/// `settled_fees` are the unburned parts, divided `70 : 15` between workers and the pool. Where
/// they set one (`supply_floor_bps`), fees were charged whole and the seal splits them
/// `70 / 15 / 15`, sending the burn to the pool while supply is below the floor
/// (`docs/LONG_TERM_SUSTAINABILITY.md` #16).
pub fn seal_outcome(
    rules: &RuleSchedule,
    sealing_epoch: EpochId,
    epoch_seed: &Hash32,
    settled_fees: Amount,
    supply: SupplyBeforeSeal,
    verified: &VerifiedSeal,
    endurance_before: SecurityEndurancePool,
) -> SealOutcome {
    let mut endurance_after = endurance_before;
    let drip = endurance_after.drip_for_epoch();
    let floor_bps = rules.rules_at(sealing_epoch).supply_floor_bps;
    let settlement = if floor_bps == 0 {
        verified.dag.settle_epoch_unburned(settled_fees, drip)
    } else {
        verified.dag.settle_epoch_with_supply_guard(
            settled_fees,
            supply.circulating,
            supply.floor(floor_bps),
            drip,
        )
    };
    endurance_after.deposit(settlement.endurance_deposited);
    let next_epoch = EpochId(sealing_epoch.0 + 1);
    // Weighted lottery of at most the rules' committee size, seeded by the epoch seed every
    // node shares.
    let next_committee = QuorumCommittee::elect_by_weighted_lottery_capped(
        next_epoch,
        &settlement,
        &verified.directory,
        epoch_seed,
        rules.rules_at(next_epoch).max_committee_members,
    );
    let mut commitment = Vec::with_capacity(40 + verified.dag.shares().len() * 32);
    commitment.extend_from_slice(epoch_seed.as_bytes());
    commitment.extend_from_slice(&settled_fees.bits().to_le_bytes());
    let mut sorted_ids: Vec<Hash32> = verified.dag.shares().iter().map(|sh| sh.id).collect();
    sorted_ids.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    for id in &sorted_ids {
        commitment.extend_from_slice(id.as_bytes());
    }
    let seal_digest = domain_hash("XCR.MESH.SEAL_COMMIT.V1", &[&commitment]);
    SealOutcome {
        settlement,
        next_epoch_seed: derive_epoch_seed(rules.network(), next_epoch, &seal_digest),
        next_committee,
        endurance_after,
    }
}

/// Adds the upgrade signals of the shares a seal for `sealed_epoch` paid to the signalling tally
/// (`docs/UPGRADES.md` §3), each share at its verified weight, discounted when its miner runs a
/// release more than a few protocol versions old ([`RuleSchedule::record_epoch_share_signals`]).
/// Every node calls it once a seal is applied, with the seal's own shares, so all of them count
/// the same compute.
pub fn record_seal_signals(
    rules: &mut RuleSchedule,
    sealed_epoch: EpochId,
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
) {
    let signals: Vec<(u64, u32)> = sealed_shares
        .iter()
        .map(|(share, _, _)| (share.verified_weight, share.signal_bits))
        .collect();
    rules.record_epoch_share_signals(sealed_epoch, &signals);
}

/// The header of a seal for `epoch` with these contents and this outcome.
#[allow(clippy::too_many_arguments)]
pub fn seal_header(
    epoch: EpochId,
    epoch_seed: &Hash32,
    prev_seal_id: &Hash32,
    time_unix: u64,
    ops: &[Hash32],
    reserves: &SealReserves,
    settled_fees: Amount,
    shares: &[(ComputeShare, PublicKey, PublicKey)],
    outcome: &SealOutcome,
) -> SealHeader {
    SealHeader {
        epoch,
        epoch_seed: *epoch_seed,
        prev_seal_id: *prev_seal_id,
        time_unix,
        body_digest: seal_body_digest(ops, reserves, settled_fees, shares),
        next_epoch_seed: outcome.next_epoch_seed,
        next_committee_root: committee_root(&outcome.next_committee),
        endurance_after: outcome.endurance_after.balance,
    }
}

/// Why a seal's shares were refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealRejected(pub &'static str);

impl core::fmt::Display for SealRejected {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.0)
    }
}

/// A verified seal under judgement: its time, the fees it settles, its shares as verified and
/// each author's shares in it.
pub struct SealToJudge<'a> {
    pub time_unix: u64,
    pub settled_fees: Amount,
    pub verified: &'a VerifiedSeal,
    pub authors: &'a BTreeMap<Address, AuthorShares>,
}

/// What the judging validator knows: its clock, the last seal's time, the weight each author
/// has had for the grace period, its own Share-DAG and the fees it has seen paid.
pub struct ValidatorView<'a> {
    pub now_unix: u64,
    /// The previous seal's time (0 before Epoch 0's seal).
    pub last_seal_time_unix: u64,
    /// The network's epoch length where the rules bound how far one seal's time may move
    /// (`ProtocolRules::seal_time_cap`; [`seal_time_floor_secs`], [`seal_time_cap_secs`]).
    /// `None` where they don't: a seal's time then only may not go back.
    pub seal_time_cap_epoch_ms: Option<u64>,
    /// Each author's weight this validator has known of for the grace period.
    pub settled_work: &'a [(Address, u64)],
    pub dag: &'a EpochShareDag,
    pub share_meta: &'a BTreeMap<Address, (PublicKey, PublicKey)>,
    pub unsettled_fee_bits: i64,
}

/// The shares of a seal after every one has been checked ([`verify_seal_shares`]): the Share-DAG
/// they form, the authors who may be drawn for the next committee, and the key each author's
/// rewards are paid to.
pub struct VerifiedSeal {
    /// The seal's shares, checked, as a Share-DAG.
    pub dag: EpochShareDag,
    /// The seal's authors, by address, with their keys and vote weight. Each runs a node, so
    /// each may vote.
    pub directory: Vec<(Address, PublicKey, u16)>,
    /// The reward key of every author.
    pub reward_pks: BTreeMap<Address, PublicKey>,
}

impl VerifiedSeal {
    /// The work the seal credits to `author`.
    pub fn author_weight(&self, author: &Address) -> u64 {
        self.dag.worker_weight(author)
    }

    /// Authors in the seal: each runs a node, so each may vote.
    pub fn voting_author_count(&self) -> usize {
        self.directory.len()
    }
}

/// Checks every share of a seal for `sealing_epoch` against `rules` and the epoch's seed: its
/// epoch and author, the reward key its miner chose, its parents and its work. Changes nothing.
pub fn verify_seal_shares(
    rules: &RuleSchedule,
    sealing_epoch: EpochId,
    epoch_seed: &Hash32,
    last_seal_shares: &[(ComputeShare, PublicKey, PublicKey)],
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
) -> Result<VerifiedSeal, SealRejected> {
    let r_sealing = rules.rules_at(sealing_epoch);
    // The minimum is the one derived from the previous seal (`derive_epoch_difficulty_q8`):
    // the floor, or higher once that seal held more than the target number of shares.
    // How many shares this seal lists is chosen by whoever builds it, so a short seal does
    // not lower the bar to the emergency floor. The time-based decay in mining is not
    // checked here: a seal does not carry a clock every node can recompute.
    let verify_q8 = derive_epoch_difficulty_q8(r_sealing, last_seal_shares);
    let mut verified_dag =
        new_share_dag(rules, sealing_epoch, *epoch_seed).with_min_difficulty_q8(verify_q8);
    let mut directory = Vec::with_capacity(sealed_shares.len());
    let mut reward_pks: BTreeMap<Address, PublicKey> = BTreeMap::new();

    // One reward key per author, so a seal can't pay an author's shares to different keys.
    let mut keys_named: BTreeMap<Address, &PublicKey> = BTreeMap::new();
    for (sh, _, rew_pk) in sealed_shares {
        if keys_named
            .insert(sh.author, rew_pk)
            .is_some_and(|earlier| earlier != rew_pk)
        {
            return Err(SealRejected(
                "a seal names two reward keys for one share author",
            ));
        }
    }

    // A seal credits each author with no more shares than a node keeps for it (its best two
    // CPU shares and its best one state proof), so whoever builds the seal can't
    // credit an author, least of all itself, with more work than any other node would count.
    let mut kept: BTreeMap<Address, [usize; 2]> = BTreeMap::new();
    for (sh, _, _) in sealed_shares {
        let (slot, most) = match &sh.work {
            WorkProof::CpuVm { .. } => (0, MAX_CPU_SHARES_PER_WORKER),
            WorkProof::RecursiveZkState { .. } => (1, 1),
            WorkProof::EdgeRelay { .. } => continue,
            // Mining is for nodes: no network accepts the earn-only work phones once did.
            WorkProof::EarnOnlyCpu { .. } => {
                return Err(SealRejected(
                    "a seal carries earn-only work, which no network accepts",
                ));
            }
        };
        let counts = kept.entry(sh.author).or_default();
        counts[slot] += 1;
        if counts[slot] > most {
            return Err(SealRejected(
                "a seal credits an author with more shares than a node keeps for it",
            ));
        }
    }

    let mut remaining: Vec<(ComputeShare, PublicKey, PublicKey)> = sealed_shares.to_vec();
    while !remaining.is_empty() {
        let before = remaining.len();
        let mut next_pass = Vec::new();
        for (sh, val_pk, rew_pk) in remaining {
            if sh.epoch != sealing_epoch || val_pk.to_address() != sh.author {
                return Err(SealRejected("invalid share author or epoch in a seal"));
            }
            // Whoever builds the seal chooses its shares, but not where their rewards go.
            if !share_reward_key_allowed(rules.rules_at(sealing_epoch), &sh, &val_pk, &rew_pk) {
                return Err(SealRejected(
                    "a share in a seal pays a reward key its miner didn't choose",
                ));
            }
            let parents_ready = sh.parents.iter().all(|p| {
                verified_dag
                    .shares()
                    .iter()
                    .any(|existing| &existing.id == p)
            });
            if parents_ready {
                verified_dag
                    .submit_share(sh.clone())
                    .map_err(|_| SealRejected("a seal's PoNC proof is invalid"))?;
                if !reward_pks.contains_key(&sh.author) {
                    directory.push((sh.author, val_pk, 165u16));
                }
                reward_pks.insert(sh.author, rew_pk);
            } else {
                next_pass.push((sh, val_pk, rew_pk));
            }
        }
        if next_pass.len() == before {
            return Err(SealRejected(
                "a seal contains an unresolvable Share-DAG parent",
            ));
        }
        remaining = next_pass;
    }
    directory.sort_by_key(|(addr, _, _)| *addr);
    Ok(VerifiedSeal {
        dag: verified_dag,
        directory,
        reward_pks,
    })
}

/// Whether `seal` credits every author in `view.settled_work` with at least that work,
/// leaving an author out only where the seal had no room for it.
pub fn covers_known_work(view: &ValidatorView<'_>, seal: &SealToJudge<'_>) -> bool {
    let mut mine: Option<BTreeMap<Address, AuthorShares>> = None;
    for &(author, settled) in view.settled_work {
        if settled == 0 {
            continue;
        }
        let credited = seal.verified.author_weight(&author);
        if credited >= settled {
            continue;
        }
        if credited > 0 {
            return false;
        }
        let mine = mine.get_or_insert_with(|| {
            author_shares(&dag_shares(view.dag, view.share_meta), |a| {
                view.dag.worker_weight(a)
            })
        });
        let Some(own) = mine.get(&author) else {
            continue;
        };
        let omitted = AuthorShares {
            weight: settled,
            ..*own
        };
        if !omission_is_justified(seal.authors, &author, omitted) {
            return false;
        }
    }
    true
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// A validator's verdict on a proposed seal.
pub enum Verdict {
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

/// A validator's verdict on a seal whose shares already verified. `first_proposal` is whether
/// the seal is proposed for the first time (a seal proposed again in a later round keeps the
/// time a quorum accepted then).
pub fn judge_seal(
    seal: &SealToJudge<'_>,
    first_proposal: bool,
    view: &ValidatorView<'_>,
) -> Verdict {
    if seal.time_unix > view.now_unix.saturating_add(SEAL_TIME_MAX_AHEAD_SECS) {
        return Verdict::Invalid;
    }
    // Consensus time moves forward by at least the floor and at most the cap per seal, whatever
    // the clocks say (`docs/CONSENSUS_PONC.md` §4.2.4). Epoch 0's seal has no previous seal.
    let last = view.last_seal_time_unix;
    let catching_up = match view.seal_time_cap_epoch_ms {
        None if seal.time_unix < last => return Verdict::Invalid,
        None => false,
        Some(_) if last == 0 => false,
        Some(epoch_interval_ms) => {
            let floor = last.saturating_add(seal_time_floor_secs(epoch_interval_ms));
            let cap = last.saturating_add(seal_time_cap_secs(epoch_interval_ms));
            if seal.time_unix < floor || seal.time_unix > cap {
                return Verdict::Invalid;
            }
            seal.time_unix == cap
        }
    };
    // A seal proposed again in a later round was dated when it was first proposed, and a quorum
    // of the committee accepted its time then. A seal dated exactly at the cap is consensus time
    // catching up after falling behind, so it may be further behind the clock.
    if first_proposal
        && !catching_up
        && seal.time_unix.saturating_add(SEAL_TIME_MAX_BEHIND_SECS) < view.now_unix
    {
        return Verdict::Invalid;
    }
    if seal.verified.voting_author_count() == 0 {
        return Verdict::Invalid;
    }
    if !covers_known_work(view, seal) {
        return Verdict::Invalid;
    }
    let seen_fees = view.unsettled_fee_bits.max(0) as u64;
    if seal.settled_fees.bits() > seen_fees {
        return Verdict::AwaitingFees;
    }
    Verdict::Valid
}
