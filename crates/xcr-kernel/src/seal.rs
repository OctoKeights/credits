// SPDX-License-Identifier: Apache-2.0

//! The rules of a seal: what its votes are cast on, which shares it may hold, and when a
//! validator may vote for it.

use std::collections::BTreeMap;

use xcr_consensus::RuleSchedule;
use xcr_crypto::{PublicKey, domain_hash};
use xcr_ponc::{
    ComputeShare, DEFAULT_TARGET_EPOCH_SHARES, DIFFICULTY_Q8_ONE_BIT, EMERGENCY_MIN_DIFFICULTY_Q8,
    EpochShareDag, MAX_CPU_SHARES_PER_WORKER, WorkProof,
};
use xcr_types::{Address, Amount, EpochId, Hash32};
use xcr_wire::p2p::{P2pMessage, SealReserves};

use crate::epoch::{derive_epoch_difficulty_q8, new_share_dag, share_reward_key_allowed};
use crate::seal_shares::{AuthorShares, author_shares, dag_shares, omission_is_justified};

/// A seal's shares, each with its author's key and the reward key its miner chose.
pub type SealShares = Vec<(ComputeShare, PublicKey, PublicKey)>;

/// A newly proposed seal may be dated at most this far behind a validator's clock.
pub const SEAL_TIME_MAX_BEHIND_SECS: u64 = 30;
/// A seal may be dated at most this far ahead of a node's clock.
pub const SEAL_TIME_MAX_AHEAD_SECS: u64 = 10;

/// What a seal's votes are cast on: the chain, the epoch and its seed, the time, the contract
/// operations in the order they run, what is reserved for them, the fees, and every share exactly as it is gossiped (its
/// work, weight and reward) with the keys named for it. Changing any of them gives a different
/// seal.
#[allow(clippy::too_many_arguments)]
pub fn seal_id(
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
    pub last_seal_time_unix: u64,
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
    /// Authors whose work lets them vote, by address, with their keys and vote weight.
    pub directory: Vec<(Address, PublicKey, u16)>,
    /// The reward key of every author.
    pub reward_pks: BTreeMap<Address, PublicKey>,
}

impl VerifiedSeal {
    /// The work the seal credits to `author`.
    pub fn author_weight(&self, author: &Address) -> u64 {
        self.dag.worker_weight(author)
    }

    /// Authors in the seal whose work lets them vote (not earn-only).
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
    let verify_q8 = if r_sealing.dynamic_ponc_difficulty
        && sealed_shares.len() < DEFAULT_TARGET_EPOCH_SHARES / 2
    {
        EMERGENCY_MIN_DIFFICULTY_Q8.min(
            r_sealing
                .min_cpu_zero_bits
                .saturating_mul(DIFFICULTY_Q8_ONE_BIT),
        )
    } else {
        derive_epoch_difficulty_q8(r_sealing, last_seal_shares)
    };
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
    // per kind of CPU work and its best one state proof), so whoever builds the seal can't
    // credit an author, least of all itself, with more work than any other node would count.
    let mut kept: BTreeMap<Address, [usize; 3]> = BTreeMap::new();
    for (sh, _, _) in sealed_shares {
        let (slot, most) = match &sh.work {
            WorkProof::CpuVm { .. } => (0, MAX_CPU_SHARES_PER_WORKER),
            WorkProof::EarnOnlyCpu { .. } => (1, MAX_CPU_SHARES_PER_WORKER),
            WorkProof::RecursiveZkState { .. } => (2, 1),
            WorkProof::EdgeRelay { .. } => continue,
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
    // Authors with only earn-only work (phones) are paid but are never committee candidates:
    // they don't run a node, so they couldn't vote if drawn.
    directory.retain(|(addr, _, _)| !verified_dag.is_earn_only_author(addr));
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
    if seal.time_unix < view.last_seal_time_unix
        || seal.time_unix > view.now_unix.saturating_add(SEAL_TIME_MAX_AHEAD_SECS)
    {
        return Verdict::Invalid;
    }
    // A seal proposed again in a later round was dated when it was first proposed, and a quorum
    // of the committee accepted its time then.
    if first_proposal && seal.time_unix.saturating_add(SEAL_TIME_MAX_BEHIND_SECS) < view.now_unix {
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
