// SPDX-License-Identifier: Apache-2.0

//! Checking the shares of an epoch seal and applying a verified seal to the ledger.

use super::*;

/// The shares of a seal after every one has been checked: the Share-DAG they form, the authors
/// who may be drawn for the next committee, and the key each author's rewards are paid to.
pub(crate) struct VerifiedSeal {
    pub(super) dag: EpochShareDag,
    pub(super) directory: Vec<(Address, PublicKey, u16)>,
    pub(super) reward_pks: BTreeMap<Address, PublicKey>,
}

impl VerifiedSeal {
    /// The work the seal credits to `author`.
    pub(crate) fn author_weight(&self, author: &Address) -> u64 {
        self.dag.worker_weight(author)
    }

    /// Authors in the seal whose work lets them vote (not earn-only).
    pub(crate) fn voting_author_count(&self) -> usize {
        self.directory.len()
    }
}

/// Checks every share of a seal for `sealing_epoch` against `rules` and the epoch's seed: its
/// epoch and author, the reward key its miner chose, its parents and its work. Changes nothing.
pub(crate) fn verify_seal_shares(
    rules: &RuleSchedule,
    sealing_epoch: EpochId,
    epoch_seed: &Hash32,
    last_seal_shares: &[(ComputeShare, PublicKey, PublicKey)],
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
) -> io::Result<VerifiedSeal> {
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
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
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
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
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
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid share author or epoch in a seal",
                ));
            }
            // Whoever builds the seal chooses its shares, but not where their rewards go.
            if !share_reward_key_allowed(rules.rules_at(sealing_epoch), &sh, &val_pk, &rew_pk) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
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
                verified_dag.submit_share(sh.clone()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "a seal's PoNC proof is invalid")
                })?;
                if !reward_pks.contains_key(&sh.author) {
                    directory.push((sh.author, val_pk, 165u16));
                }
                reward_pks.insert(sh.author, rew_pk);
            } else {
                next_pass.push((sh, val_pk, rew_pk));
            }
        }
        if next_pass.len() == before {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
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

/// Verifies a seal's shares and applies it. See [`verify_seal_shares`] and
/// [`apply_verified_seal`].
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn apply_epoch_seal(
    network: NetworkProfile,
    rules: &RuleSchedule,
    sealing_epoch: EpochId,
    settled_fees: Amount,
    seal_time_unix: u64,
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
    active_epoch: &mut EpochId,
    active_epoch_seed: &mut Hash32,
    share_dag: &mut EpochShareDag,
    share_meta: &mut BTreeMap<Address, (PublicKey, PublicKey)>,
    unsettled_fee_bits: &mut i64,
    endurance_pool: &mut SecurityEndurancePool,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    data_dir: Option<&Path>,
    committee: &mut Option<QuorumCommittee>,
    cumulative_ponc_work: &mut u128,
    last_seal_shares: &mut Vec<(ComputeShare, PublicKey, PublicKey)>,
    epoch_started_at: &mut Instant,
    has_mined_current_epoch: &mut bool,
) -> io::Result<()> {
    let verified = verify_seal_shares(
        rules,
        sealing_epoch,
        active_epoch_seed,
        last_seal_shares,
        sealed_shares,
    )?;
    apply_verified_seal(
        network,
        rules,
        sealing_epoch,
        settled_fees,
        seal_time_unix,
        sealed_shares,
        &verified,
        active_epoch,
        active_epoch_seed,
        share_dag,
        share_meta,
        unsettled_fee_bits,
        endurance_pool,
        ledger,
        stealth_announcements,
        data_dir,
        committee,
        cumulative_ponc_work,
        last_seal_shares,
        epoch_started_at,
        has_mined_current_epoch,
    )
}

/// Drops contracts that closed long enough before the seal of `sealed_epoch`, and now and then
/// rewrites the WAL as a snapshot. Done after a seal's records are on disk.
pub(crate) fn tidy_ledger_after_seal(
    ledger: &mut PersistentLedger,
    sealed_epoch: EpochId,
    seal_time_unix: u64,
) {
    let _ = ledger.prune_closed_contracts(seal_time_unix, 3_600);
    if sealed_epoch.0 > 0 && sealed_epoch.0.is_multiple_of(50) {
        let _ = ledger.compact_checkpoint();
    }
}

/// Applies a seal whose shares were verified by [`verify_seal_shares`] against this same epoch
/// and seed: pays the epoch's rewards and `settled_fees`, elects the next epoch's committee and
/// moves to the next epoch. `seal_time_unix` is the time the seal itself carries, so every node
/// that applies it does exactly the same thing whatever its own clock says.
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_verified_seal(
    network: NetworkProfile,
    rules: &RuleSchedule,
    sealing_epoch: EpochId,
    settled_fees: Amount,
    seal_time_unix: u64,
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
    verified: &VerifiedSeal,
    active_epoch: &mut EpochId,
    active_epoch_seed: &mut Hash32,
    share_dag: &mut EpochShareDag,
    share_meta: &mut BTreeMap<Address, (PublicKey, PublicKey)>,
    unsettled_fee_bits: &mut i64,
    endurance_pool: &mut SecurityEndurancePool,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    data_dir: Option<&Path>,
    committee: &mut Option<QuorumCommittee>,
    cumulative_ponc_work: &mut u128,
    last_seal_shares: &mut Vec<(ComputeShare, PublicKey, PublicKey)>,
    epoch_started_at: &mut Instant,
    has_mined_current_epoch: &mut bool,
) -> io::Result<()> {
    let VerifiedSeal {
        dag: verified_dag,
        directory,
        reward_pks,
    } = verified;

    let drip = endurance_pool.drip_for_epoch();
    let settlement = verified_dag.settle_epoch_with_endurance(settled_fees, drip);
    endurance_pool.deposit(settlement.endurance_deposited);
    *unsettled_fee_bits = unsettled_fee_bits.saturating_sub(settled_fees.bits() as i64);

    let mut batch_records = Vec::with_capacity(1 + settlement.payouts.len());
    let payouts_vec: Vec<(Address, Amount)> = settlement
        .payouts
        .iter()
        .map(|&(a, amt, _)| (a, amt))
        .collect();
    // Per-tx 1-RTT finality already subtracted `fee_burned` immediately, so `burned_fees` here is 0:
    batch_records.push(WalRecord::RecordEpochSettlement {
        epoch: sealing_epoch,
        minted_emission: settlement.minted_emission,
        worker_fees: settlement.worker_fee_pool,
        burned_fees: Amount::ZERO,
        payouts: payouts_vec,
    });

    // Auto-credit each miner's `miner.wallet` `Spending Pocket` directly at Layer 1!
    for &(validator_addr, reward_amt, _) in &settlement.payouts {
        if reward_amt.is_zero() {
            continue;
        }
        if let Some(&rew_pk) = reward_pks.get(&validator_addr) {
            let rew_addr = rew_pk.to_address();
            let mut next_pocket = ledger.pockets.get(&rew_addr).map_or_else(
                || PocketState::new(Amount::ZERO, Amount::from_credits(250).unwrap()),
                |sp| sp.state.clone(),
            );
            let _ = next_pocket.credit(reward_amt);
            batch_records.push(WalRecord::UpsertPocket {
                address: rew_addr,
                public_key: rew_pk,
                state: next_pocket,
            });
        }
    }
    ledger.append_batch(batch_records)?;
    let epoch_work_sum: u128 = verified_dag
        .shares()
        .iter()
        .map(|s| u128::from(s.verified_weight.max(1)))
        .sum();
    *cumulative_ponc_work = cumulative_ponc_work.saturating_add(epoch_work_sum.max(1));
    *last_seal_shares = sealed_shares.to_vec();
    if let Some(dir) = data_dir {
        save_last_seal_shares(dir, sealing_epoch, seal_time_unix, sealed_shares);
    }

    let next_epoch = EpochId(sealing_epoch.0 + 1);
    crate::vault_and_legacy::advance_legacy_policies_at_epoch(
        ledger,
        stealth_announcements,
        data_dir,
        next_epoch,
    )?;

    // Weighted lottery of at most 21 members, seeded by the epoch seed every node shares.
    let lottery_seed = *active_epoch_seed;
    *committee = Some(QuorumCommittee::elect_by_weighted_lottery_capped(
        next_epoch,
        &settlement,
        directory,
        &lottery_seed,
        rules.rules_at(next_epoch).max_committee_members,
    ));
    let mut seal_commitment_bytes = Vec::with_capacity(40 + sealed_shares.len() * 32);
    seal_commitment_bytes.extend_from_slice(active_epoch_seed.as_bytes());
    seal_commitment_bytes.extend_from_slice(&settled_fees.bits().to_le_bytes());
    let mut sorted_ids: Vec<Hash32> = sealed_shares.iter().map(|(sh, _, _)| sh.id).collect();
    sorted_ids.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    for id in &sorted_ids {
        seal_commitment_bytes.extend_from_slice(id.as_bytes());
    }
    let seal_digest = domain_hash("XCR.MESH.SEAL_COMMIT.V1", &[&seal_commitment_bytes]);

    *active_epoch = next_epoch;
    *active_epoch_seed = derive_epoch_seed(network, next_epoch, &seal_digest);
    *share_dag =
        new_share_dag_with_history(rules, *active_epoch, *active_epoch_seed, last_seal_shares);
    share_meta.clear();
    PONC_LOCAL_EPOCH_WEIGHT.store(0, Ordering::Relaxed);
    *epoch_started_at = Instant::now();
    *has_mined_current_epoch = false;
    Ok(())
}
