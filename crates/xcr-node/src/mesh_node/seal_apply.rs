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

//! Checking the shares of an epoch seal and applying a verified seal to the ledger.

use super::*;

pub(crate) use xcr_kernel::seal::VerifiedSeal;
use xcr_kernel::seal::{SealOutcome, SupplyBeforeSeal, seal_outcome};

/// The money supply `ledger` holds, as the next seal finds it before its operations run
/// ([`SupplyBeforeSeal`]).
pub(crate) fn supply_before_seal(ledger: &PersistentLedger) -> SupplyBeforeSeal {
    SupplyBeforeSeal {
        circulating: ledger.circulating_supply,
        burned: ledger.total_burned,
    }
}

/// Checks every share of a seal for `sealing_epoch` (`xcr_kernel::seal::verify_seal_shares`).
/// Changes nothing.
pub(crate) fn verify_seal_shares(
    rules: &RuleSchedule,
    sealing_epoch: EpochId,
    epoch_seed: &Hash32,
    last_seal_shares: &[(ComputeShare, PublicKey, PublicKey)],
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
) -> io::Result<VerifiedSeal> {
    xcr_kernel::seal::verify_seal_shares(
        rules,
        sealing_epoch,
        epoch_seed,
        last_seal_shares,
        sealed_shares,
    )
    .map_err(|rejected| io::Error::new(io::ErrorKind::InvalidData, rejected.0))
}

/// Verifies a seal's shares and applies it. See [`verify_seal_shares`] and
/// [`apply_verified_seal`].
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn apply_epoch_seal(
    rules: &mut RuleSchedule,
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
    let supply = supply_before_seal(ledger);
    apply_verified_seal(
        rules,
        sealing_epoch,
        settled_fees,
        supply,
        seal_time_unix,
        sealed_shares,
        &verified,
        &SealReserves::default(),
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
        last_seal_shares,
        epoch_started_at,
        has_mined_current_epoch,
    )
}

/// Each share author's verified weight in a seal, summed per author, in address order.
pub(crate) fn seal_compute_by_author(
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
) -> Vec<(Address, u64)> {
    let mut by_author: BTreeMap<Address, u64> = BTreeMap::new();
    for (share, _, _) in sealed_shares {
        let w = by_author.entry(share.author).or_default();
        *w = w.saturating_add(share.verified_weight);
    }
    by_author.into_iter().filter(|(_, w)| *w > 0).collect()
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
    rules: &mut RuleSchedule,
    sealing_epoch: EpochId,
    settled_fees: Amount,
    supply: SupplyBeforeSeal,
    seal_time_unix: u64,
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
    verified: &VerifiedSeal,
    reserves: &SealReserves,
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
    last_seal_shares: &mut Vec<(ComputeShare, PublicKey, PublicKey)>,
    epoch_started_at: &mut Instant,
    has_mined_current_epoch: &mut bool,
) -> io::Result<()> {
    // What the seal leads to, exactly as the validators computed it before voting: its id
    // commits to the next committee, the next seed and the Endurance Pool.
    let SealOutcome {
        settlement,
        next_committee,
        next_epoch_seed,
        endurance_after,
    } = seal_outcome(
        rules,
        sealing_epoch,
        active_epoch_seed,
        settled_fees,
        supply,
        verified,
        *endurance_pool,
    );
    // The money rules (`docs/UPGRADES.md` §12): a settlement that would mint more than its
    // epoch's emission, mint twice for one epoch or, on Mainnet, take supply above the
    // schedule stops the node before anything is written.
    xcr_kernel::money::check_settlement_mint(
        rules.network(),
        xcr_kernel::money::IssuedBefore {
            issued_bits: ledger.circulating_supply.bits() as u128
                + ledger.total_burned.bits() as u128,
            latest_epoch: ledger.latest_epoch,
        },
        sealing_epoch,
        settlement.minted_emission,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    *endurance_pool = endurance_after;
    let reward_pks = &verified.reward_pks;
    *unsettled_fee_bits = unsettled_fee_bits.saturating_sub(settled_fees.bits() as i64);

    let mut batch_records = Vec::with_capacity(1 + settlement.payouts.len());
    let payouts_vec: Vec<(Address, Amount)> = settlement
        .payouts
        .iter()
        .map(|&(a, amt, _)| (a, amt))
        .collect();
    // Without a supply floor every fee's burn was taken when the ledger charged it, and
    // `settled_fees` is what the fees left unburned: the payouts and the Endurance Pool receive
    // it in full and nothing more burns. With one, the seal takes the burn here, unless supply
    // was below the floor (`seal_outcome`).
    batch_records.push(WalRecord::RecordEpochSettlement {
        epoch: sealing_epoch,
        minted_emission: settlement.minted_emission,
        worker_fees: settlement.worker_fee_pool,
        burned_fees: settlement.burned_fees,
        payouts: payouts_vec,
    });
    // On a network that records the release handover, the seal's compute and fees go into the
    // ledger, which retires the release keys once the Phase 2 thresholds are met
    // (`xcr_state::release_handover`).
    if rules.rules_at(sealing_epoch).records_release_handover {
        batch_records.push(WalRecord::RecordSealCompute {
            epoch: sealing_epoch,
            settled_fees,
            authors: seal_compute_by_author(sealed_shares),
        });
    }

    // Auto-credit each miner's reward pocket. Two miners may name one reward key; both
    // payouts land in that pocket. Each credit builds on the last, and a credit that does
    // not fit rejects the seal, so one upsert cannot replace another and drop its coins.
    batch_records.extend(reward_upserts(ledger, &settlement.payouts, reward_pks)?);
    // The signalling tally is part of the same batch as the seal it counts, and only once a
    // window has begun (`docs/UPGRADES.md` §9). A release with no signalled deployment writes
    // nothing here, so its state root is unchanged.
    xcr_kernel::seal::record_seal_signals(rules, sealing_epoch, sealed_shares);
    if let Some(record) = signal_tally_record(rules, ledger) {
        batch_records.push(record);
    }
    ledger.append_batch(batch_records)?;
    *last_seal_shares = sealed_shares.to_vec();
    if let Some(dir) = data_dir {
        save_last_seal_shares(dir, sealing_epoch, seal_time_unix, sealed_shares);
    }

    let next_epoch = EpochId(sealing_epoch.0 + 1);
    let reserved: BTreeSet<Address> = reserves.pockets.iter().map(|(pocket, _)| *pocket).collect();
    crate::vault_and_legacy::advance_legacy_policies_at_epoch(
        &rules.network().chain_domain(),
        rules.rules_at(sealing_epoch),
        ledger,
        stealth_announcements,
        data_dir,
        next_epoch,
        &reserved,
    )?;
    crate::exchange_and_polls::release_abandoned_handles_at_epoch(
        rules.rules_at(sealing_epoch),
        ledger,
        next_epoch.0,
        seal_time_unix,
    )?;
    ledger.flush_wal()?;

    *committee = Some(next_committee);
    *active_epoch = next_epoch;
    *active_epoch_seed = next_epoch_seed;
    *share_dag =
        new_share_dag_with_history(rules, *active_epoch, *active_epoch_seed, last_seal_shares);
    share_meta.clear();
    PONC_LOCAL_EPOCH_WEIGHT.store(0, Ordering::Relaxed);
    *epoch_started_at = Instant::now();
    *has_mined_current_epoch = false;
    Ok(())
}

/// One pocket upsert per reward address, with every payout to that address added.
///
/// Two authors may name the same reward key. The upserts are built before the batch is
/// applied, so each one has to carry the balance after every earlier payout to that
/// pocket. A credit that would overflow the balance rejects the seal.
pub(super) fn reward_upserts(
    ledger: &PersistentLedger,
    payouts: &[(Address, Amount, u64)],
    reward_pks: &BTreeMap<Address, PublicKey>,
) -> io::Result<Vec<WalRecord>> {
    let mut credited: BTreeMap<Address, (PublicKey, xcr_types::PocketState)> = BTreeMap::new();
    for &(validator_addr, reward_amt, _) in payouts {
        if reward_amt.is_zero() {
            continue;
        }
        let Some(&rew_pk) = reward_pks.get(&validator_addr) else {
            continue;
        };
        let rew_addr = rew_pk.to_address();
        // The reward address is the hash of the reward key, but an account that changed
        // its key answers to its key record's key: crediting never puts the first key back
        // (`docs/KEY_ROTATION_PLAN.md` §4, problem 6).
        let active_key = ledger
            .key_records
            .get(&rew_addr)
            .map_or(rew_pk, |record| record.active_pubkey);
        let entry = credited.entry(rew_addr).or_insert_with(|| {
            let state = ledger.pockets.get(&rew_addr).map_or_else(
                || xcr_types::PocketState::new(Amount::ZERO, xcr_types::DEFAULT_POCKET_DAILY_LIMIT),
                |sp| sp.state.clone(),
            );
            (active_key, state)
        });
        entry.1.credit(reward_amt).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "a reward does not fit in its pocket",
            )
        })?;
    }
    Ok(credited
        .into_iter()
        .map(|(address, (public_key, state))| WalRecord::UpsertPocket {
            address,
            public_key,
            state,
        })
        .collect())
}

/// The tally record this seal should append, if the tally changed and a signalling window has
/// begun. `None` leaves the ledger, and so the state root, as it was.
pub(super) fn signal_tally_record(
    rules: &RuleSchedule,
    ledger: &PersistentLedger,
) -> Option<WalRecord> {
    if !rules.has_signalled_deployment() {
        return None;
    }
    let (last, rows) = rules.signal_tally_snapshot();
    let next = xcr_storage::SignalTallyState {
        last_epoch: last,
        rows: rows
            .iter()
            .map(|row| {
                (
                    row.version,
                    row.yes_weight,
                    row.total_weight,
                    row.locked_at.map(|epoch| epoch.0),
                    row.failed_bps,
                )
            })
            .collect(),
    };
    (next != ledger.signal_tally && !next.is_empty()).then(|| next.to_record())
}

/// Copies the tally the ledger restored from its log into the rule schedule, so a restart or a
/// catch-up counts the same compute the seals already counted.
pub(super) fn install_persisted_signal_tally(rules: &mut RuleSchedule, ledger: &PersistentLedger) {
    let rows: Vec<xcr_consensus::SignalTallyRow> = ledger
        .signal_tally
        .rows
        .iter()
        .map(|&(version, yes_weight, total_weight, locked, failed_bps)| {
            xcr_consensus::SignalTallyRow {
                version,
                yes_weight,
                total_weight,
                locked_at: locked.map(EpochId),
                failed_bps,
            }
        })
        .collect();
    rules.install_signal_tally(ledger.signal_tally.last_epoch, &rows);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keypair(seed: &[u8; 32]) -> xcr_crypto::Keypair {
        xcr_contracts::keys::pocket_keypair(seed)
    }

    /// Two miners paid to one reward address both keep their coins. A second upsert used
    /// to be built from the balance before either credit, so applying it dropped the first.
    #[test]
    fn two_rewards_to_one_pocket_both_credit() {
        let dir = std::env::temp_dir().join(format!("xcr_reward_upsert_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
        let reward = keypair(&[7; 32]);
        let reward_pk = reward.public_key();
        let mut reward_pks = BTreeMap::new();
        reward_pks.insert(Address::from_bytes([1; 32]), reward_pk);
        reward_pks.insert(Address::from_bytes([2; 32]), reward_pk);
        let payouts = vec![
            (Address::from_bytes([1; 32]), Amount::from_bits(40), 1),
            (Address::from_bytes([2; 32]), Amount::from_bits(15), 1),
        ];
        let records = reward_upserts(&ledger, &payouts, &reward_pks).unwrap();
        assert_eq!(records.len(), 1, "one pocket was written twice");
        match &records[0] {
            WalRecord::UpsertPocket { address, state, .. } => {
                assert_eq!(*address, reward_pk.to_address());
                assert_eq!(state.balance, Amount::from_bits(55));
            }
            _ => panic!("expected a pocket upsert"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
