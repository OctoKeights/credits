//! Every decision the kernel makes, on fixed inputs, before a node release is signed.
//!
//! A kernel change ships only inside a keyed node binary, so this runs in that binary. Each
//! public function is called, and each of its branches, at the boundary where the decision
//! flips. The money schedule is checked for every epoch of the first two years and at every
//! later halving boundary, including the last one. It does not try every integer.

use std::collections::{BTreeMap, BTreeSet};

use xcr_consensus::{NetworkProfile, QuorumCommittee, QuorumMember, RuleSchedule};
use xcr_crypto::{Keypair, PublicKey, SignatureScheme};
use xcr_ponc::{
    ComputeShare, DEFAULT_TARGET_EPOCH_SHARES, DIFFICULTY_Q8_ONE_BIT, EpochShareDag, WorkProof,
};
use xcr_types::{Address, Amount, EpochId, Hash32, SecurityEndurancePool};
use xcr_wire::p2p::{MAX_EPOCH_SEAL_SHARES, MAX_SEAL_SHARES_WIRE_BYTES, SealReserves};

use crate::constitution::{
    ConstitutionViolation, FIXED_ENTRY_NOTICE_EPOCHS, check_successor_report, first_new_rule_epoch,
    money_report,
};
use crate::epoch::{
    derive_epoch_difficulty_q8, derive_epoch_seed, new_share_dag, new_share_dag_with_history,
    own_share_reward, share_reward_key_allowed, take_peer_share,
};
use crate::money::{
    HALVING_EPOCHS, IssuedBefore, MoneyRuleBroken, check_issued_within_schedule,
    check_restated_issuance, check_settlement_mint, epoch_emission, issuance_cap,
};
use crate::seal::{
    SEAL_TIME_CAP_EPOCHS, SEAL_TIME_MAX_AHEAD_SECS, SEAL_TIME_MAX_BEHIND_SECS, SealRejected,
    SealToJudge, SupplyBeforeSeal, ValidatorView, Verdict, committee_root, covers_known_work,
    judge_seal, proposed_seal_time, record_seal_signals, seal_body_digest, seal_header,
    seal_header_id, seal_outcome, seal_time_cap_secs, seal_time_floor_secs, verify_seal_shares,
};
use crate::seal_chain::{
    ChainTip, backs_rival_genesis, check_seal_chain, checkpoint_interval, is_checkpoint,
};
use crate::seal_shares::{
    AuthorShares, author_shares, choose_authors, considered_before, dag_shares,
    omission_is_justified, select_seal_shares, shares_with_parents_present,
};

/// The kernel's pre-sign report. `Err` when a decision came out the wrong way.
pub fn release_probe() -> Result<Vec<String>, String> {
    let money = money_lines()?;
    let epoch = epoch_lines()?;
    let shares = share_lines()?;
    let seal = seal_lines()?;
    let chain = chain_lines()?;
    let constitution = constitution_lines()?;
    let mut lines = vec![format!(
        "component xcr-kernel money_epochs={} seal_chain_cases=11",
        money.0
    )];
    lines.push(money.1);
    lines.push(epoch);
    lines.push(shares);
    lines.push(seal);
    lines.push(chain);
    lines.push(constitution);
    Ok(lines)
}

fn fail<T>(what: &str) -> Result<T, String> {
    Err(what.to_owned())
}

fn money_lines() -> Result<(u64, String), String> {
    let mut prev = issuance_cap(EpochId(0));
    if prev != u128::from(epoch_emission(EpochId(0)).bits()) {
        return Err("kernel.money the cap of epoch 0 is not its emission".to_owned());
    }
    let last = 2 * HALVING_EPOCHS;
    for epoch in 1..=last {
        let cap = issuance_cap(EpochId(epoch));
        let step = cap
            .checked_sub(prev)
            .ok_or_else(|| format!("kernel.money the cap went backwards at epoch {epoch}"))?;
        if step != u128::from(epoch_emission(EpochId(epoch)).bits()) {
            return Err(format!(
                "kernel.money the cap's step is not the emission at epoch {epoch}"
            ));
        }
        prev = cap;
    }
    for k in 0..64u64 {
        let start = k * HALVING_EPOCHS;
        if start == 0 {
            continue;
        }
        let cap = issuance_cap(EpochId(start));
        let before = issuance_cap(EpochId(start - 1));
        if cap - before != u128::from(epoch_emission(EpochId(start)).bits()) {
            return Err(format!(
                "kernel.money the cap's step is not the emission at halving {k}"
            ));
        }
    }
    let far = EpochId(u64::MAX);
    let almost = EpochId(u64::MAX - 1);
    if issuance_cap(far) - issuance_cap(almost) != u128::from(epoch_emission(far).bits()) {
        return Err("kernel.money the cap's last step is not the tail emission".to_owned());
    }
    if issuance_cap(far) <= issuance_cap(EpochId(u64::MAX / 2)) {
        return Err("kernel.money the far cap did not grow".to_owned());
    }

    let empty = IssuedBefore::default();
    if !empty.is_empty()
        || (IssuedBefore {
            issued_bits: 1,
            latest_epoch: EpochId(0),
        })
        .is_empty()
        || (IssuedBefore {
            issued_bits: 0,
            latest_epoch: EpochId(1),
        })
        .is_empty()
    {
        return Err("kernel.money emptiness has the wrong cases".to_owned());
    }

    let epoch = EpochId(5);
    let emission = epoch_emission(epoch);
    let settled = IssuedBefore {
        issued_bits: issuance_cap(EpochId(4)),
        latest_epoch: EpochId(4),
    };
    let again = IssuedBefore {
        issued_bits: issuance_cap(epoch),
        latest_epoch: epoch,
    };
    let overfull = IssuedBefore {
        issued_bits: issuance_cap(EpochId(4)) + 1,
        latest_epoch: EpochId(4),
    };
    for network in [
        NetworkProfile::Mainnet,
        NetworkProfile::TestnetBeta,
        NetworkProfile::LocalDevnet,
    ] {
        same(
            check_settlement_mint(network, empty, EpochId(0), Amount::ZERO),
            Ok(()),
            "a zero mint",
        )?;
        same(
            check_settlement_mint(network, again, epoch, Amount::ZERO),
            Ok(()),
            "a zero mint of an epoch already settled",
        )?;
        same(
            check_settlement_mint(network, settled, epoch, emission),
            Ok(()),
            "the exact emission",
        )?;
        same(
            check_settlement_mint(network, empty, EpochId(0), epoch_emission(EpochId(0))),
            Ok(()),
            "the first epoch",
        )?;
        kind(
            check_settlement_mint(
                network,
                settled,
                epoch,
                emission.saturating_add(Amount::from_bits(1)),
            ),
            "more than emission",
            |e| matches!(e, MoneyRuleBroken::MintsMoreThanEmission { .. }),
        )?;
        kind(
            check_settlement_mint(network, again, epoch, emission),
            "minting twice",
            |e| matches!(e, MoneyRuleBroken::MintsTwice { .. }),
        )?;
        kind(
            check_settlement_mint(network, again, EpochId(3), Amount::from_bits(1)),
            "minting for an earlier epoch",
            |e| matches!(e, MoneyRuleBroken::MintsTwice { .. }),
        )?;
    }
    kind(
        check_settlement_mint(NetworkProfile::Mainnet, overfull, epoch, emission),
        "mainnet above the schedule",
        |e| matches!(e, MoneyRuleBroken::AboveSchedule { .. }),
    )?;
    same(
        check_settlement_mint(NetworkProfile::TestnetBeta, overfull, epoch, emission),
        Ok(()),
        "a practice network above the mainnet schedule",
    )?;
    same(
        check_settlement_mint(NetworkProfile::LocalDevnet, overfull, epoch, emission),
        Ok(()),
        "a development network above the mainnet schedule",
    )?;

    let all = Amount::from_bits(
        u64::try_from(issuance_cap(epoch))
            .map_err(|_| "kernel.money an early cap does not fit an amount".to_owned())?,
    );
    let more = all.saturating_add(Amount::from_bits(1));
    for network in [
        NetworkProfile::Mainnet,
        NetworkProfile::TestnetBeta,
        NetworkProfile::LocalDevnet,
    ] {
        same(
            check_restated_issuance(network, epoch, all),
            Ok(()),
            "a restatement at the cap",
        )?;
        same(
            check_issued_within_schedule(network, issuance_cap(epoch), epoch),
            Ok(()),
            "issued exactly at the cap",
        )?;
    }
    kind(
        check_restated_issuance(NetworkProfile::Mainnet, epoch, more),
        "a mainnet restatement over the cap",
        |e| matches!(e, MoneyRuleBroken::AboveSchedule { .. }),
    )?;
    same(
        check_restated_issuance(NetworkProfile::LocalDevnet, epoch, more),
        Ok(()),
        "a development restatement over the cap",
    )?;
    kind(
        check_issued_within_schedule(NetworkProfile::Mainnet, issuance_cap(epoch) + 1, epoch),
        "mainnet one bit over the cap",
        |e| matches!(e, MoneyRuleBroken::AboveSchedule { .. }),
    )?;
    same(
        check_issued_within_schedule(NetworkProfile::TestnetBeta, issuance_cap(epoch) + 1, epoch),
        Ok(()),
        "a practice network one bit over the cap",
    )?;

    Ok((
        last + 1,
        "kernel.money cap_matches_emission empty_and_issued zero_mint_ok exact_ok over_emission_refused twice_refused mainnet_schedule_refused other_networks_ok restated_ok".to_owned(),
    ))
}

fn same<T: PartialEq + std::fmt::Debug>(got: T, want: T, what: &str) -> Result<(), String> {
    if got == want {
        Ok(())
    } else {
        Err(format!("kernel.money {what}: {got:?}"))
    }
}

fn kind(
    got: Result<(), MoneyRuleBroken>,
    what: &str,
    pred: impl Fn(&MoneyRuleBroken) -> bool,
) -> Result<(), String> {
    match got {
        Err(broken) if pred(&broken) => Ok(()),
        other => Err(format!("kernel.money {what}: {other:?}")),
    }
}

fn epoch_lines() -> Result<String, String> {
    let mainnet = NetworkProfile::Mainnet;
    let devnet = NetworkProfile::LocalDevnet;
    let root_a = Hash32([0x11; 32]);
    let root_b = Hash32([0x22; 32]);
    let epoch0_a = derive_epoch_seed(mainnet, EpochId(0), &root_a);
    let epoch0_b = derive_epoch_seed(mainnet, EpochId(0), &root_b);
    if epoch0_a != epoch0_b || epoch0_a == Hash32::ZERO {
        return fail("kernel.epoch the genesis seed followed the previous root");
    }
    if derive_epoch_seed(devnet, EpochId(0), &root_a) == epoch0_a {
        return fail("kernel.epoch two networks share a genesis seed");
    }
    let next_a = derive_epoch_seed(mainnet, EpochId(1), &root_a);
    let next_b = derive_epoch_seed(mainnet, EpochId(1), &root_b);
    if next_a == next_b || next_a == epoch0_a {
        return fail("kernel.epoch a later seed ignored its inputs");
    }

    let rules = RuleSchedule::for_network(devnet);
    let bound = *rules.rules_at(EpochId(0));
    let mut unbound = bound;
    unbound.reward_bound_shares = false;
    let reward_key = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x41; 32]);
    let author_key = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x42; 32]);
    if own_share_reward(&bound, &reward_key.public_key()) != Some(reward_key.address())
        || own_share_reward(&unbound, &reward_key.public_key()).is_some()
    {
        return fail("kernel.epoch a reward address was chosen on the wrong rule");
    }
    let mut share = blank_share(author_key.address(), 1, vec![], cpu_work(0));
    if !share_reward_key_allowed(
        &bound,
        &share,
        &author_key.public_key(),
        &author_key.public_key(),
    ) || share_reward_key_allowed(
        &bound,
        &share,
        &author_key.public_key(),
        &reward_key.public_key(),
    ) {
        return fail("kernel.epoch an unbound share paid the wrong key");
    }
    share.reward = Some(reward_key.address());
    if !share_reward_key_allowed(
        &bound,
        &share,
        &author_key.public_key(),
        &reward_key.public_key(),
    ) || share_reward_key_allowed(
        &bound,
        &share,
        &author_key.public_key(),
        &author_key.public_key(),
    ) || share_reward_key_allowed(
        &unbound,
        &share,
        &author_key.public_key(),
        &reward_key.public_key(),
    ) || !share_reward_key_allowed(
        &unbound,
        &blank_share(author_key.address(), 1, vec![], cpu_work(0)),
        &author_key.public_key(),
        &reward_key.public_key(),
    ) {
        return fail("kernel.epoch a reward-bound share paid the wrong key");
    }

    let seed = Hash32([0x31; 32]);
    let mined = ComputeShare::mine_cpu_share(
        EpochId(0),
        &seed,
        author_key.address(),
        None,
        vec![],
        0,
        bound.min_cpu_zero_bits,
        &bound.ponc_vm,
    );
    let mut dag = new_share_dag(&rules, EpochId(0), seed);
    let mut meta = BTreeMap::new();
    let wrong_epoch = {
        let mut share = mined.clone();
        share.epoch = EpochId(1);
        share
    };
    if take_peer_share(
        &rules,
        EpochId(0),
        &mut dag,
        &mut meta,
        &wrong_epoch,
        author_key.public_key(),
        author_key.public_key(),
    ) || take_peer_share(
        &rules,
        EpochId(0),
        &mut dag,
        &mut meta,
        &mined,
        reward_key.public_key(),
        author_key.public_key(),
    ) {
        return fail("kernel.epoch a share for the wrong epoch or author was taken");
    }
    let mut redirected = mined.clone();
    redirected.reward = Some(reward_key.address());
    if take_peer_share(
        &rules,
        EpochId(0),
        &mut dag,
        &mut meta,
        &redirected,
        author_key.public_key(),
        author_key.public_key(),
    ) {
        return fail("kernel.epoch a share was paid to a key its miner did not choose");
    }
    meta.insert(
        mined.author,
        (reward_key.public_key(), reward_key.public_key()),
    );
    if take_peer_share(
        &rules,
        EpochId(0),
        &mut dag,
        &mut meta,
        &mined,
        author_key.public_key(),
        author_key.public_key(),
    ) {
        return fail("kernel.epoch a share changed the keys already stored for its author");
    }
    meta.clear();
    let fake = blank_share(author_key.address(), 3, vec![], cpu_work(1));
    if take_peer_share(
        &rules,
        EpochId(0),
        &mut dag,
        &mut meta,
        &fake,
        author_key.public_key(),
        author_key.public_key(),
    ) || !take_peer_share(
        &rules,
        EpochId(0),
        &mut dag,
        &mut meta,
        &mined,
        author_key.public_key(),
        author_key.public_key(),
    ) || take_peer_share(
        &rules,
        EpochId(0),
        &mut dag,
        &mut meta,
        &mined,
        author_key.public_key(),
        author_key.public_key(),
    ) {
        return fail("kernel.epoch a share was taken or refused against its work");
    }
    if meta.get(&mined.author) != Some(&(author_key.public_key(), author_key.public_key())) {
        return fail("kernel.epoch a taken share left no keys");
    }
    let mut again = new_share_dag_with_history(&rules, EpochId(0), seed, &[]);
    if again.upsert_best_cpu_share(mined.clone()).is_err() {
        return fail("kernel.epoch a history-free dag refused a share the plain dag took");
    }

    let floor_rules = {
        let mut rules = bound;
        rules.dynamic_ponc_difficulty = false;
        rules
    };
    let raised_rules = {
        let mut rules = bound;
        rules.dynamic_ponc_difficulty = true;
        rules
    };
    let pk = author_key.public_key();
    let many_cpu: Vec<_> = (0..=DEFAULT_TARGET_EPOCH_SHARES)
        .map(|i| {
            (
                blank_share(
                    author_key.address(),
                    (i as u8).wrapping_add(1),
                    vec![],
                    cpu_work(i as u64),
                ),
                pk,
                pk,
            )
        })
        .collect();
    let many_other: Vec<_> = (0..=DEFAULT_TARGET_EPOCH_SHARES)
        .map(|i| {
            (
                blank_share(
                    author_key.address(),
                    (i as u8).wrapping_add(1),
                    vec![],
                    WorkProof::EdgeRelay {
                        relayed_packets: i as u32,
                        receipt_root: Hash32::ZERO,
                    },
                ),
                pk,
                pk,
            )
        })
        .collect();
    let floor = bound
        .min_cpu_zero_bits
        .saturating_mul(DIFFICULTY_Q8_ONE_BIT);
    let cutoff = 256 * DIFFICULTY_Q8_ONE_BIT;
    let raised = floor.saturating_add(cutoff.saturating_sub(floor) / 2);
    if derive_epoch_difficulty_q8(&floor_rules, &many_cpu) != floor
        || derive_epoch_difficulty_q8(&raised_rules, &many_cpu[..1]) != floor
        || derive_epoch_difficulty_q8(&raised_rules, &many_other) != floor
        || derive_epoch_difficulty_q8(&raised_rules, &many_cpu) != raised
    {
        return fail("kernel.epoch difficulty did not stay on the floor or rise from cpu work");
    }
    Ok(format!(
        "kernel.epoch seed_fixed_then_follows reward_four_ways share_refused_then_taken difficulty_floor={floor} difficulty_raised={raised}"
    ))
}

fn share_lines() -> Result<String, String> {
    let heavy = Address::from_bytes([0x01; 32]);
    let light = Address::from_bytes([0x02; 32]);
    if !considered_before((10, &heavy), (5, &light))
        || considered_before((5, &light), (10, &heavy))
        || !considered_before((5, &heavy), (5, &light))
        || considered_before((5, &light), (5, &heavy))
    {
        return fail(
            "kernel.shares authors were ordered by something other than work, then address",
        );
    }
    let pk =
        Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x43; 32]).public_key();
    let one = vec![(blank_share(heavy, 1, vec![], cpu_work(0)), pk, pk)];
    let counted = author_shares(&one, |_| 7);
    let got = counted
        .get(&heavy)
        .ok_or("kernel.shares an author was dropped")?;
    if got.weight != 7 || got.count != 1 || got.bytes == 0 {
        return fail("kernel.shares an author's weight or size was wrong");
    }

    let mut room = BTreeMap::new();
    room.insert(
        heavy,
        AuthorShares {
            weight: 10,
            count: 1,
            bytes: 10,
        },
    );
    room.insert(
        light,
        AuthorShares {
            weight: 5,
            count: 1,
            bytes: 10,
        },
    );
    if choose_authors(&room) != BTreeSet::from([heavy, light]) {
        return fail("kernel.shares a seal that had room left an author out");
    }
    room.get_mut(&heavy).unwrap().count = MAX_EPOCH_SEAL_SHARES + 1;
    if choose_authors(&room) != BTreeSet::from([light]) {
        return fail("kernel.shares an author over the share cap was still taken");
    }
    room.get_mut(&heavy).unwrap().count = 1;
    room.get_mut(&heavy).unwrap().bytes = MAX_SEAL_SHARES_WIRE_BYTES + 1;
    if choose_authors(&room) != BTreeSet::from([light]) {
        return fail("kernel.shares an author over the byte cap was still taken");
    }

    let mut included = BTreeMap::new();
    included.insert(
        heavy,
        AuthorShares {
            weight: 10,
            count: 1,
            bytes: 10,
        },
    );
    let omitted = AuthorShares {
        weight: 1,
        count: 1,
        bytes: 10,
    };
    if omission_is_justified(&included, &light, omitted) {
        return fail("kernel.shares leaving an author out was allowed while the seal had room");
    }
    included.get_mut(&heavy).unwrap().count = MAX_EPOCH_SEAL_SHARES;
    if !omission_is_justified(&included, &light, omitted) {
        return fail("kernel.shares leaving an author out was refused when the seal was full");
    }

    let parent = blank_share(heavy, 0x10, vec![], cpu_work(0));
    let child = blank_share(light, 0x11, vec![parent.id], cpu_work(1));
    let orphan = blank_share(light, 0x12, vec![Hash32([0xee; 32])], cpu_work(2));
    let grandchild = blank_share(heavy, 0x13, vec![orphan.id], cpu_work(3));
    let kept = shares_with_parents_present(vec![
        (child.clone(), pk, pk),
        (parent.clone(), pk, pk),
        (orphan, pk, pk),
        (grandchild, pk, pk),
    ]);
    let ids: BTreeSet<_> = kept.iter().map(|(share, _, _)| share.id).collect();
    if ids != BTreeSet::from([parent.id, child.id]) {
        return fail("kernel.shares a share survived without its parent");
    }

    let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let seed = Hash32([0x44; 32]);
    let key = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x45; 32]);
    let mined = ComputeShare::mine_cpu_share(
        EpochId(0),
        &seed,
        key.address(),
        None,
        vec![],
        0,
        rules.rules_at(EpochId(0)).min_cpu_zero_bits,
        &rules.rules_at(EpochId(0)).ponc_vm,
    );
    let mut dag = new_share_dag(&rules, EpochId(0), seed);
    if dag.upsert_best_cpu_share(mined.clone()).is_err() {
        return fail("kernel.shares a mined share was refused");
    }
    let mut meta = BTreeMap::new();
    if !dag_shares(&dag, &meta).is_empty() {
        return fail("kernel.shares a share with no keys was sealed");
    }
    meta.insert(key.address(), (key.public_key(), key.public_key()));
    if dag_shares(&dag, &meta).len() != 1 || select_seal_shares(&dag, &meta).len() != 1 {
        return fail("kernel.shares a share with its keys was left out of the seal");
    }
    Ok("kernel.shares order_by_work_then_address caps_leave_the_rest_out orphan_dropped keys_required".to_owned())
}

fn seal_lines() -> Result<String, String> {
    if seal_time_floor_secs(1_000) != 1 || seal_time_floor_secs(999) != 0 {
        return fail("kernel.seal the time floor was not one second, or zero for a short epoch");
    }
    if seal_time_cap_secs(1_000) != SEAL_TIME_CAP_EPOCHS
        || seal_time_cap_secs(500) != 2
        || seal_time_cap_secs(0) != 0
    {
        return fail("kernel.seal the time cap was not three epoch lengths");
    }
    if proposed_seal_time(50, 80, None) != 80
        || proposed_seal_time(90, 80, None) != 90
        || proposed_seal_time(40, 0, Some(1_000)) != 40
        || proposed_seal_time(0, 100, Some(1_000)) != 101
        || proposed_seal_time(u64::MAX, 100, Some(1_000)) != 103
        || proposed_seal_time(102, 100, Some(1_000)) != 102
        || proposed_seal_time(0, 100, Some(500)) != 100
        || proposed_seal_time(u64::MAX, 100, Some(500)) != 102
    {
        return fail("kernel.seal a proposed time left its floor or its cap");
    }

    let devnet = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let mainnet = RuleSchedule::for_network(NetworkProfile::Mainnet);
    let seed = Hash32([0x51; 32]);
    let key = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x52; 32]);
    let other = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x53; 32]);
    let rules0 = *devnet.rules_at(EpochId(0));
    let mined = ComputeShare::mine_cpu_share(
        EpochId(0),
        &seed,
        key.address(),
        None,
        vec![],
        0,
        rules0.min_cpu_zero_bits,
        &rules0.ponc_vm,
    );
    let child_key = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x54; 32]);
    let child = ComputeShare::mine_cpu_share(
        EpochId(0),
        &seed,
        child_key.address(),
        None,
        vec![mined.id],
        0,
        rules0.min_cpu_zero_bits,
        &rules0.ponc_vm,
    );
    let pk = key.public_key();
    let child_pk = child_key.public_key();
    let verified = verify_seal_shares(
        &devnet,
        EpochId(0),
        &seed,
        &[],
        &[(child.clone(), child_pk, child_pk), (mined.clone(), pk, pk)],
    )
    .map_err(|e| format!("kernel.seal honest shares were refused: {e}"))?;
    if verified.voting_author_count() != 2 {
        return fail("kernel.seal two authors were not both counted");
    }
    refused(
        verify_seal_shares(
            &devnet,
            EpochId(0),
            &seed,
            &[],
            &[
                (blank_share(key.address(), 1, vec![], cpu_work(0)), pk, pk),
                (
                    blank_share(key.address(), 2, vec![], cpu_work(1)),
                    pk,
                    other.public_key(),
                ),
            ],
        ),
        "a seal names two reward keys for one share author",
    )?;
    refused(
        verify_seal_shares(
            &devnet,
            EpochId(0),
            &seed,
            &[],
            &[(
                blank_share(
                    key.address(),
                    1,
                    vec![],
                    WorkProof::EarnOnlyCpu {
                        nonce: 0,
                        digest: Hash32::ZERO,
                    },
                ),
                pk,
                pk,
            )],
        ),
        "a seal carries earn-only work, which no network accepts",
    )?;
    let too_many: Vec<_> = (0..3)
        .map(|i| {
            (
                blank_share(key.address(), i + 1, vec![], cpu_work(i as u64)),
                pk,
                pk,
            )
        })
        .collect();
    refused(
        verify_seal_shares(&devnet, EpochId(0), &seed, &[], &too_many),
        "a seal credits an author with more shares than a node keeps for it",
    )?;
    let mut wrong_epoch = mined.clone();
    wrong_epoch.epoch = EpochId(4);
    refused(
        verify_seal_shares(&devnet, EpochId(0), &seed, &[], &[(wrong_epoch, pk, pk)]),
        "invalid share author or epoch in a seal",
    )?;
    refused(
        verify_seal_shares(
            &devnet,
            EpochId(0),
            &seed,
            &[],
            &[(mined.clone(), other.public_key(), pk)],
        ),
        "invalid share author or epoch in a seal",
    )?;
    let mut redirected = mined.clone();
    redirected.reward = Some(other.address());
    refused(
        verify_seal_shares(&devnet, EpochId(0), &seed, &[], &[(redirected, pk, pk)]),
        "a share in a seal pays a reward key its miner didn't choose",
    )?;
    refused(
        verify_seal_shares(
            &devnet,
            EpochId(0),
            &seed,
            &[],
            &[(
                blank_share(key.address(), 1, vec![Hash32([0xee; 32])], cpu_work(0)),
                pk,
                pk,
            )],
        ),
        "a seal contains an unresolvable Share-DAG parent",
    )?;
    refused(
        verify_seal_shares(
            &devnet,
            EpochId(0),
            &seed,
            &[],
            &[(blank_share(key.address(), 1, vec![], cpu_work(9)), pk, pk)],
        ),
        "a seal's PoNC proof is invalid",
    )?;
    let empty = verify_seal_shares(&devnet, EpochId(0), &seed, &[], &[])
        .map_err(|e| format!("kernel.seal an empty seal was refused before judgement: {e}"))?;
    if empty.voting_author_count() != 0 {
        return fail("kernel.seal an empty seal named an author");
    }

    let now = 1_000_000u64;
    let authors = BTreeMap::new();
    let meta = BTreeMap::new();
    let dag = new_share_dag(&devnet, EpochId(0), seed);
    let judge = |verified: &crate::seal::VerifiedSeal,
                 time,
                 first,
                 last,
                 cap_ms,
                 fees: Amount,
                 seen: i64,
                 settled: &[(Address, u64)],
                 dag: &EpochShareDag,
                 meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
                 authors: &BTreeMap<Address, AuthorShares>| {
        judge_seal(
            &SealToJudge {
                time_unix: time,
                settled_fees: fees,
                verified,
                authors,
            },
            first,
            &ValidatorView {
                now_unix: now,
                last_seal_time_unix: last,
                seal_time_cap_epoch_ms: cap_ms,
                settled_work: settled,
                dag,
                share_meta: meta,
                unsettled_fee_bits: seen,
            },
        )
    };
    if judge(
        &verified,
        now + SEAL_TIME_MAX_AHEAD_SECS + 1,
        true,
        0,
        None,
        Amount::ZERO,
        0,
        &[],
        &dag,
        &meta,
        &authors,
    ) != Verdict::Invalid
    {
        return fail("kernel.seal a seal dated too far ahead was accepted");
    }
    if judge(
        &verified,
        now - 1,
        true,
        now,
        None,
        Amount::ZERO,
        0,
        &[],
        &dag,
        &meta,
        &authors,
    ) != Verdict::Invalid
    {
        return fail("kernel.seal a seal dated before the previous one was accepted");
    }
    if judge(
        &verified,
        now - SEAL_TIME_MAX_BEHIND_SECS - 1,
        true,
        0,
        None,
        Amount::ZERO,
        0,
        &[],
        &dag,
        &meta,
        &authors,
    ) != Verdict::Invalid
        || judge(
            &verified,
            now - SEAL_TIME_MAX_BEHIND_SECS - 1,
            false,
            0,
            None,
            Amount::ZERO,
            0,
            &[],
            &dag,
            &meta,
            &authors,
        ) != Verdict::Valid
    {
        return fail("kernel.seal a late first proposal and its later round disagreed");
    }
    let last = now - 10_000;
    let cap = last + seal_time_cap_secs(60_000);
    let floor = last + seal_time_floor_secs(60_000);
    if judge(
        &verified,
        floor - 1,
        true,
        last,
        Some(60_000),
        Amount::ZERO,
        0,
        &[],
        &dag,
        &meta,
        &authors,
    ) != Verdict::Invalid
        || judge(
            &verified,
            cap + 1,
            true,
            last,
            Some(60_000),
            Amount::ZERO,
            0,
            &[],
            &dag,
            &meta,
            &authors,
        ) != Verdict::Invalid
        || judge(
            &verified,
            cap,
            true,
            last,
            Some(60_000),
            Amount::ZERO,
            0,
            &[],
            &dag,
            &meta,
            &authors,
        ) != Verdict::Valid
    {
        return fail(
            "kernel.seal a seal outside the time cap, or one catching up, was judged wrong",
        );
    }
    if judge(
        &empty,
        now,
        true,
        0,
        None,
        Amount::ZERO,
        0,
        &[],
        &dag,
        &meta,
        &authors,
    ) != Verdict::Invalid
    {
        return fail("kernel.seal a seal with no authors was accepted");
    }
    if judge(
        &verified,
        now,
        true,
        0,
        None,
        Amount::from_bits(1),
        0,
        &[],
        &dag,
        &meta,
        &authors,
    ) != Verdict::AwaitingFees
        || judge(
            &verified,
            now,
            true,
            0,
            None,
            Amount::from_bits(1),
            1,
            &[],
            &dag,
            &meta,
            &authors,
        ) != Verdict::Valid
    {
        return fail("kernel.seal fees the node has not seen were settled");
    }

    let mut seen = dag.clone();
    seen.upsert_best_cpu_share(mined.clone())
        .map_err(|e| format!("kernel.seal the validator's dag refused the share: {e:?}"))?;
    let mut seen_meta = BTreeMap::new();
    seen_meta.insert(key.address(), (pk, pk));
    let settled = [(key.address(), u64::MAX)];
    let listed = author_shares(&[(mined.clone(), pk, pk)], |_| 1);
    if covers_known_work(
        &ValidatorView {
            now_unix: now,
            last_seal_time_unix: 0,
            seal_time_cap_epoch_ms: None,
            settled_work: &[(Address::from_bytes([0x99; 32]), 5)],
            dag: &seen,
            share_meta: &seen_meta,
            unsettled_fee_bits: 0,
        },
        &SealToJudge {
            time_unix: now,
            settled_fees: Amount::ZERO,
            verified: &verified,
            authors: &listed,
        },
    ) {
        // An author the validator's own dag does not hold is not this seal's to cover.
    } else {
        return fail("kernel.seal work the validator does not hold blocked a seal");
    }
    if judge(
        &verified,
        now,
        true,
        0,
        None,
        Amount::ZERO,
        0,
        &settled,
        &seen,
        &seen_meta,
        &listed,
    ) != Verdict::Invalid
    {
        return fail("kernel.seal a seal that dropped known work was accepted");
    }
    let zero_settled = [(key.address(), 0u64)];
    if judge(
        &verified,
        now,
        true,
        0,
        None,
        Amount::ZERO,
        0,
        &zero_settled,
        &seen,
        &seen_meta,
        &listed,
    ) != Verdict::Valid
    {
        return fail("kernel.seal work of weight zero was treated as missing");
    }

    if devnet.rules_at(EpochId(0)).supply_floor_bps != 0
        || mainnet.rules_at(EpochId(0)).supply_floor_bps == 0
    {
        return fail("kernel.seal the two fee splits are not both in force");
    }
    let open = verify_seal_shares(&devnet, EpochId(0), &seed, &[], &[])
        .map_err(|e| format!("kernel.seal an empty seal was refused: {e}"))?;
    let unburned = seal_outcome(
        &devnet,
        EpochId(0),
        &seed,
        Amount::ZERO,
        SupplyBeforeSeal::default(),
        &open,
        SecurityEndurancePool::default(),
    );
    let guarded_open = verify_seal_shares(&mainnet, EpochId(0), &seed, &[], &[])
        .map_err(|e| format!("kernel.seal an empty mainnet seal was refused: {e}"))?;
    let guarded = seal_outcome(
        &mainnet,
        EpochId(0),
        &seed,
        Amount::from_bits(10_000),
        SupplyBeforeSeal {
            circulating: Amount::from_bits(1_000),
            burned: Amount::from_bits(1_000),
        },
        &guarded_open,
        SecurityEndurancePool::default(),
    );
    if !unburned.endurance_after.balance.is_zero() || guarded.endurance_after.balance.is_zero() {
        return fail(
            "kernel.seal the supply floor did not redirect the burn, or a quiet seal minted one",
        );
    }
    let supply = SupplyBeforeSeal {
        circulating: Amount::from_bits(100),
        burned: Amount::from_bits(50),
    };
    if supply.floor(0) != Amount::ZERO
        || supply.floor(5_000) != Amount::from_bits(75)
        || supply.floor(10_000) != Amount::from_bits(150)
    {
        return fail("kernel.seal the supply floor was not that fraction of everything issued");
    }

    let mut tally = mainnet.clone();
    let (before_epoch, _) = tally.signal_tally_snapshot();
    let mut signalled = mined.clone();
    signalled.signal_bits = u32::MAX;
    signalled.verified_weight = 1_000;
    record_seal_signals(&mut tally, EpochId(0), &[(signalled, pk, pk)]);
    let (after_epoch, _) = tally.signal_tally_snapshot();
    record_seal_signals(&mut tally, EpochId(0), &[]);
    let (replayed, _) = tally.signal_tally_snapshot();
    if before_epoch.is_some() || after_epoch != Some(EpochId(0)) || replayed != after_epoch {
        return fail("kernel.seal a seal's signals were counted twice or not at all");
    }

    let body = seal_body_digest(&[], &SealReserves::default(), Amount::ZERO, &[]);
    let body_fee = seal_body_digest(&[], &SealReserves::default(), Amount::from_bits(1), &[]);
    if body == body_fee || body == Hash32::ZERO {
        return fail("kernel.seal a seal's contents did not change its body");
    }
    let header = seal_header(
        EpochId(0),
        &seed,
        &Hash32::ZERO,
        now,
        &[],
        &SealReserves::default(),
        Amount::ZERO,
        &[],
        &unburned,
    );
    let chain = NetworkProfile::Mainnet.chain_domain();
    let id = seal_header_id(&chain, &header);
    let mut later = header.clone();
    later.time_unix = now + 1;
    if seal_header_id(&chain, &later) == id {
        return fail("kernel.seal a changed seal kept its id");
    }
    let empty_committee = QuorumCommittee::new(EpochId(1), Vec::new());
    let one_committee = QuorumCommittee::new(
        EpochId(1),
        vec![QuorumMember {
            address: key.address(),
            public_key: pk,
            weight: 1,
            wan_rtt_ms: 0,
        }],
    );
    if committee_root(&empty_committee) == committee_root(&one_committee) {
        return fail("kernel.seal two committees shared a root");
    }
    Ok("kernel.seal time_bounded shares_checked verdicts_both_ways both_fee_splits signals_once body_and_id_change".to_owned())
}

fn refused(
    got: Result<crate::seal::VerifiedSeal, SealRejected>,
    reason: &'static str,
) -> Result<(), String> {
    match got {
        Err(SealRejected(got)) if got == reason => Ok(()),
        Ok(_) => Err(format!(
            "kernel.seal accepted shares that should be: {reason}"
        )),
        Err(SealRejected(got)) => Err(format!("kernel.seal refused with {got}, wanted {reason}")),
    }
}

fn chain_lines() -> Result<String, String> {
    if checkpoint_interval(NetworkProfile::Mainnet) != 1_440
        || checkpoint_interval(NetworkProfile::TestnetBeta) != 1_440
        || checkpoint_interval(NetworkProfile::LocalDevnet) != 8
        || !is_checkpoint(NetworkProfile::Mainnet, EpochId(0))
        || is_checkpoint(NetworkProfile::Mainnet, EpochId(1))
        || !is_checkpoint(NetworkProfile::LocalDevnet, EpochId(8))
    {
        return fail("kernel.seal_chain a checkpoint fell on the wrong epoch");
    }
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let seed = Hash32([0x61; 32]);
    match check_seal_chain(&chain, &rules, 1, &[], &[], &BTreeMap::new()) {
        Err(rejected)
            if rejected.0 == "the chain does not reach the last seal this node trusts" => {}
        other => {
            return Err(format!(
                "kernel.seal_chain an unreachable chain was {other:?}"
            ));
        }
    }
    let tips = check_seal_chain(
        &chain,
        &rules,
        1,
        &[ChainTip::genesis(seed)],
        &[],
        &BTreeMap::new(),
    )
    .map_err(|e| format!("kernel.seal_chain genesis with no seals was refused: {e}"))?;
    if !tips.is_empty()
        || backs_rival_genesis(&chain, &QuorumCommittee::new(EpochId(0), Vec::new()), &[])
    {
        return fail("kernel.seal_chain an empty chain grew a tip or backed a rival");
    }
    crate::seal_chain_tests::run_release_cases()?;
    Ok("kernel.seal_chain checkpoints unreachable_refused empty_ok cases=11".to_owned())
}

fn constitution_lines() -> Result<String, String> {
    let challenge = Hash32([0x52; 32]);
    let own = money_report(&challenge);
    if check_successor_report(&own, &own, NetworkProfile::Mainnet, 0).is_err() {
        return fail("kernel.constitution a node's own report was refused");
    }
    let mut other_challenge = own.clone();
    other_challenge[1] = "challenge 00".to_owned();
    match check_successor_report(&own, &other_challenge, NetworkProfile::Mainnet, 0) {
        Err(ConstitutionViolation::NotAnAnswer) => {}
        other => {
            return Err(format!(
                "kernel.constitution a different challenge was {other:?}"
            ));
        }
    }
    let mut dropped = own.clone();
    let emission = dropped
        .iter()
        .position(|line| line.starts_with("emission "))
        .ok_or("kernel.constitution the report has no emission line")?;
    dropped.remove(emission);
    match check_successor_report(&own, &dropped, NetworkProfile::Mainnet, 0) {
        Err(ConstitutionViolation::Differs { .. }) => {}
        other => return Err(format!("kernel.constitution a dropped line was {other:?}")),
    }
    let mut fewer_rules = own.clone();
    for line in &mut fewer_rules {
        if let Some(rest) = line.strip_prefix("rules mainnet entries=") {
            let count: usize = rest
                .parse()
                .map_err(|_| "kernel.constitution entries is not a number".to_owned())?;
            if count == 0 {
                return fail("kernel.constitution mainnet has no rule entries");
            }
            *line = "rules mainnet entries=0".to_owned();
        }
    }
    match check_successor_report(&own, &fewer_rules, NetworkProfile::Mainnet, 0) {
        Err(ConstitutionViolation::Differs { .. }) => {}
        other => return Err(format!("kernel.constitution fewer rules were {other:?}")),
    }

    let balanced = with_extra(&own, "feesplit extra 4 = 4 1 1 2");
    if check_successor_report(&own, &balanced, NetworkProfile::Mainnet, 0).is_err() {
        return fail("kernel.constitution a fee line that adds up was refused");
    }
    let unbalanced = with_extra(&own, "feesplit extra 4 = 4 1 1 1");
    match check_successor_report(&own, &unbalanced, NetworkProfile::Mainnet, 0) {
        Err(ConstitutionViolation::FeeNotConserved(_)) => {}
        other => {
            return Err(format!(
                "kernel.constitution an unbalanced fee was {other:?}"
            ));
        }
    }
    let short = with_extra(&own, "feesplit extra 4 = 4 1 1");
    match check_successor_report(&own, &short, NetworkProfile::Mainnet, 0) {
        Err(ConstitutionViolation::FeeNotConserved(_)) => {}
        other => {
            return Err(format!(
                "kernel.constitution a short fee line was {other:?}"
            ));
        }
    }
    let malformed = with_extra(&own, "feesplit malformed");
    if check_successor_report(&own, &malformed, NetworkProfile::Mainnet, 0).is_err() {
        return fail("kernel.constitution a fee line with no amounts was treated as a fee");
    }

    let soon = with_rule(
        &own,
        "mainnet",
        &["activation.kind=fixed", "activation.epoch=1439"],
    );
    match check_successor_report(&own, &soon, NetworkProfile::Mainnet, 0) {
        Err(ConstitutionViolation::BadNewEntry { .. }) => {}
        other => {
            return Err(format!(
                "kernel.constitution a fixed entry too soon was {other:?}"
            ));
        }
    }
    let noticed = with_rule(
        &own,
        "mainnet",
        &[
            "activation.kind=fixed",
            &format!("activation.epoch={FIXED_ENTRY_NOTICE_EPOCHS}"),
        ],
    );
    if check_successor_report(&own, &noticed, NetworkProfile::Mainnet, 0).is_err() {
        return fail("kernel.constitution a fixed entry a day out was refused");
    }
    let genesis = with_rule(&own, "mainnet", &["activation.kind=genesis"]);
    match check_successor_report(&own, &genesis, NetworkProfile::Mainnet, 0) {
        Err(ConstitutionViolation::BadNewEntry { .. }) => {}
        other => {
            return Err(format!(
                "kernel.constitution a second genesis was {other:?}"
            ));
        }
    }
    let signalled = with_rule(&own, "mainnet", &["activation.kind=signalled"]);
    if check_successor_report(&own, &signalled, NetworkProfile::Mainnet, 0).is_err() {
        return fail("kernel.constitution a signalled entry was refused");
    }
    let missing = with_rule(&own, "mainnet", &[]);
    match check_successor_report(&own, &missing, NetworkProfile::Mainnet, 0) {
        Err(ConstitutionViolation::BadNewEntry { .. }) => {}
        other => {
            return Err(format!(
                "kernel.constitution an entry with no activation was {other:?}"
            ));
        }
    }
    if first_new_rule_epoch(&own, &own, NetworkProfile::Mainnet).is_some() {
        return fail("kernel.constitution an unchanged report announced a new rule");
    }
    let dated = with_rule(&own, "mainnet", &["activation.epoch=80"]);
    if first_new_rule_epoch(&own, &dated, NetworkProfile::Mainnet) != Some(80) {
        return fail("kernel.constitution a fixed entry's epoch was not the one it named");
    }
    let windowed = with_rule(
        &own,
        "mainnet",
        &[
            "activation.start_epoch=10",
            "activation.window_epochs=20",
            "activation.grace_epochs=30",
        ],
    );
    if first_new_rule_epoch(&own, &windowed, NetworkProfile::Mainnet) != Some(60) {
        return fail("kernel.constitution a signalled entry did not wait out its window and grace");
    }

    let mut restarted = with_rule(&own, "testnet", &["activation.kind=genesis"]);
    for line in &mut restarted {
        if line.starts_with("network_run testnet ") {
            *line = "network_run testnet 999".to_owned();
        }
    }
    if check_successor_report(&own, &restarted, NetworkProfile::TestnetBeta, 0).is_err() {
        return fail("kernel.constitution a restarted practice network was held to the old rules");
    }
    let same_run = with_rule(&own, "testnet", &["activation.kind=genesis"]);
    if check_successor_report(&own, &same_run, NetworkProfile::TestnetBeta, 0).is_ok() {
        return fail("kernel.constitution a practice network that did not restart grew a genesis");
    }
    Ok("kernel.constitution same_ok challenge_refused dropped_refused rules_shrink_refused fees_conserved new_entries restart_skips_rules".to_owned())
}

fn with_extra(own: &[String], line: &str) -> Vec<String> {
    let mut theirs = own.to_vec();
    theirs.push(line.to_owned());
    theirs
}

fn with_rule(own: &[String], network: &str, fields: &[&str]) -> Vec<String> {
    let mut theirs = own.to_vec();
    let prefix = format!("rules {network} entries=");
    let mut index = 0usize;
    for line in &mut theirs {
        if let Some(rest) = line.strip_prefix(&prefix) {
            index = rest.parse().unwrap_or(0);
            *line = format!("{prefix}{}", index + 1);
            break;
        }
    }
    for field in fields {
        theirs.push(format!("rule {network} {index} {field}"));
    }
    theirs
}

fn blank_share(author: Address, id: u8, parents: Vec<Hash32>, work: WorkProof) -> ComputeShare {
    ComputeShare {
        id: Hash32([id; 32]),
        epoch: EpochId(0),
        author,
        parents,
        work,
        verified_weight: 10,
        signal_bits: 0,
        reward: None,
    }
}

fn cpu_work(nonce: u64) -> WorkProof {
    WorkProof::CpuVm {
        nonce,
        digest: Hash32::ZERO,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_release_probe_passes() {
        super::release_probe().unwrap();
    }
}
