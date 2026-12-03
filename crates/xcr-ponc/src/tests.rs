// SPDX-License-Identifier: Apache-2.0

//! Crate-level tests.

use super::*;

use xcr_crypto::domain_hash;
use xcr_crypto::sha256;
use xcr_types::{Address, Amount, EpochId, Hash32};

#[test]
fn solo_laptops_and_zk_server_earn_proportional_pool_free_rewards() {
    let seed = domain_hash("TEST.SEED", &[b"epoch-0"]);
    let mut dag = EpochShareDag::new(EpochId(0), seed, 3, PoncVmConfig::devnet_profile());

    let laptop_a = Address::from_bytes([1u8; 32]);
    let laptop_b = Address::from_bytes([2u8; 32]);
    let zk_server = Address::from_bytes([3u8; 32]);

    let s1 = ComputeShare::mine_cpu_share(
        EpochId(0),
        &seed,
        laptop_a,
        None,
        vec![],
        0,
        3,
        &PoncVmConfig::devnet_profile(),
    );
    dag.submit_share(s1.clone()).unwrap();
    assert_eq!(
        dag.submit_share(s1.clone()),
        Err(ShareError::DuplicateShare(s1.id))
    );

    let s2 = ComputeShare::mine_cpu_share(
        EpochId(0),
        &seed,
        laptop_b,
        None,
        vec![s1.id],
        100,
        3,
        &PoncVmConfig::devnet_profile(),
    );
    dag.submit_share(s2.clone()).unwrap();

    let s3 = ComputeShare::new_zk_prover_share(
        EpochId(0),
        &seed,
        zk_server,
        None,
        vec![s1.id, s2.id],
        250,
        Hash32::from_bytes([0xaa; 32]),
    );
    dag.submit_share(s3).unwrap();

    let fees = Amount::from_bits(10_000); // 1 Chip total epoch fees
    let settlement = dag.settle_epoch_with_endurance(fees, Amount::from_bits(500));

    assert_eq!(settlement.payouts.len(), 3);
    let sum_paid: u64 = settlement
        .payouts
        .iter()
        .map(|(_, amt, _)| amt.bits())
        .sum();
    assert_eq!(
        sum_paid,
        settlement.minted_emission.bits()
            + settlement.worker_fee_pool.bits()
            + settlement.endurance_drip.bits()
    );
    assert_eq!(settlement.endurance_deposited.bits(), 1_500);
    assert_eq!(settlement.burned_fees.bits(), 1_500);
}

/// Signal bits are part of the work: a relaying node that flips them (keeping or
/// recomputing the id) produces a share no validator accepts.
#[test]
fn signal_bits_are_bound_into_the_work_and_the_id() {
    let seed = domain_hash("TEST.SIGNAL", &[b"epoch-7"]);
    let cfg = PoncVmConfig::devnet_profile();
    let miner = Address::from_bytes([0x44; 32]);

    // A miner signalling bit 2: the digest and id are computed over the bits it chose.
    let (nonce, digest) = (0u64..)
        .map(|n| (n, execute_ponc_vm(&seed, &miner, n, 0b100, &cfg)))
        .find(|(_, d)| canonical_cpu_share_weight(d, 3) > 0)
        .unwrap();
    assert_ne!(digest, execute_ponc_vm(&seed, &miner, nonce, 0, &cfg));
    let signalling = ComputeShare {
        id: compute_share_id(EpochId(7), &miner, &[], &digest, 0b100),
        epoch: EpochId(7),
        author: miner,
        parents: vec![],
        work: WorkProof::CpuVm { nonce, digest },
        verified_weight: canonical_cpu_share_weight(&digest, 3),
        signal_bits: 0b100,
        reward: None,
    };
    let mut dag = EpochShareDag::new(EpochId(7), seed, 3, cfg);
    dag.submit_share(signalling.clone()).unwrap();

    // Flipped bits with the original id: the id no longer matches.
    let mut flipped = signalling.clone();
    flipped.signal_bits = 0b001;
    let mut dag = EpochShareDag::new(EpochId(7), seed, 3, cfg);
    assert_eq!(
        dag.submit_share(flipped.clone()),
        Err(ShareError::InvalidDigest)
    );
    // Flipped bits with a recomputed id: the work no longer verifies.
    flipped.id = compute_share_id(EpochId(7), &miner, &[], &digest, 0b001);
    assert_eq!(dag.submit_share(flipped), Err(ShareError::InvalidDigest));
    // Same work and bits, swapped id: rejected.
    let mut wrong_id = signalling;
    wrong_id.id = Hash32::from_bytes([9; 32]);
    assert_eq!(dag.submit_share(wrong_id), Err(ShareError::IdMismatch));

    // ZK work binds the bits the same way.
    let zk = ComputeShare::new_zk_prover_share(
        EpochId(7),
        &seed,
        miner,
        None,
        vec![],
        5,
        Hash32::from_bytes([0xab; 32]),
    );
    let mut zk_flipped = zk.clone();
    zk_flipped.signal_bits = 1;
    assert_eq!(dag.submit_share(zk_flipped), Err(ShareError::InvalidDigest));
    dag.submit_share(zk).unwrap();
}

/// A share's reward address is part of its work: naming another reward address, with the
/// original id or a recomputed one, gives a share no validator accepts, and the same work
/// can't be passed off as paying nobody in particular either.
#[test]
fn reward_address_is_bound_into_the_work() {
    let seed = domain_hash("TEST.REWARD", &[b"epoch-3"]);
    let cfg = PoncVmConfig::devnet_profile();
    let miner = Address::from_bytes([0x51; 32]);
    let wallet = Address::from_bytes([0x52; 32]);
    let thief = Address::from_bytes([0x53; 32]);
    assert_ne!(share_worker(&miner, Some(&wallet)), miner);
    assert_ne!(
        share_worker(&miner, Some(&wallet)),
        share_worker(&miner, Some(&thief))
    );

    let cpu =
        ComputeShare::mine_cpu_share(EpochId(3), &seed, miner, Some(wallet), vec![], 0, 3, &cfg);
    let zk = ComputeShare::new_zk_prover_share(
        EpochId(3),
        &seed,
        miner,
        Some(wallet),
        vec![],
        5,
        Hash32::from_bytes([0xac; 32]),
    );
    for honest in [cpu, zk] {
        let mut swapped = honest.clone();
        swapped.reward = Some(thief);
        let mut dag = EpochShareDag::new(EpochId(3), seed, 3, cfg);
        assert_eq!(
            dag.submit_share(swapped.clone()),
            Err(ShareError::InvalidDigest)
        );
        // Recomputing the id doesn't help: the digest was computed for the wallet.
        let digest = match &swapped.work {
            WorkProof::CpuVm { digest, .. } => *digest,
            WorkProof::RecursiveZkState { proof_digest, .. } => *proof_digest,
            _ => unreachable!(),
        };
        swapped.id = compute_share_id(EpochId(3), &miner, &[], &digest, 0);
        assert_eq!(dag.submit_share(swapped), Err(ShareError::InvalidDigest));
        // Dropping the reward address doesn't either.
        let mut unbound = honest.clone();
        unbound.reward = None;
        assert_eq!(dag.submit_share(unbound), Err(ShareError::InvalidDigest));
        dag.submit_share(honest).unwrap();
    }

    // Relay work binds nothing, so it may not name a reward address.
    let relay = ComputeShare {
        id: Hash32::from_bytes([7; 32]),
        epoch: EpochId(3),
        author: miner,
        parents: vec![],
        work: WorkProof::EdgeRelay {
            relayed_packets: 3,
            receipt_root: Hash32::from_bytes([8; 32]),
        },
        verified_weight: 1,
        signal_bits: 0,
        reward: Some(wallet),
    };
    let mut dag = EpochShareDag::new(EpochId(3), seed, 3, cfg);
    assert_eq!(dag.submit_share(relay), Err(ShareError::UnboundReward));

    // Forged zero-PoW EdgeRelay share with valid ID and huge claimed weight is rejected:
    let rcpt = Hash32::from_bytes([8; 32]);
    let forged_id = compute_share_id(EpochId(3), &miner, &[], &rcpt, 0);
    let forged_relay = ComputeShare {
        id: forged_id,
        epoch: EpochId(3),
        author: miner,
        parents: vec![],
        work: WorkProof::EdgeRelay {
            relayed_packets: 100,
            receipt_root: rcpt,
        },
        verified_weight: u64::MAX / 4,
        signal_bits: 0,
        reward: None,
    };
    assert_eq!(
        dag.submit_share(forged_relay.clone()),
        Err(ShareError::EdgeRelayDisabled)
    );
    assert_eq!(
        dag.upsert_best_cpu_share(forged_relay),
        Err(ShareError::EdgeRelayDisabled)
    );
}

#[test]
fn cpu_reward_scales_with_computational_work_and_rejects_forged_weight() {
    let seed = domain_hash("TEST.SCALING", &[b"epoch-scale"]);
    let cfg = PoncVmConfig::devnet_profile();
    let mut dag = EpochShareDag::new(EpochId(1), seed, 3, cfg);

    let laptop_1x = Address::from_bytes([0x11; 32]);
    let server_16x = Address::from_bytes([0x22; 32]);

    // Verify `execute_ponc_vm_with_buf`, `execute_zk_fold_from_context`, and `compute_share_id` bit-identicalness:
    let mut ext_pad = vec![0u64; cfg.scratchpad_words];
    assert_eq!(
        execute_ponc_vm(&seed, &laptop_1x, 77, 0, &cfg),
        execute_ponc_vm_with_buf(&seed, &laptop_1x, 77, 0, &cfg, &mut ext_pad)
    );
    let mut msg0 = [0u8; 40];
    msg0[..32].copy_from_slice(seed.as_bytes());
    msg0[32..40].copy_from_slice(&42u64.to_be_bytes());
    let mut ref_cur = sha256(&msg0);
    for r in 1u32..8u32 {
        let mut step = [0u8; 36];
        step[..32].copy_from_slice(&ref_cur);
        step[32..36].copy_from_slice(&r.to_be_bytes());
        ref_cur = sha256(&step);
    }
    assert_eq!(execute_zk_fold_from_context(&seed, 42), Hash32(ref_cur));

    let p_list = [Hash32([0x31; 32]), Hash32([0x32; 32])];
    let mut p_concat = Vec::new();
    for p in &p_list {
        p_concat.extend_from_slice(p.as_bytes());
    }
    let ref_id = domain_hash(
        "XCR.SHAREDAG.ID.V2",
        &[
            &1u64.to_le_bytes(),
            laptop_1x.as_bytes(),
            &p_concat,
            seed.as_bytes(),
            &0u32.to_le_bytes(),
        ],
    );
    assert_eq!(
        compute_share_id(EpochId(1), &laptop_1x, &p_list, &seed, 0),
        ref_id
    );

    // Forged/inflated `verified_weight` must be rejected by `submit_share`:
    let mut forged =
        ComputeShare::mine_cpu_share(EpochId(1), &seed, laptop_1x, None, vec![], 0, 3, &cfg);
    forged.verified_weight = forged.verified_weight.saturating_add(1);
    assert!(matches!(
        dag.submit_share(forged),
        Err(ShareError::InvalidWeight { .. })
    ));

    // Laptop runs 64 PoNC VM evaluations; 16-core server runs 1,024 PoNC VM evaluations (16x compute):
    for n in 0..64u64 {
        if let Some(sh) = ComputeShare::try_cpu_share_at_nonce(
            EpochId(1),
            &seed,
            laptop_1x,
            None,
            vec![],
            n,
            3,
            &cfg,
        ) {
            let _ = dag.upsert_best_cpu_share(sh);
        }
    }
    for n in 0..1_024u64 {
        if let Some(sh) = ComputeShare::try_cpu_share_at_nonce(
            EpochId(1),
            &seed,
            server_16x,
            None,
            vec![],
            n,
            3,
            &cfg,
        ) {
            let _ = dag.upsert_best_cpu_share(sh);
        }
    }

    assert_eq!(
        dag.worker_weight(&laptop_1x),
        dag.shares()
            .iter()
            .filter(|s| s.author == laptop_1x)
            .map(|s| s.verified_weight)
            .sum::<u64>()
    );
    assert_eq!(
        dag.worker_weight(&server_16x),
        dag.shares()
            .iter()
            .filter(|s| s.author == server_16x)
            .map(|s| s.verified_weight)
            .sum::<u64>()
    );

    let settlement = dag.settle_epoch_with_endurance(Amount::ZERO, Amount::ZERO);
    let laptop_reward = settlement
        .payouts
        .iter()
        .find(|(a, _, _)| *a == laptop_1x)
        .unwrap()
        .1;
    let server_reward = settlement
        .payouts
        .iter()
        .find(|(a, _, _)| *a == server_16x)
        .unwrap()
        .1;

    // Both earn pool-free L1 payouts, and the 16x-compute server earns substantially more:
    assert!(!laptop_reward.is_zero());
    assert!(server_reward > laptop_reward);
    assert_eq!(
        laptop_reward.saturating_add(server_reward),
        settlement.minted_emission
    );
}

/// Mines the first earn-only share at or after `start` (devnet profile, 3 zero bits).
fn mine_earn_only(seed: &Hash32, author: Address, start: u64) -> ComputeShare {
    let cfg = PoncVmConfig::devnet_profile();
    let mut pad = Vec::new();
    (start..start + 10_000)
        .find_map(|n| {
            ComputeShare::try_earn_only_share_at_nonce(
                EpochId(0),
                seed,
                author,
                n,
                0,
                3,
                &cfg,
                &mut pad,
            )
        })
        .expect("a share within 10,000 nonces at 3 zero bits")
}

#[test]
fn earn_only_shares_verify_and_earn_the_same_weight_per_hash() {
    let seed = domain_hash("TEST.SEED", &[b"earn-only"]);
    let mut dag = EpochShareDag::new(EpochId(0), seed, 3, PoncVmConfig::devnet_profile());
    let phone = Address::from_bytes([7u8; 32]);
    let share = mine_earn_only(&seed, phone, 0);

    // The weight is the ordinary CPU weight of its digest: no bonus and no penalty.
    let WorkProof::EarnOnlyCpu { digest, .. } = share.work else {
        panic!("earn-only work")
    };
    assert_eq!(
        share.verified_weight,
        canonical_cpu_share_weight(&digest, 3)
    );
    assert_eq!(dag.upsert_best_cpu_share(share.clone()), Ok(true));
    assert_eq!(dag.worker_weight(&phone), share.verified_weight);

    // It is paid in settlement like any other share.
    let settlement = dag.settle_epoch(Amount::ZERO);
    assert_eq!(settlement.payouts.len(), 1);
    assert_eq!(settlement.payouts[0].0, phone);
    assert_eq!(settlement.payouts[0].1, settlement.minted_emission);
}

#[test]
fn earn_only_and_cpu_work_cannot_be_relabelled() {
    let seed = domain_hash("TEST.SEED", &[b"relabel"]);
    let cfg = PoncVmConfig::devnet_profile();
    let phone = Address::from_bytes([8u8; 32]);

    // Earn-only work relabelled as ordinary CPU work (which would put the phone up for
    // committee election) is refused.
    let earn = mine_earn_only(&seed, phone, 0);
    let WorkProof::EarnOnlyCpu { nonce, digest } = earn.work else {
        panic!("earn-only work")
    };
    let mut relabelled = earn.clone();
    relabelled.work = WorkProof::CpuVm { nonce, digest };
    let mut dag = EpochShareDag::new(EpochId(0), seed, 3, cfg);
    assert_eq!(dag.submit_share(relabelled), Err(ShareError::InvalidDigest));

    // And ordinary CPU work relabelled as earn-only is refused too.
    let cpu = ComputeShare::mine_cpu_share(EpochId(0), &seed, phone, None, vec![], 0, 3, &cfg);
    let WorkProof::CpuVm { nonce, digest } = cpu.work else {
        panic!("cpu work")
    };
    let mut relabelled = cpu.clone();
    relabelled.work = WorkProof::EarnOnlyCpu { nonce, digest };
    assert_eq!(dag.submit_share(relabelled), Err(ShareError::InvalidDigest));

    // A forged weight on genuine earn-only work is refused like any other.
    let mut inflated = earn;
    inflated.verified_weight += 1;
    assert!(matches!(
        dag.submit_share(inflated),
        Err(ShareError::InvalidWeight { .. })
    ));
}

#[test]
fn only_authors_with_nothing_but_earn_only_work_are_earn_only() {
    let seed = domain_hash("TEST.SEED", &[b"who-votes"]);
    let cfg = PoncVmConfig::devnet_profile();
    let mut dag = EpochShareDag::new(EpochId(0), seed, 3, cfg);
    let phone = Address::from_bytes([9u8; 32]);
    let laptop = Address::from_bytes([10u8; 32]);
    let both = Address::from_bytes([11u8; 32]);

    dag.upsert_best_cpu_share(mine_earn_only(&seed, phone, 0))
        .unwrap();
    dag.upsert_best_cpu_share(ComputeShare::mine_cpu_share(
        EpochId(0),
        &seed,
        laptop,
        None,
        vec![],
        0,
        3,
        &cfg,
    ))
    .unwrap();
    dag.upsert_best_cpu_share(mine_earn_only(&seed, both, 0))
        .unwrap();
    dag.upsert_best_cpu_share(ComputeShare::mine_cpu_share(
        EpochId(0),
        &seed,
        both,
        None,
        vec![],
        0,
        3,
        &cfg,
    ))
    .unwrap();

    assert!(dag.is_earn_only_author(&phone));
    assert!(!dag.is_earn_only_author(&laptop));
    // A node that also does ordinary work can vote, so it stays a candidate.
    assert!(!dag.is_earn_only_author(&both));
    assert!(!dag.is_earn_only_author(&Address::from_bytes([12u8; 32])));
}

#[test]
fn low_difficulty_precheck_and_work_gates_reject_spam_without_2mib_vm() {
    let seed = domain_hash("TEST.PRECHECK", &[b"epoch-precheck"]);
    let l3 = PoncVmConfig::laptop_l3_profile();
    let mut dag = EpochShareDag::new(EpochId(9), seed, 10, l3).with_work_gates(false, false);
    let spammer = Address::from_bytes([0x77; 32]);

    // 500 low-difficulty shares on the 2 MiB VM profile would take ~1s if `execute_ponc_vm`
    // ran; header pre-filtering rejects all 500 in microseconds.
    for n in 0..500u64 {
        let low_digest = Hash32::from_bytes([0b0010_0000; 32]); // 2 zero bits < 10 required
        let id = compute_share_id(EpochId(9), &spammer, &[], &low_digest, 0);
        let spam = ComputeShare {
            id,
            epoch: EpochId(9),
            author: spammer,
            parents: vec![],
            work: WorkProof::CpuVm {
                nonce: n,
                digest: low_digest,
            },
            verified_weight: 500,
            signal_bits: 0,
            reward: None,
        };
        assert_eq!(
            dag.precheck_share_header(&spam),
            Err(ShareError::InsufficientDifficulty {
                required_zeros: 10,
                actual_zeros: 2,
            })
        );
        assert_eq!(
            dag.submit_share(spam),
            Err(ShareError::InsufficientDifficulty {
                required_zeros: 10,
                actual_zeros: 2,
            })
        );
    }

    // Disabled `EarnOnlyCpu` and `RecursiveZkState` work gates reject immediately:
    let earn = ComputeShare {
        id: Hash32::from_bytes([0x11; 32]),
        epoch: EpochId(9),
        author: spammer,
        parents: vec![],
        work: WorkProof::EarnOnlyCpu {
            nonce: 0,
            digest: Hash32::ZERO,
        },
        verified_weight: 1_000,
        signal_bits: 0,
        reward: None,
    };
    assert_eq!(
        dag.precheck_share_header(&earn),
        Err(ShareError::EarnOnlyDisabled)
    );
    assert_eq!(
        dag.upsert_best_cpu_share(earn.clone()),
        Err(ShareError::EarnOnlyDisabled)
    );
    assert_eq!(dag.submit_share(earn), Err(ShareError::EarnOnlyDisabled));

    let zk = ComputeShare::new_zk_prover_share(
        EpochId(9),
        &seed,
        spammer,
        None,
        vec![],
        10,
        Hash32::from_bytes([0xcc; 32]),
    );
    assert_eq!(
        dag.precheck_share_header(&zk),
        Err(ShareError::RecursiveZkDisabled)
    );
    assert_eq!(
        dag.upsert_best_cpu_share(zk.clone()),
        Err(ShareError::RecursiveZkDisabled)
    );
    assert_eq!(dag.submit_share(zk), Err(ShareError::RecursiveZkDisabled));
}

#[test]
fn earn_only_isolation_referenced_upgrades_and_nonce_dedup() {
    let seed = domain_hash("TEST.UPGRADE", &[b"epoch-upgrade"]);
    let cfg = PoncVmConfig::devnet_profile();
    let mut dag = EpochShareDag::new(EpochId(0), seed, 2, cfg);
    let miner_a = Address::from_bytes([0x31; 32]);
    let miner_b = Address::from_bytes([0x32; 32]);

    // Collect 4 distinct valid CPU shares for `miner_a`, sorted ascending by weight:
    let mut cpu_shares: Vec<ComputeShare> = (0u64..2_000)
        .filter_map(|n| {
            ComputeShare::try_cpu_share_at_nonce(
                EpochId(0),
                &seed,
                miner_a,
                None,
                vec![],
                n,
                2,
                &cfg,
            )
        })
        .take(8)
        .collect();
    cpu_shares.sort_by_key(|s| s.verified_weight);
    let weak_0 = cpu_shares[0].clone();
    let weak_1 = cpu_shares[1].clone();
    let strong_2 = cpu_shares[cpu_shares.len() - 2].clone();
    let strong_3 = cpu_shares[cpu_shares.len() - 1].clone();
    assert!(strong_2.verified_weight > weak_1.verified_weight);

    // Insert 2 EarnOnlyCpu shares for `miner_a` first — must NOT block `cpu_indices` slots!
    let e1 = mine_earn_only(&seed, miner_a, 0);
    let WorkProof::EarnOnlyCpu { nonce: en1, .. } = e1.work else {
        unreachable!()
    };
    let e2 = mine_earn_only(&seed, miner_a, en1 + 1);
    assert_eq!(dag.upsert_best_cpu_share(e1.clone()), Ok(true));
    assert_eq!(dag.upsert_best_cpu_share(e2.clone()), Ok(true));
    assert!(dag.is_earn_only_author(&miner_a));

    // Now insert 2 CpuVm shares for `miner_a`: both succeed and `is_earn_only_author` flips false!
    assert_eq!(dag.upsert_best_cpu_share(weak_0.clone()), Ok(true));
    assert_eq!(dag.upsert_best_cpu_share(weak_1.clone()), Ok(true));
    assert!(!dag.is_earn_only_author(&miner_a));

    // Same `(author, kind_tag, nonce)` with different parents (hence different `share.id`) is rejected:
    let WorkProof::CpuVm {
        nonce: dup_nonce,
        digest: dup_digest,
    } = weak_0.work
    else {
        unreachable!()
    };
    let alt_parents = vec![e1.id];
    let dup_nonce_share = ComputeShare {
        id: compute_share_id(EpochId(0), &miner_a, &alt_parents, &dup_digest, 0),
        epoch: EpochId(0),
        author: miner_a,
        parents: alt_parents,
        work: WorkProof::CpuVm {
            nonce: dup_nonce,
            digest: dup_digest,
        },
        verified_weight: weak_0.verified_weight,
        signal_bits: 0,
        reward: None,
    };
    assert_ne!(dup_nonce_share.id, weak_0.id);
    assert_eq!(
        dag.upsert_best_cpu_share(dup_nonce_share.clone()),
        Ok(false)
    );
    assert_eq!(
        dag.submit_share(dup_nonce_share.clone()),
        Err(ShareError::DuplicateShare(dup_nonce_share.id))
    );

    // `miner_b` references BOTH `weak_0` and `weak_1` as parents (`refs > 0` on both):
    let b_child = ComputeShare::mine_cpu_share(
        EpochId(0),
        &seed,
        miner_b,
        None,
        vec![weak_0.id, weak_1.id],
        0,
        2,
        &cfg,
    );
    dag.submit_share(b_child).unwrap();

    // `miner_a` still upgrades both referenced weak shares to `strong_2` and `strong_3`!
    assert_eq!(dag.upsert_best_cpu_share(strong_2.clone()), Ok(true));
    assert_eq!(dag.upsert_best_cpu_share(strong_3.clone()), Ok(true));
    assert_eq!(
        dag.worker_weight(&miner_a),
        e1.verified_weight
            + e2.verified_weight
            + strong_2.verified_weight
            + strong_3.verified_weight
    );

    // Late-arriving child referencing retired `weak_0.id` still passes `validate_parents`:
    let late_child = ComputeShare::mine_cpu_share(
        EpochId(0),
        &seed,
        miner_b,
        None,
        vec![weak_0.id],
        500,
        2,
        &cfg,
    );
    dag.submit_share(late_child).unwrap();
}

#[test]
fn q8_dynamic_difficulty_dead_man_decay_relative_z_and_zk_cap_invariants() {
    // 1. Exact integer boundary compatibility & strict monotonicity of `digest_difficulty_q8`:
    for k in 0..40usize {
        let mut easiest_k = [0xffu8; 32];
        for bit in 0..k {
            easiest_k[bit >> 3] &= !(1u8 << (7 - (bit & 7)));
        }
        let h_easy = Hash32(easiest_k);
        assert_eq!(h_easy.leading_zeros(), k as u32);
        assert_eq!(digest_difficulty_q8(&h_easy), (k as u32) * 256);

        let mut hardest_k = [0u8; 32];
        hardest_k[k >> 3] = 1u8 << (7 - (k & 7));
        let h_hard = Hash32(hardest_k);
        assert_eq!(h_hard.leading_zeros(), k as u32);
        assert_eq!(digest_difficulty_q8(&h_hard), (k as u32) * 256 + 255);
    }

    // 2. Baseline-relative share weight scales cleanly past 60 zero bits without u64 overflow:
    let mut z62 = [0u8; 32];
    z62[7] = 0b0000_0010; // 62 leading zero bits
    let mut z65 = [0u8; 32];
    z65[8] = 0b0100_0000; // 65 leading zero bits
    let floor_60_q8 = 60 * DIFFICULTY_Q8_ONE_BIT;
    let w62 = canonical_cpu_share_weight_at_q8(&Hash32(z62), floor_60_q8);
    let w65 = canonical_cpu_share_weight_at_q8(&Hash32(z65), floor_60_q8);
    assert!(
        w65 > w62 * 4,
        "65-bit hash must outweigh 62-bit hash above 60-bit floor"
    );

    // 3. DynamicDifficultyController escalates on over-mining, damps down, and decays on silence:
    let mut ctrl = DynamicDifficultyController::new(10, 192);
    assert_eq!(ctrl.current_q8(), 10 * 256);
    let up = ctrl.observe_sealed_epoch(512); // saturated seal -> steps up (+8 Q8)
    assert_eq!(up, 10 * 256 + 8);
    let down = ctrl.observe_sealed_epoch(10); // quiet epoch -> damped step down (-5 Q8)
    assert!(down < up && down >= 10 * 256);
    // Dead-Man silence rescue drops 1.00 bit per silent extra interval down to emergency floor:
    assert_eq!(ctrl.effective_q8_for_elapsed_intervals(8), 3 * 256);

    // 4. `max_zk_share_bps = 3_000` (30% cap) protects a solo laptop against a massive ZK farm:
    let seed = domain_hash("TEST.ZK.CAP", &[b"ep0"]);
    let mut dag = EpochShareDag::new(EpochId(0), seed, 2, PoncVmConfig::devnet_profile())
        .with_max_zk_share_bps(3_000);
    let laptop = Address::from_bytes([0x11; 32]);
    let zk_farm = Address::from_bytes([0x22; 32]);

    let cpu_sh = ComputeShare::mine_cpu_share(
        EpochId(0),
        &seed,
        laptop,
        None,
        vec![],
        0,
        2,
        &PoncVmConfig::devnet_profile(),
    );
    dag.submit_share(cpu_sh).unwrap();
    let zk_sh = ComputeShare::new_zk_prover_share(
        EpochId(0),
        &seed,
        zk_farm,
        None,
        vec![],
        10_000, // huge tx_factor = 80,150
        Hash32::from_bytes([0xcc; 32]),
    );
    dag.submit_share(zk_sh).unwrap();

    let settlement = dag.settle_epoch(Amount::ZERO);
    let laptop_paid = settlement
        .payouts
        .iter()
        .find(|(a, _, _)| *a == laptop)
        .unwrap()
        .1
        .bits();
    let total_paid: u64 = settlement
        .payouts
        .iter()
        .map(|(_, amt, _)| amt.bits())
        .sum();
    assert!(
        laptop_paid * 100 >= total_paid * 69,
        "CPU workers must retain >= ~70% share under 30% ZK cap (got {laptop_paid} / {total_paid})"
    );
}
