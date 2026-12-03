// SPDX-License-Identifier: Apache-2.0

use super::*;

fn earn_only_share(seed: &Hash32, author: Address) -> ComputeShare {
    let cfg = PoncVmConfig::devnet_profile();
    let mut pad = Vec::new();
    (0..10_000)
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
        .expect("a share within 10,000 nonces")
}

/// Phones that only do earn-only work are paid, but never take a turn at sealing Epoch 0 or
/// count toward the number of authors needed to seal it.
#[test]
fn earn_only_authors_never_seal_epoch_zero_or_count_toward_its_quorum() {
    let seed = Hash32::from_bytes([0x5a; 32]);
    let cfg = PoncVmConfig::devnet_profile();
    let node = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x61; 32]);
    let phone = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x62; 32]);
    // Sort so the phone's address comes first, to show it takes no coordinator rank.
    let (first, second) = if phone.address() < node.address() {
        (&phone, &node)
    } else {
        (&node, &phone)
    };
    let mut dag = EpochShareDag::new(EpochId(0), seed, 3, cfg);
    dag.upsert_best_cpu_share(earn_only_share(&seed, phone.address()))
        .unwrap();
    dag.upsert_best_cpu_share(ComputeShare::mine_cpu_share(
        EpochId(0),
        &seed,
        node.address(),
        None,
        vec![],
        0,
        3,
        &cfg,
    ))
    .unwrap();
    let mut meta = BTreeMap::new();
    for kp in [first, second] {
        meta.insert(kp.address(), (kp.public_key(), kp.public_key()));
    }

    assert_eq!(voting_author_count(&dag, &meta), 1);
    // The node is first in turn among voting authors whatever the phone's address, and
    // the phone has no turn at all.
    assert_eq!(
        seal_agreement::genesis_seal_rank(&node.address(), &dag, &meta),
        Some(0)
    );
    assert_eq!(
        seal_agreement::genesis_seal_rank(&phone.address(), &dag, &meta),
        None
    );
}

/// Sealing an epoch with a node's share and a phone's earn-only share pays both, but only
/// the node can be drawn for the next committee. A seal that pays the phone's reward to
/// another key is refused.
#[test]
fn a_sealed_epoch_pays_phones_but_never_elects_them() {
    let dir = std::env::temp_dir().join(format!("xcr_earn_only_seal_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let seed = Hash32::from_bytes([0x5c; 32]);
    let r0 = rules.rules_at(EpochId(0));
    let node = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x65; 32]);
    let phone = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x66; 32]);
    let thief = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x67; 32]);
    let node_share = ComputeShare::mine_cpu_share(
        EpochId(0),
        &seed,
        node.address(),
        None,
        vec![],
        0,
        r0.min_cpu_zero_bits,
        &r0.ponc_vm,
    );
    let mut pad = Vec::new();
    let phone_share = (0..1_000_000u64)
        .find_map(|n| {
            ComputeShare::try_earn_only_share_at_nonce(
                EpochId(0),
                &seed,
                phone.address(),
                n,
                0,
                r0.min_cpu_zero_bits,
                &r0.ponc_vm,
                &mut pad,
            )
        })
        .expect("an earn-only share");

    let seal = |phone_reward: PublicKey, wal: &str| {
        let mut ledger = PersistentLedger::open(dir.join(wal)).unwrap();
        let sealed = vec![
            (node_share.clone(), node.public_key(), node.public_key()),
            (phone_share.clone(), phone.public_key(), phone_reward),
        ];
        let (mut epoch, mut epoch_seed) = (EpochId(0), seed);
        let mut dag = new_share_dag(&rules, epoch, epoch_seed);
        let mut meta = BTreeMap::new();
        let mut fees = 0i64;
        let mut pool = SecurityEndurancePool::new();
        let mut committee = None;
        let mut started = Instant::now();
        let mut mined = false;
        let mut anns = BTreeMap::new();
        let mut cum_work = 0u128;
        let mut last_shares = Vec::new();
        let result = apply_epoch_seal(
            NetworkProfile::LocalDevnet,
            &rules,
            EpochId(0),
            Amount::ZERO,
            1_800_000_000,
            &sealed,
            &mut epoch,
            &mut epoch_seed,
            &mut dag,
            &mut meta,
            &mut fees,
            &mut pool,
            &mut ledger,
            &mut anns,
            Some(&dir),
            &mut committee,
            &mut cum_work,
            &mut last_shares,
            &mut started,
            &mut mined,
        );
        (result, ledger, committee)
    };

    let (result, ledger, committee) = seal(phone.public_key(), "ok.wal");
    result.expect("seal applies");
    let committee = committee.expect("a committee for epoch 1");
    assert!(committee.get_member(&node.address()).is_some());
    assert!(
        committee.get_member(&phone.address()).is_none(),
        "a phone must never be drawn for a committee"
    );
    // Both were paid, the phone into its own Pocket.
    for who in [node.address(), phone.address()] {
        let paid = ledger.pockets.get(&who).map(|p| p.state.balance);
        assert!(paid.is_some_and(|b| b > Amount::ZERO), "{who:?} unpaid");
    }

    let (result, _, _) = seal(thief.public_key(), "thief.wal");
    assert!(
        result.is_err(),
        "a seal redirecting a phone's reward must be refused"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// An earn-only share may only pay its own author, so a relaying node can't take a phone's
/// rewards, and it can't name a reward address, since its work commits to none.
#[test]
fn earn_only_rewards_are_bound_to_the_author() {
    let seed = Hash32::from_bytes([0x5b; 32]);
    let rules = *RuleSchedule::for_network(NetworkProfile::LocalDevnet).rules_at(EpochId(0));
    let phone = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x63; 32]);
    let thief = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x64; 32]);
    let share = earn_only_share(&seed, phone.address());
    let (phone_pk, thief_pk) = (phone.public_key(), thief.public_key());
    assert!(share_reward_key_allowed(
        &rules, &share, &phone_pk, &phone_pk
    ));
    assert!(!share_reward_key_allowed(
        &rules, &share, &phone_pk, &thief_pk
    ));
    let mut named = share;
    named.reward = Some(thief.address());
    let mut dag = EpochShareDag::new(EpochId(0), seed, 3, PoncVmConfig::devnet_profile());
    assert_eq!(
        dag.submit_share(named),
        Err(xcr_ponc::ShareError::UnboundReward)
    );
}

#[test]
fn stateless_q8_difficulty_scaling() {
    let survivor_kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x20; 32]);

    // Stateless dynamic Q8 difficulty rises when prior seal exceeded `DEFAULT_TARGET_EPOCH_SHARES`
    // with high-difficulty shares, and drops cleanly back to `floor_q8` when sparse:
    let main_rules = *RuleSchedule::for_network(NetworkProfile::Mainnet).rules_at(EpochId(0));
    assert_eq!(
        derive_epoch_difficulty_q8(&main_rules, &[]),
        10 * DIFFICULTY_Q8_ONE_BIT
    );
    let mut heavy_digest = [0u8; 32];
    heavy_digest[2] = 0b1000_0000; // 16 leading zero bits
    let fake_share = ComputeShare {
        id: Hash32::from_bytes([1; 32]),
        epoch: EpochId(0),
        author: survivor_kp.address(),
        parents: Vec::new(),
        work: WorkProof::CpuVm {
            nonce: 0,
            digest: Hash32(heavy_digest),
        },
        verified_weight: 100,
        signal_bits: 0,
        reward: None,
    };
    let crowded: Vec<(ComputeShare, PublicKey, PublicKey)> = (0..220)
        .map(|_| {
            (
                fake_share.clone(),
                survivor_kp.public_key(),
                survivor_kp.public_key(),
            )
        })
        .collect();
    let raised = derive_epoch_difficulty_q8(&main_rules, &crowded);
    assert!(
        raised >= 13 * DIFFICULTY_Q8_ONE_BIT,
        "expected raised Q8 threshold >= 13 bits on crowded 16-bit seal, got {raised}"
    );
}
