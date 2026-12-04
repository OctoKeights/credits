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

use super::*;
use xcr_crypto::SignatureScheme;

/// The network the in-process engines in these tests run.
const CHAIN: ChainDomain = ChainDomain::new("xcr-test-chain", Hash32([0x7e; 32]));

fn four_validator_engine() -> (FastPathEngine, Vec<(Address, Keypair)>) {
    let validators: Vec<Keypair> = (1u8..=4)
        .map(|i| Keypair::from_seed(SignatureScheme::Ed25519, [i; 32]))
        .collect();
    let members = validators
        .iter()
        .zip([135u16, 160, 185, 260])
        .map(|(kp, rtt)| QuorumMember {
            address: kp.address(),
            public_key: kp.public_key(),
            weight: 100,
            wan_rtt_ms: rtt,
        })
        .collect();
    let engine = FastPathEngine::new(QuorumCommittee::new(EpochId(1), members), CHAIN);
    let signers = validators
        .into_iter()
        .map(|kp| (kp.address(), kp))
        .collect();
    (engine, signers)
}

fn hybrid_transfer(from: Address, nonce: u64) -> (TransactionKind, Hash32) {
    let kind = TransactionKind::FastTransfer {
        from,
        to_stealth: Address::from_bytes([0x88; 32]),
        stealth_view_tag: 0x1a,
        amount: Amount::from_credits(1).unwrap(),
        fee: Amount::from_bits(1_000),
        nonce,
        commitment: Hash32::from_bytes([0x55; 32]),
        innocence_nullifier: None,
    };
    let id = tx_signing_digest(&CHAIN, &kind);
    (kind, id)
}

#[test]
fn two_of_three_multisig_account_spends_with_two_member_signatures() {
    let (mut engine, mut signers) = four_validator_engine();
    let mut members: Vec<Keypair> = [0x61, 0x62, 0x63]
        .into_iter()
        .map(|s| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [s; 32]))
        .collect();
    let policy =
        xcr_crypto::MultisigPolicy::new(2, members.iter().map(Keypair::public_key).collect())
            .unwrap();
    let treasury = engine.register_pocket(
        policy.account_public_key(),
        PocketState::new(
            Amount::from_credits(100).unwrap(),
            Amount::from_credits(50).unwrap(),
        ),
    );
    let (kind, id) = hybrid_transfer(treasury, 0);
    let shares: Vec<_> = members
        .iter_mut()
        .map(|m| policy.sign_share(m, id.as_bytes()).unwrap())
        .collect();
    let tx = |sig: Signature| Transaction {
        id,
        kind: kind.clone(),
        signature_bytes: sig.to_bytes(),
    };

    // One member alone can't spend, even by faking the share count.
    let lone = Signature::Multisig {
        policy: policy.clone(),
        shares: vec![shares[0].clone()],
    };
    assert_eq!(
        engine.execute_1rtt_transfer(&tx(lone), &mut signers, 1),
        Err(ConsensusError::InvalidClientSignature)
    );
    // Two members can, with no key bundles stored for the account.
    let sig = policy.combine(&shares[1..], id.as_bytes()).unwrap();
    engine
        .execute_1rtt_transfer(&tx(sig), &mut signers, 1)
        .unwrap();
}

#[test]
fn hybrid_account_publishes_its_key_bundle_on_first_spend_then_omits_it() {
    let (mut engine, mut signers) = four_validator_engine();
    let mut alice = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x41; 32]);
    let bob = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x42; 32]);
    let alice_addr = engine.register_pocket(
        alice.public_key(),
        PocketState::new(
            Amount::from_credits(100).unwrap(),
            Amount::from_credits(50).unwrap(),
        ),
    );
    let tx = |kind: &TransactionKind, id: Hash32, sig: Signature| Transaction {
        id,
        kind: kind.clone(),
        signature_bytes: sig.to_bytes(),
    };

    // First spend without the bundle: refused with a clear, retryable error.
    let (k0, id0) = hybrid_transfer(alice_addr, 0);
    let bare = alice.sign(id0.as_bytes());
    assert_eq!(
        engine.execute_1rtt_transfer(&tx(&k0, id0, bare.clone()), &mut signers, 1),
        Err(ConsensusError::HybridKeyBundleRequired(alice_addr))
    );

    // Embedding someone else's bundle is rejected outright.
    let Signature::Hybrid {
        sig64, ml_dsa_sig, ..
    } = bare
    else {
        unreachable!()
    };
    let lying = Signature::Hybrid {
        sig64,
        ml_dsa_sig,
        key_bundle: Some(Box::new(bob.hybrid_key_bundle().unwrap().clone())),
    };
    assert_eq!(
        engine.execute_1rtt_transfer(&tx(&k0, id0, lying), &mut signers, 1),
        Err(ConsensusError::InvalidClientSignature)
    );
    assert!(engine.key_bundle(&alice_addr).is_none());

    // Publishing the bundle settles and records it.
    let published = alice.sign_publishing_key_bundle(id0.as_bytes()).unwrap();
    engine
        .execute_1rtt_transfer(&tx(&k0, id0, published), &mut signers, 1)
        .unwrap();
    assert_eq!(engine.key_bundle(&alice_addr), alice.hybrid_key_bundle());

    // Later spends carry only the two signatures.
    let (k1, id1) = hybrid_transfer(alice_addr, 1);
    let sig1 = alice.sign(id1.as_bytes());
    engine
        .execute_1rtt_transfer(&tx(&k1, id1, sig1), &mut signers, 1)
        .unwrap();

    // ...and both still have to verify.
    let (k2, id2) = hybrid_transfer(alice_addr, 2);
    let Signature::Hybrid {
        sig64, ml_dsa_sig, ..
    } = alice.sign(id2.as_bytes())
    else {
        unreachable!()
    };
    let mut bad_ml = ml_dsa_sig.to_vec();
    bad_ml[7] ^= 1;
    let broken = Signature::Hybrid {
        sig64,
        ml_dsa_sig: bad_ml.into_boxed_slice(),
        key_bundle: None,
    };
    assert_eq!(
        engine.execute_1rtt_transfer(&tx(&k2, id2, broken), &mut signers, 1),
        Err(ConsensusError::InvalidClientSignature)
    );
    assert_eq!(engine.pocket_state(&alice_addr).unwrap().nonce, 2);
}

#[test]
fn quorum_weight_comes_only_from_verified_signatures() {
    let (mut engine, mut signers) = four_validator_engine();
    let mut alice = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x71; 32]);
    let alice_addr = engine.register_pocket(
        alice.public_key(),
        PocketState::new(
            Amount::from_credits(10).unwrap(),
            Amount::from_credits(10).unwrap(),
        ),
    );
    let tx_for = |alice: &mut Keypair, nonce| {
        let (kind, id) = hybrid_transfer(alice_addr, nonce);
        Transaction {
            id,
            kind,
            signature_bytes: alice.sign(id.as_bytes()).to_bytes(),
        }
    };

    // Honest quorum: the certificate verifies independently of the engine.
    let tx0 = tx_for(&mut alice, 0);
    let cert = engine
        .execute_1rtt_transfer(&tx0, &mut signers[..3], 1)
        .unwrap();
    assert_eq!(cert.signed_weight, 300);
    assert_eq!(cert.quorum_certificate.votes.len(), 3);
    assert!(
        cert.quorum_certificate
            .verify(&CHAIN, &engine.committee, &tx0.id, None)
    );

    // Two honest validators plus two that hold the wrong key for a member's address: the
    // impostors' signatures don't verify, so they add no weight and no quorum forms.
    let mut mixed: Vec<(Address, Keypair)> = signers.drain(..2).collect();
    for (i, (addr, _)) in signers.iter().enumerate() {
        mixed.push((
            *addr,
            Keypair::from_seed(SignatureScheme::Ed25519, [0xa0 + i as u8; 32]),
        ));
    }
    let tx1 = tx_for(&mut alice, 1);
    assert_eq!(
        engine.execute_1rtt_transfer(&tx1, &mut mixed, 1),
        Err(ConsensusError::InsufficientQuorumWeight {
            collected: 200,
            required: engine.committee.quorum_threshold(),
        })
    );
}

fn settlement_and_directory(n: u32) -> (EpochSettlement, Vec<(Address, PublicKey, u16)>) {
    let mut payouts = Vec::new();
    let mut directory = Vec::new();
    for i in 0..n {
        let mut seed = [0u8; 32];
        seed[..4].copy_from_slice(&i.to_le_bytes());
        let kp = Keypair::from_seed(SignatureScheme::Ed25519, seed);
        // Miner 0 does 50x the work of everyone else.
        let weight = if i == 0 { 5_000 } else { 100 };
        payouts.push((kp.address(), Amount::from_bits(1), weight));
        directory.push((kp.address(), kp.public_key(), 150));
    }
    directory.sort_by_key(|d| d.0);
    let settlement = EpochSettlement {
        epoch: EpochId(1),
        minted_emission: Amount::ZERO,
        worker_fee_pool: Amount::ZERO,
        endurance_drip: Amount::ZERO,
        endurance_deposited: Amount::ZERO,
        burned_fees: Amount::ZERO,
        payouts,
    };
    (settlement, directory)
}

#[test]
fn committee_lottery_is_capped_deterministic_and_weighted() {
    let (settlement, directory) = settlement_and_directory(200);
    let heavy = settlement.payouts[0].0;
    let seed = |s: u8| Hash32::from_bytes([s; 32]);
    let elect = |s: u8| {
        QuorumCommittee::elect_by_weighted_lottery(EpochId(2), &settlement, &directory, &seed(s))
    };

    let a = elect(1);
    assert_eq!(a.members().len(), MAX_COMMITTEE_MEMBERS);
    let addrs = |c: &QuorumCommittee| c.members().iter().map(|m| m.address).collect::<Vec<_>>();
    assert_eq!(addrs(&a), addrs(&elect(1)), "same seed, same committee");
    assert_ne!(
        addrs(&a),
        addrs(&elect(2)),
        "different seed, different committee"
    );

    // Across many epochs, small miners take turns and the heavy miner serves far more often.
    let mut heavy_count = 0;
    let mut ever_served = std::collections::BTreeSet::new();
    for s in 0..100u8 {
        let c = elect(s);
        heavy_count += usize::from(c.get_member(&heavy).is_some());
        ever_served.extend(addrs(&c));
    }
    assert!(heavy_count >= 90, "heavy miner served {heavy_count}/100");
    assert!(
        ever_served.len() > 150,
        "only {} distinct members",
        ever_served.len()
    );

    // Voting weight is still capped at a third, even for the heavy miner.
    let m = a.get_member(&heavy).expect("heavy miner drawn");
    assert!(m.weight * 3 <= a.total_weight());

    // With 21 or fewer candidates everyone serves.
    let (small, small_dir) = settlement_and_directory(10);
    let c = QuorumCommittee::elect_by_weighted_lottery(EpochId(2), &small, &small_dir, &seed(9));
    assert_eq!(c.members().len(), 10);
}

#[test]
fn sync_key_bundle_ignores_bundles_that_do_not_match_the_account() {
    let (mut engine, _) = four_validator_engine();
    let alice = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x51; 32]);
    let bob = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x52; 32]);
    let pocket = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x53; 32]);
    let state = PocketState::new(Amount::ZERO, Amount::ZERO);
    let alice_addr = engine.register_pocket(alice.public_key(), state.clone());
    let pocket_addr = engine.register_pocket(pocket.public_key(), state);

    engine.sync_key_bundle(alice_addr, bob.hybrid_key_bundle().unwrap().clone());
    engine.sync_key_bundle(pocket_addr, alice.hybrid_key_bundle().unwrap().clone());
    assert!(engine.key_bundle(&alice_addr).is_none());
    assert!(engine.key_bundle(&pocket_addr).is_none());

    engine.sync_key_bundle(alice_addr, alice.hybrid_key_bundle().unwrap().clone());
    assert_eq!(engine.key_bundle(&alice_addr), alice.hybrid_key_bundle());
}

#[test]
fn fast_path_1rtt_settles_and_blocks_double_spend_equivocation() {
    // 4-validator BFT committee (3f + 1 = 4, f = 1): quorum threshold is 267/400,
    // so the fastest 3 validators (135ms, 160ms, 185ms) finalize without waiting on 260ms!
    let v1 = Keypair::from_seed(SignatureScheme::Ed25519, [1u8; 32]);
    let v2 = Keypair::from_seed(SignatureScheme::Ed25519, [2u8; 32]);
    let v3 = Keypair::from_seed(SignatureScheme::Ed25519, [3u8; 32]);
    let v4 = Keypair::from_seed(SignatureScheme::Ed25519, [4u8; 32]);

    let committee = QuorumCommittee::new(
        EpochId(1),
        vec![
            QuorumMember {
                address: v1.address(),
                public_key: v1.public_key(),
                weight: 100,
                wan_rtt_ms: 135,
            },
            QuorumMember {
                address: v2.address(),
                public_key: v2.public_key(),
                weight: 100,
                wan_rtt_ms: 160,
            },
            QuorumMember {
                address: v3.address(),
                public_key: v3.public_key(),
                weight: 100,
                wan_rtt_ms: 185,
            },
            QuorumMember {
                address: v4.address(),
                public_key: v4.public_key(),
                weight: 100,
                wan_rtt_ms: 260,
            },
        ],
    );

    let mut engine = FastPathEngine::new(committee, CHAIN);
    let mut alice_kp = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x44; 32]);
    let alice_addr = engine.register_pocket(
        alice_kp.public_key(),
        PocketState::new(
            Amount::from_credits(100).unwrap(),
            Amount::from_credits(50).unwrap(),
        ),
    );

    let kind_legit = TransactionKind::FastTransfer {
        from: alice_addr,
        to_stealth: Address::from_bytes([0x88; 32]),
        stealth_view_tag: 0x1a,
        amount: Amount::from_credits(10).unwrap(),
        fee: Amount::from_bits(1_000),
        nonce: 0,
        commitment: Hash32::from_bytes([0x55; 32]),
        innocence_nullifier: None,
    };
    let id_legit = tx_signing_digest(&CHAIN, &kind_legit);
    let sig_legit = alice_kp.sign(id_legit.as_bytes()).to_bytes();
    let tx_legit = Transaction {
        id: id_legit,
        kind: kind_legit,
        signature_bytes: sig_legit,
    };

    let mut signers = vec![(v1.address(), v1), (v2.address(), v2), (v3.address(), v3)];
    let cert = engine
        .execute_1rtt_transfer(&tx_legit, &mut signers, 1)
        .unwrap();
    assert_eq!(cert.estimated_latency_ms, 185);
    assert_eq!(cert.fee_split.worker_reward.bits(), 700);
    assert_eq!(cert.fee_split.endurance_deposit.bits(), 150);
    assert_eq!(cert.fee_split.burned.bits(), 150);

    // Attempt equivocating double-spend at nonce 0 to a different recipient:
    let kind_double = TransactionKind::FastTransfer {
        from: alice_addr,
        to_stealth: Address::from_bytes([0x99; 32]),
        stealth_view_tag: 0x2b,
        amount: Amount::from_credits(10).unwrap(),
        fee: Amount::from_bits(1_000),
        nonce: 0,
        commitment: Hash32::from_bytes([0x66; 32]),
        innocence_nullifier: None,
    };
    let id_double = tx_signing_digest(&CHAIN, &kind_double);
    let sig_double = alice_kp.sign(id_double.as_bytes()).to_bytes();
    let tx_double = Transaction {
        id: id_double,
        kind: kind_double,
        signature_bytes: sig_double,
    };
    assert!(matches!(
        engine.execute_1rtt_transfer(&tx_double, &mut signers, 1),
        Err(ConsensusError::EquivocationDetected { .. })
    ));
    assert_eq!(
        engine.equivocation_proofs(),
        &[EquivocationProof {
            signer: alice_addr,
            nonce: 0,
            first_tx_id: id_legit,
            conflicting_tx_id: id_double,
        }]
    );
}

#[test]
fn fast_path_prechecks_prevent_lock_poisoning_and_forged_equivocation() {
    let (mut engine, mut signers) = four_validator_engine();
    let mut alice = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x45; 32]);
    let mut mallory = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x46; 32]);
    let alice_addr = engine.register_pocket(
        alice.public_key(),
        PocketState::new(
            Amount::from_credits(10).unwrap(),
            Amount::from_credits(10).unwrap(),
        ),
    );

    // 1. Over-balance validly signed tx fails BEFORE locking `(alice, 0)`:
    let over_kind = TransactionKind::FastTransfer {
        from: alice_addr,
        to_stealth: Address::from_bytes([0x11; 32]),
        stealth_view_tag: 1,
        amount: Amount::from_credits(50).unwrap(),
        fee: Amount::from_bits(1_000),
        nonce: 0,
        commitment: Hash32::from_bytes([0x21; 32]),
        innocence_nullifier: None,
    };
    let over_id = tx_signing_digest(&CHAIN, &over_kind);
    let over_tx = Transaction {
        id: over_id,
        kind: over_kind,
        signature_bytes: alice.sign(over_id.as_bytes()).to_bytes(),
    };
    assert!(matches!(
        engine.execute_1rtt_transfer(&over_tx, &mut signers, 1),
        Err(ConsensusError::AccountFailure(_))
    ));

    // 2. Wrong-nonce validly signed tx fails BEFORE locking `(alice, 5)`:
    let future_kind = TransactionKind::FastTransfer {
        from: alice_addr,
        to_stealth: Address::from_bytes([0x12; 32]),
        stealth_view_tag: 2,
        amount: Amount::from_credits(1).unwrap(),
        fee: Amount::from_bits(1_000),
        nonce: 5,
        commitment: Hash32::from_bytes([0x22; 32]),
        innocence_nullifier: None,
    };
    let future_id = tx_signing_digest(&CHAIN, &future_kind);
    let future_tx = Transaction {
        id: future_id,
        kind: future_kind,
        signature_bytes: alice.sign(future_id.as_bytes()).to_bytes(),
    };
    assert!(matches!(
        engine.execute_1rtt_transfer(&future_tx, &mut signers, 1),
        Err(ConsensusError::AccountFailure(_))
    ));

    // 3. Honest tx at `(alice, 0)` still succeeds cleanly because lock was not poisoned:
    let (ok_kind, ok_id) = hybrid_transfer(alice_addr, 0);
    let ok_tx = Transaction {
        id: ok_id,
        kind: ok_kind,
        signature_bytes: alice.sign(ok_id.as_bytes()).to_bytes(),
    };
    engine
        .execute_1rtt_transfer(&ok_tx, &mut signers, 1)
        .unwrap();
    assert!(engine.equivocation_proofs().is_empty());

    // 4. Forged signature at `(alice, 0)` is rejected as `InvalidClientSignature` without recording equivocation:
    let forge_kind = TransactionKind::FastTransfer {
        from: alice_addr,
        to_stealth: Address::from_bytes([0x99; 32]),
        stealth_view_tag: 9,
        amount: Amount::from_credits(1).unwrap(),
        fee: Amount::from_bits(1_000),
        nonce: 0,
        commitment: Hash32::from_bytes([0x77; 32]),
        innocence_nullifier: None,
    };
    let forge_id = tx_signing_digest(&CHAIN, &forge_kind);
    let forge_tx = Transaction {
        id: forge_id,
        kind: forge_kind,
        signature_bytes: mallory.sign(forge_id.as_bytes()).to_bytes(),
    };
    assert_eq!(
        engine.execute_1rtt_transfer(&forge_tx, &mut signers, 1),
        Err(ConsensusError::InvalidClientSignature)
    );
    assert!(engine.equivocation_proofs().is_empty());

    // 5. Chain-bound signing digests isolate networks:
    let d_main = tx_signing_digest(&NetworkProfile::Mainnet.chain_domain(), &ok_tx.kind);
    let d_test = tx_signing_digest(&NetworkProfile::TestnetBeta.chain_domain(), &ok_tx.kind);
    assert_ne!(d_main, d_test);
    assert_ne!(d_main, ok_id);
}

/// An engine on one network, holding one funded hybrid account, and a payment from it signed
/// for `signed_for`.
fn engine_and_payment_signed_for(
    engine_chain: ChainDomain,
    signed_for: ChainDomain,
) -> (FastPathEngine, Vec<(Address, Keypair)>, Transaction) {
    let (engine, signers) = four_validator_engine();
    let mut engine = FastPathEngine::new(engine.committee, engine_chain);
    let mut kp = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x21; 32]);
    let from = engine.register_pocket(
        kp.public_key(),
        PocketState::new(
            Amount::from_credits(10).unwrap(),
            Amount::from_credits(10).unwrap(),
        ),
    );
    let kind = TransactionKind::FastTransfer {
        from,
        to_stealth: Address::from_bytes([0x31; 32]),
        stealth_view_tag: 3,
        amount: Amount::from_credits(1).unwrap(),
        fee: Amount::from_bits(1_000),
        nonce: 0,
        commitment: Hash32::from_bytes([0x41; 32]),
        innocence_nullifier: None,
    };
    let id = tx_signing_digest(&signed_for, &kind);
    let tx = Transaction {
        id,
        kind,
        signature_bytes: kp.sign(id.as_bytes()).to_bytes(),
    };
    (engine, signers, tx)
}

#[test]
fn a_payment_signed_for_the_practice_network_is_refused_on_mainnet() {
    let testnet = NetworkProfile::TestnetBeta.chain_domain();
    let mainnet = NetworkProfile::Mainnet.chain_domain();

    let (mut engine, mut signers, tx) = engine_and_payment_signed_for(testnet, testnet);
    assert!(engine.execute_1rtt_transfer(&tx, &mut signers, 1).is_ok());

    let (mut engine, mut signers, tx) = engine_and_payment_signed_for(mainnet, testnet);
    assert_eq!(
        engine.execute_1rtt_transfer(&tx, &mut signers, 1),
        Err(ConsensusError::InvalidClientSignature)
    );
}

#[test]
fn a_payment_signed_for_one_genesis_is_refused_after_the_network_restarts() {
    let chain_id = NetworkProfile::TestnetBeta.chain_id();
    let earlier_run = ChainDomain::new(chain_id, Hash32([1; 32]));
    let this_run = ChainDomain::new(chain_id, Hash32([2; 32]));

    let (mut engine, mut signers, tx) = engine_and_payment_signed_for(this_run, earlier_run);
    assert_eq!(
        engine.execute_1rtt_transfer(&tx, &mut signers, 1),
        Err(ConsensusError::InvalidClientSignature)
    );
    // A signature cut over to the right id does not help: it covers the old digest.
    let mut moved = tx.clone();
    moved.id = tx_signing_digest(&this_run, &tx.kind);
    assert_eq!(
        engine.execute_1rtt_transfer(&moved, &mut signers, 1),
        Err(ConsensusError::InvalidClientSignature)
    );
}

#[test]
fn every_network_and_run_has_its_own_chain_domain() {
    let all = [
        NetworkProfile::Mainnet,
        NetworkProfile::TestnetBeta,
        NetworkProfile::LocalDevnet,
    ]
    .map(NetworkProfile::chain_domain);
    for (i, a) in all.iter().enumerate() {
        for b in &all[i + 1..] {
            assert_ne!(a.chain_id, b.chain_id);
            assert_ne!(a.genesis_hash, b.genesis_hash);
        }
    }
    // The genesis hash names the run: the practice network's next run gets a new one.
    let next_run = domain_hash(
        "XCR.GENESIS.V1",
        &[
            NetworkProfile::TestnetBeta.chain_id().as_bytes(),
            &(PRACTICE_NETWORK_RUN + 1).to_le_bytes(),
            &0u64.to_le_bytes(),
            Hash32::ZERO.as_bytes(),
        ],
    );
    assert_ne!(next_run, NetworkProfile::TestnetBeta.genesis_hash());
    assert_eq!(
        NetworkProfile::TestnetBeta.genesis_hash(),
        domain_hash(
            "XCR.GENESIS.V1",
            &[
                NetworkProfile::TestnetBeta.chain_id().as_bytes(),
                &PRACTICE_NETWORK_RUN.to_le_bytes(),
                &0u64.to_le_bytes(),
                Hash32::ZERO.as_bytes(),
            ],
        )
    );
}

#[test]
fn bft_dag_deduplicates_round_authors_and_domain_frames_vertex_slices() {
    let a = Hash32::from_bytes([0x01; 32]);
    let b = Hash32::from_bytes([0x02; 32]);
    let c = Hash32::from_bytes([0x03; 32]);
    let author = Address::from_bytes([0xaa; 32]);

    // Shifting an element between `parents` and `shared_tx_ids` must change `DagVertex::compute_id`:
    let v_left = DagVertex::new(1, author, vec![a, b], vec![c]);
    let v_right = DagVertex::new(1, author, vec![a], vec![b, c]);
    assert_ne!(v_left.id, v_right.id);

    let kps: Vec<Keypair> = (1u8..=4)
        .map(|i| Keypair::from_seed(SignatureScheme::Ed25519, [i; 32]))
        .collect();
    let members = kps
        .iter()
        .map(|kp| QuorumMember {
            address: kp.address(),
            public_key: kp.public_key(),
            weight: 100,
            wan_rtt_ms: 150,
        })
        .collect();
    let mut dag = BftDagEngine::new(QuorumCommittee::new(EpochId(1), members));

    let anchor = DagVertex::new(0, kps[0].address(), vec![], vec![a]);
    assert!(dag.insert_vertex(anchor.clone()));

    // Byzantine validator `kps[0]` spams 3 distinct vertices in Round 1 and 3 in Round 2:
    let mut spam_r1 = Vec::new();
    for tag in 10u8..13 {
        let v = DagVertex::new(
            1,
            kps[0].address(),
            vec![anchor.id],
            vec![Hash32::from_bytes([tag; 32])],
        );
        assert!(dag.insert_vertex(v.clone()));
        spam_r1.push(v.id);
    }
    for tag in 20u8..23 {
        let v = DagVertex::new(
            2,
            kps[0].address(),
            spam_r1.clone(),
            vec![Hash32::from_bytes([tag; 32])],
        );
        assert!(dag.insert_vertex(v));
    }
    // Single validator weight is 100 < 267 threshold: must NOT commit!
    assert!(!dag.has_2f_plus_1_round2_support(&anchor.id));
    assert!(!dag.is_committed_3round(&anchor.id));

    // Add Round 1 and Round 2 support from `kps[1]` and `kps[2]` -> 300 >= 267 commits!
    let r1_v1 = DagVertex::new(1, kps[1].address(), vec![anchor.id], vec![b]);
    let r1_v2 = DagVertex::new(1, kps[2].address(), vec![anchor.id], vec![c]);
    assert!(dag.insert_vertex(r1_v1.clone()));
    assert!(dag.insert_vertex(r1_v2.clone()));

    let r2_v1 = DagVertex::new(2, kps[1].address(), vec![r1_v1.id, r1_v2.id], vec![]);
    let r2_v2 = DagVertex::new(2, kps[2].address(), vec![r1_v1.id, r1_v2.id], vec![]);
    assert!(dag.insert_vertex(r2_v1));
    assert!(dag.insert_vertex(r2_v2));
    assert!(dag.has_2f_plus_1_round2_support(&anchor.id));
    assert!(dag.is_committed_3round(&anchor.id));
}

#[test]
fn elect_from_shares_skips_authors_without_work_and_caps_multi_whale_weights_below_one_third() {
    let seed = domain_hash("TEST.ELECT.SHARES", &[b"epoch-4"]);
    let cfg = xcr_ponc::PoncVmConfig::devnet_profile();
    let mut dag = EpochShareDag::new(EpochId(4), seed, 2, cfg);

    let kps: Vec<Keypair> = (1u8..=5)
        .map(|i| Keypair::from_seed(SignatureScheme::Ed25519, [0x80 + i; 32]))
        .collect();
    let directory: Vec<(Address, PublicKey, u16)> = kps
        .iter()
        .map(|kp| (kp.address(), kp.public_key(), 140))
        .collect();

    // Validators 0..4 submit CPU shares; participant 4 is in the directory but did no work:
    for (i, kp) in kps[..4].iter().enumerate() {
        let sh = xcr_ponc::ComputeShare::mine_cpu_share(
            EpochId(4),
            &seed,
            kp.address(),
            None,
            vec![],
            (i as u64) * 100,
            2,
            &cfg,
        );
        dag.upsert_best_cpu_share(sh).unwrap();
    }

    let comm = QuorumCommittee::elect_from_shares(EpochId(5), &dag, &directory);
    assert_eq!(comm.members().len(), 4);
    assert!(comm.get_member(&kps[4].address()).is_none());
    for m in comm.members() {
        assert!(m.weight <= comm.total_weight() / 3);
        assert!(comm.total_weight() - m.weight >= comm.quorum_threshold());
    }

    // Two-whale settlement (`[5_000, 5_000, 100, 100]`) must still cap EVERY member at `<= total / 3`:
    let two_whales = EpochSettlement {
        epoch: EpochId(4),
        minted_emission: Amount::ZERO,
        worker_fee_pool: Amount::ZERO,
        endurance_drip: Amount::ZERO,
        endurance_deposited: Amount::ZERO,
        burned_fees: Amount::ZERO,
        payouts: vec![
            (kps[0].address(), Amount::ZERO, 5_000),
            (kps[1].address(), Amount::ZERO, 5_000),
            (kps[2].address(), Amount::ZERO, 100),
            (kps[3].address(), Amount::ZERO, 100),
        ],
    };
    let capped_comm =
        QuorumCommittee::elect_from_settlement(EpochId(5), &two_whales, &directory[..4]);
    assert_eq!(capped_comm.members().len(), 4);
    for m in capped_comm.members() {
        assert!(
            m.weight <= capped_comm.total_weight() / 3,
            "member weight {} exceeded total/3 ({})",
            m.weight,
            capped_comm.total_weight() / 3
        );
        assert!(capped_comm.total_weight() - m.weight >= capped_comm.quorum_threshold());
    }
}
