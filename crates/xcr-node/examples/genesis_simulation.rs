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

//! An end-to-end demonstration of Credits on one machine: mining shares, a live four-socket
//! payment, private proofs, the three-round BFT DAG, the reserve vault and a light client.
//!
//! Run it with `cargo run --release -p xcr-node --example genesis_simulation`. It is also a test
//! (`cargo test -p xcr-node --example genesis_simulation`).
//!
//! It lives outside the node library because it plays the wallet's part as well as the node's, so
//! it needs the wallet SDK, which the node itself does not link.

use std::net::SocketAddr;
use std::thread;
use std::time::{Duration, Instant};

use xcr_consensus::{
    BasketObservation, BftDagEngine, DagVertex, FastPathEngine, FinalityCertificate, ProposalState,
    QuorumCommittee, ReserveVaultEngine, ShardConfig, ShardedFastPathCluster,
    UpgradeGovernanceEngine, assign_validators_to_shards, tx_signing_digest,
};
use xcr_crypto::{Keypair, Scalar, Signature, SignatureScheme, domain_hash};
use xcr_net::{ChannelTag, UdpQuicEndpoint};
use xcr_ponc::{ComputeShare, EpochSettlement, EpochShareDag, PoncVmConfig};
use xcr_sdk::{CreditWallet, MobileLightClient};
use xcr_storage::{PersistentLedger, WalRecord};
use xcr_types::{
    Address, Amount, CredchipStatus, EpochId, Hash32, MaturityMetrics, MonetaryPhase, PocketState,
    Transaction, TransactionKind,
};
use xcr_zk::{
    AuthenticatedStateTree, BulletproofRange64, ConfidentialTransferProof, EpochStateHeader,
    Iso20022Memo, StateLeaf, SuccinctEpochProof,
};

/// Summary produced by an end-to-end Genesis + Live UDP + Confidential ZK + Phase-2 simulation.
#[derive(Clone, Debug)]
pub struct GenesisSimulationSummary {
    pub genesis_premine: Amount,
    pub epoch0_settlement: EpochSettlement,
    pub quorum_threshold: u64,
    pub fast_path_cert: FinalityCertificate,
    pub live_udp_votes_collected: usize,
    pub live_udp_quorum_rtt_us: u128,
    pub confidential_range_proof_verified: bool,
    pub bulletproof_64bit_bytes: usize,
    pub bulletproof_verified: bool,
    pub merchant_zk_verified: bool,
    pub bft_3round_committed: bool,
    pub phase2_basket_target_micros: u64,
    pub phase2_converged_market_micros: u64,
    pub sharded_parallel_txs_settled: u32,
    pub mobile_header_bytes: usize,
    pub mobile_account_proof_bytes: usize,
    pub mobile_light_verified: bool,
    pub archive_revival_proof_bytes: usize,
    pub dormant_account_revived: bool,
    pub compute_upgrade_ratified: bool,
    pub vault_restored_balance: Amount,
    pub credchip_status: CredchipStatus,
}

/// Executes a real multi-thread OS `UdpSocket` 1-RTT quorum round-trip across 4 independent
/// validator sockets bound to `127.0.0.1:<ephemeral>`.
pub fn run_live_udp_quorum_1rtt(
    committee: &QuorumCommittee,
    tx_id: Hash32,
    mut validators: Vec<(Address, Keypair)>,
) -> (usize, u64, u128) {
    let timeout = Duration::from_millis(1_000);
    let mut val_endpoints = Vec::with_capacity(validators.len());
    let mut val_addrs: Vec<SocketAddr> = Vec::with_capacity(validators.len());
    for idx in 0..validators.len() {
        let ep = UdpQuicEndpoint::bind_loopback(0x9000 + idx as u64, timeout)
            .expect("bind validator loopback UDP socket");
        val_addrs.push(ep.local_addr());
        val_endpoints.push(ep);
    }

    let mut client_ep =
        UdpQuicEndpoint::bind_loopback(0x0001, timeout).expect("bind wallet loopback UDP socket");
    let epoch = committee.epoch;

    thread::scope(|s| {
        for (mut ep, (val_addr, mut val_kp)) in val_endpoints.into_iter().zip(validators.drain(..))
        {
            s.spawn(move || {
                if let Ok((client_src, pkt)) = ep.recv_packet()
                    && pkt.frame.channel == ChannelTag::FastPathRequest
                    && pkt.frame.payload.len() == 32
                {
                    let frame = pkt.frame;
                    let mut req_id = [0u8; 32];
                    req_id.copy_from_slice(&frame.payload);
                    let vote_msg = domain_hash(
                        "XCR.CONSENSUS.FAST_VOTE.V1",
                        &[&epoch.0.to_le_bytes(), &req_id],
                    );
                    let sig = val_kp.sign(vote_msg.as_bytes()).to_bytes();
                    let mut reply_payload = Vec::with_capacity(32 + sig.len());
                    reply_payload.extend_from_slice(val_addr.as_bytes());
                    reply_payload.extend_from_slice(&sig);

                    let _ = ep.send_1rtt_raw(client_src, ChannelTag::FastPathVote, &reply_payload);
                }
            });
        }

        let start = Instant::now();
        for &peer in &val_addrs {
            client_ep
                .send_1rtt_raw(peer, ChannelTag::FastPathRequest, tx_id.as_bytes())
                .expect("broadcast 1-RTT FastPathRequest over UDP");
        }

        let threshold = committee.quorum_threshold();
        let vote_msg = domain_hash(
            "XCR.CONSENSUS.FAST_VOTE.V1",
            &[&epoch.0.to_le_bytes(), tx_id.as_bytes()],
        );
        let mut signed_weight = 0u64;
        let mut votes_collected = 0usize;
        let mut quorum_rtt_us = 0u128;

        for _ in 0..val_addrs.len() {
            let (_, pkt) = client_ep.recv_packet().expect("receive UDP FastPathVote");
            let frame = pkt.frame;
            if frame.channel == ChannelTag::FastPathVote && frame.payload.len() > 32 {
                let mut addr_bytes = [0u8; 32];
                addr_bytes.copy_from_slice(&frame.payload[..32]);
                let voter = Address::from_bytes(addr_bytes);
                if let Some(sig) = Signature::from_bytes(&frame.payload[32..])
                    && let Some(member) = committee.get_member(&voter)
                    && member.public_key.verify(vote_msg.as_bytes(), &sig)
                {
                    votes_collected += 1;
                    signed_weight = signed_weight.saturating_add(member.weight);
                    if quorum_rtt_us == 0 && signed_weight >= threshold {
                        quorum_rtt_us = start.elapsed().as_micros().max(1);
                    }
                }
            }
        }

        (votes_collected, signed_weight, quorum_rtt_us)
    })
}

/// Runs a complete, deterministic multi-node lifecycle exercising every subsystem:
/// PoNC Share-DAG, Curve25519 Pedersen Range Proofs, Live 4-Socket UDP 1-RTT Finality,
/// Privacy Pool Proofs of Innocence, 3-Round BFT DAG, Vault Recovery, and Phase-2 PID Vaults.
pub fn run_genesis_simulation() -> GenesisSimulationSummary {
    // Every signature in the simulation is made for the local devnet.
    let chain = xcr_consensus::NetworkProfile::LocalDevnet.chain_domain();

    // 1. Constitutional Fair-Launch Invariant: Genesis Premine == 0.000000 XCR.
    let MonetaryPhase::Phase1Bootstrap {
        circulating_supply: genesis_premine,
        ..
    } = (MonetaryPhase::Phase1Bootstrap {
        epoch: EpochId(0),
        circulating_supply: Amount::ZERO,
        total_burned: Amount::ZERO,
    })
    else {
        unreachable!()
    };
    assert_eq!(genesis_premine, Amount::ZERO);

    // 2. Epoch 0 Fair-Launch PoNC + Protocol-Native Share-DAG (3 consumer laptops + 1 ZK server).
    let vm_cfg = PoncVmConfig::devnet_profile();
    let epoch0_seed = domain_hash("XCR.GENESIS.SEED.V1", &[b"Credits-For-All-Block-0"]);
    let mut dag = EpochShareDag::new(EpochId(0), epoch0_seed, 3, vm_cfg);

    let v_laptop_1 = Keypair::from_seed(SignatureScheme::Ed25519, [0x01; 32]);
    let v_laptop_2 = Keypair::from_seed(SignatureScheme::Ed25519, [0x02; 32]);
    let v_laptop_3 = Keypair::from_seed(SignatureScheme::Ed25519, [0x03; 32]);
    let v_zk_server = Keypair::from_seed(SignatureScheme::Ed25519, [0x04; 32]);

    let s1 = ComputeShare::mine_cpu_share(
        EpochId(0),
        &epoch0_seed,
        v_laptop_1.address(),
        None,
        vec![],
        0,
        3,
        &vm_cfg,
    );
    dag.submit_share(s1.clone()).expect("valid laptop #1 share");

    let s2 = ComputeShare::mine_cpu_share(
        EpochId(0),
        &epoch0_seed,
        v_laptop_2.address(),
        None,
        vec![s1.id],
        50,
        3,
        &vm_cfg,
    );
    dag.submit_share(s2.clone()).expect("valid laptop #2 share");

    let s3 = ComputeShare::mine_cpu_share(
        EpochId(0),
        &epoch0_seed,
        v_laptop_3.address(),
        None,
        vec![s1.id, s2.id],
        120,
        3,
        &vm_cfg,
    );
    dag.submit_share(s3.clone()).expect("valid laptop #3 share");

    let state_root = domain_hash("XCR.EPOCH0.ROOT", &[s1.id.as_bytes(), s2.id.as_bytes()]);
    let s4 = ComputeShare::new_zk_prover_share(
        EpochId(0),
        &epoch0_seed,
        v_zk_server.address(),
        None,
        vec![s2.id, s3.id],
        150,
        state_root,
    );
    dag.submit_share(s4).expect("valid server ZK share");

    let epoch0_settlement = dag.settle_epoch(Amount::ZERO);

    // 3. Elect Epoch 1 Rolling 4-Node Quorum (`3f + 1 = 4, f = 1`) from Epoch 0 Share-DAG merit.
    let directory = vec![
        (v_laptop_1.address(), v_laptop_1.public_key(), 145u16),
        (v_laptop_2.address(), v_laptop_2.public_key(), 165u16),
        (v_laptop_3.address(), v_laptop_3.public_key(), 185u16),
        (v_zk_server.address(), v_zk_server.public_key(), 230u16),
    ];
    let committee =
        QuorumCommittee::elect_from_settlement(EpochId(1), &epoch0_settlement, &directory);
    let quorum_threshold = committee.quorum_threshold();

    // 4. Initialize Alice's Earned Wallet (`Pocket & Vault`) + Merchant's Wallet.
    let alice_earned = epoch0_settlement.payouts[0].1;
    let mut alice = CreditWallet::from_master_seed(
        [0xa1; 32],
        alice_earned,
        Amount::from_credits(25).expect("valid limit"),
        Amount::from_credits(500).expect("valid vault"),
        86_400_000,
    );
    let merchant = CreditWallet::from_master_seed(
        [0xb2; 32],
        Amount::ZERO,
        Amount::from_credits(100).expect("valid limit"),
        Amount::ZERO,
        86_400_000,
    );

    // 5. Curve25519 Pedersen Confidential Transfer Proof + AOS Zero-Knowledge Range Proofs!
    let spend_amount = Amount::from_chips(495).expect("4.95 XCR");
    let fee_amount = Amount::from_bits(500); // 0.000500 XCR
    let change_amount = alice_earned
        .checked_sub(spend_amount)
        .unwrap()
        .checked_sub(fee_amount)
        .unwrap();
    let input_blind = Scalar::hash_from_parts("XCR.DEMO.IN_BLIND", &[b"epoch0-payout"]);
    let ct_proof = ConfidentialTransferProof::create(
        &[(alice_earned, input_blind)],
        &[(spend_amount, 32), (change_amount, 32)],
        fee_amount,
        &[0x77; 32],
    )
    .expect("construct Pedersen confidential transfer proof");
    let confidential_range_proof_verified = ct_proof.verify();

    // 5b. Logarithmic 64-bit Inner-Product Bulletproof (`672 bytes` vs `8,192 bytes` uncompressed):
    let bp_gamma = Scalar::hash_from_parts("XCR.DEMO.BP_GAMMA", &[b"spend-note-64"]);
    let (bp_commit, bp_proof) = BulletproofRange64::prove(spend_amount, bp_gamma, 64, &[0x88; 32])
        .expect("64-bit BulletproofRange64");
    let bulletproof_64bit_bytes = bp_proof.to_bytes().len();
    let bulletproof_verified = bp_proof.verify(&bp_commit, 64);

    // 6. Zero-knowledge Proof of Innocence for a shielded-pool payment, checked by the merchant
    //    at the edge, plus an Encrypted ISO-20022 Commercial Receipt.
    let merchant_zk_verified = pool_payment_proof_of_innocence_verifies();
    let invoice_memo = Iso20022Memo {
        message_id: "REMT-2027-0042".to_owned(),
        purpose_code: *b"GDDS",
        jurisdiction: "CH".to_owned(),
        invoice_ref: "COFFEE-42".to_owned(),
        tax_amount: Amount::from_chips(45).expect("0.45 XCR VAT"),
    };

    let payment = alice.build_fast_payment(
        &chain,
        &merchant.stealth_meta_address(),
        spend_amount,
        fee_amount,
        Some(invoice_memo),
    );

    // 7. Live Multi-Thread OS UDP Socket 1-RTT Quorum Fanout + State Finality!
    let udp_validators = vec![
        (v_laptop_1.address(), v_laptop_1.clone()),
        (v_laptop_2.address(), v_laptop_2.clone()),
        (v_laptop_3.address(), v_laptop_3.clone()),
        (v_zk_server.address(), v_zk_server.clone()),
    ];
    let (live_udp_votes_collected, udp_weight, live_udp_quorum_rtt_us) =
        run_live_udp_quorum_1rtt(&committee, payment.transaction.id, udp_validators);
    assert!(udp_weight >= quorum_threshold);

    let mut fast_engine = FastPathEngine::new(committee.clone(), chain);
    fast_engine.register_pocket(alice.pocket_public_key(), alice.pocket.clone());
    let mut quorum_signers = vec![
        (v_laptop_1.address(), v_laptop_1),
        (v_laptop_2.address(), v_laptop_2),
        (v_laptop_3.address(), v_laptop_3),
        (v_zk_server.address(), v_zk_server),
    ];
    let fast_path_cert = fast_engine
        .execute_1rtt_transfer(&payment.transaction, &mut quorum_signers, 1)
        .expect("1-RTT Fast-Path finality");

    assert!(
        merchant
            .scan_stealth_output(&payment.stealth_output)
            .is_some()
    );

    // 8. 3-Round Uncertified BFT DAG + Savings Vault Wrench-Attack Defense.
    let mut bft_dag = BftDagEngine::new(committee.clone());
    let r0_anchor = DagVertex::new(0, quorum_signers[0].0, vec![], vec![payment.transaction.id]);
    bft_dag.insert_vertex(r0_anchor.clone());
    let r1_a = DagVertex::new(1, quorum_signers[0].0, vec![r0_anchor.id], vec![]);
    let r1_b = DagVertex::new(1, quorum_signers[1].0, vec![r0_anchor.id], vec![]);
    let r1_c = DagVertex::new(1, quorum_signers[2].0, vec![r0_anchor.id], vec![]);
    bft_dag.insert_vertex(r1_a.clone());
    bft_dag.insert_vertex(r1_b.clone());
    bft_dag.insert_vertex(r1_c.clone());
    let r2_a = DagVertex::new(
        2,
        quorum_signers[0].0,
        vec![r1_a.id, r1_b.id, r1_c.id],
        vec![],
    );
    let r2_b = DagVertex::new(
        2,
        quorum_signers[1].0,
        vec![r1_a.id, r1_b.id, r1_c.id],
        vec![],
    );
    let r2_c = DagVertex::new(
        2,
        quorum_signers[2].0,
        vec![r1_a.id, r1_b.id, r1_c.id],
        vec![],
    );
    bft_dag.insert_vertex(r2_a);
    bft_dag.insert_vertex(r2_b);
    bft_dag.insert_vertex(r2_c);
    let bft_3round_committed = bft_dag.is_committed_3round(&r0_anchor.id);

    let duress_wid = alice
        .queue_vault_withdrawal(
            Address::from_bytes([0xee; 32]),
            Amount::from_credits(400).expect("duress amount"),
            1_000_000,
        )
        .expect("queued into 24h timelock");
    alice
        .emergency_cancel_vault_withdrawal(duress_wid)
        .expect("emergency cancel restores vault");

    // 9. Phase-2 Over-Collateralized Reserve Vault + Integer PID Global CPI Basket Stabilization.
    let mut reserve_engine = ReserveVaultEngine::new(1_000_000);
    assert!(reserve_engine.try_unlock_phase2(&MaturityMetrics {
        active_compute_nodes: 15_000,
        distinct_autonomous_systems: 650,
        consecutive_deep_epochs: 50_000,
    }));
    let w_of = |addr: Address| -> u64 { committee.get_member(&addr).map_or(800, |m| m.weight) };
    let basket_obs = vec![
        BasketObservation {
            validator: quorum_signers[0].0,
            weight: w_of(quorum_signers[0].0),
            shelter_materials_micros: 1_003_000,
            food_staples_micros: 1_001_000,
            energy_kwh_micros: 1_002_000,
            healthcare_micros: 1_001_500,
            education_micros: 1_001_200,
            compute_bandwidth_micros: 999_000,
            scientific_research_micros: 1_002_500,
            emergency_resilience_micros: 1_001_800,
            entertainment_micros: 1_000_500,
        },
        BasketObservation {
            validator: quorum_signers[1].0,
            weight: w_of(quorum_signers[1].0),
            shelter_materials_micros: 1_002_800,
            food_staples_micros: 1_001_200,
            energy_kwh_micros: 1_002_200,
            healthcare_micros: 1_001_600,
            education_micros: 1_001_100,
            compute_bandwidth_micros: 999_200,
            scientific_research_micros: 1_002_400,
            emergency_resilience_micros: 1_001_700,
            entertainment_micros: 1_000_600,
        },
        BasketObservation {
            validator: quorum_signers[2].0,
            weight: w_of(quorum_signers[2].0),
            shelter_materials_micros: 1_003_000,
            food_staples_micros: 1_001_000,
            energy_kwh_micros: 1_001_800,
            healthcare_micros: 1_001_400,
            education_micros: 1_001_200,
            compute_bandwidth_micros: 999_000,
            scientific_research_micros: 1_002_600,
            emergency_resilience_micros: 1_001_800,
            entertainment_micros: 1_000_500,
        },
    ];
    let phase2_basket_target_micros = reserve_engine
        .oracle
        .update_from_quorum(EpochId(50_001), &basket_obs, quorum_threshold)
        .expect("trimmed-median basket quorum update");

    reserve_engine
        .open_vault(
            alice.pocket_address(),
            Amount::from_credits(250).unwrap(),
            Amount::from_credits(100).unwrap(),
            phase2_basket_target_micros,
        )
        .expect("open 250% over-collateralized Reserve Vault");

    let mut market_micros = 940_000i128; // -6% demand shock
    for _ in 0..60 {
        let (rate_bps, _) = reserve_engine
            .pid
            .step(phase2_basket_target_micros, market_micros as u64);
        market_micros += (rate_bps as i128 - 200) * 8;
    }

    let credchip_status = alice.credchip_status(merchant_zk_verified, true);

    // 10. Stage-2 Horizontal 4-Shard Multi-Core Parallel Wave + Mobile Light-Client Verification!
    let shard_cfg = ShardConfig::new(2).expect("4 shards");
    let shard_committees = assign_validators_to_shards(
        EpochId(1),
        &epoch0_seed,
        fast_engine.committee.members(),
        shard_cfg,
        4,
    );
    let mut shard_signers: Vec<Vec<(Address, Keypair)>> = shard_committees
        .iter()
        .map(|comm| {
            comm.members()
                .iter()
                .map(|m| {
                    let kp = quorum_signers
                        .iter()
                        .find(|(a, _)| *a == m.address)
                        .unwrap()
                        .1
                        .clone();
                    (m.address, kp)
                })
                .collect()
        })
        .collect();
    let mut sharded_cluster = ShardedFastPathCluster::new(shard_cfg, shard_committees, chain);
    let mut wave_txs = Vec::with_capacity(8);
    let mut state_leaves = Vec::with_capacity(8);
    for idx in 0u8..8 {
        let mut w_kp = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0xc0 + idx; 32]);
        let (_, w_addr) = sharded_cluster.register_pocket(
            w_kp.public_key(),
            PocketState::new(
                Amount::from_credits(20).unwrap(),
                Amount::from_credits(25).unwrap(),
            ),
        );
        let kind = TransactionKind::FastTransfer {
            from: w_addr,
            to_stealth: Address::from_bytes([0xd0 + idx; 32]),
            stealth_view_tag: idx,
            amount: Amount::from_credits(2).unwrap(),
            fee: Amount::from_bits(500),
            nonce: 0,
            commitment: Hash32::from_bytes([0xee; 32]),
            innocence_nullifier: None,
        };
        let tid = tx_signing_digest(&chain, &kind);
        let sig = w_kp.sign(tid.as_bytes()).to_bytes();
        wave_txs.push(Transaction {
            id: tid,
            kind,
            signature_bytes: sig,
        });
        state_leaves.push(StateLeaf {
            address: w_addr,
            balance: Amount::from_bits(17_999_500),
            nonce: 1,
            daily_limit: xcr_types::DEFAULT_POCKET_DAILY_LIMIT,
            daily_spent: Amount::ZERO,
            current_day: 0,
        });
    }
    let wave = sharded_cluster.execute_parallel_wave(&wave_txs, &mut shard_signers, 1);
    let sharded_parallel_txs_settled: u32 =
        wave.shard_roots.iter().map(|r| r.settled_tx_count).sum();

    let state_tree = AuthenticatedStateTree::build(state_leaves.clone());
    let mut mobile_client = MobileLightClient::from_genesis();
    let epoch1_hdr = EpochStateHeader {
        epoch: EpochId(1),
        prev_header_hash: Hash32::ZERO,
        prev_state_root: Hash32::ZERO,
        new_state_root: state_tree.root(),
        shard_roots_merkle: wave.global_shard_merkle_root,
        circulating_supply: Amount::from_bits(99_999_850),
        total_burned: Amount::from_bits(150),
        verified_tx_count: sharded_parallel_txs_settled + 1,
        next_committee_root: Hash32::ZERO,
    };
    let epoch1_proof = SuccinctEpochProof::prove_epoch_transition(
        &mobile_client.inductive_chain_seal,
        Amount::ZERO,
        Scalar::ZERO,
        Amount::from_credits(100).unwrap(),
        Amount::from_bits(150),
        Scalar::from_u64(777),
        &epoch1_hdr,
        &mut quorum_signers,
    )
    .expect("generate succinct epoch transition proof");
    mobile_client
        .verify_and_advance(&epoch1_hdr, &epoch1_proof, &fast_engine.committee)
        .expect("mobile light client advances in 188B header");
    let (sample_leaf, sample_branch) = state_tree.prove(&state_leaves[0].address).unwrap();
    let mobile_account_proof_bytes = sample_branch.to_bytes().len();
    let mobile_light_verified = mobile_client.verify_my_account(&sample_leaf, &sample_branch);

    // 11. Self-Sustaining Protocol: Dormant Cold-Archival Revival + >=85% Compute Ratification!
    let mut tmp_wal_dir = std::env::temp_dir();
    tmp_wal_dir.push(format!("xcr_sim_archive_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_wal_dir);
    let mut archive_ledger =
        PersistentLedger::open(tmp_wal_dir.join("sim_archive.wal")).expect("open sim WAL");
    let dormant_kp = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x99; 32]);
    let dormant_addr = dormant_kp.address();
    archive_ledger
        .append(WalRecord::UpsertPocket {
            address: dormant_addr,
            public_key: dormant_kp.public_key(),
            state: PocketState::new(
                Amount::from_credits(75).unwrap(),
                Amount::from_credits(25).unwrap(),
            ),
        })
        .expect("insert dormant pocket");
    let archive_tree = archive_ledger
        .archive_pockets(&[dormant_addr], EpochId(1_500_000), false)
        .expect("archive record written")
        .expect("compact dormant pocket into 32B root")
        .tree;
    let (archived_leaf, archive_proof) = archive_tree.prove(&dormant_addr).unwrap();
    let archive_revival_proof_bytes = archive_proof.byte_len();
    let dormant_account_revived = archive_ledger
        .revive_archived_pocket(archive_tree.root(), &archived_leaf, &archive_proof, None)
        .is_ok()
        && archive_ledger.pockets[&dormant_addr].state.balance == Amount::from_credits(75).unwrap();
    let _ = std::fs::remove_dir_all(&tmp_wal_dir);

    let mut gov = UpgradeGovernanceEngine::new();
    let xip_id = domain_hash("XCR.GOVERNANCE.XIP.V1", &[b"XIP-01-PQ-FALCON"]);
    gov.register_proposal(
        xip_id,
        "XIP-01: Next-Gen PQ Guardian Agility".to_owned(),
        domain_hash("XCR.SPEC", &[b"spec-v1"]),
        EpochId(10),
        4,
        4,
    );
    for ep in 10..14 {
        gov.on_epoch_finalized(EpochId(ep), 1_000, &[(xip_id, 900)]);
    }
    gov.on_epoch_finalized(EpochId(18), 1_000, &[]);
    let compute_upgrade_ratified = matches!(
        gov.proposal(&xip_id).map(|p| p.state),
        Some(ProposalState::Activated {
            activated_at_epoch: EpochId(18)
        })
    );

    GenesisSimulationSummary {
        genesis_premine,
        epoch0_settlement,
        quorum_threshold,
        fast_path_cert,
        live_udp_votes_collected,
        live_udp_quorum_rtt_us,
        confidential_range_proof_verified,
        bulletproof_64bit_bytes,
        bulletproof_verified,
        merchant_zk_verified,
        bft_3round_committed,
        phase2_basket_target_micros,
        phase2_converged_market_micros: market_micros as u64,
        sharded_parallel_txs_settled,
        mobile_header_bytes: mobile_client.verified_headers_bytes,
        mobile_account_proof_bytes,
        mobile_light_verified,
        archive_revival_proof_bytes,
        dormant_account_revived,
        compute_upgrade_ratified,
        vault_restored_balance: alice.vault.balance,
        credchip_status,
    }
}

fn main() {
    let report = run_genesis_simulation();

    println!("==========================================================================");
    println!("  Credits (∀ / XCR) — v0.3 Live UDP, 672B Bulletproof & Phase-2 Node");
    println!(
        "  Mainnet Epoch 0 Target: {} ({})",
        xcr_consensus::MAINNET_GENESIS_ISO8601,
        xcr_consensus::NetworkProfile::Mainnet.chain_id()
    );
    println!("==========================================================================");
    println!(
        "  [1] Fair Launch Premine          : {} (100% earned from Block 0)",
        report.genesis_premine.format_symbolic()
    );
    println!(
        "  [2] Epoch 0 Share-DAG Minted     : {} across {} pool-free nodes",
        report.epoch0_settlement.minted_emission.format_symbolic(),
        report.epoch0_settlement.payouts.len()
    );
    for (idx, (worker, reward, weight)) in report.epoch0_settlement.payouts.iter().enumerate() {
        println!(
            "      - Worker #{} ({})    : {} (weight={})",
            idx + 1,
            worker,
            reward.format_symbolic(),
            weight
        );
    }
    println!(
        "  [3] Live 4-Socket UDP 1-RTT      : {} us loopback ({} UDP votes, estimated WAN p67={} ms)",
        report.live_udp_quorum_rtt_us,
        report.live_udp_votes_collected,
        report.fast_path_cert.estimated_latency_ms
    );
    println!(
        "      - Closed-Loop 70/15/15 Fee     : worker={} (70%) | endurance={} (15%) | burned={} (15%)",
        report.fast_path_cert.fee_split.worker_reward,
        report.fast_path_cert.fee_split.endurance_deposit,
        report.fast_path_cert.fee_split.burned
    );
    println!(
        "  [4] 64-Bit Logarithmic Bulletprf : verified={} ({} B wire, 12.2x smaller)",
        report.bulletproof_verified && report.confidential_range_proof_verified,
        report.bulletproof_64bit_bytes
    );
    println!(
        "  [5] Edge ZK Proof of Innocence   : verified={} (L1 remains 100% unfreezable)",
        report.merchant_zk_verified
    );
    println!(
        "  [6] 3-Round Shared BFT DAG       : committed={}",
        report.bft_3round_committed
    );
    println!(
        "  [7] Phase-2 Basket PID Vault     : target={} -> converged={} (>=200% CR)",
        report.phase2_basket_target_micros, report.phase2_converged_market_micros
    );
    println!(
        "  [8] Vault Emergency Cancel       : restored {} (24h wrench-attack shield)",
        report.vault_restored_balance.format_symbolic()
    );
    println!(
        "  [9] 4-Shard Parallel + Light SDK : {} txs settled | {}B hdr + {}B Merkle verified={}",
        report.sharded_parallel_txs_settled,
        report.mobile_header_bytes,
        report.mobile_account_proof_bytes,
        report.mobile_light_verified
    );
    println!(
        "  [10] Self-Sustaining Longevity   : dormant_revived={} ({}B proof) | >=85% compute_gov={}",
        report.dormant_account_revived,
        report.archive_revival_proof_bytes,
        report.compute_upgrade_ratified
    );
    println!(
        "  [11] Credchip 4-Dot Status       : {}/4 active dots [Pocket · Vault · ZK · Node]",
        report.credchip_status.active_dots()
    );
    println!("==========================================================================");
}

/// A shielded-pool payment from a note in a published clean-deposit set, with the STARK
/// clean-origin proof bound to the note it spends, as the merchant verifies it.
fn pool_payment_proof_of_innocence_verifies() -> bool {
    use xcr_stark::pool::{NoteTree, SpendingKey, create_note};
    use xcr_stark::pool_air::SpendInput;
    use xcr_stark::pool_innocence::{CleanSet, prove_pool_innocence, verify_pool_innocence};
    use xcr_stark::pool_tx::build_pool_tx;

    let chain = xcr_types::ChainDomain::new("xcr-genesis-simulation", Hash32([0x5e; 32]));
    let alice = SpendingKey::from_seed(&[0x33; 32]);
    let merchant = SpendingKey::from_seed(&[0x34; 32]);
    let (note, enc) =
        create_note(&alice.address(), 50_000, b"payroll", &[0x35; 32]).expect("clean payroll note");
    let mut pool = NoteTree::new();
    let position = pool.append(enc.cm);
    let clean = CleanSet::from_notes(&[(enc.cm, position)]);
    let input = SpendInput {
        note,
        position,
        path: pool.path(position).expect("pool path"),
        ask: alice.ask,
        nk: alice.nk,
    };
    let out =
        create_note(&merchant.address(), 49_990, b"COFFEE-42", &[0x36; 32]).expect("merchant note");
    let Ok(tx) = build_pool_tx(
        &chain,
        pool.root(),
        std::slice::from_ref(&input),
        &[out],
        10,
        None,
        None,
        [0x37; 32],
    ) else {
        return false;
    };
    let leaf = clean
        .leaf(&enc.cm, position)
        .expect("note is in the clean set");
    prove_pool_innocence(&chain, &tx, &[input], &[leaf], clean.root(), [0x38; 32])
        .is_ok_and(|poi| verify_pool_innocence(&chain, &tx, &poi, &[clean.root()]).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn end_to_end_live_udp_pedersen_and_phase2_simulation_succeeds() {
        let summary = run_genesis_simulation();
        assert_eq!(summary.genesis_premine, Amount::ZERO);
        assert_eq!(summary.epoch0_settlement.payouts.len(), 4);
        assert_eq!(summary.live_udp_votes_collected, 4);
        assert!(summary.live_udp_quorum_rtt_us > 0);
        assert!(summary.fast_path_cert.estimated_latency_ms <= 250);
        assert!(summary.confidential_range_proof_verified);
        assert!(summary.merchant_zk_verified);
        assert!(summary.bft_3round_committed);
        assert!(
            (summary.phase2_converged_market_micros as i128
                - summary.phase2_basket_target_micros as i128)
                .abs()
                < 5_000
        );
        assert_eq!(
            summary.vault_restored_balance,
            Amount::from_credits(500).unwrap()
        );
        assert!(summary.dormant_account_revived);
        assert!(summary.archive_revival_proof_bytes < 256);
        assert!(summary.compute_upgrade_ratified);
        assert_eq!(summary.credchip_status.active_dots(), 4);
    }
}
