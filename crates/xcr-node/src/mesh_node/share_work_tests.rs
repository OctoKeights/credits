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

//! Which work a node takes into its Share-DAG and its seals.

use super::*;

/// Earn-only work as phones once mined it: the VM run for a worker derived from the author,
/// meeting the practice network's difficulty.
fn earn_only_share(seed: &Hash32, author: Address) -> ComputeShare {
    let cfg = PoncVmConfig::devnet_profile();
    let worker =
        Address::from_bytes(domain_hash("XCR.PONC.EARN_ONLY_WORKER.V1", &[author.as_bytes()]).0);
    let (nonce, digest) = (0..10_000u64)
        .map(|n| (n, execute_ponc_vm(seed, &worker, n, 0, &cfg)))
        .find(|(_, d)| xcr_ponc::canonical_cpu_share_weight(d, 3) > 0)
        .expect("a share within 10,000 nonces");
    ComputeShare {
        id: domain_hash("TEST.EARN_ONLY.ID", &[digest.as_bytes()]),
        epoch: EpochId(0),
        author,
        parents: Vec::new(),
        work: WorkProof::EarnOnlyCpu { nonce, digest },
        verified_weight: xcr_ponc::canonical_cpu_share_weight(&digest, 3),
        signal_bits: 0,
        reward: None,
    }
}

/// Proves CLAIM-MINE-01.
/// Mining is for nodes. No network, the practice and local ones included, takes earn-only work:
/// not from a peer's gossip, not in catch-up, and not in a seal, even next to a node's own work.
#[test]
fn no_network_accepts_earn_only_work() {
    let seed = Hash32::from_bytes([0x5a; 32]);
    let node = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x61; 32]);
    let phone = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x62; 32]);
    let (node_pk, phone_pk) = (node.public_key(), phone.public_key());
    let earn = earn_only_share(&seed, phone.address());
    let cfg = PoncVmConfig::devnet_profile();
    let node_share =
        ComputeShare::mine_cpu_share(EpochId(0), &seed, node.address(), None, vec![], 0, 3, &cfg);

    for network in [
        NetworkProfile::Mainnet,
        NetworkProfile::TestnetBeta,
        NetworkProfile::LocalDevnet,
    ] {
        let rules = RuleSchedule::for_network(network);
        let mut dag = new_share_dag(&rules, EpochId(0), seed);
        let mut meta = BTreeMap::new();
        assert_eq!(
            dag.precheck_share_header(&earn),
            Err(xcr_ponc::ShareError::EarnOnlyRefused),
            "{network:?}"
        );
        assert!(
            !take_peer_share(
                &rules,
                EpochId(0),
                &mut dag,
                &mut meta,
                &earn,
                phone_pk,
                phone_pk
            ),
            "{network:?} took earn-only work from a peer"
        );
        assert!(meta.is_empty() && dag.shares().is_empty(), "{network:?}");

        let sealed = vec![
            (node_share.clone(), node_pk, node_pk),
            (earn.clone(), phone_pk, phone_pk),
        ];
        let Err(e) = verify_seal_shares(&rules, EpochId(0), &seed, &[], &sealed) else {
            panic!("{network:?} accepted a seal carrying earn-only work");
        };
        assert!(e.to_string().contains("earn-only"), "{network:?}: {e}");
    }

    // The same seal without the earn-only share is fine where this test's work is enough.
    for network in [NetworkProfile::TestnetBeta, NetworkProfile::LocalDevnet] {
        let rules = RuleSchedule::for_network(network);
        let sealed = vec![(node_share.clone(), node_pk, node_pk)];
        let verified = verify_seal_shares(&rules, EpochId(0), &seed, &[], &sealed)
            .unwrap_or_else(|e| panic!("{network:?}: {e}"));
        assert_eq!(verified.voting_author_count(), 1);
    }
}

/// Proves CLAIM-SAFE-01.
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

/// A short Mainnet seal is still checked at the 10-bit floor. Listing fewer shares than
/// the target must not drop the check to the 3-bit emergency floor: the proposer chooses
/// how many shares to list.
#[test]
fn a_short_mainnet_seal_still_needs_the_ten_bit_floor() {
    let seed = Hash32::from_bytes([0x3b; 32]);
    let cfg = PoncVmConfig::devnet_profile();
    let node = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x63; 32]);
    let share = (0..4_000u64)
        .find_map(|n| {
            let share = ComputeShare::try_cpu_share_at_nonce(
                EpochId(0),
                &seed,
                node.address(),
                None,
                vec![],
                n,
                3,
                &cfg,
            )?;
            let WorkProof::CpuVm { digest, .. } = &share.work else {
                return None;
            };
            (digest.leading_zeros() < 10).then_some(share)
        })
        .expect("a share below the mainnet floor");
    let rules = RuleSchedule::for_network(NetworkProfile::Mainnet);
    let pk = node.public_key();
    let Err(err) = verify_seal_shares(&rules, EpochId(0), &seed, &[], &[(share, pk, pk)]) else {
        panic!("a 3-bit mainnet seal was accepted");
    };
    assert!(err.to_string().contains("PoNC"), "{err}");
}
