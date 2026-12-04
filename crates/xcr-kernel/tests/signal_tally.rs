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

//! The upgrade-signalling tally every node keeps from its applied seals: compute left running an
//! old release counts for less in the denominator, so it cannot veto an upgrade for ever.

use xcr_consensus::{
    NetworkProfile, RuleSchedule, SIGNAL_VERSION_SHIFT, SignalledDeploymentStatus,
};
use xcr_crypto::{PublicKey, SignatureScheme};
use xcr_kernel::seal::record_seal_signals;
use xcr_ponc::{ComputeShare, WorkProof};
use xcr_types::{Address, EpochId, Hash32};

/// The signalled deployment's bit, its start epoch and the version in force before it.
const BIT: u8 = 0;
const START: u64 = 10;

/// A local schedule at protocol version 8 from epoch 7, with a deployment of version 9
/// signalled on bit 0 during epoch 10 only.
fn schedule() -> RuleSchedule {
    let mut s = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    for epoch in 1..=7 {
        s = s
            .with_local_test_activation(EpochId(epoch), |_| {})
            .unwrap();
    }
    s.with_local_test_signalled_activation(BIT, EpochId(START), 1, 1, |_| {})
        .unwrap()
}

/// A sealed CPU share of `weight` from a miner whose release knows `version` and that does or
/// does not signal for the deployment.
fn sealed(
    author: u8,
    weight: u64,
    version: u32,
    signals: bool,
) -> (ComputeShare, PublicKey, PublicKey) {
    let bits = (version << SIGNAL_VERSION_SHIFT) | if signals { 1 << BIT } else { 0 };
    let share = ComputeShare {
        id: Hash32([author; 32]),
        epoch: EpochId(START),
        author: Address::from_bytes([author; 32]),
        parents: Vec::new(),
        work: WorkProof::CpuVm {
            nonce: 0,
            digest: Hash32::ZERO,
        },
        verified_weight: weight,
        signal_bits: bits,
        reward: None,
    };
    let key = PublicKey {
        scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
        merkle_root: Hash32([author; 32]),
    };
    (share, key, key)
}

fn outcome(no_voter_version: u32) -> SignalledDeploymentStatus {
    let mut rules = schedule();
    assert_eq!(rules.rules_at(EpochId(START)).version, 8);
    // An upgraded miner with 400 signals; one with 1,000 does not.
    let shares = [
        sealed(1, 400, 9, true),
        sealed(2, 1_000, no_voter_version, false),
    ];
    record_seal_signals(&mut rules, EpochId(START), &shares);
    rules.signalled_statuses(EpochId(START + 1))[0]
}

/// Proves CLAIM-SAFE-11: a miner seven versions behind counts for 1/16 of its weight in the
/// upgrade tally, so 400 signalling against its 1,000 reaches 85% and locks in; a miner one
/// version behind keeps its full weight, and the same 400 against it fails.
#[test]
fn stale_releases_are_discounted_in_the_signalling_tally_and_recent_ones_are_not() {
    match outcome(1) {
        SignalledDeploymentStatus::LockedIn { achieved_bps, .. } => {
            // 400 / (400 + 1,000 / 16 = 62).
            assert_eq!(achieved_bps, 400 * 10_000 / 462);
        }
        other => panic!("a stale miner vetoed the upgrade: {other:?}"),
    }
    match outcome(7) {
        SignalledDeploymentStatus::Failed { achieved_bps, .. } => {
            assert_eq!(achieved_bps, 400 * 10_000 / 1_400);
        }
        other => panic!("a recent miner's weight was discounted: {other:?}"),
    }
    // A share that names no version (an older release, or work that carries no signals)
    // counts in full.
    assert!(matches!(
        outcome(0),
        SignalledDeploymentStatus::Failed { .. }
    ));
}
