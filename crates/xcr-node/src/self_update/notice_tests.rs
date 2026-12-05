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

//! The notice period and public countdown (`docs/UPGRADES.md` §12 item 5): no release installs
//! before its shadow run has passed, in any mode, and `node-update-status` shows where it
//! stands and when it may install; a rule change at a fixed epoch shows the epochs left.

use super::*;

/// Proves CLAIM-UPG-05.
#[test]
fn no_release_installs_without_its_notice_and_the_countdown_is_public() {
    let dir = env::temp_dir().join(format!("xcr_upgrade_notice_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let rel_seed = [0x6d; 32];
    let build = xcr_types::BUILD_NUMBER + 5;
    let art = NodeBinaryArtifact::from_binary(PlatformTarget::MacosX86_64, &[0x2b; 40_000], None)
        .unwrap();
    let (manifest, _) = NodeReleaseManifest::sign(
        &rel_seed,
        format!("0.6.{build}.0"),
        build,
        1,
        0,
        None,
        10,
        "notice test release",
        vec![art],
    )
    .unwrap();
    let staged = dir.join("staged-xcr-node");
    fs::write(&staged, b"bin").unwrap();
    let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);

    for mode in [
        AutoUpdateMode::Eager,
        AutoUpdateMode::Canary,
        AutoUpdateMode::LockedIn,
    ] {
        let node_dir = dir.join(mode.as_str());
        let mut node = NodeSwarmUpdater::open(
            node_dir,
            Address([7; 32]),
            mode,
            ReleaseAuthority::single_signer(&rel_seed),
        )
        .with_network(NetworkProfile::LocalDevnet)
        .with_handover_rules(ReleaseHandoverRules {
            window_epochs: 1,
            grace_epochs: 0,
        });
        assert_eq!(
            node.ingest_manifest(&manifest.to_manifest_text(), 3),
            Ok(true)
        );
        // The keys sent it. One miner signals for the build, so the install rule is met.
        // The shadow run has not passed, so it still does not install.
        let mut miner = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x41; 32]);
        node.on_epoch_sealed(1, &[(miner.address(), 1)], None);
        let signal = xcr_release::ReleaseBuildSignal::sign(
            &mut miner,
            manifest.reproducible_build_hash(),
            Hash32([4; 32]),
            Hash32([5; 32]),
        )
        .unwrap();
        assert_eq!(node.ingest_release_document(&signal.to_text(), 1), Ok(true));
        node.staged_verified_exes.insert(build, staged.clone());

        // Checked and staged, but its shadow run has not passed: it does not install, however
        // long it waits, and the status says why.
        for epoch in [3, 100, 100_000] {
            assert!(
                node.ready_to_apply(epoch, &rules, &[]).is_none(),
                "{mode:?}"
            );
        }
        let st = node.status_snapshot(EpochId(10), &rules, &[]);
        assert_eq!(st.canary_wave, "checked; shadow run waiting", "{mode:?}");
        assert_eq!(st.latest_seen_build, build);

        // Once it passes at epoch 500 the waves count from there: the status gives the epoch
        // this node may install, never before the pass, and it installs then and not earlier.
        node.pass_safeguards_for_test(build, 500);
        let st = node.status_snapshot(EpochId(500), &rules, &[]);
        assert!(
            st.rollout_unlock_epoch >= 500,
            "{mode:?}: {}",
            st.rollout_unlock_epoch
        );
        if st.rollout_unlock_epoch > 500 {
            assert!(
                node.ready_to_apply(st.rollout_unlock_epoch - 1, &rules, &[])
                    .is_none()
            );
        }
        let (path, applied) = node
            .ready_to_apply(st.rollout_unlock_epoch, &rules, &[])
            .unwrap_or_else(|| panic!("{mode:?} did not install at its epoch"));
        assert_eq!((path, applied.build_number), (staged.clone(), build));
    }

    // A rule change at a fixed epoch counts down in public.
    let fixed = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
        .with_local_test_activation(EpochId(2_000), |r| r.min_base_fee_bits += 1)
        .unwrap();
    let node = NodeSwarmUpdater::open(
        dir.join("countdown"),
        Address([8; 32]),
        AutoUpdateMode::Canary,
        ReleaseAuthority::single_signer(&rel_seed),
    );
    let st = node.status_snapshot(EpochId(560), &fixed, &[]);
    assert!(
        st.signalled_summary
            .contains("active@2000 (in 1440 epochs)"),
        "{}",
        st.signalled_summary
    );

    let _ = fs::remove_dir_all(&dir);
}
