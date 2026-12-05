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

//! Attacks on who may publish releases (`docs/UPGRADES.md` §11), driven through the node's own
//! self-updater: the calls the node makes when a peer announces a release document
//! (`ingest_release_document`), when it applies a seal (`on_epoch_sealed`), and before it
//! swaps its binary (`ready_to_apply`).

use super::*;
use xcr_crypto::MultisigPolicy;
use xcr_release::{
    FOUNDER_RELEASE_KEY_SUNSET_EPOCHS, ReleaseBuildSignal, ReleasePolicyRotation,
    derive_hybrid_release_keypair, derive_release_signing_keypair,
};

fn temp_dir(name: &str) -> PathBuf {
    let dir = env::temp_dir().join(format!("xcr_release_attack_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// A release wallet's member key.
fn member(seed: u8) -> Keypair {
    derive_hybrid_release_keypair(&[seed; 32]).0
}

fn policy(k: u8, seeds: &[u8]) -> MultisigPolicy {
    MultisigPolicy::new(k, seeds.iter().map(|s| member(*s).public_key()).collect()).unwrap()
}

fn classical(seed: u8) -> [u8; 32] {
    derive_release_signing_keypair(&[seed; 32]).1
}

/// A target this machine isn't, so ingesting a manifest never starts a real download.
fn other_target() -> PlatformTarget {
    if PlatformTarget::current() == Some(PlatformTarget::MacosX86_64) {
        PlatformTarget::LinuxAarch64
    } else {
        PlatformTarget::MacosX86_64
    }
}

/// A manifest for `build`, signed by the classical key `classical_seed` alone.
fn unsigned_manifest(classical_seed: u8, build: u64) -> NodeReleaseManifest {
    let art = NodeBinaryArtifact::from_binary(other_target(), &[build as u8; 1_000], None).unwrap();
    NodeReleaseManifest::sign(
        &[classical_seed; 32],
        format!("0.9.{build}.0"),
        build,
        1,
        1,
        None,
        0,
        "",
        vec![art],
    )
    .unwrap()
    .0
}

/// `manifest` with the combined signature of `signers` under (`classical_seed`, `policy`).
fn policy_signed(
    mut manifest: NodeReleaseManifest,
    classical_seed: u8,
    policy: &MultisigPolicy,
    signers: &[u8],
) -> Option<NodeReleaseManifest> {
    let authority = ReleaseAuthority::threshold(classical(classical_seed), policy).unwrap();
    let digest = manifest.authority_signing_digest();
    let shares: Vec<_> = signers
        .iter()
        .map(|s| {
            policy
                .sign_share(&mut member(*s), digest.as_bytes())
                .unwrap()
        })
        .collect();
    let sig = policy.combine(&shares, digest.as_bytes())?;
    manifest
        .attach_authority_signature(&authority, &sig)
        .then_some(manifest)
}

fn rotation_signed_by(
    mut rotation: ReleasePolicyRotation,
    by: &MultisigPolicy,
    mut keys: Vec<Keypair>,
) -> String {
    let digest = rotation.signing_digest();
    let shares: Vec<_> = keys
        .iter_mut()
        .map(|kp| by.sign_share(kp, digest.as_bytes()).unwrap())
        .collect();
    let need = xcr_release::release_group_change_threshold(by.members().len()).unwrap();
    if let Some(sig) = by.combine_at(&shares, digest.as_bytes(), need) {
        assert!(rotation.attach_authority_signature(&sig));
    } else {
        let sig = by.combine(&shares, digest.as_bytes()).unwrap();
        rotation.authority_sig = sig.to_bytes();
    }
    rotation.to_text()
}

/// The next build after the one running.
fn build(n: u64) -> u64 {
    xcr_types::BUILD_NUMBER + n
}

/// Proves CLAIM-REL-01.
/// A release installs only with `k` keyholders' signatures: a manifest carrying fewer, or only
/// the classical signer's own signature, is refused, and the same manifest with `k` is taken.
#[test]
fn a_release_signed_by_too_few_keyholders_is_refused() {
    let dir = temp_dir("too_few");
    let p0 = policy(3, &[1, 2, 3, 4, 5]);
    let root = ReleaseAuthority::threshold(classical(9), &p0).unwrap();
    let mut node =
        NodeSwarmUpdater::open(dir.clone(), Address([1; 32]), AutoUpdateMode::Eager, root);

    let manifest = unsigned_manifest(9, build(1));
    // Two of three: the members can't even combine their signatures.
    assert!(policy_signed(manifest.clone(), 9, &p0, &[1, 2]).is_none());
    // The classical holder alone, with his own hybrid key in place of the policy's.
    assert!(
        node.ingest_release_document(&manifest.to_manifest_text(), 10)
            .unwrap_err()
            .starts_with("SECURITY ALERT")
    );
    // Three members of another policy that happens to share two signers.
    let other = policy(3, &[1, 2, 6, 7, 8]);
    let forged = policy_signed(manifest.clone(), 9, &other, &[1, 2, 6]).unwrap();
    assert!(
        node.ingest_release_document(&forged.to_manifest_text(), 10)
            .is_err()
    );

    let signed = policy_signed(manifest, 9, &p0, &[1, 3, 5]).unwrap();
    assert_eq!(
        node.ingest_release_document(&signed.to_manifest_text(), 10),
        Ok(true)
    );
    assert_eq!(
        node.ingest_release_document(&signed.to_manifest_text(), 10),
        Ok(false)
    );
    let _ = fs::remove_dir_all(&dir);
}

/// Proves CLAIM-SAFE-03.
/// A single founder key is taken until its ten-year sunset and refused from then on, for
/// releases and for handing over; a `k`-of-`n` policy that replaced it before the sunset keeps
/// publishing after it.
#[test]
fn a_single_founder_key_sunsets_and_the_policy_it_handed_to_outlives_it() {
    let dir = temp_dir("sunset");
    let founder = ReleaseAuthority::single_signer(&[0x40; 32]);
    let sunset = FOUNDER_RELEASE_KEY_SUNSET_EPOCHS;
    let mut node = NodeSwarmUpdater::open(
        dir.clone(),
        Address([1; 32]),
        AutoUpdateMode::Eager,
        founder,
    );

    let (m1, _) = NodeReleaseManifest::sign(
        &[0x40; 32],
        "0.9.1.0",
        build(1),
        1,
        1,
        None,
        0,
        "",
        vec![NodeBinaryArtifact::from_binary(other_target(), &[1; 100], None).unwrap()],
    )
    .unwrap();
    let text = m1.to_manifest_text();
    assert!(node.ingest_release_document(&text, sunset).is_err());
    assert_eq!(node.ingest_release_document(&text, sunset - 1), Ok(true));

    // The founder hands over to a 2-of-3 policy before the sunset; after the sunset the
    // founder can no longer hand over to anyone.
    let p1 = policy(2, &[1, 2, 3]);
    let mut late =
        ReleasePolicyRotation::draft(founder, classical(8), policy(2, &[4, 5, 6]), "late").unwrap();
    assert!(late.sign_as_single_signer(&[0x40; 32]));
    assert!(
        node.ingest_release_document(&late.to_text(), sunset)
            .is_err()
    );
    let mut handover =
        ReleasePolicyRotation::draft(founder, classical(8), p1.clone(), "to a policy").unwrap();
    assert!(handover.sign_as_single_signer(&[0x40; 32]));
    assert_eq!(
        node.ingest_release_document(&handover.to_text(), sunset - 1),
        Ok(true)
    );

    let m2 = policy_signed(unsigned_manifest(8, build(2)), 8, &p1, &[1, 3]).unwrap();
    assert_eq!(
        node.ingest_release_document(&m2.to_manifest_text(), sunset + 1_000_000),
        Ok(true)
    );
    let _ = fs::remove_dir_all(&dir);
}

/// Proves CLAIM-REL-01 and CLAIM-SAFE-03.
/// A lost signer is replaced by a policy that one more than half the group signs, one of them
/// through the Shamir shares of the lost signer's key. Every updater checks the chain from its pinned
/// authority: a rotation with too few signers, from another authority, or a second one from an
/// authority already replaced is refused, and the chain survives a restart.
#[test]
fn a_replacement_policy_chain_is_checked_from_the_pinned_root() {
    let dir = temp_dir("chain");
    let p0 = policy(2, &[1, 2, 3]);
    let root = ReleaseAuthority::threshold(classical(9), &p0).unwrap();
    let mut node =
        NodeSwarmUpdater::open(dir.clone(), Address([1; 32]), AutoUpdateMode::Eager, root);

    // Signer 3 split their release wallet's seed into 2-of-3 Shamir shares, then died. Two
    // share holders rebuild the key to co-sign, with signer 1, the policy naming signer 4.
    let shares = xcr_sdk::split_secret_shamir(&[3; 32], 2, 3, &[0x33; 32]).unwrap();
    assert!(xcr_sdk::combine_secret_shamir(&shares[..1]).is_err());
    let rebuilt = xcr_sdk::combine_secret_shamir(&[shares[0].clone(), shares[2].clone()]).unwrap();
    let rebuilt_key = derive_hybrid_release_keypair(rebuilt.as_bytes()).0;
    assert_eq!(rebuilt_key.public_key(), member(3).public_key());

    let p1 = policy(2, &[1, 2, 4]);
    let draft =
        ReleasePolicyRotation::draft(root, classical(8), p1.clone(), "signer 3 died").unwrap();

    // Refused: one signer; a policy the node never trusted; a rotation to a 1-of-n policy.
    let digest = draft.signing_digest();
    let one = p0.sign_share(&mut member(1), digest.as_bytes()).unwrap();
    let mut lone = draft.clone();
    assert!(!lone.attach_authority_signature(&one.1));
    lone.authority_sig = one.1.to_bytes();
    assert!(node.ingest_release_document(&lone.to_text(), 10).is_err());
    let stranger_root = ReleaseAuthority::threshold(classical(7), &policy(2, &[5, 6, 7])).unwrap();
    let stranger =
        ReleasePolicyRotation::draft(stranger_root, classical(8), p1.clone(), "").unwrap();
    let stranger = rotation_signed_by(stranger, &policy(2, &[5, 6, 7]), vec![member(5), member(6)]);
    assert!(node.ingest_release_document(&stranger, 10).is_err());
    let one_of_n = draft.to_text().replace(
        &xcr_sdk::hex::hex_encode(&p1.to_bytes()),
        &xcr_sdk::hex::hex_encode(&policy(1, &[1, 2, 4]).to_bytes()),
    );
    assert!(node.ingest_release_document(&one_of_n, 10).is_err());

    // Accepted: both living signers and the rebuilt key of signer 3. The two who can approve
    // an updated version are not enough to change the group.
    let good = rotation_signed_by(draft, &p0, vec![member(1), member(2), rebuilt_key]);
    assert_eq!(node.ingest_release_document(&good, 10), Ok(true));
    assert_eq!(node.ingest_release_document(&good, 10), Ok(false));
    assert_eq!(
        *node.current_release_authority(),
        ReleaseAuthority::threshold(classical(8), &p1).unwrap()
    );

    // Refused: signers 1 and 2 of the old policy, later, naming a policy of their own.
    let fork = ReleasePolicyRotation::draft(root, classical(8), policy(2, &[1, 2, 5]), "").unwrap();
    let fork = rotation_signed_by(fork, &p0, vec![member(1), member(2)]);
    assert!(node.ingest_release_document(&fork, 11).is_err());

    // A release the old policy signs is refused now, one the new policy signs is taken.
    let old = policy_signed(unsigned_manifest(9, build(1)), 9, &p0, &[1, 2]).unwrap();
    assert!(
        node.ingest_release_document(&old.to_manifest_text(), 12)
            .is_err()
    );
    let new = policy_signed(unsigned_manifest(8, build(2)), 8, &p1, &[2, 4]).unwrap();
    assert_eq!(
        node.ingest_release_document(&new.to_manifest_text(), 12),
        Ok(true)
    );

    // A restarted node checks the stored chain again from the same pinned authority...
    drop(node);
    let again = NodeSwarmUpdater::open(dir.clone(), Address([1; 32]), AutoUpdateMode::Eager, root);
    assert_eq!(
        *again.current_release_authority(),
        ReleaseAuthority::threshold(classical(8), &p1).unwrap()
    );
    assert_eq!(again.authority_chain_texts(), vec![good.clone()]);
    // ...and a node pinned to another authority does not follow it.
    let other = NodeSwarmUpdater::open(
        dir.clone(),
        Address([1; 32]),
        AutoUpdateMode::Eager,
        stranger_root,
    );
    assert_eq!(*other.current_release_authority(), stranger_root);
    let _ = fs::remove_dir_all(&dir);
}

/// Feeds the updater `epochs` seals in which each of `miners` authored one share of `weight`,
/// with the ledger not (yet) recording the handover.
fn seal(node: &mut NodeSwarmUpdater, epochs: std::ops::Range<u64>, miners: &[(Address, u64)]) {
    for epoch in epochs {
        node.on_epoch_sealed(epoch, miners, None);
    }
}

/// Proves CLAIM-REL-01, CLAIM-REL-02 and CLAIM-SAFE-03.
/// The keys decide when an update can be sent. On a concentrated window the compute vote does
/// not count, so a signed release installs once its shadow run has passed, and an unsigned one
/// is refused. The ledger's old threshold record does not take the keys off that decision.
#[test]
fn keys_send_the_update_and_a_concentrated_window_cannot_veto_it() {
    let dir = temp_dir("handover");
    let p0 = policy(2, &[1, 2, 3]);
    let root = ReleaseAuthority::threshold(classical(9), &p0).unwrap();
    let rules = ReleaseHandoverRules {
        window_epochs: 10,
        grace_epochs: 20,
    };
    let mut node =
        NodeSwarmUpdater::open(dir.clone(), Address([1; 32]), AutoUpdateMode::Eager, root)
            .with_handover_rules(rules);
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let miners: Vec<Keypair> = (0x51..0x55)
        .map(|s| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [s; 32]))
        .collect();
    let shares: Vec<(Address, u64)> = miners
        .iter()
        .zip([50, 30, 10, 10])
        .map(|(m, w)| (m.address(), w))
        .collect();

    // The keys allow the update to be sent. It is staged, and its shadow run has passed.
    let staged_bin = dir.join("staged-xcr-node");
    fs::write(&staged_bin, b"bin").unwrap();
    let keyed = policy_signed(unsigned_manifest(9, build(1)), 9, &p0, &[1, 2]).unwrap();
    assert_eq!(
        node.ingest_release_document(&keyed.to_manifest_text(), 5),
        Ok(true)
    );
    node.staged_verified_exes
        .insert(build(1), staged_bin.clone());
    node.pass_safeguards_for_test(build(1), 5);

    // One author holds half the window, so the compute vote does not count. The keys sent it
    // and the shadow run passed, so it installs. Compute cannot veto.
    seal(&mut node, 1..11, &shares);
    assert_eq!(node.release_phase(), ReleaseAuthorityPhase::Keyholders);
    assert!(!node.compute_window().requires_supermajority());
    let (path, applied) = node.ready_to_apply(10, &schedule, &[]).unwrap();
    assert_eq!((path, applied.build_number), (staged_bin.clone(), build(1)));

    // The ledger records the Phase 2 thresholds. The keys still decide when an update is sent.
    node.on_epoch_sealed(11, &shares, Some(11));
    assert_eq!(
        node.release_phase(),
        ReleaseAuthorityPhase::Network {
            keys_retired_at_epoch: 11
        }
    );
    let keyed2 = policy_signed(unsigned_manifest(9, build(2)), 9, &p0, &[1, 3]).unwrap();
    assert_eq!(
        node.ingest_release_document(&keyed2.to_manifest_text(), 11),
        Ok(true)
    );
    let unsigned = unsigned_manifest(0x77, build(3));
    assert!(
        node.ingest_release_document(&unsigned.to_manifest_text(), 11)
            .is_err()
    );
    let rot = ReleasePolicyRotation::draft(root, classical(8), policy(2, &[1, 2, 4]), "").unwrap();
    let rot = rotation_signed_by(rot, &p0, vec![member(1), member(2), member(3)]);
    assert_eq!(node.ingest_release_document(&rot, 11), Ok(true));

    // The record stays after a restart. A later ledger that says nothing does not drop it,
    // and an unsigned release is still refused.
    drop(node);
    let mut node =
        NodeSwarmUpdater::open(dir.clone(), Address([1; 32]), AutoUpdateMode::Eager, root);
    assert!(matches!(
        node.release_phase(),
        ReleaseAuthorityPhase::Network { .. }
    ));
    node.on_epoch_sealed(12, &shares[..1], None);
    assert!(matches!(
        node.release_phase(),
        ReleaseAuthorityPhase::Network { .. }
    ));
    assert!(
        node.ingest_release_document(&unsigned.to_manifest_text(), 13)
            .is_err()
    );
    let _ = fs::remove_dir_all(&dir);
}

/// Proves the install rule once the compute vote counts. Twenty equal authors, each at 5%,
/// take more than 7 to make half and none holds 15%. A signed release with a passed shadow
/// run does not install until 85% have signalled for one source and one toolchain, and the
/// grace period has passed. A signal that names no source is refused.
#[test]
fn a_broad_window_installs_only_after_a_real_rebuild_and_the_grace_period() {
    let dir = temp_dir("broad-window");
    let p0 = policy(2, &[1, 2, 3]);
    let root = ReleaseAuthority::threshold(classical(9), &p0).unwrap();
    let rules = ReleaseHandoverRules {
        window_epochs: 10,
        grace_epochs: 20,
    };
    let mut node =
        NodeSwarmUpdater::open(dir.clone(), Address([1; 32]), AutoUpdateMode::Eager, root)
            .with_handover_rules(rules);
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let mut miners: Vec<Keypair> = (1..21u8)
        .map(|s| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [s; 32]))
        .collect();
    let shares: Vec<(Address, u64)> = miners.iter().map(|m| (m.address(), 5)).collect();
    let staged_bin = dir.join("staged-xcr-node");
    fs::write(&staged_bin, b"bin").unwrap();
    let keyed = policy_signed(unsigned_manifest(9, build(1)), 9, &p0, &[1, 2]).unwrap();
    assert_eq!(
        node.ingest_release_document(&keyed.to_manifest_text(), 5),
        Ok(true)
    );
    node.staged_verified_exes
        .insert(build(1), staged_bin.clone());
    node.pass_safeguards_for_test(build(1), 5);
    seal(&mut node, 1..11, &shares);
    assert!(node.compute_window().requires_supermajority());
    assert!(node.ready_to_apply(10, &schedule, &[]).is_none());

    let build_hash = keyed.reproducible_build_hash();
    let source = Hash32([4; 32]);
    let toolchain = Hash32([5; 32]);
    let blank = ReleaseBuildSignal::sign(&mut miners[0], build_hash, Hash32::ZERO, toolchain)
        .unwrap()
        .to_text();
    assert!(node.ingest_release_document(&blank, 10).is_err());
    for miner in miners.iter_mut().take(17) {
        let signal = ReleaseBuildSignal::sign(miner, build_hash, source, toolchain)
            .unwrap()
            .to_text();
        assert_eq!(node.ingest_release_document(&signal, 10), Ok(true));
    }
    assert!(node.ready_to_apply(29, &schedule, &[]).is_none());
    let (path, applied) = node.ready_to_apply(30, &schedule, &[]).unwrap();
    assert_eq!((path, applied.build_number), (staged_bin, build(1)));
    let _ = fs::remove_dir_all(&dir);
}

/// Proves CLAIM-REL-02.
/// The updater never decides the Phase 2 record itself: a node whose own window is full of
/// compute stays in Phase 1 until the ledger records it. A node that joins from a snapshot
/// taken after that record, and has seen no seals at all, takes it from the ledger when it
/// starts. The keys can still send an update. It does not install with no compute behind it.
#[test]
fn the_handover_comes_from_the_ledger_even_for_a_node_that_joined_from_a_snapshot() {
    let dir = temp_dir("ledger-handover");
    let p0 = policy(2, &[1, 2, 3]);
    let root = ReleaseAuthority::threshold(classical(9), &p0).unwrap();
    let miners: Vec<(Address, u64)> = (0..40u8).map(|i| (Address([i + 1; 32]), 5)).collect();
    let rules = ReleaseHandoverRules {
        window_epochs: 10,
        grace_epochs: 20,
    };
    let mut node =
        NodeSwarmUpdater::open(dir.clone(), Address([1; 32]), AutoUpdateMode::Eager, root)
            .with_handover_rules(rules);
    seal(&mut node, 1..50, &miners);
    assert_eq!(node.release_phase(), ReleaseAuthorityPhase::Keyholders);
    drop(node);
    let _ = fs::remove_dir_all(&dir);

    // A fresh node: no seals seen, no handover file. Its ledger, from a snapshot, says the keys
    // retired at epoch 5,000.
    let mut node =
        NodeSwarmUpdater::open(dir.clone(), Address([1; 32]), AutoUpdateMode::Eager, root)
            .with_handover_rules(rules);
    node.adopt_ledger_handover(Some(5_000));
    assert_eq!(
        node.release_phase(),
        ReleaseAuthorityPhase::Network {
            keys_retired_at_epoch: 5_000
        }
    );
    let keyed = policy_signed(unsigned_manifest(9, build(1)), 9, &p0, &[1, 2]).unwrap();
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    assert_eq!(
        node.ingest_release_document(&keyed.to_manifest_text(), 5_001),
        Ok(true)
    );
    assert!(node.ready_to_apply(5_001, &schedule, &[]).is_none());
    let unsigned = unsigned_manifest(0x77, build(2));
    assert!(
        node.ingest_release_document(&unsigned.to_manifest_text(), 5_001)
            .is_err()
    );
    // The record is kept across a restart, and a later `None` does not drop it.
    drop(node);
    let mut node =
        NodeSwarmUpdater::open(dir.clone(), Address([1; 32]), AutoUpdateMode::Eager, root);
    node.adopt_ledger_handover(None);
    assert!(matches!(
        node.release_phase(),
        ReleaseAuthorityPhase::Network {
            keys_retired_at_epoch: 5_000
        }
    ));
    let _ = fs::remove_dir_all(&dir);
}
