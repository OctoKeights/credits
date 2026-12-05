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

//! Release signing end to end through the command-line helpers: a manifest is accepted only with
//! a quantum-safe signature under the release authority, for a single signer and for a `k`-of-`n`
//! policy, and for both the desktop and the node manifest.

use std::fs;
use std::path::{Path, PathBuf};

use xcr_cli::WalletFile;
use xcr_cli::node_update_cli::cli_node_release_sign;
use xcr_cli::release_cli::{
    cli_release_authority, cli_release_combine, cli_release_cosign, cli_release_policy,
    cli_release_policy_rotation,
};
use xcr_cli::{
    ReleaseArtifact, ReleaseDetails, cli_node_release_verify_manifest, cli_release_archives_sign,
    cli_release_keygen, cli_release_sign_manifest, cli_release_verify_manifest,
};

const URL: &str = "https://github.com/xcr-org/xcr-desktop/releases/download/v0.6.0/xcr-desktop.exe";

fn test_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("xcr-release-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn release_wallet(dir: &Path, name: &str) -> PathBuf {
    let wallet = dir.join(name);
    cli_release_keygen(&WalletFile::new(&wallet)).unwrap();
    wallet
}

fn strip_lines(text: &str, prefixes: &[&str]) -> String {
    text.lines()
        .filter(|l| !prefixes.iter().any(|p| l.starts_with(p)))
        .map(|l| format!("{l}\n"))
        .collect()
}

#[test]
fn a_single_signer_release_verifies_only_with_both_keys_named() {
    let dir = test_dir("single");
    let wallet = release_wallet(&dir, "release.wallet");
    let authority = cli_release_authority(&WalletFile::new(&wallet)).unwrap();
    let classical = authority.classical_pubkey_hex();
    let quantum_safe = authority.authority_key_hex();

    let binary = dir.join("xcr-desktop.exe");
    fs::write(&binary, vec![0x5Au8; 8_192]).unwrap();
    let (_, text) = cli_release_sign_manifest(
        &WalletFile::new(&wallet),
        &binary,
        &ReleaseDetails {
            version: "0.6.0.abc1234",
            build_number: 600,
            download_url: URL,
            notes: "notes",
            protocol: xcr_sdk::ReleaseProtocol {
                protocol_version: 2,
                required_by_epoch: Some(77),
            },
            artifacts: &[],
        },
        None,
    )
    .unwrap();
    assert!(text.contains("\nprotocol_version=2\n") && text.contains("\nrequired_by_epoch=77\n"));
    let manifest = dir.join("desktop-update.manifest");
    fs::write(&manifest, &text).unwrap();

    let ok = cli_release_verify_manifest(
        &manifest,
        Some(&binary),
        Some(&classical),
        Some(&quantum_safe),
        None,
    )
    .unwrap();
    assert!(ok.contains("quantum-safe signed"), "{ok}");

    // The classical key on its own is not a way to verify.
    assert!(
        cli_release_verify_manifest(&manifest, None, Some(&classical), None, None)
            .unwrap_err()
            .to_string()
            .contains("both --pubkey and --authority")
    );
    // Someone else's quantum-safe key.
    let other =
        cli_release_authority(&WalletFile::new(release_wallet(&dir, "other.wallet"))).unwrap();
    assert!(
        cli_release_verify_manifest(
            &manifest,
            None,
            Some(&classical),
            Some(&other.authority_key_hex()),
            None
        )
        .is_err()
    );
    // The quantum-safe lines stripped: the classical signatures alone are refused.
    let stripped = dir.join("stripped.manifest");
    fs::write(
        &stripped,
        strip_lines(&text, &["hybrid_commitment_v3=", "hybrid_sig_v3="]),
    )
    .unwrap();
    assert!(
        cli_release_verify_manifest(&stripped, None, Some(&classical), Some(&quantum_safe), None)
            .is_err()
    );
    let _ = fs::remove_dir_all(&dir);
}

/// Proves CLAIM-REL-03: one signed desktop update manifest covers the Windows, Linux and macOS
/// builds, and each build verifies only as the platform it was signed for.
#[test]
fn one_manifest_signs_every_platform_and_each_build_verifies_only_as_itself() {
    let dir = test_dir("multi-os");
    let wallet = WalletFile::new(release_wallet(&dir, "release.wallet"));
    let authority = cli_release_authority(&wallet).unwrap();
    let classical = authority.classical_pubkey_hex();
    let quantum_safe = authority.authority_key_hex();

    let windows = dir.join("xcr-desktop.exe");
    fs::write(&windows, vec![0x5Au8; 8_192]).unwrap();
    let mac_arm = dir.join("Credits-macos-aarch64.app.zip");
    fs::write(&mac_arm, vec![0x11u8; 8_192]).unwrap();
    let mac_intel = dir.join("Credits-macos-x86_64.app.zip");
    fs::write(&mac_intel, vec![0x22u8; 8_192]).unwrap();
    let linux = dir.join("xcr-desktop-linux-x86_64");
    fs::write(&linux, vec![0x33u8; 8_192]).unwrap();
    let base = "https://github.com/xcr-org/xcr-desktop/releases/download/desktop-0.6.600/";
    let (arm_url, intel_url, linux_url) = (
        format!("{base}Credits-macos-aarch64.app.zip"),
        format!("{base}Credits-macos-x86_64.app.zip"),
        format!("{base}xcr-desktop-linux-x86_64"),
    );
    let artifacts = [
        ReleaseArtifact {
            target: "macos-aarch64",
            download_url: &arm_url,
            file_path: &mac_arm,
        },
        ReleaseArtifact {
            target: "macos-x86_64",
            download_url: &intel_url,
            file_path: &mac_intel,
        },
        ReleaseArtifact {
            target: "linux-x86_64",
            download_url: &linux_url,
            file_path: &linux,
        },
    ];
    let details = |artifacts| ReleaseDetails {
        version: "0.6.600.abc1234",
        build_number: 600,
        download_url: URL,
        notes: "notes",
        protocol: xcr_sdk::ReleaseProtocol::default(),
        artifacts,
    };
    let (_, text) =
        cli_release_sign_manifest(&wallet, &windows, &details(&artifacts), None).unwrap();
    for line in [
        format!("macos_aarch64_url={arm_url}"),
        format!("macos_x86_64_url={intel_url}"),
        format!("linux_x86_64_url={linux_url}"),
    ] {
        assert!(text.lines().any(|l| l == line), "{line} missing:\n{text}");
    }
    let manifest = dir.join("desktop-update.manifest");
    fs::write(&manifest, &text).unwrap();

    let verify = |file: &Path, target: &str| {
        cli_release_verify_manifest(
            &manifest,
            Some(file),
            Some(&classical),
            Some(&quantum_safe),
            Some(target),
        )
    };
    for (file, target) in [
        (&windows, "windows-x86_64"),
        (&mac_arm, "macos-aarch64"),
        (&mac_intel, "macos-x86_64"),
        (&linux, "linux-x86_64"),
    ] {
        let ok = verify(file, target).unwrap();
        assert!(ok.contains(target), "{ok}");
    }
    // A build is never accepted as another platform's.
    assert!(verify(&mac_arm, "macos-x86_64").is_err());
    assert!(verify(&linux, "windows-x86_64").is_err());

    // Changing any platform's line breaks the signature.
    let tampered = dir.join("tampered.manifest");
    fs::write(
        &tampered,
        text.replace(&linux_url, &format!("{base}other-linux-build")),
    )
    .unwrap();
    assert!(
        cli_release_verify_manifest(&tampered, None, Some(&classical), Some(&quantum_safe), None)
            .is_err()
    );

    // Unknown or repeated targets and plain-HTTP addresses are refused before signing.
    let bad_target = [ReleaseArtifact {
        target: "linux-aarch64",
        ..artifacts[2]
    }];
    assert!(cli_release_sign_manifest(&wallet, &windows, &details(&bad_target), None).is_err());
    let twice = [artifacts[0], artifacts[0]];
    assert!(cli_release_sign_manifest(&wallet, &windows, &details(&twice), None).is_err());
    let http = [ReleaseArtifact {
        download_url: "http://example.invalid/x",
        ..artifacts[2]
    }];
    assert!(cli_release_sign_manifest(&wallet, &windows, &details(&http), None).is_err());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_two_of_three_release_needs_two_members_for_desktop_and_node() {
    let dir = test_dir("threshold");
    let classical_wallet = release_wallet(&dir, "classical.wallet");
    let members: Vec<PathBuf> = (0..3)
        .map(|i| release_wallet(&dir, &format!("member{i}.wallet")))
        .collect();
    let member_keys: Vec<String> = members
        .iter()
        .map(|w| {
            cli_release_authority(&WalletFile::new(w))
                .unwrap()
                .authority_key_hex()
        })
        .collect();
    let classical = cli_release_keygen(&WalletFile::new(&classical_wallet)).unwrap();

    let (policy, authority) =
        cli_release_policy(2, &member_keys.join(","), Some(&classical)).unwrap();
    assert!(authority.is_threshold());
    let quantum_safe = authority.authority_key_hex();
    // A policy that asks for more signatures than a manifest can carry is refused up front.
    assert!(cli_release_policy(7, &member_keys.join(","), Some(&classical)).is_err());

    let binary = dir.join("xcr-desktop.exe");
    fs::write(&binary, vec![0x5Au8; 8_192]).unwrap();

    // Desktop manifest.
    let (_, text) = cli_release_sign_manifest(
        &WalletFile::new(&classical_wallet),
        &binary,
        &ReleaseDetails {
            version: "0.6.0.abc1234",
            build_number: 600,
            download_url: URL,
            notes: "notes",
            protocol: xcr_sdk::ReleaseProtocol::default(),
            artifacts: &[],
        },
        Some(&policy),
    )
    .unwrap();
    let desktop = dir.join("desktop-update.manifest");
    fs::write(&desktop, &text).unwrap();
    let verify_desktop = |path: &Path| {
        cli_release_verify_manifest(
            path,
            Some(&binary),
            Some(&classical),
            Some(&quantum_safe),
            None,
        )
    };
    assert!(verify_desktop(&desktop).is_err());

    let (seen, share0) = cli_release_cosign(
        &WalletFile::new(&members[0]),
        &policy,
        &desktop,
        Some(&classical),
    )
    .unwrap();
    assert!(
        seen.contains("0.6.0.abc1234") && seen.contains("build 600"),
        "{seen}"
    );
    let (_, share2) = cli_release_cosign(
        &WalletFile::new(&members[2]),
        &policy,
        &desktop,
        Some(&classical),
    )
    .unwrap();

    // The classical signer is not a member; one member twice is still one member.
    assert!(
        cli_release_cosign(
            &WalletFile::new(&classical_wallet),
            &policy,
            &desktop,
            Some(&classical)
        )
        .is_err()
    );
    assert!(cli_release_combine(&policy, &share0, &desktop, Some(&classical)).is_err());
    assert!(
        cli_release_combine(
            &policy,
            &format!("{share0},{share0}"),
            &desktop,
            Some(&classical)
        )
        .is_err()
    );

    let signed = cli_release_combine(
        &policy,
        &format!("{share0},{share2}"),
        &desktop,
        Some(&classical),
    )
    .unwrap();
    fs::write(&desktop, &signed).unwrap();
    let ok = verify_desktop(&desktop).unwrap();
    assert!(ok.contains("k-of-n quantum-safe signed"), "{ok}");

    // Node manifest, signed by the same members.
    let node_bin = dir.join("xcr-node");
    fs::write(&node_bin, vec![0xA5u8; 70_000]).unwrap();
    let summary = cli_node_release_sign(
        &WalletFile::new(&classical_wallet),
        &node_bin,
        "linux-x86_64",
        "0.6.0.abc1234",
        600,
        2,
        None,
        60,
        "",
        "notes",
    )
    .unwrap();
    let node = dir.join("node-release.manifest");
    fs::write(&node, &summary.manifest_text).unwrap();
    let verify_node = |path: &Path| {
        cli_node_release_verify_manifest(
            path,
            Some(&node_bin),
            Some("linux-x86_64"),
            Some(&classical),
            Some(&quantum_safe),
        )
    };
    // The classical signer's own hybrid signature does not satisfy the policy.
    assert!(verify_node(&node).is_err());

    let (_, node_share1) = cli_release_cosign(
        &WalletFile::new(&members[1]),
        &policy,
        &node,
        Some(&classical),
    )
    .unwrap();
    let (_, node_share2) = cli_release_cosign(
        &WalletFile::new(&members[2]),
        &policy,
        &node,
        Some(&classical),
    )
    .unwrap();
    // A signature made for the desktop manifest can't be reused for the node manifest.
    assert!(
        cli_release_combine(
            &policy,
            &format!("{share0},{node_share1}"),
            &node,
            Some(&classical)
        )
        .is_err()
    );
    let signed = cli_release_combine(
        &policy,
        &format!("{node_share1},{node_share2}"),
        &node,
        Some(&classical),
    )
    .unwrap();
    fs::write(&node, &signed).unwrap();
    verify_node(&node).unwrap();
    let _ = fs::remove_dir_all(&dir);
}

/// Two release archives of 8 KiB each, as `(target, path)`.
fn two_archives(dir: &Path) -> Vec<(&'static str, PathBuf)> {
    ["linux-x86_64", "windows-x86_64"]
        .into_iter()
        .enumerate()
        .map(|(i, target)| {
            let path = dir.join(format!("credits-v0.6.0-testnet-{target}.tar.gz"));
            fs::write(&path, vec![0x30 + i as u8; 8_192]).unwrap();
            (target, path)
        })
        .collect()
}

#[test]
fn an_archive_manifest_covers_each_archive_and_needs_both_keys() {
    let dir = test_dir("archives-single");
    let wallet = release_wallet(&dir, "release.wallet");
    let authority = cli_release_authority(&WalletFile::new(&wallet)).unwrap();
    let (classical, quantum_safe) = (
        authority.classical_pubkey_hex(),
        authority.authority_key_hex(),
    );
    let archives = two_archives(&dir);
    let refs: Vec<(&str, &Path)> = archives.iter().map(|(t, p)| (*t, p.as_path())).collect();

    let text = cli_release_archives_sign(
        &WalletFile::new(&wallet),
        "v0.6.0-testnet",
        "testnet",
        &refs,
        None,
    )
    .unwrap();
    assert!(text.starts_with("format=XCR_ARCHIVES_V1\ntag=v0.6.0-testnet\nchannel=testnet\n"));
    let manifest = dir.join("credits-archives.manifest");
    fs::write(&manifest, &text).unwrap();
    let verify = |archive: Option<&Path>, target: Option<&str>| {
        cli_release_verify_manifest(
            &manifest,
            archive,
            Some(&classical),
            Some(&quantum_safe),
            target,
        )
    };
    let ok = verify(Some(&archives[1].1), None).unwrap();
    assert!(
        ok.contains("(windows-x86_64, credits-v0.6.0-testnet-windows-x86_64.tar.gz)"),
        "{ok}"
    );
    assert!(verify(Some(&archives[0].1), Some("linux-x86_64")).is_ok());

    // The right archive under the wrong target, a changed archive, another authority.
    assert!(verify(Some(&archives[0].1), Some("windows-x86_64")).is_err());
    let tampered = dir.join("tampered.tar.gz");
    let mut bytes = fs::read(&archives[0].1).unwrap();
    bytes[100] ^= 1;
    fs::write(&tampered, bytes).unwrap();
    assert!(
        verify(Some(&tampered), None)
            .unwrap_err()
            .to_string()
            .contains("does NOT match")
    );
    let other = release_wallet(&dir, "other.wallet");
    let other = cli_release_authority(&WalletFile::new(&other)).unwrap();
    assert!(
        cli_release_verify_manifest(
            &manifest,
            None,
            Some(&other.classical_pubkey_hex()),
            Some(&other.authority_key_hex()),
            None
        )
        .is_err()
    );
    // Without the quantum-safe signature it is refused.
    let classical_only = dir.join("classical-only.manifest");
    fs::write(&classical_only, strip_lines(&text, &["authority_"])).unwrap();
    assert!(
        cli_release_verify_manifest(
            &classical_only,
            None,
            Some(&classical),
            Some(&quantum_safe),
            None
        )
        .is_err()
    );

    // Names that are not plain file names are refused before anything is signed.
    assert!(
        cli_release_archives_sign(
            &WalletFile::new(&wallet),
            "v0.6.0 x",
            "testnet",
            &refs,
            None
        )
        .is_err()
    );
    assert!(
        cli_release_archives_sign(&WalletFile::new(&wallet), "v1", "testnet", &[], None).is_err()
    );
}

#[test]
fn a_two_of_three_archive_manifest_needs_two_members() {
    let dir = test_dir("archives-threshold");
    let classical_wallet = release_wallet(&dir, "classical.wallet");
    let members: Vec<PathBuf> = (0..3)
        .map(|i| release_wallet(&dir, &format!("member{i}.wallet")))
        .collect();
    let member_keys: Vec<String> = members
        .iter()
        .map(|w| {
            cli_release_authority(&WalletFile::new(w))
                .unwrap()
                .authority_key_hex()
        })
        .collect();
    let classical = cli_release_keygen(&WalletFile::new(&classical_wallet)).unwrap();
    let (policy, authority) =
        cli_release_policy(2, &member_keys.join(","), Some(&classical)).unwrap();
    let quantum_safe = authority.authority_key_hex();
    let archives = two_archives(&dir);
    let refs: Vec<(&str, &Path)> = archives.iter().map(|(t, p)| (*t, p.as_path())).collect();

    let text = cli_release_archives_sign(
        &WalletFile::new(&classical_wallet),
        "v0.6.0-testnet",
        "testnet",
        &refs,
        Some(&policy),
    )
    .unwrap();
    let manifest = dir.join("credits-archives.manifest");
    fs::write(&manifest, &text).unwrap();
    let verify = || {
        cli_release_verify_manifest(
            &manifest,
            Some(&archives[0].1),
            Some(&classical),
            Some(&quantum_safe),
            None,
        )
    };
    assert!(verify().is_err());

    let cosign = |i: usize| {
        cli_release_cosign(
            &WalletFile::new(&members[i]),
            &policy,
            &manifest,
            Some(&classical),
        )
        .unwrap()
    };
    let (seen, share0) = cosign(0);
    assert!(
        seen.contains("v0.6.0-testnet")
            && seen.contains("credits-v0.6.0-testnet-linux-x86_64.tar.gz"),
        "{seen}"
    );
    let (_, share2) = cosign(2);
    assert!(cli_release_combine(&policy, &share0, &manifest, Some(&classical)).is_err());
    let combined = cli_release_combine(
        &policy,
        &format!("{share0},{share2}"),
        &manifest,
        Some(&classical),
    )
    .unwrap();
    fs::write(&manifest, &combined).unwrap();
    assert!(verify().is_ok());
}

/// A single founder key hands over to a 2-of-3 policy with `release-policy --replaces`, and that
/// policy hands over to the next with all three members' `release-cosign` and `release-combine`.
/// Two members can approve an updated version. Changing the group takes the third. The chain
/// checks from the founder's key.
#[test]
fn release_policies_hand_over_through_the_command_line() {
    let dir = test_dir("rotation");
    let founder_wallet = release_wallet(&dir, "founder.wallet");
    let founder = cli_release_authority(&WalletFile::new(&founder_wallet)).unwrap();
    let founder_id = format!(
        "{}:{}",
        founder.classical_pubkey_hex(),
        founder.authority_key_hex()
    );
    let members: Vec<PathBuf> = (0..4)
        .map(|i| release_wallet(&dir, &format!("member{i}.wallet")))
        .collect();
    let keys: Vec<String> = members
        .iter()
        .map(|w| {
            cli_release_authority(&WalletFile::new(w))
                .unwrap()
                .authority_key_hex()
        })
        .collect();
    let classical = cli_release_keygen(&WalletFile::new(&members[0])).unwrap();

    // The founder signs the first replacement with its own wallet, and only with it.
    let first_members = keys[..3].join(",");
    assert!(
        cli_release_policy_rotation(
            &founder_id,
            2,
            &first_members,
            Some(&classical),
            "founder hands over",
            &WalletFile::new(&members[3]),
        )
        .is_err()
    );
    let first = cli_release_policy_rotation(
        &founder_id,
        2,
        &first_members,
        Some(&classical),
        "founder hands over",
        &WalletFile::new(&founder_wallet),
    )
    .unwrap();
    let mut chain = xcr_sdk::ReleaseAuthorityChain::new(founder);
    let first = xcr_sdk::ReleasePolicyRotation::from_text(&first).unwrap();
    assert_eq!(chain.extend(first, 1), Ok(true));
    let (policy, _) = cli_release_policy(2, &first_members, Some(&classical)).unwrap();
    let current = format!(
        "{}:{}",
        chain.head().classical_pubkey_hex(),
        chain.head().authority_key_hex()
    );

    // Member 2 is replaced by member 3. An updated version needs two of these three.
    // Changing the group needs all three.
    let draft = cli_release_policy_rotation(
        &current,
        2,
        &[keys[0].clone(), keys[1].clone(), keys[3].clone()].join(","),
        Some(&classical),
        "member 2 retired",
        &WalletFile::new(&founder_wallet),
    )
    .unwrap();
    assert!(!draft.contains("authority_sig="));
    let file = dir.join("rotation.txt");
    fs::write(&file, &draft).unwrap();
    let (seen, share0) = cli_release_cosign(
        &WalletFile::new(&members[0]),
        &policy,
        &file,
        Some(&classical),
    )
    .unwrap();
    assert!(seen.contains("member 2 retired"));
    let (_, share1) = cli_release_cosign(
        &WalletFile::new(&members[1]),
        &policy,
        &file,
        Some(&classical),
    )
    .unwrap();
    let (_, share2) = cli_release_cosign(
        &WalletFile::new(&members[2]),
        &policy,
        &file,
        Some(&classical),
    )
    .unwrap();
    assert!(
        cli_release_combine(
            &policy,
            &format!("{share0},{share2}"),
            &file,
            Some(&classical),
        )
        .is_err()
    );
    let signed = cli_release_combine(
        &policy,
        &format!("{share0},{share1},{share2}"),
        &file,
        Some(&classical),
    )
    .unwrap();
    let second = xcr_sdk::ReleasePolicyRotation::from_text(&signed).unwrap();
    assert_eq!(chain.extend(second, 2), Ok(true));
    assert_eq!(chain.rotations().len(), 2);
    let _ = fs::remove_dir_all(&dir);
}

/// Proves CLAIM-REL-02 (the miner's side).
/// `node-release-signal` signs a build signal with the key a node's shares are authored with:
/// the signal names the manifest's reproducible build, verifies, and speaks for that node's
/// share author. A data folder without a node key, or a hash that isn't 64 hex, is refused.
#[test]
fn a_miner_signals_a_build_with_its_node_key() {
    use xcr_cli::node_update_cli::cli_node_release_signal;
    let dir = test_dir("signal");
    let wallet = release_wallet(&dir, "release.wallet");
    let node_bin = dir.join("xcr-node");
    fs::write(&node_bin, vec![0xA5u8; 70_000]).unwrap();
    let summary = cli_node_release_sign(
        &WalletFile::new(&wallet),
        &node_bin,
        "linux-x86_64",
        "0.7.0.abc1234",
        700,
        2,
        None,
        60,
        "",
        "notes",
    )
    .unwrap();
    let manifest = dir.join("node-release.manifest");
    fs::write(&manifest, &summary.manifest_text).unwrap();

    let node_dir = dir.join("node");
    fs::create_dir_all(&node_dir).unwrap();
    let seed = [0x3Cu8; 32];
    let mut key_file = b"XCRNKEY1".to_vec();
    key_file.extend_from_slice(&seed);
    fs::write(node_dir.join("node_identity.bin"), &key_file).unwrap();
    let author = xcr_crypto::PeerIdentity::from_seed(seed).address();

    let (root, toolchain) = ("11".repeat(32), "22".repeat(32));
    let (signal, signer) =
        cli_node_release_signal(&node_dir, &manifest, &root, &toolchain, None).unwrap();
    assert_eq!(signer, author);
    assert_eq!(signal.signer_address(), author);
    assert_eq!(
        signal.build_hash,
        summary.manifest.reproducible_build_hash()
    );
    assert!(signal.verify());
    let parsed = xcr_sdk::ReleaseBuildSignal::from_text(&signal.to_text()).unwrap();
    assert_eq!(parsed, signal);

    assert!(cli_node_release_signal(&dir, &manifest, &root, &toolchain, None).is_err());
    assert!(cli_node_release_signal(&node_dir, &manifest, "abc", &toolchain, None).is_err());
    let _ = fs::remove_dir_all(&dir);
}
