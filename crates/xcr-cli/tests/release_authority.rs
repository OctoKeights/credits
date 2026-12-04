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
};
use xcr_cli::{
    ReleaseArtifact, ReleaseDetails, cli_node_release_verify_manifest, cli_release_keygen,
    cli_release_sign_manifest, cli_release_verify_manifest,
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
