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

//! `xcr-release-verify`, the program the install scripts run: it lets a signed archive through
//! and refuses a changed archive or manifest, a manifest under another authority, and the wrong
//! target, channel or release.

use std::path::PathBuf;
use std::process::{Command, Output};

use xcr_crypto::sha256;
use xcr_release::{ReleaseArchive, ReleaseArchiveManifest, ReleaseAuthority};

struct Release {
    dir: PathBuf,
    manifest: PathBuf,
    authority: ReleaseAuthority,
}

impl Release {
    fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("xcr-release-verify-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut archives = Vec::new();
        for target in ["linux-x86_64", "windows-x86_64"] {
            let file_name = format!("credits-v1.0.0-testnet-{target}.tar.gz");
            let bytes = format!("the {target} archive").into_bytes();
            std::fs::write(dir.join(&file_name), &bytes).unwrap();
            archives.push(ReleaseArchive {
                target: target.into(),
                file_name,
                sha256: sha256(&bytes),
            });
        }
        let mut manifest =
            ReleaseArchiveManifest::new("v1.0.0-testnet", "testnet", archives).unwrap();
        let authority = manifest.sign_single(&[3; 32]);
        let path = dir.join("credits-archives.manifest");
        std::fs::write(&path, manifest.to_manifest_text()).unwrap();
        Self {
            dir,
            manifest: path,
            authority,
        }
    }

    fn archive(&self, target: &str) -> PathBuf {
        self.dir
            .join(format!("credits-v1.0.0-testnet-{target}.tar.gz"))
    }

    /// Runs the verifier with this release's authority named, as the install scripts do.
    fn verify(&self, args: &[&str]) -> Output {
        self.verify_under(&self.authority, args)
    }

    fn verify_under(&self, authority: &ReleaseAuthority, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_xcr-release-verify"))
            .arg(&self.manifest)
            .args(args)
            .args(["--pubkey", &authority.classical_pubkey_hex()])
            .args(["--authority", &authority.authority_key_hex()])
            .output()
            .unwrap()
    }
}

fn refused(out: &Output, why: &str) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains(why), "{stderr}");
    assert!(out.stdout.is_empty());
}

#[test]
fn the_verifier_lets_a_signed_archive_through() {
    let r = Release::new("ok");
    let archive = r.archive("linux-x86_64");
    let out = r.verify(&[
        "--target",
        "linux-x86_64",
        "--channel",
        "testnet",
        "--archive",
        archive.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(
        stdout,
        format!(
            "tag=v1.0.0-testnet\nfile=credits-v1.0.0-testnet-linux-x86_64.tar.gz\nsha256={}\n",
            xcr_codec::hex::hex_encode(&sha256(b"the linux-x86_64 archive"))
        )
    );
    // Before the download: the listing alone, by tag.
    assert!(
        r.verify(&["--target", "windows-x86_64", "--tag", "v1.0.0-testnet"])
            .status
            .success()
    );
}

#[test]
fn the_verifier_refuses_a_tampered_archive_or_manifest() {
    let r = Release::new("tampered");
    let archive = r.archive("linux-x86_64");
    std::fs::write(&archive, b"the linux-x86_64 archive, changed").unwrap();
    refused(
        &r.verify(&[
            "--target",
            "linux-x86_64",
            "--archive",
            archive.to_str().unwrap(),
        ]),
        "does not match the SHA-256 in the signed manifest",
    );
    // Another target's genuine archive under this target.
    refused(
        &r.verify(&[
            "--target",
            "linux-x86_64",
            "--archive",
            r.archive("windows-x86_64").to_str().unwrap(),
        ]),
        "does not match",
    );
    let text = std::fs::read_to_string(&r.manifest).unwrap();
    std::fs::write(
        &r.manifest,
        text.replace("channel=testnet", "channel=mainnet"),
    )
    .unwrap();
    refused(
        &r.verify(&["--target", "linux-x86_64"]),
        "not signed by the release authority",
    );
    std::fs::write(&r.manifest, text.replace("\nauthority_sig=", "\nx=")).unwrap();
    refused(
        &r.verify(&["--target", "linux-x86_64"]),
        "not a release archive manifest",
    );
}

#[test]
fn the_verifier_refuses_another_authority_target_channel_or_release() {
    let r = Release::new("wrong");
    let other = ReleaseAuthority::single_signer(&[4; 32]);
    refused(
        &r.verify_under(&other, &["--target", "linux-x86_64"]),
        "not signed by the release authority",
    );
    // The official authority (a placeholder until pinned) did not sign it either.
    let official = Command::new(env!("CARGO_BIN_EXE_xcr-release-verify"))
        .arg(&r.manifest)
        .args(["--target", "linux-x86_64"])
        .output()
        .unwrap();
    refused(&official, "not signed by the release authority");
    refused(
        &r.verify(&["--target", "linux-aarch64"]),
        "no archive for this target",
    );
    refused(
        &r.verify(&["--target", "linux-x86_64", "--channel", "mainnet"]),
        "another channel",
    );
    refused(
        &r.verify(&["--target", "linux-x86_64", "--tag", "v0.9.0-testnet"]),
        "another release",
    );
    // Only one of the two keys named is a usage error, not a quiet fallback to either.
    let half = Command::new(env!("CARGO_BIN_EXE_xcr-release-verify"))
        .arg(&r.manifest)
        .args([
            "--target",
            "linux-x86_64",
            "--pubkey",
            &r.authority.classical_pubkey_hex(),
        ])
        .output()
        .unwrap();
    assert_eq!(half.status.code(), Some(2));
}
