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
        "does not match the authentication key and the release key",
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
        "does not match the authentication key and the release key",
    );
    // The official authority (a placeholder until pinned) did not sign it either.
    let official = Command::new(env!("CARGO_BIN_EXE_xcr-release-verify"))
        .arg(&r.manifest)
        .args(["--target", "linux-x86_64"])
        .output()
        .unwrap();
    refused(
        &official,
        "does not match the authentication key and the release key",
    );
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

/// A Credits Desktop release `desktop-0.6.42`, signed by a 2-of-3 release policy, with a Windows
/// and a Linux build.
struct DesktopRelease {
    dir: PathBuf,
    manifest: PathBuf,
    authority: ReleaseAuthority,
}

impl DesktopRelease {
    fn new(name: &str) -> Self {
        use xcr_crypto::{Keypair, MultisigPolicy, SignatureScheme};
        use xcr_release::{DesktopUpdateManifest, ReleaseProtocol};

        let dir =
            std::env::temp_dir().join(format!("xcr-desktop-verify-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let base = "https://github.com/xcr-org/xcr-desktop/releases/download/desktop-0.6.42/";
        let windows = b"MZ the windows build".to_vec();
        let linux = b"\x7fELF the linux build".to_vec();
        std::fs::write(dir.join("xcr-desktop-windows-x86_64.exe"), &windows).unwrap();
        std::fs::write(dir.join("xcr-desktop-linux-x86_64"), &linux).unwrap();

        let classical_seed = [5u8; 32];
        let (mut manifest, classical) = DesktopUpdateManifest::sign_classical_for_binary(
            &classical_seed,
            "0.6.42.abcdef1",
            42,
            format!("{base}xcr-desktop-windows-x86_64.exe"),
            "test release",
            &windows,
            ReleaseProtocol::default(),
        );
        manifest.linux_x86_64 = Some((format!("{base}xcr-desktop-linux-x86_64"), sha256(&linux)));
        manifest.resign_classical(&classical_seed);

        let member =
            |seed: u8| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [seed; 32]);
        let (mut a, b, mut c) = (member(1), member(2), member(3));
        let policy =
            MultisigPolicy::new(2, vec![a.public_key(), b.public_key(), c.public_key()]).unwrap();
        let authority = ReleaseAuthority::threshold(classical, &policy).unwrap();
        let digest = manifest.authority_signing_digest(&authority);
        let shares = [
            policy.sign_share(&mut a, digest.as_bytes()).unwrap(),
            policy.sign_share(&mut c, digest.as_bytes()).unwrap(),
        ];
        let combined = policy.combine(&shares, digest.as_bytes()).unwrap();
        assert!(manifest.attach_authority_signature(&authority, &combined));

        let path = dir.join("desktop-update.manifest");
        std::fs::write(&path, manifest.to_manifest_text()).unwrap();
        Self {
            dir,
            manifest: path,
            authority,
        }
    }

    fn file(&self, name: &str) -> String {
        self.dir.join(name).to_str().unwrap().to_owned()
    }

    fn verify_under(&self, authority: &ReleaseAuthority, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_xcr-release-verify"))
            .arg("--desktop-update")
            .arg(&self.manifest)
            .args(args)
            .args(["--pubkey", &authority.classical_pubkey_hex()])
            .args(["--authority", &authority.authority_key_hex()])
            .output()
            .unwrap()
    }

    fn verify(&self, args: &[&str]) -> Output {
        self.verify_under(&self.authority, args)
    }
}

/// Proves CLAIM-REL-06.
#[test]
fn the_verifier_checks_a_desktop_build_against_its_signed_update_manifest() {
    let r = DesktopRelease::new("ok");
    let linux = r.file("xcr-desktop-linux-x86_64");
    let out = r.verify(&[
        "--os",
        "linux",
        "--arch",
        "x86_64",
        "--tag",
        "desktop-0.6.42",
        "--file",
        &linux,
        "--mainnet",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        format!(
            "version=0.6.42.abcdef1\nbuild=42\nurl=https://github.com/xcr-org/xcr-desktop/releases/download/desktop-0.6.42/xcr-desktop-linux-x86_64\nsha256={}\n",
            xcr_codec::hex::hex_encode(&sha256(b"\x7fELF the linux build"))
        )
    );

    // Another platform's genuine build, another release, a platform it has no build for.
    let windows = r.file("xcr-desktop-windows-x86_64.exe");
    refused(
        &r.verify(&["--os", "linux", "--arch", "x86_64", "--file", &windows]),
        "doesn't have the SHA-256 the manifest signs",
    );
    refused(
        &r.verify(&[
            "--os",
            "linux",
            "--arch",
            "x86_64",
            "--tag",
            "desktop-0.6.41",
        ]),
        "not release desktop-0.6.41",
    );
    refused(
        &r.verify(&[
            "--os",
            "linux",
            "--arch",
            "x86_64",
            "--tag",
            "desktop-0.6.4",
        ]),
        "not release desktop-0.6.4",
    );
    refused(
        &r.verify(&["--os", "macos", "--arch", "aarch64"]),
        "signs no build for macos-aarch64",
    );

    // A changed build, a changed manifest, another authority, the placeholder.
    std::fs::write(&linux, b"\x7fELF the linux build, changed").unwrap();
    refused(
        &r.verify(&["--os", "linux", "--arch", "x86_64", "--file", &linux]),
        "doesn't have the SHA-256",
    );
    let text = std::fs::read_to_string(&r.manifest).unwrap();
    std::fs::write(
        &r.manifest,
        text.replace("build_number=42", "build_number=43"),
    )
    .unwrap();
    refused(
        &r.verify(&["--os", "windows", "--arch", "x86_64"]),
        "don't verify under the release authority",
    );
    std::fs::write(&r.manifest, &text).unwrap();
    let official = Command::new(env!("CARGO_BIN_EXE_xcr-release-verify"))
        .args(["--desktop-update", r.manifest.to_str().unwrap()])
        .args(["--os", "windows", "--arch", "x86_64"])
        .output()
        .unwrap();
    refused(&official, "don't verify under the release authority");

    // Archive options don't go with a desktop manifest.
    let mixed = r.verify(&[
        "--os",
        "linux",
        "--arch",
        "x86_64",
        "--target",
        "linux-x86_64",
    ]);
    assert_eq!(mixed.status.code(), Some(2));
}

/// Proves CLAIM-REL-05.
#[test]
fn on_mainnet_the_verifier_refuses_a_single_key_or_the_placeholder() {
    // A release that verifies, but under one key: fine for testnet, refused for Mainnet.
    let r = Release::new("mainnet");
    assert!(r.verify(&["--target", "linux-x86_64"]).status.success());
    refused(
        &r.verify(&["--target", "linux-x86_64", "--mainnet"]),
        "only under a pinned k-of-n release authority",
    );
    // The placeholder compiled in until the key ceremony.
    let placeholder = Command::new(env!("CARGO_BIN_EXE_xcr-release-verify"))
        .arg(&r.manifest)
        .args(["--target", "linux-x86_64", "--mainnet"])
        .args([
            "--pubkey",
            xcr_release::OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX,
        ])
        .args([
            "--authority",
            "040000000000000000000000000000000000000000000000000000000000000000",
        ])
        .output()
        .unwrap();
    refused(&placeholder, "only under a pinned k-of-n release authority");
    // A desktop release under a 2-of-3 policy passes.
    let d = DesktopRelease::new("mainnet");
    assert!(
        d.verify(&["--os", "windows", "--arch", "x86_64", "--mainnet"])
            .status
            .success()
    );
}
