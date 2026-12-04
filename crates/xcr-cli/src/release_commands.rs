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

//! Release signing and verification commands: `release-keygen`, `release-sign` and
//! `release-verify` for desktop and node updates, and `release-archives-sign` for the archives
//! the install scripts download.

use crate::wallet_file::WalletFile;
use std::fs;
use std::io;
use std::path::Path;

use xcr_types::Hash32;
use xcr_wallet::{load_master_seed, save_wallet_seed};

use crate::release_cli::{self, invalid_input};

/// Loads or creates an offline release-signing wallet and returns its `64-hex` Curve25519 public
/// key. [`release_cli::cli_release_authority`] gives the wallet's quantum-safe key as well.
pub fn cli_release_keygen(wallet_path: &WalletFile) -> io::Result<String> {
    let seed = if wallet_path.exists() {
        // A release key from an earlier build is guessable, and whoever guesses it can sign
        // updates that every installed app would trust.
        release_cli::load_release_seed(wallet_path)?
    } else {
        let fresh = xcr_sdk::new_master_seed();
        if let Some(parent) = wallet_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        save_wallet_seed(wallet_path, &fresh)?;
        fresh
    };
    let (_, pub_bytes) = xcr_sdk::derive_release_signing_keypair(&seed);
    Ok(Hash32(pub_bytes).to_hex())
}

/// What a desktop release manifest says about the release it signs.
#[derive(Clone, Copy, Debug)]
pub struct ReleaseDetails<'a> {
    pub version: &'a str,
    pub build_number: u64,
    pub download_url: &'a str,
    pub notes: &'a str,
    /// Goes into the manifest's signed protocol lines.
    pub protocol: xcr_sdk::ReleaseProtocol,
    /// The macOS and Linux builds of the same release, signed into the same manifest as the
    /// Windows binary so that every platform's app can update itself.
    pub artifacts: &'a [ReleaseArtifact<'a>],
}

/// One more platform's build in a desktop release manifest, beside the Windows binary.
#[derive(Clone, Copy, Debug)]
pub struct ReleaseArtifact<'a> {
    /// `macos-aarch64`, `macos-x86_64` or `linux-x86_64`.
    pub target: &'a str,
    /// Where the app downloads it (`https://` only).
    pub download_url: &'a str,
    /// The file as published: the zipped `.app` bundle for macOS, the executable for Linux.
    pub file_path: &'a Path,
}

/// The platforms a desktop manifest carries besides `windows-x86_64`.
pub const DESKTOP_EXTRA_TARGETS: [&str; 3] = ["macos-aarch64", "macos-x86_64", "linux-x86_64"];

/// Reads each artifact and writes its download address and SHA-256 into `manifest`. Returns
/// `(os, arch, bytes)` for each, so the caller can check the signed manifest against them.
fn attach_release_artifacts(
    manifest: &mut xcr_sdk::DesktopUpdateManifest,
    artifacts: &[ReleaseArtifact<'_>],
) -> io::Result<Vec<(String, String, Vec<u8>)>> {
    let mut attached = Vec::with_capacity(artifacts.len());
    for a in artifacts {
        let Some((os, arch)) = a
            .target
            .split_once('-')
            .filter(|_| DESKTOP_EXTRA_TARGETS.contains(&a.target))
        else {
            return Err(invalid_input(format!(
                "--artifact target `{}` must be one of {}",
                a.target,
                DESKTOP_EXTRA_TARGETS.join(", ")
            )));
        };
        if !a.download_url.starts_with("https://") {
            return Err(invalid_input(
                "--artifact download address must be https://",
            ));
        }
        if attached.iter().any(|(o, r, _)| o == os && r == arch) {
            return Err(invalid_input(format!(
                "--artifact {} given twice",
                a.target
            )));
        }
        let bytes = fs::read(a.file_path)?;
        if bytes.len() < 4096 {
            return Err(invalid_input(format!(
                "{} is unexpectedly small (< 4 KiB)",
                a.file_path.display()
            )));
        }
        let entry = Some((a.download_url.to_owned(), xcr_crypto::sha256(&bytes)));
        match a.target {
            "macos-aarch64" => manifest.macos_aarch64 = entry,
            "macos-x86_64" => manifest.macos_x86_64 = entry,
            _ => manifest.linux_x86_64 = entry,
        }
        attached.push((os.to_owned(), arch.to_owned(), bytes));
    }
    Ok(attached)
}

/// Signs a `DesktopUpdateManifest` (`XCR_UPDATE_V1`) describing `release` for `binary_path`
/// using `wallet_path`.
///
/// With no `policy_uri` the wallet signs as the single release signer, and the manifest is
/// complete. With the `xcrmsig1_` policy of a `k`-of-`n` release authority, the wallet adds only
/// the classical signatures: the manifest verifies once `k` members have run `release-cosign` and
/// their replies are joined with `release-combine`.
///
/// Returns the classical public key and the manifest text.
pub fn cli_release_sign_manifest(
    wallet_path: &WalletFile,
    binary_path: &Path,
    release: &ReleaseDetails<'_>,
    policy_uri: Option<&str>,
) -> io::Result<(String, String)> {
    let ReleaseDetails {
        version,
        build_number,
        download_url,
        notes,
        protocol,
        artifacts,
    } = *release;
    let seed = load_master_seed(wallet_path)?;
    let bin_bytes = fs::read(binary_path)?;
    if bin_bytes.len() < 4096 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "binary file is unexpectedly small (< 4 KiB)",
        ));
    }
    if let Some(policy_uri) = policy_uri.map(str::trim).filter(|s| !s.is_empty()) {
        if xcr_sdk::policy_from_uri(policy_uri).is_none() {
            return Err(invalid_input("invalid xcrmsig1_ policy"));
        }
        let (mut manifest, pub_bytes) = xcr_sdk::DesktopUpdateManifest::sign_classical_for_binary(
            &seed,
            version,
            build_number,
            download_url,
            notes,
            &bin_bytes,
            protocol,
        );
        if !attach_release_artifacts(&mut manifest, artifacts)?.is_empty() {
            // The policy's members then sign the digest that covers every platform.
            manifest.resign_classical(&seed);
        }
        return Ok((Hash32(pub_bytes).to_hex(), manifest.to_manifest_text()));
    }
    let (mut manifest, authority) = xcr_sdk::DesktopUpdateManifest::sign_for_binary_with_protocol(
        &seed,
        version,
        build_number,
        download_url,
        notes,
        &bin_bytes,
        protocol,
    );
    let attached = attach_release_artifacts(&mut manifest, artifacts)?;
    if !attached.is_empty() {
        manifest.resign_multi_os(&seed);
    }
    if !manifest.verify_downloaded_binary(&authority, &bin_bytes)
        || !attached.iter().all(|(os, arch, bytes)| {
            manifest.verify_downloaded_binary_for_os_arch(os, arch, &authority, bytes)
        })
    {
        return Err(io::Error::other(
            "internal error: manifest signature self-check failed",
        ));
    }
    Ok((
        authority.classical_pubkey_hex(),
        manifest.to_manifest_text(),
    ))
}

/// Signs the archive manifest (`XCR_ARCHIVES_V1`) of release `tag` on `channel`: for each
/// `(target, file)`, the file's name and SHA-256. The install scripts check it (with
/// `xcr-release-verify`) before they unpack an archive.
///
/// With no `policy_uri` the release wallet at `wallet_path` signs as the single release signer
/// and the manifest is complete. With the `xcrmsig1_` policy of a `k`-of-`n` release authority it
/// adds only the classical signature; `k` members then run `release-cosign` on the manifest and
/// anyone runs `release-combine`.
///
/// Returns the manifest text.
pub fn cli_release_archives_sign(
    wallet_path: &WalletFile,
    tag: &str,
    channel: &str,
    archives: &[(&str, &Path)],
    policy_uri: Option<&str>,
) -> io::Result<String> {
    let mut listed = Vec::with_capacity(archives.len());
    let mut contents = Vec::with_capacity(archives.len());
    for &(target, path) in archives {
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| invalid_input(format!("{} has no file name", path.display())))?;
        let bytes = fs::read(path)?;
        if bytes.len() < 4096 {
            return Err(invalid_input(format!(
                "{} is unexpectedly small (< 4 KiB)",
                path.display()
            )));
        }
        listed.push(xcr_sdk::ReleaseArchive {
            target: target.to_owned(),
            file_name: file_name.to_owned(),
            sha256: xcr_crypto::sha256(&bytes),
        });
        contents.push((target, bytes));
    }
    let mut manifest = xcr_sdk::ReleaseArchiveManifest::new(tag, channel, listed).ok_or_else(|| {
        invalid_input(
            "need --tag, --channel and at least one --archive <target> <file>; tags, channels, targets and file names may use only letters, digits, `.`, `_` and `-`, and no target or file may appear twice",
        )
    })?;
    let seed = release_cli::load_release_seed(wallet_path)?;
    if let Some(policy_uri) = policy_uri.map(str::trim).filter(|s| !s.is_empty()) {
        if xcr_sdk::policy_from_uri(policy_uri).is_none() {
            return Err(invalid_input("invalid xcrmsig1_ policy"));
        }
        manifest.sign_classical(&seed);
        return Ok(manifest.to_manifest_text());
    }
    let authority = manifest.sign_single(&seed);
    let all_check = contents.iter().all(|(target, bytes)| {
        let expect = xcr_sdk::ArchiveExpectation {
            target,
            channel: Some(channel),
            tag: Some(tag),
        };
        manifest.check_archive(&authority, &expect, bytes).is_ok()
    });
    if !all_check {
        return Err(io::Error::other(
            "internal error: archive manifest signature self-check failed",
        ));
    }
    Ok(manifest.to_manifest_text())
}

/// Verifies a signed archive manifest (`XCR_ARCHIVES_V1`) and optionally one archive: the one
/// for `target`, or, with no target, whichever archive of the manifest it is.
fn verify_archive_manifest(
    text: &str,
    authority: &xcr_sdk::ReleaseAuthority,
    archive_path: Option<&Path>,
    target: Option<&str>,
) -> io::Result<String> {
    let manifest = xcr_sdk::ReleaseArchiveManifest::from_manifest_text(text).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed XCR_ARCHIVES_V1 release archive manifest",
        )
    })?;
    if !manifest.verify(authority) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SECURITY ALERT: archive manifest verification FAILED: it needs a valid classical signature and a valid quantum-safe signature under the release authority",
        ));
    }
    let mut report = format!(
        "OK: verified release archive manifest {} on channel {} ({} archives)",
        manifest.tag(),
        manifest.channel(),
        manifest.archives().len()
    );
    for a in manifest.archives() {
        report.push_str(&format!(
            "
  {} {} sha256 {}",
            a.target,
            a.file_name,
            Hash32(a.sha256).to_hex()
        ));
    }
    if let Some(path) = archive_path {
        let bytes = fs::read(path)?;
        let target = target.map(str::trim).filter(|t| !t.is_empty());
        let found = manifest.archives().iter().find(|a| {
            target.is_none_or(|t| t == a.target) && {
                let expect = xcr_sdk::ArchiveExpectation {
                    target: &a.target,
                    channel: None,
                    tag: None,
                };
                manifest.check_archive(authority, &expect, &bytes).is_ok()
            }
        });
        let Some(archive) = found else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "SECURITY ALERT: {} does NOT match the signed archive manifest",
                    path.display()
                ),
            ));
        };
        report.push_str(&format!(
            "\nOK: verified {} ({}, {})",
            path.display(),
            archive.target,
            archive.file_name
        ));
    }
    Ok(report)
}

/// Verifies a signed `DesktopUpdateManifest` (`XCR_UPDATE_V1`) and optionally a local desktop
/// binary's SHA-256 digest. The manifest must carry valid classical signatures AND a valid
/// quantum-safe signature under the release authority: the official one, or the one named by
/// `pubkey_override_hex` and `authority_key_hex` together.
pub fn cli_release_verify_manifest(
    manifest_path: &Path,
    binary_path: Option<&Path>,
    pubkey_override_hex: Option<&str>,
    authority_key_hex: Option<&str>,
    os_arch_override: Option<&str>,
) -> io::Result<String> {
    let authority =
        release_cli::release_authority_from_args(pubkey_override_hex, authority_key_hex)?;

    let raw_text = fs::read_to_string(manifest_path)?;
    if raw_text.starts_with(&format!("format={}\n", xcr_sdk::ARCHIVE_MANIFEST_FORMAT)) {
        return verify_archive_manifest(&raw_text, &authority, binary_path, os_arch_override);
    }
    let manifest =
        xcr_sdk::DesktopUpdateManifest::from_manifest_text(&raw_text).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed XCR_UPDATE_V1 desktop release manifest",
            )
        })?;

    if !manifest.verify(&authority) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SECURITY ALERT: manifest verification FAILED: it needs valid classical signatures and a valid quantum-safe signature under the release authority",
        ));
    }

    let mut report = format!(
        "OK: verified DesktopUpdateManifest v{} (build {}, protocol v{}, {})",
        manifest.display_version(),
        manifest.build_number,
        manifest.protocol_version,
        if authority.is_threshold() {
            "k-of-n quantum-safe signed"
        } else {
            "quantum-safe signed"
        }
    );

    if let Some(bin_path) = binary_path {
        let bytes = fs::read(bin_path)?;
        let actual_sha = Hash32(xcr_crypto::sha256(&bytes)).to_hex();
        let matched_target = if let Some(spec) = os_arch_override.filter(|s| !s.trim().is_empty()) {
            let (os, arch) = spec.trim().split_once('-').ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "--target must be windows-x86_64, macos-aarch64, macos-x86_64, or linux-x86_64",
                )
            })?;
            manifest
                .verify_downloaded_binary_for_os_arch(os, arch, &authority, &bytes)
                .then(|| format!("{os}-{arch}"))
        } else {
            [
                ("windows", "x86_64"),
                ("macos", "aarch64"),
                ("macos", "x86_64"),
                ("linux", "x86_64"),
            ]
            .into_iter()
            .find(|&(os, arch)| {
                manifest.verify_downloaded_binary_for_os_arch(os, arch, &authority, &bytes)
            })
            .map(|(os, arch)| format!("{os}-{arch}"))
        };

        let Some(target_label) = matched_target else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "SECURITY ALERT: binary SHA-256 ({actual_sha}) does NOT match signed manifest!"
                ),
            ));
        };
        report.push_str(&format!(
            "\nOK: verified {} ({target_label}, SHA-256 {actual_sha})",
            bin_path.display()
        ));
    }

    Ok(report)
}

/// Verifies a signed `NodeReleaseManifest` (`XCR_NODE_RELEASE_V1`, requiring BOTH Curve25519 Schnorr
/// AND FIPS 204 ML-DSA-65 hybrid signatures) and optionally verifies a local `xcr-node` binary.
pub fn cli_node_release_verify_manifest(
    manifest_path: &Path,
    binary_path: Option<&Path>,
    target_override: Option<&str>,
    pubkey_override_hex: Option<&str>,
    authority_key_hex: Option<&str>,
) -> io::Result<String> {
    let authority =
        release_cli::release_authority_from_args(pubkey_override_hex, authority_key_hex)?;

    let raw_text = fs::read_to_string(manifest_path)?;
    let manifest =
        xcr_sdk::NodeReleaseManifest::from_manifest_text(&raw_text).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed XCR_NODE_RELEASE_V1 manifest",
            )
        })?;
    if !manifest.verify_signatures(&authority) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SECURITY ALERT: node release manifest verification FAILED: it needs a valid classical signature and a valid quantum-safe signature under the release authority",
        ));
    }

    let mut report = format!(
        "OK: verified NodeReleaseManifest v{} (build {}, protocol v{}, {} platform artifacts, hybrid PQ commitment {})",
        manifest.version,
        manifest.build_number,
        manifest.protocol_version,
        manifest.artifacts.len(),
        Hash32(manifest.hybrid_commitment).to_hex()
    );

    if let Some(bin_path) = binary_path {
        let bytes = fs::read(bin_path)?;
        let actual_sha = Hash32(xcr_crypto::sha256(&bytes)).to_hex();
        let matched = if let Some(t_str) = target_override.filter(|s| !s.trim().is_empty()) {
            let tgt = xcr_sdk::PlatformTarget::parse(t_str.trim()).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unknown platform target `{t_str}`"),
                )
            })?;
            manifest
                .artifacts
                .get(&tgt)
                .filter(|art| art.verify_complete_binary(&bytes))
                .map(|_| tgt)
        } else {
            manifest
                .artifacts
                .iter()
                .find_map(|(&tgt, art)| art.verify_complete_binary(&bytes).then_some(tgt))
        };
        let Some(tgt) = matched else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "SECURITY ALERT: node binary SHA-256 ({actual_sha}) / Merkle tree does NOT match signed manifest!"
                ),
            ));
        };
        report.push_str(&format!(
            "\nOK: verified {} [{}] (SHA-256 {actual_sha})",
            bin_path.display(),
            tgt.as_str()
        ));
    }

    Ok(report)
}
