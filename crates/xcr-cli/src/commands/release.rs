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

//! Release signing, verification and node update commands.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use xcr_cli::{ReleaseArtifact, ReleaseDetails, cli_release_sign_manifest};

use crate::{CliOpts, fail};

/// `xcr-cli release-sign`.
pub(crate) fn cmd_release_sign(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        bundle_path,
        memo,
        query_arg,
        param_key,
        param_value,
        multisig_policy_uri,
        protocol_version_arg,
        required_by_epoch_arg,
        release_artifacts,
        ..
    } = opts.clone();
    let artifacts: Vec<ReleaseArtifact<'_>> = release_artifacts
        .iter()
        .map(|(target, url, path)| ReleaseArtifact {
            target,
            download_url: url,
            file_path: path,
        })
        .collect();
    {
        let ver = if param_key == "min_relay_fee_bits" {
            xcr_types::FULL_VERSION
        } else {
            param_key.as_str()
        };
        let bnum = if param_value == 500 {
            xcr_types::BUILD_NUMBER
        } else {
            param_value
        };
        match cli_release_sign_manifest(
            &wallet_path,
            &bundle_path,
            &ReleaseDetails {
                version: ver,
                build_number: bnum,
                download_url: &query_arg,
                notes: &memo,
                protocol: xcr_sdk::ReleaseProtocol {
                    protocol_version: protocol_version_arg.max(1),
                    required_by_epoch: required_by_epoch_arg,
                },
                artifacts: &artifacts,
            },
            Some(&multisig_policy_uri),
        ) {
            Ok((_pk_hex, manifest_txt)) => {
                print!("{manifest_txt}");
            }
            Err(e) => fail(&format!("release-sign failed: {e}")),
        }
    }
}

/// `xcr-cli release-archives-sign --wallet <file> --tag <tag> --channel <channel>
/// --archive <target> <file> [--archive ...] [--policy <xcrmsig1_...>] [--out <file>]`.
pub(crate) fn cmd_release_archives_sign(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        release_tag,
        release_channel,
        release_archives,
        multisig_policy_uri,
        out_path,
        ..
    } = opts;
    let archives: Vec<(&str, &std::path::Path)> = release_archives
        .iter()
        .map(|(target, path)| (target.as_str(), path.as_path()))
        .collect();
    match xcr_cli::cli_release_archives_sign(
        wallet_path,
        release_tag,
        release_channel,
        &archives,
        Some(multisig_policy_uri),
    ) {
        Ok(text) => match out_path {
            Some(path) => {
                std::fs::write(path, &text)
                    .unwrap_or_else(|e| fail(&format!("failed writing {}: {e}", path.display())));
                println!("Signed Archive Manifest Saved : {}", path.display());
            }
            None => print!("{text}"),
        },
        Err(e) => fail(&format!("release-archives-sign failed: {e}")),
    }
}

/// `xcr-cli release-key-create|release-key-update|release-key-remove`.
///
/// Writes the one-seat change. Key custodians then run `release-cosign` and send back one
/// authorisation key each. `release-combine` puts those keys on the new release key. The
/// founder's key, spot 0, is copied from `--replaces` and is not replaced.
pub(crate) fn cmd_release_key_change(
    opts: &CliOpts,
    action: xcr_cli::release_cli::CustodianKeyAction,
) {
    let members = match xcr_cli::release_cli::custodian_member_list(
        action,
        &opts.multisig_members_csv,
        &opts.custodian_key,
        &opts.new_custodian_key,
    ) {
        Ok(members) => members,
        Err(e) => fail(&format!("release key change failed: {e}")),
    };
    let count = members.split(',').filter(|s| !s.is_empty()).count();
    let threshold = xcr_sdk::release_approval_threshold(count)
        .unwrap_or_else(|| fail("release key change failed: the list needs between 2 and 8 keys"));
    let classical = opts
        .replaces_authority
        .split_once(':')
        .map(|(c, _)| c.trim().to_owned())
        .filter(|c| !c.is_empty())
        .unwrap_or_else(|| opts.pubkey_hex.clone());
    let memo = if opts.memo.trim().is_empty() {
        match action {
            xcr_cli::release_cli::CustodianKeyAction::Create => "create key",
            xcr_cli::release_cli::CustodianKeyAction::Update => "update key",
            xcr_cli::release_cli::CustodianKeyAction::Remove => "remove key",
        }
        .to_owned()
    } else {
        opts.memo.clone()
    };
    let current = opts
        .multisig_members_csv
        .split(',')
        .filter(|s| !s.trim().is_empty())
        .count();
    let need = xcr_sdk::release_group_change_threshold(current).unwrap_or(threshold);
    match xcr_cli::release_cli::cli_release_policy_rotation(
        &opts.replaces_authority,
        threshold,
        &members,
        Some(&classical),
        &memo,
        &opts.wallet_path,
    ) {
        Ok(text) => match &opts.out_path {
            Some(path) => {
                std::fs::write(path, &text)
                    .unwrap_or_else(|e| fail(&format!("failed writing {}: {e}", path.display())));
                println!("Key change saved : {}", path.display());
                println!("Authorisation keys required : {need}");
                println!(
                    "Each key custodian runs release-cosign and sends back one authorisation key. release-combine puts those keys on this create, update, or remove."
                );
            }
            None => print!("{text}"),
        },
        Err(e) => fail(&format!("release key change failed: {e}")),
    }
}

/// `xcr-cli release-policy --threshold <k> --members <key,key,...> [--pubkey <64-hex>]
/// [--replaces <64-hex>:<66-hex> --memo <reason> --out <file> [--wallet <file>]]`.
pub(crate) fn cmd_release_policy(opts: &CliOpts) {
    let CliOpts {
        threshold,
        multisig_members_csv,
        pubkey_hex,
        replaces_authority,
        memo,
        out_path,
        wallet_path,
        ..
    } = opts.clone();
    if !replaces_authority.trim().is_empty() {
        match xcr_cli::release_cli::cli_release_policy_rotation(
            &replaces_authority,
            threshold,
            &multisig_members_csv,
            Some(&pubkey_hex),
            &memo,
            &wallet_path,
        ) {
            Ok(text) => match out_path {
                Some(path) => {
                    std::fs::write(&path, &text).unwrap_or_else(|e| {
                        fail(&format!("failed writing {}: {e}", path.display()))
                    });
                    println!("Replacement release policy saved : {}", path.display());
                    if !text.contains("authority_sig=") {
                        println!(
                            "Each key custodian runs release-cosign and sends back one authorisation key. release-combine puts those keys on this add, remove, or update."
                        );
                    }
                }
                None => print!("{text}"),
            },
            Err(e) => fail(&format!("release-policy --replaces failed: {e}")),
        }
        return;
    }
    match xcr_cli::release_cli::cli_release_policy(
        threshold,
        &multisig_members_csv,
        Some(&pubkey_hex),
    ) {
        Ok((policy_uri, authority)) => {
            println!("Release policy (share with every member): {policy_uri}");
            println!("Authentication key : {}", authority.classical_pubkey_hex());
            println!("Release key : {}", authority.authority_key_hex());
            println!(
                "Every updated version needs {threshold} members to run `release-cosign` on its manifest."
            );
        }
        Err(e) => fail(&format!("release-policy failed: {e}")),
    }
}

/// The manifest file of `release-cosign` and `release-combine`: `--manifest`, else `--out`.
pub(crate) fn release_manifest_arg(opts: &CliOpts, cmd: &str) -> PathBuf {
    opts.manifest_path
        .clone()
        .or_else(|| opts.out_path.clone())
        .unwrap_or_else(|| fail(&format!("{cmd} needs --manifest <file>")))
}

/// `xcr-cli release-cosign --wallet <file> --policy <xcrmsig1_...> --manifest <file>`.
pub(crate) fn cmd_release_cosign(opts: &CliOpts) {
    let manifest = release_manifest_arg(opts, "release-cosign");
    match xcr_cli::release_cli::cli_release_cosign(
        &opts.wallet_path,
        &opts.multisig_policy_uri,
        &manifest,
        Some(&opts.pubkey_hex),
    ) {
        Ok((description, share_uri)) => {
            println!("Signed as a member of the release policy:");
            println!("{description}");
            println!("Authorisation key (send to the combiner): {share_uri}");
        }
        Err(e) => fail(&format!("release-cosign failed: {e}")),
    }
}

/// `xcr-cli release-combine --policy <xcrmsig1_...> --signatures <share,share,...> --manifest <file>`.
/// Rewrites the manifest file with the policy's signature attached.
pub(crate) fn cmd_release_combine(opts: &CliOpts) {
    let manifest = release_manifest_arg(opts, "release-combine");
    match xcr_cli::release_cli::cli_release_combine(
        &opts.multisig_policy_uri,
        &opts.multisig_signatures_csv,
        &manifest,
        Some(&opts.pubkey_hex),
    ) {
        Ok(text) => {
            std::fs::write(&manifest, &text)
                .unwrap_or_else(|e| fail(&format!("failed writing {}: {e}", manifest.display())));
            println!("Signed Manifest Saved : {}", manifest.display());
        }
        Err(e) => fail(&format!("release-combine failed: {e}")),
    }
}

/// Binaries this signing names. A list of `platform=path` uses those paths. Otherwise the
/// one bundle path.
fn binaries_to_sign(target: &str, default_binary: &Path) -> Vec<PathBuf> {
    let trimmed = target.trim();
    if trimmed.contains('=') {
        trimmed
            .split(',')
            .filter_map(|item| {
                item.split_once('=')
                    .map(|(_, path)| PathBuf::from(path.trim()))
            })
            .filter(|path| !path.as_os_str().is_empty())
            .collect()
    } else {
        vec![default_binary.to_path_buf()]
    }
}

/// The release suite must pass on a binary before its bytes are signed.
fn release_suite_must_pass(binary: &Path) -> Result<(), String> {
    let mut command = Command::new(binary);
    // The same short list the node's trial uses (`xcr-node` `self_update::trial`). The signing
    // tool does not link the node.
    command.env_clear();
    for key in [
        "PATH",
        "PATHEXT",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "TEMP",
        "TMP",
        "HOME",
        "USERPROFILE",
        "LANG",
        "LC_ALL",
    ] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    let output = command
        .arg("--release-suite")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| {
            format!(
                "the release suite must pass before this binary is signed, and {} did not start: {e}",
                binary.display()
            )
        })?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if output.status.success() && stdout.lines().any(|line| line == "RELEASE_SUITE_OK") {
        return Ok(());
    }
    Err(format!(
        "the release suite failed for {}:\n{stdout}{stderr}",
        binary.display()
    ))
}

pub(crate) fn cmd_node_release_sign(opts: &CliOpts) {
    for binary in binaries_to_sign(&opts.target_arg, &opts.bundle_path) {
        if let Err(err) = release_suite_must_pass(&binary) {
            fail(&err);
        }
    }
    let CliOpts {
        wallet_path,
        bundle_path,
        target_arg,
        param_key,
        param_value,
        protocol_version_arg,
        required_by_epoch_arg,
        grace_epochs,
        query_arg,
        memo,
        out_path,
        manifest_path,
        ..
    } = opts.clone();
    let ver = if param_key == "min_relay_fee_bits" {
        xcr_types::FULL_VERSION
    } else {
        param_key.as_str()
    };
    let bnum = if param_value == 500 {
        xcr_types::BUILD_NUMBER
    } else {
        param_value
    };
    let window = if grace_epochs == xcr_sdk::DEFAULT_LEGACY_GRACE_EPOCHS {
        1_440
    } else {
        grace_epochs
    };
    match xcr_cli::node_update_cli::cli_node_release_sign(
        &wallet_path,
        &bundle_path,
        &target_arg,
        ver,
        bnum,
        protocol_version_arg,
        required_by_epoch_arg,
        window,
        &query_arg,
        &memo,
    ) {
        Ok(summary) => {
            let dest = manifest_path.or(out_path);
            if let Some(path) = dest {
                std::fs::write(&path, &summary.manifest_text)
                    .unwrap_or_else(|e| fail(&format!("failed writing {}: {e}", path.display())));
                println!("Signed Manifest Saved : {}", path.display());
                println!("Authentication key : {}", summary.classical_pubkey_hex);
                println!("Release key : {}", summary.authority_key_hex);
                println!(
                    "Version / Build       : {} (build {}, protocol v{})",
                    summary.manifest.version,
                    summary.manifest.build_number,
                    summary.manifest.protocol_version
                );
                for (tgt, art) in &summary.manifest.artifacts {
                    println!(
                        "Artifact [{}] : {} bytes ({} chunks, root={})",
                        tgt.as_str(),
                        art.byte_len,
                        art.total_chunks(),
                        art.chunk_merkle_root
                    );
                }
            } else {
                print!("{}", summary.manifest_text);
            }
        }
        Err(e) => fail(&format!("node-release-sign failed: {e}")),
    }
}

pub(crate) fn cmd_node_release_seed(opts: &CliOpts) {
    xcr_sdk::set_explicit_admin_cookie_path(opts.admin_cookie_path.clone());
    let CliOpts {
        node_addr,
        node_list,
        manifest_path,
        bundle_path,
        target_arg,
        ..
    } = opts.clone();
    let Some(mpath) = manifest_path else {
        fail(
            "pass `--manifest <XCR_NODE_RELEASE_V1 file>` and `--bundle <xcr-node binary>`, or `--manifest` with a build signal or a replacement release policy alone",
        );
    };
    let targets: Vec<SocketAddr> = if node_list.is_empty() {
        vec![node_addr]
    } else {
        node_list.to_vec()
    };
    // A build signal or a replacement release policy goes on its own, without a binary.
    if let Ok(text) = std::fs::read_to_string(&mpath)
        && let first = text
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty() && !l.starts_with('#'))
        && (first == Some(&format!("format={}", xcr_sdk::RELEASE_SIGNAL_FORMAT))
            || first
                == Some(&format!(
                    "format={}",
                    xcr_sdk::RELEASE_POLICY_ROTATION_FORMAT
                )))
    {
        for peer in targets {
            match xcr_cli::node_update_cli::cli_release_document_seed(&text, peer) {
                Ok(msg) => println!("Handed {} to {peer}: {msg}", mpath.display()),
                Err(e) => fail(&format!("node-release-seed to {peer} failed: {e}")),
            }
        }
        return;
    }
    for peer in targets {
        match xcr_cli::node_update_cli::cli_node_release_seed(
            &mpath,
            &bundle_path,
            &target_arg,
            peer,
        ) {
            Ok((build, tgt, chunks, msg)) => {
                println!(
                    "Seeded Node Release -> {peer} : build {build} [{tgt}] ({chunks} x 32 KiB chunks) — {msg}"
                );
            }
            Err(e) => fail(&format!("node-release-seed to {peer} failed: {e}")),
        }
    }
}

/// `node-release-signal --data-dir <node folder> --manifest <XCR_NODE_RELEASE_V1 file>
/// --source-tree-root <hex> --toolchain-digest <hex> [--built-binary <path>] [--out <file>]`:
/// a miner's signal that it rebuilt this release from that source with that toolchain, signed
/// with the key its node's shares are authored with. `--built-binary` is checked against the
/// manifest before the signal is signed. A node counts the signal only when the source and the
/// toolchain are named. The keys decide when an update can be sent. On a wide window, a node
/// installs it only when miners holding 85% of the window's compute have signalled for that
/// same rebuild (`docs/UPGRADES.md` §11). Hand the signal to your node with `node-release-seed
/// --manifest <signal file>`; it passes it on to its peers.
pub(crate) fn cmd_node_release_signal(opts: &CliOpts) {
    let (Some(data_dir), Some(mpath)) = (&opts.node_data_dir, &opts.manifest_path) else {
        fail(
            "pass `--data-dir <node data folder>`, `--manifest <XCR_NODE_RELEASE_V1 file>`, `--source-tree-root <64 hex>` and `--toolchain-digest <64 hex>`",
        );
    };
    match xcr_cli::node_update_cli::cli_node_release_signal(
        data_dir,
        mpath,
        &opts.source_tree_root_hex,
        &opts.toolchain_digest_hex,
        opts.built_binary.as_deref(),
    ) {
        Ok((signal, author)) => {
            let text = signal.to_text();
            match &opts.out_path {
                Some(out) => {
                    if let Err(e) = std::fs::write(out, &text) {
                        fail(&format!("could not write {}: {e}", out.display()));
                    }
                    println!(
                        "Signalled build {} for share author {author}: written to {}",
                        signal.build_hash.to_hex(),
                        out.display()
                    );
                }
                None => print!("{text}"),
            }
        }
        Err(e) => fail(&format!("node-release-signal failed: {e}")),
    }
}

pub(crate) fn cmd_node_update_status(opts: &CliOpts) {
    let CliOpts { node_addr, .. } = opts.clone();
    match xcr_cli::node_update_cli::cli_node_update_status(node_addr) {
        Ok(st) => {
            println!(
                "Running Version / Build : {} (build {}, protocol v{}, max known v{})",
                st.current_version, st.current_build, st.protocol_version, st.max_known_version
            );
            println!("Active Epoch            : {}", st.active_epoch);
            println!("Auto-Update Mode        : {}", st.auto_update_mode);
            if st.latest_seen_build > 0 {
                println!("Latest Seen Release     : build {}", st.latest_seen_build);
                println!(
                    "Canary Wave / Unlock    : {} (unlocks at epoch {})",
                    st.canary_wave, st.rollout_unlock_epoch
                );
            } else {
                println!("Latest Seen Release     : none announced on mesh");
            }
            if st.staged_ready_build > 0 {
                println!(
                    "Staged & Pre-Flight OK  : build {} (--self-check passed)",
                    st.staged_ready_build
                );
            }
            println!(
                "Peers On Newer Build    : {}/{} connected peers",
                st.peers_ahead_count, st.total_peers
            );
            if !st.signalled_summary.is_empty() {
                println!("Phase B Compute Signals : {}", st.signalled_summary);
            }
        }
        Err(e) => fail(&format!("node-update-status failed: {e}")),
    }
}

pub(crate) fn run_release_verify_cli(cmd: &str, rest: &[String]) -> i32 {
    let mut manifest_path: Option<PathBuf> = None;
    let mut binary_path: Option<PathBuf> = None;
    let mut pubkey_hex: Option<String> = None;
    let mut authority_hex: Option<String> = None;
    let mut target_arg: Option<String> = None;

    let mut i = 0usize;
    while i < rest.len() {
        match rest[i].as_str() {
            "--help" | "-h" => {
                eprintln!(
                    "Usage: xcr-cli {cmd} <manifest-file> [binary-file] [--pubkey <64-hex> --authority <66-hex>] [--target <platform>]"
                );
                return 0;
            }
            "--manifest" if i + 1 < rest.len() => {
                manifest_path = Some(PathBuf::from(&rest[i + 1]));
                i += 2;
            }
            "--bundle" | "--binary" if i + 1 < rest.len() => {
                binary_path = Some(PathBuf::from(&rest[i + 1]));
                i += 2;
            }
            "--pubkey" if i + 1 < rest.len() => {
                pubkey_hex = Some(rest[i + 1].clone());
                i += 2;
            }
            "--authority" if i + 1 < rest.len() => {
                authority_hex = Some(rest[i + 1].clone());
                i += 2;
            }
            "--target" if i + 1 < rest.len() => {
                target_arg = Some(rest[i + 1].clone());
                i += 2;
            }
            "--testnet" | "--mainnet" | "--devnet" => {
                i += 1;
            }
            arg if !arg.starts_with('-') => {
                if manifest_path.is_none() {
                    manifest_path = Some(PathBuf::from(arg));
                } else if binary_path.is_none() {
                    binary_path = Some(PathBuf::from(arg));
                } else {
                    eprintln!("unexpected positional argument `{arg}`");
                    return 2;
                }
                i += 1;
            }
            other => {
                eprintln!("unknown option `{other}` for {cmd}");
                return 2;
            }
        }
    }

    let Some(mpath) = manifest_path else {
        eprintln!(
            "Usage: xcr-cli {cmd} <manifest-file> [binary-file] [--pubkey <64-hex> --authority <66-hex>] [--target <platform>]"
        );
        return 2;
    };

    let res = if cmd == "release-verify" {
        xcr_cli::cli_release_verify_manifest(
            &mpath,
            binary_path.as_deref(),
            pubkey_hex.as_deref(),
            authority_hex.as_deref(),
            target_arg.as_deref(),
        )
    } else {
        xcr_cli::cli_node_release_verify_manifest(
            &mpath,
            binary_path.as_deref(),
            target_arg.as_deref(),
            pubkey_hex.as_deref(),
            authority_hex.as_deref(),
        )
    };
    match res {
        Ok(msg) => {
            println!("{msg}");
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}
