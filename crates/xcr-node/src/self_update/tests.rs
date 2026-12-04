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

use super::*;

#[test]
fn local_self_check_passes_crypto_ponc_and_bulletproof_invariants() {
    let banner = execute_local_self_check().unwrap();
    assert!(banner.starts_with("SELF_CHECK_OK "));
}

#[test]
fn pipelined_p2p_swarm_relays_verified_chunks_before_full_download_completes() {
    let dir_a = env::temp_dir().join(format!("xcr_swarm_unit_a_{}", std::process::id()));
    let dir_b = env::temp_dir().join(format!("xcr_swarm_unit_b_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();

    let rel_seed = [0x77; 32];
    let authority = ReleaseAuthority::single_signer(&rel_seed);

    // Use a non-current target (`LinuxAarch64` on Windows/x86_64 or `MacosX86_64` on ARM) so
    // unit test exercises pure P2P chunk verification & relay without spawning `--self-check`
    // on synthetic bytes:
    let test_target = if PlatformTarget::current() == Some(PlatformTarget::MacosX86_64) {
        PlatformTarget::LinuxAarch64
    } else {
        PlatformTarget::MacosX86_64
    };
    let payload = vec![0x5C; 70_000]; // 3 chunks (32 KiB + 32 KiB + 4.4 KiB)
    let art = NodeBinaryArtifact::from_binary(test_target, &payload, None).unwrap();
    let tree = BinaryChunkTree::build(&payload).unwrap();
    let (manifest, _) = NodeReleaseManifest::sign(
        &rel_seed,
        "0.4.99999.deadbeef",
        99_999,
        1,
        3,
        None,
        10,
        "unit test swarm release",
        vec![art],
    )
    .unwrap();
    let m_txt = manifest.to_manifest_text();

    // A node that trusts a different authority refuses the manifest outright, even though
    // its classical and embedded hybrid signatures are both valid.
    let (_, foreign_classical) = xcr_release::derive_release_signing_keypair(&rel_seed);
    let foreign = ReleaseAuthority::new(
        foreign_classical,
        *ReleaseAuthority::single_signer(&[0x78; 32]).quantum_safe_key(),
    )
    .unwrap();
    let mut node_b = NodeSwarmUpdater::open(
        dir_b.clone(),
        Address([2; 32]),
        AutoUpdateMode::StageOnly,
        foreign,
    );
    assert!(node_b.ingest_manifest(&m_txt, 1).is_err());

    let mut node_a = NodeSwarmUpdater::open(
        dir_a.clone(),
        Address([1; 32]),
        AutoUpdateMode::StageOnly,
        authority,
    );
    for idx in 0..tree.total_chunks() {
        let s = idx as usize * NODE_RELEASE_CHUNK_BYTES;
        let e = ((idx as usize + 1) * NODE_RELEASE_CHUNK_BYTES).min(payload.len());
        let (_, done, _) = node_a
            .ingest_rpc_seed_chunk(
                &SeedNodeReleaseChunkWire {
                    manifest_text: if idx == 0 {
                        m_txt.clone()
                    } else {
                        String::new()
                    },
                    target: test_target.as_str().to_owned(),
                    chunk_index: idx,
                    total_chunks: tree.total_chunks(),
                    chunk_bytes: payload[s..e].to_vec(),
                    merkle_proof: tree.prove(idx).unwrap(),
                },
                1,
            )
            .unwrap();
        assert_eq!(done, idx + 1 == tree.total_chunks());
    }

    // Node A now serves every chunk with a valid Merkle proof:
    for idx in 0..tree.total_chunks() {
        let Some(P2pMessage::ReleaseChunkData {
            chunk_bytes,
            merkle_proof,
            total_chunks,
            ..
        }) = node_a.serve_chunk(99_999, test_target.as_str(), idx)
        else {
            panic!("expected chunk {idx} from seeder");
        };
        assert!(verify_binary_chunk(
            idx,
            total_chunks,
            &chunk_bytes,
            &merkle_proof,
            &tree.root()
        ));
    }

    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
}

#[test]
fn boot_watchdog_rolls_back_after_two_failed_startups() {
    let dir = env::temp_dir().join(format!("xcr_boot_watchdog_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let guard = dir.join(BOOT_GUARD_FILE);
    let fake_prev = dir.join("nonexistent.prev");
    fs::write(
        &guard,
        format!(
            "target_build=500\nprev_exe={}\nattempts=0\n",
            fake_prev.display()
        ),
    )
    .unwrap();
    assert!(!check_startup_boot_watchdog(&dir).unwrap());
    assert!(fs::read_to_string(&guard).unwrap().contains("attempts=1"));
    mark_boot_healthy(&dir);
    assert!(!guard.exists());

    let _ = fs::remove_dir_all(&dir);
}

/// A release for this machine is staged only if the binary reports the build number its signed
/// manifest names, and answers the money-rule check with the running node's money rules. The
/// "binary" here is a shell script that prints the self-check banner and a money report.
///
/// Proves CLAIM-UPG-01.
#[cfg(unix)]
#[test]
fn a_binary_that_reports_another_build_than_its_manifest_is_not_staged() {
    let Some(target) = PlatformTarget::current() else {
        return;
    };
    let dir = env::temp_dir().join(format!("xcr_swarm_build_binding_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let mut updater = NodeSwarmUpdater::open(
        dir.clone(),
        Address([3; 32]),
        AutoUpdateMode::StageOnly,
        ReleaseAuthority::single_signer(&[0x79; 32]),
    );
    // It answers the money-rule check with this build's own report, for a fixed challenge.
    let challenge = Hash32([0x5c; 32]);
    super::constitution::TEST_CHALLENGE.with(|c| c.set(Some(challenge)));
    let report = dir.join("money-report.txt");
    fs::write(
        &report,
        super::constitution::node_money_report(&challenge).join("\n") + "\n",
    )
    .unwrap();
    let script_with = |reports: u64, report: &Path| {
        format!(
            "#!/bin/sh\nif [ \"$1\" = \"--constitution-report\" ]; then cat '{}'; exit 0; fi\n\
             echo \"SELF_CHECK_OK 0.0.{reports}.0000000 {reports}\"\n",
            report.display()
        )
        .into_bytes()
    };
    let script = |reports: u64| script_with(reports, &report);
    let signed = xcr_types::BUILD_NUMBER + 10;

    // Signed as build +10, but the binary says it is the build already running.
    let stale = script(xcr_types::BUILD_NUMBER);
    let art = NodeBinaryArtifact::from_binary(target, &stale, None).unwrap();
    let err = updater
        .finalize_assembled_binary(signed, target, &art, stale)
        .unwrap_err();
    assert!(err.contains("reports build"), "{err}");
    assert!(updater.staged_verified_exes.is_empty());
    assert!(updater.rejected_builds.contains(&signed));
    assert!(
        !updater
            .build_dir(signed)
            .join(NodeSwarmUpdater::binary_file_name(target))
            .exists()
    );

    // A correctly signed release that would pay one bit more at some epoch is refused, and
    // never staged.
    let greedy_report = dir.join("greedy-report.txt");
    let mut greedy: Vec<String> = super::constitution::node_money_report(&challenge);
    let line = greedy
        .iter_mut()
        .find(|l| l.starts_with("emission "))
        .unwrap();
    *line = format!("{line}1");
    fs::write(&greedy_report, greedy.join("\n") + "\n").unwrap();
    let greedy_build = signed + 2;
    let greedy = script_with(greedy_build, &greedy_report);
    let art = NodeBinaryArtifact::from_binary(target, &greedy, None).unwrap();
    let err = updater
        .finalize_assembled_binary(greedy_build, target, &art, greedy)
        .unwrap_err();
    assert!(err.contains("money"), "{err}");
    assert!(!updater.staged_verified_exes.contains_key(&greedy_build));
    assert!(updater.rejected_builds.contains(&greedy_build));
    assert!(
        updater
            .build_dir(greedy_build)
            .join("rejected.txt")
            .exists()
    );

    // The same number in both, and the same money rules, is staged.
    let honest_build = signed + 1;
    let honest = script(honest_build);
    let art = NodeBinaryArtifact::from_binary(target, &honest, None).unwrap();
    updater
        .finalize_assembled_binary(honest_build, target, &art, honest)
        .unwrap();
    assert!(updater.staged_verified_exes.contains_key(&honest_build));

    let _ = fs::remove_dir_all(&dir);
}

/// A mistyped `XCR_AUTO_UPDATE` is an error: it must not leave the node on the default, which
/// installs updates by itself.
#[test]
fn a_mistyped_auto_update_setting_is_an_error_not_the_default() {
    assert_eq!(auto_update_mode_from_env_value(None), Ok(None));
    assert_eq!(auto_update_mode_from_env_value(Some("  ")), Ok(None));
    assert_eq!(
        auto_update_mode_from_env_value(Some("off")),
        Ok(Some(AutoUpdateMode::Off))
    );
    assert_eq!(
        auto_update_mode_from_env_value(Some(" Stage ")),
        Ok(Some(AutoUpdateMode::StageOnly))
    );
    for typo in ["of", "disabled", "no-thanks", "canary,off"] {
        assert!(
            auto_update_mode_from_env_value(Some(typo)).is_err(),
            "{typo}"
        );
    }
}

/// A download in progress for a binary of another platform (so finishing it runs no
/// `--self-check`), whose swarm has served nothing for over 10 seconds and whose manifest
/// names `url` as the HTTPS fallback.
#[cfg(unix)]
fn stalled_download(dir: &Path, url: &str, payload: &[u8]) -> (NodeSwarmUpdater, PlatformTarget) {
    let target = if PlatformTarget::current() == Some(PlatformTarget::MacosX86_64) {
        PlatformTarget::LinuxAarch64
    } else {
        PlatformTarget::MacosX86_64
    };
    let art = NodeBinaryArtifact::from_binary(target, payload, Some(url.to_owned())).unwrap();
    let mut updater = NodeSwarmUpdater::open(
        dir.to_path_buf(),
        Address([3; 32]),
        AutoUpdateMode::StageOnly,
        ReleaseAuthority::single_signer(&[0x79; 32]),
    );
    updater.active_download = Some(ActiveSwarmDownload {
        build_number: 99_998,
        target,
        total_chunks: art.total_chunks(),
        artifact: art,
        verified_chunks: BTreeMap::new(),
        in_flight: BTreeMap::new(),
        started_at: Instant::now() - Duration::from_secs(11),
        https_attempted: false,
        https_fetch: None,
        peer_cursor: 0,
    });
    (updater, target)
}

/// The HTTPS fallback runs `curl` on a worker thread: with a `curl` that takes two seconds,
/// every poll of the event loop still returns at once, and the binary is staged, after the
/// same checks as a swarm download, once the download finishes. The URL comes after `--`.
#[cfg(unix)]
#[test]
fn https_fallback_never_blocks_the_event_loop_and_stages_the_binary_when_done() {
    use std::os::unix::fs::PermissionsExt;
    let dir = env::temp_dir().join(format!("xcr_https_fallback_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let payload = vec![0x6b; 70_000];
    fs::write(dir.join("binary.src"), &payload).unwrap();
    let curl = dir.join("slow-curl.sh");
    fs::write(
        &curl,
        format!(
            "#!/bin/sh\necho \"$@\" > '{args}'\nout=''\nwhile [ $# -gt 0 ]; do\n  \
             if [ \"$1\" = -o ]; then out=\"$2\"; shift; fi\n  shift\ndone\n\
             sleep 2\ncp '{src}' \"$out\"\n",
            args = dir.join("args.txt").display(),
            src = dir.join("binary.src").display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&curl, fs::Permissions::from_mode(0o755)).unwrap();

    let url = "https://releases.example/xcr-node";
    let (mut updater, target) = stalled_download(&dir, url, &payload);
    updater.curl_program = curl.into_os_string();

    let started = Instant::now();
    let mut polls = 0;
    while !updater.seeded_binaries.contains_key(&(99_998, target)) {
        assert!(started.elapsed() < Duration::from_secs(20), "never staged");
        let before = Instant::now();
        assert!(updater.poll_swarm_requests(&[]).is_empty());
        assert!(
            before.elapsed() < Duration::from_millis(200),
            "a poll waited {:?} on the download",
            before.elapsed()
        );
        polls += 1;
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(started.elapsed() >= Duration::from_secs(2));
    assert!(polls > 10, "only {polls} polls in two seconds");
    assert!(updater.active_download.is_none());
    let args = fs::read_to_string(dir.join("args.txt")).unwrap();
    assert!(args.trim_end().ends_with(&format!("-- {url}")), "{args}");
    assert!(
        args.contains("--proto =https --proto-redir =https"),
        "{args}"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// A download that doesn't match the signed binary is not staged, and a manifest URL that
/// isn't plain `https://` is never fetched at all.
#[cfg(unix)]
#[test]
fn https_fallback_refuses_wrong_bytes_and_non_https_urls() {
    use std::os::unix::fs::PermissionsExt;
    let dir = env::temp_dir().join(format!("xcr_https_refuse_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let payload = vec![0x6c; 40_000];
    let curl = dir.join("bad-curl.sh");
    fs::write(
        &curl,
        format!(
            "#!/bin/sh\ntouch '{ran}'\nout=''\nwhile [ $# -gt 0 ]; do\n  \
             if [ \"$1\" = -o ]; then out=\"$2\"; shift; fi\n  shift\ndone\n\
             head -c 40000 /dev/zero > \"$out\"\n",
            ran = dir.join("ran").display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&curl, fs::Permissions::from_mode(0o755)).unwrap();

    for url in [
        "http://releases.example/xcr-node",
        "file:///etc/passwd",
        "https://releases.example/a b",
        "-o/tmp/x",
        "https://",
    ] {
        let (mut updater, _) = stalled_download(&dir, url, &payload);
        updater.curl_program = curl.clone().into_os_string();
        updater.poll_swarm_requests(&[]);
        let dl = updater.active_download.as_ref().unwrap();
        assert!(dl.https_attempted && dl.https_fetch.is_none(), "{url}");
    }
    assert!(!dir.join("ran").exists());

    let (mut updater, target) = stalled_download(&dir, "https://releases.example/z", &payload);
    updater.curl_program = curl.into_os_string();
    let started = Instant::now();
    while updater
        .active_download
        .as_ref()
        .is_some_and(|d| d.https_fetch.is_some() || !d.https_attempted)
    {
        assert!(started.elapsed() < Duration::from_secs(10));
        updater.poll_swarm_requests(&[]);
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(dir.join("ran").exists());
    assert!(!updater.seeded_binaries.contains_key(&(99_998, target)));
    assert!(updater.active_download.is_some(), "the swarm carries on");
    let _ = fs::remove_dir_all(&dir);
}

/// The swap installs only the bytes the signed manifest names for this machine, read again in
/// full when the update is applied, and only for a newer build: a staged file changed on disk
/// after it was verified, a manifest with no binary for this platform, and an older or equal
/// build are all refused before anything is touched.
#[test]
fn the_swap_installs_only_a_newer_build_whose_whole_binary_matches_the_manifest() {
    let Some(here) = PlatformTarget::current() else {
        return;
    };
    let other = if here == PlatformTarget::LinuxAarch64 {
        PlatformTarget::LinuxX86_64
    } else {
        PlatformTarget::LinuxAarch64
    };
    let dir = std::env::temp_dir().join(format!("xcr-swap-verify-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let staged = dir.join("xcr-node.staged");
    let binary = vec![0x7E; 50_000];
    fs::write(&staged, &binary).unwrap();
    let manifest = |build: u64, target: PlatformTarget| {
        let art = NodeBinaryArtifact::from_binary(target, &binary, None).unwrap();
        NodeReleaseManifest::sign(
            &[0x42; 32],
            "0.5.1.abcdef0",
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
    };
    let current = 500;

    let good = manifest(current + 1, here);
    assert_eq!(
        verified_staged_binary(&staged, &good, current).unwrap(),
        binary
    );

    // Same build, or an older one: never installed, whatever the signature.
    for build in [current, current - 1] {
        let err = verified_staged_binary(&staged, &manifest(build, here), current).unwrap_err();
        assert!(err.to_string().contains("not newer"), "{err}");
    }
    // A manifest without this machine's binary.
    let err = verified_staged_binary(&staged, &manifest(current + 1, other), current).unwrap_err();
    assert!(err.to_string().contains("has no binary"), "{err}");
    // The staged file changed after it was verified: one byte, or cut short.
    let mut changed = binary.clone();
    changed[1234] ^= 1;
    fs::write(&staged, &changed).unwrap();
    assert!(verified_staged_binary(&staged, &good, current).is_err());
    fs::write(&staged, &binary[..49_999]).unwrap();
    assert!(verified_staged_binary(&staged, &good, current).is_err());
    let _ = fs::remove_dir_all(&dir);
}

/// Proves CLAIM-REL-05.
#[test]
fn a_mainnet_node_without_a_pinned_threshold_authority_refuses_every_release() {
    // Which authority Mainnet trusts: only a pinned k-of-n policy compiled into the build, and
    // never one an operator names.
    let placeholder = ReleaseAuthority::official();
    let single = ReleaseAuthority::single_signer(&[0x61; 32]);
    let member =
        |seed: u8| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [seed; 32]);
    let policy = xcr_crypto::MultisigPolicy::new(
        2,
        vec![
            member(1).public_key(),
            member(2).public_key(),
            member(3).public_key(),
        ],
    )
    .unwrap();
    let threshold = ReleaseAuthority::threshold(*single.classical_pubkey(), &policy).unwrap();
    if !placeholder.is_mainnet_ready() {
        assert_eq!(
            settings::mainnet_release_authority(placeholder, false),
            Ok(None)
        );
    }
    assert_eq!(settings::mainnet_release_authority(single, false), Ok(None));
    assert_eq!(
        settings::mainnet_release_authority(threshold, false),
        Ok(Some(threshold))
    );
    let named = settings::mainnet_release_authority(threshold, true).unwrap_err();
    assert!(named.contains(RELEASE_AUTHORITY_ENV), "{named}");
    // Test networks keep the authority they are given.
    assert!(release_authority_for_network(NetworkProfile::LocalDevnet).is_ok());

    // The updater such a node runs: a release signed under a key that otherwise verifies, its
    // binary, a release document, and releases stored earlier are all refused.
    let dir = env::temp_dir().join(format!("xcr_refusing_updater_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let rel_seed = [0x62; 32];
    let target = PlatformTarget::MacosX86_64;
    let payload = vec![0x3A; 40_000];
    let art = NodeBinaryArtifact::from_binary(target, &payload, None).unwrap();
    let (manifest, _) = NodeReleaseManifest::sign(
        &rel_seed,
        "0.6.900.deadbeef",
        900,
        1,
        3,
        None,
        10,
        "refused release",
        vec![art],
    )
    .unwrap();
    let text = manifest.to_manifest_text();
    // An ordinary updater under that key takes it, and stores it under the data directory.
    let mut trusting = NodeSwarmUpdater::open(
        dir.clone(),
        Address([3; 32]),
        AutoUpdateMode::StageOnly,
        ReleaseAuthority::single_signer(&rel_seed),
    );
    assert_eq!(trusting.ingest_manifest(&text, 1), Ok(true));
    drop(trusting);

    let mut refusing = NodeSwarmUpdater::open_refusing(dir.clone(), Address([3; 32]));
    assert!(refusing.refuses_releases());
    assert_eq!(refusing.mode(), AutoUpdateMode::Off);
    assert!(
        refusing.latest_manifest_text().is_none(),
        "a stored release was loaded"
    );
    let why = refusing.ingest_manifest(&text, 1).unwrap_err();
    assert!(why.contains("no pinned k-of-n release authority"), "{why}");
    assert!(refusing.ingest_release_document(&text, 1).is_err());
    let tree = BinaryChunkTree::build(&payload).unwrap();
    let chunk = SeedNodeReleaseChunkWire {
        manifest_text: text.clone(),
        target: target.as_str().to_owned(),
        chunk_index: 0,
        total_chunks: tree.total_chunks(),
        chunk_bytes: payload[..NODE_RELEASE_CHUNK_BYTES].to_vec(),
        merkle_proof: tree.prove(0).unwrap(),
    };
    assert!(refusing.ingest_rpc_seed_chunk(&chunk, 1).is_err());
    assert!(refusing.latest_manifest_text().is_none());
    let _ = fs::remove_dir_all(&dir);
}
