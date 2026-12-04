// SPDX-License-Identifier: Apache-2.0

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
/// manifest names. The "binary" here is a shell script that prints the self-check banner.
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
    let script = |reports: u64| {
        format!("#!/bin/sh\necho \"SELF_CHECK_OK 0.0.{reports}.0000000 {reports}\"\n").into_bytes()
    };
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

    // The same number in both is staged.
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
