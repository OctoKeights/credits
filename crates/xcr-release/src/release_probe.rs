//! Every pure decision of a release, on fixed inputs, before that release is signed.
//!
//! Keys in here are generated from fixed seeds. Nothing reads a release-key file, and nothing
//! allocates a binary past the size cap.
//!
//! Not reached: a binary larger than [`MAX_NODE_RELEASE_BINARY_BYTES`] (that is 64 MiB plus one
//! byte), a chain of [`MAX_RELEASE_POLICY_CHAIN`] rotations, and [`RotationRefused::KeysRetired`],
//! which no function returns. With at most eight members, [`release_approval_threshold`] never
//! asks for more votes than [`MAX_RELEASE_POLICY_THRESHOLD`].

use std::collections::BTreeMap;

use xcr_crypto::{Keypair, MultisigPolicy, SignatureScheme, schnorr_sign, sha256};
use xcr_types::{Address, Hash32};

use crate::{
    ArchiveCheckError, ArchiveExpectation, BinaryChunkTree, CanaryWave, ComputeAttestedRelease,
    DesktopUpdateManifest, FOUNDER_RELEASE_KEY_SUNSET_EPOCHS, MAX_NODE_RELEASE_BINARY_BYTES,
    MAX_NODE_RELEASE_MANIFEST_BYTES, MAX_RELEASE_ARCHIVES, MAX_RELEASE_POLICY_CHAIN,
    MAX_RELEASE_POLICY_ROTATION_BYTES, MAX_RELEASE_POLICY_THRESHOLD, MAX_TRACKED_RELEASE_BUILDS,
    NODE_RELEASE_CHUNK_BYTES, NodeBinaryArtifact, NodeReleaseManifest, PlatformTarget,
    ReleaseArchive, ReleaseArchiveManifest, ReleaseAuthority, ReleaseAuthorityChain,
    ReleaseAuthorityPhase, ReleaseBuildSignal, ReleaseHandoverRules, ReleasePolicyRotation,
    ReleaseProtocol, ReleaseSignalTally, RotationRefused, SealedComputeWindow, SignalRefused,
    UnsignedFormError, build_sha256, chunk_leaf_hash, decode_hex_32, decode_hex_64,
    derive_hybrid_release_keypair, derive_release_signing_keypair, release_approval_threshold,
    release_group_change_threshold, unsigned_form, verify_binary_chunk,
    verify_release_authority_at_epoch,
};

/// The release crate's pre-sign report. `Err` names the decision that came out the wrong way.
pub fn release_probe() -> Result<Vec<String>, String> {
    chunks()?;
    node_manifest()?;
    desktop()?;
    archives()?;
    authority_keys()?;
    succession()?;
    handover()?;
    build_files()?;
    Ok(vec![
        "component xcr-release chunk_accepted zero_root_refused empty_chunk_refused wave_unlocks_at_first_seen wave_clamped_to_deadline_minus_one flipped_byte_refused empty_manifest_refused archive_parsed desktop_parsed"
            .to_owned(),
    ])
}

fn decision(name: &str, holds: bool) -> Result<(), String> {
    if holds {
        Ok(())
    } else {
        Err(name.to_owned())
    }
}

fn need<T>(name: &str, value: Option<T>) -> Result<T, String> {
    value.ok_or_else(|| name.to_owned())
}

fn member(seed: u8) -> Keypair {
    Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [seed; 32])
}

fn policy_of(threshold: u8, seeds: &[u8]) -> Result<MultisigPolicy, String> {
    need(
        "xcr-release.policy a k-of-n policy of hybrid keys was refused",
        MultisigPolicy::new(
            threshold,
            seeds.iter().copied().map(|s| member(s).public_key()).collect(),
        ),
    )
}

fn classical_of(seed: u8) -> [u8; 32] {
    derive_release_signing_keypair(&[seed; 32]).1
}

fn node_artifact(bytes: &[u8]) -> Result<NodeBinaryArtifact, String> {
    need(
        "xcr-release.artifact a non-empty binary was refused",
        NodeBinaryArtifact::from_binary(PlatformTarget::LinuxX86_64, bytes, None),
    )
}

fn chunks() -> Result<(), String> {
    let bytes = b"release-probe-chunk";
    let root = chunk_leaf_hash(0, bytes);
    decision(
        "xcr-release.verify_binary_chunk one chunk was refused against its own leaf",
        verify_binary_chunk(0, 1, bytes, &[], &root),
    )?;
    decision(
        "xcr-release.verify_binary_chunk a zero root was accepted",
        !verify_binary_chunk(0, 1, bytes, &[], &Hash32::ZERO),
    )?;
    decision(
        "xcr-release.verify_binary_chunk an empty chunk was accepted",
        !verify_binary_chunk(0, 1, &[], &[], &root),
    )?;
    decision(
        "xcr-release.verify_binary_chunk a chunk count of zero was accepted",
        !verify_binary_chunk(0, 0, bytes, &[], &root),
    )?;
    decision(
        "xcr-release.verify_binary_chunk a chunk past the end was accepted",
        !verify_binary_chunk(1, 1, bytes, &[], &root),
    )?;
    decision(
        "xcr-release.verify_binary_chunk a chunk longer than 32 KiB was accepted",
        !verify_binary_chunk(0, 1, &vec![0; NODE_RELEASE_CHUNK_BYTES + 1], &[], &root),
    )?;
    decision(
        "xcr-release.verify_binary_chunk a proof longer than 16 hashes was accepted",
        !verify_binary_chunk(0, 1, bytes, &vec![Hash32::ZERO; 17], &root),
    )?;
    decision(
        "xcr-release.chunk_tree an empty binary built a tree",
        BinaryChunkTree::build(&[]).is_none(),
    )?;
    let one = need(
        "xcr-release.chunk_tree one byte did not build a tree",
        BinaryChunkTree::build(&[1]),
    )?;
    decision(
        "xcr-release.chunk_tree one chunk did not prove with an empty path",
        one.total_chunks() == 1 && one.prove(0) == Some(Vec::new()) && one.prove(1).is_none(),
    )?;

    let mut three = vec![0u8; NODE_RELEASE_CHUNK_BYTES * 3];
    for (i, byte) in three.iter_mut().enumerate() {
        *byte = (i % 251) as u8;
    }
    let tree = need(
        "xcr-release.chunk_tree three chunks did not build a tree",
        BinaryChunkTree::build(&three),
    )?;
    decision(
        "xcr-release.chunk_tree three chunks did not count as three",
        tree.total_chunks() == 3,
    )?;
    for idx in 0..3u32 {
        let start = idx as usize * NODE_RELEASE_CHUNK_BYTES;
        let slice = &three[start..start + NODE_RELEASE_CHUNK_BYTES];
        let proof = need(
            "xcr-release.chunk_tree a chunk had no proof",
            tree.prove(idx),
        )?;
        decision(
            "xcr-release.verify_binary_chunk a real chunk was refused",
            verify_binary_chunk(idx, 3, slice, &proof, &tree.root()),
        )?;
        let mut flipped = slice.to_vec();
        flipped[0] ^= 1;
        decision(
            "xcr-release.verify_binary_chunk a flipped chunk was accepted",
            !verify_binary_chunk(idx, 3, &flipped, &proof, &tree.root()),
        )?;
        decision(
            "xcr-release.verify_binary_chunk an empty proof was accepted for three chunks",
            !verify_binary_chunk(idx, 3, slice, &[], &tree.root()),
        )?;
    }
    let last = tree.prove(2).ok_or("xcr-release.chunk_tree the last chunk had no proof")?;
    let mut wrong_sibling = last.clone();
    wrong_sibling[0] = Hash32([9; 32]);
    let start = 2 * NODE_RELEASE_CHUNK_BYTES;
    decision(
        "xcr-release.verify_binary_chunk a substituted sibling was accepted",
        !verify_binary_chunk(2, 3, &three[start..], &wrong_sibling, &tree.root()),
    )?;
    decision(
        "xcr-release.chunk_tree a chunk past the tree was proved",
        tree.prove(3).is_none(),
    )?;

    let mut tail = vec![7u8; NODE_RELEASE_CHUNK_BYTES + 1];
    let tail_tree = need(
        "xcr-release.chunk_tree a short tail did not build a tree",
        BinaryChunkTree::build(&tail),
    )?;
    let tail_proof = need(
        "xcr-release.chunk_tree the tail chunk had no proof",
        tail_tree.prove(1),
    )?;
    decision(
        "xcr-release.verify_binary_chunk a one-byte tail was refused",
        verify_binary_chunk(1, 2, &tail[NODE_RELEASE_CHUNK_BYTES..], &tail_proof, &tail_tree.root()),
    )?;
    let head_proof = need(
        "xcr-release.chunk_tree the first of two chunks had no proof",
        tail_tree.prove(0),
    )?;
    decision(
        "xcr-release.verify_binary_chunk a short non-final chunk was accepted",
        !verify_binary_chunk(0, 2, &tail[..1], &head_proof, &tail_tree.root()),
    )?;
    tail[0] ^= 1;
    decision(
        "xcr-release.artifact a complete binary with one flipped byte was accepted",
        !node_artifact(&tail)?.verify_complete_binary(&{
            let mut other = tail.clone();
            other[0] ^= 1;
            other
        }),
    )?;
    let artifact = node_artifact(b"abc")?;
    decision(
        "xcr-release.artifact the binary it was built from was refused",
        artifact.verify_complete_binary(b"abc"),
    )?;
    decision(
        "xcr-release.artifact a shorter binary was accepted",
        !artifact.verify_complete_binary(b"ab"),
    )?;
    decision(
        "xcr-release.artifact an empty binary built an artifact",
        NodeBinaryArtifact::from_binary(PlatformTarget::LinuxX86_64, &[], None).is_none(),
    )?;
    let dashed = need(
        "xcr-release.artifact a binary with a dash url was refused",
        NodeBinaryArtifact::from_binary(
            PlatformTarget::LinuxX86_64,
            b"abc",
            Some("  -  ".to_owned()),
        ),
    )?;
    decision(
        "xcr-release.artifact a dash url was kept",
        dashed.https_url.is_none(),
    )?;
    let https = need(
        "xcr-release.artifact a binary with an https url was refused",
        NodeBinaryArtifact::from_binary(
            PlatformTarget::LinuxX86_64,
            b"abc",
            Some(" https://example.invalid/n ".to_owned()),
        ),
    )?;
    decision(
        "xcr-release.artifact an https url was dropped",
        https.https_url.as_deref() == Some("https://example.invalid/n"),
    )?;
    for target in PlatformTarget::ALL {
        decision(
            "xcr-release.platform a target did not parse back from its name",
            PlatformTarget::parse(target.as_str()) == Some(target)
                && PlatformTarget::parse(&format!(" {} ", target.as_str())) == Some(target),
        )?;
    }
    decision(
        "xcr-release.platform an unknown target was accepted",
        PlatformTarget::parse("nope").is_none() && PlatformTarget::parse("").is_none(),
    )?;
    if let Some(here) = PlatformTarget::current() {
        decision(
            "xcr-release.platform the current target is not one of the five",
            PlatformTarget::ALL.contains(&here),
        )?;
    }
    Ok(())
}

fn signed_node(bytes: &[u8]) -> Result<(NodeReleaseManifest, ReleaseAuthority), String> {
    let artifact = node_artifact(bytes)?;
    need(
        "xcr-release.manifest a manifest with one artifact was refused",
        NodeReleaseManifest::sign(
            &[0x11; 32],
            " 1.0.0 ",
            7,
            0,
            0,
            None,
            0,
            "line\nbreak",
            vec![artifact],
        ),
    )
}

fn rollout() -> Result<(NodeReleaseManifest, ReleaseAuthority), String> {
    let (manifest, authority) = signed_node(b"node-bytes")?;
    decision(
        "xcr-release.manifest a zero protocol or a blank practice run was kept",
        manifest.protocol_version >= 1
            && manifest.practice_network_run >= 1
            && manifest.version == "1.0.0"
            && manifest.notes == "line break",
    )?;
    let mut scheduled = manifest.clone();
    scheduled.rollout_window_epochs = 10_000;
    scheduled.required_by_epoch = None;
    let mut saw_early = false;
    let mut saw_main = false;
    let mut later = None;
    for i in 0..512u16 {
        let mut raw = [0u8; 32];
        raw[30] = (i >> 8) as u8;
        raw[31] = i as u8;
        let id = Address(raw);
        let (wave, unlock) = scheduled.rollout_schedule_for_node(&id, 10);
        match wave {
            CanaryWave::CanaryOnePercent => decision(
                "xcr-release.rollout a canary did not unlock at first_seen",
                unlock == 10,
            )?,
            CanaryWave::EarlyNinePercent | CanaryWave::MainRollingWave => {
                decision(
                    "xcr-release.rollout a later wave unlocked at first_seen with no deadline",
                    unlock > 10,
                )?;
                saw_early |= wave == CanaryWave::EarlyNinePercent;
                saw_main |= wave == CanaryWave::MainRollingWave;
                later = Some(id);
            }
        }
    }
    decision(
        "xcr-release.rollout a window produced neither a 9% wave nor a main wave",
        saw_early && saw_main,
    )?;
    let later = later.ok_or("xcr-release.rollout no non-canary address was found")?;
    scheduled.required_by_epoch = Some(20);
    let (wave, unlock) = scheduled.rollout_schedule_for_node(&later, 10);
    decision(
        "xcr-release.rollout a deadline before the wave did not clamp a non-canary to deadline minus one",
        wave != CanaryWave::CanaryOnePercent && unlock == 19,
    )?;
    scheduled.required_by_epoch = Some(11);
    decision(
        "xcr-release.rollout a deadline one past first_seen did not clamp to first_seen",
        scheduled.rollout_schedule_for_node(&later, 10).1 == 10,
    )?;
    scheduled.required_by_epoch = Some(0);
    decision(
        "xcr-release.rollout a deadline of zero did not clamp to zero",
        scheduled.rollout_schedule_for_node(&later, 0).1 == 0,
    )?;
    scheduled.rollout_window_epochs = 0;
    scheduled.required_by_epoch = None;
    let (wave, unlock) = scheduled.rollout_schedule_for_node(&later, 10);
    decision(
        "xcr-release.rollout a zero window did not unlock at first_seen",
        wave == CanaryWave::CanaryOnePercent && unlock == 10,
    )?;
    decision(
        "xcr-release.rollout a zero window moved an address already at the last epoch",
        scheduled.rollout_schedule_for_node(&later, u64::MAX).1 == u64::MAX,
    )?;
    Ok((manifest, authority))
}

fn node_manifest() -> Result<(), String> {
    let (manifest, authority) = rollout()?;
    decision(
        "xcr-release.manifest a signature under its own key was refused",
        manifest.verify_signatures(&authority),
    )?;
    let mut flipped = manifest.clone();
    flipped.schnorr_sig[0] ^= 1;
    decision(
        "xcr-release.manifest a flipped classical signature was accepted",
        !flipped.verify_signatures(&authority),
    )?;
    let mut flipped = manifest.clone();
    flipped.hybrid_sig[1] ^= 1;
    decision(
        "xcr-release.manifest a flipped quantum-safe signature was accepted",
        !flipped.verify_signatures(&authority),
    )?;
    let other = ReleaseAuthority::single_signer(&[0x22; 32]);
    decision(
        "xcr-release.manifest another key's authority accepted the signature",
        !manifest.verify_signatures(&other),
    )?;
    decision(
        "xcr-release.manifest an empty artifact list was signed",
        NodeReleaseManifest::sign(
            &[0x11; 32],
            "1.0.0",
            7,
            1,
            1,
            None,
            0,
            "",
            Vec::new(),
        )
        .is_none(),
    )?;

    let text = manifest.to_manifest_text();
    decision(
        "xcr-release.manifest empty text was accepted",
        NodeReleaseManifest::from_manifest_text("").is_none(),
    )?;
    decision(
        "xcr-release.manifest a bad format was accepted",
        NodeReleaseManifest::from_manifest_text("format=NOPE\n").is_none(),
    )?;
    decision(
        "xcr-release.manifest its own text did not parse back",
        NodeReleaseManifest::from_manifest_text(&text) == Some(manifest.clone()),
    )?;
    decision(
        "xcr-release.manifest a comment or an unknown field changed the manifest",
        NodeReleaseManifest::from_manifest_text(&format!("# note\n\n{text}future=1\n"))
            == Some(manifest.clone()),
    )?;
    decision(
        "xcr-release.manifest a repeated field was accepted",
        NodeReleaseManifest::from_manifest_text(&format!("{text}version=other\n")).is_none(),
    )?;
    decision(
        "xcr-release.manifest a non-numeric build number was accepted",
        NodeReleaseManifest::from_manifest_text(&text.replace("build_number=7", "build_number=x"))
            .is_none(),
    )?;
    let zero_protocol = text.replace("protocol_version=1", "protocol_version=0");
    let parsed = need(
        "xcr-release.manifest protocol version 0 was refused outright",
        NodeReleaseManifest::from_manifest_text(&zero_protocol),
    )?;
    decision(
        "xcr-release.manifest protocol version 0 was kept",
        parsed.protocol_version == 1,
    )?;
    let zero_run = text.replace("practice_network_run=1", "practice_network_run=0");
    let parsed = need(
        "xcr-release.manifest practice run 0 was refused outright",
        NodeReleaseManifest::from_manifest_text(&zero_run),
    )?;
    decision(
        "xcr-release.manifest practice run 0 was kept",
        parsed.practice_network_run == 1,
    )?;
    decision(
        "xcr-release.manifest an http url was accepted",
        NodeReleaseManifest::from_manifest_text(&rewrite_artifact(&text, Some("http://example.invalid/n"), None))
            .is_none(),
    )?;
    let https = rewrite_artifact(&text, Some("https://example.invalid/n"), None);
    let parsed = need(
        "xcr-release.manifest an https url was refused",
        NodeReleaseManifest::from_manifest_text(&https),
    )?;
    decision(
        "xcr-release.manifest an https url was dropped",
        parsed
            .artifacts
            .values()
            .next()
            .and_then(|a| a.https_url.as_deref())
            == Some("https://example.invalid/n"),
    )?;
    decision(
        "xcr-release.manifest a zero byte length was accepted",
        NodeReleaseManifest::from_manifest_text(&rewrite_artifact(&text, None, Some("0"))).is_none(),
    )?;
    let over = (MAX_NODE_RELEASE_BINARY_BYTES as u64 + 1).to_string();
    decision(
        "xcr-release.manifest a byte length past the cap was accepted",
        NodeReleaseManifest::from_manifest_text(&rewrite_artifact(&text, None, Some(&over))).is_none(),
    )?;
    let artifact_line = text
        .lines()
        .find(|l| l.starts_with("artifact="))
        .ok_or("xcr-release.manifest the text had no artifact line")?;
    decision(
        "xcr-release.manifest the same target twice was accepted",
        NodeReleaseManifest::from_manifest_text(&format!("{text}{artifact_line}\n")).is_none(),
    )?;
    let mut padded = text.clone();
    while padded.len() < MAX_NODE_RELEASE_MANIFEST_BYTES {
        padded.push('\n');
    }
    decision(
        "xcr-release.manifest a text at the size cap was refused",
        NodeReleaseManifest::from_manifest_text(&padded).is_some(),
    )?;
    padded.push('\n');
    decision(
        "xcr-release.manifest a text past the size cap was accepted",
        NodeReleaseManifest::from_manifest_text(&padded).is_none(),
    )?;

    authority_epoch(&manifest, &authority)?;
    Ok(())
}

fn rewrite_artifact(text: &str, url: Option<&str>, len: Option<&str>) -> String {
    let mut out = String::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("artifact=") {
            let mut parts: Vec<&str> = rest.split('|').collect();
            if parts.len() == 5 {
                if let Some(url) = url {
                    parts[4] = url;
                }
                if let Some(len) = len {
                    parts[1] = len;
                }
                out.push_str("artifact=");
                out.push_str(&parts.join("|"));
                out.push('\n');
                continue;
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn authority_epoch(manifest: &NodeReleaseManifest, authority: &ReleaseAuthority) -> Result<(), String> {
    decision(
        "xcr-release.authority a founder signature before the sunset was refused",
        verify_release_authority_at_epoch(
            FOUNDER_RELEASE_KEY_SUNSET_EPOCHS - 1,
            manifest,
            authority,
            ReleaseAuthorityPhase::Keyholders,
            None,
        ),
    )?;
    decision(
        "xcr-release.authority a single founder key was accepted at the sunset",
        !verify_release_authority_at_epoch(
            FOUNDER_RELEASE_KEY_SUNSET_EPOCHS,
            manifest,
            authority,
            ReleaseAuthorityPhase::Keyholders,
            None,
        ),
    )?;

    let source = Hash32([3; 32]);
    let tool = Hash32([4; 32]);
    let attestation = need(
        "xcr-release.authority a miner could not attest the build",
        ComputeAttestedRelease::sign_attestation(&mut member(9), manifest, &source, &tool),
    )?;
    let bundle = ComputeAttestedRelease {
        manifest: manifest.clone(),
        source_tree_root: source,
        toolchain_digest: tool,
        attestations: vec![attestation.clone()],
    };
    let weights = BTreeMap::from([(attestation.validator, 1u64)]);
    let phase = ReleaseAuthorityPhase::Network {
        keys_retired_at_epoch: 0,
    };
    decision(
        "xcr-release.authority a network-phase release with a full attestation was refused",
        bundle.verify_compute_supermajority(&weights, 1)
            && verify_release_authority_at_epoch(0, manifest, authority, phase, Some((&bundle, &weights, 1))),
    )?;
    decision(
        "xcr-release.authority a network-phase release with no attestation was accepted",
        !verify_release_authority_at_epoch(0, manifest, authority, phase, None),
    )?;
    decision(
        "xcr-release.authority an attestation with no weight was accepted",
        !bundle.verify_compute_supermajority(&BTreeMap::new(), 1)
            && !verify_release_authority_at_epoch(0, manifest, authority, phase, Some((&bundle, &BTreeMap::new(), 0))),
    )?;
    let mut wrong = bundle.clone();
    wrong.manifest.notes = "changed".into();
    decision(
        "xcr-release.authority an attestation of a different manifest was accepted",
        !verify_release_authority_at_epoch(0, manifest, authority, phase, Some((&wrong, &weights, 1))),
    )?;
    let mut skipped = bundle.clone();
    skipped.attestations[0].validator = Address([0; 32]);
    decision(
        "xcr-release.authority an attestation whose author does not match the signature was counted",
        !skipped.verify_compute_supermajority(&weights, 1),
    )?;
    decision(
        "xcr-release.authority a single founder key was accepted in the network phase at the sunset",
        !verify_release_authority_at_epoch(
            FOUNDER_RELEASE_KEY_SUNSET_EPOCHS,
            manifest,
            authority,
            phase,
            Some((&bundle, &weights, 1)),
        ),
    )?;

    let seed = [0x31; 32];
    let (mut threshold_manifest, _) = need(
        "xcr-release.manifest a manifest for a threshold release was refused",
        NodeReleaseManifest::sign(&seed, "1.0.0", 1, 1, 1, None, 0, "n", vec![node_artifact(b"n")?]),
    )?;
    let policy = policy_of(2, &[1, 2, 3])?;
    let threshold = need(
        "xcr-release.authority a 2-of-3 policy was refused",
        ReleaseAuthority::threshold(derive_release_signing_keypair(&seed).1, &policy),
    )?;
    let digest = threshold_manifest.authority_signing_digest();
    let one = need(
        "xcr-release.authority one member could not sign",
        policy.sign_share(&mut member(1), digest.as_bytes()),
    )?;
    decision(
        "xcr-release.authority one share combined into a 2-of-3 signature",
        policy.combine(std::slice::from_ref(&one), digest.as_bytes()).is_none(),
    )?;
    let two = [
        one,
        need(
            "xcr-release.authority a second member could not sign",
            policy.sign_share(&mut member(2), digest.as_bytes()),
        )?,
    ];
    let combined = need(
        "xcr-release.authority two shares did not combine",
        policy.combine(&two, digest.as_bytes()),
    )?;
    let before = threshold_manifest.clone();
    let (mut stranger, _) = derive_hybrid_release_keypair(&[0x32; 32]);
    let wrong_sig = need(
        "xcr-release.authority a test key could not sign",
        stranger.sign_publishing_key_bundle(b"no"),
    )?;
    decision(
        "xcr-release.manifest a bad threshold signature was attached",
        !threshold_manifest.attach_authority_signature(&threshold, &wrong_sig)
            && threshold_manifest == before,
    )?;
    decision(
        "xcr-release.manifest a 2-of-3 signature was not attached",
        threshold_manifest.attach_authority_signature(&threshold, &combined)
            && threshold_manifest.verify_signatures(&threshold),
    )?;
    decision(
        "xcr-release.authority a threshold signature was refused at the founder sunset",
        verify_release_authority_at_epoch(
            FOUNDER_RELEASE_KEY_SUNSET_EPOCHS,
            &threshold_manifest,
            &threshold,
            ReleaseAuthorityPhase::Keyholders,
            None,
        ),
    )?;
    Ok(())
}

fn desktop() -> Result<(), String> {
    let seed = [0x44; 32];
    let bytes = b"desktop-bytes";
    let url = "https://example.invalid/desktop.exe";
    let protocol = ReleaseProtocol {
        protocol_version: 2,
        required_by_epoch: Some(0),
    };
    let (mut manifest, authority) = DesktopUpdateManifest::sign_for_binary_with_protocol(
        &seed,
        "1.2.3",
        4,
        url,
        "notes",
        bytes,
        protocol,
    );
    decision(
        "xcr-release.desktop a signature under its own key was refused",
        manifest.verify(&authority) && manifest.verify_downloaded_binary(&authority, bytes),
    )?;
    decision(
        "xcr-release.desktop a different file was accepted",
        !manifest.verify_downloaded_binary(&authority, b"other-bytes"),
    )?;
    decision(
        "xcr-release.desktop the version was not shown with its build number",
        manifest.display_version() == "1.2.3.4",
    )?;
    let mut shown = manifest.clone();
    shown.version = "1.2.3.abcd".into();
    decision(
        "xcr-release.desktop a four-part version gained a build number",
        shown.display_version() == "1.2.3.abcd",
    )?;
    shown.version = "1.2+meta".into();
    decision(
        "xcr-release.desktop a plus version gained a build number",
        shown.display_version() == "1.2+meta",
    )?;
    let mut flipped = manifest.clone();
    flipped.schnorr_sig[0] ^= 1;
    decision(
        "xcr-release.desktop a flipped classical signature was accepted",
        !flipped.verify(&authority),
    )?;
    let mut flipped = manifest.clone();
    flipped
        .hybrid_sig_v3
        .as_mut()
        .ok_or("xcr-release.desktop the signed manifest had no quantum-safe signature")?[1] ^= 1;
    decision(
        "xcr-release.desktop a flipped quantum-safe signature was accepted",
        !flipped.verify(&authority),
    )?;
    let (mut other_key, _) = derive_hybrid_release_keypair(&[0x45; 32]);
    let wrong = need(
        "xcr-release.desktop a test key could not sign",
        other_key.sign_publishing_key_bundle(b"no"),
    )?;
    let before = manifest.clone();
    decision(
        "xcr-release.desktop a bad signature was attached",
        !manifest.attach_authority_signature(&authority, &wrong) && manifest == before,
    )?;

    decision(
        "xcr-release.desktop empty text was accepted",
        DesktopUpdateManifest::from_manifest_text("").is_none(),
    )?;
    decision(
        "xcr-release.desktop a bad format was accepted",
        DesktopUpdateManifest::from_manifest_text("format=NOPE\n").is_none(),
    )?;
    let text = manifest.to_manifest_text();
    let parsed = need(
        "xcr-release.desktop its own text did not parse",
        DesktopUpdateManifest::from_manifest_text(&text),
    )?;
    decision(
        "xcr-release.desktop the parsed manifest did not verify",
        parsed == manifest && parsed.verify(&authority),
    )?;
    let without_v3 = text
        .lines()
        .filter(|l| !l.starts_with("hybrid_sig_v3="))
        .collect::<Vec<_>>()
        .join("\n");
    decision(
        "xcr-release.desktop a quantum-safe block with no signature was accepted",
        DesktopUpdateManifest::from_manifest_text(&without_v3).is_none(),
    )?;

    let (http_manifest, http_authority) = DesktopUpdateManifest::sign_for_binary(
        &seed,
        "1.2.3",
        4,
        "http://example.invalid/desktop.exe",
        "notes",
        bytes,
    );
    decision(
        "xcr-release.desktop an http url was accepted",
        !http_manifest.verify(&http_authority),
    )?;
    let (classical_only, _) = DesktopUpdateManifest::sign_classical_for_binary(
        &seed,
        "1.2.3",
        4,
        url,
        "notes",
        bytes,
        protocol,
    );
    decision(
        "xcr-release.desktop a manifest with no quantum-safe signature was accepted",
        !classical_only.verify(&authority),
    )?;

    let sha = sha256(b"linux-bytes");
    manifest.linux_x86_64 = Some(("https://example.invalid/linux".into(), sha));
    manifest.resign_multi_os(&seed);
    decision(
        "xcr-release.desktop a resigned linux artifact was refused",
        manifest.verify(&authority)
            && manifest.verify_downloaded_binary_for_os_arch("linux", "x86_64", &authority, b"linux-bytes"),
    )?;
    decision(
        "xcr-release.desktop the wrong linux bytes were accepted",
        !manifest.verify_downloaded_binary_for_os_arch("linux", "x86_64", &authority, b"nope"),
    )?;
    decision(
        "xcr-release.desktop an unknown arch was accepted",
        manifest.artifact_for_os_arch("freebsd", "x86_64").is_none()
            && !manifest.verify_downloaded_binary_for_os_arch("freebsd", "x86_64", &authority, b"linux-bytes"),
    )?;
    decision(
        "xcr-release.desktop the windows artifact was dropped",
        manifest.artifact_for_os_arch("windows", "x86_64").is_some(),
    )?;

    let none = ReleaseProtocol {
        protocol_version: 1,
        required_by_epoch: None,
    };
    let some = ReleaseProtocol {
        protocol_version: 1,
        required_by_epoch: Some(0),
    };
    let digest_sha = [9u8; 32];
    decision(
        "xcr-release.desktop epoch 0 hashed the same as no deadline",
        DesktopUpdateManifest::signing_digest_v2("1", 1, url, &digest_sha, "", none)
            != DesktopUpdateManifest::signing_digest_v2("1", 1, url, &digest_sha, "", some),
    )?;
    decision(
        "xcr-release.desktop empty hex was accepted",
        decode_hex_32("").is_none() && decode_hex_64("").is_none(),
    )?;
    decision(
        "xcr-release.desktop an odd-length hex was accepted",
        decode_hex_32("abc").is_none() && decode_hex_64(&"ab".repeat(63)).is_none(),
    )?;
    decision(
        "xcr-release.desktop a well-formed hex was refused",
        decode_hex_32(&"ab".repeat(32)).is_some() && decode_hex_64(&"ab".repeat(64)).is_some(),
    )?;
    Ok(())
}

fn one_archive(bytes: &[u8]) -> ReleaseArchive {
    ReleaseArchive {
        target: "linux-x86_64".into(),
        file_name: "credits.tar.gz".into(),
        sha256: sha256(bytes),
    }
}

fn archives() -> Result<(), String> {
    let bytes = b"archive-bytes";
    decision(
        "xcr-release.archive an empty tag was accepted",
        ReleaseArchiveManifest::new("", "testnet", vec![one_archive(bytes)]).is_none(),
    )?;
    decision(
        "xcr-release.archive an empty archive list was accepted",
        ReleaseArchiveManifest::new("v1", "testnet", Vec::new()).is_none(),
    )?;
    decision(
        "xcr-release.archive a name starting with a dot or a dash was accepted",
        ReleaseArchiveManifest::new(".hidden", "testnet", vec![one_archive(bytes)]).is_none()
            && ReleaseArchiveManifest::new("-bad", "testnet", vec![one_archive(bytes)]).is_none(),
    )?;
    decision(
        "xcr-release.archive a repeated target was accepted",
        ReleaseArchiveManifest::new("v1", "testnet", vec![one_archive(bytes), one_archive(bytes)])
            .is_none(),
    )?;
    let mut same_file = one_archive(bytes);
    same_file.target = "windows-x86_64".into();
    decision(
        "xcr-release.archive a repeated file name was accepted",
        ReleaseArchiveManifest::new("v1", "testnet", vec![one_archive(bytes), same_file]).is_none(),
    )?;
    let long_ok = "a".repeat(128);
    let long_bad = "a".repeat(129);
    decision(
        "xcr-release.archive a 128-byte name was refused or a 129-byte name was accepted",
        ReleaseArchiveManifest::new(&long_ok, "testnet", vec![one_archive(bytes)]).is_some()
            && ReleaseArchiveManifest::new(&long_bad, "testnet", vec![one_archive(bytes)]).is_none(),
    )?;
    let many: Vec<_> = (0..MAX_RELEASE_ARCHIVES)
        .map(|i| ReleaseArchive {
            target: format!("t{i:02}"),
            file_name: format!("f{i:02}.bin"),
            sha256: sha256(&[i as u8]),
        })
        .collect();
    decision(
        "xcr-release.archive the maximum archive list was refused",
        ReleaseArchiveManifest::new("v1", "testnet", many).is_some(),
    )?;
    let too_many: Vec<_> = (0..=MAX_RELEASE_ARCHIVES)
        .map(|i| ReleaseArchive {
            target: format!("t{i:02}"),
            file_name: format!("f{i:02}.bin"),
            sha256: sha256(&[i as u8]),
        })
        .collect();
    decision(
        "xcr-release.archive a list past the maximum was accepted",
        ReleaseArchiveManifest::new("v1", "testnet", too_many).is_none(),
    )?;

    let mut manifest = need(
        "xcr-release.archive one archive was refused",
        ReleaseArchiveManifest::new("v1", "testnet", vec![one_archive(bytes)]),
    )?;
    let unsigned = manifest.clone();
    let authority = manifest.sign_single(&[0x51; 32]);
    let expect = ArchiveExpectation {
        target: "linux-x86_64",
        channel: Some("testnet"),
        tag: Some("v1"),
    };
    decision(
        "xcr-release.archive an unsigned manifest was accepted",
        !unsigned.verify(&authority)
            && unsigned.check_archive(&authority, &expect, bytes) == Err(ArchiveCheckError::BadSignature),
    )?;
    decision(
        "xcr-release.archive a signature under its own key was refused",
        manifest.verify(&authority) && manifest.check_archive(&authority, &expect, bytes).is_ok(),
    )?;
    decision(
        "xcr-release.archive a channel and tag left open still checked the file",
        manifest
            .check_archive(
                &authority,
                &ArchiveExpectation {
                    target: "linux-x86_64",
                    channel: None,
                    tag: None,
                },
                bytes,
            )
            .is_ok(),
    )?;
    decision(
        "xcr-release.archive the wrong bytes were accepted",
        manifest.check_archive(&authority, &expect, b"archive-bytes!")
            == Err(ArchiveCheckError::DigestMismatch),
    )?;
    decision(
        "xcr-release.archive the wrong channel was accepted",
        manifest.check_archive(
            &authority,
            &ArchiveExpectation {
                channel: Some("other"),
                ..expect
            },
            bytes,
        ) == Err(ArchiveCheckError::WrongChannel),
    )?;
    decision(
        "xcr-release.archive the wrong tag was accepted",
        manifest.check_archive(
            &authority,
            &ArchiveExpectation {
                tag: Some("nope"),
                ..expect
            },
            bytes,
        ) == Err(ArchiveCheckError::WrongTag),
    )?;
    decision(
        "xcr-release.archive a missing target was accepted",
        manifest.check_archive(
            &authority,
            &ArchiveExpectation {
                target: "nope",
                ..expect
            },
            bytes,
        ) == Err(ArchiveCheckError::NoSuchTarget),
    )?;
    let mut flipped = manifest.clone();
    flipped.classical_sig.as_mut().ok_or(
        "xcr-release.archive the signed manifest had no classical signature",
    )?[0] ^= 1;
    decision(
        "xcr-release.archive a flipped classical signature was accepted",
        !flipped.verify(&authority),
    )?;
    let mut flipped = manifest.clone();
    flipped
        .authority_sig
        .as_mut()
        .ok_or("xcr-release.archive the signed manifest had no quantum-safe signature")?[1] ^= 1;
    decision(
        "xcr-release.archive a flipped quantum-safe signature was accepted",
        !flipped.verify(&authority),
    )?;

    let text = manifest.to_manifest_text();
    decision(
        "xcr-release.archive empty text was accepted",
        ReleaseArchiveManifest::from_manifest_text("").is_none(),
    )?;
    decision(
        "xcr-release.archive a bad format was accepted",
        ReleaseArchiveManifest::from_manifest_text("format=NOPE\ntag=v1\nchannel=testnet\n").is_none(),
    )?;
    decision(
        "xcr-release.archive its own text did not parse back",
        ReleaseArchiveManifest::from_manifest_text(&text) == Some(manifest.clone()),
    )?;
    decision(
        "xcr-release.archive text without the trailing newline was accepted",
        ReleaseArchiveManifest::from_manifest_text(text.trim_end()).is_none(),
    )?;
    decision(
        "xcr-release.archive windows line endings were accepted",
        ReleaseArchiveManifest::from_manifest_text(&text.replace('\n', "\r\n")).is_none(),
    )?;
    Ok(())
}

fn authority_keys() -> Result<(), String> {
    let official = ReleaseAuthority::official();
    decision(
        "xcr-release.authority the placeholder key was treated as pinned",
        !official.is_pinned() && !official.is_threshold() && !official.is_mainnet_ready(),
    )?;
    decision(
        "xcr-release.authority the placeholder hex did not parse back",
        ReleaseAuthority::from_hex(&official.classical_pubkey_hex(), &official.authority_key_hex())
            == Some(official),
    )?;
    decision(
        "xcr-release.authority garbage hex was accepted",
        ReleaseAuthority::from_hex("zz", "00").is_none() && ReleaseAuthority::from_hex("", "").is_none(),
    )?;

    let seed = [0x61; 32];
    let single = ReleaseAuthority::single_signer(&seed);
    decision(
        "xcr-release.authority a single signer was not pinned, or was treated as a threshold",
        single.is_pinned() && !single.is_threshold() && !single.is_mainnet_ready(),
    )?;
    decision(
        "xcr-release.authority a single signer did not parse back from hex",
        single.authority_key_hex().starts_with("04")
            && ReleaseAuthority::from_hex(&single.classical_pubkey_hex(), &single.authority_key_hex())
                == Some(single),
    )?;
    let (secret, public) = derive_release_signing_keypair(&seed);
    let sig = schnorr_sign(&secret, &public, b"msg");
    decision(
        "xcr-release.authority a classical signature under its own key was refused",
        single.verify_classical(b"msg", &sig),
    )?;
    let mut bad = sig;
    bad[0] ^= 1;
    decision(
        "xcr-release.authority a flipped classical signature was accepted",
        !single.verify_classical(b"msg", &bad),
    )?;
    let (mut hybrid, _) = derive_hybrid_release_keypair(&seed);
    let quantum = need(
        "xcr-release.authority the hybrid key could not sign",
        hybrid.sign_publishing_key_bundle(b"msg"),
    )?;
    let raw = quantum.to_bytes();
    decision(
        "xcr-release.authority a quantum-safe signature under its own key was refused",
        single.verify_quantum_safe(b"msg", &raw),
    )?;
    let mut flipped = raw.clone();
    flipped[1] ^= 1;
    decision(
        "xcr-release.authority a flipped quantum-safe signature was accepted",
        !single.verify_quantum_safe(b"msg", &flipped)
            && !single.verify_quantum_safe(b"msg", &[])
            && !single.verify_quantum_safe(b"msg", &[0x02]),
    )?;

    let classical = Keypair::from_seed(SignatureScheme::Ed25519, [7; 32]).public_key();
    decision(
        "xcr-release.authority a non-hybrid key was accepted",
        ReleaseAuthority::new(*single.classical_pubkey(), classical).is_none(),
    )?;
    decision(
        "xcr-release.authority a point that is not on the curve was accepted",
        ReleaseAuthority::new([0xff; 32], *single.quantum_safe_key()).is_none(),
    )?;

    let policy = policy_of(2, &[1, 2, 3])?;
    let threshold = need(
        "xcr-release.authority a 2-of-3 authority was refused",
        ReleaseAuthority::threshold(*single.classical_pubkey(), &policy),
    )?;
    decision(
        "xcr-release.authority a 2-of-3 policy was not a mainnet authority",
        threshold.is_threshold() && threshold.is_pinned() && threshold.is_mainnet_ready(),
    )?;
    let wide = policy_of(7, &[1, 2, 3, 4, 5, 6, 7, 8])?;
    decision(
        "xcr-release.authority a 7-of-8 policy was accepted",
        usize::from(wide.threshold()) > MAX_RELEASE_POLICY_THRESHOLD
            && ReleaseAuthority::threshold(*single.classical_pubkey(), &wide).is_none(),
    )?;
    Ok(())
}

fn succession() -> Result<(), String> {
    decision(
        "xcr-release.succession the approval threshold was wrong at its bounds",
        release_approval_threshold(0).is_none()
            && release_approval_threshold(1).is_none()
            && release_approval_threshold(2) == Some(2)
            && release_approval_threshold(8) == Some(5)
            && release_approval_threshold(9).is_none(),
    )?;
    decision(
        "xcr-release.succession the group-change threshold was wrong",
        release_group_change_threshold(1).is_none()
            && release_group_change_threshold(2) == Some(2)
            && release_group_change_threshold(8) == Some(6),
    )?;
    decision(
        "xcr-release.succession empty text or a bad format was accepted",
        ReleasePolicyRotation::from_text("").is_none()
            && ReleasePolicyRotation::from_text("format=NOPE\n").is_none(),
    )?;

    let founder_seed = [0x21; 32];
    let founder = ReleaseAuthority::single_signer(&founder_seed);
    let next_policy = policy_of(2, &[1, 2, 3])?;
    decision(
        "xcr-release.succession a 3-of-3 policy was drafted",
        ReleasePolicyRotation::draft(founder, classical_of(0x22), policy_of(3, &[1, 2, 3])?, "n")
            .is_none(),
    )?;
    decision(
        "xcr-release.succession a rotation to the same authority was drafted",
        ReleasePolicyRotation::draft(
            ReleaseAuthority::threshold(classical_of(9), &next_policy).ok_or(
                "xcr-release.succession a 2-of-3 root was refused",
            )?,
            classical_of(9),
            next_policy.clone(),
            "same",
        )
        .is_none(),
    )?;
    decision(
        "xcr-release.succession a reason past 512 bytes was drafted",
        ReleasePolicyRotation::draft(founder, classical_of(0x22), next_policy.clone(), &"a".repeat(513))
            .is_none(),
    )?;
    let blank = need(
        "xcr-release.succession a blank reason was refused",
        ReleasePolicyRotation::draft(founder, classical_of(0x22), next_policy.clone(), "\n"),
    )?;
    decision(
        "xcr-release.succession a blank reason was kept",
        blank.reason.is_empty(),
    )?;
    let mut rotation = need(
        "xcr-release.succession a founder rotation was refused",
        ReleasePolicyRotation::draft(founder, classical_of(0x22), next_policy.clone(), "a\nb"),
    )?;
    decision(
        "xcr-release.succession a newline in the reason was kept",
        rotation.reason == "a b",
    )?;
    decision(
        "xcr-release.succession the wrong seed signed as the founder",
        !rotation.sign_as_single_signer(&[0; 32]) && rotation.authority_sig.is_empty(),
    )?;
    decision(
        "xcr-release.succession the founder seed did not sign",
        rotation.sign_as_single_signer(&founder_seed) && rotation.verify(),
    )?;
    let text = rotation.to_text();
    decision(
        "xcr-release.succession a signed rotation did not parse back",
        ReleasePolicyRotation::from_text(&text).as_ref() == Some(&rotation)
            && ReleasePolicyRotation::from_text(&text).is_some_and(|r| r.verify()),
    )?;
    decision(
        "xcr-release.succession an unknown field was skipped",
        ReleasePolicyRotation::from_text(&format!("{text}future=1\n")).is_none(),
    )?;
    let mut padded = text.clone();
    while padded.len() < MAX_RELEASE_POLICY_ROTATION_BYTES {
        padded.push('\n');
    }
    decision(
        "xcr-release.succession a rotation at the size cap was refused",
        ReleasePolicyRotation::from_text(&padded).is_some(),
    )?;
    padded.push('\n');
    decision(
        "xcr-release.succession a rotation past the size cap was accepted",
        ReleasePolicyRotation::from_text(&padded).is_none(),
    )?;

    let mut chain = ReleaseAuthorityChain::new(founder);
    decision(
        "xcr-release.succession a signed rotation did not extend the chain",
        chain.extend(rotation.clone(), 0) == Ok(true),
    )?;
    decision(
        "xcr-release.succession the same rotation extended the chain twice",
        chain.extend(rotation.clone(), 0) == Ok(false),
    )?;
    let mut bad = rotation.clone();
    bad.authority_sig[1] ^= 1;
    decision(
        "xcr-release.succession a flipped rotation was added",
        chain.extend(bad, 0) == Err(RotationRefused::Invalid),
    )?;
    let mut sunset = ReleaseAuthorityChain::new(founder);
    decision(
        "xcr-release.succession the founder key signed a rotation at its sunset",
        sunset.extend(rotation.clone(), FOUNDER_RELEASE_KEY_SUNSET_EPOCHS)
            == Err(RotationRefused::FounderKeySunset),
    )?;
    decision(
        "xcr-release.succession the founder key was refused one epoch before the sunset",
        sunset.extend(rotation.clone(), FOUNDER_RELEASE_KEY_SUNSET_EPOCHS - 1) == Ok(true),
    )?;
    let mut other = need(
        "xcr-release.succession a second founder rotation was refused",
        ReleasePolicyRotation::draft(founder, classical_of(0x23), next_policy.clone(), "other"),
    )?;
    decision(
        "xcr-release.succession the founder could not sign a second rotation",
        other.sign_as_single_signer(&founder_seed),
    )?;
    decision(
        "xcr-release.succession a different rotation from an old authority was added",
        chain.extend(other, 0) == Err(RotationRefused::Conflict),
    )?;
    let stranger_seed = [0x99; 32];
    let stranger = ReleaseAuthority::single_signer(&stranger_seed);
    let mut stray = need(
        "xcr-release.succession a stranger rotation was refused",
        ReleasePolicyRotation::draft(stranger, classical_of(0x24), next_policy.clone(), "stray"),
    )?;
    decision(
        "xcr-release.succession the stranger could not sign",
        stray.sign_as_single_signer(&stranger_seed),
    )?;
    decision(
        "xcr-release.succession a rotation from outside the chain was added",
        chain.extend(stray.clone(), 0) == Err(RotationRefused::DoesNotExtend),
    )?;
    let rebuilt = ReleaseAuthorityChain::rebuild(founder, ReleaseAuthorityChain::parse_stored(&chain.to_text()));
    decision(
        "xcr-release.succession a chain did not rebuild from its text",
        rebuilt.head() == chain.head() && rebuilt.rotations().len() == chain.rotations().len(),
    )?;
    let stopped = ReleaseAuthorityChain::rebuild(founder, vec![rotation.clone(), stray]);
    decision(
        "xcr-release.succession a chain kept going after a rotation that does not extend it",
        stopped.rotations().len() == 1 && stopped.head() == chain.head(),
    )?;
    decision(
        "xcr-release.succession the chain cap is not 64 rotations",
        MAX_RELEASE_POLICY_CHAIN == 64,
    )?;

    let root = need(
        "xcr-release.succession a threshold root was refused",
        ReleaseAuthority::threshold(classical_of(9), &next_policy),
    )?;
    let replaced = policy_of(2, &[1, 2, 4])?;
    let mut group = need(
        "xcr-release.succession a one-member rotation was refused",
        ReleasePolicyRotation::draft(root, classical_of(8), replaced.clone(), "one"),
    )?;
    let digest = group.signing_digest();
    let first = need(
        "xcr-release.succession the first member could not sign",
        next_policy.sign_share(&mut member(1), digest.as_bytes()),
    )?;
    decision(
        "xcr-release.succession one share combined",
        next_policy
            .combine(std::slice::from_ref(&first), digest.as_bytes())
            .is_none(),
    )?;
    let second = need(
        "xcr-release.succession the second member could not sign",
        next_policy.sign_share(&mut member(2), digest.as_bytes()),
    )?;
    let two = need(
        "xcr-release.succession two shares did not combine",
        next_policy.combine_at(&[first.clone(), second.clone()], digest.as_bytes(), 2),
    )?;
    let before = group.clone();
    decision(
        "xcr-release.succession two shares changed the group",
        !group.attach_authority_signature(&two) && group == before,
    )?;
    let third = need(
        "xcr-release.succession the third member could not sign",
        next_policy.sign_share(&mut member(3), digest.as_bytes()),
    )?;
    let three = need(
        "xcr-release.succession three shares did not combine",
        next_policy.combine_at(&[first, second, third], digest.as_bytes(), 3),
    )?;
    decision(
        "xcr-release.succession three shares did not change one member",
        group.attach_authority_signature(&three) && group.verify(),
    )?;
    let wide = policy_of(2, &[4, 5, 6])?;
    let mut two_members = need(
        "xcr-release.succession a two-member rotation was refused",
        ReleasePolicyRotation::draft(root, classical_of(7), wide, "wide"),
    )?;
    let wide_digest = two_members.signing_digest();
    let mut wide_shares = Vec::new();
    for seed in [1, 2, 3] {
        wide_shares.push(need(
            "xcr-release.succession a member could not sign the wide rotation",
            next_policy.sign_share(&mut member(seed), wide_digest.as_bytes()),
        )?);
    }
    let wide_sig = need(
        "xcr-release.succession the wide rotation's shares did not combine",
        next_policy.combine_at(&wide_shares, wide_digest.as_bytes(), 3),
    )?;
    decision(
        "xcr-release.succession a rotation that replaces two members was attached",
        !two_members.attach_authority_signature(&wide_sig),
    )?;

    let mut threshold_chain = ReleaseAuthorityChain::new(root);
    decision(
        "xcr-release.succession a threshold rotation was refused at the founder sunset",
        threshold_chain.extend(group.clone(), FOUNDER_RELEASE_KEY_SUNSET_EPOCHS) == Ok(true),
    )?;
    let mut back = need(
        "xcr-release.succession a rotation back to the root was refused",
        ReleasePolicyRotation::draft(*threshold_chain.head(), classical_of(9), next_policy, "back"),
    )?;
    let back_digest = back.signing_digest();
    let mut back_shares = Vec::new();
    for seed in [1, 2, 4] {
        back_shares.push(need(
            "xcr-release.succession a member of the new group could not sign",
            replaced.sign_share(&mut member(seed), back_digest.as_bytes()),
        )?);
    }
    let back_sig = need(
        "xcr-release.succession the return rotation's shares did not combine",
        replaced.combine_at(&back_shares, back_digest.as_bytes(), 3),
    )?;
    decision(
        "xcr-release.succession the return rotation did not verify",
        back.attach_authority_signature(&back_sig) && back.verify(),
    )?;
    decision(
        "xcr-release.succession a rotation back to an authority already in the chain was added",
        threshold_chain.extend(back, 0) == Err(RotationRefused::Reused),
    )?;
    Ok(())
}

fn handover() -> Result<(), String> {
    decision(
        "xcr-release.handover the published window and grace were zero",
        ReleaseHandoverRules::PHASE2.window_epochs == 43_200
            && ReleaseHandoverRules::PHASE2.grace_epochs == 43_200,
    )?;
    let empty = SealedComputeWindow::new(1);
    decision(
        "xcr-release.handover an empty window already covered itself",
        !empty.covers_full_window()
            && !empty.compute_vote().is_meaningful()
            && empty.compute_vote().largest_share_bps == 10_000
            && empty.compute_vote().authors_for_half == 0
            && !empty.requires_supermajority(),
    )?;
    let mut window = SealedComputeWindow::new(0);
    decision(
        "xcr-release.handover a window of zero did not become one epoch",
        window.observe_seal(0, [(Address([1; 32]), 1)]) && window.covers_full_window(),
    )?;
    decision(
        "xcr-release.handover the same seal was counted twice",
        !window.observe_seal(0, [(Address([1; 32]), 9)]) && window.total_weight() == 1,
    )?;
    decision(
        "xcr-release.handover a window did not parse back from its text",
        SealedComputeWindow::from_text(&window.to_text(), 1) == window,
    )?;
    let mut wide = SealedComputeWindow::new(30);
    wide.observe_seal(0, [(Address([1; 32]), 1)]);
    decision(
        "xcr-release.handover a seal of weight zero was stored or a gap cleared an earlier seal",
        wide.observe_seal(2, [(Address([9; 32]), 0), (Address([2; 32]), 4)])
            && wide.weights().len() == 2
            && !wide.weights().contains_key(&Address([9; 32])),
    )?;
    decision(
        "xcr-release.handover empty text or the wrong window did not come back empty",
        SealedComputeWindow::from_text("", 2) == SealedComputeWindow::new(2)
            && SealedComputeWindow::from_text("window=99\n", 2) == SealedComputeWindow::new(2)
            && SealedComputeWindow::from_text("nope\n", 2) == SealedComputeWindow::new(2),
    )?;

    let mut dropping = SealedComputeWindow::new(2);
    dropping.observe_seal(0, [(Address([1; 32]), 5)]);
    dropping.observe_seal(1, [(Address([2; 32]), 1)]);
    decision(
        "xcr-release.handover two epochs of a two-epoch window dropped the first",
        dropping.weights().len() == 2,
    )?;
    dropping.observe_seal(2, [(Address([2; 32]), 1)]);
    decision(
        "xcr-release.handover a window of two epochs kept a seal that had slid out",
        dropping.weights().len() == 1 && dropping.weights().contains_key(&Address([2; 32])),
    )?;

    decision(
        "xcr-release.handover twelve equal authors were treated as wide enough",
        !equal_authors(12).compute_vote().is_meaningful(),
    )?;
    decision(
        "xcr-release.handover thirteen equal authors were not wide enough",
        equal_authors(13).compute_vote().is_meaningful()
            && equal_authors(13).requires_supermajority(),
    )?;
    decision(
        "xcr-release.handover a 15% author was treated as able to block the vote",
        share_boundary(1_500, 8_500).compute_vote().is_meaningful(),
    )?;
    decision(
        "xcr-release.handover an author one past 15% was still treated as wide enough",
        !share_boundary(1_501, 8_499).compute_vote().is_meaningful(),
    )?;

    let mut classical = Keypair::from_seed(SignatureScheme::Ed25519, [1; 32]);
    decision(
        "xcr-release.signal a classical key was allowed to sign a rebuild",
        ReleaseBuildSignal::sign(&mut classical, Hash32([1; 32]), Hash32([1; 32]), Hash32([1; 32]))
            .is_none(),
    )?;
    let mut miner = member(20);
    let signal = need(
        "xcr-release.signal a hybrid miner could not sign",
        ReleaseBuildSignal::sign(&mut miner, Hash32([2; 32]), Hash32([8; 32]), Hash32([9; 32])),
    )?;
    decision(
        "xcr-release.signal a signed rebuild did not verify or parse back",
        signal.verify()
            && ReleaseBuildSignal::from_text(&signal.to_text()) == Some(signal.clone()),
    )?;
    decision(
        "xcr-release.signal empty text or a bad format was accepted",
        ReleaseBuildSignal::from_text("").is_none()
            && ReleaseBuildSignal::from_text("format=NOPE\n").is_none(),
    )?;
    let mut flipped = signal.clone();
    flipped.signature[1] ^= 1;
    decision(
        "xcr-release.signal a flipped signature still verified",
        !flipped.verify(),
    )?;

    let mut tally = ReleaseSignalTally::default();
    let mut evicted = None;
    decision(
        "xcr-release.tally a signer with no compute was counted",
        tally.add(&signal, &BTreeMap::new(), &mut evicted) == Err(SignalRefused::NotAComputeNode),
    )?;
    let weights = BTreeMap::from([(signal.signer_address(), 1u64)]);
    decision(
        "xcr-release.tally a bad signature was counted",
        tally.add(&flipped, &weights, &mut evicted) == Err(SignalRefused::BadSignature),
    )?;
    let zero_source = need(
        "xcr-release.signal a rebuild with no source could not be signed",
        ReleaseBuildSignal::sign(&mut miner, Hash32([2; 32]), Hash32::ZERO, Hash32([9; 32])),
    )?;
    decision(
        "xcr-release.tally a signal with no source tree was counted",
        tally.add(&zero_source, &weights, &mut evicted) == Err(SignalRefused::NotARebuild),
    )?;
    decision(
        "xcr-release.tally a valid signal was refused",
        tally.add(&signal, &weights, &mut evicted) == Ok(true),
    )?;
    decision(
        "xcr-release.tally the same signal was counted twice",
        tally.add(&signal, &weights, &mut evicted) == Ok(false),
    )?;
    decision(
        "xcr-release.tally an empty tally reported backing",
        ReleaseSignalTally::default().backing_bps(&Hash32([2; 32]), &weights, 0) == 0,
    )?;
    let heavy = BTreeMap::from([(signal.signer_address(), 100u64)]);
    let mut backed = ReleaseSignalTally::default();
    backed.add(&signal, &heavy, &mut None).map_err(|_| {
        "xcr-release.tally a weighted signal was refused".to_owned()
    })?;
    decision(
        "xcr-release.tally a signal of the whole window was not backed, or a tenth of it was",
        backed.is_backed(&Hash32([2; 32]), &heavy, 100)
            && !backed.is_backed(&Hash32([2; 32]), &heavy, 1_000),
    )?;

    let mut crowded = ReleaseSignalTally::default();
    let mut crowd_weights = BTreeMap::new();
    for build in 0..MAX_TRACKED_RELEASE_BUILDS as u8 {
        let one = need(
            "xcr-release.signal a tracked build could not be signed",
            ReleaseBuildSignal::sign(&mut miner, Hash32([build; 32]), Hash32([8; 32]), Hash32([9; 32])),
        )?;
        crowd_weights.insert(one.signer_address(), 1u64);
        decision(
            "xcr-release.tally a build inside the cap was refused",
            crowded.add(&one, &crowd_weights, &mut None) == Ok(true),
        )?;
    }
    let extra = need(
        "xcr-release.signal the build past the cap could not be signed",
        ReleaseBuildSignal::sign(
            &mut miner,
            Hash32([MAX_TRACKED_RELEASE_BUILDS as u8; 32]),
            Hash32([8; 32]),
            Hash32([9; 32]),
        ),
    )?;
    decision(
        "xcr-release.tally a build past the cap with no more weight was kept",
        crowded.add(&extra, &crowd_weights, &mut None) == Err(SignalRefused::TooManyBuilds),
    )?;
    let mut stronger = member(21);
    let strong = need(
        "xcr-release.signal a heavier signer could not sign",
        ReleaseBuildSignal::sign(&mut stronger, Hash32([0xee; 32]), Hash32([8; 32]), Hash32([9; 32])),
    )?;
    crowd_weights.insert(strong.signer_address(), 2);
    let mut evicted = None;
    decision(
        "xcr-release.tally a heavier signer did not make room",
        crowded.add(&strong, &crowd_weights, &mut evicted) == Ok(true) && evicted.is_some(),
    )?;
    Ok(())
}

fn equal_authors(n: u8) -> SealedComputeWindow {
    let mut window = SealedComputeWindow::new(1);
    let shares = (0..n).map(|i| {
        let mut raw = [4u8; 32];
        raw[31] = i;
        (Address(raw), 1u64)
    });
    window.observe_seal(0, shares);
    window
}

fn share_boundary(big: u64, ones: u16) -> SealedComputeWindow {
    let mut window = SealedComputeWindow::new(1);
    let mut shares = vec![(Address([1; 32]), big)];
    for i in 0..ones {
        let mut raw = [3u8; 32];
        raw[30] = (i >> 8) as u8;
        raw[31] = i as u8;
        shares.push((Address(raw), 1));
    }
    window.observe_seal(0, shares);
    window
}

fn build_files() -> Result<(), String> {
    for data in [b"".as_slice(), b"hello".as_slice(), b"MZ but too short".as_slice()] {
        decision(
            "xcr-release.build_hash a non-PE file was not hashed as it stands",
            build_sha256(data) == Ok(sha256(data))
                && unsigned_form(data).map(|f| f.into_owned()) == Ok(data.to_vec()),
        )?;
    }
    let mut mz = vec![0u8; 64];
    mz[..2].copy_from_slice(b"MZ");
    decision(
        "xcr-release.build_hash an MZ file with no PE header was refused",
        unsigned_form(&mz).map(|f| f.into_owned()) == Ok(mz.clone()) && build_sha256(&mz) == Ok(sha256(&mz)),
    )?;

    let pe32 = pe_image(0x100, 0x10b, 0);
    decision(
        "xcr-release.build_hash a PE32 file already in unsigned form was changed",
        unsigned_form(&pe32).map(|f| f.into_owned()) == Ok(pe32),
    )?;
    let pe32_plus = pe_image(0x400, 0x20b, 16);
    decision(
        "xcr-release.build_hash a PE32+ file already in unsigned form was changed",
        unsigned_form(&pe32_plus).map(|f| f.into_owned()) == Ok(pe32_plus.clone())
            && build_sha256(&pe32_plus) == Ok(sha256(&pe32_plus)),
    )?;
    let mut bad_magic = pe32_plus.clone();
    bad_magic[0x80 + 24] = 0x34;
    bad_magic[0x80 + 25] = 0x12;
    decision(
        "xcr-release.build_hash an unknown optional-header magic was hashed anyway",
        unsigned_form(&bad_magic) == Err(UnsignedFormError::BadHeader),
    )?;
    let short = pe_image(200, 0x20b, 0);
    decision(
        "xcr-release.build_hash a PE header cut short was hashed anyway",
        unsigned_form(&short) == Err(UnsignedFormError::BadHeader),
    )?;

    let signed = sign_pe(&pe32_plus);
    decision(
        "xcr-release.build_hash a signed PE did not strip back to the built bytes",
        unsigned_form(&signed).map(|f| f.into_owned()) == Ok(pe32_plus.clone())
            && build_sha256(&signed) == Ok(sha256(&pe32_plus)),
    )?;
    let mut tampered = signed.clone();
    tampered[0x300] ^= 1;
    decision(
        "xcr-release.build_hash a change outside the certificate was ignored",
        build_sha256(&tampered) != Ok(sha256(&pe32_plus)),
    )?;
    let mut appended = signed.clone();
    appended.extend_from_slice(b"appended");
    decision(
        "xcr-release.build_hash bytes after the certificate were stripped",
        unsigned_form(&appended) == Err(UnsignedFormError::UnexpectedCertificateTable),
    )?;
    let mut unaligned = signed.clone();
    let entry = 0x80 + 24 + 112 + 4 * 8;
    let offset = u32::from_le_bytes(unaligned[entry..entry + 4].try_into().unwrap());
    unaligned[entry..entry + 4].copy_from_slice(&(offset | 1).to_le_bytes());
    decision(
        "xcr-release.build_hash a certificate that is not 8-byte aligned was stripped",
        unsigned_form(&unaligned) == Err(UnsignedFormError::UnexpectedCertificateTable),
    )?;

    let mut cleared = pe_image(0x400, 0x20b, 5);
    let opt = 0x80 + 24;
    cleared[opt + 64..opt + 68].copy_from_slice(&1u32.to_le_bytes());
    cleared[entry..entry + 4].copy_from_slice(&8u32.to_le_bytes());
    let stripped = unsigned_form(&cleared).map_err(|_| {
        "xcr-release.build_hash a certificate entry of size zero was refused".to_owned()
    })?;
    decision(
        "xcr-release.build_hash a zero-size certificate entry was left in place",
        stripped[opt + 64..opt + 68] == [0; 4] && stripped[entry..entry + 8] == [0; 8],
    )?;
    Ok(())
}

fn pe_image(len: usize, magic: u16, directories: u32) -> Vec<u8> {
    let mut bytes = vec![0u8; len];
    bytes[..2].copy_from_slice(b"MZ");
    if len < 64 {
        return bytes;
    }
    bytes[60..64].copy_from_slice(&0x80u32.to_le_bytes());
    if len < 0x84 {
        return bytes;
    }
    bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
    let opt = 0x80 + 24;
    if len < opt + 2 {
        return bytes;
    }
    bytes[opt..opt + 2].copy_from_slice(&magic.to_le_bytes());
    let dirs = opt + if magic == 0x10b { 96 } else { 112 };
    if len >= dirs {
        bytes[dirs - 4..dirs].copy_from_slice(&directories.to_le_bytes());
    }
    for (i, byte) in bytes.iter_mut().enumerate().skip(0x200.min(len)) {
        *byte = (i % 251) as u8;
    }
    bytes
}

fn sign_pe(exe: &[u8]) -> Vec<u8> {
    let mut bytes = exe.to_vec();
    let opt = 0x80 + 24;
    bytes[opt + 64..opt + 68].copy_from_slice(&0x0012_3456u32.to_le_bytes());
    bytes.resize(bytes.len().next_multiple_of(8), 0);
    let offset = bytes.len() as u32;
    let cert = [0xA5u8; 1500];
    bytes.extend_from_slice(&cert);
    let entry = opt + 112 + 4 * 8;
    bytes[entry..entry + 4].copy_from_slice(&offset.to_le_bytes());
    bytes[entry + 4..entry + 8].copy_from_slice(&(cert.len() as u32).to_le_bytes());
    bytes
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_release_probe_passes() {
        super::release_probe().unwrap();
    }
}
