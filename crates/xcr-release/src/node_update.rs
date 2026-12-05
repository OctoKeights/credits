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

//! Post-quantum signed **Multi-Platform Node Release Manifest (`XCR_NODE_RELEASE_V1`)**,
//! **`32 KiB` Binary Merkle Chunker** for BitTorrent-style P2P swarm distribution across
//! `100,000+` nodes, and **Deterministic Canary Rollout Wave Scheduling**.
//!
//! ### Design Goals for `100,000+` Everyday Node Operators
//! 1. **Zero GitHub / CDN Single Point of Failure:** Every platform binary (`linux-x86_64`,
//!    `linux-aarch64`, `windows-x86_64`, `macos-arm64`, `macos-x86_64`) is committed to both a
//!    whole-file `SHA-256` digest and a `32 KiB` binary Merkle root (`chunk_merkle_root`). Any
//!    peer can download chunks in parallel from untrusted neighbors over encrypted QUIC-UDP,
//!    verifying each `32 KiB` chunk in microseconds before saving or re-seeding it.
//! 2. **Post-Quantum + Threshold Multi-Signer Security:** A manifest is accepted only with a
//!    valid classical Curve25519 Schnorr signature AND a valid signature under the pinned
//!    quantum-safe release key ([`ReleaseAuthority`]): one `HybridSchnorr25519MlDsa65` key, or a
//!    `k`-of-`n` `HybridMultisig` policy so no single compromised laptop or CI token can push an
//!    unauthorized binary.
//! 3. **Canary Health Waves (`1% -> 10% -> 100%`):** Deterministic per-node rollout slots derived
//!    from `H(node_id || build_number)` ensure at most `~1%` of the network restarts in any
//!    minute and allow `99%` of nodes to halt if the `1%` canary cohort fails to seal epochs.

use std::collections::BTreeMap;

use xcr_crypto::{
    HYBRID_SIGNATURE_WITH_KEY_BYTES, PublicKey, Signature, SignatureScheme, ct_eq_slice,
    domain_hash, schnorr_sign, sha256,
};
use xcr_types::{Address, Hash32};

use crate::desktop_update::{
    DEFAULT_PROTOCOL_VERSION, ReleaseProtocol, decode_hex_32, decode_hex_64,
    derive_hybrid_release_keypair, derive_release_signing_keypair,
};
use crate::release_authority::ReleaseAuthority;
use crate::release_handover::{ReleaseAuthorityPhase, ReleaseBuildSignal, ReleaseSignalTally};
use xcr_codec::hex::{hex_decode, hex_encode};

pub const NODE_RELEASE_MANIFEST_FORMAT: &str = "XCR_NODE_RELEASE_V1";
/// Size of each P2P-streamed binary chunk (`32 KiB`, comfortably inside `xcr-net`'s `128 KiB`
/// QUIC-UDP transport datagram reassembler).
pub const NODE_RELEASE_CHUNK_BYTES: usize = 32 * 1024;
/// Maximum `xcr-node` binary size accepted over P2P swarm (`64 MiB` = `2,048` chunks).
pub const MAX_NODE_RELEASE_BINARY_BYTES: usize = 64 * 1024 * 1024;
/// Maximum serialized manifest text bytes accepted over P2P gossip (`88 KiB`, the same bound as
/// `xcr_net::MAX_RELEASE_MANIFEST_WIRE_BYTES`, so a manifest and one chunk share a packet).
pub const MAX_NODE_RELEASE_MANIFEST_BYTES: usize = 88 * 1024;
/// Room kept for everything in a manifest except its signatures.
const MANIFEST_BODY_RESERVE_BYTES: usize = 8 * 1024;
// A release policy at the largest allowed threshold must fit: the body, the embedded hybrid
// signature and `k` member signatures with the policy, the last two as hex.
const _: () = assert!(
    MANIFEST_BODY_RESERVE_BYTES
        + 2 * HYBRID_SIGNATURE_WITH_KEY_BYTES
        + 2 * (2
            + (2 + 33 * xcr_crypto::MAX_MULTISIG_MEMBERS)
            + crate::release_authority::MAX_RELEASE_POLICY_THRESHOLD
                * (3 + HYBRID_SIGNATURE_WITH_KEY_BYTES))
        <= MAX_NODE_RELEASE_MANIFEST_BYTES
);

const CHUNK_LEAF_DOMAIN: &str = "XCR.NODE_RELEASE.CHUNK.V1";
const CHUNK_NODE_DOMAIN: &str = "XCR.NODE_RELEASE.NODE.V1";
const MANIFEST_SIGN_V1_DOMAIN: &str = "XCR.NODE_RELEASE.MANIFEST.V1";
const MANIFEST_SIGN_HYBRID_DOMAIN: &str = "XCR.NODE_RELEASE.MANIFEST.HYBRID.V1";
const ROLLOUT_SLOT_DOMAIN: &str = "XCR.NODE_RELEASE.ROLLOUT_SLOT.V1";

/// Canonical OS + CPU target labels for prebuilt `xcr-node` binaries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlatformTarget {
    LinuxX86_64,
    LinuxAarch64,
    WindowsX86_64,
    MacosArm64,
    MacosX86_64,
}

impl PlatformTarget {
    pub const ALL: [Self; 5] = [
        Self::LinuxX86_64,
        Self::LinuxAarch64,
        Self::WindowsX86_64,
        Self::MacosArm64,
        Self::MacosX86_64,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LinuxX86_64 => "linux-x86_64",
            Self::LinuxAarch64 => "linux-aarch64",
            Self::WindowsX86_64 => "windows-x86_64",
            Self::MacosArm64 => "macos-arm64",
            Self::MacosX86_64 => "macos-x86_64",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "linux-x86_64" => Some(Self::LinuxX86_64),
            "linux-aarch64" => Some(Self::LinuxAarch64),
            "windows-x86_64" => Some(Self::WindowsX86_64),
            "macos-arm64" => Some(Self::MacosArm64),
            "macos-x86_64" => Some(Self::MacosX86_64),
            _ => None,
        }
    }

    /// Detects the compile-time target of the running `xcr-node` binary.
    pub const fn current() -> Option<Self> {
        if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            Some(Self::LinuxX86_64)
        } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
            Some(Self::LinuxAarch64)
        } else if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
            Some(Self::WindowsX86_64)
        } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
            Some(Self::MacosArm64)
        } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
            Some(Self::MacosX86_64)
        } else {
            None
        }
    }
}

/// Epochs (`10 years` = `5,256,000` 1-minute epochs) after which a single founder release key
/// is no longer accepted, for releases or for handing over to a replacement policy
/// (`docs/LONG_TERM_SUSTAINABILITY.md` #3). A `k`-of-`n` policy is not affected: its signers are
/// replaced through signed replacement policies (`release_succession`). The policy keeps
/// deciding when an update can be sent (`docs/UPGRADES.md` §11).
pub const FOUNDER_RELEASE_KEY_SUNSET_EPOCHS: u64 = 5_256_000;

/// Share of the window's compute (`85.00% = 8,500 bps`) that must signal for a build before a
/// node installs it, in both phases. The keys still decide when the update can be sent.
pub const REPRODUCIBLE_BUILD_SUPERMAJORITY_BPS: u64 = 8_500;

const BUILD_HASH_DOMAIN: &str = "XCR.NODE_RELEASE.BUILD_HASH.V1";

/// One miner's signed confirmation that it rebuilt the release reproducibly
/// ([`ReleaseBuildSignal`] without the build it names).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReproducibleBuildAttestation {
    pub validator: Address,
    pub validator_pubkey: PublicKey,
    pub signature: Vec<u8>,
}

/// A release together with the miners' signals for its reproducible build. A node installs it
/// only when the keys have allowed it to be sent and these signals cover 85% of compute
/// (`docs/UPGRADES.md` §11).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComputeAttestedRelease {
    pub manifest: NodeReleaseManifest,
    pub source_tree_root: Hash32,
    pub toolchain_digest: Hash32,
    pub attestations: Vec<ReproducibleBuildAttestation>,
}

impl ComputeAttestedRelease {
    /// What each miner signs: the manifest's reproducible build, the source and the toolchain.
    pub fn attestation_digest(
        manifest: &NodeReleaseManifest,
        source_tree_root: &Hash32,
        toolchain_digest: &Hash32,
    ) -> Hash32 {
        ReleaseBuildSignal::digest(
            &manifest.reproducible_build_hash(),
            source_tree_root,
            toolchain_digest,
        )
    }

    pub fn sign_attestation(
        validator_kp: &mut xcr_crypto::Keypair,
        manifest: &NodeReleaseManifest,
        source_tree_root: &Hash32,
        toolchain_digest: &Hash32,
    ) -> Option<ReproducibleBuildAttestation> {
        let signal = ReleaseBuildSignal::sign(
            validator_kp,
            manifest.reproducible_build_hash(),
            *source_tree_root,
            *toolchain_digest,
        )?;
        Some(ReproducibleBuildAttestation {
            validator: signal.signer_address(),
            validator_pubkey: signal.signer,
            signature: signal.signature,
        })
    }

    /// The attestations as build signals.
    pub fn signals(&self) -> impl Iterator<Item = ReleaseBuildSignal> + '_ {
        let build_hash = self.manifest.reproducible_build_hash();
        self.attestations.iter().map(move |att| ReleaseBuildSignal {
            build_hash,
            source_tree_root: self.source_tree_root,
            toolchain_digest: self.toolchain_digest,
            signer: att.validator_pubkey,
            signature: att.signature.clone(),
        })
    }

    /// `true` when valid signals from distinct miners carry at least 85% of
    /// `total_eligible_weight`, each miner counted at its weight in `eligible_weights` (the
    /// compute the seals of the window credit it with), never at a weight it claims itself.
    pub fn verify_compute_supermajority(
        &self,
        eligible_weights: &BTreeMap<Address, u64>,
        total_eligible_weight: u128,
    ) -> bool {
        let mut tally = ReleaseSignalTally::default();
        for (att, signal) in self.attestations.iter().zip(self.signals()) {
            if att.validator != signal.signer_address() {
                continue;
            }
            let _ = tally.add(&signal, eligible_weights, &mut None);
        }
        tally.is_backed(
            &self.manifest.reproducible_build_hash(),
            eligible_weights,
            total_eligible_weight,
        )
    }
}

/// Whether `manifest` may be installed at `current_epoch` in `phase`, apart from the grace
/// period (which the updater keeps, from the epoch it first saw the build backed):
///
/// The keys decide when an update can be sent, in both phases. The manifest must verify under
/// `authority`. A single founder key is refused from [`FOUNDER_RELEASE_KEY_SUNSET_EPOCHS`] on.
/// Compute signals never stand in for that signature.
///
/// - **Keyholders:** the signature is enough for this check. The updater still requires 85% of
///   compute and the grace period before it installs, in this phase as well as the next.
/// - **Network:** the signature is still required, and `compute_attested` must back this
///   manifest's reproducible build with at least 85% of `total_eligible_weight`.
pub fn verify_release_authority_at_epoch(
    current_epoch: u64,
    manifest: &NodeReleaseManifest,
    authority: &ReleaseAuthority,
    phase: ReleaseAuthorityPhase,
    compute_attested: Option<(&ComputeAttestedRelease, &BTreeMap<Address, u64>, u128)>,
) -> bool {
    match phase {
        ReleaseAuthorityPhase::Keyholders => {
            if current_epoch >= FOUNDER_RELEASE_KEY_SUNSET_EPOCHS && !authority.is_threshold() {
                return false;
            }
            manifest.verify_signatures(authority)
        }
        ReleaseAuthorityPhase::Network { .. } => {
            if current_epoch >= FOUNDER_RELEASE_KEY_SUNSET_EPOCHS && !authority.is_threshold() {
                return false;
            }
            manifest.verify_signatures(authority)
                && compute_attested.is_some_and(|(bundle, eligible, total_w)| {
                    bundle.manifest.reproducible_build_hash()
                        == manifest.reproducible_build_hash()
                        && bundle.verify_compute_supermajority(eligible, total_w)
                })
        }
    }
}
/// Binary Merkle tree over fixed `32 KiB` slices of a release binary, allowing instant per-chunk
/// verification during multi-peer P2P downloads.
#[derive(Clone, Debug)]
pub struct BinaryChunkTree {
    levels: Vec<Vec<Hash32>>,
    total_chunks: u32,
    root: Hash32,
}

impl BinaryChunkTree {
    /// Builds the `32 KiB` chunk Merkle tree for `binary_bytes` (must be non-empty and
    /// `<= MAX_NODE_RELEASE_BINARY_BYTES`).
    pub fn build(binary_bytes: &[u8]) -> Option<Self> {
        if binary_bytes.is_empty() || binary_bytes.len() > MAX_NODE_RELEASE_BINARY_BYTES {
            return None;
        }
        let leaves: Vec<Hash32> = binary_bytes
            .chunks(NODE_RELEASE_CHUNK_BYTES)
            .enumerate()
            .map(|(idx, slice)| chunk_leaf_hash(idx as u32, slice))
            .collect();
        let total_chunks = leaves.len() as u32;
        let mut levels = vec![leaves];
        while levels.last().unwrap().len() > 1 {
            let cur = levels.last().unwrap();
            let mut next = Vec::with_capacity(cur.len().div_ceil(2));
            for pair in cur.chunks(2) {
                let left = pair[0];
                let right = if pair.len() == 2 { pair[1] } else { pair[0] };
                next.push(chunk_parent_hash(&left, &right));
            }
            levels.push(next);
        }
        let root = levels.last().unwrap()[0];
        Some(Self {
            levels,
            total_chunks,
            root,
        })
    }

    pub const fn root(&self) -> Hash32 {
        self.root
    }

    pub const fn total_chunks(&self) -> u32 {
        self.total_chunks
    }

    /// Generates the `O(log2 N)` Merkle authentication path for `chunk_index`.
    pub fn prove(&self, chunk_index: u32) -> Option<Vec<Hash32>> {
        if chunk_index >= self.total_chunks {
            return None;
        }
        let mut idx = chunk_index as usize;
        let mut path = Vec::with_capacity(self.levels.len().saturating_sub(1));
        for level in &self.levels[..self.levels.len() - 1] {
            let sib_idx = if idx.is_multiple_of(2) {
                (idx + 1).min(level.len() - 1)
            } else {
                idx - 1
            };
            path.push(level[sib_idx]);
            idx /= 2;
        }
        Some(path)
    }
}

#[inline]
pub fn chunk_leaf_hash(chunk_index: u32, chunk_bytes: &[u8]) -> Hash32 {
    domain_hash(
        CHUNK_LEAF_DOMAIN,
        &[&chunk_index.to_le_bytes(), chunk_bytes],
    )
}

#[inline]
fn chunk_parent_hash(left: &Hash32, right: &Hash32) -> Hash32 {
    domain_hash(CHUNK_NODE_DOMAIN, &[left.as_bytes(), right.as_bytes()])
}

/// Verifies a single `32 KiB` (or final tail) chunk against the signed `expected_root`.
pub fn verify_binary_chunk(
    chunk_index: u32,
    total_chunks: u32,
    chunk_bytes: &[u8],
    proof: &[Hash32],
    expected_root: &Hash32,
) -> bool {
    if total_chunks == 0
        || chunk_index >= total_chunks
        || chunk_bytes.is_empty()
        || chunk_bytes.len() > NODE_RELEASE_CHUNK_BYTES
        || proof.len() > 16
    {
        return false;
    }
    if chunk_index + 1 < total_chunks && chunk_bytes.len() != NODE_RELEASE_CHUNK_BYTES {
        return false;
    }
    let expected_depth = if total_chunks <= 1 {
        0
    } else {
        (total_chunks - 1).ilog2() as usize + 1
    };
    if proof.len() != expected_depth {
        return false;
    }
    let mut cur = chunk_leaf_hash(chunk_index, chunk_bytes);
    let mut idx = chunk_index as usize;
    let mut level_len = total_chunks as usize;
    for sib in proof {
        if idx.is_multiple_of(2) {
            if idx + 1 >= level_len && sib != &cur {
                return false;
            }
            cur = chunk_parent_hash(&cur, sib);
        } else {
            cur = chunk_parent_hash(sib, &cur);
        }
        idx /= 2;
        level_len = level_len.div_ceil(2);
    }
    ct_eq_slice(cur.as_bytes(), expected_root.as_bytes())
}

/// Signed metadata for one platform's `xcr-node` binary inside a [`NodeReleaseManifest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeBinaryArtifact {
    pub target: PlatformTarget,
    pub byte_len: u64,
    pub sha256: [u8; 32],
    pub chunk_merkle_root: Hash32,
    /// Optional HTTPS fallback URL (`None` = pure P2P swarm distribution).
    pub https_url: Option<String>,
}

impl NodeBinaryArtifact {
    pub fn from_binary(
        target: PlatformTarget,
        binary_bytes: &[u8],
        https_url: Option<String>,
    ) -> Option<Self> {
        let tree = BinaryChunkTree::build(binary_bytes)?;
        Some(Self {
            target,
            byte_len: binary_bytes.len() as u64,
            sha256: sha256(binary_bytes),
            chunk_merkle_root: tree.root(),
            https_url: https_url
                .map(|u| u.trim().to_owned())
                .filter(|u| !u.is_empty() && u != "-"),
        })
    }

    pub fn total_chunks(&self) -> u32 {
        if self.byte_len == 0 {
            0
        } else {
            self.byte_len.div_ceil(NODE_RELEASE_CHUNK_BYTES as u64) as u32
        }
    }

    /// Constant-time check that `binary_bytes` matches `byte_len`, `sha256`, and `chunk_merkle_root`.
    pub fn verify_complete_binary(&self, binary_bytes: &[u8]) -> bool {
        if binary_bytes.len() as u64 != self.byte_len {
            return false;
        }
        let got_sha = sha256(binary_bytes);
        if !ct_eq_slice(&got_sha, &self.sha256) {
            return false;
        }
        let Some(tree) = BinaryChunkTree::build(binary_bytes) else {
            return false;
        };
        ct_eq_slice(tree.root().as_bytes(), self.chunk_merkle_root.as_bytes())
    }
}

/// Which rollout cohort a node belongs to for a given `build_number`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CanaryWave {
    /// First `1.00%` of nodes (`slot_bps < 100`): installs immediately to test live consensus.
    CanaryOnePercent,
    /// Next `9.00%` of nodes (`100 <= slot_bps < 1_000`): waits `window / 4` epochs + health check.
    EarlyNinePercent,
    /// Remaining `90.00%` (`slot_bps >= 1_000`): smoothly staggered across `[window / 4 .. window]`.
    MainRollingWave,
}

/// Signed multi-platform release manifest gossiped across the `xcr-node` P2P mesh.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeReleaseManifest {
    pub version: String,
    pub build_number: u64,
    pub protocol_version: u16,
    pub practice_network_run: u32,
    pub required_by_epoch: Option<u64>,
    pub rollout_window_epochs: u64,
    pub notes: String,
    pub artifacts: BTreeMap<PlatformTarget, NodeBinaryArtifact>,
    pub schnorr_sig: [u8; 64],
    pub hybrid_commitment: [u8; 32],
    pub hybrid_sig: Vec<u8>,
    /// Optional `k`-of-`n` post-quantum multisig signature (`Signature::Multisig` bytes).
    pub multisig_policy_root: Option<Hash32>,
    pub multisig_sig: Option<Vec<u8>>,
}

impl NodeReleaseManifest {
    pub fn protocol(&self) -> ReleaseProtocol {
        ReleaseProtocol {
            protocol_version: self.protocol_version,
            required_by_epoch: self.required_by_epoch,
        }
    }

    fn canonical_body_bytes(&self) -> Vec<u8> {
        let mut raw = Vec::with_capacity(256 + self.artifacts.len() * 128);
        raw.extend_from_slice(&(self.version.len() as u32).to_le_bytes());
        raw.extend_from_slice(self.version.as_bytes());
        raw.extend_from_slice(&self.build_number.to_le_bytes());
        raw.extend_from_slice(&self.protocol_version.to_le_bytes());
        raw.extend_from_slice(&self.practice_network_run.to_le_bytes());
        match self.required_by_epoch {
            Some(ep) => {
                raw.push(1);
                raw.extend_from_slice(&ep.to_le_bytes());
            }
            None => raw.push(0),
        }
        raw.extend_from_slice(&self.rollout_window_epochs.to_le_bytes());
        raw.extend_from_slice(&(self.notes.len() as u32).to_le_bytes());
        raw.extend_from_slice(self.notes.as_bytes());
        raw.extend_from_slice(&(self.artifacts.len() as u32).to_le_bytes());
        for (target, art) in &self.artifacts {
            let t_bytes = target.as_str().as_bytes();
            raw.extend_from_slice(&(t_bytes.len() as u32).to_le_bytes());
            raw.extend_from_slice(t_bytes);
            raw.extend_from_slice(&art.byte_len.to_le_bytes());
            raw.extend_from_slice(&art.sha256);
            raw.extend_from_slice(art.chunk_merkle_root.as_bytes());
            let url_s = art.https_url.as_deref().unwrap_or("");
            raw.extend_from_slice(&(url_s.len() as u32).to_le_bytes());
            raw.extend_from_slice(url_s.as_bytes());
        }
        raw
    }

    /// The release's identity once the release keys have retired: a hash of everything the
    /// manifest says about the release (version, build, and each binary's SHA-256 and chunk
    /// root) and nothing about who signed it. Miners signal for this hash.
    pub fn reproducible_build_hash(&self) -> Hash32 {
        domain_hash(BUILD_HASH_DOMAIN, &[&self.canonical_body_bytes()])
    }

    pub fn signing_digest(&self) -> Hash32 {
        let body = self.canonical_body_bytes();
        domain_hash(MANIFEST_SIGN_V1_DOMAIN, &[&body])
    }

    pub fn hybrid_signing_digest(&self) -> Hash32 {
        let body = self.canonical_body_bytes();
        domain_hash(
            MANIFEST_SIGN_HYBRID_DOMAIN,
            &[&body, &self.hybrid_commitment],
        )
    }

    /// Signs a multi-platform `NodeReleaseManifest` as the single signer holding `master_seed`:
    /// the classical Curve25519 signature and the quantum-safe `HybridSchnorr25519MlDsa65` one.
    /// Returns the manifest and the authority it verifies under.
    ///
    /// For a `k`-of-`n` release, this is the first step. The manifest then verifies under the
    /// policy's authority once [`Self::attach_authority_signature`] adds the combined signature.
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        master_seed: &[u8; 32],
        version: impl Into<String>,
        build_number: u64,
        protocol_version: u16,
        practice_network_run: u32,
        required_by_epoch: Option<u64>,
        rollout_window_epochs: u64,
        notes: impl Into<String>,
        artifacts: Vec<NodeBinaryArtifact>,
    ) -> Option<(Self, ReleaseAuthority)> {
        if artifacts.is_empty() {
            return None;
        }
        let mut map = BTreeMap::new();
        for a in artifacts {
            map.insert(a.target, a);
        }
        let clean_notes = notes.into().replace(['\r', '\n'], " ").trim().to_owned();
        let (secret, classical_pk) = derive_release_signing_keypair(master_seed);
        let (mut hybrid_kp, hybrid_commitment) = derive_hybrid_release_keypair(master_seed);
        let mut manifest = Self {
            version: version.into().trim().to_owned(),
            build_number,
            protocol_version: protocol_version.max(DEFAULT_PROTOCOL_VERSION),
            practice_network_run: practice_network_run.max(1),
            required_by_epoch,
            rollout_window_epochs,
            notes: clean_notes,
            artifacts: map,
            schnorr_sig: [0u8; 64],
            hybrid_commitment,
            hybrid_sig: Vec::new(),
            multisig_policy_root: None,
            multisig_sig: None,
        };
        let d_v1 = manifest.signing_digest();
        manifest.schnorr_sig = schnorr_sign(&secret, &classical_pk, d_v1.as_bytes());
        let d_hyb = manifest.hybrid_signing_digest();
        manifest.hybrid_sig = hybrid_kp
            .sign_publishing_key_bundle(d_hyb.as_bytes())?
            .to_bytes();
        Some((manifest, ReleaseAuthority::single_signer(master_seed)))
    }

    /// The message each member of a `k`-of-`n` release policy signs with
    /// `MultisigPolicy::sign_share`.
    pub fn authority_signing_digest(&self) -> Hash32 {
        self.signing_digest()
    }

    /// Attaches the combined signature of a `k`-of-`n` release policy. Returns `false` and
    /// changes nothing unless the manifest then verifies under `authority`.
    pub fn attach_authority_signature(
        &mut self,
        authority: &ReleaseAuthority,
        signature: &Signature,
    ) -> bool {
        if !authority.is_threshold() {
            return false;
        }
        let mut signed = self.clone();
        signed.multisig_policy_root = Some(authority.quantum_safe_key().merkle_root);
        signed.multisig_sig = Some(signature.to_bytes());
        if !signed.verify_signatures(authority) {
            return false;
        }
        *self = signed;
        true
    }

    /// Verifies the manifest under `authority`. All of these must hold:
    ///
    /// - the classical Schnorr signature is valid under the authority's classical key;
    /// - the embedded hybrid signature is valid for the key it names;
    /// - the quantum-safe signature is valid under the authority's pinned key: for a single
    ///   signer that is the embedded hybrid signature, so it must name the pinned commitment; for
    ///   a `k`-of-`n` policy it is the multisig signature, which must name the pinned policy.
    pub fn verify_signatures(&self, authority: &ReleaseAuthority) -> bool {
        if self.artifacts.is_empty()
            || self.version.is_empty()
            || self.hybrid_sig.len() != HYBRID_SIGNATURE_WITH_KEY_BYTES
        {
            return false;
        }
        if !authority.verify_classical(self.signing_digest().as_bytes(), &self.schnorr_sig) {
            return false;
        }
        let Some(hyb_sig) = Signature::from_bytes(&self.hybrid_sig) else {
            return false;
        };
        let hyb_pk = PublicKey {
            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: Hash32(self.hybrid_commitment),
        };
        if !hyb_pk.verify(self.hybrid_signing_digest().as_bytes(), &hyb_sig) {
            return false;
        }
        if authority.is_threshold() {
            let (Some(got_root), Some(ms_bytes)) = (&self.multisig_policy_root, &self.multisig_sig)
            else {
                return false;
            };
            ct_eq_slice(got_root.as_bytes(), authority.commitment())
                && authority
                    .verify_quantum_safe(self.authority_signing_digest().as_bytes(), ms_bytes)
        } else {
            ct_eq_slice(&self.hybrid_commitment, authority.commitment())
        }
    }

    /// Computes `(CanaryWave, unlock_epoch)` for `node_id` starting from `first_seen_epoch`.
    pub fn rollout_schedule_for_node(
        &self,
        node_id: &Address,
        first_seen_epoch: u64,
    ) -> (CanaryWave, u64) {
        let h = domain_hash(
            ROLLOUT_SLOT_DOMAIN,
            &[node_id.as_bytes(), &self.build_number.to_le_bytes()],
        );
        let slot_bps = u64::from_le_bytes(h.0[..8].try_into().unwrap()) % 10_000;
        let window = self.rollout_window_epochs;
        let (wave, raw_delay) = if window == 0 || slot_bps < 100 {
            (CanaryWave::CanaryOnePercent, 0)
        } else if slot_bps < 1_000 {
            (CanaryWave::EarlyNinePercent, (window / 4).max(1))
        } else {
            let early = (window / 4).max(1);
            let span = window.saturating_sub(early).max(1);
            let offset = ((slot_bps - 1_000) * span) / 9_000;
            (CanaryWave::MainRollingWave, early.saturating_add(offset))
        };
        let mut unlock = first_seen_epoch.saturating_add(raw_delay);
        if let Some(deadline) = self.required_by_epoch {
            unlock = unlock.min(deadline.saturating_sub(1));
        }
        (wave, unlock)
    }

    pub fn to_manifest_text(&self) -> String {
        let mut out = String::with_capacity(12_000);
        out.push_str(&format!("format={NODE_RELEASE_MANIFEST_FORMAT}\n"));
        out.push_str(&format!("version={}\n", self.version));
        out.push_str(&format!("build_number={}\n", self.build_number));
        out.push_str(&format!("protocol_version={}\n", self.protocol_version));
        out.push_str(&format!(
            "practice_network_run={}\n",
            self.practice_network_run
        ));
        if let Some(req) = self.required_by_epoch {
            out.push_str(&format!("required_by_epoch={req}\n"));
        }
        out.push_str(&format!(
            "rollout_window_epochs={}\n",
            self.rollout_window_epochs
        ));
        out.push_str(&format!("notes={}\n", self.notes));
        for (target, art) in &self.artifacts {
            let url = art.https_url.as_deref().unwrap_or("-");
            out.push_str(&format!(
                "artifact={}|{}|{}|{}|{}\n",
                target.as_str(),
                art.byte_len,
                hex_encode(&art.sha256),
                art.chunk_merkle_root.to_hex(),
                url
            ));
        }
        out.push_str(&format!("schnorr_sig={}\n", hex_encode(&self.schnorr_sig)));
        out.push_str(&format!(
            "hybrid_commitment={}\n",
            hex_encode(&self.hybrid_commitment)
        ));
        out.push_str(&format!("hybrid_sig={}\n", hex_encode(&self.hybrid_sig)));
        if let (Some(root), Some(ms)) = (&self.multisig_policy_root, &self.multisig_sig) {
            out.push_str(&format!("multisig_policy_root={}\n", root.to_hex()));
            out.push_str(&format!("multisig_sig={}\n", hex_encode(ms)));
        }
        out
    }

    /// Parses a manifest. Each field may appear once; blank lines, `#` comments and fields
    /// this release doesn't know are skipped. None of that text is trusted: the signatures
    /// are over the parsed values ([`Self::signing_digest`]), so what a line says counts only
    /// if [`Self::verify_signatures`] then accepts the result, and a skipped line counts for
    /// nothing.
    pub fn from_manifest_text(text: &str) -> Option<Self> {
        if text.len() > MAX_NODE_RELEASE_MANIFEST_BYTES {
            return None;
        }
        let mut format_ok = false;
        let mut version = None;
        let mut build_number = None;
        let mut protocol_version = DEFAULT_PROTOCOL_VERSION;
        let mut practice_network_run = 1u32;
        let mut required_by_epoch = None;
        let mut rollout_window_epochs = 0u64;
        let mut notes = String::new();
        let mut artifacts = BTreeMap::new();
        let mut schnorr_sig = None;
        let mut hybrid_commitment = None;
        let mut hybrid_sig = None;
        let mut multisig_policy_root = None;
        let mut multisig_sig = None;

        let mut seen = std::collections::BTreeSet::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let (k, v) = trimmed.split_once('=')?;
            let key = k.trim();
            let val = v.trim();
            // Every field but `artifact` appears at most once (and an artifact once per
            // target, below), so a manifest never has two values for one field to choose from.
            if key != "artifact" && !seen.insert(key) {
                return None;
            }
            match key {
                "format" => {
                    if val != NODE_RELEASE_MANIFEST_FORMAT {
                        return None;
                    }
                    format_ok = true;
                }
                "version" => version = Some(val.to_owned()),
                "build_number" => build_number = Some(val.parse::<u64>().ok()?),
                "protocol_version" => protocol_version = val.parse::<u16>().ok()?.max(1),
                "practice_network_run" => practice_network_run = val.parse::<u32>().ok()?.max(1),
                "required_by_epoch" => required_by_epoch = Some(val.parse::<u64>().ok()?),
                "rollout_window_epochs" => rollout_window_epochs = val.parse::<u64>().ok()?,
                "notes" => notes = val.to_owned(),
                "artifact" => {
                    let parts: Vec<&str> = val.splitn(5, '|').collect();
                    if parts.len() != 5 {
                        return None;
                    }
                    let target = PlatformTarget::parse(parts[0])?;
                    let byte_len = parts[1].parse::<u64>().ok()?;
                    if byte_len == 0 || byte_len > MAX_NODE_RELEASE_BINARY_BYTES as u64 {
                        return None;
                    }
                    let sha256 = decode_hex_32(parts[2])?;
                    let chunk_merkle_root = Hash32(decode_hex_32(parts[3])?);
                    let https_url = if parts[4].trim().is_empty() || parts[4].trim() == "-" {
                        None
                    } else {
                        let u = parts[4].trim();
                        // Nodes fetch the fallback over HTTPS only.
                        if !u.starts_with("https://") {
                            return None;
                        }
                        Some(u.to_owned())
                    };
                    if artifacts
                        .insert(
                            target,
                            NodeBinaryArtifact {
                                target,
                                byte_len,
                                sha256,
                                chunk_merkle_root,
                                https_url,
                            },
                        )
                        .is_some()
                    {
                        return None;
                    }
                }
                "schnorr_sig" => schnorr_sig = Some(decode_hex_64(val)?),
                "hybrid_commitment" => hybrid_commitment = Some(decode_hex_32(val)?),
                "hybrid_sig" => {
                    let raw = hex_decode(val)?;
                    if raw.len() != HYBRID_SIGNATURE_WITH_KEY_BYTES {
                        return None;
                    }
                    hybrid_sig = Some(raw);
                }
                "multisig_policy_root" => multisig_policy_root = Some(Hash32(decode_hex_32(val)?)),
                "multisig_sig" => {
                    let raw = hex_decode(val)?;
                    if raw.is_empty() || raw.len() > xcr_crypto::MAX_MULTISIG_SIGNATURE_BYTES {
                        return None;
                    }
                    multisig_sig = Some(raw);
                }
                _ => {}
            }
        }
        if !format_ok || artifacts.is_empty() {
            return None;
        }
        Some(Self {
            version: version.filter(|s| !s.is_empty())?,
            build_number: build_number?,
            protocol_version,
            practice_network_run,
            required_by_epoch,
            rollout_window_epochs,
            notes,
            artifacts,
            schnorr_sig: schnorr_sig?,
            hybrid_commitment: hybrid_commitment?,
            hybrid_sig: hybrid_sig?,
            multisig_policy_root,
            multisig_sig,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_merkle_tree_proves_every_32kib_chunk_and_rejects_bit_flips() {
        // 100 KiB synthetic binary -> 4 chunks (32 KiB, 32 KiB, 32 KiB, 4 KiB).
        let mut fake_bin = vec![0u8; 100 * 1024];
        for (i, b) in fake_bin.iter_mut().enumerate() {
            *b = (i.wrapping_mul(31) ^ (i >> 7)) as u8;
        }
        let tree = BinaryChunkTree::build(&fake_bin).unwrap();
        assert_eq!(tree.total_chunks(), 4);

        for idx in 0..4u32 {
            let start = idx as usize * NODE_RELEASE_CHUNK_BYTES;
            let end = ((idx as usize + 1) * NODE_RELEASE_CHUNK_BYTES).min(fake_bin.len());
            let slice = &fake_bin[start..end];
            let proof = tree.prove(idx).unwrap();
            assert!(verify_binary_chunk(
                idx,
                tree.total_chunks(),
                slice,
                &proof,
                &tree.root()
            ));

            // Flip 1 bit -> rejected in microseconds!
            let mut bad = slice.to_vec();
            bad[0] ^= 1;
            assert!(!verify_binary_chunk(
                idx,
                tree.total_chunks(),
                &bad,
                &proof,
                &tree.root()
            ));
        }
    }

    /// A manifest gives each field once. A second value for any field, signed or not, is
    /// refused outright, and lines that aren't fields change nothing.
    #[test]
    fn a_manifest_with_a_field_twice_is_refused() {
        let art =
            NodeBinaryArtifact::from_binary(PlatformTarget::LinuxX86_64, &[0xAA; 5_000], None)
                .unwrap();
        let (manifest, authority) = NodeReleaseManifest::sign(
            &[0x5B; 32],
            "0.5.300.cafebabe",
            300,
            1,
            5,
            None,
            60,
            "notes",
            vec![art],
        )
        .unwrap();
        let text = manifest.to_manifest_text();

        for (key, _) in text.lines().filter_map(|line| line.split_once('=')) {
            let again = match key {
                "artifact" => text
                    .lines()
                    .find(|l| l.starts_with("artifact="))
                    .unwrap()
                    .to_owned(),
                "build_number" => "build_number=299".to_owned(),
                "format" => format!("format={NODE_RELEASE_MANIFEST_FORMAT}"),
                other => text
                    .lines()
                    .find(|l| l.starts_with(&format!("{other}=")))
                    .unwrap()
                    .to_owned(),
            };
            for doubled in [format!("{again}\n{text}"), format!("{text}{again}\n")] {
                assert!(
                    NodeReleaseManifest::from_manifest_text(&doubled).is_none(),
                    "a second `{key}` line was accepted"
                );
            }
        }
        // An optional field the signer left out can't be given twice either.
        assert!(!text.contains("required_by_epoch="));
        assert!(
            NodeReleaseManifest::from_manifest_text(&format!(
                "{text}required_by_epoch=7\nrequired_by_epoch=8\n"
            ))
            .is_none()
        );

        // Comments, blank lines and fields this release doesn't know are skipped, and the
        // result is the signed manifest, value for value.
        let padded = format!("# a comment\n\n{text}future_field=1\n");
        let parsed = NodeReleaseManifest::from_manifest_text(&padded).unwrap();
        assert_eq!(parsed, manifest);
        assert!(parsed.verify_signatures(&authority));
        assert_eq!(parsed.to_manifest_text(), text);
    }

    /// Flips one bit in the Schnorr half (`schnorr = true`) or the ML-DSA-65 half of an encoded
    /// single-signer hybrid signature (`[scheme][Schnorr 64][ML-DSA-65 3,309][flag][bundle]`).
    fn break_half(sig: &mut [u8], schnorr: bool) {
        sig[if schnorr { 1 + 33 } else { 1 + 64 + 7 }] ^= 1;
    }

    /// A node release needs the classical signature AND both halves of the hybrid one: a valid
    /// classical signature with a broken ML-DSA-65 or Schnorr half is refused, and so is a
    /// valid hybrid signature with a broken classical one.
    #[test]
    fn a_node_release_needs_the_classical_signature_and_both_hybrid_halves() {
        let bin = vec![0xCC; 40_000];
        let art = NodeBinaryArtifact::from_binary(PlatformTarget::LinuxX86_64, &bin, None).unwrap();
        let (manifest, authority) = NodeReleaseManifest::sign(
            &[0x6B; 32],
            "0.4.201.abc",
            201,
            2,
            3,
            None,
            60,
            "both halves",
            vec![art],
        )
        .unwrap();
        assert!(manifest.verify_signatures(&authority));
        for schnorr in [true, false] {
            let mut m = manifest.clone();
            break_half(&mut m.hybrid_sig, schnorr);
            assert!(
                !m.verify_signatures(&authority),
                "hybrid schnorr broken: {schnorr}"
            );
        }
        let mut m = manifest.clone();
        m.schnorr_sig[33] ^= 1;
        assert!(!m.verify_signatures(&authority), "classical broken");
    }

    #[test]
    fn manifest_round_trips_verifies_pq_hybrid_sig_and_staggers_100k_canary_waves() {
        let seed = [0x5A; 32];
        let linux_bin = vec![0xAA; 70_000];
        let win_bin = vec![0xBB; 85_000];
        let art_linux =
            NodeBinaryArtifact::from_binary(PlatformTarget::LinuxX86_64, &linux_bin, None).unwrap();
        let art_win = NodeBinaryArtifact::from_binary(
            PlatformTarget::WindowsX86_64,
            &win_bin,
            Some(
                "https://github.com/xcr-org/xcr-credits/releases/download/v0.4.1/xcr-node-win.exe"
                    .to_owned(),
            ),
        )
        .unwrap();

        let (manifest, authority) = NodeReleaseManifest::sign(
            &seed,
            "0.4.200.cafebabe",
            200,
            2,
            3,
            Some(500),
            60,
            "Phase B compute signalling & P2P swarm updater",
            vec![art_linux, art_win],
        )
        .unwrap();

        let text = manifest.to_manifest_text();
        let parsed = NodeReleaseManifest::from_manifest_text(&text).unwrap();
        assert_eq!(parsed, manifest);
        assert!(parsed.verify_signatures(&authority));
        assert!(parsed.artifacts[&PlatformTarget::LinuxX86_64].verify_complete_binary(&linux_bin));
        assert!(!parsed.artifacts[&PlatformTarget::LinuxX86_64].verify_complete_binary(&win_bin));

        // Wrong classical or hybrid key is rejected:
        let other = ReleaseAuthority::single_signer(&[0x99; 32]);
        assert!(!parsed.verify_signatures(&other));
        assert!(
            !parsed.verify_signatures(
                &ReleaseAuthority::new(*other.classical_pubkey(), *authority.quantum_safe_key())
                    .unwrap()
            )
        );
        assert!(
            !parsed.verify_signatures(
                &ReleaseAuthority::new(*authority.classical_pubkey(), *other.quantum_safe_key())
                    .unwrap()
            )
        );

        // Someone who holds the classical key but not the quantum-safe one re-signs the manifest
        // with a hybrid key of their own. Both embedded signatures are valid, and it is refused.
        let (secret, classical_pk) = derive_release_signing_keypair(&seed);
        let (mut rogue_kp, rogue_commitment) = derive_hybrid_release_keypair(&[0x99; 32]);
        let mut forged = parsed.clone();
        forged.notes = "malicious".to_owned();
        forged.hybrid_commitment = rogue_commitment;
        forged.schnorr_sig =
            schnorr_sign(&secret, &classical_pk, forged.signing_digest().as_bytes());
        forged.hybrid_sig = rogue_kp
            .sign_publishing_key_bundle(forged.hybrid_signing_digest().as_bytes())
            .unwrap()
            .to_bytes();
        assert!(!forged.verify_signatures(&authority));
        assert!(forged.verify_signatures(
            &ReleaseAuthority::new(classical_pk, rogue_kp.public_key()).unwrap()
        ));

        // Simulate 2,000 distinct node IDs and check Canary (~1%), Early (~9%), Main (~90%) distribution:
        let mut canary = 0usize;
        let mut early = 0usize;
        let mut main_wave = 0usize;
        for i in 0..2_000u32 {
            let addr = Address(domain_hash("TEST.NODE", &[&i.to_le_bytes()]).0);
            let (wave, unlock) = parsed.rollout_schedule_for_node(&addr, 100);
            assert!((100..=160).contains(&unlock));
            match wave {
                CanaryWave::CanaryOnePercent => canary += 1,
                CanaryWave::EarlyNinePercent => early += 1,
                CanaryWave::MainRollingWave => main_wave += 1,
            }
        }
        assert!((5..=45).contains(&canary), "canary={canary}");
        assert!((120..=260).contains(&early), "early={early}");
        assert!(main_wave > 1_650, "main_wave={main_wave}");

        // Founder-key sunset (#3): a single founder key works before the sunset epoch and is
        // refused from it on. Compute signals count for nothing while the keys still hold.
        let keys = ReleaseAuthorityPhase::Keyholders;
        assert!(verify_release_authority_at_epoch(
            100, &parsed, &authority, keys, None
        ));
        assert!(!verify_release_authority_at_epoch(
            FOUNDER_RELEASE_KEY_SUNSET_EPOCHS,
            &parsed,
            &authority,
            keys,
            None,
        ));

        let src_root = Hash32::from_bytes([0x71; 32]);
        let tc_digest = Hash32::from_bytes([0x72; 32]);
        let mut v1 =
            xcr_crypto::Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x31; 32]);
        let mut v2 =
            xcr_crypto::Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x32; 32]);
        let eligible = BTreeMap::from([(v1.address(), 600u64), (v2.address(), 300u64)]);
        let attested = ComputeAttestedRelease {
            manifest: parsed.clone(),
            source_tree_root: src_root,
            toolchain_digest: tc_digest,
            attestations: vec![
                ComputeAttestedRelease::sign_attestation(&mut v1, &parsed, &src_root, &tc_digest)
                    .unwrap(),
                ComputeAttestedRelease::sign_attestation(&mut v2, &parsed, &src_root, &tc_digest)
                    .unwrap(),
            ],
        };
        let network = ReleaseAuthorityPhase::Network {
            keys_retired_at_epoch: 1_000,
        };
        // Compute signals don't stand in for an expired founder key, in either phase.
        assert!(!verify_release_authority_at_epoch(
            FOUNDER_RELEASE_KEY_SUNSET_EPOCHS,
            &parsed,
            &authority,
            keys,
            Some((&attested, &eligible, 1_000)),
        ));
        assert!(!verify_release_authority_at_epoch(
            FOUNDER_RELEASE_KEY_SUNSET_EPOCHS + 100_000_000,
            &parsed,
            &authority,
            network,
            Some((&attested, &eligible, 1_000)),
        ));
        // The keys still have to allow the update to be sent. 900 / 1,000 = 90% of compute
        // with no key signature is not enough, and with the signature it is.
        assert!(!verify_release_authority_at_epoch(
            2_000, &parsed, &authority, network, None
        ));
        assert!(verify_release_authority_at_epoch(
            2_000,
            &parsed,
            &authority,
            network,
            Some((&attested, &eligible, 1_000)),
        ));
        // 600 / 1,000 = 60% is not enough.
        let short = ComputeAttestedRelease {
            attestations: attested.attestations[..1].to_vec(),
            ..attested.clone()
        };
        assert!(!verify_release_authority_at_epoch(
            2_000,
            &parsed,
            &authority,
            network,
            Some((&short, &eligible, 1_000)),
        ));
    }

    #[test]
    fn a_threshold_node_release_needs_k_members_and_outlives_the_founder_sunset() {
        use xcr_crypto::{Keypair, MultisigPolicy};
        let member =
            |seed: u8| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [seed; 32]);
        let (mut a, mut b, c) = (member(1), member(2), member(3));
        let policy =
            MultisigPolicy::new(2, vec![a.public_key(), b.public_key(), c.public_key()]).unwrap();

        let seed = [0x5A; 32];
        let bin = vec![0xAA; 70_000];
        let art = NodeBinaryArtifact::from_binary(PlatformTarget::LinuxX86_64, &bin, None).unwrap();
        let (manifest, single) =
            NodeReleaseManifest::sign(&seed, "0.6.0.1234567", 300, 2, 1, None, 60, "", vec![art])
                .unwrap();
        let authority = ReleaseAuthority::threshold(*single.classical_pubkey(), &policy).unwrap();

        // The classical signer's own hybrid signature is not the policy's.
        assert!(manifest.verify_signatures(&single));
        assert!(!manifest.verify_signatures(&authority));

        let digest = manifest.authority_signing_digest();
        let share_a = policy.sign_share(&mut a, digest.as_bytes()).unwrap();
        let share_b = policy.sign_share(&mut b, digest.as_bytes()).unwrap();
        let mut one = manifest.clone();
        assert!(!one.attach_authority_signature(&authority, &share_a.1));
        assert_eq!(one, manifest);

        let combined = policy
            .combine(&[share_a, share_b], digest.as_bytes())
            .unwrap();
        let mut signed = manifest.clone();
        assert!(signed.attach_authority_signature(&authority, &combined));
        let parsed = NodeReleaseManifest::from_manifest_text(&signed.to_manifest_text()).unwrap();
        assert_eq!(parsed, signed);
        assert!(parsed.verify_signatures(&authority));
        assert!(verify_release_authority_at_epoch(
            FOUNDER_RELEASE_KEY_SUNSET_EPOCHS,
            &parsed,
            &authority,
            ReleaseAuthorityPhase::Keyholders,
            None,
        ));

        // The policy signature is bound to the manifest body.
        let mut changed = parsed.clone();
        changed.rollout_window_epochs = 0;
        assert!(!changed.verify_signatures(&authority));

        // Stripping the multisig lines leaves a manifest the single signer alone produced.
        let mut stripped = parsed;
        stripped.multisig_policy_root = None;
        stripped.multisig_sig = None;
        assert!(!stripped.verify_signatures(&authority));
    }
}
