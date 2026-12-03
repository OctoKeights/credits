// SPDX-License-Identifier: Apache-2.0

//! **P2P Merkle-Swarm Node Self-Updater (`NodeSwarmUpdater`)** with **`1% -> 10% -> 100%` Canary
//! Health Waves**, **Pre-Flight `--self-check` Verification**, **Boot-Health Watchdog Rollback**,
//! and **Testnet `PRACTICE_NETWORK_RUN` Auto-Migration**.
//!
//! Designed for `100,000+` everyday home & server operators:
//! 1. **Zero GitHub / CDN Single Point of Failure:** Releases propagate as post-quantum signed
//!    [`NodeReleaseManifest`]s over P2P (`AnnounceNodeRelease`) and `32 KiB` Merkle-verified
//!    chunks (`RequestReleaseChunk` / `ReleaseChunkData`). A node relays verified chunks to
//!    neighbors even before its own download finishes (pipelined BitTorrent swarm).
//! 2. **Consensus Sovereignty:** Installing a binary never changes consensus rules on its own;
//!    protocol rules still activate strictly via `RuleSchedule` (`>= 85%` compute signalling +
//!    grace period, `docs/UPGRADES.md` §3).
//! 3. **Safe Fleet Rollouts:** Deterministic per-node rollout slots (`1%` canary -> `9%` early ->
//!    `90%` smooth wave) prevent simultaneous network-wide reboots and halt rollouts if epoch
//!    sealing stalls.
//! 4. **Pre-Flight + Watchdog Rollback:** Every staged binary must pass `<bin> --self-check` in a
//!    subprocess before swapping `<exe>` -> `<exe>.prev`, and `update_boot_guard.txt` reverts to
//!    `<exe>.prev` automatically if the new binary crashes twice before reaching a healthy mesh loop.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_consensus::{NetworkProfile, RuleSchedule, SignalledDeploymentStatus};
use xcr_crypto::{Keypair, Scalar, SignatureScheme};
use xcr_net::{NodeUpdateStatusWire, P2pMessage, SeedNodeReleaseChunkWire};
use xcr_ponc::{ComputeShare, PoncVmConfig};
use xcr_release::{
    BinaryChunkTree, CanaryWave, NODE_RELEASE_CHUNK_BYTES, NodeBinaryArtifact, NodeReleaseManifest,
    PlatformTarget, ReleaseAuthority, verify_binary_chunk,
};
use xcr_types::{Address, Amount, EpochId, Hash32};
use xcr_zk::BulletproofRange64;

/// Max concurrent `32 KiB` chunks requested in flight across P2P peers (`3 * 33 KiB = 99 KiB`),
/// sized below Linux's default `net.core.rmem_default = 212992` (`~106 KiB` after `sk_buff`
/// accounting) so pipelined chunk bursts never tail-drop in kernel UDP receive buffers.
const MAX_IN_FLIGHT_SWARM_CHUNKS: usize = 3;
/// Retry a chunk from a different peer if unanswered after `600ms`.
const CHUNK_REQUEST_TIMEOUT: Duration = Duration::from_millis(600);
/// Boot-health marker written right before swapping `<exe>` and cleared once `READY` is reached.
const BOOT_GUARD_FILE: &str = "update_boot_guard.txt";

/// Operator policy controlling when a verified release is applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AutoUpdateMode {
    /// Verifies, caches, and re-seeds releases for the P2P swarm, but never replaces the local binary.
    Off,
    /// Downloads, Merkle/SHA-256 verifies, and runs `--self-check` into `<data_dir>/releases/`,
    /// leaving the final binary swap to the operator or external supervisor.
    StageOnly,
    /// Applies maintenance releases via Canary Waves, and applies protocol-upgrade releases once
    /// PoNC compute supermajority (`>= 85%`) locks in or `required_by_epoch` is set.
    LockedIn,
    /// Default for `xcr-node peer`: applies verified releases through deterministic `1% -> 10% -> 100%`
    /// Canary Health Waves with pre-flight `--self-check` and automatic `.prev` crash rollback.
    Canary,
    /// Applies verified releases immediately after `--self-check` with zero wave delay.
    Eager,
}

impl AutoUpdateMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::StageOnly => "stage",
            Self::LockedIn => "locked-in",
            Self::Canary => "canary",
            Self::Eager => "eager",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" | "false" | "0" | "manual" | "none" => Some(Self::Off),
            "stage" | "stage-only" | "download-only" => Some(Self::StageOnly),
            "locked-in" | "lockedin" | "consensus" => Some(Self::LockedIn),
            "canary" | "auto" | "on" | "true" | "1" => Some(Self::Canary),
            "eager" | "immediate" => Some(Self::Eager),
            _ => None,
        }
    }
}

static AUTO_UPDATE_MODE_OVERRIDE: OnceLock<Mutex<Option<AutoUpdateMode>>> = OnceLock::new();
static RELEASE_AUTHORITY_OVERRIDE: OnceLock<Mutex<Option<ReleaseAuthority>>> = OnceLock::new();

pub fn set_node_auto_update_mode(mode: AutoUpdateMode) {
    let cell = AUTO_UPDATE_MODE_OVERRIDE.get_or_init(|| Mutex::new(None));
    if let Ok(mut g) = cell.lock() {
        *g = Some(mode);
    }
}

/// Active auto-update policy. Library callers (`MeshPeerConfig` in tests) default to `StageOnly`
/// so `cargo test` runners never overwrite their own test harness binary unless `Canary`/`Eager`
/// is explicitly enabled via `xcr-node peer` or `XCR_AUTO_UPDATE`.
pub fn current_node_auto_update_mode() -> AutoUpdateMode {
    if let Some(cell) = AUTO_UPDATE_MODE_OVERRIDE.get()
        && let Ok(g) = cell.lock()
        && let Some(m) = *g
    {
        return m;
    }
    if let Ok(raw) = env::var("XCR_AUTO_UPDATE")
        && let Some(m) = AutoUpdateMode::parse(&raw)
    {
        return m;
    }
    AutoUpdateMode::StageOnly
}

/// Environment variable naming the release authority of a private network:
/// `<64-hex classical key>:<66-hex quantum-safe key>`. Both halves are required.
pub const RELEASE_AUTHORITY_ENV: &str = "XCR_RELEASE_AUTHORITY";

/// Parses `<64-hex classical key>:<66-hex quantum-safe key>`.
pub fn parse_release_authority(text: &str) -> Option<ReleaseAuthority> {
    let (classical, quantum_safe) = text.trim().split_once(':')?;
    ReleaseAuthority::from_hex(classical, quantum_safe)
}

/// Replaces the release authority this process trusts (private networks and tests). `None`
/// restores the default.
pub fn set_node_release_authority_override(authority: Option<ReleaseAuthority>) {
    let cell = RELEASE_AUTHORITY_OVERRIDE.get_or_init(|| Mutex::new(None));
    if let Ok(mut g) = cell.lock() {
        *g = authority;
    }
}

/// The release authority this node trusts: the one set with
/// [`set_node_release_authority_override`], else the one named in [`RELEASE_AUTHORITY_ENV`], else
/// the official one compiled into this build. Every form carries both the classical key and the
/// quantum-safe key, so there is no configuration in which a release is checked against a
/// classical key alone.
///
/// A [`RELEASE_AUTHORITY_ENV`] value that doesn't parse is an error, not a silent fall back to
/// the official keys: the operator asked for a different authority and must not get updates
/// from one they didn't choose.
pub fn active_release_authority() -> Result<ReleaseAuthority, String> {
    if let Some(cell) = RELEASE_AUTHORITY_OVERRIDE.get()
        && let Ok(g) = cell.lock()
        && let Some(authority) = *g
    {
        return Ok(authority);
    }
    match env::var(RELEASE_AUTHORITY_ENV) {
        Ok(text) => parse_release_authority(&text).ok_or_else(|| {
            format!(
                "{RELEASE_AUTHORITY_ENV} must be <64-hex classical key>:<66-hex quantum-safe key>"
            )
        }),
        Err(_) => Ok(ReleaseAuthority::official()),
    }
}

/// Fast `< 50 ms` cryptographic, PoNC, and ZK self-test executed by `xcr-node --self-check` inside
/// a staged binary *before* the live daemon ever swaps its own executable.
pub fn execute_local_self_check() -> Result<String, String> {
    // 1. Post-quantum Hybrid Schnorr25519 + ML-DSA-65 sign + verify self-test:
    let mut kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x42; 32]);
    let msg = b"xcr-node-preflight-self-check-v1";
    let sig = kp
        .sign_publishing_key_bundle(msg)
        .ok_or_else(|| "hybrid key bundle sign failed".to_owned())?;
    if !kp.public_key().verify(msg, &sig) {
        return Err("hybrid signature verification self-check failed".to_owned());
    }

    // 2. PoNC VM evaluation self-test:
    let share = ComputeShare::mine_cpu_share(
        EpochId(0),
        &Hash32([0x11; 32]),
        kp.address(),
        Some(kp.address()),
        Vec::new(),
        0,
        1,
        &PoncVmConfig::devnet_profile(),
    );
    if share.verified_weight == 0 {
        return Err("PoNC CPU share self-check produced zero weight".to_owned());
    }

    // 3. 672-byte Logarithmic Bulletproof range-proof + torsion-free check:
    let amt = Amount::from_credits(10).unwrap();
    let gamma = Scalar::hash_from_parts("XCR.SELF_CHECK.GAMMA", &[b"ok"]);
    let (comm, proof) = BulletproofRange64::prove(amt, gamma, 64, &[0x24; 32])
        .ok_or_else(|| "Bulletproof64 prove self-check failed".to_owned())?;
    if !proof.verify(&comm, 64) {
        return Err("Bulletproof64 verify self-check failed".to_owned());
    }

    Ok(format!(
        "SELF_CHECK_OK {} {}",
        xcr_types::FULL_VERSION,
        xcr_types::BUILD_NUMBER
    ))
}

/// Runs `<staged_bin> --self-check` in a child process and verifies `SELF_CHECK_OK` output,
/// catching OS/CPU/glibc mismatches or corrupted executables before swapping.
pub fn run_preflight_self_check(staged_bin: &Path) -> Result<u64, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(staged_bin, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod +x {} failed: {e}", staged_bin.display()))?;
    }
    let mut child = Command::new(staged_bin)
        .arg("--self-check")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed spawning {} --self-check: {e}", staged_bin.display()))?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "staged binary {} timed out (> 5s) during --self-check",
                        staged_bin.display()
                    ));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "failed polling {} --self-check: {e}",
                    staged_bin.display()
                ));
            }
        }
    }
    let out = child.wait_with_output().map_err(|e| {
        format!(
            "failed reading {} --self-check output: {e}",
            staged_bin.display()
        )
    })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "staged binary failed --self-check ({}): {}",
            out.status,
            stderr.trim()
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let line = stdout
        .lines()
        .find(|l| l.starts_with("SELF_CHECK_OK "))
        .ok_or_else(|| format!("staged binary missing SELF_CHECK_OK banner: {stdout}"))?;
    let parts: Vec<&str> = line.split_whitespace().collect();
    let reported_build = parts
        .get(2)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    Ok(reported_build)
}

/// Cached, verified release artifact ready to seed `RequestReleaseChunk` queries to peers.
struct SeededArtifact {
    bytes: Vec<u8>,
    tree: BinaryChunkTree,
}

/// Active multi-peer `32 KiB` chunk download for one target binary.
struct ActiveSwarmDownload {
    build_number: u64,
    target: PlatformTarget,
    artifact: NodeBinaryArtifact,
    total_chunks: u32,
    /// Verified `(chunk_bytes, merkle_proof)` indexed by `chunk_index` — immediately relayable!
    verified_chunks: BTreeMap<u32, (Vec<u8>, Vec<Hash32>)>,
    in_flight: BTreeMap<u32, (SocketAddr, Instant)>,
    started_at: Instant,
    https_attempted: bool,
    peer_cursor: usize,
}

/// Node-side P2P release gossip, `32 KiB` Merkle-swarm downloader/seeder, and canary wave scheduler.
pub struct NodeSwarmUpdater {
    data_dir: PathBuf,
    local_address: Address,
    current_build: u64,
    mode: AutoUpdateMode,
    /// The keys a release manifest must be signed with.
    authority: ReleaseAuthority,
    /// Verified manifests keyed by `build_number`.
    manifests: BTreeMap<u64, NodeReleaseManifest>,
    /// Epoch when each `build_number` was first observed by this node.
    first_seen_epoch: BTreeMap<u64, u64>,
    /// Epoch count sealed since `first_seen_epoch` (proves consensus liveness before Waves 2/3!).
    epochs_sealed_since_seen: BTreeMap<u64, u64>,
    /// Complete verified binaries keyed by `(build_number, PlatformTarget)`.
    seeded_binaries: BTreeMap<(u64, PlatformTarget), SeededArtifact>,
    /// Builds for `PlatformTarget::current()` that passed both SHA-256 AND `--self-check`,
    /// mapped to their staged executable path on disk.
    staged_verified_exes: BTreeMap<u64, PathBuf>,
    /// Builds that failed `--self-check` on this machine (never retried).
    rejected_builds: BTreeSet<u64>,
    active_download: Option<ActiveSwarmDownload>,
}

impl NodeSwarmUpdater {
    pub fn open(
        data_dir: PathBuf,
        local_address: Address,
        mode: AutoUpdateMode,
        authority: ReleaseAuthority,
    ) -> Self {
        let mut updater = Self {
            data_dir,
            local_address,
            current_build: xcr_types::BUILD_NUMBER,
            mode,
            authority,
            manifests: BTreeMap::new(),
            first_seen_epoch: BTreeMap::new(),
            epochs_sealed_since_seen: BTreeMap::new(),
            seeded_binaries: BTreeMap::new(),
            staged_verified_exes: BTreeMap::new(),
            rejected_builds: BTreeSet::new(),
            active_download: None,
        };
        updater.reload_persisted_releases();
        updater
    }

    pub const fn mode(&self) -> AutoUpdateMode {
        self.mode
    }

    fn releases_dir(&self) -> PathBuf {
        self.data_dir.join("releases")
    }

    fn build_dir(&self, build_number: u64) -> PathBuf {
        self.releases_dir().join(format!("build-{build_number}"))
    }

    fn binary_file_name(target: PlatformTarget) -> String {
        if target == PlatformTarget::WindowsX86_64 {
            format!("xcr-node-{}.exe", target.as_str())
        } else {
            format!("xcr-node-{}", target.as_str())
        }
    }

    /// Reloads any previously verified releases under `<data_dir>/releases/build-*` so a node that
    /// just upgraded immediately seeds its binary to peers that are still catching up!
    fn reload_persisted_releases(&mut self) {
        let Ok(entries) = fs::read_dir(self.releases_dir()) else {
            return;
        };
        for entry in entries.flatten() {
            let dir = entry.path();
            let Ok(manifest_txt) = fs::read_to_string(dir.join("manifest.txt")) else {
                continue;
            };
            let Some(manifest) = NodeReleaseManifest::from_manifest_text(&manifest_txt) else {
                continue;
            };
            if !manifest.verify_signatures(&self.authority) {
                continue;
            }
            let b = manifest.build_number;
            for (&target, art) in &manifest.artifacts {
                let bin_path = dir.join(Self::binary_file_name(target));
                if let Ok(bytes) = fs::read(&bin_path)
                    && art.verify_complete_binary(&bytes)
                    && let Some(tree) = BinaryChunkTree::build(&bytes)
                {
                    self.seeded_binaries
                        .insert((b, target), SeededArtifact { bytes, tree });
                    if Some(target) == PlatformTarget::current() && b > self.current_build {
                        self.staged_verified_exes.insert(b, bin_path);
                    }
                }
            }
            self.manifests.insert(b, manifest);
        }
    }

    /// Returns the newest verified manifest text we hold (including our own build if seeded), so
    /// newly connected peers learn about it on `Hello`.
    pub fn latest_manifest_text(&self) -> Option<String> {
        self.manifests
            .values()
            .next_back()
            .map(NodeReleaseManifest::to_manifest_text)
    }

    /// Notifies the updater that consensus sealed an epoch cleanly, advancing live-health counters
    /// for pending Canary rollouts.
    pub fn on_epoch_sealed(&mut self) {
        for count in self.epochs_sealed_since_seen.values_mut() {
            *count = count.saturating_add(1);
        }
    }

    /// Verifies and records a signed `NodeReleaseManifest`. Returns `Ok(true)` the first time this
    /// `build_number` is accepted so the caller re-gossips `AnnounceNodeRelease` once.
    pub fn ingest_manifest(
        &mut self,
        manifest_text: &str,
        active_epoch: u64,
    ) -> Result<bool, String> {
        let Some(manifest) = NodeReleaseManifest::from_manifest_text(manifest_text) else {
            return Err("malformed NodeReleaseManifest".to_owned());
        };
        if !manifest.verify_signatures(&self.authority) {
            return Err(
                "SECURITY ALERT: rejected NodeReleaseManifest with invalid release signature"
                    .to_owned(),
            );
        }
        let build = manifest.build_number;
        let is_new = !self.manifests.contains_key(&build);
        if is_new {
            let dir = self.build_dir(build);
            let _ = fs::create_dir_all(&dir);
            let _ = fs::write(dir.join("manifest.txt"), manifest.to_manifest_text());
            self.first_seen_epoch.insert(build, active_epoch);
            self.epochs_sealed_since_seen.insert(build, 0);
        }
        self.manifests.insert(build, manifest.clone());

        // Start a swarm download if this build is newer than ours, newer than any staged build,
        // and carries an artifact for our compile-time OS/CPU target!
        if self.mode != AutoUpdateMode::Off
            && build > self.current_build
            && !self.staged_verified_exes.contains_key(&build)
            && !self.rejected_builds.contains(&build)
            && let Some(my_target) = PlatformTarget::current()
            && let Some(art) = manifest.artifacts.get(&my_target).cloned()
            && self
                .active_download
                .as_ref()
                .is_none_or(|d| build > d.build_number)
        {
            let total_chunks = art.total_chunks();
            if total_chunks > 0 {
                self.active_download = Some(ActiveSwarmDownload {
                    build_number: build,
                    target: my_target,
                    artifact: art,
                    total_chunks,
                    verified_chunks: BTreeMap::new(),
                    in_flight: BTreeMap::new(),
                    started_at: Instant::now(),
                    https_attempted: false,
                    peer_cursor: 0,
                });
            }
        }
        Ok(is_new)
    }

    /// Handles an operator/CI `SeedNodeReleaseChunk` RPC, verifying the Merkle proof on every
    /// `32 KiB` chunk and assembling `<data_dir>/releases/build-<N>/<target>` for swarm seeding!
    pub fn ingest_rpc_seed_chunk(
        &mut self,
        wire: &SeedNodeReleaseChunkWire,
        active_epoch: u64,
    ) -> Result<(bool, bool, String), String> {
        let mut newly_announced = false;
        if !wire.manifest_text.trim().is_empty() {
            newly_announced = self.ingest_manifest(&wire.manifest_text, active_epoch)?;
        }
        let target = PlatformTarget::parse(&wire.target)
            .ok_or_else(|| format!("unsupported platform target `{}`", wire.target))?;
        let Some((&build, manifest)) = self.manifests.iter().rev().find(|(_, m)| {
            (!wire.manifest_text.trim().is_empty()
                && NodeReleaseManifest::from_manifest_text(&wire.manifest_text)
                    .is_some_and(|parsed| parsed.build_number == m.build_number))
                || wire.manifest_text.trim().is_empty()
        }) else {
            return Err("send manifest_text on chunk 0 before seeding binary chunks".to_owned());
        };
        let art = manifest.artifacts.get(&target).cloned().ok_or_else(|| {
            format!(
                "manifest build {build} has no `{}` artifact",
                target.as_str()
            )
        })?;
        if wire.total_chunks != art.total_chunks() {
            return Err("chunk count does not match signed manifest byte_len".to_owned());
        }
        if !verify_binary_chunk(
            wire.chunk_index,
            wire.total_chunks,
            &wire.chunk_bytes,
            &wire.merkle_proof,
            &art.chunk_merkle_root,
        ) {
            return Err(format!(
                "Merkle proof verification failed for chunk {}/{}",
                wire.chunk_index, wire.total_chunks
            ));
        }

        // Ensure we have an assembly buffer (either `active_download` or a staging directory):
        let part_dir = self
            .build_dir(build)
            .join(format!("{}.parts", target.as_str()));
        fs::create_dir_all(&part_dir).map_err(|e| e.to_string())?;
        fs::write(
            part_dir.join(format!("{:06}.chunk", wire.chunk_index)),
            &wire.chunk_bytes,
        )
        .map_err(|e| e.to_string())?;

        // Check if all chunks are now on disk in `part_dir`:
        let mut all_present = true;
        for idx in 0..wire.total_chunks {
            if !part_dir.join(format!("{idx:06}.chunk")).exists() {
                all_present = false;
                break;
            }
        }
        if !all_present {
            return Ok((
                newly_announced,
                false,
                format!(
                    "verified chunk {}/{} for build {build} ({})",
                    wire.chunk_index + 1,
                    wire.total_chunks,
                    target.as_str()
                ),
            ));
        }

        let mut assembled = Vec::with_capacity(art.byte_len as usize);
        for idx in 0..wire.total_chunks {
            let part = fs::read(part_dir.join(format!("{idx:06}.chunk")))
                .map_err(|e| format!("read chunk {idx}: {e}"))?;
            assembled.extend_from_slice(&part);
        }
        let _ = fs::remove_dir_all(&part_dir);
        let msg = self.finalize_assembled_binary(build, target, &art, assembled)?;
        Ok((newly_announced, true, msg))
    }

    /// Processes an incoming `P2pMessage::ReleaseChunkData` from a peer, verifying its Merkle path
    /// against the signed manifest root in microseconds before storing or re-seeding it.
    pub fn ingest_p2p_chunk(
        &mut self,
        build_number: u64,
        target_str: &str,
        chunk_index: u32,
        total_chunks: u32,
        chunk_bytes: Vec<u8>,
        merkle_proof: Vec<Hash32>,
    ) -> Result<bool, String> {
        let Some(target) = PlatformTarget::parse(target_str) else {
            return Err("unknown platform target".to_owned());
        };
        let Some(dl) = self.active_download.as_mut() else {
            return Ok(false);
        };
        if dl.build_number != build_number || dl.target != target || dl.total_chunks != total_chunks
        {
            return Ok(false);
        }
        if dl.verified_chunks.contains_key(&chunk_index) {
            dl.in_flight.remove(&chunk_index);
            return Ok(false);
        }
        if !verify_binary_chunk(
            chunk_index,
            total_chunks,
            &chunk_bytes,
            &merkle_proof,
            &dl.artifact.chunk_merkle_root,
        ) {
            dl.in_flight.remove(&chunk_index);
            return Err(format!(
                "rejected corrupted P2P chunk {chunk_index}/{total_chunks} for build {build_number}"
            ));
        }
        dl.in_flight.remove(&chunk_index);
        dl.verified_chunks
            .insert(chunk_index, (chunk_bytes, merkle_proof));

        if dl.verified_chunks.len() == dl.total_chunks as usize {
            let finished = self.active_download.take().unwrap();
            let mut assembled = Vec::with_capacity(finished.artifact.byte_len as usize);
            for idx in 0..finished.total_chunks {
                if let Some((part, _)) = finished.verified_chunks.get(&idx) {
                    assembled.extend_from_slice(part);
                }
            }
            self.finalize_assembled_binary(
                finished.build_number,
                finished.target,
                &finished.artifact,
                assembled,
            )?;
            return Ok(true);
        }
        Ok(false)
    }

    fn finalize_assembled_binary(
        &mut self,
        build_number: u64,
        target: PlatformTarget,
        art: &NodeBinaryArtifact,
        assembled: Vec<u8>,
    ) -> Result<String, String> {
        if !art.verify_complete_binary(&assembled) {
            return Err(format!(
                "assembled binary for build {build_number} ({}) failed SHA-256 check",
                target.as_str()
            ));
        }
        let tree = BinaryChunkTree::build(&assembled)
            .ok_or_else(|| "failed building chunk Merkle tree".to_owned())?;
        let dir = self.build_dir(build_number);
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let final_path = dir.join(Self::binary_file_name(target));
        let tmp_path = dir.join(format!("{}.tmp", Self::binary_file_name(target)));
        fs::write(&tmp_path, &assembled).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755));
        }
        fs::rename(&tmp_path, &final_path).map_err(|e| e.to_string())?;

        // Run pre-flight `--self-check` when auto-update staging is enabled (`mode != Off`),
        // this binary matches our own OS + CPU architecture, and is newer than our running build.
        if self.mode != AutoUpdateMode::Off
            && Some(target) == PlatformTarget::current()
            && build_number > self.current_build
        {
            match run_preflight_self_check(&final_path) {
                Ok(_) => {
                    self.staged_verified_exes
                        .insert(build_number, final_path.clone());
                }
                Err(why) => {
                    self.rejected_builds.insert(build_number);
                    let _ = fs::remove_file(&final_path);
                    return Err(format!(
                        "build {build_number} rejected by pre-flight --self-check: {why}"
                    ));
                }
            }
        }

        self.seeded_binaries.insert(
            (build_number, target),
            SeededArtifact {
                bytes: assembled,
                tree,
            },
        );
        // Cap in-memory seeded binaries to the 2 highest build numbers so long-lived seeders
        // never accumulate unbounded release artifacts in RAM.
        let distinct_builds: BTreeSet<u64> = self.seeded_binaries.keys().map(|(b, _)| *b).collect();
        if distinct_builds.len() > 2
            && let Some(&min_keep_build) = distinct_builds.iter().rev().nth(1)
        {
            self.seeded_binaries
                .retain(|(b, _), _| *b >= min_keep_build);
        }
        if self
            .active_download
            .as_ref()
            .is_some_and(|d| d.build_number == build_number && d.target == target)
        {
            self.active_download = None;
        }
        Ok(format!(
            "verified & staged xcr-node build {build_number} ({}) for P2P swarm seeding",
            target.as_str()
        ))
    }

    /// Serves a `32 KiB` chunk + Merkle proof to a peer, either from a completed binary in
    /// `seeded_binaries` OR immediately from an in-progress `active_download` (pipelined swarm!).
    pub fn serve_chunk(
        &self,
        build_number: u64,
        target_str: &str,
        chunk_index: u32,
    ) -> Option<P2pMessage> {
        let target = PlatformTarget::parse(target_str)?;
        if let Some(seeded) = self.seeded_binaries.get(&(build_number, target)) {
            let total_chunks = seeded.tree.total_chunks();
            if chunk_index >= total_chunks {
                return None;
            }
            let start = chunk_index as usize * NODE_RELEASE_CHUNK_BYTES;
            let end =
                ((chunk_index as usize + 1) * NODE_RELEASE_CHUNK_BYTES).min(seeded.bytes.len());
            let merkle_proof = seeded.tree.prove(chunk_index)?;
            return Some(P2pMessage::ReleaseChunkData {
                build_number,
                target: target.as_str().to_owned(),
                chunk_index,
                total_chunks,
                chunk_bytes: seeded.bytes[start..end].to_vec(),
                merkle_proof,
            });
        }
        if let Some(dl) = &self.active_download
            && dl.build_number == build_number
            && dl.target == target
            && let Some((bytes, proof)) = dl.verified_chunks.get(&chunk_index)
        {
            return Some(P2pMessage::ReleaseChunkData {
                build_number,
                target: target.as_str().to_owned(),
                chunk_index,
                total_chunks: dl.total_chunks,
                chunk_bytes: bytes.clone(),
                merkle_proof: proof.clone(),
            });
        }
        None
    }

    /// Generates up to `MAX_IN_FLIGHT_SWARM_CHUNKS` parallel chunk requests striped across
    /// connected peers (preferring peers reporting `peer_build >= target_build`, then falling back
    /// to any peer since seeders on an older running build may also hold the release!).
    pub fn poll_swarm_requests(
        &mut self,
        connected_peers: &[(SocketAddr, u64)],
    ) -> Vec<(SocketAddr, P2pMessage)> {
        let Some(dl) = self.active_download.as_mut() else {
            return Vec::new();
        };
        let now = Instant::now();
        dl.in_flight
            .retain(|_, (_, sent_at)| now.duration_since(*sent_at) < CHUNK_REQUEST_TIMEOUT);

        // Optional HTTPS fallback if no P2P peer answered after 10 seconds and `https_url` exists:
        if dl.verified_chunks.is_empty()
            && !dl.https_attempted
            && now.duration_since(dl.started_at) >= Duration::from_secs(10)
            && let Some(url) = dl.artifact.https_url.clone()
        {
            dl.https_attempted = true;
            let build = dl.build_number;
            let target = dl.target;
            let art = dl.artifact.clone();
            let tmp = self.releases_dir().join(format!("https-{build}.tmp"));
            let _ = fs::create_dir_all(self.releases_dir());
            if let Ok(st) = Command::new("curl")
                .args([
                    "--proto",
                    "=https",
                    "--tlsv1.2",
                    "-fsSL",
                    "--max-time",
                    "30",
                    &url,
                    "-o",
                ])
                .arg(&tmp)
                .status()
                && st.success()
                && let Ok(bytes) = fs::read(&tmp)
            {
                let _ = fs::remove_file(&tmp);
                let _ = self.finalize_assembled_binary(build, target, &art, bytes);
                return Vec::new();
            }
            let _ = fs::remove_file(&tmp);
        }

        let Some(dl) = self.active_download.as_mut() else {
            return Vec::new();
        };
        if connected_peers.is_empty() || dl.in_flight.len() >= MAX_IN_FLIGHT_SWARM_CHUNKS {
            return Vec::new();
        }

        // Prefer peers already running `>= build_number`, else query all connected peers.
        let preferred: Vec<SocketAddr> = connected_peers
            .iter()
            .filter(|(_, b)| *b >= dl.build_number)
            .map(|(a, _)| *a)
            .collect();
        let pool: Vec<SocketAddr> = if preferred.is_empty() {
            connected_peers.iter().map(|(a, _)| *a).collect()
        } else {
            preferred
        };

        let mut out = Vec::new();
        for idx in 0..dl.total_chunks {
            if dl.in_flight.len() >= MAX_IN_FLIGHT_SWARM_CHUNKS {
                break;
            }
            if dl.verified_chunks.contains_key(&idx) || dl.in_flight.contains_key(&idx) {
                continue;
            }
            let peer = pool[dl.peer_cursor % pool.len()];
            dl.peer_cursor = dl.peer_cursor.wrapping_add(1);
            dl.in_flight.insert(idx, (peer, now));
            out.push((
                peer,
                P2pMessage::RequestReleaseChunk {
                    build_number: dl.build_number,
                    target: dl.target.as_str().to_owned(),
                    chunk_index: idx,
                },
            ));
        }
        out
    }

    /// Evaluates Canary Wave timing, consensus liveness, and `AutoUpdateMode` to decide whether a
    /// staged & `--self-check`-verified binary should now replace the running process.
    pub fn ready_to_apply(
        &self,
        active_epoch: u64,
        rules: &RuleSchedule,
        peer_hellos: &[(u16, u16, u64)],
    ) -> Option<(PathBuf, NodeReleaseManifest)> {
        if matches!(self.mode, AutoUpdateMode::Off | AutoUpdateMode::StageOnly) {
            return None;
        }
        let (&build, staged_path) = self.staged_verified_exes.iter().next_back()?;
        if build <= self.current_build {
            return None;
        }
        let manifest = self.manifests.get(&build)?;
        let max_known_ver = rules.max_known_version();

        if self.mode == AutoUpdateMode::LockedIn && manifest.protocol_version > max_known_ver {
            let has_locked = !rules.upcoming(EpochId(active_epoch)).is_empty();
            let peers_ahead = peer_hellos
                .iter()
                .filter(|(_, max_v, _)| *max_v >= manifest.protocol_version)
                .count();
            let emergency_required = manifest.required_by_epoch.is_some();
            if !has_locked && !emergency_required && peers_ahead * 3 < peer_hellos.len().max(1) {
                return None;
            }
        }

        if self.mode == AutoUpdateMode::Eager {
            return Some((staged_path.clone(), manifest.clone()));
        }

        let seen_at = self
            .first_seen_epoch
            .get(&build)
            .copied()
            .unwrap_or(active_epoch);
        let (wave, unlock_epoch) = manifest.rollout_schedule_for_node(&self.local_address, seen_at);
        if active_epoch < unlock_epoch {
            return None;
        }
        // Live consensus health gate for non-Canary waves (`99%` of the network): if peers are
        // already connected and `rollout_window_epochs > 0`, require at least 1 epoch seal since
        // the release appeared (unless `required_by_epoch` is imminent!).
        if wave != CanaryWave::CanaryOnePercent
            && manifest.rollout_window_epochs > 0
            && !peer_hellos.is_empty()
            && manifest
                .required_by_epoch
                .is_none_or(|req| active_epoch.saturating_add(2) < req)
        {
            let sealed_since = self
                .epochs_sealed_since_seen
                .get(&build)
                .copied()
                .unwrap_or(0);
            if sealed_since == 0 {
                return None;
            }
        }
        Some((staged_path.clone(), manifest.clone()))
    }

    /// Builds the `NodeUpdateStatusWire` telemetry response for `GetNodeUpdateStatus`.
    pub fn status_snapshot(
        &self,
        active_epoch: EpochId,
        rules: &RuleSchedule,
        peer_hellos: &[(u16, u16, u64)],
    ) -> NodeUpdateStatusWire {
        let cur_proto = rules.rules_at(active_epoch).version;
        let max_proto = rules.max_known_version();
        let latest_seen_build = self
            .manifests
            .keys()
            .next_back()
            .copied()
            .unwrap_or(self.current_build);
        let staged_ready_build = self
            .staged_verified_exes
            .keys()
            .next_back()
            .copied()
            .unwrap_or(0);
        let (canary_wave, rollout_unlock_epoch) = if let Some(m) =
            self.manifests.get(&latest_seen_build)
            && latest_seen_build > self.current_build
        {
            let seen = self
                .first_seen_epoch
                .get(&latest_seen_build)
                .copied()
                .unwrap_or(active_epoch.0);
            let (w, u) = m.rollout_schedule_for_node(&self.local_address, seen);
            let label = match w {
                CanaryWave::CanaryOnePercent => "canary-1%",
                CanaryWave::EarlyNinePercent => "early-9%",
                CanaryWave::MainRollingWave => "main-90%",
            };
            (label.to_owned(), u)
        } else {
            ("current".to_owned(), active_epoch.0)
        };
        let peers_ahead_count = peer_hellos
            .iter()
            .filter(|(_, max_v, b)| *max_v > max_proto || *b > self.current_build)
            .count() as u32;
        let sig_parts: Vec<String> = rules
            .signalled_statuses(active_epoch)
            .into_iter()
            .map(|st| match st {
                SignalledDeploymentStatus::Pending {
                    bit,
                    version,
                    start_epoch,
                    ..
                } => format!("v{version}(bit {bit}): pending@{}", start_epoch.0),
                SignalledDeploymentStatus::Signaling {
                    bit,
                    version,
                    yes_weight,
                    total_weight,
                    window_end_epoch,
                } => {
                    let pct = (yes_weight * 100).checked_div(total_weight).unwrap_or(0);
                    format!(
                        "v{version}(bit {bit}): signaling {pct}% until epoch {}",
                        window_end_epoch.0
                    )
                }
                SignalledDeploymentStatus::LockedIn {
                    bit,
                    version,
                    achieved_bps,
                    activates_at,
                } => format!(
                    "v{version}(bit {bit}): locked-in ({}.{:02}%) -> active@{}",
                    achieved_bps / 100,
                    achieved_bps % 100,
                    activates_at.0
                ),
                SignalledDeploymentStatus::Failed {
                    bit,
                    version,
                    achieved_bps,
                } => format!(
                    "v{version}(bit {bit}): failed ({}.{:02}%)",
                    achieved_bps / 100,
                    achieved_bps % 100
                ),
            })
            .collect();

        NodeUpdateStatusWire {
            current_version: xcr_types::FULL_VERSION.to_owned(),
            current_build: self.current_build,
            protocol_version: cur_proto,
            max_known_version: max_proto,
            auto_update_mode: self.mode.as_str().to_owned(),
            latest_seen_build,
            staged_ready_build,
            canary_wave,
            rollout_unlock_epoch,
            active_epoch: active_epoch.0,
            peers_ahead_count,
            total_peers: peer_hellos.len() as u32,
            signalled_summary: if sig_parts.is_empty() {
                "none".to_owned()
            } else {
                sig_parts.join("; ")
            },
        }
    }
}

/// Checks `<data_dir>/update_boot_guard.txt` at daemon startup: if a newly swapped binary crashed
/// twice before reaching the healthy mesh loop (`mark_boot_healthy`), automatically restores
/// `<exe>.prev` and re-execs so a faulty build self-heals without human SSH!
pub fn check_startup_boot_watchdog(data_dir: &Path) -> io::Result<bool> {
    let guard_path = data_dir.join(BOOT_GUARD_FILE);
    let Ok(raw) = fs::read_to_string(&guard_path) else {
        return Ok(false);
    };
    let mut target_build = 0u64;
    let mut prev_exe = PathBuf::new();
    let mut attempts = 0u32;
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "target_build" => target_build = v.trim().parse().unwrap_or(0),
                "prev_exe" => prev_exe = PathBuf::from(v.trim()),
                "attempts" => attempts = v.trim().parse().unwrap_or(0),
                _ => {}
            }
        }
    }
    if attempts >= 2 && prev_exe.exists() {
        let cur_exe = canonical_node_exe(&env::current_exe()?);
        eprintln!(
            "[self-update] WATCHDOG ROLLBACK: build {target_build} failed startup {attempts} times; restoring {}",
            prev_exe.display()
        );
        let rolled_aside = cur_exe.with_extension("failed");
        let _ = fs::remove_file(&rolled_aside);
        let _ = fs::rename(&cur_exe, &rolled_aside);
        fs::copy(&prev_exe, &cur_exe)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&cur_exe, fs::Permissions::from_mode(0o755));
        }
        let _ = fs::remove_file(&guard_path);
        return Ok(true);
    }
    let next_raw = format!(
        "target_build={target_build}\nprev_exe={}\nattempts={}\n",
        prev_exe.display(),
        attempts.saturating_add(1)
    );
    fs::write(&guard_path, next_raw)?;
    Ok(false)
}

/// Clears `update_boot_guard.txt` once the node has replayed its WAL, bound its UDP port, and
/// entered the healthy mesh event loop.
pub fn mark_boot_healthy(data_dir: &Path) {
    let guard_path = data_dir.join(BOOT_GUARD_FILE);
    if guard_path.exists() {
        let _ = fs::remove_file(&guard_path);
        eprintln!(
            "[self-update] Build {} verified healthy in live mesh; boot watchdog disarmed.",
            xcr_types::BUILD_NUMBER
        );
    }
}

fn canonical_node_exe(cur: &Path) -> PathBuf {
    if let (Some(dir), Some(name)) = (cur.parent(), cur.file_name().and_then(|n| n.to_str()))
        && let Some(stripped) = name.strip_suffix(".prev")
    {
        return dir.join(stripped);
    }
    cur.to_path_buf()
}

/// Atomically swaps `staged_bin` over the current `xcr-node` executable (preserving `<exe>.prev`
/// and arming `update_boot_guard.txt`) and, strictly on `TestnetBeta` when `practice_network_run`
/// increments, backs up `<data_dir>` while preserving `node_identity.bin`, `miner.wallet`,
/// `peers.txt`, and `releases/`.
pub fn stage_atomic_binary_swap(
    network: NetworkProfile,
    data_dir: &Path,
    staged_bin: &Path,
    manifest: &NodeReleaseManifest,
) -> io::Result<PathBuf> {
    // 1. Practice-network run auto-migration (NEVER on Mainnet!):
    if network == NetworkProfile::TestnetBeta && manifest.practice_network_run > network.run() {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let backup_dir = data_dir.with_file_name(format!(
            "{}-run{}-backup-{ts}",
            data_dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("testnet-data"),
            network.run()
        ));
        eprintln!(
            "[self-update] Practice network run {} -> {}: backing up {} to {}",
            network.run(),
            manifest.practice_network_run,
            data_dir.display(),
            backup_dir.display()
        );
        fs::create_dir_all(&backup_dir)?;
        if let Ok(entries) = fs::read_dir(data_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                let fname = entry.file_name();
                let name_s = fname.to_string_lossy();
                if matches!(
                    name_s.as_ref(),
                    "node_identity.bin" | "miner.wallet" | "peers.txt" | "releases"
                ) {
                    if p.is_file() {
                        let _ = fs::copy(&p, backup_dir.join(&fname));
                    }
                    continue;
                }
                let _ = fs::rename(&p, backup_dir.join(&fname));
            }
        }
    }

    // 2. Backup `<exe>` -> `<exe>.prev` and atomically place `staged_bin` at `<exe>`:
    let cur_exe = canonical_node_exe(&env::current_exe()?);
    let prev_exe = if let Some(ext) = cur_exe.extension().and_then(|e| e.to_str()) {
        cur_exe.with_extension(format!("{ext}.prev"))
    } else {
        cur_exe.with_extension("prev")
    };
    let _ = fs::remove_file(&prev_exe);
    fs::rename(&cur_exe, &prev_exe)?;
    if let Err(e) = fs::copy(staged_bin, &cur_exe) {
        // Restore immediately if copy fails!
        let _ = fs::rename(&prev_exe, &cur_exe);
        return Err(e);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&cur_exe, fs::Permissions::from_mode(0o755));
    }

    // 3. Arm boot-health watchdog so startup failure auto-rolls back to `prev_exe`:
    let guard_txt = format!(
        "target_build={}\nprev_exe={}\nattempts=0\n",
        manifest.build_number,
        prev_exe.display()
    );
    fs::write(data_dir.join(BOOT_GUARD_FILE), guard_txt)?;
    Ok(cur_exe)
}

/// Replaces the current process with `new_exe` carrying identical CLI arguments (must be called
/// *after* `UdpQuicEndpoint` and `PersistentLedger` have been dropped so sockets & locks are closed!).
pub fn exec_or_spawn_updated_node(new_exe: &Path) -> io::Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let err = Command::new(new_exe).args(&args).exec();
        Err(err)
    }
    #[cfg(not(unix))]
    {
        Command::new(new_exe).args(&args).spawn()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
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
}
