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

//! The node's store of releases: the manifests it accepts and the downloads in progress.

use super::*;

/// Cached, verified release artifact ready to seed `RequestReleaseChunk` queries to peers.
pub(super) struct SeededArtifact {
    pub(super) bytes: Vec<u8>,
    pub(super) tree: BinaryChunkTree,
}

/// Active multi-peer `32 KiB` chunk download for one target binary.
pub(super) struct ActiveSwarmDownload {
    pub(super) build_number: u64,
    pub(super) target: PlatformTarget,
    pub(super) artifact: NodeBinaryArtifact,
    pub(super) total_chunks: u32,
    /// Verified `(chunk_bytes, merkle_proof)` indexed by `chunk_index` — immediately relayable!
    pub(super) verified_chunks: BTreeMap<u32, (Vec<u8>, Vec<Hash32>)>,
    pub(super) in_flight: BTreeMap<u32, (SocketAddr, Instant)>,
    pub(super) started_at: Instant,
    pub(super) https_attempted: bool,
    /// The HTTPS fallback download, while it runs on its worker thread.
    pub(super) https_fetch: Option<https_fallback::HttpsFetch>,
    pub(super) peer_cursor: usize,
}

/// Node-side P2P release gossip, `32 KiB` Merkle-swarm downloader/seeder, and canary wave scheduler.
pub struct NodeSwarmUpdater {
    pub(super) data_dir: PathBuf,
    pub(super) local_address: Address,
    pub(super) current_build: u64,
    pub(super) mode: AutoUpdateMode,
    /// The keys a release manifest must be signed with.
    pub(super) authority: ReleaseAuthority,
    /// Verified manifests keyed by `build_number`.
    pub(super) manifests: BTreeMap<u64, NodeReleaseManifest>,
    /// Epoch when each `build_number` was first observed by this node.
    pub(super) first_seen_epoch: BTreeMap<u64, u64>,
    /// Epoch count sealed since `first_seen_epoch` (proves consensus liveness before Waves 2/3!).
    pub(super) epochs_sealed_since_seen: BTreeMap<u64, u64>,
    /// Complete verified binaries keyed by `(build_number, PlatformTarget)`.
    pub(super) seeded_binaries: BTreeMap<(u64, PlatformTarget), SeededArtifact>,
    /// Builds for `PlatformTarget::current()` that passed both SHA-256 AND `--self-check`,
    /// mapped to their staged executable path on disk.
    pub(super) staged_verified_exes: BTreeMap<u64, PathBuf>,
    /// Builds that failed `--self-check` on this machine (never retried).
    pub(super) rejected_builds: BTreeSet<u64>,
    pub(super) active_download: Option<ActiveSwarmDownload>,
    /// The program run for the HTTPS fallback: `curl` (a test puts a stand-in here).
    pub(super) curl_program: std::ffi::OsString,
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
            curl_program: "curl".into(),
        };
        updater.reload_persisted_releases();
        updater
    }

    pub const fn mode(&self) -> AutoUpdateMode {
        self.mode
    }

    pub(super) fn releases_dir(&self) -> PathBuf {
        self.data_dir.join("releases")
    }

    pub(super) fn build_dir(&self, build_number: u64) -> PathBuf {
        self.releases_dir().join(format!("build-{build_number}"))
    }

    pub(super) fn binary_file_name(target: PlatformTarget) -> String {
        if target == PlatformTarget::WindowsX86_64 {
            format!("xcr-node-{}.exe", target.as_str())
        } else {
            format!("xcr-node-{}", target.as_str())
        }
    }

    /// Reloads any previously verified releases under `<data_dir>/releases/build-*` so a node that
    /// just upgraded immediately seeds its binary to peers that are still catching up!
    pub(super) fn reload_persisted_releases(&mut self) {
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
                    https_fetch: None,
                    peer_cursor: 0,
                });
            }
        }
        Ok(is_new)
    }
}
