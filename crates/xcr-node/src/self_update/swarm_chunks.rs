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

//! Release chunks: taking them from the operator and from peers, checking each against the
//! manifest, serving them on, and asking peers for the ones still missing.

use super::*;

impl NodeSwarmUpdater {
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

    pub(super) fn finalize_assembled_binary(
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
            // The binary must also say it is the build the manifest names. The build number
            // decides whether a release is newer than the running node, so a binary that
            // reports another one would, once installed, see its own release as newer still
            // and install it again without end, or run as an older build than was signed.
            let checked = run_preflight_self_check(&final_path).and_then(|reported| {
                if reported == build_number {
                    Ok(())
                } else {
                    Err(format!(
                        "the binary reports build {reported}, its manifest says {build_number}"
                    ))
                }
            });
            // Then the money rules (`docs/UPGRADES.md` §12 item 1): a release that changes
            // them is refused, whoever signed it and however compute signalled.
            let checked = checked.and_then(|()| {
                self.check_money_rules(build_number, &final_path)
                    .map_err(|why| format!("money-rule check: {why}"))
            });
            match checked {
                Ok(()) => {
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

        // The HTTPS fallback, if no peer has served a chunk after 10 seconds and the manifest
        // names a URL. It runs on a worker thread; this only looks whether it has finished.
        if let Some(fetch) = &dl.https_fetch
            && let Some(result) = fetch.poll()
        {
            dl.https_fetch = None;
            if let Ok(bytes) = result {
                let (build, target, art) = (dl.build_number, dl.target, dl.artifact.clone());
                // A download that doesn't match the signed binary is refused there, and the
                // swarm carries on.
                if self
                    .finalize_assembled_binary(build, target, &art, bytes)
                    .is_ok()
                {
                    return Vec::new();
                }
            }
        }
        let Some(dl) = self.active_download.as_mut() else {
            return Vec::new();
        };
        if dl.verified_chunks.is_empty()
            && !dl.https_attempted
            && now.duration_since(dl.started_at) >= Duration::from_secs(10)
            && let Some(url) = dl.artifact.https_url.clone()
        {
            dl.https_attempted = true;
            if https_fallback::https_url_is_acceptable(&url) {
                let releases = self.data_dir.join("releases");
                let _ = fs::create_dir_all(&releases);
                let tmp = releases.join(format!("https-{}.tmp", dl.build_number));
                dl.https_fetch = https_fallback::HttpsFetch::start(
                    self.curl_program.clone(),
                    url,
                    tmp,
                    dl.artifact.byte_len,
                )
                .ok();
            }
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
}
