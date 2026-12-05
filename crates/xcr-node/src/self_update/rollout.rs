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

//! When a downloaded release may replace the running binary, and the status shown to the
//! operator.

use super::*;

impl NodeSwarmUpdater {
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
        // Checked again now, not only when the manifest arrived: since then the policy may
        // have been replaced. The keys must still allow this update to be sent, and 85% of
        // compute must have backed it for the whole grace period. No mode skips this.
        if !self.release_installable(manifest, active_epoch) {
            return None;
        }
        // The money-rule check passed when the build was staged; the shadow run must have
        // passed too, in every mode (`docs/UPGRADES.md` §12). Its day is the notice period.
        let cleared_at = self.shadow_passed_at(build)?;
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

        // The rollout waves count from the end of the shadow run.
        let (wave, unlock_epoch) =
            manifest.rollout_schedule_for_node(&self.local_address, cleared_at);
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
            let base = self.shadow_passed_at(latest_seen_build).unwrap_or(seen);
            let (w, u) = m.rollout_schedule_for_node(&self.local_address, base);
            // Eager installs as soon as the shadow run has passed, without waiting for a wave.
            let u = if self.mode == AutoUpdateMode::Eager {
                base
            } else {
                u
            };
            let label = match w {
                CanaryWave::CanaryOnePercent => "canary-1%",
                CanaryWave::EarlyNinePercent => "early-9%",
                CanaryWave::MainRollingWave => "main-90%",
            };
            // Before the release may install: where it stands in the safeguards (§12), and the
            // soonest it could install.
            match self.safeguard_status(latest_seen_build) {
                Some(stage) => {
                    let soonest = match &self.safeguards.shadow {
                        Some(s) if s.build == latest_seen_build => {
                            let (agreed, required) = s.progress();
                            active_epoch.0 + required.saturating_sub(agreed)
                        }
                        _ => u,
                    };
                    (stage, soonest)
                }
                None => (label.to_owned(), u),
            }
        } else {
            ("current".to_owned(), active_epoch.0)
        };
        let peers_ahead_count = peer_hellos
            .iter()
            .filter(|(_, max_v, b)| *max_v > max_proto || *b > self.current_build)
            .count() as u32;
        let signalled = rules.signalled_statuses(active_epoch);
        // The public countdown (§12 item 5): every rule change scheduled at a fixed epoch, with
        // the epochs left. Signalled ones that locked in say so below.
        let mut sig_parts: Vec<String> = rules
            .upcoming(active_epoch)
            .into_iter()
            .filter(|(version, _)| {
                !signalled.iter().any(|st| match st {
                    SignalledDeploymentStatus::Pending { version: v, .. }
                    | SignalledDeploymentStatus::Signaling { version: v, .. }
                    | SignalledDeploymentStatus::LockedIn { version: v, .. }
                    | SignalledDeploymentStatus::Failed { version: v, .. } => v == version,
                })
            })
            .map(|(version, at)| {
                format!(
                    "v{version}: fixed -> active@{} (in {} epochs)",
                    at.0,
                    at.0.saturating_sub(active_epoch.0)
                )
            })
            .collect();
        sig_parts.extend(signalled.into_iter().map(|st| match st {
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
                "v{version}(bit {bit}): locked-in ({}.{:02}%) -> active@{} (in {} epochs)",
                achieved_bps / 100,
                achieved_bps % 100,
                activates_at.0,
                activates_at.0.saturating_sub(active_epoch.0)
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
        }));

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
