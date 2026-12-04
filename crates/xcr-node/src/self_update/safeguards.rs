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

//! **Upgrades that can't touch the money** (`docs/UPGRADES.md` §12): the steps every release
//! passes on this node, after its self-check and before it may install, and what the operator
//! sees of them.
//!
//! 1. The money-rule check ([`super::constitution`]), once, right after the self-check.
//! 2. The shadow run ([`super::shadow`]) on this node's live ledger, for a day of seals. It is
//!    also the notice period: nothing installs earlier than it ends.
//! 3. Then the rollout wave counts from the epoch the shadow passed (`ready_to_apply`), and after
//!    the switch the health watch ([`super::health`]) can send the node back.
//!
//! A refused release is never installed by this node: the reason is kept in
//! `releases/build-<N>/rejected.txt` across restarts.

use super::health::{HealthMeter, HealthWatch};
use super::shadow::{ShadowRun, ShadowVerdict, required_shadow_seals};
use super::*;

const REJECTED_FILE: &str = "rejected.txt";
const PASSED_FILE: &str = "shadow_passed.txt";
const NEW_RULE_FILE: &str = "first_new_rule_epoch.txt";

/// The safeguards' state in the updater.
pub struct Safeguards {
    pub(super) network: NetworkProfile,
    pub(super) shadow: Option<ShadowRun>,
    /// Builds whose shadow run passed, with the epoch it passed at.
    pub(super) passed: BTreeMap<u64, u64>,
    /// For each checked build, the earliest epoch a rule it adds could activate.
    pub(super) first_new_rule: BTreeMap<u64, Option<u64>>,
    /// Why each refused build was refused.
    pub(super) refused: BTreeMap<u64, String>,
    pub(super) health: HealthMeter,
    pub(super) watch: Option<HealthWatch>,
    pub(super) switched_at: Instant,
}

impl Safeguards {
    pub(super) fn new() -> Self {
        Self {
            network: NetworkProfile::LocalDevnet,
            shadow: None,
            passed: BTreeMap::new(),
            first_new_rule: BTreeMap::new(),
            refused: BTreeMap::new(),
            health: HealthMeter::default(),
            watch: None,
            switched_at: Instant::now(),
        }
    }
}

/// The seals a shadow run needs on `network`. A local development network may set fewer with
/// `XCR_SHADOW_SEALS`, for multi-node tests; no public network can.
fn shadow_seals_for(network: NetworkProfile, by_rule: u64) -> u64 {
    if network == NetworkProfile::LocalDevnet
        && let Some(n) = env::var("XCR_SHADOW_SEALS")
            .ok()
            .and_then(|v| v.parse().ok())
    {
        return n;
    }
    by_rule
}

impl NodeSwarmUpdater {
    /// Sets the network this node runs, which the safeguards check releases for.
    #[must_use]
    pub fn with_network(mut self, network: NetworkProfile) -> Self {
        self.safeguards.network = network;
        self
    }

    /// Loads what the safeguards decided before a restart: refused, rolled-back and passed
    /// builds, and the health watch this build is under.
    pub(super) fn load_safeguard_state(&mut self) {
        let rolled_back = self.rolled_back_builds();
        let builds: Vec<u64> = self.manifests.keys().copied().collect();
        for build in builds {
            let dir = self.build_dir(build);
            if let Ok(why) = fs::read_to_string(dir.join(REJECTED_FILE)) {
                self.safeguards.refused.insert(build, why.trim().to_owned());
            } else if rolled_back.contains(&build) {
                self.safeguards
                    .refused
                    .insert(build, "rolled back after a switch".to_owned());
            }
            if self.safeguards.refused.contains_key(&build) {
                self.rejected_builds.insert(build);
                self.staged_verified_exes.remove(&build);
                continue;
            }
            if let Some(epoch) = fs::read_to_string(dir.join(PASSED_FILE))
                .ok()
                .and_then(|t| t.trim().parse().ok())
            {
                self.safeguards.passed.insert(build, epoch);
            }
            if let Ok(t) = fs::read_to_string(dir.join(NEW_RULE_FILE)) {
                self.safeguards
                    .first_new_rule
                    .insert(build, t.trim().parse().ok());
            }
        }
        self.load_health_watch();
    }

    /// Refuses `build` for good on this node, for `why`.
    pub(super) fn refuse_build(&mut self, build: u64, why: &str) {
        eprintln!("[upgrade] RELEASE REJECTED: build {build}: {why}");
        self.rejected_builds.insert(build);
        if let Some(path) = self.staged_verified_exes.remove(&build) {
            let _ = fs::remove_file(path);
        }
        let dir = self.build_dir(build);
        let _ = fs::create_dir_all(&dir);
        let _ = fs::write(dir.join(REJECTED_FILE), format!("{why}\n"));
        self.safeguards.refused.insert(build, why.to_owned());
    }

    /// Checks the staged binary of `build` against the money rules (§12 item 1). Refuses the
    /// build if it fails.
    pub(super) fn check_money_rules(&mut self, build: u64, staged: &Path) -> Result<(), String> {
        let first_seen = self.first_seen_epoch.get(&build).copied().unwrap_or(0);
        match super::constitution::run_constitution_check(
            staged,
            self.safeguards.network,
            first_seen,
        ) {
            Ok(first_new_rule) => {
                self.safeguards.first_new_rule.insert(build, first_new_rule);
                if let Some(epoch) = first_new_rule {
                    let _ = fs::write(self.build_dir(build).join(NEW_RULE_FILE), epoch.to_string());
                }
                Ok(())
            }
            Err(why) => {
                self.refuse_build(build, &why);
                Err(why)
            }
        }
    }

    /// The earliest epoch a rule that `build` adds could activate, as its check found.
    pub fn first_new_rule_epoch(&self, build: u64) -> Option<u64> {
        self.safeguards
            .first_new_rule
            .get(&build)
            .copied()
            .flatten()
    }

    /// `true` while a shadow run wants this node's checkpoints.
    pub fn shadow_running(&self) -> bool {
        self.safeguards.shadow.is_some()
    }

    /// This node's checkpoint for the seal of `epoch`, taken just before the seal opens.
    pub fn expect_shadow_checkpoint(&mut self, epoch: u64, ledger: &xcr_storage::LedgerState) {
        if let Some(shadow) = self.safeguards.shadow.as_mut()
            && epoch >= shadow.from_epoch()
        {
            shadow.expect(epoch, super::shadow::shadow_checkpoint_line(epoch, ledger));
        }
    }

    /// The epoch the shadow run of `build` passed at, once it has.
    pub fn shadow_passed_at(&self, build: u64) -> Option<u64> {
        self.safeguards.passed.get(&build).copied()
    }

    fn mark_passed(&mut self, build: u64, epoch: u64, how: &str) {
        eprintln!("[upgrade] build {build} passed its shadow run ({how}) at epoch {epoch}");
        self.safeguards.passed.insert(build, epoch);
        let _ = fs::write(self.build_dir(build).join(PASSED_FILE), epoch.to_string());
    }

    /// Drives the shadow run (§12 item 2): reads what it said, and starts one for the newest
    /// staged build that has not passed. `wal` is this node's log.
    pub fn drive_safeguards(&mut self, active_epoch: u64, wal: &Path) {
        if self.mode == AutoUpdateMode::Off {
            return;
        }
        if let Some(shadow) = self.safeguards.shadow.as_mut() {
            let build = shadow.build;
            match shadow.poll() {
                ShadowVerdict::Running { .. } => {}
                ShadowVerdict::Passed => {
                    self.safeguards.shadow = None;
                    self.mark_passed(build, active_epoch, "every seal agreed");
                }
                ShadowVerdict::Rejected(why) => {
                    self.safeguards.shadow = None;
                    eprintln!("[upgrade] SHADOW RUN REJECTED build {build}");
                    self.refuse_build(build, &format!("shadow run: {why}"));
                }
            }
        }
        let Some((&build, path)) = self
            .staged_verified_exes
            .iter()
            .rev()
            .find(|(b, _)| **b > self.current_build && !self.safeguards.passed.contains_key(b))
        else {
            return;
        };
        let path = path.clone();
        if self
            .safeguards
            .shadow
            .as_ref()
            .is_some_and(|s| s.build >= build)
        {
            return;
        }
        // A newer build replaces a shadow of an older one.
        self.safeguards.shadow = None;
        let Some(manifest) = self.manifests.get(&build) else {
            return;
        };
        if self.safeguards.network == NetworkProfile::TestnetBeta
            && manifest.practice_network_run > self.safeguards.network.run()
        {
            // A new practice-network run is a new chain: there is no ledger to compare.
            self.mark_passed(build, active_epoch, "a new practice-network run");
            return;
        }
        let required = shadow_seals_for(
            self.safeguards.network,
            required_shadow_seals(manifest.required_by_epoch, active_epoch),
        );
        match ShadowRun::start(
            build,
            &path,
            wal,
            self.safeguards.network,
            active_epoch.saturating_add(1),
            required,
        ) {
            Ok(run) => {
                eprintln!(
                    "[upgrade] shadow run of build {build} started: {required} seals must agree"
                );
                self.safeguards.shadow = Some(run);
            }
            Err(e) => self.refuse_build(build, &format!("its shadow run could not start: {e}")),
        }
    }

    /// Where `build` stands in the safeguards, for `node-update-status`: a short label and the
    /// epoch from which it may install, if known.
    pub(super) fn safeguard_status(&self, build: u64) -> Option<String> {
        if let Some(why) = self.safeguards.refused.get(&build) {
            let short: String = why.chars().take(50).collect();
            return Some(format!("rejected: {short}"));
        }
        if let Some(shadow) = self.safeguards.shadow.as_ref().filter(|s| s.build == build) {
            let (agreed, required) = shadow.progress();
            return Some(format!("shadow run {agreed}/{required} seals"));
        }
        if self.staged_verified_exes.contains_key(&build)
            && !self.safeguards.passed.contains_key(&build)
        {
            return Some("checked; shadow run waiting".to_owned());
        }
        None
    }

    /// Notes a seal this node applied, for the health watch.
    pub(super) fn note_seal_for_health(&mut self) {
        self.safeguards.health.on_seal(Instant::now());
    }

    /// Marks `build` as having passed its shadow run at `epoch`, for tests that stage a binary
    /// by hand.
    #[cfg(test)]
    pub(super) fn pass_safeguards_for_test(&mut self, build: u64, epoch: u64) {
        self.safeguards.passed.insert(build, epoch);
    }
}
