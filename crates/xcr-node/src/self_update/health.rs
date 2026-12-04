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

//! **Automatic rollback** (`docs/UPGRADES.md` §12 item 4): for a day after a node switches to a
//! new release it compares its own health with the day before, and goes back to the previous
//! release by itself if seals or confirmations got clearly slower, or seals stopped.
//!
//! The release being replaced measures the baseline and writes it, with the end of the watch, to
//! `<data_dir>/releases/health_watch.txt` just before the switch. The new release reads it when
//! it starts and keeps measuring. Going back is safe for the whole watch: it ends no later than
//! the first rule the previous release does not know activates, and until then the shadow run
//! proved both releases compute the same ledger.

use super::*;
use std::collections::VecDeque;

/// Seals the watch lasts after a switch (one day).
pub const HEALTH_WATCH_SEALS: u64 = 1_440;
/// Seals (and confirmations) a median is taken over.
pub const HEALTH_SAMPLE: usize = 60;
/// Seals slower than this many times the baseline (and [`SEAL_SLOWER_BY`] slower) roll back.
pub const SEAL_SLOWDOWN_PERCENT: u64 = 150;
pub const SEAL_SLOWER_BY: Duration = Duration::from_secs(30);
/// Confirmations slower than this many times the baseline (and [`CONFIRM_SLOWER_BY`] slower)
/// roll back.
pub const CONFIRM_SLOWDOWN_PERCENT: u64 = 200;
pub const CONFIRM_SLOWER_BY: Duration = Duration::from_millis(500);
/// No seal for this long rolls back.
pub const NO_SEAL_ROLLBACK: Duration = Duration::from_secs(600);
/// Confirmations needed before their median counts.
const MIN_CONFIRMATIONS: usize = 20;
const WATCH_FILE: &str = "health_watch.txt";
const ROLLED_BACK_FILE: &str = "rolled_back.txt";

/// Times between seals and payment confirmations, newest last.
#[derive(Debug, Default)]
pub struct HealthMeter {
    last_seal: Option<Instant>,
    seal_ms: VecDeque<u64>,
}

static CONFIRMATIONS_MS: Mutex<VecDeque<u64>> = Mutex::new(VecDeque::new());

/// Notes how long one of this node's payments took to reach a quorum.
pub fn note_confirmation_ms(ms: u64) {
    if let Ok(mut c) = CONFIRMATIONS_MS.lock() {
        c.push_back(ms);
        let excess = c.len().saturating_sub(HEALTH_WATCH_SEALS as usize);
        c.drain(..excess);
    }
}

fn recent_confirmations(n: usize) -> Vec<u64> {
    CONFIRMATIONS_MS
        .lock()
        .map(|c| c.iter().rev().take(n).copied().collect())
        .unwrap_or_default()
}

fn median(mut v: Vec<u64>) -> Option<u64> {
    if v.is_empty() {
        return None;
    }
    v.sort_unstable();
    Some(v[v.len() / 2])
}

impl HealthMeter {
    /// Notes a seal applied at `now`.
    pub fn on_seal(&mut self, now: Instant) {
        if let Some(last) = self.last_seal {
            self.seal_ms
                .push_back(now.saturating_duration_since(last).as_millis() as u64);
            let excess = self
                .seal_ms
                .len()
                .saturating_sub(HEALTH_WATCH_SEALS as usize);
            self.seal_ms.drain(..excess);
        }
        self.last_seal = Some(now);
    }

    fn median_seal_ms(&self, n: usize) -> Option<u64> {
        median(self.seal_ms.iter().rev().take(n).copied().collect())
    }

    fn seals(&self) -> usize {
        self.seal_ms.len()
    }
}

/// What the release being replaced measured, and when the watch ends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HealthWatch {
    /// The build that was replaced, and the build now watched.
    pub previous_build: u64,
    pub build: u64,
    /// Median time between seals, and median confirmation time, before the switch.
    pub seal_ms: Option<u64>,
    pub confirm_ms: Option<u64>,
    /// The watch ends at this epoch.
    pub until_epoch: u64,
}

impl HealthWatch {
    fn to_text(&self) -> String {
        let opt = |v: Option<u64>| v.map_or("none".to_owned(), |v| v.to_string());
        format!(
            "previous_build={}\nbuild={}\nseal_ms={}\nconfirm_ms={}\nuntil_epoch={}\n",
            self.previous_build,
            self.build,
            opt(self.seal_ms),
            opt(self.confirm_ms),
            self.until_epoch
        )
    }

    fn from_text(text: &str) -> Option<Self> {
        let get = |key: &str| {
            text.lines()
                .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
                .map(str::trim)
        };
        let num = |key: &str| get(key)?.parse::<u64>().ok();
        Some(Self {
            previous_build: num("previous_build")?,
            build: num("build")?,
            seal_ms: num("seal_ms"),
            confirm_ms: num("confirm_ms"),
            until_epoch: num("until_epoch")?,
        })
    }
}

/// Why the watched release should be rolled back, if it should: seals or confirmations over the
/// last [`HEALTH_SAMPLE`] clearly slower than `watch`'s baseline, or no seal for
/// [`NO_SEAL_ROLLBACK`] (`since_last_seal`).
pub fn rollback_reason(
    watch: &HealthWatch,
    meter: &HealthMeter,
    confirmations_ms: &[u64],
    since_last_seal: Duration,
) -> Option<String> {
    if since_last_seal >= NO_SEAL_ROLLBACK {
        return Some(format!(
            "no seal for {} minutes after switching to build {}",
            since_last_seal.as_secs() / 60,
            watch.build
        ));
    }
    if let (Some(base), true) = (watch.seal_ms, meter.seals() >= HEALTH_SAMPLE)
        && let Some(now) = meter.median_seal_ms(HEALTH_SAMPLE)
        && now * 100 > base * SEAL_SLOWDOWN_PERCENT
        && now > base + SEAL_SLOWER_BY.as_millis() as u64
    {
        return Some(format!(
            "seals take {now} ms apart on build {}, against {base} ms before the switch",
            watch.build
        ));
    }
    if let Some(base) = watch.confirm_ms
        && confirmations_ms.len() >= MIN_CONFIRMATIONS
        && let Some(now) = median(confirmations_ms.to_vec())
        && now * 100 > base * CONFIRM_SLOWDOWN_PERCENT
        && now > base + CONFIRM_SLOWER_BY.as_millis() as u64
    {
        return Some(format!(
            "payments take {now} ms to confirm on build {}, against {base} ms before the switch",
            watch.build
        ));
    }
    None
}

impl NodeSwarmUpdater {
    fn watch_path(&self) -> PathBuf {
        self.releases_dir().join(WATCH_FILE)
    }

    /// Builds this node rolled back from, which it never installs again by itself.
    pub fn rolled_back_builds(&self) -> BTreeSet<u64> {
        fs::read_to_string(self.releases_dir().join(ROLLED_BACK_FILE))
            .unwrap_or_default()
            .lines()
            .filter_map(|l| l.trim().parse().ok())
            .collect()
    }

    /// Writes the baseline for the switch to `build`, measured by this (the replaced) release,
    /// with the watch ending after [`HEALTH_WATCH_SEALS`] epochs or at `first_new_rule_epoch`.
    pub fn arm_health_watch(
        &self,
        build: u64,
        active_epoch: u64,
        first_new_rule_epoch: Option<u64>,
    ) -> io::Result<()> {
        let until_epoch = active_epoch
            .saturating_add(HEALTH_WATCH_SEALS)
            .min(first_new_rule_epoch.unwrap_or(u64::MAX));
        let watch = HealthWatch {
            previous_build: self.current_build,
            build,
            seal_ms: self
                .safeguards
                .health
                .median_seal_ms(HEALTH_WATCH_SEALS as usize),
            confirm_ms: median(recent_confirmations(HEALTH_WATCH_SEALS as usize)),
            until_epoch,
        };
        fs::create_dir_all(self.releases_dir())?;
        fs::write(self.watch_path(), watch.to_text())
    }

    /// Reads the watch the replaced release left for this build, if any.
    pub(super) fn load_health_watch(&mut self) {
        self.safeguards.watch = fs::read_to_string(self.watch_path())
            .ok()
            .and_then(|t| HealthWatch::from_text(&t))
            .filter(|w| w.build == self.current_build);
        self.safeguards.switched_at = Instant::now();
    }

    /// The watch this build is under, if any.
    pub fn health_watch(&self) -> Option<&HealthWatch> {
        self.safeguards.watch.as_ref()
    }

    /// Checks the watch at `active_epoch`: ends it once its epoch is reached, and says why the
    /// node must go back to its previous release if it must.
    pub fn health_rollback_due(&mut self, active_epoch: u64) -> Option<String> {
        let watch = self.safeguards.watch.as_ref()?;
        if active_epoch >= watch.until_epoch {
            eprintln!(
                "[upgrade] build {} kept: no slowdown in the day after the switch",
                watch.build
            );
            self.safeguards.watch = None;
            let _ = fs::remove_file(self.watch_path());
            return None;
        }
        let since_last_seal = self
            .safeguards
            .health
            .last_seal
            .unwrap_or(self.safeguards.switched_at)
            .elapsed();
        rollback_reason(
            watch,
            &self.safeguards.health,
            &recent_confirmations(HEALTH_SAMPLE),
            since_last_seal,
        )
    }

    /// Goes back to the previous release: records this build as rolled back so it is never
    /// installed again by itself, puts `<exe>.prev` back in place and returns the executable to
    /// start. Logs `[upgrade] ROLLED BACK`.
    pub fn roll_back_to_previous(&mut self, why: &str) -> io::Result<PathBuf> {
        let cur_exe = canonical_node_exe(&env::current_exe()?);
        let prev_exe = if let Some(ext) = cur_exe.extension().and_then(|e| e.to_str()) {
            cur_exe.with_extension(format!("{ext}.prev"))
        } else {
            cur_exe.with_extension("prev")
        };
        if !prev_exe.exists() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no previous release at {}", prev_exe.display()),
            ));
        }
        fs::create_dir_all(self.releases_dir())?;
        let mut list =
            fs::read_to_string(self.releases_dir().join(ROLLED_BACK_FILE)).unwrap_or_default();
        list.push_str(&format!("{}\n", self.current_build));
        fs::write(self.releases_dir().join(ROLLED_BACK_FILE), list)?;
        let aside = cur_exe.with_extension("rolled-back");
        let _ = fs::remove_file(&aside);
        fs::rename(&cur_exe, &aside)?;
        fs::copy(&prev_exe, &cur_exe)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&cur_exe, fs::Permissions::from_mode(0o755));
        }
        let _ = fs::remove_file(self.watch_path());
        self.safeguards.watch = None;
        eprintln!(
            "[upgrade] ROLLED BACK from build {} to the previous release: {why}",
            self.current_build
        );
        Ok(cur_exe)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn watch(seal_ms: u64, confirm_ms: u64) -> HealthWatch {
        HealthWatch {
            previous_build: 1,
            build: 2,
            seal_ms: Some(seal_ms),
            confirm_ms: Some(confirm_ms),
            until_epoch: 100,
        }
    }

    fn meter(intervals_ms: u64, n: usize) -> HealthMeter {
        let mut m = HealthMeter::default();
        let start = Instant::now();
        for i in 0..=n as u64 {
            m.on_seal(start + Duration::from_millis(i * intervals_ms));
        }
        m
    }

    /// Proves CLAIM-UPG-04.
    #[test]
    fn a_clear_slowdown_after_a_switch_rolls_back_and_noise_does_not() {
        let w = watch(60_000, 400);
        let quick = Duration::from_secs(1);
        // As before: stay.
        assert_eq!(
            rollback_reason(&w, &meter(60_000, 60), &[400; 30], quick),
            None
        );
        // A little slower is noise: stay.
        assert_eq!(
            rollback_reason(&w, &meter(80_000, 60), &[700; 30], quick),
            None
        );
        // Seals 1.5 times slower and 30 s slower: go back.
        assert!(rollback_reason(&w, &meter(95_000, 60), &[400; 30], quick).is_some());
        // Too few seals to judge yet: stay.
        assert_eq!(
            rollback_reason(&w, &meter(95_000, 10), &[400; 30], quick),
            None
        );
        // Confirmations twice as slow and half a second slower: go back.
        assert!(rollback_reason(&w, &meter(60_000, 60), &[1_000; 30], quick).is_some());
        // Seals stopped for ten minutes: go back.
        assert!(rollback_reason(&w, &meter(60_000, 1), &[], NO_SEAL_ROLLBACK).is_some());
        // The watch survives a restart as text.
        assert_eq!(HealthWatch::from_text(&w.to_text()), Some(w));
    }
}
