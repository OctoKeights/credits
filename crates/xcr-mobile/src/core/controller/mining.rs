//! The phone mining loop: every two seconds it reads the device, decides whether the miner may
//! work (`core::mining::decide`), starts, pauses or stops `xcr_cli::phone_mining::EarnOnlyMiner`
//! to match, and publishes what it's doing for the Earn screen.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_cli::phone_mining::EarnOnlyMiner;

use super::{HealthySeed, Repaint, SeedSlot, Shared, mutate, read};
use crate::core::Network;
use crate::core::mining::{Decision, DeviceSensors, Intensity, PauseReason, decide};

/// How often the loop looks at the device.
const CHECK_EVERY: Duration = Duration::from_secs(2);

pub(super) struct MiningLoop {
    pub state: Shared,
    pub seed: SeedSlot,
    pub healthy: HealthySeed,
    pub sensors: Arc<dyn DeviceSensors>,
    pub busy_screen: Arc<AtomicBool>,
    pub repaint: Repaint,
}

/// What a running miner was started with; a change restarts it.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Started {
    network: Network,
    intensity: Intensity,
    author: xcr_types::Address,
}

fn utc_day() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() / 86_400)
}

impl MiningLoop {
    pub fn spawn(self) {
        let _ = thread::Builder::new()
            .name("xcr-phone-mining".into())
            .spawn(move || self.run());
    }

    fn run(self) {
        let mut miner: Option<(Started, EarnOnlyMiner)> = None;
        // Shares accepted by the current miner when last counted, so restarts don't double count.
        let mut counted = 0u64;
        let mut shares_today = 0u64;
        let mut day = utc_day();
        let mut last_hashes = 0u64;
        let mut last_check = Instant::now();
        loop {
            let snap = read(&self.state);
            let prefs = snap.mining.prefs;
            let reading = self.sensors.read();
            let seed = self
                .seed
                .lock()
                .ok()
                .and_then(|s| s.as_ref().map(|z| *z.as_bytes()));
            let decision = match seed {
                None if prefs.enabled => Decision::Pause(PauseReason::WalletLocked),
                _ => decide(&prefs, &reading, self.busy_screen.load(Ordering::Relaxed)),
            };

            // Run a miner only while mining is on and the wallet is unlocked; restart it when
            // the network, the intensity or the wallet changes.
            let wanted = seed.filter(|_| prefs.enabled).map(|s| {
                let key = xcr_sdk::pocket_keypair(&s);
                (
                    Started {
                        network: snap.network,
                        intensity: prefs.intensity,
                        author: key.address(),
                    },
                    key.public_key(),
                )
            });
            match (&miner, wanted) {
                (Some((started, _)), Some((want, _))) if *started == want => {}
                (_, Some((want, author_pk))) => {
                    miner = Some((
                        want,
                        EarnOnlyMiner::start(
                            self.healthy.get(want.network),
                            author_pk,
                            want.intensity.settings(),
                            decision != Decision::Run,
                        ),
                    ));
                    counted = 0;
                    last_hashes = 0;
                }
                (Some(_), None) => {
                    miner = None;
                    counted = 0;
                    last_hashes = 0;
                }
                (None, None) => {}
            }

            let today = utc_day();
            if today != day {
                day = today;
                shares_today = 0;
            }
            let elapsed = last_check.elapsed().as_secs_f32().max(0.001);
            last_check = Instant::now();
            let (hashes_per_sec, epoch, message) = match &miner {
                Some((_, m)) => {
                    m.set_paused(decision != Decision::Run);
                    let r = m.report();
                    shares_today += r.shares_accepted.saturating_sub(counted);
                    counted = r.shares_accepted;
                    let rate = if decision == Decision::Run {
                        r.hashes.saturating_sub(last_hashes) as f32 / elapsed
                    } else {
                        0.0
                    };
                    last_hashes = r.hashes;
                    (rate, r.epoch.map(|e| e.0), r.last_message)
                }
                None => (0.0, None, String::new()),
            };

            let changed = mutate(&self.state, |st| {
                let v = &mut st.mining;
                let before = v.clone();
                v.decision = Some(decision);
                v.reading = reading;
                v.shares_today = shares_today;
                v.hashes_per_sec = hashes_per_sec;
                v.epoch = epoch;
                v.last_message = message;
                v.supported = true;
                *v != before
            });
            if changed {
                (self.repaint)();
            }
            thread::sleep(CHECK_EVERY);
        }
    }
}
