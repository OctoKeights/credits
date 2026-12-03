// SPDX-License-Identifier: Apache-2.0

//! **Earn-only mining for wallets that don't run a node** (Credits Mobile).
//!
//! A phone can't vote on payments, so it mines earn-only work
//! ([`xcr_ponc::WorkProof::EarnOnlyCpu`]): the same memory-hard VM and the same reward per unit
//! of work as a desktop, but it is never drawn for a committee. It works like this:
//!
//! 1. [`fetch_mining_job`] asks a node for the current epoch, its seed and the VM profile.
//! 2. Worker threads try nonces for the wallet's own Pocket address (the share's author), at the
//!    duty cycle the caller chose, and keep the wallet's two best shares this epoch.
//! 3. Each better share goes to the node with [`submit_earn_only_share`]. The node recomputes it,
//!    so a wallet can't claim more weight than its work gives, and pays its reward only to the
//!    Pocket of the key that did the work, so the node can't redirect it.
//!
//! The VM profile is a network rule: every node recomputes shares with it, so a phone can't use
//! a lighter one. A phone simply does fewer hashes than a desktop, and earns in proportion.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use xcr_crypto::PublicKey;
use xcr_net::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_ponc::{ComputeShare, PoncVmConfig, canonical_cpu_share_weight};
use xcr_types::{EpochId, Hash32};

const RPC_TIMEOUT: Duration = Duration::from_secs(3);

/// The work for one epoch, as a node described it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MiningJob {
    pub epoch: EpochId,
    pub epoch_seed: Hash32,
    pub min_cpu_zero_bits: u32,
    pub vm: PoncVmConfig,
    /// When the epoch is expected to end, by this device's clock.
    pub ends_at: Instant,
    /// False while the node isn't taking shares (before genesis, or while it catches up).
    pub open: bool,
}

/// Asks `node` for the current epoch's earn-only mining job.
pub fn fetch_mining_job(node: SocketAddr) -> io::Result<MiningJob> {
    match rpc_call(node, &NodeRpcRequest::GetMiningJob, RPC_TIMEOUT)? {
        NodeRpcResponse::MiningJob {
            epoch,
            epoch_seed,
            min_cpu_zero_bits,
            scratchpad_words,
            rounds,
            ms_left_in_epoch,
            mining_open,
        } => Ok(MiningJob {
            epoch,
            epoch_seed,
            min_cpu_zero_bits,
            vm: PoncVmConfig {
                scratchpad_words: scratchpad_words as usize,
                rounds,
            },
            ends_at: Instant::now() + Duration::from_millis(u64::from(ms_left_in_epoch)),
            open: mining_open,
        }),
        NodeRpcResponse::Error(e) => Err(io::Error::other(format!(
            "this node doesn't offer phone mining ({e})"
        ))),
        other => Err(io::Error::other(format!(
            "unexpected reply to a mining job request: {other:?}"
        ))),
    }
}

/// What a node said about a submitted share.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmitOutcome {
    pub accepted: bool,
    pub message: String,
}

/// Hands one nonce of earn-only work to `node`. Rewards go to `author`'s Pocket.
pub fn submit_earn_only_share(
    node: SocketAddr,
    author: PublicKey,
    epoch: EpochId,
    nonce: u64,
    signal_bits: u32,
) -> io::Result<SubmitOutcome> {
    let req = NodeRpcRequest::SubmitEarnOnlyShare {
        epoch,
        nonce,
        signal_bits,
        author_pubkey: author,
    };
    match rpc_call(node, &req, RPC_TIMEOUT)? {
        NodeRpcResponse::ContractReceipt {
            accepted, message, ..
        } => Ok(SubmitOutcome { accepted, message }),
        NodeRpcResponse::Error(e) => Ok(SubmitOutcome {
            accepted: false,
            message: e,
        }),
        other => Err(io::Error::other(format!(
            "unexpected reply to a share: {other:?}"
        ))),
    }
}

/// How hard the miner works.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MinerSettings {
    /// Worker threads. Phones do best with one or two, on the fast cores.
    pub threads: usize,
    /// Share of each second spent working, 1 to 100. Lower runs cooler.
    pub duty_percent: u8,
}

impl MinerSettings {
    /// One thread, working half the time: cool and gentle on the battery.
    pub const GENTLE: Self = Self {
        threads: 1,
        duty_percent: 50,
    };
    /// Two threads, working all the time while the conditions allow.
    pub const FULL: Self = Self {
        threads: 2,
        duty_percent: 100,
    };

    fn clamped(self) -> Self {
        Self {
            threads: self.threads.clamp(1, 8),
            duty_percent: self.duty_percent.clamp(1, 100),
        }
    }
}

/// What the miner has done since it started.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MinerReport {
    pub hashes: u64,
    /// Shares the node accepted.
    pub shares_accepted: u64,
    /// The epoch being worked on, if a job has been fetched.
    pub epoch: Option<EpochId>,
    /// Weight of this epoch's best accepted share.
    pub best_weight_this_epoch: u64,
    /// The last thing worth telling the user (an error, or the last share's result).
    pub last_message: String,
    pub paused: bool,
}

#[derive(Default)]
struct Shared {
    hashes: AtomicU64,
    paused: AtomicBool,
    stop: AtomicBool,
    report: Mutex<MinerReport>,
}

/// A running miner. Pause it whenever the device's conditions stop allowing work; it resumes
/// where it left off. Dropping it stops the threads.
pub struct EarnOnlyMiner {
    shared: Arc<Shared>,
    threads: Vec<thread::JoinHandle<()>>,
}

impl EarnOnlyMiner {
    /// Starts mining for `author` (the wallet's Pocket key) through `node`, initially paused if
    /// `paused` is true.
    pub fn start(
        node: SocketAddr,
        author: PublicKey,
        settings: MinerSettings,
        paused: bool,
    ) -> Self {
        let settings = settings.clamped();
        let shared = Arc::new(Shared::default());
        shared.paused.store(paused, Ordering::Relaxed);
        let job: Arc<Mutex<Option<MiningJob>>> = Arc::new(Mutex::new(None));
        let (found_tx, found_rx) = mpsc::channel::<(EpochId, u64, u64)>();
        let mut threads = Vec::with_capacity(settings.threads + 1);

        // Coordinator: fetches the job each epoch and hands found shares to the node.
        {
            let shared = Arc::clone(&shared);
            let job = Arc::clone(&job);
            threads.push(thread::spawn(move || {
                coordinate(node, author, &shared, &job, &found_rx);
            }));
        }
        let author_addr = author.to_address();
        for worker in 0..settings.threads {
            let shared = Arc::clone(&shared);
            let job = Arc::clone(&job);
            let found_tx = found_tx.clone();
            threads.push(thread::spawn(move || {
                work(
                    worker as u64,
                    settings,
                    author_addr,
                    &shared,
                    &job,
                    &found_tx,
                );
            }));
        }
        Self { shared, threads }
    }

    /// Pauses or resumes work at once. Paused threads only sleep.
    pub fn set_paused(&self, paused: bool) {
        self.shared.paused.store(paused, Ordering::Relaxed);
    }

    /// What the miner has done so far.
    pub fn report(&self) -> MinerReport {
        let mut r = self
            .shared
            .report
            .lock()
            .map(|r| r.clone())
            .unwrap_or_default();
        r.hashes = self.shared.hashes.load(Ordering::Relaxed);
        r.paused = self.shared.paused.load(Ordering::Relaxed);
        r
    }

    /// Stops the threads and waits for them.
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

impl Drop for EarnOnlyMiner {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn set_message(shared: &Shared, msg: impl Into<String>) {
    if let Ok(mut r) = shared.report.lock() {
        r.last_message = msg.into();
    }
}

/// Sleeps in short steps so a stop is noticed quickly.
fn nap(shared: &Shared, total: Duration) {
    let until = Instant::now() + total;
    while Instant::now() < until && !shared.stop.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(50).min(until - Instant::now()));
    }
}

fn coordinate(
    node: SocketAddr,
    author: PublicKey,
    shared: &Shared,
    job: &Mutex<Option<MiningJob>>,
    found: &mpsc::Receiver<(EpochId, u64, u64)>,
) {
    // The weights of this epoch's two best accepted shares: only better ones are worth sending,
    // since the network keeps two per author.
    let mut best: [u64; 2] = [0, 0];
    let mut next_fetch = Instant::now();
    while !shared.stop.load(Ordering::Relaxed) {
        if Instant::now() >= next_fetch {
            match fetch_mining_job(node) {
                Ok(j) => {
                    let new_epoch =
                        job.lock().ok().and_then(|g| g.as_ref().map(|g| g.epoch)) != Some(j.epoch);
                    if new_epoch {
                        best = [0, 0];
                        if let Ok(mut r) = shared.report.lock() {
                            r.epoch = Some(j.epoch);
                            r.best_weight_this_epoch = 0;
                        }
                    }
                    if !j.open {
                        set_message(shared, "The network isn't taking shares yet");
                    }
                    // Fetch again shortly after this epoch should end, and at least every 15 s.
                    let until_end = j.ends_at.saturating_duration_since(Instant::now());
                    next_fetch = Instant::now()
                        + (until_end + Duration::from_millis(300)).min(Duration::from_secs(15));
                    if let Ok(mut g) = job.lock() {
                        *g = Some(j);
                    }
                }
                Err(e) => {
                    set_message(shared, format!("Can't reach the network: {e}"));
                    next_fetch = Instant::now() + Duration::from_secs(10);
                }
            }
        }
        match found.recv_timeout(Duration::from_millis(200)) {
            Ok((epoch, nonce, weight)) => {
                let current = job.lock().ok().and_then(|g| g.as_ref().map(|g| g.epoch));
                if current != Some(epoch) || weight <= best[0].min(best[1]) {
                    continue;
                }
                match submit_earn_only_share(node, author, epoch, nonce, 0) {
                    Ok(out) if out.accepted => {
                        let slot = usize::from(best[1] < best[0]);
                        best[slot] = weight;
                        if let Ok(mut r) = shared.report.lock() {
                            r.shares_accepted += 1;
                            r.best_weight_this_epoch = best[0].max(best[1]);
                            r.last_message = out.message;
                        }
                    }
                    Ok(out) => set_message(shared, out.message),
                    Err(e) => set_message(shared, format!("Couldn't hand in a share: {e}")),
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
}

fn work(
    worker: u64,
    settings: MinerSettings,
    author: xcr_types::Address,
    shared: &Shared,
    job: &Mutex<Option<MiningJob>>,
    found: &mpsc::Sender<(EpochId, u64, u64)>,
) {
    let mut pad: Vec<u64> = Vec::new();
    // Each thread starts somewhere different, so threads (and restarts) don't repeat nonces.
    let r = xcr_crypto::os_random_32();
    let mut nonce = u64::from_le_bytes(r[..8].try_into().expect("8 bytes")) ^ (worker << 56);
    let slice = Duration::from_millis(200);
    let work_for = slice * u32::from(settings.duty_percent) / 100;
    let rest_for = slice - work_for;
    let mut best_this_epoch: (Option<EpochId>, u64) = (None, 0);
    while !shared.stop.load(Ordering::Relaxed) {
        if shared.paused.load(Ordering::Relaxed) {
            nap(shared, Duration::from_millis(250));
            continue;
        }
        let Some(j) = job.lock().ok().and_then(|g| g.clone()) else {
            nap(shared, Duration::from_millis(250));
            continue;
        };
        if !j.open {
            nap(shared, Duration::from_secs(1));
            continue;
        }
        if best_this_epoch.0 != Some(j.epoch) {
            best_this_epoch = (Some(j.epoch), 0);
        }
        let started = Instant::now();
        while started.elapsed() < work_for
            && !shared.stop.load(Ordering::Relaxed)
            && !shared.paused.load(Ordering::Relaxed)
        {
            nonce = nonce.wrapping_add(1);
            shared.hashes.fetch_add(1, Ordering::Relaxed);
            if let Some(share) = ComputeShare::try_earn_only_share_at_nonce(
                j.epoch,
                &j.epoch_seed,
                author,
                nonce,
                0,
                j.min_cpu_zero_bits,
                &j.vm,
                &mut pad,
            ) && share.verified_weight > best_this_epoch.1
            {
                best_this_epoch.1 = share.verified_weight;
                let _ = found.send((j.epoch, nonce, share.verified_weight));
            }
        }
        if !rest_for.is_zero() {
            nap(shared, rest_for);
        }
    }
}

/// The weight a digest earns, for showing a share's worth in the app.
pub fn share_weight(digest: &Hash32, min_zero_bits: u32) -> u64 {
    canonical_cpu_share_weight(digest, min_zero_bits)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_are_kept_in_range() {
        let s = MinerSettings {
            threads: 0,
            duty_percent: 0,
        }
        .clamped();
        assert_eq!((s.threads, s.duty_percent), (1, 1));
        let s = MinerSettings {
            threads: 64,
            duty_percent: 250,
        }
        .clamped();
        assert_eq!((s.threads, s.duty_percent), (8, 100));
    }

    #[test]
    fn a_miner_with_no_node_reports_it_and_stops_cleanly() {
        // Nothing listens on this port, so the job fetch fails and the miner says so.
        let node: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let kp = xcr_crypto::Keypair::from_seed(
            xcr_crypto::SignatureScheme::HybridSchnorr25519MlDsa65,
            [7; 32],
        );
        let miner = EarnOnlyMiner::start(node, kp.public_key(), MinerSettings::GENTLE, false);
        let deadline = Instant::now() + Duration::from_secs(8);
        while miner.report().last_message.is_empty() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(50));
        }
        let r = miner.report();
        assert!(
            r.last_message.starts_with("Can't reach the network"),
            "{r:?}"
        );
        // No job, so no work was done.
        assert_eq!(r.hashes, 0);
        miner.stop();
    }
}
