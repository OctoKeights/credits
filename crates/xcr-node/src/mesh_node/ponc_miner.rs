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

//! Background CPU mining: the thread count setting, the hashrate gauges and the worker pool.

use super::*;

pub(super) static PONC_MINER_THREADS_OVERRIDE: AtomicUsize = AtomicUsize::new(0);
pub(super) static PONC_HASHRATE_HPS: AtomicU64 = AtomicU64::new(0);
pub(super) static PONC_LOCAL_EPOCH_WEIGHT: AtomicU64 = AtomicU64::new(0);

/// Dynamically sets the number of background CPU compute threads (`1..=32`) used for PoNC mining.
pub fn set_ponc_miner_threads(threads: usize) {
    PONC_MINER_THREADS_OVERRIDE.store(threads.clamp(1, 32), Ordering::Relaxed);
}

/// Returns the active number of CPU compute threads used by the background PoNC miner.
pub fn current_ponc_miner_threads() -> usize {
    let ov = PONC_MINER_THREADS_OVERRIDE.load(Ordering::Relaxed);
    if ov > 0 {
        return ov;
    }
    if cfg!(debug_assertions) {
        1
    } else {
        default_miner_threads(
            thread::available_parallelism()
                .map(|p| p.get())
                .unwrap_or(1),
        )
    }
}

/// Mining threads used when none are configured: half the cores, so the other half stays
/// free for checking proofs and signatures. Mining on every core slowed a three-node
/// test mesh from about 380 to 235 payments a second (`docs/CODE_EFFICIENCY_AND_QUALITY.md`).
pub(super) fn default_miner_threads(cores: usize) -> usize {
    (cores / 2).clamp(1, 32)
}

/// Returns the live measured PoNC CPU VM execution rate (`hashes / second`) across active cores.
pub fn local_ponc_hashrate_hps() -> u64 {
    PONC_HASHRATE_HPS.load(Ordering::Relaxed)
}

/// Returns the local node's verified Share-DAG compute weight in the current epoch.
pub fn local_ponc_epoch_weight() -> u64 {
    PONC_LOCAL_EPOCH_WEIGHT.load(Ordering::Relaxed)
}

pub(super) struct MinerTargetState {
    pub(super) epoch: EpochId,
    pub(super) epoch_seed: Hash32,
    /// The reward address shares commit to (`ComputeShare::reward`), per the epoch's rules.
    pub(super) reward: Option<Address>,
    /// PoNC difficulty, upgrade signal bits, and VM profile in force at `epoch`.
    pub(super) signal_bits: u32,
    pub(super) min_difficulty_q8: u32,
    pub(super) vm_cfg: PoncVmConfig,
    pub(super) enabled: bool,
    pub(super) stop_all: bool,
    pub(super) top2_weights: [u64; 2],
}

pub(super) struct BackgroundPoncPool {
    pub(super) target: Arc<Mutex<MinerTargetState>>,
    pub(super) rx: mpsc::Receiver<ComputeShare>,
}

impl BackgroundPoncPool {
    pub(super) fn spawn(author: Address, enable_pool: bool) -> Self {
        let (tx, rx) = mpsc::channel::<ComputeShare>();
        let target = Arc::new(Mutex::new(MinerTargetState {
            epoch: EpochId(0),
            epoch_seed: Hash32::ZERO,
            reward: None,
            signal_bits: 0,
            // Replaced by `sync_epoch` before mining is enabled.
            min_difficulty_q8: 0,
            vm_cfg: PoncVmConfig::devnet_profile(),
            enabled: false,
            stop_all: !enable_pool,
            top2_weights: [0, 0],
        }));

        if enable_pool {
            let max_workers = thread::available_parallelism()
                .map(|p| p.get())
                .unwrap_or(1)
                .clamp(1, 32);
            let hash_counter = Arc::new(AtomicU64::new(0));
            let sample_clock = Arc::new(Mutex::new(Instant::now()));

            for worker_idx in 0..max_workers {
                let target_ref = Arc::clone(&target);
                let tx_out = tx.clone();
                let counter_ref = Arc::clone(&hash_counter);
                let clock_ref = Arc::clone(&sample_clock);

                thread::spawn(move || {
                    let mut step: u64 = 0;
                    let mut observed_epoch = EpochId(u64::MAX);
                    loop {
                        let (
                            epoch,
                            seed,
                            reward,
                            signal_bits,
                            min_difficulty_q8,
                            vm_cfg,
                            enabled,
                            stop_all,
                            floor_w,
                        ) = {
                            let guard = lock_or_recover(&target_ref);
                            (
                                guard.epoch,
                                guard.epoch_seed,
                                guard.reward,
                                guard.signal_bits,
                                guard.min_difficulty_q8,
                                guard.vm_cfg,
                                guard.enabled,
                                guard.stop_all,
                                guard.top2_weights[0].min(guard.top2_weights[1]),
                            )
                        };
                        if stop_all {
                            break;
                        }
                        let active_limit = current_ponc_miner_threads();
                        if !enabled || worker_idx >= active_limit {
                            thread::sleep(Duration::from_millis(50));
                            continue;
                        }
                        if epoch != observed_epoch {
                            observed_epoch = epoch;
                            step = 0;
                        }

                        // The work is computed for the author and the reward address together.
                        let worker = share_worker(&author, reward.as_ref());
                        // Execute a non-blocking batch of 32 memory-hard CPU VM evaluations:
                        let mut best_in_batch: Option<ComputeShare> = None;
                        let mut min_needed = floor_w.saturating_add(floor_w / 10);
                        for _ in 0..32u64 {
                            let nonce = 1_000_000u64
                                .wrapping_add(epoch.0.wrapping_mul(1_000_003))
                                .wrapping_add(worker_idx as u64)
                                .wrapping_add(step.wrapping_mul(max_workers as u64));
                            step = step.wrapping_add(1);
                            let digest =
                                execute_ponc_vm(&seed, &worker, nonce, signal_bits, &vm_cfg);
                            let weight =
                                canonical_cpu_share_weight_at_q8(&digest, min_difficulty_q8);
                            if weight > min_needed {
                                let (maybe_sh, _) = ComputeShare::try_mine_cpu_share_budget(
                                    epoch,
                                    &seed,
                                    author,
                                    reward,
                                    Vec::new(),
                                    nonce,
                                    1,
                                    signal_bits,
                                    min_difficulty_q8,
                                    &vm_cfg,
                                );
                                if let Some(sh) = maybe_sh {
                                    min_needed = sh.verified_weight;
                                    best_in_batch = Some(sh);
                                }
                            }
                        }

                        let prev_hashes = counter_ref.fetch_add(32, Ordering::Relaxed) + 32;
                        if worker_idx == 0
                            && let Ok(mut clk) = clock_ref.try_lock()
                        {
                            let elapsed = clk.elapsed().as_secs_f64();
                            if elapsed >= 1.0 {
                                let total = counter_ref.swap(0, Ordering::Relaxed);
                                PONC_HASHRATE_HPS
                                    .store((total as f64 / elapsed) as u64, Ordering::Relaxed);
                                *clk = Instant::now();
                            }
                        } else if prev_hashes > 1_000_000
                            && let Ok(mut clk) = clock_ref.try_lock()
                        {
                            let elapsed = clk.elapsed().as_secs_f64().max(0.05);
                            let total = counter_ref.swap(0, Ordering::Relaxed);
                            PONC_HASHRATE_HPS
                                .store((total as f64 / elapsed) as u64, Ordering::Relaxed);
                            *clk = Instant::now();
                        }

                        if let Some(candidate) = best_in_batch {
                            let should_send = {
                                let mut guard = lock_or_recover(&target_ref);
                                if guard.epoch == candidate.epoch && guard.enabled {
                                    let min_slot = if guard.top2_weights[0] <= guard.top2_weights[1]
                                    {
                                        0
                                    } else {
                                        1
                                    };
                                    let cur_min = guard.top2_weights[min_slot];
                                    if candidate.verified_weight
                                        > cur_min.saturating_add(cur_min / 10)
                                    {
                                        guard.top2_weights[min_slot] = candidate.verified_weight;
                                        true
                                    } else {
                                        false
                                    }
                                } else {
                                    false
                                }
                            };
                            if should_send && tx_out.send(candidate).is_err() {
                                break;
                            }
                        }
                    }
                });
            }
        }

        Self { target, rx }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn sync_epoch(
        &self,
        epoch: EpochId,
        seed: Hash32,
        reward: Option<Address>,
        signal_bits: u32,
        min_difficulty_q8: u32,
        rules: &ProtocolRules,
        enabled: bool,
    ) {
        let mut guard = lock_or_recover(&self.target);
        if guard.epoch != epoch
            || guard.epoch_seed != seed
            || guard.reward != reward
            || guard.signal_bits != signal_bits
        {
            guard.epoch = epoch;
            guard.epoch_seed = seed;
            guard.reward = reward;
            guard.signal_bits = signal_bits;
            guard.top2_weights = [0, 0];
        }
        guard.min_difficulty_q8 = min_difficulty_q8;
        guard.vm_cfg = rules.ponc_vm;
        guard.enabled = enabled;
        if !enabled {
            PONC_HASHRATE_HPS.store(0, Ordering::Relaxed);
        }
    }
}

impl Drop for BackgroundPoncPool {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.target.lock() {
            guard.stop_all = true;
            guard.enabled = false;
        }
        PONC_HASHRATE_HPS.store(0, Ordering::Relaxed);
        PONC_LOCAL_EPOCH_WEIGHT.store(0, Ordering::Relaxed);
    }
}
