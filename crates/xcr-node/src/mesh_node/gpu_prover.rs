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

//! Optional GPU boost for zk-fold work: the prover hook and its background pool.

use super::*;

/// Safe hardware-abstraction trait implemented by both `xcr_gpu_sys::HeadlessLinuxGpu`
/// (on headless Linux servers) and `wgpu` compute shaders (in `xcr-desktop`).
pub trait GpuZkBatchProver: Send + Sync {
    fn device_name(&self) -> &str;
    fn search_zk_fold_batch(
        &self,
        context_hash: &[u8; 32],
        base_nonce: u64,
        batch_threads: u32,
        min_zero_bits: u32,
    ) -> Option<(u64, u32)>;
}

impl GpuZkBatchProver for HeadlessLinuxGpu {
    fn device_name(&self) -> &str {
        Self::device_name(self)
    }

    fn search_zk_fold_batch(
        &self,
        context_hash: &[u8; 32],
        base_nonce: u64,
        batch_threads: u32,
        min_zero_bits: u32,
    ) -> Option<(u64, u32)> {
        Self::search_zk_fold_batch(self, context_hash, base_nonce, batch_threads, min_zero_bits)
    }
}

pub(super) static GPU_ZK_BOOST_ENABLED: AtomicBool = AtomicBool::new(true);
pub(super) static GPU_ZK_EVALS_PER_SEC: AtomicU64 = AtomicU64::new(0);
pub(super) static GPU_PROVER_SLOT: OnceLock<Mutex<Option<Arc<dyn GpuZkBatchProver>>>> =
    OnceLock::new();

pub(super) fn prover_slot() -> &'static Mutex<Option<Arc<dyn GpuZkBatchProver>>> {
    GPU_PROVER_SLOT.get_or_init(|| {
        let auto = HeadlessLinuxGpu::probe().map(|g| Arc::new(g) as Arc<dyn GpuZkBatchProver>);
        Mutex::new(auto)
    })
}

/// Registers an external safe GPU batch prover (such as `xcr-desktop`'s `wgpu` backend).
pub fn register_gpu_zk_prover(prover: Arc<dyn GpuZkBatchProver>) {
    *lock_or_recover(prover_slot()) = Some(prover);
}

/// Enables or pauses Tier-2 GPU `RecursiveZkState` proving at runtime.
pub fn set_gpu_zk_boost_enabled(enabled: bool) {
    GPU_ZK_BOOST_ENABLED.store(enabled, Ordering::Relaxed);
    if !enabled {
        GPU_ZK_EVALS_PER_SEC.store(0, Ordering::Relaxed);
    }
}

/// Returns whether Tier-2 GPU `RecursiveZkState` acceleration is enabled.
pub fn is_gpu_zk_boost_enabled() -> bool {
    GPU_ZK_BOOST_ENABLED.load(Ordering::Relaxed)
}

/// Returns the detected GPU device name (`OpenCL` on Linux servers or `wgpu` on Desktop), if any.
pub fn gpu_zk_device_name() -> Option<String> {
    lock_or_recover(prover_slot())
        .as_ref()
        .map(|p| p.device_name().to_owned())
}

/// Returns the live GPU `RecursiveZkState` evaluation rate (`evals / sec`), or `0` when idle (`0W`).
pub fn local_gpu_zk_evals_per_sec() -> u64 {
    GPU_ZK_EVALS_PER_SEC.load(Ordering::Relaxed)
}

pub(super) struct GpuZkJobState {
    pub(super) epoch: EpochId,
    pub(super) epoch_seed: Hash32,
    /// The reward address shares commit to (`ComputeShare::reward`), per the epoch's rules.
    pub(super) reward: Option<Address>,
    pub(super) state_root: Hash32,
    pub(super) verified_tx_count: u32,
    pub(super) enabled: bool,
    pub(super) stop_all: bool,
    pub(super) best_zk_weight: u64,
}

pub(super) struct BackgroundGpuZkPool {
    pub(super) state: Arc<Mutex<GpuZkJobState>>,
    pub(super) rx: mpsc::Receiver<ComputeShare>,
}

impl BackgroundGpuZkPool {
    pub(super) fn spawn(author: Address, enable_pool: bool) -> Self {
        let (tx, rx) = mpsc::channel::<ComputeShare>();
        let state = Arc::new(Mutex::new(GpuZkJobState {
            epoch: EpochId(0),
            epoch_seed: Hash32::ZERO,
            reward: None,
            state_root: Hash32::ZERO,
            verified_tx_count: 0,
            enabled: false,
            stop_all: !enable_pool,
            best_zk_weight: 0,
        }));

        if enable_pool {
            let st_ref = Arc::clone(&state);
            thread::spawn(move || {
                let mut base_nonce = 0u64;
                let mut observed_key = (EpochId(u64::MAX), 0u32, None);
                let batch_threads: u32 = 16_384;
                loop {
                    let (epoch, seed, reward, root, tx_count, enabled, stop_all, prev_best) = {
                        let g = lock_or_recover(&st_ref);
                        (
                            g.epoch,
                            g.epoch_seed,
                            g.reward,
                            g.state_root,
                            g.verified_tx_count,
                            g.enabled,
                            g.stop_all,
                            g.best_zk_weight,
                        )
                    };
                    if stop_all {
                        break;
                    }
                    // Strictly 0% GPU / 0W whenever no transactions occurred this epoch or paused:
                    let prover_opt = if enabled && is_gpu_zk_boost_enabled() && tx_count > 0 {
                        lock_or_recover(prover_slot()).clone()
                    } else {
                        None
                    };
                    let Some(prover) = prover_opt else {
                        GPU_ZK_EVALS_PER_SEC.store(0, Ordering::Relaxed);
                        thread::sleep(Duration::from_millis(120));
                        continue;
                    };

                    if (epoch, tx_count, reward) != observed_key {
                        observed_key = (epoch, tx_count, reward);
                        base_nonce = 0;
                    }

                    // Signal bits `0` until a release defines a signalled deployment (Phase B).
                    // The work is computed for the author and the reward address together, so it pays only there.
                    let worker = share_worker(&author, reward.as_ref());
                    let ctx_hash = zk_fold_context_hash(epoch, &seed, &worker, &root, tx_count, 0);
                    let t0 = Instant::now();
                    let found = prover.search_zk_fold_batch(
                        ctx_hash.as_bytes(),
                        base_nonce,
                        batch_threads,
                        MIN_ZK_ZERO_BITS,
                    );
                    let dt = t0.elapsed().as_secs_f64().max(1e-4);
                    GPU_ZK_EVALS_PER_SEC
                        .store((batch_threads as f64 / dt) as u64, Ordering::Relaxed);
                    base_nonce = base_nonce.wrapping_add(batch_threads as u64);

                    if let Some((winning_nonce, _zeros)) = found
                        && let Some(zk_share) = ComputeShare::try_zk_prover_share_at_nonce(
                            epoch,
                            &seed,
                            author,
                            reward,
                            Vec::new(),
                            tx_count,
                            root,
                            winning_nonce,
                        )
                        && zk_share.verified_weight > prev_best.saturating_add(prev_best / 8)
                    {
                        {
                            let mut g = lock_or_recover(&st_ref);
                            if g.epoch == epoch {
                                g.best_zk_weight = zk_share.verified_weight;
                            }
                        }
                        if tx.send(zk_share).is_err() {
                            break;
                        }
                    }
                    // Polite 25ms pacing between GPU dispatches so desktop UI stays silky smooth:
                    thread::sleep(Duration::from_millis(25));
                }
            });
        }

        Self { state, rx }
    }

    pub(super) fn sync_state(
        &self,
        epoch: EpochId,
        seed: Hash32,
        reward: Option<Address>,
        state_root: Hash32,
        epoch_tx_count: u32,
        enabled: bool,
    ) {
        let mut g = lock_or_recover(&self.state);
        if g.epoch != epoch || g.epoch_seed != seed || g.reward != reward {
            g.epoch = epoch;
            g.epoch_seed = seed;
            g.reward = reward;
            g.best_zk_weight = 0;
        }
        g.state_root = state_root;
        g.verified_tx_count = epoch_tx_count;
        g.enabled = enabled;
    }
}

impl Drop for BackgroundGpuZkPool {
    fn drop(&mut self) {
        if let Ok(mut g) = self.state.lock() {
            g.stop_all = true;
            g.enabled = false;
        }
        GPU_ZK_EVALS_PER_SEC.store(0, Ordering::Relaxed);
    }
}
