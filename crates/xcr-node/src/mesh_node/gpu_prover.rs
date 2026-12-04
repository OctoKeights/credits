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

//! Optional GPU boost for zk-fold work: the prover hook, the OpenCL worker process, and the
//! background pool.
//!
//! On a headless Linux server the GPU is driven by OpenCL, whose vendor compilers and drivers are
//! native code this project cannot check. The node therefore never loads OpenCL itself: it runs
//! `xcr-node gpu-worker` as a separate process ([`start_gpu_worker`], protocol in
//! `xcr_gpu_sys::worker`) with an empty environment, `/` as its working directory and nothing
//! but pipes for input and output. A worker that crashes, hangs or answers nonsense is stopped
//! and, after a pause, started again a few times; CPU work never waits for it. Whatever nonce a
//! worker reports is recomputed on the CPU (`ComputeShare::try_zk_prover_share_at_nonce`) before
//! a share is made from it, so a lying worker cannot earn anything the work did not.

use std::ffi::OsString;
use std::process::{Child, ChildStdin, Command, Stdio};

use xcr_gpu_sys::worker::{
    PROTOCOL_VERSION, SearchRequest, WorkerMessage, read_message, write_message,
};

use super::*;

/// Safe hardware-abstraction trait implemented by the OpenCL worker process ([`GpuWorkerProver`],
/// on headless Linux servers) and by `wgpu` compute shaders (in `xcr-desktop`).
pub trait GpuZkBatchProver: Send + Sync {
    fn device_name(&self) -> &str;
    fn search_zk_fold_batch(
        &self,
        context_hash: &[u8; 32],
        base_nonce: u64,
        batch_threads: u32,
        min_zero_bits: u32,
    ) -> Option<(u64, u32)>;

    /// Whether the prover can take a batch now. A worker process that failed is not ready
    /// until it has been started again.
    fn ready(&self) -> bool {
        true
    }

    /// `true` once the prover has failed for good; the pool then forgets it.
    fn retired(&self) -> bool {
        false
    }
}

/// Environment variables the OpenCL loader and drivers read to find and pick devices. The
/// worker gets these and nothing else from the node's environment.
const GPU_WORKER_ENV: &[&str] = &[
    "LD_LIBRARY_PATH",
    "OCL_ICD_VENDORS",
    "OCL_ICD_FILENAMES",
    "OPENCL_VENDOR_PATH",
    "CUDA_VISIBLE_DEVICES",
    "ROCR_VISIBLE_DEVICES",
    "GPU_DEVICE_ORDINAL",
];

/// How long a GPU worker gets to start, to answer a batch, and to rest after failing, and how
/// many times it is started again before the node stops trying.
#[derive(Clone, Copy, Debug)]
pub struct GpuWorkerLimits {
    pub start_timeout: Duration,
    pub batch_timeout: Duration,
    pub restart_backoff: Duration,
    pub max_restarts: u32,
}

impl Default for GpuWorkerLimits {
    fn default() -> Self {
        Self {
            // Building the kernel on first use can take a vendor compiler several seconds.
            start_timeout: Duration::from_secs(60),
            // One batch is 16,384 eight-round folds: milliseconds on any GPU.
            batch_timeout: Duration::from_secs(30),
            restart_backoff: Duration::from_secs(60),
            max_restarts: 3,
        }
    }
}

/// A running worker process and the thread that reads its replies.
struct WorkerProcess {
    child: Child,
    stdin: ChildStdin,
    replies: mpsc::Receiver<io::Result<WorkerMessage>>,
}

impl WorkerProcess {
    /// Starts the worker and waits for it to announce a GPU. Returns the GPU's name.
    fn start(
        program: &Path,
        args: &[OsString],
        timeout: Duration,
    ) -> Result<(Self, String), String> {
        let mut cmd = Command::new(program);
        cmd.args(args)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        for key in GPU_WORKER_ENV {
            if let Some(value) = std::env::var_os(key) {
                cmd.env(key, value);
            }
        }
        #[cfg(unix)]
        cmd.current_dir("/");
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("cannot start {}: {e}", program.display()))?;
        let (Some(stdin), Some(mut stdout)) = (child.stdin.take(), child.stdout.take()) else {
            let _ = child.kill();
            let _ = child.wait();
            return Err("worker pipes missing".into());
        };
        let (tx, replies) = mpsc::channel();
        let reader = thread::Builder::new()
            .name("xcr-gpu-worker-io".into())
            .spawn(move || {
                loop {
                    let msg = match read_message(&mut stdout) {
                        Ok(Some(m)) => Ok(m),
                        Ok(None) => Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "gpu worker exited",
                        )),
                        Err(e) => Err(e),
                    };
                    let stop = msg.is_err();
                    if tx.send(msg).is_err() || stop {
                        break;
                    }
                }
            });
        let process = Self {
            child,
            stdin,
            replies,
        };
        if let Err(e) = reader {
            return Err(format!("cannot start the worker's reader thread: {e}"));
        }
        match process.recv(timeout)? {
            WorkerMessage::Ready {
                version: PROTOCOL_VERSION,
                device_name,
            } => Ok((process, device_name)),
            WorkerMessage::Ready { version, .. } | WorkerMessage::NoDevice { version }
                if version != PROTOCOL_VERSION =>
            {
                Err(format!(
                    "worker speaks protocol {version}, not {PROTOCOL_VERSION}"
                ))
            }
            WorkerMessage::NoDevice { .. } => Err("no OpenCL GPU found".into()),
            other => Err(format!("unexpected first message {other:?}")),
        }
    }

    fn recv(&self, timeout: Duration) -> Result<WorkerMessage, String> {
        match self.replies.recv_timeout(timeout) {
            Ok(Ok(msg)) => Ok(msg),
            Ok(Err(e)) => Err(e.to_string()),
            Err(mpsc::RecvTimeoutError::Timeout) => Err(format!("no answer within {timeout:?}")),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err("gpu worker exited".into()),
        }
    }

    /// Sends one batch and checks the answer: a nonce outside the batch is a protocol error.
    fn search(
        &mut self,
        req: &SearchRequest,
        timeout: Duration,
    ) -> Result<Option<(u64, u32)>, String> {
        write_message(&mut self.stdin, &WorkerMessage::Search(*req))
            .map_err(|e| format!("cannot send work: {e}"))?;
        match self.recv(timeout)? {
            WorkerMessage::Found(None) => Ok(None),
            WorkerMessage::Found(Some((nonce, zeros)))
                if nonce.wrapping_sub(req.base_nonce) < u64::from(req.batch_threads) =>
            {
                Ok(Some((nonce, zeros)))
            }
            other => Err(format!("unexpected answer {other:?}")),
        }
    }
}

impl Drop for WorkerProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct WorkerSlot {
    process: Option<WorkerProcess>,
    restarts_left: u32,
    retry_at: Instant,
}

/// The GPU as seen through an `xcr-node gpu-worker` process. Safe to share between threads.
pub struct GpuWorkerProver {
    device_name: String,
    program: PathBuf,
    args: Vec<OsString>,
    limits: GpuWorkerLimits,
    slot: Mutex<WorkerSlot>,
}

impl GpuWorkerProver {
    /// Starts `program args…` as a GPU worker. `None` if it cannot start, finds no GPU, or does
    /// not speak this protocol.
    pub fn start(program: &Path, args: &[&str], limits: GpuWorkerLimits) -> Option<Self> {
        let args: Vec<OsString> = args.iter().map(OsString::from).collect();
        let (process, device_name) =
            match WorkerProcess::start(program, &args, limits.start_timeout) {
                Ok(started) => started,
                Err(why) => {
                    eprintln!("[PoNC-GPU] No GPU worker: {why}. CPU work only.");
                    return None;
                }
            };
        Some(Self {
            device_name,
            program: program.to_path_buf(),
            args,
            limits,
            slot: Mutex::new(WorkerSlot {
                process: Some(process),
                restarts_left: limits.max_restarts,
                retry_at: Instant::now(),
            }),
        })
    }
}

impl GpuZkBatchProver for GpuWorkerProver {
    fn device_name(&self) -> &str {
        &self.device_name
    }

    fn search_zk_fold_batch(
        &self,
        context_hash: &[u8; 32],
        base_nonce: u64,
        batch_threads: u32,
        min_zero_bits: u32,
    ) -> Option<(u64, u32)> {
        let mut slot = lock_or_recover(&self.slot);
        let process = slot.process.as_mut()?;
        let req = SearchRequest {
            context_hash: *context_hash,
            base_nonce,
            batch_threads,
            min_zero_bits,
        };
        match process.search(&req, self.limits.batch_timeout) {
            Ok(found) => found,
            Err(why) => {
                eprintln!("[PoNC-GPU] GPU worker stopped: {why}. CPU work continues.");
                // Dropping the process kills it.
                slot.process = None;
                slot.retry_at = Instant::now() + self.limits.restart_backoff;
                None
            }
        }
    }

    fn ready(&self) -> bool {
        let mut slot = lock_or_recover(&self.slot);
        if slot.process.is_some() {
            return true;
        }
        if slot.restarts_left == 0 || Instant::now() < slot.retry_at {
            return false;
        }
        slot.restarts_left -= 1;
        match WorkerProcess::start(&self.program, &self.args, self.limits.start_timeout) {
            Ok((process, _)) => {
                slot.process = Some(process);
                true
            }
            Err(why) => {
                eprintln!("[PoNC-GPU] GPU worker did not restart: {why}.");
                slot.retry_at = Instant::now() + self.limits.restart_backoff;
                false
            }
        }
    }

    fn retired(&self) -> bool {
        let slot = lock_or_recover(&self.slot);
        slot.process.is_none() && slot.restarts_left == 0
    }
}

/// Starts the OpenCL GPU worker (`program args…`, normally this binary with `gpu-worker`) and,
/// if it finds a GPU, uses it for zk-fold work. Returns the GPU's name.
pub fn start_gpu_worker(program: &Path, args: &[&str]) -> Option<String> {
    let prover = GpuWorkerProver::start(program, args, GpuWorkerLimits::default())?;
    let name = prover.device_name().to_owned();
    register_gpu_zk_prover(Arc::new(prover));
    Some(name)
}

pub(super) static GPU_ZK_BOOST_ENABLED: AtomicBool = AtomicBool::new(true);
pub(super) static GPU_ZK_EVALS_PER_SEC: AtomicU64 = AtomicU64::new(0);
pub(super) static GPU_PROVER_SLOT: OnceLock<Mutex<Option<Arc<dyn GpuZkBatchProver>>>> =
    OnceLock::new();

pub(super) fn prover_slot() -> &'static Mutex<Option<Arc<dyn GpuZkBatchProver>>> {
    // Empty until a prover is registered: `xcr-node` registers its OpenCL worker process
    // (`start_gpu_worker`), Credits Desktop its `wgpu` prover. OpenCL is never loaded here.
    GPU_PROVER_SLOT.get_or_init(|| Mutex::new(None))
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

/// The registered prover if it can take a batch now. One that has failed for good is forgotten,
/// so the node reports no GPU and carries on with CPU work.
fn usable_prover() -> Option<Arc<dyn GpuZkBatchProver>> {
    let prover = lock_or_recover(prover_slot()).clone()?;
    if prover.retired() {
        let mut slot = lock_or_recover(prover_slot());
        if slot.as_ref().is_some_and(|p| Arc::ptr_eq(p, &prover)) {
            *slot = None;
        }
        return None;
    }
    prover.ready().then_some(prover)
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
                        usable_prover()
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// A `printf` argument that writes `bytes` exactly (octal escapes work in every POSIX `sh`).
    fn printf_arg(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("\\{b:03o}")).collect()
    }

    fn framed(msg: &WorkerMessage) -> String {
        let mut out = Vec::new();
        write_message(&mut out, msg).unwrap();
        printf_arg(&out)
    }

    fn ready() -> String {
        framed(&WorkerMessage::Ready {
            version: PROTOCOL_VERSION,
            device_name: "Test GPU".into(),
        })
    }

    fn quick() -> GpuWorkerLimits {
        GpuWorkerLimits {
            start_timeout: Duration::from_secs(10),
            batch_timeout: Duration::from_millis(300),
            restart_backoff: Duration::from_millis(50),
            max_restarts: 1,
        }
    }

    /// A worker that runs `script` in `sh`, using shell built-ins only (it gets no `PATH`).
    fn worker(script: &str, limits: GpuWorkerLimits) -> Option<GpuWorkerProver> {
        GpuWorkerProver::start(Path::new("/bin/sh"), &["-c", script], limits)
    }

    fn search(p: &GpuWorkerProver) -> Option<(u64, u32)> {
        p.search_zk_fold_batch(&[9; 32], 1_000, 16_384, MIN_ZK_ZERO_BITS)
    }

    /// Proves CLAIM-MINE-03.
    #[test]
    fn a_gpu_worker_that_crashes_is_stopped_restarted_after_a_pause_then_given_up() {
        // Announces a GPU, then dies before answering any work.
        let p = worker(&format!("printf '{}'; exit 3", ready()), quick()).expect("starts");
        assert_eq!(p.device_name(), "Test GPU");
        assert!(p.ready());
        assert_eq!(
            search(&p),
            None,
            "a crash is no result, not a hang or a panic"
        );
        assert!(!p.ready(), "not restarted before the pause");
        assert!(!p.retired());
        thread::sleep(Duration::from_millis(80));
        assert!(p.ready(), "restarted after the pause");
        assert_eq!(search(&p), None);
        thread::sleep(Duration::from_millis(80));
        assert!(!p.ready(), "only `max_restarts` restarts");
        assert!(p.retired());
    }

    /// Proves CLAIM-MINE-03.
    #[test]
    fn a_gpu_worker_that_hangs_or_answers_nonsense_is_stopped() {
        let wait_forever = "while read -r line; do :; done";
        let hang = worker(&format!("printf '{}'; {wait_forever}", ready()), quick()).unwrap();
        let t0 = Instant::now();
        assert_eq!(search(&hang), None);
        assert!(
            t0.elapsed() < Duration::from_secs(5),
            "the batch timeout applies"
        );
        assert!(!hang.ready());

        let garbage = worker(
            &format!("printf '{}garbage garbage'; {wait_forever}", ready()),
            quick(),
        )
        .unwrap();
        assert_eq!(search(&garbage), None);
        assert!(!garbage.ready());

        // A nonce outside the batch it was given is refused like garbage.
        let outside = framed(&WorkerMessage::Found(Some((1_000 + 16_384, 30))));
        let liar = worker(
            &format!("printf '{}{outside}'; {wait_forever}", ready()),
            quick(),
        )
        .unwrap();
        assert_eq!(search(&liar), None);
        assert!(!liar.ready());

        // An honest answer inside the batch comes through.
        let inside = framed(&WorkerMessage::Found(Some((1_003, 9))));
        let honest = worker(
            &format!("printf '{}{inside}'; {wait_forever}", ready()),
            quick(),
        )
        .unwrap();
        assert_eq!(search(&honest), Some((1_003, 9)));
        assert!(honest.ready());
    }

    #[test]
    fn a_gpu_worker_starts_with_no_environment_in_the_root_folder() {
        // Answers "ready" only if it inherited no `HOME` and runs in `/`.
        let script = format!(
            "[ -z \"${{HOME+x}}\" ] && [ \"$PWD\" = / ] && printf '{}'; while read -r l; do :; done",
            ready()
        );
        assert!(std::env::var_os("HOME").is_some() || std::env::var_os("PATH").is_some());
        assert!(worker(&script, quick()).is_some());
    }

    #[test]
    fn workers_without_a_gpu_or_on_another_protocol_are_not_used() {
        let none = framed(&WorkerMessage::NoDevice {
            version: PROTOCOL_VERSION,
        });
        assert!(worker(&format!("printf '{none}'"), quick()).is_none());
        let newer = framed(&WorkerMessage::Ready {
            version: PROTOCOL_VERSION + 1,
            device_name: "Future GPU".into(),
        });
        assert!(worker(&format!("printf '{newer}'"), quick()).is_none());
        assert!(worker("exit 0", quick()).is_none());
        assert!(GpuWorkerProver::start(Path::new("/nonexistent/xcr-node"), &[], quick()).is_none());
    }

    /// Proves CLAIM-MINE-03.
    #[test]
    fn a_nonce_from_the_gpu_earns_only_if_the_cpu_finds_the_work_in_it() {
        let seed = Hash32([3; 32]);
        let author = Address([5; 32]);
        let root = Hash32([7; 32]);
        let share_at = |nonce| {
            ComputeShare::try_zk_prover_share_at_nonce(
                EpochId(4),
                &seed,
                author,
                None,
                Vec::new(),
                12,
                root,
                nonce,
            )
        };
        let (mut refused, mut accepted) = (0, 0);
        for nonce in 0..512u64 {
            match share_at(nonce) {
                None => refused += 1,
                Some(share) => {
                    accepted += 1;
                    assert!(share.verified_weight > 0);
                }
            }
        }
        // With `MIN_ZK_ZERO_BITS` zero bits needed, most nonces a worker could name are worth
        // nothing, and the CPU check turns them down whatever the worker claimed.
        assert!(refused > accepted && accepted > 0);
    }
}
