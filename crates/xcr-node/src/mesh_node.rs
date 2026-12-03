// SPDX-License-Identifier: Apache-2.0

//! **True Distributed Multi-Peer P2P Node Engine (`xcr-node peer`)**.
//!
//! Each `MeshPeerConfig` instance holds **only its own persistent node identity** (`node_identity.bin`)
//! and auto-generated spendable **`miner.wallet`** (`XCRSEED1`), discovers peers via Kademlia XOR DHT
//! and STUN reflection + UDP hole-punching, encrypts all mesh traffic with quadruple-DH Noise
//! `SessionCipher`s, continuously mines & seals PoNC epochs (`Epoch 0 -> 1 -> 2 -> ...`) with
//! automatic solo-miner `Pocket` payouts and `70/15/15` `SecurityEndurancePool` smoothing, settles
//! 1-RTT `FastTransfer` Bulletproof payments, and syncs arbitrarily large ledgers in **`<1,200-byte`
//! MTU-safe WAN chunks**.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_consensus::{
    BatchVote, BitcoinGenesisProof, COMMITTEE_DECODE_BOUND, GenesisStandbyStatus, InclusionProof,
    MAINNET_GENESIS_UNIX, MAX_VOTE_BATCH, NetworkProfile, ProtocolRules, QuorumCertificate,
    QuorumCommittee, QuorumMember, RuleSchedule, VerifiableGenesisBeacon, VerifiedVoteCache,
    VoteBatch, tx_signing_digest,
};
use xcr_crypto::{
    HybridKeyBundle, InitiatorHandshake, Keypair, PeerIdentity, PublicKey, STEALTH_KEM_CT_BYTES,
    STEALTH_META_ADDRESS_BYTES, SessionCipher, Signature, SignatureScheme, SpendSignatureError,
    StealthMetaAddress, accept_handshake, domain_hash, stealth_address_id, verify_account_spend,
    verify_stealth_claim,
};
use xcr_gpu_sys::HeadlessLinuxGpu;
use xcr_net::{
    ChannelTag, HolePunchPlan, KademliaRoutingTable, LanRendezvousBeacon, MAX_EPOCH_SEAL_SHARES,
    NatDetector, NodeRpcRequest, NodeRpcResponse, P2pHandshakePacket, P2pMessage, PeerDescriptor,
    SyncItem, UdpQuicEndpoint, WireFrame, hello_chain_id_hash, paginate_sync_items,
};
use xcr_ponc::{
    ComputeShare, DEFAULT_TARGET_EPOCH_SHARES, DIFFICULTY_Q8_ONE_BIT, EMERGENCY_MIN_DIFFICULTY_Q8,
    EpochShareDag, MIN_ZK_ZERO_BITS, PoncVmConfig, WorkProof, canonical_cpu_share_weight,
    canonical_cpu_share_weight_at_q8, digest_difficulty_q8, execute_ponc_vm, share_worker,
    zk_fold_context_hash,
};
use xcr_storage::{PersistentLedger, StoredPocket, WalRecord};
use xcr_types::{
    AccountError, Address, Amount, EpochId, FeeSplit, Hash32, MIN_BASE_FEE_BITS, PocketState,
    SecurityEndurancePool, Transaction, TransactionKind,
};
use xcr_zk::{BulletproofRange64, PedersenCommitment};

use crate::build_light_account_proof;

const NODE_KEY_MAGIC: [u8; 8] = *b"XCRNKEY1";
const WALLET_FILE_MAGIC: [u8; 8] = *b"XCRSEED1";

static PONC_MINER_THREADS_OVERRIDE: AtomicUsize = AtomicUsize::new(0);
static PONC_HASHRATE_HPS: AtomicU64 = AtomicU64::new(0);
static PONC_LOCAL_EPOCH_WEIGHT: AtomicU64 = AtomicU64::new(0);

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
fn default_miner_threads(cores: usize) -> usize {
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

static GPU_ZK_BOOST_ENABLED: AtomicBool = AtomicBool::new(true);
static GPU_ZK_EVALS_PER_SEC: AtomicU64 = AtomicU64::new(0);
static GPU_PROVER_SLOT: OnceLock<Mutex<Option<Arc<dyn GpuZkBatchProver>>>> = OnceLock::new();

/// Locks `m`, recovering the data if another thread panicked while holding it. A poisoned
/// lock otherwise makes every later `lock().unwrap()` panic too, spreading one thread's
/// failure to the whole node.
fn lock_or_recover<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn prover_slot() -> &'static Mutex<Option<Arc<dyn GpuZkBatchProver>>> {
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

struct GpuZkJobState {
    epoch: EpochId,
    epoch_seed: Hash32,
    /// The reward address shares commit to (`ComputeShare::reward`), per the epoch's rules.
    reward: Option<Address>,
    state_root: Hash32,
    verified_tx_count: u32,
    enabled: bool,
    stop_all: bool,
    best_zk_weight: u64,
}

struct BackgroundGpuZkPool {
    state: Arc<Mutex<GpuZkJobState>>,
    rx: mpsc::Receiver<ComputeShare>,
}

impl BackgroundGpuZkPool {
    fn spawn(author: Address, enable_pool: bool) -> Self {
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

    fn sync_state(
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

struct MinerTargetState {
    epoch: EpochId,
    epoch_seed: Hash32,
    /// The reward address shares commit to (`ComputeShare::reward`), per the epoch's rules.
    reward: Option<Address>,
    /// PoNC difficulty, upgrade signal bits, and VM profile in force at `epoch`.
    signal_bits: u32,
    min_difficulty_q8: u32,
    vm_cfg: PoncVmConfig,
    enabled: bool,
    stop_all: bool,
    top2_weights: [u64; 2],
}

struct BackgroundPoncPool {
    target: Arc<Mutex<MinerTargetState>>,
    rx: mpsc::Receiver<ComputeShare>,
}

impl BackgroundPoncPool {
    fn spawn(author: Address, enable_pool: bool) -> Self {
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
    fn sync_epoch(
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

/// Configuration for a standalone P2P mesh validator / laptop participant node.
#[derive(Clone, Debug)]
pub struct MeshPeerConfig {
    pub network: NetworkProfile,
    pub bind_addr: SocketAddr,
    pub data_dir: PathBuf,
    pub seed_peers: Vec<SocketAddr>,
    pub min_quorum_peers: usize,
    pub epoch_interval: Duration,
    /// Rule table to run instead of the release's own for `network`, for multi-node upgrade
    /// tests (`RuleSchedule::with_local_test_activation`, refused on mainnet). `None` everywhere
    /// else.
    pub rules: Option<RuleSchedule>,
}

struct EstablishedPeer {
    address: Address,
    static_x25519: [u8; 32],
    cipher: SessionCipher,
    /// When this peer last sent us a frame we could decrypt.
    last_heard: Instant,
    /// `(protocol_version, max_known_version, build_number)` from its `Hello`, if it sent one
    /// (releases from before `Hello` never do).
    hello: Option<(u16, u16, u64)>,
    /// We sent our `Hello` on this session.
    hello_sent: bool,
    /// When we last sent it: sent again every [`HELLO_RESEND`] until the peer's arrives, since
    /// one lost datagram must not cut two nodes off from each other.
    hello_sent_at: Instant,
    /// When the session was set up: a peer that hasn't said `Hello` within [`HELLO_DEADLINE`]
    /// is dropped.
    since: Instant,
}

/// How long a new session may go without the peer's `Hello`. Until it arrives nothing else the
/// peer sends is taken; a peer that never sends one (a release from before `Hello`, or a node
/// still on an earlier run) is dropped and not dialled again for [`HELLO_BACKOFF`].
const HELLO_DEADLINE: Duration = Duration::from_secs(10);
const HELLO_BACKOFF: Duration = Duration::from_secs(600);
/// How often a node sends its `Hello` again while the peer's hasn't arrived.
const HELLO_RESEND: Duration = Duration::from_secs(2);

/// The peers a node saved last time it ran, in its data folder: it dials them first, so after the
/// first run it needs neither its seed list nor any particular server.
pub const PEERS_FILE: &str = "peers.txt";
/// Most peers saved. The list is written when it changes, checked every 30 seconds.
const SAVED_PEERS_MAX: usize = 128;
/// Most addresses kept to dial. A peer can only suggest a few at a time, but many of them could
/// otherwise grow the list without bound.
const MAX_KNOWN_TARGETS: usize = 512;
/// Most peers from one network range in a wallet's introductions ([`xcr_net::varied_sample`]).
const PEERS_PER_RANGE: usize = 2;

/// A peer counts as online if we heard from it this recently. Validators gossip every epoch
/// (60 s on the public testnet), so a live peer is never quiet for this long.
const PEER_ONLINE_WINDOW: Duration = Duration::from_secs(180);
/// Sessions silent for this long are dropped. A peer that comes back re-handshakes.
const PEER_SESSION_IDLE_DROP: Duration = Duration::from_secs(600);
/// How far back the "peers seen" count looks.
const PEER_SEEN_WINDOW: Duration = Duration::from_secs(24 * 3600);

/// Distinct peer identities (one per node, however many sockets it used) heard from within
/// `window`.
fn peers_heard_within(sessions: &BTreeMap<SocketAddr, EstablishedPeer>, window: Duration) -> u32 {
    sessions
        .values()
        .filter(|p| p.last_heard.elapsed() < window)
        .map(|p| p.address)
        .collect::<BTreeSet<_>>()
        .len() as u32
}

struct PendingQuorumRequest {
    client_addr: SocketAddr,
    tx: Transaction,
    value_commitment: [u8; 32],
    bulletproof_672: Vec<u8>,
    fee_split: FeeSplit,
    /// Verified votes so far (each from a distinct committee member) with their weights.
    votes: Vec<(BatchVote, u64)>,
    signed_weight: u64,
    started_at: Instant,
    last_retry: Instant,
}

/// Work for the verifier pool: a payment's sender signature and its Bulletproof, the two
/// expensive checks, done off the main loop (`docs/CODE_EFFICIENCY_AND_QUALITY.md` §4.1).
enum VerifyTask {
    ClientFastPay {
        client_addr: SocketAddr,
        tx: Transaction,
        sender: SenderKey,
        value_commitment: [u8; 32],
        bulletproof_672: Vec<u8>,
    },
    PeerVote {
        peer_addr: SocketAddr,
        request_id: u64,
        tx: Transaction,
        sender: SenderKey,
        value_commitment: [u8; 32],
        bulletproof_672: Vec<u8>,
    },
}

/// The sender's account key and published key bundle, copied from the ledger so a worker
/// thread can check the signature. An address is the hash of its key, so neither changes
/// while the check runs.
struct SenderKey {
    public_key: PublicKey,
    bundle: Option<HybridKeyBundle>,
}

impl SenderKey {
    fn of(tx: &Transaction, ledger: &PersistentLedger) -> Option<Self> {
        let TransactionKind::FastTransfer { from, .. } = &tx.kind else {
            return None;
        };
        Some(Self {
            public_key: ledger.pockets.get(from)?.public_key,
            bundle: ledger.key_bundles.get(from).cloned(),
        })
    }
}

/// What the verifier pool found: `Ok` if the signature and the Bulletproof both check out,
/// otherwise the reason to give the client.
type Verdict = Result<(), PaymentRejection>;

/// Why a node refused a payment. Code can match on the reason; `Display` gives the text the
/// client sees in its receipt, unchanged from when these were plain strings.
#[derive(Clone, Debug, PartialEq, Eq)]
enum PaymentRejection {
    Duplicate,
    NotFastTransfer,
    CommitmentMismatch,
    FeeTooLow,
    EquivocationLock,
    UnknownSender,
    InvalidSignature,
    MalformedSignature,
    KeyBundleRequired(SpendSignatureError),
    AmountOverflow,
    Account(AccountError),
    InvalidBulletproof,
}

impl std::fmt::Display for PaymentRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Duplicate => f.write_str("rejected: duplicate transaction"),
            Self::NotFastTransfer => f.write_str("rejected: expected FastTransfer"),
            Self::CommitmentMismatch => f.write_str(
                "rejected: Pedersen value_commitment does not match signed tx commitment",
            ),
            Self::FeeTooLow => f.write_str("rejected: fee below base minimum"),
            Self::EquivocationLock => {
                f.write_str("rejected: double-spend equivocation lock conflict")
            }
            Self::UnknownSender => f.write_str("rejected: unknown sender Pocket"),
            Self::InvalidSignature => f.write_str("rejected: invalid sender signature"),
            Self::MalformedSignature => f.write_str("rejected: malformed sender signature"),
            Self::KeyBundleRequired(e) => write!(f, "rejected: {e}"),
            Self::AmountOverflow => write!(f, "{}", AccountError::AmountOverflow),
            Self::Account(e) => write!(f, "rejected: {e}"),
            Self::InvalidBulletproof => {
                f.write_str("rejected: 64-bit Bulletproof verification failed")
            }
        }
    }
}

/// Identifies a payment together with the exact signature that was checked, so a cached
/// result is never reused for different signature bytes.
fn verified_key(tx: &Transaction, value_commitment: &[u8; 32]) -> ([u8; 32], Hash32) {
    (
        *value_commitment,
        domain_hash("XCR.MESH.VERIFIED_SIG.V1", &[&tx.signature_bytes]),
    )
}

struct BulletproofVerifierPool {
    job_tx: mpsc::Sender<VerifyTask>,
    done_rx: mpsc::Receiver<(VerifyTask, Verdict)>,
}

impl BulletproofVerifierPool {
    fn new() -> Self {
        let workers = if cfg!(debug_assertions) {
            1
        } else {
            thread::available_parallelism()
                .map(|p| p.get())
                .unwrap_or(1)
                .clamp(1, 8)
        };
        let (job_tx, job_rx) = mpsc::channel::<VerifyTask>();
        let (done_tx, done_rx) = mpsc::channel::<(VerifyTask, Verdict)>();
        let shared_rx = Arc::new(Mutex::new(job_rx));
        for worker_idx in 0..workers {
            let rx = Arc::clone(&shared_rx);
            let tx_out = done_tx.clone();
            thread::spawn(move || {
                let mut batch_seq = 0u64;
                loop {
                    let mut batch = Vec::with_capacity(16);
                    {
                        let guard = lock_or_recover(&rx);
                        let Ok(first) = guard.recv() else {
                            break;
                        };
                        batch.push(first);
                        while batch.len() < 16 {
                            match guard.try_recv() {
                                Ok(next) => batch.push(next),
                                Err(_) => break,
                            }
                        }
                    }

                    // Signatures first: a payment with a bad signature skips the Bulletproof.
                    let sig_verdicts: Vec<Verdict> = batch.iter().map(task_signature).collect();

                    if batch.len() == 1 {
                        let task = batch.pop().unwrap();
                        let verdict =
                            sig_verdicts
                                .into_iter()
                                .next()
                                .unwrap_or(Ok(()))
                                .and_then(|()| {
                                    let (vc_bytes, bp_bytes) = task_commitment_and_proof(&task);
                                    bulletproof_verdict(
                                        PedersenCommitment::from_bytes(vc_bytes)
                                            .zip(BulletproofRange64::from_bytes(bp_bytes, 64))
                                            .is_some_and(|(vc, bp)| bp.verify(&vc, 64)),
                                    )
                                });
                        if tx_out.send((task, verdict)).is_err() {
                            break;
                        }
                        continue;
                    }

                    batch_seq = batch_seq.wrapping_add(1);
                    let os_ent = xcr_crypto::os_random_32();
                    let entropy = domain_hash(
                        "XCR.MESH.BP_BATCH_ENTROPY.V1",
                        &[
                            &(worker_idx as u64).to_le_bytes(),
                            &batch_seq.to_le_bytes(),
                            &os_ent,
                        ],
                    )
                    .0;

                    let decoded: Vec<Option<(PedersenCommitment, BulletproofRange64)>> = batch
                        .iter()
                        .zip(&sig_verdicts)
                        .map(|(t, sig)| {
                            sig.as_ref().ok()?;
                            let (vc_b, bp_b) = task_commitment_and_proof(t);
                            PedersenCommitment::from_bytes(vc_b)
                                .zip(BulletproofRange64::from_bytes(bp_b, 64))
                        })
                        .collect();

                    let valid_refs: Vec<(&PedersenCommitment, &BulletproofRange64)> = decoded
                        .iter()
                        .filter_map(|opt| opt.as_ref().map(|(vc, bp)| (vc, bp)))
                        .collect();

                    let all_decoded_valid = !valid_refs.is_empty()
                        && BulletproofRange64::verify_batch(&valid_refs, 64, &entropy);

                    for ((task, dec_opt), sig) in batch.into_iter().zip(decoded).zip(sig_verdicts) {
                        let verdict = sig.and_then(|()| {
                            bulletproof_verdict(match dec_opt {
                                None => false,
                                Some(_) if all_decoded_valid => true,
                                Some((vc, bp)) => bp.verify(&vc, 64),
                            })
                        });
                        if tx_out.send((task, verdict)).is_err() {
                            return;
                        }
                    }
                }
            });
        }
        Self { job_tx, done_rx }
    }
}

fn bulletproof_verdict(ok: bool) -> Verdict {
    if ok {
        Ok(())
    } else {
        Err(PaymentRejection::InvalidBulletproof)
    }
}

fn task_signature(task: &VerifyTask) -> Verdict {
    let (VerifyTask::ClientFastPay { tx, sender, .. } | VerifyTask::PeerVote { tx, sender, .. }) =
        task;
    check_fast_transfer_signature(tx, sender)
}

fn task_commitment_and_proof(task: &VerifyTask) -> (&[u8; 32], &[u8]) {
    match task {
        VerifyTask::ClientFastPay {
            value_commitment,
            bulletproof_672,
            ..
        }
        | VerifyTask::PeerVote {
            value_commitment,
            bulletproof_672,
            ..
        } => (value_commitment, bulletproof_672.as_slice()),
    }
}

/// A transaction finalized by a quorum, kept with the certificate that proves it so it can be
/// re-sent to peers that missed it (`docs/QUANTUM_READINESS.md` item 7).
#[derive(Clone)]
struct CertifiedCommit {
    tx: Transaction,
    fee_worker: Amount,
    fee_burned: Amount,
    certificate: QuorumCertificate,
}

impl CertifiedCommit {
    fn to_message(&self) -> P2pMessage {
        P2pMessage::FinalityCommit {
            tx: self.tx.clone(),
            fee_worker: self.fee_worker,
            fee_burned: self.fee_burned,
            certificate: self.certificate.clone(),
        }
    }
}

#[derive(Default)]
struct CommitTracker {
    initial_grants: BTreeMap<Address, (PublicKey, Amount, Amount)>,
    by_id: BTreeMap<Hash32, CertifiedCommit>,
    by_sender_nonce: BTreeMap<(Address, u64), Hash32>,
    recent_order: VecDeque<Hash32>,
    deferred: BTreeMap<(Address, u64), CertifiedCommit>,
}

impl CommitTracker {
    fn record_committed(&mut self, commit: &CertifiedCommit) {
        let tx = &commit.tx;
        if self.by_id.contains_key(&tx.id) {
            return;
        }
        if let TransactionKind::FastTransfer { from, nonce, .. } = &tx.kind {
            self.by_sender_nonce.insert((*from, *nonce), tx.id);
        }
        self.by_id.insert(tx.id, commit.clone());
        self.recent_order.push_back(tx.id);
        while self.recent_order.len() > 512 {
            if let Some(evicted) = self.recent_order.pop_front()
                && let Some(old) = self.by_id.remove(&evicted)
                && let TransactionKind::FastTransfer { from, nonce, .. } = &old.tx.kind
            {
                self.by_sender_nonce.remove(&(*from, *nonce));
            }
        }
    }

    /// Applies a certified commit, or defers it until the sender's earlier nonces arrive.
    /// Callers must have verified `commit.certificate` first.
    /// `true` if this exact transaction is already waiting for an earlier nonce.
    fn is_deferred(&self, tx: &Transaction) -> bool {
        let TransactionKind::FastTransfer { from, nonce, .. } = &tx.kind else {
            return false;
        };
        self.deferred
            .get(&(*from, *nonce))
            .is_some_and(|c| c.tx.id == tx.id)
    }

    fn apply_or_defer(
        &mut self,
        commit: &CertifiedCommit,
        ledger: &mut PersistentLedger,
        locks: &mut BTreeMap<(Address, u64), Hash32>,
        unsettled_fee_bits: &mut i64,
    ) -> io::Result<bool> {
        let tx = &commit.tx;
        if ledger.finalized_txs.contains(&tx.id) {
            return Ok(false);
        }
        let TransactionKind::FastTransfer { from, nonce, .. } = &tx.kind else {
            return Ok(false);
        };
        let sender = *from;
        let tx_nonce = *nonce;

        let local_nonce = ledger.pockets.get(&sender).map(|sp| sp.state.nonce);
        match local_nonce {
            None => {
                self.deferred.insert((sender, tx_nonce), commit.clone());
                Ok(false)
            }
            Some(cur) if cur < tx_nonce => {
                self.deferred.insert((sender, tx_nonce), commit.clone());
                Ok(false)
            }
            Some(cur) if cur > tx_nonce => Ok(false),
            Some(_) => {
                if apply_finalized_tx_to_wal(
                    tx,
                    commit.fee_worker,
                    commit.fee_burned,
                    ledger,
                    locks,
                )? {
                    *unsettled_fee_bits = unsettled_fee_bits.saturating_add(tx.fee().bits() as i64);
                    self.record_committed(commit);
                    self.drain_deferred_for_sender(sender, ledger, locks, unsettled_fee_bits)?;
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
        }
    }

    fn drain_deferred_for_sender(
        &mut self,
        sender: Address,
        ledger: &mut PersistentLedger,
        locks: &mut BTreeMap<(Address, u64), Hash32>,
        unsettled_fee_bits: &mut i64,
    ) -> io::Result<()> {
        while let Some(expected_nonce) = ledger.pockets.get(&sender).map(|sp| sp.state.nonce) {
            let Some(queued) = self.deferred.remove(&(sender, expected_nonce)) else {
                break;
            };
            if ledger.finalized_txs.contains(&queued.tx.id) {
                continue;
            }
            if apply_finalized_tx_to_wal(
                &queued.tx,
                queued.fee_worker,
                queued.fee_burned,
                ledger,
                locks,
            )? {
                *unsettled_fee_bits =
                    unsettled_fee_bits.saturating_add(queued.tx.fee().bits() as i64);
                self.record_committed(&queued);
            } else {
                break;
            }
        }
        Ok(())
    }

    fn recent_summary(&self, max_ids: usize) -> Vec<Hash32> {
        self.recent_order
            .iter()
            .rev()
            .take(max_ids)
            .copied()
            .collect()
    }
}

// ================================================================================================
// Adaptive batched validator votes (`docs/QUANTUM_READINESS.md` D6, §6.3)
// ================================================================================================

/// Longest a vote waits for others to share its signature while vote requests keep arriving.
/// When nothing else is waiting a vote is signed at once, so idle latency is unchanged.
const VOTE_BATCH_WINDOW: Duration = Duration::from_millis(20);
/// Committees kept for checking certificates from recent epochs (commits re-sent to peers that
/// lag behind an epoch rotation).
const COMMITTEE_HISTORY: usize = 4;
/// Validator key bundles kept for validators we don't yet know of; known ones are always kept.
const MAX_VALIDATOR_BUNDLES: usize = 4_096;

/// A vote this validator owes: to a peer coordinating `request_id`, or to itself
/// (`reply_to: None`) for transactions it coordinates.
struct QueuedVote {
    reply_to: Option<SocketAddr>,
    request_id: u64,
    tx_id: Hash32,
}

/// A queued vote after its batch was signed.
struct SignedVote {
    reply_to: Option<SocketAddr>,
    request_id: u64,
    tx_id: Hash32,
    epoch: EpochId,
    proof: InclusionProof,
    signature: Vec<u8>,
}

/// Signs everything in `queue` with one signature per [`MAX_VOTE_BATCH`] distinct transactions.
fn sign_vote_queue(
    queue: &mut Vec<QueuedVote>,
    committee: &QuorumCommittee,
    validator_kp: &mut Keypair,
    chain_id: &str,
) -> Vec<SignedVote> {
    let queued = std::mem::take(queue);
    let mut distinct: Vec<Hash32> = Vec::new();
    let mut seen = BTreeSet::new();
    for q in &queued {
        if seen.insert(q.tx_id) {
            distinct.push(q.tx_id);
        }
    }
    let mut signed_for: BTreeMap<Hash32, (InclusionProof, Vec<u8>)> = BTreeMap::new();
    for chunk in distinct.chunks(MAX_VOTE_BATCH) {
        let Some(batch) = VoteBatch::new(chunk.to_vec()) else {
            continue;
        };
        let signature = batch.sign(validator_kp, chain_id, committee.epoch);
        for (i, tx_id) in chunk.iter().enumerate() {
            if let Some(proof) = batch.proof(i) {
                signed_for.insert(*tx_id, (proof, signature.clone()));
            }
        }
    }
    queued
        .into_iter()
        .filter_map(|q| {
            let (proof, signature) = signed_for.get(&q.tx_id)?.clone();
            Some(SignedVote {
                reply_to: q.reply_to,
                request_id: q.request_id,
                tx_id: q.tx_id,
                epoch: committee.epoch,
                proof,
                signature,
            })
        })
        .collect()
}

/// The committee that a certificate for `epoch` must be checked against, if still known.
fn committee_for_epoch<'a>(
    current: &'a Option<QuorumCommittee>,
    history: &'a VecDeque<QuorumCommittee>,
    epoch: EpochId,
) -> Option<&'a QuorumCommittee> {
    current
        .as_ref()
        .filter(|c| c.epoch == epoch)
        .or_else(|| history.iter().rev().find(|c| c.epoch == epoch))
}

/// `true` if `commit` may be applied: its transaction content matches its id, its fee split is
/// the canonical one, and its certificate proves a quorum of that epoch's committee.
fn verify_certified_commit(
    commit: &CertifiedCommit,
    chain_id: &str,
    current: &Option<QuorumCommittee>,
    history: &VecDeque<QuorumCommittee>,
    cache: &mut VerifiedVoteCache,
) -> bool {
    let fs = FeeSplit::compute(commit.tx.fee());
    commit.tx.id == tx_signing_digest(&commit.tx.kind)
        && commit.fee_worker == fs.worker_reward
        && commit.fee_burned == fs.burned
        && committee_for_epoch(current, history, commit.certificate.epoch).is_some_and(|c| {
            commit
                .certificate
                .verify(chain_id, c, &commit.tx.id, Some(cache))
        })
}

/// Counts one verified vote towards `pending_votes[request_id]` and, once the quorum is reached,
/// applies the transaction, broadcasts it with its certificate, and answers the client.
#[allow(clippy::too_many_arguments)]
fn record_vote(
    request_id: u64,
    tx_id: Hash32,
    vote: BatchVote,
    epoch: EpochId,
    chain_id: &str,
    committee: &Option<QuorumCommittee>,
    pending_votes: &mut BTreeMap<u64, PendingQuorumRequest>,
    vote_cache: &mut VerifiedVoteCache,
    commit_tracker: &mut CommitTracker,
    ledger: &mut PersistentLedger,
    locks: &mut BTreeMap<(Address, u64), Hash32>,
    unsettled_fee_bits: &mut i64,
    endpoint: &mut UdpQuicEndpoint,
    sessions: &mut BTreeMap<SocketAddr, EstablishedPeer>,
) -> io::Result<()> {
    let (Some(comm), Some(pending)) = (committee, pending_votes.get_mut(&request_id)) else {
        return Ok(());
    };
    if comm.epoch != epoch
        || pending.tx.id != tx_id
        || pending
            .votes
            .iter()
            .any(|(v, _)| v.validator == vote.validator)
    {
        return Ok(());
    }
    let Some(weight) = vote.verify(chain_id, comm, &tx_id, Some(vote_cache)) else {
        return Ok(());
    };
    pending.votes.push((vote, weight));
    pending.signed_weight = pending.signed_weight.saturating_add(weight);
    if pending.signed_weight < comm.quorum_threshold() {
        return Ok(());
    }

    let completed = pending_votes
        .remove(&request_id)
        .expect("pending request present");
    let rtt_ms = (completed.started_at.elapsed().as_millis() as u16).max(1);
    let voters = completed.votes.len();
    let commit = CertifiedCommit {
        tx: completed.tx,
        fee_worker: completed.fee_split.worker_reward,
        fee_burned: completed.fee_split.burned,
        // Heaviest votes only: keeps hybrid certificates within one transport packet.
        certificate: QuorumCertificate::minimal(
            comm.epoch,
            completed.votes,
            comm.quorum_threshold(),
        ),
    };
    let _ = commit_tracker.apply_or_defer(&commit, ledger, locks, unsettled_fee_bits)?;
    broadcast_encrypted(endpoint, sessions, None, &commit.to_message());
    let client_reply = NodeRpcResponse::FastPayReceipt {
        accepted: true,
        tx_id: commit.tx.id,
        finality_latency_ms: rtt_ms,
        fee_worker: commit.fee_worker,
        fee_burned: commit.fee_burned,
        new_state_root: ledger.state_merkle_root(),
        message: format!("1-RTT P2P quorum finalized ({voters} independent validators)"),
    };
    let _ = send_rpc_reply(endpoint, completed.client_addr, &client_reply);
    Ok(())
}

type SyncedEpochProof = (Hash32, u128, Vec<(ComputeShare, PublicKey, PublicKey)>);

#[derive(Default)]
struct InFlightWanSync {
    peer: Option<SocketAddr>,
    /// The source peer's snapshot being paged through; 0 until its first page arrives.
    snapshot_id: u64,
    /// Pages in the snapshot, known from its first page.
    total_pages: u32,
    /// The next page to apply. Pages are applied strictly in order.
    next_apply: u32,
    /// The next page not yet requested.
    next_request: u32,
    /// Pages that arrived ahead of `next_apply`, waiting their turn.
    received: BTreeMap<u32, Vec<SyncItem>>,
    /// Pages asked for and not yet received, with when they were last asked for.
    requested: BTreeMap<u32, Instant>,
    last_progress_at: Option<Instant>,
    active_epoch: EpochId,
    settled_epoch: EpochId,
    active_epoch_seed: Hash32,
    circulating_supply: Amount,
    total_burned: Amount,
    endurance_balance: Amount,
    unsettled_fee_bits: i64,
    committee_members: Vec<QuorumMember>,
    active_shares: Vec<(ComputeShare, PublicKey, PublicKey)>,
    pockets: BTreeMap<Address, StoredPocket>,
    stealth_utxos: BTreeMap<Address, Amount>,
    spent_nullifiers: BTreeSet<Hash32>,
    finalized_txs: BTreeSet<Hash32>,
    key_bundles: BTreeMap<Address, HybridKeyBundle>,
    validator_bundles: Vec<HybridKeyBundle>,
    contract_records: Vec<Vec<u8>>,
    miner_balances: BTreeMap<Address, Amount>,
    epoch_proof: Option<SyncedEpochProof>,
    /// Tag of the first critical item the peer sent that this release doesn't know.
    unrecognized_critical_tag: Option<u8>,
}

impl InFlightWanSync {
    /// Starts syncing from `peer`. The caller sends the first request (page 0 of a new
    /// snapshot), which this records as in flight.
    fn begin(&mut self, peer: SocketAddr) {
        let now = Instant::now();
        *self = Self {
            peer: Some(peer),
            last_progress_at: Some(now),
            requested: BTreeMap::from([(0, now)]),
            ..Self::default()
        };
    }

    /// Starts over on snapshot `snapshot_id`, dropping everything gathered so far. Every
    /// item must come from one snapshot, or the joiner could miss or repeat state.
    fn restart_on_snapshot(&mut self, snapshot_id: u64, total_pages: u32) {
        let (peer, progress) = (self.peer, self.last_progress_at);
        *self = Self {
            peer,
            snapshot_id,
            total_pages,
            next_request: 1,
            last_progress_at: progress,
            ..Self::default()
        };
    }

    /// Takes one page from the source peer. Pages may arrive in any order; they are applied
    /// in order, and the sync is complete once the last one is applied.
    fn accept(
        &mut self,
        snapshot_id: u64,
        page: u32,
        total_pages: u32,
        items: Vec<SyncItem>,
        now: Instant,
    ) -> SyncProgress {
        if snapshot_id != self.snapshot_id {
            // The first page, or the peer no longer has our snapshot and sent page 0 of a
            // new one. Either way, start again from it.
            if snapshot_id == 0 || page != 0 {
                return SyncProgress::Ignored;
            }
            self.restart_on_snapshot(snapshot_id, total_pages);
        } else if total_pages != self.total_pages
            || page < self.next_apply
            || self.received.contains_key(&page)
        {
            return SyncProgress::Ignored;
        }
        self.requested.remove(&page);
        self.received.insert(page, items);
        while let Some(items) = self.received.remove(&self.next_apply) {
            self.absorb(items);
            self.next_apply += 1;
        }
        self.last_progress_at = Some(now);
        if self.next_apply >= self.total_pages {
            SyncProgress::Complete
        } else {
            SyncProgress::Progress
        }
    }

    /// The page requests to send now: pages asked for over `SYNC_PAGE_RETRY` ago again, then
    /// new pages until `SYNC_PAGE_WINDOW` are outstanding.
    fn requests_due(&mut self, now: Instant) -> Vec<P2pMessage> {
        let mut out = Vec::new();
        for (&page, asked) in &mut self.requested {
            if now.saturating_duration_since(*asked) >= SYNC_PAGE_RETRY {
                *asked = now;
                out.push(P2pMessage::SyncChunkRequest {
                    snapshot_id: self.snapshot_id,
                    page,
                });
            }
        }
        if self.snapshot_id == 0 {
            return out; // the first page tells us the snapshot and its size
        }
        while self.next_request < self.total_pages
            && self.requested.len() + self.received.len() < SYNC_PAGE_WINDOW
        {
            let page = self.next_request;
            self.next_request += 1;
            self.requested.insert(page, now);
            out.push(P2pMessage::SyncChunkRequest {
                snapshot_id: self.snapshot_id,
                page,
            });
        }
        out
    }

    /// Adds one page's items to the state being gathered.
    fn absorb(&mut self, items: Vec<SyncItem>) {
        for item in items {
            match item {
                SyncItem::Header {
                    active_epoch: ae,
                    settled_epoch: se,
                    active_epoch_seed: seed,
                    circulating_supply,
                    total_burned,
                    endurance_balance,
                    unsettled_fee_bits: synced_fee_bits,
                } => {
                    self.active_epoch = ae;
                    self.settled_epoch = se;
                    self.active_epoch_seed = seed;
                    self.circulating_supply = circulating_supply;
                    self.total_burned = total_burned;
                    self.endurance_balance = endurance_balance;
                    self.unsettled_fee_bits = synced_fee_bits;
                }
                SyncItem::CommitteeMember {
                    address,
                    public_key,
                    weight,
                } => {
                    self.committee_members.push(QuorumMember {
                        address,
                        public_key,
                        weight,
                        wan_rtt_ms: 165,
                    });
                }
                SyncItem::ActiveShare {
                    share,
                    author_pubkey,
                    reward_pubkey,
                } => {
                    self.active_shares
                        .push((share, author_pubkey, reward_pubkey));
                }
                SyncItem::Pocket {
                    address,
                    public_key,
                    state,
                } => {
                    self.pockets
                        .insert(address, StoredPocket { public_key, state });
                }
                SyncItem::StealthUtxo { address, amount } => {
                    self.stealth_utxos.insert(address, amount);
                }
                SyncItem::SpentNullifier(h) => {
                    self.spent_nullifiers.insert(h);
                }
                SyncItem::FinalizedTx(h) => {
                    self.finalized_txs.insert(h);
                }
                SyncItem::KeyBundle { address, bundle } => {
                    self.key_bundles.insert(address, bundle);
                }
                SyncItem::ValidatorKeyBundle(bundle) => {
                    if self.validator_bundles.len() < COMMITTEE_DECODE_BOUND {
                        self.validator_bundles.push(bundle);
                    }
                }
                SyncItem::ContractRecord(rec) => self.contract_records.push(rec),
                SyncItem::MinerBalance { address, amount } => {
                    self.miner_balances.insert(address, amount);
                }
                SyncItem::EpochProof {
                    state_root,
                    cumulative_work,
                    seal_shares,
                } => {
                    self.epoch_proof = Some((state_root, cumulative_work, seal_shares));
                }
                // State this release can't read: importing without it would leave this node
                // with wrong state, so the sync is refused once complete (`on_sync_chunk_response`).
                SyncItem::Unrecognized {
                    critical: true,
                    body,
                } => {
                    self.unrecognized_critical_tag
                        .get_or_insert(body.first().copied().unwrap_or(0));
                }
                // Optional data from a newer release: safe to go without.
                SyncItem::Unrecognized {
                    critical: false, ..
                } => {}
            }
        }
    }
}

/// What to add to `local` lifetime reward tallies so they match a peer's `synced` ones.
/// Tallies only grow, so a peer's lower or equal tally adds nothing.
fn tally_deltas(
    local: &BTreeMap<Address, Amount>,
    synced: &BTreeMap<Address, Amount>,
) -> Vec<(Address, Amount)> {
    synced
        .iter()
        .filter_map(|(addr, &theirs)| {
            let ours = local.get(addr).copied().unwrap_or(Amount::ZERO);
            theirs
                .checked_sub(ours)
                .filter(|d| !d.is_zero())
                .map(|d| (*addr, d))
        })
        .collect()
}

/// What a catch-up page did to the sync in progress.
#[derive(Debug, PartialEq, Eq)]
enum SyncProgress {
    /// Not part of this sync (wrong snapshot, a duplicate, or already applied).
    Ignored,
    Progress,
    Complete,
}

/// Catch-up pages a joiner keeps in flight at once (each up to `MAX_SYNC_PAGE_BYTES`).
const SYNC_PAGE_WINDOW: usize = 8;
/// How long a joiner waits for a page before asking for it again.
const SYNC_PAGE_RETRY: Duration = Duration::from_millis(300);

/// A catch-up snapshot split into pages once, so every request for page `p` gets the same items.
struct SyncPages {
    items: Vec<SyncItem>,
    starts: Vec<u32>,
}

impl SyncPages {
    fn new(items: Vec<SyncItem>) -> Self {
        let starts = paginate_sync_items(&items);
        Self { items, starts }
    }

    fn page_count(&self) -> u32 {
        (self.starts.len() - 1) as u32
    }

    fn page(&self, page: u32) -> Option<&[SyncItem]> {
        let p = page as usize;
        let (from, to) = (*self.starts.get(p)?, *self.starts.get(p + 1)?);
        self.items.get(from as usize..to as usize)
    }
}

/// How long a catch-up snapshot stays pinned after its last page was requested.
const SYNC_SNAPSHOT_IDLE: Duration = Duration::from_secs(30);
/// The most catch-up snapshots a node keeps at once.
const MAX_PINNED_SYNC_SNAPSHOTS: usize = 4;

/// The catch-up snapshots this node is serving.
///
/// A joiner pages through one snapshot from start to finish. New transactions keep changing
/// the ledger meanwhile, so each snapshot stays pinned, under its own id, while joiners use it.
/// New joiners share the latest snapshot while the state it was built from is unchanged.
struct SyncSnapshotCache<K, V> {
    next_id: u64,
    latest: Option<(K, u64)>,
    pinned: BTreeMap<u64, (Arc<V>, Instant)>,
}

/// One page request's answer from [`SyncSnapshotCache::serve`].
struct ServedSnapshot<V> {
    id: u64,
    items: Arc<V>,
    /// True when the joiner must start this snapshot from index 0.
    restart: bool,
}

impl<K: PartialEq, V> SyncSnapshotCache<K, V> {
    fn new(first_id: u64) -> Self {
        Self {
            next_id: first_id.max(1),
            latest: None,
            pinned: BTreeMap::new(),
        }
    }

    /// Serves a request for snapshot `requested` (0 asks for a new one). The joiner keeps
    /// its pinned snapshot if it still exists; otherwise it gets the latest snapshot, built
    /// with `build` only if the state, as described by `key`, has changed.
    fn serve(
        &mut self,
        requested: u64,
        now: Instant,
        key: impl FnOnce() -> K,
        build: impl FnOnce() -> V,
    ) -> ServedSnapshot<V> {
        self.pinned
            .retain(|_, (_, used)| now.saturating_duration_since(*used) < SYNC_SNAPSHOT_IDLE);
        if requested != 0
            && let Some((items, used)) = self.pinned.get_mut(&requested)
        {
            *used = now;
            return ServedSnapshot {
                id: requested,
                items: Arc::clone(items),
                restart: false,
            };
        }
        let key = key();
        if let Some((latest_key, id)) = &self.latest
            && *latest_key == key
            && let Some((items, used)) = self.pinned.get_mut(id)
        {
            *used = now;
            return ServedSnapshot {
                id: *id,
                items: Arc::clone(items),
                restart: true,
            };
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let items = Arc::new(build());
        while self.pinned.len() >= MAX_PINNED_SYNC_SNAPSHOTS {
            let Some(oldest) = self
                .pinned
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(id, _)| *id)
            else {
                break;
            };
            self.pinned.remove(&oldest);
        }
        self.pinned.insert(id, (Arc::clone(&items), now));
        self.latest = Some((key, id));
        ServedSnapshot {
            id,
            items,
            restart: true,
        }
    }
}

/// Runs a live distributed P2P Credits node (`xcr-node peer`).
pub fn run_mesh_peer(cfg: MeshPeerConfig) -> io::Result<()> {
    run_mesh_peer_with_beacon(cfg, None)
}

/// Runs a live distributed P2P Credits node with an optional Mainnet Genesis Beacon commitment.
pub fn run_mesh_peer_with_beacon(
    cfg: MeshPeerConfig,
    initial_beacon: Option<(String, String)>,
) -> io::Result<()> {
    run_mesh_peer_with_reward_pubkey(cfg, initial_beacon, None)
}
type SyncSnapshotKey = (
    EpochId,
    Hash32,
    usize,
    u64,
    bool,
    i64,
    u64,
    usize,
    usize,
    usize,
);

/// Everything the mesh node's event loop works on, owned by the loop (`NodeState::step`).
struct NodeState {
    active_epoch: EpochId,
    active_epoch_seed: Hash32,
    actual_bind: SocketAddr,
    admin_token: xcr_sdk::ZeroizingSeed,
    awaiting_initial_sync: bool,
    beacon_file: PathBuf,
    bg_gpu_zk_pool: BackgroundGpuZkPool,
    bg_ponc_pool: BackgroundPoncPool,
    boot_instant: Instant,
    bp_pool: BulletproofVerifierPool,
    btc_proof_rx: Option<mpsc::Receiver<BitcoinGenesisProof>>,
    bundle_sent_to: BTreeSet<SocketAddr>,
    cfg: MeshPeerConfig,
    commit_tracker: CommitTracker,
    committee: Option<QuorumCommittee>,
    committee_history: VecDeque<QuorumCommittee>,
    cumulative_ponc_work: u128,
    dht: KademliaRoutingTable,
    endpoint: UdpQuicEndpoint,
    endurance_pool: SecurityEndurancePool,
    epoch_start_tx_count: usize,
    epoch_started_at: Instant,
    epoch_state_writer: EpochStateWriter,
    failed_sync_peers: BTreeMap<SocketAddr, Instant>,
    genesis_headers_file: PathBuf,
    genesis_proof: Option<[u8; 160]>,
    gossip_outbox: GossipOutbox,
    handshake_counter: u64,
    has_mined_current_epoch: bool,
    identity: PeerIdentity,
    in_flight_client_txs: BTreeSet<Hash32>,
    in_flight_peer_votes: BTreeMap<Hash32, Vec<(SocketAddr, u64)>>,
    /// Peers dropped for not saying `Hello` in time, and when: not dialled again until
    /// [`HELLO_BACKOFF`] has passed.
    hello_backoff: BTreeMap<SocketAddr, Instant>,
    /// The peers last written to `peers.txt` ([`PEERS_FILE`]).
    saved_peers: Vec<SocketAddr>,
    known_targets: BTreeSet<SocketAddr>,
    lan_beacon: Option<LanRendezvousBeacon>,
    last_anti_entropy: Instant,
    last_maintenance: Instant,
    last_peer_gossip: Instant,
    last_peer_sweep: Instant,
    last_seal_shares: Vec<(ComputeShare, PublicKey, PublicKey)>,
    /// When `check_peer_versions` last warned that an upgrade is needed.
    last_upgrade_warning: Option<Instant>,
    last_wal_flush: Instant,
    ledger: PersistentLedger,
    local_address: Address,
    local_reward_pk: PublicKey,
    local_val_pk: PublicKey,
    main_loop_mine_epoch: EpochId,
    main_loop_mine_nonce: u64,
    nat_detector: NatDetector,
    next_vote_req_id: u64,
    non_equivocation_locks: BTreeMap<(Address, u64), Hash32>,
    peers_seen: BTreeMap<Address, Instant>,
    pending_handshakes: BTreeMap<SocketAddr, (InitiatorHandshake, Instant)>,
    pending_votes: BTreeMap<u64, PendingQuorumRequest>,
    persisted_or_cli_beacon: Option<(String, String)>,
    /// The protocol rules this release defines for the network, looked up by epoch.
    rules: RuleSchedule,
    saved_epoch_state: Option<EpochStateSnapshot>,
    sessions: BTreeMap<SocketAddr, EstablishedPeer>,
    share_dag: EpochShareDag,
    share_meta: BTreeMap<Address, (PublicKey, PublicKey)>,
    standby_locked: bool,
    stealth_announcements: BTreeMap<Address, StealthAnnouncement>,
    stealth_directory: BTreeMap<Hash32, Vec<u8>>,
    stealth_id_requests: BTreeMap<Hash32, Instant>,
    stealth_memos: BTreeMap<Address, Vec<u8>>,
    swap_offers: BTreeMap<Hash32, (u64, Vec<u8>)>,
    swarm_updater: crate::self_update::NodeSwarmUpdater,
    sync_snapshots: SyncSnapshotCache<SyncSnapshotKey, SyncPages>,
    unlocked_beacon: Option<VerifiableGenesisBeacon>,
    unsettled_fee_bits: i64,
    validator_bundles: BTreeMap<Address, HybridKeyBundle>,
    verified_cache: BTreeMap<Hash32, ([u8; 32], Hash32)>,
    vote_cache: VerifiedVoteCache,
    vote_queue: Vec<QueuedVote>,
    vote_queue_since: Option<Instant>,
    wan_sync: InFlightWanSync,
}

/// Whether the event loop keeps going after a step.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Flow {
    Continue,
    Stop,
    UpgradeRestart(PathBuf),
}

/// The peers saved in `data_dir` last time ([`PEERS_FILE`]); none if there's no list yet.
fn load_saved_peers(data_dir: &Path) -> Vec<SocketAddr> {
    fs::read_to_string(data_dir.join(PEERS_FILE))
        .map(|text| {
            text.lines()
                .filter_map(|l| l.trim().parse().ok())
                .take(SAVED_PEERS_MAX)
                .collect()
        })
        .unwrap_or_default()
}

/// Writes `peers` to `data_dir` ([`PEERS_FILE`]), whole or not at all.
fn save_peers(data_dir: &Path, peers: &[SocketAddr]) {
    if peers.is_empty() {
        return;
    }
    let text: String = peers.iter().map(|p| format!("{p}\n")).collect();
    let tmp = data_dir.join(format!("{PEERS_FILE}.tmp"));
    if fs::write(&tmp, text).is_ok() {
        let _ = fs::rename(&tmp, data_dir.join(PEERS_FILE));
    }
}

/// The file in a data folder naming the network, and the run of it, that the folder's chain
/// belongs to ([`NetworkProfile::run`]).
pub const NETWORK_FILE: &str = "network.txt";

fn network_file_line(network: NetworkProfile) -> String {
    format!("{} run {}", network.chain_id(), network.run())
}

/// Refuses a data folder whose chain belongs to another network, or to an earlier run of the
/// practice network, before anything in it is read or written: a node that carried on from an
/// earlier run would follow a chain nobody else has. A new or empty folder is marked as this
/// network's; so is a mainnet or devnet folder from before the mark existed.
pub fn check_data_folder_network(data_dir: &Path, network: NetworkProfile) -> io::Result<()> {
    let path = data_dir.join(NETWORK_FILE);
    let expected = network_file_line(network);
    match fs::read_to_string(&path) {
        Ok(found) if found.trim() == expected => Ok(()),
        Ok(found) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{} holds the chain of {}, not {expected}. Move it aside (or choose another --data-dir) and start again; this node then catches up from its peers",
                data_dir.display(),
                found.trim()
            ),
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let has_chain = fs::metadata(data_dir.join("credit.wal")).is_ok_and(|m| m.len() > 0);
            if has_chain && network == NetworkProfile::TestnetBeta {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "{} holds the chain of an earlier run of the practice network, which has started again from epoch 0 (run {}). Move it aside (or choose another --data-dir) and start again",
                        data_dir.display(),
                        network.run()
                    ),
                ));
            }
            fs::write(&path, format!("{expected}\n"))
        }
        Err(e) => Err(e),
    }
}

/// Moves `data_dir` aside, to a sibling named after the run it held, if it holds a chain this
/// node would refuse ([`check_data_folder_network`]). For apps that keep a node folder of their
/// own, such as Credits Desktop; an operator's `--data-dir` is never moved. Returns where it went.
pub fn set_aside_refused_data_folder(
    data_dir: &Path,
    network: NetworkProfile,
) -> io::Result<Option<PathBuf>> {
    if !data_dir.exists() || check_data_folder_network(data_dir, network).is_ok() {
        return Ok(None);
    }
    let name = data_dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "node".to_owned());
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let aside = data_dir.with_file_name(format!("{name}-earlier-run-{stamp}"));
    fs::rename(data_dir, &aside)?;
    Ok(Some(aside))
}

/// Runs a live distributed P2P Credits node crediting epoch rewards to `reward_pubkey_override`
/// (allowing `xcr-desktop` to mine directly into an `XCRENC01`-encrypted user wallet).
pub fn run_mesh_peer_with_reward_pubkey(
    cfg: MeshPeerConfig,
    initial_beacon: Option<(String, String)>,
    reward_pubkey_override: Option<PublicKey>,
) -> io::Result<()> {
    fs::create_dir_all(&cfg.data_dir)?;
    check_data_folder_network(&cfg.data_dir, cfg.network)?;
    let identity = load_or_create_node_identity(&cfg.data_dir)?;
    let local_address = identity.address();
    let local_val_pk = identity.validator_public_key();
    let local_reward_pk = match reward_pubkey_override {
        Some(pk) => pk,
        None => load_or_create_miner_wallet_pubkey(&cfg.data_dir, cfg.network)?,
    };

    let wal_path = cfg.data_dir.join("credit.wal");
    let mut ledger = PersistentLedger::open(&wal_path)?;
    let mut stealth_announcements = load_stealth_announcements(&cfg.data_dir);
    let mut stealth_memos = load_stealth_memos(&cfg.data_dir);
    // Prune announcements and memos belonging to already-claimed stealth UTXOs so restarts never
    // resurrect spent entries into the `32,768` announcement cap (`docs/LONG_TERM_SUSTAINABILITY.md` #9):
    stealth_announcements
        .retain(|addr, _| ledger.stealth_utxos.get(addr).is_some_and(|a| !a.is_zero()));
    stealth_memos.retain(|addr, _| ledger.stealth_utxos.get(addr).is_some_and(|a| !a.is_zero()));
    // Content-addressed directory of published stealth addresses (short codes, `xcrsid1_`).
    let stealth_directory = load_stealth_directory(&cfg.data_dir);
    // Ids recently asked of peers, so a lookup miss is relayed at most every few seconds.
    let stealth_id_requests: BTreeMap<Hash32, Instant> = BTreeMap::new();

    let mut endpoint = UdpQuicEndpoint::bind(cfg.bind_addr, 0x7270_0001, Duration::from_millis(4))?;
    endpoint.spawn_receive_thread()?;
    let actual_bind = endpoint.local_addr();
    let _ = fs::write(
        cfg.data_dir.join("bound_port.txt"),
        actual_bind.port().to_string(),
    );
    let raw_admin_token = xcr_sdk::load_or_create_admin_token(&cfg.data_dir)?;
    xcr_sdk::register_local_admin_token(actual_bind.port(), raw_admin_token);
    let admin_token = xcr_sdk::ZeroizingSeed::new(raw_admin_token);

    let dht = KademliaRoutingTable::new(local_address);
    let nat_detector = NatDetector::new(actual_bind);
    let mut pending_handshakes: BTreeMap<SocketAddr, (InitiatorHandshake, Instant)> =
        BTreeMap::new();
    let sessions: BTreeMap<SocketAddr, EstablishedPeer> = BTreeMap::new();
    // Every peer identity heard from in the last 24 hours, for the "seen" count.
    let peers_seen: BTreeMap<Address, Instant> = BTreeMap::new();
    let last_peer_sweep = Instant::now();
    let mut known_targets: BTreeSet<SocketAddr> = cfg.seed_peers.iter().copied().collect();
    // Peers from last time come first in importance: with them, the seed list isn't needed.
    known_targets.extend(load_saved_peers(&cfg.data_dir));
    known_targets.remove(&actual_bind);

    let mut rules = match cfg.rules.clone() {
        None => RuleSchedule::for_network(cfg.network),
        Some(s) if s.network() == cfg.network => s,
        Some(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the rule schedule given is for a different network",
            ));
        }
    };
    let mut active_epoch = if ledger.circulating_supply.is_zero() {
        EpochId(0)
    } else {
        EpochId(ledger.latest_epoch.0 + 1)
    };
    let mut active_epoch_seed = derive_epoch_seed(cfg.network, active_epoch, &Hash32::ZERO);
    let mut standby_locked = cfg.network == NetworkProfile::Mainnet
        && ledger.circulating_supply.is_zero()
        && ledger.latest_epoch == EpochId(0);
    let mut unlocked_beacon: Option<VerifiableGenesisBeacon> = None;
    let mut genesis_proof: Option<[u8; 160]> = None;
    let beacon_file = cfg.data_dir.join("genesis_beacon.txt");
    let genesis_headers_file = cfg.data_dir.join("genesis_headers.bin");
    let persisted_or_cli_beacon = initial_beacon.or_else(|| {
        let raw = fs::read_to_string(&beacon_file).ok()?;
        let mut lines = raw.lines();
        Some((
            lines.next()?.trim().to_owned(),
            lines.next()?.trim().to_owned(),
        ))
    });
    if standby_locked
        && let Ok(raw_hdrs) = fs::read(&genesis_headers_file)
        && let Some(proof) = BitcoinGenesisProof::from_bytes(&raw_hdrs)
    {
        let now_unix = current_unix_secs();
        let min_z = rules.rules_at(EpochId(0)).min_btc_genesis_zero_bits;
        if let Ok(b) = VerifiableGenesisBeacon::from_verified_bitcoin_proof(now_unix, &proof, min_z)
        {
            active_epoch_seed = b.derive_epoch0_seed();
            standby_locked = false;
            genesis_proof = Some(proof.to_bytes());
            unlocked_beacon = Some(b);
        }
    }
    if standby_locked
        && let Some((ref btc_hex, ref headline)) = persisted_or_cli_beacon
        && is_valid_64_hex(btc_hex)
    {
        let now_unix = current_unix_secs();
        if let GenesisStandbyStatus::ReadyToLaunch(b) =
            VerifiableGenesisBeacon::evaluate_genesis_standby(
                now_unix,
                Some(btc_hex),
                Some(headline),
            )
        {
            active_epoch_seed = b.derive_epoch0_seed();
            standby_locked = false;
            let _ = fs::write(&beacon_file, format!("{btc_hex}\n{headline}\n"));
            unlocked_beacon = Some(b);
        }
    }
    let btc_proof_rx = if standby_locked {
        let min_z = rules.rules_at(EpochId(0)).min_btc_genesis_zero_bits;
        let (tx, rx) = mpsc::channel::<BitcoinGenesisProof>();
        thread::spawn(move || {
            loop {
                let now_unix = current_unix_secs();
                if now_unix >= MAINNET_GENESIS_UNIX
                    && let Some(proof) =
                        crate::vault_and_legacy::try_fetch_mainnet_bitcoin_genesis_proof(min_z)
                {
                    let _ = tx.send(proof);
                    break;
                }
                thread::sleep(Duration::from_secs(30));
            }
        });
        Some(rx)
    } else {
        None
    };

    let lan_beacon =
        if cfg.network != NetworkProfile::LocalDevnet && !cfg.bind_addr.ip().is_loopback() {
            LanRendezvousBeacon::bind_multicast(
                cfg.network.chain_id(),
                cfg.network.run(),
                local_address,
                identity.static_pub(),
                actual_bind.port(),
            )
            .ok()
        } else {
            None
        };

    let mut last_seal_shares: Vec<(ComputeShare, PublicKey, PublicKey)> =
        load_last_seal_shares(&cfg.data_dir);
    let mut share_dag =
        new_share_dag_with_history(&rules, active_epoch, active_epoch_seed, &last_seal_shares);
    // Maps validator `author` -> `(validator_pubkey, miner_reward_pocket_pubkey)`.
    let mut share_meta: BTreeMap<Address, (PublicKey, PublicKey)> = BTreeMap::new();
    let non_equivocation_locks: BTreeMap<(Address, u64), Hash32> = BTreeMap::new();
    let mut committee: Option<QuorumCommittee> = None;
    let mut endurance_pool = SecurityEndurancePool::new();
    let mut unsettled_fee_bits: i64 = 0;
    let mut cumulative_ponc_work: u128 = u128::from(ledger.latest_epoch.0);
    let boot_instant = Instant::now();
    let mut epoch_started_at = boot_instant;
    let mut has_mined_current_epoch = false;
    let awaiting_initial_sync = !known_targets.is_empty();
    let wan_sync = InFlightWanSync::default();
    let failed_sync_peers: BTreeMap<SocketAddr, Instant> = BTreeMap::new();

    // Bootstrap seed node (no `--seed` flags) mines its Genesis Epoch-0 PoNC share immediately:
    if !standby_locked && !awaiting_initial_sync && active_epoch == EpochId(0) {
        let r0 = rules.rules_at(EpochId(0));
        let sig0 = rules.active_signal_bits_at(EpochId(0));
        let own_share = ComputeShare::mine_cpu_share_with_signals(
            EpochId(0),
            &active_epoch_seed,
            local_address,
            own_share_reward(r0, &local_reward_pk),
            vec![],
            0,
            sig0,
            r0.min_cpu_zero_bits,
            &r0.ponc_vm,
        );
        share_dag
            .submit_share(own_share)
            .expect("valid local genesis share");
        share_meta.insert(local_address, (local_val_pk, local_reward_pk));
        has_mined_current_epoch = true;

        if share_meta.len() >= cfg.min_quorum_peers {
            let sealed_shares = collect_ordered_shares(&share_dag, &share_meta);
            let settled_fees = Amount::from_bits(unsettled_fee_bits.max(0) as u64);
            apply_epoch_seal(
                cfg.network,
                &rules,
                EpochId(0),
                settled_fees,
                &sealed_shares,
                &mut active_epoch,
                &mut active_epoch_seed,
                &mut share_dag,
                &mut share_meta,
                &mut unsettled_fee_bits,
                &mut endurance_pool,
                &mut ledger,
                &mut stealth_announcements,
                Some(&cfg.data_dir),
                &mut committee,
                &mut cumulative_ponc_work,
                &mut last_seal_shares,
                &mut epoch_started_at,
                &mut has_mined_current_epoch,
            )?;
            let sig_pairs: Vec<(u64, u32)> = sealed_shares
                .iter()
                .map(|(s, _, _)| (s.verified_weight, s.signal_bits))
                .collect();
            rules.record_epoch_share_signals(EpochId(0), &sig_pairs);
        }
    }

    let bg_ponc_pool =
        BackgroundPoncPool::spawn(local_address, cfg.epoch_interval >= Duration::from_secs(5));
    bg_ponc_pool.sync_epoch(
        active_epoch,
        active_epoch_seed,
        own_share_reward(rules.rules_at(active_epoch), &local_reward_pk),
        rules.active_signal_bits_at(active_epoch),
        share_dag.min_difficulty_q8,
        rules.rules_at(active_epoch),
        !standby_locked && !awaiting_initial_sync,
    );
    let bg_gpu_zk_pool =
        BackgroundGpuZkPool::spawn(local_address, cfg.epoch_interval >= Duration::from_secs(5));
    let epoch_start_tx_count = ledger.finalized_txs.len();

    let next_vote_req_id = 1u64;
    let pending_votes: BTreeMap<u64, PendingQuorumRequest> = BTreeMap::new();
    // Adaptive batched voting (D6): votes this validator owes, waiting for the next signature.
    let vote_queue: Vec<QueuedVote> = Vec::new();
    let vote_queue_since: Option<Instant> = None;
    let vote_cache = VerifiedVoteCache::default();
    let committee_history: VecDeque<QuorumCommittee> = VecDeque::new();
    // Hybrid validator key bundles (§6.3), needed to check votes. Seeded with our own.
    let mut validator_bundles: BTreeMap<Address, HybridKeyBundle> = BTreeMap::new();
    // Restore the epoch state the log doesn't hold, if it belongs to the epoch the log
    // resumes in. A peer that syncs afterwards replaces it with the network's state.
    if active_epoch > EpochId(0)
        && let Some(saved) = load_epoch_state(&cfg.data_dir)
        && saved.active_epoch == active_epoch
    {
        active_epoch_seed = saved.active_epoch_seed;
        share_dag =
            new_share_dag_with_history(&rules, active_epoch, active_epoch_seed, &last_seal_shares);
        endurance_pool.balance = saved.endurance_balance;
        unsettled_fee_bits = saved.unsettled_fee_bits;
        for b in saved.bundles {
            let addr = PublicKey {
                scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
                merkle_root: b.commitment(),
            }
            .to_address();
            validator_bundles.insert(addr, b);
        }
        if !saved.members.is_empty() {
            committee = Some(QuorumCommittee::new(active_epoch, saved.members));
        }
    }
    let saved_epoch_state: Option<EpochStateSnapshot> = None;
    let epoch_state_writer = EpochStateWriter::spawn(cfg.data_dir.clone())?;
    // Ids start at a random point, so a restarted node's gossip isn't taken for duplicates.
    let gossip_outbox = GossipOutbox::new(u64::from_le_bytes(
        xcr_crypto::os_random_32()[..8].try_into().unwrap_or([1; 8]),
    ));
    validator_bundles.insert(local_address, identity.validator_key_bundle().clone());
    // Peers we have sent our own validator bundle to on their current session.
    let bundle_sent_to: BTreeSet<SocketAddr> = BTreeSet::new();
    let swap_offers: BTreeMap<Hash32, (u64, Vec<u8>)> = BTreeMap::new();
    // Key bundles don't change the state root (they hash to stored commitments), so their count
    // is part of the snapshot key.
    // Ids start at a random point, so a joiner can't mistake a restarted peer's new
    // snapshot for the one it was paging through.
    let sync_snapshots: SyncSnapshotCache<SyncSnapshotKey, SyncPages> = SyncSnapshotCache::new(
        u64::from_le_bytes(xcr_crypto::os_random_32()[..8].try_into().unwrap_or([1; 8])),
    );
    let bp_pool = BulletproofVerifierPool::new();
    // Payments whose signature and Bulletproof have both been checked, keyed by id together
    // with the exact commitment and signature bytes.
    let verified_cache: BTreeMap<Hash32, ([u8; 32], Hash32)> = BTreeMap::new();
    let in_flight_peer_votes: BTreeMap<Hash32, Vec<(SocketAddr, u64)>> = BTreeMap::new();
    let in_flight_client_txs: BTreeSet<Hash32> = BTreeSet::new();
    let mut commit_tracker = CommitTracker::default();
    for (&addr, sp) in &ledger.pockets {
        if sp.state.nonce == 0 {
            commit_tracker.initial_grants.insert(
                addr,
                (sp.public_key, sp.state.balance, sp.state.daily_limit),
            );
        }
    }
    let mut handshake_counter = 1u64;
    let last_maintenance = Instant::now() - Duration::from_secs(1);
    let last_wal_flush = Instant::now();
    let last_anti_entropy = Instant::now();
    let last_peer_gossip = Instant::now() - Duration::from_secs(1);

    let release_authority = crate::self_update::active_release_authority()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let swarm_updater = crate::self_update::NodeSwarmUpdater::open(
        cfg.data_dir.clone(),
        local_address,
        crate::self_update::current_node_auto_update_mode(),
        release_authority,
    );
    crate::self_update::mark_boot_healthy(&cfg.data_dir);

    println!(
        "READY bind={} peer_id={} state_root={}",
        actual_bind,
        local_address,
        ledger.state_merkle_root()
    );
    io::stdout().flush()?;
    eprintln!(
        "[upgrade] protocol version {} at epoch {} (this release knows up to {}); scheduled: {}",
        rules.rules_at(active_epoch).version,
        active_epoch.0,
        rules.max_known_version(),
        match rules.upcoming(active_epoch).as_slice() {
            [] => "none".to_owned(),
            ups => ups
                .iter()
                .map(|(v, e)| format!("v{v} at epoch {}", e.0))
                .collect::<Vec<_>>()
                .join(", "),
        }
    );

    for &seed_addr in &known_targets {
        initiate_handshake(
            &mut endpoint,
            &identity,
            seed_addr,
            &mut pending_handshakes,
            &mut handshake_counter,
        )?;
    }

    let mut node = NodeState {
        active_epoch,
        active_epoch_seed,
        actual_bind,
        admin_token,
        awaiting_initial_sync,
        beacon_file,
        bg_gpu_zk_pool,
        bg_ponc_pool,
        boot_instant,
        bp_pool,
        btc_proof_rx,
        bundle_sent_to,
        cfg,
        commit_tracker,
        committee,
        committee_history,
        cumulative_ponc_work,
        dht,
        endpoint,
        endurance_pool,
        epoch_start_tx_count,
        epoch_started_at,
        epoch_state_writer,
        failed_sync_peers,
        genesis_headers_file,
        genesis_proof,
        gossip_outbox,
        handshake_counter,
        has_mined_current_epoch,
        identity,
        in_flight_client_txs,
        in_flight_peer_votes,
        hello_backoff: BTreeMap::new(),
        saved_peers: Vec::new(),
        known_targets,
        lan_beacon,
        last_anti_entropy,
        last_maintenance,
        last_peer_gossip,
        last_peer_sweep,
        last_seal_shares,
        last_upgrade_warning: None,
        last_wal_flush,
        ledger,
        local_address,
        local_reward_pk,
        local_val_pk,
        main_loop_mine_epoch: active_epoch,
        main_loop_mine_nonce: active_epoch.0.wrapping_mul(131).wrapping_add(1),
        nat_detector,
        next_vote_req_id,
        non_equivocation_locks,
        peers_seen,
        pending_handshakes,
        pending_votes,
        persisted_or_cli_beacon,
        rules,
        saved_epoch_state,
        sessions,
        share_dag,
        share_meta,
        standby_locked,
        stealth_announcements,
        stealth_directory,
        stealth_id_requests,
        stealth_memos,
        swap_offers,
        swarm_updater,
        sync_snapshots,
        unlocked_beacon,
        unsettled_fee_bits,
        validator_bundles,
        verified_cache,
        vote_cache,
        vote_queue,
        vote_queue_since,
        wan_sync,
    };
    loop {
        match node.step()? {
            Flow::Continue => {}
            Flow::Stop => return Ok(()),
            Flow::UpgradeRestart(new_exe) => {
                // Drop `node` first so `endpoint` closes `bind_addr` and worker pools stop cleanly!
                drop(node);
                return crate::self_update::exec_or_spawn_updated_node(&new_exe);
            }
        }
    }
}

impl NodeState {
    /// One pass of the event loop: finish verified work, flush the log, run the periodic
    /// maintenance, sign queued votes, then handle at most one incoming packet.
    fn step(&mut self) -> io::Result<Flow> {
        self.drain_verified_work()?;

        self.flush_log()?;

        if let Some(new_exe) = self.maintenance()? {
            return Ok(Flow::UpgradeRestart(new_exe));
        }

        self.sign_votes()?;

        let (src, pkt) = match self.endpoint.recv_packet() {
            Ok(pair) => pair,
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                return Ok(Flow::Continue);
            }
            Err(e) => return Err(e),
        };

        let Some(frame) = pkt.frame else {
            return Ok(Flow::Continue);
        };

        match frame.channel {
            ChannelTag::P2pHandshake => self.on_handshake(src, frame),
            ChannelTag::P2pEncryptedMesh => self.on_mesh_frame(src, frame),
            ChannelTag::ClientRpcRequest => self.on_client_rpc(src, frame),
            _ => Ok(Flow::Continue),
        }
    }

    /// Finish payments and votes whose signature and Bulletproof checks came back from the verifier pool.
    fn drain_verified_work(&mut self) -> io::Result<()> {
        // Drain completed parallel 64-bit Curve25519 Bulletproof verifications from worker pool:
        while let Ok((completed_task, verdict)) = self.bp_pool.done_rx.try_recv() {
            match completed_task {
                VerifyTask::ClientFastPay {
                    client_addr,
                    tx,
                    value_commitment,
                    bulletproof_672,
                    ..
                } => {
                    self.in_flight_client_txs.remove(&tx.id);
                    if let Err(reason) = verdict {
                        let _ = send_rpc_reply(
                            &mut self.endpoint,
                            client_addr,
                            &NodeRpcResponse::FastPayReceipt {
                                accepted: false,
                                tx_id: tx.id,
                                finality_latency_ms: 0,
                                fee_worker: Amount::ZERO,
                                fee_burned: Amount::ZERO,
                                new_state_root: self.ledger.state_merkle_root(),
                                message: reason.to_string(),
                            },
                        );
                        continue;
                    }
                    if self.verified_cache.len() >= 2048 {
                        self.verified_cache.clear();
                    }
                    self.verified_cache
                        .insert(tx.id, verified_key(&tx, &value_commitment));

                    if self.ledger.finalized_txs.contains(&tx.id) {
                        let fs = FeeSplit::compute(tx.fee());
                        let _ = send_rpc_reply(
                            &mut self.endpoint,
                            client_addr,
                            &NodeRpcResponse::FastPayReceipt {
                                accepted: true,
                                tx_id: tx.id,
                                finality_latency_ms: 1,
                                fee_worker: fs.worker_reward,
                                fee_burned: fs.burned,
                                new_state_root: self.ledger.state_merkle_root(),
                                message: "already finalized (idempotent receipt)".to_owned(),
                            },
                        );
                        continue;
                    }
                    let Some(comm) = &self.committee else {
                        let _ = send_rpc_reply(
                            &mut self.endpoint,
                            client_addr,
                            &NodeRpcResponse::FastPayReceipt {
                                accepted: false,
                                tx_id: tx.id,
                                finality_latency_ms: 0,
                                fee_worker: Amount::ZERO,
                                fee_burned: Amount::ZERO,
                                new_state_root: self.ledger.state_merkle_root(),
                                message: "mesh quorum still bootstrapping".to_owned(),
                            },
                        );
                        continue;
                    };
                    if let Err(reason) = validate_fast_transfer_state(
                        &tx,
                        &value_commitment,
                        &self.ledger,
                        &mut self.non_equivocation_locks,
                        true,
                        self.rules.rules_at(self.active_epoch).min_base_fee_bits,
                    ) {
                        let _ = send_rpc_reply(
                            &mut self.endpoint,
                            client_addr,
                            &NodeRpcResponse::FastPayReceipt {
                                accepted: false,
                                tx_id: tx.id,
                                finality_latency_ms: 0,
                                fee_worker: Amount::ZERO,
                                fee_burned: Amount::ZERO,
                                new_state_root: self.ledger.state_merkle_root(),
                                message: reason.to_string(),
                            },
                        );
                        continue;
                    }
                    let req_id = self.next_vote_req_id;
                    self.next_vote_req_id += 1;
                    let fee_split = FeeSplit::compute(tx.fee());
                    // Our own vote is a real signature like everyone else's (§3.3): queue it
                    // for the next batch instead of counting our weight unsigned.
                    if comm.get_member(&self.local_address).is_some() {
                        self.vote_queue.push(QueuedVote {
                            reply_to: None,
                            request_id: req_id,
                            tx_id: tx.id,
                        });
                        self.vote_queue_since.get_or_insert_with(Instant::now);
                    }
                    if comm
                        .members()
                        .iter()
                        .any(|m| m.address != self.local_address)
                    {
                        broadcast_encrypted(
                            &mut self.endpoint,
                            &mut self.sessions,
                            None,
                            &P2pMessage::QuorumVoteRequest {
                                request_id: req_id,
                                tx: tx.clone(),
                                value_commitment,
                                bulletproof_672: bulletproof_672.clone(),
                            },
                        );
                    }
                    let now_inst = Instant::now();
                    self.pending_votes.insert(
                        req_id,
                        PendingQuorumRequest {
                            client_addr,
                            tx,
                            value_commitment,
                            bulletproof_672,
                            fee_split,
                            votes: Vec::new(),
                            signed_weight: 0,
                            started_at: now_inst,
                            last_retry: now_inst,
                        },
                    );
                }
                VerifyTask::PeerVote {
                    peer_addr,
                    request_id,
                    tx,
                    value_commitment,
                    ..
                } => {
                    let mut waiters = self.in_flight_peer_votes.remove(&tx.id).unwrap_or_default();
                    if !waiters.contains(&(peer_addr, request_id)) {
                        waiters.push((peer_addr, request_id));
                    }
                    if verdict.is_err() {
                        continue;
                    }
                    if self.verified_cache.len() >= 2048 {
                        self.verified_cache.clear();
                    }
                    self.verified_cache
                        .insert(tx.id, verified_key(&tx, &value_commitment));
                    if self.committee.is_some()
                        && (self.ledger.finalized_txs.contains(&tx.id)
                            || validate_fast_transfer_state(
                                &tx,
                                &value_commitment,
                                &self.ledger,
                                &mut self.non_equivocation_locks,
                                true,
                                self.rules.rules_at(self.active_epoch).min_base_fee_bits,
                            )
                            .is_ok())
                    {
                        for (wait_peer, wait_req_id) in waiters {
                            self.vote_queue.push(QueuedVote {
                                reply_to: Some(wait_peer),
                                request_id: wait_req_id,
                                tx_id: tx.id,
                            });
                        }
                        self.vote_queue_since.get_or_insert_with(Instant::now);
                    }
                }
            }
        }

        Ok(())
    }

    /// Flush the write-ahead log every 25 ms, and save the epoch state with it.
    fn flush_log(&mut self) -> io::Result<()> {
        // Group-commit WAL durability flush every 25ms (eliminates per-tx fsync bottlenecks):
        if self.last_wal_flush.elapsed() >= Duration::from_millis(25) {
            self.last_wal_flush = Instant::now();
            self.ledger.flush_wal()?;
            let now_state = EpochStateSnapshot::capture(
                self.active_epoch,
                self.active_epoch_seed,
                &self.endurance_pool,
                self.unsettled_fee_bits,
                &self.committee,
                &self.validator_bundles,
            );
            if self.saved_epoch_state.as_ref() != Some(&now_state) {
                self.epoch_state_writer.save(now_state.clone());
                self.saved_epoch_state = Some(now_state);
            }
        }

        Ok(())
    }

    /// The periodic work, every 75 ms: retries, dialling, sync, mining, sealing, anti-entropy, gossip, and P2P self-update.
    fn maintenance(&mut self) -> io::Result<Option<PathBuf>> {
        if self.last_maintenance.elapsed() >= Duration::from_millis(75) {
            self.last_maintenance = Instant::now();
            self.check_peer_versions();
            self.dial_peers()?;
            self.drive_sync()?;
            self.mine_and_seal()?;
            self.gossip_peers()?;
            self.reconcile_and_retry()?;
            self.settle_cancellable_sends()?;
            if let Some(new_exe) = self.drive_self_update()? {
                return Ok(Some(new_exe));
            }
        }

        Ok(None)
    }

    /// Streams missing `32 KiB` binary chunks from peers and triggers atomic binary swap when ready.
    fn drive_self_update(&mut self) -> io::Result<Option<PathBuf>> {
        let connected: Vec<(SocketAddr, u64)> = self
            .sessions
            .iter()
            .filter_map(|(&addr, p)| p.hello.map(|(_, _, b)| (addr, b)))
            .collect();
        for (peer_addr, req_msg) in self.swarm_updater.poll_swarm_requests(&connected) {
            let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, peer_addr, &req_msg);
        }

        if self.awaiting_initial_sync || self.wan_sync.peer.is_some() {
            return Ok(None);
        }
        let peer_hellos: Vec<(u16, u16, u64)> =
            self.sessions.values().filter_map(|p| p.hello).collect();
        if let Some((staged_path, manifest)) =
            self.swarm_updater
                .ready_to_apply(self.active_epoch.0, &self.rules, &peer_hellos)
        {
            eprintln!(
                "[self-update] Applying verified release {} (build {}) via P2P swarm...",
                manifest.version, manifest.build_number
            );
            self.ledger.flush_wal()?;
            let snap = EpochStateSnapshot::capture(
                self.active_epoch,
                self.active_epoch_seed,
                &self.endurance_pool,
                self.unsettled_fee_bits,
                &self.committee,
                &self.validator_bundles,
            );
            let _ = save_epoch_state(&self.cfg.data_dir, &snap);
            let new_exe = crate::self_update::stage_atomic_binary_swap(
                self.cfg.network,
                &self.cfg.data_dir,
                &staged_path,
                &manifest,
            )?;
            return Ok(Some(new_exe));
        }
        Ok(None)
    }

    fn on_post_epoch_sealed(&mut self, sealed_epoch: EpochId) {
        let sig_pairs: Vec<(u64, u32)> = self
            .last_seal_shares
            .iter()
            .map(|(s, _, _)| (s.verified_weight, s.signal_bits))
            .collect();
        self.rules
            .record_epoch_share_signals(sealed_epoch, &sig_pairs);
        self.swarm_updater.on_epoch_sealed();
    }

    /// Settles cancellable sends and matured Safety Vault withdrawals whose windows have passed.
    /// Not while catching up: a cancel this node missed while it was away arrives with the sync.
    fn settle_cancellable_sends(&mut self) -> io::Result<()> {
        if self.standby_locked || self.awaiting_initial_sync || self.wan_sync.peer.is_some() {
            return Ok(());
        }
        let now_secs = crate::cancellable_sends::unix_now_secs();
        if !self.ledger.cancellable_sends.is_empty() {
            crate::cancellable_sends::settle_due_cancellable_sends(
                &mut self.ledger,
                self.rules.rules_at(self.active_epoch),
                now_secs,
            )?;
        }
        if !self.ledger.vaults.is_empty() {
            crate::vault_and_legacy::settle_matured_vault_withdrawals(
                &mut self.ledger,
                now_secs.saturating_mul(1_000),
            )?;
        }
        Ok(())
    }

    /// Re-send unacknowledged state gossip, and dial discovered peers.
    fn dial_peers(&mut self) -> io::Result<()> {
        // 0. Send again any state gossip a peer hasn't acknowledged.
        for (peer, msg) in self.gossip_outbox.due(self.last_maintenance) {
            let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, peer, &msg);
        }

        // 1. Dial discovered DHT peers not yet connected (expiring unanswered handshakes after 1.5s):
        self.pending_handshakes
            .retain(|_, (_, t)| t.elapsed() < Duration::from_millis(1_500));
        let targets: Vec<SocketAddr> = self.known_targets.iter().copied().collect();
        for target_addr in targets {
            if target_addr != self.actual_bind
                && !self.sessions.contains_key(&target_addr)
                && !self.pending_handshakes.contains_key(&target_addr)
                && !self.hello_backoff.contains_key(&target_addr)
            {
                let _ = initiate_handshake(
                    &mut self.endpoint,
                    &self.identity,
                    target_addr,
                    &mut self.pending_handshakes,
                    &mut self.handshake_counter,
                );
            }
        }

        Ok(())
    }

    /// Keep catch-up sync moving: re-ask for late pages, and give up on stalled peers.
    fn drive_sync(&mut self) -> io::Result<()> {
        // 2. Retry in-flight `<1,200B` WAN sync cursor, and quarantine stalled/outdated sync peers:
        if let (Some(stalled_peer), Some(last_prog)) =
            (self.wan_sync.peer, self.wan_sync.last_progress_at)
            && last_prog.elapsed() >= Duration::from_millis(2_000)
        {
            // Try the next peer; initial sync only gives up (below) once no untried peer is left.
            self.failed_sync_peers.insert(stalled_peer, Instant::now());
            self.wan_sync = InFlightWanSync::default();
        }
        if self.awaiting_initial_sync {
            if self.wan_sync.peer.is_none()
                && let Some(&first_peer) = self.sessions.iter().find_map(|(addr, p)| {
                    (p.hello.is_some()
                        && !self
                            .failed_sync_peers
                            .get(addr)
                            .is_some_and(|t| t.elapsed() < Duration::from_secs(120)))
                    .then_some(addr)
                })
            {
                self.wan_sync.begin(first_peer);
                let _ = send_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    first_peer,
                    &P2pMessage::SyncChunkRequest {
                        snapshot_id: 0,
                        page: 0,
                    },
                );
            } else if self.boot_instant.elapsed() >= Duration::from_millis(1_500)
                && self.wan_sync.peer.is_none()
            {
                self.awaiting_initial_sync = false;
            }
        }
        if let Some(sync_peer) = self.wan_sync.peer {
            for request in self.wan_sync.requests_due(Instant::now()) {
                let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, sync_peer, &request);
            }
        }

        Ok(())
    }

    /// Mine this epoch's shares and seal the epoch when it is due.
    fn mine_and_seal(&mut self) -> io::Result<()> {
        // 3. Continuous multi-epoch PoNC mining & canonical `EpochSeal` coordination:
        if self.standby_locked
            && let Some(rx) = &self.btc_proof_rx
            && let Ok(proof) = rx.try_recv()
        {
            let now_unix = current_unix_secs();
            let min_z = self.rules.rules_at(EpochId(0)).min_btc_genesis_zero_bits;
            if let Ok(b) =
                VerifiableGenesisBeacon::from_verified_bitcoin_proof(now_unix, &proof, min_z)
            {
                let proof_160 = proof.to_bytes();
                self.unlock_with_beacon_and_proof(b, Some(proof_160));
                broadcast_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    None,
                    &P2pMessage::AnnounceGenesisProof {
                        parent_header: proof.parent_header,
                        child_header: proof.child_header,
                    },
                );
            }
        }
        // Auto-check CLI/persisted beacon if Mainnet Genesis timestamp (`2027-01-01T00:00:00Z`) just arrived!
        if self.standby_locked
            && let Some((ref btc_hex, ref headline)) = self.persisted_or_cli_beacon.clone()
            && is_valid_64_hex(btc_hex)
        {
            let now_unix = current_unix_secs();
            if let GenesisStandbyStatus::ReadyToLaunch(b) =
                VerifiableGenesisBeacon::evaluate_genesis_standby(
                    now_unix,
                    Some(btc_hex),
                    Some(headline),
                )
            {
                self.unlock_with_beacon_and_proof(b.clone(), None);
                broadcast_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    None,
                    &P2pMessage::AnnounceGenesisBeacon {
                        btc_block_hash_hex: b.external_randomness_hex,
                        public_headline: b.public_headline,
                        timestamp_unix: b.launch_timestamp_unix,
                    },
                );
            }
        }

        let prev_tracked_epoch = lock_or_recover(&self.bg_gpu_zk_pool.state).epoch;
        if prev_tracked_epoch != self.active_epoch {
            self.epoch_start_tx_count = self.ledger.finalized_txs.len();
        }
        let epoch_tx_delta = self
            .ledger
            .finalized_txs
            .len()
            .saturating_sub(self.epoch_start_tx_count) as u32;
        let mining_active =
            !self.standby_locked && !self.awaiting_initial_sync && self.wan_sync.peer.is_none();
        let active_rules = self.rules.rules_at(self.active_epoch);
        let base_q8 = derive_epoch_difficulty_q8(active_rules, &self.last_seal_shares);
        let active_min_q8 = if active_rules.dynamic_ponc_difficulty
            && voting_author_count(&self.share_dag, &self.share_meta) < self.cfg.min_quorum_peers
        {
            let interval_ms = self.cfg.epoch_interval.as_millis().max(1) as u64;
            let elapsed_ms = self.epoch_started_at.elapsed().as_millis() as u64;
            let silent_extra = (elapsed_ms / interval_ms).saturating_sub(1);
            let emergency_floor = EMERGENCY_MIN_DIFFICULTY_Q8.min(
                active_rules
                    .min_cpu_zero_bits
                    .saturating_mul(DIFFICULTY_Q8_ONE_BIT),
            );
            let decay = (silent_extra.min(256) as u32).saturating_mul(DIFFICULTY_Q8_ONE_BIT);
            base_q8.saturating_sub(decay).max(emergency_floor)
        } else {
            base_q8
        };
        if self.share_dag.min_difficulty_q8 != active_min_q8 {
            self.share_dag.set_min_difficulty_q8(active_min_q8);
        }
        self.bg_ponc_pool.sync_epoch(
            self.active_epoch,
            self.active_epoch_seed,
            own_share_reward(active_rules, &self.local_reward_pk),
            self.rules.active_signal_bits_at(self.active_epoch),
            active_min_q8,
            active_rules,
            mining_active,
        );
        self.bg_gpu_zk_pool.sync_state(
            self.active_epoch,
            self.active_epoch_seed,
            own_share_reward(active_rules, &self.local_reward_pk),
            self.ledger.state_merkle_root(),
            epoch_tx_delta,
            mining_active,
        );

        if mining_active {
            if !self.has_mined_current_epoch && !self.share_meta.contains_key(&self.local_address) {
                if self.main_loop_mine_epoch != self.active_epoch {
                    self.main_loop_mine_epoch = self.active_epoch;
                    self.main_loop_mine_nonce =
                        self.active_epoch.0.wrapping_mul(131).wrapping_add(1);
                }
                let r = self.rules.rules_at(self.active_epoch);
                let sig_bits = self.rules.active_signal_bits_at(self.active_epoch);
                let (maybe_own_share, next_nonce) = ComputeShare::try_mine_cpu_share_budget(
                    self.active_epoch,
                    &self.active_epoch_seed,
                    self.local_address,
                    own_share_reward(r, &self.local_reward_pk),
                    Vec::new(),
                    self.main_loop_mine_nonce,
                    32,
                    sig_bits,
                    active_min_q8,
                    &r.ponc_vm,
                );
                self.main_loop_mine_nonce = next_nonce;
                if let Some(own_share) = maybe_own_share
                    && self.share_dag.upsert_best_cpu_share(own_share.clone()) == Ok(true)
                {
                    self.share_meta.insert(
                        self.local_address,
                        (self.local_val_pk, self.local_reward_pk),
                    );
                    self.has_mined_current_epoch = true;
                    PONC_LOCAL_EPOCH_WEIGHT.store(
                        self.share_dag.worker_weight(&self.local_address),
                        Ordering::Relaxed,
                    );
                    broadcast_encrypted(
                        &mut self.endpoint,
                        &mut self.sessions,
                        None,
                        &P2pMessage::GossipShare {
                            share: own_share,
                            author_pubkey: self.local_val_pk,
                            reward_pubkey: self.local_reward_pk,
                        },
                    );
                }
            }

            // Drain stronger PoNC shares discovered by background multi-core CPU worker threads:
            while let Ok(upgraded_share) = self.bg_ponc_pool.rx.try_recv() {
                if upgraded_share.epoch == self.active_epoch
                    && self.share_dag.upsert_best_cpu_share(upgraded_share.clone()) == Ok(true)
                {
                    self.share_meta.insert(
                        self.local_address,
                        (self.local_val_pk, self.local_reward_pk),
                    );
                    self.has_mined_current_epoch = true;
                    PONC_LOCAL_EPOCH_WEIGHT.store(
                        self.share_dag.worker_weight(&self.local_address),
                        Ordering::Relaxed,
                    );
                    broadcast_encrypted(
                        &mut self.endpoint,
                        &mut self.sessions,
                        None,
                        &P2pMessage::GossipShare {
                            share: upgraded_share,
                            author_pubkey: self.local_val_pk,
                            reward_pubkey: self.local_reward_pk,
                        },
                    );
                }
            }

            // Drain Tier-2 GPU `RecursiveZkState` shares produced when real epoch transactions flow:
            while let Ok(zk_share) = self.bg_gpu_zk_pool.rx.try_recv() {
                if zk_share.epoch == self.active_epoch
                    && self.share_dag.upsert_best_zk_share(zk_share.clone()) == Ok(true)
                {
                    self.share_meta.insert(
                        self.local_address,
                        (self.local_val_pk, self.local_reward_pk),
                    );
                    self.has_mined_current_epoch = true;
                    PONC_LOCAL_EPOCH_WEIGHT.store(
                        self.share_dag.worker_weight(&self.local_address),
                        Ordering::Relaxed,
                    );
                    broadcast_encrypted(
                        &mut self.endpoint,
                        &mut self.sessions,
                        None,
                        &P2pMessage::GossipShare {
                            share: zk_share,
                            author_pubkey: self.local_val_pk,
                            reward_pubkey: self.local_reward_pk,
                        },
                    );
                }
            }

            let ready_to_seal = self.active_epoch == EpochId(0)
                || self.committee.is_none()
                || self.epoch_started_at.elapsed() >= self.cfg.epoch_interval;
            let req_peers = effective_min_quorum_peers(
                self.cfg.min_quorum_peers,
                self.epoch_started_at.elapsed(),
                self.cfg.epoch_interval,
            );

            if ready_to_seal
                && voting_author_count(&self.share_dag, &self.share_meta) >= req_peers
                && is_epoch_seal_coordinator(
                    self.local_address,
                    self.active_epoch,
                    &self.committee,
                    &self.share_dag,
                    &self.share_meta,
                    self.epoch_started_at,
                    self.cfg.epoch_interval,
                )
            {
                let sealed_shares = collect_ordered_shares(&self.share_dag, &self.share_meta);
                let sealing_epoch = self.active_epoch;
                let settled_fees = Amount::from_bits(self.unsettled_fee_bits.max(0) as u64);
                apply_epoch_seal(
                    self.cfg.network,
                    &self.rules,
                    sealing_epoch,
                    settled_fees,
                    &sealed_shares,
                    &mut self.active_epoch,
                    &mut self.active_epoch_seed,
                    &mut self.share_dag,
                    &mut self.share_meta,
                    &mut self.unsettled_fee_bits,
                    &mut self.endurance_pool,
                    &mut self.ledger,
                    &mut self.stealth_announcements,
                    Some(&self.cfg.data_dir),
                    &mut self.committee,
                    &mut self.cumulative_ponc_work,
                    &mut self.last_seal_shares,
                    &mut self.epoch_started_at,
                    &mut self.has_mined_current_epoch,
                )?;
                self.on_post_epoch_sealed(sealing_epoch);
                broadcast_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    None,
                    &P2pMessage::EpochSeal {
                        epoch: sealing_epoch,
                        settled_fees,
                        shares: sealed_shares,
                    },
                );
            }
        }

        Ok(())
    }

    /// Exchange LAN/DHT peers and re-gossip this epoch's shares every second.
    fn gossip_peers(&mut self) -> io::Result<()> {
        if self.last_peer_gossip.elapsed() >= Duration::from_millis(1_000) {
            if let Some(ref lan) = self.lan_beacon {
                let _ = lan.send_beacon();
                for desc in lan.poll_discovered_peers() {
                    if desc.address != self.local_address
                        && desc.socket_addr != self.actual_bind
                        && self.known_targets.len() < MAX_KNOWN_TARGETS
                    {
                        self.known_targets.insert(desc.socket_addr);
                    }
                }
            }
            if !self.sessions.is_empty() {
                self.last_peer_gossip = Instant::now();
                broadcast_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    None,
                    &P2pMessage::DiscoverPing {
                        target: self.local_address,
                    },
                );
                if let Some(proof_160) = self.genesis_proof
                    && let Some(p) = BitcoinGenesisProof::from_bytes(&proof_160)
                {
                    broadcast_encrypted(
                        &mut self.endpoint,
                        &mut self.sessions,
                        None,
                        &P2pMessage::AnnounceGenesisProof {
                            parent_header: p.parent_header,
                            child_header: p.child_header,
                        },
                    );
                } else if let Some(ref b) = self.unlocked_beacon {
                    broadcast_encrypted(
                        &mut self.endpoint,
                        &mut self.sessions,
                        None,
                        &P2pMessage::AnnounceGenesisBeacon {
                            btc_block_hash_hex: b.external_randomness_hex.clone(),
                            public_headline: b.public_headline.clone(),
                            timestamp_unix: b.launch_timestamp_unix,
                        },
                    );
                }
                for sh in self.share_dag.shares() {
                    if let Some(&(val_pk, rew_pk)) = self.share_meta.get(&sh.author) {
                        broadcast_encrypted(
                            &mut self.endpoint,
                            &mut self.sessions,
                            None,
                            &P2pMessage::GossipShare {
                                share: sh.clone(),
                                author_pubkey: val_pk,
                                reward_pubkey: rew_pk,
                            },
                        );
                    }
                }
            } else {
                self.last_peer_gossip = Instant::now();
            }
        }

        Ok(())
    }

    /// Reconcile finalised commits with peers, and retry votes that are overdue.
    fn reconcile_and_retry(&mut self) -> io::Result<()> {
        // 5. Anti-entropy commit reconciliation every 350ms + WAN-safe 450ms vote retries:
        if self.last_anti_entropy.elapsed() >= Duration::from_millis(350) {
            self.last_anti_entropy = Instant::now();
            let summary = self.commit_tracker.recent_summary(24);
            if !summary.is_empty() {
                broadcast_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    None,
                    &P2pMessage::CommitSummary {
                        recent_tx_ids: summary,
                    },
                );
            }
            let deferred_senders: BTreeSet<Address> = self
                .commit_tracker
                .deferred
                .keys()
                .map(|&(s, _)| s)
                .collect();
            for sender in deferred_senders {
                let from_nonce = self
                    .ledger
                    .pockets
                    .get(&sender)
                    .map_or(0, |sp| sp.state.nonce);
                broadcast_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    None,
                    &P2pMessage::RequestSenderCommits { sender, from_nonce },
                );
            }
        }

        for (&req_id, pending) in &mut self.pending_votes {
            if pending.last_retry.elapsed() >= Duration::from_millis(450) {
                pending.last_retry = Instant::now();
                let missing_peers: Vec<SocketAddr> = self
                    .sessions
                    .iter()
                    .filter(|(_, p)| !pending.votes.iter().any(|(v, _)| v.validator == p.address))
                    .map(|(&addr, _)| addr)
                    .collect();
                if let TransactionKind::FastTransfer { from, nonce, .. } = &pending.tx.kind {
                    if *nonce == 0 {
                        if let Some(&(pk, init_bal, dlim)) =
                            self.commit_tracker.initial_grants.get(from)
                        {
                            for &peer_addr in &missing_peers {
                                let _ = send_encrypted(
                                    &mut self.endpoint,
                                    &mut self.sessions,
                                    peer_addr,
                                    &P2pMessage::GossipPocketUpsert {
                                        address: *from,
                                        public_key: pk,
                                        balance: init_bal,
                                        daily_limit: dlim,
                                    },
                                );
                            }
                        }
                    } else if let Some(&prev_id) = self
                        .commit_tracker
                        .by_sender_nonce
                        .get(&(*from, *nonce - 1))
                        && let Some(prev) = self.commit_tracker.by_id.get(&prev_id)
                    {
                        let msg = prev.to_message();
                        for &peer_addr in &missing_peers {
                            let _ = send_encrypted(
                                &mut self.endpoint,
                                &mut self.sessions,
                                peer_addr,
                                &msg,
                            );
                        }
                    }
                }
                for peer_addr in missing_peers {
                    let _ = send_encrypted(
                        &mut self.endpoint,
                        &mut self.sessions,
                        peer_addr,
                        &P2pMessage::QuorumVoteRequest {
                            request_id: req_id,
                            tx: pending.tx.clone(),
                            value_commitment: pending.value_commitment,
                            bulletproof_672: pending.bulletproof_672.clone(),
                        },
                    );
                }
            }
        }

        // Forget peers that went away, so the peer counts mean "online now" and "seen today".
        if self.last_peer_sweep.elapsed() > Duration::from_secs(30) {
            self.last_peer_sweep = Instant::now();
            self.sessions
                .retain(|_, p| p.last_heard.elapsed() < PEER_SESSION_IDLE_DROP);
            self.hello_backoff
                .retain(|_, t| t.elapsed() < HELLO_BACKOFF);
            let worth_saving = self.peers_worth_saving();
            if !worth_saving.is_empty() && worth_saving != self.saved_peers {
                save_peers(&self.cfg.data_dir, &worth_saving);
                self.saved_peers = worth_saving;
            }
            self.peers_seen
                .retain(|_, t| t.elapsed() < PEER_SEEN_WINDOW);
        }
        // A peer that hasn't said `Hello` in time is on another release or run: drop it, and
        // don't dial it again for a while.
        // Still waiting for a peer's `Hello`: send ours again, in case it was lost.
        let waiting: Vec<SocketAddr> = self
            .sessions
            .iter()
            .filter(|(_, p)| p.hello.is_none() && p.hello_sent_at.elapsed() > HELLO_RESEND)
            .map(|(a, _)| *a)
            .collect();
        for addr in waiting {
            if let Some(p) = self.sessions.get_mut(&addr) {
                p.hello_sent = false;
            }
            self.send_hello(addr);
        }
        let silent: Vec<SocketAddr> = self
            .sessions
            .iter()
            .filter(|(_, p)| p.hello.is_none() && p.since.elapsed() > HELLO_DEADLINE)
            .map(|(a, _)| *a)
            .collect();
        for addr in silent {
            self.sessions.remove(&addr);
            self.hello_backoff.insert(addr, Instant::now());
        }

        let expired: Vec<u64> = self
            .pending_votes
            .iter()
            .filter(|(_, p)| p.started_at.elapsed() > Duration::from_millis(6_000))
            .map(|(&id, _)| id)
            .collect();
        for id in expired {
            if let Some(p) = self.pending_votes.remove(&id) {
                if !self.ledger.finalized_txs.contains(&p.tx.id)
                    && let TransactionKind::FastTransfer { from, nonce, .. } = &p.tx.kind
                    && self.non_equivocation_locks.get(&(*from, *nonce)) == Some(&p.tx.id)
                {
                    self.non_equivocation_locks.remove(&(*from, *nonce));
                }
                let resp = NodeRpcResponse::FastPayReceipt {
                    accepted: false,
                    tx_id: p.tx.id,
                    finality_latency_ms: 0,
                    fee_worker: Amount::ZERO,
                    fee_burned: Amount::ZERO,
                    new_state_root: self.ledger.state_merkle_root(),
                    message: "timed out awaiting distributed P2P quorum".to_owned(),
                };
                let _ = send_rpc_reply(&mut self.endpoint, p.client_addr, &resp);
            }
        }
        Ok(())
    }

    /// Attach known key bundles to the committee, keep recent committees, and sign queued votes.
    fn sign_votes(&mut self) -> io::Result<()> {
        // Give the committee every member key bundle we know, so their votes can be checked.
        if let Some(c) = &mut self.committee {
            for addr in c.members_missing_key_bundles() {
                if let Some(bundle) = self.validator_bundles.get(&addr) {
                    c.attach_key_bundle(bundle);
                }
            }
        }
        // Keep recent committees so certificates from just before an epoch rotation still verify.
        if let Some(c) = &self.committee
            && self.committee_history.back().map(|h| h.epoch) != Some(c.epoch)
        {
            self.committee_history.push_back(c.clone());
            while self.committee_history.len() > COMMITTEE_HISTORY {
                self.committee_history.pop_front();
            }
        }

        // Adaptive batched voting (D6): sign queued votes as soon as nothing else is waiting, so
        // an idle validator signs a batch of one at once. While requests keep arriving, let them
        // join the batch for up to VOTE_BATCH_WINDOW, so one signature covers many transactions.
        if !self.vote_queue.is_empty()
            && (self.vote_queue.len() >= MAX_VOTE_BATCH
                || self
                    .vote_queue_since
                    .is_some_and(|t| t.elapsed() >= VOTE_BATCH_WINDOW)
                || !self.endpoint.has_pending_datagram())
        {
            self.vote_queue_since = None;
            if let Some(comm) = &self.committee {
                let signed = sign_vote_queue(
                    &mut self.vote_queue,
                    comm,
                    self.identity.validator_keypair_mut(),
                    self.cfg.network.chain_id(),
                );
                for sv in signed {
                    match sv.reply_to {
                        Some(peer) => {
                            let reply = P2pMessage::QuorumVoteReply {
                                request_id: sv.request_id,
                                tx_id: sv.tx_id,
                                validator: self.local_address,
                                epoch: sv.epoch,
                                proof: sv.proof,
                                vote_signature: sv.signature,
                            };
                            let _ = send_encrypted(
                                &mut self.endpoint,
                                &mut self.sessions,
                                peer,
                                &reply,
                            );
                        }
                        None => record_vote(
                            sv.request_id,
                            sv.tx_id,
                            BatchVote {
                                validator: self.local_address,
                                proof: sv.proof,
                                signature: sv.signature,
                            },
                            sv.epoch,
                            self.cfg.network.chain_id(),
                            &self.committee,
                            &mut self.pending_votes,
                            &mut self.vote_cache,
                            &mut self.commit_tracker,
                            &mut self.ledger,
                            &mut self.non_equivocation_locks,
                            &mut self.unsettled_fee_bits,
                            &mut self.endpoint,
                            &mut self.sessions,
                        )?,
                    }
                }
            } else {
                self.vote_queue.clear();
            }
        }

        Ok(())
    }

    /// A handshake packet: start, answer or complete an encrypted session.
    fn on_handshake(&mut self, src: SocketAddr, frame: WireFrame) -> io::Result<Flow> {
        {
            let Some(hs) = P2pHandshakePacket::decode(&frame.payload) else {
                if HolePunchPlan::verify_probe_payload(&frame.payload, &self.local_address, None)
                    .is_some()
                    && self.known_targets.len() < MAX_KNOWN_TARGETS
                {
                    self.known_targets.insert(src);
                }
                return Ok(Flow::Continue);
            };
            match hs {
                P2pHandshakePacket::HolePunchProbe { .. } => {
                    if self.known_targets.len() < MAX_KNOWN_TARGETS {
                        self.known_targets.insert(src);
                    }
                }
                P2pHandshakePacket::Init(init_msg) => {
                    self.handshake_counter = self.handshake_counter.wrapping_add(1);
                    let ent = domain_hash(
                        "XCR.MESH.HS_RESP.V1",
                        &[
                            &self.handshake_counter.to_le_bytes(),
                            &xcr_crypto::os_random_32(),
                        ],
                    )
                    .0;
                    let Some((cipher, resp_msg, remote_val_pk, remote_x25519)) =
                        accept_handshake(&self.identity, &init_msg, &ent)
                    else {
                        return Ok(Flow::Continue); // invalid ML-KEM encapsulation key
                    };
                    let remote_addr = remote_val_pk.to_address();
                    if remote_addr != self.local_address {
                        if self.pending_handshakes.contains_key(&src) {
                            if self.local_address < remote_addr {
                                return Ok(Flow::Continue);
                            }
                            self.pending_handshakes.remove(&src);
                        }
                        // Into the routing table and the dial list only once it says `Hello`
                        // ([`Self::on_hello`]).
                        self.sessions.insert(
                            src,
                            EstablishedPeer {
                                address: remote_addr,
                                static_x25519: remote_x25519,
                                cipher,
                                last_heard: Instant::now(),
                                hello: None,
                                hello_sent: false,
                                hello_sent_at: Instant::now(),
                                since: Instant::now(),
                            },
                        );
                        self.endpoint.mark_peer_authenticated(src);
                        self.peers_seen.insert(remote_addr, Instant::now());
                        // New session: we owe this peer our validator bundle again.
                        self.bundle_sent_to.remove(&src);
                        let reply_payload = P2pHandshakePacket::Resp(resp_msg).encode();
                        let _ = self.endpoint.send_1rtt_raw(
                            src,
                            ChannelTag::P2pHandshake,
                            &reply_payload,
                        );
                    }
                }
                P2pHandshakePacket::Resp(resp_msg) => {
                    if let Some((init_state, _)) = self.pending_handshakes.remove(&src)
                        && let Some((cipher, remote_val_pk, remote_x25519)) =
                            init_state.complete(&self.identity, &resp_msg)
                    {
                        let remote_addr = remote_val_pk.to_address();
                        self.sessions.insert(
                            src,
                            EstablishedPeer {
                                address: remote_addr,
                                static_x25519: remote_x25519,
                                cipher,
                                last_heard: Instant::now(),
                                hello: None,
                                hello_sent: false,
                                hello_sent_at: Instant::now(),
                                since: Instant::now(),
                            },
                        );
                        self.endpoint.mark_peer_authenticated(src);
                        self.peers_seen.insert(remote_addr, Instant::now());
                        // Announce our network, run and protocol version first: the responder
                        // takes nothing else from us until it has, and answers with its own.
                        self.send_hello(src);
                        let _ = send_encrypted(
                            &mut self.endpoint,
                            &mut self.sessions,
                            src,
                            &P2pMessage::DiscoverPing {
                                target: self.local_address,
                            },
                        );
                        // Share our hybrid validator bundle; the responder answers with its own.
                        let _ = send_encrypted(
                            &mut self.endpoint,
                            &mut self.sessions,
                            src,
                            &P2pMessage::ValidatorKeyBundle {
                                bundle: self.identity.validator_key_bundle().clone(),
                            },
                        );
                        self.bundle_sent_to.insert(src);
                        // Catch-up sync starts once this peer has said `Hello` (`on_hello`).
                    }
                }
            }
        }
        Ok(Flow::Continue)
    }

    /// Sends our `Hello` on the session with `src`, once per session.
    fn send_hello(&mut self, src: SocketAddr) {
        let Some(peer) = self.sessions.get_mut(&src) else {
            return;
        };
        if std::mem::replace(&mut peer.hello_sent, true) {
            return;
        }
        peer.hello_sent_at = Instant::now();
        let hello = P2pMessage::Hello {
            chain_id_hash: hello_chain_id_hash(self.cfg.network.chain_id(), self.cfg.network.run()),
            protocol_version: self.rules.rules_at(self.active_epoch).version,
            max_known_version: self.rules.max_known_version(),
            build_number: xcr_types::BUILD_NUMBER,
            feature_bits: 0,
        };
        let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, src, &hello);
        if let Some(manifest_text) = self.swarm_updater.latest_manifest_text() {
            let _ = send_encrypted(
                &mut self.endpoint,
                &mut self.sessions,
                src,
                &P2pMessage::AnnounceNodeRelease { manifest_text },
            );
        }
    }

    /// A peer's protocol version: refuse another network, record it, and answer with ours.
    fn on_hello(&mut self, src: SocketAddr, msg: P2pMessage) -> io::Result<Flow> {
        let P2pMessage::Hello {
            chain_id_hash,
            protocol_version,
            max_known_version,
            build_number,
            ..
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        if chain_id_hash != hello_chain_id_hash(self.cfg.network.chain_id(), self.cfg.network.run())
        {
            eprintln!(
                "[upgrade] {src} is on a different network (chain id mismatch); disconnecting"
            );
            self.sessions.remove(&src);
            self.known_targets.remove(&src);
            return Ok(Flow::Continue);
        }
        let Some(peer) = self.sessions.get_mut(&src) else {
            return Ok(Flow::Continue);
        };
        let first = peer.hello.is_none();
        peer.hello = Some((protocol_version, max_known_version, build_number));
        if first {
            // Ours may have been lost on the way: answer its first `Hello` with ours again.
            peer.hello_sent = false;
        }
        // Same network and run: now it may be found, dialled again and synced from.
        let descriptor = PeerDescriptor {
            address: peer.address,
            static_x25519: peer.static_x25519,
            socket_addr: src,
        };
        self.dht.upsert_peer(descriptor);
        self.known_targets.insert(src);
        self.hello_backoff.remove(&src);
        self.send_hello(src);
        if self.awaiting_initial_sync && self.wan_sync.peer.is_none() {
            self.wan_sync.begin(src);
            let _ = send_encrypted(
                &mut self.endpoint,
                &mut self.sessions,
                src,
                &P2pMessage::SyncChunkRequest {
                    snapshot_id: 0,
                    page: 0,
                },
            );
        }
        Ok(Flow::Continue)
    }

    /// Warns the operator, at most every 10 minutes, when a third or more of the peers that
    /// announced a version know a newer protocol than this release: an upgrade is scheduled
    /// that this node will not follow.
    fn check_peer_versions(&mut self) {
        if self
            .last_upgrade_warning
            .is_some_and(|t| t.elapsed() < Duration::from_secs(600))
        {
            return;
        }
        let ours = self.rules.max_known_version();
        let announced: Vec<(u16, u16, u64)> =
            self.sessions.values().filter_map(|p| p.hello).collect();
        let newer: Vec<&(u16, u16, u64)> =
            announced.iter().filter(|(_, max, _)| *max > ours).collect();
        if newer.is_empty() || newer.len() * 3 < announced.len() {
            return;
        }
        let highest = newer.iter().map(|(_, max, _)| *max).max().unwrap_or(ours);
        let newest_build = newer.iter().map(|(_, _, b)| *b).max().unwrap_or(0);
        eprintln!(
            "[upgrade] UPGRADE REQUIRED: {} of {} peers run protocol version {highest} (build {newest_build}); this node knows up to version {ours} (build {}). Update before the upgrade activates or this node will stop following the network. See docs/UPGRADES.md.",
            newer.len(),
            announced.len(),
            xcr_types::BUILD_NUMBER,
        );
        self.last_upgrade_warning = Some(Instant::now());
    }

    /// An encrypted packet from a peer: decrypt it and handle the message inside.
    fn on_mesh_frame(&mut self, src: SocketAddr, frame: WireFrame) -> io::Result<Flow> {
        {
            let Some(plaintext) = self.sessions.get_mut(&src).and_then(|peer| {
                let plain = peer.cipher.open(&frame.payload)?;
                peer.last_heard = Instant::now();
                self.peers_seen.insert(peer.address, peer.last_heard);
                Some(plain)
            }) else {
                if frame.payload.len() >= 24
                    && !self.pending_handshakes.contains_key(&src)
                    && self.pending_handshakes.len() < 64
                {
                    self.sessions.remove(&src);
                    let _ = initiate_handshake(
                        &mut self.endpoint,
                        &self.identity,
                        src,
                        &mut self.pending_handshakes,
                        &mut self.handshake_counter,
                    );
                }
                return Ok(Flow::Continue);
            };
            let Some(msg) = P2pMessage::decode(&plaintext) else {
                return Ok(Flow::Continue);
            };
            // Nothing but `Hello` counts from a peer until it has said which network and run it's
            // on: a node still on an earlier run of the practice network shares the handshake, not
            // the chain. Its reliable gossip isn't acknowledged either, so it is sent again later.
            if !matches!(msg, P2pMessage::Hello { .. })
                && !self.sessions.get(&src).is_some_and(|p| p.hello.is_some())
            {
                return Ok(Flow::Continue);
            }
            let msg = match msg {
                P2pMessage::ReliableGossip { id, payload } => {
                    let _ = send_encrypted(
                        &mut self.endpoint,
                        &mut self.sessions,
                        src,
                        &P2pMessage::GossipAck { id },
                    );
                    if !self.gossip_outbox.first_delivery(src, id) {
                        return Ok(Flow::Continue);
                    }
                    match P2pMessage::decode(&payload) {
                        Some(P2pMessage::ReliableGossip { .. } | P2pMessage::GossipAck { .. })
                        | None => return Ok(Flow::Continue),
                        Some(inner) => inner,
                    }
                }
                P2pMessage::GossipAck { id } => {
                    self.gossip_outbox.acked(src, id);
                    return Ok(Flow::Continue);
                }
                other => other,
            };

            match msg {
                // Unwrapped above.
                P2pMessage::ReliableGossip { .. } | P2pMessage::GossipAck { .. } => {}
                msg @ P2pMessage::Hello { .. } => return self.on_hello(src, msg),
                P2pMessage::DiscoverPing { target } => {
                    let closest = self.dht.closest_peers(&target, 16);
                    let pong = P2pMessage::DiscoverPong {
                        observed_caller_addr: src,
                        closest_peers: closest,
                    };
                    let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, src, &pong);
                }
                msg @ P2pMessage::DiscoverPong { .. } => return self.on_discover_pong(src, msg),
                msg @ P2pMessage::RequestHolePunch { .. } => {
                    return self.on_request_hole_punch(src, msg);
                }
                msg @ P2pMessage::HolePunchRendezvous { .. } => {
                    return self.on_hole_punch_rendezvous(src, msg);
                }
                msg @ P2pMessage::GossipShare { .. } => return self.on_gossip_share(src, msg),
                msg @ P2pMessage::EpochSeal { .. } => return self.on_epoch_seal(src, msg),
                msg @ P2pMessage::GossipPocketUpsert { .. } => {
                    return self.on_gossip_pocket_upsert(src, msg);
                }
                msg @ P2pMessage::QuorumVoteRequest { .. } => {
                    return self.on_quorum_vote_request(src, msg);
                }
                msg @ P2pMessage::QuorumVoteReply { .. } => {
                    return self.on_quorum_vote_reply(src, msg);
                }
                msg @ P2pMessage::GossipStealthAddress { .. } => {
                    return self.on_gossip_stealth_address(src, msg);
                }
                P2pMessage::RequestStealthAddress { id } => {
                    if let Some(meta_bytes) = self.stealth_directory.get(&id) {
                        let _ = send_encrypted(
                            &mut self.endpoint,
                            &mut self.sessions,
                            src,
                            &P2pMessage::GossipStealthAddress {
                                meta_bytes: meta_bytes.clone(),
                            },
                        );
                    }
                }
                msg @ P2pMessage::ValidatorKeyBundle { .. } => {
                    return self.on_validator_key_bundle(src, msg);
                }
                msg @ P2pMessage::FinalityCommit { .. } => {
                    return self.on_finality_commit(src, msg);
                }
                msg @ P2pMessage::SyncChunkRequest { .. } => {
                    return self.on_sync_chunk_request(src, msg);
                }
                msg @ P2pMessage::SyncChunkResponse { .. } => {
                    return self.on_sync_chunk_response(src, msg);
                }
                msg @ P2pMessage::CommitSummary { .. } => return self.on_commit_summary(src, msg),
                msg @ P2pMessage::RequestCommits { .. } => {
                    return self.on_request_commits(src, msg);
                }
                msg @ P2pMessage::RequestSenderCommits { .. } => {
                    return self.on_request_sender_commits(src, msg);
                }
                msg @ P2pMessage::AnnounceGenesisBeacon { .. } => {
                    return self.on_announce_genesis_beacon(src, msg);
                }
                msg @ P2pMessage::GossipStealthOutput { .. } => {
                    return self.on_gossip_stealth_output(src, msg);
                }
                msg @ P2pMessage::GossipStealthOutputV2 { .. } => {
                    return self.on_gossip_stealth_output_v2(src, msg);
                }
                msg @ P2pMessage::GossipStealthClaim { .. } => {
                    return self.on_gossip_stealth_claim(src, msg);
                }
                msg @ P2pMessage::GossipContractRpc { .. } => {
                    return self.on_gossip_contract_rpc(src, msg);
                }
                msg @ P2pMessage::AnnounceGenesisProof { .. } => {
                    return self.on_announce_genesis_proof(src, msg);
                }
                msg @ P2pMessage::CertifiedEpochSeal { .. } => {
                    return self.on_certified_epoch_seal(src, msg);
                }
                msg @ P2pMessage::ContractVoteRequest { .. } => {
                    return self.on_contract_vote_request(src, msg);
                }
                msg @ P2pMessage::CertifiedContractCommit { .. } => {
                    return self.on_certified_contract_commit(src, msg);
                }
                P2pMessage::AnnounceNodeRelease { manifest_text } => {
                    if let Ok(true) = self
                        .swarm_updater
                        .ingest_manifest(&manifest_text, self.active_epoch.0)
                    {
                        broadcast_reliable(
                            &mut self.endpoint,
                            &mut self.sessions,
                            &mut self.gossip_outbox,
                            Some(src),
                            &P2pMessage::AnnounceNodeRelease { manifest_text },
                        );
                    }
                    let connected: Vec<(SocketAddr, u64)> = self
                        .sessions
                        .iter()
                        .filter_map(|(&addr, p)| p.hello.map(|(_, _, b)| (addr, b)))
                        .collect();
                    for (peer_addr, req_msg) in self.swarm_updater.poll_swarm_requests(&connected) {
                        let _ = send_encrypted(
                            &mut self.endpoint,
                            &mut self.sessions,
                            peer_addr,
                            &req_msg,
                        );
                    }
                }
                P2pMessage::RequestReleaseChunk {
                    build_number,
                    target,
                    chunk_index,
                } => {
                    if let Some(reply) =
                        self.swarm_updater
                            .serve_chunk(build_number, &target, chunk_index)
                    {
                        let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, src, &reply);
                    }
                }
                P2pMessage::ReleaseChunkData {
                    build_number,
                    target,
                    chunk_index,
                    total_chunks,
                    chunk_bytes,
                    merkle_proof,
                } => {
                    let _ = self.swarm_updater.ingest_p2p_chunk(
                        build_number,
                        &target,
                        chunk_index,
                        total_chunks,
                        chunk_bytes,
                        merkle_proof,
                    );
                    let connected: Vec<(SocketAddr, u64)> = self
                        .sessions
                        .iter()
                        .filter_map(|(&addr, p)| p.hello.map(|(_, _, b)| (addr, b)))
                        .collect();
                    for (peer_addr, req_msg) in self.swarm_updater.poll_swarm_requests(&connected) {
                        let _ = send_encrypted(
                            &mut self.endpoint,
                            &mut self.sessions,
                            peer_addr,
                            &req_msg,
                        );
                    }
                }
            }
        }
        Ok(Flow::Continue)
    }

    fn on_discover_pong(&mut self, src: SocketAddr, msg: P2pMessage) -> io::Result<Flow> {
        let P2pMessage::DiscoverPong {
            observed_caller_addr,
            closest_peers,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        {
            let _ = self
                .nat_detector
                .record_observation(src, observed_caller_addr);
            for peer_desc in closest_peers {
                if peer_desc.address != self.local_address
                    && peer_desc.socket_addr != self.actual_bind
                {
                    // A suggestion to dial, not yet a peer: it enters the routing table (and is
                    // passed on to others) only once it says `Hello` itself.
                    if self.known_targets.len() < MAX_KNOWN_TARGETS {
                        self.known_targets.insert(peer_desc.socket_addr);
                    }
                }
            }
        }
        Ok(Flow::Continue)
    }

    fn on_request_hole_punch(&mut self, src: SocketAddr, msg: P2pMessage) -> io::Result<Flow> {
        let P2pMessage::RequestHolePunch { target_peer } = msg else {
            unreachable!("dispatched by message type")
        };
        {
            if let Some(target_desc) = self.dht.get_peer(&target_peer)
                && let Some(caller_session) = self.sessions.get(&src)
            {
                let caller_desc = PeerDescriptor {
                    address: caller_session.address,
                    static_x25519: caller_session.static_x25519,
                    socket_addr: src,
                };
                let target_sock = target_desc.socket_addr;
                let _ = send_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    src,
                    &P2pMessage::HolePunchRendezvous { peer: target_desc },
                );
                let _ = send_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    target_sock,
                    &P2pMessage::HolePunchRendezvous { peer: caller_desc },
                );
            }
        }
        Ok(Flow::Continue)
    }

    fn on_hole_punch_rendezvous(&mut self, _src: SocketAddr, msg: P2pMessage) -> io::Result<Flow> {
        let P2pMessage::HolePunchRendezvous { peer } = msg else {
            unreachable!("dispatched by message type")
        };
        {
            if peer.address != self.local_address && peer.socket_addr != self.actual_bind {
                self.dht.upsert_peer(peer);
                self.known_targets.insert(peer.socket_addr);
                let probe_payload = P2pHandshakePacket::HolePunchProbe {
                    sender: self.local_address,
                }
                .encode();
                let _ = self.endpoint.send_1rtt_raw(
                    peer.socket_addr,
                    ChannelTag::P2pHandshake,
                    &probe_payload,
                );
            }
        }
        Ok(Flow::Continue)
    }

    fn on_gossip_share(&mut self, src: SocketAddr, msg: P2pMessage) -> io::Result<Flow> {
        let P2pMessage::GossipShare {
            share,
            author_pubkey,
            reward_pubkey,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        {
            if self.standby_locked {
                return Ok(Flow::Continue);
            }
            if share.epoch > self.active_epoch
                && self.wan_sync.peer.is_none()
                && !self
                    .failed_sync_peers
                    .get(&src)
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(120))
                && share_pow_and_author_plausible(
                    &self.rules,
                    &share,
                    &author_pubkey,
                    &reward_pubkey,
                )
            {
                self.wan_sync.begin(src);
                let _ = send_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    src,
                    &P2pMessage::SyncChunkRequest {
                        snapshot_id: 0,
                        page: 0,
                    },
                );
                return Ok(Flow::Continue);
            }
            let tx_claim_plausible = match &share.work {
                WorkProof::RecursiveZkState {
                    verified_tx_count, ..
                } => (*verified_tx_count as usize) <= self.ledger.finalized_txs.len().max(1),
                _ => true,
            };
            if tx_claim_plausible
                && take_peer_share(
                    &self.rules,
                    self.active_epoch,
                    &mut self.share_dag,
                    &mut self.share_meta,
                    &share,
                    author_pubkey,
                    reward_pubkey,
                )
            {
                broadcast_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    Some(src),
                    &P2pMessage::GossipShare {
                        share,
                        author_pubkey,
                        reward_pubkey,
                    },
                );

                // For Epoch 0 bootstrap or cold WAL recovery, seal immediately once `effective_min_quorum_peers` arrive:
                let req_peers = effective_min_quorum_peers(
                    self.cfg.min_quorum_peers,
                    self.epoch_started_at.elapsed(),
                    self.cfg.epoch_interval,
                );
                if (self.active_epoch == EpochId(0) || self.committee.is_none())
                    && voting_author_count(&self.share_dag, &self.share_meta) >= req_peers
                    && is_epoch_seal_coordinator(
                        self.local_address,
                        self.active_epoch,
                        &self.committee,
                        &self.share_dag,
                        &self.share_meta,
                        self.epoch_started_at,
                        self.cfg.epoch_interval,
                    )
                {
                    let sealing_epoch = self.active_epoch;
                    let sealed_shares = collect_ordered_shares(&self.share_dag, &self.share_meta);
                    let settled_fees = Amount::from_bits(self.unsettled_fee_bits.max(0) as u64);
                    apply_epoch_seal(
                        self.cfg.network,
                        &self.rules,
                        sealing_epoch,
                        settled_fees,
                        &sealed_shares,
                        &mut self.active_epoch,
                        &mut self.active_epoch_seed,
                        &mut self.share_dag,
                        &mut self.share_meta,
                        &mut self.unsettled_fee_bits,
                        &mut self.endurance_pool,
                        &mut self.ledger,
                        &mut self.stealth_announcements,
                        Some(&self.cfg.data_dir),
                        &mut self.committee,
                        &mut self.cumulative_ponc_work,
                        &mut self.last_seal_shares,
                        &mut self.epoch_started_at,
                        &mut self.has_mined_current_epoch,
                    )?;
                    self.on_post_epoch_sealed(sealing_epoch);
                    broadcast_encrypted(
                        &mut self.endpoint,
                        &mut self.sessions,
                        None,
                        &P2pMessage::EpochSeal {
                            epoch: sealing_epoch,
                            settled_fees,
                            shares: sealed_shares,
                        },
                    );
                }
            }
        }
        Ok(Flow::Continue)
    }

    fn on_epoch_seal(&mut self, src: SocketAddr, msg: P2pMessage) -> io::Result<Flow> {
        let P2pMessage::EpochSeal {
            epoch,
            settled_fees,
            shares,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        {
            if self.standby_locked {
                return Ok(Flow::Continue);
            }
            // Never allow a wire `EpochSeal` to mint unbacked fees exceeding locally tracked fees!
            let safe_fees =
                settled_fees.min(Amount::from_bits(self.unsettled_fee_bits.max(0) as u64));
            let distinct_authors = shares
                .iter()
                .map(|(s, _, _)| s.author)
                .collect::<BTreeSet<_>>()
                .len();
            let min_catchup_authors = self.cfg.min_quorum_peers.min(1);
            let req_seal_peers = effective_min_quorum_peers(
                self.cfg.min_quorum_peers,
                self.epoch_started_at.elapsed(),
                self.cfg.epoch_interval,
            );
            if epoch > self.active_epoch
                && self.wan_sync.peer.is_none()
                && !self
                    .failed_sync_peers
                    .get(&src)
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(120))
                && distinct_authors >= min_catchup_authors
                && shares.iter().all(|(sh, vpk, rpk)| {
                    sh.epoch == epoch && share_pow_and_author_plausible(&self.rules, sh, vpk, rpk)
                })
            {
                self.wan_sync.begin(src);
                let _ = send_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    src,
                    &P2pMessage::SyncChunkRequest {
                        snapshot_id: 0,
                        page: 0,
                    },
                );
            } else if epoch == self.active_epoch
                && (epoch == EpochId(0)
                    || self.committee.is_none()
                    || self.epoch_started_at.elapsed() >= self.cfg.epoch_interval / 2)
                && distinct_authors >= req_seal_peers
                && apply_epoch_seal(
                    self.cfg.network,
                    &self.rules,
                    epoch,
                    safe_fees,
                    &shares,
                    &mut self.active_epoch,
                    &mut self.active_epoch_seed,
                    &mut self.share_dag,
                    &mut self.share_meta,
                    &mut self.unsettled_fee_bits,
                    &mut self.endurance_pool,
                    &mut self.ledger,
                    &mut self.stealth_announcements,
                    Some(&self.cfg.data_dir),
                    &mut self.committee,
                    &mut self.cumulative_ponc_work,
                    &mut self.last_seal_shares,
                    &mut self.epoch_started_at,
                    &mut self.has_mined_current_epoch,
                )
                .is_ok()
            {
                self.on_post_epoch_sealed(epoch);
                self.awaiting_initial_sync = false;
                broadcast_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    Some(src),
                    &P2pMessage::EpochSeal {
                        epoch,
                        settled_fees: safe_fees,
                        shares,
                    },
                );
            }
        }
        Ok(Flow::Continue)
    }

    /// Canonical digest signed by a `QuorumCertificate` inside `P2pMessage::CertifiedEpochSeal`,
    /// binding both `epoch` and the ordered share IDs so no share list can be substituted.
    pub fn certified_epoch_seal_id(
        epoch: EpochId,
        shares: &[(ComputeShare, PublicKey, PublicKey)],
    ) -> Hash32 {
        let mut share_ids = Vec::with_capacity(shares.len() * 32);
        for (sh, _, _) in shares {
            share_ids.extend_from_slice(sh.id.as_bytes());
        }
        domain_hash(
            "XCR.MESH.CERTIFIED_SEAL.V2",
            &[
                &epoch.0.to_le_bytes(),
                &(shares.len() as u32).to_le_bytes(),
                &share_ids,
            ],
        )
    }

    fn on_certified_epoch_seal(&mut self, src: SocketAddr, msg: P2pMessage) -> io::Result<Flow> {
        let P2pMessage::CertifiedEpochSeal {
            epoch,
            shares,
            certificate,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        if self.standby_locked {
            return Ok(Flow::Continue);
        }
        let Some(ref cert) = certificate else {
            return Ok(Flow::Continue);
        };
        if let Some(comm) = committee_for_epoch(&self.committee, &self.committee_history, epoch) {
            let seal_id = Self::certified_epoch_seal_id(epoch, &shares);
            if !cert.verify(
                self.cfg.network.chain_id(),
                comm,
                &seal_id,
                Some(&mut self.vote_cache),
            ) {
                return Ok(Flow::Continue);
            }
        }
        let distinct_authors = shares
            .iter()
            .map(|(s, _, _)| s.author)
            .collect::<BTreeSet<_>>()
            .len();
        let local_fees = Amount::from_bits(self.unsettled_fee_bits.max(0) as u64);
        if epoch > self.active_epoch
            && self.wan_sync.peer.is_none()
            && !self
                .failed_sync_peers
                .get(&src)
                .is_some_and(|t| t.elapsed() < Duration::from_secs(120))
            && distinct_authors >= self.cfg.min_quorum_peers
            && shares.iter().all(|(sh, vpk, rpk)| {
                sh.epoch == epoch && share_pow_and_author_plausible(&self.rules, sh, vpk, rpk)
            })
        {
            self.wan_sync.begin(src);
            let _ = send_encrypted(
                &mut self.endpoint,
                &mut self.sessions,
                src,
                &P2pMessage::SyncChunkRequest {
                    snapshot_id: 0,
                    page: 0,
                },
            );
        } else if epoch == self.active_epoch
            && shares
                .iter()
                .map(|(s, _, _)| s.author)
                .collect::<BTreeSet<_>>()
                .len()
                >= self.cfg.min_quorum_peers
            && apply_epoch_seal(
                self.cfg.network,
                &self.rules,
                epoch,
                local_fees,
                &shares,
                &mut self.active_epoch,
                &mut self.active_epoch_seed,
                &mut self.share_dag,
                &mut self.share_meta,
                &mut self.unsettled_fee_bits,
                &mut self.endurance_pool,
                &mut self.ledger,
                &mut self.stealth_announcements,
                Some(&self.cfg.data_dir),
                &mut self.committee,
                &mut self.cumulative_ponc_work,
                &mut self.last_seal_shares,
                &mut self.epoch_started_at,
                &mut self.has_mined_current_epoch,
            )
            .is_ok()
        {
            self.on_post_epoch_sealed(epoch);
            self.awaiting_initial_sync = false;
            broadcast_encrypted(
                &mut self.endpoint,
                &mut self.sessions,
                Some(src),
                &P2pMessage::CertifiedEpochSeal {
                    epoch,
                    shares,
                    certificate,
                },
            );
        }
        Ok(Flow::Continue)
    }

    fn on_gossip_pocket_upsert(&mut self, src: SocketAddr, msg: P2pMessage) -> io::Result<Flow> {
        let P2pMessage::GossipPocketUpsert {
            address,
            public_key,
            balance,
            daily_limit,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        {
            if self.standby_locked {
                return Ok(Flow::Continue);
            }
            if public_key.to_address() == address
                && !self.ledger.pockets.contains_key(&address)
                && (!self.rules.rules_at(self.active_epoch).hybrid_accounts_only
                    || public_key.scheme.is_quantum_safe_account())
            {
                let capped_balance = if self.ledger.is_archived(&address) {
                    Amount::ZERO
                } else {
                    crate::capped_starting_grant(self.cfg.network, balance)
                };
                self.commit_tracker
                    .initial_grants
                    .entry(address)
                    .or_insert((public_key, capped_balance, daily_limit));
                let state = PocketState::new(capped_balance, daily_limit);
                self.ledger.append_nosync(WalRecord::UpsertPocket {
                    address,
                    public_key,
                    state,
                })?;
                self.commit_tracker.drain_deferred_for_sender(
                    address,
                    &mut self.ledger,
                    &mut self.non_equivocation_locks,
                    &mut self.unsettled_fee_bits,
                )?;
                broadcast_reliable(
                    &mut self.endpoint,
                    &mut self.sessions,
                    &mut self.gossip_outbox,
                    Some(src),
                    &P2pMessage::GossipPocketUpsert {
                        address,
                        public_key,
                        balance: capped_balance,
                        daily_limit,
                    },
                );
            }
        }
        Ok(Flow::Continue)
    }

    fn on_quorum_vote_request(&mut self, src: SocketAddr, msg: P2pMessage) -> io::Result<Flow> {
        let P2pMessage::QuorumVoteRequest {
            request_id,
            tx,
            value_commitment,
            bulletproof_672,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        {
            if self.committee.is_some() {
                if self.ledger.finalized_txs.contains(&tx.id) {
                    self.vote_queue.push(QueuedVote {
                        reply_to: Some(src),
                        request_id,
                        tx_id: tx.id,
                    });
                    self.vote_queue_since.get_or_insert_with(Instant::now);
                } else if let TransactionKind::FastTransfer { from, nonce, .. } = &tx.kind {
                    let local_nonce = self.ledger.pockets.get(from).map(|sp| sp.state.nonce);
                    if local_nonce.is_none_or(|cur| cur < *nonce) {
                        let _ = send_encrypted(
                            &mut self.endpoint,
                            &mut self.sessions,
                            src,
                            &P2pMessage::RequestSenderCommits {
                                sender: *from,
                                from_nonce: local_nonce.unwrap_or(0),
                            },
                        );
                    } else if validate_fast_transfer_state(
                        &tx,
                        &value_commitment,
                        &self.ledger,
                        &mut self.non_equivocation_locks,
                        false,
                        self.rules.rules_at(self.active_epoch).min_base_fee_bits,
                    )
                    .is_ok()
                    {
                        if self.verified_cache.get(&tx.id)
                            == Some(&verified_key(&tx, &value_commitment))
                        {
                            self.non_equivocation_locks.insert((*from, *nonce), tx.id);
                            self.vote_queue.push(QueuedVote {
                                reply_to: Some(src),
                                request_id,
                                tx_id: tx.id,
                            });
                            self.vote_queue_since.get_or_insert_with(Instant::now);
                        } else if let Some(waiters) = self.in_flight_peer_votes.get_mut(&tx.id) {
                            if !waiters.contains(&(src, request_id)) {
                                waiters.push((src, request_id));
                            }
                        } else if let Some(sender) = SenderKey::of(&tx, &self.ledger) {
                            self.in_flight_peer_votes
                                .insert(tx.id, vec![(src, request_id)]);
                            let _ = self.bp_pool.job_tx.send(VerifyTask::PeerVote {
                                peer_addr: src,
                                request_id,
                                tx,
                                sender,
                                value_commitment,
                                bulletproof_672,
                            });
                        }
                    }
                }
            }
        }
        Ok(Flow::Continue)
    }

    fn on_quorum_vote_reply(&mut self, _src: SocketAddr, msg: P2pMessage) -> io::Result<Flow> {
        let P2pMessage::QuorumVoteReply {
            request_id,
            tx_id,
            validator,
            epoch,
            proof,
            vote_signature,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        {
            let vote = BatchVote {
                validator,
                proof,
                signature: vote_signature,
            };
            record_vote(
                request_id,
                tx_id,
                vote,
                epoch,
                self.cfg.network.chain_id(),
                &self.committee,
                &mut self.pending_votes,
                &mut self.vote_cache,
                &mut self.commit_tracker,
                &mut self.ledger,
                &mut self.non_equivocation_locks,
                &mut self.unsettled_fee_bits,
                &mut self.endpoint,
                &mut self.sessions,
            )?;
        }
        Ok(Flow::Continue)
    }

    fn on_gossip_stealth_address(&mut self, src: SocketAddr, msg: P2pMessage) -> io::Result<Flow> {
        let P2pMessage::GossipStealthAddress { meta_bytes } = msg else {
            unreachable!("dispatched by message type")
        };
        {
            if let Some((_, true)) =
                accept_stealth_address(&mut self.stealth_directory, &self.cfg.data_dir, &meta_bytes)
            {
                broadcast_reliable(
                    &mut self.endpoint,
                    &mut self.sessions,
                    &mut self.gossip_outbox,
                    Some(src),
                    &P2pMessage::GossipStealthAddress { meta_bytes },
                );
            }
        }
        Ok(Flow::Continue)
    }

    fn on_validator_key_bundle(&mut self, src: SocketAddr, msg: P2pMessage) -> io::Result<Flow> {
        let P2pMessage::ValidatorKeyBundle { bundle } = msg else {
            unreachable!("dispatched by message type")
        };
        {
            // Answer the first bundle on a session with ours, so both sides have both.
            if self.bundle_sent_to.insert(src) {
                let _ = send_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    src,
                    &P2pMessage::ValidatorKeyBundle {
                        bundle: self.identity.validator_key_bundle().clone(),
                    },
                );
            }
            // A bundle determines its own address; keep it if that validator is known
            // (has a share or sits on a committee), or while there's room.
            let pk = PublicKey {
                scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
                merkle_root: bundle.commitment(),
            };
            let addr = pk.to_address();
            let known = self.share_meta.get(&addr).is_some_and(|(v, _)| *v == pk)
                || self
                    .committee
                    .as_ref()
                    .is_some_and(|c| c.get_member(&addr).is_some());
            if !self.validator_bundles.contains_key(&addr)
                && (known || self.validator_bundles.len() < MAX_VALIDATOR_BUNDLES)
            {
                if let Some(c) = &mut self.committee {
                    c.attach_key_bundle(&bundle);
                }
                for h in &mut self.committee_history {
                    h.attach_key_bundle(&bundle);
                }
                self.validator_bundles.insert(addr, bundle.clone());
                broadcast_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    Some(src),
                    &P2pMessage::ValidatorKeyBundle { bundle },
                );
            }
        }
        Ok(Flow::Continue)
    }

    fn on_finality_commit(&mut self, src: SocketAddr, msg: P2pMessage) -> io::Result<Flow> {
        let P2pMessage::FinalityCommit {
            tx,
            fee_worker,
            fee_burned,
            certificate,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        {
            if self.standby_locked {
                return Ok(Flow::Continue);
            }
            let commit = CertifiedCommit {
                tx,
                fee_worker,
                fee_burned,
                certificate,
            };
            // Commits are relayed, so most nodes hear each one more than once.
            // A copy already applied, or already waiting for an earlier nonce,
            // needs no second certificate check.
            if self.ledger.finalized_txs.contains(&commit.tx.id)
                || self.commit_tracker.is_deferred(&commit.tx)
            {
                return Ok(Flow::Continue);
            }
            // Only a quorum certificate makes a transaction final: never apply a
            // commit on a peer's word alone.
            if verify_certified_commit(
                &commit,
                self.cfg.network.chain_id(),
                &self.committee,
                &self.committee_history,
                &mut self.vote_cache,
            ) && self.commit_tracker.apply_or_defer(
                &commit,
                &mut self.ledger,
                &mut self.non_equivocation_locks,
                &mut self.unsettled_fee_bits,
            )? {
                broadcast_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    Some(src),
                    &commit.to_message(),
                );
            }
        }
        Ok(Flow::Continue)
    }

    fn on_sync_chunk_request(&mut self, src: SocketAddr, msg: P2pMessage) -> io::Result<Flow> {
        let P2pMessage::SyncChunkRequest { snapshot_id, page } = msg else {
            unreachable!("dispatched by message type")
        };
        {
            let served = self.sync_snapshots.serve(
                snapshot_id,
                Instant::now(),
                || {
                    let share_weight_sum: u64 = self
                        .share_dag
                        .shares()
                        .iter()
                        .fold(0u64, |acc, s| acc.wrapping_add(s.verified_weight));
                    (
                        self.active_epoch,
                        self.ledger.state_merkle_root(),
                        self.share_dag.shares().len(),
                        share_weight_sum,
                        self.committee.is_some(),
                        self.unsettled_fee_bits,
                        self.endurance_pool.balance.bits(),
                        self.ledger.spent_nullifiers.len(),
                        self.ledger.finalized_txs.len(),
                        self.ledger.key_bundles.len(),
                    )
                },
                || {
                    SyncPages::new(build_sync_items(
                        self.active_epoch,
                        self.active_epoch_seed,
                        &self.endurance_pool,
                        self.unsettled_fee_bits,
                        &self.committee,
                        &self.share_dag,
                        &self.share_meta,
                        &self.ledger,
                        self.cumulative_ponc_work,
                        &self.last_seal_shares,
                    ))
                },
            );
            let page = if served.restart { 0 } else { page };
            let Some(items) = served.items.page(page) else {
                return Ok(Flow::Continue);
            };
            let resp = P2pMessage::SyncChunkResponse {
                snapshot_id: served.id,
                page,
                total_pages: served.items.page_count(),
                items: items.to_vec(),
            };
            let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, src, &resp);
        }
        Ok(Flow::Continue)
    }

    fn on_sync_chunk_response(&mut self, src: SocketAddr, msg: P2pMessage) -> io::Result<Flow> {
        let P2pMessage::SyncChunkResponse {
            snapshot_id,
            page,
            total_pages,
            items,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        {
            if self.standby_locked || self.wan_sync.peer != Some(src) {
                return Ok(Flow::Continue);
            }
            let now_page = Instant::now();
            match self
                .wan_sync
                .accept(snapshot_id, page, total_pages, items, now_page)
            {
                SyncProgress::Ignored => return Ok(Flow::Continue),
                SyncProgress::Progress => {
                    for request in self.wan_sync.requests_due(now_page) {
                        let _ =
                            send_encrypted(&mut self.endpoint, &mut self.sessions, src, &request);
                    }
                    return Ok(Flow::Continue);
                }
                SyncProgress::Complete => {}
            }
            {
                // Every page is in: validate and import the snapshot.
                let finished = std::mem::take(&mut self.wan_sync);
                if let Some(tag) = finished.unrecognized_critical_tag {
                    eprintln!(
                        "[upgrade] UPGRADE REQUIRED: {src} sent catch-up state (sync item tag {tag}) that this release can't read, so none of it was imported. Update this node (docs/UPGRADES.md)."
                    );
                    self.failed_sync_peers.insert(src, Instant::now());
                    return Ok(Flow::Continue);
                }
                let Some(contract_records) = parse_synced_contracts(&finished.contract_records)
                else {
                    eprintln!(
                        "[upgrade] UPGRADE REQUIRED: {src} sent contract state this release can't read, so none of its catch-up state was imported. Update this node (docs/UPGRADES.md)."
                    );
                    self.failed_sync_peers.insert(src, Instant::now());
                    return Ok(Flow::Continue);
                };
                // Verify every synced Pocket's public_key hashes to its address (and meets quantum-safe rules).
                let target_rules = self.rules.rules_at(finished.active_epoch);
                if finished.pockets.iter().any(|(addr, sp)| {
                    sp.public_key.to_address() != *addr
                        || (target_rules.hybrid_accounts_only
                            && !sp.public_key.scheme.is_quantum_safe_account())
                }) {
                    self.failed_sync_peers.insert(src, Instant::now());
                    return Ok(Flow::Continue);
                }
                let peer_is_ahead = finished.active_epoch > self.active_epoch
                    || (finished.active_epoch == self.active_epoch
                        && (self.ledger.circulating_supply.is_zero()
                            || (self.committee.is_none()
                                && !finished.committee_members.is_empty())));
                let Some((expected_root, peer_work, seal_shares)) = finished.epoch_proof else {
                    self.failed_sync_peers.insert(src, Instant::now());
                    return Ok(Flow::Continue);
                };
                let root_plausible = expected_root != Hash32::ZERO
                    || (finished.active_epoch == EpochId(0) && finished.pockets.is_empty());
                let seal_quorum_ok = if finished.active_epoch > EpochId(0) {
                    !seal_shares.is_empty()
                        && seal_shares
                            .iter()
                            .all(|(sh, _, _)| sh.epoch.0 + 1 == finished.active_epoch.0)
                        && seal_shares
                            .iter()
                            .map(|(s, _, _)| s.author)
                            .collect::<BTreeSet<_>>()
                            .len()
                            >= self.cfg.min_quorum_peers
                } else {
                    true
                };
                let shares_valid = seal_shares.iter().all(|(sh, vpk, rpk)| {
                    share_pow_and_author_plausible(&self.rules, sh, vpk, rpk)
                });
                let seal_work_sum: u128 = seal_shares
                    .iter()
                    .map(|(s, _, _)| u128::from(s.verified_weight.max(1)))
                    .sum();
                let max_plausible_work = u128::from(finished.active_epoch.0.max(1))
                    .saturating_mul(seal_work_sum.max(1).saturating_mul(64));
                let capped_peer_work = peer_work.min(max_plausible_work);
                let work_ok = root_plausible
                    && seal_quorum_ok
                    && shares_valid
                    && (capped_peer_work > self.cumulative_ponc_work
                        || (capped_peer_work == self.cumulative_ponc_work && peer_is_ahead)
                        || self.ledger.circulating_supply.is_zero());
                if !work_ok && peer_is_ahead {
                    self.failed_sync_peers.insert(src, Instant::now());
                    return Ok(Flow::Continue);
                }
                if peer_is_ahead
                    && work_ok
                    && (finished.active_epoch > EpochId(0)
                        || !finished.circulating_supply.is_zero())
                {
                    // Stage the peer's snapshot into a temporary WAL and verify its Merkle state
                    // root BEFORE modifying `self.ledger` (`credit.wal`).
                    let stage_wal = self.cfg.data_dir.join("credit.sync_stage.wal");
                    let _ = fs::remove_file(&stage_wal);
                    let stage_result = (|| -> io::Result<PersistentLedger> {
                        let mut staged = PersistentLedger::open(&stage_wal)?;
                        for (&addr, bundle) in &self.ledger.key_bundles {
                            staged.key_bundles.insert(addr, bundle.clone());
                        }
                        staged.import_synced_state(
                            finished.settled_epoch,
                            finished.circulating_supply,
                            finished.total_burned,
                            finished.pockets,
                            finished.stealth_utxos,
                            finished.spent_nullifiers,
                            finished.finalized_txs,
                        )?;
                        for (address, bundle) in finished.key_bundles {
                            if staged.key_bundle_fits(&address, &bundle) {
                                staged.append_nosync(WalRecord::PublishKeyBundle {
                                    address,
                                    bundle,
                                })?;
                            }
                        }
                        import_synced_contracts(&mut staged, contract_records)?;
                        let deltas = tally_deltas(&staged.miner_balances, &finished.miner_balances);
                        if !deltas.is_empty() {
                            staged.append_nosync(WalRecord::RecordEpochSettlement {
                                epoch: staged.latest_epoch,
                                minted_emission: Amount::ZERO,
                                worker_fees: Amount::ZERO,
                                burned_fees: Amount::ZERO,
                                payouts: deltas,
                            })?;
                        }
                        staged.flush_wal()?;
                        Ok(staged)
                    })();
                    let staged = match stage_result {
                        Ok(s) => s,
                        Err(e) => {
                            eprintln!("[sync] quarantining {src}: invalid synced state ({e})");
                            let _ = fs::remove_file(&stage_wal);
                            self.failed_sync_peers.insert(src, Instant::now());
                            return Ok(Flow::Continue);
                        }
                    };
                    let staged_root = staged.state_merkle_root();
                    drop(staged);
                    if expected_root != Hash32::ZERO && staged_root != expected_root {
                        eprintln!(
                            "[sync] quarantining {src}: EpochProof state_root mismatch (expected {}, staged {})",
                            expected_root, staged_root
                        );
                        let _ = fs::remove_file(&stage_wal);
                        self.failed_sync_peers.insert(src, Instant::now());
                        return Ok(Flow::Continue);
                    }
                    self.ledger.adopt_staged_wal(&stage_wal)?;
                    // Repopulate stealth announcements for any finalized Legacy Splits so recipients
                    // on catching-up nodes can scan and claim their stealth UTXOs too!
                    for st in self.ledger.finalized_legacies() {
                        if let Some(pol) = &st.policy {
                            for alloc in &pol.allocations {
                                if alloc.kem_ciphertext.len() == STEALTH_KEM_CT_BYTES
                                    && self
                                        .ledger
                                        .stealth_utxos
                                        .get(&alloc.destination)
                                        .is_some_and(|a| !a.is_zero())
                                {
                                    self.stealth_announcements
                                        .entry(alloc.destination)
                                        .or_insert((
                                            alloc.ephemeral_pub,
                                            alloc.view_tag,
                                            alloc.kem_ciphertext.clone(),
                                        ));
                                }
                            }
                        }
                    }
                    save_last_seal_shares(&self.cfg.data_dir, finished.settled_epoch, &seal_shares);
                    self.cumulative_ponc_work = capped_peer_work;
                    self.last_seal_shares = seal_shares;
                    // Committee members' validator bundles, attached once the committee is set.
                    for bundle in &finished.validator_bundles {
                        let addr = PublicKey {
                            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
                            merkle_root: bundle.commitment(),
                        }
                        .to_address();
                        self.validator_bundles
                            .entry(addr)
                            .or_insert_with(|| bundle.clone());
                    }
                    self.active_epoch = finished.active_epoch;
                    self.active_epoch_seed = finished.active_epoch_seed;
                    self.endurance_pool.balance = finished.endurance_balance;
                    self.unsettled_fee_bits = finished.unsettled_fee_bits;
                    if !finished.committee_members.is_empty() {
                        self.committee = Some(QuorumCommittee::new(
                            self.active_epoch,
                            finished.committee_members,
                        ));
                    }
                    self.stealth_announcements.retain(|addr, _| {
                        self.ledger
                            .stealth_utxos
                            .get(addr)
                            .is_some_and(|a| !a.is_zero())
                    });
                    self.stealth_memos.retain(|addr, _| {
                        self.ledger
                            .stealth_utxos
                            .get(addr)
                            .is_some_and(|a| !a.is_zero())
                    });
                    self.share_dag = new_share_dag_with_history(
                        &self.rules,
                        self.active_epoch,
                        self.active_epoch_seed,
                        &self.last_seal_shares,
                    );
                    self.share_meta.clear();
                    self.has_mined_current_epoch = false;
                    self.epoch_started_at = Instant::now();
                }
                for (sh, val_pk, rew_pk) in finished.active_shares {
                    if take_peer_share(
                        &self.rules,
                        self.active_epoch,
                        &mut self.share_dag,
                        &mut self.share_meta,
                        &sh,
                        val_pk,
                        rew_pk,
                    ) && sh.author == self.local_address
                    {
                        self.has_mined_current_epoch = true;
                    }
                }
                self.awaiting_initial_sync = false;
            }
        }
        Ok(Flow::Continue)
    }

    fn on_commit_summary(&mut self, src: SocketAddr, msg: P2pMessage) -> io::Result<Flow> {
        let P2pMessage::CommitSummary { recent_tx_ids } = msg else {
            unreachable!("dispatched by message type")
        };
        {
            let missing: Vec<Hash32> = recent_tx_ids
                .into_iter()
                .filter(|id| !self.ledger.finalized_txs.contains(id))
                .take(24)
                .collect();
            if !missing.is_empty() {
                let _ = send_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    src,
                    &P2pMessage::RequestCommits {
                        missing_tx_ids: missing,
                    },
                );
            }
        }
        Ok(Flow::Continue)
    }

    fn on_request_commits(&mut self, src: SocketAddr, msg: P2pMessage) -> io::Result<Flow> {
        let P2pMessage::RequestCommits { missing_tx_ids } = msg else {
            unreachable!("dispatched by message type")
        };
        {
            for id in missing_tx_ids.into_iter().take(24) {
                if let Some(stored) = self.commit_tracker.by_id.get(&id).cloned() {
                    if let TransactionKind::FastTransfer { from, nonce: 0, .. } = &stored.tx.kind
                        && let Some(&(pk, init_bal, dlim)) =
                            self.commit_tracker.initial_grants.get(from)
                    {
                        let _ = send_encrypted(
                            &mut self.endpoint,
                            &mut self.sessions,
                            src,
                            &P2pMessage::GossipPocketUpsert {
                                address: *from,
                                public_key: pk,
                                balance: init_bal,
                                daily_limit: dlim,
                            },
                        );
                    }
                    let _ = send_encrypted(
                        &mut self.endpoint,
                        &mut self.sessions,
                        src,
                        &stored.to_message(),
                    );
                }
            }
        }
        Ok(Flow::Continue)
    }

    fn on_request_sender_commits(&mut self, src: SocketAddr, msg: P2pMessage) -> io::Result<Flow> {
        let P2pMessage::RequestSenderCommits { sender, from_nonce } = msg else {
            unreachable!("dispatched by message type")
        };
        {
            if from_nonce == 0
                && let Some(&(pk, init_bal, dlim)) = self.commit_tracker.initial_grants.get(&sender)
            {
                let _ = send_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    src,
                    &P2pMessage::GossipPocketUpsert {
                        address: sender,
                        public_key: pk,
                        balance: init_bal,
                        daily_limit: dlim,
                    },
                );
            }
            for n in from_nonce..from_nonce.saturating_add(16) {
                if let Some(&id) = self.commit_tracker.by_sender_nonce.get(&(sender, n))
                    && let Some(stored) = self.commit_tracker.by_id.get(&id)
                {
                    let _ = send_encrypted(
                        &mut self.endpoint,
                        &mut self.sessions,
                        src,
                        &stored.to_message(),
                    );
                } else {
                    break;
                }
            }
        }
        Ok(Flow::Continue)
    }

    fn unlock_with_beacon_and_proof(
        &mut self,
        b: VerifiableGenesisBeacon,
        proof_160: Option<[u8; 160]>,
    ) {
        self.active_epoch = EpochId(0);
        self.active_epoch_seed = b.derive_epoch0_seed();
        self.share_dag = new_share_dag(&self.rules, self.active_epoch, self.active_epoch_seed);
        self.share_meta.clear();
        self.has_mined_current_epoch = false;
        self.epoch_started_at = Instant::now();
        self.standby_locked = false;
        let _ = fs::write(
            &self.beacon_file,
            format!("{}\n{}\n", b.external_randomness_hex, b.public_headline),
        );
        if let Some(p) = proof_160 {
            let _ = fs::write(&self.genesis_headers_file, p);
            self.genesis_proof = Some(p);
        }
        self.unlocked_beacon = Some(b);
    }

    fn on_announce_genesis_proof(&mut self, src: SocketAddr, msg: P2pMessage) -> io::Result<Flow> {
        let P2pMessage::AnnounceGenesisProof {
            parent_header,
            child_header,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        let proof = BitcoinGenesisProof {
            parent_header,
            child_header,
        };
        if self.standby_locked {
            let now_unix = current_unix_secs();
            let min_z = self.rules.rules_at(EpochId(0)).min_btc_genesis_zero_bits;
            if let Ok(b) =
                VerifiableGenesisBeacon::from_verified_bitcoin_proof(now_unix, &proof, min_z)
            {
                self.unlock_with_beacon_and_proof(b, Some(proof.to_bytes()));
                broadcast_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    Some(src),
                    &P2pMessage::AnnounceGenesisProof {
                        parent_header,
                        child_header,
                    },
                );
            }
        }
        Ok(Flow::Continue)
    }

    fn on_announce_genesis_beacon(&mut self, src: SocketAddr, msg: P2pMessage) -> io::Result<Flow> {
        let P2pMessage::AnnounceGenesisBeacon {
            btc_block_hash_hex,
            public_headline,
            timestamp_unix,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        {
            // On Mainnet (`min_btc_genesis_zero_bits > 0`), unverified string-only genesis beacons
            // from remote P2P peers are refused — peers MUST gossip a 160-byte PoW-verified
            // `AnnounceGenesisProof` so nobody can spoof an arbitrary 64-hex string!
            if self.rules.rules_at(EpochId(0)).min_btc_genesis_zero_bits > 0 {
                return Ok(Flow::Continue);
            }
            let now_unix = current_unix_secs();
            if self.standby_locked
                && is_valid_64_hex(&btc_block_hash_hex)
                && timestamp_unix >= MAINNET_GENESIS_UNIX
                && let GenesisStandbyStatus::ReadyToLaunch(b) =
                    VerifiableGenesisBeacon::evaluate_genesis_standby(
                        now_unix,
                        Some(&btc_block_hash_hex),
                        Some(&public_headline),
                    )
            {
                self.unlock_with_beacon_and_proof(b.clone(), None);
                broadcast_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    Some(src),
                    &P2pMessage::AnnounceGenesisBeacon {
                        btc_block_hash_hex,
                        public_headline,
                        timestamp_unix: b.launch_timestamp_unix,
                    },
                );
            }
        }
        Ok(Flow::Continue)
    }

    fn on_gossip_stealth_output(&mut self, src: SocketAddr, msg: P2pMessage) -> io::Result<Flow> {
        let P2pMessage::GossipStealthOutput {
            one_time_address,
            ephemeral_pub,
            view_tag,
            kem_ciphertext,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        {
            if self.stealth_announcements.len() < 32_768
                && !self.stealth_announcements.contains_key(&one_time_address)
            {
                self.stealth_announcements.insert(
                    one_time_address,
                    (ephemeral_pub, view_tag, kem_ciphertext.clone()),
                );
                append_stealth_announcement(
                    &self.cfg.data_dir,
                    &one_time_address,
                    &ephemeral_pub,
                    view_tag,
                    &kem_ciphertext,
                );
                broadcast_reliable(
                    &mut self.endpoint,
                    &mut self.sessions,
                    &mut self.gossip_outbox,
                    Some(src),
                    &P2pMessage::GossipStealthOutput {
                        one_time_address,
                        ephemeral_pub,
                        view_tag,
                        kem_ciphertext,
                    },
                );
            }
        }
        Ok(Flow::Continue)
    }

    fn on_gossip_stealth_output_v2(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::GossipStealthOutputV2 {
            one_time_address,
            ephemeral_pub,
            view_tag,
            encrypted_memo,
            kem_ciphertext,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        {
            if self.stealth_announcements.len() < 32_768
                && !self.stealth_announcements.contains_key(&one_time_address)
            {
                self.stealth_announcements.insert(
                    one_time_address,
                    (ephemeral_pub, view_tag, kem_ciphertext.clone()),
                );
                append_stealth_announcement(
                    &self.cfg.data_dir,
                    &one_time_address,
                    &ephemeral_pub,
                    view_tag,
                    &kem_ciphertext,
                );
                if !encrypted_memo.is_empty() && encrypted_memo.len() <= 80 {
                    append_stealth_memo(&self.cfg.data_dir, &one_time_address, &encrypted_memo);
                    self.stealth_memos
                        .insert(one_time_address, encrypted_memo.clone());
                }
                broadcast_reliable(
                    &mut self.endpoint,
                    &mut self.sessions,
                    &mut self.gossip_outbox,
                    Some(src),
                    &P2pMessage::GossipStealthOutputV2 {
                        one_time_address,
                        ephemeral_pub,
                        view_tag,
                        encrypted_memo,
                        kem_ciphertext,
                    },
                );
            }
        }
        Ok(Flow::Continue)
    }

    fn on_gossip_stealth_claim(&mut self, src: SocketAddr, msg: P2pMessage) -> io::Result<Flow> {
        let P2pMessage::GossipStealthClaim {
            one_time_address,
            claimant_pocket,
            claimant_pubkey,
            spend_pub,
            kdf,
            claim_signature,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        {
            if self.standby_locked {
                return Ok(Flow::Continue);
            }
            let hybrid_only = self.rules.rules_at(self.active_epoch).hybrid_accounts_only;
            if let Ok((_, _, _)) = apply_verified_stealth_claim(
                one_time_address,
                claimant_pocket,
                claimant_pubkey,
                &spend_pub,
                &kdf,
                &claim_signature,
                hybrid_only,
                &mut self.ledger,
                &mut self.stealth_announcements,
                &mut self.unsettled_fee_bits,
            )? {
                self.stealth_memos.remove(&one_time_address);
                broadcast_reliable(
                    &mut self.endpoint,
                    &mut self.sessions,
                    &mut self.gossip_outbox,
                    Some(src),
                    &P2pMessage::GossipStealthClaim {
                        one_time_address,
                        claimant_pocket,
                        claimant_pubkey,
                        spend_pub,
                        kdf,
                        claim_signature,
                    },
                );
            }
        }
        Ok(Flow::Continue)
    }

    fn execute_unified_contract_rpc(
        &mut self,
        req: &NodeRpcRequest,
        from_p2p_gossip: bool,
        now_unix: u64,
    ) -> io::Result<(NodeRpcResponse, bool)> {
        let rules_now = *self.rules.rules_at(self.active_epoch);
        if let Some((resp, mutated, new_anns)) =
            crate::vault_and_legacy::execute_vault_and_legacy_rpc(
                req,
                &mut self.ledger,
                &mut self.stealth_announcements,
                Some(&self.cfg.data_dir),
                &mut self.unsettled_fee_bits,
                self.active_epoch,
                now_unix,
                &rules_now,
            )?
        {
            if !from_p2p_gossip && mutated {
                self.ledger.flush_wal()?;
            }
            for (addr, (eph, vt, kem_ct)) in new_anns {
                broadcast_reliable(
                    &mut self.endpoint,
                    &mut self.sessions,
                    &mut self.gossip_outbox,
                    None,
                    &P2pMessage::GossipStealthOutput {
                        one_time_address: addr,
                        ephemeral_pub: eph,
                        view_tag: vt,
                        kem_ciphertext: kem_ct,
                    },
                );
            }
            return Ok((resp, mutated));
        }
        if let Some((resp, mutated, new_anns)) = crate::pq_pool::execute_pq_pool_rpc_full(
            req,
            &mut self.ledger,
            &mut self.stealth_announcements,
            Some(&self.cfg.data_dir),
            &mut self.unsettled_fee_bits,
            from_p2p_gossip,
            rules_now.min_base_fee_bits,
            now_unix,
        )? {
            for (addr, (eph, vt, kem_ct)) in new_anns {
                broadcast_reliable(
                    &mut self.endpoint,
                    &mut self.sessions,
                    &mut self.gossip_outbox,
                    None,
                    &P2pMessage::GossipStealthOutput {
                        one_time_address: addr,
                        ephemeral_pub: eph,
                        view_tag: vt,
                        kem_ciphertext: kem_ct,
                    },
                );
            }
            return Ok((resp, mutated));
        }
        crate::contracts::execute_contract_rpc_at(
            req,
            &mut self.ledger,
            &mut self.swap_offers,
            &mut self.unsettled_fee_bits,
            from_p2p_gossip,
            &rules_now,
            now_unix,
        )
    }

    fn on_gossip_contract_rpc(&mut self, src: SocketAddr, msg: P2pMessage) -> io::Result<Flow> {
        let P2pMessage::GossipContractRpc { encoded_rpc } = msg else {
            unreachable!("dispatched by message type")
        };
        {
            if self.standby_locked {
                return Ok(Flow::Continue);
            }
            if let Some(decoded_req) = NodeRpcRequest::decode(&encoded_rpc)
                && let Ok((_, true)) =
                    self.execute_unified_contract_rpc(&decoded_req, true, current_unix_secs())
            {
                broadcast_reliable(
                    &mut self.endpoint,
                    &mut self.sessions,
                    &mut self.gossip_outbox,
                    Some(src),
                    &P2pMessage::GossipContractRpc { encoded_rpc },
                );
            }
        }
        Ok(Flow::Continue)
    }

    fn on_contract_vote_request(&mut self, src: SocketAddr, msg: P2pMessage) -> io::Result<Flow> {
        let P2pMessage::ContractVoteRequest {
            request_id,
            op_id,
            epoch_unix,
            encoded_rpc,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        if self.standby_locked || self.committee.is_none() {
            return Ok(Flow::Continue);
        }
        let now_unix = current_unix_secs();
        let expected_id = domain_hash(
            "XCR.BFT.CONTRACT_COMMIT.V1",
            &[&epoch_unix.to_le_bytes(), &encoded_rpc],
        );
        if expected_id == op_id
            && epoch_unix.abs_diff(now_unix) <= 120
            && let Some(decoded_req) = NodeRpcRequest::decode(&encoded_rpc)
            && is_votable_contract_mutation(&decoded_req)
            && matches!(
                self.execute_unified_contract_rpc(&decoded_req, true, epoch_unix),
                Ok((NodeRpcResponse::ContractReceipt { accepted: true, .. }, _))
            )
        {
            self.vote_queue.push(QueuedVote {
                reply_to: Some(src),
                request_id,
                tx_id: op_id,
            });
            self.vote_queue_since.get_or_insert_with(Instant::now);
        }
        Ok(Flow::Continue)
    }

    fn on_certified_contract_commit(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::CertifiedContractCommit {
            op_id,
            epoch_unix,
            encoded_rpc,
            certificate,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        if self.standby_locked {
            return Ok(Flow::Continue);
        }
        let expected_id = domain_hash(
            "XCR.BFT.CONTRACT_COMMIT.V1",
            &[&epoch_unix.to_le_bytes(), &encoded_rpc],
        );
        if expected_id != op_id {
            return Ok(Flow::Continue);
        }
        let verified =
            committee_for_epoch(&self.committee, &self.committee_history, certificate.epoch)
                .is_some_and(|comm| {
                    certificate.verify(
                        self.cfg.network.chain_id(),
                        comm,
                        &op_id,
                        Some(&mut self.vote_cache),
                    )
                });
        if verified
            && let Some(decoded_req) = NodeRpcRequest::decode(&encoded_rpc)
            && let Ok((_, true)) = self.execute_unified_contract_rpc(&decoded_req, true, epoch_unix)
        {
            broadcast_reliable(
                &mut self.endpoint,
                &mut self.sessions,
                &mut self.gossip_outbox,
                Some(src),
                &P2pMessage::CertifiedContractCommit {
                    op_id,
                    epoch_unix,
                    encoded_rpc,
                    certificate,
                },
            );
        }
        Ok(Flow::Continue)
    }

    /// A request from a wallet or other client.
    fn on_client_rpc(&mut self, src: SocketAddr, frame: WireFrame) -> io::Result<Flow> {
        {
            let Some(outer_req) = NodeRpcRequest::decode(&frame.payload) else {
                let _ = send_rpc_reply(
                    &mut self.endpoint,
                    src,
                    &NodeRpcResponse::Error("malformed RPC request".to_owned()),
                );
                return Ok(Flow::Continue);
            };
            let (admin_verified, cookie_verified, req) = match outer_req {
                NodeRpcRequest::WithAdminToken { token, inner } => (
                    xcr_crypto::ct_eq_slice(&token, self.admin_token.as_bytes()),
                    false,
                    *inner,
                ),
                NodeRpcRequest::WithCookie { cookie, inner } => {
                    (false, self.endpoint.verify_cookie(src, &cookie), *inner)
                }
                other => (false, false, other),
            };
            // Stateless anti-amplification guard: non-loopback UDP requests that can produce large
            // multi-packet replies must echo a valid 8-byte HMAC cookie (`RetryWithCookie`).
            let needs_cookie = !src.ip().is_loopback()
                && matches!(
                    &req,
                    NodeRpcRequest::GetPqPoolNotes { .. }
                        | NodeRpcRequest::GetStealthOutputs
                        | NodeRpcRequest::GetStealthOutputsV2
                        | NodeRpcRequest::GetStealthOutputsAfter { .. }
                        | NodeRpcRequest::GetLightAccountProof { .. }
                        | NodeRpcRequest::InspectQuery { .. }
                        | NodeRpcRequest::GetLegacyStatus { owner: None, .. }
                        | NodeRpcRequest::ListOfflineAllowances { .. }
                        | NodeRpcRequest::GetOfflineAllowances { .. }
                        | NodeRpcRequest::GetLimitedKeyStates { .. }
                        | NodeRpcRequest::GetHtlcs
                        | NodeRpcRequest::GetPayChannels
                        | NodeRpcRequest::GetSwapOffers
                        | NodeRpcRequest::GetOrderBook { .. }
                        | NodeRpcRequest::GetPoolsAndPrices
                        | NodeRpcRequest::GetPollSummary
                        | NodeRpcRequest::GetSupplyAndContractsSummary
                );
            if needs_cookie && !cookie_verified {
                let cookie = self.endpoint.cookie_for(src);
                let _ = send_rpc_reply(
                    &mut self.endpoint,
                    src,
                    &NodeRpcResponse::RetryWithCookie { cookie },
                );
                return Ok(Flow::Continue);
            }
            match req {
                NodeRpcRequest::GetStatus => {
                    let resp = NodeRpcResponse::Status {
                        epoch: self.active_epoch,
                        circulating_supply: self.ledger.circulating_supply,
                        total_burned: self.ledger.total_burned,
                        finalized_tx_count: self.ledger.finalized_txs.len() as u64,
                        state_root: self.ledger.state_merkle_root(),
                        validator_address: self.local_address,
                    };
                    let _ = send_rpc_reply(&mut self.endpoint, src, &resp);
                }
                req @ NodeRpcRequest::GetNetworkTelemetry => {
                    return self.rpc_get_network_telemetry(src, req);
                }
                NodeRpcRequest::GetPeers { limit } => return self.rpc_get_peers(src, limit),
                NodeRpcRequest::GetMiningJob => return self.rpc_get_mining_job(src),
                req @ NodeRpcRequest::SubmitEarnOnlyShare { .. } => {
                    return self.rpc_submit_earn_only_share(src, req);
                }
                req @ NodeRpcRequest::RegisterPocket { .. } => {
                    return self.rpc_register_pocket(src, req);
                }
                req @ NodeRpcRequest::GetPocket { .. } => return self.rpc_get_pocket(src, req),
                req @ NodeRpcRequest::SubmitBulletproofFastPay { .. } => {
                    return self.rpc_submit_bulletproof_fast_pay(src, req);
                }
                NodeRpcRequest::GetLightAccountProof { address } => {
                    let resp = build_light_account_proof(&self.ledger, &address);
                    let _ = send_rpc_reply(&mut self.endpoint, src, &resp);
                }
                req @ NodeRpcRequest::ShutdownDaemon => {
                    return self.rpc_shutdown_daemon(src, admin_verified, req);
                }
                req @ NodeRpcRequest::UnlockMainnetGenesis { .. } => {
                    return self.rpc_unlock_mainnet_genesis(src, admin_verified, req);
                }
                req @ NodeRpcRequest::UnlockGenesisWithHeaders { .. } => {
                    return self.rpc_unlock_genesis_with_headers(src, admin_verified, req);
                }
                NodeRpcRequest::SeedNodeReleaseChunk(wire) => {
                    if !src.ip().is_loopback() || !admin_verified {
                        let _ = send_rpc_reply(
                            &mut self.endpoint,
                            src,
                            &NodeRpcResponse::ContractReceipt {
                                accepted: false,
                                contract_id: Hash32::ZERO,
                                amount: Amount::ZERO,
                                new_state_root: self.ledger.state_merkle_root(),
                                message:
                                    "SeedNodeReleaseChunk requires loopback and valid admin.cookie"
                                        .to_owned(),
                            },
                        );
                        return Ok(Flow::Continue);
                    }
                    let resp = match self
                        .swarm_updater
                        .ingest_rpc_seed_chunk(&wire, self.active_epoch.0)
                    {
                        Ok((newly_announced, completed, msg)) => {
                            if (newly_announced || completed)
                                && let Some(manifest_text) =
                                    self.swarm_updater.latest_manifest_text()
                            {
                                broadcast_reliable(
                                    &mut self.endpoint,
                                    &mut self.sessions,
                                    &mut self.gossip_outbox,
                                    None,
                                    &P2pMessage::AnnounceNodeRelease { manifest_text },
                                );
                            }
                            NodeRpcResponse::ContractReceipt {
                                accepted: true,
                                contract_id: Hash32::ZERO,
                                amount: Amount::ZERO,
                                new_state_root: self.ledger.state_merkle_root(),
                                message: msg,
                            }
                        }
                        Err(why) => NodeRpcResponse::ContractReceipt {
                            accepted: false,
                            contract_id: Hash32::ZERO,
                            amount: Amount::ZERO,
                            new_state_root: self.ledger.state_merkle_root(),
                            message: why,
                        },
                    };
                    let _ = send_rpc_reply(&mut self.endpoint, src, &resp);
                }
                NodeRpcRequest::GetNodeUpdateStatus => {
                    let peer_hellos: Vec<(u16, u16, u64)> =
                        self.sessions.values().filter_map(|p| p.hello).collect();
                    let status = self.swarm_updater.status_snapshot(
                        self.active_epoch,
                        &self.rules,
                        &peer_hellos,
                    );
                    let _ = send_rpc_reply(
                        &mut self.endpoint,
                        src,
                        &NodeRpcResponse::NodeUpdateStatus(status),
                    );
                }
                req @ NodeRpcRequest::AnnounceStealthOutput { .. } => {
                    return self.rpc_announce_stealth_output(src, req);
                }
                req @ NodeRpcRequest::GetStealthOutputs => {
                    return self.rpc_get_stealth_outputs(src, req);
                }
                req @ NodeRpcRequest::AnnounceStealthOutputV2 { .. } => {
                    return self.rpc_announce_stealth_output_v2(src, req);
                }
                req @ NodeRpcRequest::PublishStealthAddress { .. } => {
                    return self.rpc_publish_stealth_address(src, req);
                }
                req @ NodeRpcRequest::LookupStealthAddress { .. } => {
                    return self.rpc_lookup_stealth_address(src, req);
                }
                req @ (NodeRpcRequest::GetStealthOutputsV2
                | NodeRpcRequest::GetStealthOutputsAfter { .. }) => {
                    return self.rpc_get_stealth_outputs_v2(src, req);
                }
                NodeRpcRequest::InspectQuery { query } => {
                    let resp = crate::handle_inspect_query(&self.ledger, self.active_epoch, &query);
                    let _ = send_rpc_reply(&mut self.endpoint, src, &resp);
                }
                NodeRpcRequest::ListOfflineAllowances { owner } => {
                    let ids = crate::offline_allowance::allowances_of(&self.ledger, &owner);
                    let resp =
                        crate::offline_allowance::offline_allowance_states(&self.ledger, &ids);
                    let _ = send_rpc_reply(&mut self.endpoint, src, &resp);
                }
                NodeRpcRequest::GetOfflineAllowances { allowance_ids } => {
                    let resp = crate::offline_allowance::offline_allowance_states(
                        &self.ledger,
                        &allowance_ids,
                    );
                    let _ = send_rpc_reply(&mut self.endpoint, src, &resp);
                }
                NodeRpcRequest::GetLimitedKeyStates { session_ids } => {
                    let resp = crate::contracts::limited_key_states(&self.ledger, &session_ids);
                    let _ = send_rpc_reply(&mut self.endpoint, src, &resp);
                }
                NodeRpcRequest::GetCancellableSends { address } => {
                    let resp = crate::cancellable_sends::cancellable_sends_reply(
                        &self.ledger,
                        &address,
                        self.rules.rules_at(self.active_epoch),
                        crate::cancellable_sends::unix_now_secs(),
                    );
                    let _ = send_rpc_reply(&mut self.endpoint, src, &resp);
                }
                req @ (NodeRpcRequest::LockHtlc { .. }
                | NodeRpcRequest::ClaimHtlc { .. }
                | NodeRpcRequest::RefundHtlc { .. }
                | NodeRpcRequest::GetHtlcs
                | NodeRpcRequest::GetHtlcById { .. }
                | NodeRpcRequest::OpenPayChannel { .. }
                | NodeRpcRequest::ClosePayChannel { .. }
                | NodeRpcRequest::GetPayChannels
                | NodeRpcRequest::CashOrCancelCheck { .. }
                | NodeRpcRequest::PostSwapOffer { .. }
                | NodeRpcRequest::GetSwapOffers
                | NodeRpcRequest::LockScriptVault { .. }
                | NodeRpcRequest::SpendScriptVault { .. }
                | NodeRpcRequest::ExecuteLimitedKey { .. }
                | NodeRpcRequest::IssueToken { .. }
                | NodeRpcRequest::SendToken { .. }
                | NodeRpcRequest::GetTokenBalances { .. }
                | NodeRpcRequest::CreateGroupPledge { .. }
                | NodeRpcRequest::JoinGroupPledge { .. }
                | NodeRpcRequest::FinalizeGroupPledge { .. }
                | NodeRpcRequest::GetSupplyAndContractsSummary
                | NodeRpcRequest::PlaceOrder { .. }
                | NodeRpcRequest::CancelOrder { .. }
                | NodeRpcRequest::ConvertingPayment { .. }
                | NodeRpcRequest::TokenFeeTransfer { .. }
                | NodeRpcRequest::GetOrderBook { .. }
                | NodeRpcRequest::RegisterOrTransferHandle { .. }
                | NodeRpcRequest::ResolveHandle { .. }
                | NodeRpcRequest::ParallelLanePay { .. }
                | NodeRpcRequest::GetDeedsAndEndorsements { .. }
                | NodeRpcRequest::LookupDeedOrEndorsement { .. }
                | NodeRpcRequest::GetDepositFilter { .. }
                | NodeRpcRequest::ExecuteBundle { .. }
                | NodeRpcRequest::IssueOrTransferDeed { .. }
                | NodeRpcRequest::IssueOrRevokeEndorsement { .. }
                | NodeRpcRequest::PollAction { .. }
                | NodeRpcRequest::SetDepositFilter { .. }
                | NodeRpcRequest::GetPollSummary
                | NodeRpcRequest::PqPoolTransact { .. }
                | NodeRpcRequest::GetPqPoolNotes { .. }
                | NodeRpcRequest::CheckPqNullifiers { .. }
                | NodeRpcRequest::PoolLiquidity { .. }
                | NodeRpcRequest::BestPriceSwap { .. }
                | NodeRpcRequest::GetPoolsAndPrices
                | NodeRpcRequest::SubmitPriceReport { .. }
                | NodeRpcRequest::LocalCurrencyPayment { .. }
                | NodeRpcRequest::FreeDailyTransfer { .. }
                | NodeRpcRequest::CreateHeldPayment { .. }
                | NodeRpcRequest::ClaimOrReclaimHeldPayment { .. }
                | NodeRpcRequest::CreateDrop { .. }
                | NodeRpcRequest::ClaimOrReclaimDrop { .. }
                | NodeRpcRequest::BurnWithReceipt { .. }
                | NodeRpcRequest::BindOrUseRestrictedKey { .. }
                | NodeRpcRequest::OpenOfflineAllowance { .. }
                | NodeRpcRequest::ClaimOfflinePayment { .. }
                | NodeRpcRequest::CloseOfflineAllowance { .. }
                | NodeRpcRequest::RegisterGuardianKey(_)
                | NodeRpcRequest::GetGuardianKey { .. }
                | NodeRpcRequest::AdjustLimitedKey(_)
                | NodeRpcRequest::GetFamilyPocket { .. }
                | NodeRpcRequest::CreateCancellableSend { .. }
                | NodeRpcRequest::CancelCancellableSend { .. }
                | NodeRpcRequest::VaultDeposit(_)
                | NodeRpcRequest::VaultQueueWithdrawal(_)
                | NodeRpcRequest::VaultEmergencyCancel(_)
                | NodeRpcRequest::GetVaultState { .. }
                | NodeRpcRequest::SetLegacySplitPolicy(_)
                | NodeRpcRequest::HeartbeatPing(_)
                | NodeRpcRequest::BeginLegacyClaim { .. }
                | NodeRpcRequest::CancelLegacyClaim(_)
                | NodeRpcRequest::FinalizeLegacyDistribution { .. }
                | NodeRpcRequest::GetLegacyStatus { .. }) => {
                    return self.rpc_lock_htlc(src, req);
                }
                req @ NodeRpcRequest::ClaimStealthUtxo { .. } => {
                    return self.rpc_claim_stealth_utxo(src, req);
                }
                NodeRpcRequest::WithCookie { .. } | NodeRpcRequest::WithAdminToken { .. } => {
                    let _ = send_rpc_reply(
                        &mut self.endpoint,
                        src,
                        &NodeRpcResponse::Error(
                            "nested WithCookie or WithAdminToken is not allowed".to_owned(),
                        ),
                    );
                }
            }
        }
        Ok(Flow::Continue)
    }

    fn rpc_get_network_telemetry(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::GetNetworkTelemetry = req else {
            unreachable!("dispatched by message type")
        };
        {
            let active_miners = self
                .committee
                .as_ref()
                .map(|c| c.members().len())
                .unwrap_or(0)
                .max(self.share_dag.shares().len())
                .max(1) as u32;
            let resp = NodeRpcResponse::NetworkTelemetry {
                epoch: self.active_epoch,
                circulating_supply: self.ledger.circulating_supply,
                total_burned: self.ledger.total_burned,
                finalized_tx_count: self.ledger.finalized_txs.len() as u64,
                state_root: self.ledger.state_merkle_root(),
                validator_address: self.local_address,
                connected_peers: peers_heard_within(&self.sessions, PEER_ONLINE_WINDOW),
                active_miners,
                peers_seen_24h: self.peers_seen.len() as u32,
            };
            let _ = send_rpc_reply(&mut self.endpoint, src, &resp);
        }
        Ok(Flow::Continue)
    }

    /// Whether this node is taking shares right now (the same condition its own miner uses).
    fn mining_open(&self) -> bool {
        !self.standby_locked && !self.awaiting_initial_sync && self.wan_sync.peer.is_none()
    }

    /// The current epoch's work, for wallets that mine earn-only shares without running a node.
    /// Peers on this network and run (they said `Hello`), most recently heard first: the ones in
    /// session now, then the rest of the routing table.
    fn peers_worth_saving(&self) -> Vec<SocketAddr> {
        let mut live: Vec<(Instant, SocketAddr)> = self
            .sessions
            .iter()
            .filter(|(_, p)| p.hello.is_some())
            .map(|(a, p)| (p.last_heard, *a))
            .collect();
        live.sort_by_key(|(heard, _)| std::cmp::Reverse(*heard));
        let mut out: Vec<SocketAddr> = live.into_iter().map(|(_, a)| a).collect();
        for p in self.dht.all_peers() {
            if !out.contains(&p.socket_addr) {
                out.push(p.socket_addr);
            }
        }
        out.retain(|a| *a != self.actual_bind);
        out.truncate(SAVED_PEERS_MAX);
        out
    }

    /// A wallet asks for introductions: a varied sample of the peers this node knows on its
    /// network and run. Someone on the public internet gets public addresses only, at most
    /// [`PEERS_PER_RANGE`] from any network range; someone on this machine or network (a test
    /// network, a home node) gets any.
    fn rpc_get_peers(&mut self, src: SocketAddr, limit: u16) -> io::Result<Flow> {
        let candidates = self.peers_worth_saving();
        let asker_public = xcr_net::is_public_ip(&src.ip());
        let candidates: Vec<SocketAddr> = candidates
            .into_iter()
            .filter(|a| *a != src && (!asker_public || xcr_net::is_public_ip(&a.ip())))
            .collect();
        let peers = xcr_net::varied_sample(
            &candidates,
            usize::from(limit).min(xcr_net::rpc::MAX_PEERS_IN_REPLY),
            asker_public.then_some(PEERS_PER_RANGE),
            &xcr_crypto::os_random_32(),
        );
        let _ = send_rpc_reply(&mut self.endpoint, src, &NodeRpcResponse::Peers { peers });
        Ok(Flow::Continue)
    }

    fn rpc_get_mining_job(&mut self, src: SocketAddr) -> io::Result<Flow> {
        let r = self.rules.rules_at(self.active_epoch);
        let ms_left = self
            .cfg
            .epoch_interval
            .saturating_sub(self.epoch_started_at.elapsed())
            .as_millis()
            .min(u32::MAX as u128) as u32;
        let resp = NodeRpcResponse::MiningJob {
            epoch: self.active_epoch,
            epoch_seed: self.active_epoch_seed,
            min_cpu_zero_bits: r.min_cpu_zero_bits,
            scratchpad_words: r.ponc_vm.scratchpad_words.min(u32::MAX as usize) as u32,
            rounds: r.ponc_vm.rounds,
            ms_left_in_epoch: ms_left,
            mining_open: self.mining_open(),
        };
        let _ = send_rpc_reply(&mut self.endpoint, src, &resp);
        Ok(Flow::Continue)
    }

    /// Accepts one nonce of earn-only work from a wallet. The node recomputes the share (one VM
    /// run), so the wallet can't claim more weight than its work gives, and gossips it with the
    /// author's own key as the reward key, so nobody along the way can redirect the reward.
    fn rpc_submit_earn_only_share(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::SubmitEarnOnlyShare {
            epoch,
            nonce,
            signal_bits,
            author_pubkey,
        } = req
        else {
            unreachable!("dispatched by message type")
        };
        let author = author_pubkey.to_address();
        let refuse = |this: &mut Self, why: &str| {
            let _ = send_rpc_reply(
                &mut this.endpoint,
                src,
                &NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    contract_id: Hash32::ZERO,
                    amount: Amount::ZERO,
                    new_state_root: this.ledger.state_merkle_root(),
                    message: why.to_owned(),
                },
            );
            Ok(Flow::Continue)
        };
        // Each submission costs this node one VM run, so each sender gets a bounded number.
        if !earn_only_submission_allowed(src.ip(), Instant::now()) {
            return refuse(
                self,
                "too many shares from this address; try again in a minute",
            );
        }
        if !self.mining_open() {
            return refuse(self, "this node isn't taking shares right now");
        }
        if epoch != self.active_epoch {
            return refuse(self, "that epoch has ended; fetch the current mining job");
        }
        // Rewards are paid to this key's Pocket, which must be a quantum-safe account on mainnet.
        if self.rules.rules_at(self.active_epoch).hybrid_accounts_only
            && !author_pubkey.scheme.is_quantum_safe_account()
        {
            return refuse(self, "rewards need a hybrid (quantum-safe) account key");
        }
        let r = self.rules.rules_at(self.active_epoch);
        let share = EARN_ONLY_PAD.with(|pad| {
            ComputeShare::try_earn_only_share_at_nonce(
                self.active_epoch,
                &self.active_epoch_seed,
                author,
                nonce,
                signal_bits,
                r.min_cpu_zero_bits,
                &r.ponc_vm,
                &mut pad.borrow_mut(),
            )
        });
        let Some(share) = share else {
            return refuse(self, "that nonce doesn't meet the difficulty");
        };
        if self.share_dag.upsert_best_cpu_share(share.clone()) != Ok(true) {
            return refuse(self, "not better than your best shares this epoch");
        }
        self.share_meta
            .insert(author, (author_pubkey, author_pubkey));
        let id = share.id;
        let weight = share.verified_weight;
        broadcast_encrypted(
            &mut self.endpoint,
            &mut self.sessions,
            None,
            &P2pMessage::GossipShare {
                share,
                author_pubkey,
                reward_pubkey: author_pubkey,
            },
        );
        let _ = send_rpc_reply(
            &mut self.endpoint,
            src,
            &NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: id,
                amount: Amount::ZERO,
                new_state_root: self.ledger.state_merkle_root(),
                message: format!("share accepted (weight {weight})"),
            },
        );
        Ok(Flow::Continue)
    }

    fn rpc_register_pocket(&mut self, src: SocketAddr, req: NodeRpcRequest) -> io::Result<Flow> {
        let NodeRpcRequest::RegisterPocket {
            address,
            public_key,
            grant_from_miner,
            daily_limit,
        } = req
        else {
            unreachable!("dispatched by message type")
        };
        {
            if self.standby_locked {
                let _ = send_rpc_reply(
                    &mut self.endpoint,
                    src,
                    &NodeRpcResponse::Error(
                        "Mainnet locked in Genesis Standby until 2027-01-01T00:00:00Z".to_owned(),
                    ),
                );
                return Ok(Flow::Continue);
            }
            if !src.ip().is_loopback() && !pocket_registration_allowed(src.ip(), Instant::now()) {
                let _ = send_rpc_reply(
                    &mut self.endpoint,
                    src,
                    &NodeRpcResponse::Error(
                        "too many Pocket registrations from this IP; try again in a minute"
                            .to_owned(),
                    ),
                );
                return Ok(Flow::Continue);
            }
            if public_key.to_address() != address {
                let _ = send_rpc_reply(
                    &mut self.endpoint,
                    src,
                    &NodeRpcResponse::Error("address/pubkey mismatch".to_owned()),
                );
            } else if self.rules.rules_at(self.active_epoch).hybrid_accounts_only
                && !public_key.scheme.is_quantum_safe_account()
            {
                // D1: every mainnet account is quantum-safe from genesis.
                let _ = send_rpc_reply(
                    &mut self.endpoint,
                    src,
                    &NodeRpcResponse::Error(
                        "mainnet accounts must use hybrid Schnorr + ML-DSA-65 or hybrid multisig keys"
                            .to_owned(),
                    ),
                );
            } else {
                if !self.ledger.pockets.contains_key(&address) {
                    // An address with an archived pocket isn't new: it gets no second starting
                    // grant, and the ledger starts it at its archived nonce floor.
                    let capped_grant = if self.ledger.is_archived(&address) {
                        Amount::ZERO
                    } else {
                        crate::capped_starting_grant(self.cfg.network, grant_from_miner)
                    };
                    self.commit_tracker
                        .initial_grants
                        .entry(address)
                        .or_insert((public_key, capped_grant, daily_limit));
                    let state = PocketState::new(capped_grant, daily_limit);
                    self.ledger.append_nosync(WalRecord::UpsertPocket {
                        address,
                        public_key,
                        state,
                    })?;
                    self.commit_tracker.drain_deferred_for_sender(
                        address,
                        &mut self.ledger,
                        &mut self.non_equivocation_locks,
                        &mut self.unsettled_fee_bits,
                    )?;
                    broadcast_reliable(
                        &mut self.endpoint,
                        &mut self.sessions,
                        &mut self.gossip_outbox,
                        None,
                        &P2pMessage::GossipPocketUpsert {
                            address,
                            public_key,
                            balance: capped_grant,
                            daily_limit,
                        },
                    );
                }
                let sp = &self.ledger.pockets[&address].state;
                let _ = send_rpc_reply(
                    &mut self.endpoint,
                    src,
                    &NodeRpcResponse::PocketInfo {
                        found: true,
                        balance: sp.balance,
                        nonce: sp.nonce,
                        daily_limit: sp.daily_limit,
                    },
                );
            }
        }
        Ok(Flow::Continue)
    }

    fn rpc_get_pocket(&mut self, src: SocketAddr, req: NodeRpcRequest) -> io::Result<Flow> {
        let NodeRpcRequest::GetPocket { address } = req else {
            unreachable!("dispatched by message type")
        };
        {
            let resp = match self.ledger.pockets.get(&address) {
                Some(sp) => NodeRpcResponse::PocketInfo {
                    found: true,
                    balance: sp.state.balance,
                    nonce: sp.state.nonce,
                    daily_limit: sp.state.daily_limit,
                },
                None => NodeRpcResponse::PocketInfo {
                    found: false,
                    balance: Amount::ZERO,
                    nonce: 0,
                    daily_limit: Amount::ZERO,
                },
            };
            let _ = send_rpc_reply(&mut self.endpoint, src, &resp);
        }
        Ok(Flow::Continue)
    }

    fn rpc_submit_bulletproof_fast_pay(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::SubmitBulletproofFastPay {
            tx,
            value_commitment,
            bulletproof_672,
        } = req
        else {
            unreachable!("dispatched by message type")
        };
        {
            if self.standby_locked {
                let _ = send_rpc_reply(
                    &mut self.endpoint,
                    src,
                    &NodeRpcResponse::FastPayReceipt {
                        accepted: false,
                        tx_id: tx.id,
                        finality_latency_ms: 0,
                        fee_worker: Amount::ZERO,
                        fee_burned: Amount::ZERO,
                        new_state_root: self.ledger.state_merkle_root(),
                        message: "Mainnet locked in Genesis Standby until 2027-01-01T00:00:00Z"
                            .to_owned(),
                    },
                );
                return Ok(Flow::Continue);
            }
            if self.ledger.finalized_txs.contains(&tx.id) {
                let fs = FeeSplit::compute(tx.fee());
                let _ = send_rpc_reply(
                    &mut self.endpoint,
                    src,
                    &NodeRpcResponse::FastPayReceipt {
                        accepted: true,
                        tx_id: tx.id,
                        finality_latency_ms: 1,
                        fee_worker: fs.worker_reward,
                        fee_burned: fs.burned,
                        new_state_root: self.ledger.state_merkle_root(),
                        message: "already finalized (idempotent receipt)".to_owned(),
                    },
                );
                return Ok(Flow::Continue);
            }
            if self.committee.is_none() {
                let _ = send_rpc_reply(
                    &mut self.endpoint,
                    src,
                    &NodeRpcResponse::FastPayReceipt {
                        accepted: false,
                        tx_id: tx.id,
                        finality_latency_ms: 0,
                        fee_worker: Amount::ZERO,
                        fee_burned: Amount::ZERO,
                        new_state_root: self.ledger.state_merkle_root(),
                        message: "mesh quorum still bootstrapping Epoch 0".to_owned(),
                    },
                );
                return Ok(Flow::Continue);
            }
            if let Err(reason) = validate_fast_transfer_state(
                &tx,
                &value_commitment,
                &self.ledger,
                &mut self.non_equivocation_locks,
                false,
                self.rules.rules_at(self.active_epoch).min_base_fee_bits,
            ) {
                let _ = send_rpc_reply(
                    &mut self.endpoint,
                    src,
                    &NodeRpcResponse::FastPayReceipt {
                        accepted: false,
                        tx_id: tx.id,
                        finality_latency_ms: 0,
                        fee_worker: Amount::ZERO,
                        fee_burned: Amount::ZERO,
                        new_state_root: self.ledger.state_merkle_root(),
                        message: reason.to_string(),
                    },
                );
                return Ok(Flow::Continue);
            }
            if let Some(sender) = SenderKey::of(&tx, &self.ledger)
                && self.in_flight_client_txs.insert(tx.id)
            {
                let _ = self.bp_pool.job_tx.send(VerifyTask::ClientFastPay {
                    client_addr: src,
                    tx,
                    sender,
                    value_commitment,
                    bulletproof_672,
                });
            }
        }
        Ok(Flow::Continue)
    }

    fn rpc_shutdown_daemon(
        &mut self,
        src: SocketAddr,
        admin_verified: bool,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::ShutdownDaemon = req else {
            unreachable!("dispatched by message type")
        };
        {
            if !src.ip().is_loopback() || !admin_verified {
                let _ = send_rpc_reply(
                    &mut self.endpoint,
                    src,
                    &NodeRpcResponse::Error(
                        "shutdown RPC requires loopback and valid admin.cookie".to_owned(),
                    ),
                );
                return Ok(Flow::Continue);
            }
            self.ledger.flush_wal()?;
            self.epoch_state_writer.finish(EpochStateSnapshot::capture(
                self.active_epoch,
                self.active_epoch_seed,
                &self.endurance_pool,
                self.unsettled_fee_bits,
                &self.committee,
                &self.validator_bundles,
            ));
            let _ = send_rpc_reply(&mut self.endpoint, src, &NodeRpcResponse::AckShutdown);
            Ok(Flow::Stop)
        }
    }

    fn rpc_unlock_mainnet_genesis(
        &mut self,
        src: SocketAddr,
        admin_verified: bool,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::UnlockMainnetGenesis {
            btc_block_hash_hex,
            public_headline,
        } = req
        else {
            unreachable!("dispatched by message type")
        };
        {
            if !src.ip().is_loopback() || !admin_verified {
                let _ = send_rpc_reply(
                    &mut self.endpoint,
                    src,
                    &NodeRpcResponse::Error(
                        "UnlockMainnetGenesis requires loopback and valid admin.cookie".to_owned(),
                    ),
                );
                return Ok(Flow::Continue);
            }
            if self.rules.rules_at(EpochId(0)).min_btc_genesis_zero_bits > 0 {
                let _ = send_rpc_reply(
                    &mut self.endpoint,
                    src,
                    &NodeRpcResponse::GenesisUnlocked {
                        unlocked: false,
                        active_epoch: self.active_epoch,
                        epoch0_seed: self.active_epoch_seed,
                        message:
                            "Mainnet requires self-verifying 160B Bitcoin headers (unlock-genesis-headers)"
                                .to_owned(),
                    },
                );
                return Ok(Flow::Continue);
            }
            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            if !is_valid_64_hex(&btc_block_hash_hex) {
                let _ = send_rpc_reply(
                    &mut self.endpoint,
                    src,
                    &NodeRpcResponse::GenesisUnlocked {
                        unlocked: false,
                        active_epoch: self.active_epoch,
                        epoch0_seed: self.active_epoch_seed,
                        message: "btc_block_hash_hex must be 64 hex characters".to_owned(),
                    },
                );
                return Ok(Flow::Continue);
            }
            match VerifiableGenesisBeacon::evaluate_genesis_standby(
                now_unix,
                Some(&btc_block_hash_hex),
                Some(&public_headline),
            ) {
                GenesisStandbyStatus::ReadyToLaunch(b) => {
                    if self.standby_locked {
                        self.unlock_with_beacon_and_proof(b.clone(), None);
                        broadcast_encrypted(
                            &mut self.endpoint,
                            &mut self.sessions,
                            None,
                            &P2pMessage::AnnounceGenesisBeacon {
                                btc_block_hash_hex,
                                public_headline,
                                timestamp_unix: b.launch_timestamp_unix,
                            },
                        );
                    }
                    let _ = send_rpc_reply(
                        &mut self.endpoint,
                        src,
                        &NodeRpcResponse::GenesisUnlocked {
                            unlocked: true,
                            active_epoch: self.active_epoch,
                            epoch0_seed: self.active_epoch_seed,
                            message: "Mainnet Epoch 0 unlocked and gossiped".to_owned(),
                        },
                    );
                }
                GenesisStandbyStatus::StandbyCountdown {
                    seconds_remaining, ..
                } => {
                    let _ = send_rpc_reply(
                        &mut self.endpoint,
                        src,
                        &NodeRpcResponse::GenesisUnlocked {
                            unlocked: false,
                            active_epoch: self.active_epoch,
                            epoch0_seed: self.active_epoch_seed,
                            message: format!(
                                "still in Genesis Standby ({seconds_remaining}s remaining until 2027-01-01T00:00:00Z)"
                            ),
                        },
                    );
                }
                GenesisStandbyStatus::AwaitingPublicBeacon { .. } => {
                    let _ = send_rpc_reply(
                        &mut self.endpoint,
                        src,
                        &NodeRpcResponse::GenesisUnlocked {
                            unlocked: false,
                            active_epoch: self.active_epoch,
                            epoch0_seed: self.active_epoch_seed,
                            message: "awaiting non-empty Bitcoin block hash & headline".to_owned(),
                        },
                    );
                }
            }
        }
        Ok(Flow::Continue)
    }

    fn rpc_unlock_genesis_with_headers(
        &mut self,
        src: SocketAddr,
        admin_verified: bool,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::UnlockGenesisWithHeaders {
            parent_header,
            child_header,
        } = req
        else {
            unreachable!("dispatched by message type")
        };
        if !src.ip().is_loopback() || !admin_verified {
            let _ = send_rpc_reply(
                &mut self.endpoint,
                src,
                &NodeRpcResponse::Error(
                    "UnlockGenesisWithHeaders requires loopback and valid admin.cookie".to_owned(),
                ),
            );
            return Ok(Flow::Continue);
        }
        let proof = BitcoinGenesisProof {
            parent_header,
            child_header,
        };
        let now_unix = current_unix_secs();
        let min_z = self.rules.rules_at(EpochId(0)).min_btc_genesis_zero_bits;
        match VerifiableGenesisBeacon::from_verified_bitcoin_proof(now_unix, &proof, min_z) {
            Ok(b) => {
                if self.standby_locked {
                    self.unlock_with_beacon_and_proof(b, Some(proof.to_bytes()));
                    broadcast_encrypted(
                        &mut self.endpoint,
                        &mut self.sessions,
                        None,
                        &P2pMessage::AnnounceGenesisProof {
                            parent_header,
                            child_header,
                        },
                    );
                }
                let _ = send_rpc_reply(
                    &mut self.endpoint,
                    src,
                    &NodeRpcResponse::GenesisUnlocked {
                        unlocked: true,
                        active_epoch: self.active_epoch,
                        epoch0_seed: self.active_epoch_seed,
                        message: "Epoch 0 unlocked via self-verifying 160B Bitcoin header proof"
                            .to_owned(),
                    },
                );
            }
            Err(why) => {
                let _ = send_rpc_reply(
                    &mut self.endpoint,
                    src,
                    &NodeRpcResponse::GenesisUnlocked {
                        unlocked: false,
                        active_epoch: self.active_epoch,
                        epoch0_seed: self.active_epoch_seed,
                        message: why.to_owned(),
                    },
                );
            }
        }
        Ok(Flow::Continue)
    }

    fn rpc_announce_stealth_output(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::AnnounceStealthOutput {
            one_time_address,
            ephemeral_pub,
            view_tag,
            kem_ciphertext,
        } = req
        else {
            unreachable!("dispatched by message type")
        };
        {
            let has_funded_utxo = self
                .ledger
                .stealth_utxos
                .get(&one_time_address)
                .is_some_and(|a| !a.is_zero());
            if has_funded_utxo
                && self.stealth_announcements.len() < 32_768
                && !self.stealth_announcements.contains_key(&one_time_address)
            {
                self.stealth_announcements.insert(
                    one_time_address,
                    (ephemeral_pub, view_tag, kem_ciphertext.clone()),
                );
                append_stealth_announcement(
                    &self.cfg.data_dir,
                    &one_time_address,
                    &ephemeral_pub,
                    view_tag,
                    &kem_ciphertext,
                );
                broadcast_reliable(
                    &mut self.endpoint,
                    &mut self.sessions,
                    &mut self.gossip_outbox,
                    None,
                    &P2pMessage::GossipStealthOutput {
                        one_time_address,
                        ephemeral_pub,
                        view_tag,
                        kem_ciphertext,
                    },
                );
            }
            let _ = send_rpc_reply(
                &mut self.endpoint,
                src,
                &NodeRpcResponse::AckStealthAnnounce,
            );
        }
        Ok(Flow::Continue)
    }

    fn rpc_get_stealth_outputs(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::GetStealthOutputs = req else {
            unreachable!("dispatched by message type")
        };
        {
            let mut outputs = Vec::new();
            for (&addr, &amt) in &self.ledger.stealth_utxos {
                if !amt.is_zero()
                    && let Some((eph, vt, kem_ct)) = self.stealth_announcements.get(&addr)
                {
                    outputs.push((addr, amt, *eph, *vt, kem_ct.clone()));
                    if outputs.len() >= 32 {
                        break;
                    }
                }
            }
            let _ = send_rpc_reply(
                &mut self.endpoint,
                src,
                &NodeRpcResponse::StealthOutputs { outputs },
            );
        }
        Ok(Flow::Continue)
    }

    fn rpc_announce_stealth_output_v2(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::AnnounceStealthOutputV2 {
            one_time_address,
            ephemeral_pub,
            view_tag,
            encrypted_memo,
            kem_ciphertext,
        } = req
        else {
            unreachable!("dispatched by message type")
        };
        {
            let has_funded_utxo = self
                .ledger
                .stealth_utxos
                .get(&one_time_address)
                .is_some_and(|a| !a.is_zero());
            if has_funded_utxo
                && self.stealth_announcements.len() < 32_768
                && !self.stealth_announcements.contains_key(&one_time_address)
            {
                self.stealth_announcements.insert(
                    one_time_address,
                    (ephemeral_pub, view_tag, kem_ciphertext.clone()),
                );
                append_stealth_announcement(
                    &self.cfg.data_dir,
                    &one_time_address,
                    &ephemeral_pub,
                    view_tag,
                    &kem_ciphertext,
                );
                if !encrypted_memo.is_empty() && encrypted_memo.len() <= 80 {
                    append_stealth_memo(&self.cfg.data_dir, &one_time_address, &encrypted_memo);
                    self.stealth_memos
                        .insert(one_time_address, encrypted_memo.clone());
                }
                broadcast_reliable(
                    &mut self.endpoint,
                    &mut self.sessions,
                    &mut self.gossip_outbox,
                    None,
                    &P2pMessage::GossipStealthOutputV2 {
                        one_time_address,
                        ephemeral_pub,
                        view_tag,
                        encrypted_memo: encrypted_memo.clone(),
                        kem_ciphertext: kem_ciphertext.clone(),
                    },
                );
                if encrypted_memo.is_empty() {
                    broadcast_reliable(
                        &mut self.endpoint,
                        &mut self.sessions,
                        &mut self.gossip_outbox,
                        None,
                        &P2pMessage::GossipStealthOutput {
                            one_time_address,
                            ephemeral_pub,
                            view_tag,
                            kem_ciphertext,
                        },
                    );
                }
            }
            let _ = send_rpc_reply(
                &mut self.endpoint,
                src,
                &NodeRpcResponse::AckStealthAnnounce,
            );
        }
        Ok(Flow::Continue)
    }

    fn rpc_publish_stealth_address(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::PublishStealthAddress { meta_bytes } = req else {
            unreachable!("dispatched by message type")
        };
        {
            let resp = match accept_stealth_address(
                &mut self.stealth_directory,
                &self.cfg.data_dir,
                &meta_bytes,
            ) {
                Some((id, newly_added)) => {
                    if newly_added {
                        broadcast_reliable(
                            &mut self.endpoint,
                            &mut self.sessions,
                            &mut self.gossip_outbox,
                            None,
                            &P2pMessage::GossipStealthAddress { meta_bytes },
                        );
                    }
                    NodeRpcResponse::StealthAddressPublished { id }
                }
                None => NodeRpcResponse::Error(
                    "not a valid stealth address, or the directory is full".to_owned(),
                ),
            };
            let _ = send_rpc_reply(&mut self.endpoint, src, &resp);
        }
        Ok(Flow::Continue)
    }

    fn rpc_lookup_stealth_address(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::LookupStealthAddress { id } = req else {
            unreachable!("dispatched by message type")
        };
        {
            let meta_bytes = self.stealth_directory.get(&id).cloned().unwrap_or_default();
            if meta_bytes.is_empty() {
                // Not here yet: ask peers (at most every 5 s per id); the wallet retries.
                self.stealth_id_requests
                    .retain(|_, t| t.elapsed() < Duration::from_secs(5));
                if !self.stealth_id_requests.contains_key(&id)
                    && self.stealth_id_requests.len() < 1_024
                {
                    self.stealth_id_requests.insert(id, Instant::now());
                    broadcast_encrypted(
                        &mut self.endpoint,
                        &mut self.sessions,
                        None,
                        &P2pMessage::RequestStealthAddress { id },
                    );
                }
            }
            let _ = send_rpc_reply(
                &mut self.endpoint,
                src,
                &NodeRpcResponse::StealthAddressLookup { id, meta_bytes },
            );
        }
        Ok(Flow::Continue)
    }

    fn rpc_get_stealth_outputs_v2(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let req @ (NodeRpcRequest::GetStealthOutputsV2
        | NodeRpcRequest::GetStealthOutputsAfter { .. }) = req
        else {
            unreachable!("dispatched by message type")
        };
        {
            let after = match req {
                NodeRpcRequest::GetStealthOutputsAfter { after } => Some(after),
                _ => None,
            };
            let outputs = stealth_output_page(
                &self.ledger,
                &self.stealth_announcements,
                &self.stealth_memos,
                after,
            );
            let _ = send_rpc_reply(
                &mut self.endpoint,
                src,
                &NodeRpcResponse::StealthOutputsV2 { outputs },
            );
        }
        Ok(Flow::Continue)
    }

    fn rpc_lock_htlc(&mut self, src: SocketAddr, contract_req: NodeRpcRequest) -> io::Result<Flow> {
        let is_read_only = matches!(
            &contract_req,
            NodeRpcRequest::GetHtlcs
                | NodeRpcRequest::GetHtlcById { .. }
                | NodeRpcRequest::GetPayChannels
                | NodeRpcRequest::GetSwapOffers
                | NodeRpcRequest::GetTokenBalances { .. }
                | NodeRpcRequest::GetSupplyAndContractsSummary
                | NodeRpcRequest::GetOrderBook { .. }
                | NodeRpcRequest::ResolveHandle { .. }
                | NodeRpcRequest::GetDeedsAndEndorsements { .. }
                | NodeRpcRequest::LookupDeedOrEndorsement { .. }
                | NodeRpcRequest::GetDepositFilter { .. }
                | NodeRpcRequest::GetPollSummary
                | NodeRpcRequest::GetPqPoolNotes { .. }
                | NodeRpcRequest::CheckPqNullifiers { .. }
                | NodeRpcRequest::GetPoolsAndPrices
                | NodeRpcRequest::GetGuardianKey { .. }
                | NodeRpcRequest::GetFamilyPocket { .. }
        ) || crate::vault_and_legacy::is_vault_or_legacy_read_rpc(&contract_req);
        if self.standby_locked && !is_read_only {
            let _ = send_rpc_reply(
                &mut self.endpoint,
                src,
                &NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    contract_id: Hash32::ZERO,
                    amount: Amount::ZERO,
                    new_state_root: self.ledger.state_merkle_root(),
                    message: "Mainnet locked in Genesis Standby until 2027-01-01T00:00:00Z"
                        .to_owned(),
                },
            );
            return Ok(Flow::Continue);
        }
        let now_unix = current_unix_secs();
        let (resp, newly_mutated) =
            self.execute_unified_contract_rpc(&contract_req, false, now_unix)?;
        if newly_mutated {
            let encoded_rpc = contract_req.encode();
            broadcast_reliable(
                &mut self.endpoint,
                &mut self.sessions,
                &mut self.gossip_outbox,
                None,
                &P2pMessage::GossipContractRpc { encoded_rpc },
            );
        }
        let _ = send_rpc_reply(&mut self.endpoint, src, &resp);
        Ok(Flow::Continue)
    }

    fn rpc_claim_stealth_utxo(&mut self, src: SocketAddr, req: NodeRpcRequest) -> io::Result<Flow> {
        let NodeRpcRequest::ClaimStealthUtxo {
            one_time_address,
            claimant_pocket,
            claimant_pubkey,
            spend_pub,
            kdf,
            claim_signature,
        } = req
        else {
            unreachable!("dispatched by message type")
        };
        {
            if self.standby_locked {
                let _ = send_rpc_reply(
                    &mut self.endpoint,
                    src,
                    &NodeRpcResponse::StealthClaimReceipt {
                        accepted: false,
                        claimed_amount: Amount::ZERO,
                        fee_burned: Amount::ZERO,
                        new_pocket_balance: Amount::ZERO,
                        new_state_root: self.ledger.state_merkle_root(),
                        message: "Mainnet locked in Genesis Standby until 2027-01-01T00:00:00Z"
                            .to_owned(),
                    },
                );
                return Ok(Flow::Continue);
            }
            let hybrid_only = self.rules.rules_at(self.active_epoch).hybrid_accounts_only;
            match apply_verified_stealth_claim(
                one_time_address,
                claimant_pocket,
                claimant_pubkey,
                &spend_pub,
                &kdf,
                &claim_signature,
                hybrid_only,
                &mut self.ledger,
                &mut self.stealth_announcements,
                &mut self.unsettled_fee_bits,
            )? {
                Ok((claimed_amount, fee_burned, new_pocket_balance)) => {
                    self.stealth_memos.remove(&one_time_address);
                    self.ledger.flush_wal()?;
                    broadcast_reliable(
                        &mut self.endpoint,
                        &mut self.sessions,
                        &mut self.gossip_outbox,
                        None,
                        &P2pMessage::GossipStealthClaim {
                            one_time_address,
                            claimant_pocket,
                            claimant_pubkey,
                            spend_pub,
                            kdf,
                            claim_signature,
                        },
                    );
                    let _ = send_rpc_reply(
                        &mut self.endpoint,
                        src,
                        &NodeRpcResponse::StealthClaimReceipt {
                            accepted: true,
                            claimed_amount,
                            fee_burned,
                            new_pocket_balance,
                            new_state_root: self.ledger.state_merkle_root(),
                            message: "stealth UTXO claimed & gossiped".to_owned(),
                        },
                    );
                }
                Err(reason) => {
                    let _ = send_rpc_reply(
                        &mut self.endpoint,
                        src,
                        &NodeRpcResponse::StealthClaimReceipt {
                            accepted: false,
                            claimed_amount: Amount::ZERO,
                            fee_burned: Amount::ZERO,
                            new_pocket_balance: Amount::ZERO,
                            new_state_root: self.ledger.state_merkle_root(),
                            message: reason,
                        },
                    );
                }
            }
        }
        Ok(Flow::Continue)
    }
}

fn derive_epoch_seed(network: NetworkProfile, epoch: EpochId, prev_state_root: &Hash32) -> Hash32 {
    if epoch == EpochId(0) {
        domain_hash(
            "XCR.MESH.EPOCH0_SEED.V1",
            &[
                network.chain_id().as_bytes(),
                b"Credits-Fair-Genesis-Epoch-0",
            ],
        )
    } else {
        domain_hash(
            "XCR.MESH.NEXT_EPOCH_SEED.V1",
            &[
                network.chain_id().as_bytes(),
                &epoch.0.to_le_bytes(),
                prev_state_root.as_bytes(),
            ],
        )
    }
}

thread_local! {
    /// Scratchpad reused to recompute wallet-submitted earn-only shares (one per node thread).
    static EARN_ONLY_PAD: std::cell::RefCell<Vec<u64>> = const { std::cell::RefCell::new(Vec::new()) };
    /// Recent earn-only submissions per sender: (window start, count).
    static EARN_ONLY_SENDERS: std::cell::RefCell<BTreeMap<std::net::IpAddr, (Instant, u32)>> =
        const { std::cell::RefCell::new(BTreeMap::new()) };
    /// Recent non-loopback Pocket registrations per IP: (window start, count).
    static POCKET_REG_SENDERS: std::cell::RefCell<BTreeMap<std::net::IpAddr, (Instant, u32)>> =
        const { std::cell::RefCell::new(BTreeMap::new()) };
}

/// Most earn-only share submissions one address may make per minute. A phone needs a few per
/// epoch (it keeps only its two best), so this is generous for wallets and bounds the VM runs
/// anyone can make a node do.
const EARN_ONLY_SUBMISSIONS_PER_MINUTE: u32 = 30;
const POCKET_REGISTRATIONS_PER_MINUTE: u32 = 12;

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn current_utc_day() -> u64 {
    current_unix_secs() / 86_400
}

/// Counts a submission from `ip` and says whether it's within the per-minute allowance.
fn earn_only_submission_allowed(ip: std::net::IpAddr, now: Instant) -> bool {
    EARN_ONLY_SENDERS.with(|senders| {
        let mut senders = senders.borrow_mut();
        // Forget senders whose window has passed, so the map stays small.
        senders.retain(|_, (start, _)| now.duration_since(*start) < Duration::from_secs(60));
        let entry = senders.entry(ip).or_insert((now, 0));
        entry.1 += 1;
        entry.1 <= EARN_ONLY_SUBMISSIONS_PER_MINUTE
    })
}

fn pocket_registration_allowed(ip: std::net::IpAddr, now: Instant) -> bool {
    POCKET_REG_SENDERS.with(|senders| {
        let mut senders = senders.borrow_mut();
        senders.retain(|_, (start, _)| now.duration_since(*start) < Duration::from_secs(60));
        let entry = senders.entry(ip).or_insert((now, 0));
        entry.1 += 1;
        entry.1 <= POCKET_REGISTRATIONS_PER_MINUTE
    })
}

/// Share authors that run a node and can vote: everyone except authors with only earn-only
/// work (phones), who are paid but never coordinate a seal or count toward the bootstrap quorum.
fn voting_author_count(
    share_dag: &EpochShareDag,
    share_meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
) -> usize {
    share_meta
        .keys()
        .filter(|a| !share_dag.is_earn_only_author(a))
        .count()
}

/// The reward address this node's own shares commit to under `rules`: its reward key's, once
/// shares are reward-bound ([`ProtocolRules::reward_bound_shares`]).
fn own_share_reward(rules: &ProtocolRules, reward_pk: &PublicKey) -> Option<Address> {
    rules.reward_bound_shares.then(|| reward_pk.to_address())
}

/// Whether `share`'s rewards may be paid to `reward_pk` under `rules`. With reward-bound shares
/// ([`ProtocolRules::reward_bound_shares`]) only the miner chooses: a share whose work commits to
/// a reward address pays only the key with that address, and a share committing to none pays
/// only its author's own key. So no node that relays, syncs or seals a share can redirect it.
fn share_reward_key_allowed(
    rules: &ProtocolRules,
    share: &ComputeShare,
    author_pk: &PublicKey,
    reward_pk: &PublicKey,
) -> bool {
    match (rules.reward_bound_shares, share.reward) {
        (true, Some(reward)) => reward_pk.to_address() == reward,
        (true, None) => reward_pk == author_pk,
        // Before the rule, work committing to a reward address is a kind no node takes yet.
        (false, Some(_)) => false,
        (false, None) => true,
    }
}

/// Takes a share heard from a peer (gossip or catch-up sync) into the epoch's Share-DAG, and its
/// author and reward keys into `share_meta`, when: it's for `active_epoch`; `author_pk` is its
/// author's; its reward key is one its miner chose ([`share_reward_key_allowed`]); the keys match
/// those of the author's other shares this epoch; and its work verifies and improves the author's
/// best shares. Returns whether it was taken. A copy naming another reward key is refused without
/// touching the miner's entry, so the miner is still paid.
fn take_peer_share(
    rules: &RuleSchedule,
    active_epoch: EpochId,
    share_dag: &mut EpochShareDag,
    share_meta: &mut BTreeMap<Address, (PublicKey, PublicKey)>,
    share: &ComputeShare,
    author_pk: PublicKey,
    reward_pk: PublicKey,
) -> bool {
    if share.epoch != active_epoch
        || author_pk.to_address() != share.author
        || !share_reward_key_allowed(rules.rules_at(share.epoch), share, &author_pk, &reward_pk)
        || share_meta
            .get(&share.author)
            .is_some_and(|keys| *keys != (author_pk, reward_pk))
        || share_dag.upsert_best_cpu_share(share.clone()) != Ok(true)
    {
        return false;
    }
    share_meta.insert(share.author, (author_pk, reward_pk));
    true
}

/// Steps down the distinct-author floor (`configured_min`, normally `3`) after prolonged
/// unsealed silence so extreme node attrition (down to `2` or even `1` surviving node on Earth)
/// never freezes epoch sealing or prevents resizing the active committee to the surviving peers.
fn effective_min_quorum_peers(
    configured_min: usize,
    elapsed_in_epoch: Duration,
    epoch_interval: Duration,
) -> usize {
    if configured_min <= 1 {
        return configured_min;
    }
    let step_to_one = epoch_interval
        .saturating_mul(3)
        .max(Duration::from_millis(3));
    let step_to_two = epoch_interval
        .saturating_mul(2)
        .max(Duration::from_millis(2));
    if elapsed_in_epoch >= step_to_one {
        1
    } else if elapsed_in_epoch >= step_to_two {
        configured_min.min(2)
    } else {
        configured_min
    }
}

fn is_epoch_seal_coordinator(
    local_address: Address,
    active_epoch: EpochId,
    committee: &Option<QuorumCommittee>,
    share_dag: &EpochShareDag,
    share_meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
    epoch_started_at: Instant,
    epoch_interval: Duration,
) -> bool {
    if active_epoch == EpochId(0) || committee.is_none() {
        let Some(rank) = share_meta
            .keys()
            .filter(|a| !share_dag.is_earn_only_author(a))
            .position(|&addr| addr == local_address)
        else {
            return false;
        };
        return epoch_started_at.elapsed() >= Duration::from_secs((rank as u64).saturating_mul(12));
    }
    if let Some(comm) = committee {
        if let Some(rank) = comm
            .members()
            .iter()
            .position(|m| m.address == local_address)
        {
            // Primary (`rank == 0`) seals at `epoch_interval`; backups stagger by +8s per rank:
            return epoch_started_at.elapsed()
                >= epoch_interval
                    .saturating_add(Duration::from_secs((rank as u64).saturating_mul(8)));
        }
        // Fallback (`docs/LONG_TERM_SUSTAINABILITY.md` #12): if every elected committee member is
        // offline past the full committee stagger window, active non-earn-only Share-DAG miners
        // take over deterministically by canonical address rank so a 100% committee blackout never
        // freezes epoch progression:
        let Some(share_rank) = share_meta
            .keys()
            .filter(|a| !share_dag.is_earn_only_author(a))
            .position(|&addr| addr == local_address)
        else {
            return false;
        };
        let comm_window_secs = (comm.members().len() as u64)
            .saturating_mul(8)
            .saturating_add(16);
        return epoch_started_at.elapsed()
            >= epoch_interval
                .saturating_add(Duration::from_secs(comm_window_secs))
                .saturating_add(Duration::from_secs((share_rank as u64).saturating_mul(12)));
    }
    false
}

fn collect_ordered_shares(
    share_dag: &EpochShareDag,
    share_meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
) -> Vec<(ComputeShare, PublicKey, PublicKey)> {
    // Preserve exact Share-DAG topological order and parent links (`sh.parents` is NEVER mutated,
    // so `sh.check_share_id()` always holds!), bounded by `MAX_EPOCH_SEAL_SHARES` (`512`).
    let mut out = Vec::with_capacity(share_dag.shares().len().min(MAX_EPOCH_SEAL_SHARES));
    for sh in share_dag.shares() {
        if out.len() >= MAX_EPOCH_SEAL_SHARES {
            break;
        }
        if let Some(&(val_pk, rew_pk)) = share_meta.get(&sh.author) {
            out.push((sh.clone(), val_pk, rew_pk));
        }
    }
    out
}

/// Stateless catch-up-safe `Q8.8` PoNC admission difficulty derived deterministically from
/// `rules` and the prior epoch's `prev_sealed` shares (`docs/LONG_TERM_SUSTAINABILITY.md` §3).
fn derive_epoch_difficulty_q8(
    rules: &ProtocolRules,
    prev_sealed: &[(ComputeShare, PublicKey, PublicKey)],
) -> u32 {
    let floor_q8 = rules
        .min_cpu_zero_bits
        .saturating_mul(DIFFICULTY_Q8_ONE_BIT);
    if !rules.dynamic_ponc_difficulty || prev_sealed.len() <= DEFAULT_TARGET_EPOCH_SHARES {
        return floor_q8;
    }
    let mut cpu_q8s: Vec<u32> = prev_sealed
        .iter()
        .filter_map(|(sh, _, _)| match &sh.work {
            WorkProof::CpuVm { digest, .. } | WorkProof::EarnOnlyCpu { digest, .. } => {
                Some(digest_difficulty_q8(digest))
            }
            _ => None,
        })
        .collect();
    if cpu_q8s.len() <= DEFAULT_TARGET_EPOCH_SHARES {
        return floor_q8;
    }
    cpu_q8s.sort_unstable_by(|a, b| b.cmp(a));
    let cutoff_q8 = cpu_q8s[DEFAULT_TARGET_EPOCH_SHARES - 1];
    floor_q8.saturating_add(cutoff_q8.saturating_sub(floor_q8) / 2)
}

/// An empty Share-DAG for `epoch`, checking shares with the PoNC difficulty, work-class cap, and
/// VM profile in force at that epoch given the prior epoch's `prev_sealed` shares.
fn new_share_dag_with_history(
    rules: &RuleSchedule,
    epoch: EpochId,
    seed: Hash32,
    prev_sealed: &[(ComputeShare, PublicKey, PublicKey)],
) -> EpochShareDag {
    let r = rules.rules_at(epoch);
    let min_q8 = derive_epoch_difficulty_q8(r, prev_sealed);
    EpochShareDag::new(epoch, seed, r.min_cpu_zero_bits, r.ponc_vm)
        .with_work_gates(r.earn_only_cpu_enabled, r.recursive_zk_fold_enabled)
        .with_min_difficulty_q8(min_q8)
        .with_max_zk_share_bps(r.max_zk_work_share_bps)
}

/// An empty Share-DAG for `epoch`, checking shares with the base PoNC difficulty and VM profile in
/// force at that epoch.
fn new_share_dag(rules: &RuleSchedule, epoch: EpochId, seed: Hash32) -> EpochShareDag {
    new_share_dag_with_history(rules, epoch, seed, &[])
}

const LAST_SEAL_SHARES_FILE: &str = "last_seal_shares.bin";

fn save_last_seal_shares(
    data_dir: &Path,
    epoch: EpochId,
    shares: &[(ComputeShare, PublicKey, PublicKey)],
) {
    if shares.is_empty() {
        return;
    }
    let msg = P2pMessage::EpochSeal {
        epoch,
        settled_fees: Amount::ZERO,
        shares: shares.iter().take(MAX_EPOCH_SEAL_SHARES).cloned().collect(),
    };
    let tmp = data_dir.join("last_seal_shares.bin.tmp");
    if fs::write(&tmp, msg.encode()).is_ok() {
        let _ = fs::rename(&tmp, data_dir.join(LAST_SEAL_SHARES_FILE));
    }
}

fn load_last_seal_shares(data_dir: &Path) -> Vec<(ComputeShare, PublicKey, PublicKey)> {
    let Ok(bytes) = fs::read(data_dir.join(LAST_SEAL_SHARES_FILE)) else {
        return Vec::new();
    };
    match P2pMessage::decode(&bytes) {
        Some(P2pMessage::EpochSeal { shares, .. }) => shares,
        _ => Vec::new(),
    }
}

fn share_pow_and_author_plausible(
    rules: &RuleSchedule,
    sh: &ComputeShare,
    vpk: &PublicKey,
    rpk: &PublicKey,
) -> bool {
    if vpk.to_address() != sh.author
        || sh.verified_weight == 0
        || !sh.has_canonical_id()
        || !share_reward_key_allowed(rules.rules_at(sh.epoch), sh, vpk, rpk)
    {
        return false;
    }
    let r_sh = rules.rules_at(sh.epoch);
    let min_z = if r_sh.dynamic_ponc_difficulty {
        r_sh.min_cpu_zero_bits
            .min(EMERGENCY_MIN_DIFFICULTY_Q8 / DIFFICULTY_Q8_ONE_BIT)
    } else {
        r_sh.min_cpu_zero_bits
    };
    match &sh.work {
        WorkProof::CpuVm { digest, .. } | WorkProof::EarnOnlyCpu { digest, .. } => {
            digest.leading_zeros() >= min_z
                && sh.verified_weight <= canonical_cpu_share_weight(digest, min_z)
        }
        WorkProof::RecursiveZkState {
            verified_tx_count,
            proof_digest,
            ..
        } => {
            proof_digest.leading_zeros() >= MIN_ZK_ZERO_BITS
                && sh.verified_weight
                    == xcr_ponc::canonical_zk_share_weight(
                        proof_digest,
                        *verified_tx_count,
                        MIN_ZK_ZERO_BITS,
                    )
        }
        WorkProof::EdgeRelay { .. } => false,
    }
}

fn is_votable_contract_mutation(req: &NodeRpcRequest) -> bool {
    !matches!(
        req,
        NodeRpcRequest::GetStatus
            | NodeRpcRequest::GetNetworkTelemetry
            | NodeRpcRequest::GetPeers { .. }
            | NodeRpcRequest::GetMiningJob
            | NodeRpcRequest::SubmitEarnOnlyShare { .. }
            | NodeRpcRequest::RegisterPocket { .. }
            | NodeRpcRequest::GetPocket { .. }
            | NodeRpcRequest::SubmitBulletproofFastPay { .. }
            | NodeRpcRequest::GetLightAccountProof { .. }
            | NodeRpcRequest::ShutdownDaemon
            | NodeRpcRequest::UnlockMainnetGenesis { .. }
            | NodeRpcRequest::UnlockGenesisWithHeaders { .. }
            | NodeRpcRequest::SeedNodeReleaseChunk(_)
            | NodeRpcRequest::GetNodeUpdateStatus
            | NodeRpcRequest::AnnounceStealthOutput { .. }
            | NodeRpcRequest::AnnounceStealthOutputV2 { .. }
            | NodeRpcRequest::GetStealthOutputs
            | NodeRpcRequest::GetStealthOutputsV2
            | NodeRpcRequest::GetStealthOutputsAfter { .. }
            | NodeRpcRequest::PublishStealthAddress { .. }
            | NodeRpcRequest::LookupStealthAddress { .. }
            | NodeRpcRequest::ClaimStealthUtxo { .. }
            | NodeRpcRequest::InspectQuery { .. }
            | NodeRpcRequest::GetHtlcs
            | NodeRpcRequest::GetHtlcById { .. }
            | NodeRpcRequest::GetPayChannels
            | NodeRpcRequest::GetSwapOffers
            | NodeRpcRequest::GetTokenBalances { .. }
            | NodeRpcRequest::GetSupplyAndContractsSummary
            | NodeRpcRequest::GetOrderBook { .. }
            | NodeRpcRequest::ResolveHandle { .. }
            | NodeRpcRequest::GetDeedsAndEndorsements { .. }
            | NodeRpcRequest::LookupDeedOrEndorsement { .. }
            | NodeRpcRequest::GetDepositFilter { .. }
            | NodeRpcRequest::GetPollSummary
            | NodeRpcRequest::GetPqPoolNotes { .. }
            | NodeRpcRequest::CheckPqNullifiers { .. }
            | NodeRpcRequest::GetPoolsAndPrices
            | NodeRpcRequest::GetLimitedKeyStates { .. }
            | NodeRpcRequest::GetOfflineAllowances { .. }
            | NodeRpcRequest::ListOfflineAllowances { .. }
            | NodeRpcRequest::GetGuardianKey { .. }
            | NodeRpcRequest::GetFamilyPocket { .. }
            | NodeRpcRequest::GetCancellableSends { .. }
            | NodeRpcRequest::WithCookie { .. }
            | NodeRpcRequest::WithAdminToken { .. }
    ) && !crate::vault_and_legacy::is_vault_or_legacy_read_rpc(req)
}

#[allow(clippy::too_many_arguments)]
fn apply_epoch_seal(
    network: NetworkProfile,
    rules: &RuleSchedule,
    sealing_epoch: EpochId,
    settled_fees: Amount,
    sealed_shares: &[(ComputeShare, PublicKey, PublicKey)],
    active_epoch: &mut EpochId,
    active_epoch_seed: &mut Hash32,
    share_dag: &mut EpochShareDag,
    share_meta: &mut BTreeMap<Address, (PublicKey, PublicKey)>,
    unsettled_fee_bits: &mut i64,
    endurance_pool: &mut SecurityEndurancePool,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    data_dir: Option<&Path>,
    committee: &mut Option<QuorumCommittee>,
    cumulative_ponc_work: &mut u128,
    last_seal_shares: &mut Vec<(ComputeShare, PublicKey, PublicKey)>,
    epoch_started_at: &mut Instant,
    has_mined_current_epoch: &mut bool,
) -> io::Result<()> {
    let r_sealing = rules.rules_at(sealing_epoch);
    let verify_q8 = if r_sealing.dynamic_ponc_difficulty
        && sealed_shares.len() < DEFAULT_TARGET_EPOCH_SHARES / 2
    {
        EMERGENCY_MIN_DIFFICULTY_Q8.min(
            r_sealing
                .min_cpu_zero_bits
                .saturating_mul(DIFFICULTY_Q8_ONE_BIT),
        )
    } else {
        derive_epoch_difficulty_q8(r_sealing, last_seal_shares)
    };
    let mut verified_dag =
        new_share_dag(rules, sealing_epoch, *active_epoch_seed).with_min_difficulty_q8(verify_q8);
    let mut directory = Vec::with_capacity(sealed_shares.len());
    let mut reward_pks: BTreeMap<Address, PublicKey> = BTreeMap::new();

    // One reward key per author, so a seal can't pay an author's shares to different keys.
    let mut keys_named: BTreeMap<Address, &PublicKey> = BTreeMap::new();
    for (sh, _, rew_pk) in sealed_shares {
        if keys_named
            .insert(sh.author, rew_pk)
            .is_some_and(|earlier| earlier != rew_pk)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "EpochSeal names two reward keys for one share author",
            ));
        }
    }

    let mut remaining: Vec<(ComputeShare, PublicKey, PublicKey)> = sealed_shares.to_vec();
    while !remaining.is_empty() {
        let before = remaining.len();
        let mut next_pass = Vec::new();
        for (sh, val_pk, rew_pk) in remaining {
            if sh.epoch != sealing_epoch || val_pk.to_address() != sh.author {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid share author or epoch in EpochSeal",
                ));
            }
            // The coordinator chooses which shares to seal, but not where their rewards go.
            if !share_reward_key_allowed(rules.rules_at(sealing_epoch), &sh, &val_pk, &rew_pk) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "share in EpochSeal pays a reward key its miner didn't choose",
                ));
            }
            let parents_ready = sh.parents.iter().all(|p| {
                verified_dag
                    .shares()
                    .iter()
                    .any(|existing| &existing.id == p)
            });
            if parents_ready {
                verified_dag.submit_share(sh.clone()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "EpochSeal PoNC proof invalid")
                })?;
                if !reward_pks.contains_key(&sh.author) {
                    directory.push((sh.author, val_pk, 165u16));
                }
                reward_pks.insert(sh.author, rew_pk);
            } else {
                next_pass.push((sh, val_pk, rew_pk));
            }
        }
        if next_pass.len() == before {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "EpochSeal contains unresolvable Share-DAG parent",
            ));
        }
        remaining = next_pass;
    }
    // Authors with only earn-only work (phones) are paid below but are never committee
    // candidates: they don't run a node, so they couldn't vote if drawn.
    directory.retain(|(addr, _, _)| !verified_dag.is_earn_only_author(addr));
    directory.sort_by_key(|(addr, _, _)| *addr);

    let drip = endurance_pool.drip_for_epoch();
    let settlement = verified_dag.settle_epoch_with_endurance(settled_fees, drip);
    endurance_pool.deposit(settlement.endurance_deposited);
    *unsettled_fee_bits = unsettled_fee_bits.saturating_sub(settled_fees.bits() as i64);

    let mut batch_records = Vec::with_capacity(1 + settlement.payouts.len());
    let payouts_vec: Vec<(Address, Amount)> = settlement
        .payouts
        .iter()
        .map(|&(a, amt, _)| (a, amt))
        .collect();
    // Per-tx 1-RTT finality already subtracted `fee_burned` immediately, so `burned_fees` here is 0:
    batch_records.push(WalRecord::RecordEpochSettlement {
        epoch: sealing_epoch,
        minted_emission: settlement.minted_emission,
        worker_fees: settlement.worker_fee_pool,
        burned_fees: Amount::ZERO,
        payouts: payouts_vec,
    });

    // Auto-credit each miner's `miner.wallet` `Spending Pocket` directly at Layer 1!
    for &(validator_addr, reward_amt, _) in &settlement.payouts {
        if reward_amt.is_zero() {
            continue;
        }
        if let Some(&rew_pk) = reward_pks.get(&validator_addr) {
            let rew_addr = rew_pk.to_address();
            let mut next_pocket = ledger.pockets.get(&rew_addr).map_or_else(
                || PocketState::new(Amount::ZERO, Amount::from_credits(250).unwrap()),
                |sp| sp.state.clone(),
            );
            let _ = next_pocket.credit(reward_amt);
            batch_records.push(WalRecord::UpsertPocket {
                address: rew_addr,
                public_key: rew_pk,
                state: next_pocket,
            });
        }
    }
    ledger.append_batch(batch_records)?;
    let epoch_work_sum: u128 = verified_dag
        .shares()
        .iter()
        .map(|s| u128::from(s.verified_weight.max(1)))
        .sum();
    *cumulative_ponc_work = cumulative_ponc_work.saturating_add(epoch_work_sum.max(1));
    *last_seal_shares = sealed_shares.to_vec();
    if let Some(dir) = data_dir {
        save_last_seal_shares(dir, sealing_epoch, sealed_shares);
    }

    let next_epoch = EpochId(sealing_epoch.0 + 1);
    crate::vault_and_legacy::advance_legacy_policies_at_epoch(
        ledger,
        stealth_announcements,
        data_dir,
        next_epoch,
    )?;

    let now_prune = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let _ = ledger.prune_closed_contracts(now_prune, 3_600);
    if sealing_epoch.0 > 0 && sealing_epoch.0.is_multiple_of(50) {
        let _ = ledger.compact_checkpoint();
    }

    // Weighted lottery of at most 21 members, seeded by the epoch seed every node shares.
    let lottery_seed = *active_epoch_seed;
    *committee = Some(QuorumCommittee::elect_by_weighted_lottery_capped(
        next_epoch,
        &settlement,
        &directory,
        &lottery_seed,
        rules.rules_at(next_epoch).max_committee_members,
    ));
    let mut seal_commitment_bytes = Vec::with_capacity(40 + sealed_shares.len() * 32);
    seal_commitment_bytes.extend_from_slice(active_epoch_seed.as_bytes());
    seal_commitment_bytes.extend_from_slice(&settled_fees.bits().to_le_bytes());
    let mut sorted_ids: Vec<Hash32> = sealed_shares.iter().map(|(sh, _, _)| sh.id).collect();
    sorted_ids.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    for id in &sorted_ids {
        seal_commitment_bytes.extend_from_slice(id.as_bytes());
    }
    let seal_digest = domain_hash("XCR.MESH.SEAL_COMMIT.V1", &[&seal_commitment_bytes]);

    *active_epoch = next_epoch;
    *active_epoch_seed = derive_epoch_seed(network, next_epoch, &seal_digest);
    *share_dag =
        new_share_dag_with_history(rules, *active_epoch, *active_epoch_seed, last_seal_shares);
    share_meta.clear();
    PONC_LOCAL_EPOCH_WEIGHT.store(0, Ordering::Relaxed);
    *epoch_started_at = Instant::now();
    *has_mined_current_epoch = false;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn build_sync_items(
    active_epoch: EpochId,
    active_epoch_seed: Hash32,
    endurance_pool: &SecurityEndurancePool,
    unsettled_fee_bits: i64,
    committee: &Option<QuorumCommittee>,
    share_dag: &EpochShareDag,
    share_meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
    ledger: &PersistentLedger,
    cumulative_ponc_work: u128,
    last_seal_shares: &[(ComputeShare, PublicKey, PublicKey)],
) -> Vec<SyncItem> {
    let mut items = Vec::with_capacity(2 + ledger.pockets.len() + ledger.stealth_utxos.len() + 8);
    items.push(SyncItem::Header {
        active_epoch,
        settled_epoch: ledger.latest_epoch,
        active_epoch_seed,
        circulating_supply: ledger.circulating_supply,
        total_burned: ledger.total_burned,
        endurance_balance: endurance_pool.balance,
        unsettled_fee_bits,
    });
    if let Some(comm) = committee {
        for m in comm.members() {
            items.push(SyncItem::CommitteeMember {
                address: m.address,
                public_key: m.public_key,
                weight: m.weight,
            });
            if let Some(bundle) = comm.key_bundle(&m.address) {
                items.push(SyncItem::ValidatorKeyBundle(bundle.clone()));
            }
        }
    }
    for sh in share_dag.shares() {
        if let Some(&(val_pk, rew_pk)) = share_meta.get(&sh.author) {
            items.push(SyncItem::ActiveShare {
                share: sh.clone(),
                author_pubkey: val_pk,
                reward_pubkey: rew_pk,
            });
        }
    }
    for (&address, sp) in &ledger.pockets {
        items.push(SyncItem::Pocket {
            address,
            public_key: sp.public_key,
            state: sp.state.clone(),
        });
    }
    for (&address, bundle) in &ledger.key_bundles {
        items.push(SyncItem::KeyBundle {
            address,
            bundle: bundle.clone(),
        });
    }
    for (&address, &amount) in &ledger.stealth_utxos {
        items.push(SyncItem::StealthUtxo { address, amount });
    }
    for &nullifier in &ledger.spent_nullifiers {
        items.push(SyncItem::SpentNullifier(nullifier));
    }
    // Every contract's state, as the same records WAL compaction writes. They are anchored to a
    // transaction id the joiner already gets as both spent and finalized, so applying them
    // changes nothing but the contract state.
    let anchor = ledger
        .spent_nullifiers
        .iter()
        .find(|h| ledger.finalized_txs.contains(h))
        .or_else(|| ledger.spent_nullifiers.iter().next())
        .copied();
    for rec in ledger.contract_snapshot_records(anchor) {
        items.push(SyncItem::ContractRecord(rec.to_tagged_bytes()));
    }
    for (&address, &amount) in &ledger.miner_balances {
        items.push(SyncItem::MinerBalance { address, amount });
    }
    for &tx_id in &ledger.finalized_txs {
        items.push(SyncItem::FinalizedTx(tx_id));
    }
    items.push(SyncItem::EpochProof {
        state_root: ledger.state_merkle_root(),
        cumulative_work: cumulative_ponc_work,
        seal_shares: last_seal_shares
            .iter()
            .take(MAX_EPOCH_SEAL_SHARES)
            .cloned()
            .collect(),
    });
    items
}

/// Parses a peer's contract-state records (see `build_sync_items`). `None` if any record
/// doesn't parse: a newer release wrote it, or it is of a retired kind
/// ([`xcr_storage::is_retired_wal_tag`]), and importing the rest without it would leave this node
/// with wrong contract state.
fn parse_synced_contracts(records: &[Vec<u8>]) -> Option<Vec<WalRecord>> {
    records
        .iter()
        .map(|raw| WalRecord::from_tagged_bytes(raw))
        .collect()
}

/// Applies parsed contract-state records after a catch-up sync, through the normal WAL apply.
fn import_synced_contracts(
    ledger: &mut PersistentLedger,
    records: Vec<WalRecord>,
) -> io::Result<()> {
    for rec in records {
        ledger.append_nosync(rec)?;
    }
    Ok(())
}

/// Loads this node's peer and validator identity, or makes one.
///
/// An identity made by an earlier build is guessable (`docs/QUANTUM_READINESS.md` §3.4): anyone
/// could sign votes as this validator. It holds no money and committees are elected afresh each
/// epoch, so it is replaced automatically; the old file is kept beside it for reference.
fn load_or_create_node_identity(data_dir: &Path) -> io::Result<PeerIdentity> {
    let key_path = data_dir.join("node_identity.bin");
    if key_path.exists() {
        let raw = fs::read(&key_path)?;
        if raw.len() == 40 && raw[..8] == NODE_KEY_MAGIC {
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&raw[8..40]);
            if xcr_sdk::is_current_seed(&seed) {
                return Ok(PeerIdentity::from_seed(seed));
            }
            let old = data_dir.join("node_identity.earlier-build.bin");
            fs::rename(&key_path, &old)?;
            println!(
                "Replaced this node's identity: it was made by an earlier build and could be guessed. The old key is in {}.",
                old.display()
            );
        }
    }
    let seed = xcr_sdk::new_master_seed();
    let mut out = Vec::with_capacity(40);
    out.extend_from_slice(&NODE_KEY_MAGIC);
    out.extend_from_slice(&seed);
    fs::write(&key_path, out)?;
    Ok(PeerIdentity::from_seed(seed))
}

/// Loads or creates `<data_dir>/miner.wallet` in standard `XCRSEED1` format so solo laptop miners
/// can spend their continuous 60-second epoch rewards directly with `xcr-cli`.
///
/// A miner wallet made by an earlier build is guessable. It may hold rewards, so it is never
/// replaced silently: on mainnet the node refuses to mine into it, and elsewhere it warns.
fn load_or_create_miner_wallet_pubkey(
    data_dir: &Path,
    network: NetworkProfile,
) -> io::Result<PublicKey> {
    let wallet_path = data_dir.join("miner.wallet");
    let master = if wallet_path.exists() {
        let raw = fs::read(&wallet_path)?;
        if raw.len() == 40 && raw[..8] == WALLET_FILE_MAGIC {
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&raw[8..40]);
            if !xcr_sdk::is_current_seed(&seed) {
                let fix = format!(
                    "{} was made by an earlier build and its key can be guessed. Move its money with `xcr-cli move-wallet --wallet {} --new-wallet <new file>`, then delete it so the node makes a new one",
                    wallet_path.display(),
                    wallet_path.display()
                );
                if network == NetworkProfile::Mainnet {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, fix));
                }
                println!("Warning: {fix}.");
            }
            seed
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupted miner.wallet header",
            ));
        }
    } else {
        let seed = xcr_sdk::new_master_seed();
        let mut buf = Vec::with_capacity(40);
        buf.extend_from_slice(&WALLET_FILE_MAGIC);
        buf.extend_from_slice(&seed);
        fs::write(&wallet_path, buf)?;
        seed
    };
    // The key for this network ([`xcr_sdk::network_seed`]): `xcr-cli --testnet` (or `--devnet`)
    // spends from the same file with the same key.
    let pocket_seed = xcr_sdk::pocket_secret(&xcr_sdk::network_seed(&master, network));
    Ok(Keypair::from_seed(xcr_sdk::ACCOUNT_SCHEME, pocket_seed).public_key())
}

fn initiate_handshake(
    endpoint: &mut UdpQuicEndpoint,
    identity: &PeerIdentity,
    target_addr: SocketAddr,
    pending: &mut BTreeMap<SocketAddr, (InitiatorHandshake, Instant)>,
    counter: &mut u64,
) -> io::Result<()> {
    *counter = counter.wrapping_add(1);
    let ent = domain_hash(
        "XCR.MESH.HS_INIT.V1",
        &[
            &counter.to_le_bytes(),
            &target_addr.port().to_le_bytes(),
            &xcr_crypto::os_random_32(),
        ],
    )
    .0;
    let (state, init_msg) = InitiatorHandshake::start(identity, &ent);
    pending.insert(target_addr, (state, Instant::now()));
    let payload = P2pHandshakePacket::Init(init_msg).encode();
    endpoint.send_1rtt_raw(target_addr, ChannelTag::P2pHandshake, &payload)?;
    Ok(())
}

fn send_encrypted(
    endpoint: &mut UdpQuicEndpoint,
    sessions: &mut BTreeMap<SocketAddr, EstablishedPeer>,
    peer_addr: SocketAddr,
    msg: &P2pMessage,
) -> io::Result<()> {
    if let Some(peer) = sessions.get_mut(&peer_addr) {
        let sealed = peer.cipher.seal(&msg.encode());
        endpoint.send_1rtt_raw(peer_addr, ChannelTag::P2pEncryptedMesh, &sealed)?;
    }
    Ok(())
}

/// How long to wait for a gossip acknowledgement before sending the message again.
const GOSSIP_RETRY: Duration = Duration::from_millis(400);
/// Sends of one gossip message to one peer before giving up on it.
const GOSSIP_ATTEMPTS: u8 = 6;
/// Unacknowledged gossip kept at once, across peers; the oldest is dropped beyond this.
const MAX_PENDING_GOSSIP: usize = 4_096;
/// Gossip ids remembered per node to drop duplicates (retransmits whose ack was lost).
const SEEN_GOSSIP: usize = 8_192;

/// Reliable delivery for state gossip: account registrations, contract operations (including
/// private-pool transactions) and stealth announcements.
///
/// These were sent once, and a lost datagram lost the whole message: a private-pool
/// transaction is about 50 KB, 45 datagrams, and nothing else ever repaired it, so a peer could
/// miss it for good (`docs/CODE_EFFICIENCY_AND_QUALITY.md` §5.5). Now each copy carries an id;
/// the receiver acknowledges it and drops duplicates, and the sender sends it again every
/// [`GOSSIP_RETRY`] until it is acknowledged or [`GOSSIP_ATTEMPTS`] are used up. Each attempt is
/// sealed afresh, so the session cipher's replay window never rejects a retransmission.
struct GossipOutbox {
    next_id: u64,
    pending: BTreeMap<(SocketAddr, u64), PendingGossip>,
    seen: BTreeSet<(SocketAddr, u64)>,
    seen_order: VecDeque<(SocketAddr, u64)>,
}

struct PendingGossip {
    payload: Arc<Vec<u8>>,
    sent_at: Instant,
    attempts: u8,
}

impl GossipOutbox {
    fn new(first_id: u64) -> Self {
        Self {
            next_id: first_id,
            pending: BTreeMap::new(),
            seen: BTreeSet::new(),
            seen_order: VecDeque::new(),
        }
    }

    /// Records a message sent to `peer` and returns its id.
    fn track(&mut self, peer: SocketAddr, payload: Arc<Vec<u8>>, now: Instant) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        if self.pending.len() >= MAX_PENDING_GOSSIP
            && let Some(oldest) = self
                .pending
                .iter()
                .min_by_key(|(_, p)| p.sent_at)
                .map(|(k, _)| *k)
        {
            self.pending.remove(&oldest);
        }
        self.pending.insert(
            (peer, id),
            PendingGossip {
                payload,
                sent_at: now,
                attempts: 1,
            },
        );
        id
    }

    fn acked(&mut self, peer: SocketAddr, id: u64) {
        self.pending.remove(&(peer, id));
    }

    /// `true` the first time `(peer, id)` arrives; `false` for a retransmitted duplicate.
    fn first_delivery(&mut self, peer: SocketAddr, id: u64) -> bool {
        if !self.seen.insert((peer, id)) {
            return false;
        }
        self.seen_order.push_back((peer, id));
        while self.seen_order.len() > SEEN_GOSSIP {
            if let Some(old) = self.seen_order.pop_front() {
                self.seen.remove(&old);
            }
        }
        true
    }

    /// Messages to send again now; gives up on those that have used all their attempts.
    fn due(&mut self, now: Instant) -> Vec<(SocketAddr, P2pMessage)> {
        self.pending.retain(|_, p| {
            p.attempts < GOSSIP_ATTEMPTS || now.saturating_duration_since(p.sent_at) < GOSSIP_RETRY
        });
        let mut out = Vec::new();
        for (&(peer, id), p) in &mut self.pending {
            if now.saturating_duration_since(p.sent_at) >= GOSSIP_RETRY {
                p.sent_at = now;
                p.attempts += 1;
                out.push((
                    peer,
                    P2pMessage::ReliableGossip {
                        id,
                        payload: (*p.payload).clone(),
                    },
                ));
            }
        }
        out
    }
}

/// Sends state gossip to every session except `exclude`, each copy tracked until acknowledged.
fn broadcast_reliable(
    endpoint: &mut UdpQuicEndpoint,
    sessions: &mut BTreeMap<SocketAddr, EstablishedPeer>,
    outbox: &mut GossipOutbox,
    exclude: Option<SocketAddr>,
    msg: &P2pMessage,
) {
    let payload = Arc::new(msg.encode());
    let now = Instant::now();
    let targets: Vec<SocketAddr> = sessions
        .keys()
        .copied()
        .filter(|&a| Some(a) != exclude)
        .collect();
    for addr in targets {
        let id = outbox.track(addr, Arc::clone(&payload), now);
        let wrapped = P2pMessage::ReliableGossip {
            id,
            payload: (*payload).clone(),
        };
        let _ = send_encrypted(endpoint, sessions, addr, &wrapped);
    }
}

fn broadcast_encrypted(
    endpoint: &mut UdpQuicEndpoint,
    sessions: &mut BTreeMap<SocketAddr, EstablishedPeer>,
    exclude: Option<SocketAddr>,
    msg: &P2pMessage,
) {
    let has_target = sessions.keys().any(|&addr| Some(addr) != exclude);
    if !has_target {
        return;
    }
    let encoded = msg.encode();
    for (&addr, peer) in sessions.iter_mut() {
        if Some(addr) == exclude {
            continue;
        }
        let sealed = peer.cipher.seal(&encoded);
        let _ = endpoint.send_1rtt_raw(addr, ChannelTag::P2pEncryptedMesh, &sealed);
    }
}

/// The quick checks of a payment against the ledger: not a duplicate, the commitment and fee
/// are right, no conflicting lock, and the sender can afford it. The signature is checked
/// separately, off the main loop, by [`check_fast_transfer_signature`].
fn validate_fast_transfer_state(
    tx: &Transaction,
    value_commitment: &[u8; 32],
    ledger: &PersistentLedger,
    locks: &mut BTreeMap<(Address, u64), Hash32>,
    record_lock: bool,
    min_fee_bits: u64,
) -> Result<(), PaymentRejection> {
    if ledger.finalized_txs.contains(&tx.id) {
        return Err(PaymentRejection::Duplicate);
    }
    let TransactionKind::FastTransfer {
        from,
        amount,
        fee,
        nonce,
        commitment,
        ..
    } = &tx.kind
    else {
        return Err(PaymentRejection::NotFastTransfer);
    };
    let expected_commitment = domain_hash("XCR.CLI.COMMIT_TAG.V1", &[value_commitment]);
    if *commitment != expected_commitment {
        return Err(PaymentRejection::CommitmentMismatch);
    }
    if fee.bits() < min_fee_bits {
        return Err(PaymentRejection::FeeTooLow);
    }

    if let Some(&locked) = locks.get(&(*from, *nonce))
        && locked != tx.id
    {
        return Err(PaymentRejection::EquivocationLock);
    }

    let stored = ledger
        .pockets
        .get(from)
        .ok_or(PaymentRejection::UnknownSender)?;
    if tx.id != tx_signing_digest(&tx.kind) {
        return Err(PaymentRejection::InvalidSignature);
    }

    let mut dry_run = stored.state.clone();
    let debit = amount
        .checked_add(*fee)
        .ok_or(PaymentRejection::AmountOverflow)?;
    dry_run
        .spend_fast(debit, *nonce, current_utc_day())
        .map_err(PaymentRejection::Account)?;

    if record_lock {
        locks.insert((*from, *nonce), tx.id);
    }
    Ok(())
}

/// Checks a payment's sender signature. Hybrid accounts verify against the key bundle on
/// record, or must publish it with their first spend (D4).
fn check_fast_transfer_signature(tx: &Transaction, sender: &SenderKey) -> Verdict {
    let sig =
        Signature::from_bytes(&tx.signature_bytes).ok_or(PaymentRejection::MalformedSignature)?;
    let digest = tx_signing_digest(&tx.kind);
    if tx.id != digest {
        return Err(PaymentRejection::InvalidSignature);
    }
    verify_account_spend(
        &sender.public_key,
        digest.as_bytes(),
        &sig,
        sender.bundle.as_ref(),
    )
    .map_err(|e| match e {
        SpendSignatureError::Invalid => PaymentRejection::InvalidSignature,
        SpendSignatureError::KeyBundleRequired => PaymentRejection::KeyBundleRequired(e),
    })
    .map(|_| ())
}

fn apply_finalized_tx_to_wal(
    tx: &Transaction,
    fee_worker: Amount,
    fee_burned: Amount,
    ledger: &mut PersistentLedger,
    locks: &mut BTreeMap<(Address, u64), Hash32>,
) -> io::Result<bool> {
    let TransactionKind::FastTransfer {
        from,
        to_stealth,
        amount,
        fee,
        nonce,
        innocence_nullifier,
        ..
    } = &tx.kind
    else {
        return Ok(false);
    };

    if let Some(stored) = ledger.pockets.get(from) {
        let mut next_state = stored.state.clone();
        let Some(debit) = amount.checked_add(*fee) else {
            return Ok(false);
        };
        if next_state
            .spend_fast(debit, *nonce, current_utc_day())
            .is_err()
        {
            return Ok(false);
        }
        locks.insert((*from, *nonce), tx.id);
        // First spend of a hybrid account: persist the key bundle it published (D4). The ledger
        // only accepts a bundle that hashes to the account's stored commitment.
        let sig = Signature::from_bytes(&tx.signature_bytes);
        if let Some(bundle) = sig.as_ref().and_then(Signature::hybrid_key_bundle)
            && ledger.key_bundle_fits(from, bundle)
        {
            ledger.append_nosync(WalRecord::PublishKeyBundle {
                address: *from,
                bundle: bundle.clone(),
            })?;
        }
        ledger.append_nosync(WalRecord::RecordFastFinality {
            tx_id: tx.id,
            sender: *from,
            new_nonce: next_state.nonce,
            new_balance: next_state.balance,
            new_daily_spent: next_state.daily_spent,
            day_index: next_state.current_day,
            recipient_stealth: *to_stealth,
            stealth_amount: *amount,
            fee_worker,
            fee_burned,
            nullifier: *innocence_nullifier,
        })?;
        return Ok(true);
    }
    Ok(false)
}

fn send_rpc_reply(
    endpoint: &mut UdpQuicEndpoint,
    peer: SocketAddr,
    response: &NodeRpcResponse,
) -> io::Result<u64> {
    let payload = response.encode();
    endpoint.send_1rtt_raw(peer, ChannelTag::ClientRpcResponse, &payload)
}

fn is_valid_64_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// A stealth output announcement: `(ephemeral_pub, view_tag, kem_ciphertext)`.
pub(crate) type StealthAnnouncement = ([u8; 32], u8, Vec<u8>);

/// One page of unclaimed stealth outputs, in address order, starting after `after` (or from the
/// first). At most `STEALTH_OUTPUTS_PER_PAGE`, about 80 KB.
fn stealth_output_page(
    ledger: &PersistentLedger,
    announcements: &BTreeMap<Address, StealthAnnouncement>,
    memos: &BTreeMap<Address, Vec<u8>>,
    after: Option<Address>,
) -> Vec<xcr_net::StealthOutputRecordV2> {
    use std::ops::Bound;
    let from = after.map_or(Bound::Unbounded, Bound::Excluded);
    ledger
        .stealth_utxos
        .range((from, Bound::Unbounded))
        .filter(|(_, amt)| !amt.is_zero())
        .filter_map(|(&addr, &amt)| {
            let (eph, vt, kem_ct) = announcements.get(&addr)?;
            let memo = memos.get(&addr).cloned().unwrap_or_default();
            Some((addr, amt, *eph, *vt, memo, kem_ct.clone()))
        })
        .take(xcr_net::STEALTH_OUTPUTS_PER_PAGE)
        .collect()
}

/// On-disk announcement record: `one_time_address (32) ‖ ephemeral_pub (32) ‖ view_tag (1) ‖
/// ML-KEM-768 ciphertext (1,088)`. Hybrid outputs use a new file, so records written by
/// earlier (Schnorr-only, 65-byte) builds are never misread.
const STEALTH_RECORD_BYTES: usize = 65 + STEALTH_KEM_CT_BYTES;
const EPOCH_STATE_FILE: &str = "epoch_state.bin";
const EPOCH_STATE_MAGIC: [u8; 8] = *b"XCREPST1";

/// The node state that the write-ahead log doesn't hold: the active epoch's seed and
/// committee, the Security Endurance Pool and the fees waiting for the next payout.
///
/// Without it a restarted node lost the endurance pool and the waiting fees, and, having
/// no committee, sealed the current epoch at once, issuing its reward early (a single node
/// could mint an extra epoch's issuance on every restart).
#[derive(Clone, Debug, PartialEq)]
struct EpochStateSnapshot {
    active_epoch: EpochId,
    active_epoch_seed: Hash32,
    endurance_balance: Amount,
    unsettled_fee_bits: i64,
    members: Vec<QuorumMember>,
    bundles: Vec<HybridKeyBundle>,
}

impl EpochStateSnapshot {
    fn capture(
        active_epoch: EpochId,
        active_epoch_seed: Hash32,
        endurance_pool: &SecurityEndurancePool,
        unsettled_fee_bits: i64,
        committee: &Option<QuorumCommittee>,
        validator_bundles: &BTreeMap<Address, HybridKeyBundle>,
    ) -> Self {
        let members: Vec<QuorumMember> = committee
            .as_ref()
            .filter(|c| c.epoch == active_epoch)
            .map(|c| c.members().to_vec())
            .unwrap_or_default();
        let bundles = members
            .iter()
            .filter_map(|m| validator_bundles.get(&m.address).cloned())
            .collect();
        Self {
            active_epoch,
            active_epoch_seed,
            endurance_balance: endurance_pool.balance,
            unsettled_fee_bits,
            members,
            bundles,
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(96 + self.bundles.len() * 2_048);
        out.extend_from_slice(&EPOCH_STATE_MAGIC);
        out.extend_from_slice(&self.active_epoch.0.to_le_bytes());
        out.extend_from_slice(self.active_epoch_seed.as_bytes());
        out.extend_from_slice(&self.endurance_balance.bits().to_le_bytes());
        out.extend_from_slice(&self.unsettled_fee_bits.to_le_bytes());
        out.extend_from_slice(&(self.members.len() as u32).to_le_bytes());
        for m in &self.members {
            SyncItem::CommitteeMember {
                address: m.address,
                public_key: m.public_key,
                weight: m.weight,
            }
            .encode_into(&mut out);
        }
        out.extend_from_slice(&(self.bundles.len() as u32).to_le_bytes());
        for b in &self.bundles {
            SyncItem::ValidatorKeyBundle(b.clone()).encode_into(&mut out);
        }
        let check = domain_hash("XCR.NODE.EPOCH_STATE.V1", &[&out]);
        out.extend_from_slice(check.as_bytes());
        out
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let (body, check) = bytes.split_at_checked(bytes.len().checked_sub(32)?)?;
        if domain_hash("XCR.NODE.EPOCH_STATE.V1", &[body]).as_bytes() != check
            || body.get(..8)? != EPOCH_STATE_MAGIC
        {
            return None;
        }
        let mut pos = 8;
        let mut take = |n: usize| -> Option<&[u8]> {
            let s = body.get(pos..pos + n)?;
            pos += n;
            Some(s)
        };
        let active_epoch = EpochId(u64::from_le_bytes(take(8)?.try_into().ok()?));
        let active_epoch_seed = Hash32::from_bytes(take(32)?.try_into().ok()?);
        let endurance_balance = Amount::from_bits(u64::from_le_bytes(take(8)?.try_into().ok()?));
        let unsettled_fee_bits = i64::from_le_bytes(take(8)?.try_into().ok()?);
        let member_count = u32::from_le_bytes(take(4)?.try_into().ok()?) as usize;
        if member_count > COMMITTEE_DECODE_BOUND {
            return None;
        }
        let mut members = Vec::with_capacity(member_count);
        for _ in 0..member_count {
            let SyncItem::CommitteeMember {
                address,
                public_key,
                weight,
            } = SyncItem::decode_from(body, &mut pos)?
            else {
                return None;
            };
            members.push(QuorumMember {
                address,
                public_key,
                weight,
                wan_rtt_ms: 165,
            });
        }
        let bundle_count = u32::from_le_bytes(body.get(pos..pos + 4)?.try_into().ok()?) as usize;
        pos += 4;
        if bundle_count > COMMITTEE_DECODE_BOUND {
            return None;
        }
        let mut bundles = Vec::with_capacity(bundle_count);
        for _ in 0..bundle_count {
            let SyncItem::ValidatorKeyBundle(b) = SyncItem::decode_from(body, &mut pos)? else {
                return None;
            };
            bundles.push(b);
        }
        (pos == body.len()).then_some(Self {
            active_epoch,
            active_epoch_seed,
            endurance_balance,
            unsettled_fee_bits,
            members,
            bundles,
        })
    }
}

/// Writes epoch-state snapshots on a background thread, so the file write and rename stay
/// off the main loop. Only the newest waiting snapshot is written.
struct EpochStateWriter {
    tx: Option<mpsc::Sender<EpochStateSnapshot>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl EpochStateWriter {
    fn spawn(data_dir: PathBuf) -> io::Result<Self> {
        let (tx, rx) = mpsc::channel::<EpochStateSnapshot>();
        let handle = thread::Builder::new()
            .name("xcr-epoch-state".to_owned())
            .spawn(move || {
                while let Ok(mut latest) = rx.recv() {
                    while let Ok(newer) = rx.try_recv() {
                        latest = newer;
                    }
                    if let Err(e) = save_epoch_state(&data_dir, &latest) {
                        eprintln!("[node] could not save epoch state: {e}");
                    }
                }
            })?;
        Ok(Self {
            tx: Some(tx),
            handle: Some(handle),
        })
    }

    fn save(&self, state: EpochStateSnapshot) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(state);
        }
    }

    /// Writes `last` after anything still queued, and waits for it to reach the disk.
    fn finish(&mut self, last: EpochStateSnapshot) {
        self.save(last);
        self.tx = None;
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Saves the epoch state atomically (write and fsync temporary file, then rename over the old one).
fn save_epoch_state(data_dir: &Path, state: &EpochStateSnapshot) -> io::Result<()> {
    let path = data_dir.join(EPOCH_STATE_FILE);
    let tmp = data_dir.join(format!("{EPOCH_STATE_FILE}.tmp"));
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(&state.encode())?;
        f.sync_all()?;
    }
    fs::rename(&tmp, &path)
}

fn load_epoch_state(data_dir: &Path) -> Option<EpochStateSnapshot> {
    EpochStateSnapshot::decode(&fs::read(data_dir.join(EPOCH_STATE_FILE)).ok()?)
}

const STEALTH_OUTPUTS_FILE: &str = "stealth_outputs_v2.bin";

fn load_stealth_announcements(data_dir: &Path) -> BTreeMap<Address, StealthAnnouncement> {
    let mut map = BTreeMap::new();
    let path = data_dir.join(STEALTH_OUTPUTS_FILE);
    let Ok(raw) = fs::read(&path) else {
        return map;
    };
    let clean_len = (raw.len() / STEALTH_RECORD_BYTES) * STEALTH_RECORD_BYTES;
    if clean_len < raw.len()
        && let Ok(f) = fs::OpenOptions::new().write(true).open(&path)
    {
        let _ = f.set_len(clean_len as u64);
        let _ = f.sync_all();
    }
    for rec in raw[..clean_len].as_chunks::<STEALTH_RECORD_BYTES>().0 {
        let mut addr = [0u8; 32];
        addr.copy_from_slice(&rec[..32]);
        let mut eph = [0u8; 32];
        eph.copy_from_slice(&rec[32..64]);
        map.insert(
            Address::from_bytes(addr),
            (eph, rec[64], rec[65..].to_vec()),
        );
    }
    map
}

pub(crate) fn append_stealth_announcement(
    data_dir: &Path,
    one_time_address: &Address,
    ephemeral_pub: &[u8; 32],
    view_tag: u8,
    kem_ciphertext: &[u8],
) {
    if kem_ciphertext.len() != STEALTH_KEM_CT_BYTES {
        return;
    }
    let path = data_dir.join(STEALTH_OUTPUTS_FILE);
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(path) {
        let mut buf = Vec::with_capacity(STEALTH_RECORD_BYTES);
        buf.extend_from_slice(one_time_address.as_bytes());
        buf.extend_from_slice(ephemeral_pub);
        buf.push(view_tag);
        buf.extend_from_slice(kem_ciphertext);
        let _ = f.write_all(&buf);
        let _ = f.sync_data();
    }
}

/// Most published stealth addresses a node keeps (about 125 MB at 1,248 bytes each).
const MAX_STEALTH_DIRECTORY: usize = 100_000;
const STEALTH_DIRECTORY_FILE: &str = "stealth_directory.bin";

pub(crate) fn load_stealth_directory(data_dir: &Path) -> BTreeMap<Hash32, Vec<u8>> {
    let mut map = BTreeMap::new();
    let path = data_dir.join(STEALTH_DIRECTORY_FILE);
    let Ok(raw) = fs::read(&path) else {
        return map;
    };
    let clean_len = (raw.len() / STEALTH_META_ADDRESS_BYTES) * STEALTH_META_ADDRESS_BYTES;
    if clean_len < raw.len()
        && let Ok(f) = fs::OpenOptions::new().write(true).open(&path)
    {
        let _ = f.set_len(clean_len as u64);
        let _ = f.sync_all();
    }
    for rec in raw[..clean_len].as_chunks::<STEALTH_META_ADDRESS_BYTES>().0 {
        if StealthMetaAddress::from_bytes(rec).is_some() && map.len() < MAX_STEALTH_DIRECTORY {
            map.insert(stealth_address_id(rec), rec.to_vec());
        }
    }
    map
}

/// Stores a published stealth address under its id if it parses (with a valid ML-KEM key) and
/// there's room. Returns `(id, newly_added)`, or `None` if it was refused.
pub(crate) fn accept_stealth_address(
    directory: &mut BTreeMap<Hash32, Vec<u8>>,
    data_dir: &Path,
    meta_bytes: &[u8],
) -> Option<(Hash32, bool)> {
    StealthMetaAddress::from_bytes(meta_bytes)?;
    let id = stealth_address_id(meta_bytes);
    if directory.contains_key(&id) {
        return Some((id, false));
    }
    if directory.len() >= MAX_STEALTH_DIRECTORY {
        return None;
    }
    directory.insert(id, meta_bytes.to_vec());
    if let Ok(mut f) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(data_dir.join(STEALTH_DIRECTORY_FILE))
    {
        let _ = f.write_all(meta_bytes);
        let _ = f.sync_data();
    }
    Some((id, true))
}

fn load_stealth_memos(data_dir: &Path) -> BTreeMap<Address, Vec<u8>> {
    let mut map = BTreeMap::new();
    let path = data_dir.join("stealth_memos.bin");
    let Ok(raw) = fs::read(&path) else {
        return map;
    };
    let mut pos = 0usize;
    while pos + 33 <= raw.len() {
        let mut addr = [0u8; 32];
        addr.copy_from_slice(&raw[pos..pos + 32]);
        let len = raw[pos + 32] as usize;
        pos += 33;
        if len > 80 || pos + len > raw.len() {
            break;
        }
        map.insert(Address::from_bytes(addr), raw[pos..pos + len].to_vec());
        pos += len;
    }
    map
}

fn append_stealth_memo(data_dir: &Path, one_time_address: &Address, encrypted_memo: &[u8]) {
    if encrypted_memo.is_empty() || encrypted_memo.len() > 80 {
        return;
    }
    let path = data_dir.join("stealth_memos.bin");
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = f.write_all(one_time_address.as_bytes());
        let _ = f.write_all(&[encrypted_memo.len() as u8]);
        let _ = f.write_all(encrypted_memo);
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_verified_stealth_claim(
    one_time_address: Address,
    claimant_pocket: Address,
    claimant_pubkey: PublicKey,
    spend_pub: &[u8; 32],
    kdf: &[u8; 32],
    claim_signature: &[u8],
    hybrid_accounts_only: bool,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    unsettled_fee_bits: &mut i64,
) -> io::Result<Result<(Amount, Amount, Amount), String>> {
    if claimant_pubkey.to_address() != claimant_pocket {
        return Ok(Err(
            "rejected: claimant pubkey does not match pocket address".to_owned(),
        ));
    }
    if hybrid_accounts_only && !claimant_pubkey.scheme.is_quantum_safe_account() {
        return Ok(Err(
            "rejected: mainnet claimant Pocket must use a quantum-safe hybrid key".to_owned(),
        ));
    }
    let base_nullifier = domain_hash("XCR.STEALTH.CLAIM_NULL.V1", &[one_time_address.as_bytes()]);
    let utxo_opt = ledger
        .stealth_utxos
        .get(&one_time_address)
        .copied()
        .filter(|a| !a.is_zero());
    if utxo_opt.is_none() && ledger.spent_nullifiers.contains(&base_nullifier) {
        return Ok(Err("rejected: stealth output already claimed".to_owned()));
    }
    if !verify_stealth_claim(
        &one_time_address,
        &claimant_pocket,
        spend_pub,
        kdf,
        claim_signature,
    ) {
        return Ok(Err(
            "rejected: invalid hybrid stealth ownership proof".to_owned()
        ));
    }
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let Some(utxo_amt) = utxo_opt else {
        return Ok(Err("rejected: unspent stealth output not found".to_owned()));
    };
    let Some(net_credit) = utxo_amt.checked_sub(fee).filter(|a| !a.is_zero()) else {
        return Ok(Err(
            "rejected: stealth output smaller than base fee".to_owned()
        ));
    };
    let mut wave = 0u64;
    let (claim_nullifier, tx_id) = loop {
        let nf = if wave == 0 {
            base_nullifier
        } else {
            domain_hash(
                "XCR.STEALTH.CLAIM_NULL.V2",
                &[one_time_address.as_bytes(), &wave.to_le_bytes()],
            )
        };
        if !ledger.spent_nullifiers.contains(&nf) {
            let tid = if wave == 0 {
                domain_hash(
                    "XCR.STEALTH.CLAIM_TX.V1",
                    &[one_time_address.as_bytes(), claimant_pocket.as_bytes()],
                )
            } else {
                domain_hash(
                    "XCR.STEALTH.CLAIM_TX.V2",
                    &[
                        one_time_address.as_bytes(),
                        claimant_pocket.as_bytes(),
                        &wave.to_le_bytes(),
                    ],
                )
            };
            break (nf, tid);
        }
        wave += 1;
        if wave > 1024 {
            return Ok(Err("rejected: stealth output already claimed".to_owned()));
        }
    };
    if !ledger.pockets.contains_key(&claimant_pocket) {
        let st = PocketState::new(Amount::ZERO, Amount::from_credits(25).unwrap());
        ledger.append_nosync(WalRecord::UpsertPocket {
            address: claimant_pocket,
            public_key: claimant_pubkey,
            state: st,
        })?;
    }
    let mut next_state = ledger.pockets[&claimant_pocket].state.clone();
    let _ = next_state.credit(net_credit);
    let fs = FeeSplit::compute(fee);
    ledger.append_nosync(WalRecord::ClaimStealthUtxo {
        tx_id,
        one_time_address,
        claimant_pocket,
        new_pocket_balance: next_state.balance,
        fee_burned: fs.burned,
        claim_nullifier,
    })?;
    *unsettled_fee_bits = unsettled_fee_bits.saturating_add(fs.worker_reward.bits() as i64);
    stealth_announcements.remove(&one_time_address);
    Ok(Ok((net_credit, fs.burned, next_state.balance)))
}

#[cfg(test)]
mod vote_tests {
    use super::*;

    const CHAIN: &str = "xcr-vote-test";

    fn committee(epoch: u64) -> (QuorumCommittee, Vec<Keypair>) {
        let kps: Vec<Keypair> = (1u8..=4)
            .map(|i| Keypair::from_seed(SignatureScheme::Ed25519, [i; 32]))
            .collect();
        let members = kps
            .iter()
            .map(|kp| QuorumMember {
                address: kp.address(),
                public_key: kp.public_key(),
                weight: 100,
                wan_rtt_ms: 150,
            })
            .collect();
        (QuorumCommittee::new(EpochId(epoch), members), kps)
    }

    fn transfer(nonce: u64) -> Transaction {
        let kind = TransactionKind::FastTransfer {
            from: Address::from_bytes([0x11; 32]),
            to_stealth: Address::from_bytes([0x22; 32]),
            stealth_view_tag: 7,
            amount: Amount::from_credits(1).unwrap(),
            fee: Amount::from_bits(1_000),
            nonce,
            commitment: Hash32::from_bytes([0x33; 32]),
            innocence_nullifier: None,
        };
        Transaction {
            id: tx_signing_digest(&kind),
            kind,
            signature_bytes: Vec::new(),
        }
    }

    fn certified(tx: &Transaction, comm: &QuorumCommittee, kps: &mut [Keypair]) -> CertifiedCommit {
        let votes = kps
            .iter_mut()
            .map(|kp| {
                let batch = VoteBatch::new(vec![tx.id]).unwrap();
                let sig = batch.sign(kp, CHAIN, comm.epoch);
                batch.vote(0, kp.address(), &sig).unwrap()
            })
            .collect();
        let fs = FeeSplit::compute(tx.fee());
        CertifiedCommit {
            tx: tx.clone(),
            fee_worker: fs.worker_reward,
            fee_burned: fs.burned,
            certificate: QuorumCertificate {
                epoch: comm.epoch,
                votes,
            },
        }
    }

    #[test]
    fn commits_apply_only_with_a_valid_certificate_for_their_exact_content() {
        let (comm, mut kps) = committee(5);
        let current = Some(comm.clone());
        let history = VecDeque::new();
        let mut cache = VerifiedVoteCache::default();
        let tx = transfer(0);
        let good = certified(&tx, &comm, &mut kps[..3]);
        assert!(verify_certified_commit(
            &good, CHAIN, &current, &history, &mut cache
        ));

        // A peer's word alone (no votes) is not finality.
        let mut bare = good.clone();
        bare.certificate.votes.clear();
        assert!(!verify_certified_commit(
            &bare, CHAIN, &current, &history, &mut cache
        ));
        // Below quorum.
        let mut weak = good.clone();
        weak.certificate.votes.truncate(2);
        assert!(!verify_certified_commit(
            &weak, CHAIN, &current, &history, &mut cache
        ));
        // Same id and votes, different content (e.g. a bigger amount): rejected.
        let mut altered = good.clone();
        if let TransactionKind::FastTransfer { amount, .. } = &mut altered.tx.kind {
            *amount = Amount::from_credits(1_000).unwrap();
        }
        assert!(!verify_certified_commit(
            &altered, CHAIN, &current, &history, &mut cache
        ));
        // Fees that aren't the canonical split: rejected.
        let mut fees = good.clone();
        fees.fee_burned = Amount::ZERO;
        assert!(!verify_certified_commit(
            &fees, CHAIN, &current, &history, &mut cache
        ));
        // A certificate for another transaction doesn't carry over. Checked with a fresh cache:
        // the shared one already holds these validators' verified signatures over `tx`'s own
        // batch, which would rightly count as votes for `tx`.
        let mut swapped = certified(&transfer(1), &comm, &mut kps[..3]);
        swapped.tx = tx.clone();
        let mut fresh = VerifiedVoteCache::default();
        assert!(!verify_certified_commit(
            &swapped, CHAIN, &current, &history, &mut fresh
        ));
    }

    #[test]
    fn certificates_from_a_recent_epoch_verify_against_history() {
        let (old, mut old_kps) = committee(5);
        let (new, _) = committee(6);
        let commit = certified(&transfer(0), &old, &mut old_kps[..3]);
        let mut cache = VerifiedVoteCache::default();
        let current = Some(new);
        assert!(!verify_certified_commit(
            &commit,
            CHAIN,
            &current,
            &VecDeque::new(),
            &mut cache
        ));
        let history = VecDeque::from([old]);
        assert!(verify_certified_commit(
            &commit, CHAIN, &current, &history, &mut cache
        ));
    }

    #[test]
    fn a_queue_of_votes_is_signed_once_and_each_vote_verifies() {
        let (comm, mut kps) = committee(2);
        let peer: SocketAddr = "127.0.0.1:9000".parse().unwrap();
        let txs: Vec<Transaction> = (0..5).map(transfer).collect();
        let mut queue: Vec<QueuedVote> = txs
            .iter()
            .enumerate()
            .map(|(i, tx)| QueuedVote {
                reply_to: Some(peer),
                request_id: i as u64,
                tx_id: tx.id,
            })
            .collect();
        // The same transaction requested twice (e.g. a coordinator retry) and our own vote.
        queue.push(QueuedVote {
            reply_to: Some(peer),
            request_id: 99,
            tx_id: txs[0].id,
        });
        queue.push(QueuedVote {
            reply_to: None,
            request_id: 100,
            tx_id: txs[3].id,
        });
        let signed = sign_vote_queue(&mut queue, &comm, &mut kps[0], CHAIN);
        assert!(queue.is_empty());
        assert_eq!(signed.len(), 7);
        // One signature for the whole batch of 5 distinct transactions.
        assert!(signed.iter().all(|s| s.signature == signed[0].signature));
        assert!(signed.iter().all(|s| s.proof.leaf_count == 5));
        let mut cache = VerifiedVoteCache::default();
        for s in &signed {
            let vote = BatchVote {
                validator: kps[0].address(),
                proof: s.proof.clone(),
                signature: s.signature.clone(),
            };
            assert_eq!(
                vote.verify(CHAIN, &comm, &s.tx_id, Some(&mut cache)),
                Some(100)
            );
        }
        assert_eq!(cache.len(), 1, "the batch signature is checked once");

        // A lone vote is a batch of one: signed immediately, nothing extra to prove.
        let mut lone = vec![QueuedVote {
            reply_to: Some(peer),
            request_id: 1,
            tx_id: txs[1].id,
        }];
        let one = sign_vote_queue(&mut lone, &comm, &mut kps[1], CHAIN);
        assert_eq!(one[0].proof.leaf_count, 1);
        assert!(one[0].proof.siblings.is_empty());
    }
}

#[cfg(test)]
mod key_tests {
    use super::*;

    fn temp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("xcr-node-keys-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn file(magic: [u8; 8], seed: [u8; 32]) -> Vec<u8> {
        [magic.as_slice(), seed.as_slice()].concat()
    }

    #[test]
    fn an_old_node_identity_is_replaced_and_kept() {
        let dir = temp("identity");
        let old_seed = [42u8; 32];
        fs::write(
            dir.join("node_identity.bin"),
            file(NODE_KEY_MAGIC, old_seed),
        )
        .unwrap();
        let id = load_or_create_node_identity(&dir).unwrap();
        assert_ne!(id.address(), PeerIdentity::from_seed(old_seed).address());
        let raw = fs::read(dir.join("node_identity.bin")).unwrap();
        assert!(xcr_sdk::is_current_seed(raw[8..40].try_into().unwrap()));
        assert_eq!(
            fs::read(dir.join("node_identity.earlier-build.bin")).unwrap(),
            file(NODE_KEY_MAGIC, old_seed)
        );
        // A current identity is kept as it is.
        assert_eq!(
            load_or_create_node_identity(&dir).unwrap().address(),
            id.address()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_data_folder_from_another_network_or_run_is_refused() {
        // A new folder is marked as this network's, and opens again.
        let dir = temp("network-new");
        check_data_folder_network(&dir, NetworkProfile::TestnetBeta).unwrap();
        assert_eq!(
            fs::read_to_string(dir.join(NETWORK_FILE)).unwrap().trim(),
            format!(
                "xcr-testnet-beta-2027 run {}",
                xcr_consensus::PRACTICE_NETWORK_RUN
            )
        );
        check_data_folder_network(&dir, NetworkProfile::TestnetBeta).unwrap();
        // The same folder isn't mainnet's.
        let err = check_data_folder_network(&dir, NetworkProfile::Mainnet).unwrap_err();
        assert!(err.to_string().contains("xcr-testnet-beta-2027"), "{err}");

        // A practice-network chain from before the mark is an earlier run: refused, untouched.
        let old = temp("network-old-run");
        fs::write(old.join("credit.wal"), b"old chain").unwrap();
        let err = check_data_folder_network(&old, NetworkProfile::TestnetBeta).unwrap_err();
        assert!(err.to_string().contains("earlier run"), "{err}");
        assert!(!old.join(NETWORK_FILE).exists());
        // An app moves its own folder aside and starts fresh.
        let aside = set_aside_refused_data_folder(&old, NetworkProfile::TestnetBeta)
            .unwrap()
            .unwrap();
        assert!(aside.join("credit.wal").exists() && !old.exists());
        assert_eq!(
            set_aside_refused_data_folder(&old, NetworkProfile::TestnetBeta).unwrap(),
            None
        );
        let _ = fs::remove_dir_all(&aside);

        // A devnet or mainnet folder from before the mark is adopted.
        let dev = temp("network-devnet");
        fs::write(dev.join("credit.wal"), b"devnet chain").unwrap();
        check_data_folder_network(&dev, NetworkProfile::LocalDevnet).unwrap();
        assert!(dev.join(NETWORK_FILE).exists());
    }

    #[test]
    fn an_old_miner_wallet_is_refused_on_mainnet_only() {
        let dir = temp("miner");
        fs::write(
            dir.join("miner.wallet"),
            file(WALLET_FILE_MAGIC, [42u8; 32]),
        )
        .unwrap();
        let err = load_or_create_miner_wallet_pubkey(&dir, NetworkProfile::Mainnet).unwrap_err();
        assert!(err.to_string().contains("earlier build"), "{err}");
        assert!(load_or_create_miner_wallet_pubkey(&dir, NetworkProfile::TestnetBeta).is_ok());

        // A missing one is made fresh, with this version's mark.
        fs::remove_file(dir.join("miner.wallet")).unwrap();
        assert!(load_or_create_miner_wallet_pubkey(&dir, NetworkProfile::Mainnet).is_ok());
        let raw = fs::read(dir.join("miner.wallet")).unwrap();
        assert!(xcr_sdk::is_current_seed(raw[8..40].try_into().unwrap()));
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod sync_snapshot_tests {
    use super::*;

    fn items(tag: u8, n: usize) -> Vec<SyncItem> {
        (0..n)
            .map(|i| SyncItem::FinalizedTx(Hash32::from_bytes([tag.wrapping_add(i as u8); 32])))
            .collect()
    }

    /// A joiner paging through one snapshot keeps getting that snapshot, page after page,
    /// even though the ledger changes between every request.
    #[test]
    fn pinned_snapshot_survives_state_changes_between_pages() {
        let mut cache: SyncSnapshotCache<u32, Vec<SyncItem>> = SyncSnapshotCache::new(40);
        let t0 = Instant::now();
        let first = cache.serve(0, t0, || 1, || items(1, 100));
        assert!(first.restart);
        assert_eq!(first.id, 40);

        let mut builds = 0;
        for state in 2..50u32 {
            let page = cache.serve(
                first.id,
                t0 + Duration::from_millis(u64::from(state)),
                || state,
                || {
                    builds += 1;
                    items(9, 3)
                },
            );
            assert!(!page.restart);
            assert_eq!(page.id, first.id);
            assert_eq!(*page.items, items(1, 100));
        }
        assert_eq!(builds, 0, "serving a pinned snapshot never rebuilds");
    }

    /// New joiners share the latest snapshot while the state is unchanged, and get a new
    /// one once it changes; a joiner whose snapshot was dropped is told to start over.
    #[test]
    fn new_joiners_share_or_rebuild_and_dropped_snapshots_restart() {
        let mut cache: SyncSnapshotCache<u32, Vec<SyncItem>> = SyncSnapshotCache::new(7);
        let t0 = Instant::now();
        let a = cache.serve(0, t0, || 1, || items(1, 5));
        let b = cache.serve(0, t0, || 1, || panic!("state unchanged, no rebuild"));
        assert_eq!((a.id, b.id), (7, 7));
        assert!(b.restart);

        let c = cache.serve(0, t0, || 2, || items(2, 5));
        assert_eq!(c.id, 8);
        assert_eq!(*c.items, items(2, 5));
        // The first joiner still pages through its own snapshot.
        assert_eq!(
            *cache.serve(7, t0, || 2, || unreachable!()).items,
            items(1, 5)
        );

        // An unknown or idle snapshot sends the joiner back to the latest, from index 0.
        let gone = cache.serve(999, t0, || 2, || unreachable!());
        assert_eq!((gone.id, gone.restart), (8, true));
        let later = t0 + SYNC_SNAPSHOT_IDLE + Duration::from_secs(1);
        let expired = cache.serve(7, later, || 2, || items(3, 2));
        assert!(expired.restart);
        assert_ne!(expired.id, 7);
        assert_eq!(*expired.items, items(3, 2));
    }

    /// No more than a few snapshots are kept, however many states joiners see.
    #[test]
    fn pinned_snapshots_are_bounded() {
        let mut cache: SyncSnapshotCache<u32, Vec<SyncItem>> = SyncSnapshotCache::new(1);
        let t0 = Instant::now();
        for state in 0..20u32 {
            let at = t0 + Duration::from_millis(u64::from(state));
            cache.serve(0, at, || state, || items(state as u8, 1));
        }
        assert_eq!(cache.pinned.len(), MAX_PINNED_SYNC_SNAPSHOTS);
        assert!(
            cache.pinned.contains_key(&20),
            "the newest snapshot is kept"
        );
    }
}

#[cfg(test)]
mod miner_thread_tests {
    use super::default_miner_threads;

    #[test]
    fn default_mining_leaves_half_the_cores_for_validation() {
        assert_eq!(default_miner_threads(1), 1);
        assert_eq!(default_miner_threads(2), 1);
        assert_eq!(default_miner_threads(16), 8);
        assert_eq!(default_miner_threads(128), 32);
    }
}

#[cfg(test)]
mod epoch_state_tests {
    use super::*;

    fn sample() -> EpochStateSnapshot {
        let kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x5a; 32]);
        let bundle = kp.hybrid_key_bundle().unwrap().clone();
        EpochStateSnapshot {
            active_epoch: EpochId(7),
            active_epoch_seed: Hash32::from_bytes([3; 32]),
            endurance_balance: Amount::from_bits(1_234),
            unsettled_fee_bits: 5_678,
            members: vec![QuorumMember {
                address: kp.address(),
                public_key: kp.public_key(),
                weight: 42,
                wan_rtt_ms: 165,
            }],
            bundles: vec![bundle],
        }
    }

    #[test]
    fn epoch_state_round_trips_and_rejects_damage() {
        let state = sample();
        let bytes = state.encode();
        assert_eq!(EpochStateSnapshot::decode(&bytes), Some(state));
        for i in [0, 9, bytes.len() / 2, bytes.len() - 1] {
            let mut bad = bytes.clone();
            bad[i] ^= 1;
            assert_eq!(EpochStateSnapshot::decode(&bad), None, "flip at {i}");
        }
        assert_eq!(EpochStateSnapshot::decode(&bytes[..bytes.len() - 1]), None);
        assert_eq!(EpochStateSnapshot::decode(&[]), None);
    }

    #[test]
    fn epoch_state_file_saves_atomically_and_loads() {
        let dir = std::env::temp_dir().join(format!("xcr_epoch_state_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_epoch_state(&dir), None);
        save_epoch_state(&dir, &sample()).unwrap();
        let mut next = sample();
        next.unsettled_fee_bits = 9;
        save_epoch_state(&dir, &next).unwrap();
        assert_eq!(load_epoch_state(&dir), Some(next));
        assert!(!dir.join(format!("{EPOCH_STATE_FILE}.tmp")).exists());
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod paged_sync_tests {
    use super::*;

    fn tx_item(i: u32) -> SyncItem {
        let mut b = [0u8; 32];
        b[..4].copy_from_slice(&i.to_le_bytes());
        SyncItem::FinalizedTx(Hash32::from_bytes(b))
    }

    fn requested_pages(msgs: &[P2pMessage]) -> Vec<u32> {
        msgs.iter()
            .map(|m| match m {
                P2pMessage::SyncChunkRequest { page, .. } => *page,
                _ => panic!("unexpected message"),
            })
            .collect()
    }

    fn joiner() -> InFlightWanSync {
        let mut s = InFlightWanSync::default();
        s.begin("127.0.0.1:9000".parse().unwrap());
        s
    }

    /// Pages arriving out of order are held back and applied in order; duplicates are ignored.
    #[test]
    fn pages_apply_in_order_whatever_order_they_arrive() {
        let mut s = joiner();
        let now = Instant::now();
        assert_eq!(
            s.accept(9, 0, 4, vec![tx_item(0)], now),
            SyncProgress::Progress
        );
        let first = s.requests_due(now);
        assert_eq!(requested_pages(&first), vec![1, 2, 3]);

        assert_eq!(
            s.accept(9, 3, 4, vec![tx_item(3)], now),
            SyncProgress::Progress
        );
        assert_eq!(
            s.accept(9, 2, 4, vec![tx_item(2)], now),
            SyncProgress::Progress
        );
        assert!(s.finalized_txs.len() == 1, "pages 2 and 3 wait for page 1");
        assert_eq!(
            s.accept(9, 3, 4, vec![tx_item(3)], now),
            SyncProgress::Ignored
        );
        assert_eq!(
            s.accept(9, 1, 4, vec![tx_item(1)], now),
            SyncProgress::Complete
        );
        assert_eq!(s.finalized_txs.len(), 4);
        // A page from an earlier, finished part of the sync changes nothing.
        assert_eq!(
            s.accept(9, 1, 4, vec![tx_item(99)], now),
            SyncProgress::Ignored
        );
    }

    /// No more than `SYNC_PAGE_WINDOW` pages are outstanding, and slow pages are asked again.
    #[test]
    fn the_window_is_bounded_and_slow_pages_are_retried() {
        let mut s = joiner();
        let now = Instant::now();
        assert!(
            requested_pages(&s.requests_due(now)).is_empty(),
            "page 0 is in flight"
        );
        assert_eq!(
            requested_pages(&s.requests_due(now + SYNC_PAGE_RETRY)),
            vec![0],
            "the first page is retried"
        );
        s.accept(5, 0, 100, vec![tx_item(0)], now);
        let asked = requested_pages(&s.requests_due(now));
        assert_eq!(asked, (1..=SYNC_PAGE_WINDOW as u32).collect::<Vec<_>>());
        assert!(requested_pages(&s.requests_due(now)).is_empty());
        // One page arrives: one new page may be asked for.
        s.accept(5, 2, 100, vec![tx_item(2)], now);
        assert!(
            requested_pages(&s.requests_due(now)).is_empty(),
            "page 2 is held, not applied"
        );
        s.accept(5, 1, 100, vec![tx_item(1)], now);
        assert_eq!(requested_pages(&s.requests_due(now)), vec![9, 10]);
        // Everything still outstanding is asked again once it is overdue.
        let retried = requested_pages(&s.requests_due(now + SYNC_PAGE_RETRY));
        assert_eq!(retried, (3..=10).collect::<Vec<_>>());
    }

    /// If the source peer's snapshot changes, everything gathered so far is dropped.
    #[test]
    fn a_new_snapshot_starts_the_sync_again() {
        let mut s = joiner();
        let now = Instant::now();
        s.accept(5, 0, 3, vec![tx_item(0)], now);
        s.accept(5, 1, 3, vec![tx_item(1)], now);
        assert_eq!(s.finalized_txs.len(), 2);
        // Only page 0 of a different snapshot may restart the sync.
        assert_eq!(
            s.accept(6, 1, 3, vec![tx_item(7)], now),
            SyncProgress::Ignored
        );
        assert_eq!(
            s.accept(6, 0, 2, vec![tx_item(50)], now),
            SyncProgress::Progress
        );
        assert_eq!(s.finalized_txs.len(), 1);
        assert_eq!(s.snapshot_id, 6);
        // A late page of the old snapshot doesn't mix in.
        assert_eq!(
            s.accept(5, 2, 3, vec![tx_item(2)], now),
            SyncProgress::Ignored
        );
        assert_eq!(
            s.accept(6, 1, 2, vec![tx_item(51)], now),
            SyncProgress::Complete
        );
        assert_eq!(s.finalized_txs.len(), 2);
    }

    #[test]
    fn served_pages_cover_the_snapshot_exactly() {
        let items: Vec<SyncItem> = (0..5_000).map(tx_item).collect();
        let pages = SyncPages::new(items.clone());
        assert!(pages.page_count() >= 3);
        let joined: Vec<SyncItem> = (0..pages.page_count())
            .flat_map(|p| pages.page(p).unwrap().to_vec())
            .collect();
        assert_eq!(joined, items);
        assert!(pages.page(pages.page_count()).is_none());
    }
}

#[cfg(test)]
mod tally_tests {
    use super::*;

    #[test]
    fn importing_tallies_twice_counts_them_once() {
        let a = Address::from_bytes([1; 32]);
        let b = Address::from_bytes([2; 32]);
        let c = Address::from_bytes([3; 32]);
        let peer = BTreeMap::from([(a, Amount::from_bits(100)), (b, Amount::from_bits(50))]);
        let mut local = BTreeMap::from([(a, Amount::from_bits(40)), (c, Amount::from_bits(9))]);
        let first = tally_deltas(&local, &peer);
        assert_eq!(
            first,
            vec![(a, Amount::from_bits(60)), (b, Amount::from_bits(50))]
        );
        for (addr, d) in first {
            let e = local.entry(addr).or_insert(Amount::ZERO);
            *e = e.checked_add(d).unwrap();
        }
        assert!(
            tally_deltas(&local, &peer).is_empty(),
            "a second import adds nothing"
        );
        assert_eq!(
            local[&c],
            Amount::from_bits(9),
            "tallies the peer lacks are kept"
        );
    }
}

#[cfg(test)]
mod gossip_outbox_tests {
    use super::*;

    #[test]
    fn unacknowledged_gossip_is_resent_until_acked_or_given_up() {
        let a: SocketAddr = "127.0.0.1:7001".parse().unwrap();
        let b: SocketAddr = "127.0.0.1:7002".parse().unwrap();
        let t0 = Instant::now();
        let mut out = GossipOutbox::new(100);
        let payload = Arc::new(vec![20, 1, 2, 3]);
        let ida = out.track(a, Arc::clone(&payload), t0);
        let idb = out.track(b, Arc::clone(&payload), t0);
        assert_ne!(ida, idb);
        assert!(out.due(t0).is_empty(), "nothing is due straight away");

        // B acknowledges; only A's copy is sent again.
        out.acked(b, idb);
        let again = out.due(t0 + GOSSIP_RETRY);
        assert_eq!(again.len(), 1);
        assert!(matches!(
            &again[0],
            (peer, P2pMessage::ReliableGossip { id, payload: p }) if *peer == a && *id == ida && p == &*payload
        ));

        // A never answers: it is retried until its attempts run out, then dropped.
        let mut t = t0 + GOSSIP_RETRY;
        let mut sends = 1 + again.len();
        for _ in 0..10 {
            t += GOSSIP_RETRY;
            sends += out.due(t).len();
        }
        assert_eq!(sends, usize::from(GOSSIP_ATTEMPTS));
        assert!(out.pending.is_empty());
    }

    #[test]
    fn duplicates_are_delivered_once() {
        let a: SocketAddr = "127.0.0.1:7001".parse().unwrap();
        let b: SocketAddr = "127.0.0.1:7002".parse().unwrap();
        let mut out = GossipOutbox::new(1);
        assert!(out.first_delivery(a, 5));
        assert!(!out.first_delivery(a, 5), "a retransmission is dropped");
        assert!(out.first_delivery(b, 5), "ids are per sender");
        for id in 0..SEEN_GOSSIP as u64 + 10 {
            out.first_delivery(a, 1_000 + id);
        }
        assert!(
            out.seen.len() <= SEEN_GOSSIP,
            "the memory of ids is bounded"
        );
    }

    #[test]
    fn reliable_gossip_round_trips_and_refuses_nesting() {
        let inner = P2pMessage::GossipAck { id: 3 }.encode();
        let wrapped = P2pMessage::ReliableGossip {
            id: 9,
            payload: inner,
        };
        assert_eq!(P2pMessage::decode(&wrapped.encode()), None);
        let ok = P2pMessage::ReliableGossip {
            id: 9,
            payload: P2pMessage::RequestStealthAddress {
                id: Hash32::from_bytes([4; 32]),
            }
            .encode(),
        };
        assert_eq!(P2pMessage::decode(&ok.encode()), Some(ok));
    }
}

#[cfg(test)]
mod stealth_page_tests {
    use super::*;

    /// Paging returns every unclaimed output exactly once, in address order, however many
    /// there are. Nodes used to list only the first 32.
    #[test]
    fn stealth_pages_cover_every_unclaimed_output() {
        let dir = std::env::temp_dir().join(format!("xcr_stealth_pages_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
        let mut announcements = BTreeMap::new();
        for i in 0..150u32 {
            let addr = Address::from_bytes(domain_hash("TEST.STEALTH", &[&i.to_le_bytes()]).0);
            ledger
                .append(WalRecord::RecordFastFinality {
                    tx_id: domain_hash("TEST.TX", &[&i.to_le_bytes()]),
                    sender: Address::from_bytes([0; 32]),
                    new_nonce: 0,
                    new_balance: Amount::ZERO,
                    new_daily_spent: Amount::ZERO,
                    day_index: 0,
                    recipient_stealth: addr,
                    // Every tenth output is already claimed (zero) and must not be listed.
                    stealth_amount: Amount::from_bits(u64::from(i % 10)),
                    fee_worker: Amount::ZERO,
                    fee_burned: Amount::ZERO,
                    nullifier: None,
                })
                .unwrap();
            announcements.insert(addr, ([1u8; 32], 7u8, vec![2u8; 4]));
        }
        let memos = BTreeMap::new();
        let mut seen = Vec::new();
        let mut after = None;
        loop {
            let page = stealth_output_page(&ledger, &announcements, &memos, after);
            assert!(page.len() <= xcr_net::STEALTH_OUTPUTS_PER_PAGE);
            let full = page.len() == xcr_net::STEALTH_OUTPUTS_PER_PAGE;
            after = page.last().map(|o| o.0);
            seen.extend(page.into_iter().map(|o| o.0));
            if !full {
                break;
            }
        }
        assert_eq!(seen.len(), 135);
        assert!(seen.windows(2).all(|w| w[0] < w[1]), "in order, no repeats");
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod payment_rejection_tests {
    use super::*;

    /// Receipts carry these texts to clients, so they must not change by accident.
    #[test]
    fn rejection_texts_are_what_clients_have_always_seen() {
        let cases = [
            (
                PaymentRejection::Duplicate,
                "rejected: duplicate transaction",
            ),
            (
                PaymentRejection::FeeTooLow,
                "rejected: fee below base minimum",
            ),
            (
                PaymentRejection::EquivocationLock,
                "rejected: double-spend equivocation lock conflict",
            ),
            (
                PaymentRejection::UnknownSender,
                "rejected: unknown sender Pocket",
            ),
            (
                PaymentRejection::InvalidSignature,
                "rejected: invalid sender signature",
            ),
            (
                PaymentRejection::InvalidBulletproof,
                "rejected: 64-bit Bulletproof verification failed",
            ),
            (
                PaymentRejection::AmountOverflow,
                "fixed-point XCR amount overflow",
            ),
        ];
        for (reason, text) in cases {
            assert_eq!(reason.to_string(), text);
        }
        // An unknown sender is reported as such, and code can tell it apart.
        let dir = std::env::temp_dir().join(format!("xcr_rejection_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
        let kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [3; 32]);
        let vc = [7u8; 32];
        let kind = TransactionKind::FastTransfer {
            from: kp.address(),
            to_stealth: Address::from_bytes([1; 32]),
            stealth_view_tag: 0,
            amount: Amount::from_bits(10),
            fee: Amount::from_bits(MIN_BASE_FEE_BITS),
            nonce: 0,
            commitment: domain_hash("XCR.CLI.COMMIT_TAG.V1", &[&vc]),
            innocence_nullifier: None,
        };
        let tx = Transaction {
            id: tx_signing_digest(&kind),
            kind,
            signature_bytes: Vec::new(),
        };
        assert_eq!(
            validate_fast_transfer_state(
                &tx,
                &vc,
                &ledger,
                &mut BTreeMap::new(),
                false,
                MIN_BASE_FEE_BITS
            ),
            Err(PaymentRejection::UnknownSender)
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod reward_binding_tests {
    use super::*;

    struct Miners {
        rules: RuleSchedule,
        seed: Hash32,
        /// A desktop miner: node key `node`, rewards to its separate wallet key `wallet`.
        node: Keypair,
        wallet: Keypair,
        /// A miner whose share commits to no reward address, so it pays its own key.
        solo: Keypair,
        thief: Keypair,
        bound_share: ComputeShare,
        solo_share: ComputeShare,
    }

    fn miners() -> Miners {
        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let seed = Hash32::from_bytes([0x7a; 32]);
        let r0 = rules.rules_at(EpochId(0));
        let key = |b| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [b; 32]);
        let (node, wallet, solo, thief) = (key(0x71), key(0x72), key(0x73), key(0x74));
        let mine = |author: Address, reward| {
            ComputeShare::mine_cpu_share(
                EpochId(0),
                &seed,
                author,
                reward,
                vec![],
                0,
                r0.min_cpu_zero_bits,
                &r0.ponc_vm,
            )
        };
        let bound_share = mine(node.address(), Some(wallet.address()));
        let solo_share = mine(solo.address(), None);
        Miners {
            rules,
            seed,
            node,
            wallet,
            solo,
            thief,
            bound_share,
            solo_share,
        }
    }

    /// Applies a seal of `sealed` for epoch 0 to a fresh ledger at `dir/wal`.
    fn seal(
        m: &Miners,
        dir: &Path,
        wal: &str,
        sealed: &[(ComputeShare, PublicKey, PublicKey)],
    ) -> (io::Result<()>, PersistentLedger) {
        let mut ledger = PersistentLedger::open(dir.join(wal)).unwrap();
        let (mut epoch, mut epoch_seed) = (EpochId(0), m.seed);
        let mut dag = new_share_dag(&m.rules, epoch, epoch_seed);
        let mut meta = BTreeMap::new();
        let mut fees = 0i64;
        let mut pool = SecurityEndurancePool::new();
        let mut committee = None;
        let mut started = Instant::now();
        let mut mined = false;
        let mut anns = BTreeMap::new();
        let mut cum_work = 0u128;
        let mut last_shares = Vec::new();
        let result = apply_epoch_seal(
            NetworkProfile::LocalDevnet,
            &m.rules,
            EpochId(0),
            Amount::ZERO,
            sealed,
            &mut epoch,
            &mut epoch_seed,
            &mut dag,
            &mut meta,
            &mut fees,
            &mut pool,
            &mut ledger,
            &mut anns,
            Some(dir),
            &mut committee,
            &mut cum_work,
            &mut last_shares,
            &mut started,
            &mut mined,
        );
        (result, ledger)
    }

    fn balance(ledger: &PersistentLedger, who: &Keypair) -> Amount {
        ledger
            .pockets
            .get(&who.address())
            .map_or(Amount::ZERO, |p| p.state.balance)
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A relaying peer swaps its own key in as the reward key of shares it passes on. Every
    /// swapped copy is refused, before or after the honest one arrives, and the epoch then pays
    /// the desktop miner's wallet and the solo miner's own key, and the thief nothing.
    #[test]
    fn a_relayed_share_with_a_swapped_reward_key_is_refused_and_the_miner_is_still_paid() {
        let m = miners();
        let mut dag = new_share_dag(&m.rules, EpochId(0), m.seed);
        let mut meta = BTreeMap::new();
        let mut take =
            |dag: &mut EpochShareDag, share: &ComputeShare, author: &Keypair, reward: &Keypair| {
                take_peer_share(
                    &m.rules,
                    EpochId(0),
                    dag,
                    &mut meta,
                    share,
                    author.public_key(),
                    reward.public_key(),
                )
            };

        // The swapped copies arrive first: refused, and nothing is recorded for the authors.
        assert!(!take(&mut dag, &m.bound_share, &m.node, &m.thief));
        assert!(!take(&mut dag, &m.solo_share, &m.solo, &m.thief));
        // Naming the node key instead of the wallet the work commits to is refused too.
        assert!(!take(&mut dag, &m.bound_share, &m.node, &m.node));
        assert!(dag.shares().is_empty());

        // The honest copies are taken, and later swapped copies change nothing.
        assert!(take(&mut dag, &m.bound_share, &m.node, &m.wallet));
        assert!(take(&mut dag, &m.solo_share, &m.solo, &m.solo));
        assert!(!take(&mut dag, &m.bound_share, &m.node, &m.thief));
        assert!(!take(&mut dag, &m.solo_share, &m.solo, &m.thief));
        assert_eq!(
            meta.get(&m.node.address()),
            Some(&(m.node.public_key(), m.wallet.public_key()))
        );
        assert_eq!(
            meta.get(&m.solo.address()),
            Some(&(m.solo.public_key(), m.solo.public_key()))
        );

        // The seal built from what this node took pays the miners' chosen keys.
        let dir = temp_dir("xcr_reward_relay");
        let sealed = collect_ordered_shares(&dag, &meta);
        let (result, ledger) = seal(&m, &dir, "relay.wal", &sealed);
        result.expect("seal applies");
        assert!(balance(&ledger, &m.wallet) > Amount::ZERO);
        assert!(balance(&ledger, &m.solo) > Amount::ZERO);
        assert_eq!(balance(&ledger, &m.thief), Amount::ZERO);
        assert_eq!(balance(&ledger, &m.node), Amount::ZERO);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A seal coordinator may choose which shares to seal, but not where their rewards go: a seal
    /// paying a miner's reward to anyone else is refused, as is one naming two reward keys for
    /// one author. The honest seal applies.
    #[test]
    fn a_seal_that_pays_someone_else_is_refused() {
        let m = miners();
        let dir = temp_dir("xcr_reward_seal");
        let (node, wallet, solo, thief) = (
            m.node.public_key(),
            m.wallet.public_key(),
            m.solo.public_key(),
            m.thief.public_key(),
        );
        let bound = |reward| (m.bound_share.clone(), node, reward);
        let unbound = |reward| (m.solo_share.clone(), solo, reward);

        for (name, sealed) in [
            ("bound.wal", vec![bound(thief), unbound(solo)]),
            ("unbound.wal", vec![bound(wallet), unbound(thief)]),
            // The wallet's work paid to the node key is still not where the miner chose.
            ("node.wal", vec![bound(node), unbound(solo)]),
        ] {
            let (result, ledger) = seal(&m, &dir, name, &sealed);
            assert!(
                result.is_err(),
                "{name}: a redirecting seal must be refused"
            );
            assert_eq!(balance(&ledger, &m.thief), Amount::ZERO);
        }

        // Two keys for one author: the second share is another of the same miner's.
        let r0 = m.rules.rules_at(EpochId(0));
        let second = (1..)
            .find_map(|n| {
                ComputeShare::try_cpu_share_at_nonce(
                    EpochId(0),
                    &m.seed,
                    m.node.address(),
                    Some(m.wallet.address()),
                    vec![],
                    n,
                    r0.min_cpu_zero_bits,
                    &r0.ponc_vm,
                )
            })
            .unwrap();
        let split = vec![bound(wallet), (second, node, thief)];
        assert!(seal(&m, &dir, "split.wal", &split).0.is_err());

        let (result, ledger) = seal(&m, &dir, "honest.wal", &[bound(wallet), unbound(solo)]);
        result.expect("the honest seal applies");
        assert!(balance(&ledger, &m.wallet) > Amount::ZERO);
        assert!(balance(&ledger, &m.solo) > Amount::ZERO);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Before reward-bound shares are in force, any reward key may be named and reward-bound work
    /// is refused; once they are, only the miner's choice is accepted.
    #[test]
    fn the_reward_key_check_follows_the_rule_table() {
        let m = miners();
        let on = *m.rules.rules_at(EpochId(0));
        assert!(on.reward_bound_shares);
        let off = ProtocolRules {
            reward_bound_shares: false,
            ..on
        };
        let (node, wallet, solo, thief) = (
            m.node.public_key(),
            m.wallet.public_key(),
            m.solo.public_key(),
            m.thief.public_key(),
        );
        assert!(share_reward_key_allowed(
            &on,
            &m.bound_share,
            &node,
            &wallet
        ));
        assert!(!share_reward_key_allowed(
            &on,
            &m.bound_share,
            &node,
            &thief
        ));
        assert!(share_reward_key_allowed(&on, &m.solo_share, &solo, &solo));
        assert!(!share_reward_key_allowed(&on, &m.solo_share, &solo, &thief));
        assert!(!share_reward_key_allowed(
            &off,
            &m.bound_share,
            &node,
            &wallet
        ));
        assert!(share_reward_key_allowed(&off, &m.solo_share, &solo, &thief));
        assert_eq!(own_share_reward(&on, &wallet), Some(m.wallet.address()));
        assert_eq!(own_share_reward(&off, &wallet), None);
    }
}

#[cfg(test)]
mod earn_only_tests {
    use super::*;

    fn earn_only_share(seed: &Hash32, author: Address) -> ComputeShare {
        let cfg = PoncVmConfig::devnet_profile();
        let mut pad = Vec::new();
        (0..10_000)
            .find_map(|n| {
                ComputeShare::try_earn_only_share_at_nonce(
                    EpochId(0),
                    seed,
                    author,
                    n,
                    0,
                    3,
                    &cfg,
                    &mut pad,
                )
            })
            .expect("a share within 10,000 nonces")
    }

    /// Phones that only do earn-only work are paid, but never coordinate a bootstrap seal or
    /// count toward the quorum of nodes needed to seal one.
    #[test]
    fn earn_only_authors_never_coordinate_or_count_toward_the_quorum() {
        let seed = Hash32::from_bytes([0x5a; 32]);
        let cfg = PoncVmConfig::devnet_profile();
        let node = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x61; 32]);
        let phone = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x62; 32]);
        // Sort so the phone's address comes first, to show it takes no coordinator rank.
        let (first, second) = if phone.address() < node.address() {
            (&phone, &node)
        } else {
            (&node, &phone)
        };
        let mut dag = EpochShareDag::new(EpochId(0), seed, 3, cfg);
        dag.upsert_best_cpu_share(earn_only_share(&seed, phone.address()))
            .unwrap();
        dag.upsert_best_cpu_share(ComputeShare::mine_cpu_share(
            EpochId(0),
            &seed,
            node.address(),
            None,
            vec![],
            0,
            3,
            &cfg,
        ))
        .unwrap();
        let mut meta = BTreeMap::new();
        for kp in [first, second] {
            meta.insert(kp.address(), (kp.public_key(), kp.public_key()));
        }

        assert_eq!(voting_author_count(&dag, &meta), 1);
        let started = Instant::now() - Duration::from_secs(1);
        // The node is rank 0 among voting authors whatever the phone's address.
        assert!(is_epoch_seal_coordinator(
            node.address(),
            EpochId(0),
            &None,
            &dag,
            &meta,
            started,
            Duration::from_secs(60),
        ));
        assert!(!is_epoch_seal_coordinator(
            phone.address(),
            EpochId(0),
            &None,
            &dag,
            &meta,
            started,
            Duration::from_secs(60),
        ));
    }

    /// Sealing an epoch with a node's share and a phone's earn-only share pays both, but only
    /// the node can be drawn for the next committee. A seal that pays the phone's reward to
    /// another key is refused.
    #[test]
    fn a_sealed_epoch_pays_phones_but_never_elects_them() {
        let dir = std::env::temp_dir().join(format!("xcr_earn_only_seal_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let seed = Hash32::from_bytes([0x5c; 32]);
        let r0 = rules.rules_at(EpochId(0));
        let node = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x65; 32]);
        let phone = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x66; 32]);
        let thief = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x67; 32]);
        let node_share = ComputeShare::mine_cpu_share(
            EpochId(0),
            &seed,
            node.address(),
            None,
            vec![],
            0,
            r0.min_cpu_zero_bits,
            &r0.ponc_vm,
        );
        let mut pad = Vec::new();
        let phone_share = (0..1_000_000u64)
            .find_map(|n| {
                ComputeShare::try_earn_only_share_at_nonce(
                    EpochId(0),
                    &seed,
                    phone.address(),
                    n,
                    0,
                    r0.min_cpu_zero_bits,
                    &r0.ponc_vm,
                    &mut pad,
                )
            })
            .expect("an earn-only share");

        let seal = |phone_reward: PublicKey, wal: &str| {
            let mut ledger = PersistentLedger::open(dir.join(wal)).unwrap();
            let sealed = vec![
                (node_share.clone(), node.public_key(), node.public_key()),
                (phone_share.clone(), phone.public_key(), phone_reward),
            ];
            let (mut epoch, mut epoch_seed) = (EpochId(0), seed);
            let mut dag = new_share_dag(&rules, epoch, epoch_seed);
            let mut meta = BTreeMap::new();
            let mut fees = 0i64;
            let mut pool = SecurityEndurancePool::new();
            let mut committee = None;
            let mut started = Instant::now();
            let mut mined = false;
            let mut anns = BTreeMap::new();
            let mut cum_work = 0u128;
            let mut last_shares = Vec::new();
            let result = apply_epoch_seal(
                NetworkProfile::LocalDevnet,
                &rules,
                EpochId(0),
                Amount::ZERO,
                &sealed,
                &mut epoch,
                &mut epoch_seed,
                &mut dag,
                &mut meta,
                &mut fees,
                &mut pool,
                &mut ledger,
                &mut anns,
                Some(&dir),
                &mut committee,
                &mut cum_work,
                &mut last_shares,
                &mut started,
                &mut mined,
            );
            (result, ledger, committee)
        };

        let (result, ledger, committee) = seal(phone.public_key(), "ok.wal");
        result.expect("seal applies");
        let committee = committee.expect("a committee for epoch 1");
        assert!(committee.get_member(&node.address()).is_some());
        assert!(
            committee.get_member(&phone.address()).is_none(),
            "a phone must never be drawn for a committee"
        );
        // Both were paid, the phone into its own Pocket.
        for who in [node.address(), phone.address()] {
            let paid = ledger.pockets.get(&who).map(|p| p.state.balance);
            assert!(paid.is_some_and(|b| b > Amount::ZERO), "{who:?} unpaid");
        }

        let (result, _, _) = seal(thief.public_key(), "thief.wal");
        assert!(
            result.is_err(),
            "a seal redirecting a phone's reward must be refused"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// An earn-only share may only pay its own author, so a relaying node can't take a phone's
    /// rewards, and it can't name a reward address, since its work commits to none.
    #[test]
    fn earn_only_rewards_are_bound_to_the_author() {
        let seed = Hash32::from_bytes([0x5b; 32]);
        let rules = *RuleSchedule::for_network(NetworkProfile::LocalDevnet).rules_at(EpochId(0));
        let phone = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x63; 32]);
        let thief = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x64; 32]);
        let share = earn_only_share(&seed, phone.address());
        let (phone_pk, thief_pk) = (phone.public_key(), thief.public_key());
        assert!(share_reward_key_allowed(
            &rules, &share, &phone_pk, &phone_pk
        ));
        assert!(!share_reward_key_allowed(
            &rules, &share, &phone_pk, &thief_pk
        ));
        let mut named = share;
        named.reward = Some(thief.address());
        let mut dag = EpochShareDag::new(EpochId(0), seed, 3, PoncVmConfig::devnet_profile());
        assert_eq!(
            dag.submit_share(named),
            Err(xcr_ponc::ShareError::UnboundReward)
        );
    }

    #[test]
    fn offline_committee_takeover_and_stateless_q8_difficulty_scaling() {
        let seed = Hash32::from_bytes([0x7a; 32]);
        let comm_kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x10; 32]);
        let survivor_kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x20; 32]);
        let comm = Some(QuorumCommittee::new(
            EpochId(5),
            vec![QuorumMember {
                address: comm_kp.address(),
                public_key: comm_kp.public_key(),
                weight: 1_000,
                wan_rtt_ms: 50,
            }],
        ));
        let dag = EpochShareDag::new(EpochId(5), seed, 3, PoncVmConfig::devnet_profile());
        let mut share_meta = BTreeMap::new();
        share_meta.insert(
            survivor_kp.address(),
            (survivor_kp.public_key(), survivor_kp.public_key()),
        );

        // Before the offline committee stagger window expires (`60s + 1*8s + 16s = 84s`),
        // a non-committee miner waits politely for the elected committee:
        let recent_start = Instant::now() - Duration::from_secs(70);
        assert!(!is_epoch_seal_coordinator(
            survivor_kp.address(),
            EpochId(5),
            &comm,
            &dag,
            &share_meta,
            recent_start,
            Duration::from_secs(60),
        ));

        // Once all committee members have missed their window (`>= 84s`), the surviving miner
        // deterministically takes over seal coordination so the chain never stalls:
        let stalled_start = Instant::now() - Duration::from_secs(90);
        assert!(is_epoch_seal_coordinator(
            survivor_kp.address(),
            EpochId(5),
            &comm,
            &dag,
            &share_meta,
            stalled_start,
            Duration::from_secs(60),
        ));

        // Stateless dynamic Q8 difficulty rises when prior seal exceeded `DEFAULT_TARGET_EPOCH_SHARES`
        // with high-difficulty shares, and drops cleanly back to `floor_q8` when sparse:
        let main_rules = *RuleSchedule::for_network(NetworkProfile::Mainnet).rules_at(EpochId(0));
        assert_eq!(
            derive_epoch_difficulty_q8(&main_rules, &[]),
            10 * DIFFICULTY_Q8_ONE_BIT
        );
        let mut heavy_digest = [0u8; 32];
        heavy_digest[2] = 0b1000_0000; // 16 leading zero bits
        let fake_share = ComputeShare {
            id: Hash32::from_bytes([1; 32]),
            epoch: EpochId(0),
            author: survivor_kp.address(),
            parents: Vec::new(),
            work: WorkProof::CpuVm {
                nonce: 0,
                digest: Hash32(heavy_digest),
            },
            verified_weight: 100,
            signal_bits: 0,
            reward: None,
        };
        let crowded: Vec<(ComputeShare, PublicKey, PublicKey)> = (0..220)
            .map(|_| {
                (
                    fake_share.clone(),
                    survivor_kp.public_key(),
                    survivor_kp.public_key(),
                )
            })
            .collect();
        let raised = derive_epoch_difficulty_q8(&main_rules, &crowded);
        assert!(
            raised >= 13 * DIFFICULTY_Q8_ONE_BIT,
            "expected raised Q8 threshold >= 13 bits on crowded 16-bit seal, got {raised}"
        );

        // Single-survivor node resilience: `effective_min_quorum_peers` steps down 3 -> 2 -> 1
        // after prolonged silence so dropping 6 or 7 out of 8 nodes never stalls epoch sealing:
        assert_eq!(
            effective_min_quorum_peers(3, Duration::from_secs(30), Duration::from_secs(60)),
            3
        );
        assert_eq!(
            effective_min_quorum_peers(3, Duration::from_secs(125), Duration::from_secs(60)),
            2
        );
        assert_eq!(
            effective_min_quorum_peers(3, Duration::from_secs(185), Duration::from_secs(60)),
            1
        );
    }
}
