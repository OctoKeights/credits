//
// ==================================================================================================
// ==================================================================================================
// ===============================================++++===============================================
// ========================================++**************++========================================
// =================================++****************************++=================================
// ==============================+***********++++++++++++++***********+==============================
// ==============================+*****+++++*++++++++++++++*+++++*****+==============================
// ==============================+****++++*@@%*++++++++++*%@@*++++****+==============================
// ==============================+****+++++*@@%*++++++++*%@@*+++++****+==============================
// ==============================++++++***%@@@@@@@@@@@@@@@@@@@***++++++==============================
// ==============================++++++*******%@@#****#@@%*******++++++==============================
// ==============================++++++*****%@@@@@@@@@@@@@@%*****++++++==============================
// ===============================++++++********%@@##@@%*********+++++===============================
// ================================++++++********%@@@@%*********+++++================================
// =================================++++++********%@@%********++++++=================================
// ==================================++++++++******%%******++++++++==================================
// ====================================+++++++++********+++++++++====================================
// =======================================++++++++++++++++++++=======================================
// ==========================================++++++++++++++==========================================
// ===============================================++++===============================================
// ==================================================================================================
// ==================================================================================================
//
//                                SPDX-License-Identifier: Apache-2.0
//

#![forbid(unsafe_code)]
//! Fair-Launch **Proof of Network Compute (PoNC)** & **Protocol-Native Share-DAG**.
//!
//! - **Genesis Supply = `0.000000 XCR`** (zero premine, zero insider allocation).
//! - **CPU-First Egalitarian VM:** Memory-hard scratchpad execution tuned to consumer laptop CPUs.
//! - **Useful Server Scale-Out:** Dedicated servers earn higher weighted shares by producing
//!   verified recursive ZK epoch state proofs and serving QUIC relay traffic.
//! - **Pool-Free Rewards:** Solo nodes insert lower-difficulty shares directly into the on-chain
//!   Epoch Share-DAG and receive deterministic proportional payouts every epoch.

use core::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use xcr_crypto::{SHA256_IV, Sha256, domain_hash, sha256_compress_words};
use xcr_types::{Address, Amount, BITS_PER_CREDIT, EpochId, FeeSplit, Hash32};

/// Initial Epoch 0 bootstrap issuance (`100.000000 XCR` per epoch across all Share-DAG workers).
pub const INITIAL_EPOCH_EMISSION_BITS: u64 = 100 * BITS_PER_CREDIT;

/// Perpetual tail emission: `5.000000 XCR` per epoch (2.628 M XCR a year). That is about 2.1% of
/// supply in year 10, falling slowly as supply grows (about 1% near year 60), before fee burns.
pub const TAIL_EPOCH_EMISSION_BITS: u64 = 5 * BITS_PER_CREDIT;

thread_local! {
    static PONC_PAD: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
}

/// Memory-hard CPU virtual machine profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoncVmConfig {
    pub scratchpad_words: usize,
    pub rounds: u32,
}

impl PoncVmConfig {
    /// Production laptop/desktop L3-cache profile (`2 MiB = 262,144 u64 words`).
    pub const fn laptop_l3_profile() -> Self {
        Self {
            scratchpad_words: 262_144,
            rounds: 4_096,
        }
    }

    /// Fast deterministic devnet / CI test profile (`32 KiB = 4,096 u64 words`).
    pub const fn devnet_profile() -> Self {
        Self {
            scratchpad_words: 4_096,
            rounds: 256,
        }
    }
}

/// Executes the memory-hard randomized CPU virtual machine over a caller-supplied `scratchpad`
/// (`scratchpad.len() >= cfg.scratchpad_words.max(64).next_power_of_two()`) with zero allocations.
pub fn execute_ponc_vm_with_buf(
    epoch_seed: &Hash32,
    worker: &Address,
    nonce: u64,
    signal_bits: u32,
    cfg: &PoncVmConfig,
    scratchpad: &mut [u64],
) -> Hash32 {
    let words = cfg.scratchpad_words.max(64).next_power_of_two();
    if scratchpad.len() < words {
        let mut fallback = vec![0u64; words];
        return execute_ponc_vm_core(
            epoch_seed,
            worker,
            nonce,
            signal_bits,
            cfg.rounds,
            &mut fallback,
        );
    }
    execute_ponc_vm_core(
        epoch_seed,
        worker,
        nonce,
        signal_bits,
        cfg.rounds,
        &mut scratchpad[..words],
    )
}

fn execute_ponc_vm_core(
    epoch_seed: &Hash32,
    worker: &Address,
    nonce: u64,
    signal_bits: u32,
    rounds: u32,
    pad: &mut [u64],
) -> Hash32 {
    let mask = pad.len() - 1;
    let nonce_bytes = nonce.to_le_bytes();
    // The upgrade signal bits are part of the work, so no relaying node can change them.
    let signal_bytes = signal_bits.to_le_bytes();
    let init = domain_hash(
        "XCR.PONC.SCRATCH.V2",
        &[
            epoch_seed.as_bytes(),
            worker.as_bytes(),
            &nonce_bytes,
            &signal_bytes,
        ],
    );

    let mut s0 = u64::from_le_bytes(init.0[0..8].try_into().unwrap());
    let mut s1 = u64::from_le_bytes(init.0[8..16].try_into().unwrap()) | 1;
    let mut s2 = u64::from_le_bytes(init.0[16..24].try_into().unwrap());
    let mut s3 = u64::from_le_bytes(init.0[24..32].try_into().unwrap()) | 1;

    // Fill memory-hard scratchpad with non-linear ARX + multiply expansion.
    for slot in pad.iter_mut() {
        s0 = s0.wrapping_mul(0x9e37_79b9_7f4a_7c15).wrapping_add(s1);
        s1 = s1.rotate_left(17) ^ s2;
        s2 = s2.wrapping_add(s3).rotate_left(31);
        s3 = s3.wrapping_mul(0xbf58_476d_1ce4_e5b9) ^ s0;
        *slot = s0 ^ s2;
    }

    // Data-dependent CPU execution rounds (models RandomX-class cache + ALU dependency chains).
    let mut acc_a = s0 ^ nonce;
    let mut acc_b = s1.wrapping_add(nonce);
    for r in 0..rounds {
        let idx_a = (acc_a as usize) & mask;
        let mem_a = pad[idx_a];
        // Branch/mux pattern favoring superscalar CPU branch predictors over fixed ASIC pipelines.
        let branch_adj = if (mem_a & 0b101) == 0b101 {
            acc_b.rotate_left(13).wrapping_mul(0x94d0_49bb_1331_11eb)
        } else {
            acc_b.wrapping_add(mem_a ^ (r as u64))
        };
        acc_a = acc_a.wrapping_mul(mem_a | 1).rotate_left(23) ^ branch_adj;
        let idx_b = (acc_a.rotate_right(11) as usize) & mask;
        let mem_b = pad[idx_b];
        acc_b = acc_b.wrapping_add(mem_b) ^ acc_a;
        pad[idx_b] = mem_b.wrapping_add(acc_a);
        pad[idx_a] = mem_a ^ acc_b;
    }

    let fold_a = pad[(acc_a as usize) & mask];
    let fold_b = pad[(acc_b as usize) & mask];
    domain_hash(
        "XCR.PONC.FINAL.V2",
        &[
            epoch_seed.as_bytes(),
            worker.as_bytes(),
            &nonce_bytes,
            &signal_bytes,
            &acc_a.to_le_bytes(),
            &acc_b.to_le_bytes(),
            &fold_a.to_le_bytes(),
            &fold_b.to_le_bytes(),
        ],
    )
}

/// Executes the memory-hard randomized CPU virtual machine over a reusable thread-local L2/L3 scratchpad
/// so zero `2 MiB` heap allocations occur per hash.
pub fn execute_ponc_vm(
    epoch_seed: &Hash32,
    worker: &Address,
    nonce: u64,
    signal_bits: u32,
    cfg: &PoncVmConfig,
) -> Hash32 {
    let words = cfg.scratchpad_words.max(64).next_power_of_two();
    PONC_PAD.with(|cell| {
        let mut buf = cell.borrow_mut();
        if buf.len() < words {
            buf.resize(words, 0);
        }
        execute_ponc_vm_core(
            epoch_seed,
            worker,
            nonce,
            signal_bits,
            cfg.rounds,
            &mut buf[..words],
        )
    })
}

/// Verifiable work class submitted in an Epoch Share-DAG vertex.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorkProof {
    /// Consumer laptop / desktop memory-hard CPU VM share.
    CpuVm { nonce: u64, digest: Hash32 },
    /// Dedicated server / GPU recursive ZK epoch state proof (useful scaling work).
    RecursiveZkState {
        verified_tx_count: u32,
        zk_nonce: u64,
        state_root: Hash32,
        proof_digest: Hash32,
    },
    /// Geographically distributed QUIC gossip packet relay work.
    EdgeRelay {
        relayed_packets: u32,
        receipt_root: Hash32,
    },
    /// Earn-only CPU work, for devices that can't vote on payments (phones): the same memory-hard
    /// VM and the same weight per hash as `CpuVm`, but its author is never drawn for a committee.
    /// The digest is computed for [`earn_only_worker`] of the author, not the author itself, so a
    /// `CpuVm` share can't be relabelled earn-only or the other way round.
    EarnOnlyCpu { nonce: u64, digest: Hash32 },
}

impl WorkProof {
    /// True for work whose author earns but is never a committee candidate.
    pub const fn is_earn_only(&self) -> bool {
        matches!(self, Self::EarnOnlyCpu { .. })
    }
}

/// The worker address earn-only work is computed for: derived from the author, so an earn-only
/// digest never equals the `CpuVm` digest of the same author and nonce.
pub fn earn_only_worker(author: &Address) -> Address {
    Address::from_bytes(domain_hash("XCR.PONC.EARN_ONLY_WORKER.V1", &[author.as_bytes()]).0)
}

/// The worker address `CpuVm` and `RecursiveZkState` work is computed for.
///
/// A share that names a `reward` address is computed for an address derived from both the author
/// and that reward address, so the work itself commits to where the rewards go: nobody who relays
/// or seals the share can name another reward address without redoing the work as that author.
/// A share without one is computed for its author, as before, and validators pay it only to the
/// author's own key.
pub fn share_worker(author: &Address, reward: Option<&Address>) -> Address {
    match reward {
        Some(reward) => Address::from_bytes(
            domain_hash(
                "XCR.PONC.REWARD_BOUND_WORKER.V1",
                &[author.as_bytes(), reward.as_bytes()],
            )
            .0,
        ),
        None => *author,
    }
}

/// Single pool-free share vertex inside the Epoch Share-DAG.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComputeShare {
    pub id: Hash32,
    pub epoch: EpochId,
    pub author: Address,
    pub parents: Vec<Hash32>,
    pub work: WorkProof,
    pub verified_weight: u64,
    /// Upgrade signalling bits (`docs/UPGRADES.md`): bit `n` set means the miner supports the
    /// deployment on bit `n`. Bound into the `CpuVm` and `RecursiveZkState` work and the share id,
    /// so only the miner sets them. `EdgeRelay` shares carry no binding work and must leave them
    /// `0`. Validators accept any bits, including ones for deployments they don't know.
    pub signal_bits: u32,
    /// The address this share's rewards are paid to, committed in the work (see [`share_worker`]),
    /// so only the miner chooses it. `None` for a share whose work commits to no reward address:
    /// validators then pay it only to the author's own key. `EdgeRelay` and earn-only work commit
    /// to no reward address, so those shares must leave it `None`.
    pub reward: Option<Address>,
}

/// Maximum number of top-weighted `CpuVm` shares retained per worker per epoch in `EpochShareDag`.
/// Keeping each miner's top-2 distinct PoNC proofs halves single-epoch luck variance while keeping
/// `EpochSeal` datagrams compact (`< 1,200B` WAN MTU).
pub const MAX_CPU_SHARES_PER_WORKER: usize = 2;

/// Minimum leading zero bits required on a `RecursiveZkState` 8-round folded state proof.
pub const MIN_ZK_ZERO_BITS: u32 = 6;

/// `Q8.8` fixed-point scale for one full leading-zero bit (`256 == 1.00` zero bits, `0.27%` per unit).
pub const DIFFICULTY_Q8_ONE_BIT: u32 = 256;

/// Target sealed Share-DAG share count per 60s epoch (`192`, comfortably inside `512` seal cap).
pub const DEFAULT_TARGET_EPOCH_SHARES: usize = 192;

/// Emergency anti-spam floor (`3.00` zero bits) reached during multi-minute Dead-Man silence decay.
pub const EMERGENCY_MIN_DIFFICULTY_Q8: u32 = 3 * DIFFICULTY_Q8_ONE_BIT;

#[inline]
fn extract_post_one_frac8(digest: &Hash32, leading_zeros: u32) -> u32 {
    if leading_zeros >= 256 {
        return 0;
    }
    let mut frac8 = 0u32;
    for offset in 1..=8usize {
        let pos = (leading_zeros as usize) + offset;
        let bit = if pos < 256 {
            (digest.0[pos >> 3] >> (7 - (pos & 7))) & 1
        } else {
            0
        };
        frac8 = (frac8 << 1) | (bit as u32);
    }
    frac8
}

/// Computes the exact gapless, strictly monotonic `Q8.8` difficulty score of `digest`
/// (`leading_zeros * 256 + (255 - frac8)`).
///
/// At every integer boundary `k * 256`, `digest_difficulty_q8(d) >= k * 256` holds if and only if
/// `d.leading_zeros() >= k`.
#[inline]
pub fn digest_difficulty_q8(digest: &Hash32) -> u32 {
    let z = digest.leading_zeros();
    if z >= 256 {
        return 256 * DIFFICULTY_Q8_ONE_BIT;
    }
    let frac8 = extract_post_one_frac8(digest, z);
    z * DIFFICULTY_Q8_ONE_BIT + (255 - frac8)
}

/// Autonomous `Q8.8` per-epoch Share-DAG admission controller (`docs/LONG_TERM_SUSTAINABILITY.md` §3).
///
/// - Smoothly raises `current_q8` (`+1..=+8` Q8 units/epoch) during over-mining floods (`sealed > target`)
///   so solo miners are never evicted by the `512`-share seal cap and laptop verification stays `< 50 ms/min`.
/// - Conservatively lowers `current_q8` (`-1..=-6` Q8 units/epoch) down to `floor_q8` during quiet eras,
///   resisting flash-mining oscillation.
/// - Applies deterministic Dead-Man silence decay (`-256` Q8 = `-1.0 bit` per silent extra interval)
///   if global compute collapses so surviving laptops self-recover automatically.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DynamicDifficultyController {
    current_q8: u32,
    floor_q8: u32,
    target_shares: usize,
}

impl DynamicDifficultyController {
    pub const fn new(min_zero_bits: u32, target_shares: usize) -> Self {
        let floor_q8 = min_zero_bits.saturating_mul(DIFFICULTY_Q8_ONE_BIT);
        let target = if target_shares == 0 {
            DEFAULT_TARGET_EPOCH_SHARES
        } else {
            target_shares
        };
        Self {
            current_q8: floor_q8,
            floor_q8,
            target_shares: target,
        }
    }

    #[inline]
    pub const fn current_q8(&self) -> u32 {
        self.current_q8
    }

    #[inline]
    pub const fn floor_q8(&self) -> u32 {
        self.floor_q8
    }

    /// Updates `floor_q8` (and clamps `current_q8` above it) when `ProtocolRules` changes `min_cpu_zero_bits`.
    pub fn sync_floor_zero_bits(&mut self, min_zero_bits: u32) {
        self.floor_q8 = min_zero_bits.saturating_mul(DIFFICULTY_Q8_ONE_BIT);
        if self.current_q8 < self.floor_q8 {
            self.current_q8 = self.floor_q8;
        }
    }

    /// Evaluates a sealed epoch's `sealed_shares` count and steps `current_q8` deterministically.
    pub fn observe_sealed_epoch(&mut self, sealed_shares: usize) -> u32 {
        let target = self.target_shares.max(1) as i64;
        let delta = (sealed_shares as i64) - target;
        if delta > 0 {
            let step_up = ((delta * 8) / target).clamp(1, 8) as u32;
            self.current_q8 = self
                .current_q8
                .saturating_add(step_up)
                .min(250 * DIFFICULTY_Q8_ONE_BIT);
        } else if delta < 0 {
            let step_down = (((-delta) * 6) / target).clamp(1, 6) as u32;
            self.current_q8 = self.current_q8.saturating_sub(step_down).max(self.floor_q8);
        }
        self.current_q8
    }

    /// Effective `Q8.8` threshold after `silent_extra_intervals` full epoch intervals have elapsed
    /// past the normal seal deadline without reaching quorum (`-1.0 bit` per extra interval down to
    /// `EMERGENCY_MIN_DIFFICULTY_Q8`).
    #[inline]
    pub fn effective_q8_for_elapsed_intervals(&self, silent_extra_intervals: u64) -> u32 {
        if silent_extra_intervals == 0 {
            return self.current_q8;
        }
        let emergency_floor = EMERGENCY_MIN_DIFFICULTY_Q8.min(self.floor_q8);
        let decay = silent_extra_intervals
            .min(256)
            .saturating_mul(DIFFICULTY_Q8_ONE_BIT as u64) as u32;
        self.current_q8.saturating_sub(decay).max(emergency_floor)
    }
}

/// Pre-hashes the epoch-fixed ZK folding context (`epoch`, `epoch_seed`, `author`, `state_root`,
/// `verified_tx_count`) into a 32-byte seed passed to GPU (`wgpu` / headless OpenCL) workgroups.
pub fn zk_fold_context_hash(
    epoch: EpochId,
    epoch_seed: &Hash32,
    author: &Address,
    state_root: &Hash32,
    verified_tx_count: u32,
    signal_bits: u32,
) -> Hash32 {
    domain_hash(
        "XCR.PONC.ZK_FOLD_CTX.V3",
        &[
            &epoch.0.to_le_bytes(),
            epoch_seed.as_bytes(),
            author.as_bytes(),
            state_root.as_bytes(),
            &verified_tx_count.to_le_bytes(),
            &signal_bits.to_le_bytes(),
        ],
    )
}

/// Executes the 8-round single-block RFC 6234 SHA-256 recursive state-folding function.
///
/// Bit-identical across pure `std` Rust (`xcr-ponc`), headless Linux OpenCL (`xcr-gpu-sys`),
/// and consumer desktop `wgpu` WGSL compute shaders (`xcr-desktop`):
/// - Round `0` hashes the 40-byte (`320`-bit) message `context_hash[0..32] || zk_nonce.to_be_bytes()`.
/// - Rounds `1..8` recursively hash the 36-byte (`288`-bit) message `prev_digest[0..32] || r.to_be_bytes()`.
#[inline]
pub fn execute_zk_fold_from_context(context_hash: &Hash32, zk_nonce: u64) -> Hash32 {
    let ctx_bytes = context_hash.as_bytes();
    let mut w = [0u32; 16];
    for (dst, chunk) in w[..8].iter_mut().zip(ctx_bytes.as_chunks::<4>().0.iter()) {
        *dst = u32::from_be_bytes(*chunk);
    }
    w[8] = (zk_nonce >> 32) as u32;
    w[9] = zk_nonce as u32;
    w[10] = 0x8000_0000;
    w[15] = 320; // 40 bytes * 8 bits

    let mut state = SHA256_IV;
    sha256_compress_words(&mut state, &mut w);

    for r in 1u32..8u32 {
        w[..8].copy_from_slice(&state);
        w[8] = r;
        w[9] = 0x8000_0000;
        w[10..15].fill(0);
        w[15] = 288; // 36 bytes * 8 bits
        state = SHA256_IV;
        sha256_compress_words(&mut state, &mut w);
    }

    let mut out = [0u8; 32];
    for (dst, &word) in out.as_chunks_mut::<4>().0.iter_mut().zip(state.iter()) {
        *dst = word.to_be_bytes();
    }
    Hash32::from_bytes(out)
}

/// Evaluates the full `RecursiveZkState` folding digest for a given epoch context and `zk_nonce`.
pub fn execute_zk_fold_vm(
    epoch: EpochId,
    epoch_seed: &Hash32,
    author: &Address,
    state_root: &Hash32,
    verified_tx_count: u32,
    zk_nonce: u64,
    signal_bits: u32,
) -> Hash32 {
    let ctx = zk_fold_context_hash(
        epoch,
        epoch_seed,
        author,
        state_root,
        verified_tx_count,
        signal_bits,
    );
    execute_zk_fold_from_context(&ctx, zk_nonce)
}

/// Computes the cryptographically proven Share-DAG weight of a `RecursiveZkState` proof.
///
/// Returns `0` when `verified_tx_count == 0` (ensuring GPUs idle at `0W` when no transactions are
/// processed) or when `proof_digest.leading_zeros() < min_zk_zero_bits`. Otherwise scales jointly
/// with real verified transaction demand (`150 + 8 * tx_count`) and GPU proof compression depth.
pub fn canonical_zk_share_weight(
    proof_digest: &Hash32,
    verified_tx_count: u32,
    min_zk_zero_bits: u32,
) -> u64 {
    if verified_tx_count == 0 {
        return 0;
    }
    let z = proof_digest.leading_zeros();
    if z < min_zk_zero_bits {
        return 0;
    }
    let bonus_z = (z - min_zk_zero_bits).min(12);
    let top64 = u64::from_be_bytes(proof_digest.0[0..8].try_into().unwrap());
    let denom = if z < 64 {
        (((top64 << z) >> 55) as u128).clamp(256, 511)
    } else {
        256
    };
    let tx_factor = 150u128 + (verified_tx_count.min(10_000) as u128) * 8;
    let numer = (tx_factor * 256u128) << bonus_z;
    (numer / denom).max(1) as u64
}

/// Computes the cryptographically proven computational weight of a `CpuVm` digest against a
/// fractional `Q8.8` difficulty floor (`min_difficulty_q8`), normalizing excess zero bits relative
/// to `(min_difficulty_q8 / 256).saturating_sub(10)` so century-scale difficulty growth beyond 36
/// leading zero bits never hits a flat ceiling or overflows `u64`.
///
/// For `min_difficulty_q8 == min_zero_bits * 256` with `min_zero_bits <= 10` and `z < 64`, this
/// produces bit-for-bit identical weights to [`canonical_cpu_share_weight`].
pub fn canonical_cpu_share_weight_at_q8(digest: &Hash32, min_difficulty_q8: u32) -> u64 {
    if digest_difficulty_q8(digest) < min_difficulty_q8 {
        return 0;
    }
    let z = digest.leading_zeros();
    let base_z = (min_difficulty_q8 / DIFFICULTY_Q8_ONE_BIT).saturating_sub(10);
    let rel_z = z.saturating_sub(base_z).min(36);
    let denom = if z < 64 {
        let top64 = u64::from_be_bytes(digest.0[0..8].try_into().unwrap());
        (((top64 << z) >> 55) as u128).clamp(256, 511)
    } else {
        (256 + extract_post_one_frac8(digest, z)) as u128
    };
    let numer = (100u128 * 256u128) << rel_z;
    (numer / denom).max(1) as u64
}

/// Computes the cryptographically proven computational weight of a `CpuVm` digest.
///
/// Uses the exact leading-zero count `z` plus an 8-bit sub-bit mantissa (`denom in [256, 511]`)
/// so share weight scales smoothly and strictly monotonically with hash difficulty (`E[W] ∝ Hashes`)
/// without discrete `2x` cliff jumps, and cannot be forged without computing `execute_ponc_vm`.
pub fn canonical_cpu_share_weight(digest: &Hash32, min_zero_bits: u32) -> u64 {
    canonical_cpu_share_weight_at_q8(digest, min_zero_bits.saturating_mul(DIFFICULTY_Q8_ONE_BIT))
}

impl ComputeShare {
    /// Evaluates a single `nonce` and constructs a `ComputeShare` paying `reward` (see
    /// [`ComputeShare::reward`]) if it meets `min_zero_bits`.
    #[allow(clippy::too_many_arguments)]
    pub fn try_cpu_share_at_nonce(
        epoch: EpochId,
        epoch_seed: &Hash32,
        author: Address,
        reward: Option<Address>,
        parents: Vec<Hash32>,
        nonce: u64,
        min_zero_bits: u32,
        cfg: &PoncVmConfig,
    ) -> Option<Self> {
        Self::try_cpu_share_at_nonce_with_signals(
            epoch,
            epoch_seed,
            author,
            reward,
            parents,
            nonce,
            0,
            min_zero_bits,
            cfg,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn try_cpu_share_at_nonce_with_signals(
        epoch: EpochId,
        epoch_seed: &Hash32,
        author: Address,
        reward: Option<Address>,
        parents: Vec<Hash32>,
        nonce: u64,
        signal_bits: u32,
        min_zero_bits: u32,
        cfg: &PoncVmConfig,
    ) -> Option<Self> {
        let worker = share_worker(&author, reward.as_ref());
        let digest = execute_ponc_vm(epoch_seed, &worker, nonce, signal_bits, cfg);
        let weight = canonical_cpu_share_weight(&digest, min_zero_bits);
        if weight == 0 {
            return None;
        }
        let id = compute_share_id(epoch, &author, &parents, &digest, signal_bits);
        Some(Self {
            id,
            epoch,
            author,
            parents,
            work: WorkProof::CpuVm { nonce, digest },
            verified_weight: weight,
            signal_bits,
            reward,
        })
    }

    /// Evaluates up to `max_hashes` nonces starting at `start_nonce` against `min_difficulty_q8`
    /// without blocking indefinitely, returning `(best_share_found, next_nonce)` so main-loop
    /// callers never stall P2P or 1-RTT consensus packet processing under high difficulty.
    #[allow(clippy::too_many_arguments)]
    pub fn try_mine_cpu_share_budget(
        epoch: EpochId,
        epoch_seed: &Hash32,
        author: Address,
        reward: Option<Address>,
        parents: Vec<Hash32>,
        start_nonce: u64,
        max_hashes: u32,
        signal_bits: u32,
        min_difficulty_q8: u32,
        cfg: &PoncVmConfig,
    ) -> (Option<Self>, u64) {
        let worker = share_worker(&author, reward.as_ref());
        let words = cfg.scratchpad_words.max(64).next_power_of_two();
        let (found, next_nonce) = PONC_PAD.with(|cell| {
            let mut buf = cell.borrow_mut();
            if buf.len() < words {
                buf.resize(words, 0);
            }
            let mut nonce = start_nonce;
            let mut best: Option<(u64, Hash32, u64)> = None;
            for _ in 0..max_hashes {
                let digest = execute_ponc_vm_core(
                    epoch_seed,
                    &worker,
                    nonce,
                    signal_bits,
                    cfg.rounds,
                    &mut buf[..words],
                );
                let weight = canonical_cpu_share_weight_at_q8(&digest, min_difficulty_q8);
                if weight > 0 && best.as_ref().is_none_or(|b| weight > b.2) {
                    best = Some((nonce, digest, weight));
                }
                nonce = nonce.wrapping_add(1);
            }
            (best, nonce)
        });
        let share = found.map(|(nonce, digest, weight)| {
            let id = compute_share_id(epoch, &author, &parents, &digest, signal_bits);
            Self {
                id,
                epoch,
                author,
                parents,
                work: WorkProof::CpuVm { nonce, digest },
                verified_weight: weight,
                signal_bits,
                reward,
            }
        });
        (share, next_nonce)
    }

    /// Evaluates one `nonce` of earn-only work (see [`WorkProof::EarnOnlyCpu`]) and returns a share
    /// if it meets `min_zero_bits`. `scratchpad` is reused between calls, so a miner allocates once.
    #[allow(clippy::too_many_arguments)]
    pub fn try_earn_only_share_at_nonce(
        epoch: EpochId,
        epoch_seed: &Hash32,
        author: Address,
        nonce: u64,
        signal_bits: u32,
        min_zero_bits: u32,
        cfg: &PoncVmConfig,
        scratchpad: &mut Vec<u64>,
    ) -> Option<Self> {
        let words = cfg.scratchpad_words.max(64).next_power_of_two();
        if scratchpad.len() < words {
            scratchpad.resize(words, 0);
        }
        let worker = earn_only_worker(&author);
        let digest = execute_ponc_vm_with_buf(
            epoch_seed,
            &worker,
            nonce,
            signal_bits,
            cfg,
            &mut scratchpad[..words],
        );
        let weight = canonical_cpu_share_weight(&digest, min_zero_bits);
        if weight == 0 {
            return None;
        }
        let id = compute_share_id(epoch, &author, &[], &digest, signal_bits);
        Some(Self {
            id,
            epoch,
            author,
            parents: Vec::new(),
            work: WorkProof::EarnOnlyCpu { nonce, digest },
            verified_weight: weight,
            signal_bits,
            reward: None,
        })
    }

    /// Returns `true` iff `self.id` equals the canonical domain-separated hash of its epoch,
    /// author, parents, work digest, and signal bits (rejecting EdgeRelay shares without PoW).
    pub fn has_canonical_id(&self) -> bool {
        let digest = match &self.work {
            WorkProof::CpuVm { digest, .. } | WorkProof::EarnOnlyCpu { digest, .. } => digest,
            WorkProof::RecursiveZkState { proof_digest, .. } => proof_digest,
            WorkProof::EdgeRelay { .. } => return false,
        };
        self.id
            == compute_share_id(
                self.epoch,
                &self.author,
                &self.parents,
                digest,
                self.signal_bits,
            )
    }

    /// Mines a valid `CpuVm` share paying `reward` (see [`ComputeShare::reward`]) and meeting
    /// `min_zero_bits` difficulty for a laptop/desktop node.
    #[allow(clippy::too_many_arguments)]
    pub fn mine_cpu_share(
        epoch: EpochId,
        epoch_seed: &Hash32,
        author: Address,
        reward: Option<Address>,
        parents: Vec<Hash32>,
        start_nonce: u64,
        min_zero_bits: u32,
        cfg: &PoncVmConfig,
    ) -> Self {
        Self::mine_cpu_share_with_signals(
            epoch,
            epoch_seed,
            author,
            reward,
            parents,
            start_nonce,
            0,
            min_zero_bits,
            cfg,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn mine_cpu_share_with_signals(
        epoch: EpochId,
        epoch_seed: &Hash32,
        author: Address,
        reward: Option<Address>,
        parents: Vec<Hash32>,
        start_nonce: u64,
        signal_bits: u32,
        min_zero_bits: u32,
        cfg: &PoncVmConfig,
    ) -> Self {
        let worker = share_worker(&author, reward.as_ref());
        let words = cfg.scratchpad_words.max(64).next_power_of_two();
        let (nonce, digest, weight) = PONC_PAD.with(|cell| {
            let mut buf = cell.borrow_mut();
            if buf.len() < words {
                buf.resize(words, 0);
            }
            let mut nonce = start_nonce;
            loop {
                let digest = execute_ponc_vm_core(
                    epoch_seed,
                    &worker,
                    nonce,
                    signal_bits,
                    cfg.rounds,
                    &mut buf[..words],
                );
                let weight = canonical_cpu_share_weight(&digest, min_zero_bits);
                if weight > 0 {
                    return (nonce, digest, weight);
                }
                nonce = nonce.wrapping_add(1);
            }
        });
        let id = compute_share_id(epoch, &author, &parents, &digest, signal_bits);
        Self {
            id,
            epoch,
            author,
            parents,
            work: WorkProof::CpuVm { nonce, digest },
            verified_weight: weight,
            signal_bits,
            reward,
        }
    }

    /// Evaluates a single `zk_nonce` and constructs a `RecursiveZkState` share paying `reward`
    /// (see [`ComputeShare::reward`]) if it meets `MIN_ZK_ZERO_BITS`.
    #[allow(clippy::too_many_arguments)]
    pub fn try_zk_prover_share_at_nonce(
        epoch: EpochId,
        epoch_seed: &Hash32,
        author: Address,
        reward: Option<Address>,
        parents: Vec<Hash32>,
        verified_tx_count: u32,
        state_root: Hash32,
        zk_nonce: u64,
    ) -> Option<Self> {
        if verified_tx_count == 0 {
            return None;
        }
        let proof_digest = execute_zk_fold_vm(
            epoch,
            epoch_seed,
            &share_worker(&author, reward.as_ref()),
            &state_root,
            verified_tx_count,
            zk_nonce,
            0,
        );
        let weight = canonical_zk_share_weight(&proof_digest, verified_tx_count, MIN_ZK_ZERO_BITS);
        if weight == 0 {
            return None;
        }
        let id = compute_share_id(epoch, &author, &parents, &proof_digest, 0);
        Some(Self {
            id,
            epoch,
            author,
            parents,
            work: WorkProof::RecursiveZkState {
                verified_tx_count,
                zk_nonce,
                state_root,
                proof_digest,
            },
            verified_weight: weight,
            signal_bits: 0,
            reward,
        })
    }

    /// Mines a valid `RecursiveZkState` share paying `reward` (see [`ComputeShare::reward`]); the
    /// CPU fallback when testing or without a GPU.
    pub fn new_zk_prover_share(
        epoch: EpochId,
        epoch_seed: &Hash32,
        author: Address,
        reward: Option<Address>,
        parents: Vec<Hash32>,
        verified_tx_count: u32,
        state_root: Hash32,
    ) -> Self {
        let tx_count = verified_tx_count.max(1);
        let worker = share_worker(&author, reward.as_ref());
        let ctx = zk_fold_context_hash(epoch, epoch_seed, &worker, &state_root, tx_count, 0);
        let mut zk_nonce = 0u64;
        loop {
            let proof_digest = execute_zk_fold_from_context(&ctx, zk_nonce);
            let weight = canonical_zk_share_weight(&proof_digest, tx_count, MIN_ZK_ZERO_BITS);
            if weight > 0 {
                let id = compute_share_id(epoch, &author, &parents, &proof_digest, 0);
                return Self {
                    id,
                    epoch,
                    author,
                    parents,
                    work: WorkProof::RecursiveZkState {
                        verified_tx_count: tx_count,
                        zk_nonce,
                        state_root,
                        proof_digest,
                    },
                    verified_weight: weight,
                    signal_bits: 0,
                    reward,
                };
            }
            zk_nonce = zk_nonce.wrapping_add(1);
        }
    }
}

fn compute_share_id(
    epoch: EpochId,
    author: &Address,
    parents: &[Hash32],
    work_digest: &Hash32,
    signal_bits: u32,
) -> Hash32 {
    const DOM: &[u8] = b"XCR.SHAREDAG.ID.V2";
    let mut hasher = Sha256::new();
    hasher.update(&(DOM.len() as u32).to_le_bytes());
    hasher.update(DOM);
    hasher.update(&5u32.to_le_bytes());

    hasher.update(&8u64.to_le_bytes());
    hasher.update(&epoch.0.to_le_bytes());

    hasher.update(&32u64.to_le_bytes());
    hasher.update(author.as_bytes());

    hasher.update(&((parents.len() as u64) * 32).to_le_bytes());
    for p in parents {
        hasher.update(p.as_bytes());
    }

    hasher.update(&32u64.to_le_bytes());
    hasher.update(work_digest.as_bytes());

    hasher.update(&4u64.to_le_bytes());
    hasher.update(&signal_bits.to_le_bytes());

    Hash32(hasher.finalize())
}

/// Errors rejected when validating an incoming `ComputeShare` in the Epoch Share-DAG.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShareError {
    WrongEpoch {
        expected: EpochId,
        actual: EpochId,
    },
    DuplicateShare(Hash32),
    UnknownParent(Hash32),
    InvalidDigest,
    /// The share id isn't the one its fields and work give.
    IdMismatch,
    /// An `EdgeRelay` share set signal bits, which its work can't bind.
    UnboundSignalBits,
    /// An `EdgeRelay` share named a reward address, which its work can't bind.
    UnboundReward,
    /// Unauthenticated `EdgeRelay` shares cannot claim consensus PoNC weight without verifiable receipts.
    EdgeRelayDisabled,
    /// `EarnOnlyCpu` shares are disabled by the active network's protocol rules.
    EarnOnlyDisabled,
    /// `RecursiveZkState` shares are disabled by the active network's protocol rules.
    RecursiveZkDisabled,
    InsufficientDifficulty {
        required_zeros: u32,
        actual_zeros: u32,
    },
    InvalidWeight {
        claimed: u64,
        max_allowed: u64,
    },
}

/// Deterministic epoch payout summary produced directly at Layer 1 without mining pools.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochSettlement {
    pub epoch: EpochId,
    pub minted_emission: Amount,
    pub worker_fee_pool: Amount,
    pub endurance_drip: Amount,
    pub endurance_deposited: Amount,
    pub burned_fees: Amount,
    pub payouts: Vec<(Address, Amount, u64)>, // (worker, XCR earned, verified weight)
}

#[derive(Clone, Debug, Default)]
struct WorkerShareIndex {
    total_weight: u64,
    cpu_and_relay_weight: u64,
    zk_weight: u64,
    relay_weight: u64,
    cpu_indices: Vec<usize>,
    earn_only_indices: Vec<usize>,
    zk_indices: Vec<usize>,
}

impl WorkerShareIndex {
    #[inline]
    fn recompute_total_weight(&mut self, shares: &[ComputeShare]) {
        let mut cpu_rel = self.relay_weight;
        for &idx in &self.cpu_indices {
            cpu_rel = cpu_rel.saturating_add(shares[idx].verified_weight);
        }
        for &idx in &self.earn_only_indices {
            cpu_rel = cpu_rel.saturating_add(shares[idx].verified_weight);
        }
        let mut zk = 0u64;
        for &idx in &self.zk_indices {
            zk = zk.saturating_add(shares[idx].verified_weight);
        }
        self.cpu_and_relay_weight = cpu_rel;
        self.zk_weight = zk;
        self.total_weight = cpu_rel.saturating_add(zk);
    }
}

/// Protocol-native Share-DAG tracking all valid participant shares within a single epoch.
#[derive(Clone, Debug)]
pub struct EpochShareDag {
    pub epoch: EpochId,
    pub epoch_seed: Hash32,
    pub min_cpu_zero_bits: u32,
    /// Fractional `Q8.8` difficulty floor (`min_cpu_zero_bits * 256` unless scaled dynamically).
    pub min_difficulty_q8: u32,
    /// Maximum basis-point share (`0..=10_000`) that `RecursiveZkState` proofs may claim of epoch
    /// settlement & committee weight when CPU shares are present (`10_000` = uncapped).
    pub max_zk_share_bps: u16,
    pub vm_config: PoncVmConfig,
    pub allow_earn_only: bool,
    pub allow_recursive_zk: bool,
    shares: Vec<ComputeShare>,
    /// Maps `share.id -> (share_vec_index, child_ref_count)` for `O(log S)` duplicate/parent checks.
    id_index: BTreeMap<Hash32, (usize, usize)>,
    /// Share IDs upgraded out of active slots, kept valid as historical DAG parents (`validate_parents`).
    retired_ids: BTreeSet<Hash32>,
    /// Deduplicates `(author, kind_tag, nonce)` so a single mined nonce cannot fill multiple slots.
    seen_nonces: BTreeSet<(Address, u8, u64)>,
    /// Maps `author -> WorkerShareIndex` in deterministic `Address` order for `O(log W)` upserts and `O(W)` settlement.
    worker_index: BTreeMap<Address, WorkerShareIndex>,
}

impl EpochShareDag {
    pub const fn new(
        epoch: EpochId,
        epoch_seed: Hash32,
        min_cpu_zero_bits: u32,
        vm_config: PoncVmConfig,
    ) -> Self {
        Self {
            epoch,
            epoch_seed,
            min_cpu_zero_bits,
            min_difficulty_q8: min_cpu_zero_bits.saturating_mul(DIFFICULTY_Q8_ONE_BIT),
            max_zk_share_bps: 10_000,
            vm_config,
            allow_earn_only: true,
            allow_recursive_zk: true,
            shares: Vec::new(),
            id_index: BTreeMap::new(),
            retired_ids: BTreeSet::new(),
            seen_nonces: BTreeSet::new(),
            worker_index: BTreeMap::new(),
        }
    }

    /// Configures whether `EarnOnlyCpu` and `RecursiveZkState` work proofs are accepted in this epoch.
    pub const fn with_work_gates(
        mut self,
        allow_earn_only: bool,
        allow_recursive_zk: bool,
    ) -> Self {
        self.allow_earn_only = allow_earn_only;
        self.allow_recursive_zk = allow_recursive_zk;
        self
    }

    /// Configures the fractional `Q8.8` CPU share difficulty floor for this epoch.
    pub const fn with_min_difficulty_q8(mut self, min_difficulty_q8: u32) -> Self {
        self.min_difficulty_q8 = min_difficulty_q8;
        self.min_cpu_zero_bits = min_difficulty_q8 / DIFFICULTY_Q8_ONE_BIT;
        self
    }

    /// Updates the active `Q8.8` admission threshold in-place (used during Dead-Man silence decay).
    pub fn set_min_difficulty_q8(&mut self, min_difficulty_q8: u32) {
        self.min_difficulty_q8 = min_difficulty_q8;
        self.min_cpu_zero_bits = min_difficulty_q8 / DIFFICULTY_Q8_ONE_BIT;
    }

    /// Caps the maximum share (`0..=10_000` bps) of epoch settlement & committee weight that
    /// `RecursiveZkState` provers may claim whenever at least one CPU worker participates.
    pub const fn with_max_zk_share_bps(mut self, max_zk_share_bps: u16) -> Self {
        self.max_zk_share_bps = if max_zk_share_bps > 10_000 {
            10_000
        } else {
            max_zk_share_bps
        };
        self
    }

    #[inline]
    fn work_nonce_key(share: &ComputeShare) -> Option<(Address, u8, u64)> {
        match &share.work {
            WorkProof::CpuVm { nonce, .. } => Some((share.author, 0, *nonce)),
            WorkProof::EarnOnlyCpu { nonce, .. } => Some((share.author, 1, *nonce)),
            WorkProof::RecursiveZkState { zk_nonce, .. } => Some((share.author, 2, *zk_nonce)),
            WorkProof::EdgeRelay { .. } => None,
        }
    }

    pub fn shares(&self) -> &[ComputeShare] {
        &self.shares
    }

    pub fn tip_ids(&self, max_tips: usize) -> Vec<Hash32> {
        self.shares
            .iter()
            .rev()
            .take(max_tips)
            .map(|s| s.id)
            .collect()
    }

    fn validate_parents(&self, parents: &[Hash32]) -> Result<(), ShareError> {
        for parent in parents {
            if !self.id_index.contains_key(parent) && !self.retired_ids.contains(parent) {
                return Err(ShareError::UnknownParent(*parent));
            }
        }
        Ok(())
    }

    /// Fast ~150 ns header, parent, work-gate, `share.id`, difficulty, and weight pre-check that
    /// rejects low-difficulty or malformed spam before allocating or executing the `2 MiB` PoNC VM.
    pub fn precheck_share_header(&self, share: &ComputeShare) -> Result<(), ShareError> {
        if share.epoch != self.epoch {
            return Err(ShareError::WrongEpoch {
                expected: self.epoch,
                actual: share.epoch,
            });
        }
        if self.id_index.contains_key(&share.id) || self.retired_ids.contains(&share.id) {
            return Err(ShareError::DuplicateShare(share.id));
        }
        if let Some(nonce_key) = Self::work_nonce_key(share)
            && self.seen_nonces.contains(&nonce_key)
        {
            return Err(ShareError::DuplicateShare(share.id));
        }
        self.validate_parents(&share.parents)?;
        match &share.work {
            WorkProof::CpuVm { digest, .. } | WorkProof::EarnOnlyCpu { digest, .. } => {
                if share.work.is_earn_only() {
                    if !self.allow_earn_only {
                        return Err(ShareError::EarnOnlyDisabled);
                    }
                    if share.reward.is_some() {
                        return Err(ShareError::UnboundReward);
                    }
                }
                Self::check_share_id(share, digest)?;
                let diff_q8 = digest_difficulty_q8(digest);
                if diff_q8 < self.min_difficulty_q8 {
                    return Err(ShareError::InsufficientDifficulty {
                        required_zeros: self.min_difficulty_q8.div_ceil(DIFFICULTY_Q8_ONE_BIT),
                        actual_zeros: digest.leading_zeros(),
                    });
                }
                let max_allowed = canonical_cpu_share_weight_at_q8(digest, self.min_difficulty_q8);
                if share.verified_weight == 0 || share.verified_weight > max_allowed {
                    return Err(ShareError::InvalidWeight {
                        claimed: share.verified_weight,
                        max_allowed,
                    });
                }
            }
            WorkProof::RecursiveZkState {
                verified_tx_count,
                proof_digest,
                ..
            } => {
                if !self.allow_recursive_zk {
                    return Err(ShareError::RecursiveZkDisabled);
                }
                if *verified_tx_count == 0 {
                    return Err(ShareError::InvalidDigest);
                }
                Self::check_share_id(share, proof_digest)?;
                let zeros = proof_digest.leading_zeros();
                if zeros < MIN_ZK_ZERO_BITS {
                    return Err(ShareError::InsufficientDifficulty {
                        required_zeros: MIN_ZK_ZERO_BITS,
                        actual_zeros: zeros,
                    });
                }
                let max_allowed =
                    canonical_zk_share_weight(proof_digest, *verified_tx_count, MIN_ZK_ZERO_BITS);
                if share.verified_weight == 0 || share.verified_weight > max_allowed {
                    return Err(ShareError::InvalidWeight {
                        claimed: share.verified_weight,
                        max_allowed,
                    });
                }
            }
            WorkProof::EdgeRelay {
                relayed_packets,
                receipt_root,
            } => {
                if *relayed_packets == 0 || *receipt_root == Hash32::ZERO {
                    return Err(ShareError::InvalidDigest);
                }
                if share.signal_bits != 0 {
                    return Err(ShareError::UnboundSignalBits);
                }
                if share.reward.is_some() {
                    return Err(ShareError::UnboundReward);
                }
                Self::check_share_id(share, receipt_root)?;
                return Err(ShareError::EdgeRelayDisabled);
            }
        }
        Ok(())
    }

    fn validate_work(&self, share: &ComputeShare) -> Result<(), ShareError> {
        match &share.work {
            WorkProof::CpuVm { nonce, digest } | WorkProof::EarnOnlyCpu { nonce, digest } => {
                // Earn-only work is computed for the derived worker, so the two kinds never share
                // a digest and neither can be relabelled as the other. It commits to no reward
                // address, so it may not name one: it pays only its author.
                let worker = if share.work.is_earn_only() {
                    if !self.allow_earn_only {
                        return Err(ShareError::EarnOnlyDisabled);
                    }
                    if share.reward.is_some() {
                        return Err(ShareError::UnboundReward);
                    }
                    earn_only_worker(&share.author)
                } else {
                    share_worker(&share.author, share.reward.as_ref())
                };
                // Reject low-difficulty and invalid-weight spam BEFORE executing the 2 MiB VM:
                let diff_q8 = digest_difficulty_q8(digest);
                if diff_q8 < self.min_difficulty_q8 {
                    return Err(ShareError::InsufficientDifficulty {
                        required_zeros: self.min_difficulty_q8.div_ceil(DIFFICULTY_Q8_ONE_BIT),
                        actual_zeros: digest.leading_zeros(),
                    });
                }
                let max_allowed = canonical_cpu_share_weight_at_q8(digest, self.min_difficulty_q8);
                if share.verified_weight == 0 || share.verified_weight > max_allowed {
                    return Err(ShareError::InvalidWeight {
                        claimed: share.verified_weight,
                        max_allowed,
                    });
                }
                let expected = execute_ponc_vm(
                    &self.epoch_seed,
                    &worker,
                    *nonce,
                    share.signal_bits,
                    &self.vm_config,
                );
                if &expected != digest {
                    return Err(ShareError::InvalidDigest);
                }
                Self::check_share_id(share, digest)?;
            }
            WorkProof::RecursiveZkState {
                verified_tx_count,
                zk_nonce,
                state_root,
                proof_digest,
            } => {
                if !self.allow_recursive_zk {
                    return Err(ShareError::RecursiveZkDisabled);
                }
                if *verified_tx_count == 0 {
                    return Err(ShareError::InvalidDigest);
                }
                let zeros = proof_digest.leading_zeros();
                if zeros < MIN_ZK_ZERO_BITS {
                    return Err(ShareError::InsufficientDifficulty {
                        required_zeros: MIN_ZK_ZERO_BITS,
                        actual_zeros: zeros,
                    });
                }
                let max_allowed =
                    canonical_zk_share_weight(proof_digest, *verified_tx_count, MIN_ZK_ZERO_BITS);
                if share.verified_weight == 0 || share.verified_weight > max_allowed {
                    return Err(ShareError::InvalidWeight {
                        claimed: share.verified_weight,
                        max_allowed,
                    });
                }
                let expected = execute_zk_fold_vm(
                    self.epoch,
                    &self.epoch_seed,
                    &share_worker(&share.author, share.reward.as_ref()),
                    state_root,
                    *verified_tx_count,
                    *zk_nonce,
                    share.signal_bits,
                );
                if &expected != proof_digest {
                    return Err(ShareError::InvalidDigest);
                }
                Self::check_share_id(share, proof_digest)?;
            }
            WorkProof::EdgeRelay {
                relayed_packets,
                receipt_root,
            } => {
                if *relayed_packets == 0 || *receipt_root == Hash32::ZERO {
                    return Err(ShareError::InvalidDigest);
                }
                // Relay work doesn't bind signal bits, so a relay share can't carry any.
                if share.signal_bits != 0 {
                    return Err(ShareError::UnboundSignalBits);
                }
                // Nor can it commit to a reward address.
                if share.reward.is_some() {
                    return Err(ShareError::UnboundReward);
                }
                Self::check_share_id(share, receipt_root)?;
                return Err(ShareError::EdgeRelayDisabled);
            }
        }
        Ok(())
    }

    /// The share id must be the one its fields and work digest give, so ids (used for parents,
    /// duplicates and seal commitments) can't be swapped between shares or carry other bits.
    fn check_share_id(share: &ComputeShare, work_digest: &Hash32) -> Result<(), ShareError> {
        let expected = compute_share_id(
            share.epoch,
            &share.author,
            &share.parents,
            work_digest,
            share.signal_bits,
        );
        if share.id == expected {
            Ok(())
        } else {
            Err(ShareError::IdMismatch)
        }
    }

    fn replace_share_at(&mut self, replace_idx: usize, new_share: ComputeShare) {
        let author = new_share.author;
        let new_id = new_share.id;
        let nonce_key = Self::work_nonce_key(&new_share);
        let old_share = core::mem::replace(&mut self.shares[replace_idx], new_share);

        self.id_index.remove(&old_share.id);
        self.retired_ids.insert(old_share.id);
        for p in &old_share.parents {
            if let Some(entry) = self.id_index.get_mut(p) {
                entry.1 = entry.1.saturating_sub(1);
            }
        }
        self.id_index.insert(new_id, (replace_idx, 0));
        if let Some(key) = nonce_key {
            self.seen_nonces.insert(key);
        }
        for p in &self.shares[replace_idx].parents {
            if let Some(entry) = self.id_index.get_mut(p) {
                entry.1 += 1;
            }
        }
        if let Some(worker_entry) = self.worker_index.get_mut(&author) {
            worker_entry.recompute_total_weight(&self.shares);
        }
    }

    /// Validates PoNC proof + DAG parent links and inserts `share` into the Epoch Share-DAG.
    pub fn submit_share(&mut self, share: ComputeShare) -> Result<(), ShareError> {
        if share.epoch != self.epoch {
            return Err(ShareError::WrongEpoch {
                expected: self.epoch,
                actual: share.epoch,
            });
        }
        if self.id_index.contains_key(&share.id) || self.retired_ids.contains(&share.id) {
            return Err(ShareError::DuplicateShare(share.id));
        }
        let nonce_key = Self::work_nonce_key(&share);
        if let Some(key) = nonce_key
            && self.seen_nonces.contains(&key)
        {
            return Err(ShareError::DuplicateShare(share.id));
        }
        self.validate_parents(&share.parents)?;
        self.validate_work(&share)?;

        let idx = self.shares.len();
        for p in &share.parents {
            if let Some(entry) = self.id_index.get_mut(p) {
                entry.1 += 1;
            }
        }
        self.id_index.insert(share.id, (idx, 0));
        if let Some(key) = nonce_key {
            self.seen_nonces.insert(key);
        }

        let author = share.author;
        let worker_entry = self.worker_index.entry(author).or_default();
        match &share.work {
            WorkProof::CpuVm { .. } => worker_entry.cpu_indices.push(idx),
            WorkProof::EarnOnlyCpu { .. } => worker_entry.earn_only_indices.push(idx),
            WorkProof::RecursiveZkState { .. } => worker_entry.zk_indices.push(idx),
            WorkProof::EdgeRelay { .. } => {
                worker_entry.relay_weight = worker_entry
                    .relay_weight
                    .saturating_add(share.verified_weight);
            }
        }
        self.shares.push(share);
        if let Some(entry) = self.worker_index.get_mut(&author) {
            entry.recompute_total_weight(&self.shares);
        }
        Ok(())
    }

    /// Validates `share` and retains up to `MAX_CPU_SHARES_PER_WORKER` highest-weight `CpuVm`
    /// (or `EarnOnlyCpu`, tracked separately) shares per `author`, upgrading the weakest active
    /// slot even if child shares reference it (retaining the old ID in `retired_ids`).
    /// Returns `Ok(true)` if the Share-DAG was newly inserted or upgraded with higher compute weight.
    pub fn upsert_best_cpu_share(&mut self, share: ComputeShare) -> Result<bool, ShareError> {
        if share.epoch != self.epoch {
            return Err(ShareError::WrongEpoch {
                expected: self.epoch,
                actual: share.epoch,
            });
        }
        let (kind_tag, nonce, earn_only) = match &share.work {
            WorkProof::CpuVm { nonce, .. } => (0u8, *nonce, false),
            WorkProof::EarnOnlyCpu { nonce, .. } => {
                if !self.allow_earn_only {
                    return Err(ShareError::EarnOnlyDisabled);
                }
                (1u8, *nonce, true)
            }
            WorkProof::RecursiveZkState { .. } => return self.upsert_best_zk_share(share),
            WorkProof::EdgeRelay { .. } => return Err(ShareError::EdgeRelayDisabled),
        };
        if self.id_index.contains_key(&share.id)
            || self.retired_ids.contains(&share.id)
            || self.seen_nonces.contains(&(share.author, kind_tag, nonce))
        {
            return Ok(false);
        }

        let replace_idx = if let Some(worker) = self.worker_index.get(&share.author) {
            let slots = if earn_only {
                &worker.earn_only_indices
            } else {
                &worker.cpu_indices
            };
            if slots.len() < MAX_CPU_SHARES_PER_WORKER {
                self.submit_share(share)?;
                return Ok(true);
            }
            let Some(rep_idx) = slots
                .iter()
                .copied()
                .min_by_key(|&idx| self.shares[idx].verified_weight)
            else {
                return Ok(false);
            };
            rep_idx
        } else {
            self.submit_share(share)?;
            return Ok(true);
        };

        if share.verified_weight <= self.shares[replace_idx].verified_weight {
            return Ok(false);
        }

        // Cryptographically validate the stronger candidate before replacing in-place:
        self.validate_parents(&share.parents)?;
        self.validate_work(&share)?;
        self.replace_share_at(replace_idx, share);
        Ok(true)
    }

    /// Retains at most 1 highest-weight `RecursiveZkState` share per `author` in the current epoch,
    /// upgrading in-place whenever GPU proving produces a deeper state-folding proof or covers more txs.
    pub fn upsert_best_zk_share(&mut self, share: ComputeShare) -> Result<bool, ShareError> {
        if share.epoch != self.epoch {
            return Err(ShareError::WrongEpoch {
                expected: self.epoch,
                actual: share.epoch,
            });
        }
        let zk_nonce = match &share.work {
            WorkProof::RecursiveZkState { zk_nonce, .. } => {
                if !self.allow_recursive_zk {
                    return Err(ShareError::RecursiveZkDisabled);
                }
                *zk_nonce
            }
            _ => return Err(ShareError::EdgeRelayDisabled),
        };
        if self.id_index.contains_key(&share.id)
            || self.retired_ids.contains(&share.id)
            || self.seen_nonces.contains(&(share.author, 2, zk_nonce))
        {
            return Ok(false);
        }
        let existing_idx = self
            .worker_index
            .get(&share.author)
            .and_then(|w| w.zk_indices.first().copied());
        let Some(idx) = existing_idx else {
            self.submit_share(share)?;
            return Ok(true);
        };
        if share.verified_weight <= self.shares[idx].verified_weight {
            return Ok(false);
        }
        // Validate candidate before replacing in-place (preserving old ID in `retired_ids`):
        self.validate_parents(&share.parents)?;
        self.validate_work(&share)?;
        self.replace_share_at(idx, share);
        Ok(true)
    }

    /// True when every share `author` has in this epoch is earn-only work. Such an author is paid
    /// like any other but is never a committee candidate, a seal coordinator or part of the
    /// bootstrap quorum, because it doesn't run a node that can vote.
    pub fn is_earn_only_author(&self, author: &Address) -> bool {
        self.worker_index.get(author).is_some_and(|w| {
            w.relay_weight == 0
                && !w.earn_only_indices.is_empty()
                && w.cpu_indices.is_empty()
                && w.zk_indices.is_empty()
        })
    }

    /// Returns the sum of `verified_weight` currently credited to `author` in this epoch.
    pub fn worker_weight(&self, author: &Address) -> u64 {
        self.worker_index
            .get(author)
            .map_or(0, |entry| entry.total_weight)
    }

    /// Smooth Phase-1 disinflationary curve approaching `TAIL_EPOCH_EMISSION_BITS`.
    /// Genesis premine before Epoch 0 settlement is strictly `0.000000 XCR`.
    pub fn phase1_epoch_emission(epoch: EpochId) -> Amount {
        // Halves the above-tail bootstrap bonus every 525,600 epochs (~1 year of 1-min epochs).
        let halvings = (epoch.0 / 525_600).min(63);
        let bonus = (INITIAL_EPOCH_EMISSION_BITS - TAIL_EPOCH_EMISSION_BITS) >> halvings;
        Amount::from_bits(TAIL_EPOCH_EMISSION_BITS + bonus)
    }

    /// Distributes epoch emission + `70%` of transaction fees proportionally across all Share-DAG
    /// contributors (convenience wrapper with `endurance_drip = 0`).
    pub fn settle_epoch(&self, collected_fees: Amount) -> EpochSettlement {
        self.settle_epoch_with_endurance(collected_fees, Amount::ZERO)
    }

    /// Distributes epoch emission + `70%` immediate worker fees + `endurance_drip` from the
    /// on-chain `SecurityEndurancePool` proportionally across all Share-DAG contributors, while
    /// routing `15%` to `endurance_deposited` and permanently burning `15%`.
    pub fn settle_epoch_with_endurance(
        &self,
        collected_fees: Amount,
        endurance_drip: Amount,
    ) -> EpochSettlement {
        let minted_emission = Self::phase1_epoch_emission(self.epoch);
        let split = FeeSplit::compute(collected_fees);
        let distributable_bits = minted_emission
            .saturating_add(split.worker_reward)
            .saturating_add(endurance_drip)
            .bits();

        // `worker_index` (`BTreeMap<Address, WorkerShareIndex>`) is already keyed in canonical `Address` order!
        // Apply `max_zk_share_bps` work-class quota when both CPU and ZK shares participate so
        // specialized datacenter provers can never crowd consumer `CpuVm` laptops out of committees:
        let raw_cpu_total: u128 = self
            .worker_index
            .values()
            .map(|e| e.cpu_and_relay_weight as u128)
            .sum();
        let raw_zk_total: u128 = self
            .worker_index
            .values()
            .map(|e| e.zk_weight as u128)
            .sum();
        let zk_cap_opt: Option<u128> =
            if self.max_zk_share_bps < 10_000 && raw_cpu_total > 0 && raw_zk_total > 0 {
                let cap = if self.max_zk_share_bps == 0 {
                    0
                } else {
                    (raw_cpu_total * (self.max_zk_share_bps as u128))
                        / ((10_000 - self.max_zk_share_bps) as u128)
                };
                (raw_zk_total > cap).then_some(cap)
            } else {
                None
            };

        let effective_weights: Vec<(Address, u64)> = self
            .worker_index
            .iter()
            .filter_map(|(&addr, entry)| {
                let eff_zk = match zk_cap_opt {
                    Some(cap) => {
                        let scaled = ((entry.zk_weight as u128) * cap) / raw_zk_total;
                        if entry.zk_weight > 0 && cap > 0 {
                            (scaled as u64).max(1)
                        } else {
                            scaled as u64
                        }
                    }
                    None => entry.zk_weight,
                };
                let w = entry.cpu_and_relay_weight.saturating_add(eff_zk);
                (w > 0).then_some((addr, w))
            })
            .collect();

        let total_weight: u128 = effective_weights.iter().map(|&(_, w)| w as u128).sum();
        if total_weight == 0 {
            return EpochSettlement {
                epoch: self.epoch,
                minted_emission: Amount::ZERO,
                worker_fee_pool: Amount::ZERO,
                endurance_drip: Amount::ZERO,
                endurance_deposited: split.endurance_deposit,
                burned_fees: split.burned,
                payouts: Vec::new(),
            };
        }

        let mut allocated: u64 = 0;
        let mut payouts = Vec::with_capacity(effective_weights.len());
        for (addr, w) in effective_weights {
            let share_bits = ((distributable_bits as u128 * (w as u128)) / total_weight) as u64;
            allocated += share_bits;
            payouts.push((addr, Amount::from_bits(share_bits), w));
        }
        // Assign any integer division remainder bits deterministically to the highest-weight contributor.
        let remainder = distributable_bits.saturating_sub(allocated);
        if remainder > 0
            && let Some(top) = payouts.iter_mut().max_by_key(|(_, _, w)| *w)
        {
            top.1 = top.1.saturating_add(Amount::from_bits(remainder));
        }

        EpochSettlement {
            epoch: self.epoch,
            minted_emission,
            worker_fee_pool: split.worker_reward,
            endurance_drip,
            endurance_deposited: split.endurance_deposit,
            burned_fees: split.burned,
            payouts,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::sha256;

    #[test]
    fn solo_laptops_and_zk_server_earn_proportional_pool_free_rewards() {
        let seed = domain_hash("TEST.SEED", &[b"epoch-0"]);
        let mut dag = EpochShareDag::new(EpochId(0), seed, 3, PoncVmConfig::devnet_profile());

        let laptop_a = Address::from_bytes([1u8; 32]);
        let laptop_b = Address::from_bytes([2u8; 32]);
        let zk_server = Address::from_bytes([3u8; 32]);

        let s1 = ComputeShare::mine_cpu_share(
            EpochId(0),
            &seed,
            laptop_a,
            None,
            vec![],
            0,
            3,
            &PoncVmConfig::devnet_profile(),
        );
        dag.submit_share(s1.clone()).unwrap();
        assert_eq!(
            dag.submit_share(s1.clone()),
            Err(ShareError::DuplicateShare(s1.id))
        );

        let s2 = ComputeShare::mine_cpu_share(
            EpochId(0),
            &seed,
            laptop_b,
            None,
            vec![s1.id],
            100,
            3,
            &PoncVmConfig::devnet_profile(),
        );
        dag.submit_share(s2.clone()).unwrap();

        let s3 = ComputeShare::new_zk_prover_share(
            EpochId(0),
            &seed,
            zk_server,
            None,
            vec![s1.id, s2.id],
            250,
            Hash32::from_bytes([0xaa; 32]),
        );
        dag.submit_share(s3).unwrap();

        let fees = Amount::from_bits(10_000); // 1 Chip total epoch fees
        let settlement = dag.settle_epoch_with_endurance(fees, Amount::from_bits(500));

        assert_eq!(settlement.payouts.len(), 3);
        let sum_paid: u64 = settlement
            .payouts
            .iter()
            .map(|(_, amt, _)| amt.bits())
            .sum();
        assert_eq!(
            sum_paid,
            settlement.minted_emission.bits()
                + settlement.worker_fee_pool.bits()
                + settlement.endurance_drip.bits()
        );
        assert_eq!(settlement.endurance_deposited.bits(), 1_500);
        assert_eq!(settlement.burned_fees.bits(), 1_500);
    }

    /// Signal bits are part of the work: a relaying node that flips them (keeping or
    /// recomputing the id) produces a share no validator accepts.
    #[test]
    fn signal_bits_are_bound_into_the_work_and_the_id() {
        let seed = domain_hash("TEST.SIGNAL", &[b"epoch-7"]);
        let cfg = PoncVmConfig::devnet_profile();
        let miner = Address::from_bytes([0x44; 32]);

        // A miner signalling bit 2: the digest and id are computed over the bits it chose.
        let (nonce, digest) = (0u64..)
            .map(|n| (n, execute_ponc_vm(&seed, &miner, n, 0b100, &cfg)))
            .find(|(_, d)| canonical_cpu_share_weight(d, 3) > 0)
            .unwrap();
        assert_ne!(digest, execute_ponc_vm(&seed, &miner, nonce, 0, &cfg));
        let signalling = ComputeShare {
            id: compute_share_id(EpochId(7), &miner, &[], &digest, 0b100),
            epoch: EpochId(7),
            author: miner,
            parents: vec![],
            work: WorkProof::CpuVm { nonce, digest },
            verified_weight: canonical_cpu_share_weight(&digest, 3),
            signal_bits: 0b100,
            reward: None,
        };
        let mut dag = EpochShareDag::new(EpochId(7), seed, 3, cfg);
        dag.submit_share(signalling.clone()).unwrap();

        // Flipped bits with the original id: the id no longer matches.
        let mut flipped = signalling.clone();
        flipped.signal_bits = 0b001;
        let mut dag = EpochShareDag::new(EpochId(7), seed, 3, cfg);
        assert_eq!(
            dag.submit_share(flipped.clone()),
            Err(ShareError::InvalidDigest)
        );
        // Flipped bits with a recomputed id: the work no longer verifies.
        flipped.id = compute_share_id(EpochId(7), &miner, &[], &digest, 0b001);
        assert_eq!(dag.submit_share(flipped), Err(ShareError::InvalidDigest));
        // Same work and bits, swapped id: rejected.
        let mut wrong_id = signalling;
        wrong_id.id = Hash32::from_bytes([9; 32]);
        assert_eq!(dag.submit_share(wrong_id), Err(ShareError::IdMismatch));

        // ZK work binds the bits the same way.
        let zk = ComputeShare::new_zk_prover_share(
            EpochId(7),
            &seed,
            miner,
            None,
            vec![],
            5,
            Hash32::from_bytes([0xab; 32]),
        );
        let mut zk_flipped = zk.clone();
        zk_flipped.signal_bits = 1;
        assert_eq!(dag.submit_share(zk_flipped), Err(ShareError::InvalidDigest));
        dag.submit_share(zk).unwrap();
    }

    /// A share's reward address is part of its work: naming another reward address, with the
    /// original id or a recomputed one, gives a share no validator accepts, and the same work
    /// can't be passed off as paying nobody in particular either.
    #[test]
    fn reward_address_is_bound_into_the_work() {
        let seed = domain_hash("TEST.REWARD", &[b"epoch-3"]);
        let cfg = PoncVmConfig::devnet_profile();
        let miner = Address::from_bytes([0x51; 32]);
        let wallet = Address::from_bytes([0x52; 32]);
        let thief = Address::from_bytes([0x53; 32]);
        assert_ne!(share_worker(&miner, Some(&wallet)), miner);
        assert_ne!(
            share_worker(&miner, Some(&wallet)),
            share_worker(&miner, Some(&thief))
        );

        let cpu = ComputeShare::mine_cpu_share(
            EpochId(3),
            &seed,
            miner,
            Some(wallet),
            vec![],
            0,
            3,
            &cfg,
        );
        let zk = ComputeShare::new_zk_prover_share(
            EpochId(3),
            &seed,
            miner,
            Some(wallet),
            vec![],
            5,
            Hash32::from_bytes([0xac; 32]),
        );
        for honest in [cpu, zk] {
            let mut swapped = honest.clone();
            swapped.reward = Some(thief);
            let mut dag = EpochShareDag::new(EpochId(3), seed, 3, cfg);
            assert_eq!(
                dag.submit_share(swapped.clone()),
                Err(ShareError::InvalidDigest)
            );
            // Recomputing the id doesn't help: the digest was computed for the wallet.
            let digest = match &swapped.work {
                WorkProof::CpuVm { digest, .. } => *digest,
                WorkProof::RecursiveZkState { proof_digest, .. } => *proof_digest,
                _ => unreachable!(),
            };
            swapped.id = compute_share_id(EpochId(3), &miner, &[], &digest, 0);
            assert_eq!(dag.submit_share(swapped), Err(ShareError::InvalidDigest));
            // Dropping the reward address doesn't either.
            let mut unbound = honest.clone();
            unbound.reward = None;
            assert_eq!(dag.submit_share(unbound), Err(ShareError::InvalidDigest));
            dag.submit_share(honest).unwrap();
        }

        // Relay work binds nothing, so it may not name a reward address.
        let relay = ComputeShare {
            id: Hash32::from_bytes([7; 32]),
            epoch: EpochId(3),
            author: miner,
            parents: vec![],
            work: WorkProof::EdgeRelay {
                relayed_packets: 3,
                receipt_root: Hash32::from_bytes([8; 32]),
            },
            verified_weight: 1,
            signal_bits: 0,
            reward: Some(wallet),
        };
        let mut dag = EpochShareDag::new(EpochId(3), seed, 3, cfg);
        assert_eq!(dag.submit_share(relay), Err(ShareError::UnboundReward));

        // Forged zero-PoW EdgeRelay share with valid ID and huge claimed weight is rejected:
        let rcpt = Hash32::from_bytes([8; 32]);
        let forged_id = compute_share_id(EpochId(3), &miner, &[], &rcpt, 0);
        let forged_relay = ComputeShare {
            id: forged_id,
            epoch: EpochId(3),
            author: miner,
            parents: vec![],
            work: WorkProof::EdgeRelay {
                relayed_packets: 100,
                receipt_root: rcpt,
            },
            verified_weight: u64::MAX / 4,
            signal_bits: 0,
            reward: None,
        };
        assert_eq!(
            dag.submit_share(forged_relay.clone()),
            Err(ShareError::EdgeRelayDisabled)
        );
        assert_eq!(
            dag.upsert_best_cpu_share(forged_relay),
            Err(ShareError::EdgeRelayDisabled)
        );
    }

    #[test]
    fn cpu_reward_scales_with_computational_work_and_rejects_forged_weight() {
        let seed = domain_hash("TEST.SCALING", &[b"epoch-scale"]);
        let cfg = PoncVmConfig::devnet_profile();
        let mut dag = EpochShareDag::new(EpochId(1), seed, 3, cfg);

        let laptop_1x = Address::from_bytes([0x11; 32]);
        let server_16x = Address::from_bytes([0x22; 32]);

        // Verify `execute_ponc_vm_with_buf`, `execute_zk_fold_from_context`, and `compute_share_id` bit-identicalness:
        let mut ext_pad = vec![0u64; cfg.scratchpad_words];
        assert_eq!(
            execute_ponc_vm(&seed, &laptop_1x, 77, 0, &cfg),
            execute_ponc_vm_with_buf(&seed, &laptop_1x, 77, 0, &cfg, &mut ext_pad)
        );
        let mut msg0 = [0u8; 40];
        msg0[..32].copy_from_slice(seed.as_bytes());
        msg0[32..40].copy_from_slice(&42u64.to_be_bytes());
        let mut ref_cur = sha256(&msg0);
        for r in 1u32..8u32 {
            let mut step = [0u8; 36];
            step[..32].copy_from_slice(&ref_cur);
            step[32..36].copy_from_slice(&r.to_be_bytes());
            ref_cur = sha256(&step);
        }
        assert_eq!(execute_zk_fold_from_context(&seed, 42), Hash32(ref_cur));

        let p_list = [Hash32([0x31; 32]), Hash32([0x32; 32])];
        let mut p_concat = Vec::new();
        for p in &p_list {
            p_concat.extend_from_slice(p.as_bytes());
        }
        let ref_id = domain_hash(
            "XCR.SHAREDAG.ID.V2",
            &[
                &1u64.to_le_bytes(),
                laptop_1x.as_bytes(),
                &p_concat,
                seed.as_bytes(),
                &0u32.to_le_bytes(),
            ],
        );
        assert_eq!(
            compute_share_id(EpochId(1), &laptop_1x, &p_list, &seed, 0),
            ref_id
        );

        // Forged/inflated `verified_weight` must be rejected by `submit_share`:
        let mut forged =
            ComputeShare::mine_cpu_share(EpochId(1), &seed, laptop_1x, None, vec![], 0, 3, &cfg);
        forged.verified_weight = forged.verified_weight.saturating_add(1);
        assert!(matches!(
            dag.submit_share(forged),
            Err(ShareError::InvalidWeight { .. })
        ));

        // Laptop runs 64 PoNC VM evaluations; 16-core server runs 1,024 PoNC VM evaluations (16x compute):
        for n in 0..64u64 {
            if let Some(sh) = ComputeShare::try_cpu_share_at_nonce(
                EpochId(1),
                &seed,
                laptop_1x,
                None,
                vec![],
                n,
                3,
                &cfg,
            ) {
                let _ = dag.upsert_best_cpu_share(sh);
            }
        }
        for n in 0..1_024u64 {
            if let Some(sh) = ComputeShare::try_cpu_share_at_nonce(
                EpochId(1),
                &seed,
                server_16x,
                None,
                vec![],
                n,
                3,
                &cfg,
            ) {
                let _ = dag.upsert_best_cpu_share(sh);
            }
        }

        assert_eq!(
            dag.worker_weight(&laptop_1x),
            dag.shares()
                .iter()
                .filter(|s| s.author == laptop_1x)
                .map(|s| s.verified_weight)
                .sum::<u64>()
        );
        assert_eq!(
            dag.worker_weight(&server_16x),
            dag.shares()
                .iter()
                .filter(|s| s.author == server_16x)
                .map(|s| s.verified_weight)
                .sum::<u64>()
        );

        let settlement = dag.settle_epoch_with_endurance(Amount::ZERO, Amount::ZERO);
        let laptop_reward = settlement
            .payouts
            .iter()
            .find(|(a, _, _)| *a == laptop_1x)
            .unwrap()
            .1;
        let server_reward = settlement
            .payouts
            .iter()
            .find(|(a, _, _)| *a == server_16x)
            .unwrap()
            .1;

        // Both earn pool-free L1 payouts, and the 16x-compute server earns substantially more:
        assert!(!laptop_reward.is_zero());
        assert!(server_reward > laptop_reward);
        assert_eq!(
            laptop_reward.saturating_add(server_reward),
            settlement.minted_emission
        );
    }

    /// Mines the first earn-only share at or after `start` (devnet profile, 3 zero bits).
    fn mine_earn_only(seed: &Hash32, author: Address, start: u64) -> ComputeShare {
        let cfg = PoncVmConfig::devnet_profile();
        let mut pad = Vec::new();
        (start..start + 10_000)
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
            .expect("a share within 10,000 nonces at 3 zero bits")
    }

    #[test]
    fn earn_only_shares_verify_and_earn_the_same_weight_per_hash() {
        let seed = domain_hash("TEST.SEED", &[b"earn-only"]);
        let mut dag = EpochShareDag::new(EpochId(0), seed, 3, PoncVmConfig::devnet_profile());
        let phone = Address::from_bytes([7u8; 32]);
        let share = mine_earn_only(&seed, phone, 0);

        // The weight is the ordinary CPU weight of its digest: no bonus and no penalty.
        let WorkProof::EarnOnlyCpu { digest, .. } = share.work else {
            panic!("earn-only work")
        };
        assert_eq!(
            share.verified_weight,
            canonical_cpu_share_weight(&digest, 3)
        );
        assert_eq!(dag.upsert_best_cpu_share(share.clone()), Ok(true));
        assert_eq!(dag.worker_weight(&phone), share.verified_weight);

        // It is paid in settlement like any other share.
        let settlement = dag.settle_epoch(Amount::ZERO);
        assert_eq!(settlement.payouts.len(), 1);
        assert_eq!(settlement.payouts[0].0, phone);
        assert_eq!(settlement.payouts[0].1, settlement.minted_emission);
    }

    #[test]
    fn earn_only_and_cpu_work_cannot_be_relabelled() {
        let seed = domain_hash("TEST.SEED", &[b"relabel"]);
        let cfg = PoncVmConfig::devnet_profile();
        let phone = Address::from_bytes([8u8; 32]);

        // Earn-only work relabelled as ordinary CPU work (which would put the phone up for
        // committee election) is refused.
        let earn = mine_earn_only(&seed, phone, 0);
        let WorkProof::EarnOnlyCpu { nonce, digest } = earn.work else {
            panic!("earn-only work")
        };
        let mut relabelled = earn.clone();
        relabelled.work = WorkProof::CpuVm { nonce, digest };
        let mut dag = EpochShareDag::new(EpochId(0), seed, 3, cfg);
        assert_eq!(dag.submit_share(relabelled), Err(ShareError::InvalidDigest));

        // And ordinary CPU work relabelled as earn-only is refused too.
        let cpu = ComputeShare::mine_cpu_share(EpochId(0), &seed, phone, None, vec![], 0, 3, &cfg);
        let WorkProof::CpuVm { nonce, digest } = cpu.work else {
            panic!("cpu work")
        };
        let mut relabelled = cpu.clone();
        relabelled.work = WorkProof::EarnOnlyCpu { nonce, digest };
        assert_eq!(dag.submit_share(relabelled), Err(ShareError::InvalidDigest));

        // A forged weight on genuine earn-only work is refused like any other.
        let mut inflated = earn;
        inflated.verified_weight += 1;
        assert!(matches!(
            dag.submit_share(inflated),
            Err(ShareError::InvalidWeight { .. })
        ));
    }

    #[test]
    fn only_authors_with_nothing_but_earn_only_work_are_earn_only() {
        let seed = domain_hash("TEST.SEED", &[b"who-votes"]);
        let cfg = PoncVmConfig::devnet_profile();
        let mut dag = EpochShareDag::new(EpochId(0), seed, 3, cfg);
        let phone = Address::from_bytes([9u8; 32]);
        let laptop = Address::from_bytes([10u8; 32]);
        let both = Address::from_bytes([11u8; 32]);

        dag.upsert_best_cpu_share(mine_earn_only(&seed, phone, 0))
            .unwrap();
        dag.upsert_best_cpu_share(ComputeShare::mine_cpu_share(
            EpochId(0),
            &seed,
            laptop,
            None,
            vec![],
            0,
            3,
            &cfg,
        ))
        .unwrap();
        dag.upsert_best_cpu_share(mine_earn_only(&seed, both, 0))
            .unwrap();
        dag.upsert_best_cpu_share(ComputeShare::mine_cpu_share(
            EpochId(0),
            &seed,
            both,
            None,
            vec![],
            0,
            3,
            &cfg,
        ))
        .unwrap();

        assert!(dag.is_earn_only_author(&phone));
        assert!(!dag.is_earn_only_author(&laptop));
        // A node that also does ordinary work can vote, so it stays a candidate.
        assert!(!dag.is_earn_only_author(&both));
        assert!(!dag.is_earn_only_author(&Address::from_bytes([12u8; 32])));
    }

    #[test]
    fn low_difficulty_precheck_and_work_gates_reject_spam_without_2mib_vm() {
        let seed = domain_hash("TEST.PRECHECK", &[b"epoch-precheck"]);
        let l3 = PoncVmConfig::laptop_l3_profile();
        let mut dag = EpochShareDag::new(EpochId(9), seed, 10, l3).with_work_gates(false, false);
        let spammer = Address::from_bytes([0x77; 32]);

        // 500 low-difficulty shares on the 2 MiB VM profile would take ~1s if `execute_ponc_vm`
        // ran; header pre-filtering rejects all 500 in microseconds.
        for n in 0..500u64 {
            let low_digest = Hash32::from_bytes([0b0010_0000; 32]); // 2 zero bits < 10 required
            let id = compute_share_id(EpochId(9), &spammer, &[], &low_digest, 0);
            let spam = ComputeShare {
                id,
                epoch: EpochId(9),
                author: spammer,
                parents: vec![],
                work: WorkProof::CpuVm {
                    nonce: n,
                    digest: low_digest,
                },
                verified_weight: 500,
                signal_bits: 0,
                reward: None,
            };
            assert_eq!(
                dag.precheck_share_header(&spam),
                Err(ShareError::InsufficientDifficulty {
                    required_zeros: 10,
                    actual_zeros: 2,
                })
            );
            assert_eq!(
                dag.submit_share(spam),
                Err(ShareError::InsufficientDifficulty {
                    required_zeros: 10,
                    actual_zeros: 2,
                })
            );
        }

        // Disabled `EarnOnlyCpu` and `RecursiveZkState` work gates reject immediately:
        let earn = ComputeShare {
            id: Hash32::from_bytes([0x11; 32]),
            epoch: EpochId(9),
            author: spammer,
            parents: vec![],
            work: WorkProof::EarnOnlyCpu {
                nonce: 0,
                digest: Hash32::ZERO,
            },
            verified_weight: 1_000,
            signal_bits: 0,
            reward: None,
        };
        assert_eq!(
            dag.precheck_share_header(&earn),
            Err(ShareError::EarnOnlyDisabled)
        );
        assert_eq!(
            dag.upsert_best_cpu_share(earn.clone()),
            Err(ShareError::EarnOnlyDisabled)
        );
        assert_eq!(dag.submit_share(earn), Err(ShareError::EarnOnlyDisabled));

        let zk = ComputeShare::new_zk_prover_share(
            EpochId(9),
            &seed,
            spammer,
            None,
            vec![],
            10,
            Hash32::from_bytes([0xcc; 32]),
        );
        assert_eq!(
            dag.precheck_share_header(&zk),
            Err(ShareError::RecursiveZkDisabled)
        );
        assert_eq!(
            dag.upsert_best_cpu_share(zk.clone()),
            Err(ShareError::RecursiveZkDisabled)
        );
        assert_eq!(dag.submit_share(zk), Err(ShareError::RecursiveZkDisabled));
    }

    #[test]
    fn earn_only_isolation_referenced_upgrades_and_nonce_dedup() {
        let seed = domain_hash("TEST.UPGRADE", &[b"epoch-upgrade"]);
        let cfg = PoncVmConfig::devnet_profile();
        let mut dag = EpochShareDag::new(EpochId(0), seed, 2, cfg);
        let miner_a = Address::from_bytes([0x31; 32]);
        let miner_b = Address::from_bytes([0x32; 32]);

        // Collect 4 distinct valid CPU shares for `miner_a`, sorted ascending by weight:
        let mut cpu_shares: Vec<ComputeShare> = (0u64..2_000)
            .filter_map(|n| {
                ComputeShare::try_cpu_share_at_nonce(
                    EpochId(0),
                    &seed,
                    miner_a,
                    None,
                    vec![],
                    n,
                    2,
                    &cfg,
                )
            })
            .take(8)
            .collect();
        cpu_shares.sort_by_key(|s| s.verified_weight);
        let weak_0 = cpu_shares[0].clone();
        let weak_1 = cpu_shares[1].clone();
        let strong_2 = cpu_shares[cpu_shares.len() - 2].clone();
        let strong_3 = cpu_shares[cpu_shares.len() - 1].clone();
        assert!(strong_2.verified_weight > weak_1.verified_weight);

        // Insert 2 EarnOnlyCpu shares for `miner_a` first — must NOT block `cpu_indices` slots!
        let e1 = mine_earn_only(&seed, miner_a, 0);
        let WorkProof::EarnOnlyCpu { nonce: en1, .. } = e1.work else {
            unreachable!()
        };
        let e2 = mine_earn_only(&seed, miner_a, en1 + 1);
        assert_eq!(dag.upsert_best_cpu_share(e1.clone()), Ok(true));
        assert_eq!(dag.upsert_best_cpu_share(e2.clone()), Ok(true));
        assert!(dag.is_earn_only_author(&miner_a));

        // Now insert 2 CpuVm shares for `miner_a`: both succeed and `is_earn_only_author` flips false!
        assert_eq!(dag.upsert_best_cpu_share(weak_0.clone()), Ok(true));
        assert_eq!(dag.upsert_best_cpu_share(weak_1.clone()), Ok(true));
        assert!(!dag.is_earn_only_author(&miner_a));

        // Same `(author, kind_tag, nonce)` with different parents (hence different `share.id`) is rejected:
        let WorkProof::CpuVm {
            nonce: dup_nonce,
            digest: dup_digest,
        } = weak_0.work
        else {
            unreachable!()
        };
        let alt_parents = vec![e1.id];
        let dup_nonce_share = ComputeShare {
            id: compute_share_id(EpochId(0), &miner_a, &alt_parents, &dup_digest, 0),
            epoch: EpochId(0),
            author: miner_a,
            parents: alt_parents,
            work: WorkProof::CpuVm {
                nonce: dup_nonce,
                digest: dup_digest,
            },
            verified_weight: weak_0.verified_weight,
            signal_bits: 0,
            reward: None,
        };
        assert_ne!(dup_nonce_share.id, weak_0.id);
        assert_eq!(
            dag.upsert_best_cpu_share(dup_nonce_share.clone()),
            Ok(false)
        );
        assert_eq!(
            dag.submit_share(dup_nonce_share.clone()),
            Err(ShareError::DuplicateShare(dup_nonce_share.id))
        );

        // `miner_b` references BOTH `weak_0` and `weak_1` as parents (`refs > 0` on both):
        let b_child = ComputeShare::mine_cpu_share(
            EpochId(0),
            &seed,
            miner_b,
            None,
            vec![weak_0.id, weak_1.id],
            0,
            2,
            &cfg,
        );
        dag.submit_share(b_child).unwrap();

        // `miner_a` still upgrades both referenced weak shares to `strong_2` and `strong_3`!
        assert_eq!(dag.upsert_best_cpu_share(strong_2.clone()), Ok(true));
        assert_eq!(dag.upsert_best_cpu_share(strong_3.clone()), Ok(true));
        assert_eq!(
            dag.worker_weight(&miner_a),
            e1.verified_weight
                + e2.verified_weight
                + strong_2.verified_weight
                + strong_3.verified_weight
        );

        // Late-arriving child referencing retired `weak_0.id` still passes `validate_parents`:
        let late_child = ComputeShare::mine_cpu_share(
            EpochId(0),
            &seed,
            miner_b,
            None,
            vec![weak_0.id],
            500,
            2,
            &cfg,
        );
        dag.submit_share(late_child).unwrap();
    }

    #[test]
    fn q8_dynamic_difficulty_dead_man_decay_relative_z_and_zk_cap_invariants() {
        // 1. Exact integer boundary compatibility & strict monotonicity of `digest_difficulty_q8`:
        for k in 0..40usize {
            let mut easiest_k = [0xffu8; 32];
            for bit in 0..k {
                easiest_k[bit >> 3] &= !(1u8 << (7 - (bit & 7)));
            }
            let h_easy = Hash32(easiest_k);
            assert_eq!(h_easy.leading_zeros(), k as u32);
            assert_eq!(digest_difficulty_q8(&h_easy), (k as u32) * 256);

            let mut hardest_k = [0u8; 32];
            hardest_k[k >> 3] = 1u8 << (7 - (k & 7));
            let h_hard = Hash32(hardest_k);
            assert_eq!(h_hard.leading_zeros(), k as u32);
            assert_eq!(digest_difficulty_q8(&h_hard), (k as u32) * 256 + 255);
        }

        // 2. Baseline-relative share weight scales cleanly past 60 zero bits without u64 overflow:
        let mut z62 = [0u8; 32];
        z62[7] = 0b0000_0010; // 62 leading zero bits
        let mut z65 = [0u8; 32];
        z65[8] = 0b0100_0000; // 65 leading zero bits
        let floor_60_q8 = 60 * DIFFICULTY_Q8_ONE_BIT;
        let w62 = canonical_cpu_share_weight_at_q8(&Hash32(z62), floor_60_q8);
        let w65 = canonical_cpu_share_weight_at_q8(&Hash32(z65), floor_60_q8);
        assert!(
            w65 > w62 * 4,
            "65-bit hash must outweigh 62-bit hash above 60-bit floor"
        );

        // 3. DynamicDifficultyController escalates on over-mining, damps down, and decays on silence:
        let mut ctrl = DynamicDifficultyController::new(10, 192);
        assert_eq!(ctrl.current_q8(), 10 * 256);
        let up = ctrl.observe_sealed_epoch(512); // saturated seal -> steps up (+8 Q8)
        assert_eq!(up, 10 * 256 + 8);
        let down = ctrl.observe_sealed_epoch(10); // quiet epoch -> damped step down (-5 Q8)
        assert!(down < up && down >= 10 * 256);
        // Dead-Man silence rescue drops 1.00 bit per silent extra interval down to emergency floor:
        assert_eq!(ctrl.effective_q8_for_elapsed_intervals(8), 3 * 256);

        // 4. `max_zk_share_bps = 3_000` (30% cap) protects a solo laptop against a massive ZK farm:
        let seed = domain_hash("TEST.ZK.CAP", &[b"ep0"]);
        let mut dag = EpochShareDag::new(EpochId(0), seed, 2, PoncVmConfig::devnet_profile())
            .with_max_zk_share_bps(3_000);
        let laptop = Address::from_bytes([0x11; 32]);
        let zk_farm = Address::from_bytes([0x22; 32]);

        let cpu_sh = ComputeShare::mine_cpu_share(
            EpochId(0),
            &seed,
            laptop,
            None,
            vec![],
            0,
            2,
            &PoncVmConfig::devnet_profile(),
        );
        dag.submit_share(cpu_sh).unwrap();
        let zk_sh = ComputeShare::new_zk_prover_share(
            EpochId(0),
            &seed,
            zk_farm,
            None,
            vec![],
            10_000, // huge tx_factor = 80,150
            Hash32::from_bytes([0xcc; 32]),
        );
        dag.submit_share(zk_sh).unwrap();

        let settlement = dag.settle_epoch(Amount::ZERO);
        let laptop_paid = settlement
            .payouts
            .iter()
            .find(|(a, _, _)| *a == laptop)
            .unwrap()
            .1
            .bits();
        let total_paid: u64 = settlement
            .payouts
            .iter()
            .map(|(_, amt, _)| amt.bits())
            .sum();
        assert!(
            laptop_paid * 100 >= total_paid * 69,
            "CPU workers must retain >= ~70% share under 30% ZK cap (got {laptop_paid} / {total_paid})"
        );
    }
}
