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

//! A compute share: the unit of work a miner submits, its proof, id and validity rules.

use crate::vm::PONC_PAD;
use xcr_crypto::{Sha256, domain_hash};
use xcr_types::{Address, EpochId, Hash32};

use crate::vm::{PoncVmConfig, execute_ponc_vm, execute_ponc_vm_core};
use crate::weights::{
    canonical_cpu_share_weight, canonical_cpu_share_weight_at_q8, canonical_zk_share_weight,
    execute_zk_fold_from_context, execute_zk_fold_vm, zk_fold_context_hash,
};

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
    /// Retired earn-only CPU work, once mined by phones without a node. Mining is for nodes
    /// only, so no network accepts it: every Share-DAG refuses it
    /// ([`ShareError::EarnOnlyRefused`]). The variant stays so its wire tag (5) still decodes
    /// and is never reused.
    EarnOnlyCpu { nonce: u64, digest: Hash32 },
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
    /// validators then pay it only to the author's own key. `EdgeRelay` work commits to no reward
    /// address, so those shares must leave it `None`.
    pub reward: Option<Address>,
}

/// Maximum number of top-weighted `CpuVm` shares retained per worker per epoch in `EpochShareDag`.
/// Keeping each miner's top-2 distinct PoNC proofs halves single-epoch luck variance while keeping
/// epoch seals compact.
pub const MAX_CPU_SHARES_PER_WORKER: usize = 2;

/// Minimum leading zero bits required on a `RecursiveZkState` 8-round folded state proof.
pub const MIN_ZK_ZERO_BITS: u32 = 6;

/// `Q8.8` fixed-point scale for one full leading-zero bit (`256 == 1.00` zero bits, `0.27%` per unit).
pub const DIFFICULTY_Q8_ONE_BIT: u32 = 256;

/// Target sealed Share-DAG share count per 60s epoch (`192`, comfortably inside `512` seal cap).
pub const DEFAULT_TARGET_EPOCH_SHARES: usize = 192;

/// Emergency anti-spam floor (`3.00` zero bits) reached during multi-minute Dead-Man silence decay.
pub const EMERGENCY_MIN_DIFFICULTY_Q8: u32 = 3 * DIFFICULTY_Q8_ONE_BIT;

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

    /// Returns `true` iff `self.id` equals the canonical domain-separated hash of its epoch,
    /// author, parents, work digest, and signal bits (rejecting EdgeRelay shares without PoW).
    pub fn has_canonical_id(&self) -> bool {
        let digest = match &self.work {
            WorkProof::CpuVm { digest, .. } => digest,
            WorkProof::RecursiveZkState { proof_digest, .. } => proof_digest,
            WorkProof::EdgeRelay { .. } | WorkProof::EarnOnlyCpu { .. } => return false,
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

pub(crate) fn compute_share_id(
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
    /// Earn-only work (`WorkProof::EarnOnlyCpu`) is retired: no network accepts it.
    EarnOnlyRefused,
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
