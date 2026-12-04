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

//! **In-Protocol BFT Median-Time-Past (`ConsensusClock`) & Anti-Grinding Sequential Delay Seed (`VdfSeedProof`)**
//! (`docs/LONG_TERM_SUSTAINABILITY.md` #10 & #18).
//!
//! 1. **[`ConsensusClock`] (#10):** Derives deterministic consensus Unix time from the
//!    compute-weighted median of `>= 2/3` quorum validator time samples, clamped strictly
//!    monotonically (`prev + 1 <= next <= prev + MAX_CLOCK_STEP_PER_EPOCH_SECS`). Honest nodes
//!    never split contract timelocks (`HTLC`, `PayChan`, `GroupPledge`, `CancellableSend`) even if
//!    NTP/GNSS infrastructure fails, UTC leap-second rules change, or `< 1/3` of committee clocks
//!    report extreme future/past values.
//! 2. **[`VdfSeedProof`] (#18):** Binds the outgoing `QuorumCertificate` digest and canonical
//!    sorted Share-DAG commitment (never arrival-ordered `tip_ids`) through an iterated sequential
//!    `SHA-256` delay chain (`h_{i+1} = H(epoch || i || h_i)`) with segment checkpoints so a
//!    coalition holding $m$ shares in the final 150 ms of an epoch cannot grind $2^m$ subsets to
//!    bias the next committee lottery.

use std::collections::BTreeSet;

use xcr_crypto::domain_hash;
use xcr_types::{Address, EpochId, Hash32};

/// Maximum forward consensus-clock step allowed in a single 60s epoch (`180` seconds).
pub const MAX_CLOCK_STEP_PER_EPOCH_SECS: u64 = 180;

/// Default sequential SHA-256 delay iterations per epoch seed (`4,096` steps, segmented every `512`).
pub const DEFAULT_SEED_VDF_ITERATIONS: u32 = 4_096;
pub const SEED_VDF_CHECKPOINT_STRIDE: u32 = 512;

/// Timestamp observation signed by an active validator during epoch sealing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidatorTimeSample {
    pub validator: Address,
    pub weight: u64,
    pub reported_unix: u64,
}

/// Monotonic Byzantine-resilient Median-Time-Past (`MTP`) consensus clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsensusClock {
    pub current_mtp_unix: u64,
    pub last_epoch: EpochId,
}

impl ConsensusClock {
    pub const fn new(genesis_unix: u64) -> Self {
        Self {
            current_mtp_unix: genesis_unix,
            last_epoch: EpochId(0),
        }
    }

    /// Advances `current_mtp_unix` from deduplicated validator samples reaching `quorum_threshold`.
    pub fn advance_from_quorum(
        &mut self,
        epoch: EpochId,
        samples: &[ValidatorTimeSample],
        quorum_threshold: u64,
    ) -> Option<u64> {
        if quorum_threshold == 0 || samples.is_empty() {
            return None;
        }
        let mut seen = BTreeSet::new();
        let mut deduped: Vec<(u64, u64)> = Vec::with_capacity(samples.len());
        let mut valid_weight: u64 = 0;
        for s in samples {
            if s.weight > 0 && seen.insert(s.validator) {
                deduped.push((s.reported_unix, s.weight));
                valid_weight = valid_weight.saturating_add(s.weight);
            }
        }
        if valid_weight < quorum_threshold {
            return None;
        }
        deduped.sort_unstable_by_key(|&(ts, _)| ts);

        let mid = valid_weight / 2;
        let mut acc = 0u64;
        let mut raw_median = deduped[0].0;
        for &(ts, w) in &deduped {
            acc = acc.saturating_add(w);
            if acc > mid {
                raw_median = ts;
                break;
            }
        }

        let floor = self.current_mtp_unix.saturating_add(1);
        let ceiling = self
            .current_mtp_unix
            .saturating_add(MAX_CLOCK_STEP_PER_EPOCH_SECS);
        self.current_mtp_unix = raw_median.clamp(floor, ceiling);
        self.last_epoch = epoch;
        Some(self.current_mtp_unix)
    }
}

/// Checkpointed sequential-delay epoch seed proof (`docs/LONG_TERM_SUSTAINABILITY.md` #18).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VdfSeedProof {
    pub epoch: EpochId,
    pub pre_delay_seed: Hash32,
    pub iterations: u32,
    pub checkpoints: Vec<Hash32>,
    pub output_seed: Hash32,
}

#[inline]
fn vdf_step(epoch: EpochId, step_index: u32, state: &Hash32) -> Hash32 {
    domain_hash(
        "XCR.SEED.VDF_STEP.V1",
        &[
            &epoch.0.to_le_bytes(),
            &step_index.to_le_bytes(),
            state.as_bytes(),
        ],
    )
}

/// Evaluates the sequential delay beacon over `(prev_seed, next_epoch, quorum_cert_digest, sorted_share_root)`.
pub fn prove_ungrindable_epoch_seed(
    prev_seed: &Hash32,
    next_epoch: EpochId,
    quorum_cert_digest: &Hash32,
    sorted_share_root: &Hash32,
    iterations: u32,
) -> VdfSeedProof {
    let pre_delay_seed = domain_hash(
        "XCR.SEED.PRE_VDF.V1",
        &[
            prev_seed.as_bytes(),
            &next_epoch.0.to_le_bytes(),
            quorum_cert_digest.as_bytes(),
            sorted_share_root.as_bytes(),
        ],
    );
    let mut cur = pre_delay_seed;
    let mut checkpoints = Vec::new();
    for step in 0..iterations {
        cur = vdf_step(next_epoch, step, &cur);
        if (step + 1) % SEED_VDF_CHECKPOINT_STRIDE == 0 && step + 1 < iterations {
            checkpoints.push(cur);
        }
    }
    VdfSeedProof {
        epoch: next_epoch,
        pre_delay_seed,
        iterations,
        checkpoints,
        output_seed: cur,
    }
}

/// Verifies a [`VdfSeedProof`] against its public inputs and intermediate segment checkpoints.
pub fn verify_ungrindable_epoch_seed(
    prev_seed: &Hash32,
    quorum_cert_digest: &Hash32,
    sorted_share_root: &Hash32,
    proof: &VdfSeedProof,
) -> bool {
    let expected_pre = domain_hash(
        "XCR.SEED.PRE_VDF.V1",
        &[
            prev_seed.as_bytes(),
            &proof.epoch.0.to_le_bytes(),
            quorum_cert_digest.as_bytes(),
            sorted_share_root.as_bytes(),
        ],
    );
    if proof.pre_delay_seed != expected_pre {
        return false;
    }
    let expected_ckpt_count = if proof.iterations == 0 {
        0
    } else {
        ((proof.iterations - 1) / SEED_VDF_CHECKPOINT_STRIDE) as usize
    };
    if proof.checkpoints.len() != expected_ckpt_count {
        return false;
    }
    let mut cur = expected_pre;
    let mut ckpt_idx = 0usize;
    for step in 0..proof.iterations {
        cur = vdf_step(proof.epoch, step, &cur);
        if (step + 1) % SEED_VDF_CHECKPOINT_STRIDE == 0 && step + 1 < proof.iterations {
            if proof.checkpoints[ckpt_idx] != cur {
                return false;
            }
            ckpt_idx += 1;
        }
    }
    cur == proof.output_seed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bft_consensus_clock_ignores_skewed_byzantine_clocks_and_stays_monotonic() {
        let mut clk = ConsensusClock::new(1_800_000_000);
        let samples = [
            ValidatorTimeSample {
                validator: Address::from_bytes([1; 32]),
                weight: 300,
                reported_unix: 0, // Byzantine clock reporting 1970!
            },
            ValidatorTimeSample {
                validator: Address::from_bytes([2; 32]),
                weight: 400,
                reported_unix: 1_800_000_060, // Honest +60s
            },
            ValidatorTimeSample {
                validator: Address::from_bytes([3; 32]),
                weight: 300,
                reported_unix: u64::MAX, // Byzantine clock reporting year 584B!
            },
        ];
        let mtp = clk.advance_from_quorum(EpochId(1), &samples, 667).unwrap();
        assert_eq!(mtp, 1_800_000_060);

        // Even if all clocks lag behind `current_mtp_unix`, MTP advances monotonically by +1s:
        let lagging = [ValidatorTimeSample {
            validator: Address::from_bytes([2; 32]),
            weight: 700,
            reported_unix: 1_800_000_055,
        }];
        assert_eq!(
            clk.advance_from_quorum(EpochId(2), &lagging, 667),
            Some(1_800_000_061)
        );
    }

    #[test]
    fn ungrindable_vdf_epoch_seed_verifies_checkpoints_and_rejects_tampering() {
        let prev = Hash32::from_bytes([0x11; 32]);
        let qc = Hash32::from_bytes([0x22; 32]);
        let shares = Hash32::from_bytes([0x33; 32]);
        let proof = prove_ungrindable_epoch_seed(
            &prev,
            EpochId(42),
            &qc,
            &shares,
            DEFAULT_SEED_VDF_ITERATIONS,
        );
        assert_eq!(proof.checkpoints.len(), 7);
        assert!(verify_ungrindable_epoch_seed(&prev, &qc, &shares, &proof));

        let mut bad = proof;
        bad.checkpoints[3].0[0] ^= 1;
        assert!(!verify_ungrindable_epoch_seed(&prev, &qc, &shares, &bad));
    }
}
