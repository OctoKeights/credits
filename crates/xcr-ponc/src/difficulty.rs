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

//! Share difficulty: reading it from a digest and steering it between epochs.

use xcr_types::Hash32;

use crate::share::{
    DEFAULT_TARGET_EPOCH_SHARES, DIFFICULTY_Q8_ONE_BIT, EMERGENCY_MIN_DIFFICULTY_Q8,
};

#[inline]
pub(crate) fn extract_post_one_frac8(digest: &Hash32, leading_zeros: u32) -> u32 {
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
