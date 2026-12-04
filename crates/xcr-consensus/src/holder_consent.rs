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

//! **Holder consent** (`docs/UPGRADES.md` §12 item 3): the rule that lets coin holders refuse a
//! signalled change that compute backs, from private signals (`xcr_stark::holder_signal`).
//!
//! Holders can refuse but never start a change: this rule only ever fails a deployment that the
//! 85% compute rule (§3) would let through, and is meant to be called beside it. Silence is
//! consent, so low turnout can't block an upgrade. Weight is the value of shielded-pool notes
//! that existed at the **snapshot**, [`HOLDER_SNAPSHOT_EPOCHS`] before the signalling window
//! opens, so coins bought or borrowed after it carry none.
//!
//! The values are those of `docs/UPGRADES.md` §12 ("Values chosen").

use std::collections::BTreeSet;

use xcr_types::EpochId;

/// How long before a signalling window opens the holder snapshot is taken (30 days).
pub const HOLDER_SNAPSHOT_EPOCHS: u64 = 43_200;

/// The least share of the pool's value at the snapshot, in basis points, that must signal no
/// for holders to refuse (10%).
pub const HOLDER_REFUSAL_BPS: u128 = 1_000;

/// The epoch whose pool note set the holders of a window opening at `window_start` signal with:
/// [`HOLDER_SNAPSHOT_EPOCHS`] before it, or genesis for a window that opens sooner.
pub const fn holder_snapshot_epoch(window_start: EpochId) -> EpochId {
    EpochId(window_start.0.saturating_sub(HOLDER_SNAPSHOT_EPOCHS))
}

/// The holder signals counted for one proposal: weight for and against, and the signal
/// nullifiers already counted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HolderTally {
    pub yes_weight: u128,
    pub no_weight: u128,
    counted: BTreeSet<[u8; 32]>,
}

impl HolderTally {
    /// Counts a verified signal of `value` whose signal nullifier is `nullifier`. A note gives
    /// one nullifier per proposal, so its first signal counts and any later one is refused,
    /// whatever it chooses. Returns whether it was counted.
    pub fn count(&mut self, nullifier: [u8; 32], value: u64, yes: bool) -> bool {
        if !self.counted.insert(nullifier) {
            return false;
        }
        let w = u128::from(value);
        if yes {
            self.yes_weight += w;
        } else {
            self.no_weight += w;
        }
        true
    }

    /// Whether these signals refuse the proposal, given the pool's value at the snapshot.
    pub fn refuses(&self, pool_value_at_snapshot: u128) -> bool {
        holders_refuse(self.yes_weight, self.no_weight, pool_value_at_snapshot)
    }
}

/// Holders refuse a change when, over its window, the weight signalling no is more than the
/// weight signalling yes **and** at least [`HOLDER_REFUSAL_BPS`] of the value the pool held at
/// the snapshot. With an empty pool nobody can refuse.
pub fn holders_refuse(yes_weight: u128, no_weight: u128, pool_value_at_snapshot: u128) -> bool {
    no_weight > yes_weight
        && no_weight > 0
        && no_weight.saturating_mul(10_000)
            >= pool_value_at_snapshot.saturating_mul(HOLDER_REFUSAL_BPS)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Holders refuse only with more no than yes and at least a tenth of the pool's value at the
    /// snapshot; silence never refuses, and a note counts once.
    #[test]
    fn holders_refuse_with_a_tenth_of_the_pool_and_more_no_than_yes() {
        let pool = 1_000_000u128;
        // Silence is consent.
        assert!(!holders_refuse(0, 0, pool));
        assert!(!HolderTally::default().refuses(pool));
        // A tenth of the pool saying no, nobody saying yes: refused; one bit less is not.
        assert!(holders_refuse(0, 100_000, pool));
        assert!(!holders_refuse(0, 99_999, pool));
        // More yes than no keeps the change, however much says no.
        assert!(!holders_refuse(600_000, 400_000, pool));
        assert!(!holders_refuse(400_000, 400_000, pool));
        assert!(holders_refuse(399_999, 400_000, pool));
        // An empty pool can't refuse anything.
        assert!(!holders_refuse(0, 0, 0));

        let mut t = HolderTally::default();
        assert!(t.count([1; 32], 60_000, false));
        assert!(t.count([2; 32], 50_000, false));
        // The same note again, even changing its mind, is not counted.
        assert!(!t.count([1; 32], 60_000, true));
        assert_eq!((t.yes_weight, t.no_weight), (0, 110_000));
        assert!(t.refuses(pool));
        assert!(t.count([3; 32], 200_000, true));
        assert!(!t.refuses(pool));
    }

    #[test]
    fn the_snapshot_is_thirty_days_before_the_window() {
        assert_eq!(holder_snapshot_epoch(EpochId(100_000)), EpochId(56_800));
        assert_eq!(holder_snapshot_epoch(EpochId(1_000)), EpochId(0));
    }
}
