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

//! How a fee is divided, the endurance pool it feeds, and the controller that sets the base fee.

use super::*;

/// Closed-loop `70% Worker / 15% Endurance Pool / 15% Burn` anti-gaming fee decomposition.
///
/// Any validator attempting to self-spam loses `30%` (`15%` Endurance lock + `15%` permanent burn)
/// immediately in the current epoch, while busy commercial eras pre-fund future years of node
/// security via `endurance_deposit`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeSplit {
    pub total: Amount,
    pub worker_reward: Amount,
    pub endurance_deposit: Amount,
    pub burned: Amount,
}

impl FeeSplit {
    /// Splits `fee` into `70%` immediate worker payout, `15%` `SecurityEndurancePool` deposit,
    /// and `15%` permanent supply burn.
    /// Bit conservation (`worker_reward + endurance_deposit + burned == total`) holds unconditionally.
    /// The worker and endurance parts are rounded down, so the rounding remainder (under 2 bits)
    /// goes to the burn.
    pub const fn compute(fee: Amount) -> Self {
        let bits = fee.bits();
        let worker_bits = ((bits as u128 * FEE_WORKER_SHARE_BPS as u128) / 10_000) as u64;
        let endurance_bits = ((bits as u128 * FEE_ENDURANCE_SHARE_BPS as u128) / 10_000) as u64;
        let burned_bits = bits - worker_bits - endurance_bits;
        Self {
            total: fee,
            worker_reward: Amount::from_bits(worker_bits),
            endurance_deposit: Amount::from_bits(endurance_bits),
            burned: Amount::from_bits(burned_bits),
        }
    }

    /// The part of the fee that is not burned: the worker and endurance shares. A ledger record
    /// that charges a fee burns [`Self::burned`] at once; this part waits for the epoch's seal,
    /// which divides it with [`Self::settle_unburned`] and burns nothing more.
    pub const fn unburned(&self) -> Amount {
        Amount::from_bits(self.worker_reward.bits() + self.endurance_deposit.bits())
    }

    /// Divides `unburned`, the sum of the unburned parts of the fees an epoch settles, between
    /// its workers and the `SecurityEndurancePool` in the ratio `70 : 15`, rounding the workers'
    /// share down. Nothing is burned (each fee's burn was taken when it was charged), and
    /// `worker_reward + endurance_deposit == unburned` to the bit, so a seal pays out exactly
    /// what the fees it settles left unburned.
    pub const fn settle_unburned(unburned: Amount) -> Self {
        let bits = unburned.bits();
        let worker_bits = ((bits as u128 * FEE_WORKER_SHARE_BPS as u128)
            / (FEE_WORKER_SHARE_BPS + FEE_ENDURANCE_SHARE_BPS) as u128)
            as u64;
        Self {
            total: unburned,
            worker_reward: Amount::from_bits(worker_bits),
            endurance_deposit: Amount::from_bits(bits - worker_bits),
            burned: Amount::ZERO,
        }
    }

    /// How a fee is charged on a network whose seals take the burn
    /// (`ProtocolRules::supply_floor_bps` non-zero): nothing burns when the fee is charged, and
    /// the whole fee waits for the seal ([`Self::unburned`] is all of it), which splits the fees
    /// it settles with [`Self::compute_with_supply_guard`]. The worker part shown is the `70%`
    /// the seal pays; the rest is the endurance and burn shares, which the seal divides.
    pub const fn charged_for_seal(fee: Amount) -> Self {
        let worker_bits = Self::compute(fee).worker_reward.bits();
        Self {
            total: fee,
            worker_reward: Amount::from_bits(worker_bits),
            endurance_deposit: Amount::from_bits(fee.bits() - worker_bits),
            burned: Amount::ZERO,
        }
    }

    /// Supply-preserving fee split (`docs/LONG_TERM_SUSTAINABILITY.md` #16): keeps the `30%`
    /// anti-self-spam validator haircut intact (`worker_reward == 70%`), while routing the `15%`
    /// burn portion into `SecurityEndurancePool` whenever `circulating_supply < supply_floor` so
    /// high global velocity + natural century key loss can never contract supply toward zero.
    pub const fn compute_with_supply_guard(
        fee: Amount,
        circulating_supply: Amount,
        supply_floor: Amount,
    ) -> Self {
        let base = Self::compute(fee);
        if circulating_supply.bits() < supply_floor.bits() {
            Self {
                total: fee,
                worker_reward: base.worker_reward,
                endurance_deposit: Amount::from_bits(
                    base.endurance_deposit.bits() + base.burned.bits(),
                ),
                burned: Amount::ZERO,
            }
        } else {
            base
        }
    }
}

/// On-chain **Security Endurance Pool** recycling `15%` of transaction fees across future epochs
/// along a smooth ~1-year exponential decay curve so security never starves during quiet eras.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SecurityEndurancePool {
    pub balance: Amount,
}

impl SecurityEndurancePool {
    pub const fn new() -> Self {
        Self {
            balance: Amount::ZERO,
        }
    }

    pub fn deposit(&mut self, incoming: Amount) {
        self.balance = self.balance.saturating_add(incoming);
    }

    /// Releases `1 / 525,600` (at least `1 bit` when non-empty) of the Endurance Pool to workers.
    pub fn drip_for_epoch(&mut self) -> Amount {
        if self.balance.is_zero() {
            return Amount::ZERO;
        }
        let drip_bits = (self.balance.bits() / ENDURANCE_EPOCH_DRIP_DIVISOR).max(1);
        let drip = Amount::from_bits(drip_bits);
        self.balance = self.balance.checked_sub(drip).unwrap_or(Amount::ZERO);
        drip
    }
}

/// Dynamic base-fee controller targeting ~50% capacity utilization while pinning micro-fees.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DynamicFeeController {
    base_fee_bits: u64,
    min_fee_bits: u64,
    target_utilization_bps: u32,
}

impl DynamicFeeController {
    pub const fn new_default() -> Self {
        Self {
            base_fee_bits: 100, // 0.000100 XCR
            min_fee_bits: MIN_BASE_FEE_BITS,
            target_utilization_bps: 5_000,
        }
    }

    #[inline]
    pub const fn new_elastic_1bit_floor() -> Self {
        Self {
            base_fee_bits: 100,
            min_fee_bits: 1,
            target_utilization_bps: 5_000,
        }
    }

    #[inline]
    pub const fn base_fee(&self) -> Amount {
        Amount::from_bits(self.base_fee_bits)
    }

    /// Smoothly dampens or raises `base_fee_bits` by at most +/-12.5% per settlement window.
    pub fn on_window_utilization(&mut self, utilization_bps: u32) {
        let capped = utilization_bps.min(10_000);
        let denom = (self.target_utilization_bps as u128).saturating_mul(8);
        if capped > self.target_utilization_bps {
            let excess = (capped - self.target_utilization_bps) as u128;
            let delta = (self.base_fee_bits as u128 * excess)
                .checked_div(denom)
                .unwrap_or(0);
            let next = (self.base_fee_bits as u128).saturating_add(delta.max(1));
            self.base_fee_bits = next.min(u64::MAX as u128) as u64;
        } else if capped < self.target_utilization_bps {
            let slack = (self.target_utilization_bps - capped) as u128;
            let mut delta = (self.base_fee_bits as u128 * slack)
                .checked_div(denom)
                .unwrap_or(0)
                .min(u64::MAX as u128) as u64;
            // Century fee elasticity (`docs/LONG_TERM_SUSTAINABILITY.md` #5): when utilization is
            // under 25% (`< 2_500 bps`) and integer truncation stalls small `base_fee_bits` above
            // `min_fee_bits`, step down by 1 bit per window so quiet eras reach the `1-bit` floor.
            if capped < 2_500 && delta == 0 && self.base_fee_bits > self.min_fee_bits {
                delta = 1;
            }
            self.base_fee_bits = self
                .base_fee_bits
                .saturating_sub(delta)
                .max(self.min_fee_bits);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fee_controller_never_overflows() {
        let mut ctrl = DynamicFeeController {
            base_fee_bits: u64::MAX - 10,
            min_fee_bits: MIN_BASE_FEE_BITS,
            target_utilization_bps: 5_000,
        };
        ctrl.on_window_utilization(10_000);
        assert_eq!(ctrl.base_fee().bits(), u64::MAX);
        ctrl.on_window_utilization(0);
        assert!(ctrl.base_fee().bits() < u64::MAX);
    }

    /// A fee charged for a seal that takes the burn leaves all of it for the seal.
    #[test]
    fn a_fee_charged_for_the_seal_burns_nothing_yet() {
        for bits in [0u64, 1, 2, 3, 99, 10_000, u64::MAX] {
            let split = FeeSplit::charged_for_seal(Amount::from_bits(bits));
            assert!(split.burned.is_zero());
            assert_eq!(split.unburned().bits(), bits);
            assert_eq!(
                split.worker_reward,
                FeeSplit::compute(Amount::from_bits(bits)).worker_reward
            );
        }
    }

    /// A fee charged now and settled at the seal is burned once and paid out once: its burn,
    /// and its unburned part divided at the seal, add up to the fee, to the bit.
    #[test]
    fn a_fee_is_burned_once_and_the_rest_settled_exactly() {
        for bits in [0u64, 1, 2, 3, 99, 10_000, 123_456_789, u64::MAX] {
            let split = FeeSplit::compute(Amount::from_bits(bits));
            let settled = FeeSplit::settle_unburned(split.unburned());
            assert!(settled.burned.is_zero());
            assert_eq!(
                split.burned.bits() as u128
                    + settled.worker_reward.bits() as u128
                    + settled.endurance_deposit.bits() as u128,
                bits as u128
            );
        }
    }
}
