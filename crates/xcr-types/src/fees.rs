// SPDX-License-Identifier: Apache-2.0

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
}
