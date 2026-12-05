//! Work per credit (`docs/WHITEPAPER.md` §5.3).
//!
//! Each epoch already knows how much verified work was done and how many credits were paid
//! for it. The published rate is a smoothed quotient of those two. It steps by at most 1% in
//! one epoch. It is a measure. It does not move credits between people, and it does not mint
//! a coin.

use xcr_types::{Amount, BITS_PER_CREDIT};

/// Fixed-point unit `1.000000`.
pub const MICRO_SCALE: u64 = 1_000_000;

/// Verified work per credit, in micro-units of work per credit.
///
/// A sample is `work * MICRO_SCALE / credits`. The stored rate blends that sample over 64
/// epochs and then clamps the step to 1%. An epoch with no work, or that paid no credits,
/// leaves the rate where it was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EndogenousThermodynamicIndex {
    pub work_per_credit_micros_ema: u64,
}

impl EndogenousThermodynamicIndex {
    pub const fn new(initial_work_per_credit_micros: u64) -> Self {
        Self {
            work_per_credit_micros_ema: if initial_work_per_credit_micros == 0 {
                1
            } else {
                initial_work_per_credit_micros
            },
        }
    }

    pub const fn rate_micros(&self) -> u64 {
        self.work_per_credit_micros_ema
    }

    /// Folds one epoch into the rate. Returns the rate after the fold.
    pub fn observe_epoch(&mut self, epoch_verified_work: u128, distributed_xcr: Amount) -> u64 {
        if epoch_verified_work == 0 || distributed_xcr.is_zero() {
            return self.work_per_credit_micros_ema;
        }
        let sample = ((epoch_verified_work
            .saturating_mul(BITS_PER_CREDIT as u128)
            .saturating_mul(MICRO_SCALE as u128))
            / (distributed_xcr.bits() as u128))
            .clamp(1, u64::MAX as u128) as u64;
        let blended = (((self.work_per_credit_micros_ema as u128) * 63 + (sample as u128)) / 64)
            .max(1) as u64;
        let max_step = ((self.work_per_credit_micros_ema as u128) / 100).max(1) as u64;
        self.work_per_credit_micros_ema = blended.clamp(
            self.work_per_credit_micros_ema
                .saturating_sub(max_step)
                .max(1),
            self.work_per_credit_micros_ema.saturating_add(max_step),
        );
        self.work_per_credit_micros_ema
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_work_spike_moves_the_rate_by_at_most_one_percent() {
        let mut rate = EndogenousThermodynamicIndex::new(1_000_000);
        let next = rate.observe_epoch(u128::MAX / 4, Amount::from_bits(1));
        assert!(next > 1_000_000 && next <= 1_010_000);
        let down = rate.observe_epoch(1, Amount::from_credits(1_000_000).unwrap());
        assert!(down < next);
        assert!(down >= next - next / 100);
    }

    #[test]
    fn an_epoch_that_paid_nothing_leaves_the_rate_where_it_was() {
        let mut rate = EndogenousThermodynamicIndex::new(1_000_000);
        assert_eq!(rate.observe_epoch(50_000, Amount::ZERO), 1_000_000);
        assert_eq!(rate.observe_epoch(0, Amount::from_credits(1).unwrap()), 1_000_000);
    }
}
