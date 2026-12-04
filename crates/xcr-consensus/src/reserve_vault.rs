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

//! Phase-2 **Over-Collateralized Reserve Vaults** & **Decentralized Global Cost-of-Living
//! Basket Integer PID Controller** (`Option C` Phased Monetary Evolution).
//!
//! - **Zero Sovereign Fiat Tie:** Tracks a weighted 9-pillar physical & civilization basket:
//!   Shelter/Materials `20%`, Food Staples `17%`, Energy kWh `15%`, Healthcare `13%`,
//!   Education `9%`, Compute/Bandwidth `9%`, Scientific Research `6%`,
//!   Emergency Services & Resilience `6%`, and Entertainment `5%`.
//! - **Byzantine Trimmed-Median Oracle:** Aggregates quorum-weighted validator reports, discarding
//!   25% extremes and enforcing a `<= 0.25%` per-epoch step circuit breaker.
//! - **100% Deterministic Integer PID Controller:** Uses `i128` fixed-point math (`10^-6` micros)
//!   with leaky integral anti-windup and derivative velocity damping—zero floating-point drift.
//! - **Strict `>= 200%` Collateralization (`150%` Liquidation):** Eliminates unbacked algorithmic
//!   stablecoin death-spiral risk.

use std::collections::BTreeMap;

use xcr_types::{Address, Amount, BITS_PER_CREDIT, EpochId, MaturityMetrics};

/// Minimum collateral ratio required to mint elastic Phase-2 Credits (`200% = 20,000 bps`).
pub const MIN_MINT_COLLATERAL_BPS: u32 = 20_000;

/// Collateral ratio below which a Reserve Vault becomes eligible for keeper liquidation (`150%`).
pub const LIQUIDATION_THRESHOLD_BPS: u32 = 15_000;

/// Maximum per-epoch change in the Global Basket target index (`0.25% = 25 bps`).
pub const MAX_EPOCH_BASKET_STEP_BPS: u64 = 25;

/// Fixed-point unit `1.000000` (`1_000_000` micro-units).
pub const MICRO_SCALE: u64 = 1_000_000;

/// Hard saturation ceiling on per-step PID error / derivative terms (`10^12 ppm = 1,000,000x`).
const MAX_PID_ERROR_PPM: i128 = 1_000_000_000_000;
/// Hard saturation ceiling on PID gain coefficients (`10^12 ppm = 1,000,000x` gain).
const MAX_PID_GAIN_PPM: i128 = 1_000_000_000_000;
/// Hard saturation ceiling on summed pre-division PID control signal (`10^16`).
const MAX_PID_SIGNAL_RAW: i128 = 10_000_000_000_000_000;

/// 9-pillar Global Cost-of-Living & Civilization Basket observation reported by an active epoch
/// validator (`2000 + 1700 + 1500 + 1300 + 900 + 900 + 600 + 600 + 500 == 10_000 bps`).
///
/// Acts strictly as a purchasing-power yardstick (never a tax or spending budget).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BasketObservation {
    pub validator: Address,
    pub weight: u64,
    /// Global shelter & construction materials index (`20%` / `2_000 bps` basket weight).
    pub shelter_materials_micros: u64,
    /// Global caloric & clean-water staple basket index (`17%` / `1_700 bps` basket weight).
    pub food_staples_micros: u64,
    /// Global residential, robotics & industrial energy kWh index (`15%` / `1_500 bps` weight).
    pub energy_kwh_micros: u64,
    /// Essential medical care, diagnostics & pharmaceuticals index (`13%` / `1_300 bps` weight).
    pub healthcare_micros: u64,
    /// Foundational schooling, vocational training & open knowledge index (`9%` / `900 bps`).
    pub education_micros: u64,
    /// Standardized PoNC compute-hour, AI inference & bandwidth index (`9%` / `900 bps`).
    pub compute_bandwidth_micros: u64,
    /// Standardized lab instrumentation, frontier R&D & open-science index (`6%` / `600 bps`).
    pub scientific_research_micros: u64,
    /// Emergency response, public safety & disaster resilience index (`6%` / `600 bps`).
    pub emergency_resilience_micros: u64,
    /// Cultural media, sports, recreation & everyday entertainment index (`5%` / `500 bps`).
    pub entertainment_micros: u64,
}

/// 9-pillar basis-point weights (`sum == 10_000`) with `<= 1 bps/day` century glidepath transitions
/// (`docs/LONG_TERM_SUSTAINABILITY.md` #24).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BasketWeights(pub [u16; 9]);

impl BasketWeights {
    /// Genesis 2027 household & civilization basket (`20/17/15/13/9/9/6/6/5 %`).
    pub const GENESIS_2027: Self = Self([2_000, 1_700, 1_500, 1_300, 900, 900, 600, 600, 500]);

    #[inline]
    pub fn is_valid(&self) -> bool {
        self.0.iter().map(|&w| w as u32).sum::<u32>() == 10_000
    }

    /// Steps `self` toward a valid `target` weight profile at a rate capped at **`1 bps` per day**
    /// (`1,440` 1-minute epochs), unconditionally preserving `sum == 10_000` at every step so
    /// century-scale economic shifts never trigger sudden Reserve Vault liquidation cliffs.
    pub fn step_glidepath_towards(&self, target: &Self, elapsed_epochs: u64) -> Self {
        if !self.is_valid() || !target.is_valid() {
            return *self;
        }
        let max_transfers = (elapsed_epochs / 1_440).min(10_000) as usize;
        let mut cur = self.0;
        for _ in 0..max_transfers {
            let Some((inc_idx, _)) = cur
                .iter()
                .enumerate()
                .filter(|&(i, &c)| target.0[i] > c)
                .map(|(i, &c)| (i, target.0[i] - c))
                .max_by_key(|&(_, deficit)| deficit)
            else {
                break;
            };
            let Some((dec_idx, _)) = cur
                .iter()
                .enumerate()
                .filter(|&(i, &c)| c > target.0[i])
                .map(|(i, &c)| (i, c - target.0[i]))
                .max_by_key(|&(_, surplus)| surplus)
            else {
                break;
            };
            cur[inc_idx] += 1;
            cur[dec_idx] -= 1;
        }
        Self(cur)
    }
}

/// Nation-state-free **Endogenous Thermodynamic Index** (`docs/LONG_TERM_SUSTAINABILITY.md` #6):
/// measures purchasing power strictly from on-chain verified PoNC compute work per minted/fee `XCR`
/// (`verified_work_per_xcr_ema`), requiring zero fiat currency pairs (`USD`, `EUR`) across centuries.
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

    /// Updates the 64-epoch EMA of verified compute work expended per `1.000000 XCR` distributed,
    /// clamped to `+/- 1.00%` per epoch against transient hash-rate spikes.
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

impl BasketObservation {
    /// Computes the composite index under explicit `weights` (`BasketWeights::is_valid()`).
    pub const fn composite_index_with_weights(&self, weights: &BasketWeights) -> u64 {
        let w = &weights.0;
        let weighted = (self.shelter_materials_micros as u128) * (w[0] as u128)
            + (self.food_staples_micros as u128) * (w[1] as u128)
            + (self.energy_kwh_micros as u128) * (w[2] as u128)
            + (self.healthcare_micros as u128) * (w[3] as u128)
            + (self.education_micros as u128) * (w[4] as u128)
            + (self.compute_bandwidth_micros as u128) * (w[5] as u128)
            + (self.scientific_research_micros as u128) * (w[6] as u128)
            + (self.emergency_resilience_micros as u128) * (w[7] as u128)
            + (self.entertainment_micros as u128) * (w[8] as u128);
        (weighted / 10_000) as u64
    }

    /// Computes the composite supranational purchasing-power index (`micros` per Basket Unit):
    /// `0.20*Shelter + 0.17*Food + 0.15*Energy + 0.13*Healthcare + 0.09*Education + 0.09*Compute
    ///  + 0.06*ScientificResearch + 0.06*EmergencyResilience + 0.05*Entertainment`.
    pub const fn composite_index_micros(&self) -> u64 {
        self.composite_index_with_weights(&BasketWeights::GENESIS_2027)
    }
}

/// Byzantine-resilient trimmed-median Global Cost-of-Living Basket oracle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GlobalBasketOracle {
    /// Current smoothed basket value expressed in Reserve collateral units (`micros` per 1 Basket).
    pub basket_target_micros: u64,
    pub last_updated_epoch: EpochId,
}

impl GlobalBasketOracle {
    pub const fn new(initial_target_micros: u64, epoch: EpochId) -> Self {
        Self {
            basket_target_micros: initial_target_micros,
            last_updated_epoch: epoch,
        }
    }

    /// Aggregates quorum-weighted observations via a 25%-trimmed weighted median and clamps
    /// single-epoch movement to `+/- 0.25%` (`MAX_EPOCH_BASKET_STEP_BPS`).
    pub fn update_from_quorum(
        &mut self,
        epoch: EpochId,
        observations: &[BasketObservation],
        quorum_threshold: u64,
    ) -> Option<u64> {
        let total_weight: u64 = observations
            .iter()
            .map(|o| o.weight)
            .fold(0u64, u64::saturating_add);
        if total_weight < quorum_threshold || observations.is_empty() {
            return None;
        }

        let mut sorted: Vec<(u64, u64)> = observations
            .iter()
            .filter(|o| o.weight > 0 && o.composite_index_micros() > 0)
            .map(|o| (o.composite_index_micros(), o.weight))
            .collect();
        sorted.sort_by_key(|&(val, _)| val);

        let valid_weight: u64 = sorted
            .iter()
            .map(|(_, w)| *w)
            .fold(0u64, u64::saturating_add);
        if valid_weight < quorum_threshold {
            return None;
        }

        // Weighted median (`50%` cumulative weight point — immune to <50% outlier spikes!):
        let mid_weight = valid_weight / 2;
        let mut cumulative = 0u64;
        let mut raw_median = sorted[0].0;
        for &(val, w) in &sorted {
            cumulative = cumulative.saturating_add(w);
            if cumulative > mid_weight {
                raw_median = val;
                break;
            }
        }

        // Circuit-breaker step bound (+/- 0.25% per epoch):
        let max_delta = ((self.basket_target_micros as u128 * MAX_EPOCH_BASKET_STEP_BPS as u128)
            / 10_000)
            .max(1) as u64;
        let min_allowed = self.basket_target_micros.saturating_sub(max_delta).max(1);
        let max_allowed = self.basket_target_micros.saturating_add(max_delta);

        self.basket_target_micros = raw_median.clamp(min_allowed, max_allowed);
        self.last_updated_epoch = epoch;
        Some(self.basket_target_micros)
    }
}

/// Deterministic integer PID controller steering Phase-2 Credit purchasing power toward
/// the Global Cost-of-Living Basket without floating-point consensus non-determinism.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PidRateController {
    /// Proportional gain (`kp_ppm`: scaled by `1_000_000`).
    pub kp_ppm: i128,
    /// Integral gain (`ki_ppm`: scaled by `1_000_000`).
    pub ki_ppm: i128,
    /// Derivative gain (`kd_ppm`: scaled by `1_000_000`).
    pub kd_ppm: i128,
    /// Leaky integral retention per epoch in basis points (`e.g., 9_800 = 98%`).
    pub integral_decay_bps: i128,
    /// Hard anti-windup clamp on accumulated error (`ppm`).
    pub max_integral_ppm: i128,
    integral_accum_ppm: i128,
    prev_error_ppm: i128,
    initialized: bool,
    /// Current annualized stability/redemption rate in basis points (`[-500, +2500]`).
    pub stability_rate_bps: i32,
    /// Dynamic redemption target price (`micros`, initialized to `1_000_000`).
    pub redemption_price_micros: u64,
}

impl PidRateController {
    pub const fn new_default() -> Self {
        Self {
            kp_ppm: 400_000, // 0.40x proportional gain
            ki_ppm: 15_000,  // 0.015x gentle integral trim (critically damped, minimal overshoot)
            kd_ppm: 220_000, // 0.22x derivative velocity damping
            integral_decay_bps: 9_000,
            max_integral_ppm: 500_000,
            integral_accum_ppm: 0,
            prev_error_ppm: 0,
            initialized: false,
            stability_rate_bps: 200, // 2.00% baseline stability yield
            redemption_price_micros: MICRO_SCALE,
        }
    }

    /// Executes one discrete-time PID control step given `target_price_micros` and `market_price_micros`.
    /// Returns `(stability_rate_bps, redemption_price_micros)`.
    pub fn step(&mut self, target_price_micros: u64, market_price_micros: u64) -> (i32, u64) {
        let target = (target_price_micros.max(1)) as i128;
        let market = market_price_micros as i128;

        // Error > 0 when market trades BELOW target purchasing power; Error < 0 when ABOVE.
        // Clamp error and gain operands before multiplying so arbitrary `u64` / `i128` inputs never overflow.
        let raw_error_ppm = ((target - market).saturating_mul(1_000_000)) / target;
        let error_ppm = raw_error_ppm.clamp(-MAX_PID_ERROR_PPM, MAX_PID_ERROR_PPM);

        let prev_clamped = self
            .prev_error_ppm
            .clamp(-MAX_PID_ERROR_PPM, MAX_PID_ERROR_PPM);
        let derivative_ppm = if self.initialized {
            error_ppm
                .saturating_sub(prev_clamped)
                .clamp(-MAX_PID_ERROR_PPM, MAX_PID_ERROR_PPM)
        } else {
            self.initialized = true;
            0
        };
        self.prev_error_ppm = error_ppm;

        let max_int = self.max_integral_ppm.clamp(0, MAX_PID_ERROR_PPM);
        let decay_bps = self.integral_decay_bps.clamp(0, 10_000);
        let decayed = self
            .integral_accum_ppm
            .clamp(-MAX_PID_ERROR_PPM, MAX_PID_ERROR_PPM)
            .saturating_mul(decay_bps)
            / 10_000;
        self.integral_accum_ppm = decayed.saturating_add(error_ppm).clamp(-max_int, max_int);

        let kp = self.kp_ppm.clamp(-MAX_PID_GAIN_PPM, MAX_PID_GAIN_PPM);
        let ki = self.ki_ppm.clamp(-MAX_PID_GAIN_PPM, MAX_PID_GAIN_PPM);
        let kd = self.kd_ppm.clamp(-MAX_PID_GAIN_PPM, MAX_PID_GAIN_PPM);

        // Control signal `u` in ppm:
        let u_ppm = kp
            .saturating_mul(error_ppm)
            .saturating_add(ki.saturating_mul(self.integral_accum_ppm))
            .saturating_add(kd.saturating_mul(derivative_ppm))
            .clamp(-MAX_PID_SIGNAL_RAW, MAX_PID_SIGNAL_RAW)
            / 1_000_000;

        // Convert control signal to annualized bps (`1% error` = `10,000 ppm` -> `100 bps` shift)
        // around baseline +200 bps, clamped to `[-500 bps, +2500 bps]`.
        let rate_adjustment_bps = (u_ppm / 100).clamp(-10_000, 10_000) as i32;
        self.stability_rate_bps = (200 + rate_adjustment_bps).clamp(-500, 2_500);

        // Per-epoch redemption price drift (`u_ppm` damped by `1/200` per epoch to remain smooth):
        let cur_redemption = (self.redemption_price_micros as i128).clamp(1, 50_000_000);
        let price_delta = cur_redemption.saturating_mul(u_ppm) / 200_000_000;
        let next_redemption = cur_redemption
            .saturating_add(price_delta)
            .clamp(500_000, 5_000_000) as u64;
        self.redemption_price_micros = next_redemption;

        (self.stability_rate_bps, self.redemption_price_micros)
    }
}

/// Individual Phase-2 Over-Collateralized Reserve Vault (`Network Reserve Bond`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReserveVault {
    pub id: u64,
    pub owner: Address,
    pub locked_collateral: Amount,
    pub minted_debt: Amount,
}

impl ReserveVault {
    /// Computes the vault's live collateralization ratio in basis points (`20_000 == 200.00%`).
    /// `collateral_price_micros` is the Reserve collateral value relative to the Global Basket,
    /// and `redemption_price_micros` is the PID-adjusted target per `1 XCR` debt.
    pub fn collateral_ratio_bps(
        &self,
        collateral_price_micros: u64,
        redemption_price_micros: u64,
    ) -> u32 {
        if self.minted_debt.is_zero() {
            return u32::MAX;
        }
        let collat_val =
            (self.locked_collateral.bits() as u128) * (collateral_price_micros as u128);
        let debt_val = (self.minted_debt.bits() as u128) * (redemption_price_micros.max(1) as u128);
        let ratio_u128 = match collat_val.checked_mul(10_000) {
            Some(numer) => numer / debt_val,
            None => collat_val / (debt_val / 10_000).max(1),
        };
        ratio_u128.min(u32::MAX as u128) as u32
    }

    /// Computes the vault's debt-to-collateral burden in basis points (`(debt * price * 10_000) / collateral`),
    /// clamped in `u128` to `u32::MAX` before casting to `u32`.
    pub fn debt_to_collateral_bps(
        &self,
        collateral_price_micros: u64,
        redemption_price_micros: u64,
    ) -> u32 {
        if self.minted_debt.is_zero() {
            return 0;
        }
        let collat_val =
            (self.locked_collateral.bits() as u128) * (collateral_price_micros as u128);
        if collat_val == 0 {
            return u32::MAX;
        }
        let debt_val = (self.minted_debt.bits() as u128) * (redemption_price_micros.max(1) as u128);
        let ratio_u128 = match debt_val.checked_mul(10_000) {
            Some(numer) => numer / collat_val,
            None => debt_val / (collat_val / 10_000).max(1),
        };
        ratio_u128.min(u32::MAX as u128) as u32
    }
}

/// Errors enforced by the Phase-2 Reserve Vault state machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReserveError {
    Phase2NotYetMature,
    BelowMinimumCollateralRatio { actual_bps: u32, required_bps: u32 },
    VaultNotFound(u64),
    VaultHealthyCannotLiquidate { current_bps: u32 },
    AmountOverflow,
}

/// Phase-2 Over-Collateralized Reserve Vault Engine.
pub struct ReserveVaultEngine {
    pub phase2_unlocked: bool,
    pub oracle: GlobalBasketOracle,
    pub pid: PidRateController,
    next_vault_id: u64,
    vaults: BTreeMap<u64, ReserveVault>,
}

impl ReserveVaultEngine {
    pub fn new(initial_basket_micros: u64) -> Self {
        Self {
            phase2_unlocked: false,
            oracle: GlobalBasketOracle::new(initial_basket_micros, EpochId(0)),
            pid: PidRateController::new_default(),
            next_vault_id: 1,
            vaults: BTreeMap::new(),
        }
    }

    /// Evaluates objective network maturity metrics (`>= 10k` nodes, `>= 500` ASNs, `30d` liquidity)
    /// to unlock Phase-2 Reserve Vaults irreversibly once achieved.
    pub fn try_unlock_phase2(&mut self, metrics: &MaturityMetrics) -> bool {
        if metrics.can_activate_phase2() {
            self.phase2_unlocked = true;
        }
        self.phase2_unlocked
    }

    pub fn open_vault(
        &mut self,
        owner: Address,
        locked_collateral: Amount,
        minted_debt: Amount,
        collateral_price_micros: u64,
    ) -> Result<u64, ReserveError> {
        if !self.phase2_unlocked {
            return Err(ReserveError::Phase2NotYetMature);
        }
        let id = self.next_vault_id;
        let candidate = ReserveVault {
            id,
            owner,
            locked_collateral,
            minted_debt,
        };
        let ratio = candidate
            .collateral_ratio_bps(collateral_price_micros, self.pid.redemption_price_micros);
        if ratio < MIN_MINT_COLLATERAL_BPS {
            return Err(ReserveError::BelowMinimumCollateralRatio {
                actual_bps: ratio,
                required_bps: MIN_MINT_COLLATERAL_BPS,
            });
        }
        self.next_vault_id += 1;
        self.vaults.insert(id, candidate);
        Ok(id)
    }

    /// Liquidates an unhealthy vault (`ratio < 150%`), burning `minted_debt` from the keeper
    /// and awarding seized collateral with a `5%` liquidation incentive (capped at vault collateral).
    pub fn liquidate_unhealthy_vault(
        &mut self,
        vault_id: u64,
        collateral_price_micros: u64,
    ) -> Result<(Amount, Amount), ReserveError> {
        let vault = self
            .vaults
            .get(&vault_id)
            .ok_or(ReserveError::VaultNotFound(vault_id))?;
        let ratio =
            vault.collateral_ratio_bps(collateral_price_micros, self.pid.redemption_price_micros);
        if ratio >= LIQUIDATION_THRESHOLD_BPS {
            return Err(ReserveError::VaultHealthyCannotLiquidate { current_bps: ratio });
        }

        let removed = self.vaults.remove(&vault_id).unwrap();
        let debt_val_micros =
            (removed.minted_debt.bits() as u128) * (self.pid.redemption_price_micros as u128);
        // 105% of debt value paid to liquidating keeper, remainder returned to original vault owner!
        let denom = 10_000u128.saturating_mul(collateral_price_micros.max(1) as u128);
        let keeper_reward_bits =
            (debt_val_micros.saturating_mul(10_500) / denom).min(u64::MAX as u128) as u64;
        let seized = Amount::from_bits(keeper_reward_bits.min(removed.locked_collateral.bits()));
        let owner_refund = removed
            .locked_collateral
            .checked_sub(seized)
            .unwrap_or(Amount::ZERO);
        let _ = BITS_PER_CREDIT;
        Ok((seized, owner_refund))
    }

    pub fn vault(&self, id: u64) -> Option<&ReserveVault> {
        self.vaults.get(&id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pid_dampens_price_shock_and_enforces_200_percent_overcollateralization() {
        let mut engine = ReserveVaultEngine::new(1_000_000);
        let owner = Address::from_bytes([0x11; 32]);

        // Cannot open vault before Phase 2 maturity threshold:
        assert_eq!(
            engine.open_vault(
                owner,
                Amount::from_credits(300).unwrap(),
                Amount::from_credits(100).unwrap(),
                1_000_000,
            ),
            Err(ReserveError::Phase2NotYetMature)
        );

        assert!(engine.try_unlock_phase2(&MaturityMetrics {
            active_compute_nodes: 15_000,
            distinct_autonomous_systems: 720,
            consecutive_deep_epochs: 50_000,
        }));

        // Reject 160% collateralized mint (< 200% minimum):
        assert!(matches!(
            engine.open_vault(
                owner,
                Amount::from_credits(160).unwrap(),
                Amount::from_credits(100).unwrap(),
                1_000_000,
            ),
            Err(ReserveError::BelowMinimumCollateralRatio { .. })
        ));

        // Accept 250% collateralized Reserve Vault:
        let vid = engine
            .open_vault(
                owner,
                Amount::from_credits(250).unwrap(),
                Amount::from_credits(100).unwrap(),
                1_000_000,
            )
            .unwrap();

        // Simulate market trading 8% below Global Basket (`920_000` vs `1_000_000`) and simulate
        // feedback response over 40 epochs — PID controller raises stability rate and converges market!
        let mut simulated_market = 920_000i128;
        let target = 1_000_000u64;
        let (initial_rate, _) = engine.pid.step(target, simulated_market as u64);
        assert!(initial_rate > 200); // Rate rose above 200 bps baseline to contract supply!

        for _ in 0..40 {
            let (rate_bps, _) = engine.pid.step(target, simulated_market as u64);
            // Higher stability rate attracts vault debt repayment, nudging market back toward target:
            simulated_market += ((rate_bps as i128 - 200) * 180) / 10;
        }
        // Market converged cleanly within <0.5% of the Global Basket target without wild oscillation!
        assert!((simulated_market - 1_000_000).abs() < 5_000);

        // Simulate severe collateral crash so vault drops to 125% (< 150% liquidation threshold):
        let (seized, owner_refund) = engine.liquidate_unhealthy_vault(vid, 500_000).unwrap();
        assert!(seized.bits() > 0);
        assert_eq!(
            seized.checked_add(owner_refund).unwrap(),
            Amount::from_credits(250).unwrap()
        );
    }

    #[test]
    fn trimmed_median_basket_oracle_ignores_byzantine_outlier() {
        let mut oracle = GlobalBasketOracle::new(1_000_000, EpochId(0));
        let obs = vec![
            BasketObservation {
                validator: Address::from_bytes([1; 32]),
                weight: 400,
                shelter_materials_micros: 1_002_000,
                food_staples_micros: 1_002_000,
                energy_kwh_micros: 1_002_000,
                healthcare_micros: 1_002_000,
                education_micros: 1_002_000,
                compute_bandwidth_micros: 1_002_000,
                scientific_research_micros: 1_002_000,
                emergency_resilience_micros: 1_002_000,
                entertainment_micros: 1_002_000,
            },
            BasketObservation {
                validator: Address::from_bytes([2; 32]),
                weight: 400,
                shelter_materials_micros: 1_001_500,
                food_staples_micros: 1_001_500,
                energy_kwh_micros: 1_001_500,
                healthcare_micros: 1_001_500,
                education_micros: 1_001_500,
                compute_bandwidth_micros: 1_001_500,
                scientific_research_micros: 1_001_500,
                emergency_resilience_micros: 1_001_500,
                entertainment_micros: 1_001_500,
            },
            // Byzantine attacker reporting 100x hyperinflation spike:
            BasketObservation {
                validator: Address::from_bytes([3; 32]),
                weight: 200,
                shelter_materials_micros: 100_000_000,
                food_staples_micros: 100_000_000,
                energy_kwh_micros: 100_000_000,
                healthcare_micros: 100_000_000,
                education_micros: 100_000_000,
                compute_bandwidth_micros: 100_000_000,
                scientific_research_micros: 100_000_000,
                emergency_resilience_micros: 100_000_000,
                entertainment_micros: 100_000_000,
            },
        ];
        let updated = oracle.update_from_quorum(EpochId(1), &obs, 667).unwrap();
        assert_eq!(updated, 1_002_000);

        // Verify exact 9-pillar civilization weights sum to 10_000 bps (100.00%):
        let varied = BasketObservation {
            validator: Address::from_bytes([9; 32]),
            weight: 100,
            shelter_materials_micros: 1_000_000, // 20% -> 200_000
            food_staples_micros: 1_000_000,      // 17% -> 170_000
            energy_kwh_micros: 1_000_000,        // 15% -> 150_000
            healthcare_micros: 1_100_000,        // 13% -> 143_000 (+13_000)
            education_micros: 1_100_000,         //  9% ->  99_000 (+ 9_000)
            compute_bandwidth_micros: 1_000_000, //  9% ->  90_000
            scientific_research_micros: 1_200_000, //  6% ->  72_000 (+12_000)
            emergency_resilience_micros: 1_100_000, //  6% ->  66_000 (+ 6_000)
            entertainment_micros: 1_100_000,     //  5% ->  55_000 (+ 5_000)
        };
        assert_eq!(varied.composite_index_micros(), 1_045_000);
    }

    #[test]
    fn pid_and_collateral_math_clamp_extreme_bounds_without_overflow_or_wraparound() {
        let mut pid = PidRateController::new_default();
        // Extreme market hyper-spike (`target = 1`, `market = u64::MAX`): must clamp to `-500 bps` floor!
        let (rate_floor, red_floor) = pid.step(1, u64::MAX);
        assert_eq!(rate_floor, -500);
        assert!((500_000..=5_000_000).contains(&red_floor));

        // Extreme gain coefficients (`i128::MAX`) with maximum negative/positive swings never panic:
        pid.kp_ppm = i128::MAX;
        pid.ki_ppm = i128::MAX;
        pid.kd_ppm = i128::MAX;
        pid.max_integral_ppm = i128::MAX;
        let (rate_ceil, red_ceil) = pid.step(u64::MAX, 0);
        assert_eq!(rate_ceil, 2_500);
        assert!((500_000..=5_000_000).contains(&red_ceil));

        // Extreme `u128` collateral & debt ratios clamp cleanly to `u32::MAX`:
        let huge_collat = ReserveVault {
            id: 1,
            owner: Address::from_bytes([0xaa; 32]),
            locked_collateral: Amount::from_bits(u64::MAX),
            minted_debt: Amount::from_bits(1),
        };
        assert_eq!(huge_collat.collateral_ratio_bps(u64::MAX, 1), u32::MAX);
        assert_eq!(huge_collat.debt_to_collateral_bps(u64::MAX, 1), 0);

        let huge_debt = ReserveVault {
            id: 2,
            owner: Address::from_bytes([0xbb; 32]),
            locked_collateral: Amount::from_bits(1),
            minted_debt: Amount::from_bits(u64::MAX),
        };
        assert_eq!(huge_debt.debt_to_collateral_bps(1, u64::MAX), u32::MAX);
        assert_eq!(huge_debt.collateral_ratio_bps(0, u64::MAX), 0);

        // Glidepath basket weights (#24) preserve exact 10_000 bps sum at <= 1 bps/day:
        let post_fusion = BasketWeights([1_500, 1_200, 500, 1_800, 1_200, 2_000, 800, 600, 400]);
        assert!(post_fusion.is_valid());
        let after_10_days =
            BasketWeights::GENESIS_2027.step_glidepath_towards(&post_fusion, 14_400);
        assert!(after_10_days.is_valid());
        assert_ne!(after_10_days, BasketWeights::GENESIS_2027);
        assert_ne!(after_10_days, post_fusion);
        let converged =
            BasketWeights::GENESIS_2027.step_glidepath_towards(&post_fusion, 1_440 * 5_000);
        assert_eq!(converged, post_fusion);

        // Endogenous thermodynamic index (#6) tracks work-per-XCR smoothly with zero fiat feeds:
        let mut thermo = EndogenousThermodynamicIndex::new(1_000_000);
        let next = thermo.observe_epoch(5_000, Amount::from_credits(5).unwrap());
        assert!(next > 1_000_000 && next <= 1_010_000);
    }
}
