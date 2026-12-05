//! The fee schedule and a few epochs of each scenario. A year of epochs is not run.
//!
//! `Economy::step` refuses when a fee does not add up, a payout overflows, or money is
//! not conserved. A public demand cannot force that while the rules hold, so a `Violation`
//! here is the probe failing that decision.

use xcr_types::BITS_PER_CREDIT;

use crate::{
    Economy, Scenario, YearRow, EPOCHS_PER_YEAR, run, run_with_supply_floor, to_csv, to_svg,
};

/// The simulator's pre-sign report. `Err` names the decision that came out the wrong way.
pub fn release_probe() -> Result<Vec<String>, String> {
    let config = config_lines()?;
    let economy = economy_lines()?;
    let report = report_lines()?;
    Ok(vec![
        "component xcr-sim config economy report".to_owned(),
        config,
        economy,
        report,
    ])
}

fn demand(scenario: Scenario, year: u64, bits: u64) -> Result<(), String> {
    let got = scenario.demand_bits(year);
    if got == bits {
        Ok(())
    } else {
        Err(format!(
            "xcr-sim.config {} year {year} demanded {got} bits, wanted {bits}",
            scenario.name()
        ))
    }
}

fn config_lines() -> Result<String, String> {
    if EPOCHS_PER_YEAR != 525_600 {
        return Err(format!(
            "xcr-sim.config a year is {EPOCHS_PER_YEAR} epochs, wanted 525600"
        ));
    }
    let names: Vec<_> = Scenario::ALL.iter().map(|s| s.name()).collect();
    if names
        != [
            "silent",
            "steady",
            "growth",
            "boom-and-bust",
            "burn-outruns-issuance",
        ]
    {
        return Err(format!("xcr-sim.config scenario names were {names:?}"));
    }
    let x = BITS_PER_CREDIT;
    demand(Scenario::Silent, 0, 0)?;
    demand(Scenario::Silent, u64::MAX, 0)?;
    demand(Scenario::Steady, 0, x)?;
    demand(Scenario::Steady, u64::MAX, x)?;
    demand(Scenario::Growth, 0, x / 10)?;
    demand(Scenario::Growth, 9, x / 10)?;
    demand(Scenario::Growth, 10, x / 5)?;
    demand(Scenario::Growth, 130, x / 10 * 8_192)?;
    demand(Scenario::Growth, 140, 1_000 * x)?;
    demand(Scenario::Growth, u64::MAX, 1_000 * x)?;
    demand(Scenario::BoomAndBust, 0, 50 * x)?;
    demand(Scenario::BoomAndBust, 9, 50 * x)?;
    demand(Scenario::BoomAndBust, 10, 0)?;
    demand(Scenario::BoomAndBust, 20, 50 * x)?;
    demand(Scenario::BurnOutrunsIssuance, 0, 100 * x)?;
    demand(Scenario::BurnOutrunsIssuance, u64::MAX, 100 * x)?;
    Ok("xcr-sim.config five_scenarios year_bounds cap_at_1000_xcr boom_alternates_by_decade".to_owned())
}

fn economy_lines() -> Result<String, String> {
    for scenario in Scenario::ALL {
        let mut economy = Economy::new();
        for _ in 0..3 {
            economy.step(scenario.demand_bits(0)).map_err(|v| {
                format!(
                    "xcr-sim.economy {} epoch {}: {}",
                    scenario.name(),
                    v.epoch,
                    v.what
                )
            })?;
        }
        if economy.guarded() {
            return Err(format!(
                "xcr-sim.economy {} engaged the supply floor when there was none",
                scenario.name()
            ));
        }
    }
    let mut open = Economy::with_supply_floor(0);
    let mut held = Economy::with_supply_floor(10_000);
    let mut wide = Economy::with_supply_floor(u16::MAX);
    let demand = Scenario::BurnOutrunsIssuance.demand_bits(0);
    for _ in 0..3 {
        open.step(demand).map_err(|v| {
            format!(
                "xcr-sim.economy an open floor epoch {}: {}",
                v.epoch, v.what
            )
        })?;
        held.step(demand).map_err(|v| {
            format!(
                "xcr-sim.economy a full floor epoch {}: {}",
                v.epoch, v.what
            )
        })?;
        wide.step(demand).map_err(|v| {
            format!(
                "xcr-sim.economy the widest floor epoch {}: {}",
                v.epoch, v.what
            )
        })?;
    }
    if open.guarded() {
        return Err("xcr-sim.economy a floor of zero kept a fee from burning".to_owned());
    }
    if !held.guarded() {
        return Err("xcr-sim.economy a floor of everything issued did not engage".to_owned());
    }
    if !wide.guarded() {
        return Err("xcr-sim.economy the widest floor did not engage".to_owned());
    }
    if run(Scenario::Silent, 0).map(|rows| rows.len()) != Ok(0)
        || run_with_supply_floor(Scenario::Steady, 0, 5_000).map(|rows| rows.len()) != Ok(0)
    {
        return Err("xcr-sim.economy a zero-year run was refused or invented a year".to_owned());
    }
    Ok("xcr-sim.economy three_epochs_accepted floor_off floor_on widest_floor_on zero_years_ok".to_owned())
}

fn report_lines() -> Result<String, String> {
    let row = YearRow {
        year: 1,
        minted_bits: u128::from(BITS_PER_CREDIT) * 2,
        burned_bits: 0,
        pool_bits: 0,
        circulating_bits: 0,
        fees_bits: 0,
        paid_to_workers_bits: 0,
        guarded_epochs: 0,
    };
    let header = "year,minted_xcr,burned_xcr,pool_xcr,circulating_xcr,fees_xcr,paid_to_workers_xcr,guarded_epochs\n";
    if to_csv(&[]) != header {
        return Err("xcr-sim.report an empty run was not just the header".to_owned());
    }
    if to_csv(&[row]) != format!("{header}1,2,0,0,0,0,0,0\n") {
        return Err("xcr-sim.report a year row was not two XCR minted".to_owned());
    }
    let chart = to_svg("probe", &[row]);
    let empty = to_svg("probe", &[]);
    if !chart.contains("<svg") || !chart.contains("probe") || !empty.contains("<svg") {
        return Err("xcr-sim.report a chart was refused".to_owned());
    }
    Ok("xcr-sim.report empty_csv_is_header row_csv chart_and_empty_chart".to_owned())
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_release_probe_passes() {
        super::release_probe().unwrap();
    }
}
