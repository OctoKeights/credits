//! Command handlers for converting payments and bundles.
//!
//! The review sheets quote everything first (`ui/convert.rs`, `ui/bundle.rs`); by the time a command arrives
//! here the user has seen and confirmed the exact limits being signed.

use xcr_cli::{cli_converting_payment_with_seed, cli_run_bundle_steps_with_seed};
use xcr_sdk::{check_bundle, random_salt16};

use super::{Command, Worker, fee, read, receipt};

impl Worker {
    pub(super) fn pay_converting(&self, cmd: Command) {
        let Command::PayConverting {
            to,
            in_asset_id,
            in_ticker,
            max_in_units,
            out_asset_id,
            min_out,
        } = cmd
        else {
            unreachable!("dispatched by command")
        };
        let Some(seed) = self.seed() else { return };
        // The network fee is paid in XCR.
        if !self.spendable_check(fee()) {
            return;
        }
        let held = read(&self.state)
            .market
            .asset(&in_asset_id)
            .map_or(0, |a| a.owner_balance);
        if held < max_in_units {
            return self.fail(format!(
                "Not enough {in_ticker}: this payment can use up to {max_in_units}."
            ));
        }
        let res = cli_converting_payment_with_seed(
            &seed,
            to.trim(),
            in_asset_id,
            max_in_units,
            out_asset_id,
            min_out,
            random_salt16("XCR.MOBILE.CONVERTING_PAY.V1"),
            self.endpoint(),
        );
        match receipt(res) {
            Ok(m) => self.ok(format!("Paid {to}: {m}")),
            Err(e) => self.fail(format!("Payment not made, nothing was spent: {e}")),
        }
    }

    pub(super) fn run_bundle(&self, cmd: Command) {
        let Command::RunBundle {
            steps,
            max_xcr_debit,
        } = cmd
        else {
            unreachable!("dispatched by command")
        };
        let Some(seed) = self.seed() else { return };
        // Re-check against the latest balances: the review may have been open a while.
        let st = read(&self.state);
        let held: Vec<_> = st
            .market
            .assets
            .iter()
            .map(|a| (a.asset_id, a.owner_balance))
            .collect();
        if let Err(p) = check_bundle(&steps, fee(), st.available(), &held) {
            return self.fail(format!("Bundle not sent: {p}."));
        }
        let n = steps.len();
        let res = cli_run_bundle_steps_with_seed(
            &seed,
            &steps,
            max_xcr_debit,
            random_salt16("XCR.MOBILE.BUNDLE.V1"),
            self.endpoint(),
        );
        match receipt(res) {
            Ok(_) => self.ok(format!("Bundle done: all {n} steps happened")),
            Err(e) => self.fail(format!("Bundle not run, nothing was spent: {e}")),
        }
    }
}
