//! Command handlers for converting payments (and, later in this file, bundles).
//!
//! The review sheet quotes everything first (`ui/convert.rs`); by the time a command arrives
//! here the user has seen and confirmed the exact limits being signed.

use xcr_cli::cli_converting_payment_with_seed;
use xcr_sdk::random_salt16;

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
}
