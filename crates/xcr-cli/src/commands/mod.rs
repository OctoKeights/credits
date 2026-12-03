// SPDX-License-Identifier: Apache-2.0

//! One module per group of `xcr-cli` commands. `main` parses the arguments into `CliOpts` and
//! calls one `cmd_*` function here.

pub mod bitcoin_swaps;
pub mod cold_signing;
pub mod deeds;
pub mod escrow;
pub mod held_payments_and_drops;
pub mod lanes_and_bundles;
pub mod metered_checks;
pub mod milestone_pledges;
pub mod multisig;
pub mod names;
pub mod node;
pub mod pay;
pub mod payouts_and_subscriptions;
pub mod polls_and_deposit_filter;
pub mod pools_and_prices;
pub mod presigned_and_restricted;
pub mod records;
pub mod release;
pub mod script_vaults_and_tokens;
pub mod shielded_pool;
pub mod stealth;
pub mod trading;
pub mod vault_and_legacy;
pub mod wallet;
