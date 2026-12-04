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

//! Exchange, identity and poll contracts: the order book, converting payments and fees paid in
//! tokens, `@name.xcr` handles, payment lanes and bundles, deeds and endorsements, advisory polls
//! (practice network only) and deposit filters.
//!
//! The operations themselves are sealed rules in `xcr-ops` (`orders`, `token_payments`,
//! `handles`, `lanes_and_bundles`, `deeds_and_endorsements`, `polls`, `deposit_filter`); this
//! entry point runs them and writes what they return, then hands any other request on to the
//! pools and onboarding contracts. Freeing the handles of abandoned wallets at a seal stays here
//! ([`release_abandoned_handles_at_epoch`]).

use std::io;
use xcr_types::ChainDomain;

use xcr_consensus::ProtocolRules;
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_storage::{PersistentLedger, WalRecord};
use xcr_types::Amount;

mod handles;

// What the node tests of these contracts name from here (`use super::*`).
#[cfg(test)]
use std::collections::BTreeMap;
#[cfg(test)]
use xcr_contracts::{
    lanes_and_bundles::BundleOp, onchain_names::registration_fee_for_handle, order_book::LimitOrder,
};
#[cfg(test)]
use xcr_types::{Address, FeeSplit, Hash32, MIN_BASE_FEE_BITS};

pub use handles::{HANDLE_SWEEP_EVERY_EPOCHS, release_abandoned_handles_at_epoch};
pub use xcr_ops::polls::POLLS_NOT_ON_THIS_NETWORK;

/// [`execute_exchange_and_polls_rpc_with_rules`] under the local devnet's genesis rules,
/// for tests.
#[cfg(test)]
pub fn execute_exchange_and_polls_rpc(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
) -> io::Result<(NodeRpcResponse, bool)> {
    execute_exchange_and_polls_rpc_with_rules(
        &crate::test_chain(),
        req,
        ledger,
        unsettled_fee_bits,
        &crate::test_genesis_rules(),
    )
}

pub fn execute_exchange_and_polls_rpc_with_rules(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    rules: &ProtocolRules,
) -> io::Result<(NodeRpcResponse, bool)> {
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    execute_exchange_and_polls_rpc_at(chain, req, ledger, unsettled_fee_bits, rules, now_unix)
}

pub fn execute_exchange_and_polls_rpc_at(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    if let Some(outcome) = xcr_ops::execute(chain, req, ledger, &xcr_ops::Ctx::new(rules, now_unix))
    {
        return crate::contracts::write_outcome(ledger, unsettled_fee_bits, outcome);
    }
    crate::pools_and_onboarding::execute_pools_and_onboarding_rpc_at(
        chain,
        req,
        ledger,
        unsettled_fee_bits,
        rules,
        now_unix,
    )
}

#[cfg(test)]
mod handle_expiry_tests;
#[cfg(test)]
mod tests;
