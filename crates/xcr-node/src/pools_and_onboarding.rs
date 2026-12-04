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

//! Pool, price and onboarding contracts, whose rules are in `xcr_ops`:
//! 1. **Liquidity pools** (`x * y = k`) and **best-price swaps** across pools and the order book
//!    (`xcr_ops::liquidity_pools`, `xcr_ops::best_price_swap`)
//! 2. **Reference prices** (trimmed median of reports) and **local-currency invoices**
//!    (`xcr_ops::prices`)
//! 3. **Free daily transfers** (3 a day per funded Pocket, `xcr_ops::free_transfers`)
//! 4. **Held payments** for recipients not registered yet, **drops** (`xcrdrop1_`) and
//!    **burn receipts** (`xcr_ops::held_payments`, `xcr_ops::drops`, `xcr_ops::burns`)
//! 5. **Restricted keys** that can never withdraw (`PollOnly` / `TradeOnly`,
//!    `xcr_ops::restricted_keys`)
//!
//! The node runs them here, and refunds expired held payments at each seal
//! ([`refund_expired_held_payments`]).

#[cfg(test)]
use std::collections::BTreeMap;
use std::io;
use std::time::{SystemTime, UNIX_EPOCH};
use xcr_types::ChainDomain;

use xcr_consensus::ProtocolRules;
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_storage::PersistentLedger;

// For the tests, which `use super::*`.
#[cfg(test)]
use xcr_contracts::restricted_keys::{
    KEY_ROLE_POLL_ONLY, KEY_ROLE_TRADE_ONLY, TradeKeyBand, TradeKeyUsage,
};
#[cfg(test)]
use xcr_storage::WalRecord;
#[cfg(test)]
use xcr_types::{Address, Amount, Hash32, MIN_BASE_FEE_BITS, PocketState};

/// [`execute_pools_and_onboarding_rpc_with_rules`] under the local devnet's genesis rules, for
/// tests.
#[cfg(test)]
pub fn execute_pools_and_onboarding_rpc(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
) -> io::Result<(NodeRpcResponse, bool)> {
    execute_pools_and_onboarding_rpc_with_rules(
        &crate::test_chain(),
        req,
        ledger,
        unsettled_fee_bits,
        &crate::test_genesis_rules(),
    )
}

pub fn execute_pools_and_onboarding_rpc_with_rules(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    rules: &ProtocolRules,
) -> io::Result<(NodeRpcResponse, bool)> {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    execute_pools_and_onboarding_rpc_at(chain, req, ledger, unsettled_fee_bits, rules, now_unix)
}

/// Runs a pool, price or onboarding request at `now_unix` (the rules are in `xcr_ops`), or
/// hands any other request to the quantum-safe pool.
pub fn execute_pools_and_onboarding_rpc_at(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    if is_pools_and_onboarding_request(req)
        && let Some(outcome) =
            xcr_ops::execute(chain, req, ledger, &xcr_ops::Ctx::new(rules, now_unix))
    {
        return crate::contracts::write_outcome(ledger, unsettled_fee_bits, outcome);
    }
    Ok(
        crate::pq_pool::execute_pq_pool_rpc(chain, req, ledger, unsettled_fee_bits, rules)?
            .unwrap_or((
                NodeRpcResponse::Error("unsupported contract RPC".to_owned()),
                false,
            )),
    )
}

/// Whether `req` is one of this family's requests.
fn is_pools_and_onboarding_request(req: &NodeRpcRequest) -> bool {
    matches!(
        req,
        // 1. Liquidity pools (`x * y = k`) and best-price swaps
        NodeRpcRequest::PoolLiquidity { .. }
            | NodeRpcRequest::BestPriceSwap { .. }
            // 2. Reference prices (trimmed median) and local-currency invoices
            | NodeRpcRequest::GetPoolsAndPrices
            | NodeRpcRequest::SubmitPriceReport { .. }
            | NodeRpcRequest::LocalCurrencyPayment { .. }
            // 3. Free daily transfers
            | NodeRpcRequest::FreeDailyTransfer { .. }
            // 4. Held payments, drops and burn receipts
            | NodeRpcRequest::CreateHeldPayment { .. }
            | NodeRpcRequest::ClaimOrReclaimHeldPayment { .. }
            | NodeRpcRequest::CreateDrop { .. }
            | NodeRpcRequest::ClaimDrop { .. }
            | NodeRpcRequest::ReclaimDrop { .. }
            | NodeRpcRequest::BurnWithReceipt { .. }
            // 5. Restricted keys that can never withdraw (`PollOnly` / `TradeOnly`)
            | NodeRpcRequest::BindOrUseRestrictedKey { .. }
            | NodeRpcRequest::BindTradeKey { .. }
            | NodeRpcRequest::GetRestrictedKey { .. }
    )
}

/// Returns every held payment that has expired unclaimed by `time_unix` to its sender
/// (`xcr_ops::held_payments::refund_expired`), and returns how many it refunded.
pub fn refund_expired_held_payments(
    chain: &ChainDomain,
    ledger: &mut PersistentLedger,
    time_unix: u64,
) -> io::Result<usize> {
    let records = xcr_ops::held_payments::refund_expired(chain, ledger, time_unix);
    let refunded = records.len();
    for record in records {
        ledger.append_nosync(record)?;
    }
    if refunded > 0 {
        ledger.flush_wal()?;
    }
    Ok(refunded)
}

#[cfg(test)]
mod tests;
