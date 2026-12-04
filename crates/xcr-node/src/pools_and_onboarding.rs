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

//! Pool, price and onboarding contracts:
//! 1. **Liquidity pools** (`x * y = k`) and **best-price swaps** across pools and the order book
//! 2. **Reference prices** (trimmed median of reports) and **local-currency invoices**
//! 3. **Free daily transfers** (3 a day per funded Pocket)
//! 4. **Held payments** for recipients not registered yet, **drops** (`xcrdrop1_`) and
//!    **burn receipts** (`xcr_ops::burns`)
//! 5. **Restricted keys** that can never withdraw (`PollOnly` / `TradeOnly`)

use std::collections::BTreeMap;
use std::io;
use std::time::{SystemTime, UNIX_EPOCH};
use xcr_types::ChainDomain;

use xcr_consensus::ProtocolRules;
use xcr_contracts::free_transfers::{
    FREE_TRANSFER_MIN_BALANCE_BITS, FREE_TRANSFERS_PER_DAY, free_transfer_digest,
    verify_free_transfer_sig,
};
use xcr_contracts::held_payments_and_drops::{
    drop_create_digest, drop_reclaim_digest, held_payment_claim_digest, held_payment_create_digest,
    verify_drop_claim, verify_gift_or_burn_sig,
};
use xcr_contracts::liquidity_pools::{
    best_price_swap_digest, isqrt_u128, pool_liquidity_digest, pool_swap_out, verify_pool_sig,
};
use xcr_contracts::order_book::LimitOrder;
use xcr_contracts::price_feeds::{
    compute_trimmed_median_micros, fiat_cents_to_xcr, is_valid_feed_id, local_currency_pay_digest,
    price_report_digest, verify_price_sig,
};
use xcr_contracts::restricted_keys::{
    KEY_ROLE_POLL_ONLY, KEY_ROLE_TRADE_ONLY, TradeKeyBand, TradeKeyUsage,
    check_trade_key_order_with_caps, restricted_key_bind_digest, restricted_key_use_digest,
    verify_restricted_key_sig, verify_trade_key_bind,
};
use xcr_crypto::domain_hash;
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_storage::{
    PersistentLedger, StoredDrop, StoredHeldPayment, StoredLiquidityPool, StoredOrder,
    StoredTradeKey, WalRecord,
};
#[cfg(test)]
use xcr_types::MIN_BASE_FEE_BITS;
use xcr_types::{Address, Amount, Hash32, PocketState};

/// Values each request handler may need, computed once per request.
#[derive(Clone, Copy)]
struct HandlerCtx {
    /// The supply floor in force ([`ProtocolRules::supply_floor_bps`]), which decides how a fee
    /// is split when it is charged ([`crate::charge_split`]).
    supply_floor_bps: u16,
    min_fee: Amount,
    now_unix: u64,
    /// Advisory polls are accepted ([`ProtocolRules::polls_enabled`]).
    polls_enabled: bool,
}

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

pub fn execute_pools_and_onboarding_rpc_at(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    let min_fee = Amount::from_bits(rules.min_base_fee_bits);

    let ctx = HandlerCtx {
        supply_floor_bps: rules.supply_floor_bps,
        min_fee,
        now_unix,
        polls_enabled: rules.polls_enabled,
    };
    let ops_ctx = xcr_ops::Ctx::new(rules, now_unix);
    match req {
        // ====================================================================
        // 1. Liquidity pools (`x * y = k`) and best-price swaps
        // ====================================================================
        req @ NodeRpcRequest::PoolLiquidity { .. } => {
            handle_pool_liquidity(chain, req, ledger, unsettled_fee_bits, &ctx)
        }

        req @ NodeRpcRequest::BestPriceSwap { .. } => {
            handle_best_price_swap(chain, req, ledger, unsettled_fee_bits, &ctx)
        }

        // ====================================================================
        // 2. Reference prices (trimmed median) and local-currency invoices
        // ====================================================================
        req @ NodeRpcRequest::GetPoolsAndPrices => {
            handle_get_pools_and_prices(req, ledger, unsettled_fee_bits)
        }

        req @ NodeRpcRequest::SubmitPriceReport { .. } => {
            handle_submit_price_report(chain, req, ledger, unsettled_fee_bits)
        }

        req @ NodeRpcRequest::LocalCurrencyPayment { .. } => {
            handle_local_currency_payment(chain, req, ledger, unsettled_fee_bits, &ctx)
        }

        // ====================================================================
        // 3. Free daily transfers
        // ====================================================================
        req @ NodeRpcRequest::FreeDailyTransfer { .. } => {
            handle_free_transfer(chain, req, ledger, unsettled_fee_bits, &ctx)
        }

        // ====================================================================
        // 4. Held payments, drops and burn receipts
        // ====================================================================
        req @ NodeRpcRequest::CreateHeldPayment { .. } => {
            handle_create_held_payment(chain, req, ledger, unsettled_fee_bits, &ctx)
        }

        req @ NodeRpcRequest::ClaimOrReclaimHeldPayment { .. } => {
            handle_claim_or_reclaim_held_payment(chain, req, ledger, unsettled_fee_bits, &ctx)
        }

        req @ NodeRpcRequest::CreateDrop { .. } => {
            handle_create_drop(chain, req, ledger, unsettled_fee_bits, &ctx)
        }

        req @ NodeRpcRequest::ClaimDrop { .. } => {
            handle_claim_drop(chain, req, ledger, unsettled_fee_bits, &ctx)
        }

        req @ NodeRpcRequest::ReclaimDrop { .. } => {
            handle_reclaim_drop(chain, req, ledger, unsettled_fee_bits, &ctx)
        }

        req @ NodeRpcRequest::BurnWithReceipt { .. } => crate::contracts::write_outcome(
            ledger,
            unsettled_fee_bits,
            xcr_ops::burns::burn_with_receipt(chain, req, ledger, &ops_ctx),
        ),

        // ====================================================================
        // 5. Restricted keys that can never withdraw (`PollOnly` / `TradeOnly`)
        // ====================================================================
        req @ NodeRpcRequest::BindOrUseRestrictedKey { .. } => {
            handle_bind_or_use_restricted_key(chain, req, ledger, unsettled_fee_bits, &ctx)
        }

        req @ NodeRpcRequest::BindTradeKey { .. } => {
            handle_bind_trade_key(chain, req, ledger, unsettled_fee_bits, &ctx)
        }

        NodeRpcRequest::GetRestrictedKey { owner, delegate } => Ok((
            restricted_key_info(ledger, owner, delegate, ctx.now_unix),
            false,
        )),

        _ => {
            Ok(
                crate::pq_pool::execute_pq_pool_rpc(chain, req, ledger, unsettled_fee_bits, rules)?
                    .unwrap_or((
                        NodeRpcResponse::Error("unsupported contract RPC".to_owned()),
                        false,
                    )),
            )
        }
    }
}

mod best_price_swap;
mod drops;
mod free_transfers;
mod held_payments;
mod liquidity_pools;
mod orderbook_quotes;
mod prices;
mod restricted_keys;

use best_price_swap::*;
use drops::*;
use free_transfers::*;
pub use held_payments::*;
use liquidity_pools::*;
use orderbook_quotes::*;
use prices::*;
use restricted_keys::*;

fn already_ok(ledger: &PersistentLedger, id: Hash32, amt: Amount, msg: &str) -> NodeRpcResponse {
    NodeRpcResponse::ContractReceipt {
        accepted: true,
        contract_id: id,
        amount: amt,
        new_state_root: ledger.state_merkle_root(),
        message: msg.to_owned(),
    }
}

fn reject(ledger: &PersistentLedger, id: Hash32, msg: &str) -> NodeRpcResponse {
    NodeRpcResponse::ContractReceipt {
        accepted: false,
        contract_id: id,
        amount: Amount::ZERO,
        new_state_root: ledger.state_merkle_root(),
        message: format!("rejected: {msg}"),
    }
}

#[cfg(test)]
mod tests;
