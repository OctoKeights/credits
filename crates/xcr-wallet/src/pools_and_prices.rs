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

//! Liquidity pools, best-price swaps, reference prices, local-currency payments and free
//! daily transfers.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_net::{LiquidityPoolWireRecord, NodeRpcRequest, NodeRpcResponse, PriceFeedWireRecord};
use xcr_sdk::{
    FREE_TRANSFERS_PER_DAY, sign_best_price_swap, sign_free_transfer, sign_local_currency_payment,
    sign_pool_liquidity, sign_price_report,
};
use xcr_types::{Amount, Hash32, MIN_BASE_FEE_BITS};

use crate::helpers::decode_hex32_cli;
use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::cli_resolve_pocket_address;
use crate::wallet_file::load_wallet_seed;

/// Adds or removes liquidity in a constant-product (`x * y = k`) liquidity pool.
pub fn cli_pool_liquidity(
    wallet_path: &WalletFile,
    is_remove: bool,
    asset_id_hex: &str,
    xcr_amount: Amount,
    units_or_lp_shares: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_pool_liquidity_with_seed(
        &seed,
        is_remove,
        asset_id_hex,
        xcr_amount,
        units_or_lp_shares,
        salt,
        node_addr,
    )
}

pub fn cli_pool_liquidity_with_seed(
    seed: &[u8; 32],
    is_remove: bool,
    asset_id_hex: &str,
    xcr_amount: Amount,
    units_or_lp_shares: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let asset_id = Hash32::from_bytes(decode_hex32_cli(asset_id_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "asset-id must be 64 hex chars")
    })?);
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (provider, provider_pubkey, tx_id, sig65) = sign_pool_liquidity(
        &crate::cli_chain(),
        seed,
        is_remove,
        &asset_id,
        xcr_amount,
        units_or_lp_shares,
        fee,
        salt,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::PoolLiquidity {
            is_remove,
            tx_id,
            provider,
            provider_pubkey,
            asset_id,
            xcr_amount,
            asset_units_or_lp_shares: units_or_lp_shares,
            fee,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Executes a best-price swap, comparing the liquidity pool (`x*y=k`) with the order book.
pub fn cli_best_price_swap(
    wallet_path: &WalletFile,
    asset_id_hex: &str,
    is_buy_asset: bool,
    amount_in_bits_or_units: u64,
    min_out_units_or_bits: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_best_price_swap_with_seed(
        &seed,
        asset_id_hex,
        is_buy_asset,
        amount_in_bits_or_units,
        min_out_units_or_bits,
        salt,
        node_addr,
    )
}

pub fn cli_best_price_swap_with_seed(
    seed: &[u8; 32],
    asset_id_hex: &str,
    is_buy_asset: bool,
    amount_in_bits_or_units: u64,
    min_out_units_or_bits: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let asset_id = Hash32::from_bytes(decode_hex32_cli(asset_id_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "asset-id must be 64 hex chars")
    })?);
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (trader, trader_pubkey, tx_id, sig65) = sign_best_price_swap(
        &crate::cli_chain(),
        seed,
        &asset_id,
        is_buy_asset,
        amount_in_bits_or_units,
        min_out_units_or_bits,
        fee,
        salt,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::BestPriceSwap {
            tx_id,
            trader,
            trader_pubkey,
            asset_id,
            is_buy_asset,
            amount_in_bits_or_units,
            min_out_units_or_bits,
            fee,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Queries liquidity pools and reference prices (trimmed median of reports).
pub fn cli_get_pools_and_prices(
    node_addr: SocketAddr,
) -> io::Result<(Vec<LiquidityPoolWireRecord>, Vec<PriceFeedWireRecord>)> {
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetPoolsAndPrices,
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::PoolsAndPricesSnapshot { pools, feeds } => Ok((pools, feeds)),
        other => Err(io::Error::other(format!("unexpected reply: {other:?}"))),
    }
}

/// Publishes a signed price report (`price_micros`) for a reference price.
pub fn cli_submit_price_report(
    wallet_path: &WalletFile,
    feed_id: &str,
    price_micros: u64,
    timestamp_unix: u64,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let (reporter, reporter_pubkey, tx_id, sig65) = sign_price_report(
        &crate::cli_chain(),
        &seed,
        feed_id,
        price_micros,
        timestamp_unix,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::SubmitPriceReport {
            tx_id,
            reporter,
            reporter_pubkey,
            feed_id: feed_id.to_owned(),
            price_micros,
            timestamp_unix,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Pays a fiat-denominated invoice (`fiat_cents`, e.g. `1500` = `\$15.00`) in `XCR` at the live
/// reference price (trimmed median), bounded by `max_xcr_spend`.
pub fn cli_local_currency_pay(
    wallet_path: &WalletFile,
    recipient_str: &str,
    feed_id: &str,
    fiat_cents: u64,
    max_xcr_spend: Amount,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let recipient = cli_resolve_pocket_address(recipient_str, node_addr)?;
    // The most this payment can cost is what the shield judges.
    crate::co_pilot::gate(
        &seed,
        &crate::co_pilot::ShieldTo::both(recipient_str, recipient),
        max_xcr_spend,
    )?;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (payer, payer_pubkey, tx_id, sig65) = sign_local_currency_payment(
        &crate::cli_chain(),
        &seed,
        &recipient,
        feed_id,
        fiat_cents,
        max_xcr_spend,
        fee,
        salt,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::LocalCurrencyPayment {
            tx_id,
            payer,
            payer_pubkey,
            recipient,
            feed_id: feed_id.to_owned(),
            fiat_cents,
            max_xcr_spend,
            fee,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Sends one of the Pocket's free daily transfers (`∀ 0.000000 XCR` fee).
pub fn cli_free_transfer(
    wallet_path: &WalletFile,
    recipient_str: &str,
    amount: Amount,
    now_unix: u64,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_free_transfer_with_seed(&seed, recipient_str, amount, now_unix, node_addr)
}

pub fn cli_free_transfer_with_seed(
    seed: &[u8; 32],
    recipient_str: &str,
    amount: Amount,
    now_unix: u64,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let recipient = cli_resolve_pocket_address(recipient_str, node_addr)?;
    let shield_to = crate::co_pilot::ShieldTo::both(recipient_str, recipient);
    crate::co_pilot::gate(seed, &shield_to, amount)?;
    let utc_day = now_unix / 86_400;
    let mut last_resp = None;
    for slot_index in 0..FREE_TRANSFERS_PER_DAY {
        let (sender, sender_pubkey, tx_id, sig65) = sign_free_transfer(
            &crate::cli_chain(),
            seed,
            &recipient,
            utc_day,
            slot_index,
            amount,
        )
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let resp = rpc_call(
            node_addr,
            &NodeRpcRequest::FreeDailyTransfer {
                tx_id,
                sender,
                sender_pubkey,
                recipient,
                utc_day,
                slot_index,
                amount,
                sig65,
            },
            DEFAULT_RPC_TIMEOUT,
        )?;
        match &resp {
            NodeRpcResponse::ContractReceipt { accepted: true, .. } => {
                crate::co_pilot::remember_paid(seed, &shield_to);
                return Ok(resp);
            }
            // The recipient's own filter refused it; another slot won't change that, and
            // trying one would report "all free transfers used" instead of the real reason.
            NodeRpcResponse::ContractReceipt { message, .. }
                if message.contains(xcr_types::DEPOSIT_FILTER_REFUSAL) =>
            {
                return Ok(resp);
            }
            _ => {}
        }
        last_resp = Some(resp);
    }
    Ok(last_resp.unwrap())
}
