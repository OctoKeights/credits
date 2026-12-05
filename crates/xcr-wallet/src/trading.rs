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

//! The order book, converting payments and fees paid in tokens.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_net::{NodeRpcRequest, NodeRpcResponse, OrderWireRecord};
use xcr_sdk::{LimitOrder, sign_converting_payment, sign_order_cancel, sign_token_fee_transfer};
use xcr_types::{Amount, Hash32, MIN_BASE_FEE_BITS};

use crate::helpers::decode_hex32_cli;
use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::cli_resolve_pocket_address;
use crate::wallet_file::load_wallet_seed;

#[allow(clippy::too_many_arguments)]
pub fn cli_place_order(
    wallet_path: &WalletFile,
    asset_hex: &str,
    is_sell_asset: bool,
    asset_units: u64,
    price_bits_per_unit: u64,
    immediate_or_cancel: bool,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_place_order_with_seed(
        &seed,
        asset_hex,
        is_sell_asset,
        asset_units,
        price_bits_per_unit,
        immediate_or_cancel,
        salt,
        node_addr,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn cli_place_order_with_seed(
    seed: &[u8; 32],
    asset_hex: &str,
    is_sell_asset: bool,
    asset_units: u64,
    price_bits_per_unit: u64,
    immediate_or_cancel: bool,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let asset_id = Hash32::from_bytes(decode_hex32_cli(asset_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "asset-id must be 64 hex chars")
    })?);
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let ord = LimitOrder::sign_new(
        &crate::cli_chain(),
        seed,
        asset_id,
        is_sell_asset,
        asset_units,
        price_bits_per_unit,
        immediate_or_cancel,
        fee,
        salt,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::PlaceOrder {
            order_id: ord.order_id,
            maker: ord.maker,
            maker_pubkey: ord.maker_pubkey,
            asset_id: ord.asset_id,
            is_sell_asset: ord.is_sell_asset,
            asset_units: ord.asset_units,
            price_bits_per_unit: ord.price_bits_per_unit,
            immediate_or_cancel: ord.immediate_or_cancel,
            fee: ord.fee,
            salt: ord.salt,
            sig65: ord.sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_cancel_order(
    wallet_path: &WalletFile,
    order_hex: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_cancel_order_with_seed(&seed, order_hex, node_addr)
}

pub fn cli_cancel_order_with_seed(
    seed: &[u8; 32],
    order_hex: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let order_id = Hash32::from_bytes(decode_hex32_cli(order_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "order-id must be 64 hex chars")
    })?);
    let (maker, maker_pubkey, sig65) = sign_order_cancel(&crate::cli_chain(), seed, &order_id);
    rpc_call(
        node_addr,
        &NodeRpcRequest::CancelOrder {
            order_id,
            maker,
            maker_pubkey,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_order_book(
    asset_hex_opt: Option<&str>,
    node_addr: SocketAddr,
) -> io::Result<Vec<OrderWireRecord>> {
    let asset_id = match asset_hex_opt.filter(|s| !s.trim().is_empty()) {
        Some(h) => Some(Hash32::from_bytes(decode_hex32_cli(h).ok_or_else(
            || io::Error::new(io::ErrorKind::InvalidInput, "asset-id must be 64 hex chars"),
        )?)),
        None => None,
    };
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetOrderBook { asset_id },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::OrderBookSnapshot { orders } => Ok(orders),
        other => Err(io::Error::other(format!(
            "unexpected order book reply: {other:?}"
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn cli_converting_payment(
    wallet_path: &WalletFile,
    recipient_str: &str,
    in_asset_hex: &str,
    max_in_units: u64,
    out_asset_hex_opt: Option<&str>,
    min_out_amount_or_units: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let in_asset_id = Hash32::from_bytes(decode_hex32_cli(in_asset_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "asset-id must be 64 hex chars")
    })?);
    let out_asset_id = match out_asset_hex_opt.filter(|s| !s.trim().is_empty()) {
        Some(h) => Some(Hash32::from_bytes(decode_hex32_cli(h).ok_or_else(
            || {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "out-asset must be 64 hex chars",
                )
            },
        )?)),
        None => None,
    };
    cli_converting_payment_with_seed(
        &seed,
        recipient_str,
        in_asset_id,
        max_in_units,
        out_asset_id,
        min_out_amount_or_units,
        salt,
        node_addr,
    )
}

/// Pays `recipient_str` (`@handle` or `address:…`) with up to `max_in_units` of `in_asset_id`,
/// converted through the order book so they get exactly `min_out_amount_or_units` XCR bits
/// (`out_asset_id` = `None`) or at least that many units of `out_asset_id`. The apps quote
/// both figures with `xcr_sdk::quote_converting_payment` before calling this.
#[allow(clippy::too_many_arguments)]
pub fn cli_converting_payment_with_seed(
    seed: &[u8; 32],
    recipient_str: &str,
    in_asset_id: Hash32,
    max_in_units: u64,
    out_asset_id: Option<Hash32>,
    min_out_amount_or_units: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    if out_asset_id == Some(in_asset_id) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "paying and receiving in the same token is a plain send, not a conversion",
        ));
    }
    let recipient = cli_resolve_pocket_address(recipient_str, node_addr)?;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (payer, payer_pubkey, tx_id, sig65) = sign_converting_payment(
        &crate::cli_chain(),
        seed,
        &recipient,
        &in_asset_id,
        max_in_units,
        out_asset_id.as_ref(),
        min_out_amount_or_units,
        fee,
        salt,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::ConvertingPayment {
            tx_id,
            payer,
            payer_pubkey,
            recipient,
            in_asset_id,
            max_in_units,
            out_asset_id,
            min_out_amount_or_units,
            fee,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_token_fee_transfer(
    wallet_path: &WalletFile,
    asset_hex: &str,
    recipient_str: &str,
    units: u64,
    fee_token_units: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_token_fee_transfer_with_seed(
        &seed,
        asset_hex,
        recipient_str,
        units,
        fee_token_units,
        salt,
        node_addr,
    )
}

pub fn cli_token_fee_transfer_with_seed(
    seed: &[u8; 32],
    asset_hex: &str,
    recipient_str: &str,
    units: u64,
    fee_token_units: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let asset_id = Hash32::from_bytes(decode_hex32_cli(asset_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "asset-id must be 64 hex chars")
    })?);
    let recipient = cli_resolve_pocket_address(recipient_str, node_addr)?;
    let (sender, sender_pubkey, xfer_id, sig65) = sign_token_fee_transfer(
        &crate::cli_chain(),
        seed,
        &asset_id,
        &recipient,
        units,
        fee_token_units,
        salt,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::TokenFeeTransfer {
            xfer_id,
            asset_id,
            sender,
            sender_pubkey,
            recipient,
            units,
            fee_token_units,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}
