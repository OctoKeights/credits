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

//! Order book, converting payments and fees paid in tokens.

use xcr_cli::{
    cli_cancel_order, cli_converting_payment, cli_order_book, cli_place_order,
    cli_token_fee_transfer,
};
use xcr_crypto::domain_hash;
use xcr_net::NodeRpcResponse;
use xcr_types::Amount;

use crate::{CliOpts, fail};

/// `xcr-cli order-place`.
pub(crate) fn cmd_order_place(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        contract_id_hex,
        asset_supply,
        dex_sell,
        dex_ioc,
        price_bits,
        ..
    } = opts.clone();
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.ORDER.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_place_order(
            &wallet_path,
            &contract_id_hex,
            dex_sell,
            asset_supply,
            price_bits,
            dex_ioc,
            salt,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("Order placed   : {accepted} ({message})");
                println!("Order ID       : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("order-place failed: {e}")),
        }
    }
}

/// `xcr-cli order-cancel`.
pub(crate) fn cmd_order_cancel(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        contract_id_hex,
        ..
    } = opts.clone();
    match cli_cancel_order(&wallet_path, &contract_id_hex, node_addr) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            new_state_root,
            message,
            ..
        }) => {
            println!("Order cancelled: {accepted} ({message})");
            println!("Order ID       : {contract_id}");
            println!("WAL State Root : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("order-cancel failed: {e}")),
    };
}

/// `xcr-cli order-book`.
pub(crate) fn cmd_order_book(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        contract_id_hex,
        ..
    } = opts.clone();
    match cli_order_book(
        (!contract_id_hex.is_empty()).then_some(contract_id_hex.as_str()),
        node_addr,
    ) {
        Ok(orders) => {
            println!("Native Limit Orderbook ({} open orders):", orders.len());
            for (oid, maker, aid, is_sell, rem, pbits, esc) in orders {
                let side = if is_sell { "ASK" } else { "BID" };
                println!(
                    "  [{side}] rem={rem:<6} @ {pbits} bits/unit | esc={} | maker={} | asset={} | order={oid}",
                    esc.format_symbolic(),
                    maker.short_hex(),
                    &aid.to_hex()[..12]
                );
            }
        }
        Err(e) => fail(&format!("order-book failed: {e}")),
    };
}

/// `xcr-cli pay-converting`.
pub(crate) fn cmd_pay_converting(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        recipient,
        contract_id_hex,
        asset_supply,
        out_asset_hex,
        min_out_units,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.BRIDGE_PAY.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        let min_target = if out_asset_hex.is_empty() {
            resolved_amount().bits()
        } else {
            min_out_units
        };
        match cli_converting_payment(
            &wallet_path,
            &recipient,
            &contract_id_hex,
            asset_supply,
            (!out_asset_hex.is_empty()).then_some(out_asset_hex.as_str()),
            min_target,
            salt,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("Bridged Pay    : {accepted} ({message})");
                println!("Tx ID          : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("pay-converting failed: {e}")),
        }
    }
}

/// `xcr-cli token-send-fee-in-token`.
pub(crate) fn cmd_token_send_fee_in_token(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        recipient,
        contract_id_hex,
        asset_supply,
        fee_token_units,
        ..
    } = opts.clone();
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.FEE_IN_TOKEN.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_token_fee_transfer(
            &wallet_path,
            &contract_id_hex,
            &recipient,
            asset_supply,
            fee_token_units,
            salt,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("Token sent (fee in token): {accepted} ({message})");
                println!("Transfer ID    : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("token-send-fee-in-token failed: {e}")),
        }
    }
}
