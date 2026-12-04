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

//! Lightning invoices, Bitcoin swap scripts and raw signed lanes.

use xcr_cli::{
    cli_build_btc_p2wsh_swap_address, cli_decode_bolt11, cli_export_signed_raw_lane_hex,
    cli_generate_bolt11_swap_invoice, cli_lock_xcr_to_bolt11,
};
use xcr_crypto::domain_hash;
use xcr_net::NodeRpcResponse;
use xcr_types::Amount;

use crate::{CliOpts, fail};

/// `xcr-cli ln-gen-invoice`.
pub(crate) fn cmd_ln_gen_invoice(opts: &CliOpts) {
    let CliOpts {
        memo,
        timelock_secs,
        asset_supply,
        now_unix,
        ..
    } = opts.clone();
    {
        let os_ent = xcr_crypto::os_random_32();
        let ent = domain_hash("XCR.CLI.LN_GEN.V1", &[&os_ent]).0;
        let desc = if memo.is_empty() {
            "Lightning <-> XCR Atomic Swap"
        } else {
            memo.as_str()
        };
        match cli_generate_bolt11_swap_invoice(
            "lnbc",
            asset_supply,
            desc,
            timelock_secs,
            now_unix,
            ent,
        ) {
            Ok((pre_hex, hl_hex, bolt11)) => {
                println!("Preimage (KEEP): {pre_hex}");
                println!("Payment Hash   : {hl_hex}");
                println!("BOLT-11 Invoice: {bolt11}");
            }
            Err(e) => fail(&format!("ln-gen-invoice failed: {e}")),
        }
    }
}

/// `xcr-cli ln-decode`.
pub(crate) fn cmd_ln_decode(opts: &CliOpts) {
    let CliOpts { invoice_id, .. } = opts.clone();
    match cli_decode_bolt11(&invoice_id) {
        Ok(inv) => {
            println!("Network HRP    : {}", inv.network);
            println!("Amount (msat)  : {:?}", inv.amount_msat);
            println!("Payment Hash   : {}", inv.payment_hash);
            println!("Description    : {}", inv.description);
            println!("Expiry (secs)  : {}", inv.expiry_secs);
        }
        Err(e) => fail(&format!("ln-decode failed: {e}")),
    };
}

/// `xcr-cli ln-swap-lock`.
pub(crate) fn cmd_ln_swap_lock(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        recipient,
        invoice_id,
        timelock_secs,
        now_unix,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.LN_LOCK.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_lock_xcr_to_bolt11(
            &wallet_path,
            &recipient,
            resolved_amount(),
            &invoice_id,
            timelock_secs,
            now_unix,
            salt,
            node_addr,
        ) {
            Ok((
                inv,
                NodeRpcResponse::ContractReceipt {
                    accepted,
                    contract_id,
                    amount,
                    new_state_root,
                    message,
                },
            )) => {
                println!("LN Swap Locked : {accepted} ({message})");
                println!("Escrow ID      : {contract_id}");
                println!("Payment Hash   : {}", inv.payment_hash);
                println!("Locked XCR     : {}", amount.format_symbolic());
                println!("WAL State Root : {new_state_root}");
            }
            Ok((_, other)) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("ln-swap-lock failed: {e}")),
        }
    }
}

/// `xcr-cli btc-htlc-script`.
pub(crate) fn cmd_btc_htlc_script(opts: &CliOpts) {
    let CliOpts {
        use_testnet,
        memo,
        pubkey_hex,
        hashlock_hex,
        timelock_secs,
        now_unix,
        ..
    } = opts.clone();
    {
        let locktime = now_unix.saturating_add(timelock_secs) as u32;
        match cli_build_btc_p2wsh_swap_address(
            !use_testnet,
            &hashlock_hex,
            &pubkey_hex,
            &memo,
            locktime,
        ) {
            Ok((script_hex, btc_addr)) => {
                println!("BTC P2WSH Addr : {btc_addr}");
                println!("Witness Script : {script_hex}");
                println!("CLTV Locktime  : {locktime}");
            }
            Err(e) => fail(&format!("btc-htlc-script failed: {e}")),
        }
    }
}

/// `xcr-cli raw-lane-hex`.
pub(crate) fn cmd_raw_lane_hex(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        recipient,
        lane_id,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        match cli_export_signed_raw_lane_hex(
            &wallet_path,
            &recipient,
            lane_id,
            resolved_amount(),
            node_addr,
        ) {
            Ok((tx_id, raw_hex)) => {
                println!("Signed Tx ID   : {tx_id}");
                println!("Raw Tx Hex     : {raw_hex}");
            }
            Err(e) => fail(&format!("raw-lane-hex failed: {e}")),
        }
    }
}
