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

//! Balance, paying, invoices and bearer vouchers.

use std::process;

use xcr_cli::private_default::{AutoShield, PayChoice, PayRoute, cli_auto_shield, cli_pay};
use xcr_cli::{
    cli_claim_bearer_voucher, cli_create_bearer_voucher, cli_create_invoice_qr, cli_get_balance,
};
use xcr_crypto::domain_hash;
use xcr_net::NodeRpcResponse;
use xcr_types::Amount;

use crate::{CliOpts, fail};

/// `xcr-cli balance`.
pub(crate) fn cmd_balance(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        ..
    } = opts.clone();
    // Each balance check tops the private balance up to its target while the pool takes
    // deposits (`docs/ZK_COMPLIANCE.md` §2).
    match cli_auto_shield(&wallet_path, Amount::from_bits(500), node_addr) {
        Ok(done) => {
            if let Some(line) = done.line() {
                println!("{line}");
            }
        }
        Err(e) => println!("Auto-shield skipped: {e}"),
    }
    match cli_get_balance(&wallet_path, node_addr) {
        Ok((
            addr,
            NodeRpcResponse::PocketInfo {
                found,
                balance,
                nonce,
                daily_limit,
            },
        )) => {
            println!("Pocket Address : {addr} (registered={found})");
            println!("Balance        : {}", balance.format_symbolic());
            println!("Daily Tap Cap  : {}", daily_limit.format_symbolic());
            println!("Current Nonce  : {nonce}");
        }
        Ok((_, other)) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("balance query failed: {e}")),
    };
}

/// `xcr-cli pay`.
pub(crate) fn cmd_pay(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        recipient,
        memo,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let amount = resolved_amount();
        // With the new-recipient shield on, a payment it wants cancellable leaves as one.
        if crate::copilot_cmds::rerouted_by_shield(opts, &recipient, amount) {
            return;
        }
        let fee = Amount::from_bits(500);
        // Private by default where the pool takes deposits; public only by `--public`, or, with
        // a line saying why, while it does not (`docs/ZK_COMPLIANCE.md` §2).
        let choice = if opts.public_payment {
            PayChoice::Public
        } else {
            PayChoice::Default
        };
        let sent = match cli_pay(
            &wallet_path,
            &recipient,
            amount,
            &memo,
            fee,
            node_addr,
            choice,
        ) {
            Ok(sent) => sent,
            Err(e) => fail(&format!("pay: {e}")),
        };
        if let Some(line) = sent.shield.as_ref().and_then(AutoShield::line) {
            println!("{line}");
        }
        if let PayRoute::Public { why: Some(why) } = sent.route {
            println!("{why}");
        }
        match sent.answer {
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id,
                message,
                ..
            } => {
                println!("Accepted : true ({message})");
                println!("Tx ID    : {contract_id}");
                println!("Final in : {} ms", sent.confirmed_in.as_millis());
                println!("Private  : sender, recipient and amount are hidden");
                println!("The recipient checks it with `xcr-cli pool-status --to {contract_id}`.");
            }
            NodeRpcResponse::ContractReceipt { message, .. } => {
                fail(&format!("private payment refused: {message}"))
            }
            NodeRpcResponse::FastPayReceipt {
                accepted,
                tx_id,
                finality_latency_ms,
                fee_worker,
                fee_burned,
                new_state_root,
                message,
            } => {
                println!("Accepted          : {accepted} ({message})");
                println!("Tx ID             : {tx_id}");
                println!("1-RTT WAN Latency : {finality_latency_ms} ms (672B Bulletproof)");
                println!("Fee Split         : worker={fee_worker} | burned={fee_burned}");
                println!("New WAL State Root: {new_state_root}");
                println!("Public   : the sender and amount are visible");
                if !accepted {
                    process::exit(1);
                }
            }
            other => println!("Unexpected reply: {other:?}"),
        }
    }
}

/// `xcr-cli invoice`.
pub(crate) fn cmd_invoice(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        memo,
        invoice_id,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let amount = resolved_amount();
        match cli_create_invoice_qr(&wallet_path, amount, &invoice_id, &memo, node_addr) {
            Ok((uri, qr)) => {
                println!("Payment Request URI: {uri}");
                println!("Amount             : {}", amount.format_symbolic());
                if !invoice_id.is_empty() {
                    println!("Invoice ID         : {invoice_id}");
                }
                if !memo.is_empty() {
                    println!("Memo               : {memo}");
                }
                println!("\n{qr}");
            }
            Err(e) => fail(&format!("invoice QR generation failed: {e}")),
        }
    }
}

/// `xcr-cli voucher-create`.
pub(crate) fn cmd_voucher_create(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        memo,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let amount = resolved_amount();
        let fee = Amount::from_bits(500);
        let os_ent = xcr_crypto::os_random_32();
        let ent = domain_hash("XCR.CLI.VOUCHER_ENT.V1", &[&os_ent]).0;
        match cli_create_bearer_voucher(&wallet_path, ent, amount, fee, &memo, node_addr) {
            Ok((
                uri,
                qr,
                NodeRpcResponse::FastPayReceipt {
                    accepted: true,
                    tx_id,
                    finality_latency_ms,
                    ..
                },
            )) => {
                println!("Bearer Cash Voucher Locked ({finality_latency_ms} ms):");
                println!("Tx ID       : {tx_id}");
                println!("Amount      : {}", amount.format_symbolic());
                println!("Claim Link  : {uri}\n");
                println!("{qr}");
            }
            Ok((_, _, other)) => fail(&format!("voucher lock rejected: {other:?}")),
            Err(e) => fail(&format!("voucher-create failed: {e}")),
        }
    }
}

/// `xcr-cli voucher-claim`.
pub(crate) fn cmd_voucher_claim(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        voucher_uri,
        ..
    } = opts.clone();
    {
        if voucher_uri.trim().is_empty() {
            fail("pass `--voucher \"xcr://claim#<64-hex>...\"`");
        }
        let os_ent = xcr_crypto::os_random_32();
        let fallback_seed = domain_hash(
            "XCR.CLI.VOUCHER_NEW_WALLET.V1",
            &[&os_ent, wallet_path.to_string_lossy().as_bytes()],
        )
        .0;
        match cli_claim_bearer_voucher(&wallet_path, &voucher_uri, fallback_seed, node_addr) {
            Ok((
                pocket_addr,
                v_memo,
                NodeRpcResponse::StealthClaimReceipt {
                    accepted: true,
                    claimed_amount,
                    new_pocket_balance,
                    ..
                },
            )) => {
                println!("Redeemed Bearer Cash Voucher!");
                println!("Credited Pocket : {pocket_addr}");
                println!("Swept Amount    : +{}", claimed_amount.format_symbolic());
                println!("New Balance     : {}", new_pocket_balance.format_symbolic());
                if let Some(m) = v_memo {
                    println!("Voucher Note    : {m}");
                }
            }
            Ok((_, _, NodeRpcResponse::StealthClaimReceipt { message, .. })) => {
                fail(&format!("voucher claim rejected: {message}"))
            }
            Ok((_, _, other)) => fail(&format!("unexpected reply: {other:?}")),
            Err(e) => fail(&format!("voucher-claim failed: {e}")),
        }
    }
}
