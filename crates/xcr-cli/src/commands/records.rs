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

//! History, tax export, inspection and watching an address.

use std::path::PathBuf;
use std::thread;
use std::time::Duration;

use xcr_cli::{cli_inspect_query, cli_read_activity_history, cli_scan_and_claim_stealth_v2};
use xcr_net::NodeRpcResponse;

use crate::{CliOpts, fail};

/// `xcr-cli tax-export`.
pub(crate) fn cmd_tax_export(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        out_path,
        tax_year,
        ..
    } = opts.clone();
    match xcr_cli::cli_tax_export(&wallet_path, tax_year) {
        Ok((csv, rows)) => {
            let path = out_path.clone().unwrap_or_else(|| {
                PathBuf::from(match tax_year {
                    Some(y) => format!("./credits-tax-{y}.csv"),
                    None => "./credits-tax.csv".to_string(),
                })
            });
            if let Err(e) = std::fs::write(&path, csv) {
                fail(&format!("couldn't write {}: {e}", path.display()));
            }
            println!(
                "Wrote {rows} payment{} to {}. Built on this computer from your encrypted history; nothing was sent anywhere.",
                if rows == 1 { "" } else { "s" },
                path.display()
            );
            println!(
                "Money out is negative. Dates are UTC. Check your local rules for how to report it."
            );
        }
        Err(e) => fail(&format!("tax-export failed: {e}")),
    };
}

/// `xcr-cli history`.
pub(crate) fn cmd_history(opts: &CliOpts) {
    let CliOpts { wallet_path, .. } = opts.clone();
    match cli_read_activity_history(&wallet_path) {
        Ok(entries) => {
            println!(
                "Encrypted Activity History for {} ({} entries):",
                wallet_path.display(),
                entries.len()
            );
            for (idx, e) in entries.iter().enumerate() {
                let note = if e.memo.is_empty() {
                    String::new()
                } else {
                    format!(" | \"{}\"", e.memo)
                };
                println!(
                    "  {:>2}. [{:<11}] {:<18} | ref={}{}",
                    idx + 1,
                    e.kind,
                    e.amount.format_symbolic(),
                    e.reference,
                    note
                );
            }
        }
        Err(e) => fail(&format!("history read failed: {e}")),
    };
}

/// `xcr-cli inspect`.
pub(crate) fn cmd_inspect(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        query_arg,
        ..
    } = opts.clone();
    {
        if query_arg.trim().is_empty() {
            fail("pass `--query <address:... | tx_id_hex>`");
        }
        match cli_inspect_query(node_addr, &query_arg) {
            Ok((
                NodeRpcResponse::InspectResult {
                    kind: 1,
                    target_hex,
                    balance,
                    nonce,
                    daily_limit,
                    daily_spent,
                    current_day,
                    epoch,
                    authenticated_root,
                    inclusion_proof_bytes,
                    ..
                },
                merkle_ok,
            )) => {
                println!("Inspect Type       : Pocket Account ({target_hex})");
                println!("Balance            : {}", balance.format_symbolic());
                println!("Nonce              : {nonce} (Epoch {})", epoch.0);
                println!(
                    "Daily Limit        : {} ({} spent on day {current_day})",
                    daily_limit.format_symbolic(),
                    daily_spent.format_symbolic()
                );
                println!(
                    "Merkle Inclusion   : verified={merkle_ok} ({} bytes, root {authenticated_root})",
                    inclusion_proof_bytes.len()
                );
            }
            Ok((
                NodeRpcResponse::InspectResult {
                    kind: 2,
                    target_hex,
                    epoch,
                    authenticated_root,
                    ..
                },
                _,
            )) => {
                println!("Inspect Type       : 1-RTT Finalized Transaction");
                println!("Tx ID              : {target_hex}");
                println!("Node Epoch         : {}", epoch.0);
                println!("WAL State Root     : {authenticated_root}");
            }
            Ok(_) => fail(&format!("`{query_arg}` not found on {node_addr}")),
            Err(e) => fail(&format!("inspect RPC failed: {e}")),
        }
    }
}

/// `xcr-cli watch`.
pub(crate) fn cmd_watch(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        ..
    } = opts.clone();
    {
        println!(
            "Watching 1-byte stealth view tags on {node_addr} for {} (Ctrl+C to stop)...",
            wallet_path.display()
        );
        loop {
            if let Ok((_, matches)) = cli_scan_and_claim_stealth_v2(&wallet_path, node_addr, true) {
                for (ot_addr, amt, claimed, new_bal, dec_memo) in matches {
                    if claimed {
                        let m = dec_memo
                            .map(|s| format!(" | Memo: \"{s}\""))
                            .unwrap_or_default();
                        println!(
                            "  [AUTO-SWEPT] {ot_addr} -> +{} (Pocket: {}){m}",
                            amt.format_symbolic(),
                            new_bal.format_symbolic()
                        );
                    }
                }
            }
            thread::sleep(Duration::from_millis(2_500));
        }
    }
}
