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

//! `xcr-cli metered-check-*`: a cheque with a ceiling that the payee can cash only up to the
//! latest running total the payer's device has signed.

use xcr_cli::{
    cli_metered_check_cancel, cli_metered_check_cash, cli_metered_check_issue,
    cli_metered_check_reading,
};
use xcr_net::NodeRpcResponse;
use xcr_sdk::metered_checks::MeterReading;

use crate::{CliOpts, fail};

const LIMITS_NOTE: &str = "Nothing is locked: the money stays in your Pocket until the cheque is cashed, so it bounces if your Pocket is empty by then. The payee can cash at most the latest reading you signed, once, before the cheque expires.";

/// `xcr-cli metered-check-issue --to <payee> --amount <ceiling> [--timelock-secs <seconds>]`:
/// writes a metered cheque and makes its meter key, which stays in this wallet.
pub(crate) fn cmd_metered_check_issue(opts: &CliOpts) {
    let Some(ceiling) = opts.amount_override else {
        fail("metered-check-issue needs --amount <the most the payee may ever take, in XCR>");
    };
    let expiry = opts.now_unix.saturating_add(opts.timelock_secs);
    match cli_metered_check_issue(
        &opts.wallet_path,
        &opts.recipient,
        ceiling,
        expiry,
        opts.node_addr,
    ) {
        Ok((id, uri)) => {
            println!("Check ID       : {id}");
            println!("Ceiling        : {}", ceiling.format_symbolic());
            println!("Expires (unix) : {expiry}");
            println!("Metered Check  : {uri}");
            println!("{LIMITS_NOTE}");
            println!(
                "Sign readings as the service runs: xcr-cli metered-check-reading --check {id} --amount <total so far>"
            );
        }
        Err(e) => fail(&format!("metered-check-issue failed: {e}")),
    }
}

/// `xcr-cli metered-check-reading --check <xcrmeter1_…|id> --amount <running total>`: signs
/// the next reading with the cheque's meter key. Needs no network.
pub(crate) fn cmd_metered_check_reading(opts: &CliOpts) {
    let Some(total) = opts.amount_override else {
        fail(
            "metered-check-reading needs --amount <everything owed so far, in XCR>: a reading is a running total, not the step since the last one",
        );
    };
    match cli_metered_check_reading(&opts.wallet_path, &opts.check_uri, total) {
        Ok((reading, before)) => {
            println!("Check ID       : {}", reading.check_id);
            println!("Running Total  : {}", total.format_symbolic());
            if let Some(before) = before {
                println!("Previous Total : {}", before.format_symbolic());
            }
            println!("Meter Reading  : {}", reading.to_uri());
            println!(
                "The payee can now cash up to this total. If you stop signing, this is the most they can take."
            );
        }
        Err(e) => fail(&format!("metered-check-reading failed: {e}")),
    }
}

/// `xcr-cli metered-check-cash --check <xcrmeter1_…> --reading <xcrreading1_…> [--amount <XCR>]`:
/// the payee cashes against the latest reading they hold. Without `--amount` they take the
/// reading's whole total.
pub(crate) fn cmd_metered_check_cash(opts: &CliOpts) {
    if opts.reading_uri.trim().is_empty() {
        fail(
            "metered-check-cash needs --reading <the latest xcrreading1_ reading the payer signed>",
        );
    }
    let reading_total = MeterReading::from_uri(&opts.reading_uri).map(|r| r.cumulative_amount);
    match cli_metered_check_cash(
        &opts.wallet_path,
        &opts.check_uri,
        &opts.reading_uri,
        opts.amount_override,
        opts.node_addr,
    ) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            amount,
            new_state_root,
            message,
        }) => {
            println!("Check Cashed   : {accepted} ({message})");
            println!("Check ID       : {contract_id}");
            println!("Cashed Amount  : {}", amount.format_symbolic());
            if let Some(total) = reading_total {
                println!("Meter Reading  : {}", total.format_symbolic());
            }
            println!("WAL State Root : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("metered-check-cash failed: {e}")),
    }
}

/// `xcr-cli metered-check-cancel --check <xcrmeter1_…|id>`: the drawer cancels a cheque that
/// has not been cashed. It costs nothing.
pub(crate) fn cmd_metered_check_cancel(opts: &CliOpts) {
    match cli_metered_check_cancel(&opts.wallet_path, &opts.check_uri, opts.node_addr) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            new_state_root,
            message,
            ..
        }) => {
            println!("Check Revoked  : {accepted} ({message})");
            println!("Check ID       : {contract_id}");
            println!("WAL State Root : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("metered-check-cancel failed: {e}")),
    }
}
