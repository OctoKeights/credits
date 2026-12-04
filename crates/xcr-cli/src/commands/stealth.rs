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

//! The private receiving address and scanning for payments to it.

use xcr_cli::{cli_scan_and_claim_stealth_v2, cli_stealth_address};

use crate::{CliOpts, fail};

/// `xcr-cli stealth-address`.
pub(crate) fn cmd_stealth_address(opts: &CliOpts) {
    let CliOpts { wallet_path, .. } = opts.clone();
    match cli_stealth_address(&wallet_path) {
        Ok((pocket_addr, stealth_uri)) => {
            println!("Wallet File    : {}", wallet_path.display());
            println!("Pocket Address : {pocket_addr}");
            println!("Stealth URI    : {stealth_uri}");
        }
        Err(e) => fail(&format!("stealth-address failed: {e}")),
    };
}

/// `xcr-cli scan`.
pub(crate) fn cmd_scan(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        ..
    } = opts.clone();
    let cmd = opts.cmd.as_str();
    {
        let do_claim = cmd == "claim-stealth";
        match cli_scan_and_claim_stealth_v2(&wallet_path, node_addr, do_claim) {
            Ok((scanned, matches)) => {
                println!(
                    "Scanned {scanned} unspent stealth outputs via 1-byte view tag ({} owned by wallet):",
                    matches.len()
                );
                for (ot_addr, amt, claimed, new_bal, dec_memo) in matches {
                    let memo_tag = dec_memo
                        .map(|m| format!(" | Memo: \"{m}\""))
                        .unwrap_or_default();
                    if claimed {
                        println!(
                            "  [CLAIMED] {ot_addr} -> +{} (New Pocket Balance: {}){memo_tag}",
                            amt.format_symbolic(),
                            new_bal.format_symbolic()
                        );
                    } else {
                        println!(
                            "  [UNCLAIMED] {ot_addr} : {}{memo_tag} (run `claim-stealth` to sweep into Pocket)",
                            amt.format_symbolic()
                        );
                    }
                }
            }
            Err(e) => fail(&format!("{cmd} failed: {e}")),
        }
    }
}
