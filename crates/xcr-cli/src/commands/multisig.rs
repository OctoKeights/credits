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

//! Multisig account commands.

use xcr_cli::{cli_multisig_combine, cli_multisig_create, cli_multisig_review_and_sign};

use crate::{CliOpts, fail};

/// `xcr-cli multisig-create`.
pub(crate) fn cmd_multisig_create(opts: &CliOpts) {
    let CliOpts {
        threshold,
        multisig_members_csv,
        ..
    } = opts.clone();
    match cli_multisig_create(threshold, &multisig_members_csv) {
        Ok((policy_uri, hex66, address)) => {
            println!("Multisig policy (share with every member): {policy_uri}");
            println!("Watch-only account key                    : {hex66}");
            println!("Account address                           : {address}");
            println!(
                "Each spend carries {threshold} separate hybrid signatures; the policy becomes public on first spend."
            );
        }
        Err(e) => fail(&format!("multisig-create failed: {e}")),
    };
}

/// `xcr-cli multisig-sign`.
pub(crate) fn cmd_multisig_sign(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        unsigned_uri,
        multisig_policy_uri,
        ..
    } = opts.clone();
    match cli_multisig_review_and_sign(&wallet_path, &multisig_policy_uri, &unsigned_uri) {
        Ok((review, share)) => {
            for line in review.lines() {
                println!("{line}");
            }
            println!("Member signature (send to the combiner): {share}");
        }
        Err(e) => fail(&format!("multisig-sign failed: {e}")),
    };
}

/// `xcr-cli multisig-combine`.
pub(crate) fn cmd_multisig_combine(opts: &CliOpts) {
    let CliOpts {
        unsigned_uri,
        multisig_policy_uri,
        multisig_signatures_csv,
        ..
    } = opts.clone();
    match cli_multisig_combine(
        &multisig_policy_uri,
        &multisig_signatures_csv,
        &unsigned_uri,
    ) {
        Ok(signed_uri) => println!("Signed cold reply: {signed_uri}"),
        Err(e) => fail(&format!("multisig-combine failed: {e}")),
    };
}
