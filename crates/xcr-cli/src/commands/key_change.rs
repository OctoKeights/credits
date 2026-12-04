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

//! Changing an account's key (`docs/KEY_ROTATION_PLAN.md`). Nodes refuse these requests until a
//! signalled upgrade switches key rotation on, and say so; until then, `move-wallet` is how to
//! retire an exposed key.

use xcr_cli::key_change::{cli_change_account_key, cli_key_record, cli_register_escape_key};
use xcr_net::NodeRpcResponse;

use crate::{CliOpts, fail};

fn print_receipt(what: &str, resp: NodeRpcResponse) {
    match resp {
        NodeRpcResponse::ContractReceipt {
            accepted: true,
            contract_id,
            new_state_root,
            message,
            ..
        } => {
            println!("{what} : {message}");
            println!("Tx ID          : {contract_id}");
            println!("WAL State Root : {new_state_root}");
        }
        NodeRpcResponse::ContractReceipt { message, .. } => {
            fail(&format!("{what} refused: {message}"))
        }
        other => fail(&format!("unexpected reply: {other:?}")),
    }
}

/// `xcr-cli key-change --wallet <current> --new-wallet <new> [--address <account>]`: hands the
/// account to the new wallet's key. `--address` names the account when the current wallet's key
/// is not the one it was made with.
pub(crate) fn cmd_key_change(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        passphrases,
        new_wallet_path,
        address_arg,
        ..
    } = opts.clone();
    let Some(new_path) = new_wallet_path else {
        fail("pass `--new-wallet <file>` for the wallet whose key takes over");
    };
    if !new_path.exists() {
        fail("the new wallet must exist: make it with `init-wallet --wallet <file>` first");
    }
    let account = if address_arg.trim().is_empty() {
        None
    } else {
        Some(
            xcr_cli::cli_resolve_pocket_address(&address_arg, node_addr)
                .unwrap_or_else(|e| fail(&format!("key-change failed: {e}"))),
        )
    };
    let new_wallet = passphrases.other_wallet(new_path);
    match cli_change_account_key(&wallet_path, &new_wallet, account, node_addr) {
        Ok(resp) => print_receipt("Key change", resp),
        Err(e) => fail(&format!("key-change failed: {e}")),
    }
}

/// `xcr-cli escape-key-register [--escape-only]`: registers the escape key made from this
/// wallet's seed, once. `--escape-only` makes the account accept key changes signed by the
/// escape key only.
pub(crate) fn cmd_escape_key_register(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        escape_only,
        ..
    } = opts.clone();
    match cli_register_escape_key(&wallet_path, escape_only, node_addr) {
        Ok(resp) => print_receipt("Escape key", resp),
        Err(e) => fail(&format!("escape-key-register failed: {e}")),
    }
}

/// `xcr-cli key-record [--address <account>]`: the account's key as the network holds it.
pub(crate) fn cmd_key_record(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        address_arg,
        ..
    } = opts.clone();
    let account = if address_arg.trim().is_empty() {
        let seed = xcr_cli::load_wallet_seed(&wallet_path)
            .unwrap_or_else(|e| fail(&format!("key-record failed: {e}")));
        xcr_sdk::pocket_keypair(&seed).address()
    } else {
        xcr_cli::cli_resolve_pocket_address(&address_arg, node_addr)
            .unwrap_or_else(|e| fail(&format!("key-record failed: {e}")))
    };
    match cli_key_record(&account, node_addr) {
        Ok(None) => println!(
            "Account {}: its key never changed (the key its address was made from).",
            account.short_hex()
        ),
        Ok(Some(record)) => {
            println!("Account     : {}", account.short_hex());
            println!("Key changes : {}", record.generation);
            println!(
                "Current key : {}",
                record.active_pubkey.to_address().short_hex()
            );
            println!(
                "Escape key  : {}",
                match (record.escape_root, record.escape_signed_only) {
                    (None, _) => "none",
                    (Some(_), false) => "registered",
                    (Some(_), true) => "registered; only it may change the key",
                }
            );
        }
        Err(e) => fail(&format!("key-record failed: {e}")),
    }
}
