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

//! Local aliases and on-chain @name.xcr handles.

use std::time::Duration;

use xcr_cli::{
    cli_register_handle, cli_release_handle, cli_resolve_onchain_handle, cli_transfer_handle,
};
use xcr_crypto::domain_hash;
use xcr_net::NodeRpcResponse;
use xcr_sdk::{LocalHandleBook, resolve_remote_handle};

use crate::{CliOpts, fail};

/// `xcr-cli alias-set`.
pub(crate) fn cmd_alias_set(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        recipient,
        handle_arg,
        ..
    } = opts.clone();
    {
        if handle_arg.trim().is_empty() || recipient == "merchant-default" {
            fail("pass `--handle @name --to address/private:...`");
        }
        let book_path = xcr_cli::cli_sidecar_path(&wallet_path, "aliases");
        let mut book = LocalHandleBook::load(&book_path);
        if !book.upsert(&handle_arg, &recipient) {
            fail("`--to` must be a valid `address/private:<hex>` Stealth URI");
        }
        if let Err(e) = book.save(&book_path) {
            fail(&format!("failed saving alias book: {e}"));
        }
        println!(
            "Saved local handle {} -> {}",
            handle_arg,
            book_path.display()
        );
    }
}

/// `xcr-cli resolve`.
pub(crate) fn cmd_resolve(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        handle_arg,
        ..
    } = opts.clone();
    {
        if handle_arg.trim().is_empty() {
            fail("pass `--handle user@domain[:port]` or `--handle @local_alias`");
        }
        let book = LocalHandleBook::load(&xcr_cli::cli_sidecar_path(&wallet_path, "aliases"));
        if let Some(meta) = book.resolve(&handle_arg) {
            println!("Resolved Local Alias `{handle_arg}` -> {}", meta.to_uri());
        } else {
            match resolve_remote_handle(&handle_arg, Duration::from_secs(3)) {
                Ok(meta) => {
                    println!("Resolved Remote Handle `{handle_arg}` -> {}", meta.to_uri())
                }
                Err(e) => fail(&format!("resolve failed for `{handle_arg}`: {e}")),
            }
        }
    }
}

/// `xcr-cli handle-register`.
pub(crate) fn cmd_handle_register(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        handle_arg,
        ..
    } = opts.clone();
    match cli_register_handle(&wallet_path, &handle_arg, node_addr) {
        Ok((
            disp,
            NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            },
        )) => {
            println!("Handle Bound   : {accepted} ({message})");
            println!("On-Chain Name  : {disp}");
            println!("Tx ID          : {contract_id}");
            println!("WAL State Root : {new_state_root}");
        }
        Ok((_, other)) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("handle-register failed: {e}")),
    };
}

/// `xcr-cli handle-transfer`.
pub(crate) fn cmd_handle_transfer(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        recipient,
        memo,
        handle_arg,
        ..
    } = opts.clone();
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.HND_XFER.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_transfer_handle(
            &wallet_path,
            &handle_arg,
            &recipient,
            &memo,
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
                println!("Handle Moved   : {accepted} ({message})");
                println!("Tx ID          : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("handle-transfer failed: {e}")),
        }
    }
}

/// `xcr-cli handle-release`.
pub(crate) fn cmd_handle_release(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        handle_arg,
        ..
    } = opts.clone();
    let h = domain_hash("XCR.CLI.HND_RELEASE.V1", &[&xcr_crypto::os_random_32()]).0;
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&h[..16]);
    match cli_release_handle(&wallet_path, &handle_arg, salt, node_addr) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            new_state_root,
            message,
            ..
        }) => {
            println!("Released       : {accepted} ({message})");
            println!("Tx ID          : {contract_id}");
            println!("WAL State Root : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("handle-release failed: {e}")),
    }
}

/// `xcr-cli handle-resolve`.
pub(crate) fn cmd_handle_resolve(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        handle_arg,
        ..
    } = opts.clone();
    match cli_resolve_onchain_handle(&handle_arg, node_addr) {
        Ok(NodeRpcResponse::HandleResolution {
            found,
            normalized_name,
            owner,
            stealth_uri,
            owner_since_epoch,
        }) => {
            println!("Found          : {found}");
            println!("Handle         : @{normalized_name}.xcr");
            println!("Owner Pocket   : {}", owner.short_hex());
            println!("Stealth URI    : {stealth_uri}");
            // Apps warn when this is recent: the handle may have been released or freed and
            // taken by someone else.
            println!("Owner Since    : epoch {owner_since_epoch}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("handle-resolve failed: {e}")),
    };
}
