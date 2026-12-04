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

//! Polls and the deposit filter.

use std::net::SocketAddr;

use xcr_cli::{
    cli_create_poll, cli_list_polls, cli_poll_delegate, cli_poll_vote, cli_set_deposit_filter,
};
use xcr_crypto::domain_hash;
use xcr_net::NodeRpcResponse;
use xcr_types::Amount;

use crate::{CliOpts, fail};

/// `xcr-cli poll-create`.
pub(crate) fn cmd_poll_create(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        sub_label,
        timelock_secs,
        param_key,
        param_value,
        now_unix,
        ..
    } = opts.clone();
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.POLL_CREATE.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        let dl = now_unix.saturating_add(timelock_secs);
        match cli_create_poll(
            &wallet_path,
            &sub_label,
            &param_key,
            param_value,
            dl,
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
                println!("Proposal Open  : {accepted} ({message})");
                println!("Proposal ID    : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("poll-create failed: {e}")),
        }
    }
}

/// `xcr-cli poll-delegate`.
pub(crate) fn cmd_poll_delegate(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        recipient,
        ..
    } = opts.clone();
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.POLL_DELEGATE.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_poll_delegate(&wallet_path, &recipient, salt, node_addr) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("delegate Delegated : {accepted} ({message})");
                println!("Tx ID          : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("poll-delegate failed: {e}")),
        }
    }
}

/// `xcr-cli poll-vote`.
pub(crate) fn cmd_poll_vote(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        contract_id_hex,
        vote_choice,
        ..
    } = opts.clone();
    {
        match cli_poll_vote(&wallet_path, &contract_id_hex, &vote_choice, node_addr) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("Vote Recorded  : {accepted} ({message})");
                println!("Proposal ID    : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("poll-vote failed: {e}")),
        }
    }
}

/// `xcr-cli poll-list`.
pub(crate) fn cmd_poll_list(opts: &CliOpts) {
    let CliOpts { node_addr, .. } = opts.clone();
    match cli_list_polls(node_addr) {
        Ok((delegates, props)) => {
            println!(
                "Polls, advisory only ({delegates} active delegate(s), {} poll(s)):",
                props.len()
            );
            for (pid, title, pkey, pval, yes_b, no_b, abs_b, _dl) in props {
                println!(
                    "  `{title}` [{pkey}={pval}] | YES={} | NO={} | ABSTAIN={} | id={pid}",
                    Amount::from_bits(yes_b).format_symbolic(),
                    Amount::from_bits(no_b).format_symbolic(),
                    Amount::from_bits(abs_b).format_symbolic()
                );
            }
        }
        Err(e) => fail(&format!("poll-list failed: {e}")),
    };
}

/// `xcr-cli deposit-filter`.
pub(crate) fn cmd_deposit_filter(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        strict_shield,
        allowlist_csv,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.SHIELD.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_set_deposit_filter(
            &wallet_path,
            resolved_amount(),
            strict_shield,
            &allowlist_csv,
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
                println!("Deposit filter : {accepted} ({message})");
                println!("Tx ID          : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("deposit-filter failed: {e}")),
        }
    }
}

/// `xcr-cli deposit-filter-show [--to <@handle or address>]`: your deposit filter, or someone
/// else's.
pub(crate) fn cmd_deposit_filter_show(opts: &CliOpts) {
    let owner = if opts.recipient.trim().is_empty() {
        let seed = xcr_cli::load_wallet_seed(&opts.wallet_path)
            .unwrap_or_else(|e| fail(&format!("deposit-filter-show failed: {e}")));
        xcr_sdk::pocket_keypair(&seed).address()
    } else {
        xcr_cli::cli_resolve_pocket_address(&opts.recipient, opts.node_addr)
            .unwrap_or_else(|e| fail(&format!("deposit-filter-show failed: {e}")))
    };
    match xcr_cli::deposit_filter::get_deposit_filter(owner, opts.node_addr) {
        Ok(f) => {
            println!("Deposit filter : {}", f.summary());
            if f.active && !f.only_approved {
                println!("Minimum        : {}", f.min_deposit.format_display());
            }
            for a in &f.allowlist {
                println!("Approved       : {}", xcr_types::hex_encode(a.as_bytes()));
            }
        }
        Err(e) => fail(&format!("deposit-filter-show failed: {e}")),
    }
}

/// `xcr-cli deposit-filter-clear`: turns your deposit filter off.
pub(crate) fn cmd_deposit_filter_clear(opts: &CliOpts) {
    let seed = xcr_cli::load_wallet_seed(&opts.wallet_path)
        .unwrap_or_else(|e| fail(&format!("deposit-filter-clear failed: {e}")));
    let salt = xcr_sdk::random_salt16("XCR.CLI.DEPOSIT_FILTER_CLEAR.V1");
    match xcr_cli::deposit_filter::clear_deposit_filter_with_seed(&seed, salt, opts.node_addr) {
        Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
            println!("Deposit filter : off. You accept payments of any size from anyone.")
        }
        Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
            fail(&format!("deposit-filter-clear refused: {message}"))
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("deposit-filter-clear failed: {e}")),
    }
}

/// After a refused payment, says plainly if the recipient's deposit filter refused it.
pub(crate) fn explain_deposit_filter_refusal(
    accepted: bool,
    message: &str,
    recipient: &str,
    node_addr: SocketAddr,
) {
    if accepted {
        return;
    }
    let filter = xcr_cli::cli_resolve_pocket_address(recipient, node_addr)
        .ok()
        .and_then(|a| xcr_cli::deposit_filter::get_deposit_filter(a, node_addr).ok());
    if let Some(why) = xcr_cli::deposit_filter::explain_refusal(message, recipient, filter.as_ref())
    {
        println!("{why}");
    }
}
