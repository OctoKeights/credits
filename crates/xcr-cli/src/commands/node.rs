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

//! Commands about a node or the chain: status, light verification, supply, shutdown and the
//! Mainnet genesis unlock.

use std::process;

use xcr_cli::{
    cli_get_telemetry, cli_shutdown_daemon, cli_supply_check, cli_unlock_mainnet_genesis,
    cli_verify_light_balance,
};
use xcr_net::NodeRpcResponse;

use crate::{CliOpts, fail};

/// `xcr-cli status`.
pub(crate) fn cmd_status(opts: &CliOpts) {
    let CliOpts { node_addr, .. } = opts.clone();
    match cli_get_telemetry(node_addr) {
        Ok(NodeRpcResponse::NetworkTelemetry {
            epoch,
            circulating_supply,
            total_burned,
            finalized_tx_count,
            state_root,
            validator_address,
            connected_peers,
            active_miners,
            peers_seen_24h,
        }) => {
            println!("Node              : {node_addr} ({validator_address})");
            println!("Epoch             : {}", epoch.0);
            println!(
                "Circulating Supply: {}",
                circulating_supply.format_symbolic()
            );
            println!("Total Burned (15%): {}", total_burned.format_symbolic());
            println!("Finalized Txs     : {finalized_tx_count}");
            println!("PoNC Miners       : {active_miners}");
            println!(
                "Peers             : {connected_peers} online now, {peers_seen_24h} seen in the last 24 h"
            );
            println!("WAL State Root    : {state_root}");
        }
        Ok(NodeRpcResponse::Status {
            epoch,
            circulating_supply,
            total_burned,
            finalized_tx_count,
            state_root,
            validator_address,
        }) => {
            println!("Node              : {node_addr} ({validator_address})");
            println!("Epoch             : {}", epoch.0);
            println!(
                "Circulating Supply: {}",
                circulating_supply.format_symbolic()
            );
            println!("Total Burned (15%): {}", total_burned.format_symbolic());
            println!("Finalized Txs     : {finalized_tx_count}");
            println!("WAL State Root    : {state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("status RPC failed: {e}")),
    };
}

/// `xcr-cli light-verify`.
pub(crate) fn cmd_light_verify(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        ..
    } = opts.clone();
    match cli_verify_light_balance(&wallet_path, node_addr) {
        Ok((addr, balance, nonce, proof_bytes, auth_root)) => {
            println!("Light-Verified Addr: {addr}");
            println!("Verified Balance   : {}", balance.format_symbolic());
            println!("Verified Nonce     : {nonce}");
            println!("Merkle Proof Size  : {proof_bytes} bytes (<1 KB mobile-ready)");
            println!("Authenticated Root : {auth_root}");
        }
        Err(e) => fail(&format!("light-verify failed: {e}")),
    };
}

/// `xcr-cli shutdown`.
pub(crate) fn cmd_shutdown(opts: &CliOpts) {
    xcr_sdk::set_explicit_admin_cookie_path(opts.admin_cookie_path.clone());
    let CliOpts { node_addr, .. } = opts.clone();
    match cli_shutdown_daemon(node_addr) {
        Ok(NodeRpcResponse::AckShutdown) => {
            println!("Daemon at {node_addr} acknowledged shutdown.")
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("shutdown failed: {e}")),
    };
}

/// `xcr-cli supply-check`.
pub(crate) fn cmd_supply_check(opts: &CliOpts) {
    let CliOpts { node_addr, .. } = opts.clone();
    match cli_supply_check(node_addr) {
        Ok(NodeRpcResponse::SupplyAndContractsSummary {
            pockets_total,
            stealth_utxos_total,
            locked_contracts_total,
            circulating_supply,
            total_burned,
            delta_conserved,
            open_script_vaults,
            group_pledges,
        }) => {
            println!("=== FORMAL CARDANO-STYLE SUPPLY & CONTRACT AUDIT ===");
            println!(
                "Pockets Balance Sum   : {}",
                pockets_total.format_symbolic()
            );
            println!(
                "Stealth UTXOs Sum     : {}",
                stealth_utxos_total.format_symbolic()
            );
            println!(
                "Locked Contracts Sum  : {}",
                locked_contracts_total.format_symbolic()
            );
            println!(
                "Circulating Supply    : {}",
                circulating_supply.format_symbolic()
            );
            println!("Total Burned (15%)    : {}", total_burned.format_symbolic());
            println!("Open Script Vaults    : {open_script_vaults}");
            println!("Active GroupPledges      : {}", group_pledges.len());
            println!("Delta Conservation OK : {delta_conserved}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("supply-check failed: {e}")),
    };
}

/// `xcr-cli unlock-genesis`.
pub(crate) fn cmd_unlock_genesis(opts: &CliOpts) {
    xcr_sdk::set_explicit_admin_cookie_path(opts.admin_cookie_path.clone());
    let CliOpts {
        node_addr,
        memo,
        hashlock_hex,
        ..
    } = opts.clone();
    match cli_unlock_mainnet_genesis(&hashlock_hex, &memo, node_addr) {
        Ok(NodeRpcResponse::GenesisUnlocked {
            unlocked,
            active_epoch,
            epoch0_seed,
            message,
        }) => {
            println!("Genesis Unlocked : {unlocked}");
            println!("Active Epoch     : {}", active_epoch.0);
            println!("Epoch 0 Seed     : {epoch0_seed}");
            println!("Status Message   : {message}");
            if !unlocked {
                process::exit(3);
            }
        }
        Ok(other) => fail(&format!("unexpected reply: {other:?}")),
        Err(e) => fail(&format!("unlock-genesis failed: {e}")),
    };
}

/// `xcr-cli unlock-genesis-headers --headers <hex> | --headers-file <path>`.
pub(crate) fn cmd_unlock_genesis_headers(opts: &CliOpts) {
    use xcr_cli::vault_and_legacy_cli::{
        parse_genesis_header_chain_hex, read_genesis_header_chain_file, unlock_genesis_with_headers,
    };
    xcr_sdk::set_explicit_admin_cookie_path(opts.admin_cookie_path.clone());
    let headers = match (
        &opts.genesis_headers_file,
        opts.genesis_headers_hex.is_empty(),
    ) {
        (Some(path), true) => read_genesis_header_chain_file(path),
        (None, false) => parse_genesis_header_chain_hex(&opts.genesis_headers_hex),
        _ => fail(
            "unlock-genesis-headers needs exactly one of --headers <hex> or --headers-file <path>",
        ),
    };
    let headers = match headers {
        Ok(headers) => headers,
        Err(e) => fail(&format!("unlock-genesis-headers failed: {e}")),
    };
    match unlock_genesis_with_headers(headers, opts.node_addr) {
        Ok(NodeRpcResponse::GenesisUnlocked {
            unlocked,
            active_epoch,
            epoch0_seed,
            message,
        }) => {
            println!("Unlock Genesis With Bitcoin Headers : {unlocked} ({message})");
            println!("Active Epoch                        : {}", active_epoch.0);
            println!("Epoch 0 Seed                        : {epoch0_seed}");
            if !unlocked {
                process::exit(3);
            }
        }
        Ok(other) => fail(&format!("unexpected reply: {other:?}")),
        Err(e) => fail(&format!("unlock-genesis-headers failed: {e}")),
    }
}
