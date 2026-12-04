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

//! On-chain @name.xcr handles: registering, transferring, releasing and resolving.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::{format_xcr_handle, sign_handle_register, sign_handle_release, sign_handle_transfer};
use xcr_types::{Amount, MIN_BASE_FEE_BITS};

use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::cli_resolve_pocket_address;
use crate::wallet_file::load_wallet_seed;

pub fn cli_register_handle(
    wallet_path: &WalletFile,
    raw_handle: &str,
    node_addr: SocketAddr,
) -> io::Result<(String, NodeRpcResponse)> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_register_handle_with_seed(&seed, raw_handle, node_addr)
}

pub fn cli_register_handle_with_seed(
    seed: &[u8; 32],
    raw_handle: &str,
    node_addr: SocketAddr,
) -> io::Result<(String, NodeRpcResponse)> {
    let stealth_uri = xcr_sdk::stealth_keypair(seed).meta_address().to_uri();
    let (norm, owner, pk, fee, tx_id, sig65) =
        sign_handle_register(&crate::cli_chain(), seed, raw_handle, &stealth_uri)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::RegisterOrTransferHandle {
            is_transfer: false,
            tx_id,
            normalized_name: norm.clone(),
            actor: owner,
            actor_pubkey: pk,
            target_owner: owner,
            stealth_uri,
            fee,
            salt: [0u8; 16],
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    Ok((format_xcr_handle(&norm), resp))
}

pub fn cli_transfer_handle(
    wallet_path: &WalletFile,
    raw_handle: &str,
    new_owner_str: &str,
    new_stealth_uri: &str,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let new_owner = cli_resolve_pocket_address(new_owner_str, node_addr)?;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (norm, actor, pk, tx_id, sig65) = sign_handle_transfer(
        &crate::cli_chain(),
        &seed,
        raw_handle,
        &new_owner,
        new_stealth_uri,
        fee,
        salt,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::RegisterOrTransferHandle {
            is_transfer: true,
            tx_id,
            normalized_name: norm,
            actor,
            actor_pubkey: pk,
            target_owner: new_owner,
            stealth_uri: new_stealth_uri.to_owned(),
            fee,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Gives `raw_handle` back to the open namespace, paying the base fee. Only its owner can.
pub fn cli_release_handle(
    wallet_path: &WalletFile,
    raw_handle: &str,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (normalized_name, owner, owner_pubkey, tx_id, sig65) =
        sign_handle_release(&crate::cli_chain(), &seed, raw_handle, fee, salt)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::ReleaseHandle {
            tx_id,
            normalized_name,
            owner,
            owner_pubkey,
            fee,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_resolve_onchain_handle(
    raw_handle: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    rpc_call(
        node_addr,
        &NodeRpcRequest::ResolveHandle {
            name: raw_handle.to_owned(),
        },
        DEFAULT_RPC_TIMEOUT,
    )
}
