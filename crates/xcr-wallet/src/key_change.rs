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

//! Changing an account's key from a wallet (`docs/KEY_ROTATION_PLAN.md`): the account keeps its
//! address, balance, handles and plans, and from the seal that runs the change only the new
//! wallet's key acts for it.
//!
//! **Not available yet.** Nodes refuse both requests until a signalled upgrade switches key
//! rotation on (`docs/UPGRADES.md` §3), and say so. Until then, retire an exposed key by moving
//! to a new wallet (`move-wallet`).

use std::io;
use std::net::SocketAddr;

use xcr_net::{EscapeKeyRegistrationWire, KeyRotationWire, NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::key_rotation::{KeyRecord, plan_escape_registration, plan_key_change};
use xcr_types::{Address, Amount, EpochId, MIN_BASE_FEE_BITS};

use crate::node_rpc::{DEFAULT_RPC_TIMEOUT, rpc_call};
use crate::wallet_file::{
    WalletFile, cli_chain, cli_keys_seed, load_master_seed, load_wallet_seed,
};

/// `account`'s key record as the node holds it: `None` if its key never changed.
pub fn cli_key_record(account: &Address, node: SocketAddr) -> io::Result<Option<KeyRecord>> {
    match rpc_call(
        node,
        &NodeRpcRequest::GetKeyRecord { account: *account },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::KeyRecordInfo { record, .. } => Ok(record),
        NodeRpcResponse::Error(e) => Err(io::Error::other(e)),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected reply to a key record query: {other:?}"),
        )),
    }
}

fn node_epoch(node: SocketAddr) -> io::Result<EpochId> {
    match rpc_call(node, &NodeRpcRequest::GetStatus, DEFAULT_RPC_TIMEOUT)? {
        NodeRpcResponse::Status { epoch, .. } => Ok(epoch),
        NodeRpcResponse::Error(e) => Err(io::Error::other(e)),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected reply to a status query: {other:?}"),
        )),
    }
}

/// Hands `account` (by default the account `current` was made for) from the key of the wallet
/// `current` to the key of the wallet `new`, which must already exist. Returns the node's
/// receipt; before key rotation is switched on, a refusal that says so.
pub fn cli_change_account_key(
    current: &WalletFile,
    new: &WalletFile,
    account: Option<Address>,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let current_seed = load_wallet_seed(current)?;
    let new_seed = cli_keys_seed(&load_master_seed(new)?);
    let account = account.unwrap_or_else(|| xcr_sdk::pocket_keypair(&current_seed).address());
    let record = cli_key_record(&account, node)?;
    let epoch = node_epoch(node)?;
    let cert = plan_key_change(
        &cli_chain(),
        &account,
        record.as_ref(),
        &current_seed,
        &new_seed,
        epoch,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node,
        &NodeRpcRequest::RotateAccountKey(KeyRotationWire::from_cert(&cert)),
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Registers the escape key derived from `wallet`'s seed for its own account, paying the base
/// fee. With `escape_signed_only` the account then takes key changes signed by the escape key
/// only. Returns the node's receipt; before key rotation is switched on, a refusal that says so.
pub fn cli_register_escape_key(
    wallet: &WalletFile,
    escape_signed_only: bool,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet)?;
    let account = xcr_sdk::pocket_keypair(&seed).address();
    let record = cli_key_record(&account, node)?;
    let reg = plan_escape_registration(
        &cli_chain(),
        &seed,
        record.as_ref(),
        Amount::from_bits(MIN_BASE_FEE_BITS),
        escape_signed_only,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node,
        &NodeRpcRequest::RegisterEscapeKey(EscapeKeyRegistrationWire {
            tx_id: reg.tx_id,
            account: reg.account,
            pubkey: reg.pubkey,
            escape_root: reg.escape_root,
            fee: reg.fee,
            escape_signed_only: reg.escape_signed_only,
            sig: reg.sig,
        }),
        DEFAULT_RPC_TIMEOUT,
    )
}
