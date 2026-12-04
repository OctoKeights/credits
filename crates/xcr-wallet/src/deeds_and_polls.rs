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

//! Deeds, endorsements, polls and the deposit filter.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_net::{
    DeedWireRecord, EndorsementWireRecord, NodeRpcRequest, NodeRpcResponse, PollWireRecord,
};
use xcr_sdk::{sign_poll_create, sign_poll_delegate, sign_poll_vote};
use xcr_types::{Amount, Hash32};

use crate::helpers::decode_hex32_cli;
use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::cli_resolve_pocket_address;
use crate::wallet_file::load_wallet_seed;
use crate::{deeds_and_endorsements, deposit_filter};

pub fn cli_issue_deed(
    wallet_path: &WalletFile,
    recipient_str: &str,
    collection: &str,
    title: &str,
    raw_content_spec: &str,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    deeds_and_endorsements::issue_deed_with_seed(
        &seed,
        recipient_str,
        collection,
        title,
        raw_content_spec,
        salt,
        node_addr,
    )
}

pub fn cli_transfer_deed(
    wallet_path: &WalletFile,
    deed_hex: &str,
    recipient_str: &str,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let deed_id = Hash32::from_bytes(decode_hex32_cli(deed_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "deed-id must be 64 hex chars")
    })?);
    deeds_and_endorsements::send_deed_with_seed(&seed, deed_id, recipient_str, salt, node_addr)
}

pub fn cli_issue_endorsement(
    wallet_path: &WalletFile,
    subject_str: &str,
    schema: &str,
    raw_secret_claim: &str,
    expiry_unix: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<(xcr_sdk::EndorsementProof, NodeRpcResponse)> {
    let seed = load_wallet_seed(wallet_path)?;
    deeds_and_endorsements::issue_endorsement_with_seed(
        &seed,
        subject_str,
        schema,
        raw_secret_claim,
        expiry_unix,
        salt,
        node_addr,
    )
}

pub fn cli_revoke_endorsement(
    wallet_path: &WalletFile,
    endorsement_hex: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let endorsement_id =
        Hash32::from_bytes(decode_hex32_cli(endorsement_hex).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "endorsement-id must be 64 hex chars",
            )
        })?);
    deeds_and_endorsements::revoke_endorsement_with_seed(&seed, endorsement_id, node_addr)
}

pub fn cli_list_deeds_and_endorsements(
    wallet_opt: Option<&WalletFile>,
    node_addr: SocketAddr,
) -> io::Result<(Vec<DeedWireRecord>, Vec<EndorsementWireRecord>)> {
    let owner = wallet_opt.and_then(|p| {
        load_wallet_seed(p)
            .ok()
            .map(|s| xcr_sdk::pocket_keypair(&s).address())
    });
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetDeedsAndEndorsements {
            owner_or_subject: owner,
            lane_id: 1,
        },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::LaneAndDeedSnapshot {
            deeds,
            endorsements,
            ..
        } => Ok((deeds, endorsements)),
        other => Err(io::Error::other(format!("unexpected reply: {other:?}"))),
    }
}

pub fn cli_create_poll(
    wallet_path: &WalletFile,
    title: &str,
    param_key: &str,
    param_value: u64,
    deadline_unix: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let (actor, actor_pubkey, tx_id, sig65) = sign_poll_create(
        &crate::cli_chain(),
        &seed,
        title,
        param_key,
        param_value,
        deadline_unix,
        salt,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::PollAction {
            kind: 0,
            tx_id,
            actor,
            actor_pubkey,
            target_id: Hash32::ZERO,
            title: title.trim().to_owned(),
            param_key: param_key.trim().to_owned(),
            param_value,
            deadline_unix,
            choice: 0,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_poll_delegate(
    wallet_path: &WalletFile,
    delegate_str: &str,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let delegate = cli_resolve_pocket_address(delegate_str, node_addr)?;
    let (actor, actor_pubkey, tx_id, sig65) =
        sign_poll_delegate(&crate::cli_chain(), &seed, &delegate, salt);
    rpc_call(
        node_addr,
        &NodeRpcRequest::PollAction {
            kind: 1,
            tx_id,
            actor,
            actor_pubkey,
            target_id: Hash32(delegate.0),
            title: String::new(),
            param_key: String::new(),
            param_value: 0,
            deadline_unix: 0,
            choice: 0,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_poll_vote(
    wallet_path: &WalletFile,
    poll_hex: &str,
    choice_str: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let poll_id = Hash32::from_bytes(decode_hex32_cli(poll_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "poll-id must be 64 hex chars")
    })?);
    let choice = match choice_str.trim().to_ascii_lowercase().as_str() {
        "yes" | "1" => 1u8,
        "no" | "0" => 0u8,
        "abstain" | "2" => 2u8,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "choice must be yes, no, or abstain",
            ));
        }
    };
    let (actor, actor_pubkey, tx_id, sig65) =
        sign_poll_vote(&crate::cli_chain(), &seed, &poll_id, choice)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::PollAction {
            kind: 2,
            tx_id,
            actor,
            actor_pubkey,
            target_id: poll_id,
            title: String::new(),
            param_key: String::new(),
            param_value: 0,
            deadline_unix: 0,
            choice,
            salt: [0u8; 16],
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_list_polls(node_addr: SocketAddr) -> io::Result<(u32, Vec<PollWireRecord>)> {
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetPollSummary,
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::PollSnapshot {
            polls,
            total_delegates,
        } => Ok((total_delegates, polls)),
        other => Err(io::Error::other(format!(
            "unexpected polls reply: {other:?}"
        ))),
    }
}

pub fn cli_set_deposit_filter(
    wallet_path: &WalletFile,
    min_deposit: Amount,
    strict_allowlist_only: bool,
    allowlist_csv: &str,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let allowlist: Vec<String> = allowlist_csv.split(',').map(str::to_owned).collect();
    deposit_filter::set_deposit_filter_with_seed(
        &seed,
        min_deposit,
        strict_allowlist_only,
        &allowlist,
        salt,
        node_addr,
    )
}
