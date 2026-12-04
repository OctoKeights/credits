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

//! Held payments, drops and burns with a receipt.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::{
    decode_drop_uri, sign_burn_receipt, sign_drop_claim, sign_drop_create, sign_drop_reclaim,
    sign_held_payment_claim, sign_held_payment_create,
};
use xcr_types::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};

use crate::helpers::decode_hex32_cli;
use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::cli_resolve_pocket_address;
use crate::wallet_file::load_wallet_seed;

/// Holds a payment for `recipient_address`, which may not be registered yet; refunded after expiry.
pub fn cli_held_payment_create(
    wallet_path: &WalletFile,
    recipient_str: &str,
    amount: Amount,
    expiry_unix: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let raw_hex = recipient_str
        .trim()
        .strip_prefix("xcr1_")
        .unwrap_or(recipient_str.trim());
    let recipient = if let Some(arr) = decode_hex32_cli(raw_hex) {
        Address::from_bytes(arr)
    } else {
        cli_resolve_pocket_address(recipient_str, node_addr)?
    };
    crate::co_pilot::gate(
        &seed,
        &crate::co_pilot::ShieldTo::both(recipient_str, recipient),
        amount,
    )?;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (sender, sender_pubkey, claim_id, sig65) = sign_held_payment_create(
        &crate::cli_chain(),
        &seed,
        &recipient,
        amount,
        expiry_unix,
        fee,
        salt,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::CreateHeldPayment {
            claim_id,
            sender,
            sender_pubkey,
            recipient,
            amount,
            expiry_unix,
            fee,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Claims a held payment, creating and funding the recipient's Pocket in one round trip.
pub fn cli_held_payment_claim(
    wallet_path: &WalletFile,
    claim_id_hex: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_held_payment_claim_with_seed(&seed, claim_id_hex, node_addr)
}

pub fn cli_held_payment_claim_with_seed(
    seed: &[u8; 32],
    claim_id_hex: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let claim_id = Hash32::from_bytes(decode_hex32_cli(claim_id_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "claim-id must be 64 hex chars")
    })?);
    let (actor, actor_pubkey, _, sig65) =
        sign_held_payment_claim(&crate::cli_chain(), seed, &claim_id);
    rpc_call(
        node_addr,
        &NodeRpcRequest::ClaimOrReclaimHeldPayment {
            claim_id,
            actor,
            actor_pubkey,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Creates a drop (`xcrdrop1_...`): an amount split into equal shares, one claim per wallet.
pub fn cli_drop_create(
    wallet_path: &WalletFile,
    each_amount: Amount,
    max_claims: u16,
    drop_secret: [u8; 32],
    expiry_unix: u64,
    node_addr: SocketAddr,
) -> io::Result<(String, NodeRpcResponse)> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_drop_create_with_seed(
        &seed,
        each_amount,
        max_claims,
        drop_secret,
        expiry_unix,
        node_addr,
    )
}

pub fn cli_drop_create_with_seed(
    seed: &[u8; 32],
    each_amount: Amount,
    max_claims: u16,
    drop_secret: [u8; 32],
    expiry_unix: u64,
    node_addr: SocketAddr,
) -> io::Result<(String, NodeRpcResponse)> {
    // A drop pays whoever holds its link, up to `max_claims` times.
    crate::co_pilot::gate(
        seed,
        &crate::co_pilot::ShieldTo::nobody(),
        Amount::from_bits(each_amount.bits().saturating_mul(u64::from(max_claims))),
    )?;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (creator, creator_pubkey, drop_id, claim_key_root, uri, sig65) = sign_drop_create(
        &crate::cli_chain(),
        seed,
        each_amount,
        max_claims,
        drop_secret,
        expiry_unix,
        fee,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::CreateDrop {
            drop_id,
            creator,
            creator_pubkey,
            each_amount,
            max_claims,
            claim_key_root,
            expiry_unix,
            fee,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    Ok((uri, resp))
}

/// Claims one share of a drop (`xcrdrop1_...`).
pub fn cli_drop_claim(
    wallet_path: &WalletFile,
    drop_uri: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_drop_claim_with_seed(&seed, drop_uri, node_addr)
}

pub fn cli_drop_claim_with_seed(
    seed: &[u8; 32],
    drop_uri: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let (drop_id, drop_secret) = decode_drop_uri(drop_uri)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid `xcrdrop1_...` URI"))?;
    // The secret stays here: the node gets only the claim key's signature for this Pocket.
    let c = sign_drop_claim(&crate::cli_chain(), &drop_secret, &drop_id, seed);
    rpc_call(
        node_addr,
        &NodeRpcRequest::ClaimDrop {
            drop_id,
            claimant: c.claimant,
            claimant_pubkey: c.claimant_pubkey,
            claimant_sig: c.claimant_sig,
            claim_pubkey: c.claim_pubkey,
            claim_sig: c.claim_sig,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Takes back the unclaimed shares of an expired drop this wallet created. `drop` is the
/// `xcrdrop1_...` link or the 64-hex drop id.
pub fn cli_drop_reclaim(
    wallet_path: &WalletFile,
    drop: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_drop_reclaim_with_seed(&seed, drop, node_addr)
}

pub fn cli_drop_reclaim_with_seed(
    seed: &[u8; 32],
    drop: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let drop_id = match decode_drop_uri(drop) {
        Some((id, _)) => id,
        None => Hash32::from_bytes(decode_hex32_cli(drop.trim()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "give the `xcrdrop1_...` link or the 64-hex drop id",
            )
        })?),
    };
    let (creator, creator_pubkey, sig65) = sign_drop_reclaim(&crate::cli_chain(), seed, &drop_id);
    rpc_call(
        node_addr,
        &NodeRpcRequest::ReclaimDrop {
            drop_id,
            creator,
            creator_pubkey,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Executes a verifiable deflationary `BurnReceipt` (`XCR` or `Token`).
pub fn cli_burn_with_receipt(
    wallet_path: &WalletFile,
    asset_id_hex: Option<&str>,
    amount_bits_or_units: u64,
    memo: &str,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let asset_id = match asset_id_hex {
        Some(h) if !h.is_empty() => Some(Hash32::from_bytes(decode_hex32_cli(h).ok_or_else(
            || io::Error::new(io::ErrorKind::InvalidInput, "asset-id must be 64 hex chars"),
        )?)),
        _ => None,
    };
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (burner, burner_pubkey, burn_id, sig65) = sign_burn_receipt(
        &crate::cli_chain(),
        &seed,
        asset_id.as_ref(),
        amount_bits_or_units,
        memo,
        salt,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::BurnWithReceipt {
            burn_id,
            burner,
            burner_pubkey,
            asset_id,
            amount_bits_or_units,
            memo: memo.to_owned(),
            fee,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}
