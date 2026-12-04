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

//! Swaps with Bitcoin: Lightning BOLT-11 invoices, P2WSH swap addresses and raw signed lanes.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_crypto::Keypair;
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::{
    Bolt11Invoice, build_bitcoin_p2wsh_htlc, generate_htlc_secret, hex_encode,
    sign_parallel_lane_pay,
};
use xcr_types::{Amount, Hash32, MIN_BASE_FEE_BITS};

use crate::escrow::cli_htlc_lock;
use crate::helpers::{decode_hex32_cli, decode_hex33_cli};
use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::cli_resolve_pocket_address;
use crate::wallet_file::load_wallet_seed;

/// Generates a fresh `(preimage_hex, payment_hash_hex, bolt11_invoice)` tuple for testing or
/// coordinating an instant Lightning <-> `XCR` atomic swap.
pub fn cli_generate_bolt11_swap_invoice(
    network_prefix: &str,
    amount_sats: u64,
    description: &str,
    expiry_secs: u64,
    now_unix: u64,
    entropy: [u8; 32],
) -> io::Result<(String, String, String)> {
    let (preimage, hashlock) = generate_htlc_secret(&entropy);
    let dummy_sig = [0x5a; 65];
    let inv = Bolt11Invoice::encode_with_sig(
        network_prefix,
        (amount_sats > 0).then_some(amount_sats),
        now_unix,
        &hashlock,
        description,
        expiry_secs,
        &dummy_sig,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    Ok((Hash32(preimage).to_hex(), hashlock.to_hex(), inv))
}

/// Decodes and verifies a `BOLT-11` Lightning invoice (`lnbc...`, `lntb...`, `lnbcrt...`).
pub fn cli_decode_bolt11(invoice_str: &str) -> io::Result<Bolt11Invoice> {
    Bolt11Invoice::parse(invoice_str).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
}

/// Extracts `payment_hash` from a `BOLT-11` Lightning invoice, enforces a safe shorter Credit
/// `HTLC` timelock (`< invoice_expiry`), and locks `XCR` on-chain so paying the Lightning invoice
/// atomically reveals the `preimage` needed to claim `XCR`!
#[allow(clippy::too_many_arguments)]
pub fn cli_lock_xcr_to_bolt11(
    wallet_path: &WalletFile,
    recipient_str: &str,
    amount: Amount,
    bolt11_str: &str,
    max_timelock_secs: u64,
    now_unix: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<(Bolt11Invoice, NodeRpcResponse)> {
    let parsed = cli_decode_bolt11(bolt11_str)?;
    let ln_deadline = parsed.timestamp_unix.saturating_add(parsed.expiry_secs);
    if ln_deadline <= now_unix.saturating_add(60) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Lightning invoice expires in <= 60s; refusing unsafe HTLC timelock",
        ));
    }
    let safe_xcr_window = (ln_deadline - now_unix)
        .saturating_sub(60)
        .min(max_timelock_secs);
    let xcr_expiry = now_unix.saturating_add(safe_xcr_window.max(30));
    let resp = cli_htlc_lock(
        wallet_path,
        recipient_str,
        amount,
        &parsed.payment_hash.to_hex(),
        xcr_expiry,
        salt,
        node_addr,
    )?;
    Ok((parsed, resp))
}

/// Builds a canonical Bitcoin `OP_SHA256` `P2WSH` witness script hex and SegWit v0 `bc1q...`
/// deposit address matching a Credit `HTLC` hashlock.
pub fn cli_build_btc_p2wsh_swap_address(
    mainnet: bool,
    hashlock_hex: &str,
    claim_pub33_hex: &str,
    refund_pub33_hex: &str,
    refund_unix_locktime: u32,
) -> io::Result<(String, String)> {
    let hl = Hash32::from_bytes(decode_hex32_cli(hashlock_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "hashlock must be 64 hex chars")
    })?);
    let claim33 = decode_hex33_cli(claim_pub33_hex).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "claim pubkey must be 66-hex compressed SEC1 key (02.../03...)",
        )
    })?;
    let refund33 = decode_hex33_cli(refund_pub33_hex).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "refund pubkey must be 66-hex compressed SEC1 key (02.../03...)",
        )
    })?;
    let (script, addr) =
        build_bitcoin_p2wsh_htlc(mainnet, &hl, &claim33, &refund33, refund_unix_locktime)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    Ok((hex_encode(&script), addr))
}

/// Signs a parallel-lane payment packet and returns its hex encoding for stateless broadcast via
/// `POST /rpc` `xcr_sendRawTransaction`.
pub fn cli_export_signed_raw_lane_hex(
    wallet_path: &WalletFile,
    recipient_str: &str,
    lane_id: u32,
    amount: Amount,
    node_addr: SocketAddr,
) -> io::Result<(Hash32, String)> {
    let seed = load_wallet_seed(wallet_path)?;
    let sk = xcr_sdk::pocket_secret(&seed);
    let owner = Keypair::from_seed(xcr_sdk::ACCOUNT_SCHEME, sk).address();
    let recipient = cli_resolve_pocket_address(recipient_str, node_addr)?;
    crate::co_pilot::gate(
        &seed,
        &crate::co_pilot::ShieldTo::both(recipient_str, recipient),
        amount,
    )?;
    let NodeRpcResponse::LaneAndDeedSnapshot { next_lane_seq, .. } = rpc_call(
        node_addr,
        &NodeRpcRequest::GetDeedsAndEndorsements {
            owner_or_subject: Some(owner),
            lane_id,
        },
        DEFAULT_RPC_TIMEOUT,
    )?
    else {
        return Err(io::Error::other("failed to query lane sequence"));
    };
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (sender, sender_pubkey, tx_id, sig65) = sign_parallel_lane_pay(
        &crate::cli_chain(),
        &seed,
        &recipient,
        lane_id,
        next_lane_seq,
        amount,
        fee,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let raw = NodeRpcRequest::ParallelLanePay {
        tx_id,
        sender,
        sender_pubkey,
        recipient,
        lane_id,
        lane_seq: next_lane_seq,
        amount,
        fee,
        sig65,
    }
    .encode();
    Ok((tx_id, hex_encode(&raw)))
}
