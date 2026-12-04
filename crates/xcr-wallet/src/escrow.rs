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

//! Hash-locked payments, payment channels, digital checks and atomic swap offers.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_net::{HtlcWireRecord, NodeRpcRequest, NodeRpcResponse, PayChanWireRecord};
use xcr_sdk::{
    AtomicSwapOffer, ChannelCloseProof, DigitalCheck, PayChanVoucher, SubBitPayChanVoucher,
    generate_htlc_secret, sign_check_cancel, sign_check_cash, sign_htlc_lock, sign_paychan_open,
    sign_paychan_reclaim,
};
use xcr_types::{Amount, Hash32, MIN_BASE_FEE_BITS};

use crate::helpers::decode_hex32_cli;
use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::cli_resolve_pocket_address;
use crate::wallet_file::load_wallet_seed;

pub fn cli_generate_htlc_secret(entropy: [u8; 32]) -> (String, String) {
    let (pre, hl) = generate_htlc_secret(&entropy);
    (Hash32(pre).to_hex(), hl.to_hex())
}

pub fn cli_htlc_lock(
    wallet_path: &WalletFile,
    recipient_str: &str,
    amount: Amount,
    hashlock_hex: &str,
    expiry_unix: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_htlc_lock_with_seed(
        &seed,
        recipient_str,
        amount,
        hashlock_hex,
        expiry_unix,
        salt,
        node_addr,
    )
}

pub fn cli_htlc_lock_with_seed(
    seed: &[u8; 32],
    recipient_str: &str,
    amount: Amount,
    hashlock_hex: &str,
    expiry_unix: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let recipient = cli_resolve_pocket_address(recipient_str, node_addr)?;
    let hl_bytes = decode_hex32_cli(hashlock_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "hashlock must be 64 hex chars")
    })?;
    let hashlock = Hash32::from_bytes(hl_bytes);
    crate::co_pilot::gate(
        seed,
        &crate::co_pilot::ShieldTo::both(recipient_str, recipient),
        amount,
    )?;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (sender, sender_pubkey, escrow_id, sig65) = sign_htlc_lock(
        &crate::cli_chain(),
        seed,
        &recipient,
        amount,
        fee,
        &hashlock,
        expiry_unix,
        salt,
    );
    rpc_call(
        node_addr,
        &NodeRpcRequest::LockHtlc {
            escrow_id,
            sender,
            sender_pubkey,
            recipient,
            amount,
            fee,
            hashlock,
            expiry_unix,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_htlc_claim(
    escrow_hex: &str,
    preimage_hex: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let escrow_id = Hash32::from_bytes(decode_hex32_cli(escrow_hex).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "escrow-id must be 64 hex chars",
        )
    })?);
    let preimage = decode_hex32_cli(preimage_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "preimage must be 64 hex chars")
    })?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::ClaimHtlc {
            escrow_id,
            preimage,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_htlc_refund(escrow_hex: &str, node_addr: SocketAddr) -> io::Result<NodeRpcResponse> {
    let escrow_id = Hash32::from_bytes(decode_hex32_cli(escrow_hex).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "escrow-id must be 64 hex chars",
        )
    })?);
    rpc_call(
        node_addr,
        &NodeRpcRequest::RefundHtlc { escrow_id },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_htlc_list(node_addr: SocketAddr) -> io::Result<Vec<HtlcWireRecord>> {
    match rpc_call(node_addr, &NodeRpcRequest::GetHtlcs, DEFAULT_RPC_TIMEOUT)? {
        NodeRpcResponse::HtlcList { escrows } => Ok(escrows),
        other => Err(io::Error::other(format!(
            "unexpected HTLC reply: {other:?}"
        ))),
    }
}

pub fn cli_paychan_open(
    wallet_path: &WalletFile,
    payee_str: &str,
    deposit: Amount,
    expiry_unix: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let payee = cli_resolve_pocket_address(payee_str, node_addr)?;
    crate::co_pilot::gate(
        &seed,
        &crate::co_pilot::ShieldTo::both(payee_str, payee),
        deposit,
    )?;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (payer, payer_pubkey, channel_id, sig65) = sign_paychan_open(
        &crate::cli_chain(),
        &seed,
        &payee,
        deposit,
        fee,
        expiry_unix,
        salt,
    );
    rpc_call(
        node_addr,
        &NodeRpcRequest::OpenPayChannel {
            channel_id,
            payer,
            payer_pubkey,
            payee,
            deposit,
            fee,
            expiry_unix,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_paychan_tick_offline(
    wallet_path: &WalletFile,
    channel_hex: &str,
    cumulative_amount: Amount,
) -> io::Result<String> {
    let seed = load_wallet_seed(wallet_path)?;
    let channel_id = Hash32::from_bytes(decode_hex32_cli(channel_hex).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "channel-id must be 64 hex chars",
        )
    })?);
    Ok(
        PayChanVoucher::sign_tick(&crate::cli_chain(), &seed, channel_id, cumulative_amount)
            .to_uri(),
    )
}

/// Signs a sub-bit streaming voucher (`xcrchanp1_…`) for `cumulative_pico_xcr` in all over the
/// channel's life, in pico-XCR (1,000,000 to the bit). Offline: nothing is sent.
pub fn cli_paychan_tick_subbit_offline(
    wallet_path: &WalletFile,
    channel_hex: &str,
    cumulative_pico_xcr: u128,
) -> io::Result<String> {
    let seed = load_wallet_seed(wallet_path)?;
    let channel_id = Hash32::from_bytes(decode_hex32_cli(channel_hex).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "channel-id must be 64 hex chars",
        )
    })?);
    Ok(SubBitPayChanVoucher::sign_subbit_tick(
        &crate::cli_chain(),
        &seed,
        channel_id,
        cumulative_pico_xcr,
    )
    .to_uri())
}

/// The payer takes back what a channel still holds. The network accepts it only
/// `PAYCHAN_RECLAIM_GRACE_SECS` after the channel's expiry; until then the payee may close it.
pub fn cli_paychan_reclaim(
    wallet_path: &WalletFile,
    channel_id_hex: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let channel_id = Hash32::from_bytes(decode_hex32_cli(channel_id_hex).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "channel id must be 64 hex chars",
        )
    })?);
    let sig65 = sign_paychan_reclaim(&crate::cli_chain(), &seed, &channel_id);
    rpc_call(
        node_addr,
        &NodeRpcRequest::ReclaimPayChannel { channel_id, sig65 },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Closes a channel with the payer's latest voucher of either kind: a whole-bit one
/// (`xcrchan1_…`) or a sub-bit one (`xcrchanp1_…`). A sub-bit voucher pays the payee its total
/// rounded down to whole bits, and never more than the channel holds.
pub fn cli_paychan_close(voucher_uri: &str, node_addr: SocketAddr) -> io::Result<NodeRpcResponse> {
    let proof = ChannelCloseProof::from_uri(voucher_uri).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid voucher: expected an xcrchan1_ or xcrchanp1_ voucher URI",
        )
    })?;
    let request = match proof {
        ChannelCloseProof::WholeBit(v) => NodeRpcRequest::ClosePayChannel {
            channel_id: v.channel_id,
            cumulative_amount: v.cumulative_amount,
            voucher_sig65: v.signature_65,
        },
        ChannelCloseProof::SubBit(v) => NodeRpcRequest::ClosePayChannelSubBit {
            channel_id: v.channel_id,
            cumulative_pico_xcr_le: v.cumulative_pico_xcr.to_le_bytes(),
            voucher_sig: v.signature,
        },
    };
    rpc_call(node_addr, &request, DEFAULT_RPC_TIMEOUT)
}

pub fn cli_paychan_list(node_addr: SocketAddr) -> io::Result<Vec<PayChanWireRecord>> {
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetPayChannels,
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::PayChannelList { channels } => Ok(channels),
        other => Err(io::Error::other(format!(
            "unexpected PayChan reply: {other:?}"
        ))),
    }
}

pub fn cli_check_issue(
    wallet_path: &WalletFile,
    payee_str: &str,
    max_amount: Amount,
    expiry_unix: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<(Hash32, String)> {
    let seed = load_wallet_seed(wallet_path)?;
    let payee = cli_resolve_pocket_address(payee_str, node_addr)?;
    crate::co_pilot::gate(
        &seed,
        &crate::co_pilot::ShieldTo::both(payee_str, payee),
        max_amount,
    )?;
    let chk = DigitalCheck::issue(
        &crate::cli_chain(),
        &seed,
        payee,
        max_amount,
        expiry_unix,
        salt,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    Ok((chk.check_id, chk.to_uri()))
}

pub fn cli_check_cash(
    payee_wallet: &WalletFile,
    check_uri: &str,
    actual_amount: Amount,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(payee_wallet)?;
    let chk = DigitalCheck::from_uri(&crate::cli_chain(), check_uri).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "invalid xcrcheck1_ check URI")
    })?;
    let (actor_pubkey, actor_sig65) =
        sign_check_cash(&crate::cli_chain(), &seed, &chk, actual_amount)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::CashOrCancelCheck {
            is_cancel: false,
            check_bytes: chk.to_bytes().to_vec(),
            check_id: chk.check_id,
            actor_pubkey,
            actual_amount,
            actor_sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_check_cancel(
    drawer_wallet: &WalletFile,
    check_uri: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(drawer_wallet)?;
    let chk = DigitalCheck::from_uri(&crate::cli_chain(), check_uri).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "invalid xcrcheck1_ check URI")
    })?;
    let (_, actor_pubkey, actor_sig65) =
        sign_check_cancel(&crate::cli_chain(), &seed, &chk.check_id);
    rpc_call(
        node_addr,
        &NodeRpcRequest::CashOrCancelCheck {
            is_cancel: true,
            check_bytes: chk.to_bytes().to_vec(),
            check_id: chk.check_id,
            actor_pubkey,
            actual_amount: Amount::ZERO,
            actor_sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn cli_post_swap_offer(
    wallet_path: &WalletFile,
    xcr_amount: Amount,
    counter_asset: &str,
    counter_amount: &str,
    hashlock_hex: &str,
    timelock_secs: u64,
    expiry_unix: u64,
    node_addr: SocketAddr,
) -> io::Result<(String, NodeRpcResponse)> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_post_swap_offer_with_seed(
        &seed,
        xcr_amount,
        counter_asset,
        counter_amount,
        hashlock_hex,
        timelock_secs,
        expiry_unix,
        node_addr,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn cli_post_swap_offer_with_seed(
    seed: &[u8; 32],
    xcr_amount: Amount,
    counter_asset: &str,
    counter_amount: &str,
    hashlock_hex: &str,
    timelock_secs: u64,
    expiry_unix: u64,
    node_addr: SocketAddr,
) -> io::Result<(String, NodeRpcResponse)> {
    let hl = Hash32::from_bytes(decode_hex32_cli(hashlock_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "hashlock must be 64 hex chars")
    })?);
    if crate::cli_network() == xcr_consensus::NetworkProfile::Mainnet
        && !xcr_sdk::swap_offer_open_on_mainnet(counter_asset)
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            xcr_sdk::EVM_SWAPS_CLOSED_ON_MAINNET,
        ));
    }
    let offer = AtomicSwapOffer::sign_new(
        &crate::cli_chain(),
        seed,
        xcr_amount,
        counter_asset,
        counter_amount,
        hl,
        timelock_secs,
        expiry_unix,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let uri = offer.to_uri();
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::PostSwapOffer {
            offer_bytes: offer.to_bytes(),
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    Ok((uri, resp))
}

pub fn cli_list_swap_offers(node_addr: SocketAddr) -> io::Result<Vec<AtomicSwapOffer>> {
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetSwapOffers,
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::SwapOfferList { offers } => Ok(offers
            .into_iter()
            .filter_map(|raw| AtomicSwapOffer::from_bytes(&crate::cli_chain(), &raw))
            .collect()),
        other => Err(io::Error::other(format!(
            "unexpected SwapOffer reply: {other:?}"
        ))),
    }
}

/// What happened to a plain or metered cheque on chain: [`xcr_sdk::checks::CHECK_STATUS_OPEN`],
/// `CHECK_STATUS_CASHED` or `CHECK_STATUS_CANCELLED`. `check_id_hex` is the cheque's 64-hex id.
pub fn cli_check_status(check_id_hex: &str, node_addr: SocketAddr) -> io::Result<u8> {
    let check_id = Hash32::from_bytes(decode_hex32_cli(check_id_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "check id must be 64 hex chars")
    })?);
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetCheckStatus { check_id },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::CheckStatus { status, .. } => Ok(status),
        other => Err(io::Error::other(format!("unexpected reply: {other:?}"))),
    }
}
