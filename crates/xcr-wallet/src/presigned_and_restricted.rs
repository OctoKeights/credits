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

//! Presigned transfers and restricted keys.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_crypto::{Keypair, PublicKey, SignatureScheme};
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::{
    KEY_ROLE_POLL_ONLY, KEY_ROLE_REVOKE, KEY_ROLE_TRADE_ONLY, PresignedTransfer,
    PresignedTransferV2, TradeKeyBand, hex_decode, hex_encode, sign_restricted_key_bind,
    sign_restricted_key_use, sign_restricted_key_use_with_fee, sign_trade_key_bind,
};
use xcr_types::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};

use crate::helpers::{decode_hex32_cli, decode_hex33_cli};
use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::cli_resolve_pocket_address;
use crate::wallet_file::{load_wallet_seed, save_wallet_seed};

/// Prepares a pre-signed transfer (`xcrpresigned1_...`) on its own payment lane.
pub fn cli_presigned_prepare(
    wallet_path: &WalletFile,
    recipient_str: &str,
    lane_id: u32,
    amount: Amount,
    node_addr: SocketAddr,
) -> io::Result<String> {
    let seed = load_wallet_seed(wallet_path)?;
    let sk = xcr_sdk::pocket_secret(&seed);
    let sender = Keypair::from_seed(xcr_sdk::ACCOUNT_SCHEME, sk).address();
    let recipient = cli_resolve_pocket_address(recipient_str, node_addr)?;
    let NodeRpcResponse::LaneAndDeedSnapshot { next_lane_seq, .. } = rpc_call(
        node_addr,
        &NodeRpcRequest::GetDeedsAndEndorsements {
            owner_or_subject: Some(sender),
            lane_id,
        },
        DEFAULT_RPC_TIMEOUT,
    )?
    else {
        return Err(io::Error::other("failed to query lane sequence"));
    };
    let req = PresignedTransfer {
        sender,
        recipient,
        lane_id,
        lane_seq: next_lane_seq,
        amount,
        fee: Amount::from_bits(MIN_BASE_FEE_BITS),
    };
    Ok(req.to_uri())
}

/// Prepares a pre-signed transfer that no node accepts before `not_before_unix`
/// (`xcrpresigned2_...`), on its own payment lane. The time is compared with the time of the
/// seal that would run the payment, never with a device's clock.
pub fn cli_presigned_prepare_not_before(
    wallet_path: &WalletFile,
    recipient_str: &str,
    lane_id: u32,
    amount: Amount,
    not_before_unix: u64,
    node_addr: SocketAddr,
) -> io::Result<String> {
    let seed = load_wallet_seed(wallet_path)?;
    let sender = xcr_sdk::pocket_keypair(&seed).address();
    let recipient = cli_resolve_pocket_address(recipient_str, node_addr)?;
    let NodeRpcResponse::LaneAndDeedSnapshot { next_lane_seq, .. } = rpc_call(
        node_addr,
        &NodeRpcRequest::GetDeedsAndEndorsements {
            owner_or_subject: Some(sender),
            lane_id,
        },
        DEFAULT_RPC_TIMEOUT,
    )?
    else {
        return Err(io::Error::other("failed to query lane sequence"));
    };
    let req = PresignedTransferV2 {
        sender,
        recipient,
        lane_id,
        lane_seq: next_lane_seq,
        amount,
        fee: Amount::from_bits(MIN_BASE_FEE_BITS),
        not_before_unix,
    };
    Ok(req.to_uri())
}

/// Signs an `xcrpresigned1_...` or `xcrpresigned2_...` transfer offline on an air-gapped
/// machine (`0` network I/O).
pub fn cli_presigned_sign_offline(
    wallet_path: &WalletFile,
    presigned_uri: &str,
) -> io::Result<String> {
    let seed = load_wallet_seed(wallet_path)?;
    if let Some(req) = PresignedTransferV2::from_uri(presigned_uri) {
        // Signing is what authorises the payment; anyone can broadcast it afterwards.
        crate::co_pilot::gate(
            &seed,
            &crate::co_pilot::ShieldTo::address(req.recipient),
            req.amount,
        )?;
        let (pk, sig65) = req
            .sign_offline(&crate::cli_chain(), &seed)
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?;
        return Ok(format!(
            "{:02x}{}:{}",
            pk.scheme as u8,
            pk.merkle_root,
            hex_encode(&sig65)
        ));
    }
    let req = PresignedTransfer::from_uri(presigned_uri).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid `xcrpresigned1_...` or `xcrpresigned2_...` URI",
        )
    })?;
    // Signing is what authorises the payment; anyone can broadcast it afterwards.
    crate::co_pilot::gate(
        &seed,
        &crate::co_pilot::ShieldTo::address(req.recipient),
        req.amount,
    )?;
    let (pk, sig65) = req
        .sign_offline(&crate::cli_chain(), &seed)
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?;
    let sig_hex = hex_encode(&sig65);
    Ok(format!(
        "{:02x}{}:{}",
        pk.scheme as u8, pk.merkle_root, sig_hex
    ))
}

/// Broadcasts an offline-signed transfer: an `xcrpresigned1_...` one over `ParallelLanePay`,
/// an `xcrpresigned2_...` one over `ParallelLanePayV2`. A node refuses the second kind until
/// its time has come; it can then be broadcast again.
pub fn cli_presigned_broadcast(
    presigned_uri: &str,
    signed_bundle: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let v2 = PresignedTransferV2::from_uri(presigned_uri);
    let v1 = if v2.is_some() {
        None
    } else {
        Some(PresignedTransfer::from_uri(presigned_uri).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid `xcrpresigned1_...` or `xcrpresigned2_...` URI",
            )
        })?)
    };
    let (pk_hex, sig_hex) = signed_bundle.trim().split_once(':').ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected `<pubkey66>:<sig130>`",
        )
    })?;
    let pk_raw = decode_hex33_cli(pk_hex)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid 66-hex public key"))?;
    let scheme = SignatureScheme::from_u8(pk_raw[0])
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid key scheme"))?;
    let sender_pubkey = PublicKey {
        scheme,
        merkle_root: Hash32::from_bytes(pk_raw[1..33].try_into().unwrap()),
    };
    let sig65 = hex_decode(sig_hex)
        .filter(|b| !b.is_empty() && b.len() <= xcr_crypto::HYBRID_SIGNATURE_WITH_KEY_BYTES)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "sig must be valid hex"))?;
    let request = match (v1, v2) {
        (_, Some(req)) => NodeRpcRequest::ParallelLanePayV2 {
            tx_id: req.signing_digest(&crate::cli_chain()),
            sender: req.sender,
            sender_pubkey,
            recipient: req.recipient,
            lane_id: req.lane_id,
            lane_seq: req.lane_seq,
            amount: req.amount,
            fee: req.fee,
            not_before_unix: req.not_before_unix,
            sig65,
        },
        (Some(req), None) => NodeRpcRequest::ParallelLanePay {
            tx_id: req.signing_digest(&crate::cli_chain()),
            sender: req.sender,
            sender_pubkey,
            recipient: req.recipient,
            lane_id: req.lane_id,
            lane_seq: req.lane_seq,
            amount: req.amount,
            fee: req.fee,
            sig65,
        },
        (None, None) => unreachable!("one of the two forms was read above"),
    };
    rpc_call(node_addr, &request, DEFAULT_RPC_TIMEOUT)
}

/// Exports a wallet's `66-hex` `PublicKey` and `64-hex` `Address` for `RestrictedKey` / unregistered `HeldPayment` setup.
pub fn cli_export_pocket_identity(wallet_path: &WalletFile) -> io::Result<(Address, String)> {
    if !wallet_path.exists() {
        save_wallet_seed(wallet_path, &xcr_sdk::new_master_seed())?;
    }
    let seed = load_wallet_seed(wallet_path)?;
    let kp = xcr_sdk::pocket_keypair(&seed);
    let pk = kp.public_key();
    Ok((
        kp.address(),
        format!("{:02x}{}", pk.scheme as u8, pk.merkle_root),
    ))
}

/// What to add when a trade-only key is bound without its limits.
pub const TRADE_KEY_BAND_HELP: &str = "a trade-only key must be bound with its limits. Add: --asset <token id> (the one token it may \
     trade), --min-sell-bits <N> (it may not sell a unit for less), --max-buy-bits <N> (it may not \
     buy a unit for more; never above --min-sell-bits; 0 means it cannot buy), --max-units-day <N>, \
     and optionally --max-units-order <N>, --max-fee-bits <N> (highest fee for one order) and \
     --max-fee-bits-day <N>";

/// The role a `--role` argument names: `revoke`, `poll` or `trade` (or `0`, `1`, `2`).
pub fn parse_restricted_key_role(role_str: &str) -> io::Result<u8> {
    match role_str.to_ascii_lowercase().as_str() {
        "revoke" | "0" => Ok(KEY_ROLE_REVOKE),
        "poll" | "1" => Ok(KEY_ROLE_POLL_ONLY),
        "trade" | "2" => Ok(KEY_ROLE_TRADE_ONLY),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "role must be `poll`, `trade`, or `revoke`",
        )),
    }
}

fn parse_proxy_pubkey(proxy_pubkey_hex66: &str) -> io::Result<PublicKey> {
    let raw = decode_hex33_cli(proxy_pubkey_hex66).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "pass 66-hex delegate pubkey from `pocket-id`",
        )
    })?;
    let scheme = SignatureScheme::from_u8(raw[0])
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid pubkey scheme"))?;
    Ok(PublicKey {
        scheme,
        merkle_root: Hash32::from_bytes(raw[1..33].try_into().unwrap()),
    })
}

/// Binds a trade-only restricted key with the limits its owner sets (`band`): the one token it
/// may trade, its lowest sell price, its highest buy price and its caps. Whoever holds the key
/// can then place orders for the owner inside those limits and nothing else.
pub fn cli_bind_trade_key(
    wallet_path: &WalletFile,
    proxy_pubkey_hex66: &str,
    band: &TradeKeyBand,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let proxy_pubkey = parse_proxy_pubkey(proxy_pubkey_hex66)?;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (owner, owner_pubkey, tx_id, sig65) =
        sign_trade_key_bind(&crate::cli_chain(), &seed, &proxy_pubkey, band, fee, salt).map_err(
            |e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid trade-only key limits: {e}"),
                )
            },
        )?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::BindTradeKey {
            tx_id,
            owner,
            owner_pubkey,
            proxy_pubkey,
            band_bytes: band.encode().to_vec(),
            fee,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Places an order for `owner_str` with a trade-only restricted key (the wallet at
/// `proxy_wallet_path`). The network accepts it only inside the limits the owner bound the key
/// with. Whatever is bought or sold stays the owner's.
#[allow(clippy::too_many_arguments)]
pub fn cli_restricted_key_trade(
    proxy_wallet_path: &WalletFile,
    owner_str: &str,
    asset_id_hex: &str,
    is_sell: bool,
    units: u64,
    price_bits: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let proxy_seed = load_wallet_seed(proxy_wallet_path)?;
    let owner = cli_resolve_pocket_address(owner_str, node_addr)?;
    let asset_id = Hash32::from_bytes(decode_hex32_cli(asset_id_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "asset must be 64 hex chars")
    })?);
    let side = u8::from(is_sell);
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let bind_id = bind_in_force(&proxy_seed, &owner, KEY_ROLE_TRADE_ONLY, node_addr)?;
    let (actor_pubkey, tx_id, sig65) = sign_restricted_key_use_with_fee(
        &crate::cli_chain(),
        &proxy_seed,
        &owner,
        &bind_id,
        KEY_ROLE_TRADE_ONLY,
        &asset_id,
        side,
        units,
        price_bits,
        fee,
        salt,
    );
    rpc_call(
        node_addr,
        &NodeRpcRequest::BindOrUseRestrictedKey {
            is_execute: true,
            tx_id,
            owner,
            actor_pubkey,
            proxy_pubkey: actor_pubkey,
            role: KEY_ROLE_TRADE_ONLY,
            target_id: asset_id,
            vote_choice_or_side: side,
            units,
            price_bits,
            fee,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Binds or revokes a restricted key that can never withdraw (`poll`, `trade` or `revoke`).
pub fn cli_bind_restricted_key(
    wallet_path: &WalletFile,
    proxy_pubkey_hex66: &str,
    role_str: &str,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let proxy_pubkey = parse_proxy_pubkey(proxy_pubkey_hex66)?;
    let role = match parse_restricted_key_role(role_str)? {
        // The network refuses a trade-only key bound without limits.
        KEY_ROLE_TRADE_ONLY => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                TRADE_KEY_BAND_HELP,
            ));
        }
        role => role,
    };
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (owner, actor_pubkey, tx_id, sig65) =
        sign_restricted_key_bind(&crate::cli_chain(), &seed, &proxy_pubkey, role, salt)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::BindOrUseRestrictedKey {
            is_execute: false,
            tx_id,
            owner,
            actor_pubkey,
            proxy_pubkey,
            role,
            target_id: Hash32::ZERO,
            vote_choice_or_side: 0,
            units: 0,
            price_bits: 0,
            fee,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Casts a poll vote with a `PollOnly` restricted key, which can never withdraw.
pub fn cli_restricted_key_poll_vote(
    proxy_wallet_path: &WalletFile,
    owner_str: &str,
    poll_id_hex: &str,
    choice_str: &str,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let proxy_seed = load_wallet_seed(proxy_wallet_path)?;
    let owner = cli_resolve_pocket_address(owner_str, node_addr)?;
    let prop_id = Hash32::from_bytes(decode_hex32_cli(poll_id_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "poll-id must be 64 hex chars")
    })?);
    let choice = match choice_str.to_ascii_lowercase().as_str() {
        "no" | "0" => 0u8,
        "yes" | "1" => 1u8,
        _ => 2u8,
    };
    let bind_id = bind_in_force(&proxy_seed, &owner, KEY_ROLE_POLL_ONLY, node_addr)?;
    let (actor_pubkey, tx_id, sig65) = sign_restricted_key_use(
        &crate::cli_chain(),
        &proxy_seed,
        &owner,
        &bind_id,
        KEY_ROLE_POLL_ONLY,
        &prop_id,
        choice,
        0,
        0,
        salt,
    );
    rpc_call(
        node_addr,
        &NodeRpcRequest::BindOrUseRestrictedKey {
            is_execute: true,
            tx_id,
            owner,
            actor_pubkey,
            proxy_pubkey: actor_pubkey,
            role: KEY_ROLE_POLL_ONLY,
            target_id: prop_id,
            vote_choice_or_side: choice,
            units: 0,
            price_bits: 0,
            fee: Amount::ZERO,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// A restricted key as the network has it in force (`GetRestrictedKey`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestrictedKeyInfo {
    /// 1 poll-only, 2 trade-only.
    pub role: u8,
    pub proxy_pubkey: Option<xcr_crypto::PublicKey>,
    /// The id of the bind in force, the key's bind generation: every vote or order the key
    /// signs commits to it, so one signed before a revoke or a rebind is refused.
    pub bind_id: Hash32,
    /// The limits of a trade-only key bound with them.
    pub band: Option<xcr_sdk::TradeKeyBand>,
    /// The day (seal time / 86,400) the usage below is for.
    pub day: u64,
    pub units_today: u64,
    pub fee_bits_today: u64,
}

/// The restricted key `delegate` bound to `owner`, or `None` if none is in force.
pub fn restricted_key_info(
    owner: &Address,
    delegate: &Address,
    node_addr: SocketAddr,
) -> io::Result<Option<RestrictedKeyInfo>> {
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetRestrictedKey {
            owner: *owner,
            delegate: *delegate,
        },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::RestrictedKeyInfo { found: false, .. } => Ok(None),
        NodeRpcResponse::RestrictedKeyInfo {
            role,
            proxy_pubkey,
            bind_id,
            band_bytes,
            day,
            units_today,
            fee_bits_today,
            ..
        } => Ok(Some(RestrictedKeyInfo {
            role,
            proxy_pubkey,
            bind_id,
            band: xcr_sdk::TradeKeyBand::decode(&band_bytes),
            day,
            units_today,
            fee_bits_today,
        })),
        other => Err(io::Error::other(format!("unexpected reply: {other:?}"))),
    }
}

/// The restricted key this wallet (`proxy_wallet_path`) holds for `owner_str`, as the node
/// has it in force, or `None` if the owner has not bound it or has revoked it.
pub fn cli_restricted_key_show(
    proxy_wallet_path: &WalletFile,
    owner_str: &str,
    node_addr: SocketAddr,
) -> io::Result<Option<RestrictedKeyInfo>> {
    let proxy_seed = load_wallet_seed(proxy_wallet_path)?;
    let owner = cli_resolve_pocket_address(owner_str, node_addr)?;
    let delegate = xcr_sdk::pocket_keypair(&proxy_seed).address();
    restricted_key_info(&owner, &delegate, node_addr)
}

/// The bind id a key of this wallet must sign under to act for `owner` in `role`.
fn bind_in_force(
    proxy_seed: &[u8; 32],
    owner: &Address,
    role: u8,
    node_addr: SocketAddr,
) -> io::Result<Hash32> {
    let delegate = xcr_sdk::pocket_keypair(proxy_seed).address();
    match restricted_key_info(owner, &delegate, node_addr)? {
        Some(info) if info.role == role => Ok(info.bind_id),
        _ => Err(io::Error::new(
            io::ErrorKind::NotFound,
            "this wallet's key is not bound to that owner in that role",
        )),
    }
}
