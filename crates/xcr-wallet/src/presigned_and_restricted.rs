// SPDX-License-Identifier: Apache-2.0

//! Presigned transfers and restricted keys.

use std::io;
use std::net::SocketAddr;
use std::path::Path;

use crate::node_rpc::rpc_call;
use xcr_crypto::{Keypair, PublicKey, SignatureScheme};
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::{
    KEY_ROLE_POLL_ONLY, KEY_ROLE_REVOKE, KEY_ROLE_TRADE_ONLY, PresignedTransfer, hex_decode,
    hex_encode, sign_restricted_key_bind, sign_restricted_key_use,
};
use xcr_types::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};

use crate::helpers::{decode_hex32_cli, decode_hex33_cli};
use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::cli_resolve_pocket_address;
use crate::wallet_file::{load_wallet_seed, save_wallet_seed};

/// Prepares a pre-signed transfer (`xcrpresigned1_...`) on its own payment lane.
pub fn cli_presigned_prepare(
    wallet_path: &Path,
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

/// Signs an `xcrpresigned1_...` transfer offline on an air-gapped machine (`0` network I/O).
pub fn cli_presigned_sign_offline(wallet_path: &Path, presigned_uri: &str) -> io::Result<String> {
    let seed = load_wallet_seed(wallet_path)?;
    let req = PresignedTransfer::from_uri(presigned_uri).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid `xcrpresigned1_...` URI",
        )
    })?;
    // Signing is what authorises the payment; anyone can broadcast it afterwards.
    crate::co_pilot::gate(
        &seed,
        &crate::co_pilot::ShieldTo::address(req.recipient),
        req.amount,
    )?;
    let (pk, sig65) = req
        .sign_offline(&seed)
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?;
    let sig_hex = hex_encode(&sig65);
    Ok(format!(
        "{:02x}{}:{}",
        pk.scheme as u8, pk.merkle_root, sig_hex
    ))
}

/// Broadcasts an offline-signed `xcrpresigned1_...` transfer over `ParallelLanePay`.
pub fn cli_presigned_broadcast(
    presigned_uri: &str,
    signed_bundle: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let req = PresignedTransfer::from_uri(presigned_uri).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid `xcrpresigned1_...` URI",
        )
    })?;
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
    rpc_call(
        node_addr,
        &NodeRpcRequest::ParallelLanePay {
            tx_id: req.signing_digest(),
            sender: req.sender,
            sender_pubkey,
            recipient: req.recipient,
            lane_id: req.lane_id,
            lane_seq: req.lane_seq,
            amount: req.amount,
            fee: req.fee,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Exports a wallet's `66-hex` `PublicKey` and `64-hex` `Address` for `RestrictedKey` / unregistered `HeldPayment` setup.
pub fn cli_export_pocket_identity(wallet_path: &Path) -> io::Result<(Address, String)> {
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

/// Binds or revokes a restricted key that can never withdraw (`poll`, `trade` or `revoke`).
pub fn cli_bind_restricted_key(
    wallet_path: &Path,
    proxy_pubkey_hex66: &str,
    role_str: &str,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let raw = decode_hex33_cli(proxy_pubkey_hex66).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "pass 66-hex delegate pubkey from `pocket-id`",
        )
    })?;
    let scheme = SignatureScheme::from_u8(raw[0])
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid pubkey scheme"))?;
    let proxy_pubkey = PublicKey {
        scheme,
        merkle_root: Hash32::from_bytes(raw[1..33].try_into().unwrap()),
    };
    let role = match role_str.to_ascii_lowercase().as_str() {
        "revoke" | "0" => KEY_ROLE_REVOKE,
        "poll" | "1" => KEY_ROLE_POLL_ONLY,
        "trade" | "2" => KEY_ROLE_TRADE_ONLY,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "role must be `gov`, `dex`, or `revoke`",
            ));
        }
    };
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (owner, actor_pubkey, tx_id, sig65) =
        sign_restricted_key_bind(&seed, &proxy_pubkey, role, salt)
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
    proxy_wallet_path: &Path,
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
    let (actor_pubkey, tx_id, sig65) = sign_restricted_key_use(
        &proxy_seed,
        &owner,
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
