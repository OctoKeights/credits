// SPDX-License-Identifier: Apache-2.0

//! Cold signing: prepare on an online device, sign on an offline one, broadcast online.

use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;
use std::{fs, io};

use crate::node_rpc::rpc_call;
use xcr_crypto::{
    Scalar, SignatureScheme, derive_stealth_output, domain_hash, encrypt_stealth_memo,
};
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::{
    ColdReplyCollector, ColdReplyProgress, UnsignedColdTransfer, hex_decode, hex_decode_array,
    hex_encode_into, require_quantum_safe_account,
};
use xcr_types::{Address, Amount, Hash32};
use xcr_zk::BulletproofRange64;

use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::resolve_recipient_destination;
use crate::wallet_file::load_wallet_seed;

/// Exports the watch-only 33-byte `PublicKey` (`66` hex chars) of `wallet_path` so an online
/// watch-only device can prepare `xcrunsigned1_` QR codes without holding the private seed.
pub fn cli_export_watch_pubkey_hex(wallet_path: &Path) -> io::Result<(Address, String)> {
    let master = load_wallet_seed(wallet_path)?;
    let kp = xcr_sdk::pocket_keypair(&master);
    let pk = kp.public_key();
    let hex66 = format!("{:02x}{}", pk.scheme as u8, pk.merkle_root.to_hex());
    Ok((kp.address(), hex66))
}

pub(crate) fn parse_watch_pubkey_hex(hex66: &str) -> Option<xcr_crypto::PublicKey> {
    let raw = hex_decode_array::<33>(hex66.trim())?;
    let scheme = SignatureScheme::from_u8(raw[0])?;
    let root: [u8; 32] = raw[1..33].try_into().ok()?;
    Some(xcr_crypto::PublicKey {
        scheme,
        merkle_root: Hash32::from_bytes(root),
    })
}

/// Online Watch-Only Step 1: Prepares an `xcrunsigned1_` QR request + public `672B` Bulletproof
/// bundle file without needing any private key! The account must be a hybrid or hybrid multisig
/// account, on every network: a transfer from any other kind of account is never prepared.
#[allow(clippy::too_many_arguments)]
pub fn cli_cold_prepare(
    sender_pubkey_hex66: &str,
    recipient_str: &str,
    amount: Amount,
    fee: Amount,
    memo: &str,
    entropy: [u8; 32],
    bundle_path: &Path,
    node_addr: SocketAddr,
) -> io::Result<(String, String)> {
    let sender_pk = parse_watch_pubkey_hex(sender_pubkey_hex66).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid 66-hex watch-only pubkey (run `xcr-cli export-pubkey` on cold wallet)",
        )
    })?;
    require_quantum_safe_account(&sender_pk)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    let from = sender_pk.to_address();
    let NodeRpcResponse::PocketInfo {
        found: true, nonce, ..
    } = rpc_call(
        node_addr,
        &NodeRpcRequest::GetPocket { address: from },
        DEFAULT_RPC_TIMEOUT,
    )?
    else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "sender Pocket not registered on node",
        ));
    };

    let (target_meta, uri_amt, uri_memo) =
        resolve_recipient_destination(None, recipient_str, node_addr)?;
    let final_amount = uri_amt.filter(|a| !a.is_zero()).unwrap_or(amount);
    let final_memo = if !memo.trim().is_empty() {
        memo.trim().to_owned()
    } else {
        uri_memo.unwrap_or_default()
    };

    let (stealth_out, shared_secret) =
        derive_stealth_output(&target_meta, &entropy).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "recipient stealth address has an invalid ML-KEM key",
            )
        })?;
    let gamma =
        Scalar::hash_from_parts("XCR.COLD.GAMMA.V1", &[&shared_secret, &nonce.to_le_bytes()]);
    let bp_seed = domain_hash("XCR.COLD.BP.V1", &[&shared_secret, &nonce.to_le_bytes()]).0;
    let (v_commit, bp_proof) = BulletproofRange64::prove(final_amount, gamma, 64, &bp_seed)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Bulletproof prove failed"))?;
    let bp_bytes = bp_proof.to_bytes();
    let enc_memo = encrypt_stealth_memo(&shared_secret, &final_memo);

    let unsigned = UnsignedColdTransfer {
        from,
        to_stealth: stealth_out.one_time_address,
        stealth_view_tag: stealth_out.view_tag,
        amount: final_amount,
        fee,
        nonce,
        value_commitment: v_commit.to_bytes(),
    };
    let unsigned_uri = unsigned.to_uri();
    let qr_str = unsigned
        .to_qr_code()
        .map(|q| q.to_terminal_unicode())
        .unwrap_or_default();

    // Persist public-only bundle
    // (`unsigned_uri\nsender_pubkey_hex66\neph_hex\nbp_hex\nmemo_hex\nkem_ciphertext_hex`):
    let mut bundle_txt = String::with_capacity(
        unsigned_uri.len()
            + 66
            + 64
            + bp_bytes.len() * 2
            + enc_memo.len() * 2
            + stealth_out.kem_ciphertext.len() * 2
            + 8,
    );
    bundle_txt.push_str(&unsigned_uri);
    bundle_txt.push('\n');
    bundle_txt.push_str(sender_pubkey_hex66.trim());
    bundle_txt.push('\n');
    bundle_txt.push_str(&Hash32::from_bytes(stealth_out.ephemeral_pub).to_hex());
    bundle_txt.push('\n');
    hex_encode_into(&mut bundle_txt, &bp_bytes);
    bundle_txt.push('\n');
    hex_encode_into(&mut bundle_txt, &enc_memo);
    bundle_txt.push('\n');
    hex_encode_into(&mut bundle_txt, &stealth_out.kem_ciphertext);
    bundle_txt.push('\n');
    fs::write(bundle_path, bundle_txt)?;
    Ok((unsigned_uri, qr_str))
}

/// What the air-gapped device shows after signing a cold transfer.
#[derive(Clone, Debug)]
pub struct ColdSignOutput {
    /// The transfer that was signed, for review.
    pub unsigned: UnsignedColdTransfer,
    /// The whole reply as one piece of text (`xcrsigned2_...`), for a file or copy and paste.
    pub reply: String,
    /// The same reply as QR codes to show one after another: each `xcrpart1_...` part and its
    /// terminal rendering. A full hybrid signature is far too long for one QR code.
    pub qr_parts: Vec<(String, String)>,
}

/// Air-Gapped Offline Step 2: Signs `xcrunsigned1_...` completely offline (`0` sockets opened)
/// with the wallet's hybrid Schnorr + ML-DSA-65 key.
pub fn cli_cold_sign_offline(wallet_path: &Path, unsigned_uri: &str) -> io::Result<ColdSignOutput> {
    let unsigned = UnsignedColdTransfer::from_uri(unsigned_uri).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid `xcrunsigned1_` URI payload",
        )
    })?;
    let master = load_wallet_seed(wallet_path)?;
    // A prepared transfer names only a one-time address, so the shield can't know the
    // recipient: it judges the amount as a payment to someone new.
    crate::co_pilot::gate(
        &master,
        &crate::co_pilot::ShieldTo::nobody(),
        unsigned.amount,
    )?;
    let signed = unsigned
        .sign_offline(&crate::cli_chain(), &master)
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))?;
    let qr_parts = signed
        .to_qr_parts()
        .into_iter()
        .map(|part| {
            let qr = xcr_sdk::QrCode::encode_str(&part)
                .map(|q| q.to_terminal_unicode())
                .unwrap_or_default();
            (part, qr)
        })
        .collect();
    Ok(ColdSignOutput {
        reply: signed.to_uri(),
        unsigned,
        qr_parts,
    })
}

/// Online Watch-Only Step 3: Verifies the air-gapped device's reply against the public bundle
/// and broadcasts in 1 RTT!
///
/// `signed_reply` is the whole `xcrsigned2_...` reply, or its `xcrpart1_...` QR parts in any
/// order, separated by spaces, commas or new lines. Nothing is sent unless the reply answers the
/// prepared transfer and carries a valid hybrid (or hybrid multisig) signature for its account;
/// `xcrsigned1_` replies are refused.
pub fn cli_cold_broadcast(
    bundle_path: &Path,
    signed_reply: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let raw = fs::read_to_string(bundle_path)?;
    let mut lines = raw.lines();
    let u_uri = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "corrupt bundle"))?;
    let pk_hex = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "corrupt bundle"))?;
    let eph_hex = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "corrupt bundle"))?;
    let bp_hex = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "corrupt bundle"))?;
    let memo_hex = lines.next().unwrap_or("");
    let kem_hex = lines.next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "bundle has no ML-KEM ciphertext (prepared by an older version)",
        )
    })?;

    let unsigned = UnsignedColdTransfer::from_uri(u_uri)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid unsigned in bundle"))?;
    let sender_pk = parse_watch_pubkey_hex(pk_hex)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid pubkey in bundle"))?;
    let refused = |e: xcr_sdk::ColdSignError| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("air-gapped reply refused: {e}"),
        )
    };
    let mut collector = ColdReplyCollector::new(crate::cli_chain(), unsigned.clone(), sender_pk)
        .map_err(refused)?;
    let tx = match collector
        .add(&signed_reply.replace(',', " "))
        .map_err(refused)?
    {
        ColdReplyProgress::Complete(tx) => *tx,
        ColdReplyProgress::Partial { have, count } => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("the reply is incomplete: {have} of {count} QR parts given"),
            ));
        }
    };

    let ephemeral_pub = hex_decode_array::<32>(eph_hex)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid eph in bundle"))?;
    let bulletproof_672 = hex_decode(bp_hex)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid bp in bundle"))?;
    let encrypted_memo = hex_decode(memo_hex).unwrap_or_default();
    let kem_ciphertext = hex_decode(kem_hex).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid kem ciphertext in bundle",
        )
    })?;

    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::SubmitBulletproofFastPay {
            tx,
            value_commitment: unsigned.value_commitment,
            bulletproof_672,
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    if matches!(resp, NodeRpcResponse::FastPayReceipt { accepted: true, .. }) {
        let _ = rpc_call(
            node_addr,
            &NodeRpcRequest::AnnounceStealthOutputV2 {
                one_time_address: unsigned.to_stealth,
                ephemeral_pub,
                view_tag: unsigned.stealth_view_tag,
                encrypted_memo,
                kem_ciphertext,
            },
            Duration::from_millis(2_500),
        );
    }
    Ok(resp)
}
