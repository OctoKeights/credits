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

//! Balance and ordinary payments: sending with a range proof and resolving who a recipient is.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use crate::node_rpc::rpc_call;
use xcr_crypto::{
    Scalar, StealthMetaAddress, derive_stealth_output_with_memo_key, domain_hash, seal_stealth_memo,
};
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::{EncryptedActivityLog, HandleLookup, LocalHandleBook, resolve_stealth_target};
use xcr_types::{Address, Amount, Hash32, Transaction, TransactionKind};
use xcr_zk::BulletproofRange64;

use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::wallet_file::{cli_sidecar_path, load_wallet_seed};

/// Queries the live `Pocket` balance and `nonce` for `wallet_path` from `node_addr`.
pub fn cli_get_balance(
    wallet_path: &WalletFile,
    node_addr: SocketAddr,
) -> io::Result<(Address, NodeRpcResponse)> {
    let master = load_wallet_seed(wallet_path)?;
    let kp = xcr_sdk::pocket_keypair(&master);
    let address = kp.address();
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::GetPocket { address },
        DEFAULT_RPC_TIMEOUT,
    )?;
    Ok((address, resp))
}

/// Builds a signed 1-RTT `FastTransfer` + **672-byte 64-bit Logarithmic Bulletproof**,
/// sends it over UDP to `node_addr`, and returns the finalized WAL receipt.
pub fn cli_send_bulletproof_payment(
    wallet_path: &WalletFile,
    recipient_tag: &[u8],
    amount: Amount,
    fee: Amount,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    cli_send_bulletproof_payment_with_memo(wallet_path, recipient_tag, amount, fee, "", node_addr)
}

/// Resolves a recipient to a stealth address via [`xcr_sdk::resolve_stealth_target`], the one
/// resolver every wallet shares, supplying the wallet's saved contacts and an on-chain
/// `@handle` lookup against `node_addr`.
///
/// Unrecognised text is an error (`InvalidInput`); it is never hashed into an address. Public
/// `address:…` / raw-hex pockets are paid with `pay-free` ([`cli_free_transfer_with_seed`]).
pub fn resolve_recipient_destination(
    wallet_path: Option<&Path>,
    recipient_str: &str,
    node_addr: SocketAddr,
) -> io::Result<(StealthMetaAddress, Option<Amount>, Option<String>)> {
    let contacts = wallet_path.map(|wp| LocalHandleBook::load(&cli_sidecar_path(wp, "aliases")));
    let mut lookup = |name: &str| lookup_onchain_handle(name, node_addr);
    let t = resolve_stealth_target(recipient_str, contacts.as_ref(), &mut lookup)?;
    Ok((t.meta, t.amount, t.memo))
}

/// Asks a node for an on-chain `@handle`'s stealth address, or for the published address a
/// short code (`xcrsid1_`) names. The caller checks a short code's result against its hash.
pub fn lookup_onchain_handle(name: &str, node_addr: SocketAddr) -> io::Result<HandleLookup> {
    if let Some(id) = xcr_crypto::parse_stealth_short_code(name) {
        return lookup_stealth_short_code(id, node_addr);
    }
    match rpc_call(
        node_addr,
        &NodeRpcRequest::ResolveHandle {
            name: name.to_owned(),
        },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::HandleResolution {
            found: true,
            stealth_uri,
            ..
        } => Ok(HandleLookup::Found { stealth_uri }),
        NodeRpcResponse::HandleResolution { .. } => Ok(HandleLookup::NotFound),
        other => Err(io::Error::other(format!("unexpected reply: {other:?}"))),
    }
}

/// Fetches a published stealth address by id. On a miss the node asks its peers, so this waits
/// briefly and asks once more before reporting it missing.
pub(crate) fn lookup_stealth_short_code(
    id: Hash32,
    node_addr: SocketAddr,
) -> io::Result<HandleLookup> {
    for attempt in 0..2 {
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(700));
        }
        if let NodeRpcResponse::StealthAddressLookup { meta_bytes, .. } = rpc_call(
            node_addr,
            &NodeRpcRequest::LookupStealthAddress { id },
            DEFAULT_RPC_TIMEOUT,
        )? && let Some(meta) = StealthMetaAddress::from_bytes(&meta_bytes)
        {
            return Ok(HandleLookup::Found {
                stealth_uri: meta.to_uri(),
            });
        }
    }
    Ok(HandleLookup::NotFound)
}

/// Builds a signed 1-RTT `FastTransfer` + `672B` Bulletproof with an optional end-to-end encrypted
/// stealth memo (`<= 64` UTF-8 bytes), supporting `xcr:` URIs and `@handle` resolution.
pub fn cli_send_bulletproof_payment_with_memo(
    wallet_path: &WalletFile,
    recipient_tag: &[u8],
    amount: Amount,
    fee: Amount,
    memo: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let master = load_wallet_seed(wallet_path)?;
    send_bulletproof_payment_with_memo_inner(
        &master,
        Some(wallet_path),
        recipient_tag,
        amount,
        fee,
        memo,
        node_addr,
        true,
    )
}

/// In-memory seed variant of [`cli_send_bulletproof_payment_with_memo`] (`0` temporary key files).
pub fn cli_send_bulletproof_payment_with_memo_with_seed(
    seed: &[u8; 32],
    recipient_tag: &[u8],
    amount: Amount,
    fee: Amount,
    memo: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    send_bulletproof_payment_with_memo_inner(
        seed,
        None,
        recipient_tag,
        amount,
        fee,
        memo,
        node_addr,
        true,
    )
}

/// `guard` is true for every payment the owner chose: it then passes the new-recipient shield's
/// gate ([`crate::co_pilot::gate`]) before anything is signed, and a wallet opened with a duress
/// PIN raises its silent SOS about it ([`crate::silent_sos::observe`]). Only protocol traffic
/// goes out with it false: the co-pilot's own notes, which carry a few bits, and the silent
/// SOS's carrier and courier payments.
#[allow(clippy::too_many_arguments)]
pub(crate) fn send_bulletproof_payment_with_memo_inner(
    master: &[u8; 32],
    wallet_path_opt: Option<&Path>,
    recipient_tag: &[u8],
    amount: Amount,
    fee: Amount,
    memo: &str,
    node_addr: SocketAddr,
    guard: bool,
) -> io::Result<NodeRpcResponse> {
    // Protocol traffic is not a payment anyone was made to send: no silent SOS about it.
    let _quiet = (!guard).then(crate::silent_sos::quiet);
    let mut kp = xcr_sdk::pocket_keypair(master);
    let from = kp.address();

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
            "wallet Pocket is not registered on target node",
        ));
    };

    let recipient = std::str::from_utf8(recipient_tag).map_err(|_| {
        io::Error::from(xcr_sdk::ResolveError::Unrecognized(
            "<non-UTF-8 bytes>".into(),
        ))
    })?;
    let (target_meta, uri_amount, uri_memo) =
        resolve_recipient_destination(wallet_path_opt, recipient, node_addr)?;
    let final_amount = uri_amount.filter(|a| !a.is_zero()).unwrap_or(amount);
    let private_address = target_meta.to_uri();
    let shield_to = crate::co_pilot::ShieldTo {
        text: Some(recipient),
        private: Some(&private_address),
        address: None,
    };
    if guard {
        crate::co_pilot::gate(master, &shield_to, final_amount)?;
    }
    let final_memo = if !memo.trim().is_empty() {
        memo.trim().to_owned()
    } else {
        uri_memo.unwrap_or_default()
    };

    let eph_seed = domain_hash(
        "XCR.CLI.EPH.V1",
        &[master, &nonce.to_le_bytes(), recipient_tag],
    )
    .0;
    let (stealth_out, _kdf, memo_key) =
        derive_stealth_output_with_memo_key(&target_meta, &eph_seed).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "recipient stealth address has an invalid ML-KEM or X25519 key",
            )
        })?;

    // Blinding and proof seed come from the per-output memo key, never from `kdf`, which the
    // recipient publishes when claiming (XCR-07).
    let gamma = Scalar::hash_from_parts("XCR.CLI.BP_GAMMA.V2", &[&memo_key, &nonce.to_le_bytes()]);
    let bp_seed = domain_hash("XCR.CLI.BP_SEED.V2", &[&memo_key, &nonce.to_le_bytes()]).0;
    let (v_commit, bp_proof) = BulletproofRange64::prove(final_amount, gamma, 64, &bp_seed)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Bulletproof prove failed"))?;
    let bp_bytes = bp_proof.to_bytes();
    debug_assert_eq!(bp_bytes.len(), BulletproofRange64::SERIALIZED_SIZE_64BIT);

    let commitment_hash = domain_hash("XCR.CLI.COMMIT_TAG.V1", &[&v_commit.to_bytes()]);
    let kind = TransactionKind::FastTransfer {
        from,
        to_stealth: stealth_out.one_time_address,
        stealth_view_tag: stealth_out.view_tag,
        amount: final_amount,
        fee,
        nonce,
        commitment: commitment_hash,
        innocence_nullifier: None,
    };
    let (tx_id, sig_bytes) = xcr_sdk::sign_fast_transfer(&crate::cli_chain(), &mut kp, &kind);

    let req = NodeRpcRequest::SubmitBulletproofFastPay {
        tx: Transaction {
            id: tx_id,
            kind,
            signature_bytes: sig_bytes,
        },
        value_commitment: v_commit.to_bytes(),
        bulletproof_672: bp_bytes,
    };
    let resp = rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)?;
    if let NodeRpcResponse::FastPayReceipt {
        accepted: true,
        tx_id,
        ..
    } = &resp
    {
        if guard {
            crate::co_pilot::remember_paid(master, &shield_to);
        }
        let encrypted_memo = seal_stealth_memo(&memo_key, &final_memo);
        let _ = rpc_call(
            node_addr,
            &NodeRpcRequest::AnnounceStealthOutputV2 {
                one_time_address: stealth_out.one_time_address,
                ephemeral_pub: stealth_out.ephemeral_pub,
                view_tag: stealth_out.view_tag,
                encrypted_memo,
                kem_ciphertext: stealth_out.kem_ciphertext.clone(),
            },
            Duration::from_millis(2_500),
        );
        if let Some(wp) = wallet_path_opt {
            EncryptedActivityLog::append_and_persist(
                &cli_sidecar_path(wp, "history"),
                master,
                "sent",
                final_amount,
                tx_id.to_hex(),
                &final_memo,
            );
        }
    }
    Ok(resp)
}

/// Resolves a full `Address`: `address:…` text, raw 64-hex, or (legacy short hex) via
/// `InspectQuery` RPC when the string is an unambiguous hex prefix of a registered pocket.
pub fn cli_resolve_pocket_address(addr_str: &str, node_addr: SocketAddr) -> io::Result<Address> {
    let trimmed = addr_str.trim();
    if xcr_crypto::is_node_address_text(trimmed) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "that identifies a node, so it can't be paid. Pay an address:… string (or raw 64 hex)",
        ));
    }
    if let Some(addr) = xcr_crypto::parse_payable_address(trimmed) {
        return Ok(addr);
    }
    let hex_candidate = trimmed;
    if trimmed.starts_with('@') || trimmed.to_ascii_lowercase().ends_with(".xcr") {
        let canon = xcr_sdk::normalize_xcr_handle(trimmed).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid @handle `{trimmed}`"),
            )
        })?;
        return match rpc_call(
            node_addr,
            &NodeRpcRequest::ResolveHandle {
                name: trimmed.to_owned(),
            },
            DEFAULT_RPC_TIMEOUT,
        )? {
            NodeRpcResponse::HandleResolution {
                found: true,
                normalized_name,
                owner,
                ..
            } if normalized_name.eq_ignore_ascii_case(&canon) && owner != Address([0u8; 32]) => {
                Ok(owner)
            }
            NodeRpcResponse::HandleResolution { .. } => Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("handle `{trimmed}` is not registered"),
            )),
            other => Err(io::Error::other(format!(
                "unexpected ResolveHandle reply: {other:?}"
            ))),
        };
    }
    if let Ok(NodeRpcResponse::InspectResult {
        kind: 1, address, ..
    }) = rpc_call(
        node_addr,
        &NodeRpcRequest::InspectQuery {
            query: trimmed.to_owned(),
        },
        DEFAULT_RPC_TIMEOUT,
    ) {
        let lower = hex_candidate.to_ascii_lowercase();
        let full_hex = Hash32(address.0).to_hex();
        let prefix_matches = (!lower.is_empty()
            && lower.bytes().all(|b| b.is_ascii_hexdigit())
            && full_hex.starts_with(&lower))
            || address.short_hex().eq_ignore_ascii_case(trimmed);
        if prefix_matches {
            return Ok(address);
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "RPC returned mismatched Pocket address {} for query `{trimmed}`",
                address.short_hex()
            ),
        ));
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("could not resolve registered Pocket address `{trimmed}`"),
    ))
}
