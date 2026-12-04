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

//! Cold signing: prepare on an online device, sign on an offline one, broadcast online.
//!
//! Every step works in memory for an app that holds the unlocked seed or the watch-only key
//! itself ([`cold_prepare`], [`cli_cold_review_with_seed`], [`cli_cold_sign_offline_with_seed`],
//! [`cold_broadcast`] with a [`ColdTransferBundle`]), and from files for the command line
//! ([`cli_cold_prepare`], [`cli_cold_sign_offline`], [`cli_cold_broadcast`]). Claiming private
//! payments sent to a cold wallet works the same way ([`cold_claim_prepare`],
//! [`ColdClaimBundle`], [`cold_claim_broadcast`]).

use crate::wallet_file::WalletFile;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;
use std::{fs, io};

use crate::node_rpc::rpc_call;
use xcr_crypto::{PublicKey, SignatureScheme, seal_stealth_memo};
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::{
    ColdReplyCollector, ColdReplyProgress, ColdRequestCollector, ColdRequestProgress, ColdReview,
    ColdReviewRecipient, ColdSignError, ColdSignRequest, ColdTransferRequest, LocalHandleBook,
    UnsignedColdTransfer, hex_decode, hex_decode_array, hex_encode_into,
    require_quantum_safe_account,
};
use xcr_types::{Address, Amount, Hash32, Transaction};
use xcr_zk::BulletproofRange64;

use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::resolve_recipient_destination;
use crate::wallet_file::{cli_sidecar_path, load_wallet_seed};

mod claims;

// One group each: the developer site lists the module's items in this order, and rustfmt sorts
// `use` lines that touch.
pub use claims::*;

/// The watch-only 33-byte `PublicKey` (`66` hex chars) of the wallet with `seed` and its
/// Pocket address, for an online watch-only device to prepare cold transfers with.
pub fn cli_export_watch_pubkey_hex_with_seed(seed: &[u8; 32]) -> (Address, String) {
    let kp = xcr_sdk::pocket_keypair(seed);
    (kp.address(), account_key_hex(&kp.public_key()))
}

/// Exports the watch-only 33-byte `PublicKey` (`66` hex chars) of `wallet_path` so an online
/// watch-only device can prepare cold transfers without holding the private seed.
pub fn cli_export_watch_pubkey_hex(wallet_path: &WalletFile) -> io::Result<(Address, String)> {
    Ok(cli_export_watch_pubkey_hex_with_seed(&load_wallet_seed(
        wallet_path,
    )?))
}

/// `scheme ‖ key commitment` as 66 hex characters: the form `export-pubkey` prints.
pub fn account_key_hex(key: &PublicKey) -> String {
    let mut hex66 = String::with_capacity(66);
    hex_encode_into(&mut hex66, &[key.scheme as u8]);
    hex_encode_into(&mut hex66, key.merkle_root.as_bytes());
    hex66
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

fn corrupt(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("corrupt bundle: {what}"),
    )
}

fn refused(e: ColdSignError) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, e.to_string())
}

/// Each text part with its QR code rendered for a terminal.
pub fn with_terminal_qr(parts: Vec<String>) -> Vec<(String, String)> {
    parts
        .into_iter()
        .map(|part| {
            let qr = xcr_sdk::QrCode::encode_str(&part)
                .map(|q| q.to_terminal_unicode())
                .unwrap_or_default();
            (part, qr)
        })
        .collect()
}

/// The online device's half of a prepared cold transfer: the request the offline device signs
/// and the public pieces sent with the signed transfer (its range proof and the announcement
/// that lets the recipient find it). Nothing in it is secret.
///
/// An app keeps it in memory between preparing and broadcasting; the command line saves it as
/// a file ([`Self::to_text`], one item per line, the same file earlier versions wrote).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColdTransferBundle {
    /// The request shown to the offline device: an `xcrunsigned2_` request, or an
    /// `xcrunsigned1_` one in a bundle an earlier version prepared.
    pub request: ColdSignRequest,
    /// The account the transfer spends from: a hybrid or hybrid multisig key.
    pub account_key: PublicKey,
    pub ephemeral_pub: [u8; 32],
    /// The 672-byte range proof for the transfer's value commitment.
    pub bulletproof: Vec<u8>,
    /// The note to the recipient, sealed (empty for none).
    pub encrypted_memo: Vec<u8>,
    pub kem_ciphertext: Vec<u8>,
}

impl ColdTransferBundle {
    /// The transfer the offline device signs.
    pub fn unsigned(&self) -> &UnsignedColdTransfer {
        self.request
            .transfer()
            .expect("a transfer bundle holds a transfer request")
    }

    /// The request as one piece of text.
    pub fn request_uri(&self) -> String {
        self.request.to_uri()
    }

    /// The request as QR parts to show the offline device one after another (three for an
    /// `xcrunsigned2_` request).
    pub fn request_qr_parts(&self) -> Vec<String> {
        match &self.request {
            ColdSignRequest::Transfer(r) => r.to_qr_parts(),
            other => vec![other.to_uri()],
        }
    }

    /// A collector for the offline device's reply to this transfer, for an app that scans its
    /// QR parts one at a time. Hand the transaction it completes to [`cold_submit`].
    pub fn reply_collector(&self) -> io::Result<ColdReplyCollector> {
        ColdReplyCollector::new(
            crate::cli_chain(),
            self.unsigned().clone(),
            self.account_key,
        )
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("air-gapped reply refused: {e}"),
            )
        })
    }

    /// `request\naccount key (66 hex)\nephemeral key\nrange proof\nsealed note\nKEM ciphertext\n`.
    pub fn to_text(&self) -> String {
        let mut out = self.request_uri();
        out.push('\n');
        out.push_str(&account_key_hex(&self.account_key));
        out.push('\n');
        hex_encode_into(&mut out, &self.ephemeral_pub);
        out.push('\n');
        hex_encode_into(&mut out, &self.bulletproof);
        out.push('\n');
        hex_encode_into(&mut out, &self.encrypted_memo);
        out.push('\n');
        hex_encode_into(&mut out, &self.kem_ciphertext);
        out.push('\n');
        out
    }

    /// Reads [`Self::to_text`], including bundles written by earlier versions (with an
    /// `xcrunsigned1_` request).
    pub fn from_text(text: &str) -> io::Result<Self> {
        let mut lines = text.lines();
        let mut next = |what: &str| lines.next().ok_or_else(|| corrupt(what));
        let request = ColdSignRequest::from_uri(next("request")?)
            .ok()
            .filter(|r| r.transfer().is_some())
            .ok_or_else(|| corrupt("invalid unsigned transfer"))?;
        let account_key =
            parse_watch_pubkey_hex(next("pubkey")?).ok_or_else(|| corrupt("invalid pubkey"))?;
        let ephemeral_pub =
            hex_decode_array::<32>(next("eph")?).ok_or_else(|| corrupt("invalid eph"))?;
        let bulletproof = hex_decode(next("bp")?).ok_or_else(|| corrupt("invalid bp"))?;
        let encrypted_memo = hex_decode(next("memo").unwrap_or("")).unwrap_or_default();
        let kem_ciphertext = hex_decode(lines.next().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "bundle has no ML-KEM ciphertext (prepared by an older version)",
            )
        })?)
        .ok_or_else(|| corrupt("invalid kem ciphertext"))?;
        Ok(Self {
            request,
            account_key,
            ephemeral_pub,
            bulletproof,
            encrypted_memo,
            kem_ciphertext,
        })
    }

    /// Saves [`Self::to_text`] to `path`.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        fs::write(path, self.to_text())
    }

    /// Reads a bundle file.
    pub fn load(path: &Path) -> io::Result<Self> {
        Self::from_text(&fs::read_to_string(path)?)
    }
}

/// Online watch-only step 1, in memory: prepares a transfer of `amount` (plus `fee`) from the
/// account `account_key_hex66` (from `export-pubkey` or `multisig-create`) to `recipient_str`
/// as an `xcrunsigned2_` request and its public bundle. Needs no private key. The account must
/// be a hybrid or hybrid multisig account, on every network.
#[allow(clippy::too_many_arguments)]
pub fn cold_prepare(
    account_key_hex66: &str,
    recipient_str: &str,
    amount: Amount,
    fee: Amount,
    memo: &str,
    entropy: [u8; 32],
    node_addr: SocketAddr,
) -> io::Result<ColdTransferBundle> {
    let account_key = parse_watch_pubkey_hex(account_key_hex66).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid 66-hex watch-only pubkey (run `xcr-cli export-pubkey` on cold wallet)",
        )
    })?;
    require_quantum_safe_account(&account_key)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    let from = account_key.to_address();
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

    let (request, output) = ColdTransferRequest::prepare(
        from,
        nonce,
        target_meta,
        final_amount,
        fee,
        &final_memo,
        entropy,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    let (v_commit, bp_proof) =
        BulletproofRange64::prove(final_amount, output.gamma, 64, &output.bulletproof_seed)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "Bulletproof prove failed")
            })?;
    debug_assert_eq!(v_commit.to_bytes(), request.transfer.value_commitment);
    let encrypted_memo = seal_stealth_memo(&output.memo_key, &request.memo);
    Ok(ColdTransferBundle {
        request: ColdSignRequest::Transfer(Box::new(request)),
        account_key,
        ephemeral_pub: output.stealth_output.ephemeral_pub,
        bulletproof: bp_proof.to_bytes(),
        encrypted_memo,
        kem_ciphertext: output.stealth_output.kem_ciphertext,
    })
}

/// Online watch-only step 1: [`cold_prepare`], saving the public bundle to `bundle_path`.
/// Returns the request (`xcrunsigned2_...`) and its QR codes rendered for a terminal, one
/// after another.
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
    let bundle = cold_prepare(
        sender_pubkey_hex66,
        recipient_str,
        amount,
        fee,
        memo,
        entropy,
        node_addr,
    )?;
    bundle.save(bundle_path)?;
    let parts = with_terminal_qr(bundle.request_qr_parts());
    let n = parts.len();
    let qr = parts
        .iter()
        .enumerate()
        .map(|(i, (part, qr))| format!("--- QR code {} of {n} ---\n{qr}\n{part}", i + 1))
        .collect::<Vec<_>>()
        .join("\n\n");
    Ok((bundle.request_uri(), qr))
}

/// What the air-gapped device shows after signing a cold request.
#[derive(Clone, Debug)]
pub struct ColdSignOutput {
    /// What was signed, in plain words, as the review screen showed it.
    pub review: ColdReview,
    /// The request that was signed.
    pub request: ColdSignRequest,
    /// The whole reply as one piece of text (`xcrsigned2_...` or `xcrclaimsig1_...`), for a
    /// file or copy and paste.
    pub reply: String,
    /// The same reply as QR codes to show one after another: each `xcrpart1_...` part and its
    /// terminal rendering. A full hybrid signature is far too long for one QR code.
    pub qr_parts: Vec<(String, String)>,
}

impl ColdSignOutput {
    /// The transfer that was signed (`None` for a claim).
    pub fn unsigned(&self) -> Option<&UnsignedColdTransfer> {
        self.request.transfer()
    }
}

/// Reads a request given as text: a whole request of any kind, or all its `xcrpart1_` QR parts
/// in any order, separated by spaces, commas or new lines. An app scanning parts one at a time
/// uses an [`xcr_sdk::ColdRequestCollector`] instead.
pub fn read_cold_request(text: &str) -> io::Result<ColdSignRequest> {
    let mut collector = ColdRequestCollector::new();
    match collector
        .add(text)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?
    {
        ColdRequestProgress::Complete(request) => Ok(request),
        ColdRequestProgress::Partial { have, count } => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("the request is incomplete: {have} of {count} QR parts given"),
        )),
    }
}

/// The wallet's saved contacts (its `aliases` sidecar), which name recipients on the review.
fn wallet_contacts(wallet_path: &Path) -> LocalHandleBook {
    LocalHandleBook::load(&cli_sidecar_path(wallet_path, "aliases"))
}

/// Air-gapped review, before the owner decides: checks `request_text` as far as this device can
/// and describes it in plain words ([`ColdReview::lines`]): who it pays as the owner would
/// recognise them (a name from `contacts`, or the recipient's short code), the amount, fee and
/// total, and [`xcr_sdk::RECIPIENT_NOT_CHECKED`] for an `xcrunsigned1_` request. A changed
/// request is refused here (`PermissionDenied`). Nothing is signed.
pub fn cli_cold_review_with_seed(
    seed: &[u8; 32],
    request_text: &str,
    contacts: Option<&LocalHandleBook>,
) -> io::Result<ColdReview> {
    read_cold_request(request_text)?
        .review(seed, contacts)
        .map_err(refused)
}

/// [`cli_cold_review_with_seed`] for the wallet at `wallet_path`, with its saved contacts.
pub fn cli_cold_review(wallet_path: &WalletFile, request_text: &str) -> io::Result<ColdReview> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_cold_review_with_seed(&seed, request_text, Some(&wallet_contacts(wallet_path)))
}

/// Air-gapped step 2 with an unlocked seed (zero network sockets): checks and signs a request.
///
/// - `xcrunsigned2_`: the recipient is checked; the new-recipient shield
///   ([`crate::co_pilot::gate`]) judges the payment to that recipient, and remembers them once
///   it is signed.
/// - `xcrunsigned1_`: signed as before, with the recipient not checked; the shield judges it
///   as a payment to someone new.
/// - `xcrclaimreq1_`: claims of this wallet's private payments into its own Pocket, signed
///   with its stealth spend key.
pub fn cli_cold_sign_offline_with_seed(
    seed: &[u8; 32],
    request_text: &str,
    contacts: Option<&LocalHandleBook>,
) -> io::Result<ColdSignOutput> {
    let request = read_cold_request(request_text)?;
    let review = request.review(seed, contacts).map_err(refused)?;
    let (short_code, private_address) = match &review.recipient {
        ColdReviewRecipient::Private {
            contact,
            short_code,
            private_address,
        } => (
            Some(contact.clone().unwrap_or_else(|| short_code.clone())),
            Some(private_address.clone()),
        ),
        _ => (None, None),
    };
    let shield_to = crate::co_pilot::ShieldTo {
        text: short_code.as_deref(),
        private: private_address.as_deref(),
        address: None,
    };
    if request.transfer().is_some() {
        crate::co_pilot::gate(seed, &shield_to, review.amount)?;
    }
    let (review, signature) = request
        .sign_offline(&crate::cli_chain(), seed, contacts)
        .map_err(refused)?;
    if review.recipient_checked() && request.transfer().is_some() {
        crate::co_pilot::remember_paid(seed, &shield_to);
    }
    Ok(ColdSignOutput {
        review,
        reply: signature.to_uri(),
        qr_parts: with_terminal_qr(signature.to_qr_parts()),
        request,
    })
}

/// Air-gapped step 2: [`cli_cold_sign_offline_with_seed`] for the wallet at `wallet_path`, with
/// its saved contacts.
pub fn cli_cold_sign_offline(
    wallet_path: &WalletFile,
    request_text: &str,
) -> io::Result<ColdSignOutput> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_cold_sign_offline_with_seed(&seed, request_text, Some(&wallet_contacts(wallet_path)))
}

/// Online watch-only step 3, in memory: checks the air-gapped device's reply against `bundle`
/// and broadcasts it.
///
/// `signed_reply` is the whole `xcrsigned2_...` reply, or its `xcrpart1_...` QR parts in any
/// order, separated by spaces, commas or new lines. Nothing is sent unless the reply answers the
/// prepared transfer and carries a valid hybrid (or hybrid multisig) signature for its account;
/// `xcrsigned1_` replies are refused.
pub fn cold_broadcast(
    bundle: &ColdTransferBundle,
    signed_reply: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let refused = |e: ColdSignError| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("air-gapped reply refused: {e}"),
        )
    };
    let mut collector = bundle.reply_collector()?;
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
    cold_submit(bundle, tx, node_addr)
}

/// Sends a transaction a [`ColdTransferBundle::reply_collector`] completed, with the bundle's
/// range proof, then announces the output so the recipient finds it.
pub fn cold_submit(
    bundle: &ColdTransferBundle,
    tx: Transaction,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let unsigned = bundle.unsigned();
    if tx.kind != unsigned.to_transaction_kind() {
        return Err(refused(ColdSignError::DifferentTransfer));
    }
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::SubmitBulletproofFastPay {
            tx,
            value_commitment: unsigned.value_commitment,
            bulletproof_672: bundle.bulletproof.clone(),
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    if matches!(resp, NodeRpcResponse::FastPayReceipt { accepted: true, .. }) {
        let _ = rpc_call(
            node_addr,
            &NodeRpcRequest::AnnounceStealthOutputV2 {
                one_time_address: unsigned.to_stealth,
                ephemeral_pub: bundle.ephemeral_pub,
                view_tag: unsigned.stealth_view_tag,
                encrypted_memo: bundle.encrypted_memo.clone(),
                kem_ciphertext: bundle.kem_ciphertext.clone(),
            },
            Duration::from_millis(2_500),
        );
    }
    Ok(resp)
}

/// Online watch-only step 3: [`cold_broadcast`] with the bundle saved at `bundle_path`.
pub fn cli_cold_broadcast(
    bundle_path: &Path,
    signed_reply: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    cold_broadcast(
        &ColdTransferBundle::load(bundle_path)?,
        signed_reply,
        node_addr,
    )
}
