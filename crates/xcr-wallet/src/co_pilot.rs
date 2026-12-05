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

//! **The new-recipient shield and the co-pilot** for every wallet: `xcr-cli`, Credits Desktop
//! and Credits Mobile. The rules and the sealed book are `xcr_sdk::co_pilot`; this module does
//! the sending, scanning and cancelling.
//!
//! **One gate.** Every function in this crate that moves the wallet's XCR to someone else, or
//! into a link or code someone else can collect, calls [`gate`] before it signs. With the
//! shield on, [`gate`] refuses a payment that must be cancellable, so no send path can be used
//! to walk around the shield. The paths that can turn such a payment into a cancellable send
//! do so first, through [`shield_route`] (or [`send_with_shield`], which also sends the instant
//! case); the rest refuse it and say how to send it instead.
//!
//! **Where the settings live.** In a sealed file next to the wallet (`<wallet>.copilot` for
//! `xcr-cli`). A wallet's file is found through [`register_shield_store`], which
//! [`crate::load_wallet_seed`] calls for a wallet file by itself; an app that holds a seed
//! without a wallet file registers its own path once after unlocking.
//!
//! **The co-pilot** gets an encrypted note for each shielded send: two encrypted memos, each
//! riding on a private payment of a few bits to the co-pilot's private address (the
//! network only stores a memo next to a funded output). The co-pilot's wallet reads them with
//! [`sync`], checks them against the network, and can ask for a send to be undone
//! ([`request_undo`]); the owner's wallet shows the request ([`sync`], then
//! `CoPilotBook::open_undo_requests`) and undoes the send with [`cancel_shielded`]. A
//! co-pilot holding an undo code (`xcrundo1_…`, [`undo_code_for`]) can undo that one send
//! directly with [`undo_with_code`].

use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use xcr_crypto::domain_hash;
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::cancellable_sends::{CancellableStatus, SignedCancellableSend, window_label};
use xcr_sdk::co_pilot::{
    ChangeOutcome, CoPilot, CoPilotBook, CoPilotMemo, ReceivedNote, ShieldDecision, ShieldPolicy,
    ShieldReason, ShieldedSend, UndoCode, clamp_window,
};
use xcr_sdk::{EncryptedActivityLog, hex_encode};
use xcr_types::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};

use crate::cancellable::{
    cancel_send_with_seed, cancellable_recipient, list_pending, receipt_message,
    send_cancellable_with_seed, send_outcome,
};
use crate::node_rpc::{DEFAULT_RPC_TIMEOUT, rpc_call};
use crate::safe_send::{SafeSendError, SafeSendOutcome, cli_send_to_recipient_with_seed};
use crate::transfers::{
    cli_resolve_pocket_address, lookup_onchain_handle, send_bulletproof_payment_with_memo_inner,
};
use crate::wallet_file::{cli_network, cli_sidecar_path};

/// The sidecar extension of a wallet file's shield and co-pilot book.
pub const CO_PILOT_SIDECAR: &str = "copilot";

/// What a note or a request to undo carries besides its memo. The network only keeps a memo
/// next to a funded private output, and collecting an output costs the base fee, so the carrier
/// is one bit more than that: the receiver's wallet can collect it, which clears the note off
/// the network.
pub const NOTE_CARRIER_BITS: u64 = MIN_BASE_FEE_BITS + 1;

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn refused(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, msg.into())
}

// ---------------------------------------------------------------------------------------------
// Where each wallet's book lives
// ---------------------------------------------------------------------------------------------

static STORES: Mutex<Vec<([u8; 32], PathBuf)>> = Mutex::new(Vec::new());

fn store_id(seed: &[u8; 32]) -> [u8; 32] {
    domain_hash("XCR.COPILOT.STORE_ID.V1", &[seed]).0
}

/// Tells this process where the wallet with `seed` keeps its shield and co-pilot book. Every
/// send from that wallet is then checked against it. Registering again replaces the path.
pub fn register_shield_store(seed: &[u8; 32], path: PathBuf) {
    let id = store_id(seed);
    if let Ok(mut stores) = STORES.lock() {
        stores.retain(|(k, _)| *k != id);
        stores.push((id, path));
    }
}

/// The book of the wallet with `seed`, if one was registered.
pub fn shield_store(seed: &[u8; 32]) -> Option<PathBuf> {
    let id = store_id(seed);
    STORES
        .lock()
        .ok()?
        .iter()
        .find(|(k, _)| *k == id)
        .map(|(_, p)| p.clone())
}

/// The book next to the wallet file at `wallet_path`, on this run's network.
pub fn cli_co_pilot_path(wallet_path: &Path) -> PathBuf {
    cli_sidecar_path(wallet_path, CO_PILOT_SIDECAR)
}

/// The sidecar extension of the second book beside a wallet file that holds two wallets.
pub const CO_PILOT_SECOND_SIDECAR: &str = "copilot2";

/// The book of the wallet with `seed` that the file at `wallet_path` opens to.
///
/// A wallet file with a duress PIN opens to two wallets, the owner's and the decoy, and each
/// keeps its own book: neither can read the other's. Whichever of them writes a book first has
/// [`cli_co_pilot_path`]; the other, finding there a book it can't open, has the second. Without
/// this the wallet that came second could send nothing at all, and would say why. A wallet
/// file that holds one wallet has the first book only, and one it can't read stops every
/// payment, as before.
///
/// Two books beside one wallet file show that it holds two wallets. Hiding that needs the two
/// books in one file of a fixed size, as the wallet file itself is.
pub fn cli_co_pilot_path_for(wallet_path: &Path, seed: &[u8; 32]) -> PathBuf {
    let first = cli_co_pilot_path(wallet_path);
    let holds_two =
        std::fs::read(wallet_path).is_ok_and(|raw| xcr_sdk::is_paired_wallet_bytes(&raw));
    let not_ours =
        CoPilotBook::load(&first, seed).is_err_and(|e| e.kind() == io::ErrorKind::InvalidData);
    if holds_two && not_ours {
        cli_sidecar_path(wallet_path, CO_PILOT_SECOND_SIDECAR)
    } else {
        first
    }
}

/// Reads the book at `path`, with any change whose wait has passed moved into force.
pub fn load_book(path: &Path, seed: &[u8; 32]) -> io::Result<CoPilotBook> {
    let mut book = CoPilotBook::load(path, seed)?;
    book.settle(now_unix());
    Ok(book)
}

/// Loads the book, lets `change` edit it, and saves it.
fn update_book<T>(
    path: &Path,
    seed: &[u8; 32],
    change: impl FnOnce(&mut CoPilotBook) -> T,
) -> io::Result<T> {
    let mut book = load_book(path, seed)?;
    let out = change(&mut book);
    book.save(path, seed)?;
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// The gate
// ---------------------------------------------------------------------------------------------

/// Who a payment goes to, in every form the caller has.
#[derive(Clone, Copy, Debug, Default)]
pub struct ShieldTo<'a> {
    /// What the owner typed or scanned: an address, an @handle, a private address.
    pub text: Option<&'a str>,
    /// The private address (`address/private:…`) it resolved to.
    pub private: Option<&'a str>,
    /// The public address it resolved to.
    pub address: Option<Address>,
}

impl<'a> ShieldTo<'a> {
    pub fn text(text: &'a str) -> Self {
        Self {
            text: Some(text),
            ..Self::default()
        }
    }

    pub fn address(address: Address) -> Self {
        Self {
            address: Some(address),
            ..Self::default()
        }
    }

    pub fn both(text: &'a str, address: Address) -> Self {
        Self {
            text: Some(text),
            address: Some(address),
            private: None,
        }
    }

    /// A payment that names nobody: a link, code or voucher whoever holds it can collect.
    pub fn nobody() -> Self {
        Self::default()
    }

    fn keys(&self) -> Vec<String> {
        let mut keys = Vec::with_capacity(3);
        if let Some(t) = self.text.map(str::trim).filter(|t| !t.is_empty()) {
            keys.push(t.to_owned());
        }
        if let Some(p) = self.private.map(str::trim).filter(|p| !p.is_empty())
            && !keys.iter().any(|k| k == p)
        {
            keys.push(p.to_owned());
        }
        if let Some(a) = self.address {
            keys.push(hex_encode(a.as_bytes()));
        }
        keys
    }
}

/// What the shield says about a payment of `amount` to `to` from the wallet with `seed`, right
/// now. A wallet with no registered book has no shield.
pub fn shield_decision(
    seed: &[u8; 32],
    to: &ShieldTo<'_>,
    amount: Amount,
) -> io::Result<ShieldDecision> {
    let Some(path) = shield_store(seed) else {
        return Ok(ShieldDecision::Instant(
            xcr_sdk::co_pilot::InstantReason::ShieldOff,
        ));
    };
    Ok(load_book(&path, seed)?.decide(&to.keys(), amount, now_unix()))
}

/// **The gate every send path calls before it signs.** `Ok` if the payment may leave instantly.
/// With the shield on, a payment that must be cancellable is refused here
/// (`ErrorKind::PermissionDenied`), with what to do instead; so is every payment while the
/// wallet's shield settings can't be read.
pub fn gate(seed: &[u8; 32], to: &ShieldTo<'_>, amount: Amount) -> io::Result<()> {
    match shield_decision(seed, to, amount)? {
        ShieldDecision::Instant(_) => Ok(()),
        ShieldDecision::Shielded {
            window_secs,
            reason,
        } => Err(refused(format!(
            "Your new-recipient shield stopped this payment: {}. It can only leave as a cancellable send to the recipient's public address or @handle (`xcr-cli pay` and `xcr-cli send-cancellable` do that), which you can undo for {}. The shield can't be switched off in a hurry: if someone is telling you to get around it, stop and talk to someone you trust.",
            reason.explain(),
            window_label(clamp_window(window_secs, cli_network()))
        ))),
    }
}

/// Remembers that the wallet with `seed` paid `to`, so the shield knows them next time (one
/// window from now). Call after a payment was accepted. Does nothing for a wallet without a
/// registered book.
pub fn remember_paid(seed: &[u8; 32], to: &ShieldTo<'_>) {
    let Some(path) = shield_store(seed) else {
        return;
    };
    let keys = to.keys();
    if keys.is_empty() {
        return;
    }
    if let Ok(mut book) = load_book(&path, seed)
        && book.remember_paid(&keys, now_unix())
    {
        let _ = book.save(&path, seed);
    }
}

// ---------------------------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------------------------

/// The owner asks for the shield settings `wanted` (its window is first brought inside what the
/// network accepts). Stricter settings apply at once; looser ones after one window.
pub fn set_shield(
    path: &Path,
    seed: &[u8; 32],
    mut wanted: ShieldPolicy,
) -> io::Result<(ChangeOutcome, CoPilotBook)> {
    wanted.window_secs = clamp_window(wanted.window_secs, cli_network());
    let mut book = load_book(path, seed)?;
    let outcome = book.request_policy(wanted, now_unix());
    book.save(path, seed)?;
    Ok((outcome, book))
}

/// The owner withdraws a looser setting, or a co-pilot change, that is still waiting. True if
/// there was one.
pub fn keep_shield(path: &Path, seed: &[u8; 32]) -> io::Result<bool> {
    update_book(path, seed, |b| {
        let policy = b.withdraw_pending_policy();
        let co_pilot = b.pending_co_pilot.take().is_some();
        policy || co_pilot
    })
}

/// A private address from what the owner typed: `address/private:…`, a short code or an @handle,
/// looked up now and pinned, so a handle changing hands later can't redirect anything.
fn pinned_stealth_uri(text: &str, node_addr: SocketAddr) -> io::Result<String> {
    let mut lookup = |name: &str| lookup_onchain_handle(name, node_addr);
    Ok(xcr_sdk::resolve_stealth_target(text, None, &mut lookup)?
        .meta
        .to_uri())
}

/// The owner names `to` (a private address or @handle) as co-pilot. A first co-pilot is named
/// at once; replacing one waits a window while the shield is on.
pub fn set_co_pilot(
    path: &Path,
    seed: &[u8; 32],
    name: &str,
    to: &str,
    node_addr: SocketAddr,
) -> io::Result<ChangeOutcome> {
    let stealth_uri = pinned_stealth_uri(to, node_addr)?;
    if stealth_uri == xcr_sdk::stealth_keypair(seed).meta_address().to_uri() {
        return Err(refused(
            "You can't be your own co-pilot: name someone else you trust.",
        ));
    }
    let name = xcr_sdk::family_pockets::clip_name(name, xcr_sdk::co_pilot::MAX_CO_PILOT_NAME_BYTES);
    if name.is_empty() {
        return Err(refused("Give your co-pilot a name."));
    }
    let now = now_unix();
    update_book(path, seed, |b| {
        b.request_co_pilot(
            Some(CoPilot {
                name,
                stealth_uri,
                since_unix: now,
            }),
            now,
        )
    })
}

/// The owner removes the co-pilot. Waits a window while the shield is on.
pub fn clear_co_pilot(path: &Path, seed: &[u8; 32]) -> io::Result<ChangeOutcome> {
    let now = now_unix();
    update_book(path, seed, |b| b.request_co_pilot(None, now))
}

/// The owner marks `address` as trusted. It counts one window from now.
pub fn trust_recipient(path: &Path, seed: &[u8; 32], name: &str, address: &str) -> io::Result<()> {
    let now = now_unix();
    update_book(path, seed, |b| b.trust(name, address, now))?.map_err(refused)
}

/// The owner stops trusting `address`, at once. True if it was trusted.
pub fn untrust_recipient(path: &Path, seed: &[u8; 32], address: &str) -> io::Result<bool> {
    update_book(path, seed, |b| b.untrust(address))
}

// ---------------------------------------------------------------------------------------------
// Sending through the shield
// ---------------------------------------------------------------------------------------------

/// A payment the shield sent as a cancellable send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShieldedOutcome {
    pub send: SignedCancellableSend,
    pub window_secs: u64,
    pub reason: ShieldReason,
    /// The node's receipt line.
    pub message: String,
    /// The co-pilot's name, if one is set.
    pub co_pilot: Option<String>,
    /// How many of the note's two memos reached the co-pilot (2: told).
    pub note_parts_sent: u8,
    /// The owner's signed cancel of this send (`xcrundo1_…`).
    pub undo_code: String,
}

impl ShieldedOutcome {
    /// What to tell the owner.
    pub fn describe(&self) -> String {
        let told = match (&self.co_pilot, self.note_parts_sent) {
            (Some(name), 2) => format!(" {name} has been told."),
            (Some(name), _) => format!(
                " {name} could not be told yet; the wallet tries again the next time it checks."
            ),
            (None, _) => String::new(),
        };
        format!(
            "Your new-recipient shield sent {} to {} as a cancellable send because {}. You can undo it for {}; after that it is final.{told}",
            self.send.amount.format_display(),
            self.send.recipient.short_hex(),
            self.reason.explain(),
            window_label(self.window_secs)
        )
    }
}

/// Routes one payment through the shield. `Ok(None)`: it may leave instantly, the caller sends
/// it the usual way. `Ok(Some(_))`: the shield sent it as a cancellable send, recorded it and
/// told the co-pilot; the caller must not send it again. `Err`: the shield requires a
/// cancellable send and one couldn't be made (a private address can't take one; the node
/// refused); nothing was sent.
pub fn shield_route(
    seed: &[u8; 32],
    recipient: &str,
    amount: Amount,
    node_addr: SocketAddr,
) -> io::Result<Option<ShieldedOutcome>> {
    shield_route_with_window(seed, recipient, amount, 0, node_addr)
}

/// [`shield_route`] for a caller that already wants a cancel window of `at_least_secs`: the
/// send gets the longer of that and the shield's own window.
pub fn shield_route_with_window(
    seed: &[u8; 32],
    recipient: &str,
    amount: Amount,
    at_least_secs: u64,
    node_addr: SocketAddr,
) -> io::Result<Option<ShieldedOutcome>> {
    let Some(path) = shield_store(seed) else {
        return Ok(None);
    };
    if !load_book(&path, seed)?.policy_at(now_unix()).enabled {
        return Ok(None);
    }
    let text = recipient.trim();
    let is_private = text.starts_with("address/private:")
        || text.starts_with("address/shielded:")
        || text.starts_with("xcrsid");
    // With the shield on, know the recipient by address too when it has a public one.
    let resolved = if is_private {
        None
    } else {
        cli_resolve_pocket_address(text, node_addr).ok()
    };
    let to = ShieldTo {
        text: Some(text),
        private: None,
        address: resolved,
    };
    let (window_secs, reason) = match shield_decision(seed, &to, amount)? {
        ShieldDecision::Instant(_) => return Ok(None),
        ShieldDecision::Shielded {
            window_secs,
            reason,
        } => (
            clamp_window(window_secs.max(at_least_secs), cli_network()),
            reason,
        ),
    };
    let address = match resolved {
        Some(a) => a,
        None => cancellable_recipient(text, node_addr).map_err(|e| {
            refused(format!(
                "Your new-recipient shield stopped this payment: {}. It has to leave as a cancellable send, and this recipient can't take one: {e}",
                reason.explain()
            ))
        })?,
    };
    let (send, resp) = send_cancellable_with_seed(seed, address, amount, window_secs, node_addr)?;
    let message = receipt_message(Ok(resp)).map_err(|why| {
        io::Error::other(format!(
            "the shield's cancellable send was refused, nothing was sent: {why}"
        ))
    })?;
    // `send_cancellable_with_seed` records the send and tells the co-pilot when the address
    // alone made the shield act; this covers the rest (a look-alike handle) and keeps what the
    // owner typed. Telling the co-pilot is retried by `sync` if it failed.
    record_shielded_send(seed, &send, Some(text), node_addr);
    let book = load_book(&path, seed)?;
    let note_parts_sent = book
        .shielded
        .iter()
        .find(|s| s.send_id == send.send_id)
        .map_or(0, |s| s.note_parts_sent);
    let co_pilot = book.co_pilot_at(now_unix()).map(|c| c.name.clone());
    Ok(Some(ShieldedOutcome {
        undo_code: undo_code_for(seed, &send.send_id),
        send,
        window_secs,
        reason,
        message,
        co_pilot,
        note_parts_sent,
    }))
}

/// The shortest cancel window the shield accepts for a payment of `amount` to `recipient`, if
/// it wants that payment cancellable at all.
pub(crate) fn shield_requirement(
    seed: &[u8; 32],
    recipient: &Address,
    amount: Amount,
) -> io::Result<Option<u64>> {
    Ok(
        match shield_decision(seed, &ShieldTo::address(*recipient), amount)? {
            ShieldDecision::Instant(_) => None,
            ShieldDecision::Shielded { window_secs, .. } => {
                Some(clamp_window(window_secs, cli_network()))
            }
        },
    )
}

/// Writes a cancellable send the shield required into the book (once) and tells the co-pilot.
/// `to_text` is what the owner typed, when the caller knows it.
pub(crate) fn record_shielded_send(
    seed: &[u8; 32],
    send: &SignedCancellableSend,
    to_text: Option<&str>,
    node_addr: SocketAddr,
) {
    let Some(path) = shield_store(seed) else {
        return;
    };
    let now = now_unix();
    let recorded = update_book(&path, seed, |b| {
        if let Some(s) = b.shielded.iter_mut().find(|s| s.send_id == send.send_id) {
            if let Some(text) = to_text {
                s.to_text = text.to_owned();
                let created = s.created_unix;
                b.remember_paid(&[text], created);
            }
            return;
        }
        b.record_shielded(ShieldedSend {
            send_id: send.send_id,
            recipient: send.recipient,
            to_text: to_text.map_or_else(|| hex_encode(send.recipient.as_bytes()), str::to_owned),
            amount: send.amount,
            created_unix: now,
            cancel_until_unix: send.cancel_until_unix,
            note_parts_sent: 0,
            undo_requested_unix: None,
            cancelled_unix: None,
        });
    });
    if recorded.is_ok() {
        let _ = notify_co_pilot(&path, seed, &send.send_id, node_addr);
    }
}

/// How [`send_with_shield`] delivered a payment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GuardedSend {
    /// Instantly, the usual way.
    Sent(SafeSendOutcome),
    /// As a cancellable send, by the shield.
    Shielded(Box<ShieldedOutcome>),
}

/// [`cli_send_to_recipient_with_seed`] behind the shield: a payment the shield wants
/// cancellable goes out as a cancellable send, everything else as it always did.
pub fn send_with_shield(
    seed: &[u8; 32],
    recipient: &xcr_sdk::Recipient,
    amount: Amount,
    fee: Amount,
    memo: &str,
    now_unix: u64,
    node_addr: SocketAddr,
) -> Result<GuardedSend, SafeSendError> {
    if amount.is_zero() {
        return Err(SafeSendError::Rejected("Enter an amount to send.".into()));
    }
    match shield_route(seed, recipient.as_str(), amount, node_addr) {
        Ok(Some(shielded)) => return Ok(GuardedSend::Shielded(Box::new(shielded))),
        Ok(None) => {}
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            return Err(SafeSendError::Rejected(e.to_string()));
        }
        Err(e) if e.kind() == io::ErrorKind::InvalidData => {
            return Err(SafeSendError::Rejected(e.to_string()));
        }
        Err(e) => return Err(SafeSendError::Network(e)),
    }
    cli_send_to_recipient_with_seed(seed, recipient, amount, fee, memo, now_unix, node_addr)
        .map(GuardedSend::Sent)
}

/// A private payment of [`NOTE_CARRIER_BITS`] carrying `memo` to `stealth_uri`. Protocol traffic,
/// not a payment the owner chose: it does not go through [`gate`].
fn send_memo(
    seed: &[u8; 32],
    stealth_uri: &str,
    memo: &CoPilotMemo,
    node_addr: SocketAddr,
) -> io::Result<()> {
    match send_bulletproof_payment_with_memo_inner(
        seed,
        None,
        stealth_uri.as_bytes(),
        Amount::from_bits(NOTE_CARRIER_BITS),
        Amount::from_bits(MIN_BASE_FEE_BITS),
        &memo.to_text(),
        node_addr,
        false,
    )? {
        NodeRpcResponse::FastPayReceipt { accepted: true, .. } => Ok(()),
        NodeRpcResponse::FastPayReceipt { message, .. } => Err(io::Error::other(message)),
        other => Err(io::Error::other(format!("unexpected reply: {other:?}"))),
    }
}

/// Sends the co-pilot whatever part of the note for `send_id` hasn't reached them yet. Returns
/// how many of its two memos have now been sent (0 with no co-pilot).
pub fn notify_co_pilot(
    path: &Path,
    seed: &[u8; 32],
    send_id: &Hash32,
    node_addr: SocketAddr,
) -> io::Result<u8> {
    let book = load_book(path, seed)?;
    let Some(co_pilot) = book.co_pilot_at(now_unix()).cloned() else {
        return Ok(0);
    };
    let Some(note) = book.note_for(seed, send_id) else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "this wallet's shield didn't make that send",
        ));
    };
    let mut sent = book
        .shielded
        .iter()
        .find(|s| s.send_id == *send_id)
        .map_or(0, |s| s.note_parts_sent);
    let memos = note.to_memos();
    let mut failure = None;
    while (sent as usize) < memos.len() {
        match send_memo(
            seed,
            &co_pilot.stealth_uri,
            &memos[sent as usize],
            node_addr,
        ) {
            Ok(()) => {
                sent += 1;
                update_book(path, seed, |b| {
                    if let Some(s) = b.shielded.iter_mut().find(|s| s.send_id == *send_id) {
                        s.note_parts_sent = sent;
                    }
                })?;
            }
            Err(e) => {
                failure = Some(e);
                break;
            }
        }
    }
    match failure {
        Some(e) if sent == 0 => Err(e),
        _ => Ok(sent),
    }
}

/// The owner's signed cancel of `send_id` (`xcrundo1_…`): whoever holds it can undo that one
/// send while its window is open, and nothing else.
pub fn undo_code_for(seed: &[u8; 32], send_id: &Hash32) -> String {
    UndoCode::sign(&crate::cli_chain(), seed, send_id).to_code()
}

/// Hands an undo code to the network. Needs no key: the code is the owner's own signature.
pub fn undo_with_code(code: &str, node_addr: SocketAddr) -> Result<String, String> {
    let code = UndoCode::parse(code)
        .ok_or_else(|| String::from("That isn't an undo code (xcrundo1_…)."))?;
    if !code.verify(&crate::cli_chain()) {
        return Err(
            "That undo code wasn't signed by the wallet it names. It can't undo anything.".into(),
        );
    }
    receipt_message(rpc_call(
        node_addr,
        &NodeRpcRequest::CancelCancellableSend {
            send_id: code.send_id,
            sender: code.sender,
            sender_pubkey: code.sender_pubkey,
            sig: code.sig,
        },
        DEFAULT_RPC_TIMEOUT,
    ))
}

/// The owner undoes one of this wallet's sends, and the book forgets the recipient if that
/// send was the only reason it knew them.
pub fn cancel_shielded(
    seed: &[u8; 32],
    send_id: &Hash32,
    node_addr: SocketAddr,
) -> Result<String, String> {
    // `cancel_send_with_seed` records the cancel in the book.
    receipt_message(cancel_send_with_seed(seed, send_id, node_addr))
}

/// Called when a cancel of `send_id` by the wallet with `seed` was accepted.
pub(crate) fn note_cancelled(seed: &[u8; 32], send_id: &Hash32) {
    if let Some(path) = shield_store(seed)
        && let Ok(mut book) = load_book(&path, seed)
        && book.record_cancelled(send_id, now_unix())
    {
        let _ = book.save(&path, seed);
    }
}

// ---------------------------------------------------------------------------------------------
// Reading what arrived
// ---------------------------------------------------------------------------------------------

/// What one [`sync`] found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncReport {
    /// Notes (or halves of notes) about someone's shielded sends that are new to this wallet.
    pub new_note_memos: usize,
    /// Requests from the co-pilot to undo one of this wallet's sends that are new.
    pub new_undo_requests: usize,
    /// Notes this wallet owed its co-pilot and has now sent.
    pub notes_resent: usize,
}

/// Collects what reached this wallet over the network and brings the book up to date:
///
/// - **as a co-pilot**: notes about shielded sends, each checked against the pending sends of
///   the people watched over (a note no node confirms stays unconfirmed);
/// - **as an owner**: the co-pilot's requests to undo, each checked for the token only a reader
///   of this wallet's note has; and any note the co-pilot couldn't be sent earlier.
///
/// Incoming private payments are collected into the pocket on the way, as `xcr-cli scan` does.
/// `wallet_path`, when the wallet is a file, lets payments collected here show in its history
/// and lets memos an earlier `scan` collected count too.
pub fn sync(
    path: &Path,
    seed: &[u8; 32],
    wallet_path: Option<&Path>,
    node_addr: SocketAddr,
) -> io::Result<SyncReport> {
    let mut book = load_book(path, seed)?;
    let (_, matches) =
        crate::stealth::scan_and_claim_stealth_v2_inner(seed, wallet_path, node_addr, true, None)?;
    let mut memos: Vec<String> = matches.into_iter().filter_map(|m| m.4).collect();
    if let Some(wp) = wallet_path {
        memos.extend(
            EncryptedActivityLog::load(&cli_sidecar_path(wp, "history"), seed)
                .entries()
                .iter()
                .filter(|e| e.kind == "received")
                .map(|e| e.memo.clone()),
        );
    }
    let now = now_unix();
    let mut report = SyncReport::default();
    for memo in memos.iter().filter_map(|m| CoPilotMemo::parse(m)) {
        match memo {
            CoPilotMemo::UndoRequest {
                send_id,
                undo_token,
            } => {
                let known = book
                    .shielded
                    .iter()
                    .any(|s| s.send_id == send_id && s.undo_requested_unix.is_some());
                if !known && book.take_undo_request(seed, &send_id, &undo_token, now) {
                    report.new_undo_requests += 1;
                }
            }
            note => {
                if book.take_note_memo(&note, now) {
                    report.new_note_memos += 1;
                }
            }
        }
    }
    // Confirm notes against what the network holds for each person watched over.
    if book.notes.iter().any(|n| n.ward.is_none()) {
        for ward in book.wards.clone() {
            let Ok(pending) = list_pending(&ward.address, node_addr) else {
                continue;
            };
            for n in book.notes.iter_mut().filter(|n| n.ward.is_none()) {
                if pending.iter().any(|p| {
                    p.send_id == n.send_id
                        && p.sender == ward.address
                        && p.amount == n.amount
                        && p.cancel_until_unix == n.cancel_until_unix
                        && n.recipient.is_none_or(|r| r == p.recipient)
                }) {
                    n.ward = Some(ward.address);
                }
            }
        }
    }
    book.save(path, seed)?;
    // Notes this wallet still owes its co-pilot, for sends that can still be undone.
    let owed: Vec<Hash32> = book
        .shielded
        .iter()
        .filter(|s| {
            s.note_parts_sent < 2 && s.cancelled_unix.is_none() && now < s.cancel_until_unix
        })
        .map(|s| s.send_id)
        .collect();
    for send_id in owed {
        if notify_co_pilot(path, seed, &send_id, node_addr).is_ok_and(|sent| sent == 2) {
            report.notes_resent += 1;
        }
    }
    Ok(report)
}

/// Where a send a co-pilot was told about stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WatchedStatus {
    /// A node confirmed it and it can still be undone for this many seconds.
    CanBeUndone { secs_left: u64 },
    /// Confirmed, but its window has closed: it is settling or final.
    WindowClosed,
    /// It was undone: the money is back with its owner.
    Undone,
    /// It settled: the payment is final.
    Final,
    /// No node has confirmed that anyone watched over made this send. Don't act on it.
    Unconfirmed,
}

/// One note as the co-pilot's wallet shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchedSend {
    pub note: ReceivedNote,
    /// The name of the person watched over who made it, once confirmed.
    pub from: Option<String>,
    pub status: WatchedStatus,
}

impl WatchedSend {
    /// One line for the co-pilot.
    pub fn describe(&self) -> String {
        let who = self.from.as_deref().unwrap_or("someone (unconfirmed)");
        let to = self
            .note
            .recipient
            .map_or("a recipient not yet known".to_owned(), |r| r.short_hex());
        let what = format!(
            "{who} is sending {} to {to}",
            self.note.amount.format_display()
        );
        match self.status {
            WatchedStatus::CanBeUndone { secs_left } => format!(
                "{what}: it can be undone for {} more{}",
                crate::cancellable::time_left_label(secs_left),
                if self.note.undo_requested_unix.is_some() {
                    " (you asked them to undo it)"
                } else {
                    ""
                }
            ),
            WatchedStatus::WindowClosed => format!("{what}: it can no longer be undone"),
            WatchedStatus::Undone => format!("{what}: undone, the money is back with them"),
            WatchedStatus::Final => format!("{what}: final"),
            WatchedStatus::Unconfirmed => {
                format!("{what}: no node confirms this send. Don't act on it.")
            }
        }
    }
}

/// Co-pilot side: every note in the book with where its send stands on the network, newest
/// first. Call [`sync`] first to collect new ones.
pub fn watched_sends(
    path: &Path,
    seed: &[u8; 32],
    node_addr: SocketAddr,
) -> io::Result<Vec<WatchedSend>> {
    let book = load_book(path, seed)?;
    let mut out = Vec::with_capacity(book.notes.len());
    for note in book.notes.iter().rev() {
        let ward = note
            .ward
            .and_then(|a| book.wards.iter().find(|w| w.address == a));
        let status = match ward {
            None => WatchedStatus::Unconfirmed,
            Some(w) => {
                let pending = list_pending(&w.address, node_addr)?;
                match pending.iter().find(|p| p.send_id == note.send_id) {
                    Some(p) if p.status == CancellableStatus::Cancellable => {
                        WatchedStatus::CanBeUndone {
                            secs_left: p.cancel_secs_left,
                        }
                    }
                    Some(_) => WatchedStatus::WindowClosed,
                    None => match send_outcome(&note.send_id, &w.address, node_addr) {
                        Some(CancellableStatus::Cancelled) => WatchedStatus::Undone,
                        Some(CancellableStatus::Settled) => WatchedStatus::Final,
                        _ => WatchedStatus::WindowClosed,
                    },
                }
            }
        };
        out.push(WatchedSend {
            note: note.clone(),
            from: ward.map(|w| w.name.clone()),
            status,
        });
    }
    Ok(out)
}

/// Co-pilot side: starts watching over `who` (their @handle, or their public address with
/// `private_address` given). Their notes are then confirmed against their pending sends, and a
/// request to undo goes to their private address, looked up now and pinned.
pub fn add_ward(
    path: &Path,
    seed: &[u8; 32],
    name: &str,
    who: &str,
    private_address: &str,
    node_addr: SocketAddr,
) -> io::Result<Address> {
    let address = cli_resolve_pocket_address(who, node_addr)?;
    let private = if private_address.trim().is_empty() {
        who
    } else {
        private_address
    };
    let stealth_uri = pinned_stealth_uri(private, node_addr).map_err(|e| {
        refused(format!(
            "couldn't find the private address to send a request to undo to ({e}); give their address/private: address"
        ))
    })?;
    if address == xcr_sdk::pocket_keypair(seed).address() {
        return Err(refused("You can't watch over your own wallet."));
    }
    update_book(path, seed, |b| b.add_ward(name, address, &stealth_uri))?.map_err(refused)?;
    Ok(address)
}

/// Co-pilot side: asks the owner's wallet to undo `send_id`. Only for a send a node confirmed
/// and whose note arrived whole. The owner's wallet shows the request; the owner confirms.
pub fn request_undo(
    path: &Path,
    seed: &[u8; 32],
    send_id: &Hash32,
    node_addr: SocketAddr,
) -> Result<String, String> {
    let book = load_book(path, seed).map_err(|e| e.to_string())?;
    let note = book
        .notes
        .iter()
        .find(|n| n.send_id == *send_id)
        .ok_or_else(|| String::from("No note about that send has reached this wallet."))?;
    let ward = note
        .ward
        .and_then(|a| book.wards.iter().find(|w| w.address == a))
        .ok_or_else(|| {
            String::from(
                "No node confirms that anyone you watch over made that send. Nothing was asked.",
            )
        })?;
    let undo_token = note.undo_token.ok_or_else(|| {
        String::from("The second half of that note hasn't arrived yet. Check again in a moment.")
    })?;
    send_memo(
        seed,
        &ward.stealth_uri,
        &CoPilotMemo::UndoRequest {
            send_id: *send_id,
            undo_token,
        },
        node_addr,
    )
    .map_err(|e| format!("The request couldn't be sent: {e}"))?;
    let now = now_unix();
    update_book(path, seed, |b| {
        if let Some(n) = b.notes.iter_mut().find(|n| n.send_id == *send_id) {
            n.undo_requested_unix = Some(now);
        }
    })
    .map_err(|e| e.to_string())?;
    Ok(format!(
        "Asked {} to undo the send. Their wallet shows your request; they confirm it once.",
        ward.name
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xcr(n: u64) -> Amount {
        Amount::from_credits(n).unwrap()
    }

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("xcr_co_pilot_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn on(threshold: u64) -> ShieldPolicy {
        ShieldPolicy {
            enabled: true,
            threshold: xcr(threshold),
            window_secs: 4 * 3_600,
        }
    }

    #[test]
    fn a_wallet_without_a_book_has_no_shield() {
        let seed = [0xA1; 32];
        assert!(shield_store(&seed).is_none());
        assert!(gate(&seed, &ShieldTo::text("@anyone"), xcr(1_000_000)).is_ok());
        assert!(gate(&seed, &ShieldTo::nobody(), xcr(1_000_000)).is_ok());
    }

    #[test]
    fn the_gate_refuses_what_the_shield_wants_cancellable() {
        let dir = temp("gate");
        let seed = [0xA2; 32];
        let path = dir.join("w.copilot");
        register_shield_store(&seed, path.clone());
        // Registered but never set up: off.
        assert!(gate(&seed, &ShieldTo::text("@stranger"), xcr(5_000)).is_ok());

        let (outcome, _) = set_shield(&path, &seed, on(100)).unwrap();
        assert_eq!(outcome, ChangeOutcome::Immediate);
        let stranger = Address::from_bytes([9; 32]);
        for to in [
            ShieldTo::text("@stranger"),
            ShieldTo::address(stranger),
            ShieldTo::both("@stranger", stranger),
            ShieldTo::nobody(),
        ] {
            let e = gate(&seed, &to, xcr(100)).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
            assert!(e.to_string().contains("new-recipient shield"), "{e}");
            // Below the amount it passes.
            assert!(gate(&seed, &to, xcr(99)).is_ok());
        }
        // Another wallet's sends are not this wallet's business.
        assert!(gate(&[0xA3; 32], &ShieldTo::text("@stranger"), xcr(5_000)).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn someone_paid_a_window_ago_passes_and_someone_just_paid_does_not() {
        let dir = temp("known");
        let seed = [0xA4; 32];
        let path = dir.join("w.copilot");
        register_shield_store(&seed, path.clone());
        set_shield(&path, &seed, on(100)).unwrap();
        let old = Address::from_bytes([1; 32]);
        let old_hex = hex_encode(old.as_bytes());
        update_book(&path, &seed, |b| {
            b.remember_paid(&[old_hex.as_str(), "@mum"], now_unix() - 5 * 3_600);
        })
        .unwrap();
        assert!(gate(&seed, &ShieldTo::address(old), xcr(5_000)).is_ok());
        assert!(gate(&seed, &ShieldTo::text("@Mum"), xcr(5_000)).is_ok());
        // Known by either form.
        assert!(gate(&seed, &ShieldTo::both("@new-name", old), xcr(5_000)).is_ok());

        // Paid just now: remembered, but not yet known.
        remember_paid(&seed, &ShieldTo::text("@caller"));
        assert!(gate(&seed, &ShieldTo::text("@caller"), xcr(5_000)).is_err());
        assert!(gate(&seed, &ShieldTo::text("@caller"), xcr(5)).is_ok());
        // Trusted just now: the same.
        trust_recipient(&path, &seed, "Safe account", "@safe").unwrap();
        assert!(gate(&seed, &ShieldTo::text("@safe"), xcr(5_000)).is_err());
        // A look-alike of Mum is stopped at any amount.
        let e = gate(&seed, &ShieldTo::text("@rnum"), Amount::from_bits(1)).unwrap_err();
        assert!(e.to_string().contains("looks like"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn switching_the_shield_off_does_not_open_the_gate_until_the_window_has_passed() {
        let dir = temp("off");
        let seed = [0xA5; 32];
        let path = dir.join("w.copilot");
        register_shield_store(&seed, path.clone());
        set_shield(&path, &seed, on(100)).unwrap();
        let (outcome, book) = set_shield(&path, &seed, ShieldPolicy::default()).unwrap();
        let ChangeOutcome::Delayed { effective_unix } = outcome else {
            panic!("turning it off must wait, got {outcome:?}");
        };
        assert!(effective_unix >= now_unix() + 4 * 3_600 - 5);
        assert!(book.active.enabled);
        assert!(gate(&seed, &ShieldTo::text("@stranger"), xcr(5_000)).is_err());
        // Raising the amount waits too; lowering it is immediate.
        let (outcome, _) = set_shield(&path, &seed, on(1_000_000)).unwrap();
        assert!(matches!(outcome, ChangeOutcome::Delayed { .. }));
        assert!(gate(&seed, &ShieldTo::text("@stranger"), xcr(5_000)).is_err());
        let (outcome, _) = set_shield(&path, &seed, on(10)).unwrap();
        assert_eq!(outcome, ChangeOutcome::Immediate);
        assert!(gate(&seed, &ShieldTo::text("@stranger"), xcr(10)).is_err());
        // Once the wait has passed the looser setting is in force.
        update_book(&path, &seed, |b| {
            b.pending = Some(xcr_sdk::co_pilot::PendingPolicy {
                policy: ShieldPolicy::default(),
                effective_unix: now_unix() - 1,
            });
        })
        .unwrap();
        assert!(gate(&seed, &ShieldTo::text("@stranger"), xcr(5_000)).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_that_cannot_be_read_stop_every_send() {
        let dir = temp("unreadable");
        let seed = [0xA6; 32];
        let path = dir.join("w.copilot");
        register_shield_store(&seed, path.clone());
        std::fs::write(&path, b"not a sealed book").unwrap();
        let e = gate(&seed, &ShieldTo::text("@anyone"), Amount::from_bits(1)).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_window_is_brought_inside_the_networks_limits() {
        let dir = temp("clamp");
        let seed = [0xA7; 32];
        let path = dir.join("w.copilot");
        let (min, max) = xcr_sdk::co_pilot::network_window_limits(cli_network());
        let (_, book) = set_shield(
            &path,
            &seed,
            ShieldPolicy {
                window_secs: 30 * 86_400,
                ..on(100)
            },
        )
        .unwrap();
        assert_eq!(book.active.window_secs, max);
        let (_, book) = set_shield(
            &path,
            &seed,
            ShieldPolicy {
                window_secs: 1,
                ..on(100)
            },
        )
        .unwrap();
        // Shorter is looser: it waits. The one in force is still the longest.
        assert_eq!(book.active.window_secs, max);
        assert_eq!(book.pending.unwrap().policy.window_secs, min);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
