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

//! **Cancellable sends** for every wallet: `xcr-cli`, Credits Desktop and Credits Mobile.
//!
//! A cancellable send leaves the sender at once but only becomes the recipient's once its
//! cancel window (10 minutes to 24 hours) and a few minutes' grace have passed. Until the
//! window ends the sender can cancel it and get the money back. Nobody else can.
//!
//! - [`send_cancellable_with_seed`] signs and submits one; [`cancel_send_with_seed`] cancels it.
//! - [`list_pending`] asks the node for pending sends from and to this wallet, so the sender sees
//!   "you can still cancel" and the recipient sees "not yet yours".
//! - [`send_outcome`] tells a finished send's ending from the ids the node records it under.
//! - [`CancellableBook`] keeps, encrypted next to the wallet, the sends this wallet made, the
//!   recipients it has paid before (so the review screen knows a new one), and the user's
//!   threshold for turning the window on by default.

use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::node_rpc::rpc_call;
use xcr_net::{CancellableSendWireRecord, NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::cancellable_sends::{
    CancellableStatus, DEFAULT_NEW_RECIPIENT_THRESHOLD_BITS, SignedCancellableSend,
    cancellable_send_cancel_id, cancellable_send_settle_id, offer_window_by_default,
    sign_cancellable_send, sign_cancellable_send_cancel,
};
use xcr_sdk::{EncryptedActivityLog, hex_decode_array, hex_encode};
use xcr_types::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};

use crate::DEFAULT_RPC_TIMEOUT;
use crate::community::{held_payment_recipient, is_on_chain};

pub use xcr_sdk::cancellable_sends::{
    DEFAULT_WINDOW_SECS, WINDOW_CHOICES_SECS, time_left_label, window_label,
};

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The fee of a cancellable send: the same as an ordinary payment. Cancelling costs nothing.
pub fn fee() -> Amount {
    Amount::from_bits(MIN_BASE_FEE_BITS)
}

/// Parses a window: `10m`, `1h`, `24h`, `90s` or plain seconds.
pub fn parse_window(text: &str) -> Option<u64> {
    let t = text.trim().to_ascii_lowercase();
    let (num, unit) = match t.char_indices().find(|(_, c)| !c.is_ascii_digit()) {
        Some((i, _)) => (&t[..i], t[i..].trim()),
        None => (t.as_str(), "s"),
    };
    let n: u64 = num.parse().ok()?;
    let mult = match unit {
        "s" | "sec" | "secs" | "seconds" => 1,
        "m" | "min" | "mins" | "minutes" => 60,
        "h" | "hr" | "hrs" | "hours" => 3_600,
        _ => return None,
    };
    n.checked_mul(mult).filter(|&s| s > 0)
}

/// Resolves who a cancellable send goes to: a public `xcr1_` address (or 64 hex) or an @handle.
/// A private `xcrstealth2_` address can't take one: the network must know who it settles to.
pub fn cancellable_recipient(text: &str, node_addr: SocketAddr) -> io::Result<Address> {
    let t = text.trim();
    if t.starts_with("xcrstealth") || t.starts_with("xcrsid") {
        return Err(invalid(
            "A cancellable send needs the recipient's public address or @handle, not a private address: the network has to know who it settles to.",
        ));
    }
    held_payment_recipient(t, node_addr)
}

/// Signs and submits a send of `amount` to `recipient` that this wallet can cancel for
/// `window_secs`. Returns the signed send (for the wallet's book) and the node's reply.
pub fn send_cancellable_with_seed(
    seed: &[u8; 32],
    recipient: Address,
    amount: Amount,
    window_secs: u64,
    node_addr: SocketAddr,
) -> io::Result<(SignedCancellableSend, NodeRpcResponse)> {
    // With the new-recipient shield on, a payment it wants cancellable can't get a shorter
    // window than the owner's setting by being sent as a cancellable send by hand.
    let shielded = crate::co_pilot::shield_requirement(seed, &recipient, amount)?;
    if let Some(min_window) = shielded
        && window_secs < min_window
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "Your new-recipient shield requires a cancel window of at least {} for this payment.",
                window_label(min_window)
            ),
        ));
    }
    let entropy = xcr_crypto::os_random_32();
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&entropy[..16]);
    let cancel_until = now_unix().saturating_add(window_secs);
    let s = sign_cancellable_send(
        &crate::cli_chain(),
        seed,
        &recipient,
        amount,
        cancel_until,
        fee(),
        salt,
    )
    .map_err(invalid)?;
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::CreateCancellableSend {
            send_id: s.send_id,
            sender: s.sender,
            sender_pubkey: s.sender_pubkey,
            recipient: s.recipient,
            amount: s.amount,
            cancel_until_unix: s.cancel_until_unix,
            fee: s.fee,
            salt: s.salt,
            sig: s.sig.clone(),
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    if shielded.is_some()
        && matches!(
            resp,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        )
    {
        // Recorded for the shield, and the co-pilot is told.
        crate::co_pilot::record_shielded_send(seed, &s, None, node_addr);
    }
    Ok((s, resp))
}

/// Cancels this wallet's send `send_id`. Only works inside its window.
pub fn cancel_send_with_seed(
    seed: &[u8; 32],
    send_id: &Hash32,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let (sender, sender_pubkey, _, sig) =
        sign_cancellable_send_cancel(&crate::cli_chain(), seed, send_id);
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::CancelCancellableSend {
            send_id: *send_id,
            sender,
            sender_pubkey,
            sig,
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    if matches!(
        resp,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    ) {
        // An undone payment makes nobody a known recipient for the new-recipient shield.
        crate::co_pilot::note_cancelled(seed, send_id);
    }
    Ok(resp)
}

/// One pending send as a wallet shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingSend {
    pub send_id: Hash32,
    pub sender: Address,
    pub recipient: Address,
    pub amount: Amount,
    pub cancel_until_unix: u64,
    /// When it becomes final: the deadline plus the network's grace.
    pub settles_at_unix: u64,
    /// This wallet sent it (and so may cancel it while [`CancellableStatus::Cancellable`]).
    pub outgoing: bool,
    pub status: CancellableStatus,
    /// Seconds until the window ends, by the node's clock (0 once it has).
    pub cancel_secs_left: u64,
    /// Seconds until it settles, by the node's clock.
    pub settle_secs_left: u64,
}

impl PendingSend {
    fn from_wire(w: &CancellableSendWireRecord, me: &Address, now: u64, grace: u64) -> Self {
        let (send_id, sender, recipient, amount, cancel_until_unix) = *w;
        let settles_at_unix = cancel_until_unix.saturating_add(grace);
        Self {
            send_id,
            sender,
            recipient,
            amount,
            cancel_until_unix,
            settles_at_unix,
            outgoing: sender == *me,
            status: CancellableStatus::of_pending(cancel_until_unix, now),
            cancel_secs_left: cancel_until_unix.saturating_sub(now),
            settle_secs_left: settles_at_unix.saturating_sub(now),
        }
    }

    /// One line for this wallet: what it is and what can still happen to it.
    pub fn describe(&self) -> String {
        if self.outgoing {
            match self.status {
                CancellableStatus::Cancellable => format!(
                    "{} to {}: you can cancel for {} more",
                    self.amount.format_display(),
                    self.recipient.short_hex(),
                    time_left_label(self.cancel_secs_left)
                ),
                _ => format!(
                    "{} to {}: no longer cancellable, final in {}",
                    self.amount.format_display(),
                    self.recipient.short_hex(),
                    time_left_label(self.settle_secs_left)
                ),
            }
        } else {
            match self.status {
                CancellableStatus::Cancellable => format!(
                    "{} from {}: not yet yours. The sender can cancel for {} more; it is yours in {}",
                    self.amount.format_display(),
                    self.sender.short_hex(),
                    time_left_label(self.cancel_secs_left),
                    time_left_label(self.settle_secs_left)
                ),
                _ => format!(
                    "{} from {}: can no longer be cancelled, yours in {}",
                    self.amount.format_display(),
                    self.sender.short_hex(),
                    time_left_label(self.settle_secs_left)
                ),
            }
        }
    }
}

/// Pending sends from and to `me`, soonest first.
pub fn list_pending(me: &Address, node_addr: SocketAddr) -> io::Result<Vec<PendingSend>> {
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetCancellableSends { address: *me },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::CancellableSends {
            now_unix,
            settle_grace_secs,
            sends,
        } => Ok(sends
            .iter()
            .map(|w| PendingSend::from_wire(w, me, now_unix, settle_grace_secs))
            .collect()),
        NodeRpcResponse::Error(e) => Err(io::Error::other(format!(
            "this node doesn't offer cancellable sends yet ({e})"
        ))),
        other => Err(io::Error::other(format!("unexpected reply: {other:?}"))),
    }
}

/// How a send this wallet made ended, if it has: `Some(Cancelled)`, `Some(Settled)`, or `None`
/// while it is still pending (or the node couldn't say).
pub fn send_outcome(
    send_id: &Hash32,
    sender: &Address,
    node_addr: SocketAddr,
) -> Option<CancellableStatus> {
    if is_on_chain(
        &cancellable_send_cancel_id(&crate::cli_chain(), send_id, sender),
        node_addr,
    )
    .ok()?
    {
        return Some(CancellableStatus::Cancelled);
    }
    if is_on_chain(&cancellable_send_settle_id(send_id), node_addr).ok()? {
        return Some(CancellableStatus::Settled);
    }
    None
}

/// Collapses a receipt into `Ok(message)` or `Err(why)`.
pub fn receipt_message(resp: io::Result<NodeRpcResponse>) -> Result<String, String> {
    crate::community::receipt_result(resp).map(|(_, m)| m)
}

// ---------------------------------------------------------------------------------------------
// What the apps show
// ---------------------------------------------------------------------------------------------

/// A send this wallet made that has ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndedSend {
    pub send_id: Hash32,
    pub recipient: Address,
    pub amount: Amount,
    pub status: CancellableStatus,
}

/// What Credits Desktop and Credits Mobile show about cancellable sends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CancellableView {
    /// Pending sends from and to this wallet, soonest first.
    pub pending: Vec<PendingSend>,
    /// This wallet's recent cancellable sends that have ended, and how.
    pub ended: Vec<EndedSend>,
    /// First payments to a new recipient above this get a cancel window by default.
    pub threshold: Amount,
    /// Recipients this wallet has paid before ([`recipient_key`]).
    pub known_recipients: Vec<String>,
    /// The node didn't answer the last refresh (offline, or a node without the feature).
    pub unavailable: bool,
}

impl Default for CancellableView {
    fn default() -> Self {
        Self {
            pending: Vec::new(),
            ended: Vec::new(),
            threshold: Amount::from_bits(DEFAULT_NEW_RECIPIENT_THRESHOLD_BITS),
            known_recipients: Vec::new(),
            unavailable: false,
        }
    }
}

impl CancellableView {
    /// Whether the send review starts with the cancel window on for this payment.
    pub fn window_on_by_default(&self, recipient: &str, amount: Amount) -> bool {
        let new = !self.known_recipients.contains(&recipient_key(recipient));
        offer_window_by_default(amount, self.threshold, new)
    }

    /// Money on its way to this wallet that isn't its yet.
    pub fn incoming_total(&self) -> Amount {
        self.pending
            .iter()
            .filter(|p| !p.outgoing)
            .fold(Amount::ZERO, |s, p| s.saturating_add(p.amount))
    }

    /// Re-reads pending sends for `me` and, with the seed, the wallet's book at `book`. Returns
    /// the new view and what to tell the user: pending sends that became final or were
    /// cancelled since the last refresh.
    pub fn refreshed(
        &self,
        me: &Address,
        seed: Option<&[u8; 32]>,
        book: &Path,
        node: SocketAddr,
    ) -> (Self, Vec<String>) {
        let listed = list_pending(me, node);
        let unavailable = listed.is_err();
        let mut view = Self {
            pending: listed.unwrap_or_else(|_| self.pending.clone()),
            unavailable,
            ..self.clone()
        };
        if let Some(seed) = seed {
            let b = CancellableBook::load(book, seed);
            view.threshold = b.threshold;
            view.known_recipients = b.known_recipients;
            if !unavailable {
                // How recent sends ended; ask only about ones not already known.
                view.ended = b
                    .made
                    .iter()
                    .rev()
                    .take(10)
                    .filter(|m| !view.pending.iter().any(|p| p.send_id == m.send_id))
                    .filter_map(|m| {
                        let status = self
                            .ended
                            .iter()
                            .find(|e| e.send_id == m.send_id)
                            .map(|e| e.status)
                            .or_else(|| send_outcome(&m.send_id, me, node))?;
                        Some(EndedSend {
                            send_id: m.send_id,
                            recipient: m.recipient,
                            amount: m.amount,
                            status,
                        })
                    })
                    .collect();
            }
        }
        let mut news = Vec::new();
        if !unavailable {
            for p in self
                .pending
                .iter()
                .filter(|p| !view.pending.iter().any(|q| q.send_id == p.send_id))
            {
                match (p.outgoing, send_outcome(&p.send_id, &p.sender, node)) {
                    (true, Some(CancellableStatus::Settled)) => news.push(format!(
                        "Your {} to {} is final: delivered.",
                        p.amount.format_display(),
                        p.recipient.short_hex()
                    )),
                    (false, Some(CancellableStatus::Settled)) => news.push(format!(
                        "{} from {} is now yours: the cancel window has ended.",
                        p.amount.format_display(),
                        p.sender.short_hex()
                    )),
                    (false, Some(CancellableStatus::Cancelled)) => news.push(format!(
                        "The sender cancelled {} to you before it became yours.",
                        p.amount.format_display()
                    )),
                    _ => {}
                }
            }
        }
        (view, news)
    }
}

// ---------------------------------------------------------------------------------------------
// The wallet's own book
// ---------------------------------------------------------------------------------------------

const KIND_SENT: &str = "cancellable_send";
const KIND_PAID: &str = "paid_recipient";
const KIND_THRESHOLD: &str = "cancel_threshold";

/// A send this wallet made with a cancel window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MadeSend {
    pub send_id: Hash32,
    pub recipient: Address,
    pub amount: Amount,
    pub cancel_until_unix: u64,
}

/// What a wallet keeps about cancellable sends, encrypted with its seed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CancellableBook {
    pub made: Vec<MadeSend>,
    /// Recipients this wallet has paid before (addresses as hex, handles as `@name`).
    pub known_recipients: Vec<String>,
    /// First payments to a new recipient above this get a cancel window by default.
    pub threshold: Amount,
}

impl Default for CancellableBook {
    fn default() -> Self {
        Self {
            made: Vec::new(),
            known_recipients: Vec::new(),
            threshold: Amount::from_bits(DEFAULT_NEW_RECIPIENT_THRESHOLD_BITS),
        }
    }
}

/// The book's file for one wallet on one network (`net` is e.g. `"practice"` or `"mainnet"`).
pub fn cancellable_book_path(dir: &Path, wallet: &Address, net: &str) -> PathBuf {
    dir.join(format!("cancellable-{}-{net}.dat", wallet.short_hex()))
}

/// The key a recipient is remembered under: an address's hex, or a handle lowercased.
pub fn recipient_key(text: &str) -> String {
    let t = text.trim();
    let raw = t.strip_prefix("xcr1_").unwrap_or(t);
    match hex_decode_array::<32>(raw) {
        Some(b) => hex_encode(&b),
        None => t.to_ascii_lowercase(),
    }
}

impl CancellableBook {
    pub fn load(path: &Path, seed: &[u8; 32]) -> Self {
        let mut book = Self::default();
        for e in EncryptedActivityLog::load(path, seed).entries() {
            match e.kind.as_str() {
                KIND_SENT => {
                    let mut it = e.reference.split(':');
                    if let (Some(id), Some(to), Some(until)) = (it.next(), it.next(), it.next())
                        && let (Some(id), Some(to), Ok(until)) = (
                            hex_decode_array::<32>(id),
                            hex_decode_array::<32>(to),
                            until.parse(),
                        )
                    {
                        book.made.push(MadeSend {
                            send_id: Hash32::from_bytes(id),
                            recipient: Address::from_bytes(to),
                            amount: e.amount,
                            cancel_until_unix: until,
                        });
                    }
                }
                KIND_PAID => {
                    if !book.known_recipients.contains(&e.reference) {
                        book.known_recipients.push(e.reference.clone());
                    }
                }
                KIND_THRESHOLD => book.threshold = e.amount,
                _ => {}
            }
        }
        book
    }

    /// Whether `recipient` (as typed) is someone this wallet has never paid.
    pub fn is_new_recipient(&self, recipient: &str) -> bool {
        !self.known_recipients.contains(&recipient_key(recipient))
    }

    /// Whether the review screen should start with the cancel window on.
    pub fn window_on_by_default(&self, recipient: &str, amount: Amount) -> bool {
        offer_window_by_default(amount, self.threshold, self.is_new_recipient(recipient))
    }

    /// Remembers that this wallet has paid `recipient`. Call after any successful payment.
    pub fn remember_paid(path: &Path, seed: &[u8; 32], recipient: &str) {
        let key = recipient_key(recipient);
        if key.is_empty() || !Self::load(path, seed).is_new_recipient(&key) {
            return;
        }
        EncryptedActivityLog::append_and_persist(path, seed, KIND_PAID, Amount::ZERO, key, "");
    }

    pub fn remember_made(path: &Path, seed: &[u8; 32], s: &SignedCancellableSend) {
        let reference = format!(
            "{}:{}:{}",
            s.send_id.to_hex(),
            hex_encode(s.recipient.as_bytes()),
            s.cancel_until_unix
        );
        EncryptedActivityLog::append_and_persist(path, seed, KIND_SENT, s.amount, reference, "");
    }

    pub fn set_threshold(path: &Path, seed: &[u8; 32], threshold: Amount) {
        EncryptedActivityLog::append_and_persist(path, seed, KIND_THRESHOLD, threshold, "", "");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_parse_like_people_write_them() {
        assert_eq!(parse_window("10m"), Some(600));
        assert_eq!(parse_window("1h"), Some(3_600));
        assert_eq!(parse_window(" 24 hours "), Some(86_400));
        assert_eq!(parse_window("90"), Some(90));
        assert_eq!(parse_window("45s"), Some(45));
        assert_eq!(parse_window("0"), None);
        assert_eq!(parse_window("soon"), None);
        assert_eq!(parse_window("3d"), None);
    }

    #[test]
    fn the_book_remembers_sends_recipients_and_threshold() {
        let dir = std::env::temp_dir().join(format!("xcr_cancellable_book_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let seed = [0x42; 32];
        let me = xcr_sdk::pocket_keypair(&seed).address();
        let path = cancellable_book_path(&dir, &me, "practice");
        let to = Address::from_bytes([7; 32]);
        let to_text = format!("xcr1_{}", hex_encode(to.as_bytes()));

        let book = CancellableBook::load(&path, &seed);
        assert_eq!(book, CancellableBook::default());
        assert!(book.is_new_recipient(&to_text));
        assert!(book.window_on_by_default(&to_text, Amount::from_credits(101).unwrap()));
        assert!(!book.window_on_by_default(&to_text, Amount::from_credits(100).unwrap()));

        let s = sign_cancellable_send(
            &crate::cli_chain(),
            &seed,
            &to,
            Amount::from_credits(5).unwrap(),
            99,
            fee(),
            [1; 16],
        )
        .unwrap();
        CancellableBook::remember_made(&path, &seed, &s);
        CancellableBook::remember_paid(&path, &seed, &to_text);
        CancellableBook::remember_paid(&path, &seed, &hex_encode(to.as_bytes()));
        CancellableBook::remember_paid(&path, &seed, "@Shop");
        CancellableBook::set_threshold(&path, &seed, Amount::from_credits(20).unwrap());

        let book = CancellableBook::load(&path, &seed);
        assert_eq!(book.made.len(), 1);
        assert_eq!(book.made[0].send_id, s.send_id);
        assert_eq!(book.made[0].cancel_until_unix, 99);
        assert_eq!(book.known_recipients.len(), 2, "one address, one handle");
        assert!(!book.is_new_recipient(&to_text));
        assert!(!book.is_new_recipient("@shop"));
        assert!(book.window_on_by_default("@someone", Amount::from_credits(21).unwrap()));
        // Someone else's seed reads nothing.
        assert_eq!(
            CancellableBook::load(&path, &[0x43; 32]),
            CancellableBook::default()
        );
    }

    #[test]
    fn pending_sends_read_from_each_side() {
        let me = Address::from_bytes([1; 32]);
        let them = Address::from_bytes([2; 32]);
        let w = (
            Hash32::from_bytes([3; 32]),
            them,
            me,
            Amount::from_credits(50).unwrap(),
            1_000,
        );
        let p = PendingSend::from_wire(&w, &me, 400, 300);
        assert!(!p.outgoing);
        assert_eq!(p.status, CancellableStatus::Cancellable);
        assert_eq!(
            (p.cancel_secs_left, p.settle_secs_left, p.settles_at_unix),
            (600, 900, 1_300)
        );
        assert!(p.describe().contains("not yet yours"), "{}", p.describe());
        let late = PendingSend::from_wire(&w, &me, 1_100, 300);
        assert_eq!(late.status, CancellableStatus::Settling);
        assert!(late.describe().contains("no longer be cancelled"));
        let mine = PendingSend::from_wire(&w, &them, 400, 300);
        assert!(mine.outgoing && mine.describe().contains("you can cancel"));
    }
}
