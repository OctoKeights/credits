//! Cancellable sends in Credits Mobile: sending with a cancel window, cancelling, the pending
//! payments both ways, and the new-recipient threshold.
//!
//! A child of the controller, so it runs on the command thread with the worker's own helpers.
//! The wallet-side logic and the view are shared with Credits Desktop and `xcr-cli` in
//! `xcr_cli::cancellable`.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use xcr_cli::cancellable::{
    CancellableBook, cancel_send_with_seed, cancellable_book_path, cancellable_recipient,
    receipt_message, recipient_key, send_cancellable_with_seed, window_label,
};
use xcr_types::{Address, Amount, Hash32};

use super::{Shared, Worker, fee, mutate, network_error, read, toast};
use crate::core::net::Network;

/// What the send review and the pending list ask for. Amounts are parsed by the UI.
#[derive(Debug)]
pub enum CancellableCommand {
    Refresh,
    /// Sends with a cancel window (only from the review sheet).
    Send {
        to: String,
        amount: Amount,
        window_secs: u64,
    },
    /// Cancels this wallet's own pending send.
    Cancel(Hash32),
    /// First payments to someone new above this start with the cancel window on.
    SetThreshold(Amount),
}

impl CancellableCommand {
    /// What the snackbar says while it runs.
    pub fn busy_label(&self) -> Option<&'static str> {
        match self {
            Self::Refresh | Self::SetThreshold(_) => None,
            Self::Send { .. } => Some("Sending…"),
            Self::Cancel(_) => Some("Cancelling…"),
        }
    }
}

fn net_code(n: Network) -> &'static str {
    match n {
        Network::Testnet => "practice",
        Network::Mainnet => "mainnet",
    }
}

/// The wallet's cancellable-send book for the wallet and network in `state`.
pub(super) fn book_path(dir: &Path, state: &Shared) -> PathBuf {
    let st = read(state);
    cancellable_book_path(dir, &st.address, net_code(st.network))
}

/// Re-reads pending sends for `me`, and tells the user when one became final or was
/// cancelled. Used by the poller and after each command.
pub(super) fn refresh(
    state: &Shared,
    dir: &Path,
    me: Address,
    seed: Option<&[u8; 32]>,
    node: SocketAddr,
) {
    let book = book_path(dir, state);
    let before = read(state).cancellable.clone();
    let (view, mut news) = before.refreshed(&me, seed, &book, node);
    mutate(state, |st| {
        st.cancellable = view;
        if let Some(n) = news.pop() {
            toast(st, n, true);
        }
    });
}

impl Worker {
    /// Remembers that this wallet has paid `to`, after any successful payment.
    pub(super) fn remember_paid(&self, seed: &[u8; 32], to: &str) {
        CancellableBook::remember_paid(&book_path(&self.paths.dir, &self.state), seed, to);
        let key = recipient_key(to);
        mutate(&self.state, |st| {
            if !st.cancellable.known_recipients.contains(&key) {
                st.cancellable.known_recipients.push(key);
            }
        });
    }

    pub(super) fn handle_cancellable(&self, cmd: CancellableCommand) {
        let Some(seed) = self.seed() else { return };
        let ep = self.endpoint();
        let me = read(&self.state).address;
        let book = book_path(&self.paths.dir, &self.state);
        match cmd {
            CancellableCommand::Refresh => {}
            CancellableCommand::Send {
                to,
                amount,
                window_secs,
            } => {
                if !self.spendable_check(amount.saturating_add(fee())) {
                    return;
                }
                let recipient = match cancellable_recipient(&to, ep) {
                    Ok(r) => r,
                    Err(e) => return self.fail(e.to_string()),
                };
                match send_cancellable_with_seed(&seed, recipient, amount, window_secs, ep) {
                    Ok((signed, resp)) => match receipt_message(Ok(resp)) {
                        Ok(_) => {
                            CancellableBook::remember_made(&book, &seed, &signed);
                            self.remember_paid(&seed, &to);
                            self.books.current(&self.paths.dir, &self.state, |b| {
                                b.record(
                                    &seed,
                                    xcr_sdk::KIND_SENT,
                                    amount,
                                    to.trim(),
                                    format!("cancellable for {}", window_label(window_secs)),
                                );
                            });
                            let shown = read(&self.state).show(amount);
                            self.ok(format!(
                                "Sent {shown}. You can cancel it for {} under Pending.",
                                window_label(window_secs)
                            ));
                        }
                        Err(why) => return self.fail(why),
                    },
                    Err(e) => return self.fail(network_error(&e)),
                }
            }
            CancellableCommand::Cancel(send_id) => {
                match receipt_message(cancel_send_with_seed(&seed, &send_id, ep)) {
                    Ok(_) => self.ok("Cancelled. The money is back in your wallet."),
                    Err(why) => return self.fail(format!("Couldn't cancel: {why}")),
                }
            }
            CancellableCommand::SetThreshold(t) => {
                CancellableBook::set_threshold(&book, &seed, t);
                mutate(&self.state, |st| st.cancellable.threshold = t);
                let shown = read(&self.state).show(t);
                self.ok(format!(
                    "First payments to someone new above {shown} will offer a cancel window."
                ));
            }
        }
        refresh(&self.state, &self.paths.dir, me, Some(&seed), ep);
    }
}
