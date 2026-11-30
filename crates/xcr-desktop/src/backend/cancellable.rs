//! Cancellable sends in Credits Desktop: sending with a cancel window, cancelling, the list of
//! pending payments in both directions, and the new-recipient threshold.
//!
//! A child of `backend`, so it uses the backend's own helpers. The wallet-side logic is shared
//! with Credits Mobile and `xcr-cli` in `xcr_cli::cancellable`.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use xcr_cli::cancellable::{
    CancellableBook, PendingSend, cancel_send_with_seed, cancellable_book_path,
    cancellable_recipient, fee, list_pending, receipt_message, recipient_key,
    send_cancellable_with_seed, send_outcome, window_label,
};
use xcr_sdk::cancellable_sends::{CancellableStatus, offer_window_by_default};
use xcr_sdk::parse_decimal_xcr;
use xcr_types::{Address, Amount, Hash32};

use super::{
    ActiveNetworkMode, CommandCtx, SharedUiState, mutate_state, read_state, record_in_book,
    seed_rpc_endpoint, set_toast,
};

pub enum CancellableCommand {
    /// Sends with a cancel window (only after the review dialog).
    Send {
        to: String,
        amount_str: String,
        window_secs: u64,
    },
    /// Cancels this wallet's own pending send.
    Cancel { send_id: Hash32 },
    /// Sets the amount above which a first payment to a new recipient gets a window by default.
    SetThreshold { amount_str: String },
}

/// What the app shows about cancellable sends.
#[derive(Clone, Debug, Default)]
pub struct CancellableView {
    /// Pending sends from and to this wallet, soonest first.
    pub pending: Vec<PendingSend>,
    /// This wallet's recent sends that have ended, and how.
    pub ended: Vec<(Hash32, Address, Amount, CancellableStatus)>,
    pub threshold: Amount,
    pub known_recipients: Vec<String>,
    /// The node doesn't answer (an older node, or offline).
    pub unavailable: bool,
}

impl CancellableView {
    /// Whether the review screen starts with the cancel window on for this payment.
    pub fn window_on_by_default(&self, recipient: &str, amount: Amount) -> bool {
        let new = !self.known_recipients.contains(&recipient_key(recipient));
        offer_window_by_default(amount, self.threshold, new)
    }
}

fn net_code(mode: ActiveNetworkMode) -> &'static str {
    match mode {
        ActiveNetworkMode::PracticeTestnet => "practice",
        ActiveNetworkMode::MainnetLiveOrStandby => "mainnet",
    }
}

fn book_path(app_dir: &Path, me: &Address, mode: ActiveNetworkMode) -> PathBuf {
    cancellable_book_path(app_dir, me, net_code(mode))
}

/// Remembers that this wallet has paid `recipient`, after any successful payment.
pub(super) fn remember_paid(app_dir: &Path, state: &SharedUiState, seed: &[u8; 32], to: &str) {
    let snap = read_state(state);
    let path = book_path(app_dir, &snap.pocket_address, snap.active_mode);
    drop(snap);
    CancellableBook::remember_paid(&path, seed, to);
    let key = recipient_key(to);
    mutate_state(state, |st| {
        if !st.cancellable.known_recipients.contains(&key) {
            st.cancellable.known_recipients.push(key);
        }
    });
}

/// Re-reads pending sends (and, while unlocked, the wallet's book). Says when a pending send
/// to or from this wallet has become final, or was cancelled.
pub(super) fn poll(
    app_dir: &Path,
    state: &SharedUiState,
    seed: Option<[u8; 32]>,
    node: SocketAddr,
) {
    let snap = read_state(state);
    let me = snap.pocket_address;
    let before = snap.cancellable.clone();
    let mode = snap.active_mode;
    drop(snap);

    let pending = list_pending(&me, node);
    let unavailable = pending.is_err();
    let pending = pending.unwrap_or_else(|_| before.pending.clone());

    let mut view = CancellableView {
        pending,
        unavailable,
        ..before.clone()
    };
    if let Some(seed) = seed {
        let book = CancellableBook::load(&book_path(app_dir, &me, mode), &seed);
        view.threshold = book.threshold;
        view.known_recipients = book.known_recipients;
        // How this wallet's recent sends ended: ask only about ones not already known.
        let known: BTreeMap<Hash32, CancellableStatus> =
            before.ended.iter().map(|e| (e.0, e.3)).collect();
        let newest: Vec<_> = book.made.iter().rev().take(10).collect();
        view.ended = newest
            .into_iter()
            .filter(|m| !view.pending.iter().any(|p| p.send_id == m.send_id))
            .filter_map(|m| {
                let status = known
                    .get(&m.send_id)
                    .copied()
                    .or_else(|| send_outcome(&m.send_id, &me, node))?;
                Some((m.send_id, m.recipient, m.amount, status))
            })
            .collect();
    } else if before.threshold.is_zero() {
        view.threshold = CancellableBook::default().threshold;
    }

    // A send that was pending and isn't any more has ended.
    let gone: Vec<&PendingSend> = before
        .pending
        .iter()
        .filter(|p| !view.pending.iter().any(|q| q.send_id == p.send_id))
        .collect();
    let mut news = Vec::new();
    if !unavailable {
        for p in gone {
            if p.outgoing {
                let how = view
                    .ended
                    .iter()
                    .find(|e| e.0 == p.send_id)
                    .map(|e| e.3)
                    .or_else(|| send_outcome(&p.send_id, &me, node));
                if how == Some(CancellableStatus::Settled) {
                    news.push(format!(
                        "✔ Your {} to {} is final: delivered.",
                        p.amount.format_display(),
                        p.recipient.short_hex()
                    ));
                }
            } else {
                match send_outcome(&p.send_id, &p.sender, node) {
                    Some(CancellableStatus::Settled) => news.push(format!(
                        "✔ {} from {} is now yours: the cancel window has ended.",
                        p.amount.format_display(),
                        p.sender.short_hex()
                    )),
                    Some(CancellableStatus::Cancelled) => news.push(format!(
                        "The sender cancelled {} to you before it became yours.",
                        p.amount.format_display()
                    )),
                    _ => {}
                }
            }
        }
    }
    mutate_state(state, |st| {
        st.cancellable = view;
        if let Some(n) = news.pop() {
            set_toast(st, n, true);
        }
    });
}

pub(super) fn handle(cmd: CancellableCommand, ctx: &CommandCtx<'_>) {
    let state = ctx.state;
    let Some(seed) = ctx
        .unlocked_seed
        .lock()
        .unwrap()
        .as_ref()
        .map(|z| *z.as_bytes())
    else {
        mutate_state(state, |st| {
            set_toast(st, "Unlock your wallet first.", false)
        });
        return;
    };
    let snap = read_state(state);
    let mode = snap.active_mode;
    let me = snap.pocket_address;
    let spendable = snap.available_wallet_balance();
    drop(snap);
    let ep = seed_rpc_endpoint(mode);
    let book = book_path(ctx.app_dir, &me, mode);
    let fail = |msg: String| mutate_state(state, |st| set_toast(st, msg, false));

    match cmd {
        CancellableCommand::Send {
            to,
            amount_str,
            window_secs,
        } => {
            let Some(amount) = parse_decimal_xcr(amount_str.trim()).filter(|a| !a.is_zero()) else {
                return fail("Enter an amount above zero.".into());
            };
            if amount.saturating_add(fee()) > spendable {
                return fail(format!(
                    "Not enough spendable XCR: this needs {} and {} is available.",
                    amount.saturating_add(fee()).format_display(),
                    spendable.format_display()
                ));
            }
            let recipient = match cancellable_recipient(&to, ep) {
                Ok(r) => r,
                Err(e) => return fail(e.to_string()),
            };
            match send_cancellable_with_seed(&seed, recipient, amount, window_secs, ep)
                .map(|(s, r)| (s, receipt_message(Ok(r))))
            {
                Ok((signed, Ok(_))) => {
                    CancellableBook::remember_made(&book, &seed, &signed);
                    remember_paid(ctx.app_dir, state, &seed, &to);
                    record_in_book(
                        ctx.app_dir,
                        state,
                        &seed,
                        xcr_sdk::KIND_SENT,
                        amount,
                        to.trim(),
                        &format!("cancellable for {}", window_label(window_secs)),
                    );
                    mutate_state(state, |st| {
                        set_toast(
                            st,
                            format!(
                                "✔ Sent {}. You can cancel it for {} under Pending payments.",
                                amount.format_display(),
                                window_label(window_secs)
                            ),
                            true,
                        );
                    });
                    poll(ctx.app_dir, state, Some(seed), ep);
                }
                Ok((_, Err(why))) => fail(format!("Send refused: {why}")),
                Err(e) => fail(format!("Send failed: {e}")),
            }
        }
        CancellableCommand::Cancel { send_id } => {
            match receipt_message(cancel_send_with_seed(&seed, &send_id, ep)) {
                Ok(_) => {
                    mutate_state(state, |st| {
                        set_toast(st, "↩ Cancelled. The money is back in your wallet.", true);
                    });
                    poll(ctx.app_dir, state, Some(seed), ep);
                }
                Err(why) => fail(format!("Couldn't cancel: {why}")),
            }
        }
        CancellableCommand::SetThreshold { amount_str } => {
            let Some(t) = parse_decimal_xcr(amount_str.trim()) else {
                return fail("Enter an amount, e.g. 100.".into());
            };
            CancellableBook::set_threshold(&book, &seed, t);
            mutate_state(state, |st| {
                st.cancellable.threshold = t;
                set_toast(
                    st,
                    format!(
                        "✔ First payments to someone new above {} will offer a cancel window.",
                        t.format_display()
                    ),
                    true,
                );
            });
        }
    }
}
