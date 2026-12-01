//! "Move to a new wallet", at the top of Home while the wallet's seed was made by an
//! earlier, guessable build (`xcr_sdk::is_current_seed`). Three steps: make the new wallet, write
//! down its words, move the money. The controller does the work.

use egui::Ui;
use xcr_types::{Amount, MIN_BASE_FEE_BITS};

use super::backup::word_grid;
use super::theme::{Palette, SPACE_S};
use super::widgets::{self, Tone};
use crate::core::{Command, Controller, Snapshot, WalletMove};

/// What the card remembers between frames.
#[derive(Default)]
pub struct State {
    passcode: String,
    written_down: bool,
}

/// Draws the card when there's something to show; nothing for a wallet that's fine.
pub fn show(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, st: &mut State) {
    if snap.wallet_move == WalletMove::Idle && !snap.seed_outdated {
        return;
    }
    // The words need the full width, as on the welcome screens, so this step isn't one card.
    if let WalletMove::Ready { words, new_short } = &snap.wallet_move {
        return ready(ui, pal, snap, ctrl, st, words, new_short);
    }
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.spacing_mut().item_spacing.y = SPACE_S;
        match &snap.wallet_move {
            WalletMove::Idle => start(ui, pal, snap, ctrl, st),
            WalletMove::Ready { .. } => {}
            WalletMove::Moving => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    widgets::card_title(ui, pal, "Moving your money…");
                });
            }
            WalletMove::Done { moved } => {
                widgets::card_title(ui, pal, "You're using your new wallet");
                if !moved.is_zero() {
                    widgets::ok_line(
                        ui,
                        pal,
                        &format!("{} is on its way and shows up in a few seconds.", snap.show(*moved)),
                    );
                }
                widgets::note(
                    ui,
                    pal,
                    "Your old words are no longer needed. The old wallet file stays on this phone in case anything arrives at the old address later.",
                );
                if widgets::secondary(ui, pal, "Done").clicked() {
                    *st = State::default();
                    ctrl.send(Command::DismissWalletMove);
                }
            }
        }
    });
}

fn fee() -> Amount {
    Amount::from_bits(MIN_BASE_FEE_BITS)
}

fn start(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, st: &mut State) {
    widgets::card_title(
        ui,
        pal,
        "Move to a new wallet before the main network starts",
    );
    widgets::callout(
        ui,
        pal,
        Tone::Warning,
        "This wallet was made by an earlier version of Credits, which made its key from the time it was created. Someone could work the key out and take your money.",
    );
    widgets::note(
        ui,
        pal,
        "Make a new wallet and move your money into it. It takes about a minute, and you'll get new recovery words.",
    );
    if !snap.total_in_vault().is_zero() {
        widgets::error(
            ui,
            pal,
            "Withdraw everything from your vault first. Withdrawals take 24 hours; then come back here.",
        );
        return;
    }
    widgets::password(
        ui,
        pal,
        "Your passcode (the new wallet uses it too)",
        &mut st.passcode,
    );
    let can = !st.passcode.is_empty() && snap.busy.is_none();
    if widgets::primary(ui, pal, "Make my new wallet", can).clicked() && can {
        st.written_down = false;
        ctrl.send(Command::PrepareWalletMove {
            passcode: std::mem::take(&mut st.passcode),
        });
    }
}

fn ready(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
    words: &str,
    new_short: &str,
) {
    widgets::card_title(ui, pal, "Write down your new words");
    widgets::note(
        ui,
        pal,
        "These 24 words replace your old ones. Write them on paper, in order, and keep them somewhere safe. Anyone with them can take your money.",
    );
    word_grid(ui, pal, words);
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.spacing_mut().item_spacing.y = SPACE_S;
        ui.checkbox(&mut st.written_down, "I've written down all 24 words");

        // Review before any money moves.
        let moving = snap.available().checked_sub(fee()).unwrap_or(Amount::ZERO);
        if moving.is_zero() {
            widgets::note(
                ui,
                pal,
                "There's no money to move. Your new wallet becomes the one you use.",
            );
        } else {
            widgets::kv(ui, pal, "Moving", snap.show(moving));
            widgets::kv(ui, pal, "To", new_short.to_owned());
            widgets::kv(ui, pal, "Network fee", fee().format_display());
        }
        let label = if moving.is_zero() {
            "Switch to my new wallet"
        } else {
            "Move my money"
        };
        let can = st.written_down && snap.busy.is_none();
        if widgets::primary(ui, pal, label, can).clicked() && can {
            ctrl.send(Command::ConfirmWalletMove);
        }
    });
}
