//! "Move to a New Wallet": shown while the wallet's seed was made by an earlier, guessable build
//! (`xcr_sdk::is_current_seed`). Three steps: make the new wallet, write down its words, move the
//! money. The backend does the work (`UserCommand::PrepareWalletMove` and friends).

use std::sync::mpsc::Sender;

use eframe::egui::{self, Color32, RichText};
use xcr_types::{Amount, MIN_BASE_FEE_BITS};

use crate::backend::{UiSnapshot, UserCommand, WalletMove, wallet_move_blocker};
use crate::theme_qr::{ThemePalette, primary_button};

/// What the card remembers between frames.
#[derive(Default)]
pub struct MoveUi {
    password: String,
    written_down: bool,
}

/// Draws the card when there's something to show; draws nothing for a wallet that's fine.
pub fn render(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    mv: &mut MoveUi,
    cmd_tx: &Sender<UserCommand>,
    pal: &ThemePalette,
) {
    if snap.wallet_move == WalletMove::Idle && !snap.seed_outdated {
        return;
    }
    pal.card_frame(16, 8)
        .stroke(egui::Stroke::new(1.5_f32, pal.gold))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            match &snap.wallet_move {
                WalletMove::Idle => start(ui, snap, mv, cmd_tx, pal),
                WalletMove::Ready { words, new_short } => {
                    ready(ui, snap, mv, cmd_tx, pal, words, new_short);
                }
                WalletMove::Moving => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(RichText::new("Moving your money to your new wallet…").strong());
                    });
                }
                WalletMove::Done { moved } => done(ui, snap, mv, cmd_tx, pal, *moved),
            }
        });
    ui.add_space(10.0);
}

fn fee() -> Amount {
    Amount::from_bits(MIN_BASE_FEE_BITS)
}

fn start(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    mv: &mut MoveUi,
    cmd_tx: &Sender<UserCommand>,
    pal: &ThemePalette,
) {
    ui.label(
        RichText::new("⚠ Move to a New Wallet Before Mainnet")
            .size(17.5)
            .strong()
            .color(pal.gold),
    );
    ui.label(
        "This wallet was made by an earlier version of Credits, which made its key from the time it was created. Someone could work the key out and take your money.",
    );
    ui.label(
        RichText::new(
            "Make a new wallet and move your money into it. It takes about a minute, and you'll get new recovery words.",
        )
        .color(pal.muted),
    );
    ui.add_space(8.0);
    if let Some(why) = wallet_move_blocker(snap) {
        ui.label(RichText::new(why).color(pal.red));
        return;
    }
    let mut submit = false;
    if snap.encrypted_on_disk {
        ui.label("Your wallet password (the new wallet will use it too):");
        let edit = ui.add(
            egui::TextEdit::singleline(&mut mv.password)
                .password(true)
                .margin(egui::Margin::symmetric(8, 7))
                .desired_width(320.0),
        );
        submit = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        ui.add_space(4.0);
    }
    let ready = !snap.encrypted_on_disk || !mv.password.is_empty();
    if (primary_button(ui, pal, "Make My New Wallet", ready).clicked() || submit) && ready {
        mv.written_down = false;
        let _ = cmd_tx.send(UserCommand::PrepareWalletMove {
            password: std::mem::take(&mut mv.password),
        });
    }
}

fn ready(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    mv: &mut MoveUi,
    cmd_tx: &Sender<UserCommand>,
    pal: &ThemePalette,
    words: &str,
    new_short: &str,
) {
    ui.label(
        RichText::new("Write Down Your New Recovery Words")
            .size(17.5)
            .strong(),
    );
    ui.label(
        RichText::new(
            "These 24 words replace your old ones. Write them on paper, in order, and keep them somewhere safe and offline. Anyone with them can take your money.",
        )
        .color(pal.muted),
    );
    ui.add_space(6.0);
    pal.well_frame(10, 8).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        let list: Vec<&str> = words.split_whitespace().collect();
        egui::Grid::new("new_wallet_words")
            .num_columns(4)
            .spacing([22.0, 6.0])
            .show(ui, |ui| {
                for row in 0..6 {
                    for col in 0..4 {
                        let i = row + col * 6;
                        if let Some(w) = list.get(i) {
                            ui.label(RichText::new(format!("{:>2}. {w}", i + 1)).monospace());
                        }
                    }
                    ui.end_row();
                }
            });
    });
    ui.add_space(6.0);
    ui.checkbox(&mut mv.written_down, "I've written down all 24 words");
    ui.add_space(8.0);

    // Review before any money moves.
    let available = snap.available_wallet_balance();
    let moving = available.checked_sub(fee()).unwrap_or(Amount::ZERO);
    pal.well_frame(10, 8).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.label(RichText::new("Review").strong());
        if moving.is_zero() {
            ui.label("There's no money to move. Your new wallet becomes the one you use.");
        } else {
            ui.label(format!(
                "Move {} to your new wallet {new_short}.",
                snap.display_amount(moving)
            ));
            ui.label(
                RichText::new(format!(
                    "Network fee: {}. It arrives as a private payment and shows up in a few seconds.",
                    fee().format_display()
                ))
                .color(pal.muted),
            );
        }
    });
    ui.add_space(8.0);
    let label = if moving.is_zero() {
        "Switch to My New Wallet"
    } else {
        "Move My Money"
    };
    if primary_button(ui, pal, label, mv.written_down).clicked() && mv.written_down {
        let _ = cmd_tx.send(UserCommand::ConfirmWalletMove);
    }
}

fn done(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    mv: &mut MoveUi,
    cmd_tx: &Sender<UserCommand>,
    pal: &ThemePalette,
    moved: Amount,
) {
    ui.label(
        RichText::new("✔ You're Using Your New Wallet")
            .size(17.5)
            .strong()
            .color(pal.green),
    );
    if !moved.is_zero() {
        ui.label(format!(
            "{} is on its way and will appear in a few seconds.",
            snap.display_amount(moved)
        ));
    }
    ui.label(
        RichText::new(
            "Your old wallet file is kept in the app folder as wallet-earlier-build-….dat, in case anything arrives at the old address later. Your old recovery words are no longer needed.",
        )
        .color(pal.muted),
    );
    ui.add_space(6.0);
    if ui
        .add(egui::Button::new(RichText::new("Close").color(Color32::WHITE)).fill(pal.btn))
        .clicked()
    {
        *mv = MoveUi::default();
        let _ = cmd_tx.send(UserCommand::DismissWalletMove);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;
    use std::sync::mpsc::{Receiver, channel};

    struct Scene {
        snap: UiSnapshot,
        mv: MoveUi,
        tx: Sender<UserCommand>,
    }

    fn card(snap: UiSnapshot) -> (Harness<'static, Scene>, Receiver<UserCommand>) {
        let (tx, rx) = channel();
        let h = Harness::new_ui_state(
            |ui, s: &mut Scene| {
                if crate::kit::fonts_ready(ui.ctx()) {
                    render(ui, &s.snap, &mut s.mv, &s.tx, &ThemePalette::light());
                }
            },
            Scene {
                snap,
                mv: MoveUi::default(),
                tx,
            },
        );
        (h, rx)
    }

    #[test]
    fn a_current_wallet_shows_nothing() {
        let (mut h, _rx) = card(UiSnapshot::default());
        h.run();
        assert!(h.query_by_label("Make My New Wallet").is_none());
    }

    #[test]
    fn an_old_wallet_asks_for_the_password_then_prepares() {
        let (mut h, rx) = card(UiSnapshot {
            seed_outdated: true,
            encrypted_on_disk: true,
            ..UiSnapshot::default()
        });
        h.run();
        h.get_by_label("Make My New Wallet").click();
        h.run();
        assert!(rx.try_recv().is_err(), "no password, no new wallet");
        h.get_by_role(egui::accesskit::Role::PasswordInput)
            .type_text("hunter22");
        h.run();
        h.get_by_label("Make My New Wallet").click();
        h.run();
        assert!(matches!(
            rx.try_recv(),
            Ok(UserCommand::PrepareWalletMove { password }) if password == "hunter22"
        ));
    }

    #[test]
    fn money_moves_only_after_the_words_are_written_down() {
        let (mut h, rx) = card(UiSnapshot {
            seed_outdated: true,
            balance: Amount::from_credits(5).unwrap(),
            wallet_move: WalletMove::Ready {
                words: xcr_sdk::encode_mnemonic_24(&[7u8; 32]),
                new_short: "xcr1_5eed".into(),
            },
            ..UiSnapshot::default()
        });
        h.run();
        h.get_by_label("Move My Money").click();
        h.run();
        assert!(
            rx.try_recv().is_err(),
            "moved before the words were written down"
        );
        h.get_by_label("I've written down all 24 words").click();
        h.run();
        h.get_by_label("Move My Money").click();
        h.run();
        assert!(matches!(rx.try_recv(), Ok(UserCommand::ConfirmWalletMove)));
    }
}
