//! "Move to a new wallet": shown while the wallet's seed was made by an earlier, guessable build
//! (`xcr_sdk::is_current_seed`). Three steps: make the new wallet, write down its words, move the
//! money. The backend does the work (`UserCommand::PrepareWalletMove` and friends).

use eframe::egui;
use xcr_types::{Amount, MIN_BASE_FEE_BITS};
use xcr_ui::{Banner, Button, Icon, Step, Stepper, TextField, TextRole, Tone, space};

use crate::backend::{UserCommand, WalletMove, wallet_move_blocker};
use crate::kit;
use crate::review::{self, Review};
use crate::shell::Cx;

/// What the card remembers between frames.
#[derive(Default)]
pub struct MoveUi {
    password: String,
    written_down: bool,
}

const STEPS: [Step<'static>; 3] = [
    Step {
        title: "Make the new wallet",
        detail: "Credits makes a new key on this computer.",
        actor: "You",
    },
    Step {
        title: "Write down the new words",
        detail: "24 new words replace your old ones.",
        actor: "You",
    },
    Step {
        title: "Move your money",
        detail: "One private payment to the new wallet.",
        actor: "The network",
    },
];

/// Draws the card when there's something to show; draws nothing for a wallet that's fine.
pub fn render(ui: &mut egui::Ui, cx: &mut Cx, mv: &mut MoveUi) {
    let snap = cx.snap;
    if snap.wallet_move == WalletMove::Idle && !snap.seed_outdated {
        return;
    }
    let th = cx.th;
    kit::card(ui, &th, "Move to a new wallet", |ui| {
        let current = match &snap.wallet_move {
            WalletMove::Idle => 0,
            WalletMove::Ready { .. } => 1,
            WalletMove::Moving => 2,
            WalletMove::Done { .. } => 3,
        };
        kit::split_ratio(
            ui,
            0.36,
            &mut (&mut *cx, &mut *mv),
            |ui, _| {
                Stepper::new(&STEPS, current).show(ui, &th);
            },
            |ui, (cx, mv)| match &snap.wallet_move {
                WalletMove::Idle => start(ui, cx, mv),
                WalletMove::Ready { words, new_short } => ready(ui, cx, mv, words, new_short),
                WalletMove::Moving => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(
                            TextRole::Body
                                .text("Moving your money to your new wallet…")
                                .color(th.pal.text),
                        );
                    });
                }
                WalletMove::Done { moved } => done(ui, cx, mv, *moved),
            },
        );
    });
}

fn fee() -> Amount {
    Amount::from_bits(MIN_BASE_FEE_BITS)
}

fn start(ui: &mut egui::Ui, cx: &mut Cx, mv: &mut MoveUi) {
    let th = cx.th;
    let snap = cx.snap;
    let _ = Banner::danger("This wallet's key could be worked out")
        .message("It was made by an earlier version of Credits, which made the key from the time it was created. Move your money to a new wallet before the main network starts. It takes about a minute.")
        .show(ui, &th);
    ui.add_space(space::SM);
    if let Some(why) = wallet_move_blocker(snap) {
        kit::status_line(ui, &th, Tone::Danger, Icon::Failed, why);
        return;
    }
    let mut submit = false;
    if snap.encrypted_on_disk {
        kit::form(ui, |ui| {
            let edit = TextField::new("Your wallet password", &mut mv.password)
                .password()
                .helper("The new wallet uses it too.")
                .show(ui, &th);
            submit = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        });
        ui.add_space(space::SM);
    }
    let blocked =
        (snap.encrypted_on_disk && mv.password.is_empty()).then_some("Enter your password");
    if (Button::primary("Make my new wallet")
        .blocked(blocked)
        .show(ui, &th)
        .clicked()
        || submit)
        && blocked.is_none()
    {
        mv.written_down = false;
        cx.send(UserCommand::PrepareWalletMove {
            password: std::mem::take(&mut mv.password),
        });
    }
}

fn ready(ui: &mut egui::Ui, cx: &mut Cx, mv: &mut MoveUi, words: &str, new_short: &str) {
    let th = cx.th;
    let snap = cx.snap;
    kit::subheading(ui, &th, "Write down your new recovery words");
    kit::para(
        ui,
        &th,
        "These 24 words replace your old ones. Write them on paper, in order, and keep them somewhere safe and offline. Anyone with them can take your money.",
    );
    ui.add_space(space::XS);
    crate::screens::onboarding::word_grid(ui, &th, words);
    ui.add_space(space::XS);
    ui.checkbox(&mut mv.written_down, "I've written down all 24 words");
    ui.add_space(space::SM);

    let available = snap.available_wallet_balance();
    let moving = available.checked_sub(fee()).unwrap_or(Amount::ZERO);
    let label = if moving.is_zero() {
        "Switch to my new wallet"
    } else {
        "Move my money"
    };
    let blocked = (!mv.written_down).then_some("Write down your words first");
    if Button::primary(label)
        .blocked(blocked)
        .show(ui, &th)
        .clicked()
        && mv.written_down
    {
        let r = if moving.is_zero() {
            Review::new(
                "You're switching to your new wallet",
                label,
                UserCommand::ConfirmWalletMove,
            )
            .summary("There's no money to move. Your new wallet becomes the one you use.")
        } else {
            Review::new(
                "You're moving your money",
                label,
                UserCommand::ConfirmWalletMove,
            )
            .summary(format!(
                "You move {} to your new wallet {new_short}.",
                snap.display_amount(moving)
            ))
            .detail("It arrives as a private payment and shows up in a few seconds.")
            .hero(snap.display_amount(moving))
            .line("Network fee", fee().format_display())
        };
        review::request(ui.ctx(), r);
    }
}

fn done(ui: &mut egui::Ui, cx: &mut Cx, mv: &mut MoveUi, moved: Amount) {
    let th = cx.th;
    let snap = cx.snap;
    kit::status_line(
        ui,
        &th,
        Tone::Success,
        Icon::Confirmed,
        "You're using your new wallet.",
    );
    if !moved.is_zero() {
        kit::para(
            ui,
            &th,
            &format!(
                "{} is on its way and will appear in a few seconds.",
                snap.display_amount(moved)
            ),
        );
    }
    kit::para(
        ui,
        &th,
        "Your old wallet file is kept in the app folder as wallet-earlier-build-….dat, in case anything arrives at the old address later. Your old recovery words are no longer needed.",
    );
    ui.add_space(space::SM);
    if Button::secondary("Close").show(ui, &th).clicked() {
        *mv = MoveUi::default();
        cx.send(UserCommand::DismissWalletMove);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::UiSnapshot;
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;
    use std::sync::mpsc::{Receiver, Sender, channel};

    struct Scene {
        snap: UiSnapshot,
        mv: MoveUi,
        tx: Sender<UserCommand>,
    }

    fn card(snap: UiSnapshot) -> (Harness<'static, Scene>, Receiver<UserCommand>) {
        let (tx, rx) = channel();
        let h = Harness::builder()
            .with_size(egui::vec2(1200.0, 900.0))
            .build_state(
                |ctx, s: &mut Scene| {
                    if !crate::kit::fonts_ready(ctx) {
                        return;
                    }
                    egui::CentralPanel::default().show(ctx, |ui| {
                        crate::shell::with_cx(&s.snap, &s.tx, |cx| render(ui, cx, &mut s.mv));
                    });
                    review::show(ctx, &xcr_ui::Palette::light(), &s.tx);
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
        assert!(h.query_by_label("Make my new wallet").is_none());
        assert!(h.query_by_label("Enter your password").is_none());
    }

    #[test]
    fn an_old_wallet_asks_for_the_password_then_prepares() {
        let (mut h, rx) = card(UiSnapshot {
            seed_outdated: true,
            encrypted_on_disk: true,
            ..UiSnapshot::default()
        });
        h.run();
        // No password yet: the button says what's missing.
        h.get_by_label("Enter your password").click();
        h.run();
        assert!(rx.try_recv().is_err(), "no password, no new wallet");
        h.get_by_role(egui::accesskit::Role::PasswordInput)
            .type_text("hunter22");
        h.run();
        h.get_by_label("Make my new wallet").click();
        h.run();
        assert!(matches!(
            rx.try_recv(),
            Ok(UserCommand::PrepareWalletMove { password }) if password == "hunter22"
        ));
    }

    #[test]
    fn money_moves_only_after_the_words_are_written_down_and_reviewed() {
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
        h.get_by_label("Write down your words first").click();
        h.run();
        assert!(
            rx.try_recv().is_err(),
            "moved before the words were written down"
        );
        h.get_by_label("I've written down all 24 words").click();
        h.run();
        h.get_by_label("Move my money").click();
        h.run();
        assert!(rx.try_recv().is_err(), "moved without the review");
        // The dialog's confirm button has the same label; it's the last one.
        let buttons: Vec<_> = h.query_all_by_label("Move my money").collect();
        buttons.last().unwrap().click();
        h.run();
        assert!(matches!(rx.try_recv(), Ok(UserCommand::ConfirmWalletMove)));
    }
}
