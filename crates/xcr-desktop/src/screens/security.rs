//! Security and recovery: a checkup of what's done and what's left (never nagging), the
//! recovery phrase, locking, moving away from an outdated wallet, and the home for family
//! and recovery contacts.

use eframe::egui;
use xcr_ui::{Avatar, Banner, Button, Icon, ListRow, StatusChip, Tone, space};

use crate::backend::UserCommand;
use crate::kit;
use crate::nav::{Screen, Target};
use crate::shell::Cx;
use crate::wallet_move::{self, MoveUi};

#[derive(Default)]
pub struct SecurityUi {
    show_words: bool,
    pub move_ui: MoveUi,
    pub safety: crate::safety_tab::SafetyUi,
}

pub fn show(
    ui: &mut egui::Ui,
    cx: &mut Cx,
    st: &mut SecurityUi,
    family: &mut crate::family_tab::FamilyUi,
) {
    let th = cx.th;
    let snap = cx.snap;
    kit::page_header(
        ui,
        &th,
        "Security and recovery",
        Screen::Security.blurb(),
        |ui| {
            if snap.encrypted_on_disk
                && Button::secondary("Lock now")
                    .icon(Icon::Lock)
                    .compact()
                    .show(ui, &th)
                    .clicked()
            {
                cx.send(UserCommand::LockWallet);
            }
        },
    );
    wallet_move::render(ui, cx, &mut st.move_ui);
    kit::split(
        ui,
        &mut (&mut *cx, &mut *st),
        |ui, (cx, _)| checkup(ui, cx),
        |ui, (cx, st)| phrase_card(ui, cx, st),
    );
    // Alerts, checked contacts and check words, envelopes and the duress PIN.
    ui.add_space(space::MD);
    ui.label(
        xcr_ui::TextRole::Title2
            .text("Safeguards")
            .color(th.pal.text),
    );
    ui.add_space(space::XS);
    crate::safety_tab::render(ui, cx.snap, &th.pal, &mut st.safety, cx.host.cmd_tx);
    // Recovery contacts and family pockets.
    ui.add_space(space::MD);
    ui.label(
        xcr_ui::TextRole::Title2
            .text("Family and recovery")
            .color(th.pal.text),
    );
    ui.add_space(space::XS);
    crate::family_tab::render(ui, cx.snap, family, cx.host.cmd_tx, &th.pal);
}

/// What's done and what's left, each with its state in words.
fn checkup(ui: &mut egui::Ui, cx: &mut Cx) {
    let th = cx.th;
    let snap = cx.snap;
    let mut go = None;
    kit::card(ui, &th, "Checkup", |ui| {
        let rows: [(Icon, &str, &str, StatusChip, Option<Target>); 4] = [
            (
                Icon::Key,
                "Wallet keys",
                if snap.seed_outdated {
                    "Made by an older version that could be guessed. Move to a new wallet."
                } else {
                    "Made by this version of Credits."
                },
                if snap.seed_outdated {
                    StatusChip::new(Tone::Danger, Icon::Warning, "Move now")
                } else {
                    StatusChip::new(Tone::Success, Icon::Check, "Good")
                },
                None,
            ),
            (
                Icon::Lock,
                "Password on this computer",
                if snap.encrypted_on_disk {
                    "Needed to open the wallet and to spend."
                } else {
                    "The wallet opens without one. Choose one when you next set up or restore it."
                },
                if snap.encrypted_on_disk {
                    StatusChip::new(Tone::Success, Icon::Check, "On")
                } else {
                    StatusChip::new(Tone::Neutral, Icon::Info, "Off")
                },
                None,
            ),
            (
                Icon::Vault,
                "Safety Vault",
                if snap.vault.balance.is_zero() {
                    "Savings in the vault take 24 hours to leave, so a thief can be stopped."
                } else {
                    "Your savings take 24 hours to leave."
                },
                if snap.vault.balance.is_zero() {
                    StatusChip::new(Tone::Neutral, Icon::Info, "Not used")
                } else {
                    StatusChip::new(Tone::Success, Icon::Check, "In use")
                },
                Some(Target::segment(Screen::Grow, 0)),
            ),
            (
                Icon::Phrase,
                "Recovery phrase",
                "Your 24 words restore the wallet anywhere. Keep them offline.",
                StatusChip::new(Tone::Info, Icon::Phrase, "Keep it safe"),
                None,
            ),
        ];
        for (icon, title, sub, chip, target) in rows {
            let mut row = ListRow::new(title)
                .avatar(Avatar::Icon(icon, Tone::Neutral))
                .subtitle(sub)
                .chip(chip);
            row = if target.is_some() {
                row.chevron()
            } else {
                row.static_row()
            };
            if row.show(ui, &th).clicked() && target.is_some() {
                go = target;
            }
        }
    });
    if go.is_some() {
        cx.go = go;
    }
}

fn phrase_card(ui: &mut egui::Ui, cx: &mut Cx, st: &mut SecurityUi) {
    let th = cx.th;
    kit::card(ui, &th, "Recovery phrase", |ui| {
        kit::para(
            ui,
            &th,
            "Anyone with these 24 words can spend your money. Show them only where nobody can see your screen.",
        );
        ui.add_space(space::SM);
        if !st.show_words {
            if Button::secondary("Show recovery phrase")
                .icon(Icon::Show)
                .show(ui, &th)
                .clicked()
            {
                st.show_words = true;
            }
            return;
        }
        match cx.host.secrets.recovery_words() {
            Some((words, card)) => {
                super::onboarding::word_grid(ui, &th, &words);
                ui.add_space(space::SM);
                kit::button_row(ui, |ui| {
                    if kit::secondary(ui, &th, Icon::Hide, "Hide").clicked() {
                        st.show_words = false;
                    }
                    if kit::secondary(ui, &th, Icon::Copy, "Copy words").clicked() {
                        ui.ctx().copy_text(words.clone());
                    }
                    if kit::secondary(ui, &th, Icon::Download, "Save backup card").clicked() {
                        // In a decoy session this goes to its throwaway folder, so the real wallet's card
                        // is never overwritten.
                        let out = crate::safety_tab::data_dir(cx.host.app_dir)
                            .join("Credits-Recovery-Card.txt");
                        let _ = std::fs::write(&out, &card);
                        ui.ctx().copy_text(out.display().to_string());
                    }
                });
                kit::note(
                    ui,
                    &th,
                    "The backup card is saved in the data folder; its path is copied for you.",
                );
            }
            None => {
                let _ = Banner::info("Unlock to see your phrase")
                    .message("The words are only available while the wallet is unlocked.")
                    .show(ui, &th);
            }
        }
    });
}
