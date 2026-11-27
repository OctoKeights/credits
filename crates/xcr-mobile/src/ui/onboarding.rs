//! First run, recovery-phrase backup, and unlock.

use egui::{RichText, Ui};

use super::theme::Palette;
use super::widgets;
use crate::core::{Command, Controller, MIN_PASSCODE_LEN, Snapshot};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Step {
    #[default]
    Welcome,
    Create,
    Restore,
}

#[derive(Default)]
pub struct State {
    step: Step,
    passcode: String,
    confirm: String,
    words: String,
    unlock: String,
    wrote_down: bool,
    reveal: bool,
    words_cache: Option<String>,
}

impl State {
    fn clear_secrets(&mut self) {
        self.passcode.clear();
        self.confirm.clear();
        self.words.clear();
        self.unlock.clear();
    }
}

pub fn show(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, st: &mut State) {
    let busy = snap.busy.is_some();
    ui.vertical_centered(|ui| {
        ui.add_space(24.0);
        widgets::logo(ui, 64.0, pal.hero);
        ui.label(RichText::new("Credits").size(28.0).strong().color(pal.text));
        ui.add_space(4.0);
    });

    if snap.initialized && snap.locked {
        return unlock(ui, pal, ctrl, st, busy);
    }
    if snap.ready() && !snap.backup_confirmed {
        return backup(ui, pal, ctrl, st);
    }
    st.words_cache = None;

    match st.step {
        Step::Welcome => {
            ui.vertical_centered(|ui| {
                ui.label(
                    RichText::new("A private wallet for sending, receiving and trading XCR.")
                        .size(16.0)
                        .color(pal.muted),
                );
            });
            ui.add_space(28.0);
            if widgets::primary(ui, pal, "Create a new wallet", true).clicked() {
                st.step = Step::Create;
            }
            if widgets::secondary(ui, "I already have a recovery phrase").clicked() {
                st.step = Step::Restore;
            }
            ui.add_space(12.0);
            widgets::note(
                ui,
                pal,
                "Your keys stay on this phone. Mining stays on the desktop app; this one is just your wallet.",
            );
        }
        Step::Create | Step::Restore => {
            let restoring = st.step == Step::Restore;
            pal.card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                widgets::section_title(
                    ui,
                    pal,
                    if restoring { "Restore your wallet" } else { "Create your wallet" },
                );
                if restoring {
                    ui.label(RichText::new("24-word recovery phrase").size(14.0).color(pal.muted));
                    ui.add(
                        egui::TextEdit::multiline(&mut st.words)
                            .desired_rows(4)
                            .desired_width(f32::INFINITY)
                            .hint_text("word1 word2 word3 …"),
                    );
                    let n = st.words.split_whitespace().count();
                    if n > 0 && n != 24 {
                        widgets::error(ui, pal, &format!("{n} of 24 words"));
                    }
                }
                widgets::password(ui, pal, "Passcode", &mut st.passcode);
                widgets::password(ui, pal, "Confirm passcode", &mut st.confirm);
                widgets::note(
                    ui,
                    pal,
                    &format!(
                        "At least {MIN_PASSCODE_LEN} characters. It encrypts the wallet on this phone. It can't be recovered, but your recovery phrase can always restore the wallet."
                    ),
                );

                let long_enough = st.passcode.chars().count() >= MIN_PASSCODE_LEN;
                let matches = st.passcode == st.confirm;
                if !st.confirm.is_empty() && !matches {
                    widgets::error(ui, pal, "Passcodes don't match.");
                }
                let words_ok = !restoring || st.words.split_whitespace().count() == 24;
                let can = long_enough && matches && words_ok && !busy;
                ui.add_space(4.0);
                let label = if restoring { "Restore wallet" } else { "Create wallet" };
                if widgets::primary(ui, pal, label, can).clicked() {
                    ctrl.send(Command::CreateWallet {
                        passcode: st.passcode.clone(),
                        recovery_words: restoring.then(|| st.words.clone()),
                    });
                    st.clear_secrets();
                }
                if widgets::secondary(ui, "Back").clicked() {
                    st.clear_secrets();
                    st.step = Step::Welcome;
                }
            });
        }
    }
}

fn unlock(ui: &mut Ui, pal: &Palette, ctrl: &Controller, st: &mut State, busy: bool) {
    ui.add_space(16.0);
    pal.card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::section_title(ui, pal, "Welcome back");
        let r = widgets::password(ui, pal, "Passcode", &mut st.unlock);
        let submit = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        ui.add_space(4.0);
        let can = !st.unlock.is_empty() && !busy;
        if widgets::primary(ui, pal, "Unlock", can).clicked() || (submit && can) {
            ctrl.send(Command::Unlock {
                passcode: std::mem::take(&mut st.unlock),
            });
        }
    });
}

fn backup(ui: &mut Ui, pal: &Palette, ctrl: &Controller, st: &mut State) {
    if st.words_cache.is_none() {
        st.words_cache = ctrl.recovery_words();
    }
    pal.card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::section_title(ui, pal, "Write down your recovery phrase");
        widgets::note(
            ui,
            pal,
            "These 24 words are the only way to get your money back if you lose this phone. Write them on paper, in order. Never type them into a website or share a screenshot.",
        );
        ui.add_space(6.0);
        if !st.reveal {
            if widgets::secondary(ui, "Show my 24 words").clicked() {
                st.reveal = true;
            }
        } else if let Some(words) = &st.words_cache {
            word_grid(ui, pal, words);
        }
        ui.add_space(6.0);
        ui.checkbox(&mut st.wrote_down, "I've written them down somewhere safe");
        ui.add_space(4.0);
        if widgets::primary(ui, pal, "Continue", st.reveal && st.wrote_down).clicked() {
            ctrl.send(Command::ConfirmBackup);
            st.words_cache = None;
            st.reveal = false;
        }
    });
}

/// Numbered three-column grid of the recovery words.
pub fn word_grid(ui: &mut Ui, pal: &Palette, words: &str) {
    pal.well_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        egui::Grid::new("words")
            .num_columns(3)
            .spacing([12.0, 8.0])
            .show(ui, |ui| {
                for (i, w) in words.split_whitespace().enumerate() {
                    ui.label(
                        RichText::new(format!("{:>2}. {w}", i + 1))
                            .monospace()
                            .size(15.0),
                    );
                    if i % 3 == 2 {
                        ui.end_row();
                    }
                }
            });
    });
}
