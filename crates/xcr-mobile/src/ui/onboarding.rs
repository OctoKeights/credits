//! First run, recovery-phrase backup, and unlock.

use egui::{RichText, Ui};

use super::theme::{BODY, CAPTION, Palette, SPACE_L, SPACE_S, SUBHEAD, TITLE};
use super::widgets::{self, Leading};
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
    /// The biometric prompt was shown for this lock, so it isn't shown again on every frame.
    biometric_prompted: bool,
}

impl State {
    fn clear_secrets(&mut self) {
        self.passcode.clear();
        self.confirm.clear();
        self.words.clear();
        self.unlock.clear();
    }
}

fn brand(ui: &mut Ui, pal: &Palette, subtitle: &str) {
    ui.vertical_centered(|ui| {
        ui.add_space(SPACE_L * 2.0);
        widgets::logo(ui, 72.0, pal.hero);
        ui.label(RichText::new("Credits").size(30.0).strong().color(pal.text));
        ui.label(RichText::new(subtitle).size(BODY).color(pal.muted));
        ui.add_space(SPACE_L);
    });
}

pub fn show(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, st: &mut State) {
    ui.spacing_mut().item_spacing.y = 10.0;
    let busy = snap.busy.is_some();

    if snap.initialized && snap.locked {
        brand(ui, pal, "Welcome back");
        return unlock(ui, pal, snap, ctrl, st, busy);
    }
    st.biometric_prompted = false;
    if snap.ready() && !snap.backup_confirmed {
        return backup(ui, pal, ctrl, st);
    }
    st.words_cache = None;

    match st.step {
        Step::Welcome => {
            brand(ui, pal, "Your money, on your phone.");
            pal.card_frame(16, 16).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing.y = 0.0;
                for (icon, title, sub) in [
                    (
                        "🛡",
                        "Your keys stay on this phone",
                        "Nobody else can move your money.",
                    ),
                    (
                        "👁",
                        "Private by default",
                        "Payments can hide who and how much.",
                    ),
                    (
                        "🔀",
                        "Swap and earn",
                        "Trade tokens and earn fees in pools.",
                    ),
                ] {
                    widgets::list_row(
                        ui,
                        pal,
                        Leading::Icon(icon, pal.btn, pal.tint),
                        title,
                        sub,
                        "",
                        None,
                    );
                }
            });
            ui.add_space(SPACE_S);
            if widgets::primary(ui, pal, "Create a new wallet", true).clicked() {
                st.step = Step::Create;
            }
            if widgets::secondary(ui, pal, "I have a recovery phrase").clicked() {
                st.step = Step::Restore;
            }
            ui.vertical_centered(|ui| {
                ui.label(
                    RichText::new("Mining stays in Credits Desktop.")
                        .size(CAPTION)
                        .color(pal.muted),
                );
            });
        }
        Step::Create | Step::Restore => {
            let restoring = st.step == Step::Restore;
            ui.add_space(SPACE_L);
            ui.label(
                RichText::new(if restoring {
                    "Restore your wallet"
                } else {
                    "Create your wallet"
                })
                .size(TITLE)
                .strong()
                .color(pal.text),
            );
            ui.label(
                RichText::new(if restoring {
                    "Enter your 24 words, then choose a passcode for this phone."
                } else {
                    "Choose a passcode. It unlocks the wallet on this phone."
                })
                .size(SUBHEAD + 1.0)
                .color(pal.muted),
            );
            pal.card_frame(16, 16).show(ui, |ui| {
                ui.set_width(ui.available_width());
                let n = st.words.split_whitespace().count();
                if restoring {
                    ui.horizontal(|ui| {
                        widgets::label(ui, pal, "Recovery phrase");
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let col = if n == 24 { pal.green } else { pal.muted };
                            ui.label(
                                RichText::new(format!("{n} / 24 words"))
                                    .size(CAPTION + 1.0)
                                    .color(col),
                            );
                        });
                    });
                    ui.add(
                        egui::TextEdit::multiline(&mut st.words)
                            .desired_rows(4)
                            .desired_width(f32::INFINITY)
                            .margin(egui::Margin::same(12))
                            .hint_text("word1 word2 word3 …"),
                    );
                }
                widgets::password(ui, pal, "Passcode", &mut st.passcode);
                widgets::password(ui, pal, "Confirm passcode", &mut st.confirm);
                let len = st.passcode.chars().count();
                if len > 0 && len < MIN_PASSCODE_LEN {
                    widgets::note(
                        ui,
                        pal,
                        &format!("{} more characters", MIN_PASSCODE_LEN - len),
                    );
                } else if !st.confirm.is_empty() && st.passcode != st.confirm {
                    widgets::error(ui, pal, "The passcodes don't match.");
                } else if len >= MIN_PASSCODE_LEN && st.passcode == st.confirm {
                    widgets::ok_line(ui, pal, "Passcodes match");
                }
            });
            widgets::callout(
                ui,
                pal,
                widgets::Tone::Info,
                "The passcode can't be recovered, but your 24-word recovery phrase can always restore the wallet.",
            );

            let len = st.passcode.chars().count();
            let (label, can) = if restoring && st.words.split_whitespace().count() != 24 {
                ("Enter all 24 words", false)
            } else if len < MIN_PASSCODE_LEN {
                ("Choose a passcode (6+ characters)", false)
            } else if st.passcode != st.confirm {
                ("Confirm your passcode", false)
            } else if busy {
                ("Please wait…", false)
            } else if restoring {
                ("Restore wallet", true)
            } else {
                ("Create wallet", true)
            };
            if widgets::primary(ui, pal, label, can).clicked() {
                ctrl.send(Command::CreateWallet {
                    passcode: st.passcode.clone(),
                    recovery_words: restoring.then(|| st.words.clone()),
                });
                st.clear_secrets();
            }
            if widgets::secondary(ui, pal, "Back").clicked() {
                st.clear_secrets();
                st.step = Step::Welcome;
            }
        }
    }
}

fn unlock(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
    busy: bool,
) {
    let biometric = snap.biometric.filter(|_| snap.biometric_unlock);
    // Offer Face ID / fingerprint straight away, once per lock, as banking apps do.
    if biometric.is_some() && !st.biometric_prompted && !busy {
        st.biometric_prompted = true;
        ctrl.send(Command::UnlockWithBiometric);
    }
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        if let Some(b) = biometric {
            let label = format!("Unlock with {}", b.label());
            if widgets::primary(ui, pal, &label, !busy).clicked() {
                ctrl.send(Command::UnlockWithBiometric);
            }
            ui.add_space(SPACE_S);
        }
        let r = widgets::password(ui, pal, "Passcode", &mut st.unlock);
        let submit = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        let can = !st.unlock.is_empty() && !busy;
        let label = if busy {
            "Unlocking…"
        } else if st.unlock.is_empty() {
            "Enter your passcode"
        } else {
            "Unlock"
        };
        if widgets::primary(ui, pal, label, can).clicked() || (submit && can) {
            ctrl.send(Command::Unlock {
                passcode: std::mem::take(&mut st.unlock),
            });
        }
    });
    widgets::note(
        ui,
        pal,
        "Forgot it? Reinstall the app and restore with your 24 words.",
    );
}

fn backup(ui: &mut Ui, pal: &Palette, ctrl: &Controller, st: &mut State) {
    if st.words_cache.is_none() {
        st.words_cache = ctrl.recovery_words();
    }
    ui.add_space(SPACE_L);
    ui.label(
        RichText::new("Write down your recovery phrase")
            .size(TITLE)
            .strong()
            .color(pal.text),
    );
    ui.label(
        RichText::new(
            "These 24 words are the only way to get your money back if you lose this phone.",
        )
        .size(SUBHEAD + 1.0)
        .color(pal.muted),
    );
    widgets::callout(
        ui,
        pal,
        widgets::Tone::Warning,
        "Write them on paper, in order. Never type them into a website, and don't screenshot them.",
    );
    if !st.reveal {
        pal.card_frame(16, 16).show(ui, |ui| {
            ui.set_width(ui.available_width());
            widgets::empty_state(
                ui,
                pal,
                "🗝",
                "Your words are hidden",
                "Make sure nobody can see your screen.",
            );
            if widgets::primary(ui, pal, "Show my 24 words", true).clicked() {
                st.reveal = true;
            }
        });
    } else if let Some(words) = &st.words_cache {
        word_grid(ui, pal, words);
    }
    ui.horizontal(|ui| {
        ui.label(
            RichText::new("I've written them down")
                .size(BODY)
                .color(pal.text),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            widgets::switch(ui, pal, &mut st.wrote_down);
        });
    });
    let (label, can) = if !st.reveal {
        ("Show your words first", false)
    } else if !st.wrote_down {
        ("Confirm you wrote them down", false)
    } else {
        ("Continue", true)
    };
    if widgets::primary(ui, pal, label, can).clicked() {
        ctrl.send(Command::ConfirmBackup);
        st.words_cache = None;
        st.reveal = false;
    }
}

/// Numbered three-column grid of the recovery words.
pub fn word_grid(ui: &mut Ui, pal: &Palette, words: &str) {
    pal.well_frame(12, 12).show(ui, |ui| {
        ui.set_width(ui.available_width());
        let col_w = (ui.available_width() - 16.0) / 3.0;
        egui::Grid::new("words")
            .num_columns(3)
            .min_col_width(col_w)
            .spacing([8.0, 10.0])
            .show(ui, |ui| {
                for (i, w) in words.split_whitespace().enumerate() {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 4.0;
                        ui.label(
                            RichText::new(format!("{:>2}", i + 1))
                                .monospace()
                                .size(CAPTION)
                                .color(pal.muted),
                        );
                        ui.label(
                            RichText::new(w)
                                .monospace()
                                .size(SUBHEAD + 1.0)
                                .color(pal.text),
                        );
                    });
                    if i % 3 == 2 {
                        ui.end_row();
                    }
                }
            });
    });
}
