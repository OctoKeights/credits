//! First run and unlock (`docs/DESIGN.md` §8): three short screens (what Credits is, private
//! by default, your phrase is your account), then create or restore. Backing up the phrase is
//! nudged from Home afterwards, not forced before the first look.

use egui::{Pos2, Rect, Sense, Ui, Vec2};
use xcr_ui::{Banner, Button, Card, Icon, IconStyle, TextField, TextRole, Weight, space};

use super::theme::Palette;
use super::widgets;
use crate::core::{Command, Controller, MIN_PASSCODE_LEN, Snapshot};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    /// One of the three intro screens.
    Intro(usize),
    Create,
    Restore,
}

impl Default for Step {
    fn default() -> Self {
        Self::Intro(0)
    }
}

#[derive(Default)]
pub struct State {
    step: Step,
    passcode: String,
    confirm: String,
    words: String,
    unlock: String,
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

    /// The system Back gesture: one step back. Typed words and passcodes are kept until the
    /// person leaves the step with the on-screen Back.
    pub fn back(&mut self) {
        self.step = match self.step {
            Step::Intro(n) => Step::Intro(n.saturating_sub(1)),
            Step::Create | Step::Restore => Step::Intro(INTRO.len() - 1),
        };
    }
}

/// The three intro screens: an icon, a title and a line.
const INTRO: [(Icon, &str, &str); 3] = [
    (
        Icon::Wallet,
        "Money you hold yourself",
        "Send, receive, swap and save on Credits, with nobody in the middle.",
    ),
    (
        Icon::Security,
        "Private by default",
        "Payments can hide who you paid and how much. You choose what to share.",
    ),
    (
        Icon::Phrase,
        "Your phrase is your account",
        "24 words restore your wallet on any phone or computer. Keep them on paper.",
    ),
];

pub fn show(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, st: &mut State) {
    ui.spacing_mut().item_spacing.y = space::SM;
    let busy = snap.busy.is_some();

    if snap.initialized && snap.locked {
        return unlock(ui, pal, snap, ctrl, st, busy);
    }
    st.biometric_prompted = false;

    match st.step {
        Step::Intro(n) => intro(ui, pal, st, n.min(INTRO.len() - 1)),
        Step::Create | Step::Restore => create(ui, pal, ctrl, st, busy),
    }
}

/// A simple brand illustration: the gradient circle, a soft ring, and the screen's icon.
fn illustration(ui: &mut Ui, pal: &Palette, icon: Icon) {
    let (r, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 200.0), Sense::hover());
    let c = r.center();
    let p = ui.painter();
    p.circle_filled(c, 92.0, pal.primary_soft);
    p.circle_filled(
        Pos2::new(c.x + 70.0, c.y - 62.0),
        14.0,
        xcr_ui::ACCENT_YELLOW,
    );
    p.circle_filled(Pos2::new(c.x - 78.0, c.y + 56.0), 9.0, pal.primary);
    p.add(xcr_ui::gradient_circle(Rect::from_center_size(
        c,
        Vec2::splat(120.0),
    )));
    icon.paint(p, c, 56.0, xcr_ui::ON_GRADIENT, IconStyle::Fill);
}

fn intro(ui: &mut Ui, pal: &Palette, st: &mut State, n: usize) {
    let theme = widgets::th(ui, pal);
    let (icon, title, line) = INTRO[n];
    ui.add_space(space::XL);
    ui.horizontal(|ui| {
        widgets::logo(ui, 28.0, pal.primary);
        ui.label(TextRole::Title2.text("Credits").color(pal.text));
    });
    ui.add_space(space::LG);
    illustration(ui, pal, icon);
    ui.add_space(space::LG);
    ui.vertical_centered(|ui| {
        ui.label(
            TextRole::Title2
                .text(title)
                .font(egui::FontId::new(26.0, Weight::Semibold.family()))
                .color(pal.text),
        );
        ui.add(egui::Label::new(TextRole::Body.text(line).color(pal.text_muted)).wrap());
        ui.add_space(space::SM);
        dots(ui, pal, n);
    });
    ui.add_space(space::XL);
    if n + 1 < INTRO.len() {
        if widgets::primary(ui, pal, "Next", true).clicked() {
            st.step = Step::Intro(n + 1);
        }
        if widgets::tertiary(ui, pal, "Skip").clicked() {
            st.step = Step::Intro(INTRO.len() - 1);
        }
    } else {
        if widgets::primary(ui, pal, "Create a new wallet", true).clicked() {
            st.step = Step::Create;
        }
        if Button::secondary("I have a recovery phrase")
            .icon(Icon::Phrase)
            .full_width()
            .show(ui, &theme)
            .clicked()
        {
            st.step = Step::Restore;
        }
        ui.vertical_centered(|ui| {
            ui.label(
                TextRole::Caption
                    .text("Mining stays in Credits Desktop.")
                    .color(pal.text_faint),
            );
        });
    }
}

/// Page dots: the current one longer, so position doesn't rely on colour alone.
fn dots(ui: &mut Ui, pal: &Palette, n: usize) {
    let w = 8.0 * 3.0 + 16.0 + 8.0 * 2.0;
    let (r, resp) = ui.allocate_exact_size(Vec2::new(w, 8.0), Sense::hover());
    resp.widget_info(|| {
        egui::WidgetInfo::labeled(
            egui::WidgetType::Label,
            true,
            format!("Screen {} of {}", n + 1, INTRO.len()),
        )
    });
    let mut x = r.left();
    for i in 0..INTRO.len() {
        let (len, col) = if i == n {
            (24.0, pal.primary)
        } else {
            (8.0, pal.border_strong)
        };
        ui.painter().rect_filled(
            Rect::from_min_size(Pos2::new(x, r.top()), Vec2::new(len, 8.0)),
            egui::CornerRadius::same(4),
            col,
        );
        x += len + 8.0;
    }
}

fn create(ui: &mut Ui, pal: &Palette, ctrl: &Controller, st: &mut State, busy: bool) {
    let theme = widgets::th(ui, pal);
    let restoring = st.step == Step::Restore;
    ui.add_space(space::MD);
    ui.label(
        TextRole::Title2
            .text(if restoring {
                "Restore your wallet"
            } else {
                "Create your wallet"
            })
            .color(pal.text),
    );
    ui.add(
        egui::Label::new(
            TextRole::Body
                .text(if restoring {
                    "Enter your 24 words, then choose a passcode for this phone."
                } else {
                    "Choose a passcode. It unlocks the wallet on this phone."
                })
                .color(pal.text_muted),
        )
        .wrap(),
    );
    let _ = Card::new().show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = space::SM;
        let n = st.words.split_whitespace().count();
        if restoring {
            ui.horizontal(|ui| {
                widgets::label(ui, pal, "Recovery phrase");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let chip = if n == 24 {
                        xcr_ui::StatusChip::new(xcr_ui::Tone::Success, Icon::Check, "24 / 24 words")
                    } else {
                        xcr_ui::StatusChip::new(
                            xcr_ui::Tone::Neutral,
                            Icon::Phrase,
                            format!("{n} / 24 words"),
                        )
                    };
                    chip.show(ui, &theme);
                });
            });
            pal.well().show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut st.words)
                        .frame(false)
                        .font(xcr_ui::mono(15.0))
                        .desired_rows(4)
                        .desired_width(f32::INFINITY)
                        .hint_text("Paste or type your words, separated by spaces"),
                );
            });
        }
        let len = st.passcode.chars().count();
        let short = (len > 0 && len < MIN_PASSCODE_LEN)
            .then(|| format!("{} more characters", MIN_PASSCODE_LEN - len));
        let _ = TextField::new("Passcode", &mut st.passcode)
            .password()
            .helper("At least 6 characters")
            .error(short.as_deref())
            .show(ui, &theme);
        let mismatch = (!st.confirm.is_empty() && st.passcode != st.confirm)
            .then_some("The passcodes don't match");
        let _ = TextField::new("Confirm passcode", &mut st.confirm)
            .password()
            .error(mismatch)
            .show(ui, &theme);
        if len >= MIN_PASSCODE_LEN && st.passcode == st.confirm {
            widgets::ok_line(ui, pal, "Passcodes match");
        }
    });
    let _ = Banner::info("The passcode can't be recovered.")
        .message("Your 24-word recovery phrase can always restore the wallet.")
        .show(ui, &theme);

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
    if widgets::tertiary(ui, pal, "Back").clicked() {
        st.clear_secrets();
        st.step = Step::Intro(INTRO.len() - 1);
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
    let theme = widgets::th(ui, pal);
    let biometric = snap.biometric.filter(|_| snap.biometric_unlock);
    // Offer Face ID / fingerprint straight away, once per lock, as banking apps do.
    if biometric.is_some() && !st.biometric_prompted && !busy {
        st.biometric_prompted = true;
        ctrl.send(Command::UnlockWithBiometric);
    }
    ui.add_space(space::HUGE);
    ui.vertical_centered(|ui| {
        widgets::logo(ui, 64.0, pal.primary);
        ui.add_space(space::SM);
        ui.label(TextRole::Title2.text("Welcome back").color(pal.text));
        ui.label(
            TextRole::Body
                .text("Unlock to see your wallet.")
                .color(pal.text_muted),
        );
    });
    ui.add_space(space::LG);
    let _ = Card::new().show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = space::SM;
        if let Some(b) = biometric {
            let label = format!("Unlock with {}", b.label());
            if Button::primary(&label)
                .icon(Icon::Biometric)
                .blocked(busy.then_some("Unlocking…"))
                .full_width()
                .show(ui, &theme)
                .clicked()
            {
                ctrl.send(Command::UnlockWithBiometric);
            }
        }
        let r = TextField::new("Passcode", &mut st.unlock)
            .password()
            .show(ui, &theme);
        let submit = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        let can = !st.unlock.is_empty() && !busy;
        let label = if busy {
            "Unlocking…"
        } else if st.unlock.is_empty() {
            "Enter your passcode"
        } else {
            "Unlock"
        };
        let primary = biometric.is_none();
        let b = if primary {
            Button::primary(label)
        } else {
            Button::secondary(label)
        };
        if b.icon(Icon::Unlock)
            .blocked((!can).then_some(label))
            .full_width()
            .show(ui, &theme)
            .clicked()
            || (submit && can)
        {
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
