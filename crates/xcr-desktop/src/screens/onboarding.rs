//! First run (create or restore, save the phrase, start earning) and the unlock screen. Both
//! sit centred on the canvas without the sidebar: there's nothing to navigate to yet.

use std::fs;

use eframe::egui::{self, Align, Layout, RichText, Vec2};
use xcr_ui::{Banner, Button, Icon, TextField, TextRole, Theme, Tone, space};

use crate::backend::UserCommand;
use crate::kit;
use crate::shell::Cx;

/// What the setup steps remember.
pub struct OnboardingUi {
    step: u8,
    restore: usize,
    password: String,
    words: String,
    enable_earning: bool,
    arm_mainnet: bool,
    gift_code: String,
    saved_card: Option<Result<String, String>>,
    unlock_password: String,
}

impl Default for OnboardingUi {
    fn default() -> Self {
        Self {
            step: 1,
            restore: 0,
            password: String::new(),
            words: String::new(),
            enable_earning: true,
            arm_mainnet: true,
            gift_code: String::new(),
            saved_card: None,
            unlock_password: String::new(),
        }
    }
}

/// Setup while there's no wallet (or it isn't finished), the unlock card while it's locked.
pub fn show(ui: &mut egui::Ui, cx: &mut Cx, st: &mut OnboardingUi) {
    let th = cx.th;
    let snap = cx.snap;
    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let w = 520.0_f32.min(ui.available_width() - 2.0 * space::XL);
            ui.add_space(((ui.available_height() - 560.0) / 3.0).max(space::XXL));
            ui.vertical_centered(|ui| {
                ui.allocate_ui_with_layout(Vec2::new(w, 0.0), Layout::top_down(Align::Min), |ui| {
                    ui.set_width(w);
                    brand(ui, &th);
                    ui.add_space(space::LG);
                    let card = th.pal.sheet().inner_margin(egui::Margin::same(space::XL as i8));
                    card.show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        if !snap.initialized || !snap.onboarding_done {
                            let step = if snap.initialized { st.step.max(2) } else { 1 };
                            steps(ui, &th, step);
                            match step {
                                1 => create(ui, cx, st),
                                2 => phrase(ui, cx, st),
                                _ => earning(ui, cx, st),
                            }
                        } else {
                            ui.label(TextRole::Title2.text("Unlock your wallet").color(th.pal.text));
                            kit::para(
                                ui,
                                &th,
                                "Your computer keeps earning while the wallet is locked. Unlock it to send, trade or change your savings.",
                            );
                            ui.add_space(space::MD);
                            if unlock_form(ui, &th, &mut st.unlock_password) {
                                cx.send(UserCommand::UnlockWallet {
                                    password: std::mem::take(&mut st.unlock_password),
                                });
                            }
                        }
                    });
                });
            });
            ui.add_space(space::XXL);
        });
}

/// The Credits mark and name.
fn brand(ui: &mut egui::Ui, th: &Theme) {
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(Vec2::splat(40.0), egui::Sense::hover());
        ui.painter().add(xcr_ui::gradient_rounded(r, 11, false));
        xcr_ui::paint_logo(ui.painter(), r.shrink(6.0), xcr_ui::ON_GRADIENT);
        ui.label(TextRole::Title2.text("Credits").color(th.pal.text));
    });
}

/// "Step 2 of 3" and three bars.
fn steps(ui: &mut egui::Ui, th: &Theme, step: u8) {
    let pal = &th.pal;
    ui.label(
        TextRole::Caption
            .text(format!("Step {step} of 3"))
            .color(pal.text_muted),
    );
    let (r, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 4.0), egui::Sense::hover());
    let gap = space::XS;
    let seg = (r.width() - 2.0 * gap) / 3.0;
    for i in 0..3u8 {
        let x = r.left() + f32::from(i) * (seg + gap);
        let rr = egui::Rect::from_min_size(egui::pos2(x, r.top()), Vec2::new(seg, 4.0));
        let c = if i < step {
            pal.primary
        } else {
            pal.surface_sunken
        };
        ui.painter().rect_filled(rr, egui::CornerRadius::same(2), c);
    }
    ui.add_space(space::MD);
}

fn create(ui: &mut egui::Ui, cx: &mut Cx, st: &mut OnboardingUi) {
    let th = cx.th;
    let pal = th.pal;
    ui.label(TextRole::Title2.text("Set up your wallet").color(pal.text));
    kit::para(
        ui,
        &th,
        "Your wallet lives on this computer. No email, phone number or ID.",
    );
    ui.add_space(space::MD);
    xcr_ui::SegmentedControl::new(
        &mut st.restore,
        &["Create a new wallet", "Restore from 24 words"],
    )
    .full_width()
    .show(ui, &th);
    ui.add_space(space::MD);
    let restoring = st.restore == 1;
    let word_count = st.words.split_whitespace().count();
    if restoring {
        ui.label(
            TextRole::Caption
                .text("Your 24 recovery words")
                .color(pal.text_muted),
        );
        pal.well().show(ui, |ui| {
            ui.add(
                egui::TextEdit::multiline(&mut st.words)
                    .frame(false)
                    .font(xcr_ui::mono(14.0))
                    .desired_rows(3)
                    .desired_width(f32::INFINITY)
                    .hint_text(RichText::new("word1 word2 word3 …").color(pal.text_faint)),
            );
        });
        kit::note(
            ui,
            &th,
            &format!("{word_count} of 24 words. Separate them with spaces; pasting is fine."),
        );
        ui.add_space(space::SM);
    }
    let field = TextField::new("Password (optional)", &mut st.password)
        .password()
        .hint("Leave blank to open without one")
        .helper(
            "Locks the wallet on this computer. Your recovery phrase still restores it anywhere.",
        )
        .show(ui, &th);
    let enter = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
    ui.add_space(space::LG);
    let blocked = (restoring && word_count != 24).then_some("Enter all 24 words");
    let label = if restoring {
        "Restore my wallet"
    } else {
        "Create my wallet"
    };
    let clicked = Button::primary(label)
        .blocked(blocked)
        .full_width()
        .show(ui, &th)
        .clicked();
    if (clicked || enter) && blocked.is_none() {
        cx.send(UserCommand::CreateOrSetupWallet {
            password: (!st.password.is_empty()).then(|| st.password.clone()),
            recovery_words: restoring.then(|| st.words.clone()),
        });
        st.step = 2;
    }
}

fn phrase(ui: &mut egui::Ui, cx: &mut Cx, st: &mut OnboardingUi) {
    let th = cx.th;
    let pal = th.pal;
    ui.label(
        TextRole::Title2
            .text("Save your recovery phrase")
            .color(pal.text),
    );
    kit::para(
        ui,
        &th,
        "These 24 words are your wallet. Write them down or save the backup card somewhere safe. Anyone who has them can spend your money; nobody, including Credits, can restore them for you.",
    );
    ui.add_space(space::MD);
    match cx.host.secrets.recovery_words() {
        Some((words, card)) => {
            word_grid(ui, &th, &words);
            ui.add_space(space::SM);
            kit::button_row(ui, |ui| {
                if kit::secondary(ui, &th, Icon::Copy, "Copy words").clicked() {
                    ui.ctx().copy_text(words.clone());
                }
                if kit::secondary(ui, &th, Icon::Download, "Save backup card").clicked() {
                    // In a decoy session this goes to its throwaway folder, so the real wallet's card
                    // is never overwritten.
                    let out = crate::safety_tab::data_dir(cx.host.app_dir)
                        .join("Credits-Recovery-Card.txt");
                    st.saved_card = Some(
                        fs::write(&out, &card)
                            .map(|()| out.display().to_string())
                            .map_err(|e| e.to_string()),
                    );
                }
            });
            match &st.saved_card {
                Some(Ok(path)) => {
                    kit::status_line(
                        ui,
                        &th,
                        Tone::Success,
                        Icon::Check,
                        &format!("Saved to {path}"),
                    );
                }
                Some(Err(e)) => {
                    kit::status_line(
                        ui,
                        &th,
                        Tone::Danger,
                        Icon::Failed,
                        &format!("Couldn't save it: {e}"),
                    );
                }
                None => {}
            }
        }
        None => {
            let _ = Banner::info("Your words appear once the wallet is ready")
                .message("This takes a moment after creating it.")
                .show(ui, &th);
        }
    }
    ui.add_space(space::LG);
    if Button::primary("I've saved my words")
        .full_width()
        .show(ui, &th)
        .clicked()
    {
        st.step = 3;
    }
}

/// The 24 words, numbered, in four columns.
pub fn word_grid(ui: &mut egui::Ui, th: &Theme, words: &str) {
    let pal = &th.pal;
    let list: Vec<&str> = words.split_whitespace().collect();
    pal.well().show(ui, |ui| {
        ui.set_width(ui.available_width());
        egui::Grid::new("recovery_words")
            .num_columns(4)
            .spacing(Vec2::new(space::MD, space::XS))
            .show(ui, |ui| {
                for (i, w) in list.iter().enumerate() {
                    ui.horizontal(|ui| {
                        ui.label(
                            TextRole::Caption
                                .text(format!("{:>2}", i + 1))
                                .color(pal.text_faint),
                        );
                        ui.label(RichText::new(*w).font(xcr_ui::mono(14.0)).color(pal.text));
                    });
                    if i % 4 == 3 {
                        ui.end_row();
                    }
                }
            });
    });
}

fn earning(ui: &mut egui::Ui, cx: &mut Cx, st: &mut OnboardingUi) {
    let th = cx.th;
    let pal = th.pal;
    ui.label(TextRole::Title2.text("Start earning").color(pal.text));
    kit::para(
        ui,
        &th,
        "Every new XCR is earned by computers like yours, every 60 seconds. There was no premine.",
    );
    ui.add_space(space::MD);
    kit::toggle_row(
        ui,
        &th,
        &mut st.enable_earning,
        "Earn in the background",
        "Your computer helps run the network while Credits is open. You can pause it any time.",
    );
    ui.add_space(space::XS);
    kit::toggle_row(
        ui,
        &th,
        &mut st.arm_mainnet,
        "Move to mainnet when it starts",
        "On 1 January 2027 at 00:00 UTC, earning switches to real XCR on its own.",
    );
    ui.add_space(space::MD);
    TextField::new("Drop code from a friend (optional)", &mut st.gift_code)
        .hint("xcrdrop1_…")
        .mono()
        .show(ui, &th);
    ui.add_space(space::LG);
    if Button::primary("Open my wallet")
        .full_width()
        .show(ui, &th)
        .clicked()
    {
        cx.send(UserCommand::CompleteOnboarding {
            enable_earning: st.enable_earning,
            arm_mainnet: st.arm_mainnet,
        });
        if !st.gift_code.trim().is_empty() {
            cx.send(UserCommand::RedeemGiftOrHeldPayment {
                code_or_id: st.gift_code.clone(),
            });
        }
    }
}

/// The password field and Unlock button. Returns true when the user asks to unlock, by
/// clicking the button or pressing Enter in the field, with something typed. The field takes
/// keyboard focus as soon as it appears, so people can type straight away.
pub fn unlock_form(ui: &mut egui::Ui, th: &Theme, password: &mut String) -> bool {
    let field = TextField::new("Password", password).password().show(ui, th);
    // Check Enter before refocusing: pressing Enter makes the field give up focus, and grabbing
    // it back first would hide that it was ever pressed.
    let enter = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
    if !field.has_focus() && ui.memory(|m| m.focused().is_none()) {
        field.request_focus();
    }
    ui.add_space(space::MD);
    let blocked = password.is_empty().then_some("Enter your password");
    let clicked = Button::primary("Unlock")
        .icon(Icon::Unlock)
        .blocked(blocked)
        .full_width()
        .show(ui, th)
        .clicked();
    (clicked || enter) && !password.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_kittest::Harness;
    use egui_kittest::kittest::{Key as KKey, Queryable};
    use xcr_ui::Palette;

    /// Renders the unlock form and counts how many times it asks to unlock.
    fn form() -> Harness<'static, (String, u32)> {
        Harness::new_ui_state(
            |ui, (pw, n): &mut (String, u32)| {
                if !kit::fonts_ready(ui.ctx()) {
                    return;
                }
                if unlock_form(ui, &kit::theme(&Palette::light()), pw) {
                    *n += 1;
                    pw.clear();
                }
            },
            (String::new(), 0),
        )
    }

    #[test]
    fn enter_after_typing_the_passcode_unlocks() {
        let mut h = form();
        h.run();
        h.get_by_role(egui::accesskit::Role::PasswordInput)
            .type_text("hunter22");
        h.run();
        assert_eq!(h.state().0, "hunter22", "typing didn't reach the field");
        h.get_by_role(egui::accesskit::Role::PasswordInput)
            .press_keys(&[KKey::Enter]);
        h.run();
        assert_eq!(h.state().1, 1, "Enter didn't unlock");
        assert!(h.state().0.is_empty(), "passcode wasn't cleared");
    }

    #[test]
    fn enter_with_an_empty_field_does_nothing() {
        let mut h = form();
        h.run();
        h.get_by_role(egui::accesskit::Role::PasswordInput)
            .press_keys(&[KKey::Enter]);
        h.run();
        assert_eq!(h.state().1, 0);
        assert!(h.query_by_label("Enter your password").is_some());
    }

    #[test]
    fn the_field_has_focus_without_clicking() {
        let mut h = form();
        h.run();
        h.run();
        assert!(
            h.get_by_role(egui::accesskit::Role::PasswordInput)
                .is_focused()
        );
    }
}
