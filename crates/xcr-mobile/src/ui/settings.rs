//! Settings as an inset grouped list: appearance, network, security and about.

use egui::{RichText, Ui};

use super::onboarding::word_grid;
use super::theme::{BODY, CAPTION, Palette};
use super::widgets::{self, Leading};
use crate::core::{AUTO_LOCK_AFTER_SECS, Appearance, Command, Controller, Network, Snapshot};

#[derive(Default)]
pub struct State {
    show_words: bool,
    words: Option<String>,
    confirm_mainnet: bool,
    /// Turning biometric unlock on: asking for the passcode first.
    enabling_biometric: bool,
    passcode: String,
}

/// A settings row with a title, a subtitle and a control on the right.
fn row_with(ui: &mut Ui, pal: &Palette, title: &str, sub: &str, control: impl FnOnce(&mut Ui)) {
    ui.horizontal(|ui| {
        ui.set_min_height(52.0);
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 1.0;
            ui.label(RichText::new(title).size(BODY).color(pal.text));
            if !sub.is_empty() {
                ui.label(RichText::new(sub).size(CAPTION + 1.0).color(pal.muted));
            }
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), control);
    });
}

pub fn show(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, st: &mut State) {
    widgets::group_header(ui, pal, "Appearance");
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        let mut a = snap.appearance;
        if widgets::segmented(
            ui,
            pal,
            &mut a,
            &[
                (Appearance::System, "Automatic"),
                (Appearance::Light, "Light"),
                (Appearance::Dark, "Dark"),
            ],
        ) {
            ctrl.send(Command::SetAppearance(a));
        }
        widgets::row_divider(ui, pal, 0.0);
        let mut hide = snap.hide_figures;
        row_with(
            ui,
            pal,
            "Hide balances",
            "Show •••• instead of amounts",
            |ui| {
                if widgets::switch(ui, pal, &mut hide).changed() {
                    ctrl.send(Command::SetHideFigures(hide));
                }
            },
        );
    });

    widgets::group_header(ui, pal, "Network");
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        let mut net = snap.network;
        if widgets::segmented(
            ui,
            pal,
            &mut net,
            &[
                (Network::Testnet, "Practice"),
                (Network::Mainnet, "Mainnet"),
            ],
        ) {
            if net == Network::Mainnet {
                st.confirm_mainnet = true;
            } else {
                ctrl.send(Command::SetNetwork(net));
            }
        }
        if st.confirm_mainnet {
            widgets::callout(
                ui,
                pal,
                widgets::Tone::Warning,
                "Mainnet uses real XCR. Payments there can't be undone.",
            );
            if widgets::primary(ui, pal, "Switch to Mainnet", true).clicked() {
                ctrl.send(Command::SetNetwork(Network::Mainnet));
                st.confirm_mainnet = false;
            }
            if widgets::secondary(ui, pal, "Stay on Practice").clicked() {
                st.confirm_mainnet = false;
            }
        }
        let status = if snap.online {
            format!("Connected to {}", snap.endpoint)
        } else {
            String::from("Connecting…")
        };
        widgets::note(
            ui,
            pal,
            &format!("The practice network uses free test coins. {status}."),
        );
    });

    widgets::group_header(ui, pal, "Security");
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.spacing_mut().item_spacing.y = 0.0;
        if let Some(b) = snap.biometric {
            let mut on = snap.biometric_unlock || st.enabling_biometric;
            row_with(
                ui,
                pal,
                &format!("Unlock with {}", b.label()),
                "Instead of typing your passcode",
                |ui| {
                    if widgets::switch(ui, pal, &mut on).changed() {
                        if on {
                            st.enabling_biometric = true;
                        } else {
                            st.enabling_biometric = false;
                            st.passcode.clear();
                            ctrl.send(Command::DisableBiometric);
                        }
                    }
                },
            );
            if st.enabling_biometric && !snap.biometric_unlock {
                ui.spacing_mut().item_spacing.y = 8.0;
                let r = widgets::password(ui, pal, "Enter your passcode to turn it on", &mut st.passcode);
                let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                let can = !st.passcode.is_empty() && snap.busy.is_none();
                if widgets::primary(ui, pal, "Turn on", can).clicked() || (enter && can) {
                    ctrl.send(Command::EnableBiometric {
                        passcode: std::mem::take(&mut st.passcode),
                    });
                }
                ui.spacing_mut().item_spacing.y = 0.0;
            } else if snap.biometric_unlock {
                st.enabling_biometric = false;
            }
            widgets::row_divider(ui, pal, 0.0);
        }
        if widgets::list_row(
            ui,
            pal,
            Leading::Icon("🛡", pal.btn, pal.tint),
            "Lock now",
            &format!("Also locks after {} minutes in the background", AUTO_LOCK_AFTER_SECS / 60),
            "›",
            None,
        )
        .clicked()
        {
            st.show_words = false;
            st.words = None;
            ctrl.send(Command::Lock);
        }
        widgets::row_divider(ui, pal, 52.0);
        let resp = widgets::list_row(
            ui,
            pal,
            Leading::Icon("🗝", pal.gold, pal.gold.gamma_multiply(0.15)),
            if st.show_words { "Hide recovery phrase" } else { "Show recovery phrase" },
            "The 24 words that restore this wallet",
            "›",
            None,
        );
        if resp.clicked() {
            st.show_words = !st.show_words;
            st.words = None;
        }
        if st.show_words {
            ui.spacing_mut().item_spacing.y = 8.0;
            if st.words.is_none() {
                st.words = ctrl.recovery_words();
            }
            widgets::callout(ui, pal, widgets::Tone::Danger, "Anyone with these words can take your money. Make sure nobody can see your screen.");
            if let Some(w) = &st.words {
                word_grid(ui, pal, w);
            }
        }
        ui.spacing_mut().item_spacing.y = 8.0;
        widgets::note(
            ui,
            pal,
            if snap.device_bound {
                "Your wallet file is locked to this phone's secure storage, so a copy of it can't be opened anywhere else."
            } else {
                "This phone has no secure storage the app can use, so your wallet is protected by your passcode alone."
            },
        );
    });

    widgets::group_header(ui, pal, "About");
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(
            RichText::new(format!("Credits Mobile {}", xcr_types::FULL_VERSION))
                .size(BODY)
                .color(pal.text),
        );
        widgets::label(ui, pal, "Your public address");
        widgets::address_groups(ui, pal, &snap.full_address_hex);
        widgets::note(
            ui,
            pal,
            "This app is a wallet. Mining and running a node stay in Credits Desktop.",
        );
    });
}
