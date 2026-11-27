//! Settings: appearance, network, security and backup.

use egui::{RichText, Ui};

use super::onboarding::word_grid;
use super::theme::Palette;
use super::widgets;
use crate::core::{AUTO_LOCK_AFTER_SECS, Command, Controller, Network, Snapshot};

#[derive(Default)]
pub struct State {
    show_words: bool,
    words: Option<String>,
    confirm_mainnet: bool,
}

pub fn show(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, st: &mut State) {
    pal.card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::section_title(ui, pal, "Appearance");
        let mut dark = snap.dark_mode;
        if ui.checkbox(&mut dark, "Dark mode").changed() {
            ctrl.send(Command::SetDarkMode(dark));
        }
        let mut hide = snap.hide_figures;
        if ui.checkbox(&mut hide, "Hide balances").changed() {
            ctrl.send(Command::SetHideFigures(hide));
        }
    });

    ui.add_space(4.0);
    pal.card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::section_title(ui, pal, "Network");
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
            widgets::note(
                ui,
                pal,
                "Mainnet uses real XCR. Payments there can't be undone.",
            );
            ui.horizontal(|ui| {
                if ui.button("Switch to Mainnet").clicked() {
                    ctrl.send(Command::SetNetwork(Network::Mainnet));
                    st.confirm_mainnet = false;
                }
                if ui.button("Stay on Practice").clicked() {
                    st.confirm_mainnet = false;
                }
            });
        }
        widgets::note(
            ui,
            pal,
            &format!(
                "The practice network uses free test coins. Connected to {}.",
                if snap.endpoint.is_empty() {
                    "…"
                } else {
                    &snap.endpoint
                }
            ),
        );
    });

    ui.add_space(4.0);
    pal.card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::section_title(ui, pal, "Security");
        widgets::note(
            ui,
            pal,
            &format!(
                "The wallet locks itself when the app has been in the background for {} minutes.",
                AUTO_LOCK_AFTER_SECS / 60
            ),
        );
        if widgets::secondary(ui, "Lock now").clicked() {
            st.show_words = false;
            st.words = None;
            ctrl.send(Command::Lock);
        }
        ui.add_space(6.0);
        if st.show_words {
            if st.words.is_none() {
                st.words = ctrl.recovery_words();
            }
            if let Some(w) = &st.words {
                widgets::note(ui, pal, "Make sure nobody can see your screen.");
                word_grid(ui, pal, w);
            }
            if widgets::secondary(ui, "Hide recovery phrase").clicked() {
                st.show_words = false;
                st.words = None;
            }
        } else if widgets::secondary(ui, "Show recovery phrase").clicked() {
            st.show_words = true;
        }
    });

    ui.add_space(4.0);
    pal.card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::section_title(ui, pal, "About");
        ui.label(RichText::new(format!("Credits Mobile {}", xcr_types::FULL_VERSION)).size(14.0));
        widgets::note(ui, pal, "Your address");
        widgets::address_text(ui, pal, &snap.full_address_hex);
        widgets::note(
            ui,
            pal,
            "This app is a wallet only. Mining and running a node stay in Credits Desktop.",
        );
    });
}
