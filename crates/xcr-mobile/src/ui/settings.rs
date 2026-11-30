//! Settings as an inset grouped list: appearance, network, security and about.

use std::time::{Duration, Instant};

use egui::{RichText, Ui};

use super::onboarding::word_grid;
use super::theme::{BODY, CAPTION, Palette, SUBHEAD};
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
    /// "Prove you own this wallet" is open.
    show_proof: bool,
    challenge: String,
    proof: Option<Result<String, String>>,
    proof_copied_at: Option<Instant>,
    tax_span: TaxSpan,
    /// When the tax CSV was copied, and how many payments it held.
    tax_copied: Option<(Instant, usize)>,
    /// The challenge's Paste button was tapped; the shell delivers the clipboard next frame.
    pub(super) paste_requested: bool,
    /// "Open-source licences" is open.
    show_licences: bool,
    /// Which licence text is showing, if any.
    open_licence: Option<LicenceRow>,
}

/// A row in "Open-source licences" whose text can be shown.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LicenceRow {
    /// Credits Mobile's own licence.
    App,
    /// A third-party crate, by its index in [`crate::licences::Notices::components`].
    Component(usize),
}

impl State {
    pub(super) fn open_licences(&mut self) {
        self.show_licences = true;
        self.open_licence = None;
    }

    pub(super) fn open_proof(&mut self, challenge: &str) {
        self.show_proof = true;
        self.deliver_challenge(challenge);
    }

    pub(super) fn deliver_challenge(&mut self, text: &str) {
        self.challenge = text.trim().to_owned();
        self.proof = None;
    }
}

/// The "Prove you own this wallet" row: signs an exchange's challenge so it can check this
/// self-hosted wallet before sending to it (`docs/FINANCIAL_REGULATION.md` 2.2).
fn ownership_proof(ui: &mut Ui, pal: &Palette, ctrl: &Controller, st: &mut State) {
    let resp = widgets::list_row(
        ui,
        pal,
        Leading::Icon("🔑", pal.btn, pal.tint),
        "Prove you own this wallet",
        "For an exchange that asks before sending to you",
        "›",
        None,
    );
    if resp.clicked() {
        st.show_proof = !st.show_proof;
        st.proof = None;
    }
    if !st.show_proof {
        return;
    }
    ui.spacing_mut().item_spacing.y = 8.0;
    widgets::note(
        ui,
        pal,
        "Paste the challenge text the exchange gives you. The proof shows you control your address and reveals nothing else: no balance, no history.",
    );
    let (r, paste) = widgets::field_with_action(
        ui,
        pal,
        "Challenge from the exchange",
        &mut st.challenge,
        "e.g. ExampleX withdrawal 4f1c",
        Some("Paste"),
    );
    if paste {
        st.paste_requested = true;
    }
    if r.changed() {
        st.proof = None;
    }
    match &st.proof {
        Some(Ok(proof)) => {
            widgets::ok_line(
                ui,
                pal,
                "Proof ready. Copy it and paste it where the exchange asks.",
            );
            let copied = st
                .proof_copied_at
                .is_some_and(|t| t.elapsed() < Duration::from_secs(2));
            if widgets::primary(
                ui,
                pal,
                if copied { "✔ Copied" } else { "Copy proof" },
                true,
            )
            .clicked()
            {
                ui.ctx().copy_text(proof.clone());
                st.proof_copied_at = Some(Instant::now());
                ui.ctx().request_repaint_after(Duration::from_secs(2));
            }
        }
        other => {
            if let Some(Err(msg)) = other {
                widgets::error(ui, pal, msg);
            }
            let can = !st.challenge.trim().is_empty();
            if widgets::primary(ui, pal, "Create proof", can).clicked() {
                st.proof = Some(match ctrl.prove_ownership(&st.challenge) {
                    Some(Ok(p)) => Ok(p),
                    Some(Err(e)) => Err(e.to_string()),
                    None => Err("Unlock your wallet first.".into()),
                });
            }
        }
    }
}

/// Which records "Copy tax records" copies.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum TaxSpan {
    #[default]
    ThisYear,
    LastYear,
    All,
}

/// "Tax records": copies a CSV of this wallet's history, built on the phone.
fn tax_records(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, st: &mut State) {
    widgets::group_header(ui, pal, "Records");
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(RichText::new("Tax records").size(BODY).color(pal.text));
        widgets::note(
            ui,
            pal,
            "Your payments in and out as a spreadsheet (CSV), built on this phone from your encrypted history. Nothing is sent anywhere. Records start from when this version of the app first saw your balance.",
        );
        let year = xcr_sdk::current_utc_year();
        let (this, last) = (year.to_string(), (year - 1).to_string());
        if widgets::segmented(
            ui,
            pal,
            &mut st.tax_span,
            &[
                (TaxSpan::ThisYear, this.as_str()),
                (TaxSpan::LastYear, last.as_str()),
                (TaxSpan::All, "All years"),
            ],
        ) {
            st.tax_copied = None;
        }
        let copied = st
            .tax_copied
            .filter(|(t, _)| t.elapsed() < Duration::from_secs(4));
        let label = if copied.is_some() { "✔ Copied" } else { "Copy tax records" };
        if widgets::primary(ui, pal, label, true).clicked() {
            let span = match st.tax_span {
                TaxSpan::ThisYear => Some(year),
                TaxSpan::LastYear => Some(year - 1),
                TaxSpan::All => None,
            };
            match ctrl.tax_csv(span) {
                Some((csv, rows)) => {
                    ui.ctx().copy_text(csv);
                    st.tax_copied = Some((Instant::now(), rows));
                    ui.ctx().request_repaint_after(Duration::from_secs(4));
                }
                None => st.tax_copied = None,
            }
        }
        match copied {
            Some((_, rows)) => widgets::ok_line(
                ui,
                pal,
                &format!(
                    "Copied {rows} payment{}. Paste it into a spreadsheet, or into an email to yourself.",
                    if rows == 1 { "" } else { "s" }
                ),
            ),
            None if snap.network == Network::Testnet => widgets::note(
                ui,
                pal,
                "You're on the practice network, so these records are for testing only.",
            ),
            None => widgets::note(
                ui,
                pal,
                "Money out is negative and times are UTC. Check your local rules for how to report it.",
            ),
        }
    });
}

/// Licence texts are wrapped for print at about 80 columns. Joins each paragraph's lines so
/// they wrap to the phone's width instead.
fn reflow(text: &str) -> String {
    text.split("\n\n")
        .map(|para| {
            para.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .collect::<Vec<_>>()
                .join(" ")
        })
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join("\n\n")
}

/// A tappable row with a title and a subtitle that opens or closes a licence text below it.
fn licence_row(
    ui: &mut Ui,
    pal: &Palette,
    id: egui::Id,
    title: &str,
    sub: &str,
    open: bool,
) -> bool {
    let row = ui.horizontal(|ui| {
        ui.set_min_height(48.0);
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 1.0;
            ui.add(egui::Label::new(RichText::new(title).size(BODY).color(pal.text)).wrap());
            ui.add(
                egui::Label::new(RichText::new(sub).size(CAPTION + 1.0).color(pal.muted)).wrap(),
            );
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(
                RichText::new(if open { "Hide" } else { "›" })
                    .size(if open { CAPTION + 1.0 } else { BODY })
                    .color(pal.muted),
            );
        });
    });
    ui.interact(row.response.rect, id, egui::Sense::click())
        .clicked()
}

fn licence_text(ui: &mut Ui, pal: &Palette, text: &str) {
    egui::Frame::NONE
        .fill(pal.input)
        .corner_radius(10)
        .inner_margin(egui::Margin::same(12))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.add(
                egui::Label::new(
                    RichText::new(reflow(text))
                        .size(CAPTION + 1.0)
                        .color(pal.text),
                )
                .wrap(),
            );
        });
}

/// "Open-source licences": the app's own licence, then every library compiled into it.
fn licences(ui: &mut Ui, pal: &Palette, st: &mut State) {
    let resp = widgets::list_row(
        ui,
        pal,
        Leading::Icon("📄", pal.btn, pal.tint),
        "Open-source licences",
        "The code inside this app and the terms it comes under",
        "›",
        None,
    );
    if resp.clicked() {
        st.show_licences = !st.show_licences;
        st.open_licence = None;
    }
    if !st.show_licences {
        return;
    }
    let notices = crate::licences::bundled();
    ui.spacing_mut().item_spacing.y = 8.0;
    widgets::note(
        ui,
        pal,
        "Official app-store builds of Credits Mobile are licensed to you by Sam Keightley under the Apache License 2.0. The source code is published under the GNU AGPL, version 3 or later:",
    );
    ui.hyperlink_to(
        RichText::new(crate::licences::SOURCE_URL).size(SUBHEAD - 0.5),
        crate::licences::SOURCE_URL,
    );
    ui.spacing_mut().item_spacing.y = 0.0;
    let toggle = |st: &mut State, row: LicenceRow| {
        st.open_licence = if st.open_licence == Some(row) {
            None
        } else {
            Some(row)
        };
    };
    let open = st.open_licence == Some(LicenceRow::App);
    let app_id = ui.id().with("licence-app");
    if licence_row(
        ui,
        pal,
        app_id,
        "Credits Mobile",
        "Apache License 2.0",
        open,
    ) {
        toggle(st, LicenceRow::App);
    }
    if open {
        licence_text(ui, pal, crate::licences::APP_STORE_LICENCE);
    }
    ui.add_space(8.0);
    widgets::note(
        ui,
        pal,
        &format!(
            "It's built with {} open-source libraries. Where a library offers a choice of licences, the one this app uses is shown.",
            notices.components.len()
        ),
    );
    ui.add_space(6.0);
    for (i, c) in notices.components.iter().enumerate() {
        widgets::row_divider(ui, pal, 0.0);
        let sub = if c.licence == c.used_under {
            c.licence.clone()
        } else {
            format!("{}, used under {}", c.licence, c.used_under)
        };
        let row = LicenceRow::Component(i);
        let open = st.open_licence == Some(row);
        let row_id = ui.id().with(("licence", i));
        if licence_row(
            ui,
            pal,
            row_id,
            &format!("{} {}", c.name, c.version),
            &sub,
            open,
        ) {
            toggle(st, row);
        }
        if open {
            for &t in &c.texts {
                licence_text(ui, pal, &notices.texts[t]);
                ui.add_space(6.0);
            }
        }
    }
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
        ui.spacing_mut().item_spacing.y = 0.0;
        widgets::row_divider(ui, pal, 52.0);
        ownership_proof(ui, pal, ctrl, st);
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

    tax_records(ui, pal, snap, ctrl, st);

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
        widgets::row_divider(ui, pal, 0.0);
        ui.spacing_mut().item_spacing.y = 0.0;
        licences(ui, pal, st);
    });
}
