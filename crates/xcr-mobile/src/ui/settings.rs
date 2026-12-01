//! The screens under You: Security (the checkup, biometric unlock, lock, recovery phrase),
//! Settings (appearance, hide balances, network), Advanced (prove ownership, tax records, the
//! public address) and Open-source licences.

use std::time::{Duration, Instant};

use egui::Ui;
use xcr_ui::{Avatar, Banner, Button, Card, Icon, ListRow, StatusChip, TextField, TextRole, Tone};

use super::backup::word_grid;
use super::theme::Palette;
use super::widgets::{self, Leading};
use super::{Go, Route};
use crate::core::{AUTO_LOCK_AFTER_SECS, Appearance, Command, Controller, Network, Snapshot};

#[derive(Default)]
pub struct State {
    show_words: bool,
    words: Option<String>,
    confirm_mainnet: bool,
    /// A node address being typed to add to the list ("Add a node").
    node_text: String,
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

// ---------------------------------------------------------------------------------------------
// Security
// ---------------------------------------------------------------------------------------------

/// One line of the security checkup: what it is, whether it's done, and where to fix it.
struct Check {
    title: &'static str,
    done_text: &'static str,
    todo_text: &'static str,
    done: bool,
    fix: Option<Route>,
}

fn checkup(snap: &Snapshot) -> Vec<Check> {
    let mut checks = vec![
        Check {
            title: "Phrase backed up",
            done_text: "Written down and checked",
            todo_text: "Write it down, then check",
            done: snap.backup_confirmed,
            fix: Some(Route::Backup),
        },
        Check {
            title: "Locked to this phone",
            done_text: "Copies won't open elsewhere",
            todo_text: "No secure storage here",
            done: snap.device_bound,
            fix: None,
        },
        Check {
            title: "Strong wallet keys",
            done_text: "Made by this version",
            todo_text: "Move to a new wallet",
            done: !snap.seed_outdated,
            fix: None,
        },
    ];
    if let Some(b) = snap.biometric {
        checks.push(Check {
            title: match b.label() {
                "Face ID" => "Face ID unlock",
                _ => "Biometric unlock",
            },
            done_text: "On",
            todo_text: "Turn it on below",
            done: snap.biometric_unlock,
            fix: None,
        });
    }
    checks
}

/// How many checkup items are done, out of how many.
pub fn checkup_score(snap: &Snapshot) -> (usize, usize) {
    let c = checkup(snap);
    (c.iter().filter(|c| c.done).count(), c.len())
}

pub fn security(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
    nav: &mut Option<Go>,
) {
    let theme = widgets::th(ui, pal);
    let checks = checkup(snap);
    let done = checks.iter().filter(|c| c.done).count();
    let title = if done == checks.len() {
        String::from("Checkup: everything's done")
    } else {
        format!("Checkup: {done} of {} done", checks.len())
    };
    let _ = Card::new().title(&title).show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        for c in &checks {
            let (chip, sub) = if c.done {
                (
                    StatusChip::new(Tone::Success, Icon::Check, "Done"),
                    c.done_text,
                )
            } else {
                (
                    StatusChip::new(Tone::Warning, Icon::Warning, "To do"),
                    c.todo_text,
                )
            };
            let mut row = ListRow::new(c.title)
                .avatar(Avatar::Icon(
                    if c.done {
                        Icon::Confirmed
                    } else {
                        Icon::Security
                    },
                    if c.done { Tone::Success } else { Tone::Warning },
                ))
                .subtitle(sub)
                .chip(chip);
            let fix = c.fix.filter(|_| !c.done);
            row = if fix.is_some() {
                row.chevron()
            } else {
                row.static_row()
            };
            if row.show(ui, &theme).clicked()
                && let Some(r) = fix
            {
                *nav = Some(Go::Push(r));
            }
        }
    });

    let _ = Card::new().title("Unlock and lock").show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        if let Some(b) = snap.biometric {
            let mut on = snap.biometric_unlock || st.enabling_biometric;
            if widgets::switch_row(
                ui,
                pal,
                &format!("Unlock with {}", b.label()),
                "Instead of typing your passcode",
                &mut on,
            ) {
                if on {
                    st.enabling_biometric = true;
                } else {
                    st.enabling_biometric = false;
                    st.passcode.clear();
                    ctrl.send(Command::DisableBiometric);
                }
            }
            if st.enabling_biometric && !snap.biometric_unlock {
                ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
                let r = TextField::new("Enter your passcode to turn it on", &mut st.passcode)
                    .password()
                    .show(ui, &theme);
                let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                let can = !st.passcode.is_empty() && snap.busy.is_none();
                let label = if st.passcode.is_empty() {
                    "Enter your passcode"
                } else {
                    "Turn on"
                };
                if widgets::primary(ui, pal, label, can).clicked() || (enter && can) {
                    ctrl.send(Command::EnableBiometric {
                        passcode: std::mem::take(&mut st.passcode),
                    });
                }
                ui.spacing_mut().item_spacing.y = 0.0;
            } else if snap.biometric_unlock {
                st.enabling_biometric = false;
            }
        }
        let sub = format!(
            "Also locks after {} minutes in the background",
            AUTO_LOCK_AFTER_SECS / 60
        );
        if widgets::list_row(
            ui,
            pal,
            Leading::Icon(Icon::Lock, Tone::Info),
            "Lock now",
            &sub,
            "",
            None,
        )
        .clicked()
        {
            st.show_words = false;
            st.words = None;
            ctrl.send(Command::Lock);
        }
    });

    let _ = Card::new().title("Recovery phrase").show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
        widgets::note(
            ui,
            pal,
            "The 24 words that restore this wallet on any phone or computer.",
        );
        let label = if st.show_words {
            "Hide recovery phrase"
        } else {
            "Show recovery phrase"
        };
        let icon = if st.show_words {
            Icon::Hide
        } else {
            Icon::Phrase
        };
        if Button::secondary(label)
            .icon(icon)
            .full_width()
            .show(ui, &theme)
            .clicked()
        {
            st.show_words = !st.show_words;
            st.words = None;
        }
        if st.show_words {
            if st.words.is_none() {
                st.words = ctrl.recovery_words();
            }
            let _ = Banner::danger("Anyone with these words can take your money.")
                .message("Make sure nobody can see your screen.")
                .show(ui, &theme);
            if let Some(w) = &st.words {
                word_grid(ui, pal, w);
            }
        }
    });
}

// ---------------------------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------------------------

pub fn show(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
    nav: &mut Option<Go>,
) {
    let theme = widgets::th(ui, pal);
    let _ = Card::new().title("Appearance").show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::XS;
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
        widgets::note(
            ui,
            pal,
            "Text size and reduced motion follow your phone's accessibility settings.",
        );
        let mut hide = snap.hide_figures;
        if widgets::switch_row(
            ui,
            pal,
            "Hide balances",
            "Show •••• instead of amounts",
            &mut hide,
        ) {
            ctrl.send(Command::SetHideFigures(hide));
        }
    });

    let _ = Card::new().title("Network").show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
        let mut net = snap.network;
        if widgets::segmented(
            ui,
            pal,
            &mut net,
            &[
                (Network::Testnet, "Practice"),
                (Network::Mainnet, "Main network"),
            ],
        ) {
            if net == Network::Mainnet {
                st.confirm_mainnet = true;
            } else {
                ctrl.send(Command::SetNetwork(net));
            }
        }
        if st.confirm_mainnet {
            let _ = Banner::warning("The main network uses real XCR.")
                .message("Payments there can't be undone.")
                .show(ui, &theme);
            if widgets::primary(ui, pal, "Switch to the main network", true).clicked() {
                ctrl.send(Command::SetNetwork(Network::Mainnet));
                st.confirm_mainnet = false;
            }
            if widgets::tertiary(ui, pal, "Stay on Practice").clicked() {
                st.confirm_mainnet = false;
            }
        }
        widgets::note(ui, pal, "The practice network uses free test coins.");
    });

    let _ = Card::new().title("Nodes").show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
        widgets::note(
            ui,
            pal,
            "This app keeps its own list of nodes. It meets them through the few built into the \
             app, nodes on the same Wi-Fi and nodes you add, and checks what one tells it against \
             another. Add a friend's node, or your own, to depend on nobody else's.",
        );
        let (_, add) = widgets::field_with_action(
            ui,
            pal,
            "Add a node",
            &mut st.node_text,
            "203.0.113.7 or 203.0.113.7:9501",
            Some("Add"),
        );
        if add && !st.node_text.trim().is_empty() {
            ctrl.send(Command::AddNode {
                address: std::mem::take(&mut st.node_text),
            });
        }
    });

    let _ = Card::new().title("About").show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        let version = format!("Credits Mobile {}", xcr_types::FULL_VERSION);
        let _ = ListRow::new(&version)
            .avatar(Avatar::Icon(Icon::Phone, Tone::Neutral))
            .subtitle("A wallet. Mining and running a node stay in Credits Desktop.")
            .static_row()
            .show(ui, &theme);
        if widgets::list_row(
            ui,
            pal,
            Leading::Icon(Icon::Report, Tone::Info),
            "Open-source licences",
            "The code inside this app and its terms",
            "›",
            None,
        )
        .clicked()
        {
            st.open_licences();
            *nav = Some(Go::Push(Route::Licences));
        }
    });
}

// ---------------------------------------------------------------------------------------------
// Advanced
// ---------------------------------------------------------------------------------------------

pub fn advanced(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, st: &mut State) {
    let theme = widgets::th(ui, pal);
    let _ = Card::new()
        .title("Prove you own this wallet")
        .show(ui, &theme, |ui| ownership_proof(ui, pal, ctrl, st));
    tax_records(ui, pal, snap, ctrl, st);
    let _ = Card::new()
        .title("Your public address")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
            widgets::address_groups(ui, pal, &snap.full_address_hex);
            if widgets::pill_icon(ui, pal, Icon::Copy, "Copy address").clicked() {
                ui.ctx().copy_text(snap.full_address_hex.clone());
            }
            widgets::note(
                ui,
                pal,
                "Payments to it are public. For private payments, share your private address from Receive.",
            );
        });
}

/// "Prove you own this wallet": signs an exchange's challenge so it can check this
/// self-hosted wallet before sending to it (`docs/FINANCIAL_REGULATION.md` 2.2).
fn ownership_proof(ui: &mut Ui, pal: &Palette, ctrl: &Controller, st: &mut State) {
    let theme = widgets::th(ui, pal);
    ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
    widgets::note(
        ui,
        pal,
        "For an exchange that asks before sending to you. Paste the challenge text it gives you. The proof shows you control your address and reveals nothing else: no balance, no history.",
    );
    let error = match &st.proof {
        Some(Err(msg)) => Some(msg.clone()),
        _ => None,
    };
    let r = TextField::new("Challenge from the exchange", &mut st.challenge)
        .hint("e.g. ExampleX withdrawal 4f1c")
        .error(error.as_deref())
        .show(ui, &theme);
    if r.changed() {
        st.proof = None;
    }
    if widgets::pill_icon(ui, pal, Icon::Copy, "Paste").clicked() {
        st.paste_requested = true;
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
            if widgets::primary(ui, pal, if copied { "Copied" } else { "Copy proof" }, true)
                .clicked()
            {
                ui.ctx().copy_text(proof.clone());
                st.proof_copied_at = Some(Instant::now());
                ui.ctx().request_repaint_after(Duration::from_secs(2));
            }
        }
        _ => {
            let can = !st.challenge.trim().is_empty();
            let label = if can {
                "Create proof"
            } else {
                "Paste the exchange's challenge"
            };
            if widgets::primary(ui, pal, label, can).clicked() {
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
    let theme = widgets::th(ui, pal);
    let _ = Card::new().title("Tax records").show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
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
        let label = if copied.is_some() {
            "Copied"
        } else {
            "Copy tax records"
        };
        let b = Button::secondary(label)
            .icon(if copied.is_some() { Icon::Check } else { Icon::Copy })
            .full_width()
            .show(ui, &theme);
        if b.clicked() {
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

// ---------------------------------------------------------------------------------------------
// Open-source licences
// ---------------------------------------------------------------------------------------------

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

/// A row with a title and the licence it's under that opens or closes the text below it.
fn licence_row(ui: &mut Ui, pal: &Palette, title: &str, sub: &str, open: bool) -> bool {
    let theme = widgets::th(ui, pal);
    let mut row = ListRow::new(title).subtitle(sub);
    row = if open {
        row.chip(StatusChip::new(Tone::Info, Icon::Expand, "Open"))
    } else {
        row.chevron()
    };
    row.show(ui, &theme).clicked()
}

fn licence_text(ui: &mut Ui, pal: &Palette, text: &str) {
    pal.well().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.add(egui::Label::new(TextRole::Caption.text(reflow(text)).color(pal.text)).wrap());
    });
}

/// "Open-source licences": the app's own licence, then every library compiled into it.
pub fn licences(ui: &mut Ui, pal: &Palette, st: &mut State) {
    let theme = widgets::th(ui, pal);
    let notices = crate::licences::bundled();
    let _ = Card::new().show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::XS;
        widgets::note(
            ui,
            pal,
            "Official app-store builds of Credits Mobile are licensed to you by Sam Keightley under the Apache License 2.0. The source code is published under the GNU AGPL, version 3 or later:",
        );
        ui.hyperlink_to(
            TextRole::Subhead.text(crate::licences::SOURCE_URL),
            crate::licences::SOURCE_URL,
        );
    });
    let toggle = |st: &mut State, row: LicenceRow| {
        st.open_licence = if st.open_licence == Some(row) {
            None
        } else {
            Some(row)
        };
    };
    let _ = Card::new().show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        let open = st.open_licence == Some(LicenceRow::App);
        if licence_row(ui, pal, "Credits Mobile", "Apache License 2.0", open) {
            toggle(st, LicenceRow::App);
        }
        if open {
            licence_text(ui, pal, crate::licences::APP_STORE_LICENCE);
        }
    });
    widgets::note(
        ui,
        pal,
        &format!(
            "It's built with {} open-source libraries. Where a library offers a choice of licences, the one this app uses is shown.",
            notices.components.len()
        ),
    );
    let _ = Card::new().show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        for (i, c) in notices.components.iter().enumerate() {
            let sub = if c.licence == c.used_under {
                c.licence.clone()
            } else {
                format!("{}, used under {}", c.licence, c.used_under)
            };
            let row = LicenceRow::Component(i);
            let open = st.open_licence == Some(row);
            let title = format!("{} {}", c.name, c.version);
            if ui
                .push_id(("licence", i), |ui| {
                    licence_row(ui, pal, &title, &sub, open)
                })
                .inner
            {
                toggle(st, row);
            }
            if open {
                for &t in &c.texts {
                    licence_text(ui, pal, &notices.texts[t]);
                    ui.add_space(6.0);
                }
            }
        }
    });
}
