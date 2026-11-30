//! Family Pockets (a screen opened from the Wallet screen) and the vault guardian key (in
//! Settings).
//!
//! A parent gives a child or teen their own key to spend from the parent's wallet, within a
//! cap and until an end date; sees what they spend; approves anything bigger; and changes or
//! ends the pocket. Everything that signs goes through the review sheet (`docs/DESIGN.md`).

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use egui::{RichText, Ui};
use xcr_cli::family::{FamilyAction, PocketView};
use xcr_cli::guardian::{GuardianAction, GuardianStatus};
use xcr_cli::payments::KeyStatus;
use xcr_sdk::family_pockets::{FamilyJoinCode, key_fingerprint};
use xcr_sdk::guardian_keys::{GUARDIAN_ROTATION_DELAY_SECS, GuardianRecord};
use xcr_sdk::{format_utc_minute, parse_decimal_xcr};
use xcr_types::{Amount, Hash32, MIN_BASE_FEE_BITS};

use super::Review;
use super::theme::{CAPTION, Palette, SUBHEAD};
use super::widgets::{self, Leading, Tone};
use crate::core::{Command, Controller, Network, Snapshot};

const REFRESH_EVERY: Duration = Duration::from_secs(30);

/// How long a pocket lasts, in days.
const DAYS: [u64; 5] = [1, 7, 30, 90, 365];

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub enum Section {
    /// Pockets this wallet set up for children.
    #[default]
    Children,
    /// This wallet's own pocket from a parent.
    Mine,
}

/// Which field a Paste button fills.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasteField {
    Join,
    Ask,
    Pocket,
    PayTo,
}

pub struct State {
    pub section: Section,
    join: String,
    setup_name: String,
    setup_cap: String,
    setup_days: u64,
    ask_in: String,
    /// The pocket whose "Change" form is open, and its inputs.
    changing: Option<Hash32>,
    change_cap: String,
    change_days: u64,
    my_name: String,
    pocket_in: String,
    pay_to: String,
    pay_amount: String,
    ask_to: String,
    ask_amount: String,
    ask_note: String,
    last_refresh: Option<(Instant, Network)>,
    guardian_loaded: Option<Network>,
    /// A Paste button was tapped; the runner fetches the clipboard for this field.
    pub paste: Option<PasteField>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            section: Section::Children,
            join: String::new(),
            setup_name: String::new(),
            setup_cap: String::from("20"),
            setup_days: 30,
            ask_in: String::new(),
            changing: None,
            change_cap: String::new(),
            change_days: 30,
            my_name: String::new(),
            pocket_in: String::new(),
            pay_to: String::new(),
            pay_amount: String::new(),
            ask_to: String::new(),
            ask_amount: String::new(),
            ask_note: String::new(),
            last_refresh: None,
            guardian_loaded: None,
            paste: None,
        }
    }
}

impl State {
    pub fn deliver_paste(&mut self, f: PasteField, text: &str) {
        let t = text.trim().to_owned();
        match f {
            PasteField::Join => self.join = t,
            PasteField::Ask => self.ask_in = t,
            PasteField::Pocket => self.pocket_in = t,
            PasteField::PayTo => self.pay_to = t,
        }
    }

    /// Takes a scanned or pasted Family code (a join code or a child's request) into the field
    /// that handles it. Returns true if it was one.
    pub fn accept_code(&mut self, text: &str) -> bool {
        let t = text.trim();
        if t.starts_with(FamilyJoinCode::PREFIX) {
            self.section = Section::Children;
            self.join = t.to_owned();
            true
        } else if t.starts_with(xcr_sdk::family_pockets::FamilyAsk::PREFIX) {
            self.section = Section::Children;
            self.ask_in = t.to_owned();
            true
        } else {
            false
        }
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn fee() -> Amount {
    Amount::from_bits(MIN_BASE_FEE_BITS)
}

fn money(snap: &Snapshot, a: Amount) -> String {
    if snap.hide_figures {
        String::from("•••• XCR")
    } else {
        a.format_display()
    }
}

fn network_label(n: Network) -> &'static str {
    match n {
        Network::Testnet => "Practice",
        Network::Mainnet => "Mainnet",
    }
}

fn days_label(d: u64) -> String {
    match d {
        1 => String::from("1 day"),
        365 => String::from("1 year"),
        d => format!("{d} days"),
    }
}

fn days_chip(ui: &mut Ui, pal: &Palette, id: &str, days: &mut u64) {
    let labels: Vec<String> = DAYS.iter().map(|d| days_label(*d)).collect();
    if let Some(i) = widgets::chip_picker(ui, pal, id, &days_label(*days), &labels) {
        *days = DAYS[i];
    }
}

fn paste_field(
    ui: &mut Ui,
    pal: &Palette,
    label: &str,
    text: &mut String,
    hint: &str,
    field: PasteField,
    paste: &mut Option<PasteField>,
) {
    if widgets::field_with_action(ui, pal, label, text, hint, Some("Paste")).1 {
        *paste = Some(field);
    }
}

fn copy_line(ui: &mut Ui, pal: &Palette, label: &str, value: &str) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(label).size(SUBHEAD).color(pal.muted));
        if widgets::pill(ui, pal, "Copy").clicked() {
            ui.ctx().copy_text(value.to_owned());
        }
    });
    let head: String = value.chars().take(48).collect();
    ui.label(
        RichText::new(format!("{head}…"))
            .size(CAPTION)
            .monospace()
            .color(pal.gold),
    );
}

fn status_color(pal: &Palette, s: KeyStatus) -> egui::Color32 {
    match s {
        KeyStatus::Active => pal.green,
        KeyStatus::UsedUp => pal.gold,
        KeyStatus::Expired | KeyStatus::Revoked => pal.muted,
    }
}

fn summary(snap: &Snapshot, p: &PocketView) -> String {
    match p.spent {
        Some(s) => format!(
            "Spent {} of {} · {} left",
            money(snap, s),
            money(snap, p.cap),
            money(snap, p.left())
        ),
        None => format!("Up to {}", money(snap, p.cap)),
    }
}

fn recent(ui: &mut Ui, pal: &Palette, snap: &Snapshot, p: &PocketView) {
    if p.recent.is_empty() {
        widgets::note(ui, pal, "No payments yet.");
    }
    for s in p.recent.iter().take(5) {
        widgets::note(
            ui,
            pal,
            &format!(
                "{} · {} to {}",
                format_utc_minute(s.unix),
                money(snap, s.amount),
                s.to.short_hex()
            ),
        );
    }
}

/// The Family screen.
pub fn show(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    let due = st
        .last_refresh
        .is_none_or(|(t, n)| t.elapsed() >= REFRESH_EVERY || n != snap.network);
    if due {
        st.last_refresh = Some((Instant::now(), snap.network));
        ctrl.send(Command::Family(FamilyAction::Refresh));
    }
    ui.ctx().request_repaint_after(REFRESH_EVERY);
    widgets::segmented(
        ui,
        pal,
        &mut st.section,
        &[
            (Section::Children, "My children"),
            (Section::Mine, "My pocket"),
        ],
    );
    match st.section {
        Section::Children => children(ui, pal, snap, ctrl, st),
        Section::Mine => mine(ui, pal, snap, ctrl, st),
    }
}

// ---------------------------------------------------------------------------------------------
// Parent
// ---------------------------------------------------------------------------------------------

fn children(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    let mut review = None;
    let f = &snap.family;
    widgets::callout(
        ui,
        pal,
        Tone::Info,
        "Give a child or teen their own key to spend from your wallet, up to a cap and until an end date. You see what they spend and approve anything bigger.",
    );

    if let Some((name, code)) = &f.new_pocket {
        pal.card_frame(16, 16).show(ui, |ui| {
            ui.set_width(ui.available_width());
            widgets::card_title(ui, pal, &format!("Give {name} their pocket"));
            widgets::note(
                ui,
                pal,
                "They add it under Family › My pocket. It holds no secret: only their phone can spend with it.",
            );
            copy_line(ui, pal, "Pocket text", code);
            if widgets::secondary(ui, pal, "Done").clicked() {
                ctrl.send(Command::Family(FamilyAction::DismissNewPocket));
            }
        });
    }

    if let Some(a) = &f.opened_ask {
        pal.card_frame(16, 16).show(ui, |ui| {
            ui.set_width(ui.available_width());
            widgets::card_title(
                ui,
                pal,
                &format!("{} asks you to pay {}", a.child_name, money(snap, a.amount)),
            );
            if !a.note.is_empty() {
                widgets::note(ui, pal, &format!("\"{}\"", a.note));
            }
            widgets::note(ui, pal, &format!("To {}", a.to));
            if a.already_paid {
                widgets::callout(ui, pal, Tone::Warning, "You've already paid this request.");
            } else if widgets::primary(ui, pal, "Review payment", true).clicked() {
                let cmd = Command::Family(FamilyAction::ApproveAsk {
                    code: a.code.clone(),
                });
                review = Some(
                    Review::new(
                        format!("You're paying for {}", a.child_name),
                        format!("Pay {}", a.amount.format_display()),
                        cmd,
                    )
                    .hero(format!("−{}", a.amount.format_display()))
                    .address("To", a.to.clone())
                    .line("Asked by", a.child_name.clone())
                    .line(
                        "Note",
                        if a.note.is_empty() {
                            "—".into()
                        } else {
                            a.note.clone()
                        },
                    )
                    .line("Network fee (at most)", fee().format_display())
                    .warn("Payments can't be undone. Check who it's for."),
                );
            }
            if widgets::secondary(ui, pal, "Decline").clicked() {
                ctrl.send(Command::Family(FamilyAction::CloseOpened));
            }
        });
    }

    if !f.children.is_empty() {
        widgets::group_header(ui, pal, "Your children's pockets");
    }
    let now = now();
    for p in &f.children {
        let status = p.status(now);
        pal.card_frame(16, 16).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new(&p.name).size(SUBHEAD).strong().color(pal.text));
                ui.label(
                    RichText::new(status.label())
                        .size(CAPTION)
                        .strong()
                        .color(status_color(pal, status)),
                );
            });
            widgets::note(ui, pal, &summary(snap, p));
            widgets::note(
                ui,
                pal,
                &format!("Ends {}", format_utc_minute(p.expiry_unix)),
            );
            recent(ui, pal, snap, p);
            if status == KeyStatus::Revoked {
                return;
            }
            if st.changing == Some(p.session_id) {
                widgets::amount(ui, pal, "New cap", &mut st.change_cap, "XCR", None);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Ends in").size(SUBHEAD).color(pal.muted));
                    days_chip(ui, pal, "family_change_days", &mut st.change_days);
                });
                let typed = st.change_cap.trim();
                let cap = if typed.is_empty() {
                    Some(p.cap)
                } else {
                    parse_decimal_xcr(typed).filter(|a| !a.is_zero())
                };
                if widgets::primary(ui, pal, "Review change", cap.is_some()).clicked()
                    && let Some(cap) = cap
                {
                    let expiry = now.saturating_add(st.change_days * 86_400);
                    let mut r = Review::new(
                        "You're changing a Family Pocket",
                        "Change pocket",
                        Command::Family(FamilyAction::Change {
                            session_id: p.session_id,
                            cap,
                            expiry_unix: expiry,
                        }),
                    )
                    .hero(format!("Up to {}", cap.format_display()))
                    .line("For", p.name.clone())
                    .line("Cap now", money(snap, p.cap))
                    .line("Ends", format_utc_minute(expiry))
                    .line("Network", network_label(snap.network));
                    if p.spent.is_some_and(|s| cap <= s) {
                        r = r.warn("That's no more than they've spent, so they can't spend anything more until you raise it.");
                    }
                    review = Some(r.warn(
                        "The cap counts everything spent since you set it up, fees included. They keep the same key.",
                    ));
                    st.changing = None;
                    st.change_cap.clear();
                }
            } else if widgets::secondary(ui, pal, "Change cap or end date").clicked() {
                st.changing = Some(p.session_id);
                st.change_cap.clear();
            }
            copy_line(ui, pal, "Pocket text (to share again)", &p.code);
            if widgets::danger(ui, pal, "End pocket", true).clicked() {
                review = Some(
                    Review::new(
                        "You're ending a Family Pocket",
                        "End pocket",
                        Command::Family(FamilyAction::End {
                            session_id: p.session_id,
                        }),
                    )
                    .hero(p.name.clone())
                    .line(
                        "Spent so far",
                        p.spent.map_or_else(|| "unknown".into(), |s| money(snap, s)),
                    )
                    .warn("Their key stops working at once."),
                );
            }
        });
    }

    widgets::group_header(ui, pal, "Approve a request");
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        paste_field(
            ui,
            pal,
            "Your child's request",
            &mut st.ask_in,
            "xcrfamilyask1_…",
            PasteField::Ask,
            &mut st.paste,
        );
        let ok = st.ask_in.trim().starts_with("xcrfamilyask1_");
        if widgets::primary(ui, pal, "Open request", ok).clicked() {
            ctrl.send(Command::Family(FamilyAction::OpenAsk {
                code: st.ask_in.trim().to_owned(),
            }));
            st.ask_in.clear();
        }
    });

    widgets::group_header(ui, pal, "Set up a pocket");
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        paste_field(
            ui,
            pal,
            "Their join code (Family › My pocket on their phone)",
            &mut st.join,
            "xcrfamilyjoin1_…",
            PasteField::Join,
            &mut st.paste,
        );
        let join = FamilyJoinCode::parse(&st.join);
        match &join {
            Some(j) => widgets::ok_line(
                ui,
                pal,
                &format!("{} · check on their phone: {}", j.name, key_fingerprint(&j.child_key)),
            ),
            None if !st.join.trim().is_empty() => {
                widgets::error(ui, pal, "That isn't a Family Pocket join code.")
            }
            None => {}
        }
        widgets::field(
            ui,
            pal,
            "Name (optional)",
            &mut st.setup_name,
            join.as_ref().map_or("Maya", |j| j.name.as_str()),
        );
        widgets::amount(ui, pal, "Cap, fees included", &mut st.setup_cap, "XCR", None);
        ui.horizontal(|ui| {
            ui.label(RichText::new("Lasts").size(SUBHEAD).color(pal.muted));
            days_chip(ui, pal, "family_setup_days", &mut st.setup_days);
        });
        let cap = parse_decimal_xcr(st.setup_cap.trim()).filter(|a| !a.is_zero());
        let (label, ok) = match (&join, cap) {
            (None, _) => ("Paste their join code", false),
            (_, None) => ("Enter a cap", false),
            _ => ("Review pocket", true),
        };
        if widgets::primary(ui, pal, label, ok).clicked()
            && let (Some(j), Some(cap)) = (join, cap)
        {
            let name = if st.setup_name.trim().is_empty() {
                j.name.clone()
            } else {
                st.setup_name.trim().to_owned()
            };
            review = Some(
                Review::new(
                    "You're setting up a Family Pocket",
                    "Set up pocket",
                    Command::Family(FamilyAction::SetUp {
                        code: st.join.trim().to_owned(),
                        name: name.clone(),
                        cap,
                        valid_for_secs: st.setup_days * 86_400,
                    }),
                )
                .hero(format!("Up to {}", cap.format_display()))
                .line("For", name)
                .line("Their key", key_fingerprint(&j.child_key))
                .line("Lasts", days_label(st.setup_days))
                .line("Fee per payment", format!("{} (in the cap)", fee().format_display()))
                .line("Network", network_label(snap.network))
                .warn("Check the four groups match on their phone, so you know the code came from them.")
                .warn("They spend straight from your wallet, up to the cap, until it ends or you end it."),
            );
            st.join.clear();
            st.setup_name.clear();
        }
    });
    review
}

// ---------------------------------------------------------------------------------------------
// Child
// ---------------------------------------------------------------------------------------------

fn mine(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    let f = &snap.family;
    let Some(p) = &f.my_pocket else {
        join(ui, pal, snap, ctrl, st);
        return None;
    };
    let mut review = None;
    let status = p.status(now());
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            widgets::card_title(ui, pal, "Your Family Pocket");
            ui.label(
                RichText::new(status.label())
                    .size(CAPTION)
                    .strong()
                    .color(status_color(pal, status)),
            );
        });
        widgets::kv(ui, pal, "Left to spend", money(snap, p.left()));
        widgets::kv(ui, pal, "Cap", money(snap, p.cap));
        widgets::kv(ui, pal, "Ends", format_utc_minute(p.expiry_unix));
        widgets::note(ui, pal, &p.name);
        recent(ui, pal, snap, p);
    });
    if status != KeyStatus::Active {
        widgets::callout(
            ui,
            pal,
            Tone::Info,
            "This pocket can't spend right now. Ask your parent to change it.",
        );
        return None;
    }

    widgets::group_header(ui, pal, "Pay");
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        paste_field(
            ui,
            pal,
            "To",
            &mut st.pay_to,
            "@shop or xcr1_…",
            PasteField::PayTo,
            &mut st.paste,
        );
        widgets::amount(ui, pal, "Amount", &mut st.pay_amount, "XCR", None);
        let amount = parse_decimal_xcr(st.pay_amount.trim()).filter(|a| !a.is_zero());
        let to = st.pay_to.trim().to_owned();
        let too_much =
            amount.is_some_and(|a| p.spent.is_some() && a.saturating_add(fee()) > p.left());
        let (label, ok) = if to.is_empty() {
            (String::from("Enter who you're paying"), false)
        } else if amount.is_none() {
            (String::from("Enter an amount"), false)
        } else if too_much {
            (String::from("More than you have left: ask instead"), false)
        } else {
            (
                format!("Pay {}", amount.unwrap_or_default().format_display()),
                true,
            )
        };
        if widgets::primary(ui, pal, &label, ok).clicked()
            && let Some(amount) = amount
        {
            let left_after = p
                .left()
                .checked_sub(amount.saturating_add(fee()))
                .unwrap_or(Amount::ZERO);
            review = Some(
                Review::new(
                    "You're paying from your Family Pocket",
                    format!("Pay {}", amount.format_display()),
                    Command::Family(FamilyAction::Pay {
                        to: to.clone(),
                        amount,
                    }),
                )
                .hero(format!("−{}", amount.format_display()))
                .address("To", to)
                .line("Network fee", fee().format_display())
                .line("Left after", money(snap, left_after))
                .warn("Payments can't be undone. Your parent can see this payment."),
            );
            st.pay_amount.clear();
        }
    });

    widgets::group_header(ui, pal, "Ask for something bigger");
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::field(ui, pal, "To", &mut st.ask_to, "@shop or address");
        widgets::amount(ui, pal, "Amount", &mut st.ask_amount, "XCR", None);
        widgets::field(
            ui,
            pal,
            "What's it for?",
            &mut st.ask_note,
            "Football boots",
        );
        let amount = parse_decimal_xcr(st.ask_amount.trim()).filter(|a| !a.is_zero());
        let ok = amount.is_some() && !st.ask_to.trim().is_empty();
        if widgets::primary(ui, pal, "Make request", ok).clicked()
            && let Some(amount) = amount
        {
            ctrl.send(Command::Family(FamilyAction::MakeAsk {
                to: st.ask_to.trim().to_owned(),
                amount,
                note: st.ask_note.trim().to_owned(),
            }));
        }
        if !f.ask_code.is_empty() {
            widgets::note(
                ui,
                pal,
                "Send this to your parent. Nothing is paid until they approve it.",
            );
            copy_line(ui, pal, "Request", &f.ask_code);
            if widgets::secondary(ui, pal, "Done").clicked() {
                ctrl.send(Command::Family(FamilyAction::DismissAsk));
                st.ask_to.clear();
                st.ask_amount.clear();
                st.ask_note.clear();
            }
        }
    });
    review
}

fn join(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, st: &mut State) {
    widgets::callout(
        ui,
        pal,
        Tone::Info,
        "Join a parent's Family Pocket: make a join code, show it to your parent, then add the pocket text they give you.",
    );
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::field(ui, pal, "Your name", &mut st.my_name, "Maya");
        let ok = !st.my_name.trim().is_empty();
        if widgets::primary(ui, pal, "Make join code", ok).clicked() {
            ctrl.send(Command::Family(FamilyAction::MakeJoinCode {
                name: st.my_name.trim().to_owned(),
            }));
        }
        if let Some(j) = &snap.family.join_code {
            widgets::kv(ui, pal, "Check with your parent", j.fingerprint.clone());
            copy_line(ui, pal, &format!("Join code for {}", j.name), &j.code);
        }
    });
    if snap.family.join_code.is_some() {
        pal.card_frame(16, 16).show(ui, |ui| {
            ui.set_width(ui.available_width());
            paste_field(
                ui,
                pal,
                "Pocket text from your parent",
                &mut st.pocket_in,
                "xcrlimitkey1_…",
                PasteField::Pocket,
                &mut st.paste,
            );
            let ok = st.pocket_in.trim().starts_with("xcrlimitkey1_");
            if widgets::primary(ui, pal, "Add pocket", ok).clicked() {
                ctrl.send(Command::Family(FamilyAction::ImportPocket {
                    code: st.pocket_in.trim().to_owned(),
                }));
                st.pocket_in.clear();
            }
        });
    }
}

// ---------------------------------------------------------------------------------------------
// Vault guardian key (Settings)
// ---------------------------------------------------------------------------------------------

/// What the guardian section says for `status`, and whether it's a warning.
pub fn guardian_status_text(status: GuardianStatus) -> (String, bool) {
    match status {
        GuardianStatus::Unknown => (String::from("Checking…"), false),
        GuardianStatus::NoneRegistered => (
            String::from("No guardian key is registered for this wallet yet."),
            false,
        ),
        GuardianStatus::Ready {
            generation,
            signatures_left,
        } => (
            format!(
                "Ready on this phone · key {generation} · {signatures_left} of 1,024 signatures left"
            ),
            false,
        ),
        GuardianStatus::WaitingForThisDevice {
            generation,
            active_from_unix,
        } => (
            format!(
                "Key {generation} from this phone takes over on {}. Until then the old key stays in force.",
                format_utc_minute(active_from_unix)
            ),
            false,
        ),
        GuardianStatus::WaitingFromElsewhere {
            generation,
            active_from_unix,
        } => (
            format!(
                "A new guardian key (key {generation}) that this phone didn't make takes over on {}. If you didn't register it on another device, someone has your 24 words: move your money to a new wallet now.",
                format_utc_minute(active_from_unix)
            ),
            true,
        ),
        GuardianStatus::NotOnThisDevice { generation } => (
            format!(
                "The guardian key in force (key {generation}) was made on another device, or before this wallet was restored, so this phone won't sign with it. Register a fresh one here."
            ),
            true,
        ),
        GuardianStatus::UsedUp { generation } => (
            format!("Key {generation} has used all its signatures. Register a fresh one."),
            true,
        ),
    }
}

/// The vault guardian section in Settings.
pub fn guardian(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    if st.guardian_loaded != Some(snap.network) {
        st.guardian_loaded = Some(snap.network);
        ctrl.send(Command::Guardian(GuardianAction::Refresh));
    }
    let g = &snap.guardian;
    let mut review = None;
    widgets::group_header(ui, pal, "Vault guardian key");
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::note(
            ui,
            pal,
            "A quantum-safe key that signs vault recoveries. Each of its 1,024 signatures is used once, so this phone keeps count. A wallet restored from its 24 words registers a fresh one.",
        );
        let (text, warn) = guardian_status_text(g.status);
        if warn {
            widgets::callout(ui, pal, Tone::Warning, &text);
        } else {
            widgets::note(ui, pal, &text);
        }
        if g.status.can_register()
            && widgets::primary(ui, pal, "Register a fresh guardian key", true).clicked()
        {
            review = Some(guardian_review(snap, g.record.as_ref()));
        }
    });
    review
}

fn guardian_review(snap: &Snapshot, record: Option<&GuardianRecord>) -> Review {
    let generation = GuardianRecord::next_generation(record);
    let starts = GuardianRecord::start_time_for(record, now());
    let mut r = Review::new(
        "You're registering a fresh guardian key",
        "Register key",
        Command::Guardian(GuardianAction::RegisterFresh),
    )
    .hero(format!("Guardian key {generation}"))
    .line("Made on", "This phone")
    .line("Signed by", "Your wallet's own key")
    .line(
        "Takes over",
        if record.is_none() {
            String::from("At once")
        } else {
            format_utc_minute(starts)
        },
    )
    .line("Network fee", "None")
    .line("Network", network_label(snap.network));
    if record.is_some() {
        r = r.warn(format!(
            "A replacement waits {} hours, so someone with your 24 words can't swap it quietly. Until then the current key stays in force.",
            GUARDIAN_ROTATION_DELAY_SECS / 3_600
        ));
    }
    r.warn("The key lives on this phone. If you lose it, register a fresh one wherever you restore your wallet.")
}

/// The Wallet screen's entry to the Family screen.
pub fn wallet_row(ui: &mut Ui, pal: &Palette) -> bool {
    let mut open = false;
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        open = widgets::list_row(
            ui,
            pal,
            Leading::Icon("👪", pal.green, pal.tint),
            "Family",
            "A pocket for your child, or yours from a parent",
            "›",
            None,
        )
        .clicked();
    });
    open
}
