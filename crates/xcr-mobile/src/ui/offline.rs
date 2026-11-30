//! Offline: pay and get paid in person with no internet, and send a payment with a poor
//! connection through someone who has one (`docs/OFFLINE.md`).
//!
//! Everything that signs goes through the review sheet (`docs/DESIGN.md`). The logic is shared
//! with Credits Desktop in `xcr_cli::offline`.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use egui::{RichText, Ui};
use xcr_cli::offline::{
    ALLOWANCE_DAY_CHOICES, OfflineAction, RELAY_PREFIX, ReceivedStatus, RelayStatus, ShowCode,
    offline_receive_link, parse_offline_recipient, read_relay_code,
};
use xcr_sdk::history::format_utc_minute;
use xcr_sdk::offline_allowance::OFFLINE_PAYMENT_PREFIX;
use xcr_sdk::{QrCode, hex_encode, parse_decimal_xcr};
use xcr_types::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};

use super::Review;
use super::theme::{CAPTION, HEADLINE, Palette, SPACE_S, SUBHEAD};
use super::widgets::{self, Leading, Tone};
use crate::core::{Command, Controller, Network, Snapshot};

const REFRESH_EVERY: Duration = Duration::from_secs(30);
/// How long each QR code of a sequence stays on screen.
const FRAME_SECS: f64 = 0.45;

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub enum Section {
    #[default]
    Pay,
    GetPaid,
    SendLater,
    PassOn,
}

/// Which field a Paste or Scan button fills.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasteField {
    PayTo,
    Incoming,
    RelayTo,
    PassOn,
}

pub struct State {
    pub section: Section,
    aside_amount: String,
    aside_days: u64,
    pay_to: String,
    pay_amount: String,
    incoming: String,
    read_pending: bool,
    request_amount: String,
    limit: String,
    relay_to: String,
    relay_amount: String,
    pass_on: String,
    qr: Vec<(String, QrCode)>,
    receive_qr: Option<(String, QrCode)>,
    last_refresh: Option<(Instant, Network)>,
    /// A Paste button was tapped; the runner fetches the clipboard for this field.
    pub paste: Option<PasteField>,
    /// A Scan button was tapped: the app opens the camera and brings the code back here.
    pub scan_requested: Option<PasteField>,
    scan_for: Option<PasteField>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            section: Section::Pay,
            aside_amount: String::new(),
            aside_days: 7,
            pay_to: String::new(),
            pay_amount: String::new(),
            incoming: String::new(),
            read_pending: false,
            request_amount: String::new(),
            limit: String::new(),
            relay_to: String::new(),
            relay_amount: String::new(),
            pass_on: String::new(),
            qr: Vec::new(),
            receive_qr: None,
            last_refresh: None,
            paste: None,
            scan_requested: None,
            scan_for: None,
        }
    }
}

impl State {
    pub fn open(&mut self, section: Section) {
        self.section = section;
    }

    pub fn deliver_paste(&mut self, f: PasteField, text: &str) {
        let t = text.trim().to_owned();
        match f {
            PasteField::PayTo => self.pay_to = t,
            PasteField::Incoming => {
                self.incoming = t;
                self.read_pending = true;
            }
            PasteField::RelayTo => self.relay_to = t,
            PasteField::PassOn => self.pass_on = t,
        }
    }

    /// Takes a code from the scanner or the Send screen if it belongs here: an offline payment
    /// to check, or someone's payment to pass on. A scan this screen asked for goes back to the
    /// field that asked.
    pub fn accept_code(&mut self, text: &str) -> bool {
        let t = text.trim();
        if let Some(f) = self.scan_for.take() {
            self.deliver_paste(f, t);
            return true;
        }
        if t.starts_with(OFFLINE_PAYMENT_PREFIX) {
            self.section = Section::GetPaid;
            self.deliver_paste(PasteField::Incoming, t);
            true
        } else if t.starts_with(RELAY_PREFIX) {
            self.section = Section::PassOn;
            self.pass_on = t.to_owned();
            true
        } else {
            false
        }
    }

    /// The scanner was opened for this screen (the app calls this when it opens the camera).
    pub fn scanning_for(&mut self, f: PasteField) {
        self.scan_for = Some(f);
    }

    /// The scanner closed without a code.
    pub fn scan_cancelled(&mut self) {
        self.scan_for = None;
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn full(a: &Address) -> String {
    format!("xcr1_{}", hex_encode(a.as_bytes()))
}

fn amount_of(s: &str) -> Option<Amount> {
    parse_decimal_xcr(s.trim()).filter(|a| !a.is_zero())
}

fn field(
    ui: &mut Ui,
    pal: &Palette,
    label: &str,
    text: &mut String,
    hint: &str,
    f: PasteField,
    st_paste: &mut Option<PasteField>,
) {
    if widgets::field_with_action(ui, pal, label, text, hint, Some("Paste")).1 {
        *st_paste = Some(f);
    }
}

/// Shows a long code as QR codes that change every half second, for the other phone's camera.
fn animated_qr(ui: &mut Ui, pal: &Palette, cache: &mut Vec<(String, QrCode)>, code: &ShowCode) {
    let parts = &code.qr_parts;
    if parts.is_empty() {
        return;
    }
    if cache.len() != parts.len() || cache.first().is_none_or(|(p, _)| *p != parts[0]) {
        *cache = parts
            .iter()
            .filter_map(|p| QrCode::encode_str(p).ok().map(|q| (p.clone(), q)))
            .collect();
    }
    let t = ui.input(|i| i.time);
    let i = ((t / FRAME_SECS) as usize) % cache.len().max(1);
    ui.vertical_centered(|ui| {
        let size = ui.available_width().min(300.0);
        widgets::qr(ui, cache.get(i).map(|(_, q)| q), size, pal.border);
        ui.label(
            RichText::new(format!("Code {} of {}", i + 1, cache.len()))
                .size(CAPTION)
                .color(pal.muted),
        );
    });
    ui.ctx()
        .request_repaint_after(Duration::from_secs_f64(FRAME_SECS / 2.0));
}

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
        ctrl.send(Command::Offline(OfflineAction::Refresh));
    }
    if std::mem::take(&mut st.read_pending) && !st.incoming.trim().is_empty() {
        ctrl.send(Command::Offline(OfflineAction::ReadIncoming {
            text: st.incoming.trim().to_owned(),
        }));
    }
    ui.ctx().request_repaint_after(REFRESH_EVERY);
    widgets::segmented(
        ui,
        pal,
        &mut st.section,
        &[
            (Section::Pay, "Pay"),
            (Section::GetPaid, "Get paid"),
            (Section::SendLater, "Send later"),
            (Section::PassOn, "Pass on"),
        ],
    );
    if snap.offline.book_unreadable {
        widgets::callout(
            ui,
            pal,
            Tone::Danger,
            "This phone's record of offline payments can't be read, so it won't pay or take payments offline: it could sign the same money twice. Your money is safe; what you set aside comes back when each allowance closes.",
        );
    }
    match st.section {
        Section::Pay => pay(ui, pal, snap, ctrl, st),
        Section::GetPaid => get_paid(ui, pal, snap, ctrl, st),
        Section::SendLater => send_later(ui, pal, snap, ctrl, st),
        Section::PassOn => {
            pass_on(ui, pal, ctrl, st);
            None
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Pay offline
// ---------------------------------------------------------------------------------------------

fn pay(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    let mut review = None;
    let v = &snap.offline;
    let now = now();

    if let Some(code) = &v.outgoing {
        widgets::group_header(ui, pal, "Show this to their phone");
        pal.card_frame(16, 16).show(ui, |ui| {
            ui.set_width(ui.available_width());
            animated_qr(ui, pal, &mut st.qr, code);
            widgets::kv(ui, pal, "Paying", RichText::new(snap.show(code.amount)).strong());
            widgets::kv(ui, pal, "To", code.to.short_hex());
            widgets::note(
                ui,
                pal,
                "Hold it in front of their camera until their phone says it has the payment. It's already signed: you can't take it back.",
            );
            ui.horizontal(|ui| {
                if widgets::pill(ui, pal, "Copy as text").clicked() {
                    ui.ctx().copy_text(code.text.clone());
                }
            });
            if widgets::primary(ui, pal, "Done", true).clicked() {
                ctrl.send(Command::Offline(OfflineAction::DismissOutgoing));
            }
        });
    }

    widgets::callout(
        ui,
        pal,
        Tone::Info,
        "Pay in person with no internet. While you're online, set some money aside. Later, anywhere, your phone pays from it by showing codes to the other phone.",
    );

    widgets::group_header(ui, pal, "Ready to pay offline");
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(
            RichText::new(snap.show(v.can_spend_offline(now)))
                .size(HEADLINE + 6.0)
                .strong(),
        );
        if v.allowances.is_empty() {
            widgets::note(ui, pal, "Nothing set aside yet.");
        }
        for a in &v.allowances {
            let title = if a.known_here {
                format!("{} of {} left", snap.show(a.left()), snap.show(a.amount))
            } else {
                format!("{} set aside earlier", snap.show(a.amount))
            };
            let sub = if a.on_chain.as_ref().is_some_and(|c| c.closed) {
                "Closed: what was left came back".to_owned()
            } else if !a.known_here {
                format!(
                    "This phone has no record of it, so it won't pay from it. It comes back from {}",
                    format_utc_minute(a.returns_from_unix)
                )
            } else if a.can_pay(now) {
                format!(
                    "Pays offline until {} · the rest comes back from {}",
                    format_utc_minute(a.pay_until_unix),
                    format_utc_minute(a.returns_from_unix)
                )
            } else {
                format!(
                    "Finished paying · the rest comes back from {}",
                    format_utc_minute(a.returns_from_unix)
                )
            };
            widgets::list_row(ui, pal, Leading::Icon("📴", pal.blue, pal.tint), &title, &sub, "", None);
            if let Some(c) = &a.on_chain {
                if c.double_spent {
                    widgets::error(
                        ui,
                        pal,
                        "Payments from this allowance were signed twice (another copy of this wallet?). The people paid twice share what's left when it closes.",
                    );
                } else if c.handed_in > 0 {
                    widgets::note(
                        ui,
                        pal,
                        &format!("{} handed in so far, {} paid out.", c.handed_in, snap.show(c.paid_out)),
                    );
                }
            }
        }
    });

    widgets::group_header(ui, pal, "Pay someone");
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        field(
            ui,
            pal,
            "Their offline code or full address",
            &mut st.pay_to,
            "xcr:xcr1_… or xcr1_…",
            PasteField::PayTo,
            &mut st.paste,
        );
        if widgets::secondary(ui, pal, "Scan their code").clicked() {
            st.scan_requested = Some(PasteField::PayTo);
        }
        let parsed = parse_offline_recipient(&st.pay_to);
        if let Ok((_, Some(a))) = &parsed
            && st.pay_amount.is_empty()
        {
            st.pay_amount = a.to_decimal_string();
        }
        widgets::amount(ui, pal, "Amount", &mut st.pay_amount, "XCR", None);
        if let (Err(e), false) = (&parsed, st.pay_to.trim().is_empty()) {
            widgets::error(ui, pal, e);
        }
        let ready = parsed.is_ok() && amount_of(&st.pay_amount).is_some() && !v.book_unreadable;
        if widgets::primary(ui, pal, "Review", ready).clicked()
            && let (Ok((to, _)), Some(amount)) = (&parsed, amount_of(&st.pay_amount))
        {
            review = Some(
                Review::new(
                    "Pay offline",
                    "Sign payment",
                    Command::Offline(OfflineAction::MakePayment {
                        to: st.pay_to.trim().to_owned(),
                        amount,
                    }),
                )
                .hero(format!("−{}", snap.show(amount)))
                .address("To", full(to))
                .line("From", "Money you set aside for offline payments")
                .line("Network fee", "None now (paid when you set it aside)")
                .warn("This can't be undone. Show the codes to their phone straight away; they get the money when either phone is next online."),
            );
            st.pay_amount.clear();
        }
    });

    widgets::group_header(ui, pal, "Set money aside");
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::amount(ui, pal, "Amount", &mut st.aside_amount, "XCR", None);
        let labels: Vec<String> = ALLOWANCE_DAY_CHOICES
            .iter()
            .map(|d| if *d == 1 { "1 day".to_owned() } else { format!("{d} days") })
            .collect();
        widgets::label(ui, pal, "Pay offline for");
        let shown = if st.aside_days == 1 { "1 day".to_owned() } else { format!("{} days", st.aside_days) };
        if let Some(i) = widgets::chip_picker(ui, pal, "offline_days", &shown, &labels) {
            st.aside_days = ALLOWANCE_DAY_CHOICES[i];
        }
        let cap = v.network_cap;
        let amt = amount_of(&st.aside_amount);
        if let Some(a) = amt
            && !cap.is_zero()
            && a > cap
        {
            widgets::error(ui, pal, &format!("At most {} at a time.", snap.show(cap)));
        }
        let ok = amt.is_some_and(|a| cap.is_zero() || a <= cap) && snap.online;
        if !snap.online {
            widgets::note(ui, pal, "You need a connection to set money aside.");
        }
        if widgets::primary(ui, pal, "Review", ok).clicked()
            && let Some(amount) = amt
        {
            let until = now + st.aside_days * 86_400;
            let back = until + xcr_sdk::offline_allowance::OFFLINE_CLAIM_WINDOW_SECS
                + xcr_sdk::offline_allowance::OFFLINE_CLOSE_DELAY_SECS;
            review = Some(
                Review::new(
                    "Set money aside to pay offline",
                    "Set it aside",
                    Command::Offline(OfflineAction::SetAside {
                        amount,
                        days: st.aside_days,
                    }),
                )
                .hero(snap.show(amount))
                .line("Pay offline until", format_utc_minute(until))
                .line("Anything unspent comes back from", format_utc_minute(back))
                .line("Network fee", snap.show(Amount::from_bits(MIN_BASE_FEE_BITS)))
                .warn("Until it comes back, this money can only be spent by offline payments. Nobody can take it back early, not even you: someone you paid may still be on their way to a connection."),
            );
            st.aside_amount.clear();
        }
    });
    review
}

// ---------------------------------------------------------------------------------------------
// Get paid offline
// ---------------------------------------------------------------------------------------------

fn get_paid(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    let v = &snap.offline;
    widgets::callout(
        ui,
        pal,
        Tone::Info,
        "Take a payment with no internet. Show them your code, then scan theirs. Your phone checks their signature and that it fits what they set aside. It can't check, offline, whether they already spent the same money elsewhere, so keep offline payments small.",
    );

    if let Some(r) = &v.incoming {
        widgets::group_header(ui, pal, "Their payment");
        pal.card_frame(16, 16).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(snap.show(r.amount)).size(HEADLINE + 6.0).strong());
            widgets::label(ui, pal, "From");
            widgets::address_groups(ui, pal, &full(&r.from));
            match &r.verdict {
                Ok(()) => {
                    widgets::ok_line(ui, pal, "Signed by the payer, and nobody changed it");
                    widgets::ok_line(ui, pal, "Pays you");
                    widgets::ok_line(
                        ui,
                        pal,
                        &format!("Fits what they set aside ({}), and your limit", snap.show(r.allowance_amount)),
                    );
                    widgets::ok_line(
                        ui,
                        pal,
                        &format!("Can be handed in until {}", format_utc_minute(r.claims_until_unix)),
                    );
                    widgets::callout(
                        ui,
                        pal,
                        Tone::Warning,
                        "Not checked offline: that they really set this money aside, and that they haven't already given the same money to someone else. If they did, you're paid from what's left of their allowance when it closes, which may not be all of it.",
                    );
                    if widgets::success(ui, pal, "Accept payment", true).clicked() {
                        ctrl.send(Command::Offline(OfflineAction::AcceptIncoming));
                        st.incoming.clear();
                    }
                }
                Err(why) => widgets::error(ui, pal, why),
            }
            if widgets::secondary(ui, pal, "Turn it down").clicked() {
                ctrl.send(Command::Offline(OfflineAction::DismissIncoming));
                st.incoming.clear();
            }
        });
    }

    widgets::group_header(ui, pal, "Your code");
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::amount(ui, pal, "Ask for (optional)", &mut st.request_amount, "XCR", None);
        let link = offline_receive_link(&snap.address, amount_of(&st.request_amount));
        if st.receive_qr.as_ref().is_none_or(|(p, _)| *p != link) {
            st.receive_qr = QrCode::encode_str(&link).ok().map(|q| (link.clone(), q));
        }
        ui.vertical_centered(|ui| {
            let size = ui.available_width().min(240.0);
            widgets::qr(ui, st.receive_qr.as_ref().map(|(_, q)| q), size, pal.border);
        });
        widgets::note(ui, pal, "Your full public address. Offline payments can't go to a private address or an @handle, because those need the network to look up.");
    });

    widgets::group_header(ui, pal, "Scan their payment");
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        if widgets::primary(ui, pal, "Scan their payment", true).clicked() {
            st.scan_requested = Some(PasteField::Incoming);
        }
        field(
            ui,
            pal,
            "Or paste it",
            &mut st.incoming,
            "xcroffline1_…",
            PasteField::Incoming,
            &mut st.paste,
        );
        if !st.incoming.trim().is_empty()
            && v.incoming.is_none()
            && widgets::secondary(ui, pal, "Check it").clicked()
        {
            st.read_pending = true;
        }
    });

    widgets::group_header(ui, pal, "Your offline limit");
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::note(
            ui,
            pal,
            &format!(
                "This phone accepts up to {} in one offline payment.",
                snap.show(v.accept_limit)
            ),
        );
        widgets::amount(ui, pal, "New limit", &mut st.limit, "XCR", None);
        if widgets::secondary(ui, pal, "Save limit").clicked()
            && let Some(l) = amount_of(&st.limit)
        {
            ctrl.send(Command::Offline(OfflineAction::SetLimit { limit: Some(l) }));
            st.limit.clear();
        }
    });

    widgets::group_header(ui, pal, "Received offline");
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        if v.received.is_empty() {
            widgets::empty_state(
                ui,
                pal,
                "📥",
                "Nothing yet",
                "Payments you accept offline appear here until they settle.",
            );
        }
        for r in &v.received {
            let color = match r.status {
                ReceivedStatus::Paid | ReceivedStatus::SettledAtClose { .. } => pal.green,
                ReceivedStatus::Refused(_) => pal.red,
                ReceivedStatus::Held { .. } => pal.gold,
                ReceivedStatus::Waiting => pal.muted,
            };
            widgets::list_row(
                ui,
                pal,
                Leading::Icon("⬇", pal.green, pal.tint),
                &format!("{} from {}", snap.show(r.amount), r.from.short_hex()),
                &format_utc_minute(r.made_unix),
                "",
                None,
            );
            // A label rather than painted text, so screen readers announce it too.
            ui.label(RichText::new(r.status.label()).size(SUBHEAD).color(color));
        }
        if !v.received.is_empty() && widgets::secondary(ui, pal, "Check now").clicked() {
            ctrl.send(Command::Offline(OfflineAction::Refresh));
        }
    });
    None
}

// ---------------------------------------------------------------------------------------------
// Send later (through someone with a connection)
// ---------------------------------------------------------------------------------------------

fn send_later(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    let mut review = None;
    let v = &snap.offline;
    if let Some(code) = &v.relay_code {
        widgets::group_header(ui, pal, "Hand this over");
        pal.card_frame(16, 16).show(ui, |ui| {
            ui.set_width(ui.available_width());
            animated_qr(ui, pal, &mut st.qr, code);
            widgets::kv(ui, pal, "Paying", RichText::new(snap.show(code.amount)).strong());
            widgets::kv(ui, pal, "To", code.to.short_hex());
            widgets::note(
                ui,
                pal,
                &format!(
                    "A nearby Credits app can scan these codes and pass it on. Or copy it as {} text messages for a Credits gateway's number.",
                    code.sms_parts.len()
                ),
            );
            ui.horizontal(|ui| {
                if widgets::pill(ui, pal, "Copy code").clicked() {
                    ui.ctx().copy_text(code.text.clone());
                }
                if widgets::pill(ui, pal, "Copy as text messages").clicked() {
                    ui.ctx().copy_text(code.sms_parts.join("\n"));
                    ctrl.send(Command::Offline(OfflineAction::MarkHandedOver {
                        tx_id: code.id,
                        via: "text message".into(),
                    }));
                }
            });
            if widgets::primary(ui, pal, "Done", true).clicked() {
                ctrl.send(Command::Offline(OfflineAction::DismissRelayCode));
            }
        });
    }

    widgets::callout(
        ui,
        pal,
        Tone::Info,
        "No data connection? Sign a payment here and give the code to anyone who can reach the network: a nearby Credits app can scan it, or text it to a Credits gateway. It's signed in full, so nobody can change it on the way.",
    );

    widgets::group_header(ui, pal, "Sign a payment");
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        field(
            ui,
            pal,
            "Their full address",
            &mut st.relay_to,
            "xcr1_… or xcr:xcr1_…",
            PasteField::RelayTo,
            &mut st.paste,
        );
        if widgets::secondary(ui, pal, "Scan their code").clicked() {
            st.scan_requested = Some(PasteField::RelayTo);
        }
        widgets::amount(ui, pal, "Amount", &mut st.relay_amount, "XCR", None);
        let parsed = parse_offline_recipient(&st.relay_to);
        if let (Err(e), false) = (&parsed, st.relay_to.trim().is_empty()) {
            widgets::error(ui, pal, e);
        }
        let ready = parsed.is_ok() && amount_of(&st.relay_amount).is_some() && !v.book_unreadable;
        if widgets::primary(ui, pal, "Review", ready).clicked()
            && let (Ok((to, _)), Some(amount)) = (&parsed, amount_of(&st.relay_amount))
        {
            review = Some(
                Review::new(
                    "Sign a payment to send later",
                    "Sign it",
                    Command::Offline(OfflineAction::SignForRelay {
                        to: st.relay_to.trim().to_owned(),
                        amount,
                    }),
                )
                .hero(format!("−{}", snap.show(amount)))
                .address("To", full(to))
                .line("Network fee", snap.show(Amount::from_bits(MIN_BASE_FEE_BITS)))
                .warn("Whoever holds the code can send it, once, and only to this address. Until it settles you can cancel it when you're online."),
            );
            st.relay_amount.clear();
        }
    });

    widgets::group_header(ui, pal, "Waiting to send");
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        if v.outbox.is_empty() {
            widgets::empty_state(
                ui,
                pal,
                "📤",
                "Nothing waiting",
                "Payments you sign here stay listed until they settle.",
            );
        }
        for o in &v.outbox {
            let color = match o.status {
                RelayStatus::Settled => pal.green,
                RelayStatus::Refused(_) => pal.red,
                RelayStatus::Cancelled => pal.muted,
                RelayStatus::Waiting => pal.gold,
            };
            let via = if o.via.is_empty() {
                String::from("Not handed over yet")
            } else {
                format!("Handed over by {}", o.via)
            };
            widgets::list_row(
                ui,
                pal,
                Leading::Icon("⬆", pal.blue, pal.tint),
                &format!("{} to {}", snap.show(o.amount), o.to.short_hex()),
                "",
                "",
                None,
            );
            ui.label(
                RichText::new(format!("{} · {via}", o.status.label()))
                    .size(SUBHEAD)
                    .color(color),
            );
            if o.status == RelayStatus::Waiting {
                ui.horizontal_wrapped(|ui| {
                    if widgets::pill(ui, pal, "Show code").clicked() {
                        ctrl.send(Command::Offline(OfflineAction::ShowRelayCode {
                            tx_id: o.tx_id,
                        }));
                    }
                    if widgets::pill(ui, pal, "Gave it to a nearby phone").clicked() {
                        ctrl.send(Command::Offline(OfflineAction::MarkHandedOver {
                            tx_id: o.tx_id,
                            via: "a nearby phone".into(),
                        }));
                    }
                    if snap.online {
                        if widgets::pill(ui, pal, "Send it now").clicked() {
                            ctrl.send(Command::Offline(OfflineAction::SendNow { tx_id: o.tx_id }));
                        }
                        if widgets::pill(ui, pal, "Cancel").clicked() {
                            review = Some(cancel_review(snap, o.tx_id, o.amount));
                        }
                    }
                });
            }
        }
    });
    review
}

fn cancel_review(snap: &Snapshot, tx_id: Hash32, amount: Amount) -> Review {
    Review::new(
        "Cancel a payment waiting to be sent",
        "Cancel it",
        Command::Offline(OfflineAction::CancelRelayed { tx_id }),
    )
    .line("Payment", snap.show(amount))
    .line(
        "Network fee",
        snap.show(Amount::from_bits(MIN_BASE_FEE_BITS)),
    )
    .warn("If someone passes it on first, it settles and can't be cancelled.")
}

// ---------------------------------------------------------------------------------------------
// Pass on someone else's payment
// ---------------------------------------------------------------------------------------------

fn pass_on(ui: &mut Ui, pal: &Palette, ctrl: &Controller, st: &mut State) {
    widgets::callout(
        ui,
        pal,
        Tone::Info,
        "Someone without a connection gave you a payment code? Pass it on to the network for them. It pays only who it says, you can't change it, and it costs you nothing.",
    );
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        if widgets::primary(ui, pal, "Scan their code", true).clicked() {
            st.scan_requested = Some(PasteField::PassOn);
        }
        field(
            ui,
            pal,
            "Or paste it",
            &mut st.pass_on,
            "xcrrelay1_… or xcroffline1_…",
            PasteField::PassOn,
            &mut st.paste,
        );
        if st.pass_on.trim().is_empty() {
            return;
        }
        match read_relay_code(&st.pass_on) {
            Ok(r) => {
                widgets::ok_line(ui, pal, &r.summary);
                widgets::ok_line(ui, pal, "Signed in full by the payer");
                if widgets::success(ui, pal, "Pass it on", true).clicked() {
                    ctrl.send(Command::Offline(OfflineAction::PassOn {
                        code: st.pass_on.trim().to_owned(),
                    }));
                    st.pass_on.clear();
                }
            }
            Err(e) => widgets::error(ui, pal, &e),
        }
    });
    ui.add_space(SPACE_S);
    ui.label(
        RichText::new("Codes are checked on this phone before anything is sent.")
            .size(SUBHEAD)
            .color(pal.muted),
    );
}
