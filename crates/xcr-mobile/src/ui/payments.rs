//! "More ways to pay", under the Send tab: limited keys, covered fees, pre-signed transfers,
//! pay buttons and local-currency invoices.
//!
//! The wallet logic is shared with Credits Desktop (`xcr_cli::payments`). Anything that moves
//! money or hands out spending power returns a [`Review`] for the sheet; nothing is signed from
//! here directly.

use egui::{RichText, Ui};
use xcr_cli::payments::{IssuedKey, KeyStatus, PaymentsAction};
use xcr_sdk::{Recipient, format_utc_minute, parse_decimal_xcr, parse_recipient};
use xcr_types::{Address, Amount, MIN_BASE_FEE_BITS};

use super::Review;
use super::theme::{BODY, Palette, SPACE_S, SUBHEAD};
use super::widgets::{self, Tone};
use crate::core::{Command, Controller, Network, Snapshot};

/// How long a new limited key lasts.
const KEY_DURATIONS: [(&str, u64); 4] = [
    ("1 hour", 3_600),
    ("1 day", 86_400),
    ("7 days", 7 * 86_400),
    ("30 days", 30 * 86_400),
];

/// Which part of "More ways to pay" is open.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Section {
    #[default]
    Closed,
    LimitedKeys,
    CoveredFees,
    Presigned,
    PayButtons,
    LocalCurrency,
}

/// The chips at the top of "More ways to pay", in order.
const SECTIONS: &[(Section, &str)] = &[
    (Section::LimitedKeys, "Limited keys"),
    (Section::CoveredFees, "Fee covered"),
    (Section::Presigned, "Pre-signed"),
    (Section::PayButtons, "Pay buttons"),
    (Section::LocalCurrency, "Dollars & euros"),
];

/// Which input a Paste button is filling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasteField {
    KeyRecipient,
    CoverLink,
    CoverTo,
    CoverCode,
    PreTo,
    PreUnsigned,
    PreSigned,
    PbSource,
    LocalLink,
}

pub struct State {
    pub(super) section: Section,
    /// The wallet and network the key list was last loaded for.
    loaded_for: Option<(Address, Network)>,
    key_label: String,
    key_limit: String,
    key_recipient: String,
    key_duration: usize,
    cover_mode: CoverMode,
    cover_link: String,
    cover_amount: String,
    ask_to: String,
    ask_amount: String,
    cover_code: String,
    pre_mode: PreMode,
    pre_from: String,
    pre_to: String,
    pre_amount: String,
    pre_unsigned_in: String,
    pre_signed_in: String,
    qr_cache: Option<(String, xcr_sdk::QrCode)>,
    pb_mode: ButtonMode,
    pb_source: String,
    pb_pay_amount: String,
    pb_make_label: String,
    pb_make_amount: String,
    local_mode: LocalMode,
    local_link: String,
    local_make_price: String,
    local_make_currency: usize,
    local_make_memo: String,
    /// A Paste button was tapped; the shell delivers the clipboard next frame.
    pub(super) paste: Option<PasteField>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            section: Section::Closed,
            loaded_for: None,
            key_label: String::new(),
            key_limit: String::from("10"),
            key_recipient: String::new(),
            key_duration: 1,
            cover_mode: CoverMode::PayLink,
            cover_link: String::new(),
            cover_amount: String::new(),
            ask_to: String::new(),
            ask_amount: String::new(),
            cover_code: String::new(),
            pre_mode: PreMode::Prepare,
            pre_from: String::new(),
            pre_to: String::new(),
            pre_amount: String::new(),
            pre_unsigned_in: String::new(),
            pre_signed_in: String::new(),
            qr_cache: None,
            pb_mode: ButtonMode::Open,
            pb_source: String::new(),
            pb_pay_amount: String::new(),
            pb_make_label: String::new(),
            pb_make_amount: String::new(),
            local_mode: LocalMode::Pay,
            local_link: String::new(),
            local_make_price: String::new(),
            local_make_currency: 0,
            local_make_memo: String::new(),
            paste: None,
        }
    }
}

impl State {
    /// Opens the right screen for a code scanned or pasted on the Send screen. Returns false
    /// for anything that isn't one of ours (a normal recipient or payment link).
    pub(super) fn accept_code(&mut self, text: &str) -> bool {
        let t = text.trim();
        if t.starts_with(xcr_sdk::PresignedTransfer::PREFIX) {
            if t.contains(':') {
                self.pre_signed_in = t.to_owned();
                self.pre_mode = PreMode::Send;
            } else {
                self.pre_unsigned_in = t.to_owned();
                self.pre_mode = PreMode::Sign;
            }
            self.section = Section::Presigned;
        } else if t.starts_with(xcr_sdk::checkout::FeeCoverRequest::PREFIX) {
            self.cover_code = t.to_owned();
            self.cover_mode = CoverMode::Cover;
            self.section = Section::CoveredFees;
        } else if xcr_sdk::checkout::fee_cover_url(t).is_some() {
            self.cover_link = t.to_owned();
            self.cover_mode = CoverMode::PayLink;
            self.section = Section::CoveredFees;
        } else if xcr_sdk::checkout::LocalCurrencyInvoice::parse(t).is_some() {
            self.local_link = t.to_owned();
            self.local_mode = LocalMode::Pay;
            self.section = Section::LocalCurrency;
        } else if t.contains("/api/pay-button") || t.starts_with("{\"schema\":\"xcr-pay") {
            self.pb_source = t.to_owned();
            self.pb_mode = ButtonMode::Open;
            self.section = Section::PayButtons;
        } else {
            return false;
        }
        true
    }

    pub(super) fn deliver_paste(&mut self, field: PasteField, text: &str) {
        let t = text.trim().to_owned();
        match field {
            PasteField::KeyRecipient => self.key_recipient = t,
            PasteField::CoverLink => self.cover_link = t,
            PasteField::CoverTo => self.ask_to = t,
            PasteField::CoverCode => self.cover_code = t,
            PasteField::PreTo => self.pre_to = t,
            PasteField::PreUnsigned => self.pre_unsigned_in = t,
            PasteField::PreSigned => self.pre_signed_in = t,
            PasteField::PbSource => self.pb_source = t,
            PasteField::LocalLink => self.local_link = t,
        }
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn act(ctrl: &Controller, a: PaymentsAction) {
    ctrl.send(Command::Payments(a));
}

pub fn show(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    let here = (snap.address, snap.network);
    if st.loaded_for != Some(here) {
        st.loaded_for = Some(here);
        act(ctrl, PaymentsAction::RefreshLimitedKeys);
    }
    let mut review = None;
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::card_title(ui, pal, "More ways to pay");
        ui.horizontal_wrapped(|ui| {
            for &(s, label) in SECTIONS {
                let on = st.section == s;
                if widgets::chip(ui, pal, label, on).clicked() {
                    st.section = if on { Section::Closed } else { s };
                }
            }
        });
        match st.section {
            Section::Closed => {}
            Section::LimitedKeys => review = limited_keys(ui, pal, snap, ctrl, st),
            Section::CoveredFees => review = covered_fees(ui, pal, snap, ctrl, st),
            Section::Presigned => review = presigned(ui, pal, snap, ctrl, st),
            Section::PayButtons => review = pay_buttons(ui, pal, snap, ctrl, st),
            Section::LocalCurrency => review = local_currency(ui, pal, snap, ctrl, st),
        }
    });
    review
}

// ---------------------------------------------------------------------------------------------
// Limited keys
// ---------------------------------------------------------------------------------------------

fn limited_keys(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    let mut review = None;
    ui.add_space(SPACE_S);
    widgets::note(
        ui,
        pal,
        "Give an app its own key with a spending limit, one place it can pay and an end date. \
         Your wallet's key stays on this phone, and you can revoke a limited key any time.",
    );

    if let Some(new) = &snap.payments.new_limited_key {
        widgets::callout(
            ui,
            pal,
            Tone::Warning,
            &format!(
                "Copy the \"{}\" key into the app now. It holds the key's secret, so it isn't \
                 shown again or saved on this phone.",
                new.label
            ),
        );
        ui.horizontal(|ui| {
            if widgets::pill(ui, pal, "Copy key").clicked() {
                ui.ctx().copy_text(new.uri.clone());
            }
            if widgets::pill(ui, pal, "Done, it's copied").clicked() {
                act(ctrl, PaymentsAction::DismissNewLimitedKey);
            }
        });
    }

    widgets::field(ui, pal, "Name", &mut st.key_label, "Arcade app");
    widgets::amount(ui, pal, "Spending limit", &mut st.key_limit, "XCR", None);
    let (_, paste) = widgets::field_with_action(
        ui,
        pal,
        "Can pay (empty for anyone)",
        &mut st.key_recipient,
        "@arcade or xcr1_…",
        Some("Paste"),
    );
    if paste {
        st.paste = Some(PasteField::KeyRecipient);
    }
    widgets::label(ui, pal, "Lasts");
    ui.horizontal_wrapped(|ui| {
        for (i, (label, _)) in KEY_DURATIONS.iter().enumerate() {
            if widgets::chip(ui, pal, label, st.key_duration == i).clicked() {
                st.key_duration = i;
            }
        }
    });

    let limit = parse_decimal_xcr(st.key_limit.trim()).filter(|a| !a.is_zero());
    let recipient = st.key_recipient.trim().to_owned();
    let recipient_ok = recipient.is_empty()
        || matches!(
            parse_recipient(&recipient).map(|p| p.recipient),
            Ok(Recipient::Pocket(_) | Recipient::Handle(_))
        );
    let (label, can) = if limit.is_none() {
        ("Enter a spending limit", false)
    } else if !recipient_ok {
        ("Use an @handle or xcr1_ address", false)
    } else if snap.busy.is_some() {
        ("Please wait…", false)
    } else {
        ("Review key", true)
    };
    ui.add_space(SPACE_S);
    if widgets::primary(ui, pal, label, can).clicked()
        && let Some(limit) = limit
    {
        let (dur_label, secs) = KEY_DURATIONS[st.key_duration.min(KEY_DURATIONS.len() - 1)];
        let name = if st.key_label.trim().is_empty() {
            String::from("Limited key")
        } else {
            st.key_label.trim().to_owned()
        };
        let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
        let mut r = Review::new(
            "You're issuing a limited key",
            "Issue key",
            Command::Payments(PaymentsAction::IssueLimitedKey {
                label: name.clone(),
                max_spend: limit,
                recipient: recipient.clone(),
                valid_for_secs: secs,
            }),
        )
        .hero(format!("Up to {}", snap.show(limit)))
        .line("Name", name)
        .line("Lasts", dur_label)
        .line("Ends", format_utc_minute(now_unix().saturating_add(secs)))
        .line("Fee per payment", snap.show(fee))
        .line("Network", snap.network.label());
        r = if recipient.is_empty() {
            r.line("Can pay", "Anyone").warn(
                "With no fixed recipient, whoever holds the key can send up to the limit anywhere.",
            )
        } else {
            r.address("Can pay only", recipient)
        };
        review = Some(r.warn(
            "Anyone holding this key can spend up to the limit from your wallet until it ends or you revoke it.",
        ));
    }

    if !snap.payments.limited_keys.is_empty() {
        ui.add_space(SPACE_S);
        widgets::group_header(ui, pal, "Keys you've issued");
    }
    let now = now_unix();
    for k in &snap.payments.limited_keys {
        if let Some(r) = key_row(ui, pal, snap, k, now) {
            review = Some(r);
        }
    }
    review
}

fn key_row(ui: &mut Ui, pal: &Palette, snap: &Snapshot, k: &IssuedKey, now: u64) -> Option<Review> {
    let status = k.status(now);
    let mut review = None;
    pal.well_frame(12, 12).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.label(RichText::new(&k.label).size(BODY).strong().color(pal.text));
            let col = match status {
                KeyStatus::Active => pal.green,
                KeyStatus::UsedUp => pal.gold,
                KeyStatus::Expired | KeyStatus::Revoked => pal.muted,
            };
            ui.label(
                RichText::new(status.label())
                    .size(SUBHEAD)
                    .strong()
                    .color(col),
            );
        });
        let spent = match k.spent {
            Some(s) => format!("Spent {} of {}", snap.show(s), snap.show(k.max_spend)),
            None => format!("Limit {}", snap.show(k.max_spend)),
        };
        let pays = k
            .allowed_recipient
            .as_ref()
            .map_or_else(|| String::from("anyone"), Address::short_hex);
        widgets::note(
            ui,
            pal,
            &format!(
                "{spent} · Pays {pays} · Ends {}",
                format_utc_minute(k.expiry_unix)
            ),
        );
        if matches!(status, KeyStatus::Active | KeyStatus::UsedUp)
            && widgets::pill(ui, pal, "Revoke").clicked()
        {
            review = Some(
                Review::new(
                    "You're revoking a limited key",
                    "Revoke key",
                    Command::Payments(PaymentsAction::RevokeLimitedKey {
                        session_id: k.session_id,
                    }),
                )
                .hero(k.label.clone())
                .line("Still allowed", snap.show(k.remaining()))
                .line("Network fee", "None")
                .warn("The app holding this key can't spend anything more. This can't be undone."),
            );
        }
    });
    review
}

// ---------------------------------------------------------------------------------------------
// Covered fees
// ---------------------------------------------------------------------------------------------

/// Which covered-fee task is open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CoverMode {
    /// Pay a shop's link that covers the fee.
    PayLink,
    /// Ask someone to cover your fee.
    Ask,
    /// Cover someone else's fee.
    Cover,
}

fn covered_fees(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    ui.add_space(SPACE_S);
    widgets::note(
        ui,
        pal,
        "A shop or a friend can pay your network fee. You pay exactly the amount; if nobody \
         covers the fee, nothing is spent.",
    );
    ui.horizontal_wrapped(|ui| {
        for (m, label) in [
            (CoverMode::PayLink, "Shop link"),
            (CoverMode::Ask, "Ask a friend"),
            (CoverMode::Cover, "Cover a fee"),
        ] {
            if widgets::chip(ui, pal, label, st.cover_mode == m).clicked() {
                st.cover_mode = m;
            }
        }
    });
    match st.cover_mode {
        CoverMode::PayLink => pay_covered_link(ui, pal, snap, st),
        CoverMode::Ask => ask_for_cover(ui, pal, snap, ctrl, st),
        CoverMode::Cover => cover_someones_fee(ui, pal, snap, st),
    }
}

fn pay_covered_link(ui: &mut Ui, pal: &Palette, snap: &Snapshot, st: &mut State) -> Option<Review> {
    let (_, paste) = widgets::field_with_action(
        ui,
        pal,
        "Shop's payment link",
        &mut st.cover_link,
        "xcr:…&cover=http://…",
        Some("Paste"),
    );
    if paste {
        st.paste = Some(PasteField::CoverLink);
    }
    let link = st.cover_link.trim().to_owned();
    let info = (!link.is_empty()).then(|| xcr_cli::payments::read_covered_link(&link));
    if let Some(Err(e)) = &info {
        widgets::error(ui, pal, e);
    }
    let fixed = info
        .as_ref()
        .and_then(|i| i.as_ref().ok())
        .and_then(|i| i.amount);
    if fixed.is_none() {
        widgets::amount(ui, pal, "Amount", &mut st.cover_amount, "XCR", None);
    }
    let amount = fixed
        .or_else(|| parse_decimal_xcr(st.cover_amount.trim()))
        .filter(|a| !a.is_zero());
    let (label, can) = match (&info, amount) {
        (None, _) => ("Paste a payment link", false),
        (Some(Err(_)), _) => ("Check the link", false),
        (_, None) => ("Enter an amount", false),
        (_, Some(a)) if a > snap.available() => ("Not enough XCR", false),
        _ if snap.busy.is_some() => ("Please wait…", false),
        _ => ("Review", true),
    };
    ui.add_space(SPACE_S);
    if !widgets::primary(ui, pal, label, can).clicked() {
        return None;
    }
    let (Some(Ok(i)), Some(amount)) = (info, amount) else {
        return None;
    };
    let mut r = Review::new(
        "You're paying",
        format!("Pay {}", snap.show(amount)),
        Command::Payments(PaymentsAction::PayWithCoveredFee {
            link: link.clone(),
            amount,
        }),
    )
    .hero(snap.show(amount))
    .address("To", i.recipient.clone())
    .line("Network fee", format!("Covered by {}", i.cover_host))
    .line("Total", snap.show(amount))
    .line("Network", snap.network.label());
    if let Some(m) = i.memo {
        r = r.line("Note", m);
    }
    Some(
        r.warn(format!(
            "Your wallet sends the signed payment to {}, which adds the fee and submits it. If it doesn't, nothing is spent.",
            i.cover_host
        ))
        .warn("Check the address. Payments can't be undone."),
    )
}

fn ask_for_cover(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    let code = &snap.payments.fee_cover_request;
    if !code.is_empty() {
        widgets::callout(
            ui,
            pal,
            Tone::Info,
            "Send this request to whoever covers the fee. It works for an hour and pays only the recipient you chose.",
        );
        ui.horizontal(|ui| {
            if widgets::pill(ui, pal, "Copy request").clicked() {
                ui.ctx().copy_text(code.clone());
            }
            if widgets::pill(ui, pal, "Done").clicked() {
                act(ctrl, PaymentsAction::DismissFeeCoverRequest);
            }
        });
        return None;
    }
    let (_, paste) = widgets::field_with_action(
        ui,
        pal,
        "To",
        &mut st.ask_to,
        "@shop or xcr1_…",
        Some("Paste"),
    );
    if paste {
        st.paste = Some(PasteField::CoverTo);
    }
    widgets::amount(ui, pal, "Amount", &mut st.ask_amount, "XCR", None);
    let to = st.ask_to.trim().to_owned();
    let to_ok = matches!(
        parse_recipient(&to).map(|p| p.recipient),
        Ok(Recipient::Pocket(_) | Recipient::Handle(_))
    );
    let amount = parse_decimal_xcr(st.ask_amount.trim()).filter(|a| !a.is_zero());
    let (label, can) = if to.is_empty() {
        ("Enter a recipient", false)
    } else if !to_ok {
        ("Use an @handle or xcr1_ address", false)
    } else if amount.is_none() {
        ("Enter an amount", false)
    } else if amount.is_some_and(|a| a > snap.available()) {
        ("Not enough XCR", false)
    } else if snap.busy.is_some() {
        ("Please wait…", false)
    } else {
        ("Review request", true)
    };
    ui.add_space(SPACE_S);
    if !widgets::primary(ui, pal, label, can).clicked() {
        return None;
    }
    let amount = amount?;
    Some(
        Review::new(
            "You're signing a payment for someone else to send",
            "Sign request",
            Command::Payments(PaymentsAction::MakeFeeCoverRequest {
                to: to.clone(),
                amount,
            }),
        )
        .hero(snap.show(amount))
        .address("To", to)
        .line("Network fee", "Paid by whoever covers it")
        .line("Works for", "1 hour")
        .line("Network", snap.network.label())
        .warn("Whoever covers the fee can send this payment until it expires. It can only pay this recipient this amount.")
        .warn("Check the address. Payments can't be undone."),
    )
}

fn cover_someones_fee(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    st: &mut State,
) -> Option<Review> {
    let (_, paste) = widgets::field_with_action(
        ui,
        pal,
        "Their request",
        &mut st.cover_code,
        "xcrfeecover1_…",
        Some("Paste"),
    );
    if paste {
        st.paste = Some(PasteField::CoverCode);
    }
    let code = st.cover_code.trim().to_owned();
    let req = (!code.is_empty()).then(|| xcr_cli::payments::read_fee_cover_code(&code, now_unix()));
    if let Some(Err(e)) = &req {
        widgets::error(ui, pal, e);
    }
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (label, can) = match &req {
        None => ("Paste a request", false),
        Some(Err(_)) => ("Check the request", false),
        Some(Ok(_)) if fee > snap.available() => ("Not enough XCR for the fee", false),
        Some(Ok(_)) if snap.busy.is_some() => ("Please wait…", false),
        Some(Ok(_)) => ("Review", true),
    };
    ui.add_space(SPACE_S);
    if !widgets::primary(ui, pal, label, can).clicked() {
        return None;
    }
    let Some(Ok(r)) = req else {
        return None;
    };
    Some(
        Review::new(
            "You're covering a network fee",
            format!("Pay fee of {}", snap.show(fee)),
            Command::Payments(PaymentsAction::CoverFee { code }),
        )
        .hero(snap.show(fee))
        .line("Their payment", snap.show(r.amount))
        .line("From", r.payer().short_hex())
        .address("To", xcr_types::Hash32(r.recipient.0).to_hex())
        .line("Expires", format_utc_minute(r.grant.expiry_unix))
        .warn("You pay only the network fee. Their payment comes from their own wallet."),
    )
}

// ---------------------------------------------------------------------------------------------
// Pre-signed transfers
// ---------------------------------------------------------------------------------------------

/// Which step of a pre-signed transfer is open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PreMode {
    Prepare,
    Sign,
    Send,
}

fn presigned(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    ui.add_space(SPACE_S);
    widgets::note(
        ui,
        pal,
        "Prepare a transfer here, sign it on the device with the key (it can stay offline), and \
         send it whenever you like. Each one uses its own payment lane, so it stays valid while \
         you keep paying as usual.",
    );
    ui.horizontal_wrapped(|ui| {
        for (m, label) in [
            (PreMode::Prepare, "1. Prepare"),
            (PreMode::Sign, "2. Sign"),
            (PreMode::Send, "3. Send"),
        ] {
            if widgets::chip(ui, pal, label, st.pre_mode == m).clicked() {
                st.pre_mode = m;
            }
        }
    });
    match st.pre_mode {
        PreMode::Prepare => {
            presigned_prepare(ui, pal, snap, ctrl, st);
            None
        }
        PreMode::Sign => presigned_sign(ui, pal, snap, ctrl, st),
        PreMode::Send => presigned_send(ui, pal, snap, st),
    }
}

fn presigned_prepare(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) {
    let unsigned = &snap.payments.presigned_unsigned;
    if !unsigned.is_empty() {
        if st.qr_cache.as_ref().is_none_or(|(s, _)| s != unsigned) {
            st.qr_cache = xcr_sdk::QrCode::encode_str(unsigned)
                .ok()
                .map(|q| (unsigned.clone(), q));
        }
        widgets::callout(
            ui,
            pal,
            Tone::Info,
            "Scan this with the signing device (Send → Scan QR code), or copy it across.",
        );
        ui.vertical_centered(|ui| {
            widgets::qr(ui, st.qr_cache.as_ref().map(|(_, q)| q), 220.0, pal.border);
        });
        ui.horizontal(|ui| {
            if widgets::pill(ui, pal, "Copy").clicked() {
                ui.ctx().copy_text(unsigned.clone());
            }
            if widgets::pill(ui, pal, "Sign here").clicked() {
                st.pre_unsigned_in = unsigned.clone();
                st.pre_mode = PreMode::Sign;
            }
            if widgets::pill(ui, pal, "Done").clicked() {
                ctrl.send(Command::Payments(PaymentsAction::DismissPresigned));
            }
        });
        return;
    }
    let (_, paste) = widgets::field_with_action(
        ui,
        pal,
        "To",
        &mut st.pre_to,
        "@landlord or xcr1_…",
        Some("Paste"),
    );
    if paste {
        st.paste = Some(PasteField::PreTo);
    }
    widgets::amount(ui, pal, "Amount", &mut st.pre_amount, "XCR", None);
    widgets::field(
        ui,
        pal,
        "From (empty for this wallet)",
        &mut st.pre_from,
        snap.short_address.as_str(),
    );
    let to_ok = matches!(
        parse_recipient(st.pre_to.trim()).map(|p| p.recipient),
        Ok(Recipient::Pocket(_) | Recipient::Handle(_))
    );
    let amount = parse_decimal_xcr(st.pre_amount.trim()).filter(|a| !a.is_zero());
    let (label, can) = if st.pre_to.trim().is_empty() {
        ("Enter a recipient", false)
    } else if !to_ok {
        ("Use an @handle or xcr1_ address", false)
    } else if amount.is_none() {
        ("Enter an amount", false)
    } else if snap.busy.is_some() {
        ("Please wait…", false)
    } else {
        ("Prepare transfer", true)
    };
    ui.add_space(SPACE_S);
    // Preparing signs nothing and moves nothing, so there's no review; signing has one.
    if widgets::primary(ui, pal, label, can).clicked()
        && let Some(amount) = amount
    {
        let from = if st.pre_from.trim().is_empty() {
            snap.full_address_hex.clone()
        } else {
            st.pre_from.trim().to_owned()
        };
        ctrl.send(Command::Payments(PaymentsAction::PreparePresigned {
            from,
            to: st.pre_to.trim().to_owned(),
            amount,
        }));
    }
}

fn presigned_sign(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    let signed = &snap.payments.presigned_signed;
    if !signed.is_empty() {
        widgets::callout(
            ui,
            pal,
            Tone::Info,
            &format!(
                "Signed. Copy it to an online device and send it in step 3 when you're ready. It's \
                 {} characters, too long for one QR code.",
                signed.len()
            ),
        );
        ui.horizontal(|ui| {
            if widgets::pill(ui, pal, "Copy").clicked() {
                ui.ctx().copy_text(signed.clone());
            }
            if widgets::pill(ui, pal, "Send here").clicked() {
                st.pre_signed_in = signed.clone();
                st.pre_mode = PreMode::Send;
            }
            if widgets::pill(ui, pal, "Done").clicked() {
                ctrl.send(Command::Payments(PaymentsAction::DismissPresigned));
            }
        });
        return None;
    }
    let (_, paste) = widgets::field_with_action(
        ui,
        pal,
        "Prepared transfer",
        &mut st.pre_unsigned_in,
        "xcrpresigned1_…",
        Some("Paste"),
    );
    if paste {
        st.paste = Some(PasteField::PreUnsigned);
    }
    let code = st.pre_unsigned_in.trim().to_owned();
    let t = (!code.is_empty()).then(|| xcr_cli::payments::read_presigned_unsigned(&code));
    let mine = matches!(&t, Some(Ok(t)) if t.sender == snap.address);
    match &t {
        Some(Err(e)) => widgets::error(ui, pal, e),
        Some(Ok(_)) if !mine => widgets::error(
            ui,
            pal,
            "This transfer is from another wallet. Sign it on that wallet.",
        ),
        _ => {}
    }
    let (label, can) = match &t {
        None => ("Paste or scan a prepared transfer", false),
        Some(Err(_)) => ("Check the transfer", false),
        Some(Ok(_)) if !mine => ("Not from this wallet", false),
        Some(Ok(_)) if snap.busy.is_some() => ("Please wait…", false),
        Some(Ok(_)) => ("Review", true),
    };
    ui.add_space(SPACE_S);
    if !widgets::primary(ui, pal, label, can).clicked() {
        return None;
    }
    let Some(Ok(t)) = t else {
        return None;
    };
    Some(
        Review::new(
            "You're signing a transfer to send later",
            "Sign transfer",
            Command::Payments(PaymentsAction::SignPresigned { unsigned: code }),
        )
        .hero(snap.show(t.amount))
        .address("To", xcr_types::Hash32(t.recipient.0).to_hex())
        .line("From", "This wallet")
        .line("Network fee", snap.show(t.fee))
        .line("Total", snap.show(t.amount.saturating_add(t.fee)))
        .line("Payment lane", format!("{} (slot {})", t.lane_id, t.lane_seq))
        .warn("Anyone holding the signed transfer can send it, once, at any time. It doesn't expire: to stop it, use Cancel in step 3.")
        .warn("Check the address. Payments can't be undone."),
    )
}

fn presigned_send(ui: &mut Ui, pal: &Palette, snap: &Snapshot, st: &mut State) -> Option<Review> {
    let (_, paste) = widgets::field_with_action(
        ui,
        pal,
        "Signed transfer",
        &mut st.pre_signed_in,
        "xcrpresigned1_…:…:…",
        Some("Paste"),
    );
    if paste {
        st.paste = Some(PasteField::PreSigned);
    }
    let code = st.pre_signed_in.trim().to_owned();
    let s = (!code.is_empty()).then(|| xcr_cli::payments::read_presigned_signed(&code));
    if let Some(Err(e)) = &s {
        widgets::error(ui, pal, e);
    }
    let (label, can) = match &s {
        None => ("Paste a signed transfer", false),
        Some(Err(_)) => ("Check the transfer", false),
        Some(Ok(_)) if snap.busy.is_some() => ("Please wait…", false),
        Some(Ok(_)) => ("Review", true),
    };
    ui.add_space(SPACE_S);
    let go = widgets::primary(ui, pal, label, can).clicked();
    let Some(Ok(s)) = s else {
        return None;
    };
    let t = s.transfer;
    let mine = t.sender == snap.address;
    if mine && widgets::secondary(ui, pal, "Cancel this transfer").clicked() {
        return Some(
            Review::new(
                "You're cancelling a pre-signed transfer",
                "Cancel transfer",
                Command::Payments(PaymentsAction::CancelPresigned { code }),
            )
            .hero(format!("Cancel {}", snap.show(t.amount)))
            .address("It would have paid", xcr_types::Hash32(t.recipient.0).to_hex())
            .line("Network fee", snap.show(t.fee))
            .warn("This uses the transfer's lane slot for a tiny payment to yourself, so the signed transfer can never be sent. It fails if it was already sent."),
        );
    }
    if !go {
        return None;
    }
    Some(
        Review::new(
            "You're sending a pre-signed transfer",
            format!("Send {}", snap.show(t.amount)),
            Command::Payments(PaymentsAction::BroadcastPresigned { signed: code }),
        )
        .hero(snap.show(t.amount))
        .address("To", xcr_types::Hash32(t.recipient.0).to_hex())
        .line("From", t.sender.short_hex())
        .line("Network fee", snap.show(t.fee))
        .line("Total", snap.show(t.amount.saturating_add(t.fee)))
        .line("Network", snap.network.label())
        .warn("Check the address. Payments can't be undone."),
    )
}

// ---------------------------------------------------------------------------------------------
// Pay buttons
// ---------------------------------------------------------------------------------------------

/// Open someone's pay button, or make your own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ButtonMode {
    Open,
    Make,
}

fn pay_buttons(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    ui.add_space(SPACE_S);
    widgets::note(
        ui,
        pal,
        "A pay button is a payment a website offers. Open one to see exactly what it pays and to \
         whom before you pay, or make one to share.",
    );
    ui.horizontal_wrapped(|ui| {
        for (m, label) in [(ButtonMode::Open, "Open"), (ButtonMode::Make, "Make")] {
            if widgets::chip(ui, pal, label, st.pb_mode == m).clicked() {
                st.pb_mode = m;
            }
        }
    });
    match st.pb_mode {
        ButtonMode::Open => open_pay_button(ui, pal, snap, ctrl, st),
        ButtonMode::Make => {
            make_pay_button(ui, pal, snap, st);
            None
        }
    }
}

fn open_pay_button(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    let Some(opened) = &snap.payments.pay_button else {
        let (_, paste) = widgets::field_with_action(
            ui,
            pal,
            "Pay button",
            &mut st.pb_source,
            "http://…/api/pay-button?… or xcr:…",
            Some("Paste"),
        );
        if paste {
            st.paste = Some(PasteField::PbSource);
        }
        let can = !st.pb_source.trim().is_empty() && snap.busy.is_none();
        ui.add_space(SPACE_S);
        if widgets::primary(
            ui,
            pal,
            if can { "Open" } else { "Paste a pay button" },
            can,
        )
        .clicked()
        {
            act(
                ctrl,
                PaymentsAction::OpenPayButton {
                    source: st.pb_source.trim().to_owned(),
                },
            );
        }
        return None;
    };
    let b = &opened.button;
    pal.well_frame(12, 12).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(RichText::new(&b.title).size(BODY).strong().color(pal.text));
        if !b.label.is_empty() {
            ui.label(RichText::new(&b.label).size(SUBHEAD).color(pal.text));
        }
        if !b.description.is_empty() {
            widgets::note(ui, pal, &b.description);
        }
        let from = if opened.from_host.is_empty() {
            String::from("Pasted pay button")
        } else {
            format!("From {}", opened.from_host)
        };
        widgets::note(ui, pal, &from);
    });
    let mut review = None;
    for action in &b.actions {
        match xcr_cli::payments::read_pay_button_choice(action) {
            Ok(c) => {
                if c.amount.is_none() {
                    widgets::amount(ui, pal, "Amount", &mut st.pb_pay_amount, "XCR", None);
                }
                let amount = c.amount.or_else(|| {
                    parse_decimal_xcr(st.pb_pay_amount.trim()).filter(|a| !a.is_zero())
                });
                let fee = if c.covered_by.is_some() {
                    Amount::ZERO
                } else {
                    Amount::from_bits(MIN_BASE_FEE_BITS)
                };
                let (label, can) = match amount {
                    None => (String::from("Enter an amount"), false),
                    Some(a) if a.saturating_add(fee) > snap.available() => {
                        (String::from("Not enough XCR"), false)
                    }
                    Some(_) if snap.busy.is_some() => (String::from("Please wait…"), false),
                    Some(_) => (c.label.clone(), true),
                };
                if widgets::primary(ui, pal, &label, can).clicked()
                    && let Some(amount) = amount
                {
                    review = Some(pay_button_review(snap, opened, &c, amount));
                }
            }
            Err(e) => widgets::error(ui, pal, &format!("{}: {e}", action.label)),
        }
    }
    if widgets::pill(ui, pal, "Close").clicked() {
        act(ctrl, PaymentsAction::DismissPayButton);
    }
    review
}

fn pay_button_review(
    snap: &Snapshot,
    opened: &xcr_cli::payments::OpenedPayButton,
    c: &xcr_cli::payments::PayButtonChoice,
    amount: Amount,
) -> Review {
    let source = if opened.from_host.is_empty() {
        String::from("Pasted")
    } else {
        opened.from_host.clone()
    };
    let (command, fee_line, total) = match &c.covered_by {
        Some(host) => (
            Command::Payments(PaymentsAction::PayWithCoveredFee {
                link: c.href.clone(),
                amount,
            }),
            format!("Covered by {host}"),
            amount,
        ),
        None => {
            let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
            (
                Command::Send {
                    to: c.recipient.clone(),
                    amount,
                    memo: if c.recipient.is_private() {
                        c.memo.clone().unwrap_or_default()
                    } else {
                        String::new()
                    },
                },
                format!("{} (at most)", snap.show(fee)),
                amount.saturating_add(fee),
            )
        }
    };
    let mut r = Review::new(
        "You're paying a pay button",
        format!("Pay {}", snap.show(amount)),
        command,
    )
    .hero(snap.show(amount))
    .address("To", c.recipient.as_str())
    .line("Pay button", source)
    .line("Choice", c.label.clone())
    .line("Network fee", fee_line)
    .line("Total (at most)", snap.show(total))
    .line("Network", snap.network.label());
    if let Some(m) = &c.memo {
        r = r.line("Note", m.clone());
    }
    r.warn("A website chose this recipient and amount. Check them before you pay; payments can't be undone.")
}

fn make_pay_button(ui: &mut Ui, pal: &Palette, snap: &Snapshot, st: &mut State) {
    widgets::field(ui, pal, "What it's for", &mut st.pb_make_label, "Coffee");
    widgets::amount(ui, pal, "Amount", &mut st.pb_make_amount, "XCR", None);
    let Some(amount) = parse_decimal_xcr(st.pb_make_amount.trim()).filter(|a| !a.is_zero()) else {
        widgets::note(ui, pal, "Enter an amount to make the button.");
        return;
    };
    let label = if st.pb_make_label.trim().is_empty() {
        "Payment"
    } else {
        st.pb_make_label.trim()
    };
    let target = if snap.handle.trim().is_empty() {
        snap.full_address_hex.clone()
    } else {
        snap.handle.trim().to_owned()
    };
    let button =
        xcr_sdk::checkout::PayButton::standard(&target, &amount.to_decimal_string(), label);
    let link = button.actions[0].href.clone();
    if st.qr_cache.as_ref().is_none_or(|(s, _)| *s != link) {
        st.qr_cache = xcr_sdk::QrCode::encode_str(&link)
            .ok()
            .map(|q| (link.clone(), q));
    }
    widgets::note(ui, pal, &format!("Pays {} to {target}", snap.show(amount)));
    ui.vertical_centered(|ui| {
        widgets::qr(ui, st.qr_cache.as_ref().map(|(_, q)| q), 200.0, pal.border);
    });
    ui.horizontal_wrapped(|ui| {
        if widgets::pill(ui, pal, "Copy link").clicked() {
            ui.ctx().copy_text(link.clone());
        }
        if widgets::pill(ui, pal, "Copy button code").clicked() {
            ui.ctx().copy_text(button.to_json());
        }
    });
    widgets::note(
        ui,
        pal,
        "Put the button code on your website, or serve it from a Credits gateway's /api/pay-button.",
    );
}

// ---------------------------------------------------------------------------------------------
// Local-currency invoices
// ---------------------------------------------------------------------------------------------

/// Currencies offered when making an invoice.
const INVOICE_CURRENCIES: [&str; 2] = ["USD", "EUR"];

/// Pay someone's invoice, or make your own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LocalMode {
    Pay,
    Make,
}

fn local_currency(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    ui.add_space(SPACE_S);
    widgets::note(
        ui,
        pal,
        "Priced in dollars or euros and paid in XCR at the network's reference price, the middle \
         of what independent reporters say XCR is worth.",
    );
    ui.horizontal_wrapped(|ui| {
        for (m, label) in [
            (LocalMode::Pay, "Pay an invoice"),
            (LocalMode::Make, "Make one"),
        ] {
            if widgets::chip(ui, pal, label, st.local_mode == m).clicked() {
                st.local_mode = m;
            }
        }
    });
    match st.local_mode {
        LocalMode::Pay => pay_local_invoice(ui, pal, snap, ctrl, st),
        LocalMode::Make => {
            make_local_invoice(ui, pal, snap, st);
            None
        }
    }
}

fn pay_local_invoice(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    let (_, paste) = widgets::field_with_action(
        ui,
        pal,
        "Invoice",
        &mut st.local_link,
        "xcr:…?price=15.00&currency=USD",
        Some("Paste"),
    );
    if paste {
        st.paste = Some(PasteField::LocalLink);
    }
    let link = st.local_link.trim().to_owned();
    let inv = (!link.is_empty()).then(|| xcr_cli::payments::read_local_invoice(&link));
    if let Some(Err(e)) = &inv {
        widgets::error(ui, pal, e);
    }
    let Some(Ok(inv)) = inv else {
        let label = if link.is_empty() {
            "Paste an invoice"
        } else {
            "Check the invoice"
        };
        ui.add_space(SPACE_S);
        widgets::primary(ui, pal, label, false);
        return None;
    };
    widgets::kv(ui, pal, "Price", RichText::new(inv.price_text()).strong());
    widgets::kv(ui, pal, "To", RichText::new(&inv.recipient));
    let quote = snap
        .payments
        .local_quote
        .as_ref()
        .filter(|q| q.link == link);
    let Some(q) = quote else {
        let can = snap.busy.is_none();
        ui.add_space(SPACE_S);
        if widgets::primary(
            ui,
            pal,
            if can {
                "Check the price"
            } else {
                "Please wait…"
            },
            can,
        )
        .clicked()
        {
            act(
                ctrl,
                PaymentsAction::QuoteLocalCurrency {
                    invoice: link.clone(),
                },
            );
        }
        return None;
    };
    let now = now_unix();
    widgets::kv(
        ui,
        pal,
        "In XCR, about",
        RichText::new(snap.show(q.xcr_due)).strong(),
    );
    widgets::note(
        ui,
        pal,
        &format!(
            "{} from {} reporters, updated {}",
            q.price_text(),
            q.reporters,
            format_utc_minute(q.updated_unix)
        ),
    );
    if q.is_stale(now) {
        widgets::callout(
            ui,
            pal,
            Tone::Warning,
            "The reference price hasn't been updated for over an hour.",
        );
    }
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (label, can) = if q.max_xcr.saturating_add(fee) > snap.available() {
        ("Not enough XCR", false)
    } else if snap.busy.is_some() {
        ("Please wait…", false)
    } else {
        ("Review", true)
    };
    if widgets::pill(ui, pal, "Check again").clicked() {
        act(
            ctrl,
            PaymentsAction::QuoteLocalCurrency {
                invoice: link.clone(),
            },
        );
    }
    ui.add_space(SPACE_S);
    if !widgets::primary(ui, pal, label, can).clicked() {
        return None;
    }
    let mut r = Review::new(
        "You're paying an invoice",
        format!("Pay {}", q.invoice.price_text()),
        Command::Payments(PaymentsAction::PayLocalCurrency {
            invoice: q.link.clone(),
            max_xcr: q.max_xcr,
        }),
    )
    .hero(q.invoice.price_text())
    .address("To", q.invoice.recipient.clone())
    .line("In XCR, about", snap.show(q.xcr_due))
    .line("At most", snap.show(q.max_xcr))
    .line("Reference price", q.price_text())
    .line("Network fee", snap.show(fee))
    .line("Network", snap.network.label());
    if let Some(m) = &q.invoice.memo {
        r = r.line("Note", m.clone());
    }
    if q.is_stale(now) {
        r = r.warn("The reference price hasn't been updated for over an hour.");
    }
    Some(
        r.warn(format!(
            "The network converts at its reference price when the payment settles. If that comes to more than {}, nothing is paid.",
            snap.show(q.max_xcr)
        ))
        .warn("Check the address. Payments can't be undone."),
    )
}

fn make_local_invoice(ui: &mut Ui, pal: &Palette, snap: &Snapshot, st: &mut State) {
    let unit = INVOICE_CURRENCIES[st.local_make_currency.min(INVOICE_CURRENCIES.len() - 1)];
    widgets::amount(ui, pal, "Price", &mut st.local_make_price, unit, None);
    ui.horizontal_wrapped(|ui| {
        for (i, c) in INVOICE_CURRENCIES.iter().enumerate() {
            if widgets::chip(ui, pal, c, st.local_make_currency == i).clicked() {
                st.local_make_currency = i;
            }
        }
    });
    widgets::field(ui, pal, "Note (optional)", &mut st.local_make_memo, "Lunch");
    let Some(cents) = xcr_sdk::checkout::parse_cents(&st.local_make_price) else {
        widgets::note(ui, pal, "Enter a price like 15 or 15.50.");
        return;
    };
    let inv = xcr_sdk::checkout::LocalCurrencyInvoice {
        recipient: snap.full_address_hex.clone(),
        currency: unit.to_owned(),
        fiat_cents: cents,
        invoice: None,
        memo: Some(st.local_make_memo.trim().to_owned()).filter(|m| !m.is_empty()),
    };
    let link = inv.to_uri();
    if st.qr_cache.as_ref().is_none_or(|(s, _)| *s != link) {
        st.qr_cache = xcr_sdk::QrCode::encode_str(&link)
            .ok()
            .map(|q| (link.clone(), q));
    }
    widgets::note(
        ui,
        pal,
        &format!(
            "Asks for {} paid in XCR to your address, at the reference price when they pay.",
            inv.price_text()
        ),
    );
    ui.vertical_centered(|ui| {
        widgets::qr(ui, st.qr_cache.as_ref().map(|(_, q)| q), 200.0, pal.border);
    });
    if widgets::pill(ui, pal, "Copy invoice link").clicked() {
        ui.ctx().copy_text(link);
    }
}

#[cfg(test)]
mod tests {
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;
    use xcr_types::Hash32;

    use super::*;
    use crate::core::Appearance;
    use crate::core::demo::demo_snapshot;
    use crate::runner::Insets;
    use crate::ui::{MobileApp, Tab};

    fn app_with(snap: Snapshot, section: Section) -> Harness<'static, MobileApp> {
        let ctx = egui::Context::default();
        let mut app = MobileApp::new(&ctx, Controller::offline(snap));
        app.open_payments(section);
        let mut h = Harness::builder()
            .with_size(egui::vec2(393.0, 3000.0))
            .build_state(
                |ctx, app: &mut MobileApp| app.ui(ctx, Insets::default(), false),
                app,
            );
        h.run_steps(2);
        h
    }

    fn pending<'a>(h: &'a Harness<'static, MobileApp>) -> Option<&'a Command> {
        h.state().review.as_ref().and_then(|r| r.command.as_ref())
    }

    #[test]
    fn issuing_and_revoking_keys_open_a_review_first() {
        let mut snap = demo_snapshot(Appearance::Light);
        let id = Hash32([0x24; 32]);
        snap.payments.limited_keys.push(IssuedKey {
            session_id: id,
            label: "Arcade".into(),
            max_spend: Amount::from_credits(5).unwrap(),
            allowed_recipient: None,
            expiry_unix: u64::MAX,
            spent: Some(Amount::ZERO),
            revoked: false,
        });
        let mut h = app_with(snap, Section::LimitedKeys);
        assert_eq!(h.state().tab, Tab::Send);

        h.get_by_label("Review key").click();
        h.run_steps(2);
        match pending(&h) {
            Some(Command::Payments(PaymentsAction::IssueLimitedKey {
                max_spend,
                recipient,
                valid_for_secs,
                ..
            })) => {
                assert_eq!(*max_spend, Amount::from_credits(10).unwrap());
                assert!(recipient.is_empty());
                assert_eq!(*valid_for_secs, 86_400);
            }
            other => panic!("expected an issue review, got {other:?}"),
        }
        h.state_mut().review = None;
        h.run_steps(2);

        h.get_by_label("Revoke").click();
        h.run_steps(2);
        assert!(matches!(
            pending(&h),
            Some(Command::Payments(PaymentsAction::RevokeLimitedKey { session_id })) if *session_id == id
        ));
    }

    #[test]
    fn covering_a_fee_reviews_the_payment_first() {
        let shop = Address::from_bytes([0x77; 32]);
        let req = xcr_sdk::checkout::FeeCoverRequest::build(
            &[0x61; 32],
            shop,
            Amount::from_credits(3).unwrap(),
            "",
            now_unix(),
            [5; 32],
        )
        .unwrap();
        let code = req.to_code();
        let mut h = app_with(demo_snapshot(Appearance::Light), Section::CoveredFees);
        h.state_mut().payments.cover_mode = CoverMode::Cover;
        h.state_mut().payments.cover_code = code.clone();
        h.run_steps(2);
        h.get_by_label("Review").click();
        h.run_steps(2);
        assert!(matches!(
            pending(&h),
            Some(Command::Payments(PaymentsAction::CoverFee { code: c })) if *c == code
        ));
        let r = h.state().review.as_ref().unwrap();
        assert_eq!(
            r.address.as_ref().map(|(_, a)| a.as_str()),
            Some(xcr_types::Hash32(shop.0).to_hex().as_str())
        );
    }

    #[test]
    fn a_prepared_transfer_pasted_into_send_opens_signing_with_a_review() {
        let snap = demo_snapshot(Appearance::Light);
        let t = xcr_sdk::PresignedTransfer {
            sender: snap.address,
            recipient: Address::from_bytes([0x88; 32]),
            lane_id: 12,
            lane_seq: 0,
            amount: Amount::from_credits(250).unwrap(),
            fee: Amount::from_bits(MIN_BASE_FEE_BITS),
        };
        let uri = t.to_uri();
        let mut h = app_with(snap, Section::Closed);
        h.state_mut().send.to = uri.clone();
        h.run_steps(2);
        assert!(h.state().send.to.is_empty(), "left in the recipient box");
        assert_eq!(h.state().payments.section, Section::Presigned);
        assert_eq!(h.state().payments.pre_mode, PreMode::Sign);
        h.get_by_label("Review").click();
        h.run_steps(2);
        assert!(matches!(
            pending(&h),
            Some(Command::Payments(PaymentsAction::SignPresigned { unsigned })) if *unsigned == uri
        ));
    }

    #[test]
    fn paying_a_pay_button_reviews_the_websites_choice() {
        let mut snap = demo_snapshot(Appearance::Light);
        snap.payments.pay_button = Some(xcr_cli::payments::OpenedPayButton {
            button: xcr_sdk::checkout::PayButton::standard("@cafe.xcr", "2.50", "Sticker pack"),
            from_host: String::from("shop.example:8080"),
        });
        let mut h = app_with(snap, Section::PayButtons);
        h.get_by_label("Pay 2.50 XCR").click();
        h.run_steps(2);
        match pending(&h) {
            Some(Command::Send { to, amount, .. }) => {
                assert_eq!(*to, Recipient::Handle(String::from("@cafe")));
                assert_eq!(*amount, Amount::from_chips(250).unwrap());
            }
            other => panic!("expected a send review, got {other:?}"),
        }
        let r = h.state().review.as_ref().unwrap();
        assert!(
            r.lines
                .iter()
                .any(|(k, v)| k == "Pay button" && v == "shop.example:8080")
        );
    }

    #[test]
    fn scanning_a_dollar_invoice_opens_it_and_reviews_the_xcr_limit() {
        let mut snap = demo_snapshot(Appearance::Light);
        let invoice = xcr_sdk::checkout::LocalCurrencyInvoice {
            recipient: String::from("@cafe.xcr"),
            currency: String::from("EUR"),
            fiat_cents: 1_500,
            invoice: None,
            memo: Some(String::from("Lunch")),
        };
        let link = invoice.to_uri();
        let max = Amount::from_bits(6_120_000);
        snap.payments.local_quote = Some(xcr_cli::payments::LocalQuote {
            invoice,
            link: link.clone(),
            price_micros: 2_500_000,
            reporters: 5,
            updated_unix: now_unix(),
            xcr_due: Amount::from_credits(6).unwrap(),
            max_xcr: max,
        });
        let mut h = app_with(snap, Section::Closed);
        h.state_mut().send.to = link.clone();
        h.run_steps(2);
        assert_eq!(h.state().payments.section, Section::LocalCurrency);
        h.get_by_label("Review").click();
        h.run_steps(2);
        assert!(matches!(
            pending(&h),
            Some(Command::Payments(PaymentsAction::PayLocalCurrency { invoice, max_xcr }))
                if *invoice == link && *max_xcr == max
        ));
        let r = h.state().review.as_ref().unwrap();
        assert_eq!(r.hero.as_deref(), Some("15.00 EUR"));
    }
}
