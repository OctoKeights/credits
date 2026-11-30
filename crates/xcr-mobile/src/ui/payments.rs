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
}

/// The chips at the top of "More ways to pay", in order.
const SECTIONS: &[(Section, &str)] = &[
    (Section::LimitedKeys, "Limited keys"),
    (Section::CoveredFees, "Fee covered"),
];

/// Which input a Paste button is filling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasteField {
    KeyRecipient,
    CoverLink,
    CoverTo,
    CoverCode,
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
            paste: None,
        }
    }
}

impl State {
    pub(super) fn deliver_paste(&mut self, field: PasteField, text: &str) {
        let t = text.trim().to_owned();
        match field {
            PasteField::KeyRecipient => self.key_recipient = t,
            PasteField::CoverLink => self.cover_link = t,
            PasteField::CoverTo => self.ask_to = t,
            PasteField::CoverCode => self.cover_code = t,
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
}
