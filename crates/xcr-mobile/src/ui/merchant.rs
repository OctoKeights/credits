//! "Receipts, refunds and reserves", under the Send tab: pay a shop or exchange with an
//! encrypted receipt (travel-rule details and a one-time return address when wanted), take
//! customers' receipts and refund them privately, and check an exchange's proof of reserves.
//!
//! The wallet logic is shared with Credits Desktop (`xcr_cli::merchant`). Money-moving actions
//! return a [`Review`] for the sheet.

use egui::{RichText, Ui};
use xcr_cli::merchant::{MerchantAction, ReceiptRow, read_receipt_link};
use xcr_sdk::payment_receipts::{RECEIPT_PREFIX, TravelRuleData, TravelRuleParty};
use xcr_sdk::reserves::{RESERVES_ENTRY_PREFIX, RESERVES_REPORT_PREFIX};
use xcr_sdk::{format_utc_minute, parse_decimal_xcr};
use xcr_types::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};

use super::Review;
use super::theme::{BODY, Palette, SPACE_S, SUBHEAD};
use super::widgets::{self, Tone};
use crate::core::{Command, Controller, Network, Snapshot};

/// Which part is open.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Section {
    #[default]
    Closed,
    Pay,
    Receipts,
    Reserves,
}

const SECTIONS: &[(Section, &str)] = &[
    (Section::Pay, "Pay with receipt"),
    (Section::Receipts, "Receipts & refunds"),
    (Section::Reserves, "Exchange reserves"),
];

/// Which input a Paste button is filling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasteField {
    PayTo,
    Receipt,
    ReservesSource,
    ReservesEntry,
}

#[derive(Default)]
pub struct State {
    pub(super) section: Section,
    loaded_for: Option<(Address, Network)>,
    pay_to: String,
    pay_amount: String,
    no_return_address: bool,
    travel_rule: bool,
    me: TravelRuleParty,
    me_loaded: bool,
    exchange: String,
    their_account: String,
    their_customer_id: String,
    accept_code: String,
    refund: Option<(Hash32, String)>,
    reserves_source: String,
    reserves_entry: String,
    pub(super) paste: Option<PasteField>,
}

impl State {
    /// Takes a receipt, reserves entry or report, or a payment link that asks for a receipt.
    pub(super) fn accept_code(&mut self, text: &str) -> bool {
        let t = text.trim();
        if t.starts_with(RECEIPT_PREFIX) {
            self.accept_code = t.to_owned();
            self.section = Section::Receipts;
        } else if t.starts_with(RESERVES_ENTRY_PREFIX) {
            self.reserves_entry = t.to_owned();
            self.section = Section::Reserves;
        } else if t.starts_with(RESERVES_REPORT_PREFIX) || t.ends_with("/api/reserves") {
            self.reserves_source = t.to_owned();
            self.section = Section::Reserves;
        } else if xcr_sdk::payment_receipts::receipt_url(t).is_some() {
            self.pay_to = t.to_owned();
            self.section = Section::Pay;
        } else {
            return false;
        }
        true
    }

    pub(super) fn deliver_paste(&mut self, field: PasteField, text: &str) {
        let t = text.trim().to_owned();
        match field {
            PasteField::PayTo => self.pay_to = t,
            PasteField::Receipt => self.accept_code = t,
            PasteField::ReservesSource => self.reserves_source = t,
            PasteField::ReservesEntry => self.reserves_entry = t,
        }
    }
}

fn act(ctrl: &Controller, a: MerchantAction) {
    ctrl.send(Command::Merchant(a));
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
        st.me_loaded = false;
        act(ctrl, MerchantAction::Refresh);
    }
    if !st.me_loaded
        && let Some(p) = &snap.merchant.travel_profile
    {
        st.me = p.clone();
        st.me_loaded = true;
    }
    let mut review = None;
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::card_title(ui, pal, "Receipts, refunds and reserves");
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
            Section::Pay => review = pay(ui, pal, snap, ctrl, st),
            Section::Receipts => review = receipts(ui, pal, snap, ctrl, st),
            Section::Reserves => reserves(ui, pal, snap, ctrl, st),
        }
    });
    review
}

// ---------------------------------------------------------------------------------------------
// Paying with a receipt
// ---------------------------------------------------------------------------------------------

fn pay(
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
        "Your wallet hands the shop or exchange an encrypted receipt, never on chain. It can \
         carry a one-time return address for refunds, and the travel-rule details exchanges \
         must collect.",
    );
    if !snap.merchant.receipt_code.is_empty() {
        widgets::callout(
            ui,
            pal,
            Tone::Warning,
            "Receipt ready. Send it to the shop: it's encrypted for them only.",
        );
        ui.horizontal(|ui| {
            if widgets::pill(ui, pal, "Copy receipt").clicked() {
                ui.ctx().copy_text(snap.merchant.receipt_code.clone());
            }
            if widgets::pill(ui, pal, "Done").clicked() {
                act(ctrl, MerchantAction::DismissReceiptCode);
            }
        });
    }
    let (_, paste) = widgets::field_with_action(
        ui,
        pal,
        "Payment link or address",
        &mut st.pay_to,
        "xcr:…?receipt=http://…",
        Some("Paste"),
    );
    if paste {
        st.paste = Some(PasteField::PayTo);
    }
    let to = st.pay_to.trim().to_owned();
    let link = (!to.is_empty()).then(|| read_receipt_link(&to));
    if let Some(Err(e)) = &link {
        widgets::error(ui, pal, e);
    }
    let info = link.and_then(Result::ok);
    if let Some(i) = &info {
        if i.wants_travel_rule {
            st.travel_rule = true;
        }
        if st.exchange.is_empty() && !i.vasp.is_empty() {
            st.exchange = i.vasp.clone();
        }
        widgets::note(
            ui,
            pal,
            &match &i.post_to {
                Some(_) => String::from("The receipt goes straight to them, encrypted."),
                None => String::from("You'll copy the receipt and send it yourself."),
            },
        );
    }
    let fixed = info.as_ref().and_then(|i| i.amount);
    if fixed.is_none() {
        widgets::amount(ui, pal, "Amount", &mut st.pay_amount, "XCR", None);
    }
    let mut with_return = !st.no_return_address;
    ui.horizontal(|ui| {
        widgets::switch(
            ui,
            pal,
            &mut with_return,
            "One-time return address for refunds",
        );
        ui.label(RichText::new("One-time return address for refunds").size(BODY));
    });
    st.no_return_address = !with_return;
    let must = info.as_ref().is_some_and(|i| i.wants_travel_rule);
    ui.horizontal(|ui| {
        if must {
            st.travel_rule = true;
        }
        widgets::switch(
            ui,
            pal,
            &mut st.travel_rule,
            "Travel-rule details (to an exchange)",
        );
        ui.label(RichText::new("Travel-rule details (to an exchange)").size(BODY));
    });
    if st.travel_rule {
        travel_form(ui, pal, ctrl, snap, st);
    }

    let amount = fixed
        .or_else(|| parse_decimal_xcr(st.pay_amount.trim()))
        .filter(|a| !a.is_zero());
    let details = st.travel_rule.then(|| details(snap, st));
    let problem = details
        .as_ref()
        .and_then(|d| d.check().err().map(|e| e.to_string()));
    if let Some(p) = &problem {
        widgets::error(ui, pal, p);
    }
    let fee = if info.as_ref().is_some_and(|i| i.public_pocket) {
        Amount::ZERO
    } else {
        Amount::from_bits(MIN_BASE_FEE_BITS)
    };
    let (label, can) = match (&info, amount) {
        (None, _) => ("Paste a link or address", false),
        (_, None) => ("Enter an amount", false),
        (_, Some(a)) if a.saturating_add(fee) > snap.available() => ("Not enough XCR", false),
        _ if problem.is_some() => ("Complete the details", false),
        _ if snap.busy.is_some() => ("Please wait…", false),
        _ => ("Review payment", true),
    };
    ui.add_space(SPACE_S);
    let mut review = None;
    if widgets::primary(ui, pal, label, can).clicked()
        && let (Some(i), Some(amount)) = (info, amount)
    {
        let mut r = Review::new(
            "You're paying",
            "Pay",
            Command::Merchant(MerchantAction::PayWithReceipt {
                to,
                amount,
                memo: String::new(),
                travel_rule: details.clone().map(Box::new),
                return_address: with_return,
            }),
        )
        .hero(snap.show(amount))
        .address("To", i.recipient.clone())
        .line(
            "Network fee",
            if fee.is_zero() {
                String::from("Free (daily public transfer)")
            } else {
                snap.show(fee)
            },
        )
        .line(
            "Return address",
            if with_return {
                "Included"
            } else {
                "Not included"
            },
        )
        .line("Network", snap.network.label());
        if !i.invoice.is_empty() {
            r = r.line("Invoice", i.invoice.clone());
        }
        if let Some(d) = &details {
            r = r.line("Your details", d.originator.display_name()).warn(
                "Your details go only to this exchange, inside the encrypted receipt. Never on chain.",
            );
        }
        review = Some(r.warn("Check the address. Payments can't be undone."));
    }
    review
}

fn travel_form(ui: &mut Ui, pal: &Palette, ctrl: &Controller, snap: &Snapshot, st: &mut State) {
    pal.well().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::group_header(ui, pal, "Your details");
        widgets::note(
            ui,
            pal,
            "Your name, plus your town and country, an id number, or date and place of birth.",
        );
        widgets::field(ui, pal, "Given names", &mut st.me.secondary_name, "Alice");
        widgets::field(ui, pal, "Family name", &mut st.me.primary_name, "Citizen");
        widgets::field(ui, pal, "Town", &mut st.me.town, "Hobart");
        widgets::field(ui, pal, "Country (2 letters)", &mut st.me.country, "AU");
        widgets::field(
            ui,
            pal,
            "Date of birth",
            &mut st.me.date_of_birth,
            "1990-04-30",
        );
        widgets::field(ui, pal, "Place of birth", &mut st.me.place_of_birth, "");
        ui.horizontal_wrapped(|ui| {
            if widgets::pill(ui, pal, "Remember on this phone").clicked() {
                let mut me = st.me.clone();
                me.account.clear();
                act(ctrl, MerchantAction::SaveTravelProfile(Box::new(me)));
            }
            if snap.merchant.travel_profile.is_some() && widgets::pill(ui, pal, "Forget").clicked()
            {
                act(ctrl, MerchantAction::ForgetTravelProfile);
                st.me = TravelRuleParty::default();
            }
        });
        widgets::group_header(ui, pal, "Your account at the exchange");
        widgets::field(ui, pal, "Exchange", &mut st.exchange, "Example Exchange");
        widgets::field(ui, pal, "Account", &mut st.their_account, "EX-88213");
        widgets::field(
            ui,
            pal,
            "Customer number (if any)",
            &mut st.their_customer_id,
            "",
        );
    });
}

fn details(snap: &Snapshot, st: &State) -> TravelRuleData {
    let mut originator = st.me.clone();
    originator.legal_person = false;
    originator.account = snap.address.short_hex();
    let mut d = TravelRuleData {
        beneficiary: TravelRuleParty {
            primary_name: st.me.primary_name.clone(),
            secondary_name: st.me.secondary_name.clone(),
            account: st.their_account.clone(),
            customer_id: st.their_customer_id.clone(),
            ..TravelRuleParty::default()
        },
        originator,
        originating_vasp: String::new(),
        beneficiary_vasp: st.exchange.clone(),
    };
    d.tidy();
    d
}

// ---------------------------------------------------------------------------------------------
// Receipts and refunds
// ---------------------------------------------------------------------------------------------

fn receipts(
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
        "For shops: keep a customer's receipt and refund to their one-time return address. You \
         never learn an address they use again.",
    );
    let (_, paste) = widgets::field_with_action(
        ui,
        pal,
        "A customer's receipt",
        &mut st.accept_code,
        "xcrreceipt1_…",
        Some("Paste"),
    );
    if paste {
        st.paste = Some(PasteField::Receipt);
    }
    let code = st.accept_code.trim().to_owned();
    let ok = code.starts_with(RECEIPT_PREFIX) && snap.busy.is_none();
    if widgets::primary(
        ui,
        pal,
        if code.is_empty() {
            "Paste a receipt"
        } else {
            "Check and keep"
        },
        ok,
    )
    .clicked()
    {
        act(ctrl, MerchantAction::AcceptReceipt { code });
        st.accept_code.clear();
    }
    let mut review = None;
    for r in &snap.merchant.receipts {
        if let Some(rv) = receipt_row(ui, pal, snap, st, r) {
            review = Some(rv);
        }
    }
    review
}

fn receipt_row(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    st: &mut State,
    r: &ReceiptRow,
) -> Option<Review> {
    let mut review = None;
    pal.well().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(
            RichText::new(format!(
                "{}  {}",
                snap.show(r.amount),
                if r.invoice.is_empty() { "" } else { &r.invoice }
            ))
            .size(BODY)
            .strong()
            .color(pal.text),
        );
        widgets::note(
            ui,
            pal,
            &format!(
                "{} · from {}{}",
                format_utc_minute(r.received_unix),
                r.payer,
                if r.confirmed { " · confirmed" } else { "" }
            ),
        );
        if !r.travel_rule.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format!("Travel rule: {}", r.travel_rule))
                        .size(SUBHEAD)
                        .color(pal.text),
                );
                if widgets::pill(ui, pal, "Copy IVMS101").clicked() {
                    ui.ctx().copy_text(r.ivms101_json.clone());
                }
            });
        }
        if !r.refunded.is_zero() {
            widgets::note(ui, pal, &format!("Refunded {}", snap.show(r.refunded)));
        }
        if !r.can_refund {
            return;
        }
        match &mut st.refund {
            Some((id, amt)) if *id == r.id => {
                widgets::amount(ui, pal, "Refund", amt, "XCR", None);
                let a = parse_decimal_xcr(amt.trim()).filter(|a| !a.is_zero() && *a <= r.amount);
                if widgets::primary(ui, pal, "Review refund", a.is_some()).clicked()
                    && let Some(amount) = a
                {
                    review = Some(
                        Review::new(
                            "You're refunding",
                            "Refund",
                            Command::Merchant(MerchantAction::Refund {
                                receipt: r.id,
                                amount,
                            }),
                        )
                        .hero(snap.show(amount))
                        .line("Paid", snap.show(r.amount))
                        .line("To", "Customer's one-time return address")
                        .line(
                            "Network fee",
                            snap.show(Amount::from_bits(MIN_BASE_FEE_BITS)),
                        )
                        .warn("A return address takes one refund. Refunds can't be undone."),
                    );
                }
            }
            _ => {
                if widgets::pill(ui, pal, "Refund").clicked() {
                    st.refund = Some((r.id, r.amount.format_display().replace(" XCR", "")));
                }
            }
        }
    });
    review
}

// ---------------------------------------------------------------------------------------------
// Reserves
// ---------------------------------------------------------------------------------------------

fn reserves(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, st: &mut State) {
    ui.add_space(SPACE_S);
    widgets::note(
        ui,
        pal,
        "An exchange holding XCR for you can prove it holds at least what it owes every \
         customer, without showing anyone's balance. Add your entry to check yours is counted.",
    );
    let (_, p1) = widgets::field_with_action(
        ui,
        pal,
        "The exchange's report",
        &mut st.reserves_source,
        "http://exchange/api/reserves",
        Some("Paste"),
    );
    if p1 {
        st.paste = Some(PasteField::ReservesSource);
    }
    let (_, p2) = widgets::field_with_action(
        ui,
        pal,
        "Your entry (optional)",
        &mut st.reserves_entry,
        "xcrreserve1_…",
        Some("Paste"),
    );
    if p2 {
        st.paste = Some(PasteField::ReservesEntry);
    }
    let ok = !st.reserves_source.trim().is_empty() && snap.busy.is_none();
    if widgets::primary(ui, pal, "Check reserves", ok).clicked() {
        act(
            ctrl,
            MerchantAction::CheckReserves {
                report: st.reserves_source.trim().to_owned(),
                entry: st.reserves_entry.trim().to_owned(),
            },
        );
    }
    if let Some(c) = &snap.merchant.reserves {
        widgets::callout(
            ui,
            pal,
            if c.ok { Tone::Info } else { Tone::Danger },
            &c.message,
        );
        widgets::note(
            ui,
            pal,
            &format!(
                "{} · made {} · {} entries · holds {} now",
                c.label,
                format_utc_minute(c.as_of_unix),
                c.entries,
                snap.show(c.asset_total_now)
            ),
        );
        if widgets::pill(ui, pal, "Clear").clicked() {
            act(ctrl, MerchantAction::DismissReserves);
        }
    }
}
