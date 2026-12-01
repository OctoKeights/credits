//! Send XCR or a token: recipient (typed or pasted, checked as you go), amount, then a
//! review sheet that shows the full address before anything is signed.

use egui::{RichText, Ui};
use xcr_sdk::parse_decimal_xcr;
use xcr_types::{Amount, Hash32, MIN_BASE_FEE_BITS};

use super::Review;
use super::theme::{BODY, Palette, SPACE_S};
use super::widgets::{self, Leading};
use crate::core::{
    Command, MarketAsset, ParsedRecipient, Recipient, RecipientError, Snapshot, format_units,
    parse_recipient, plain_xcr,
};

#[derive(Default)]
pub struct State {
    /// `None` sends XCR, otherwise a native token.
    asset: Option<Hash32>,
    pub(super) to: String,
    pub(super) amount: String,
    pub(super) memo: String,
    fee_in_asset: bool,
    /// The recipient text we last pre-filled amount / note from, so edits aren't overwritten.
    filled_from: String,
    /// The Paste button was tapped; the shell delivers the clipboard next frame.
    pub(super) paste_requested: bool,
    /// This phone has a camera the app can scan with.
    pub(super) can_scan: bool,
    /// The Scan button was tapped; the shell opens the scanner.
    pub(super) scan_requested: bool,
    /// "They receive" for a converting payment (`super::convert`).
    convert: super::convert::State,
}

type Parsed = Option<Result<ParsedRecipient, RecipientError>>;

pub fn show(ui: &mut Ui, pal: &Palette, snap: &Snapshot, st: &mut State) -> Option<Review> {
    let owned: Vec<&MarketAsset> = snap
        .market
        .assets
        .iter()
        .filter(|a| a.owner_balance > 0)
        .collect();
    if st
        .asset
        .is_some_and(|id| !owned.iter().any(|a| a.asset_id == id))
    {
        st.asset = None;
    }

    let mut review = None;
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::card_title(ui, pal, "Send");

        if !owned.is_empty() {
            widgets::label(ui, pal, "Currency");
            ui.horizontal_wrapped(|ui| {
                if widgets::chip(ui, pal, "XCR", st.asset.is_none()).clicked() {
                    st.asset = None;
                }
                for a in &owned {
                    if widgets::chip(ui, pal, &a.ticker, st.asset == Some(a.asset_id)).clicked() {
                        st.asset = Some(a.asset_id);
                    }
                }
            });
        }

        // Recipient.
        let (_, paste) = widgets::field_with_action(
            ui,
            pal,
            "To",
            &mut st.to,
            "@handle, xcr1_… or xcrstealth2_…",
            Some("Paste"),
        );
        if paste {
            st.paste_requested = true;
        }
        if st.can_scan
            && ui
                .horizontal(|ui| widgets::pill(ui, pal, "Scan QR code").clicked())
                .inner
        {
            st.scan_requested = true;
        }
        let parsed: Parsed = (!st.to.trim().is_empty()).then(|| parse_recipient(&st.to));
        if let Some(Ok(p)) = &parsed {
            recipient_card(ui, pal, &p.recipient);
            if st.filled_from != st.to {
                st.filled_from = st.to.clone();
                if let Some(a) = p.amount {
                    st.amount = plain_xcr(a.bits());
                }
                if let Some(m) = &p.memo {
                    st.memo = m.clone();
                }
            }
        } else if let Some(Err(e)) = &parsed {
            widgets::error(ui, pal, &e.to_string());
        }

        ui.add_space(SPACE_S);
        review = match st.asset.and_then(|id| snap.market.asset(&id)).cloned() {
            None => send_xcr(ui, pal, snap, st, parsed),
            Some(asset) => send_asset(ui, pal, snap, st, parsed, &asset),
        };
    });

    widgets::note(
        ui,
        pal,
        "Private payments hide the amount and who you paid. Public addresses get 3 fee-free transfers a day.",
    );
    review
}

/// Shows who the recipient is once the input is recognised.
fn recipient_card(ui: &mut Ui, pal: &Palette, r: &Recipient) {
    let (icon, kind) = match r {
        Recipient::Stealth(_) => ("🛡", "Private address"),
        Recipient::StealthId(_) => ("🛡", "Private address (short code)"),
        Recipient::Handle(_) => ("@", "Handle: paid privately when possible"),
        Recipient::Remote(_) => ("🌐", "Domain handle: paid privately"),
        Recipient::Pocket(_) => ("👁", "Public address"),
    };
    let s = r.as_str();
    let shown = if s.chars().count() > 26 {
        let head: String = s.chars().take(14).collect();
        let tail: String = s
            .chars()
            .rev()
            .take(6)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        format!("{head}…{tail}")
    } else {
        s.to_owned()
    };
    pal.well_frame(12, 12).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.spacing_mut().item_spacing.y = 0.0;
        widgets::list_row(
            ui,
            pal,
            Leading::Icon(icon, pal.btn, pal.tint),
            &shown,
            kind,
            "✔",
            None,
        );
    });
}

fn send_xcr(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    st: &mut State,
    parsed: Parsed,
) -> Option<Review> {
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (_, max) = widgets::amount(ui, pal, "Amount", &mut st.amount, "XCR", Some("Max"));
    if max {
        st.amount = plain_xcr(
            snap.available()
                .checked_sub(fee)
                .unwrap_or(Amount::ZERO)
                .bits(),
        );
    }
    widgets::note(
        ui,
        pal,
        &format!("Available {}", snap.show(snap.available())),
    );

    let private = matches!(&parsed, Some(Ok(p)) if p.recipient.is_private());
    if private {
        widgets::field(
            ui,
            pal,
            "Note (optional, only they can read it)",
            &mut st.memo,
            "Dinner on Friday",
        );
        if st.memo.len() > 64 {
            widgets::error(ui, pal, "Notes can be up to 64 characters.");
        }
    }

    let amount = parse_decimal_xcr(st.amount.trim()).filter(|a| !a.is_zero());
    let recipient = parsed
        .as_ref()
        .and_then(|p| p.as_ref().ok())
        .map(|p| p.recipient.clone());
    let too_much = amount.is_some_and(|a| a.saturating_add(fee) > snap.available());

    // The button says what's missing instead of just greying out.
    let (label, can) = if st.to.trim().is_empty() {
        ("Enter a recipient", false)
    } else if recipient.is_none() {
        ("Check the address", false)
    } else if st.amount.trim().is_empty() {
        ("Enter an amount", false)
    } else if amount.is_none() {
        ("Enter an amount like 5 or 2.50", false)
    } else if too_much {
        ("Not enough XCR", false)
    } else if st.memo.len() > 64 {
        ("Shorten the note", false)
    } else if snap.busy.is_some() {
        ("Please wait…", false)
    } else {
        ("Review", true)
    };
    ui.add_space(SPACE_S);
    if !widgets::primary(ui, pal, label, can).clicked() {
        return None;
    }
    let (to, amount) = (recipient?, amount?);
    let memo = if private {
        st.memo.trim().to_owned()
    } else {
        String::new()
    };
    st.amount.clear();
    st.memo.clear();
    Some(xcr_review(snap, &to, amount, memo))
}

fn xcr_review(snap: &Snapshot, to: &Recipient, amount: Amount, memo: String) -> Review {
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let kind = match to {
        Recipient::Pocket(_) => "Public, fee-free if within today's 3",
        Recipient::Handle(_) => "Fee-free if within today's 3, otherwise private",
        _ => "Private",
    };
    let mut r = Review::new(
        "You're sending",
        format!("Send {}", snap.show(amount)),
        Command::Send {
            to: to.clone(),
            amount,
            memo: memo.clone(),
        },
    )
    .hero(snap.show(amount))
    .address("To", to.as_str())
    .line("Type", kind)
    .line("Network fee (at most)", snap.show(fee))
    .line("Total (at most)", snap.show(amount.saturating_add(fee)))
    .line("Network", snap.network.label());
    if !memo.is_empty() {
        r = r.line("Note", memo);
    }
    if matches!(to, Recipient::Pocket(_)) {
        r = r.warn("Public payments are visible to anyone. Ask for an @handle to pay privately.");
    }
    // The cancel window where it applies, then the look-alike and first-payment checks.
    let to_text = to.as_str().to_owned();
    let r = match super::cancellable::offer(snap, to, amount) {
        Some(w) => r
            .cancel_window(Some(w))
            .warn("Check the first and last characters and the middle."),
        None => {
            r.warn("Check the first and last characters and the middle. Payments can't be undone.")
        }
    };
    super::safety::annotate(r, snap, &to_text, amount)
}

/// A representative review, for screenshots of the sheet.
pub(super) fn sample_review(snap: &Snapshot) -> Review {
    xcr_review(
        snap,
        &Recipient::Stealth(snap.stealth_uri.clone()),
        Amount::from_bits(25_000_000),
        String::from("Dinner on Friday"),
    )
}

/// A first, large payment to a new @handle: the review starts with its cancel window on.
pub(super) fn sample_cancellable_review(snap: &Snapshot) -> Review {
    xcr_review(
        snap,
        &Recipient::Handle(String::from("@maya.xcr")),
        Amount::from_bits(250_000_000),
        String::new(),
    )
}

fn send_asset(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    st: &mut State,
    parsed: Parsed,
    asset: &MarketAsset,
) -> Option<Review> {
    // Converting payment: they receive XCR or another token instead.
    if super::convert::payout_chips(ui, pal, snap, &mut st.convert, asset) {
        let to = match &parsed {
            Some(Ok(p)) if matches!(p.recipient, Recipient::Pocket(_) | Recipient::Handle(_)) => {
                Some(&p.recipient)
            }
            _ => None,
        };
        let typed = !st.to.trim().is_empty();
        return super::convert::show(ui, pal, snap, &mut st.convert, asset, typed, to);
    }
    let (_, max) = widgets::amount(
        ui,
        pal,
        "Amount",
        &mut st.amount,
        &asset.ticker,
        Some("Max"),
    );
    if max {
        st.amount = asset.owner_balance.to_string();
    }
    widgets::note(
        ui,
        pal,
        &format!(
            "You have {}",
            format_units(asset.owner_balance, &asset.ticker, snap.hide_figures)
        ),
    );
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(format!("Pay the fee in {}", asset.ticker))
                .size(BODY)
                .color(pal.text),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            widgets::switch(ui, pal, &mut st.fee_in_asset);
        });
    });

    let units = st.amount.trim().parse::<u64>().ok().filter(|u| *u > 0);
    let recipient = match &parsed {
        Some(Ok(p)) if matches!(p.recipient, Recipient::Pocket(_) | Recipient::Handle(_)) => {
            Some(p.recipient.clone())
        }
        _ => None,
    };
    let private_target = matches!(&parsed, Some(Ok(p)) if matches!(p.recipient, Recipient::Stealth(_) | Recipient::Remote(_)));
    if private_target {
        widgets::error(
            ui,
            pal,
            "Tokens go to an @handle or xcr1_ address, not a private address.",
        );
    }
    let (label, can) = if st.to.trim().is_empty() {
        ("Enter a recipient".to_owned(), false)
    } else if recipient.is_none() {
        ("Check the address".to_owned(), false)
    } else if st.amount.trim().is_empty() {
        ("Enter an amount".to_owned(), false)
    } else if units.is_none() {
        ("Enter whole units".to_owned(), false)
    } else if units.is_some_and(|u| u > asset.owner_balance) {
        (format!("Not enough {}", asset.ticker), false)
    } else if snap.busy.is_some() {
        ("Please wait…".to_owned(), false)
    } else {
        ("Review".to_owned(), true)
    };
    ui.add_space(SPACE_S);
    if !widgets::primary(ui, pal, &label, can).clicked() {
        return None;
    }
    let (to, units) = (recipient?, units?);
    st.amount.clear();
    Some(
        Review::new(
            "You're sending",
            format!("Send {}", format_units(units, &asset.ticker, false)),
            Command::SendAsset {
                asset_id: asset.asset_id,
                ticker: asset.ticker.clone(),
                to: to.as_str().to_owned(),
                units,
                fee_in_asset: st.fee_in_asset,
            },
        )
        .hero(format_units(units, &asset.ticker, false))
        .address("To", to.as_str())
        .line(
            "Fee paid in",
            if st.fee_in_asset {
                asset.ticker.as_str()
            } else {
                "XCR"
            },
        )
        .line("Network", snap.network.label())
        .warn("Check the address carefully. Transfers can't be undone."),
    )
}
