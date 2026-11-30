//! Converting payments: pay with one token while the recipient gets exact XCR, or another
//! token, converted through the order book in the same step.
//!
//! Shown on the Send screen when you're sending a token: "They receive" picks what the
//! recipient gets. The quote, rate and worst case come from `xcr_sdk`, the same maths Credits
//! Desktop uses, and are all on the review sheet before anything is signed.

use egui::{RichText, Ui};
use xcr_sdk::{CONVERTING_LIMITS_NOTE, ConvertingQuote, parse_decimal_xcr};
use xcr_types::{Amount, Hash32, MIN_BASE_FEE_BITS};

use super::Review;
use super::theme::{Palette, SPACE_S};
use super::widgets;
use crate::core::{Command, MarketAsset, Recipient, Snapshot};

/// What the recipient gets.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum Payout {
    /// The token you're sending: a plain send, no conversion.
    #[default]
    Same,
    Xcr,
    Token(Hash32),
}

pub struct State {
    pub payout: Payout,
    /// What the recipient gets: XCR (`2.50`) or whole token units.
    amount: String,
    slippage_bps: u64,
}

impl Default for State {
    fn default() -> Self {
        Self {
            payout: Payout::Same,
            amount: String::new(),
            slippage_bps: 100,
        }
    }
}

/// The "They receive" chips under a token send. Returns `true` when a conversion is chosen.
pub fn payout_chips(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    st: &mut State,
    pay: &MarketAsset,
) -> bool {
    let others: Vec<&MarketAsset> = snap
        .market
        .assets
        .iter()
        .filter(|a| a.asset_id != pay.asset_id)
        .collect();
    if matches!(st.payout, Payout::Token(id) if !others.iter().any(|a| a.asset_id == id)) {
        st.payout = Payout::Same;
    }
    widgets::label(ui, pal, "They receive");
    ui.horizontal_wrapped(|ui| {
        if widgets::chip(ui, pal, &pay.ticker, st.payout == Payout::Same).clicked() {
            st.payout = Payout::Same;
        }
        if widgets::chip(ui, pal, "XCR", st.payout == Payout::Xcr).clicked() {
            st.payout = Payout::Xcr;
            st.amount.clear();
        }
        for a in &others {
            let on = st.payout == Payout::Token(a.asset_id);
            if widgets::chip(ui, pal, &a.ticker, on).clicked() {
                st.payout = Payout::Token(a.asset_id);
                st.amount.clear();
            }
        }
    });
    st.payout != Payout::Same
}

/// The conversion form: what they get, the quote, and the button to the review sheet.
/// `to` is the recipient once it's an `@handle` or `xcr1_` address.
pub fn show(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    st: &mut State,
    pay: &MarketAsset,
    to_typed: bool,
    to: Option<&Recipient>,
) -> Option<Review> {
    let out = match st.payout {
        Payout::Token(id) => snap
            .market
            .asset(&id)
            .map(|a| (a.asset_id, a.ticker.clone())),
        _ => None,
    };
    let out_ticker = out.as_ref().map_or("XCR", |(_, t)| t.as_str());
    widgets::amount(ui, pal, "They get", &mut st.amount, out_ticker, None);
    widgets::note(
        ui,
        pal,
        &format!(
            "Paid from your {}, converted through the order book in the same step.",
            pay.ticker
        ),
    );
    let out_amount = if out.is_some() {
        st.amount.trim().parse::<u64>().ok()
    } else {
        parse_decimal_xcr(st.amount.trim()).map(Amount::bits)
    }
    .filter(|v| *v > 0);
    let q = out_amount.and_then(|v| {
        snap.market.quote_converting_payment(
            &pay.asset_id,
            out.as_ref().map(|(id, _)| id),
            v,
            st.slippage_bps,
        )
    });
    if let Some(q) = &q {
        ui.add_space(SPACE_S / 2.0);
        ui.spacing_mut().item_spacing.y = 0.0;
        for (k, v) in q.review_lines(&pay.ticker, out.as_ref().map(|(_, t)| t.as_str())) {
            widgets::kv(ui, pal, &k, RichText::new(v).color(pal.text));
        }
        ui.spacing_mut().item_spacing.y = SPACE_S;
    }
    widgets::label(ui, pal, "Price room");
    widgets::segmented(
        ui,
        pal,
        &mut st.slippage_bps,
        &[(50, "0.5%"), (100, "1%"), (300, "3%")],
    );

    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (label, can) = if !to_typed {
        (String::from("Enter a recipient"), false)
    } else if to.is_none() {
        (String::from("Use an @handle or xcr1_ address"), false)
    } else if st.amount.trim().is_empty() {
        (String::from("Enter what they get"), false)
    } else if out_amount.is_none() {
        let hint = if out.is_some() {
            "Enter whole units"
        } else {
            "Enter an amount like 5 or 2.50"
        };
        (String::from(hint), false)
    } else if q.is_none() {
        (String::from("Not enough on the order book"), false)
    } else if q.is_some_and(|q| q.max_in_units > pay.owner_balance) {
        (format!("Not enough {}", pay.ticker), false)
    } else if fee > snap.available() {
        (String::from("Needs a little XCR for the fee"), false)
    } else if snap.busy.is_some() {
        (String::from("Please wait…"), false)
    } else {
        (String::from("Review"), true)
    };
    ui.add_space(SPACE_S);
    if !widgets::primary(ui, pal, &label, can).clicked() {
        return None;
    }
    let (q, to) = (q?, to?);
    st.amount.clear();
    Some(review(
        snap,
        pay,
        out.as_ref().map(|(id, t)| (*id, t.as_str())),
        to.as_str(),
        &q,
    ))
}

/// The review sheet for a converting payment.
pub(super) fn review(
    snap: &Snapshot,
    pay: &MarketAsset,
    out: Option<(Hash32, &str)>,
    to: &str,
    q: &ConvertingQuote,
) -> Review {
    let out_ticker = out.map(|(_, t)| t);
    let headline = q.headline(out_ticker);
    let mut r = Review::new(
        format!("You're paying with {}", pay.ticker),
        format!("Pay {headline}"),
        Command::PayConverting {
            to: to.to_owned(),
            in_asset_id: pay.asset_id,
            in_ticker: pay.ticker.clone(),
            max_in_units: q.max_in_units,
            out_asset_id: out.map(|(id, _)| id),
            min_out: q.min_out,
        },
    )
    .hero(headline)
    .address("To", to);
    for (k, v) in q.review_lines(&pay.ticker, out_ticker) {
        r = r.line(k, v);
    }
    r.line(
        "Network fee",
        snap.show(Amount::from_bits(MIN_BASE_FEE_BITS)),
    )
    .line("Network", snap.network.label())
    .warn(CONVERTING_LIMITS_NOTE)
    .warn("Check the address carefully. Payments can't be undone.")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::Appearance;
    use crate::core::demo::demo_snapshot;

    #[test]
    fn review_signs_the_quoted_limits_and_shows_both_sides() {
        let snap = demo_snapshot(Appearance::Light);
        let sun = snap.market.assets[0].clone();
        // SUN bids from 0.048 XCR: exactly 5.00 XCR needs 105 SUN, plus 1% room = 107.
        let q = snap
            .market
            .quote_converting_payment(&sun.asset_id, None, 5_000_000, 100)
            .unwrap();
        assert_eq!((q.needed_in_units, q.max_in_units), (105, 107));
        let r = review(&snap, &sun, None, "@maya.xcr", &q);
        assert_eq!(r.hero.as_deref(), Some("5.00 XCR"));
        assert!(
            r.lines
                .contains(&("You pay (at most)".into(), "107 SUN".into()))
        );
        assert!(
            r.lines
                .contains(&("They receive".into(), "Exactly 5.00 XCR".into()))
        );
        match r.command {
            Some(Command::PayConverting {
                ref to,
                max_in_units,
                out_asset_id,
                min_out,
                ..
            }) => {
                assert_eq!(to, "@maya.xcr");
                assert_eq!(
                    (max_in_units, out_asset_id, min_out),
                    (107, None, 5_000_000)
                );
            }
            _ => panic!("expected a converting payment"),
        }
    }
}
