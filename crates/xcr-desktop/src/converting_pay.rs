//! **Converting payments in Credits Desktop.** Pay someone with one token while they receive
//! exact XCR, or another token, converted through the order book in the same step.
//!
//! Shown under the token send form (Wallet tab) as a "They receive" choice. The quote, the
//! rate and the worst case come from `xcr_sdk::quote_converting_payment`, the same maths
//! Credits Mobile uses, and are all on the review screen before anything is signed.

use eframe::egui::{self, RichText};
use xcr_sdk::{BookLevel, CONVERTING_LIMITS_NOTE, ConvertingQuote, parse_decimal_xcr};
use xcr_types::{Amount, Hash32, MIN_BASE_FEE_BITS};

use crate::backend::{UiSnapshot, UserCommand};
use crate::exchange::{ExchangeSnapshot, MarketAssetInfo, OrderbookRow};
use crate::review::{self, Review};
use crate::theme_qr::ThemePalette;

/// What the recipient gets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Payout {
    /// The token you're sending: a plain send, no conversion.
    #[default]
    Same,
    Xcr,
    Token(Hash32),
}

pub struct ConvertPayUiState {
    pub payout: Payout,
    /// What the recipient should get: XCR (`2.50`) or whole token units.
    pub out_amount: String,
    pub slippage_bps: u64,
}

impl Default for ConvertPayUiState {
    fn default() -> Self {
        Self {
            payout: Payout::Same,
            out_amount: String::new(),
            slippage_bps: 100,
        }
    }
}

pub(crate) fn levels(rows: &[OrderbookRow]) -> Vec<BookLevel> {
    rows.iter()
        .map(|o| BookLevel {
            price_bits_per_unit: o.price_bits_per_unit,
            remaining_units: o.remaining_units,
            escrowed_xcr_bits: o.escrowed_xcr.bits(),
        })
        .collect()
}

/// Quotes paying with `pay` so the recipient gets `out_amount` (XCR bits or token units).
pub fn quote(
    ex: &ExchangeSnapshot,
    pay: &Hash32,
    payout: Payout,
    out_amount: u64,
    slippage_bps: u64,
) -> Option<ConvertingQuote> {
    let bids = levels(ex.sorted_bids(pay));
    match payout {
        Payout::Same => None,
        Payout::Xcr => xcr_sdk::quote_converting_payment(&bids, None, out_amount, slippage_bps),
        Payout::Token(b) => {
            let asks = levels(ex.sorted_asks(&b));
            xcr_sdk::quote_converting_payment(&bids, Some(&asks), out_amount, slippage_bps)
        }
    }
}

/// The review for a converting payment: everything the payment will do, before signing.
pub fn review(
    pay: &MarketAssetInfo,
    out: Option<(Hash32, &str)>,
    to: &str,
    q: &ConvertingQuote,
) -> Review {
    let out_ticker = out.map(|(_, t)| t);
    let headline = q.headline(out_ticker);
    let mut r = Review::new(
        format!("You're paying with {}", pay.ticker),
        format!("Pay {headline}"),
        UserCommand::PayConverting {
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
        Amount::from_bits(MIN_BASE_FEE_BITS).format_display(),
    )
    .warn(CONVERTING_LIMITS_NOTE)
    .warn("Check the first and last characters and the middle. Payments can't be undone.")
}

/// Draws the "They receive" choice under a token send form. When a conversion is chosen it
/// also draws the amount, the quote and the review button, and returns `true` so the form
/// hides its own send button.
pub fn render_send_option(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pay: &MarketAssetInfo,
    to: &str,
    st: &mut ConvertPayUiState,
    pal: &ThemePalette,
) -> bool {
    let ex = &snap.exchange;
    let label_of = |p: Payout| match p {
        Payout::Same => format!("{} (no conversion)", pay.ticker),
        Payout::Xcr => String::from("XCR"),
        Payout::Token(id) => ex
            .assets
            .iter()
            .find(|a| a.asset_id == id)
            .map_or_else(|| String::from("Token"), |a| a.ticker.clone()),
    };
    if matches!(st.payout, Payout::Token(id) if id == pay.asset_id
        || !ex.assets.iter().any(|a| a.asset_id == id))
    {
        st.payout = Payout::Same;
    }
    ui.horizontal(|ui| {
        ui.label(RichText::new("They receive:").small().color(pal.muted));
        egui::ComboBox::from_id_salt("convert_pay_payout")
            .selected_text(label_of(st.payout))
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut st.payout, Payout::Same, label_of(Payout::Same));
                ui.selectable_value(&mut st.payout, Payout::Xcr, "XCR");
                for a in ex.assets.iter().filter(|a| a.asset_id != pay.asset_id) {
                    ui.selectable_value(&mut st.payout, Payout::Token(a.asset_id), &a.ticker);
                }
            });
    });
    if st.payout == Payout::Same {
        return false;
    }

    let out = match st.payout {
        Payout::Token(id) => ex
            .assets
            .iter()
            .find(|a| a.asset_id == id)
            .map(|a| (a.asset_id, a.ticker.as_str())),
        _ => None,
    };
    let out_ticker = out.map_or("XCR", |(_, t)| t);
    ui.label(
        RichText::new(format!(
            "Your {} is converted through the order book in the same step as the payment.",
            pay.ticker
        ))
        .small()
        .color(pal.muted),
    );
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(format!("They get ({out_ticker}):"))
                .small()
                .color(pal.muted),
        );
        ui.add(
            egui::TextEdit::singleline(&mut st.out_amount)
                .margin(egui::Margin::symmetric(8, 7))
                .hint_text(if out.is_some() { "10" } else { "2.50" })
                .desired_width(140.0),
        );
        ui.label(RichText::new("Price room:").small().color(pal.muted));
        for (bps, lbl) in [(50u64, "0.5%"), (100, "1%"), (300, "3%")] {
            if ui.selectable_label(st.slippage_bps == bps, lbl).clicked() {
                st.slippage_bps = bps;
            }
        }
    });

    let out_amount = if out.is_some() {
        st.out_amount.trim().parse::<u64>().ok()
    } else {
        parse_decimal_xcr(st.out_amount.trim()).map(Amount::bits)
    }
    .filter(|v| *v > 0);
    let q = out_amount.and_then(|v| quote(ex, &pay.asset_id, st.payout, v, st.slippage_bps));
    if let Some(q) = &q {
        pal.well_frame(10, 6).show(ui, |ui| {
            ui.set_width(ui.available_width());
            for (k, v) in q.review_lines(&pay.ticker, out.map(|(_, t)| t)) {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(k).small().color(pal.muted));
                    ui.label(RichText::new(v).small().strong());
                });
            }
        });
    }

    let recipient_ok = matches!(
        xcr_sdk::parse_recipient(to).map(|p| p.recipient),
        Ok(xcr_sdk::Recipient::Pocket(_) | xcr_sdk::Recipient::Handle(_))
    );
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (label, can) = if to.trim().is_empty() {
        (String::from("Enter a recipient"), false)
    } else if !recipient_ok {
        (String::from("Use an @handle or xcr1_ address"), false)
    } else if out_amount.is_none() {
        (format!("Enter what they get in {out_ticker}"), false)
    } else if q.is_none() {
        (String::from("Not enough on the order book"), false)
    } else if q.is_some_and(|q| q.max_in_units > pay.owner_balance) {
        (format!("Not enough {}", pay.ticker), false)
    } else if fee > snap.available_wallet_balance() {
        (String::from("Needs a little XCR for the fee"), false)
    } else {
        (String::from("Review payment"), true)
    };
    if crate::theme_qr::primary_button(ui, pal, &label, can).clicked()
        && let Some(q) = q
    {
        review::request(ui.ctx(), review(pay, out, to.trim(), &q));
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_types::Address;

    fn row(asset: u8, sell: bool, units: u64, price: u64) -> OrderbookRow {
        OrderbookRow {
            order_id: Hash32([price as u8 ^ units as u8 ^ asset; 32]),
            maker: Address::default(),
            asset_id: Hash32([asset; 32]),
            is_sell_asset: sell,
            remaining_units: units,
            price_bits_per_unit: price,
            escrowed_xcr: Amount::from_bits(units * price),
        }
    }

    fn asset(b: u8, ticker: &str, held: u64) -> MarketAssetInfo {
        MarketAssetInfo {
            asset_id: Hash32([b; 32]),
            asset_id_hex: Hash32([b; 32]).to_hex(),
            ticker: ticker.into(),
            total_supply: 1_000_000,
            decimals: 0,
            owner_balance: held,
        }
    }

    fn market() -> ExchangeSnapshot {
        let mut ex = ExchangeSnapshot {
            assets: vec![asset(1, "USDX", 100), asset(2, "USDY", 0)],
            orders: vec![row(1, false, 50, 500_000), row(2, true, 50, 250_000)],
            ..ExchangeSnapshot::default()
        };
        ex.rebuild_derived_caches();
        ex
    }

    #[test]
    fn quotes_from_the_cached_book_and_reviews_the_signed_limits() {
        let ex = market();
        let usdx = &ex.assets[0];
        // They get 5.00 XCR: 10 USDX at 0.50, plus 1% room = 11 USDX.
        let q = quote(&ex, &usdx.asset_id, Payout::Xcr, 5_000_000, 100).unwrap();
        assert_eq!((q.needed_in_units, q.max_in_units), (10, 11));
        // They get 8 USDY (2.00 XCR): 4 USDX.
        let q2 = quote(&ex, &usdx.asset_id, Payout::Token(Hash32([2; 32])), 8, 0).unwrap();
        assert_eq!(q2.max_in_units, 4);
        assert!(quote(&ex, &usdx.asset_id, Payout::Same, 8, 0).is_none());

        // The review shows the figures and sends exactly the quoted limits on confirm.
        use egui_kittest::Harness;
        use egui_kittest::kittest::Queryable;
        let (tx, rx) = std::sync::mpsc::channel();
        let pal = ThemePalette::light();
        let mut h = Harness::builder()
            .with_size(egui::vec2(800.0, 700.0))
            .build(move |ctx| {
                if crate::kit::fonts_ready(ctx) {
                    review::show(ctx, &pal, &tx);
                }
            });
        review::request(&h.ctx, review(usdx, None, "@maya", &q));
        h.run();
        assert!(h.query_by_label("Exactly 5.00 XCR").is_some());
        assert!(h.query_by_label("11 USDX").is_some());
        assert!(rx.try_recv().is_err(), "nothing is sent before confirming");
        h.get_by_label("Pay 5.00 XCR").click();
        h.run();
        match rx.try_recv() {
            Ok(UserCommand::PayConverting {
                to,
                max_in_units,
                out_asset_id,
                min_out,
                ..
            }) => {
                assert_eq!(to, "@maya");
                assert_eq!((max_in_units, out_asset_id, min_out), (11, None, 5_000_000));
            }
            _ => panic!("expected the converting payment"),
        }
    }
}
