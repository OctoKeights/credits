//! Trade: instant smart swaps, limit orders and your open orders on the native DEX.

use egui::{RichText, Ui};
use xcr_sdk::parse_decimal_xcr;
use xcr_types::{Amount, Hash32};

use super::theme::Palette;
use super::{Review, widgets};
use crate::core::{
    Command, Controller, MarketAsset, Snapshot, SwapVenue, format_units, format_xcr_bits,
};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Mode {
    #[default]
    Swap,
    Limit,
    Orders,
}

pub struct State {
    asset: Option<Hash32>,
    mode: Mode,
    buy: bool,
    amount: String,
    slippage_bps: u64,
    units: String,
    price: String,
    ioc: bool,
}

impl Default for State {
    fn default() -> Self {
        Self {
            asset: None,
            mode: Mode::Swap,
            buy: true,
            amount: String::new(),
            slippage_bps: 100,
            units: String::new(),
            price: String::new(),
            ioc: false,
        }
    }
}

pub fn show(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    let assets = &snap.market.assets;
    if assets.is_empty() {
        pal.card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            widgets::section_title(ui, pal, "Trade");
            widgets::note(
                ui,
                pal,
                if snap.online {
                    "No tokens are listed on this network yet."
                } else {
                    "Loading markets…"
                },
            );
        });
        return None;
    }
    if st.asset.is_none_or(|id| snap.market.asset(&id).is_none()) {
        st.asset = Some(assets[0].asset_id);
    }
    let asset = snap.market.asset(&st.asset?)?.clone();
    let hide = snap.hide_figures;

    pal.card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            egui::ComboBox::from_id_salt("trade_asset")
                .selected_text(
                    RichText::new(format!("XCR / {}", asset.ticker))
                        .size(18.0)
                        .strong(),
                )
                .show_ui(ui, |ui| {
                    for a in assets {
                        ui.selectable_value(
                            &mut st.asset,
                            Some(a.asset_id),
                            format!("XCR / {}", a.ticker),
                        );
                    }
                });
        });
        let price = snap.market.mid_price_bits(&asset.asset_id).map_or_else(
            || String::from("No price yet"),
            |p| format!("{} per {}", format_xcr_bits(p, false), asset.ticker),
        );
        ui.label(RichText::new(price).size(15.0).color(pal.hero));
        widgets::note(
            ui,
            pal,
            &format!(
                "You hold {} and {}",
                format_units(asset.owner_balance, &asset.ticker, hide),
                snap.show(snap.available())
            ),
        );
        ui.add_space(4.0);
        widgets::segmented(
            ui,
            pal,
            &mut st.mode,
            &[
                (Mode::Swap, "Swap"),
                (Mode::Limit, "Limit"),
                (Mode::Orders, "My orders"),
            ],
        );
    });
    ui.add_space(4.0);

    match st.mode {
        Mode::Swap => swap(ui, pal, snap, st, &asset),
        Mode::Limit => limit(ui, pal, snap, st, &asset),
        Mode::Orders => {
            orders(ui, pal, snap, ctrl);
            None
        }
    }
}

fn side_toggle(ui: &mut Ui, pal: &Palette, buy: &mut bool, ticker: &str) {
    let buy_l = format!("Buy {ticker}");
    let sell_l = format!("Sell {ticker}");
    widgets::segmented(ui, pal, buy, &[(true, &buy_l), (false, &sell_l)]);
}

fn swap(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    st: &mut State,
    asset: &MarketAsset,
) -> Option<Review> {
    let mut review = None;
    pal.card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        side_toggle(ui, pal, &mut st.buy, &asset.ticker);
        let (label, unit) = if st.buy {
            ("You pay", "XCR")
        } else {
            ("You sell", asset.ticker.as_str())
        };
        widgets::amount(ui, pal, label, &mut st.amount, unit);

        let amount_in = if st.buy {
            parse_decimal_xcr(st.amount.trim()).map(Amount::bits)
        } else {
            st.amount.trim().parse::<u64>().ok()
        }
        .filter(|v| *v > 0);
        if !st.amount.trim().is_empty() && amount_in.is_none() {
            widgets::error(ui, pal, if st.buy { "Enter an XCR amount." } else { "Enter whole units." });
        }

        ui.horizontal(|ui| {
            ui.label(RichText::new("Max slippage").size(14.0).color(pal.muted));
        });
        widgets::segmented(
            ui,
            pal,
            &mut st.slippage_bps,
            &[(50, "0.5%"), (100, "1%"), (300, "3%")],
        );

        let quote = amount_in.map(|a| snap.market.quote_smart_swap(&asset.asset_id, st.buy, a, st.slippage_bps));
        let fmt_out = |v: u64| {
            if st.buy {
                format_units(v, &asset.ticker, false)
            } else {
                format_xcr_bits(v, false)
            }
        };
        if let Some(q) = quote {
            pal.well_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                if q.venue == SwapVenue::NoLiquidity {
                    widgets::error(ui, pal, "Not enough liquidity for this trade.");
                } else {
                    widgets::kv(ui, pal, "You receive about", RichText::new(fmt_out(q.best_out)).strong());
                    widgets::kv(ui, pal, "At least", fmt_out(q.min_out_after_slippage));
                    widgets::kv(ui, pal, "Route", venue(q.venue));
                    if q.venue == SwapVenue::AmmPool {
                        let col = if q.price_impact_bps > 300 { pal.red } else { pal.text };
                        widgets::kv(
                            ui,
                            pal,
                            "Price impact",
                            RichText::new(pct(q.price_impact_bps)).color(col),
                        );
                    }
                }
            });
        }

        let over = match (st.buy, amount_in) {
            (true, Some(bits)) => Amount::from_bits(bits) > snap.available(),
            (false, Some(units)) => units > asset.owner_balance,
            _ => false,
        };
        if over {
            widgets::error(ui, pal, "That's more than you have.");
        }
        let ok = quote.is_some_and(|q| q.venue != SwapVenue::NoLiquidity);
        let can = ok && !over && snap.busy.is_none();
        let btn = if st.buy { "Review buy" } else { "Review sell" };
        ui.add_space(4.0);
        if widgets::primary(ui, pal, btn, can).clicked()
            && let (Some(q), Some(a)) = (quote, amount_in)
        {
            let pay = if st.buy { format_xcr_bits(a, false) } else { format_units(a, &asset.ticker, false) };
            let mut r = Review::new(
                if st.buy { format!("Buy {}", asset.ticker) } else { format!("Sell {}", asset.ticker) },
                "Confirm swap",
                Command::Swap {
                    asset_id: asset.asset_id,
                    ticker: asset.ticker.clone(),
                    buy_asset: st.buy,
                    amount_in: a,
                    min_out: q.min_out_after_slippage,
                },
            )
            .line("You pay", pay)
            .line("You receive about", fmt_out(q.best_out))
            .line("Guaranteed minimum", fmt_out(q.min_out_after_slippage))
            .line("Route", venue(q.venue));
            if q.price_impact_bps > 300 {
                r = r.warn(format!(
                    "This trade moves the price by {}. A smaller trade gets a better rate.",
                    pct(q.price_impact_bps)
                ));
            }
            st.amount.clear();
            review = Some(r.warn("If the price moves past your slippage limit, the swap is cancelled and nothing is spent."));
        }
    });
    review
}

fn limit(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    st: &mut State,
    asset: &MarketAsset,
) -> Option<Review> {
    let mut review = None;
    pal.card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        side_toggle(ui, pal, &mut st.buy, &asset.ticker);
        widgets::amount(ui, pal, "Units", &mut st.units, &asset.ticker);
        widgets::amount(
            ui,
            pal,
            &format!("Price per {}", asset.ticker),
            &mut st.price,
            "XCR",
        );
        if let Some(mid) = snap.market.mid_price_bits(&asset.asset_id)
            && ui
                .small_button(format!(
                    "Use market price ({})",
                    format_xcr_bits(mid, false)
                ))
                .clicked()
        {
            st.price = format_xcr_bits(mid, false)
                .trim_end_matches(" XCR")
                .to_owned();
        }
        ui.checkbox(
            &mut st.ioc,
            "Fill now or cancel (don't leave it on the book)",
        );

        let units = st.units.trim().parse::<u64>().ok().filter(|u| *u > 0);
        let price = parse_decimal_xcr(st.price.trim())
            .map(Amount::bits)
            .filter(|p| *p > 0);
        let total = units.zip(price).map(|(u, p)| u.saturating_mul(p));
        if let Some(t) = total {
            widgets::kv(
                ui,
                pal,
                if st.buy { "Total cost" } else { "You receive" },
                RichText::new(format_xcr_bits(t, false)).strong(),
            );
        }
        let over = match (st.buy, total, units) {
            (true, Some(t), _) => Amount::from_bits(t) > snap.available(),
            (false, _, Some(u)) => u > asset.owner_balance,
            _ => false,
        };
        if over {
            widgets::error(ui, pal, "That's more than you have.");
        }
        let can = total.is_some() && !over && snap.busy.is_none();
        ui.add_space(4.0);
        if widgets::primary(ui, pal, "Review order", can).clicked()
            && let (Some(u), Some(p)) = (units, price)
        {
            st.units.clear();
            review = Some(
                Review::new(
                    format!(
                        "{} {u} {}",
                        if st.buy { "Buy" } else { "Sell" },
                        asset.ticker
                    ),
                    "Place order",
                    Command::PlaceOrder {
                        asset_id: asset.asset_id,
                        ticker: asset.ticker.clone(),
                        sell_asset: !st.buy,
                        units: u,
                        price_bits: p,
                        immediate_or_cancel: st.ioc,
                    },
                )
                .line(
                    "Limit price",
                    format!("{} per {}", format_xcr_bits(p, false), asset.ticker),
                )
                .line(
                    if st.buy { "Total cost" } else { "You receive" },
                    format_xcr_bits(u.saturating_mul(p), false),
                )
                .line(
                    "Type",
                    if st.ioc {
                        "Fill now or cancel"
                    } else {
                        "Stays on the book until filled or cancelled"
                    },
                )
                .warn(if st.buy {
                    "The XCR for this order is held in escrow until it fills or you cancel."
                } else {
                    "These tokens are held in escrow until the order fills or you cancel."
                }),
            );
        }
    });

    ui.add_space(4.0);
    pal.card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::section_title(ui, pal, "Order book");
        let asks = snap.market.asks(&asset.asset_id);
        let bids = snap.market.bids(&asset.asset_id);
        if asks.is_empty() && bids.is_empty() {
            widgets::note(ui, pal, "No open orders yet. Yours could be the first.");
        }
        for o in asks.iter().take(5).rev() {
            book_row(
                ui,
                pal.red,
                o.price_bits_per_unit,
                o.remaining_units,
                &mut st.price,
            );
        }
        if !asks.is_empty() || !bids.is_empty() {
            ui.separator();
        }
        for o in bids.iter().take(5) {
            book_row(
                ui,
                pal.green,
                o.price_bits_per_unit,
                o.remaining_units,
                &mut st.price,
            );
        }
        widgets::note(ui, pal, "Tap a price to use it.");
    });
    review
}

fn book_row(ui: &mut Ui, col: egui::Color32, price: u64, units: u64, price_field: &mut String) {
    let r = ui
        .horizontal(|ui| {
            ui.set_min_height(32.0);
            ui.label(
                RichText::new(format_xcr_bits(price, false))
                    .color(col)
                    .monospace(),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(RichText::new(units.to_string()).monospace());
            });
        })
        .response
        .interact(egui::Sense::click());
    if r.clicked() {
        *price_field = format_xcr_bits(price, false)
            .trim_end_matches(" XCR")
            .to_owned();
    }
}

fn orders(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller) {
    pal.card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::section_title(ui, pal, "My open orders");
        let mut any = false;
        for o in snap.my_orders() {
            any = true;
            let ticker = snap
                .market
                .asset(&o.asset_id)
                .map_or("?", |a| a.ticker.as_str());
            let side = if o.is_sell_asset { "Sell" } else { "Buy" };
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new(format!("{side} {} {ticker}", o.remaining_units)).strong(),
                    );
                    ui.label(
                        RichText::new(format!(
                            "at {}",
                            format_xcr_bits(o.price_bits_per_unit, false)
                        ))
                        .size(13.0)
                        .color(pal.muted),
                    );
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let b = egui::Button::new("Cancel").min_size(egui::vec2(90.0, 40.0));
                    if ui.add_enabled(snap.busy.is_none(), b).clicked() {
                        ctrl.send(Command::CancelOrder {
                            order_id: o.order_id,
                        });
                    }
                });
            });
            ui.separator();
        }
        if !any {
            widgets::note(ui, pal, "You have no open orders.");
        }
    });
}

fn venue(v: SwapVenue) -> &'static str {
    match v {
        SwapVenue::AmmPool => "Liquidity pool",
        SwapVenue::LimitOrderbook => "Order book",
        SwapVenue::NoLiquidity => "None",
    }
}

fn pct(bps: u64) -> String {
    format!("{}.{:02}%", bps / 100, bps % 100)
}
