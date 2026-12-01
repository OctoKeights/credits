//! Trade (`docs/DESIGN.md` §7): Swap (the best of the pool and the order book), Orders (limit
//! orders, the live book and your open orders), Other coins and Cash ([`super::p2p`]), plus
//! bundles of several steps that all happen or none do ([`super::bundle`]).

use egui::{Align2, Color32, CornerRadius, FontId, Pos2, Rect, RichText, Sense, Ui, Vec2};
use xcr_sdk::parse_decimal_xcr;
use xcr_types::{Amount, Hash32};
use xcr_ui::{Card, Icon, IconStyle, ListRow, StatusChip, Tone};

use super::Review;
use super::theme::{CAPTION, Palette, SPACE_S, SUBHEAD};
use super::widgets::{self, Leading};
use crate::core::{
    Command, Controller, MarketAsset, Snapshot, SwapVenue, format_units, format_xcr_bits, plain_xcr,
};

/// The four views at the top of Trade.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum View {
    #[default]
    Swap,
    Orders,
    Coins,
    Cash,
}

pub struct State {
    pub view: View,
    pub p2p: super::p2p::State,
    asset: Option<Hash32>,
    /// Bundles are open under Swap.
    bundling: bool,
    /// Buying the token with XCR (true) or selling it for XCR (false).
    buy: bool,
    amount: String,
    slippage_bps: u64,
    units: String,
    price: String,
    ioc: bool,
    bundle: super::bundle::State,
}

impl Default for State {
    fn default() -> Self {
        Self {
            view: View::Swap,
            p2p: Default::default(),
            asset: None,
            bundling: false,
            buy: true,
            amount: String::new(),
            slippage_bps: 100,
            units: String::new(),
            price: String::new(),
            ioc: false,
            bundle: Default::default(),
        }
    }
}

impl State {
    pub(super) fn open(&mut self, screen: super::TradeScreen) {
        use super::TradeScreen as S;
        self.view = match screen {
            S::Swap | S::Bundle => View::Swap,
            S::Orders => View::Orders,
            S::CoinOffers | S::MakeCoinOffer | S::MySwaps => View::Coins,
            S::BuyForCash | S::SellForCash | S::CashTrades => View::Cash,
        };
        self.bundling = screen == S::Bundle;
        self.p2p.open(screen);
    }
}

pub fn show(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    widgets::segmented(
        ui,
        pal,
        &mut st.view,
        &[
            (View::Swap, "Swap"),
            (View::Orders, "Orders"),
            (View::Coins, "Other coins"),
            (View::Cash, "Cash"),
        ],
    );
    match st.view {
        View::Swap | View::Orders => {}
        View::Coins => return super::p2p::coins(ui, pal, snap, ctrl, &mut st.p2p),
        View::Cash => return super::p2p::cash(ui, pal, snap, ctrl, &mut st.p2p),
    }
    if st.view == View::Swap && st.bundling {
        let theme = widgets::th(ui, pal);
        if xcr_ui::Button::tertiary("Back to swap")
            .icon(Icon::Back)
            .show(ui, &theme)
            .clicked()
        {
            st.bundling = false;
        }
        return super::bundle::show(ui, pal, snap, &mut st.bundle);
    }
    let assets = &snap.market.assets;
    if assets.is_empty() {
        let theme = widgets::th(ui, pal);
        let _ = Card::new().show(ui, &theme, |ui| {
            if snap.last_sync.is_none() {
                let _ = xcr_ui::skeleton_row(ui, &theme);
                let _ = xcr_ui::skeleton_row(ui, &theme);
            } else {
                widgets::empty_state(
                    ui,
                    pal,
                    Icon::Swap,
                    "Nothing to swap yet",
                    "No tokens are listed on this network yet.",
                );
            }
        });
        return None;
    }
    if st.asset.is_none_or(|id| snap.market.asset(&id).is_none()) {
        st.asset = Some(assets[0].asset_id);
    }
    let asset = snap.market.asset(&st.asset?)?.clone();
    match st.view {
        View::Swap => {
            let r = swap(ui, pal, snap, st, &asset);
            let theme = widgets::th(ui, pal);
            let _ = Card::new().show(ui, &theme, |ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                if widgets::list_row(
                    ui,
                    pal,
                    Leading::Icon(Icon::Bundle, Tone::Info),
                    "Bundle several steps",
                    "Pay people and swap in one go: all or nothing",
                    "›",
                    None,
                )
                .clicked()
                {
                    st.bundling = true;
                }
            });
            r
        }
        _ => {
            let r = limit(ui, pal, snap, st, &asset);
            let o = orders(ui, pal, snap);
            r.or(o)
        }
    }
}

/// A token selector chip: XCR is fixed, other tokens open a picker.
fn token_selector(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    st: &mut State,
    is_xcr: bool,
    ticker: &str,
) {
    if is_xcr {
        static_chip(ui, pal, "XCR");
        return;
    }
    let names: Vec<String> = snap
        .market
        .assets
        .iter()
        .map(|a| a.ticker.clone())
        .collect();
    if let Some(i) = widgets::chip_picker(ui, pal, "swap_token", ticker, &names) {
        st.asset = Some(snap.market.assets[i].asset_id);
        st.amount.clear();
    }
}

fn static_chip(ui: &mut Ui, pal: &Palette, ticker: &str) {
    widgets::chip(ui, pal, ticker, false);
}

fn swap(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    st: &mut State,
    asset: &MarketAsset,
) -> Option<Review> {
    let mut review = None;
    let hide = snap.hide_figures;
    let amount_in = if st.buy {
        parse_decimal_xcr(st.amount.trim()).map(Amount::bits)
    } else {
        st.amount.trim().parse::<u64>().ok()
    }
    .filter(|v| *v > 0);
    let quote = amount_in.map(|a| {
        snap.market
            .quote_best_price_swap(&asset.asset_id, st.buy, a, st.slippage_bps)
    });
    let buy = st.buy;
    let fmt_out = |v: u64| {
        if buy {
            format_units(v, &asset.ticker, false)
        } else {
            format_xcr_bits(v, false)
        }
    };
    let (pay_ticker, get_ticker) = if st.buy {
        ("XCR", asset.ticker.as_str())
    } else {
        (asset.ticker.as_str(), "XCR")
    };

    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        // You pay.
        let pay_rect = pal
            .well_frame(12, 12)
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                widgets::label(ui, pal, "You pay");
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut st.amount)
                            .hint_text(RichText::new("0").color(pal.text_muted))
                            .frame(false)
                            .desired_width(ui.available_width() - 120.0)
                            .font(FontId::proportional(28.0)),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        token_selector(ui, pal, snap, st, st.buy, &asset.ticker);
                    });
                });
                ui.horizontal(|ui| {
                    let bal = if st.buy {
                        snap.show(snap.available())
                    } else {
                        format_units(asset.owner_balance, &asset.ticker, hide)
                    };
                    ui.label(
                        RichText::new(format!("Balance {bal}"))
                            .size(CAPTION + 1.0)
                            .color(pal.text_muted),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if widgets::pill(ui, pal, "Max").clicked() {
                            st.amount = if st.buy {
                                let fee = xcr_types::MIN_BASE_FEE_BITS;
                                plain_xcr(snap.available().bits().saturating_sub(fee))
                            } else {
                                asset.owner_balance.to_string()
                            };
                        }
                    });
                });
            })
            .response
            .rect;

        // Flip.
        let flip_c = Pos2::new(pay_rect.center().x, pay_rect.bottom() + SPACE_S / 2.0);
        let flip = ui.interact(
            Rect::from_center_size(flip_c, Vec2::splat(48.0)),
            ui.id().with("flip"),
            Sense::click(),
        );
        if flip.clicked() {
            st.buy = !st.buy;
            st.amount.clear();
        }

        // You receive.
        pal.well().show(ui, |ui| {
            ui.set_width(ui.available_width());
            widgets::label(ui, pal, "You receive (estimated)");
            ui.horizontal(|ui| {
                let out = quote.filter(|q| q.best_out > 0).map_or_else(
                    || String::from("0"),
                    |q| {
                        if st.buy {
                            crate::core::group_thousands(q.best_out)
                        } else {
                            plain_xcr(q.best_out)
                        }
                    },
                );
                let col = if quote.is_some() {
                    pal.text
                } else {
                    pal.text_muted
                };
                ui.label(RichText::new(out).size(28.0).color(col));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    token_selector(ui, pal, snap, st, !st.buy, &asset.ticker);
                });
            });
            if let Some(mid) = snap.market.mid_price_bits(&asset.asset_id) {
                ui.label(
                    RichText::new(format!(
                        "1 {} ≈ {}",
                        asset.ticker,
                        format_xcr_bits(mid, false)
                    ))
                    .size(CAPTION + 1.0)
                    .color(pal.text_muted),
                );
            }
        });

        // Paint the flip button over the gap, after both panels.
        let p = ui.painter();
        p.circle_filled(flip_c, 20.0, pal.surface);
        p.circle_stroke(flip_c, 20.0, egui::Stroke::new(1.0_f32, pal.border));
        Icon::ArrowDown.paint(p, flip_c, 20.0, pal.primary, IconStyle::Regular);
        flip.widget_info(|| {
            egui::WidgetInfo::labeled(
                egui::WidgetType::Button,
                true,
                "Swap what you pay and receive",
            )
        });

        // Details.
        if let Some(q) = quote.filter(|q| q.venue != SwapVenue::NoLiquidity) {
            ui.add_space(SPACE_S / 2.0);
            ui.spacing_mut().item_spacing.y = 0.0;
            widgets::kv(
                ui,
                pal,
                "Route",
                RichText::new(venue(q.venue)).color(pal.text),
            );
            widgets::kv(
                ui,
                pal,
                "Minimum received",
                RichText::new(fmt_out(q.min_out_after_slippage)).color(pal.text),
            );
            if q.venue == SwapVenue::LiquidityPool {
                let (col, word) = impact_level(pal, q.price_impact_bps);
                widgets::kv(
                    ui,
                    pal,
                    "Price impact",
                    RichText::new(format!("{} {word}", pct(q.price_impact_bps))).color(col),
                );
            }
            ui.spacing_mut().item_spacing.y = SPACE_S;
        }
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Max slippage")
                    .size(SUBHEAD + 1.0)
                    .color(pal.text_muted),
            );
        });
        widgets::segmented(
            ui,
            pal,
            &mut st.slippage_bps,
            &[(50, "0.5%"), (100, "1%"), (300, "3%")],
        );

        let over = match (st.buy, amount_in) {
            (true, Some(bits)) => Amount::from_bits(bits) > snap.available(),
            (false, Some(units)) => units > asset.owner_balance,
            _ => false,
        };
        let (label, can) = if st.amount.trim().is_empty() {
            ("Enter an amount".to_owned(), false)
        } else if amount_in.is_none() {
            (
                if st.buy {
                    "Enter an XCR amount"
                } else {
                    "Enter whole units"
                }
                .to_owned(),
                false,
            )
        } else if over {
            (format!("Not enough {pay_ticker}"), false)
        } else if quote.is_none_or(|q| q.venue == SwapVenue::NoLiquidity) {
            ("Not enough liquidity".to_owned(), false)
        } else if snap.busy.is_some() {
            ("Please wait…".to_owned(), false)
        } else {
            ("Review swap".to_owned(), true)
        };
        ui.add_space(SPACE_S);
        if widgets::primary(ui, pal, &label, can).clicked()
            && let (Some(q), Some(a)) = (quote, amount_in)
        {
            let pay = if st.buy {
                format_xcr_bits(a, false)
            } else {
                format_units(a, &asset.ticker, false)
            };
            let mut r = Review::new(
                "You're swapping",
                "Confirm swap",
                Command::Swap {
                    asset_id: asset.asset_id,
                    ticker: asset.ticker.clone(),
                    buy_asset: st.buy,
                    amount_in: a,
                    min_out: q.min_out_after_slippage,
                },
            )
            .hero(format!("{pay} → {get_ticker}"))
            .summary(format!("You swap {pay} for about {}.", fmt_out(q.best_out)))
            .detail(format!(
                "You get at least {}, or the swap is cancelled.",
                fmt_out(q.min_out_after_slippage)
            ))
            .line("You pay", pay.clone())
            .line("You receive about", fmt_out(q.best_out))
            .line("Guaranteed at least", fmt_out(q.min_out_after_slippage))
            .line("Route", venue(q.venue));
            if q.price_impact_bps > 300 {
                r = r.warn(format!(
                    "This trade moves the price by {}. Smaller trades get a better rate.",
                    pct(q.price_impact_bps)
                ));
            }
            st.amount.clear();
            review = Some(r);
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
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.spacing_mut().item_spacing.y = SPACE_S;
        ui.horizontal(|ui| {
            widgets::card_title(ui, pal, &format!("XCR / {}", asset.ticker));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let names: Vec<String> = snap
                    .market
                    .assets
                    .iter()
                    .map(|a| a.ticker.clone())
                    .collect();
                if let Some(i) = widgets::chip_picker(ui, pal, "limit_token", &asset.ticker, &names)
                {
                    st.asset = Some(snap.market.assets[i].asset_id);
                }
            });
        });
        let buy_l = format!("Buy {}", asset.ticker);
        let sell_l = format!("Sell {}", asset.ticker);
        widgets::segmented(ui, pal, &mut st.buy, &[(true, &buy_l), (false, &sell_l)]);
        widgets::amount(ui, pal, "How many", &mut st.units, &asset.ticker, None);
        widgets::amount(
            ui,
            pal,
            &format!("Price per {}", asset.ticker),
            &mut st.price,
            "XCR",
            None,
        );
        if let Some(mid) = snap.market.mid_price_bits(&asset.asset_id)
            && widgets::pill(
                ui,
                pal,
                &format!("Use the market price, {}", format_xcr_bits(mid, false)),
            )
            .clicked()
        {
            st.price = plain_xcr(mid);
        }
        widgets::switch_row(
            ui,
            pal,
            "Fill now or cancel",
            "Don't leave it waiting on the book",
            &mut st.ioc,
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
                RichText::new(format_xcr_bits(t, false))
                    .strong()
                    .color(pal.text),
            );
        }
        let over = match (st.buy, total, units) {
            (true, Some(t), _) => Amount::from_bits(t) > snap.available(),
            (false, _, Some(u)) => u > asset.owner_balance,
            _ => false,
        };
        let (label, can) = if units.is_none() {
            ("Enter how many".to_owned(), false)
        } else if price.is_none() {
            ("Enter a price".to_owned(), false)
        } else if over {
            (
                if st.buy {
                    "Not enough XCR".to_owned()
                } else {
                    format!("Not enough {}", asset.ticker)
                },
                false,
            )
        } else if snap.busy.is_some() {
            ("Please wait…".to_owned(), false)
        } else {
            ("Review order".to_owned(), true)
        };
        ui.add_space(SPACE_S);
        if widgets::primary(ui, pal, &label, can).clicked()
            && let (Some(u), Some(p)) = (units, price)
        {
            st.units.clear();
            review = Some(
                Review::new(
                    "You're placing an order",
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
                .hero(format!(
                    "{} {}",
                    if st.buy { "Buy" } else { "Sell" },
                    format_units(u, &asset.ticker, false)
                ))
                .line("Price", format!("{} each", format_xcr_bits(p, false)))
                .line(
                    if st.buy { "Total cost" } else { "You receive" },
                    format_xcr_bits(u.saturating_mul(p), false),
                )
                .line(
                    "Order type",
                    if st.ioc {
                        "Fill now or cancel"
                    } else {
                        "Waits on the book until filled or cancelled"
                    },
                )
                .warn(if st.buy {
                    "The XCR for this order is held until it fills or you cancel it."
                } else {
                    "These tokens are held until the order fills or you cancel it."
                }),
            );
        }
    });

    widgets::group_header(ui, pal, "Open offers");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.spacing_mut().item_spacing.y = 2.0;
        let asks = snap.market.asks(&asset.asset_id);
        let bids = snap.market.bids(&asset.asset_id);
        if asks.is_empty() && bids.is_empty() {
            widgets::empty_state(
                ui,
                pal,
                xcr_ui::Icon::Report,
                "No orders yet",
                "Place the first one above.",
            );
            return;
        }
        let max_units = asks
            .iter()
            .chain(bids)
            .take(10)
            .map(|o| o.remaining_units)
            .max()
            .unwrap_or(1)
            .max(1);
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Price (XCR)")
                    .size(CAPTION)
                    .color(pal.text_muted),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(
                    RichText::new(format!("Amount ({})", asset.ticker))
                        .size(CAPTION)
                        .color(pal.text_muted),
                );
            });
        });
        for o in asks.iter().take(5).rev() {
            book_row(
                ui,
                pal,
                pal.danger,
                o.price_bits_per_unit,
                o.remaining_units,
                max_units,
                &mut st.price,
            );
        }
        if let Some(mid) = snap.market.mid_price_bits(&asset.asset_id) {
            ui.vertical_centered(|ui| {
                ui.label(
                    RichText::new(format!("{} mid", format_xcr_bits(mid, false)))
                        .size(SUBHEAD)
                        .strong()
                        .color(pal.text),
                );
            });
        }
        for o in bids.iter().take(5) {
            book_row(
                ui,
                pal,
                pal.success,
                o.price_bits_per_unit,
                o.remaining_units,
                max_units,
                &mut st.price,
            );
        }
        widgets::note(ui, pal, "Tap a row to use its price.");
    });
    review
}

/// An order book level with a depth bar behind it.
fn book_row(
    ui: &mut Ui,
    pal: &Palette,
    col: Color32,
    price: u64,
    units: u64,
    max_units: u64,
    price_field: &mut String,
) {
    let (rect, resp) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), 34.0), Sense::click());
    let frac = units as f32 / max_units as f32;
    let bar = Rect::from_min_max(
        Pos2::new(rect.right() - rect.width() * frac, rect.top() + 2.0),
        Pos2::new(rect.right(), rect.bottom() - 2.0),
    );
    let p = ui.painter();
    p.rect_filled(bar, CornerRadius::same(4), col.gamma_multiply(0.14));
    p.text(
        Pos2::new(rect.left() + 4.0, rect.center().y),
        Align2::LEFT_CENTER,
        plain_xcr(price),
        FontId::monospace(SUBHEAD),
        col,
    );
    p.text(
        Pos2::new(rect.right() - 4.0, rect.center().y),
        Align2::RIGHT_CENTER,
        crate::core::group_thousands(units),
        FontId::monospace(SUBHEAD),
        pal.text,
    );
    if resp.clicked() {
        *price_field = plain_xcr(price);
    }
}

/// Your open orders, each with Cancel (through the review sheet: cancelling signs).
fn orders(ui: &mut Ui, pal: &Palette, snap: &Snapshot) -> Option<Review> {
    let theme = widgets::th(ui, pal);
    let mut review = None;
    let _ = Card::new()
        .title("Your open orders")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            let mine: Vec<_> = snap.my_orders().collect();
            if mine.is_empty() {
                widgets::empty_state(
                    ui,
                    pal,
                    Icon::Report,
                    "No open orders",
                    "Limit orders you place wait here until they fill.",
                );
            }
            for o in mine {
                let ticker = snap
                    .market
                    .asset(&o.asset_id)
                    .map_or("?", |a| a.ticker.as_str());
                let (side, icon) = if o.is_sell_asset {
                    ("Sell", Icon::Send)
                } else {
                    ("Buy", Icon::Receive)
                };
                let what = format!("{side} {}", format_units(o.remaining_units, ticker, false));
                let at = format!("at {} each", format_xcr_bits(o.price_bits_per_unit, false));
                let r = ListRow::new(&what)
                    .avatar(xcr_ui::Avatar::Icon(icon, Tone::Info))
                    .subtitle(&at)
                    .chip(StatusChip::new(Tone::Warning, Icon::Pending, "Open"))
                    .static_row()
                    .show(ui, &theme);
                let _ = r;
                let cancel = xcr_ui::Button::destructive("Cancel order")
                    .compact()
                    .blocked(snap.busy.is_some().then_some("Please wait…"))
                    .show(ui, &theme);
                if cancel.clicked() {
                    review = Some(
                        Review::new(
                            "You're cancelling an order",
                            "Cancel order",
                            Command::CancelOrder {
                                order_id: o.order_id,
                            },
                        )
                        .summary(format!(
                            "Your order to {} comes off the book.",
                            what.to_lowercase()
                        ))
                        .detail("Whatever it was holding comes back to your balance."),
                    );
                }
                ui.add_space(SPACE_S);
            }
        });
    review
}

fn venue(v: SwapVenue) -> &'static str {
    match v {
        SwapVenue::LiquidityPool => "Liquidity pool",
        SwapVenue::LimitOrderbook => "Open offers",
        SwapVenue::NoLiquidity => "None",
    }
}

fn impact_level(pal: &Palette, bps: u64) -> (Color32, &'static str) {
    match bps {
        0..=100 => (pal.success, "low"),
        101..=300 => (pal.warning, "medium"),
        _ => (pal.danger, "high"),
    }
}

fn pct(bps: u64) -> String {
    format!("{}.{:02}%", bps / 100, bps % 100)
}
