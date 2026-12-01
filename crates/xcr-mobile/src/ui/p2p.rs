//! Trading with people instead of pools: swaps with other chains (Bitcoin, Ethereum, …) and
//! cash trades over bank rails. The logic is shared with the desktop in `xcr_cli::swaps`.
//!
//! Each flow is a short list of plain steps, and every step that moves money goes through
//! the review sheet first.

use std::time::{SystemTime, UNIX_EPOCH};

use egui::{RichText, Ui};
use xcr_cli::swaps::{
    EXTERNAL_RAILS, FIAT_OFFER_PREFIX, FIAT_RAILS, FiatStep, HtlcView, LocalFiatEscrow,
    encode_fiat_escrow_ticket, fiat_lock_total, seller_bond,
};
use xcr_sdk::{AtomicSwapOffer, hex_encode, parse_decimal_xcr};
use xcr_types::{Amount, Hash32};

use super::Review;
use super::theme::{CAPTION, Palette, SPACE_S, SUBHEAD};
use super::widgets::{self, Leading, Tone};
use crate::core::{Command, Controller, Snapshot};

/// A field the platform clipboard can paste into.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasteField {
    BuyerKey,
    Ticket,
    ReleaseCode,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum CoinsView {
    #[default]
    Offers,
    Make,
    Mine,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum CashView {
    #[default]
    Buy,
    Sell,
    Trades,
}

pub struct State {
    coins: CoinsView,
    cash: CashView,
    // Make a cross-chain offer.
    rail: usize,
    give: String,
    get_xcr: String,
    timelock_mins: u64,
    // Sell for cash.
    fiat_rail: usize,
    sell_xcr: String,
    sell_price: String,
    buyer_key: String,
    lock_xcr: String,
    bond_pct: u64,
    reference: String,
    // Trades.
    ticket: String,
    release_code: String,
    /// The buyer key was just copied, so the Buy list explains what to do with it.
    key_copied: bool,
    pub(super) paste: Option<PasteField>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            coins: CoinsView::Offers,
            cash: CashView::Buy,
            rail: 0,
            give: String::new(),
            get_xcr: String::new(),
            timelock_mins: 120,
            fiat_rail: 0,
            sell_xcr: String::new(),
            sell_price: String::new(),
            buyer_key: String::new(),
            lock_xcr: String::new(),
            bond_pct: 15,
            reference: String::new(),
            ticket: String::new(),
            release_code: String::new(),
            key_copied: false,
            paste: None,
        }
    }
}

impl State {
    pub(super) fn open(&mut self, screen: super::TradeScreen) {
        use super::TradeScreen as S;
        match screen {
            S::CoinOffers => self.coins = CoinsView::Offers,
            S::MakeCoinOffer => self.coins = CoinsView::Make,
            S::MySwaps => self.coins = CoinsView::Mine,
            S::BuyForCash => self.cash = CashView::Buy,
            S::SellForCash => self.cash = CashView::Sell,
            S::CashTrades => self.cash = CashView::Trades,
            S::Swap | S::Orders | S::Bundle => {}
        }
    }

    pub(super) fn deliver_paste(&mut self, field: PasteField, text: &str) {
        let text = text.trim().to_owned();
        match field {
            PasteField::BuyerKey => self.buyer_key = text,
            PasteField::Ticket => self.ticket = text,
            PasteField::ReleaseCode => self.release_code = text,
        }
    }
}

/// "45 min", "3 h 20 min", "2 days".
fn time_left(secs: u64) -> String {
    let mins = secs / 60;
    match mins {
        0 => String::from("under a minute"),
        1..=59 => format!("{mins} min"),
        60..=2_879 => match mins % 60 {
            0 => format!("{} h", mins / 60),
            m => format!("{} h {m} min", mins / 60),
        },
        _ => format!("{} days", mins / 1_440),
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn short_hex(h: &Hash32) -> String {
    let s = h.to_hex();
    format!("{}…{}", &s[..6], &s[s.len() - 4..])
}

fn rail_name(code: &str) -> &str {
    EXTERNAL_RAILS
        .iter()
        .find(|(c, _)| *c == code)
        .map_or(code, |(_, n)| n)
}

fn fiat_rail_name(code: &str) -> &str {
    let code = code.strip_prefix(FIAT_OFFER_PREFIX).unwrap_or(code);
    FIAT_RAILS
        .iter()
        .find(|(c, _)| *c == code)
        .map_or(code, |(_, n)| n)
}

/// What the main button says, and whether it can be tapped.
fn gate(snap: &Snapshot, checks: &[(bool, &str)], ready: &str) -> (String, bool) {
    if let Some((_, why)) = checks.iter().find(|(bad, _)| *bad) {
        return ((*why).to_owned(), false);
    }
    if snap.busy.is_some() {
        return ("Please wait…".to_owned(), false);
    }
    (ready.to_owned(), true)
}

fn xcr_field(text: &str) -> Option<Amount> {
    parse_decimal_xcr(text.trim()).filter(|a| !a.is_zero())
}

// ---------------------------------------------------------------------------------------------
// Other chains
// ---------------------------------------------------------------------------------------------

pub fn coins(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    widgets::segmented(
        ui,
        pal,
        &mut st.coins,
        &[
            (CoinsView::Offers, "Offers"),
            (CoinsView::Make, "Make offer"),
            (CoinsView::Mine, "My swaps"),
        ],
    );
    match st.coins {
        CoinsView::Offers => coin_offers(ui, pal, snap),
        CoinsView::Make => make_coin_offer(ui, pal, snap, st),
        CoinsView::Mine => {
            my_swaps(ui, pal, snap, ctrl);
            None
        }
    }
}

fn coin_offers(ui: &mut Ui, pal: &Palette, snap: &Snapshot) -> Option<Review> {
    let mut review = None;
    widgets::callout(
        ui,
        pal,
        Tone::Info,
        "Swap XCR with people on other chains. No bridge holds your coins: both sides lock \
         funds to the same secret, and revealing it to claim one side unlocks the other.",
    );
    ui.add_space(SPACE_S);
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.spacing_mut().item_spacing.y = 0.0;
        let offers: Vec<&AtomicSwapOffer> = snap
            .swaps
            .offers
            .iter()
            .filter(|o| o.maker_address != snap.address)
            .collect();
        if offers.is_empty() {
            widgets::empty_state(
                ui,
                pal,
                xcr_ui::Icon::Link,
                "No offers right now",
                "Make one, or check back later.",
            );
        }
        for (i, off) in offers.iter().enumerate() {
            if i > 0 {
                widgets::row_divider(ui, pal, 52.0);
            }
            let counter = if snap.hide_figures {
                "••••"
            } else {
                off.counter_amount.as_str()
            };
            let resp = widgets::list_row(
                ui,
                pal,
                Leading::Token(&off.counter_asset),
                &format!("Get {counter} {}", off.counter_asset),
                &format!(
                    "for {} · {}",
                    snap.show(off.xcr_amount),
                    rail_name(&off.counter_asset)
                ),
                "Take",
                None,
            );
            if resp.clicked() {
                let lock_secs = off.timelock_secs.max(1_800);
                review = Some(
                    Review::new(
                        "You're taking a swap",
                        format!("Lock {}", snap.show(off.xcr_amount)),
                        Command::LockHtlc {
                            recipient: Hash32(off.maker_address.0).to_hex(),
                            xcr: off.xcr_amount,
                            hashlock: off.hashlock,
                            timelock_secs: lock_secs,
                        },
                    )
                    .hero(format!(
                        "{} → {counter} {}",
                        snap.show(off.xcr_amount),
                        off.counter_asset
                    ))
                    .address("Your XCR goes to", Hash32(off.maker_address.0).to_hex())
                    .line("Secret hash", short_hex(&off.hashlock))
                    .line(
                        "If they don't finish",
                        format!("Refund after {} min", lock_secs / 60),
                    )
                    .warn(format!(
                        "First check the maker has locked {counter} {} to this secret hash on \
                         that chain. Once they claim your XCR, the secret appears in My swaps \
                         and you use it to claim theirs.",
                        off.counter_asset
                    )),
                );
            }
        }
    });
    review
}

fn make_coin_offer(ui: &mut Ui, pal: &Palette, snap: &Snapshot, st: &mut State) -> Option<Review> {
    let mut review = None;
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        let (code, name) = EXTERNAL_RAILS[st.rail.min(EXTERNAL_RAILS.len() - 1)];
        widgets::label(ui, pal, "Coin you give");
        let names: Vec<String> = EXTERNAL_RAILS
            .iter()
            .map(|(_, n)| (*n).to_owned())
            .collect();
        if let Some(i) = widgets::chip_picker(ui, pal, "swap_rail", name, &names) {
            st.rail = i;
        }
        ui.add_space(SPACE_S);
        widgets::amount(ui, pal, "Amount you give", &mut st.give, code, None);
        widgets::amount(ui, pal, "XCR you get", &mut st.get_xcr, "XCR", None);
        widgets::label(ui, pal, "Refund if not finished in");
        widgets::segmented(
            ui,
            pal,
            &mut st.timelock_mins,
            &[(60, "1 hour"), (120, "2 hours"), (360, "6 hours")],
        );
        let give_ok = st.give.trim().parse::<f64>().is_ok_and(|v| v > 0.0);
        let xcr = xcr_field(&st.get_xcr);
        let (label, can) = gate(
            snap,
            &[
                (!give_ok, "Enter what you give"),
                (xcr.is_none(), "Enter the XCR you want"),
            ],
            "Review offer",
        );
        ui.add_space(SPACE_S);
        if widgets::primary(ui, pal, &label, can).clicked()
            && let Some(xcr) = xcr
        {
            let give = st.give.trim().to_owned();
            review = Some(
                Review::new(
                    "You're offering a swap",
                    "Post offer",
                    Command::PostSwapOffer {
                        counter_asset: code.to_owned(),
                        counter_amount: give.clone(),
                        xcr,
                        timelock_secs: st.timelock_mins * 60,
                    },
                )
                .hero(format!("{give} {code} → {}", snap.show(xcr)))
                .line("You give", format!("{give} {code} ({name})"))
                .line("You get", snap.show(xcr))
                .line("Offer stays up", "24 hours")
                .warn(
                    "Posting is free and locks nothing. When someone takes it, lock your coins \
                     to the secret hash shown in My swaps; the app claims their XCR for you.",
                ),
            );
            st.give.clear();
            st.get_xcr.clear();
        }
    });
    review
}

fn my_swaps(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller) {
    let me = snap.address;
    let now = now_unix();
    let mine: Vec<&AtomicSwapOffer> = snap
        .swaps
        .offers
        .iter()
        .filter(|o| o.maker_address == me)
        .collect();
    let htlcs: Vec<&HtlcView> = snap
        .swaps
        .htlcs
        .iter()
        .filter(|h| h.sender == me || h.recipient == me)
        .collect();

    widgets::group_header(ui, pal, "Your offers");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        if mine.is_empty() {
            widgets::note(
                ui,
                pal,
                "Offers you post show here with the secret hash to lock to.",
            );
        }
        for (i, off) in mine.into_iter().enumerate() {
            if i > 0 {
                ui.add_space(SPACE_S);
            }
            let counter = if snap.hide_figures {
                "••••"
            } else {
                off.counter_amount.as_str()
            };
            ui.label(
                RichText::new(format!(
                    "Give {counter} {} for {}",
                    off.counter_asset,
                    snap.show(off.xcr_amount)
                ))
                .size(SUBHEAD + 1.0)
                .strong()
                .color(pal.text),
            );
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("Secret hash {}", short_hex(&off.hashlock)))
                        .size(CAPTION + 1.0)
                        .color(pal.text_muted),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if widgets::pill(ui, pal, "Copy hash").clicked() {
                        ui.ctx().copy_text(off.hashlock.to_hex());
                    }
                });
            });
        }
    });

    widgets::group_header(ui, pal, "Locked swaps");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        if htlcs.is_empty() {
            widgets::note(
                ui,
                pal,
                "XCR locked in a swap, by you or to you, shows here.",
            );
        }
        for (i, h) in htlcs.into_iter().enumerate() {
            if i > 0 {
                ui.add_space(SPACE_S);
            }
            let incoming = h.recipient == me;
            let status = match h.status {
                HtlcView::OPEN if now < h.expiry_unix => {
                    format!("Locked · {} left", time_left(h.expiry_unix - now))
                }
                HtlcView::OPEN => String::from("Expired"),
                HtlcView::CLAIMED => String::from("Completed"),
                _ => String::from("Refunded"),
            };
            ui.label(
                RichText::new(format!(
                    "{} {}",
                    if incoming { "Incoming" } else { "Outgoing" },
                    snap.show(h.amount)
                ))
                .size(SUBHEAD + 1.0)
                .strong()
                .color(pal.text),
            );
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(status)
                        .size(CAPTION + 1.0)
                        .color(pal.text_muted),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if let Some(pre) = h.revealed_preimage
                        && !incoming
                        && widgets::pill(ui, pal, "Copy secret").clicked()
                    {
                        ui.ctx().copy_text(hex_encode(&pre));
                    }
                });
            });
            if h.refundable_by(&me, now) {
                ui.add_space(SPACE_S / 2.0);
                // Refunds only return our own money, so they skip the review.
                if widgets::secondary(ui, pal, "Take it back").clicked() {
                    ctrl.send(Command::RefundHtlc(h.escrow_id));
                }
            }
            if h.revealed_preimage.is_some() && !incoming {
                widgets::note(
                    ui,
                    pal,
                    "They claimed your XCR, which revealed the secret. Use it to claim their \
                     coins on the other chain.",
                );
            }
        }
    });
}

// ---------------------------------------------------------------------------------------------
// Cash
// ---------------------------------------------------------------------------------------------

pub fn cash(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    widgets::segmented(
        ui,
        pal,
        &mut st.cash,
        &[
            (CashView::Buy, "Buy"),
            (CashView::Sell, "Sell"),
            (CashView::Trades, "My trades"),
        ],
    );
    match st.cash {
        CashView::Buy => {
            cash_offers(ui, pal, snap, st);
            None
        }
        CashView::Sell => sell(ui, pal, snap, st),
        CashView::Trades => trades(ui, pal, snap, ctrl, st),
    }
}

fn cash_offers(ui: &mut Ui, pal: &Palette, snap: &Snapshot, st: &mut State) {
    widgets::callout(
        ui,
        pal,
        Tone::Info,
        "Buy XCR from people with a bank transfer. The seller's XCR and a safety bond are \
         locked until you've paid, so they can't take your money and keep the coins.",
    );
    if st.key_copied {
        ui.add_space(SPACE_S);
        widgets::callout(
            ui,
            pal,
            Tone::Info,
            "Your trade key is copied. Send it to the seller. They lock the XCR and send you a \
             ticket, which you add under My trades.",
        );
    }
    ui.add_space(SPACE_S);
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.spacing_mut().item_spacing.y = 0.0;
        let offers: Vec<&AtomicSwapOffer> = snap
            .fiat
            .fiat_offers
            .iter()
            .filter(|o| o.maker_address != snap.address)
            .collect();
        if offers.is_empty() {
            widgets::empty_state(
                ui,
                pal,
                xcr_ui::Icon::Bank,
                "No sellers right now",
                "Check back later.",
            );
        }
        for (i, off) in offers.iter().enumerate() {
            if i > 0 {
                widgets::row_divider(ui, pal, 52.0);
            }
            let trades = snap.fiat.reputation_for(&off.maker_address);
            let price = if snap.hide_figures {
                "••••"
            } else {
                off.counter_amount.as_str()
            };
            let resp = widgets::list_row(
                ui,
                pal,
                Leading::Icon(xcr_ui::Icon::Bank, xcr_ui::Tone::Info),
                &format!("Buy {}", snap.show(off.xcr_amount)),
                &format!(
                    "for {price} · {} · {}",
                    fiat_rail_name(&off.counter_asset),
                    match trades {
                        0 => String::from("new seller"),
                        1 => String::from("1 trade"),
                        n => format!("{n} trades"),
                    }
                ),
                "Buy",
                None,
            );
            if resp.clicked() {
                ui.ctx().copy_text(snap.trade_key_hex.clone());
                st.key_copied = true;
            }
        }
    });
}

fn sell(ui: &mut Ui, pal: &Palette, snap: &Snapshot, st: &mut State) -> Option<Review> {
    let mut review = None;
    let cap = snap.fiat.max_trade_limit_xcr();
    let cap_amt = Amount::from_credits(cap).unwrap_or(Amount::ZERO);

    widgets::group_header(ui, pal, "1. Post an offer");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        let (code, name) = FIAT_RAILS[st.fiat_rail.min(FIAT_RAILS.len() - 1)];
        widgets::label(ui, pal, "Paid by");
        let names: Vec<String> = FIAT_RAILS.iter().map(|(_, n)| (*n).to_owned()).collect();
        if let Some(i) = widgets::chip_picker(ui, pal, "fiat_rail", name, &names) {
            st.fiat_rail = i;
        }
        ui.add_space(SPACE_S);
        widgets::amount(ui, pal, "XCR you sell", &mut st.sell_xcr, "XCR", None);
        let ccy = code.split(':').next().unwrap_or("");
        widgets::amount(ui, pal, "Price", &mut st.sell_price, ccy, None);
        widgets::note(
            ui,
            pal,
            &format!("You can sell up to {} XCR per trade for now. Each completed trade raises it.", xcr_types::group_thousands(cap)),
        );
        let xcr = xcr_field(&st.sell_xcr);
        let price_ok = st.sell_price.trim().parse::<f64>().is_ok_and(|v| v > 0.0);
        let (label, can) = gate(
            snap,
            &[
                (xcr.is_none(), "Enter the XCR to sell"),
                (xcr.is_some_and(|a| a > cap_amt), "Over your trade limit"),
                (!price_ok, "Enter your price"),
            ],
            "Review offer",
        );
        ui.add_space(SPACE_S);
        if widgets::primary(ui, pal, &label, can).clicked()
            && let Some(xcr) = xcr
        {
            let price = format!("{} {ccy}", st.sell_price.trim());
            review = Some(
                Review::new(
                    "You're offering to sell",
                    "Post offer",
                    Command::PostFiatOffer {
                        rail: format!("{FIAT_OFFER_PREFIX}{code}"),
                        fiat_amount: price.clone(),
                        xcr,
                    },
                )
                .hero(format!("{} → {price}", snap.show(xcr)))
                .line("Paid by", name)
                .line("Offer stays up", "24 hours")
                .warn("Posting locks nothing. You lock the XCR when a buyer sends you their trade key."),
            );
            st.sell_xcr.clear();
            st.sell_price.clear();
        }
    });

    widgets::group_header(ui, pal, "2. Lock XCR for a buyer");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        let (_, paste) = widgets::field_with_action(
            ui,
            pal,
            "Buyer's trade key",
            &mut st.buyer_key,
            "Paste the key they sent you",
            Some("Paste"),
        );
        if paste {
            st.paste = Some(PasteField::BuyerKey);
        }
        widgets::amount(ui, pal, "XCR to lock", &mut st.lock_xcr, "XCR", None);
        widgets::label(ui, pal, "Your safety bond");
        widgets::segmented(
            ui,
            pal,
            &mut st.bond_pct,
            &[(10, "10%"), (15, "15%"), (25, "25%")],
        );
        widgets::field(
            ui,
            pal,
            "Payment reference",
            &mut st.reference,
            "What the buyer should write on the transfer",
        );
        let trade = xcr_field(&st.lock_xcr);
        let bond = trade.map(|t| seller_bond(t, st.bond_pct));
        let total = trade.zip(bond).map(|(t, b)| fiat_lock_total(t, b));
        let key_ok = xcr_cli::swaps::decode_pubkey_hex66(&st.buyer_key).is_some();
        if let (Some(b), Some(t)) = (bond, total) {
            widgets::kv(
                ui,
                pal,
                "Bond, returned when done",
                RichText::new(snap.show(b)).color(pal.text),
            );
            widgets::kv(
                ui,
                pal,
                "Total locked",
                RichText::new(snap.show(t)).color(pal.text),
            );
        }
        let (label, can) = gate(
            snap,
            &[
                (st.buyer_key.trim().is_empty(), "Paste the buyer's key"),
                (!key_ok, "That key isn't valid"),
                (trade.is_none(), "Enter the XCR to lock"),
                (trade.is_some_and(|a| a > cap_amt), "Over your trade limit"),
                (
                    total.is_some_and(|t| t > snap.available()),
                    "Not enough XCR",
                ),
            ],
            "Review lock",
        );
        ui.add_space(SPACE_S);
        if widgets::primary(ui, pal, &label, can).clicked()
            && let (Some(trade), Some(bond), Some(total)) = (trade, bond, total)
        {
            let reference = if st.reference.trim().is_empty() {
                String::from("XCR trade")
            } else {
                st.reference.trim().to_owned()
            };
            review = Some(
                Review::new(
                    "You're locking XCR for a cash trade",
                    format!("Lock {}", snap.show(total)),
                    Command::LockFiatEscrow {
                        buyer_key_hex: st.buyer_key.trim().to_owned(),
                        trade,
                        bond_pct: st.bond_pct,
                        label: reference.clone(),
                    },
                )
                .hero(snap.show(total))
                .line("For the buyer", snap.show(trade))
                .line("Your bond", snap.show(bond))
                .line("Reference", reference)
                .warn(
                    "Only release after the money is in your bank account. If you never \
                     release, the mediator can award the XCR and your bond to the buyer.",
                ),
            );
            st.buyer_key.clear();
            st.lock_xcr.clear();
        }
    });
    review
}

fn trades(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    let mut review = None;
    let me = snap.address;
    let escrows: Vec<&LocalFiatEscrow> = snap.fiat.escrows.iter().rev().collect();
    if escrows.is_empty() {
        pal.card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            widgets::empty_state(
                ui,
                pal,
                xcr_ui::Icon::Report,
                "No trades yet",
                "Trades you buy or sell show here, step by step.",
            );
        });
    }
    for esc in escrows {
        if let Some(r) = trade_card(ui, pal, snap, st, esc, &me) {
            review = Some(r);
        }
        ui.add_space(SPACE_S);
    }

    widgets::group_header(ui, pal, "Add a ticket from a seller");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        let (_, paste) = widgets::field_with_action(
            ui,
            pal,
            "Trade ticket",
            &mut st.ticket,
            "xcrfiat1_…",
            Some("Paste"),
        );
        if paste {
            st.paste = Some(PasteField::Ticket);
        }
        let (label, can) = gate(
            snap,
            &[(!st.ticket.trim().starts_with("xcrfiat1_"), "Paste a ticket")],
            "Add trade",
        );
        // Adding a ticket only saves it on this phone; nothing is signed, so no review.
        if widgets::primary(ui, pal, &label, can).clicked() {
            ctrl.send(Command::ImportFiatTicket(std::mem::take(&mut st.ticket)));
        }
    });
    review
}

fn trade_card(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    st: &mut State,
    esc: &LocalFiatEscrow,
    me: &xcr_types::Address,
) -> Option<Review> {
    let mut review = None;
    let step = esc.step_for(me);
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        let buying = esc.buyer_address == *me;
        ui.label(
            RichText::new(format!(
                "{} {}",
                if buying { "Buying" } else { "Selling" },
                snap.show(esc.trade_xcr)
            ))
            .size(SUBHEAD + 2.0)
            .strong()
            .color(pal.text),
        );
        ui.label(RichText::new(&esc.fiat_label).size(CAPTION + 1.0).color(pal.text_muted));
        ui.add_space(SPACE_S / 2.0);
        match step {
            FiatStep::BuyerPays => {
                widgets::callout(
                    ui,
                    pal,
                    Tone::Info,
                    &format!(
                        "The seller has locked {} for you. Pay them with reference “{}”, then \
                         tap I've paid.",
                        snap.show(esc.trade_xcr),
                        esc.fiat_label
                    ),
                );
                ui.add_space(SPACE_S);
                if widgets::primary(ui, pal, "I've paid", snap.busy.is_none()).clicked() {
                    review = Some(
                        Review::new("You're confirming payment", "Yes, I've paid", Command::FiatPaid(esc.vault_id))
                            .line("Trade", snap.show(esc.trade_xcr))
                            .line("Reference", esc.fiat_label.clone())
                            .warn("Only confirm after the bank transfer has gone through. Next, send the seller your release code."),
                    );
                }
            }
            FiatStep::BuyerWaits => {
                widgets::ok_line(ui, pal, "Payment confirmed");
                widgets::note(ui, pal, "Send the seller this release code. They use it to release your XCR once the money arrives.");
                if widgets::secondary(ui, pal, "Copy release code").clicked() {
                    ui.ctx().copy_text(esc.buyer_cosig_hex.clone());
                }
            }
            FiatStep::SellerWaits | FiatStep::SellerReleases => {
                widgets::note(ui, pal, "Send the buyer this ticket. When they've paid, they send you a release code.");
                if widgets::secondary(ui, pal, "Copy ticket").clicked() {
                    ui.ctx().copy_text(encode_fiat_escrow_ticket(esc));
                }
                ui.add_space(SPACE_S);
                let (_, paste) = widgets::field_with_action(
                    ui,
                    pal,
                    "Buyer's release code",
                    &mut st.release_code,
                    "Paste it when they send it",
                    Some("Paste"),
                );
                if paste {
                    st.paste = Some(PasteField::ReleaseCode);
                }
                let has_code = !st.release_code.trim().is_empty();
                let (label, can) = gate(snap, &[(!has_code, "Waiting for the buyer")], "Money arrived: release");
                ui.add_space(SPACE_S);
                if widgets::success(ui, pal, &label, can).clicked() {
                    review = Some(
                        Review::new(
                            "You're releasing a cash trade",
                            format!("Release {}", snap.show(esc.trade_xcr)),
                            Command::FiatRelease {
                                vault_id: esc.vault_id,
                                buyer_cosig_hex: std::mem::take(&mut st.release_code),
                            },
                        )
                        .hero(snap.show(esc.trade_xcr))
                        .address("To the buyer", Hash32(esc.buyer_address.0).to_hex())
                        .line("Your bond back", snap.show(esc.seller_bond_xcr))
                        .warn("Check your bank app first. Money that's “pending” can still be reversed. This can't be undone."),
                    );
                }
            }
            FiatStep::Done => widgets::ok_line(ui, pal, "Completed"),
        }
    });
    review
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_left_reads_naturally() {
        assert_eq!(time_left(30), "under a minute");
        assert_eq!(time_left(45 * 60), "45 min");
        assert_eq!(time_left(3 * 3_600), "3 h");
        assert_eq!(time_left(3 * 3_600 + 20 * 60), "3 h 20 min");
        assert_eq!(time_left(5 * 86_400), "5 days");
    }

    #[test]
    fn rail_names_are_plain() {
        assert_eq!(rail_name("BTC"), "Bitcoin");
        assert_eq!(fiat_rail_name("FIAT:EUR:SEPA"), "EUR · SEPA Instant");
        assert_eq!(fiat_rail_name("XYZ"), "XYZ");
    }

    #[test]
    fn the_button_says_what_is_missing_first() {
        let snap = Snapshot::default();
        assert_eq!(
            gate(&snap, &[(false, "a"), (true, "b"), (true, "c")], "go"),
            ("b".to_owned(), false)
        );
        assert_eq!(gate(&snap, &[(false, "a")], "go"), ("go".to_owned(), true));
    }
}
