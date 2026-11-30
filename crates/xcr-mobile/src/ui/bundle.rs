//! Bundles (Trade, "Bundle"): up to 16 steps that all happen or none do. Pay several people
//! and swap in one go, or chain a multi-step trade.
//!
//! Steps are checked as they're added (buys and sells take their price limit from the book
//! now, plus the price room you pick), then the whole bundle is walked in order with the
//! worst case at every step. The review sheet lists every step and the most XCR the bundle
//! can take, which is signed into it. The maths is `xcr_sdk`'s, shared with Credits Desktop.

use egui::{RichText, Ui};
use xcr_sdk::{
    BUNDLE_ALL_OR_NOTHING_NOTE, BookLevel, BundleStep, DraftToken, MAX_BUNDLE_STEPS, StepKind,
    bundle_review_lines, check_bundle, draft_step,
};
use xcr_types::{Amount, Hash32, MIN_BASE_FEE_BITS};

use super::Review;
use super::theme::{Palette, SPACE_S};
use super::widgets;
use crate::core::{Command, OrderRow, Snapshot};

pub struct State {
    pub steps: Vec<BundleStep>,
    kind: StepKind,
    to: String,
    amount: String,
    token: Option<Hash32>,
    slippage_bps: u64,
    problem: Option<String>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            steps: Vec::new(),
            kind: StepKind::PayXcr,
            to: String::new(),
            amount: String::new(),
            token: None,
            slippage_bps: 100,
            problem: None,
        }
    }
}

fn levels(rows: &[OrderRow]) -> Vec<BookLevel> {
    rows.iter()
        .map(|o| BookLevel {
            price_bits_per_unit: o.price_bits_per_unit,
            remaining_units: o.remaining_units,
            escrowed_xcr_bits: o.escrowed_xcr.bits(),
        })
        .collect()
}

pub fn show(ui: &mut Ui, pal: &Palette, snap: &Snapshot, st: &mut State) -> Option<Review> {
    add_step(ui, pal, snap, st);
    ui.add_space(SPACE_S);
    steps(ui, pal, snap, st)
}

fn add_step(ui: &mut Ui, pal: &Palette, snap: &Snapshot, st: &mut State) {
    let assets = &snap.market.assets;
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::card_title(ui, pal, "Build a bundle");
        widgets::note(
            ui,
            pal,
            "Up to 16 steps that all happen together, or none do. Pay several people and swap in one go.",
        );
        ui.horizontal_wrapped(|ui| {
            for k in StepKind::ALL {
                if widgets::chip(ui, pal, k.label(), st.kind == k).clicked() {
                    st.kind = k;
                    st.problem = None;
                }
            }
        });
        if st.kind.pays_someone() {
            widgets::field(ui, pal, "To", &mut st.to, "@handle or xcr1_…");
        }
        if st.kind != StepKind::PayXcr {
            if st.token.is_none_or(|id| snap.market.asset(&id).is_none()) {
                st.token = assets.first().map(|a| a.asset_id);
            }
            widgets::label(ui, pal, "Token");
            ui.horizontal_wrapped(|ui| {
                for a in assets {
                    if widgets::chip(ui, pal, &a.ticker, st.token == Some(a.asset_id)).clicked() {
                        st.token = Some(a.asset_id);
                    }
                }
            });
        }
        let unit = if st.kind == StepKind::PayXcr {
            "XCR"
        } else {
            st.token
                .and_then(|id| snap.market.asset(&id))
                .map_or("units", |a| a.ticker.as_str())
        };
        widgets::amount(ui, pal, "Amount", &mut st.amount, unit, None);
        if matches!(st.kind, StepKind::Buy | StepKind::Sell) {
            widgets::label(ui, pal, "Price room");
            widgets::segmented(
                ui,
                pal,
                &mut st.slippage_bps,
                &[(50, "0.5%"), (100, "1%"), (300, "3%")],
            );
            widgets::note(
                ui,
                pal,
                "The price limit is set from the order book now, plus this room.",
            );
        }
        ui.add_space(SPACE_S);
        let full = st.steps.len() >= MAX_BUNDLE_STEPS;
        let label = if full {
            format!("A bundle holds up to {MAX_BUNDLE_STEPS} steps")
        } else {
            format!("Add step {}", st.steps.len() + 1)
        };
        if widgets::secondary(ui, pal, &label).clicked() && !full {
            let token = st
                .token
                .filter(|_| st.kind != StepKind::PayXcr)
                .and_then(|id| snap.market.asset(&id));
            let (asks, bids) = token.map_or((Vec::new(), Vec::new()), |a| {
                (
                    levels(snap.market.asks(&a.asset_id)),
                    levels(snap.market.bids(&a.asset_id)),
                )
            });
            let draft = token.map(|a| DraftToken {
                asset_id: a.asset_id,
                ticker: &a.ticker,
                asks: &asks,
                bids: &bids,
            });
            match draft_step(st.kind, &st.to, &st.amount, draft, &st.steps, st.slippage_bps) {
                Ok(s) => {
                    st.steps.push(s);
                    st.amount.clear();
                    st.problem = None;
                }
                Err(e) => st.problem = Some(e),
            }
        }
        if let Some(p) = &st.problem {
            widgets::error(ui, pal, p);
        }
    });
}

fn steps(ui: &mut Ui, pal: &Palette, snap: &Snapshot, st: &mut State) -> Option<Review> {
    let mut review = None;
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::card_title(
            ui,
            pal,
            &format!("Your bundle · {} of {MAX_BUNDLE_STEPS}", st.steps.len()),
        );
        if st.steps.is_empty() {
            widgets::note(
                ui,
                pal,
                "No steps yet. Steps run in the order you add them.",
            );
        }
        let mut remove = None;
        for (i, s) in st.steps.iter().enumerate() {
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("{}.", i + 1)).color(pal.muted));
                ui.add(egui::Label::new(RichText::new(s.describe()).color(pal.text)).wrap());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if widgets::pill(ui, pal, "Remove").clicked() {
                        remove = Some(i);
                    }
                });
            });
        }
        if let Some(i) = remove {
            st.steps.remove(i);
        }
        let held: Vec<(Hash32, u64)> = snap
            .market
            .assets
            .iter()
            .map(|a| (a.asset_id, a.owner_balance))
            .collect();
        let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
        let check = check_bundle(&st.steps, fee, snap.available(), &held);
        if let Ok(most) = check {
            widgets::kv(
                ui,
                pal,
                "Most XCR this can take",
                RichText::new(snap.show(most)).color(pal.text),
            );
        }
        let (label, can) = match &check {
            _ if snap.busy.is_some() => (String::from("Please wait…"), false),
            Ok(_) => (format!("Review {} steps", st.steps.len()), true),
            Err(p) => (p.to_string(), false),
        };
        ui.add_space(SPACE_S);
        if widgets::primary(ui, pal, &label, can).clicked()
            && let Ok(most) = check
        {
            review = Some(bundle_review(snap, st.steps.clone(), most));
        }
        if !st.steps.is_empty() && widgets::pill(ui, pal, "Clear all").clicked() {
            st.steps.clear();
        }
    });
    review
}

/// The review sheet for a bundle: every step in order, and the most XCR it can take.
pub(super) fn bundle_review(snap: &Snapshot, steps: Vec<BundleStep>, most: Amount) -> Review {
    let n = steps.len();
    let mut r = Review::new(
        "You're sending a bundle",
        format!("Run all {n} steps"),
        Command::RunBundle {
            steps: steps.clone(),
            max_xcr_debit: most,
        },
    )
    .hero(format!("{n} steps, all or nothing"));
    for (k, v) in bundle_review_lines(&steps, most) {
        r = r.line(k, v);
    }
    r.line(
        "Network fee",
        snap.show(Amount::from_bits(MIN_BASE_FEE_BITS)),
    )
    .line("Network", snap.network.label())
    .warn(BUNDLE_ALL_OR_NOTHING_NOTE)
    .warn("Check every recipient carefully. Payments can't be undone.")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::Appearance;
    use crate::core::demo::demo_snapshot;

    #[test]
    fn a_swap_and_pay_bundle_reviews_every_step() {
        let snap = demo_snapshot(Appearance::Light);
        let sun = snap.market.assets[0].clone();
        let asks = levels(snap.market.asks(&sun.asset_id));
        let bids = levels(snap.market.bids(&sun.asset_id));
        let tok = || {
            Some(DraftToken {
                asset_id: sun.asset_id,
                ticker: &sun.ticker,
                asks: &asks,
                bids: &bids,
            })
        };
        // Sell 100 SUN (bids from 0.048), then pay @maya 2 XCR and send @sam 20 SUN.
        let mut steps = Vec::new();
        for (kind, to, amount) in [
            (StepKind::Sell, "", "100"),
            (StepKind::PayXcr, "@maya.xcr", "2"),
            (StepKind::SendToken, "@sam.xcr", "20"),
        ] {
            let t = if kind == StepKind::PayXcr {
                None
            } else {
                tok()
            };
            steps.push(draft_step(kind, to, amount, t, &steps, 100).unwrap());
        }
        let held: Vec<(Hash32, u64)> = snap
            .market
            .assets
            .iter()
            .map(|a| (a.asset_id, a.owner_balance))
            .collect();
        let most = check_bundle(
            &steps,
            Amount::from_bits(MIN_BASE_FEE_BITS),
            snap.available(),
            &held,
        )
        .unwrap();
        let r = bundle_review(&snap, steps.clone(), most);
        assert_eq!(r.hero.as_deref(), Some("3 steps, all or nothing"));
        for (i, s) in steps.iter().enumerate() {
            assert!(r.lines.contains(&(format!("Step {}", i + 1), s.describe())));
        }
        assert!(matches!(
            r.command,
            Some(Command::RunBundle { ref steps, max_xcr_debit }) if steps.len() == 3 && max_xcr_debit == most
        ));
    }
}
