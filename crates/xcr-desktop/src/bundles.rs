//! **Bundles in Credits Desktop** (Trade, Swap: "Several trades at once"): up to 16 steps that all happen or
//! none do. Pay several people and swap in one go, or chain a multi-step trade ("sell this
//! token, buy that one, send some on").
//!
//! Each step is checked as it's added (buys and sells take their price limit from the live
//! book, with the price room you pick). The whole bundle is then walked in order with the
//! worst case at every step (`xcr_sdk::check_bundle`), which also gives the most XCR it can
//! take: that figure is signed into the bundle, so the node holds it to it. The review lists
//! every step before anything is signed.

use eframe::egui::{self, RichText};
use xcr_sdk::{
    BUNDLE_ALL_OR_NOTHING_NOTE, BundleStep, DraftToken, MAX_BUNDLE_STEPS, StepKind,
    bundle_review_lines, check_bundle, draft_step,
};
use xcr_types::{Amount, Hash32, MIN_BASE_FEE_BITS};

use crate::backend::{UiSnapshot, UserCommand};
use crate::converting_pay::levels;
use crate::kit;
use crate::review::{self, Review};
use crate::shell::Cx;
use crate::theme_qr::ThemePalette;

pub struct BundleUiState {
    pub steps: Vec<BundleStep>,
    kind: StepKind,
    to: String,
    amount: String,
    token: Option<Hash32>,
    slippage_bps: u64,
    /// Why the last "Add step" didn't add one.
    problem: Option<String>,
}

impl Default for BundleUiState {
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

/// The review for a bundle: every step in order and the most XCR it can take.
pub fn review(steps: Vec<BundleStep>, max_xcr_debit: Amount) -> Review {
    let n = steps.len();
    let mut r = Review::new(
        "You're sending a bundle",
        format!("Run all {n} steps"),
        UserCommand::RunBundle {
            steps: steps.clone(),
            max_xcr_debit,
        },
    )
    .hero(format!("{n} steps, all or nothing"));
    for (k, v) in bundle_review_lines(&steps, max_xcr_debit) {
        r = r.line(k, v);
    }
    r.line(
        "Network fee",
        Amount::from_bits(MIN_BASE_FEE_BITS).format_display(),
    )
    .warn(BUNDLE_ALL_OR_NOTHING_NOTE)
    .warn("Check every recipient carefully. Payments can't be undone.")
}

/// What you hold of each token, for the bundle check.
fn holdings(snap: &UiSnapshot) -> Vec<(Hash32, u64)> {
    snap.exchange
        .assets
        .iter()
        .map(|a| (a.asset_id, a.owner_balance))
        .collect()
}

pub fn render_bundle_subtab(ui: &mut egui::Ui, cx: &Cx, st: &mut BundleUiState) {
    let snap = cx.snap;
    let pal = &cx.th.pal;
    if kit::wide(ui) {
        kit::columns(ui, 2, |cols| {
            add_step_card(&mut cols[0], snap, st, pal);
            steps_card(&mut cols[1], snap, st, pal);
        });
    } else {
        add_step_card(ui, snap, st, pal);
        steps_card(ui, snap, st, pal);
    }
}

fn add_step_card(ui: &mut egui::Ui, snap: &UiSnapshot, st: &mut BundleUiState, pal: &ThemePalette) {
    let ex = &snap.exchange;
    let th = kit::theme(pal);
    kit::card(ui, &th, "Several trades at once", |ui| {
        kit::para(
            ui,
            &th,
            "Up to 16 steps that all happen together, or none do. Pay several people and swap in one go, or chain a trade.",
        );
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            for k in StepKind::ALL {
                if ui.selectable_label(st.kind == k, k.label()).clicked() {
                    st.kind = k;
                    st.problem = None;
                }
            }
        });
        ui.add_space(4.0);
        if st.kind.pays_someone() {
            ui.label(RichText::new("To:").small().color(pal.muted));
            ui.add(
                egui::TextEdit::singleline(&mut st.to)
                    .margin(egui::Margin::symmetric(8, 7))
                    .hint_text("@alice.xcr or xcr1_...")
                    .desired_width(ui.available_width() - 16.0),
            );
        }
        if st.kind != StepKind::PayXcr {
            if st
                .token
                .is_none_or(|id| !ex.assets.iter().any(|a| a.asset_id == id))
            {
                st.token = ex.assets.first().map(|a| a.asset_id);
            }
            let current = st
                .token
                .and_then(|id| ex.assets.iter().find(|a| a.asset_id == id));
            ui.horizontal(|ui| {
                ui.label(RichText::new("Token:").small().color(pal.muted));
                egui::ComboBox::from_id_salt("bundle_step_token")
                    .selected_text(current.map_or("No tokens listed", |a| a.ticker.as_str()))
                    .show_ui(ui, |ui| {
                        for a in &ex.assets {
                            let txt = format!("{} (you have {})", a.ticker, a.owner_balance);
                            ui.selectable_value(&mut st.token, Some(a.asset_id), txt);
                        }
                    });
            });
        }
        let unit = if st.kind == StepKind::PayXcr {
            "Amount (XCR):"
        } else {
            "Units:"
        };
        ui.label(RichText::new(unit).small().color(pal.muted));
        ui.add(
            egui::TextEdit::singleline(&mut st.amount)
                .margin(egui::Margin::symmetric(8, 7))
                .hint_text(if st.kind == StepKind::PayXcr {
                    "2.50"
                } else {
                    "10"
                })
                .desired_width(ui.available_width() - 16.0),
        );
        if matches!(st.kind, StepKind::Buy | StepKind::Sell) {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Price room:").small().color(pal.muted));
                for (bps, lbl) in [(50u64, "0.5%"), (100, "1%"), (300, "3%")] {
                    if ui.selectable_label(st.slippage_bps == bps, lbl).clicked() {
                        st.slippage_bps = bps;
                    }
                }
            });
            ui.label(
                RichText::new("The price limit is set from the open offers now, plus this room.")
                    .small()
                    .color(pal.muted),
            );
        }
        ui.add_space(6.0);
        let full = st.steps.len() >= MAX_BUNDLE_STEPS;
        let label = if full {
            format!("A bundle holds up to {MAX_BUNDLE_STEPS} steps")
        } else {
            format!("Add step {}", st.steps.len() + 1)
        };
        if crate::theme_qr::primary_button(ui, pal, &label, !full).clicked() {
            let token = st
                .token
                .filter(|_| st.kind != StepKind::PayXcr)
                .and_then(|id| ex.assets.iter().find(|a| a.asset_id == id));
            let (asks, bids) = token.map_or((Vec::new(), Vec::new()), |a| {
                (
                    levels(ex.sorted_asks(&a.asset_id)),
                    levels(ex.sorted_bids(&a.asset_id)),
                )
            });
            let draft = token.map(|a| DraftToken {
                asset_id: a.asset_id,
                ticker: &a.ticker,
                asks: &asks,
                bids: &bids,
            });
            match draft_step(
                st.kind,
                &st.to,
                &st.amount,
                draft,
                &st.steps,
                st.slippage_bps,
            ) {
                Ok(step) => {
                    st.steps.push(step);
                    st.amount.clear();
                    st.problem = None;
                }
                Err(e) => st.problem = Some(e),
            }
        }
        if let Some(p) = &st.problem {
            kit::status_line(ui, &th, xcr_ui::Tone::Danger, xcr_ui::Icon::Warning, p);
        }
    });
}

fn steps_card(ui: &mut egui::Ui, snap: &UiSnapshot, st: &mut BundleUiState, pal: &ThemePalette) {
    let th = kit::theme(pal);
    let title = format!(
        "Your bundle \u{00b7} {} of {MAX_BUNDLE_STEPS}",
        st.steps.len()
    );
    kit::card(ui, &th, &title, |ui| {
        ui.horizontal(|ui| {
            if !st.steps.is_empty() {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if kit::tertiary(ui, &th, "Clear all").clicked() {
                        st.steps.clear();
                    }
                });
            }
        });
        if st.steps.is_empty() {
            ui.label(
                RichText::new("No steps yet. Steps run in the order you add them.")
                    .small()
                    .color(pal.muted),
            );
        }
        let (mut remove, mut raise) = (None, None);
        for (i, s) in st.steps.iter().enumerate() {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("{}.", i + 1))
                        .strong()
                        .color(pal.muted),
                );
                ui.add(egui::Label::new(s.describe()).wrap());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if kit::icon_action(ui, &th, xcr_ui::Icon::Close, "Remove step").clicked() {
                        remove = Some(i);
                    }
                    if i > 0
                        && kit::icon_action(ui, &th, xcr_ui::Icon::ArrowUp, "Move up").clicked()
                    {
                        raise = Some(i);
                    }
                });
            });
        }
        if let Some(i) = remove {
            st.steps.remove(i);
        }
        if let Some(i) = raise {
            st.steps.swap(i - 1, i);
        }
        ui.add_space(6.0);
        let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
        let check = check_bundle(
            &st.steps,
            fee,
            snap.available_wallet_balance(),
            &holdings(snap),
        );
        if let Ok(most) = check {
            ui.label(
                RichText::new(format!(
                    "Most XCR this can take: {} (fee included)",
                    snap.display_amount(most)
                ))
                .small()
                .color(pal.gold),
            );
        }
        let (label, can) = match &check {
            Ok(_) => (format!("Review bundle ({} steps)", st.steps.len()), true),
            Err(p) => (p.to_string(), false),
        };
        if crate::theme_qr::primary_button(ui, pal, &label, can).clicked()
            && let Ok(most) = check
        {
            review::request(ui.ctx(), review(st.steps.clone(), most));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;

    #[test]
    fn review_lists_every_step_and_sends_the_signed_limit() {
        let steps = vec![
            BundleStep::Sell {
                asset_id: Hash32([1; 32]),
                ticker: "USDX".into(),
                units: 10,
                min_price_bits: 450_000,
            },
            BundleStep::PayXcr {
                to: "@maya".into(),
                amount: Amount::from_bits(2_000_000),
            },
            BundleStep::PayXcr {
                to: "@sam".into(),
                amount: Amount::from_bits(1_000_000),
            },
        ];
        let most = check_bundle(
            &steps,
            Amount::from_bits(MIN_BASE_FEE_BITS),
            Amount::from_bits(1_000),
            &[(Hash32([1; 32]), 10)],
        )
        .unwrap();
        assert_eq!(
            most,
            Amount::ZERO,
            "the sale covers both payments and the fee"
        );

        let (tx, rx) = std::sync::mpsc::channel();
        let pal = xcr_ui::Palette::light();
        let mut h = Harness::builder()
            .with_size(egui::vec2(800.0, 800.0))
            .build(move |ctx| {
                if crate::kit::fonts_ready(ctx) {
                    review::show(ctx, &pal, &tx);
                }
            });
        review::request(&h.ctx, review(steps.clone(), most));
        h.run();
        for s in &steps {
            assert!(
                h.query_by_label(&s.describe()).is_some(),
                "{}",
                s.describe()
            );
        }
        h.get_by_label("Run all 3 steps").click();
        h.run();
        match rx.try_recv() {
            Ok(UserCommand::RunBundle {
                steps: sent,
                max_xcr_debit,
            }) => {
                assert_eq!(sent, steps);
                assert_eq!(max_xcr_debit, most);
            }
            _ => panic!("expected the bundle"),
        }
    }
}
