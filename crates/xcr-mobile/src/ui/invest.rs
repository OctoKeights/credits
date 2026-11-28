//! Invest: earn swap fees as a liquidity provider, and park savings in the 24-hour Safety Vault.

use egui::{RichText, Ui};
use xcr_sdk::parse_decimal_xcr;
use xcr_types::Hash32;

use super::Review;
use super::theme::{CAPTION, DISPLAY, Palette, SPACE_S, SUBHEAD};
use super::widgets::{self, Leading};
use crate::core::{Command, Controller, Snapshot, format_units, format_xcr_bits, plain_xcr};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Mode {
    #[default]
    Pools,
    Vault,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum PoolAction {
    #[default]
    Add,
    Withdraw,
}

#[derive(Default)]
pub struct State {
    mode: Mode,
    pool: Option<Hash32>,
    action: PoolAction,
    xcr: String,
    units: String,
    units_touched: bool,
    lp: String,
    deposit: String,
    withdraw: String,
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
        &mut st.mode,
        &[(Mode::Pools, "Earn fees"), (Mode::Vault, "Safety Vault")],
    );
    match st.mode {
        Mode::Pools => pools(ui, pal, snap, st),
        Mode::Vault => {
            vault(ui, pal, snap, ctrl, st);
            None
        }
    }
}

fn pools(ui: &mut Ui, pal: &Palette, snap: &Snapshot, st: &mut State) -> Option<Review> {
    widgets::callout(
        ui,
        pal,
        widgets::Tone::Info,
        "Add XCR and a token to a pool and earn a share of the 0.30% fee on every swap through it. Your share goes up and down with the token's price.",
    );
    widgets::group_header(ui, pal, "Pools");
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.spacing_mut().item_spacing.y = 0.0;
        if snap.market.pools.is_empty() {
            if snap.last_sync.is_none() {
                for w in [220.0, 180.0] {
                    widgets::skeleton(ui, pal, w, 18.0);
                    ui.add_space(SPACE_S);
                }
            } else {
                widgets::empty_state(
                    ui,
                    pal,
                    "💧",
                    "No pools yet",
                    "Pools appear here when someone creates one.",
                );
            }
        }
        for (i, p) in snap.market.pools.iter().enumerate() {
            if i > 0 {
                widgets::row_divider(ui, pal, 52.0);
            }
            let selected = st.pool == Some(p.asset_id);
            let price = (p.reserve_asset > 0).then(|| p.reserve_xcr.bits() / p.reserve_asset);
            let sub = format!(
                "{} + {}",
                format_xcr_bits(p.reserve_xcr.bits(), false),
                format_units(p.reserve_asset, &p.ticker, false)
            );
            let trailing = price.map_or_else(String::new, |b| format_xcr_bits(b, false));
            let resp = widgets::list_row(
                ui,
                pal,
                Leading::Avatar(&p.ticker),
                &format!("XCR / {}", p.ticker),
                &sub,
                &trailing,
                Some((
                    if selected {
                        "✔ Selected"
                    } else {
                        "per token"
                    },
                    if selected { pal.blue } else { pal.muted },
                )),
            );
            if resp.clicked() {
                st.pool = if selected { None } else { Some(p.asset_id) };
                st.units_touched = false;
            }
        }
    });

    let pool = st.pool.and_then(|id| snap.market.pool(&id)).cloned()?;
    let held = snap
        .market
        .asset(&pool.asset_id)
        .map_or(0, |a| a.owner_balance);
    let mut review = None;

    widgets::group_header(ui, pal, &format!("XCR / {}", pool.ticker));
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::segmented(ui, pal, &mut st.action, &[(PoolAction::Add, "Add"), (PoolAction::Withdraw, "Withdraw")]);
        match st.action {
            PoolAction::Add => {
                let before = st.xcr.clone();
                widgets::amount(ui, pal, "XCR", &mut st.xcr, "XCR", None);
                let xcr = parse_decimal_xcr(st.xcr.trim()).filter(|a| !a.is_zero());
                // Keep the token side in proportion with the pool unless the user edits it.
                if st.xcr != before
                    && !st.units_touched
                    && let Some(u) = xcr.and_then(|a| snap.market.pool_matching_units(&pool.asset_id, a.bits()))
                {
                    st.units = u.to_string();
                }
                if widgets::amount(ui, pal, &pool.ticker, &mut st.units, &pool.ticker, None).0.changed() {
                    st.units_touched = true;
                }
                widgets::note(
                    ui,
                    pal,
                    &format!(
                        "Available {} and {}. The token amount follows the pool's ratio.",
                        snap.show(snap.available()),
                        format_units(held, &pool.ticker, snap.hide_figures)
                    ),
                );
                let units = st.units.trim().parse::<u64>().ok().filter(|u| *u > 0);
                let (label, can) = if xcr.is_none() {
                    ("Enter an XCR amount".to_owned(), false)
                } else if units.is_none() {
                    (format!("Enter a {} amount", pool.ticker), false)
                } else if xcr.is_some_and(|a| a > snap.available()) {
                    ("Not enough XCR".to_owned(), false)
                } else if units.is_some_and(|u| u > held) {
                    (format!("Not enough {}", pool.ticker), false)
                } else if snap.busy.is_some() {
                    ("Please wait…".to_owned(), false)
                } else {
                    ("Review deposit".to_owned(), true)
                };
                ui.add_space(SPACE_S);
                if widgets::primary(ui, pal, &label, can).clicked()
                    && let (Some(x), Some(u)) = (xcr, units)
                {
                    st.xcr.clear();
                    st.units.clear();
                    st.units_touched = false;
                    review = Some(
                        Review::new(
                            "You're adding liquidity",
                            "Add liquidity",
                            Command::AddLiquidity { asset_id: pool.asset_id, ticker: pool.ticker.clone(), xcr: x, units: u },
                        )
                        .hero(format!("XCR / {}", pool.ticker))
                        .line("XCR", snap.show(x))
                        .line(&pool.ticker, format_units(u, &pool.ticker, false))
                        .warn("You can withdraw any time. You get back your share of the pool then, which can be less than you put in if the token's price moves."),
                    );
                }
            }
            PoolAction::Withdraw => {
                widgets::amount(ui, pal, "Pool shares", &mut st.lp, "shares", None);
                widgets::note(ui, pal, &format!("The pool has {} shares in total.", crate::core::group_thousands(pool.total_lp_shares)));
                let lp = st.lp.trim().parse::<u64>().ok().filter(|v| *v > 0);
                let share = |r: u64, v: u64| ((r as u128 * v as u128) / pool.total_lp_shares.max(1) as u128) as u64;
                if let Some(v) = lp.filter(|v| *v <= pool.total_lp_shares) {
                    widgets::kv(
                        ui,
                        pal,
                        "You get about",
                        RichText::new(format!(
                            "{} + {}",
                            format_xcr_bits(share(pool.reserve_xcr.bits(), v), false),
                            format_units(share(pool.reserve_asset, v), &pool.ticker, false)
                        ))
                        .color(pal.text),
                    );
                }
                let (label, can) = if lp.is_none() {
                    ("Enter how many shares", false)
                } else if lp.is_some_and(|v| v > pool.total_lp_shares) {
                    ("More than the pool has", false)
                } else if snap.busy.is_some() {
                    ("Please wait…", false)
                } else {
                    ("Review withdrawal", true)
                };
                ui.add_space(SPACE_S);
                if widgets::primary(ui, pal, label, can).clicked()
                    && let Some(v) = lp
                {
                    st.lp.clear();
                    review = Some(
                        Review::new(
                            "You're withdrawing",
                            "Withdraw",
                            Command::RemoveLiquidity { asset_id: pool.asset_id, ticker: pool.ticker.clone(), lp_shares: v },
                        )
                        .hero(format!("{} shares", crate::core::group_thousands(v)))
                        .line("You get about", format!(
                            "{} + {}",
                            format_xcr_bits(share(pool.reserve_xcr.bits(), v), false),
                            format_units(share(pool.reserve_asset, v), &pool.ticker, false)
                        )),
                    );
                }
            }
        }
    });
    review
}

fn vault(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, st: &mut State) {
    let busy = snap.busy.is_some();
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(RichText::new("🔒 In the vault").size(SUBHEAD).color(pal.muted));
        ui.label(RichText::new(snap.show(snap.total_in_vault())).size(DISPLAY - 6.0).strong().color(pal.text));
        widgets::note(
            ui,
            pal,
            "Savings you can't spend on impulse, or have taken from an unlocked phone. Taking money out waits 24 hours, and you can cancel any time before then. This lock is kept by the app on this phone.",
        );
    });

    widgets::group_header(ui, pal, "Move money");
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        let (_, max) = widgets::amount(
            ui,
            pal,
            "Into the vault",
            &mut st.deposit,
            "XCR",
            Some("Max"),
        );
        if max {
            st.deposit = plain_xcr(snap.available().bits());
        }
        let dep = parse_decimal_xcr(st.deposit.trim()).filter(|a| !a.is_zero());
        let (label, can) = if dep.is_none() {
            ("Enter an amount", false)
        } else if dep.is_some_and(|a| a > snap.available()) {
            ("Not enough XCR", false)
        } else if busy {
            ("Please wait…", false)
        } else {
            ("Move into vault", true)
        };
        if widgets::success(ui, pal, label, can).clicked()
            && let Some(a) = dep
        {
            ctrl.send(Command::VaultDeposit(a));
            st.deposit.clear();
        }

        ui.add_space(SPACE_S);
        widgets::row_divider(ui, pal, 0.0);
        ui.add_space(SPACE_S);
        widgets::amount(
            ui,
            pal,
            "Out of the vault (after 24 hours)",
            &mut st.withdraw,
            "XCR",
            None,
        );
        let wd = parse_decimal_xcr(st.withdraw.trim()).filter(|a| !a.is_zero());
        let (label, can) = if wd.is_none() {
            ("Enter an amount", false)
        } else if wd.is_some_and(|a| a > snap.vault.balance) {
            ("More than is in the vault", false)
        } else if busy {
            ("Please wait…", false)
        } else {
            ("Start 24-hour withdrawal", true)
        };
        if widgets::primary(ui, pal, label, can).clicked()
            && let Some(a) = wd
        {
            ctrl.send(Command::VaultWithdraw(a));
            st.withdraw.clear();
        }
    });

    if snap.vault.pending.is_empty() {
        return;
    }
    widgets::group_header(ui, pal, "Waiting to unlock");
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        for w in &snap.vault.pending {
            let left_ms = w.unlock_at_ms.saturating_sub(now);
            let left = left_ms / 1000;
            let done =
                1.0 - (left_ms as f32 / snap.vault.timelock_ms.max(1) as f32).clamp(0.0, 1.0);
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    ui.label(RichText::new(snap.show(w.amount)).strong().color(pal.text));
                    ui.label(
                        RichText::new(format!(
                            "Unlocks in {}h {:02}m",
                            left / 3600,
                            (left % 3600) / 60
                        ))
                        .size(CAPTION + 1.0)
                        .color(pal.muted),
                    );
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let b = egui::Button::new(RichText::new("Cancel").size(SUBHEAD).color(pal.red))
                        .fill(pal.red.gamma_multiply(0.1))
                        .stroke(egui::Stroke::NONE)
                        .corner_radius(255)
                        .min_size(egui::vec2(88.0, 40.0));
                    if ui.add_enabled(!busy, b).clicked() {
                        ctrl.send(Command::VaultUndo(w.id));
                    }
                });
            });
            ui.add(
                egui::ProgressBar::new(done)
                    .desired_height(6.0)
                    .fill(pal.btn_green),
            );
            ui.add_space(SPACE_S);
        }
        widgets::callout(
            ui,
            pal,
            widgets::Tone::Warning,
            "Didn't start one of these? Cancel it, then lock your wallet and change your passcode.",
        );
    });
}
