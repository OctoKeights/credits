//! Invest: earn swap fees as a liquidity provider, and park savings in the 24-hour Safety Vault.

use egui::{RichText, Ui};
use xcr_sdk::parse_decimal_xcr;
use xcr_types::Hash32;

use super::theme::Palette;
use super::{Review, widgets};
use crate::core::{Command, Controller, Snapshot, format_units, format_xcr_bits};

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
    Remove,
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
        &[
            (Mode::Pools, "Liquidity pools"),
            (Mode::Vault, "Safety Vault"),
        ],
    );
    ui.add_space(4.0);
    match st.mode {
        Mode::Pools => pools(ui, pal, snap, st),
        Mode::Vault => {
            vault(ui, pal, snap, ctrl, st);
            None
        }
    }
}

fn pools(ui: &mut Ui, pal: &Palette, snap: &Snapshot, st: &mut State) -> Option<Review> {
    let mut review = None;
    let pools = &snap.market.pools;
    pal.card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::section_title(ui, pal, "Pools");
        widgets::note(
            ui,
            pal,
            "Add XCR and a token to a pool and you earn a share of the 0.30% fee on every swap through it. Your share's value moves with the token's price.",
        );
        if pools.is_empty() {
            widgets::note(ui, pal, if snap.online { "No pools on this network yet." } else { "Loading pools…" });
        }
        for p in pools {
            ui.separator();
            let price = (p.reserve_asset > 0).then(|| p.reserve_xcr.bits() / p.reserve_asset.max(1));
            let sub = format!(
                "{} + {} · {}",
                format_xcr_bits(p.reserve_xcr.bits(), false),
                format_units(p.reserve_asset, &p.ticker, false),
                price.map_or_else(String::new, |b| format!("{} each", format_xcr_bits(b, false)))
            );
            let selected = st.pool == Some(p.asset_id);
            let title = format!("{} XCR / {}", if selected { "✔" } else { "○" }, p.ticker);
            if widgets::row(ui, pal, &title, &sub, "").clicked() {
                st.pool = Some(p.asset_id);
                st.units_touched = false;
            }
        }
    });

    let pool = st.pool.and_then(|id| snap.market.pool(&id)).cloned()?;
    let held = snap
        .market
        .asset(&pool.asset_id)
        .map_or(0, |a| a.owner_balance);

    ui.add_space(4.0);
    pal.card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::section_title(ui, pal, &format!("XCR / {}", pool.ticker));
        widgets::segmented(ui, pal, &mut st.action, &[(PoolAction::Add, "Add"), (PoolAction::Remove, "Withdraw")]);

        match st.action {
            PoolAction::Add => {
                let before = st.xcr.clone();
                widgets::amount(ui, pal, "XCR", &mut st.xcr, "XCR");
                let xcr = parse_decimal_xcr(st.xcr.trim()).filter(|a| !a.is_zero());
                // Keep the token side in proportion with the pool unless the user edits it.
                if st.xcr != before && !st.units_touched
                    && let Some(u) = xcr.and_then(|a| snap.market.pool_matching_units(&pool.asset_id, a.bits()))
                {
                    st.units = u.to_string();
                }
                if widgets::amount(ui, pal, &pool.ticker, &mut st.units, &pool.ticker).changed() {
                    st.units_touched = true;
                }
                widgets::note(
                    ui,
                    pal,
                    &format!(
                        "Available {} and {}",
                        snap.show(snap.available()),
                        format_units(held, &pool.ticker, snap.hide_figures)
                    ),
                );
                let units = st.units.trim().parse::<u64>().ok().filter(|u| *u > 0);
                let over = xcr.is_some_and(|a| a > snap.available()) || units.is_some_and(|u| u > held);
                if over {
                    widgets::error(ui, pal, "That's more than you have.");
                }
                let can = xcr.is_some() && units.is_some() && !over && snap.busy.is_none();
                ui.add_space(4.0);
                if widgets::primary(ui, pal, "Review deposit", can).clicked()
                    && let (Some(x), Some(u)) = (xcr, units)
                {
                    st.xcr.clear();
                    st.units.clear();
                    st.units_touched = false;
                    review = Some(
                        Review::new(
                            format!("Add to XCR / {}", pool.ticker),
                            "Add liquidity",
                            Command::AddLiquidity {
                                asset_id: pool.asset_id,
                                ticker: pool.ticker.clone(),
                                xcr: x,
                                units: u,
                            },
                        )
                        .line("XCR", snap.show(x))
                        .line(&pool.ticker, u.to_string())
                        .warn("You can withdraw any time. What you get back depends on the pool's balance then, which can be less than you put in if the token's price moves."),
                    );
                }
            }
            PoolAction::Remove => {
                widgets::field(ui, pal, "Pool shares to withdraw", &mut st.lp, "e.g. 100");
                widgets::note(ui, pal, &format!("The pool has {} shares in total.", pool.total_lp_shares));
                let lp = st.lp.trim().parse::<u64>().ok().filter(|v| *v > 0);
                let over = lp.is_some_and(|v| v > pool.total_lp_shares);
                if over {
                    widgets::error(ui, pal, "That's more shares than the pool has.");
                }
                let can = lp.is_some() && !over && snap.busy.is_none();
                ui.add_space(4.0);
                if widgets::primary(ui, pal, "Review withdrawal", can).clicked()
                    && let Some(v) = lp
                {
                    st.lp.clear();
                    let share = |r: u64| ((r as u128 * v as u128) / pool.total_lp_shares.max(1) as u128) as u64;
                    review = Some(
                        Review::new(
                            format!("Withdraw from XCR / {}", pool.ticker),
                            "Withdraw",
                            Command::RemoveLiquidity {
                                asset_id: pool.asset_id,
                                ticker: pool.ticker.clone(),
                                lp_shares: v,
                            },
                        )
                        .line("Shares", v.to_string())
                        .line("You get about", format!(
                            "{} + {}",
                            format_xcr_bits(share(pool.reserve_xcr.bits()), false),
                            format_units(share(pool.reserve_asset), &pool.ticker, false)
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
    pal.card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::section_title(ui, pal, "Safety Vault");
        ui.label(RichText::new(snap.show(snap.total_in_vault())).size(26.0).strong().color(pal.hero));
        widgets::note(
            ui,
            pal,
            "Savings you can't spend on impulse, or have taken from an unlocked phone. Taking money out waits 24 hours, and you can cancel any time before then. This lock is kept by this app on this phone.",
        );

        widgets::amount(ui, pal, "Move into the vault", &mut st.deposit, "XCR");
        let dep = parse_decimal_xcr(st.deposit.trim()).filter(|a| !a.is_zero());
        let dep_over = dep.is_some_and(|a| a > snap.available());
        if dep_over {
            widgets::error(ui, pal, "That's more than you have available.");
        }
        if widgets::success(ui, pal, "Move into vault", dep.is_some() && !dep_over && !busy).clicked()
            && let Some(a) = dep
        {
            ctrl.send(Command::VaultDeposit(a));
            st.deposit.clear();
        }

        ui.add_space(8.0);
        widgets::amount(ui, pal, "Take out (24-hour wait)", &mut st.withdraw, "XCR");
        let wd = parse_decimal_xcr(st.withdraw.trim()).filter(|a| !a.is_zero());
        let wd_over = wd.is_some_and(|a| a > snap.vault.balance);
        if wd_over {
            widgets::error(ui, pal, "That's more than is in the vault.");
        }
        if widgets::primary(ui, pal, "Start 24-hour withdrawal", wd.is_some() && !wd_over && !busy).clicked()
            && let Some(a) = wd
        {
            ctrl.send(Command::VaultWithdraw(a));
            st.withdraw.clear();
        }
    });

    if snap.vault.pending.is_empty() {
        return;
    }
    ui.add_space(4.0);
    pal.card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::section_title(ui, pal, "Waiting to unlock");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        for w in &snap.vault.pending {
            let left = w.unlock_at_ms.saturating_sub(now) / 1000;
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(RichText::new(snap.show(w.amount)).strong());
                    ui.label(
                        RichText::new(format!(
                            "unlocks in {}h {:02}m",
                            left / 3600,
                            (left % 3600) / 60
                        ))
                        .size(13.0)
                        .color(pal.muted),
                    );
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add_enabled(
                            !busy,
                            egui::Button::new("Cancel").min_size(egui::vec2(90.0, 40.0)),
                        )
                        .clicked()
                    {
                        ctrl.send(Command::VaultUndo(w.id));
                    }
                });
            });
            ui.separator();
        }
        widgets::note(
            ui,
            pal,
            "Didn't start one of these? Cancel it, then lock your wallet and change your passcode.",
        );
    });
}
