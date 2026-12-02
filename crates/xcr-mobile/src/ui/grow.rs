//! Grow (`docs/DESIGN.md` §7): earn swap fees by adding to a pool, park savings in the
//! 24-hour Safety Vault, and mine on the phone while it charges.

use egui::Ui;
use xcr_sdk::parse_decimal_xcr;
use xcr_types::Hash32;
use xcr_ui::{Banner, Button, Card, Icon, ListRow, StatusChip, TextRole, Tone, Weight};

use super::Review;
use super::home::hours_minutes;
use super::theme::Palette;
use super::widgets;
use crate::core::{Command, Controller, Snapshot, format_units, format_xcr_bits, plain_xcr};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Mode {
    #[default]
    Pools,
    Vault,
    /// Phone mining while charging (`super::earn`).
    Mining,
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

impl State {
    pub(super) fn open_mining(&mut self) {
        self.mode = Mode::Mining;
    }

    pub(super) fn open_vault(&mut self) {
        self.mode = Mode::Vault;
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
        &mut st.mode,
        &[
            (Mode::Pools, "Pools"),
            (Mode::Vault, "Safety Vault"),
            (Mode::Mining, "Mining"),
        ],
    );
    match st.mode {
        Mode::Pools => pools(ui, pal, snap, st),
        Mode::Mining => {
            super::earn::show(ui, pal, snap, ctrl);
            None
        }
        Mode::Vault => {
            vault(ui, pal, snap, ctrl, st);
            None
        }
    }
}

fn pools(ui: &mut Ui, pal: &Palette, snap: &Snapshot, st: &mut State) -> Option<Review> {
    let theme = widgets::th(ui, pal);
    let _ = Banner::info("Earn a share of every swap")
        .icon(Icon::Invest)
        .message(
            "Add XCR and a token to a pool and earn part of the 0.30% fee on each swap through \
             it. Your share goes up and down with the token's price.",
        )
        .show(ui, &theme);
    let _ = Card::new().title("Pools").show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        if snap.market.pools.is_empty() {
            if snap.last_sync.is_none() {
                let _ = xcr_ui::skeleton_row(ui, &theme);
                let _ = xcr_ui::skeleton_row(ui, &theme);
            } else {
                widgets::empty_state(
                    ui,
                    pal,
                    Icon::Grow,
                    "No pools yet",
                    "Pools appear here when someone creates one.",
                );
            }
        }
        for p in &snap.market.pools {
            let selected = st.pool == Some(p.asset_id);
            let price = (p.reserve_asset > 0).then(|| p.reserve_xcr.bits() / p.reserve_asset);
            let sub = format!(
                "{} + {}",
                format_xcr_bits(p.reserve_xcr.bits(), false),
                format_units(p.reserve_asset, &p.ticker, false)
            );
            let value = price.map_or_else(String::new, |b| format_xcr_bits(b, false));
            let title = format!("XCR / {}", p.ticker);
            let mut row = ListRow::new(&title)
                .avatar(xcr_ui::Avatar::Token(p.ticker.clone()))
                .subtitle(&sub)
                .value(&value);
            row = if selected {
                row.chip(StatusChip::new(Tone::Info, Icon::Check, "Selected"))
            } else {
                row.detail("per token")
            };
            if row.show(ui, &theme).clicked() {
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

    let title = format!("XCR / {}", pool.ticker);
    let _ = Card::new().title(&title).show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
        widgets::segmented(
            ui,
            pal,
            &mut st.action,
            &[(PoolAction::Add, "Add"), (PoolAction::Withdraw, "Withdraw")],
        );
        match st.action {
            PoolAction::Add => {
                let before = st.xcr.clone();
                let available = format!("Available: {}", snap.show(snap.available()));
                let xcr = parse_decimal_xcr(st.xcr.trim()).filter(|a| !a.is_zero());
                let too_much = xcr.is_some_and(|a| a > snap.available());
                widgets::amount_full(
                    ui,
                    pal,
                    "XCR",
                    &mut st.xcr,
                    "XCR",
                    &available,
                    too_much.then_some("That's more XCR than you have"),
                    false,
                );
                let xcr = parse_decimal_xcr(st.xcr.trim()).filter(|a| !a.is_zero());
                // Keep the token side in proportion with the pool unless the user edits it.
                if st.xcr != before
                    && !st.units_touched
                    && let Some(u) =
                        xcr.and_then(|a| snap.market.pool_matching_units(&pool.asset_id, a.bits()))
                {
                    st.units = u.to_string();
                }
                let have = format!(
                    "You have {}. It follows the pool's ratio until you change it.",
                    format_units(held, &pool.ticker, snap.hide_figures)
                );
                let units = st.units.trim().parse::<u64>().ok().filter(|u| *u > 0);
                let over = units.is_some_and(|u| u > held);
                let over_text = format!("That's more {} than you have", pool.ticker);
                if widgets::amount_full(
                    ui,
                    pal,
                    &pool.ticker,
                    &mut st.units,
                    &pool.ticker,
                    &have,
                    over.then_some(over_text.as_str()),
                    false,
                )
                .0
                .changed()
                {
                    st.units_touched = true;
                }
                let (label, can) = if xcr.is_none() {
                    ("Enter an XCR amount".to_owned(), false)
                } else if units.is_none() {
                    (format!("Enter a {} amount", pool.ticker), false)
                } else if xcr.is_some_and(|a| a > snap.available()) {
                    ("Not enough XCR".to_owned(), false)
                } else if over {
                    (format!("Not enough {}", pool.ticker), false)
                } else if snap.busy.is_some() {
                    ("Please wait…".to_owned(), false)
                } else {
                    ("Review deposit".to_owned(), true)
                };
                if widgets::primary(ui, pal, &label, can).clicked()
                    && let (Some(x), Some(u)) = (xcr, units)
                {
                    st.xcr.clear();
                    st.units.clear();
                    st.units_touched = false;
                    let token = format_units(u, &pool.ticker, false);
                    review = Some(
                        Review::new(
                            "You're adding to a pool",
                            "Add to pool",
                            Command::AddLiquidity {
                                asset_id: pool.asset_id,
                                ticker: pool.ticker.clone(),
                                xcr: x,
                                units: u,
                            },
                        )
                        .summary(format!(
                            "You add {} and {token} to the XCR / {} pool.",
                            snap.show(x),
                            pool.ticker
                        ))
                        .detail(
                            "You can withdraw any time. You get back your share of the pool \
                             then, which can be less than you put in if the token's price moves.",
                        )
                        .line("XCR", snap.show(x))
                        .line(&pool.ticker, token),
                    );
                }
            }
            PoolAction::Withdraw => {
                let total = format!(
                    "The pool has {} shares in total.",
                    crate::core::group_thousands(pool.total_lp_shares)
                );
                let lp = st.lp.trim().parse::<u64>().ok().filter(|v| *v > 0);
                let over = lp.is_some_and(|v| v > pool.total_lp_shares);
                widgets::amount_full(
                    ui,
                    pal,
                    "Pool shares",
                    &mut st.lp,
                    "shares",
                    &total,
                    over.then_some("More than the pool has"),
                    false,
                );
                let lp = st.lp.trim().parse::<u64>().ok().filter(|v| *v > 0);
                let share = |r: u64, v: u64| {
                    ((r as u128 * v as u128) / pool.total_lp_shares.max(1) as u128) as u64
                };
                let back = |v: u64| {
                    format!(
                        "{} + {}",
                        format_xcr_bits(share(pool.reserve_xcr.bits(), v), false),
                        format_units(share(pool.reserve_asset, v), &pool.ticker, false)
                    )
                };
                if let Some(v) = lp.filter(|v| *v <= pool.total_lp_shares) {
                    widgets::kv(
                        ui,
                        pal,
                        "You get about",
                        TextRole::Body.text(back(v)).color(pal.text),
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
                if widgets::primary(ui, pal, label, can).clicked()
                    && let Some(v) = lp
                {
                    st.lp.clear();
                    review = Some(
                        Review::new(
                            "You're withdrawing from a pool",
                            "Withdraw",
                            Command::RemoveLiquidity {
                                asset_id: pool.asset_id,
                                ticker: pool.ticker.clone(),
                                lp_shares: v,
                            },
                        )
                        .summary(format!(
                            "You take {} shares out of the XCR / {} pool.",
                            crate::core::group_thousands(v),
                            pool.ticker
                        ))
                        .total("You get about", back(v)),
                    );
                }
            }
        }
    });
    review
}

/// The Safety Vault. It's a lock the app keeps on this phone, not a transaction, so its actions
/// apply at once: putting money in is reversible after 24 hours, taking it out waits 24 hours
/// and can be cancelled.
fn vault(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, st: &mut State) {
    let theme = widgets::th(ui, pal);
    let busy = snap.busy.is_some();
    let _ = Card::new().show(ui, &theme, |ui| {
        ui.horizontal(|ui| {
            ui.label(Icon::Vault.text(20.0, xcr_ui::IconStyle::Regular).color(pal.primary));
            widgets::label(ui, pal, "In the vault");
        });
        ui.label(
            TextRole::Display
                .text(snap.show(snap.total_in_vault()))
                .font(egui::FontId::new(32.0, Weight::Semibold.family()))
                .color(pal.text),
        );
        widgets::note(
            ui,
            pal,
            "Savings you can't spend on impulse, or have taken from an unlocked phone. Taking money out waits 24 hours, and you can cancel any time before then. This lock is kept by the app on this phone.",
        );
    });

    if !snap.vault.pending.is_empty() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        let _ = Card::new()
            .title("Waiting to unlock")
            .show(ui, &theme, |ui| {
                for w in &snap.vault.pending {
                    let left = w.unlock_at_ms.saturating_sub(now) / 1000;
                    let done = 1.0
                        - (w.unlock_at_ms.saturating_sub(now) as f32
                            / snap.vault.timelock_ms.max(1) as f32)
                            .clamp(0.0, 1.0);
                    let amount = snap.show(w.amount);
                    let chip = if left == 0 {
                        StatusChip::new(Tone::Success, Icon::Confirmed, "Unlocked")
                    } else {
                        StatusChip::new(
                            Tone::Warning,
                            Icon::Pending,
                            format!("Unlocks in {}", hours_minutes(left)),
                        )
                    };
                    let _ = ListRow::new(&amount)
                        .avatar(xcr_ui::Avatar::Icon(Icon::Vault, Tone::Info))
                        .chip(chip)
                        .static_row()
                        .show(ui, &theme);
                    ui.add(
                        egui::ProgressBar::new(done)
                            .desired_height(6.0)
                            .fill(pal.primary),
                    );
                    if left > 0 {
                        let b = Button::destructive("Cancel withdrawal")
                            .compact()
                            .blocked(busy.then_some("Please wait…"))
                            .show(ui, &theme);
                        if b.clicked() {
                            ctrl.send(Command::VaultUndo(w.id));
                        }
                    }
                    ui.add_space(xcr_ui::space::XS);
                }
                let _ = Banner::warning("Didn't start one of these?")
                    .message("Cancel it, then lock your wallet and change your passcode.")
                    .show(ui, &theme);
            });
    }

    let _ = Card::new().title("Move money").show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
        let available = format!("Available: {}", snap.show(snap.available()));
        let dep = parse_decimal_xcr(st.deposit.trim()).filter(|a| !a.is_zero());
        let fee_amt = xcr_types::Amount::from_bits(xcr_types::MIN_BASE_FEE_BITS);
        let max_dep = snap
            .available()
            .checked_sub(fee_amt)
            .unwrap_or(xcr_types::Amount::ZERO);
        let over = dep.is_some_and(|a| a.saturating_add(fee_amt) > snap.available());
        let (_, max) = widgets::amount_full(
            ui,
            pal,
            "Into the vault",
            &mut st.deposit,
            "XCR",
            &available,
            over.then_some("That's more than you have available"),
            true,
        );
        if max {
            st.deposit = plain_xcr(max_dep.bits());
        }
        let dep = parse_decimal_xcr(st.deposit.trim()).filter(|a| !a.is_zero());
        let (label, can) = if dep.is_none() {
            ("Enter an amount", false)
        } else if dep.is_some_and(|a| a.saturating_add(fee_amt) > snap.available()) {
            ("Not enough XCR", false)
        } else if busy {
            ("Please wait…", false)
        } else {
            ("Move into vault", true)
        };
        if widgets::primary(ui, pal, label, can).clicked()
            && let Some(a) = dep
        {
            ctrl.send(Command::VaultDeposit(a));
            st.deposit.clear();
        }

        widgets::row_divider(ui, pal, 0.0);
        let in_vault = format!("In the vault: {}", snap.show(snap.vault.balance));
        let wd = parse_decimal_xcr(st.withdraw.trim()).filter(|a| !a.is_zero());
        let over = wd.is_some_and(|a| a > snap.vault.balance);
        widgets::amount_full(
            ui,
            pal,
            "Out of the vault (after 24 hours)",
            &mut st.withdraw,
            "XCR",
            &in_vault,
            over.then_some("More than is in the vault"),
            false,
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
        let b = Button::secondary(label)
            .icon(Icon::Timer)
            .blocked((!can).then_some(label))
            .full_width()
            .show(ui, &theme);
        if b.clicked()
            && let Some(a) = wd
        {
            ctrl.send(Command::VaultWithdraw(a));
            st.withdraw.clear();
        }
    });
}
