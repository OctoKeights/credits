//! Home (`docs/DESIGN.md` §9): stat tiles across the top (portfolio, available, in vault,
//! earned), then activity and holdings on the left and what needs you, the market and the
//! earnings chart on the right. One column under 1100 px.

use eframe::egui;
use xcr_types::Amount;
use xcr_ui::{
    ActivityRow, Avatar, Change, EmptyState, Icon, ListRow, StatTile, StatusChip, Tone, Trend,
    space,
};

use crate::backend::{ActiveNetworkMode, format_countdown, format_vault_remaining};
use crate::kit;
use crate::nav::{Screen, Target};
use crate::shell::Cx;
use crate::updater::AutoUpdateStatus;
use crate::wallet_tab::{estimated_total_portfolio_xcr, reserved_in_orders_and_escrows};

use super::{event_line, number_and_unit};

#[derive(Default)]
pub struct HomeUi;

pub fn show(ui: &mut egui::Ui, cx: &mut Cx, _st: &mut HomeUi) {
    let th = cx.th;
    let mut go = None;
    kit::page_header(ui, &th, "Home", Screen::Home.blurb(), |ui| {
        if xcr_ui::Button::primary("Send")
            .icon(Icon::Send)
            .compact()
            .show(ui, &th)
            .clicked()
        {
            go = Some(Target::segment(Screen::Pay, 0));
        }
        if kit::secondary(ui, &th, Icon::Receive, "Receive").clicked() {
            go = Some(Target::segment(Screen::Pay, 1));
        }
        if kit::secondary(ui, &th, Icon::Swap, "Swap").clicked() {
            go = Some(Target::segment(Screen::Trade, 0));
        }
    });
    stat_tiles(ui, cx);
    ui.add_space(space::CARD_GAP);
    kit::split(
        ui,
        cx,
        |ui, cx| {
            activity_card(ui, cx);
            holdings_card(ui, cx);
        },
        |ui, cx| {
            needs_you_card(ui, cx);
            market_card(ui, cx);
            earnings_card(ui, cx);
        },
    );
    if go.is_some() {
        cx.go = go;
    }
}

fn stat_tiles(ui: &mut egui::Ui, cx: &mut Cx) {
    let th = cx.th;
    let snap = cx.snap;
    let portfolio = estimated_total_portfolio_xcr(snap);
    let available = snap.available_wallet_balance();
    let vault = snap.total_in_vault();
    let (p_n, unit) = number_and_unit(snap, portfolio);
    let (a_n, _) = number_and_unit(snap, available);
    let (v_n, _) = number_and_unit(snap, vault);
    let (e_n, _) = number_and_unit(snap, snap.session_earned);
    let spark: Vec<f32> = snap.balance_history.iter().map(|v| *v as f32).collect();
    let reserved = reserved_in_orders_and_escrows(snap);

    let vault_change = match snap.vault.pending.iter().min_by_key(|w| w.unlock_at_ms) {
        Some(w) => Change::new(Trend::Flat, format_vault_remaining(w.unlock_at_ms)),
        None => Change::new(Trend::Flat, "24-hour withdrawals"),
    };
    let avail_change = if reserved.is_zero() {
        Change::new(Trend::Flat, "Ready to spend")
    } else {
        Change::new(
            Trend::Flat,
            format!("{} in orders", snap.display_amount(reserved)),
        )
    };
    let earned_change = if snap.earning_enabled {
        Change::new(Trend::Up, "Since Credits opened")
    } else {
        Change::new(Trend::Flat, "Earning is paused")
    };
    let tiles = |ui: &mut egui::Ui, i: usize| -> egui::Response {
        match i {
            0 => {
                let mut t = StatTile::new("Portfolio", &p_n)
                    .unit(unit)
                    .icon(Icon::Wallet, Tone::Info);
                if spark.len() > 1 && !snap.hide_figures {
                    t = t.sparkline(&spark);
                }
                t.show(ui, &th)
            }
            1 => StatTile::new("Available", &a_n)
                .unit(unit)
                .change(avail_change.clone())
                .icon(Icon::Coins, Tone::Success)
                .show(ui, &th),
            2 => StatTile::new("In vault", &v_n)
                .unit(unit)
                .change(vault_change.clone())
                .icon(Icon::Vault, Tone::Warning)
                .show(ui, &th),
            _ => StatTile::new("Earned this session", &e_n)
                .unit(unit)
                .change(earned_change.clone())
                .icon(Icon::Earn, Tone::Success)
                .show(ui, &th),
        }
    };
    let mut clicked = None;
    let mut track = |r: egui::Response, i: usize, ui: &mut egui::Ui| {
        let r = ui.interact(
            r.rect,
            egui::Id::new(("home_tile", i)),
            egui::Sense::click(),
        );
        if r.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        if r.clicked() {
            clicked = Some(i);
        }
    };
    if ui.available_width() >= 900.0 {
        kit::columns(ui, 4, |c| {
            for (i, col) in c.iter_mut().enumerate() {
                let r = tiles(col, i);
                track(r, i, col);
            }
        });
    } else {
        for row in 0..2 {
            kit::columns(ui, 2, |c| {
                for (j, col) in c.iter_mut().enumerate() {
                    let i = row * 2 + j;
                    let r = tiles(col, i);
                    track(r, i, col);
                }
            });
            ui.add_space(space::CARD_GAP);
        }
    }
    cx.go = match clicked {
        Some(1) => Some(Target::segment(Screen::Pay, 0)),
        Some(2) => Some(Target::segment(Screen::Grow, 0)),
        Some(3) => Some(Target::screen(Screen::Mining)),
        _ => cx.go,
    };
}

fn activity_card(ui: &mut egui::Ui, cx: &mut Cx) {
    let th = cx.th;
    let snap = cx.snap;
    let (_, all) = kit::card_with_action(ui, &th, "Recent activity", "See all", |ui| {
        if snap.recent_events.is_empty() {
            EmptyState::new(
                Icon::Activity,
                "No activity yet",
                "Payments, trades and your 60-second earnings show up here.",
            )
            .show(ui, &th);
            return;
        }
        xcr_ui::day_header(ui, &th, "This session");
        for ev in snap.recent_events.iter().take(6) {
            let e = event_line(ev, snap.hide_figures);
            let mut row = ActivityRow::new(e.kind, &e.words, e.what, &e.amount);
            if let Some(c) = e.chip {
                row = row.status(c);
            }
            row.show(ui, &th);
        }
    });
    if all {
        cx.go = Some(Target::screen(Screen::Activity));
    }
}

fn holdings_card(ui: &mut egui::Ui, cx: &mut Cx) {
    let th = cx.th;
    let snap = cx.snap;
    let mut go = None;
    kit::card(ui, &th, "Holdings", |ui| {
        let row = |ui: &mut egui::Ui, avatar: Avatar, title: &str, sub: &str, value: String| {
            ListRow::new(title)
                .avatar(avatar)
                .subtitle(sub)
                .value(&value)
                .chevron()
                .show(ui, &th)
        };
        if row(
            ui,
            Avatar::Token("XCR".into()),
            "Credits",
            "Available to spend",
            snap.display_amount(snap.available_wallet_balance()),
        )
        .clicked()
        {
            go = Some(Target::segment(Screen::Pay, 0));
        }
        let vault = snap.total_in_vault();
        let vault_sub = match snap.vault.pending.iter().min_by_key(|w| w.unlock_at_ms) {
            Some(w) => format_vault_remaining(w.unlock_at_ms),
            None => String::from("24-hour withdrawals"),
        };
        if row(
            ui,
            Avatar::Icon(Icon::Vault, Tone::Warning),
            "Safety Vault",
            &vault_sub,
            snap.display_amount(vault),
        )
        .clicked()
        {
            go = Some(Target::segment(Screen::Grow, 0));
        }
        let reserved = reserved_in_orders_and_escrows(snap);
        if !reserved.is_zero()
            && row(
                ui,
                Avatar::Icon(Icon::Pending, Tone::Neutral),
                "In orders and trades",
                "Comes back if a trade doesn't happen",
                snap.display_amount(reserved),
            )
            .clicked()
        {
            go = Some(Target::segment(Screen::Trade, 1));
        }
        for a in snap.exchange.assets.iter().filter(|a| a.owner_balance > 0) {
            let value = if snap.hide_figures {
                format!("•••• {}", a.ticker)
            } else {
                format!(
                    "{} {}",
                    xcr_types::group_thousands(a.owner_balance),
                    a.ticker
                )
            };
            let sub = match snap.exchange.mid_price_bits(&a.asset_id) {
                Some(mid) => format!(
                    "\u{2248} {}",
                    snap.display_amount(Amount::from_bits(
                        (u128::from(a.owner_balance) * u128::from(mid)).min(u128::from(u64::MAX))
                            as u64
                    ))
                ),
                None => String::from("No price yet"),
            };
            if row(ui, Avatar::Token(a.ticker.clone()), &a.ticker, &sub, value).clicked() {
                cx.send(crate::backend::UserCommand::SelectExchangeAsset(a.asset_id));
                go = Some(Target::segment(Screen::Trade, 0));
            }
        }
    });
    if go.is_some() {
        cx.go = go;
    }
}

/// Things that need the user, most urgent first. Empty when there's nothing: no nagging.
fn needs_you_card(ui: &mut egui::Ui, cx: &mut Cx) {
    let th = cx.th;
    let snap = cx.snap;
    let now = kit::now_unix();
    let mut items: Vec<(Icon, Tone, String, String, Target)> = Vec::new();
    if snap.legacy.pending_claim_epoch().is_some() {
        items.push((
            Icon::Warning,
            Tone::Danger,
            String::from("Legacy claim started on your wallet"),
            String::from(
                "Someone started a Legacy claim — open Security and recovery to cancel it immediately.",
            ),
            Target::screen(Screen::Security),
        ));
    }
    if snap.seed_outdated {
        items.push((
            Icon::Warning,
            Tone::Danger,
            String::from("Move to a new wallet"),
            String::from("This wallet was made by an older version and can be guessed."),
            Target::screen(Screen::Security),
        ));
    }
    if matches!(snap.update_status, AutoUpdateStatus::StagedReady { .. }) {
        items.push((
            Icon::Download,
            Tone::Info,
            String::from("Update ready"),
            String::from("Restart Credits to finish updating."),
            Target::screen(Screen::Settings),
        ));
    }
    let take_back = snap
        .together
        .held
        .iter()
        .filter(|h| h.can_take_back(now))
        .count();
    if take_back > 0 {
        items.push((
            Icon::Held,
            Tone::Warning,
            format!(
                "{take_back} held payment{} to take back",
                if take_back == 1 { "" } else { "s" }
            ),
            String::from("Nobody claimed them in time."),
            Target::screen(Screen::Together),
        ));
    }
    let incoming = snap.cancellable.incoming_total();
    if !incoming.is_zero() {
        items.push((
            Icon::Pending,
            Tone::Info,
            format!("{} on its way to you", snap.display_amount(incoming)),
            String::from("The sender can still cancel it. It isn't yours yet."),
            Target::segment(Screen::Pay, 0),
        ));
    }
    if let Some(w) = snap.vault.pending.iter().min_by_key(|w| w.unlock_at_ms) {
        items.push((
            Icon::Vault,
            Tone::Warning,
            String::from("Vault withdrawal on its way"),
            format!(
                "{}: {}. Cancel it if you didn't start it.",
                snap.display_amount(w.amount),
                format_vault_remaining(w.unlock_at_ms)
            ),
            Target::segment(Screen::Grow, 0),
        ));
    }
    if !snap.node_online {
        items.push((
            Icon::Offline,
            Tone::Warning,
            String::from("Not connected yet"),
            String::from("Credits is looking for other computers on the network."),
            Target::screen(Screen::Node),
        ));
    }
    let mut go = None;
    kit::card(ui, &th, "Needs you", |ui| {
        if items.is_empty() {
            kit::status_line(
                ui,
                &th,
                Tone::Success,
                Icon::Confirmed,
                "Nothing needs you right now.",
            );
            return;
        }
        for (icon, tone, title, sub, target) in &items {
            if ListRow::new(title)
                .avatar(Avatar::Icon(*icon, *tone))
                .subtitle(sub)
                .chevron()
                .show(ui, &th)
                .clicked()
            {
                go = Some(*target);
            }
        }
    });
    if go.is_some() {
        cx.go = go;
    }
}

fn market_card(ui: &mut egui::Ui, cx: &mut Cx) {
    let th = cx.th;
    let snap = cx.snap;
    let ex = &snap.exchange;
    let mut go = None;
    let (_, open) = kit::card_with_action(ui, &th, "Market", "Trade", |ui| {
        let listed: Vec<_> = ex.assets.iter().take(5).collect();
        if listed.is_empty() {
            kit::para(ui, &th, "No tokens are listed on this network yet.");
            return;
        }
        for a in listed {
            let price = ex
                .mid_price_bits(&a.asset_id)
                .map(|m| snap.display_amount(Amount::from_bits(m)));
            let pool = ex.pool_for(&a.asset_id);
            let sub = match pool {
                Some(p) => format!("Pool holds {}", snap.display_amount(p.reserve_xcr)),
                None => String::from("Order book only"),
            };
            let mut row = ListRow::new(&a.ticker)
                .avatar(Avatar::Token(a.ticker.clone()))
                .subtitle(&sub);
            let value = price.unwrap_or_default();
            if value.is_empty() {
                row = row.chip(StatusChip::new(Tone::Neutral, Icon::Waiting, "No price"));
            } else {
                row = row.value(&value).detail("per token");
            }
            if row.chevron().show(ui, &th).clicked() {
                cx.send(crate::backend::UserCommand::SelectExchangeAsset(a.asset_id));
                go = Some(Target::segment(Screen::Trade, 0));
            }
        }
    });
    if open {
        go = Some(Target::segment(Screen::Trade, 0));
    }
    if go.is_some() {
        cx.go = go;
    }
}

fn earnings_card(ui: &mut egui::Ui, cx: &mut Cx) {
    let th = cx.th;
    let snap = cx.snap;
    let (_, open) = kit::card_with_action(ui, &th, "Balance and earnings", "Mining", |ui| {
        kit::area_chart(
            ui,
            &th,
            &snap.balance_history,
            120.0,
            snap.hide_figures,
            "XCR",
            "Your balance appears here after the first few minutes.",
        );
        ui.add_space(space::XS);
        let secs_left = 60u64.saturating_sub(snap.last_epoch_change.elapsed().as_secs());
        if snap.earning_enabled {
            kit::kv(
                ui,
                &th,
                "Next payout",
                &format!("In about {secs_left} s (epoch {})", snap.epoch + 1),
            );
        } else {
            kit::kv(ui, &th, "Next payout", "Earning is paused");
        }
        if snap.active_mode == ActiveNetworkMode::PracticeTestnet && snap.seconds_to_mainnet > 0 {
            kit::kv(
                ui,
                &th,
                "Mainnet starts in",
                &format_countdown(snap.seconds_to_mainnet),
            );
        }
    });
    if open {
        cx.go = Some(Target::screen(Screen::Mining));
    }
}
