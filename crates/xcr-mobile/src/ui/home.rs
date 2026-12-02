//! Home (`docs/DESIGN.md` §7): the balance card and quick actions, the things that need you,
//! holdings, and recent activity grouped by day.

use egui::{Ui, Vec2};
use xcr_cli::swaps::FiatStep;
use xcr_ui::{
    ActivityKind, ActivityRow, BalanceCard, Banner, Card, Icon, QuickAction, StatusChip,
    day_header, skeleton_block,
};

use super::theme::Palette;
use super::widgets::{self, Leading};
use super::{Go, Route, TradeScreen, wallet_move};
use crate::core::{
    Activity, Command, Controller, Network, Snapshot, format_units, format_xcr_bits, xcr_parts,
};

/// Rows of activity on Home; "See all" opens the rest.
const HOME_ACTIVITY: usize = 5;

#[allow(clippy::too_many_arguments)]
pub fn show(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    wm: &mut wallet_move::State,
    can_scan: bool,
    nav: &mut Option<Go>,
) {
    let theme = widgets::th(ui, pal);
    balance(ui, pal, snap, ctrl, can_scan, nav);
    needs_you(ui, pal, snap, ctrl, nav);
    wallet_move::show(ui, pal, snap, ctrl, wm);

    // Holdings.
    let _ = Card::new().title("Holdings").show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        let hide = snap.hide_figures;
        widgets::list_row(
            ui,
            pal,
            Leading::Brand,
            "Credits",
            "XCR",
            &snap.show(snap.balance),
            None,
        );
        for a in snap.market.assets.iter().filter(|a| a.owner_balance > 0) {
            let detail = match snap.market.mid_price_bits(&a.asset_id) {
                Some(p) => format!(
                    "≈ {}",
                    format_xcr_bits(p.saturating_mul(a.owner_balance), hide)
                ),
                None => String::from("Not traded yet"),
            };
            let units = format_units(a.owner_balance, &a.ticker, hide);
            if widgets::list_row(
                ui,
                pal,
                Leading::Token(&a.ticker),
                &a.ticker,
                "Token on Credits",
                &units,
                Some(&detail),
            )
            .clicked()
            {
                *nav = Some(Go::Swap);
            }
        }
    });

    activity(ui, pal, snap, HOME_ACTIVITY, nav);
}

/// The balance card: total, available vs. in vault, the eye, and Send / Receive / Swap / Scan.
fn balance(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    can_scan: bool,
    nav: &mut Option<Go>,
) {
    let theme = widgets::th(ui, pal);
    if snap.last_sync.is_none() && snap.balance.is_zero() {
        // Still loading: a skeleton in the card's shape.
        let w = ui.available_width();
        let _ = skeleton_block(
            ui,
            &theme,
            Vec2::new(w, 220.0),
            xcr_ui::radius::BALANCE_CARD,
        );
        return;
    }
    let (whole, frac) = xcr_parts(snap.portfolio_value_bits());
    let amount = format!("{whole}{frac}");
    let available = snap.show(snap.available());
    let vault = snap.show(snap.total_in_vault());
    // Money a sender can still cancel is never in the balance; it's shown apart.
    let incoming = snap.cancellable.incoming_total();
    let on_the_way = snap.show(incoming);
    let mut breakdown: Vec<(&str, &str)> = vec![("Available", available.as_str())];
    if !snap.total_in_vault().is_zero() {
        breakdown.push(("In vault", vault.as_str()));
    }
    if !incoming.is_zero() {
        breakdown.push(("On the way", on_the_way.as_str()));
    }
    let actions: &[QuickAction] = if can_scan {
        &QuickAction::HOME
    } else {
        &QuickAction::HOME[..3]
    };
    let mut hidden = snap.hide_figures;
    let r = BalanceCard::new(&amount, "XCR")
        .label("Total balance")
        .breakdown(&breakdown)
        .actions(actions)
        .show(ui, &theme, &mut hidden);
    if r.hide_toggled {
        ctrl.send(Command::SetHideFigures(hidden));
    }
    if let Some(i) = r.action {
        *nav = Some(match actions[i].label {
            "Send" => Go::Send,
            "Receive" => Go::Receive,
            "Swap" => Go::Swap,
            _ => Go::Scan,
        });
    }
}

/// Things that need you, most urgent first. Each is specific and has one action.
fn needs_you(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, nav: &mut Option<Go>) {
    let theme = widgets::th(ui, pal);
    super::safety::live_veto_banner(ui, pal, snap, ctrl);
    // Offline: say so where the money is, and point at paying without a connection.
    if !snap.online {
        let b = Banner::warning("You're offline")
            .icon(Icon::Offline)
            .message(
                "Balances are from the last update. You can still pay nearby from your offline \
                 allowance.",
            )
            .action("Pay offline")
            .show(ui, &theme);
        if b.action_clicked {
            *nav = Some(Go::Push(Route::Offline));
        }
    }
    if !snap.backup_confirmed {
        let b = Banner::warning("Back up your recovery phrase")
            .message("Without it, nobody can restore this wallet if you lose your phone.")
            .action("Back up now")
            .show(ui, &theme);
        if b.action_clicked {
            *nav = Some(Go::Push(Route::Backup));
        }
    }

    let me = snap.address;
    let cash_waiting = snap
        .fiat
        .escrows
        .iter()
        .filter(|e| {
            matches!(
                e.step_for(&me),
                FiatStep::BuyerPays | FiatStep::SellerReleases
            )
        })
        .count();
    if cash_waiting > 0 {
        let title = if cash_waiting == 1 {
            String::from("A cash trade is waiting for you")
        } else {
            format!("{cash_waiting} cash trades are waiting for you")
        };
        let b = Banner::info(&title)
            .icon(Icon::Bank)
            .message("Pay the seller, or release the XCR once their money has arrived.")
            .action("Open trades")
            .show(ui, &theme);
        if b.action_clicked {
            *nav = Some(Go::Trade(TradeScreen::CashTrades));
        }
    }

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);
    if let Some(w) = snap.vault.pending.iter().min_by_key(|w| w.unlock_at_ms) {
        let left = w.unlock_at_ms.saturating_sub(now_ms) / 1000;
        let (title, tone_ready) = if left == 0 {
            (format!("{} is out of the vault", snap.show(w.amount)), true)
        } else {
            (
                format!(
                    "Vault withdrawal of {} unlocks in {}",
                    snap.show(w.amount),
                    hours_minutes(left)
                ),
                false,
            )
        };
        let b = if tone_ready {
            Banner::new(xcr_ui::Tone::Success, &title)
        } else {
            Banner::info(&title).icon(Icon::Vault)
        };
        let b = b
            .message("Didn't start it? Cancel it in the Safety Vault.")
            .action("Open the vault")
            .show(ui, &theme);
        if b.action_clicked {
            *nav = Some(Go::Vault);
        }
    }

    // Money on its way that the sender can still cancel.
    let incoming = snap.cancellable.incoming_total();
    if !incoming.is_zero() {
        let title = format!("{} on its way to you", snap.show(incoming));
        let b = Banner::info(&title)
            .icon(Icon::Pending)
            .message("The sender can still cancel it, so it isn't yours yet.")
            .action("See when it's final")
            .show(ui, &theme);
        if b.action_clicked {
            *nav = Some(Go::Send);
        }
    }

    // Held payments nobody claimed in time.
    let now = now_unix();
    let take_back = snap
        .together
        .held
        .iter()
        .filter(|h| h.can_take_back(now))
        .count();
    if take_back > 0 {
        let title = if take_back == 1 {
            String::from("A held payment to take back")
        } else {
            format!("{take_back} held payments to take back")
        };
        let b = Banner::warning(&title)
            .icon(Icon::Held)
            .message("Nobody claimed it in time, so the money can come back to you.")
            .action("Open Together")
            .show(ui, &theme);
        if b.action_clicked {
            *nav = Some(Go::Push(Route::Together));
        }
    }

    // A new practice wallet that never got its starter coins can ask again.
    if snap.network == Network::Testnet && snap.last_sync.is_some() && snap.balance.is_zero() {
        let b = Banner::info("Get 25 practice XCR")
            .message("Free coins for the practice network, to try sending and swapping.")
            .action("Get practice XCR")
            .show(ui, &theme);
        if b.action_clicked {
            ctrl.send(Command::GetPracticeCoins);
        }
    }
}

/// "3 h 20 min", "45 min".
pub fn hours_minutes(secs: u64) -> String {
    let (h, m) = (secs / 3600, (secs % 3600) / 60);
    match h {
        0 => format!("{} min", m.max(1)),
        _ if m == 0 => format!("{h} h"),
        _ => format!("{h} h {m} min"),
    }
}

/// Recent activity grouped by day, `limit` rows at most (all on the Activity screen).
pub fn activity(ui: &mut Ui, pal: &Palette, snap: &Snapshot, limit: usize, nav: &mut Option<Go>) {
    let theme = widgets::th(ui, pal);
    let more = limit < snap.activity.len();
    let card = if limit == usize::MAX {
        Card::new()
    } else if more {
        Card::new().title("Recent activity").action("See all")
    } else {
        Card::new().title("Recent activity")
    };
    let r = card.show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        if snap.activity.is_empty() {
            let receive = xcr_ui::EmptyState::new(
                Icon::Activity,
                "No activity yet",
                "Payments you send and receive show up here.",
            )
            .action("Receive XCR")
            .show(ui, &theme);
            if receive {
                *nav = Some(Go::Receive);
            }
            return;
        }
        let now = now_unix();
        let mut day = None;
        for a in snap.activity.iter().take(limit) {
            let d = a.at_unix / 86_400;
            if day != Some(d) {
                day = Some(d);
                let _ = day_header(ui, &theme, &day_label(d, now / 86_400));
            }
            let (kind, words, amount) = describe(a, snap.hide_figures);
            let time = time_label(a.at_unix, now);
            let mut row = ActivityRow::new(kind, &words, &time, &amount);
            if !a.ok {
                row = row.status(StatusChip::failed());
            }
            let _ = row.show(ui, &theme);
        }
    });
    if r.action_clicked {
        *nav = Some(Go::Push(Route::Activity));
    }
    if limit == usize::MAX {
        widgets::note(
            ui,
            pal,
            "Days and times are in UTC. The list keeps your last 40 events on this phone.",
        );
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// An activity line as a direction, words and a signed amount: "Sent 3 XCR to @maya" becomes
/// (Sent, "Sent to @maya", "−3 XCR").
fn describe(a: &Activity, hide: bool) -> (ActivityKind, String, String) {
    let t = a.text.as_str();
    let kind = if !a.ok {
        ActivityKind::Failed
    } else if t.starts_with("Received") {
        ActivityKind::Received
    } else if t.starts_with("Sent") {
        ActivityKind::Sent
    } else if t.starts_with("Swap") {
        ActivityKind::Swapped
    } else {
        ActivityKind::Other(Icon::Activity)
    };
    let sign = match kind {
        ActivityKind::Received => "+",
        ActivityKind::Sent => "−",
        _ => "",
    };
    if !a.ok || matches!(kind, ActivityKind::Swapped) {
        return (kind, t.to_owned(), String::new());
    }
    match split_amount(t) {
        Some((words, num, unit)) => {
            let amount = if hide {
                format!("•••• {unit}")
            } else {
                format!("{sign}{num} {unit}")
            };
            let words = if words == "Received a private payment" {
                String::from("Received privately")
            } else {
                words
            };
            (kind, words, amount)
        }
        None => (kind, t.to_owned(), String::new()),
    }
}

/// Finds "12.5 XCR" (a number then an upper-case unit) in `text`. Returns the words without
/// it (and without a dangling "of"), the number and the unit.
fn split_amount(text: &str) -> Option<(String, String, String)> {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    let i = tokens.windows(2).position(|w| {
        let n = w[0].trim_start_matches('+').replace(',', "");
        n.parse::<f64>().is_ok()
            && !w[1].is_empty()
            && w[1]
                .trim_end_matches(['.', ','])
                .chars()
                .all(|c| c.is_ascii_uppercase())
    })?;
    let num = tokens[i].trim_start_matches('+').to_owned();
    let unit = tokens[i + 1].trim_end_matches(['.', ',']).to_owned();
    let mut words: Vec<&str> = tokens[..i].to_vec();
    if words.last() == Some(&"of") {
        words.pop();
    }
    words.extend_from_slice(&tokens[i + 2..]);
    Some((words.join(" "), num, unit))
}

/// "Today", "Yesterday", or "Mon 30 Nov" for a day number (days since 1970-01-01, UTC).
fn day_label(day: u64, today: u64) -> String {
    match today.saturating_sub(day) {
        0 => String::from("Today"),
        1 => String::from("Yesterday"),
        _ => {
            const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
            const MONTHS: [&str; 12] = [
                "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
            ];
            let (_, m, d) = civil_from_days(day as i64);
            format!(
                "{} {d} {}",
                WEEKDAYS[(day % 7) as usize],
                MONTHS[(m - 1) as usize]
            )
        }
    }
}

/// "12 min ago" today, otherwise the UTC clock time.
fn time_label(at: u64, now: u64) -> String {
    let ago = now.saturating_sub(at);
    if ago < 60 {
        String::from("Just now")
    } else if ago < 3600 {
        format!("{} min ago", ago / 60)
    } else if at / 86_400 == now / 86_400 {
        format!("{} h ago", ago / 3600)
    } else {
        format!("{:02}:{:02} UTC", (at % 86_400) / 3600, (at % 3600) / 60)
    }
}

/// Year, month (1–12) and day from days since 1970-01-01 (Howard Hinnant's algorithm).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amounts_come_out_of_activity_words() {
        let a = |text: &str| Activity {
            text: text.into(),
            ok: true,
            at_unix: 0,
        };
        let (k, w, amt) = describe(&a("Sent 3 XCR to @maya"), false);
        assert!(matches!(k, ActivityKind::Sent));
        assert_eq!((w.as_str(), amt.as_str()), ("Sent to @maya", "−3 XCR"));
        let (_, w, amt) = describe(&a("Received a private payment of 12.5 XCR"), false);
        assert_eq!(
            (w.as_str(), amt.as_str()),
            ("Received privately", "+12.5 XCR")
        );
        let (_, w, amt) = describe(&a("Received +100 XCR"), false);
        assert_eq!((w.as_str(), amt.as_str()), ("Received", "+100 XCR"));
        let (_, _, amt) = describe(&a("Received +100 XCR"), true);
        assert_eq!(amt, "•••• XCR");
    }

    #[test]
    fn days_read_naturally() {
        // 2026-11-30 is a Monday: day 20_787.
        assert_eq!(civil_from_days(20_787), (2026, 11, 30));
        assert_eq!(day_label(20_787, 20_787), "Today");
        assert_eq!(day_label(20_786, 20_787), "Yesterday");
        assert_eq!(day_label(20_787, 20_790), "Mon 30 Nov");
        assert_eq!(hours_minutes(3 * 3600 + 20 * 60), "3 h 20 min");
        assert_eq!(hours_minutes(45 * 60), "45 min");
        assert_eq!(time_label(1000, 1000 + 12 * 60), "12 min ago");
    }
}
