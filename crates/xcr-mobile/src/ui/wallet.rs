//! Home: balance, quick actions, holdings and recent activity.

use egui::{RichText, Ui};

use super::Tab;
use super::theme::{CAPTION, DISPLAY, Palette, SPACE_S, SUBHEAD};
use super::widgets::{self, Leading};
use crate::core::{
    Command, Controller, Network, Snapshot, format_units, format_xcr_bits, xcr_parts,
};

pub fn show(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, nav: &mut Option<Tab>) {
    let hide = snap.hide_figures;
    let loading = snap.last_sync.is_none();

    // Balance and quick actions.
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.spacing_mut().item_spacing.y = SPACE_S;
        ui.label(
            RichText::new("Total balance")
                .size(SUBHEAD)
                .color(pal.muted),
        );
        if loading {
            widgets::skeleton(ui, pal, 200.0, 40.0);
        } else if hide {
            ui.label(
                RichText::new("••••••")
                    .size(DISPLAY)
                    .strong()
                    .color(pal.text),
            );
        } else {
            let (whole, frac) = xcr_parts(snap.portfolio_value_bits());
            widgets::display_amount(ui, pal, &whole, &frac, "XCR", DISPLAY);
        }
        ui.horizontal_wrapped(|ui| {
            chip(
                ui,
                pal,
                &format!("Available {}", snap.show(snap.available())),
            );
            if !snap.total_in_vault().is_zero() {
                chip(
                    ui,
                    pal,
                    &format!("In vault {}", snap.show(snap.total_in_vault())),
                );
            }
        });
        // Money a sender can still cancel is never in the balance; it's shown apart.
        let incoming = snap.cancellable.incoming_total();
        if !incoming.is_zero() {
            chip(
                ui,
                pal,
                &format!("On the way {} · not yet yours", snap.show(incoming)),
            );
        }
        ui.add_space(SPACE_S);
        let w = ui.available_width() / 4.0;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            for (tab, icon, label) in [
                (Tab::Send, "⬆", "Send"),
                (Tab::Receive, "⬇", "Receive"),
                (Tab::Trade, "🔀", "Swap"),
                (Tab::Invest, "📈", "Invest"),
            ] {
                if widgets::quick_action(ui, pal, icon, label, w).clicked() {
                    *nav = Some(tab);
                }
            }
        });
        // A new practice wallet that never got its starter coins can ask again.
        if snap.network == Network::Testnet && !loading && snap.balance.is_zero() {
            ui.add_space(SPACE_S);
            if widgets::secondary(ui, pal, "Get 25 practice XCR").clicked() {
                ctrl.send(Command::GetPracticeCoins);
            }
        }
    });

    // Together: held payments, group pledges, burn receipts and polls.
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        if widgets::list_row(
            ui,
            pal,
            Leading::Icon("👥", pal.blue, pal.tint),
            "Together",
            "Hold a payment, pool money, burn with a receipt",
            "›",
            None,
        )
        .clicked()
        {
            *nav = Some(Tab::Together);
        }
        // Offline: pay and get paid with no internet, send through someone else's connection.
        if widgets::list_row(
            ui,
            pal,
            Leading::Icon("📴", pal.blue, pal.tint),
            "Offline",
            "Pay and get paid with no internet",
            "›",
            None,
        )
        .clicked()
        {
            *nav = Some(Tab::Offline);
        }
    });
    if super::family::wallet_row(ui, pal) {
        *nav = Some(Tab::Family);
    }

    // Earn: phone mining while charging.
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        let sub = match &snap.mining.decision {
            Some(crate::core::mining::Decision::Run) => "Mining now",
            _ if snap.mining.prefs.enabled => "On: mines while charging",
            _ => "Earn XCR while your phone charges",
        };
        if widgets::list_row(
            ui,
            pal,
            Leading::Icon("⛏", pal.green, pal.tint),
            "Earn",
            sub,
            "›",
            None,
        )
        .clicked()
        {
            *nav = Some(Tab::Earn);
        }
    });

    // Holdings.
    widgets::group_header(ui, pal, "Holdings");
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.spacing_mut().item_spacing.y = 0.0;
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
            widgets::row_divider(ui, pal, 52.0);
            let (value, price) = match snap.market.mid_price_bits(&a.asset_id) {
                Some(p) => (
                    format!(
                        "≈ {}",
                        format_xcr_bits(p.saturating_mul(a.owner_balance), hide)
                    ),
                    format!("{} each", format_xcr_bits(p, false)),
                ),
                None => (String::from("No price yet"), String::from("Not traded yet")),
            };
            if widgets::list_row(
                ui,
                pal,
                Leading::Avatar(&a.ticker),
                &a.ticker,
                &price,
                &format_units(a.owner_balance, &a.ticker, hide),
                Some((&value, pal.muted)),
            )
            .clicked()
            {
                *nav = Some(Tab::Trade);
            }
        }
    });

    // Activity.
    widgets::group_header(ui, pal, "Recent activity");
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.spacing_mut().item_spacing.y = 0.0;
        if snap.activity.is_empty() {
            widgets::empty_state(
                ui,
                pal,
                "🕘",
                "No activity yet",
                "Payments you send and receive will show up here.",
            );
        }
        for (i, a) in snap.activity.iter().take(8).enumerate() {
            if i > 0 {
                widgets::row_divider(ui, pal, 52.0);
            }
            let (icon, fg, kind) = if !a.ok {
                ("⚠", pal.red, "Didn't go through")
            } else if a.text.starts_with("Received") {
                ("⬇", pal.green, "")
            } else if a.text.starts_with("Sent") {
                ("⬆", pal.blue, "")
            } else if a.text.starts_with("Swap") {
                ("🔀", pal.blue, "")
            } else {
                ("•", pal.muted, "")
            };
            widgets::list_row(
                ui,
                pal,
                Leading::Icon(icon, fg, pal.tint),
                &a.text,
                kind,
                "",
                None,
            );
        }
    });

    let status = match (snap.online, snap.last_sync) {
        (true, Some(t)) => format!(
            "{} · updated {} · epoch {}",
            snap.network.label(),
            ago(t.elapsed().as_secs()),
            crate::core::group_thousands(snap.epoch)
        ),
        (true, None) => format!("{} · syncing…", snap.network.label()),
        (false, _) => format!("{} · offline, retrying", snap.network.label()),
    };
    ui.vertical_centered(|ui| {
        ui.label(RichText::new(status).size(CAPTION).color(pal.muted));
    });
}

fn chip(ui: &mut Ui, pal: &Palette, text: &str) {
    egui::Frame::NONE
        .fill(pal.input)
        .corner_radius(255)
        .inner_margin(egui::Margin::symmetric(10, 5))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(SUBHEAD - 1.0).color(pal.text));
        });
}

fn ago(secs: u64) -> String {
    match secs {
        0..=4 => String::from("just now"),
        5..=59 => format!("{secs}s ago"),
        _ => format!("{}m ago", secs / 60),
    }
}
