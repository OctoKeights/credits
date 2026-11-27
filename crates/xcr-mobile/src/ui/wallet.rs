//! Home screen: portfolio value, holdings and recent activity.

use egui::{RichText, Ui};

use super::theme::Palette;
use super::{Tab, widgets};
use crate::core::{Snapshot, format_units, format_xcr_bits};

pub fn show(ui: &mut Ui, pal: &Palette, snap: &Snapshot, nav: &mut Option<Tab>) {
    let hide = snap.hide_figures;

    pal.card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(RichText::new("Total portfolio").size(14.0).color(pal.muted));
        ui.label(
            RichText::new(format_xcr_bits(snap.portfolio_value_bits(), hide))
                .size(30.0)
                .strong()
                .color(pal.hero),
        );
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!("Available {}", snap.show(snap.available()))).size(14.0),
            );
            if !snap.total_in_vault().is_zero() {
                ui.label(
                    RichText::new(format!("· Vault {}", snap.show(snap.total_in_vault())))
                        .size(14.0)
                        .color(pal.muted),
                );
            }
        });
        ui.add_space(8.0);
        let gap = 8.0;
        let w = (ui.available_width() - gap * 3.0) / 4.0;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = gap;
            for (tab, icon, label) in [
                (Tab::Send, "⬆", "Send"),
                (Tab::Receive, "⬇", "Receive"),
                (Tab::Trade, "🔀", "Trade"),
                (Tab::Invest, "📈", "Invest"),
            ] {
                let b = egui::Button::new(RichText::new(format!("{icon}\n{label}")).size(14.0))
                    .corner_radius(12)
                    .min_size(egui::vec2(w, 60.0));
                if ui.add(b).clicked() {
                    *nav = Some(tab);
                }
            }
        });
    });

    ui.add_space(4.0);
    pal.card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::section_title(ui, pal, "Holdings");
        widgets::row(ui, pal, "XCR", "Credits", &snap.show(snap.balance));
        let mut any = false;
        for a in snap.market.assets.iter().filter(|a| a.owner_balance > 0) {
            any = true;
            ui.separator();
            let value = snap
                .market
                .mid_price_bits(&a.asset_id)
                .map(|p| {
                    format!(
                        "≈ {}",
                        format_xcr_bits(p.saturating_mul(a.owner_balance), hide)
                    )
                })
                .unwrap_or_else(|| String::from("no price yet"));
            widgets::row(
                ui,
                pal,
                &a.ticker,
                &value,
                &format_units(a.owner_balance, &a.ticker, hide),
            );
        }
        if !any {
            widgets::note(ui, pal, "Tokens you buy or receive show up here.");
        }
    });

    ui.add_space(4.0);
    pal.card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::section_title(ui, pal, "Activity");
        if snap.activity.is_empty() {
            widgets::note(
                ui,
                pal,
                "Nothing yet. Payments you send and receive appear here.",
            );
        }
        for a in snap.activity.iter().take(12) {
            let col = if a.ok { pal.text } else { pal.red };
            ui.add(egui::Label::new(RichText::new(&a.text).size(14.5).color(col)).wrap());
        }
    });

    ui.add_space(6.0);
    let status = match (snap.online, snap.last_sync) {
        (true, Some(t)) => format!(
            "{} · synced {}s ago · epoch {}",
            snap.network.label(),
            t.elapsed().as_secs(),
            snap.epoch
        ),
        (true, None) => format!("{} · syncing…", snap.network.label()),
        (false, _) => format!(
            "{} · can't reach the network, retrying",
            snap.network.label()
        ),
    };
    ui.vertical_centered(|ui| widgets::note(ui, pal, &status));
}
