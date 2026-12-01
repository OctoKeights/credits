//! **Earn**: phone mining while charging. An on/off switch, the conditions, what the phone is
//! doing now, and an honest account of what it costs. Opened from the Wallet screen.

use egui::{RichText, Ui};

use super::theme::{BODY, CAPTION, Palette, SPACE_S, SUBHEAD};
use super::widgets::{self, Tone};
use crate::core::mining::{Decision, DeviceReading, Intensity, MiningPrefs, MiningView};
use crate::core::{Command, Controller, Network, Snapshot};

fn row(ui: &mut Ui, pal: &Palette, title: &str, sub: &str, control: impl FnOnce(&mut Ui)) {
    ui.horizontal(|ui| {
        ui.set_min_height(52.0);
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 1.0;
            ui.label(RichText::new(title).size(BODY).color(pal.text));
            if !sub.is_empty() {
                ui.label(RichText::new(sub).size(CAPTION + 1.0).color(pal.text_muted));
            }
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), control);
    });
}

/// The status line at the top: what the phone is doing and why.
fn status(view: &MiningView) -> (String, bool) {
    match &view.decision {
        Some(Decision::Run) => ("Mining now".into(), true),
        Some(Decision::Pause(why)) => (why.explain(), false),
        None if view.prefs.enabled => ("Starting…".into(), false),
        None => ("Phone mining is off".into(), false),
    }
}

fn yes_no(v: Option<bool>, yes: &str, no: &str) -> String {
    match v {
        Some(true) => yes.into(),
        Some(false) => no.into(),
        None => "Not reported".into(),
    }
}

fn reading_rows(ui: &mut Ui, pal: &Palette, r: &DeviceReading) {
    widgets::kv(
        ui,
        pal,
        "Charger",
        yes_no(r.charging, "Plugged in", "Unplugged"),
    );
    widgets::kv(
        ui,
        pal,
        "Network",
        yes_no(r.unmetered_network, "Wi-Fi or unmetered", "Mobile data"),
    );
    widgets::kv(
        ui,
        pal,
        "Battery",
        r.battery_percent
            .map_or_else(|| "Not reported".into(), |p| format!("{p}%")),
    );
    let heat = match (r.temperature_c, r.heat_stress) {
        (Some(t), Some(true)) => format!("{t:.0} °C, the phone reports it's warm"),
        (Some(t), _) => format!("{t:.0} °C"),
        (None, Some(true)) => "The phone reports it's warm".into(),
        (None, Some(false)) => "Normal".into(),
        (None, None) => "Not reported".into(),
    };
    widgets::kv(ui, pal, "Temperature", heat);
}

pub fn show(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller) {
    let view = &snap.mining;
    if !view.supported {
        pal.card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            widgets::empty_state(
                ui,
                pal,
                xcr_ui::Icon::Earn,
                "Phone mining isn't available here",
                "This device doesn't report its charger, battery or network, so Credits can't \
                 mine on it safely.",
            );
        });
        return;
    }
    let mut prefs = view.prefs;
    let send = |p: MiningPrefs| ctrl.send(Command::SetMiningPrefs(p));

    // What the phone is doing now.
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        let (line, running) = status(view);
        ui.horizontal(|ui| {
            let icon = if running {
                xcr_ui::Icon::Earn
            } else {
                xcr_ui::Icon::Pending
            };
            let col = if running { pal.success } else { pal.text_muted };
            ui.label(icon.text(20.0, xcr_ui::IconStyle::Fill).color(col));
            ui.label(RichText::new(line).size(BODY).strong().color(pal.text));
        });
        row(
            ui,
            pal,
            "Mine while charging",
            "When the conditions below hold",
            |ui| {
                if widgets::switch(ui, pal, &mut prefs.enabled, "Mine while charging").changed() {
                    send(prefs);
                }
            },
        );
        if prefs.enabled {
            widgets::row_divider(ui, pal, 0.0);
            widgets::kv(ui, pal, "Shares today", view.shares_today.to_string());
            widgets::kv(
                ui,
                pal,
                "Speed",
                if running {
                    format!("{:.1} hashes a second", view.hashes_per_sec)
                } else {
                    "Paused".into()
                },
            );
            if let Some(e) = view.epoch {
                widgets::kv(ui, pal, "Network minute", e.to_string());
            }
            if !view.last_message.is_empty() {
                widgets::note(ui, pal, &view.last_message);
            }
        }
    });

    // When it may run.
    widgets::group_header(ui, pal, "Conditions");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::label(ui, pal, "How hard to work");
        if widgets::segmented(
            ui,
            pal,
            &mut prefs.intensity,
            &[(Intensity::Gentle, "Gentle"), (Intensity::Full, "Full")],
        ) {
            send(prefs);
        }
        widgets::note(ui, pal, prefs.intensity.label());
        ui.add_space(SPACE_S);
        widgets::label(ui, pal, "Start at battery level");
        ui.horizontal_wrapped(|ui| {
            for p in [60u8, 70, 80, 90] {
                if widgets::chip(ui, pal, &format!("{p}%"), prefs.min_battery_percent == p)
                    .clicked()
                {
                    prefs.min_battery_percent = p;
                    send(prefs);
                }
            }
        });
        ui.add_space(SPACE_S);
        widgets::label(ui, pal, "Stop above battery temperature");
        ui.horizontal_wrapped(|ui| {
            for t in [34u8, 36, 38, 40] {
                if widgets::chip(ui, pal, &format!("{t} °C"), prefs.max_temperature_c == t)
                    .clicked()
                {
                    prefs.max_temperature_c = t;
                    send(prefs);
                }
            }
        });
        widgets::row_divider(ui, pal, 0.0);
        row(
            ui,
            pal,
            "Also on mobile data",
            "Off: Wi-Fi or another unmetered network only",
            |ui| {
                if widgets::switch(ui, pal, &mut prefs.allow_mobile_data, "Also on mobile data")
                    .changed()
                {
                    send(prefs);
                }
            },
        );
        widgets::row_divider(ui, pal, 0.0);
        ui.label(
            RichText::new("This phone now")
                .size(SUBHEAD)
                .strong()
                .color(pal.text_muted),
        );
        reading_rows(ui, pal, &view.reading);
    });

    // What it costs and what it earns, plainly.
    widgets::group_header(ui, pal, "What to expect");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::callout(
            ui,
            pal,
            Tone::Info,
            "Your phone does the same work as a computer and is paid the same for each piece of \
             it, into your own Pocket, every epoch (about a minute). A phone does far fewer \
             pieces than a computer, so expect small amounts.",
        );
        ui.add_space(SPACE_S);
        widgets::callout(
            ui,
            pal,
            Tone::Warning,
            "Mining keeps the processor busy. The phone will feel warm and charge more slowly. \
             Heat wears batteries out faster, so mining stops above your temperature limit and \
             whenever the phone reports it's warm. Gentle is easier on the battery than Full.",
        );
        ui.add_space(SPACE_S);
        widgets::note(
            ui,
            pal,
            "Phones earn but never vote on payments: that's left to computers running a full \
             node, which stay online. Mining runs while Credits is open. Android may stop it \
             when the app is in the background; iOS pauses it whenever the app isn't on screen.",
        );
        if snap.network == Network::Mainnet {
            widgets::note(
                ui,
                pal,
                "On the main network, mining starts at 00:00 UTC on 1 January 2027.",
            );
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::mining::PauseReason;

    #[test]
    fn the_status_line_says_what_the_phone_is_doing() {
        let mut v = MiningView::default();
        assert_eq!(status(&v), ("Phone mining is off".into(), false));
        v.prefs.enabled = true;
        assert_eq!(status(&v).0, "Starting…");
        v.decision = Some(Decision::Run);
        assert_eq!(status(&v), ("Mining now".into(), true));
        v.decision = Some(Decision::Pause(PauseReason::NotCharging));
        assert_eq!(status(&v), ("Waiting for the charger".into(), false));
    }
}
