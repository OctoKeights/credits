//! Activity: everything this session saw come in and go out, and the tax export of the full
//! encrypted history.

use eframe::egui;
use xcr_ui::{ActivityRow, EmptyState, Icon, Tone, space};

use crate::backend::{ActiveNetworkMode, UserCommand};
use crate::kit;
use crate::nav::Screen;
use crate::shell::Cx;

use super::event_line;

pub fn show(ui: &mut egui::Ui, cx: &mut Cx) {
    let th = cx.th;
    kit::page_header(ui, &th, "Activity", Screen::Activity.blurb(), |_| {});
    kit::split_ratio(
        ui,
        0.62,
        cx,
        |ui, cx| feed(ui, cx),
        |ui, cx| tax_card(ui, cx),
    );
}

fn feed(ui: &mut egui::Ui, cx: &mut Cx) {
    let th = cx.th;
    let snap = cx.snap;
    kit::card(ui, &th, "This session", |ui| {
        if snap.recent_events.is_empty() {
            EmptyState::new(
                Icon::Activity,
                "No activity yet",
                "Payments, trades and your 60-second earnings show up here as they happen.",
            )
            .show(ui, &th);
            return;
        }
        for ev in &snap.recent_events {
            let e = event_line(ev, snap.hide_figures);
            let mut row = ActivityRow::new(e.kind, &e.words, e.what, &e.amount);
            if let Some(c) = e.chip {
                row = row.status(c);
            }
            row.show(ui, &th);
        }
        ui.add_space(space::XS);
        kit::note(
            ui,
            &th,
            "Shows the latest 25 events since Credits opened. Your full history is in the tax export.",
        );
    });
}

/// "Export for taxes": saves a CSV of the wallet's encrypted history to Downloads.
fn tax_card(ui: &mut egui::Ui, cx: &mut Cx) {
    let th = cx.th;
    let snap = cx.snap;
    kit::card(ui, &th, "Export for taxes", |ui| {
        kit::para(
            ui,
            &th,
            "Save your payments in and out as a spreadsheet (CSV) for your tax return. It's built on this computer from your encrypted history and nothing is sent anywhere. Records start from when this version of the app first saw your balance.",
        );
        if snap.active_mode == ActiveNetworkMode::PracticeTestnet {
            ui.add_space(space::XS);
            let _ = xcr_ui::Banner::info("This is the practice network")
                .message("These records are for testing only.")
                .show(ui, &th);
        }
        ui.add_space(space::SM);
        let this_year = xcr_sdk::current_utc_year();
        let mut pick = None;
        kit::button_row(ui, |ui| {
            if kit::secondary(ui, &th, Icon::Download, &format!("Save {this_year}")).clicked() {
                pick = Some(Some(this_year));
            }
            if kit::secondary(ui, &th, Icon::Download, &format!("Save {}", this_year - 1)).clicked()
            {
                pick = Some(Some(this_year - 1));
            }
            if kit::tertiary(ui, &th, "Save all years").clicked() {
                pick = Some(None);
            }
        });
        if let Some(year) = pick {
            cx.send(UserCommand::ExportTaxRecords { year });
        }
        if !snap.last_tax_export.is_empty() {
            ui.add_space(space::XS);
            kit::status_line(ui, &th, Tone::Success, Icon::Check, "Saved");
            kit::copy_field(ui, &th, "File", &snap.last_tax_export, true);
        }
        ui.add_space(space::XS);
        kit::note(
            ui,
            &th,
            "Money out is negative and times are UTC. Check your local rules for how to report it.",
        );
    });
}
