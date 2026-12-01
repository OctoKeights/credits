//! Advanced: the details behind the wallet (its full id, the pinned release key, where data
//! lives).

use eframe::egui;
use xcr_ui::space;

use crate::kit;
use crate::nav::Screen;
use crate::shell::Cx;
use crate::updater::OFFICIAL_RELEASE_PUBKEY_HEX;

#[derive(Default)]
pub struct AdvancedUi;

pub fn show(ui: &mut egui::Ui, cx: &mut Cx, _st: &mut AdvancedUi) {
    let th = cx.th;
    kit::page_header(ui, &th, "Advanced", Screen::Advanced.blurb(), |_| {});
    details(ui, cx);
}

fn details(ui: &mut egui::Ui, cx: &mut Cx) {
    let th = cx.th;
    let snap = cx.snap;
    kit::card(ui, &th, "Wallet details", |ui| {
        if !snap.full_address_hex.is_empty() {
            kit::copy_field(ui, &th, "Full wallet id", &snap.full_address_hex, true);
            ui.add_space(space::XS);
        }
        kit::copy_field(
            ui,
            &th,
            "Pinned release key",
            OFFICIAL_RELEASE_PUBKEY_HEX,
            true,
        );
        ui.add_space(space::XS);
        kit::copy_field(
            ui,
            &th,
            "Data folder",
            &cx.host.app_dir.display().to_string(),
            true,
        );
        ui.add_space(space::XS);
        kit::note(
            ui,
            &th,
            "Updates are installed only when they're signed with the pinned release key.",
        );
    });
}
