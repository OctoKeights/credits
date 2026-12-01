//! Node: which network this app follows, how it's connected, and the network's own figures.

use eframe::egui;
use xcr_ui::{Icon, StatTile, StatusChip, Tone, space};

use crate::backend::{ActiveNetworkMode, UserCommand, format_countdown};
use crate::kit;
use crate::nav::Screen;
use crate::shell::Cx;

pub fn show(ui: &mut egui::Ui, cx: &mut Cx) {
    let th = cx.th;
    let snap = cx.snap;
    kit::page_header(ui, &th, "Node", Screen::Node.blurb(), |ui| {
        let chip = if snap.node_online {
            StatusChip::new(Tone::Success, Icon::Online, "Connected")
        } else {
            StatusChip::new(Tone::Warning, Icon::Syncing, "Connecting")
        };
        chip.show(ui, &th);
    });

    let epoch = snap.epoch.to_string();
    let peers = snap.connected_peers.to_string();
    let miners = snap.active_miners.max(1).to_string();
    // The network's figure, not the user's: shown even while balances are hidden.
    let supply = snap.circulating_supply.format_display().replace(" XCR", "");
    let unit = "XCR";
    let cols = if ui.available_width() >= 900.0 { 4 } else { 2 };
    let tiles: [(&str, &str, Option<&str>, Icon, Tone); 4] = [
        ("Epoch", &epoch, None, Icon::Timer, Tone::Info),
        (
            "Connected peers",
            &peers,
            None,
            Icon::Network,
            Tone::Success,
        ),
        (
            "Computers earning",
            &miners,
            None,
            Icon::Earn,
            Tone::Warning,
        ),
        (
            "XCR in circulation",
            &supply,
            Some(unit),
            Icon::Coins,
            Tone::Neutral,
        ),
    ];
    for chunk in tiles.chunks(cols) {
        kit::columns(ui, cols, |c| {
            for (i, (label, value, unit, icon, tone)) in chunk.iter().enumerate() {
                let mut t = StatTile::new(label, value).icon(*icon, *tone);
                if let Some(u) = unit {
                    t = t.unit(u);
                }
                t.show(&mut c[i], &th);
            }
        });
        ui.add_space(space::CARD_GAP);
    }

    kit::split(
        ui,
        cx,
        |ui, cx| {
            kit::card(ui, &th, "Network", |ui| {
                kit::para(
                    ui,
                    &th,
                    "The practice network runs today so you can earn and try everything. Mainnet, with real XCR, starts on 1 January 2027.",
                );
                ui.add_space(space::SM);
                let modes = [
                    ActiveNetworkMode::PracticeTestnet,
                    ActiveNetworkMode::MainnetLiveOrStandby,
                ];
                let mut sel = modes
                    .iter()
                    .position(|m| *m == snap.active_mode)
                    .unwrap_or(0);
                if kit::segments(ui, &th, &mut sel, &["Practice network", "Mainnet"]).changed() {
                    cx.send(UserCommand::SetActiveNetwork(modes[sel]));
                }
                ui.add_space(space::XS);
                if snap.seconds_to_mainnet > 0 {
                    kit::kv(
                        ui,
                        &th,
                        "Mainnet starts in",
                        &format_countdown(snap.seconds_to_mainnet),
                    );
                }
                kit::kv(
                    ui,
                    &th,
                    "Burned so far",
                    &snap.display_amount(snap.total_burned),
                );
            });
        },
        |ui, cx| {
            kit::card(ui, &th, "This computer", |ui| {
                kit::copy_field(
                    ui,
                    &th,
                    "Data folder",
                    &cx.host.app_dir.display().to_string(),
                    true,
                );
                ui.add_space(space::SM);
                kit::coming_later(
                    ui,
                    &th,
                    Icon::Offline,
                    "Offline and connectivity",
                    "Paying and receiving without a connection, and how Credits reaches the network, will live here.",
                );
            });
        },
    );
}
