//! Node: which network this app follows, how it's connected, and the network's own figures.

use eframe::egui;
use xcr_ui::{Button, Icon, StatTile, StatusChip, TextField, Tone, space};

use crate::backend::{ActiveNetworkMode, UserCommand, format_countdown};
use crate::kit;
use crate::nav::Screen;
use crate::shell::Cx;

pub fn show(ui: &mut egui::Ui, cx: &mut Cx, offline: &mut crate::offline_tab::OfflineUi) {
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

    let epoch = kit::count(snap.epoch);
    let peers = kit::count(u64::from(snap.connected_peers));
    let miners = kit::count(u64::from(snap.active_miners.max(1)));
    // The network's figure, not the user's: shown even while balances are hidden.
    // Whole XCR: the decimals of a supply in the millions only make the tile overflow.
    let supply = kit::count(snap.circulating_supply.bits() / 1_000_000);
    let unit = "XCR";
    let cols = if ui.available_width() >= 900.0 { 4 } else { 2 };
    let tiles: [(&str, &str, Option<&str>, Icon, Tone); 4] = [
        ("Network minute", &epoch, None, Icon::Timer, Tone::Info),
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
                    "The practice network runs today so you can earn and try everything. The main network, with real XCR, starts on 1 January 2027.",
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
                if kit::segments(ui, &th, &mut sel, &["Practice network", "Main network"]).changed()
                {
                    cx.send(UserCommand::SetActiveNetwork(modes[sel]));
                }
                ui.add_space(space::XS);
                if snap.seconds_to_mainnet > 0 {
                    kit::kv(
                        ui,
                        &th,
                        "Main network starts in",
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
            kit::card(ui, &th, "Nodes", |ui| {
                kit::para(
                    ui,
                    &th,
                    "While this computer earns, the app talks to its own node. Otherwise it uses its own list of nodes: it meets them through the few built into the app, nodes on the same network and nodes you add, and never depends on any one of them. Add a friend's node, or one of your own.",
                );
                ui.add_space(space::SM);
                let id = ui.id().with("add-node");
                let mut text: String = ui.data_mut(|d| d.get_temp(id).unwrap_or_default());
                TextField::new("Add a node", &mut text)
                    .hint("203.0.113.7 or 203.0.113.7:9501")
                    .show(ui, &th);
                ui.add_space(space::XS);
                let add = Button::secondary("Add").icon(Icon::Add).show(ui, &th);
                if add.clicked() && !text.trim().is_empty() {
                    cx.send(UserCommand::AddNode(std::mem::take(&mut text)));
                }
                ui.data_mut(|d| d.insert_temp(id, text));
            });
            ui.add_space(space::CARD_GAP);
            kit::card(ui, &th, "This computer", |ui| {
                kit::copy_field(
                    ui,
                    &th,
                    "Data folder",
                    &cx.host.app_dir.display().to_string(),
                    true,
                );
            });
        },
    );
    // Offline and connectivity: paying and receiving without a connection.
    crate::offline_tab::render(ui, cx.snap, &cx.th.pal, offline, cx.host.cmd_tx);
}
