//! Mining and proving: earning on or off, how hard the processor works, the GPU's proving
//! boost, what this computer has earned and when the next payout lands.

use eframe::egui;
use xcr_ui::{Icon, StatTile, StatusChip, Tone, space};

use crate::backend::{ActiveNetworkMode, CpuPowerMode, UserCommand, format_countdown};
use crate::kit;
use crate::nav::Screen;
use crate::shell::Cx;

pub fn show(ui: &mut egui::Ui, cx: &mut Cx) {
    let th = cx.th;
    let snap = cx.snap;
    kit::page_header(
        ui,
        &th,
        "Mining and proving",
        Screen::Mining.blurb(),
        |ui| {
            let chip = if snap.earning_enabled {
                StatusChip::new(Tone::Success, Icon::Earn, "Earning")
            } else {
                StatusChip::new(Tone::Neutral, Icon::Held, "Paused")
            };
            chip.show(ui, &th);
        },
    );

    // Figures across the top.
    let (earned, unit) = super::number_and_unit(snap, snap.session_earned);
    let hashrate = kit::count(snap.hashrate_hps);
    let threads = format!("{}", snap.active_threads);
    let gpu = kit::count(snap.gpu_evals_per_sec);
    let cols = if ui.available_width() >= 900.0 { 4 } else { 2 };
    let tiles: [(&str, &str, Option<&str>, Icon, Tone); 4] = [
        (
            "Earned this session",
            &earned,
            Some(unit),
            Icon::Coins,
            Tone::Success,
        ),
        ("Hash rate", &hashrate, Some("H/s"), Icon::Earn, Tone::Info),
        (
            "Processor threads",
            &threads,
            None,
            Icon::Node,
            Tone::Neutral,
        ),
        ("GPU proofs", &gpu, Some("per s"), Icon::Fast, Tone::Warning),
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
            kit::card(ui, &th, "Earning", |ui| {
                let mut on = snap.earning_enabled;
                if kit::toggle_row(
                    ui,
                    &th,
                    &mut on,
                    "Earn in the background",
                    "This computer helps run the network and earns XCR every 60 seconds.",
                )
                .changed()
                {
                    cx.send(UserCommand::SetEarningEnabled(on));
                }
                kit::divider(ui, &th);
                kit::subheading(ui, &th, "Processor power");
                let modes = [CpuPowerMode::Eco, CpuPowerMode::Balanced, CpuPowerMode::Max];
                let mut sel = modes
                    .iter()
                    .position(|m| *m == snap.cpu_power_mode)
                    .unwrap_or(1);
                if kit::segments(ui, &th, &mut sel, &["Eco", "Balanced", "Max"]).changed() {
                    cx.send(UserCommand::SetCpuPowerMode(modes[sel]));
                }
                kit::note(
                    ui,
                    &th,
                    &format!(
                        "Eco keeps the computer quiet; Max earns most. Using {} of {} threads.",
                        snap.active_threads,
                        CpuPowerMode::total_system_cores()
                    ),
                );
                kit::divider(ui, &th);
                let mut gpu_on = snap.gpu_boost_enabled;
                if kit::toggle_row(
                    ui,
                    &th,
                    &mut gpu_on,
                    "Prove with the graphics card",
                    &format!(
                        "{}. Speeds up the proofs that earn rewards; idles at 0 W when not needed.",
                        snap.gpu_device_name
                    ),
                )
                .changed()
                {
                    cx.send(UserCommand::SetGpuBoostEnabled(gpu_on));
                }
            });
        },
        |ui, _| {
            kit::card(ui, &th, "Next payout", |ui| {
                let elapsed = snap.last_epoch_change.elapsed().as_secs_f32();
                let secs_left = 60u64.saturating_sub(elapsed as u64);
                if snap.earning_enabled {
                    kit::progress(
                        ui,
                        &th,
                        (elapsed / 60.0).clamp(0.0, 1.0),
                        &format!("In about {secs_left} s, at the end of this minute"),
                        Tone::Success,
                    );
                } else {
                    kit::progress(ui, &th, 0.0, "Earning is paused", Tone::Neutral);
                }
                ui.add_space(space::SM);
                kit::kv(
                    ui,
                    &th,
                    "Your share this minute",
                    &snap.local_epoch_weight.to_string(),
                );
                kit::kv(
                    ui,
                    &th,
                    "Computers earning",
                    &snap.active_miners.max(1).to_string(),
                );
            });
            kit::card(ui, &th, "Balance over time", |ui| {
                kit::area_chart(
                    ui,
                    &th,
                    &snap.balance_history,
                    140.0,
                    snap.hide_figures,
                    "XCR",
                    "Your balance appears here after the first few minutes.",
                );
            });
            kit::card(ui, &th, "Main network", |ui| {
                if snap.active_mode == ActiveNetworkMode::MainnetLiveOrStandby {
                    kit::status_line(
                        ui,
                        &th,
                        Tone::Success,
                        Icon::Confirmed,
                        "You're earning on the main network.",
                    );
                } else if snap.auto_mainnet_armed {
                    kit::status_line(
                        ui,
                        &th,
                        Tone::Info,
                        Icon::Timer,
                        &format!(
                            "Switches to the main network on its own in {}.",
                            format_countdown(snap.seconds_to_mainnet)
                        ),
                    );
                } else {
                    kit::status_line(
                        ui,
                        &th,
                        Tone::Neutral,
                        Icon::Info,
                        &format!(
                            "The main network starts in {}. Switch networks in Node.",
                            format_countdown(snap.seconds_to_mainnet)
                        ),
                    );
                }
            });
        },
    );
}
