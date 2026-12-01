//! Settings: appearance, privacy of figures, updates, keyboard shortcuts and licences.

use eframe::egui;
use xcr_ui::{Icon, StatusChip, TextRole, Tone, space};

use crate::backend::UserCommand;
use crate::kit;
use crate::nav::{self, Screen};
use crate::shell::Cx;
use crate::updater::{APP_FULL_VERSION, APP_GIT_SHA, AutoUpdateStatus};

#[derive(Default)]
pub struct SettingsUi {
    open_licence: Option<usize>,
}

pub fn show(ui: &mut egui::Ui, cx: &mut Cx, st: &mut SettingsUi) {
    let th = cx.th;
    kit::page_header(ui, &th, "Settings", Screen::Settings.blurb(), |_| {});
    kit::split(
        ui,
        &mut (&mut *cx, &mut *st),
        |ui, (cx, _)| {
            appearance(ui, cx);
            updates(ui, cx);
        },
        |ui, (cx, st)| {
            shortcuts(ui, cx);
            licences(ui, cx, st);
        },
    );
}

fn appearance(ui: &mut egui::Ui, cx: &mut Cx) {
    let th = cx.th;
    let snap = cx.snap;
    kit::card(ui, &th, "Appearance and privacy", |ui| {
        kit::subheading(ui, &th, "Theme");
        let mut sel = usize::from(snap.dark_mode);
        if kit::segments(ui, &th, &mut sel, &["Light", "Dark"]).changed() {
            cx.send(UserCommand::SetDarkMode(sel == 1));
        }
        kit::divider(ui, &th);
        let mut hide = snap.hide_figures;
        if kit::toggle_row(
            ui,
            &th,
            &mut hide,
            "Hide balances",
            "Shows dots instead of amounts everywhere, for when others can see your screen. Ctrl+Shift+H.",
        )
        .changed()
        {
            cx.send(UserCommand::SetHideFigures(hide));
        }
    });
}

fn updates(ui: &mut egui::Ui, cx: &mut Cx) {
    let th = cx.th;
    let snap = cx.snap;
    kit::card(ui, &th, "Updates", |ui| {
        ui.horizontal(|ui| {
            ui.label(kit::figure(
                format!("Credits {APP_FULL_VERSION}"),
                th.pal.text,
            ))
            .on_hover_text(format!("Build {APP_GIT_SHA}"));
            match &snap.update_status {
                AutoUpdateStatus::StagedReady { .. } => {
                    StatusChip::new(Tone::Info, Icon::Download, "Update ready").show(ui, &th);
                }
                AutoUpdateStatus::Available { .. } | AutoUpdateStatus::Downloading { .. } => {
                    StatusChip::new(Tone::Info, Icon::Download, "Update available").show(ui, &th);
                }
                _ => {
                    StatusChip::new(Tone::Success, Icon::Check, "Up to date").show(ui, &th);
                }
            }
        });
        ui.add_space(space::XS);
        let mut auto = snap.auto_update_enabled;
        if kit::toggle_row(
            ui,
            &th,
            &mut auto,
            "Download updates on their own",
            "Only updates signed with the Credits release key are installed.",
        )
        .changed()
        {
            cx.send(UserCommand::SetAutoUpdateEnabled(auto));
        }
        ui.add_space(space::XS);
        kit::button_row(ui, |ui| {
            if matches!(snap.update_status, AutoUpdateStatus::StagedReady { .. }) {
                if xcr_ui::Button::primary("Restart to update")
                    .icon(Icon::Download)
                    .compact()
                    .show(ui, &th)
                    .clicked()
                {
                    cx.send(UserCommand::ApplyUpdateAndRestart);
                }
            } else if kit::secondary(ui, &th, Icon::Refresh, "Check for updates").clicked() {
                cx.send(UserCommand::CheckForUpdatesNow);
            }
            if kit::tertiary(ui, &th, "Copy version").clicked() {
                ui.ctx().copy_text(String::from(APP_FULL_VERSION));
            }
        });
    });
}

/// Every keyboard shortcut, as the command palette lists them (§9).
fn shortcuts(ui: &mut egui::Ui, cx: &mut Cx) {
    let th = cx.th;
    kit::card(ui, &th, "Keyboard shortcuts", |ui| {
        kit::kv(ui, &th, "Search screens and actions", "Ctrl+K");
        for c in nav::COMMANDS.iter().filter(|c| c.shortcut.is_some()) {
            kit::kv(ui, &th, c.title, c.shortcut.unwrap_or_default());
        }
        kit::kv(ui, &th, "Open Home … Node", "Ctrl+1 … Ctrl+9");
        kit::kv(ui, &th, "Confirm or submit", "Enter");
        kit::kv(ui, &th, "Close a dialog", "Esc");
        kit::kv(ui, &th, "Move between controls", "Tab, Shift+Tab");
        kit::note(ui, &th, "On a Mac, use Cmd instead of Ctrl.");
    });
}

/// The fonts and icons the app embeds, with their licence texts (`xcr_ui::BUNDLED_ASSETS`).
fn licences(ui: &mut egui::Ui, cx: &mut Cx, st: &mut SettingsUi) {
    let th = cx.th;
    kit::card(ui, &th, "Open-source licences", |ui| {
        kit::para(
            ui,
            &th,
            "Credits is built with open-source software. These fonts and icons ship inside the app.",
        );
        ui.add_space(space::XS);
        for (i, a) in xcr_ui::BUNDLED_ASSETS.iter().enumerate() {
            let open = st.open_licence == Some(i);
            let r = xcr_ui::ListRow::new(a.name)
                .subtitle(&format!("Version {} \u{00b7} {}", a.version, a.licence))
                .chevron()
                .show(ui, &th);
            if r.clicked() {
                st.open_licence = if open { None } else { Some(i) };
            }
            if open {
                th.pal.well().show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .id_salt(("licence", i))
                        .max_height(220.0)
                        .show(ui, |ui| {
                            ui.label(
                                TextRole::Caption
                                    .text(a.notice)
                                    .font(xcr_ui::mono(11.5))
                                    .color(th.pal.text_muted),
                            );
                        });
                });
            }
        }
    });
}
