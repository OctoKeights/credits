//! You (`docs/DESIGN.md` §7): Together, Ownership, Family and recovery, the Security checkup,
//! Offline and connectivity, Settings and Advanced, each one tap from here.

use egui::Ui;
use xcr_ui::{Avatar, Card, EmptyState, Icon, ListRow, Tone};

use super::theme::Palette;
use super::widgets::{self, Leading};
use super::{Go, Route, settings};
use crate::core::{Command, Controller, Snapshot};

pub fn show(ui: &mut Ui, pal: &Palette, snap: &Snapshot, nav: &mut Option<Go>) {
    let theme = widgets::th(ui, pal);

    // Who this wallet is.
    let _ = Card::new().show(ui, &theme, |ui| {
        let name = if snap.handle.is_empty() {
            snap.short_address.clone()
        } else {
            snap.handle.clone()
        };
        let sub = format!("Your wallet on {}", snap.network.label());
        let r = ListRow::new(&name)
            .avatar(Avatar::Person(if snap.handle.is_empty() {
                String::from("You")
            } else {
                snap.handle.clone()
            }))
            .subtitle(&sub)
            .chevron()
            .show(ui, &theme);
        if r.clicked() {
            *nav = Some(Go::Push(Route::Handle));
        }
    });

    let rows = |ui: &mut Ui, nav: &mut Option<Go>, items: &[(Route, Icon, &str, &str)]| {
        ui.spacing_mut().item_spacing.y = 0.0;
        for &(route, icon, title, sub) in items {
            if widgets::list_row(
                ui,
                pal,
                Leading::Icon(icon, Tone::Info),
                title,
                sub,
                "›",
                None,
            )
            .clicked()
            {
                *nav = Some(Go::Push(route));
            }
        }
    };

    let _ = Card::new().title("Community").show(ui, &theme, |ui| {
        rows(
            ui,
            nav,
            &[
                (
                    Route::Together,
                    Icon::Together,
                    "Together",
                    "Held payments, group pledges, burn receipts",
                ),
                (
                    Route::Ownership,
                    Icon::Ownership,
                    "Ownership",
                    "Deeds, endorsements and the deposit filter",
                ),
                (
                    Route::Family,
                    Icon::Family,
                    "Family and recovery",
                    "Who can help you get back in",
                ),
            ],
        );
    });

    let (done, total) = settings::checkup_score(snap);
    let security_sub = if done == total {
        String::from("Checkup: everything's done")
    } else {
        format!("Checkup: {done} of {total} done")
    };
    let link = if snap.online {
        "Online"
    } else {
        "Offline, retrying"
    };
    let link_sub = format!("{} · {link}", snap.network.label());
    let _ = Card::new().title("Account").show(ui, &theme, |ui| {
        rows(
            ui,
            nav,
            &[
                (Route::Security, Icon::Security, "Security", &security_sub),
                (
                    Route::Connectivity,
                    if snap.online {
                        Icon::Online
                    } else {
                        Icon::Offline
                    },
                    "Offline and connectivity",
                    &link_sub,
                ),
                (
                    Route::Settings,
                    Icon::Settings,
                    "Settings",
                    "Appearance, network, licences",
                ),
                (
                    Route::Advanced,
                    Icon::Advanced,
                    "Advanced",
                    "Prove ownership, tax records, your public address",
                ),
            ],
        );
    });

    ui.vertical_centered(|ui| {
        ui.label(
            xcr_ui::TextRole::Caption
                .text(format!("Credits Mobile {}", xcr_types::FULL_VERSION))
                .color(pal.text_faint),
        );
    });
}

/// Family and recovery: the home for family pockets and guardian keys. Until they arrive it says
/// so plainly and points at what protects the wallet today.
pub fn family(ui: &mut Ui, pal: &Palette, nav: &mut Option<Go>) {
    let theme = widgets::th(ui, pal);
    let _ = Card::new().show(ui, &theme, |ui| {
        let open = EmptyState::new(
            Icon::Family,
            "Nothing set up here yet",
            "Family pockets and guardian keys will live here. Today, your 24-word recovery \
             phrase is what restores this wallet.",
        )
        .action("Check your security")
        .show(ui, &theme);
        if open {
            *nav = Some(Go::Push(Route::Security));
        }
    });
}

/// Offline and connectivity: the network, the connection and when the wallet last synced.
pub fn connectivity(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller) {
    let theme = widgets::th(ui, pal);
    let _ = Card::new().title("Connection").show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        let chip = super::network_chip(snap);
        let status = if snap.online {
            "Talking to the network"
        } else {
            "Can't reach the network. Retrying."
        };
        let _ = ListRow::new(snap.network.label())
            .avatar(Avatar::Icon(Icon::Network, Tone::Info))
            .subtitle(status)
            .chip(chip)
            .static_row()
            .show(ui, &theme);
        let synced = match snap.last_sync {
            Some(t) => ago(t.elapsed().as_secs()),
            None => String::from("Not yet"),
        };
        let epoch = crate::core::group_thousands(snap.epoch);
        for (title, value, icon) in [
            ("Last update", synced.as_str(), Icon::Refresh),
            ("Epoch", epoch.as_str(), Icon::Calendar),
        ] {
            let _ = ListRow::new(title)
                .avatar(Avatar::Icon(icon, Tone::Neutral))
                .value(value)
                .static_row()
                .show(ui, &theme);
        }
        if !snap.endpoint.is_empty() {
            let _ = ListRow::new("Server")
                .avatar(Avatar::Icon(Icon::Node, Tone::Neutral))
                .subtitle(&snap.endpoint)
                .static_row()
                .show(ui, &theme);
        }
    });
    let busy = snap.busy.is_some();
    let r = xcr_ui::Button::secondary("Refresh now")
        .icon(Icon::Refresh)
        .blocked(busy.then_some("Please wait…"))
        .full_width()
        .show(ui, &theme);
    if r.clicked() {
        ctrl.send(Command::Refresh);
    }
    widgets::note(
        ui,
        pal,
        "This app is a light wallet: it reads the network from public servers and signs \
         everything on this phone. While it's offline you can still look at your wallet; \
         sending and trading need a connection.",
    );
}

fn ago(secs: u64) -> String {
    match secs {
        0..=4 => String::from("Just now"),
        5..=59 => format!("{secs} s ago"),
        _ => format!("{} min ago", secs / 60),
    }
}
