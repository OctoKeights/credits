//! "Exchange reserves", under the Send tab: check an exchange's proof of reserves, and with
//! your entry, that your own balance is counted.
//!
//! The wallet logic is shared with Credits Desktop (`xcr_cli::merchant`).

use egui::Ui;
use xcr_cli::merchant::MerchantAction;
use xcr_sdk::format_utc_minute;
use xcr_sdk::reserves::{RESERVES_ENTRY_PREFIX, RESERVES_REPORT_PREFIX};

use super::Review;
use super::theme::{Palette, SPACE_S};
use super::widgets::{self, Tone};
use crate::core::{Command, Controller, Snapshot};

/// Which part is open.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Section {
    #[default]
    Closed,
    Reserves,
}

const SECTIONS: &[(Section, &str)] = &[(Section::Reserves, "Exchange reserves")];

/// Which input a Paste button is filling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasteField {
    ReservesSource,
    ReservesEntry,
}

#[derive(Default)]
pub struct State {
    pub(super) section: Section,
    reserves_source: String,
    reserves_entry: String,
    pub(super) paste: Option<PasteField>,
}

impl State {
    /// Takes a reserves entry or report.
    pub(super) fn accept_code(&mut self, text: &str) -> bool {
        let t = text.trim();
        if t.starts_with(RESERVES_ENTRY_PREFIX) {
            self.reserves_entry = t.to_owned();
        } else if t.starts_with(RESERVES_REPORT_PREFIX) || t.ends_with("/api/reserves") {
            self.reserves_source = t.to_owned();
        } else {
            return false;
        }
        self.section = Section::Reserves;
        true
    }

    pub(super) fn deliver_paste(&mut self, field: PasteField, text: &str) {
        let t = text.trim().to_owned();
        match field {
            PasteField::ReservesSource => self.reserves_source = t,
            PasteField::ReservesEntry => self.reserves_entry = t,
        }
    }
}

fn act(ctrl: &Controller, a: MerchantAction) {
    ctrl.send(Command::Merchant(a));
}

pub fn show(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::card_title(ui, pal, "Exchange reserves");
        ui.horizontal_wrapped(|ui| {
            for &(s, label) in SECTIONS {
                let on = st.section == s;
                if widgets::chip(ui, pal, label, on).clicked() {
                    st.section = if on { Section::Closed } else { s };
                }
            }
        });
        if st.section == Section::Reserves {
            reserves(ui, pal, snap, ctrl, st);
        }
    });
    None
}

// ---------------------------------------------------------------------------------------------
// Reserves
// ---------------------------------------------------------------------------------------------

fn reserves(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, st: &mut State) {
    ui.add_space(SPACE_S);
    widgets::note(
        ui,
        pal,
        "An exchange holding XCR for you can prove it holds at least what it owes every \
         customer, without showing anyone's balance. Add your entry to check yours is counted.",
    );
    let (_, p1) = widgets::field_with_action(
        ui,
        pal,
        "The exchange's report",
        &mut st.reserves_source,
        "http://exchange/api/reserves",
        Some("Paste"),
    );
    if p1 {
        st.paste = Some(PasteField::ReservesSource);
    }
    let (_, p2) = widgets::field_with_action(
        ui,
        pal,
        "Your entry (optional)",
        &mut st.reserves_entry,
        "xcrreserve1_…",
        Some("Paste"),
    );
    if p2 {
        st.paste = Some(PasteField::ReservesEntry);
    }
    let ok = !st.reserves_source.trim().is_empty() && snap.busy.is_none();
    if widgets::primary(ui, pal, "Check reserves", ok).clicked() {
        act(
            ctrl,
            MerchantAction::CheckReserves {
                report: st.reserves_source.trim().to_owned(),
                entry: st.reserves_entry.trim().to_owned(),
            },
        );
    }
    if let Some(c) = &snap.merchant.reserves {
        widgets::callout(
            ui,
            pal,
            if c.ok { Tone::Info } else { Tone::Danger },
            &c.message,
        );
        widgets::note(
            ui,
            pal,
            &format!(
                "{} · made {} · {} entries · holds {} now",
                c.label,
                format_utc_minute(c.as_of_unix),
                c.entries,
                snap.show(c.asset_total_now)
            ),
        );
        if widgets::pill(ui, pal, "Clear").clicked() {
            act(ctrl, MerchantAction::DismissReserves);
        }
    }
}
