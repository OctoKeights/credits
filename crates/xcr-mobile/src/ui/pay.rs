//! Pay (`docs/DESIGN.md` §7): Send and Receive, then every other way to pay one tap deeper:
//! requests in dollars or euros, pay buttons, pre-signed sends, covered fees, limited keys and
//! your `@handle`.

use egui::Ui;
use xcr_ui::{Card, Icon, Tone};

use super::payments::Section;
use super::theme::Palette;
use super::widgets::{self, Leading};
use super::{Go, Review, Route, receive, send};
use crate::core::Snapshot;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Send,
    Receive,
}

#[derive(Default)]
pub struct State {
    pub mode: Mode,
}

/// The rows under "More ways to pay", in order: what it is, one line on when to use it.
const MORE: &[(Section, Icon, &str)] = &[
    (
        Section::LocalCurrency,
        Icon::Request,
        "Price it in dollars or euros, paid in XCR",
    ),
    (
        Section::PayButtons,
        Icon::Merchant,
        "Pay or make a button for a website",
    ),
    (
        Section::Presigned,
        Icon::Edit,
        "Sign on one device, send from another",
    ),
    (
        Section::CoveredFees,
        Icon::Coins,
        "Pay someone's fee, or ask for yours to be paid",
    ),
    (
        Section::LimitedKeys,
        Icon::Key,
        "Let an app spend up to a limit",
    ),
];

#[allow(clippy::too_many_arguments)]
pub fn show(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    st: &mut State,
    send_st: &mut send::State,
    receive_st: &mut receive::State,
    nav: &mut Option<Go>,
) -> Option<Review> {
    let theme = widgets::th(ui, pal);
    widgets::segmented(
        ui,
        pal,
        &mut st.mode,
        &[(Mode::Send, "Send"), (Mode::Receive, "Receive")],
    );
    let review = match st.mode {
        Mode::Send => send::show(ui, pal, snap, send_st),
        Mode::Receive => {
            receive::show(ui, pal, snap, receive_st);
            None
        }
    };

    let _ = Card::new()
        .title("More ways to pay")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            for &(section, icon, sub) in MORE {
                if widgets::list_row(
                    ui,
                    pal,
                    Leading::Icon(icon, Tone::Info),
                    section.title(),
                    sub,
                    "›",
                    None,
                )
                .clicked()
                {
                    *nav = Some(Go::Payments(section));
                }
            }
        });

    let _ = Card::new().show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        let (title, sub) = if snap.handle.is_empty() {
            (
                "Claim an @handle",
                "A short name people can pay instead of an address",
            )
        } else {
            (
                snap.handle.as_str(),
                "Your handle: people can pay you by typing it",
            )
        };
        if widgets::list_row(
            ui,
            pal,
            Leading::Icon(Icon::Contacts, Tone::Info),
            title,
            sub,
            "›",
            None,
        )
        .clicked()
        {
            *nav = Some(Go::Push(Route::Handle));
        }
    });
    review
}
