//! Receive: a QR code for the private or public address, an optional requested amount, and
//! @handles.

use std::time::{Duration, Instant};

use egui::{RichText, Ui};
use xcr_sdk::{PaymentRequestUri, parse_decimal_xcr};

use super::theme::{BODY, HEADLINE, Palette, SPACE_S, SUBHEAD};
use super::widgets;
use crate::core::{Command, Controller, Snapshot};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Kind {
    #[default]
    Private,
    Public,
}

#[derive(Default)]
pub struct State {
    kind: Kind,
    request: bool,
    amount: String,
    note: String,
    handle: String,
    qr: Option<(String, xcr_sdk::QrCode)>,
    copied_at: Option<Instant>,
}

pub fn show(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, st: &mut State) {
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::card_title(ui, pal, "Receive");
        widgets::segmented(
            ui,
            pal,
            &mut st.kind,
            &[(Kind::Private, "Private"), (Kind::Public, "Public")],
        );

        let target = match st.kind {
            // The short code once published (a small QR code); the full address until then.
            Kind::Private if !snap.stealth_code.is_empty() => snap.stealth_code.clone(),
            Kind::Private => snap.stealth_uri.clone(),
            Kind::Public if !snap.handle.is_empty() => snap.handle.clone(),
            Kind::Public => snap.short_address.clone(),
        };
        let mut req = PaymentRequestUri::new(target.clone());
        if st.request
            && let Some(a) = parse_decimal_xcr(st.amount.trim()).filter(|a| !a.is_zero())
        {
            req = req.with_amount(a);
        }
        if st.request {
            req = req.with_memo(st.note.trim());
        }
        let payload = req.to_uri();

        if st.qr.as_ref().is_none_or(|(p, _)| *p != payload) {
            st.qr = xcr_sdk::QrCode::encode_str(&payload).ok().map(|q| (payload.clone(), q));
        }
        ui.add_space(SPACE_S);
        ui.vertical_centered(|ui| {
            let size = ui.available_width().min(248.0);
            widgets::qr(ui, st.qr.as_ref().map(|(_, q)| q), size, pal.border);
            if let Some(a) = req.amount {
                ui.label(RichText::new(format!("Requesting {}", snap.show(a))).size(HEADLINE).strong());
            }
        });

        let blurb = match st.kind {
            Kind::Private => "Every payment lands at a fresh one-time address, so nobody can link them to you. They're picked up automatically while the app is open.",
            Kind::Public => "Anyone can see payments to your public address.",
        };
        widgets::note(ui, pal, blurb);

        pal.well_frame(12, 12).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.add(egui::Label::new(RichText::new(&target).monospace().size(SUBHEAD).color(pal.text)).wrap());
        });

        let copied = st.copied_at.is_some_and(|t| t.elapsed() < Duration::from_secs(2));
        let label = if copied { "✔ Copied" } else { "Copy" };
        if widgets::primary(ui, pal, label, !target.is_empty()).clicked() {
            ui.ctx().copy_text(payload.clone());
            st.copied_at = Some(Instant::now());
            ui.ctx().request_repaint_after(Duration::from_secs(2));
        }

        ui.horizontal(|ui| {
            ui.label(RichText::new("Request an amount").size(BODY).color(pal.text));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                widgets::switch(ui, pal, &mut st.request);
            });
        });
        if st.request {
            widgets::amount(ui, pal, "Amount", &mut st.amount, "XCR", None);
            if !st.amount.trim().is_empty() && parse_decimal_xcr(st.amount.trim()).is_none() {
                widgets::error(ui, pal, "Enter an amount like 5 or 2.50.");
            }
            widgets::field(ui, pal, "What it's for (optional)", &mut st.note, "Concert tickets");
        }
    });

    widgets::group_header(ui, pal, "Your handle");
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        if snap.handle.is_empty() {
            widgets::note(
                ui,
                pal,
                "A short name people can pay instead of a long address. 3–24 letters, numbers, _ or -. Costs 1 XCR for 3–4 characters, 0.10 XCR for longer.",
            );
            widgets::field(ui, pal, "Handle", &mut st.handle, "@alice");
            let valid = xcr_sdk::normalize_xcr_handle(&st.handle).is_some();
            let (label, can) = if st.handle.trim().is_empty() {
                ("Choose a handle", false)
            } else if !valid {
                ("Use 3–24 letters, numbers, _ or -", false)
            } else if snap.busy.is_some() {
                ("Please wait…", false)
            } else {
                ("Claim handle", true)
            };
            if widgets::primary(ui, pal, label, can).clicked() {
                ctrl.send(Command::ClaimHandle(st.handle.trim().to_owned()));
                st.handle.clear();
            }
        } else {
            ui.label(RichText::new(&snap.handle).size(22.0).strong().color(pal.hero));
            widgets::note(ui, pal, "People can pay you by typing this handle.");
        }
    });
}
