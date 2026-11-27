//! Receive: QR codes for the private stealth address and the public pocket, plus @handles.

use egui::{RichText, Ui};

use super::theme::Palette;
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
    handle: String,
    qr: Option<(String, xcr_sdk::QrCode)>,
    copied_at: Option<std::time::Instant>,
}

pub fn show(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, st: &mut State) {
    pal.card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::section_title(ui, pal, "Receive");
        widgets::segmented(
            ui,
            pal,
            &mut st.kind,
            &[(Kind::Private, "Private"), (Kind::Public, "Public")],
        );

        let (payload, shown, blurb) = match st.kind {
            Kind::Private => (
                snap.stealth_uri.clone(),
                snap.stealth_uri.clone(),
                "Each payment lands at a fresh one-time address, so nobody can link payments to you. Incoming private payments are picked up automatically while the app is open.",
            ),
            Kind::Public => {
                let target = if snap.handle.is_empty() {
                    snap.short_address.clone()
                } else {
                    snap.handle.clone()
                };
                (
                    format!("xcr:{target}"),
                    target,
                    "Your public pocket. Anyone can see payments to it on chain.",
                )
            }
        };

        if st.qr.as_ref().is_none_or(|(p, _)| *p != payload) {
            st.qr = xcr_sdk::QrCode::encode_str(&payload).ok().map(|q| (payload.clone(), q));
        }
        ui.add_space(6.0);
        ui.vertical_centered(|ui| {
            let size = ui.available_width().min(280.0);
            widgets::qr(ui, st.qr.as_ref().map(|(_, q)| q), size, pal.border);
        });
        ui.add_space(6.0);
        widgets::address_text(ui, pal, &shown);
        let copied = st.copied_at.is_some_and(|t| t.elapsed().as_secs() < 2);
        let label = if copied { "Copied ✔" } else { "Copy" };
        if widgets::primary(ui, pal, label, !shown.is_empty()).clicked() {
            ui.ctx().copy_text(payload.clone());
            st.copied_at = Some(std::time::Instant::now());
            ui.ctx().request_repaint_after(std::time::Duration::from_secs(2));
        }
        widgets::note(ui, pal, blurb);
        if st.kind == Kind::Public && snap.handle.is_empty() {
            widgets::note(ui, pal, &format!("Full address: {}", snap.full_address_hex));
        }
    });

    ui.add_space(4.0);
    pal.card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        if snap.handle.is_empty() {
            widgets::section_title(ui, pal, "Get an @handle");
            widgets::note(
                ui,
                pal,
                "A short name people can pay instead of an address. Payments to a handle go to your private address. 3–24 letters, numbers, _ or -. Costs 1 XCR for 3–4 letters, 0.10 XCR otherwise.",
            );
            widgets::field(ui, pal, "Handle", &mut st.handle, "@alice");
            let valid = xcr_sdk::normalize_xcr_handle(&st.handle).is_some();
            if !st.handle.trim().is_empty() && !valid {
                widgets::error(ui, pal, "Use 3–24 lowercase letters, numbers, _ or -.");
            }
            if widgets::primary(ui, pal, "Claim handle", valid && snap.busy.is_none()).clicked() {
                ctrl.send(Command::ClaimHandle(st.handle.trim().to_owned()));
                st.handle.clear();
            }
        } else {
            widgets::section_title(ui, pal, "Your handle");
            ui.label(RichText::new(&snap.handle).size(20.0).strong().color(pal.hero));
            widgets::note(ui, pal, "People can pay you by typing this handle.");
        }
    });
}
