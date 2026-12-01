//! Receive: a QR code for the private or public address with the address in groups under it,
//! an optional requested amount, and (on its own screen) your `@handle`.

use std::time::{Duration, Instant};

use egui::Ui;
use xcr_sdk::{PaymentRequestUri, parse_decimal_xcr};
use xcr_ui::{Button, Card, Icon, TextField, TextRole};

use super::Review;
use super::theme::Palette;
use super::widgets;
use crate::core::{Command, Snapshot};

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

pub fn show(ui: &mut Ui, pal: &Palette, snap: &Snapshot, st: &mut State) {
    let theme = widgets::th(ui, pal);
    let _ = Card::new().show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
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
            st.qr = xcr_sdk::QrCode::encode_str(&payload)
                .ok()
                .map(|q| (payload.clone(), q));
        }
        ui.vertical_centered(|ui| {
            let size = ui.available_width().min(240.0);
            widgets::qr(ui, st.qr.as_ref().map(|(_, q)| q), size, pal.border);
            if let Some(a) = req.amount {
                ui.label(
                    TextRole::Headline
                        .text(format!("Requesting {}", snap.show(a)))
                        .color(pal.text),
                );
            }
        });

        // Copy and share under the code, the address in groups under that.
        let copied = st
            .copied_at
            .is_some_and(|t| t.elapsed() < Duration::from_secs(2));
        let label = if copied { "Copied" } else { "Copy" };
        let icon = if copied { Icon::Check } else { Icon::Copy };
        let copy = Button::primary(label)
            .icon(icon)
            .blocked(target.is_empty().then_some("No address yet"))
            .full_width()
            .show(ui, &theme);
        if copy.clicked() {
            ui.ctx().copy_text(payload.clone());
            st.copied_at = Some(Instant::now());
            ui.ctx().request_repaint_after(Duration::from_secs(2));
        }
        widgets::address_groups(ui, pal, &target);
        let blurb = match st.kind {
            Kind::Private => {
                "Every payment lands at a fresh one-time address, so nobody can link them to you. They're picked up automatically while the app is open."
            }
            Kind::Public => "Anyone can see payments to your public address.",
        };
        widgets::note(ui, pal, blurb);
    });

    let _ = Card::new().show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
        widgets::switch_row(
            ui,
            pal,
            "Request an amount",
            "Put the amount and a note in the code",
            &mut st.request,
        );
        if st.request {
            let bad = (!st.amount.trim().is_empty()
                && parse_decimal_xcr(st.amount.trim()).is_none())
            .then_some("Enter an amount like 5 or 2.50");
            let _ = xcr_ui::AmountInput::new("Amount", &mut st.amount, "XCR")
                .error(bad)
                .show(ui, &theme);
            let _ = TextField::new("What it's for (optional)", &mut st.note)
                .hint("Concert tickets")
                .show(ui, &theme);
        }
    });
}

/// Your `@handle`: claim one, or see the one you have.
pub fn handle(ui: &mut Ui, pal: &Palette, snap: &Snapshot, st: &mut State) -> Option<Review> {
    let theme = widgets::th(ui, pal);
    let mut review = None;
    let _ = Card::new().show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
        if snap.handle.is_empty() {
            widgets::note(
                ui,
                pal,
                "A short name people can pay instead of a long address. 3–24 letters, numbers, _ or -. Costs 1 XCR for 3–4 characters, 0.10 XCR for longer.",
            );
            let valid = xcr_sdk::normalize_xcr_handle(&st.handle).is_some();
            let err = (!st.handle.trim().is_empty() && !valid)
                .then_some("Use 3–24 letters, numbers, _ or -");
            let _ = TextField::new("Handle", &mut st.handle)
                .hint("@alice")
                .error(err)
                .show(ui, &theme);
            let (label, can) = if st.handle.trim().is_empty() {
                ("Choose a handle", false)
            } else if !valid {
                ("Use 3–24 letters, numbers, _ or -", false)
            } else if snap.busy.is_some() {
                ("Please wait…", false)
            } else {
                ("Claim handle", true)
            };
            if widgets::primary(ui, pal, label, can).clicked()
                && let Some(h) = xcr_sdk::normalize_xcr_handle(&st.handle)
            {
                let short = h.trim_start_matches('@').chars().count() <= 4;
                let cost = if short { "1.00 XCR" } else { "0.10 XCR" };
                let shown = format!("@{}", h.trim_start_matches('@'));
                review = Some(
                    Review::new(
                        "You're claiming a handle",
                        format!("Claim {shown}"),
                        Command::ClaimHandle(st.handle.trim().to_owned()),
                    )
                    .summary(format!("{shown} becomes your name for payments."))
                    .detail("People can pay you by typing it. It's public and points at your public address.")
                    .line("Handle", shown)
                    .total("Cost", cost),
                );
                st.handle.clear();
            }
        } else {
            ui.label(TextRole::Title2.text(&snap.handle).color(pal.primary));
            widgets::note(ui, pal, "People can pay you by typing this handle.");
            if widgets::pill_icon(ui, pal, Icon::Copy, "Copy handle").clicked() {
                ui.ctx().copy_text(snap.handle.clone());
            }
        }
    });
    review
}
