//! Cancellable sends on the phone: the cancel-window choice on the send review, the pending
//! payments both ways (Wallet and Send tabs), and the new-recipient threshold (Settings).
//!
//! Money on its way to this wallet that the sender can still cancel is never counted in the
//! balance: it's shown apart, as "not yet yours", with when it becomes final.

use egui::{RichText, Ui};
use xcr_cli::cancellable::{WINDOW_CHOICES_SECS, time_left_label, window_label};
use xcr_sdk::cancellable_sends::CancellableStatus;
use xcr_sdk::parse_decimal_xcr;
use xcr_types::Amount;

use super::theme::{Palette, SPACE_S, SUBHEAD};
use super::widgets;
use crate::core::controller::cancellable::CancellableCommand;
use crate::core::{Command, Controller, Recipient, Snapshot};

/// A cancel window the sender may put on a payment under review.
pub struct CancelWindow {
    pub enabled: bool,
    pub window_secs: u64,
    /// Why it starts on.
    pub why_on: Option<String>,
    /// The command to send instead, for the chosen window.
    pub make: Box<dyn Fn(u64) -> Command>,
}

impl CancelWindow {
    /// The command to send on confirm: the cancellable one when the window is on.
    pub fn command(&self, plain: Command) -> Command {
        if self.enabled {
            (self.make)(self.window_secs)
        } else {
            plain
        }
    }
}

/// The cancel window offered when paying `to` (only a public address or @handle can take one),
/// starting on for a first payment to someone new above the user's threshold.
pub fn offer(snap: &Snapshot, to: &Recipient, amount: Amount) -> Option<CancelWindow> {
    if !matches!(to, Recipient::Pocket(_) | Recipient::Handle(_)) {
        return None;
    }
    let view = &snap.cancellable;
    let enabled = view.window_on_by_default(to.as_str(), amount);
    let why_on = enabled.then(|| {
        format!(
            "On because this is your first payment to them, above {}. Change this in Settings.",
            snap.show(view.threshold)
        )
    });
    let to = to.as_str().to_owned();
    Some(CancelWindow {
        enabled,
        window_secs: xcr_cli::cancellable::DEFAULT_WINDOW_SECS,
        why_on,
        make: Box::new(move |window_secs| {
            Command::Cancellable(CancellableCommand::Send {
                to: to.clone(),
                amount,
                window_secs,
            })
        }),
    })
}

/// The choice inside the review sheet: a switch, the window chips, and what it means.
pub fn window_choice(ui: &mut Ui, pal: &Palette, w: &mut CancelWindow) {
    pal.well_frame(12, 12).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Let me cancel for a while")
                    .strong()
                    .color(pal.text),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                widgets::switch(ui, pal, &mut w.enabled);
            });
        });
        if w.enabled {
            ui.horizontal_wrapped(|ui| {
                for secs in WINDOW_CHOICES_SECS {
                    if widgets::chip(ui, pal, &short_window(secs), w.window_secs == secs).clicked() {
                        w.window_secs = secs;
                    }
                }
            });
            ui.add(
                egui::Label::new(
                    RichText::new(format!(
                        "The money leaves now but isn't theirs yet. Only you can cancel it, for {}; then it's final. Same fee. Unlike a private payment, the network sees who it goes to.",
                        window_label(w.window_secs)
                    ))
                    .size(SUBHEAD)
                    .color(pal.green),
                )
                .wrap(),
            );
        } else {
            widgets::note(ui, pal, "Without a window, this payment is final once you confirm.");
        }
        if let Some(why) = &w.why_on {
            widgets::note(ui, pal, why);
        }
    });
}

fn short_window(secs: u64) -> String {
    match secs {
        s if s % 3_600 == 0 => format!("{} h", s / 3_600),
        s => format!("{} min", s / 60),
    }
}

/// Pending payments both ways. Shows nothing when there are none.
pub fn pending(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller) {
    let view = &snap.cancellable;
    if view.pending.is_empty() {
        return;
    }
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.spacing_mut().item_spacing.y = SPACE_S;
        widgets::card_title(ui, pal, "Pending payments");
        let incoming = view.incoming_total();
        if !incoming.is_zero() {
            widgets::callout(
                ui,
                pal,
                widgets::Tone::Info,
                &format!(
                    "{} is on its way to you but isn't yours yet: the sender can still cancel. It isn't in your balance until it's final.",
                    snap.show(incoming)
                ),
            );
        }
        for p in &view.pending {
            ui.horizontal(|ui| {
                let who = if p.outgoing {
                    format!("To {}", p.recipient.short_hex())
                } else {
                    format!("From {}", p.sender.short_hex())
                };
                ui.label(RichText::new(snap.show(p.amount)).strong().color(pal.text));
                ui.label(RichText::new(who).color(pal.muted));
            });
            let line = match (p.outgoing, p.status) {
                (true, CancellableStatus::Cancellable) => format!(
                    "You can cancel for {} · final in {}",
                    time_left_label(p.cancel_secs_left),
                    time_left_label(p.settle_secs_left)
                ),
                (false, CancellableStatus::Cancellable) => format!(
                    "Not yet yours · sender can cancel for {} · yours in {}",
                    time_left_label(p.cancel_secs_left),
                    time_left_label(p.settle_secs_left)
                ),
                (true, _) => format!("Final in {}", time_left_label(p.settle_secs_left)),
                (false, _) => format!(
                    "Can no longer be cancelled · yours in {}",
                    time_left_label(p.settle_secs_left)
                ),
            };
            widgets::note(ui, pal, &line);
            if p.outgoing
                && p.status == CancellableStatus::Cancellable
                && widgets::danger(ui, pal, "Cancel this payment", snap.busy.is_none()).clicked()
            {
                ctrl.send(Command::Cancellable(CancellableCommand::Cancel(p.send_id)));
            }
            widgets::row_divider(ui, pal, 0.0);
        }
    });
}

#[derive(Default)]
pub struct State {
    threshold: String,
    editing: bool,
}

/// Settings: the amount above which a first payment to someone new offers a cancel window.
pub fn threshold_setting(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) {
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::card_title(ui, pal, "Cancel window");
        widgets::note(
            ui,
            pal,
            "The send review switches on a cancel window by itself for your first payment to someone new above this amount. You can always switch it on or off.",
        );
        if !st.editing {
            st.threshold = snap.cancellable.threshold.to_decimal_string();
        }
        let r = widgets::field(ui, pal, "Above (XCR)", &mut st.threshold, "100");
        if r.gained_focus() {
            st.editing = true;
        }
        let parsed = parse_decimal_xcr(st.threshold.trim());
        if widgets::secondary(ui, pal, "Save").clicked()
            && let Some(t) = parsed
        {
            st.editing = false;
            ctrl.send(Command::Cancellable(CancellableCommand::SetThreshold(t)));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::Appearance;
    use crate::core::demo::demo_snapshot;

    fn xcr(n: u64) -> Amount {
        Amount::from_credits(n).unwrap()
    }

    #[test]
    fn the_review_offers_a_window_only_where_it_can_work_and_defaults_it_for_new_big_payments() {
        let mut snap = demo_snapshot(Appearance::Light);
        let shop = Recipient::Handle("@shop".into());
        let big = offer(&snap, &shop, xcr(250)).expect("handles can take a window");
        assert!(big.enabled && big.why_on.is_some());
        assert_eq!(big.window_secs, xcr_cli::cancellable::DEFAULT_WINDOW_SECS);
        let small = offer(&snap, &shop, xcr(5)).unwrap();
        assert!(!small.enabled && small.why_on.is_none());
        assert!(
            offer(
                &snap,
                &Recipient::Stealth(snap.stealth_uri.clone()),
                xcr(250)
            )
            .is_none()
        );

        // Someone already paid isn't new, so no default.
        snap.cancellable.known_recipients.push("@shop".into());
        assert!(!offer(&snap, &shop, xcr(250)).unwrap().enabled);
    }

    #[test]
    fn confirming_sends_the_cancellable_command_only_when_the_window_is_on() {
        let snap = demo_snapshot(Appearance::Light);
        let plain = || Command::DismissToast;
        let mut w = offer(&snap, &Recipient::Handle("@shop".into()), xcr(250)).unwrap();
        w.window_secs = 600;
        match w.command(plain()) {
            Command::Cancellable(CancellableCommand::Send {
                to,
                amount,
                window_secs,
            }) => assert_eq!((to.as_str(), amount, window_secs), ("@shop", xcr(250), 600)),
            other => panic!("unexpected {other:?}"),
        }
        w.enabled = false;
        assert!(matches!(w.command(plain()), Command::DismissToast));
    }
}
