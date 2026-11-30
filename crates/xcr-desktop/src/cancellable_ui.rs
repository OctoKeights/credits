//! The "Pending payments" card on the Send & Receive tab, and the cancel-window choice the send
//! review offers.
//!
//! - Money on its way **to** this wallet that the sender can still cancel is shown apart from
//!   the balance, as "not yet yours", with when it becomes final.
//! - Money this wallet sent with a cancel window has a Cancel button while the window is open.
//! - The user sets the amount above which a first payment to someone new starts with the cancel
//!   window on.

use std::sync::mpsc;

use eframe::egui::{self, RichText};
use xcr_cli::cancellable::time_left_label;
use xcr_sdk::cancellable_sends::CancellableStatus;
use xcr_types::Amount;

use crate::backend::cancellable::CancellableCommand;
use crate::backend::{UiSnapshot, UserCommand};
use crate::theme_qr::ThemePalette;

#[derive(Default)]
pub struct CancellableUi {
    threshold: String,
    editing_threshold: bool,
}

/// Whether the review may offer a cancel window for paying `to`, and if so whether it starts on
/// and why. Only public addresses and @handles can take one: a private address hides who the
/// network should settle to.
pub fn window_option(
    snap: &UiSnapshot,
    to: &str,
    amount: Amount,
) -> Option<(bool, Option<String>)> {
    let parsed = xcr_sdk::parse_recipient(to).ok()?;
    if !matches!(
        parsed.recipient,
        xcr_sdk::Recipient::Pocket(_) | xcr_sdk::Recipient::Handle(_)
    ) {
        return None;
    }
    let view = &snap.cancellable;
    let on = view.window_on_by_default(to, amount);
    let why = on.then(|| {
        format!(
            "On because this is your first payment to this recipient, and it's above {} (change this under Pending payments).",
            view.threshold.format_display()
        )
    });
    Some((on, why))
}

pub fn render(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut CancellableUi,
    cmd_tx: &mpsc::Sender<UserCommand>,
) {
    let view = &snap.cancellable;
    pal.card_frame(16, 8).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.label(RichText::new("⏳ Pending payments").size(17.0).strong());
        let incoming: Vec<_> = view.pending.iter().filter(|p| !p.outgoing).collect();
        let outgoing: Vec<_> = view.pending.iter().filter(|p| p.outgoing).collect();
        if view.pending.is_empty() {
            ui.label(
                RichText::new(
                    "Nothing pending. Payments with a cancel window show here until they're final.",
                )
                .small()
                .color(pal.muted),
            );
        }

        if !incoming.is_empty() {
            let total = incoming
                .iter()
                .fold(Amount::ZERO, |s, p| s.saturating_add(p.amount));
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!("On the way to you: {} (not yet yours)", total.format_display()))
                    .strong()
                    .color(pal.gold),
            );
            ui.label(
                RichText::new("It isn't in your balance and you can't spend it yet. The sender can still cancel until the time shown; after that it's yours and final.")
                    .small()
                    .color(pal.muted),
            );
            for p in incoming {
                pal.well_frame(10, 6).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(p.amount.format_display()).strong());
                        ui.label(RichText::new(format!("from {}", p.sender.short_hex())).color(pal.muted));
                    });
                    let line = match p.status {
                        CancellableStatus::Cancellable => format!(
                            "Not yet yours · sender can cancel for {} · yours in {}",
                            time_left_label(p.cancel_secs_left),
                            time_left_label(p.settle_secs_left)
                        ),
                        _ => format!(
                            "Can no longer be cancelled · yours in {}",
                            time_left_label(p.settle_secs_left)
                        ),
                    };
                    ui.label(RichText::new(line).small());
                });
            }
        }

        if !outgoing.is_empty() {
            ui.add_space(4.0);
            ui.label(RichText::new("Sent with a cancel window").strong());
            for p in outgoing {
                pal.well_frame(10, 6).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(p.amount.format_display()).strong());
                        ui.label(RichText::new(format!("to {}", p.recipient.short_hex())).color(pal.muted));
                        if p.status == CancellableStatus::Cancellable {
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui
                                    .button(RichText::new("↩ Cancel payment").color(pal.red))
                                    .clicked()
                                {
                                    let _ = cmd_tx.send(UserCommand::Cancellable(
                                        CancellableCommand::Cancel { send_id: p.send_id },
                                    ));
                                }
                            });
                        }
                    });
                    let line = match p.status {
                        CancellableStatus::Cancellable => format!(
                            "You can cancel for {} · final in {}",
                            time_left_label(p.cancel_secs_left),
                            time_left_label(p.settle_secs_left)
                        ),
                        _ => format!(
                            "Window ended · final in {}",
                            time_left_label(p.settle_secs_left)
                        ),
                    };
                    ui.label(RichText::new(line).small());
                });
            }
        }

        if !view.ended.is_empty() {
            ui.add_space(4.0);
            egui::CollapsingHeader::new("Recently ended").show(ui, |ui| {
                for (_, to, amount, status) in &view.ended {
                    ui.label(
                        RichText::new(format!(
                            "{} to {}: {}",
                            amount.format_display(),
                            to.short_hex(),
                            status.sender_label()
                        ))
                        .small(),
                    );
                }
            });
        }

        if view.unavailable {
            ui.label(
                RichText::new("This node can't list pending payments right now.")
                    .small()
                    .color(pal.muted),
            );
        }

        ui.add_space(4.0);
        egui::CollapsingHeader::new("Cancel window default").show(ui, |ui| {
            if !st.editing_threshold {
                st.threshold = view.threshold.to_decimal_string();
            }
            ui.label(
                RichText::new("The send review turns on a cancel window by itself for your first payment to someone new above this amount. You can always switch it on or off.")
                    .small()
                    .color(pal.muted),
            );
            ui.horizontal(|ui| {
                ui.label("Above (XCR):");
                let r = ui.add(egui::TextEdit::singleline(&mut st.threshold).desired_width(90.0));
                if r.gained_focus() {
                    st.editing_threshold = true;
                }
                if ui.button("Save").clicked() {
                    st.editing_threshold = false;
                    let _ = cmd_tx.send(UserCommand::Cancellable(CancellableCommand::SetThreshold {
                        amount_str: st.threshold.clone(),
                    }));
                }
            });
        });
    });
}
