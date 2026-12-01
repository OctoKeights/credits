//! The "Pending payments" card on Pay, and the cancel-window choice the send review offers.
//!
//! - Money on its way **to** this wallet that the sender can still cancel is shown apart from
//!   the balance, as "not yet yours", with when it becomes final.
//! - Money this wallet sent with a cancel window has a Cancel button while the window is open.
//! - The user sets the amount above which a first payment to someone new starts with the cancel
//!   window on.

use eframe::egui;
use xcr_cli::cancellable::time_left_label;
use xcr_sdk::cancellable_sends::CancellableStatus;
use xcr_types::Amount;
use xcr_ui::{Avatar, Button, Icon, ListRow, StatusChip, TextField, Tone, space};

use crate::backend::cancellable::CancellableCommand;
use crate::backend::{UiSnapshot, UserCommand};
use crate::kit;
use crate::review::{self, Review};
use crate::shell::Cx;

#[derive(Default)]
pub struct CancellableUi {
    threshold: String,
    editing_threshold: bool,
    show_settings: bool,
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

pub fn render(ui: &mut egui::Ui, cx: &mut Cx, st: &mut CancellableUi) {
    let th = cx.th;
    let snap = cx.snap;
    let view = &snap.cancellable;
    kit::card(ui, &th, "Pending payments", |ui| {
        let incoming: Vec<_> = view.pending.iter().filter(|p| !p.outgoing).collect();
        let outgoing: Vec<_> = view.pending.iter().filter(|p| p.outgoing).collect();
        if view.pending.is_empty() {
            kit::para(
                ui,
                &th,
                "Nothing pending. Payments with a cancel window wait here until they're final.",
            );
        }

        if !incoming.is_empty() {
            let total = incoming
                .iter()
                .fold(Amount::ZERO, |s, p| s.saturating_add(p.amount));
            let _ = xcr_ui::Banner::info(&format!(
                "{} on its way to you, not yours yet",
                snap.display_amount(total)
            ))
            .icon(Icon::Pending)
            .message("It isn't in your balance and you can't spend it yet. The sender can cancel until the time shown; after that it's yours.")
            .show(ui, &th);
            for p in incoming {
                let (chip, sub) = match p.status {
                    CancellableStatus::Cancellable => (
                        StatusChip::new(
                            Tone::Warning,
                            Icon::Timer,
                            format!("Yours in {}", time_left_label(p.settle_secs_left)),
                        ),
                        format!(
                            "From {} \u{00b7} they can cancel for {}",
                            p.sender.short_hex(),
                            time_left_label(p.cancel_secs_left)
                        ),
                    ),
                    _ => (
                        StatusChip::new(
                            Tone::Info,
                            Icon::Pending,
                            format!("Yours in {}", time_left_label(p.settle_secs_left)),
                        ),
                        format!(
                            "From {} \u{00b7} can't be cancelled now",
                            p.sender.short_hex()
                        ),
                    ),
                };
                ListRow::new(&snap.display_amount(p.amount))
                    .avatar(Avatar::Icon(Icon::Receive, Tone::Success))
                    .subtitle(&sub)
                    .chip(chip)
                    .static_row()
                    .show(ui, &th);
            }
        }

        if !outgoing.is_empty() {
            ui.add_space(space::XS);
            kit::subheading(ui, &th, "Sent with a cancel window");
            for p in outgoing {
                ui.horizontal(|ui| {
                    let sub = match p.status {
                        CancellableStatus::Cancellable => format!(
                            "To {} \u{00b7} you can cancel for {}",
                            p.recipient.short_hex(),
                            time_left_label(p.cancel_secs_left)
                        ),
                        _ => format!(
                            "To {} \u{00b7} final in {}",
                            p.recipient.short_hex(),
                            time_left_label(p.settle_secs_left)
                        ),
                    };
                    let w = ui.available_width() - 150.0;
                    ui.allocate_ui(egui::vec2(w.max(160.0), 0.0), |ui| {
                        ListRow::new(&snap.display_amount(p.amount))
                            .avatar(Avatar::Icon(Icon::Send, Tone::Neutral))
                            .subtitle(&sub)
                            .static_row()
                            .show(ui, &th);
                    });
                    if p.status == CancellableStatus::Cancellable {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if Button::destructive("Cancel payment")
                                .compact()
                                .show(ui, &th)
                                .clicked()
                            {
                                review::request(
                                    ui.ctx(),
                                    Review::new(
                                        "You're cancelling a payment",
                                        "Cancel payment",
                                        UserCommand::Cancellable(CancellableCommand::Cancel {
                                            send_id: p.send_id,
                                        }),
                                    )
                                    .summary(format!(
                                        "You cancel the {} you sent to {}.",
                                        p.amount.format_display(),
                                        p.recipient.short_hex()
                                    ))
                                    .detail("It comes back to your available balance.")
                                    .line("Window left", time_left_label(p.cancel_secs_left)),
                                );
                            }
                        });
                    }
                });
            }
        }

        if !view.ended.is_empty() {
            ui.add_space(space::XS);
            egui::CollapsingHeader::new("Recently ended").show(ui, |ui| {
                for e in &view.ended {
                    ListRow::new(&snap.display_amount(e.amount))
                        .subtitle(&format!("To {}", e.recipient.short_hex()))
                        .chip(StatusChip::new(
                            Tone::Neutral,
                            Icon::Check,
                            e.status.sender_label(),
                        ))
                        .static_row()
                        .show(ui, &th);
                }
            });
        }

        if view.unavailable {
            kit::note(ui, &th, "This node can't list pending payments right now.");
        }

        kit::divider(ui, &th);
        if kit::tertiary(
            ui,
            &th,
            if st.show_settings {
                "Hide the cancel window default"
            } else {
                "Cancel window default"
            },
        )
        .clicked()
        {
            st.show_settings = !st.show_settings;
        }
        if st.show_settings {
            if !st.editing_threshold {
                st.threshold = view.threshold.to_decimal_string();
            }
            kit::para(
                ui,
                &th,
                "The send review turns on a cancel window by itself for your first payment to someone new above this amount. You can always switch it on or off.",
            );
            ui.horizontal(|ui| {
                let w = 200.0_f32.min(ui.available_width() - 100.0);
                ui.allocate_ui(egui::vec2(w, 0.0), |ui| {
                    let r = TextField::new("Above (XCR)", &mut st.threshold).show(ui, &th);
                    if r.gained_focus() {
                        st.editing_threshold = true;
                    }
                });
                if Button::secondary("Save").compact().show(ui, &th).clicked() {
                    st.editing_threshold = false;
                    cx.send(UserCommand::Cancellable(CancellableCommand::SetThreshold {
                        amount_str: st.threshold.clone(),
                    }));
                }
            });
        }
    });
}
