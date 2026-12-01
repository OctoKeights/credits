//! The one review step every money action goes through before anything is signed.
//!
//! Panels don't send money-moving commands directly. They build a [`Review`] describing
//! exactly what will happen and call [`request`]; the app shows it in a dialog with
//! [`show`], and only a click on the confirm button sends the command. Escape, Cancel or
//! clicking outside drops it. See `docs/DESIGN.md`.

use std::sync::{Arc, Mutex, mpsc};

use eframe::egui::{self, Color32, RichText};

use crate::backend::UserCommand;
use crate::theme_qr::ThemePalette;

/// What the review dialog shows, and the command it sends on confirm.
#[derive(Clone)]
pub struct Review {
    title: String,
    hero: Option<String>,
    address: Option<(String, String)>,
    lines: Vec<(String, String)>,
    warnings: Vec<String>,
    confirm: String,
    // Shared so the review can live in egui's context data, which needs `Clone`.
    command: Arc<Mutex<Option<UserCommand>>>,
    cancel_window: Option<CancelWindow>,
}

/// A cancel window the sender may put on this payment (`xcr_cli::cancellable`): the money
/// leaves now, but only the sender can cancel it until the window ends, and it is final after.
#[derive(Clone)]
struct CancelWindow {
    enabled: bool,
    window_secs: u64,
    /// Why it starts on, e.g. "First payment to this recipient above 100.00 XCR".
    why_on: Option<String>,
    /// The command to send instead, for the chosen window.
    make: Arc<dyn Fn(u64) -> UserCommand + Send + Sync>,
}

impl Review {
    /// `title` says what kind of action this is ("You're swapping"); `confirm` is the
    /// button label and should name the action ("Swap 20 XCR").
    pub fn new(title: impl Into<String>, confirm: impl Into<String>, command: UserCommand) -> Self {
        Self {
            title: title.into(),
            hero: None,
            address: None,
            lines: Vec::new(),
            warnings: Vec::new(),
            confirm: confirm.into(),
            command: Arc::new(Mutex::new(Some(command))),
            cancel_window: None,
        }
    }

    /// Offers a cancel window on this payment. `on` is whether it starts switched on (`why_on`
    /// says why); `make` builds the command for the window the user picks.
    pub fn cancel_window(
        mut self,
        on: bool,
        why_on: Option<String>,
        make: impl Fn(u64) -> UserCommand + Send + Sync + 'static,
    ) -> Self {
        self.cancel_window = Some(CancelWindow {
            enabled: on,
            window_secs: xcr_cli::cancellable::DEFAULT_WINDOW_SECS,
            why_on,
            make: Arc::new(make),
        });
        self
    }

    /// The headline figure, e.g. the amount being sent.
    pub fn hero(mut self, h: impl Into<String>) -> Self {
        self.hero = Some(h.into());
        self
    }

    /// An address shown in full, in groups of four, so it can be checked character by
    /// character (look-alike addresses are a common scam).
    pub fn address(mut self, label: impl Into<String>, addr: impl Into<String>) -> Self {
        self.address = Some((label.into(), addr.into()));
        self
    }

    pub fn line(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.lines.push((k.into(), v.into()));
        self
    }

    pub fn warn(mut self, w: impl Into<String>) -> Self {
        self.warnings.push(w.into());
        self
    }

    /// A warning shown above the others, for something that matters more (a look-alike
    /// recipient).
    pub fn warn_first(mut self, w: impl Into<String>) -> Self {
        self.warnings.insert(0, w.into());
        self
    }

    /// Renames the confirm button, e.g. "Send anyway" after a serious warning.
    pub fn confirm_label(mut self, label: impl Into<String>) -> Self {
        self.confirm = label.into();
        self
    }

    #[cfg(test)]
    pub fn confirm_text(&self) -> &str {
        &self.confirm
    }

    #[cfg(test)]
    pub fn warning_texts(&self) -> &[String] {
        &self.warnings
    }
}

fn slot() -> egui::Id {
    egui::Id::new("pending_money_review")
}

/// Asks the app to show `review`. Replaces any review that's already open.
pub fn request(ctx: &egui::Context, review: Review) {
    ctx.data_mut(|d| d.insert_temp(slot(), review));
}

/// Shows the pending review, if any. Sends its command only when the user confirms.
pub fn show(ctx: &egui::Context, pal: &ThemePalette, cmd_tx: &mpsc::Sender<UserCommand>) {
    let Some(review) = ctx.data(|d| d.get_temp::<Review>(slot())) else {
        return;
    };
    let mut confirm = false;
    let mut cancel = false;
    let mut window = review.cancel_window.clone();
    // An explicit frame, so the dialog reads correctly whatever the global style is.
    let frame = egui::Frame::popup(&ctx.style())
        .fill(pal.card)
        .stroke(egui::Stroke::new(1.0_f32, pal.border))
        .corner_radius(12)
        .inner_margin(egui::Margin::same(20));
    let modal = egui::Modal::new(egui::Id::new("money_review_modal"))
        .frame(frame)
        .show(ctx, |ui| {
            ui.set_width(480.0);
            ui.vertical_centered(|ui| {
                ui.label(RichText::new(&review.title).size(15.0).color(pal.muted));
                if let Some(h) = &review.hero {
                    ui.label(RichText::new(h).size(28.0).strong().color(pal.text));
                }
            });
            ui.add_space(6.0);
            if let Some((label, addr)) = &review.address {
                ui.label(RichText::new(label).small().color(pal.muted));
                xcr_ui::address_groups(ui, pal, addr, 14.0, 8);
                ui.add_space(4.0);
            }
            if !review.lines.is_empty() {
                pal.well_frame(12, 8).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    for (k, v) in &review.lines {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(k).color(pal.muted));
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    ui.add(
                                        egui::Label::new(RichText::new(v).strong().color(pal.text))
                                            .wrap(),
                                    );
                                },
                            );
                        });
                    }
                });
            }
            if let Some(w) = window.as_mut() {
                ui.add_space(4.0);
                show_cancel_window(ui, pal, w);
            }
            for w in &review.warnings {
                ui.add_space(2.0);
                ui.add(egui::Label::new(RichText::new(format!("⚠ {w}")).color(pal.gold)).wrap());
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                let half = (ui.available_width() - 8.0) / 2.0;
                if ui
                    .add_sized([half, 38.0], egui::Button::new("Cancel"))
                    .clicked()
                {
                    cancel = true;
                }
                let go = ui.add_sized(
                    [half, 38.0],
                    egui::Button::new(
                        RichText::new(&review.confirm)
                            .strong()
                            .color(Color32::WHITE),
                    )
                    .fill(pal.btn),
                );
                if go.clicked() {
                    confirm = true;
                }
            });
        });
    if modal.should_close() {
        cancel = true;
    }
    if confirm {
        if let Some(cmd) = review.command.lock().unwrap().take() {
            let cmd = match &window {
                Some(w) if w.enabled => (w.make)(w.window_secs),
                _ => cmd,
            };
            let _ = cmd_tx.send(cmd);
        }
        ctx.data_mut(|d| d.remove::<Review>(slot()));
    } else if cancel {
        ctx.data_mut(|d| d.remove::<Review>(slot()));
    } else if let Some(w) = window {
        // Keep the user's choice for the next frame.
        let mut kept = review;
        kept.cancel_window = Some(w);
        ctx.data_mut(|d| d.insert_temp(slot(), kept));
    }
}

/// The cancel-window choice: a switch, the window length, and what it means in plain words.
fn show_cancel_window(ui: &mut egui::Ui, pal: &ThemePalette, w: &mut CancelWindow) {
    pal.well_frame(12, 8).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.checkbox(
            &mut w.enabled,
            RichText::new("Let me cancel this payment for a while").strong(),
        );
        if w.enabled {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Cancel window").color(pal.muted));
                egui::ComboBox::from_id_salt("cancel_window_secs")
                    .selected_text(xcr_cli::cancellable::window_label(w.window_secs))
                    .show_ui(ui, |ui| {
                        for secs in xcr_cli::cancellable::WINDOW_CHOICES_SECS {
                            ui.selectable_value(
                                &mut w.window_secs,
                                secs,
                                xcr_cli::cancellable::window_label(secs),
                            );
                        }
                    });
            });
            ui.add(
                egui::Label::new(
                    RichText::new(format!(
                        "↩ The money leaves your wallet now, but it isn't the recipient's yet. Only you can cancel it, for {}; after that it is final. Same fee as any payment; unlike a private payment, the network sees who it goes to.",
                        xcr_cli::cancellable::window_label(w.window_secs)
                    ))
                    .small()
                    .color(pal.green),
                )
                .wrap(),
            );
        } else {
            ui.add(
                egui::Label::new(
                    RichText::new("Without a window this payment is final the moment you confirm.")
                        .small()
                        .color(pal.muted),
                )
                .wrap(),
            );
        }
        if let Some(why) = &w.why_on {
            ui.label(RichText::new(why).small().color(pal.muted));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;

    fn sample() -> Review {
        Review::new(
            "You're sending",
            "Send 25.00 XCR",
            UserCommand::SendSimplePayment {
                to: String::from("@maya"),
                amount_str: String::from("25.000000"),
                memo: String::new(),
            },
        )
        .hero("25.00 XCR")
        .address("To", "xcr1_9f2c41aa0b7e")
        .line("Network fee (at most)", "0.00001 XCR")
        .warn("Payments can't be undone.")
    }

    fn harness(tx: mpsc::Sender<UserCommand>) -> Harness<'static> {
        let pal = ThemePalette::light();
        let mut h = Harness::builder()
            .with_size(egui::vec2(800.0, 640.0))
            .build(move |ctx| show(ctx, &pal, &tx));
        crate::theme_qr::install_fonts(&h.ctx);
        crate::theme_qr::apply_credits_theme(&h.ctx, false);
        request(&h.ctx, sample());
        h.run();
        h
    }

    #[test]
    fn confirm_sends_the_command_exactly_once() {
        let (tx, rx) = mpsc::channel();
        let mut h = harness(tx);
        h.get_by_label("Send 25.00 XCR").click();
        h.run();
        assert!(matches!(
            rx.try_recv(),
            Ok(UserCommand::SendSimplePayment { .. })
        ));
        assert!(rx.try_recv().is_err(), "sent more than once");
        assert!(
            h.query_by_label("Send 25.00 XCR").is_none(),
            "dialog stayed open"
        );
    }

    fn harness_with_window(tx: mpsc::Sender<UserCommand>, on: bool) -> Harness<'static> {
        let pal = ThemePalette::light();
        let mut h = Harness::builder()
            .with_size(egui::vec2(800.0, 760.0))
            .build(move |ctx| show(ctx, &pal, &tx));
        crate::theme_qr::install_fonts(&h.ctx);
        crate::theme_qr::apply_credits_theme(&h.ctx, false);
        let r = sample().cancel_window(on, None, |window_secs| {
            UserCommand::Cancellable(crate::backend::cancellable::CancellableCommand::Send {
                to: String::from("@maya"),
                amount_str: String::from("25.000000"),
                window_secs,
            })
        });
        request(&h.ctx, r);
        h.run();
        h
    }

    #[test]
    fn cancel_window_on_sends_a_cancellable_payment_with_the_default_window() {
        let (tx, rx) = mpsc::channel();
        let mut h = harness_with_window(tx, true);
        assert!(
            h.query_by_label_contains("Only you can cancel it")
                .is_some()
        );
        h.get_by_label("Send 25.00 XCR").click();
        h.run();
        match rx.try_recv() {
            Ok(UserCommand::Cancellable(
                crate::backend::cancellable::CancellableCommand::Send { window_secs, .. },
            )) => assert_eq!(window_secs, xcr_cli::cancellable::DEFAULT_WINDOW_SECS),
            _ => panic!("expected a cancellable send"),
        }
        assert!(rx.try_recv().is_err(), "sent more than once");
    }

    #[test]
    fn switching_the_cancel_window_off_sends_an_ordinary_payment() {
        let (tx, rx) = mpsc::channel();
        let mut h = harness_with_window(tx, true);
        h.get_by_label("Let me cancel this payment for a while")
            .click();
        h.run();
        assert!(
            h.query_by_label_contains("final the moment you confirm")
                .is_some()
        );
        h.get_by_label("Send 25.00 XCR").click();
        h.run();
        assert!(matches!(
            rx.try_recv(),
            Ok(UserCommand::SendSimplePayment { .. })
        ));
    }

    #[test]
    #[ignore = "renders with the GPU; run with --ignored"]
    fn render_review_dialog_with_cancel_window() {
        let (tx, _rx) = mpsc::channel();
        let mut h = harness_with_window(tx, true);
        let dir = std::env::var("XCR_SCREENS_DIR").unwrap_or_else(|_| "target/screens".into());
        std::fs::create_dir_all(&dir).unwrap();
        h.render()
            .expect("render")
            .save(std::path::Path::new(&dir).join("desktop-review-cancel-window.png"))
            .unwrap();
    }

    #[test]
    fn cancel_sends_nothing() {
        let (tx, rx) = mpsc::channel();
        let mut h = harness(tx);
        h.get_by_label("Cancel").click();
        h.run();
        assert!(rx.try_recv().is_err(), "cancel sent the command");
        assert!(
            h.query_by_label("Send 25.00 XCR").is_none(),
            "dialog stayed open"
        );
    }

    #[test]
    #[ignore = "renders with the GPU; run with --ignored"]
    fn render_review_dialog() {
        let (tx, _rx) = mpsc::channel();
        let mut h = harness(tx);
        let dir = std::env::var("XCR_SCREENS_DIR").unwrap_or_else(|_| "target/screens".into());
        std::fs::create_dir_all(&dir).unwrap();
        h.render()
            .expect("render")
            .save(std::path::Path::new(&dir).join("desktop-review.png"))
            .unwrap();
    }
}
