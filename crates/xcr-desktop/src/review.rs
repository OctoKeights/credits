//! The one review step every signing action goes through (`docs/DESIGN.md` §1.1).
//!
//! Panels don't send money-moving commands directly. They build a [`Review`] describing
//! exactly what will happen and call [`request`]; the app shows it as a centred dialog with
//! [`show`], and only the confirm button sends the command. Escape, Cancel or a click outside
//! drops it. The dialog is the kit's review sheet: what happens in plain words, the full
//! address in groups, a note when it's the first payment to that address, the fee and total.

use std::sync::{Arc, Mutex, mpsc};

use eframe::egui::{self, Align, Layout};
use xcr_ui::{Banner, Button, Icon, TextRole, Theme, Weight, space};

use crate::backend::UserCommand;
use crate::kit;
use crate::theme_qr::ThemePalette;

/// A label and its value.
type Line = (String, String);

/// What the review dialog shows, and the command it sends on confirm.
#[derive(Clone)]
pub struct Review {
    title: String,
    summary: Option<String>,
    detail: Option<String>,
    hero: Option<String>,
    recipient: Option<String>,
    address: Option<(String, String)>,
    first_time: bool,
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
            summary: None,
            detail: None,
            hero: None,
            recipient: None,
            address: None,
            first_time: false,
            lines: Vec::new(),
            warnings: Vec::new(),
            confirm: confirm.into(),
            command: Arc::new(Mutex::new(Some(command))),
            cancel_window: None,
        }
    }

    /// What will happen, in one plain sentence: "You send 25.00 XCR to @maria." Without it the
    /// dialog says the title and the headline figure.
    pub fn summary(mut self, s: impl Into<String>) -> Self {
        self.summary = Some(s.into());
        self
    }

    /// The other side of it: "They receive 25.00 XCR."
    pub fn detail(mut self, s: impl Into<String>) -> Self {
        self.detail = Some(s.into());
        self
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

    /// The recipient's name or `@handle`, shown above the address.
    pub fn recipient(mut self, r: impl Into<String>) -> Self {
        self.recipient = Some(r.into());
        self
    }

    /// Nothing has been sent to this address before: the dialog says so.
    pub fn first_time(mut self, first: bool) -> Self {
        self.first_time = first;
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

    /// The sentence at the top of the dialog.
    fn summary_text(&self) -> String {
        if let Some(s) = &self.summary {
            return s.clone();
        }
        let title = self.title.trim_end_matches([':', '.']);
        match &self.hero {
            Some(h) => format!("{title} {h}."),
            None => format!("{title}."),
        }
    }

    /// The fee lines and the total. The total is the last "Total…" line, or the headline
    /// figure as the amount when there's no total.
    fn lines_and_total(&self) -> (Vec<Line>, Option<Line>) {
        let total_at = self
            .lines
            .iter()
            .rposition(|(k, _)| k.to_ascii_lowercase().starts_with("total"));
        let mut lines = self.lines.clone();
        let total = match total_at {
            Some(i) => Some(lines.remove(i)),
            None => self.hero.clone().map(|h| (String::from("Amount"), h)),
        };
        (lines, total)
    }
}

fn slot() -> egui::Id {
    egui::Id::new("pending_money_review")
}

/// Asks the app to show `review`. Replaces any review that's already open.
pub fn request(ctx: &egui::Context, review: Review) {
    ctx.data_mut(|d| d.insert_temp(slot(), review));
}

/// Whether a review is waiting for the user.
pub fn is_open(ctx: &egui::Context) -> bool {
    ctx.data(|d| d.get_temp::<Review>(slot()).is_some())
}

/// Shows the pending review, if any. Sends its command only when the user confirms.
pub fn show(ctx: &egui::Context, pal: &ThemePalette, cmd_tx: &mpsc::Sender<UserCommand>) {
    let Some(review) = ctx.data(|d| d.get_temp::<Review>(slot())) else {
        return;
    };
    let th = kit::theme(pal);
    let mut confirm = false;
    let mut cancel = false;
    let mut window = review.cancel_window.clone();
    let screen = ctx.screen_rect();
    let width = 520.0_f32.min(screen.width() - 2.0 * space::XXL);
    let max_body = (screen.height() - 2.0 * space::XXL - 160.0).max(200.0);
    let modal = egui::Modal::new(egui::Id::new("money_review_modal"))
        .frame(
            pal.sheet()
                .inner_margin(egui::Margin::same(space::XL as i8)),
        )
        .backdrop_color(pal.scrim)
        .show(ctx, |ui| {
            ui.set_width(width);
            ui.horizontal(|ui| {
                ui.label(TextRole::Title2.text("Review").color(pal.text));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if xcr_ui::icon_button(ui, &th, Icon::Close).clicked() {
                        cancel = true;
                    }
                });
            });
            ui.add_space(space::XS);
            egui::ScrollArea::vertical()
                .max_height(max_body)
                .auto_shrink([false, true])
                .show(ui, |ui| body(ui, &th, &review, window.as_mut()));
            ui.add_space(space::MD);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = space::XS;
                if Button::primary(&review.confirm).show(ui, &th).clicked() {
                    confirm = true;
                }
                if Button::tertiary("Cancel").show(ui, &th).clicked() {
                    cancel = true;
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

/// The dialog's content: the kit's review layout when there's an address to check, the same
/// layout without the address block otherwise.
fn body(ui: &mut egui::Ui, th: &Theme, review: &Review, window: Option<&mut CancelWindow>) {
    let pal = &th.pal;
    let summary = review.summary_text();
    let (lines, total) = review.lines_and_total();
    if let (Some((_, addr)), Some((tk, tv))) = (&review.address, &total) {
        let line_refs: Vec<(&str, &str)> = lines
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        xcr_ui::review_content(
            ui,
            th,
            &xcr_ui::Review {
                summary: &summary,
                detail: review.detail.as_deref(),
                recipient: review.recipient.as_deref(),
                address: addr,
                lines: &line_refs,
                total: (tk, tv),
                first_time: review.first_time,
            },
        );
    } else {
        ui.spacing_mut().item_spacing.y = space::XS;
        ui.add(egui::Label::new(TextRole::Title2.text(&summary).color(pal.text)).wrap());
        if let Some(d) = &review.detail {
            ui.add(egui::Label::new(TextRole::Body.text(d).color(pal.text_muted)).wrap());
        }
        if let Some((label, addr)) = &review.address {
            ui.add_space(space::XS);
            ui.label(TextRole::Subhead.text(label).color(pal.text_muted));
            xcr_ui::address_groups(ui, pal, addr, 14.0, xcr_ui::radius::CONTROL);
        }
        ui.add_space(space::SM);
        for (k, v) in &lines {
            kit::kv(ui, th, k, v);
        }
        if let Some((k, v)) = &total {
            kit::divider(ui, th);
            ui.horizontal(|ui| {
                ui.label(TextRole::Headline.text(k).color(pal.text));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(
                        TextRole::Headline
                            .text(v)
                            .font(TextRole::Headline.font_weighted(Weight::Semibold))
                            .color(pal.text),
                    );
                });
            });
        }
    }
    if let Some(w) = window {
        ui.add_space(space::SM);
        show_cancel_window(ui, th, w);
    }
    for w in &review.warnings {
        ui.add_space(space::XS);
        let _ = Banner::warning(w).show(ui, th);
    }
}

/// The cancel-window choice: a switch, the window length, and what it means in plain words.
fn show_cancel_window(ui: &mut egui::Ui, th: &Theme, w: &mut CancelWindow) {
    let pal = &th.pal;
    pal.well().show(ui, |ui| {
        ui.set_width(ui.available_width());
        kit::toggle_row(
            ui,
            th,
            &mut w.enabled,
            "Let me cancel this payment for a while",
            "",
        );
        if w.enabled {
            ui.horizontal(|ui| {
                ui.label(TextRole::Subhead.text("Cancel window").color(pal.text_muted));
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
            kit::para(
                ui,
                th,
                &format!(
                    "The money leaves your wallet now, but it isn't the recipient's yet. Only you can cancel it, for {}; after that it is final. Same fee as any payment; unlike a private payment, the network sees who it goes to.",
                    xcr_cli::cancellable::window_label(w.window_secs)
                ),
            );
        } else {
            kit::para(
                ui,
                th,
                "Without a window this payment is final the moment you confirm.",
            );
        }
        if let Some(why) = &w.why_on {
            kit::note(ui, th, why);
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
