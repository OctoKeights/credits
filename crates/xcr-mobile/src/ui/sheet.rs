//! The review sheet (`docs/DESIGN.md` §1.1, §6): every action that signs something opens it
//! first. A bottom sheet over a scrim, with the drag handle, a plain-language summary, the full
//! address in groups, the fee and the total, and a hold-to-confirm button. Cancel, a tap on the
//! scrim and the system Back gesture all close it.

use egui::{Align2, CornerRadius, Id, Margin, Pos2, Rect, Sense, Stroke, Ui, Vec2};
use xcr_ui::{Banner, Button, Icon, TextRole, Weight, review_content, sheet_handle, space};

use super::theme::{self, Palette};
use super::widgets;
use crate::core::{Command, Controller, Snapshot};
use crate::runner::Insets;

/// A confirmation shown before anything is signed. Screens build it from what will happen;
/// the sheet adds the confirm control and Cancel.
pub struct Review {
    /// What kind of action this is: "You're sending", "Your vote".
    pub(super) title: String,
    /// The headline figure, e.g. "25.00 XCR".
    pub(super) hero: Option<String>,
    /// What will happen, in plain words: "You send 25.00 XCR to @maria."
    pub(super) summary: Option<String>,
    /// The other side of it: "They receive 25.00 XCR."
    pub(super) detail: Option<String>,
    /// The recipient's name or `@handle`, when known.
    pub(super) recipient: Option<String>,
    /// The full address, shown in groups so it can be checked character by character.
    pub(super) address: Option<(String, String)>,
    pub(super) lines: Vec<(String, String)>,
    pub(super) total: Option<(String, String)>,
    /// Nothing has been sent to this address from this phone that the app remembers.
    pub(super) first_time: bool,
    pub(super) warnings: Vec<String>,
    pub(super) confirm: String,
    pub(super) command: Option<Command>,
    /// A cancel window the sender may put on this payment (`super::cancellable::offer`).
    pub(super) cancel_window: Option<super::cancellable::CancelWindow>,
}

impl Review {
    pub(super) fn new(
        title: impl Into<String>,
        confirm: impl Into<String>,
        command: Command,
    ) -> Self {
        Self {
            title: title.into(),
            hero: None,
            summary: None,
            detail: None,
            recipient: None,
            address: None,
            lines: Vec::new(),
            total: None,
            first_time: false,
            warnings: Vec::new(),
            confirm: confirm.into(),
            command: Some(command),
            cancel_window: None,
        }
    }

    /// Offers a cancel window on this payment.
    pub(super) fn cancel_window(mut self, w: Option<super::cancellable::CancelWindow>) -> Self {
        self.cancel_window = w;
        self
    }

    pub(super) fn hero(mut self, h: impl Into<String>) -> Self {
        self.hero = Some(h.into());
        self
    }

    pub(super) fn summary(mut self, s: impl Into<String>) -> Self {
        self.summary = Some(s.into());
        self
    }

    pub(super) fn detail(mut self, d: impl Into<String>) -> Self {
        self.detail = Some(d.into());
        self
    }

    pub(super) fn recipient(mut self, r: impl Into<String>) -> Self {
        self.recipient = Some(r.into());
        self
    }

    pub(super) fn address(mut self, label: impl Into<String>, addr: impl Into<String>) -> Self {
        self.address = Some((label.into(), addr.into()));
        self
    }

    pub(super) fn line(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.lines.push((k.into(), v.into()));
        self
    }

    pub(super) fn total(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.total = Some((k.into(), v.into()));
        self
    }

    pub(super) fn first_time(mut self, first: bool) -> Self {
        self.first_time = first;
        self
    }

    pub(super) fn warn(mut self, w: impl Into<String>) -> Self {
        self.warnings.push(w.into());
        self
    }
}

/// How long the confirm button must be held, in seconds.
const HOLD_SECS: f64 = 0.6;

/// The primary button that confirms only after being held for [`HOLD_SECS`], filling as it
/// goes, so a stray tap never signs. A keyboard press or an accessibility action (a screen
/// reader's double-tap) confirms at once: those are deliberate already.
pub fn hold_to_confirm(ui: &mut Ui, pal: &Palette, label: &str, enabled: bool) -> bool {
    let theme = widgets::th(ui, pal);
    let resp = Button::primary(label)
        .icon(Icon::Check)
        .blocked((!enabled).then_some(label))
        .full_width()
        .show(ui, &theme);
    let id = resp.id.with("hold");
    let now = ui.input(|i| i.time);
    if resp.is_pointer_button_down_on() {
        let start = ui.data_mut(|d| *d.get_temp_mut_or_insert_with(id, || now));
        let t = ((now - start) / HOLD_SECS).clamp(0.0, 1.0) as f32;
        let h = theme.density.button_height();
        let bar = Rect::from_center_size(resp.rect.center(), Vec2::new(resp.rect.width(), h));
        let fill = Rect::from_min_max(bar.min, Pos2::new(bar.left() + bar.width() * t, bar.max.y));
        ui.painter().rect_filled(
            fill,
            CornerRadius::same(xcr_ui::radius::CONTROL),
            pal.on_primary.gamma_multiply(0.25),
        );
        ui.ctx().request_repaint();
        if t >= 1.0 && start.is_finite() {
            // Confirmed once; releasing afterwards does nothing more.
            ui.data_mut(|d| d.insert_temp(id, f64::INFINITY));
            return true;
        }
        false
    } else {
        let held = ui.data_mut(|d| d.remove_temp::<f64>(id));
        resp.clicked() && held.is_none()
    }
}

/// What the sheet did this frame.
#[derive(Default)]
pub struct Outcome {
    pub close: bool,
    pub confirmed: bool,
}

/// Draws the sheet for `review` (sliding in or out with `t` from 0 to 1).
pub fn show(
    ctx: &egui::Context,
    review: &mut Review,
    snap: &Snapshot,
    ctrl: &Controller,
    insets: Insets,
    t: f32,
) -> Outcome {
    let pal = theme::palette(ctx);
    let screen = ctx.screen_rect();
    let mut out = Outcome::default();

    // Scrim: tapping outside the sheet cancels.
    egui::Area::new(Id::new("scrim"))
        .order(egui::Order::Foreground)
        .fixed_pos(screen.min)
        .show(ctx, |ui| {
            let (r, resp) = ui.allocate_exact_size(screen.size(), Sense::click());
            ui.painter().rect_filled(r, 0, pal.scrim.gamma_multiply(t));
            if resp.clicked() {
                out.close = true;
            }
        });

    let width = screen.width().min(560.0);
    // Medium detent: at most 90% of the screen; the content scrolls inside.
    let max_h = (screen.height() - insets.top - space::XXL).max(240.0);
    // Room under the scrolling content for the confirm button, its caption, Cancel and the
    // home indicator, so they are always on screen.
    let controls = 250.0 + insets.bottom;
    let slide = (1.0 - t) * 420.0;
    let frame = pal.sheet().corner_radius(CornerRadius {
        nw: xcr_ui::radius::SHEET,
        ne: xcr_ui::radius::SHEET,
        sw: 0,
        se: 0,
    });
    let frame = frame.inner_margin(Margin {
        left: (space::LG + insets.left) as i8,
        right: (space::LG + insets.right) as i8,
        top: space::XS as i8,
        bottom: (insets.bottom + space::MD) as i8,
    });
    let shown = egui::Area::new(Id::new("sheet"))
        .order(egui::Order::Tooltip)
        .anchor(Align2::CENTER_BOTTOM, Vec2::new(0.0, slide))
        .show(ctx, |ui| {
            frame.show(ui, |ui| {
                ui.set_width(width - 2.0 * space::LG - insets.left - insets.right);
                let theme = widgets::th(ui, &pal);
                sheet_handle(ui, &theme);
                egui::ScrollArea::vertical()
                    .max_height((max_h - controls).max(120.0))
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = space::XS;
                        body(ui, &pal, review);
                        if let Some(w) = review.cancel_window.as_mut() {
                            super::cancellable::window_choice(ui, &pal, w);
                        }
                    });
                ui.add_space(space::MD);
                let can = snap.busy.is_none() && review.command.is_some();
                let label = if can {
                    review.confirm.as_str()
                } else {
                    "Please wait…"
                };
                if hold_to_confirm(ui, &pal, label, can)
                    && let Some(cmd) = review.command.take()
                {
                    // With a cancel window on, the cancellable form of the payment is sent.
                    let cmd = match &review.cancel_window {
                        Some(w) => w.command(cmd),
                        None => cmd,
                    };
                    ctrl.send(cmd);
                    out.close = true;
                    out.confirmed = true;
                }
                if can {
                    ui.vertical_centered(|ui| {
                        ui.label(
                            TextRole::Caption
                                .text("Press and hold to confirm")
                                .color(pal.text_muted),
                        );
                    });
                }
                if Button::tertiary("Cancel")
                    .full_width()
                    .show(ui, &theme)
                    .clicked()
                {
                    out.close = true;
                }
            });
        });
    // The area is placed from its size last frame, so when the content grows (a cancel window
    // switched on, text wrapping differently) draw once more before anyone sees it cut off.
    // Only growth past the tallest seen asks again, so a size that settles between two
    // values can't keep the app repainting.
    let h = shown.response.rect.height().round();
    let id = Id::new("sheet-height");
    let tallest = ctx.data_mut(|d| d.get_temp::<f32>(id)).unwrap_or(0.0);
    if h > tallest {
        ctx.data_mut(|d| d.insert_temp(id, h));
        ctx.request_repaint();
    }
    out
}

fn body(ui: &mut Ui, pal: &Palette, review: &Review) {
    let theme = widgets::th(ui, pal);
    ui.label(
        TextRole::Subhead
            .text(&review.title)
            .font(TextRole::Subhead.font_weighted(Weight::Medium))
            .color(pal.text_muted),
    );
    let warnings = |ui: &mut Ui| {
        for w in &review.warnings {
            widgets::callout(ui, pal, widgets::Tone::Warning, w);
        }
    };
    // With an address and a total, the kit's review layout: summary, full address in groups,
    // first-time note, fee lines and total.
    if let (Some((_, addr)), Some(total)) = (&review.address, &review.total) {
        // Warnings first here: a look-alike recipient must be read before anything else.
        warnings(ui);
        let summary = review
            .summary
            .clone()
            .or_else(|| review.hero.clone())
            .unwrap_or_default();
        let lines: Vec<(&str, &str)> = review
            .lines
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let _ = review_content(
            ui,
            &theme,
            &xcr_ui::Review {
                summary: &summary,
                detail: review.detail.as_deref(),
                recipient: review.recipient.as_deref(),
                address: addr,
                lines: &lines,
                total: (&total.0, &total.1),
                first_time: review.first_time,
            },
        );
        return;
    }

    if let Some(s) = &review.summary {
        ui.add(egui::Label::new(TextRole::Title2.text(s).color(pal.text)).wrap());
    }
    if let Some(h) = &review.hero {
        ui.label(
            TextRole::Display
                .text(h)
                .font(egui::FontId::new(30.0, Weight::Semibold.family()))
                .color(pal.text),
        );
    }
    if let Some(d) = &review.detail {
        ui.add(egui::Label::new(TextRole::Body.text(d).color(pal.text_muted)).wrap());
    }
    if let Some((label, addr)) = &review.address {
        ui.add_space(space::XS);
        widgets::label(ui, pal, label);
        widgets::address_groups(ui, pal, addr);
        if review.first_time {
            let _ = Banner::warning("First payment to this address")
                .message(
                    "Check every group of the address with the person you're paying, not just \
                     the first and last.",
                )
                .show(ui, &theme);
        }
    }
    if !review.lines.is_empty() || review.total.is_some() {
        ui.add_space(space::XS);
        for (k, v) in &review.lines {
            widgets::kv(ui, pal, k, TextRole::Body.text(v).color(pal.text));
        }
        if let Some((k, v)) = &review.total {
            let (r, _) =
                ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
            ui.painter()
                .hline(r.x_range(), r.center().y, Stroke::new(1.0_f32, pal.border));
            ui.horizontal(|ui| {
                ui.label(TextRole::Headline.text(k).color(pal.text));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(TextRole::Headline.text(v).color(pal.text));
                });
            });
        }
    }
    warnings(ui);
}
