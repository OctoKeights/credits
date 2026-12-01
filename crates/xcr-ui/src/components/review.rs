//! The review sheet's content: what a person reads before anything is signed.

use egui::{CornerRadius, Pos2, Rect, Response, Sense, Stroke, Ui, Vec2};

use super::{Banner, Theme, wrapped};
use crate::{TextRole, Weight, address_groups, radius, space};

/// What a review sheet shows. Build it from the transaction; the screen adds the title, the
/// confirm control (hold-to-confirm or biometric on phones) and Cancel.
#[derive(Clone, Copy, Debug)]
pub struct Review<'a> {
    /// What will happen, in plain words: "You send 25.00 XCR to @maria."
    pub summary: &'a str,
    /// The other side of it: "She receives 25.00 XCR."
    pub detail: Option<&'a str>,
    /// The recipient's name or `@handle`, when known.
    pub recipient: Option<&'a str>,
    /// The full address, always shown whole, in groups.
    pub address: &'a str,
    /// Lines before the total: `[("Amount", "25.00 XCR"), ("Network fee", "0.01 XCR")]`.
    pub lines: &'a [(&'a str, &'a str)],
    /// ("Total", "25.01 XCR").
    pub total: (&'a str, &'a str),
    /// Nothing has been sent to this address before: say so.
    pub first_time: bool,
}

/// Lays out a [`Review`]: the summary, the recipient and full address in groups, the
/// first-time note, the fee lines and the total.
pub fn review_content(ui: &mut Ui, theme: &Theme, review: &Review) -> Response {
    let pal = &theme.pal;
    ui.vertical(|ui| {
        ui.set_width(ui.available_width());
        ui.spacing_mut().item_spacing.y = space::XS;
        let w = ui.available_width();

        ui.label(wrapped(
            ui,
            review.summary,
            TextRole::Title2.font(),
            pal.text,
            w,
            false,
        ));
        if let Some(d) = review.detail {
            ui.label(wrapped(
                ui,
                d,
                TextRole::Body.font(),
                pal.text_muted,
                w,
                false,
            ));
        }

        ui.add_space(space::SM);
        ui.horizontal(|ui| {
            ui.label(
                TextRole::Subhead
                    .text("To")
                    .font(TextRole::Subhead.font_weighted(Weight::Medium))
                    .color(pal.text_muted),
            );
            if let Some(r) = review.recipient {
                ui.label(TextRole::Headline.text(r).color(pal.text));
            }
        });
        let mono = if theme.phone() { 15.0 } else { 14.0 };
        address_groups(ui, pal, review.address, mono, radius::CONTROL);

        if review.first_time {
            let _ = Banner::warning("First payment to this address")
                .message(
                    "Check every group of the address with the person you're paying, not just \
                     the first and last.",
                )
                .show(ui, theme);
        }

        ui.add_space(space::XS);
        for (label, value) in review.lines {
            amount_line(ui, theme, label, value, false);
        }
        divider(ui, theme);
        amount_line(ui, theme, review.total.0, review.total.1, true);
    })
    .response
}

fn amount_line(ui: &mut Ui, theme: &Theme, label: &str, value: &str, total: bool) {
    let pal = &theme.pal;
    let (role, weight, label_color) = if total {
        (TextRole::Headline, Weight::Semibold, pal.text)
    } else {
        (TextRole::Body, Weight::Regular, pal.text_muted)
    };
    ui.horizontal(|ui| {
        ui.label(
            role.text(label)
                .font(role.font_weighted(weight))
                .color(label_color),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(
                role.text(value)
                    .font(role.font_weighted(if total {
                        Weight::Semibold
                    } else {
                        Weight::Medium
                    }))
                    .color(pal.text),
            );
        });
    });
}

fn divider(ui: &mut Ui, theme: &Theme) {
    let (r, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
    ui.painter().line_segment(
        [r.left_center(), r.right_center()],
        Stroke::new(1.0_f32, theme.pal.border),
    );
}

/// The drag handle at the top of a phone bottom sheet.
pub fn sheet_handle(ui: &mut Ui, theme: &Theme) {
    let (r, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 20.0), Sense::hover());
    let bar = Rect::from_center_size(Pos2::new(r.center().x, r.top() + 8.0), Vec2::new(36.0, 4.0));
    ui.painter().rect_filled(
        bar,
        CornerRadius::same(radius::PILL),
        theme.pal.border_strong,
    );
}
