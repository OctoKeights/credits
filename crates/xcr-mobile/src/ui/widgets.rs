//! Touch-sized building blocks shared by every screen.

use egui::{
    Align2, Color32, CornerRadius, FontId, Mesh, Pos2, Rect, Response, RichText, Sense, Stroke,
    StrokeKind, Ui, Vec2,
};

use super::theme::{BANNER_BLUE, BANNER_TEAL, Palette, TOUCH};

/// Full-width filled button. Disabled buttons stay visible but greyed.
pub fn primary(ui: &mut Ui, pal: &Palette, text: &str, enabled: bool) -> Response {
    filled(ui, pal.btn, text, enabled)
}

pub fn success(ui: &mut Ui, pal: &Palette, text: &str, enabled: bool) -> Response {
    filled(ui, pal.btn_green, text, enabled)
}

fn filled(ui: &mut Ui, fill: Color32, text: &str, enabled: bool) -> Response {
    // Disabled buttons are drawn by hand rather than with `add_enabled`, whose fade turns
    // white-on-pale into an empty box.
    let (bg, fg) = if enabled {
        (fill, Color32::WHITE)
    } else {
        let v = ui.visuals();
        (v.widgets.inactive.bg_fill, v.weak_text_color())
    };
    let btn = egui::Button::new(RichText::new(text).strong().size(17.0).color(fg))
        .fill(bg)
        .corner_radius(CornerRadius::same(12))
        .min_size(Vec2::new(ui.available_width(), 52.0))
        .sense(if enabled {
            Sense::click()
        } else {
            Sense::hover()
        });
    ui.add(btn)
}

/// The Credits double-bar V (an upside-down A) drawn as strokes, since the `∀` glyph isn't
/// in egui's built-in fonts.
pub fn logo(ui: &mut Ui, size: f32, color: Color32) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let p = ui.painter();
    let w = size * 0.11;
    let s = Stroke::new(w, color);
    let top_l = rect.left_top() + Vec2::new(size * 0.14, size * 0.12);
    let top_r = rect.right_top() + Vec2::new(-size * 0.14, size * 0.12);
    let bottom = rect.center_bottom() - Vec2::new(0.0, size * 0.1);
    p.line_segment([top_l, bottom], s);
    p.line_segment([top_r, bottom], s);
    // Two bars, for the "double-bar" mark.
    for t in [0.36, 0.52] {
        let y = rect.top() + size * t;
        let half = (1.0 - (y - top_l.y) / (bottom.y - top_l.y)) * (top_r.x - top_l.x) / 2.0;
        p.line_segment(
            [
                Pos2::new(rect.center().x - half, y),
                Pos2::new(rect.center().x + half, y),
            ],
            Stroke::new(w * 0.7, color),
        );
    }
    resp
}

/// Full-width outlined button.
pub fn secondary(ui: &mut Ui, text: &str) -> Response {
    ui.add(
        egui::Button::new(RichText::new(text).size(16.0))
            .corner_radius(CornerRadius::same(12))
            .min_size(Vec2::new(ui.available_width(), 48.0)),
    )
}

/// A row of equal-width pills; returns true when the selection changed.
pub fn segmented<T: Copy + PartialEq>(
    ui: &mut Ui,
    pal: &Palette,
    value: &mut T,
    options: &[(T, &str)],
) -> bool {
    let mut changed = false;
    let gap = 6.0;
    let w = ((ui.available_width() - gap * (options.len() as f32 - 1.0)) / options.len() as f32)
        .max(40.0);
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = gap;
        for (opt, label) in options {
            let on = *value == *opt;
            let btn = egui::Button::new(RichText::new(*label).size(15.0).strong().color(if on {
                Color32::WHITE
            } else {
                pal.text
            }))
            .fill(if on { pal.btn } else { pal.input })
            .stroke(Stroke::new(1.0_f32, if on { pal.btn } else { pal.border }))
            .corner_radius(CornerRadius::same(10))
            .min_size(Vec2::new(w, 40.0));
            if ui.add(btn).clicked() && !on {
                *value = *opt;
                changed = true;
            }
        }
    });
    changed
}

/// Single-line input with a label above it.
pub fn field(ui: &mut Ui, pal: &Palette, label: &str, text: &mut String, hint: &str) -> Response {
    ui.label(RichText::new(label).size(14.0).color(pal.muted));
    ui.add(
        egui::TextEdit::singleline(text)
            .hint_text(hint)
            .desired_width(f32::INFINITY)
            .margin(egui::Margin::symmetric(12, 12))
            .font(FontId::proportional(17.0)),
    )
}

pub fn password(ui: &mut Ui, pal: &Palette, label: &str, text: &mut String) -> Response {
    ui.label(RichText::new(label).size(14.0).color(pal.muted));
    ui.add(
        egui::TextEdit::singleline(text)
            .password(true)
            .desired_width(f32::INFINITY)
            .margin(egui::Margin::symmetric(12, 12))
            .font(FontId::proportional(17.0)),
    )
}

/// Large numeric input for amounts.
pub fn amount(ui: &mut Ui, pal: &Palette, label: &str, text: &mut String, unit: &str) -> Response {
    ui.label(RichText::new(label).size(14.0).color(pal.muted));
    ui.horizontal(|ui| {
        let unit_w = 64.0;
        let r = ui.add(
            egui::TextEdit::singleline(text)
                .hint_text("0")
                .desired_width(ui.available_width() - unit_w)
                .margin(egui::Margin::symmetric(12, 10))
                .font(FontId::proportional(24.0)),
        );
        ui.label(RichText::new(unit).size(16.0).strong().color(pal.muted));
        r
    })
    .inner
}

/// A label / value row used in summaries.
pub fn kv(ui: &mut Ui, pal: &Palette, k: &str, v: impl Into<RichText>) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(k).color(pal.muted));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(v.into());
        });
    });
}

pub fn section_title(ui: &mut Ui, pal: &Palette, text: &str) {
    ui.label(RichText::new(text).size(18.0).strong().color(pal.text));
}

pub fn note(ui: &mut Ui, pal: &Palette, text: &str) {
    ui.label(RichText::new(text).size(13.5).color(pal.muted));
}

pub fn error(ui: &mut Ui, pal: &Palette, text: &str) {
    ui.label(RichText::new(text).size(14.0).color(pal.red));
}

/// The teal-to-blue banner gradient filling `rect`, matching the desktop header.
pub fn gradient(rect: Rect, dark: bool) -> egui::Shape {
    let (a, b) = if dark {
        (
            BANNER_TEAL.gamma_multiply(0.75),
            BANNER_BLUE.gamma_multiply(0.75),
        )
    } else {
        (BANNER_TEAL, BANNER_BLUE)
    };
    let mut mesh = Mesh::default();
    mesh.colored_vertex(rect.left_bottom(), a);
    mesh.colored_vertex(rect.left_top(), lerp(a, b, 0.5));
    mesh.colored_vertex(rect.right_top(), b);
    mesh.colored_vertex(rect.right_bottom(), lerp(a, b, 0.5));
    mesh.add_triangle(0, 1, 2);
    mesh.add_triangle(0, 2, 3);
    egui::Shape::mesh(mesh)
}

fn lerp(a: Color32, b: Color32, t: f32) -> Color32 {
    let m = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgb(m(a.r(), b.r()), m(a.g(), b.g()), m(a.b(), b.b()))
}

/// Draws a QR code on a white tile with a quiet zone, as the desktop does.
pub fn qr(ui: &mut Ui, qr: Option<&xcr_sdk::QrCode>, size: f32, border: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let p = ui.painter_at(rect);
    p.rect_filled(rect, CornerRadius::same(12), Color32::WHITE);
    p.rect_stroke(
        rect,
        CornerRadius::same(12),
        Stroke::new(1.0_f32, border),
        StrokeKind::Inside,
    );
    let ink = Color32::from_rgb(17, 24, 39);
    let Some(qr) = qr else {
        p.text(
            rect.center(),
            Align2::CENTER_CENTER,
            "No QR",
            FontId::proportional(14.0),
            ink,
        );
        return;
    };
    let n = qr.size();
    let quiet = 3;
    let cell = size / (n + quiet * 2) as f32;
    for y in 0..n {
        for x in 0..n {
            if qr.is_dark(y, x) {
                let min = Pos2::new(
                    rect.min.x + (x + quiet) as f32 * cell,
                    rect.min.y + (y + quiet) as f32 * cell,
                );
                p.rect_filled(
                    Rect::from_min_size(min, Vec2::splat(cell + 0.35)),
                    CornerRadius::ZERO,
                    ink,
                );
            }
        }
    }
}

/// Monospace text that wraps anywhere, for long addresses.
pub fn address_text(ui: &mut Ui, pal: &Palette, text: &str) {
    pal.well_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.add(egui::Label::new(RichText::new(text).monospace().color(pal.text)).wrap());
    });
}

/// A tappable list row with a title, subtitle and a right-aligned value.
pub fn row(ui: &mut Ui, pal: &Palette, title: &str, sub: &str, value: &str) -> Response {
    let resp = ui
        .horizontal(|ui| {
            ui.set_min_height(TOUCH + 8.0);
            ui.vertical(|ui| {
                ui.label(RichText::new(title).strong().size(16.0));
                if !sub.is_empty() {
                    ui.label(RichText::new(sub).size(13.0).color(pal.muted));
                }
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(RichText::new(value).strong().size(16.0));
            });
        })
        .response;
    resp.interact(Sense::click())
}
