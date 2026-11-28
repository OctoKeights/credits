//! **Credits UI (`xcr-ui`)**: the one place the Credits look lives, shared by Credits Desktop
//! and Credits Mobile so the two apps can't drift apart.
//!
//! - [`Palette`]: the Limitless light and dark colours, with text tones that pass WCAG AA.
//! - Brand drawing: the banner [`gradient`], the [`logo`] and [`qr`] codes.
//! - Wallet widgets both apps need, such as [`address_groups`] for checking an address.
//! - [`install_fonts`], so symbols like `∀` render instead of showing as boxes.
//!
//! Layout density (sizes, spacing, corner radii) stays in each app, because a phone and a
//! desktop window need different metrics. See `docs/DESIGN.md` for the rules.

#![forbid(unsafe_code)]

use egui::{
    Align2, Color32, CornerRadius, FontFamily, FontId, Mesh, Pos2, Rect, Response, RichText, Sense,
    Shadow, Stroke, StrokeKind, Ui, Vec2,
};

/// Limitless `.gradient-8` start stop (`#1bb6c3`, bottom-left cyan-teal).
pub const BANNER_TEAL: Color32 = Color32::from_rgb(27, 182, 195);
/// Limitless `.gradient-8` end stop (`#0d6ac3`, top-right royal blue).
pub const BANNER_BLUE: Color32 = Color32::from_rgb(13, 106, 195);
/// Limitless `.btn-yellow` (`#ffd648`) for calls to action on the blue banner.
pub const YELLOW: Color32 = Color32::from_rgb(255, 214, 72);
/// Dark charcoal text for yellow buttons (`#1f2937`).
pub const DARK_TEXT: Color32 = Color32::from_rgb(31, 41, 55);

/// The light and dark colour tokens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Palette {
    pub is_dark: bool,
    /// Outer canvas behind the content container (desktop).
    pub backdrop: Color32,
    /// Screen / content background.
    pub bg: Color32,
    /// Outline of the desktop content container.
    pub container_border: Color32,
    pub card: Color32,
    pub input: Color32,
    pub border: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub hero: Color32,
    pub blue: Color32,
    pub green: Color32,
    pub gold: Color32,
    pub red: Color32,
    pub btn: Color32,
    pub btn_green: Color32,
    pub btn_red: Color32,
    pub progress_green: Color32,
    pub progress_blue: Color32,
    /// Tinted fill behind icons and selected items.
    pub tint: Color32,
    /// Dimming behind sheets and dialogs.
    pub scrim: Color32,
}

impl Palette {
    pub const fn light() -> Self {
        Self {
            is_dark: false,
            backdrop: Color32::from_rgb(204, 212, 225),
            bg: Color32::from_rgb(241, 244, 249),
            container_border: Color32::from_rgb(184, 195, 212),
            card: Color32::from_rgb(255, 255, 255),
            input: Color32::from_rgb(244, 247, 251),
            border: Color32::from_rgb(214, 222, 234),
            text: Color32::from_rgb(31, 41, 55),
            // Text tones darkened just enough to pass WCAG AA (4.5:1) on cards and canvas.
            muted: Color32::from_rgb(98, 106, 120),
            hero: Color32::from_rgb(13, 106, 195),
            blue: Color32::from_rgb(12, 131, 255),
            green: Color32::from_rgb(4, 120, 87),
            gold: Color32::from_rgb(180, 83, 9),
            red: Color32::from_rgb(200, 30, 30),
            btn: Color32::from_rgb(12, 131, 255),
            btn_green: Color32::from_rgb(5, 150, 105),
            btn_red: Color32::from_rgb(239, 68, 68),
            progress_green: Color32::from_rgb(134, 239, 188),
            progress_blue: Color32::from_rgb(147, 207, 255),
            tint: Color32::from_rgb(229, 241, 255),
            scrim: Color32::from_rgba_premultiplied(0, 0, 0, 102),
        }
    }

    pub const fn dark() -> Self {
        Self {
            is_dark: true,
            backdrop: Color32::from_rgb(14, 20, 30),
            bg: Color32::from_rgb(23, 31, 46),
            container_border: Color32::from_rgb(42, 56, 80),
            card: Color32::from_rgb(32, 42, 61),
            input: Color32::from_rgb(19, 26, 39),
            border: Color32::from_rgb(51, 66, 92),
            text: Color32::from_rgb(241, 245, 249),
            muted: Color32::from_rgb(160, 174, 194),
            hero: Color32::from_rgb(56, 189, 248),
            blue: Color32::from_rgb(96, 165, 250),
            green: Color32::from_rgb(52, 211, 153),
            gold: Color32::from_rgb(251, 191, 36),
            red: Color32::from_rgb(248, 113, 113),
            btn: Color32::from_rgb(12, 131, 255),
            btn_green: Color32::from_rgb(5, 150, 105),
            btn_red: Color32::from_rgb(225, 45, 57),
            progress_green: Color32::from_rgb(6, 118, 82),
            progress_blue: Color32::from_rgb(13, 106, 195),
            tint: Color32::from_rgb(29, 52, 86),
            scrim: Color32::from_rgba_premultiplied(0, 0, 0, 140),
        }
    }

    pub const fn for_mode(dark: bool) -> Self {
        if dark { Self::dark() } else { Self::light() }
    }

    /// An elevated card. Each app picks its own margin and corner radius.
    pub fn card_frame(&self, margin: i8, radius: u8) -> egui::Frame {
        egui::Frame::NONE
            .fill(self.card)
            .stroke(Stroke::new(1.0_f32, self.border))
            .corner_radius(CornerRadius::same(radius))
            .shadow(Shadow {
                offset: [0, 1],
                blur: 4,
                spread: 0,
                color: Color32::from_rgba_unmultiplied(
                    8,
                    12,
                    22,
                    if self.is_dark { 52 } else { 14 },
                ),
            })
            .inner_margin(egui::Margin::same(margin))
    }

    /// A recessed well inside a card (inputs, summaries).
    pub fn well_frame(&self, margin: i8, radius: u8) -> egui::Frame {
        egui::Frame::NONE
            .fill(self.input)
            .stroke(Stroke::new(1.0_f32, self.border))
            .corner_radius(CornerRadius::same(radius))
            .inner_margin(egui::Margin::same(margin))
    }
}

/// Linear blend between two colours.
pub fn lerp(a: Color32, b: Color32, t: f32) -> Color32 {
    let m = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgb(m(a.r(), b.r()), m(a.g(), b.g()), m(a.b(), b.b()))
}

/// The Limitless `.gradient-8` banner filling `rect`: teal at bottom-left to blue at
/// top-right, projected along the true diagonal so it looks right at any aspect ratio.
/// `dim` darkens it for dark mode.
pub fn gradient(rect: Rect, dim: bool) -> egui::Shape {
    let (teal, blue) = if dim {
        (
            BANNER_TEAL.gamma_multiply(0.75),
            BANNER_BLUE.gamma_multiply(0.75),
        )
    } else {
        (BANNER_TEAL, BANNER_BLUE)
    };
    let w = rect.width().max(1.0);
    let h = rect.height().max(1.0);
    let denom = w * w + h * h;
    let mut mesh = Mesh::default();
    mesh.colored_vertex(rect.left_top(), lerp(teal, blue, (h * h) / denom));
    mesh.colored_vertex(rect.right_top(), blue);
    mesh.colored_vertex(rect.right_bottom(), lerp(teal, blue, (w * w) / denom));
    mesh.colored_vertex(rect.left_bottom(), teal);
    mesh.add_triangle(0, 1, 2);
    mesh.add_triangle(0, 2, 3);
    egui::Shape::mesh(mesh)
}

/// A circle filled with the brand gradient, e.g. behind the logo in a list.
pub fn gradient_circle(rect: Rect) -> egui::Shape {
    let mut mesh = Mesh::default();
    let c = rect.center();
    let r = rect.width() / 2.0;
    mesh.colored_vertex(c, lerp(BANNER_TEAL, BANNER_BLUE, 0.5));
    let n = 32;
    for i in 0..=n {
        let a = i as f32 / n as f32 * std::f32::consts::TAU;
        let p = c + Vec2::angled(a) * r;
        let t = ((p.x - rect.left()) / rect.width()).clamp(0.0, 1.0);
        mesh.colored_vertex(p, lerp(BANNER_TEAL, BANNER_BLUE, t));
        if i > 0 {
            mesh.add_triangle(0, i, i + 1);
        }
    }
    egui::Shape::mesh(mesh)
}

/// The Credits double-bar V (an upside-down A), drawn as strokes so it looks the same at
/// every size and in every font.
pub fn paint_logo(p: &egui::Painter, rect: Rect, color: Color32) {
    let size = rect.width();
    let w = size * 0.11;
    let top_l = rect.left_top() + Vec2::new(size * 0.14, size * 0.12);
    let top_r = rect.right_top() + Vec2::new(-size * 0.14, size * 0.12);
    let bottom = rect.center_bottom() - Vec2::new(0.0, size * 0.1);
    p.line_segment([top_l, bottom], Stroke::new(w, color));
    p.line_segment([top_r, bottom], Stroke::new(w, color));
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
}

/// The logo as a widget.
pub fn logo(ui: &mut Ui, size: f32, color: Color32) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    paint_logo(ui.painter(), rect, color);
    resp
}

/// A QR code on a white tile with a quiet zone, readable by any phone camera.
pub fn qr(ui: &mut Ui, code: Option<&xcr_sdk::QrCode>, size: f32, border: Color32, radius: u8) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let p = ui.painter_at(rect);
    p.rect_filled(rect, CornerRadius::same(radius), Color32::WHITE);
    p.rect_stroke(
        rect,
        CornerRadius::same(radius),
        Stroke::new(1.0_f32, border),
        StrokeKind::Inside,
    );
    let ink = Color32::from_rgb(17, 24, 39);
    let Some(code) = code else {
        p.text(
            rect.center(),
            Align2::CENTER_CENTER,
            "No QR",
            FontId::proportional(14.0),
            ink,
        );
        return;
    };
    let n = code.size();
    let quiet = 3;
    let cell = size / (n + quiet * 2) as f32;
    for y in 0..n {
        for x in 0..n {
            if code.is_dark(y, x) {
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

/// A colour for a ticker or name, stable across runs, from a brand-friendly set.
pub fn token_color(name: &str) -> Color32 {
    const SET: [Color32; 6] = [
        Color32::from_rgb(12, 131, 255),
        Color32::from_rgb(27, 182, 195),
        Color32::from_rgb(124, 92, 246),
        Color32::from_rgb(234, 128, 34),
        Color32::from_rgb(16, 163, 127),
        Color32::from_rgb(219, 61, 124),
    ];
    let h = name
        .bytes()
        .fold(7u32, |h, b| h.wrapping_mul(31).wrapping_add(b as u32));
    SET[h as usize % SET.len()]
}

/// A long address in groups of four, so people can compare it character by character.
/// The scheme prefix stays whole and the first and last groups are emphasised: that's what
/// people check, and what address-poisoning scams imitate, so the whole address is shown.
pub fn address_groups(ui: &mut Ui, pal: &Palette, text: &str, size: f32, radius: u8) {
    let (prefix, body) = ["xcrstealth1_", "xcr1_", "xcr:"]
        .iter()
        .find_map(|p| text.strip_prefix(p).map(|rest| (*p, rest)))
        .unwrap_or(("", text));
    let chunks: Vec<String> = body
        .as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect();
    let n = chunks.len();
    pal.well_frame(12, radius).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::new(7.0, 4.0);
            if !prefix.is_empty() {
                ui.label(
                    RichText::new(prefix)
                        .monospace()
                        .size(size)
                        .color(pal.muted),
                );
            }
            for (i, c) in chunks.iter().enumerate() {
                let edge = i == 0 || i + 1 == n;
                let t = RichText::new(c).monospace().size(size);
                ui.label(if edge {
                    t.strong().color(pal.btn)
                } else {
                    t.color(pal.text)
                });
            }
        });
    });
}

/// Adds egui's monospace font as a fallback for proportional text, so symbols the UI font
/// lacks (the `∀` mark, some arrows) render instead of showing as empty boxes. Call once.
pub fn install_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    if let Some(mono) = fonts
        .families
        .get(&FontFamily::Monospace)
        .and_then(|f| f.first())
        .cloned()
        && let Some(prop) = fonts.families.get_mut(&FontFamily::Proportional)
    {
        prop.push(mono);
    }
    ctx.set_fonts(fonts);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// WCAG relative luminance.
    fn lum(c: Color32) -> f64 {
        let ch = |v: u8| {
            let s = f64::from(v) / 255.0;
            if s <= 0.039_28 {
                s / 12.92
            } else {
                ((s + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * ch(c.r()) + 0.7152 * ch(c.g()) + 0.0722 * ch(c.b())
    }

    fn contrast(a: Color32, b: Color32) -> f64 {
        let (x, y) = (lum(a), lum(b));
        (x.max(y) + 0.05) / (x.min(y) + 0.05)
    }

    /// Every text colour must pass WCAG 2.2 AA (4.5:1) on both surfaces it sits on.
    #[test]
    fn text_colours_pass_wcag_aa() {
        for pal in [Palette::light(), Palette::dark()] {
            for (name, fg) in [
                ("text", pal.text),
                ("muted", pal.muted),
                ("hero", pal.hero),
                ("green", pal.green),
                ("gold", pal.gold),
                ("red", pal.red),
            ] {
                for (surface, bg) in [("card", pal.card), ("bg", pal.bg)] {
                    let c = contrast(fg, bg);
                    assert!(
                        c >= 4.5,
                        "{} {name} on {surface}: {c:.2}:1",
                        if pal.is_dark { "dark" } else { "light" }
                    );
                }
            }
        }
    }
}
