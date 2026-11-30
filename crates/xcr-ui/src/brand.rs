//! Brand drawing: the gradient, the Credits mark, QR codes, token colours and address groups.

use egui::{
    Align2, Color32, CornerRadius, FontId, Mesh, Pos2, Rect, Response, RichText, Sense, Stroke,
    StrokeKind, Ui, Vec2,
};

use crate::tokens::{BRAND_BLUE, BRAND_TEAL, Palette, space};

/// Linear blend between two colours.
pub fn lerp(a: Color32, b: Color32, t: f32) -> Color32 {
    let m = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgb(m(a.r(), b.r()), m(a.g(), b.g()), m(a.b(), b.b()))
}

/// How much [`gradient`] darkens the brand colours when `dim` is set. Chosen so white text
/// keeps 3:1 (large text) at the teal end; the tests check it.
pub const GRADIENT_DIM: f32 = 0.70;

/// The gradient's two stops, darkened when `dim`.
pub fn gradient_stops(dim: bool) -> (Color32, Color32) {
    if dim {
        (
            lerp(Color32::BLACK, BRAND_TEAL, GRADIENT_DIM),
            lerp(Color32::BLACK, BRAND_BLUE, GRADIENT_DIM),
        )
    } else {
        (BRAND_TEAL, BRAND_BLUE)
    }
}

/// `brand-gradient` filling `rect`: 135°, teal at the top-left to blue at the bottom-right,
/// projected along the true diagonal so it looks right at any aspect ratio. `dim` darkens it
/// for surfaces that carry white text (the balance card) and for dark mode.
pub fn gradient(rect: Rect, dim: bool) -> egui::Shape {
    let (teal, blue) = gradient_stops(dim);
    let w = rect.width().max(1.0);
    let h = rect.height().max(1.0);
    let denom = w * w + h * h;
    let mut mesh = Mesh::default();
    mesh.colored_vertex(rect.left_top(), teal);
    mesh.colored_vertex(rect.right_top(), lerp(teal, blue, (w * w) / denom));
    mesh.colored_vertex(rect.right_bottom(), blue);
    mesh.colored_vertex(rect.left_bottom(), lerp(teal, blue, (h * h) / denom));
    mesh.add_triangle(0, 1, 2);
    mesh.add_triangle(0, 2, 3);
    egui::Shape::mesh(mesh)
}

/// [`gradient`] with rounded corners, for cards: a fan mesh over the rounded outline.
pub fn gradient_rounded(painter: &egui::Painter, rect: Rect, corner: u8, dim: bool) {
    let (teal, blue) = gradient_stops(dim);
    let r = f32::from(corner)
        .min(rect.width() / 2.0)
        .min(rect.height() / 2.0);
    // A fan of vertices around the rounded outline, each coloured by its 135° projection.
    let w = rect.width().max(1.0);
    let h = rect.height().max(1.0);
    let denom = w * w + h * h;
    let colour_at = |p: Pos2| {
        let d = (p.x - rect.left()) * w + (p.y - rect.top()) * h;
        lerp(teal, blue, (d / denom).clamp(0.0, 1.0))
    };
    let mut mesh = Mesh::default();
    mesh.colored_vertex(rect.center(), colour_at(rect.center()));
    let corners = [
        (rect.right_bottom() - Vec2::splat(r), 0.0),
        (
            Pos2::new(rect.left() + r, rect.bottom() - r),
            std::f32::consts::FRAC_PI_2,
        ),
        (rect.left_top() + Vec2::splat(r), std::f32::consts::PI),
        (
            Pos2::new(rect.right() - r, rect.top() + r),
            std::f32::consts::PI * 1.5,
        ),
    ];
    let steps = 8;
    for (c, start) in corners {
        for i in 0..=steps {
            let a = start + i as f32 / steps as f32 * std::f32::consts::FRAC_PI_2;
            let p = c + Vec2::angled(a) * r;
            mesh.colored_vertex(p, colour_at(p));
        }
    }
    let n = mesh.vertices.len() as u32;
    for i in 1..n - 1 {
        mesh.add_triangle(0, i, i + 1);
    }
    mesh.add_triangle(0, n - 1, 1);
    painter.add(egui::Shape::mesh(mesh));
}

/// A circle filled with the brand gradient, e.g. behind the logo in a list.
pub fn gradient_circle(rect: Rect) -> egui::Shape {
    let mut mesh = Mesh::default();
    let c = rect.center();
    let r = rect.width() / 2.0;
    mesh.colored_vertex(c, lerp(BRAND_TEAL, BRAND_BLUE, 0.5));
    let n = 32;
    for i in 0..=n {
        let a = i as f32 / n as f32 * std::f32::consts::TAU;
        let p = c + Vec2::angled(a) * r;
        let t = (((p.x - rect.left()) + (p.y - rect.top())) / (rect.width() * 2.0)).clamp(0.0, 1.0);
        mesh.colored_vertex(p, lerp(BRAND_TEAL, BRAND_BLUE, t));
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
    let ink = Color32::from_rgb(0x0f, 0x17, 0x2a);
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

/// A colour for a ticker or name, stable across runs, from a brand-friendly set. Each passes
/// 3:1 against white, so a white initial on it stays legible.
pub fn token_color(name: &str) -> Color32 {
    const SET: [Color32; 6] = [
        Color32::from_rgb(0x0a, 0x6c, 0xd6),
        Color32::from_rgb(0x0e, 0x7f, 0x8a),
        Color32::from_rgb(0x6d, 0x4b, 0xe0),
        Color32::from_rgb(0xb4, 0x53, 0x09),
        Color32::from_rgb(0x0f, 0x8a, 0x57),
        Color32::from_rgb(0xc0, 0x2a, 0x6b),
    ];
    let h = name
        .bytes()
        .fold(7u32, |h, b| h.wrapping_mul(31).wrapping_add(b as u32));
    SET[h as usize % SET.len()]
}

/// Splits an address into its scheme prefix and groups of four characters.
pub fn address_chunks(text: &str) -> (&str, Vec<&str>) {
    let (prefix, body) = ["xcrstealth2_", "xcr1_", "xcr:"]
        .iter()
        .find_map(|p| text.strip_prefix(p).map(|rest| (*p, rest)))
        .unwrap_or(("", text));
    let mut chunks = Vec::new();
    let mut rest = body;
    while !rest.is_empty() {
        let cut = rest
            .char_indices()
            .nth(4)
            .map(|(i, _)| i)
            .unwrap_or(rest.len());
        chunks.push(&rest[..cut]);
        rest = &rest[cut..];
    }
    (prefix, chunks)
}

/// A long address in groups of four, so people can compare it character by character.
/// The scheme prefix stays whole and the first and last groups are emphasised: that's what
/// people check, and what address-poisoning scams imitate, so the whole address is shown.
pub fn address_groups(ui: &mut Ui, pal: &Palette, text: &str, size: f32, radius: u8) {
    let (prefix, chunks) = address_chunks(text);
    let n = chunks.len();
    pal.well_frame(space::SM as i8, radius).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::new(size * 0.5, 4.0);
            if !prefix.is_empty() {
                ui.label(
                    RichText::new(prefix)
                        .font(crate::mono(size))
                        .color(pal.text_muted),
                );
            }
            for (i, c) in chunks.iter().enumerate() {
                let edge = i == 0 || i + 1 == n;
                let t = RichText::new(*c).font(crate::mono(size));
                ui.label(if edge {
                    t.color(pal.primary)
                } else {
                    t.color(pal.text)
                });
            }
        });
    });
}
