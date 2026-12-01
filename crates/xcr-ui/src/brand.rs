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
pub fn gradient_rounded(rect: Rect, corner: u8, dim: bool) -> egui::Shape {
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
    egui::Shape::mesh(mesh)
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

/// The Credits symbol, the Double-Bar V, alone in one colour: the same geometry as in the
/// mark, filling `rect` (square) the way `assets/brand/credit-symbol.svg` fills its canvas.
pub fn paint_logo(p: &egui::Painter, rect: Rect, color: Color32) {
    // `credit-symbol.svg` frames the symbol in an 88-unit square centred on (160, 138).
    let u = rect.width().min(rect.height()) / 88.0;
    let c = rect.center();
    let at =
        |(x, y): (f32, f32)| Pos2::new(c.x + (x - 160.0) * u * MARK_STRETCH, c.y + (y - 138.0) * u);
    paint_symbol(p, at, u, color);
}

/// A point on a cubic Bézier curve.
fn cubic(p0: (f32, f32), p1: (f32, f32), p2: (f32, f32), p3: (f32, f32), t: f32) -> (f32, f32) {
    let u = 1.0 - t;
    let (a, b, c, d) = (u * u * u, 3.0 * u * u * t, 3.0 * u * t * t, t * t * t);
    (
        a * p0.0 + b * p1.0 + c * p2.0 + d * p3.0,
        a * p0.1 + b * p1.1 + c * p2.1 + d * p3.1,
    )
}

/// A shield outline in the mark's 320 × 280 design space (`assets/brand/credits-mark.svg`):
/// top point, flat shoulders, straight sides, curved base.
fn shield_outline(top: f32, half_w: f32, shoulder: f32, side: f32, bottom: f32) -> Vec<(f32, f32)> {
    let (cx, l, r) = (160.0, 160.0 - half_w, 160.0 + half_w);
    let mut pts = vec![(cx, top), (r, top + shoulder), (r, top + shoulder + side)];
    let start_y = top + shoulder + side;
    let depth = bottom - start_y;
    // The SVG's `c0 52 -34 88 -78 102` scaled to this shield's size.
    let k = depth / 102.0;
    let kx = half_w / 78.0;
    const STEPS: usize = 12;
    for i in 1..=STEPS {
        let t = i as f32 / STEPS as f32;
        pts.push(cubic(
            (r, start_y),
            (r, start_y + 52.0 * k),
            (r - 34.0 * kx, start_y + 88.0 * k),
            (cx, bottom),
            t,
        ));
    }
    for i in 1..=STEPS {
        let t = i as f32 / STEPS as f32;
        pts.push(cubic(
            (cx, bottom),
            (l + 34.0 * kx, start_y + 88.0 * k),
            (l, start_y + 52.0 * k),
            (l, start_y),
            t,
        ));
    }
    pts.push((l, top + shoulder));
    pts
}

/// How much the mark is stretched sideways (190 / 158): enough to make the shield as wide as it
/// is tall, so it fills the same square as a circular coin icon. The SVGs in `assets/brand`
/// apply the same stretch.
pub const MARK_STRETCH: f32 = 190.0 / 158.0;

/// The mark's outer shield: `#1888b8` at the top to `#094d8e` at the bottom.
pub const MARK_OUTER: [Color32; 2] = [
    Color32::from_rgb(0x18, 0x88, 0xb8),
    Color32::from_rgb(0x09, 0x4d, 0x8e),
];
/// The mark's inner shield: `#0b5eaa` at the top to `#2090c1` at the bottom.
pub const MARK_INNER: [Color32; 2] = [
    Color32::from_rgb(0x0b, 0x5e, 0xaa),
    Color32::from_rgb(0x20, 0x90, 0xc1),
];

/// A filled outline (convex, as both shields are) with a vertical gradient from `top` at
/// `y_top` to `bottom` at `y_bottom`, as a fan mesh.
fn gradient_fan(
    p: &egui::Painter,
    outline: &[(f32, f32)],
    at: &impl Fn((f32, f32)) -> Pos2,
    (y_top, y_bottom): (f32, f32),
    [top, bottom]: [Color32; 2],
) {
    let colour = |(_, y): (f32, f32)| {
        lerp(
            top,
            bottom,
            ((y - y_top) / (y_bottom - y_top)).clamp(0.0, 1.0),
        )
    };
    let centre = (160.0, (y_top + y_bottom) / 2.0);
    let mut mesh = Mesh::default();
    mesh.colored_vertex(at(centre), colour(centre));
    for &pt in outline {
        mesh.colored_vertex(at(pt), colour(pt));
    }
    let n = outline.len() as u32;
    for i in 0..n {
        mesh.add_triangle(0, 1 + i, 1 + (i + 1) % n);
    }
    p.add(egui::Shape::mesh(mesh));
}

/// The Credits mark in full colour: the two-layer shield and the white currency symbol, with
/// nothing behind it. Drawn to match `assets/brand/credits-mark.svg`: full height (the shield
/// fills a 190-unit square), the outer shield light at the top, the inner shield light at the
/// bottom. `rect` should be square.
pub fn paint_mark(p: &egui::Painter, rect: Rect) {
    let u = rect.width().min(rect.height()) / 190.0;
    let c = rect.center();
    let at =
        |(x, y): (f32, f32)| Pos2::new(c.x + (x - 160.0) * u * MARK_STRETCH, c.y + (y - 140.0) * u);

    gradient_fan(
        p,
        &shield_outline(46.0, 78.0, 30.0, 56.0, 234.0),
        &at,
        (46.0, 234.0),
        MARK_OUTER,
    );
    gradient_fan(
        p,
        &shield_outline(70.0, 56.0, 22.0, 40.0, 206.0),
        &at,
        (70.0, 206.0),
        MARK_INNER,
    );

    // The symbol at 1.25× its own geometry, moved down so the gap above its arms to the inner
    // shield's top edge equals the gap below its point to the shield's point (10.95 units).
    const SCALE: f32 = 1.25;
    const DROP: f32 = 6.39;
    let placed = |(x, y): (f32, f32)| {
        at((
            160.0 + (x - 160.0) * SCALE,
            140.0 + DROP + (y - 140.0) * SCALE,
        ))
    };
    paint_symbol(p, placed, u * SCALE, Color32::WHITE);
}

/// The Double-Bar V in the mark's design space, `u` points per unit. Every version of the
/// symbol (the mark, the app icons, `credit-symbol.svg`, [`paint_logo`]) uses this one
/// geometry, so the line width, the bars and the gap above the V's point all scale together.
fn paint_symbol(p: &egui::Painter, at: impl Fn((f32, f32)) -> Pos2, u: f32, color: Color32) {
    // The V: square-capped strokes, 10 units wide. Its arms run from (134,104) and (186,104)
    // to (160,166); each end is extended by half a stroke along the arm for a square cap.
    // `at` stretches the mark sideways by MARK_STRETCH, which widens a diagonal stroke: an arm
    // 10 units wide becomes 10 · s · |d| / |(s · dx, dy)| wide across its new direction.
    let (adx, ady) = (26.0_f32 * MARK_STRETCH, 62.0_f32);
    let stroke = Stroke::new(
        10.0 * u * MARK_STRETCH * 26.0_f32.hypot(62.0) / adx.hypot(ady),
        color,
    );
    let cap = 5.0;
    let (dx, dy) = (26.0_f32, 62.0_f32);
    let len = (dx * dx + dy * dy).sqrt();
    let (ex, ey) = (cap * dx / len, cap * dy / len);
    p.add(egui::Shape::line(
        vec![
            at((134.0 - ex, 104.0 - ey)),
            at((160.0, 166.0)),
            at((186.0 + ex, 104.0 - ey)),
        ],
        stroke,
    ));
    // The bars cross the arms by the same short amount (9 units past their outer edges), cut
    // parallel to them, so the upper bar is longer.
    for bar in [
        [
            (125.869, 119.0),
            (194.131, 119.0),
            (189.937, 129.0),
            (130.063, 129.0),
        ],
        [
            (133.417, 137.0),
            (186.583, 137.0),
            (182.389, 147.0),
            (137.611, 147.0),
        ],
    ] {
        p.add(egui::Shape::convex_polygon(
            bar.into_iter().map(&at).collect(),
            color,
            Stroke::NONE,
        ));
    }
}

/// The full-colour mark as a widget, `size` points square.
pub fn mark(ui: &mut Ui, size: f32) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    paint_mark(ui.painter(), rect);
    resp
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
