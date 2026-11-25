//! Limitless (`themes.kopyov.com/limitless/`) visual theme, `.gradient-8` top blue banner
//! mesh renderer, procedural Double-Bar V (`∀`) window icon, native `egui::Painter` QR code
//! renderer, and live balance sparkline chart.

use eframe::egui::{
    self, Color32, CornerRadius, FontFamily, FontId, Mesh, Pos2, Rect, Shadow, Stroke, StrokeKind,
    TextStyle, Vec2,
};
use xcr_sdk::QrCode;

/// Darker cool-slate outer application backdrop (`#ccd4e1`, ~15% darker than `BG_CONTENT`).
pub const BG_OBSIDIAN: Color32 = Color32::from_rgb(204, 212, 225);
/// Limitless `--body-bg: #f1f4f9` cool light-slate background for the centered 2/3 content container.
pub const BG_CONTENT: Color32 = Color32::from_rgb(241, 244, 249);
/// Crisp seam border separating the `#f1f4f9` 2/3 content container from the `#ccd4e1` outer backdrop.
pub const BORDER_CONTAINER: Color32 = Color32::from_rgb(184, 195, 212);
/// Limitless `--card-bg: #ffffff` crisp white card surface.
pub const BG_CARD: Color32 = Color32::from_rgb(255, 255, 255);
/// Subtle cool-slate `--gray-100` nested well surface inside white cards.
pub const BG_INPUT: Color32 = Color32::from_rgb(244, 247, 251);
/// Limitless `--border-color` subtle card and control border (`#d6deea`).
pub const BORDER_SUBTLE: Color32 = Color32::from_rgb(214, 222, 234);

/// Limitless `.gradient-8` start stop (`#1bb6c3`, bottom-left ocean cyan-teal).
pub const BANNER_TEAL: Color32 = Color32::from_rgb(27, 182, 195);
/// Limitless `.gradient-8` end stop (`#0d6ac3`, top-right royal ocean blue).
pub const BANNER_BLUE: Color32 = Color32::from_rgb(13, 106, 195);
/// Limitless `.btn-yellow` (`#ffd648`) callout button fill for dark/blue banners.
pub const LIMITLESS_YELLOW: Color32 = Color32::from_rgb(255, 214, 72);

/// Limitless `--success: #059669` crisp emerald green.
pub const ACCENT_EMERALD: Color32 = Color32::from_rgb(5, 150, 105);
/// High-contrast warm amber (`#c26a12`) legible on `#ffffff` cards and solid buttons.
pub const ACCENT_GOLD: Color32 = Color32::from_rgb(194, 106, 18);
/// Limitless `--primary: #0c83ff` (`--component-active-bg`) royal blue.
pub const ACCENT_BLUE: Color32 = Color32::from_rgb(12, 131, 255);
/// Limitless `--danger: #ef4444` alert red.
pub const DANGER_RED: Color32 = Color32::from_rgb(239, 68, 68);
/// Limitless `--body-color: #1f2937` primary charcoal-slate text.
pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(31, 41, 55);
/// Limitless `--gray-600: #6b7280` secondary muted text.
pub const TEXT_MUTED: Color32 = Color32::from_rgb(107, 114, 128);

/// Soft Limitless progress-bar fills that keep `#1f2937` label text crisp at every percentage.
pub const PROGRESS_EMERALD_FILL: Color32 = Color32::from_rgb(134, 239, 188);
pub const PROGRESS_BLUE_FILL: Color32 = Color32::from_rgb(147, 207, 255);

#[inline]
fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let inv = 1.0 - t;
    Color32::from_rgb(
        (a.r() as f32 * inv + b.r() as f32 * t).round() as u8,
        (a.g() as f32 * inv + b.g() as f32 * t).round() as u8,
        (a.b() as f32 * inv + b.b() as f32 * t).round() as u8,
    )
}

/// Builds a 4-vertex GPU mesh [`egui::Shape`] for Limitless's signature `.gradient-8`
/// (`linear-gradient(to top right, #1bb6c3, #0d6ac3)`) across `rect`.
pub fn limitless_blue_banner_shape(rect: Rect) -> egui::Shape {
    let w = rect.width().max(1.0);
    let h = rect.height().max(1.0);
    let denom = w * w + h * h;
    let c_bl = BANNER_TEAL;
    let c_tr = BANNER_BLUE;
    let c_tl = lerp_color(BANNER_TEAL, BANNER_BLUE, (h * h) / denom);
    let c_br = lerp_color(BANNER_TEAL, BANNER_BLUE, (w * w) / denom);

    let mut mesh = Mesh::default();
    mesh.vertices.reserve(4);
    mesh.indices.reserve(6);
    let uv = egui::epaint::WHITE_UV;
    mesh.vertices.push(egui::epaint::Vertex {
        pos: rect.left_top(),
        uv,
        color: c_tl,
    });
    mesh.vertices.push(egui::epaint::Vertex {
        pos: rect.right_top(),
        uv,
        color: c_tr,
    });
    mesh.vertices.push(egui::epaint::Vertex {
        pos: rect.right_bottom(),
        uv,
        color: c_br,
    });
    mesh.vertices.push(egui::epaint::Vertex {
        pos: rect.left_bottom(),
        uv,
        color: c_bl,
    });
    mesh.indices.extend_from_slice(&[0, 1, 2, 0, 2, 3]);
    egui::Shape::mesh(mesh)
}

/// Paints Limitless's signature `.gradient-8` (`linear-gradient(to top right, #1bb6c3, #0d6ac3)`)
/// edge-to-edge across `rect` using a 4-vertex GPU mesh (`0` per-frame heap overhead).
#[allow(dead_code)]
pub fn paint_limitless_blue_banner(painter: &egui::Painter, rect: Rect) {
    painter.add(limitless_blue_banner_shape(rect));
}

/// Renders a Limitless `.navbar-nav-link.rounded` dark-glass tab or utility pill inside
/// the `.gradient-8` top blue banner with crisp `#ffffff` text and translucent hover/active states.
pub fn banner_nav_pill(
    ui: &mut egui::Ui,
    label: &str,
    active: bool,
    pad: Vec2,
    font_px: f32,
) -> egui::Response {
    let font_id = FontId::new(font_px, FontFamily::Proportional);
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font_id, Color32::WHITE);
    let desired = galley.size() + pad * 2.0;
    let (rect, resp) = ui.allocate_exact_size(desired, egui::Sense::click());
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }

    let painter = ui.painter();
    let radius = CornerRadius::same(6);
    if active {
        painter.rect_filled(rect, radius, Color32::from_rgba_unmultiplied(0, 0, 0, 74));
        painter.rect_stroke(
            rect,
            radius,
            Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 90)),
            StrokeKind::Inside,
        );
    } else if resp.is_pointer_button_down_on() {
        painter.rect_filled(rect, radius, Color32::from_rgba_unmultiplied(0, 0, 0, 62));
    } else if resp.hovered() {
        painter.rect_filled(rect, radius, Color32::from_rgba_unmultiplied(0, 0, 0, 40));
    } else {
        painter.rect_stroke(
            rect,
            radius,
            Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 36)),
            StrokeKind::Inside,
        );
    }

    let text_pos = Pos2::new(
        rect.center().x - galley.size().x * 0.5,
        rect.center().y - galley.size().y * 0.5,
    );
    let tint = if active || resp.hovered() {
        Color32::WHITE
    } else {
        Color32::from_rgba_unmultiplied(255, 255, 255, 236)
    };
    painter.galley(text_pos, galley, tint);
    resp
}

/// Renders a solid Limitless `.btn-white` or `.btn-yellow` callout button inside the top blue banner.
pub fn banner_cta_button(
    ui: &mut egui::Ui,
    label: &str,
    bg_fill: Color32,
    fg_color: Color32,
    pad: Vec2,
    font_px: f32,
) -> egui::Response {
    let font_id = FontId::new(font_px, FontFamily::Proportional);
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font_id, fg_color);
    let desired = galley.size() + pad * 2.0;
    let (rect, resp) = ui.allocate_exact_size(desired, egui::Sense::click());
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }

    let draw_bg = if resp.is_pointer_button_down_on() {
        lerp_color(bg_fill, Color32::BLACK, 0.10)
    } else if resp.hovered() {
        lerp_color(bg_fill, Color32::BLACK, 0.05)
    } else {
        bg_fill
    };
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(6), draw_bg);
    let text_pos = Pos2::new(
        rect.center().x - galley.size().x * 0.5,
        rect.center().y - galley.size().y * 0.5,
    );
    painter.galley(text_pos, galley, fg_color);
    resp
}

/// Returns a crisp Limitless `.card` frame (`#ffffff` background, `1px` subtle border,
/// `8px` `--border-radius-lg`, and soft `0 1px 3px` elevation shadow).
pub fn limitless_card_frame(margin: i8) -> egui::Frame {
    egui::Frame::NONE
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(8))
        .shadow(Shadow {
            offset: [0, 1],
            blur: 3,
            spread: 0,
            color: Color32::from_rgba_unmultiplied(15, 23, 42, 16),
        })
        .inner_margin(egui::Margin::same(margin))
}

/// Applies the Limitless (`themes.kopyov.com/limitless/`) clean application styling:
/// `#f1f4f9` cool-slate canvas, `#ffffff` cards and form controls, `#0c83ff` primary
/// selection pills, and `#1f2937` crisp slate typography.
pub fn apply_credits_theme(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = Vec2::new(10.0, 10.0);
    style.spacing.button_padding = Vec2::new(13.0, 8.0);
    style.spacing.window_margin = egui::Margin::same(18);

    style.text_styles.insert(
        TextStyle::Heading,
        FontId::new(22.0, FontFamily::Proportional),
    );
    style
        .text_styles
        .insert(TextStyle::Body, FontId::new(14.5, FontFamily::Proportional));
    style.text_styles.insert(
        TextStyle::Button,
        FontId::new(14.0, FontFamily::Proportional),
    );
    style.text_styles.insert(
        TextStyle::Monospace,
        FontId::new(13.0, FontFamily::Monospace),
    );
    style.text_styles.insert(
        TextStyle::Small,
        FontId::new(12.2, FontFamily::Proportional),
    );

    let mut vis = egui::Visuals::light();
    vis.panel_fill = BG_OBSIDIAN;
    vis.window_fill = BG_CARD;
    vis.extreme_bg_color = Color32::WHITE;
    vis.faint_bg_color = BG_INPUT;
    vis.override_text_color = None;

    vis.widgets.noninteractive.bg_fill = BG_CARD;
    vis.widgets.noninteractive.weak_bg_fill = BG_CARD;
    vis.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    vis.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    vis.widgets.noninteractive.corner_radius = CornerRadius::same(8);

    // Limitless `.btn-light` / `.form-control` neutral controls:
    let btn_light_bg = Color32::from_rgb(243, 244, 246);
    let btn_light_border = Color32::from_rgb(209, 213, 219);
    vis.widgets.inactive.bg_fill = btn_light_bg;
    vis.widgets.inactive.weak_bg_fill = btn_light_bg;
    vis.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, btn_light_border);
    vis.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    vis.widgets.inactive.corner_radius = CornerRadius::same(6);

    let btn_hover_bg = Color32::from_rgb(229, 234, 242);
    vis.widgets.hovered.bg_fill = btn_hover_bg;
    vis.widgets.hovered.weak_bg_fill = btn_hover_bg;
    vis.widgets.hovered.bg_stroke = Stroke::new(1.2_f32, ACCENT_BLUE);
    vis.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    vis.widgets.hovered.corner_radius = CornerRadius::same(6);

    // Limitless `--component-active-bg: #0c83ff`, `--component-active-color: #fff`:
    vis.widgets.active.bg_fill = ACCENT_BLUE;
    vis.widgets.active.weak_bg_fill = ACCENT_BLUE;
    vis.widgets.active.bg_stroke = Stroke::new(1.2_f32, BANNER_BLUE);
    vis.widgets.active.fg_stroke = Stroke::new(1.2_f32, Color32::WHITE);
    vis.widgets.active.corner_radius = CornerRadius::same(6);

    vis.widgets.open.bg_fill = Color32::from_rgb(232, 241, 255);
    vis.widgets.open.weak_bg_fill = Color32::from_rgb(232, 241, 255);
    vis.widgets.open.bg_stroke = Stroke::new(1.2_f32, ACCENT_BLUE);
    vis.widgets.open.fg_stroke = Stroke::new(1.0_f32, BANNER_BLUE);
    vis.widgets.open.corner_radius = CornerRadius::same(6);

    vis.selection.bg_fill = ACCENT_BLUE;
    vis.selection.stroke = Stroke::new(1.0_f32, Color32::WHITE);
    vis.window_shadow = Shadow {
        offset: [0, 4],
        blur: 12,
        spread: 0,
        color: Color32::from_rgba_unmultiplied(15, 23, 42, 28),
    };
    vis.popup_shadow = vis.window_shadow;

    style.visuals = vis;
    ctx.set_style(style);
}

/// Procedurally renders a 64x64 RGBA window icon featuring the Credits Double-Bar V (`∀`)
/// crest over Limitless's `.gradient-8` royal-blue to cyan-teal badge.
pub fn build_app_icon() -> egui::IconData {
    let w = 64usize;
    let h = 64usize;
    let mut rgba = vec![0u8; w * h * 4];

    for y in 0..h {
        for x in 0..w {
            let fx = x as f32 + 0.5;
            let fy = y as f32 + 0.5;
            let idx = (y * w + x) * 4;

            // Rounded-square SDF (center 32,32, half-extents 29, corner radius 13):
            let dx = (fx - 32.0).abs() - 16.0;
            let dy = (fy - 32.0).abs() - 16.0;
            let out_d =
                (dx.max(0.0).powi(2) + dy.max(0.0).powi(2)).sqrt() + dx.max(dy).min(0.0) - 13.0;
            if out_d > 0.6 {
                continue;
            }

            // Distance to the `V` strokes (`(16,14)->(32,51)` and `(48,14)->(32,51)`)
            // and the two horizontal bars (`y=26` and `y=34`):
            let d_left = dist_to_segment(fx, fy, 16.5, 14.0, 32.0, 50.0);
            let d_right = dist_to_segment(fx, fy, 47.5, 14.0, 32.0, 50.0);
            let d_bar1 = dist_to_segment(fx, fy, 18.0, 25.5, 46.0, 25.5);
            let d_bar2 = dist_to_segment(fx, fy, 21.0, 33.5, 43.0, 33.5);
            let glyph_d = d_left.min(d_right).min(d_bar1).min(d_bar2);

            if glyph_d <= 2.4 {
                // Crisp pure-white to soft Limitless yellow (`#ffd648`) crest:
                let t = (fy / 64.0).clamp(0.0, 1.0) * 0.35;
                rgba[idx] = 255;
                rgba[idx + 1] = (255.0 * (1.0 - t) + 214.0 * t) as u8;
                rgba[idx + 2] = (255.0 * (1.0 - t) + 72.0 * t) as u8;
                rgba[idx + 3] = 255;
            } else {
                // `.gradient-8` (`to top right`: `#1bb6c3` bottom-left -> `#0d6ac3` top-right):
                let tx = (fx / 64.0).clamp(0.0, 1.0);
                let ty = (1.0 - fy / 64.0).clamp(0.0, 1.0);
                let gt = (0.5 * (tx + ty)).clamp(0.0, 1.0);
                let bg = lerp_color(BANNER_TEAL, BANNER_BLUE, gt);
                rgba[idx] = bg.r();
                rgba[idx + 1] = bg.g();
                rgba[idx + 2] = bg.b();
                rgba[idx + 3] = if out_d > -0.6 { 190 } else { 255 };
            }
        }
    }

    egui::IconData {
        rgba,
        width: w as u32,
        height: h as u32,
    }
}

fn dist_to_segment(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let vx = bx - ax;
    let vy = by - ay;
    let wx = px - ax;
    let wy = py - ay;
    let len_sq = vx * vx + vy * vy;
    let t = if len_sq > 0.0 {
        ((wx * vx + wy * vy) / len_sq).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let cx = ax + t * vx;
    let cy = ay + t * vy;
    ((px - cx).powi(2) + (py - cy).powi(2)).sqrt()
}

/// Paints a pre-encoded [`QrCode`] directly onto an `egui` canvas (`0` per-frame QR encoding or heap allocs).
pub fn draw_qr_code(ui: &mut egui::Ui, qr: Option<&QrCode>, box_px: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(box_px), egui::Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, CornerRadius::same(8), Color32::WHITE);
    painter.rect_stroke(
        rect,
        CornerRadius::same(8),
        Stroke::new(1.0_f32, BORDER_SUBTLE),
        StrokeKind::Inside,
    );

    let Some(qr) = qr else {
        painter.text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            "QR ready",
            FontId::proportional(13.0),
            TEXT_PRIMARY,
        );
        return;
    };

    let n = qr.size();
    let quiet = 3usize;
    let total_cells = (n + quiet * 2) as f32;
    let cell = box_px / total_cells;

    for y in 0..n {
        for x in 0..n {
            if qr.is_dark(y, x) {
                let min = Pos2::new(
                    rect.min.x + (x + quiet) as f32 * cell,
                    rect.min.y + (y + quiet) as f32 * cell,
                );
                let max = Pos2::new(min.x + cell + 0.35, min.y + cell + 0.35);
                painter.rect_filled(
                    Rect::from_min_max(min, max),
                    CornerRadius::ZERO,
                    TEXT_PRIMARY,
                );
            }
        }
    }
}

/// Paints a crisp scannable ISO-18004 QR code directly onto an `egui` canvas (`0` external image deps).
#[allow(dead_code)]
pub fn draw_qr_canvas(ui: &mut egui::Ui, payload: &str, box_px: f32) {
    let encoded = QrCode::encode_str(payload).ok();
    draw_qr_code(ui, encoded.as_ref(), box_px);
}

/// Draws a live Limitless-styled blue/emerald sparkline of recent wallet balance samples.
pub fn draw_earnings_sparkline(ui: &mut egui::Ui, points: &[f64], height: f32, hidden: bool) {
    let width = ui.available_width().max(180.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), egui::Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, CornerRadius::same(8), BG_INPUT);
    painter.rect_stroke(
        rect,
        CornerRadius::same(8),
        Stroke::new(1.0_f32, BORDER_SUBTLE),
        StrokeKind::Inside,
    );

    if hidden {
        painter.text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            "🙈 Balance chart hidden while 'Hide Figures' privacy mode is active",
            FontId::proportional(13.0),
            TEXT_MUTED,
        );
        return;
    }

    if points.len() < 2 {
        painter.text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            "Live earnings chart updates automatically every 60s epoch...",
            FontId::proportional(12.5),
            TEXT_MUTED,
        );
        return;
    }

    let min_v = points.iter().copied().fold(f64::INFINITY, f64::min);
    let max_v = points.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let span = (max_v - min_v).max(0.01);
    let pad = 10.0f32;
    let inner_w = (rect.width() - pad * 2.0).max(10.0);
    let inner_h = (rect.height() - pad * 2.0).max(10.0);
    let denom = (points.len() - 1) as f32;
    let stroke = Stroke::new(2.3_f32, ACCENT_BLUE);
    let fill_tint = Color32::from_rgba_unmultiplied(12, 131, 255, 22);
    let baseline_y = rect.max.y - pad;

    let mut prev: Option<Pos2> = None;
    for (i, &v) in points.iter().enumerate() {
        let tx = i as f32 / denom;
        let ty = ((v - min_v) / span) as f32;
        let pt = Pos2::new(
            rect.min.x + pad + tx * inner_w,
            rect.max.y - pad - ty * inner_h,
        );
        if let Some(p0) = prev {
            // Subtle area quad beneath each segment:
            let mut area = Mesh::default();
            let uv = egui::epaint::WHITE_UV;
            area.vertices.push(egui::epaint::Vertex {
                pos: p0,
                uv,
                color: fill_tint,
            });
            area.vertices.push(egui::epaint::Vertex {
                pos: pt,
                uv,
                color: fill_tint,
            });
            area.vertices.push(egui::epaint::Vertex {
                pos: Pos2::new(pt.x, baseline_y),
                uv,
                color: Color32::TRANSPARENT,
            });
            area.vertices.push(egui::epaint::Vertex {
                pos: Pos2::new(p0.x, baseline_y),
                uv,
                color: Color32::TRANSPARENT,
            });
            area.indices.extend_from_slice(&[0, 1, 2, 0, 2, 3]);
            painter.add(egui::Shape::mesh(area));
            painter.line_segment([p0, pt], stroke);
        }
        prev = Some(pt);
    }
    if let Some(last) = prev {
        painter.circle_filled(last, 4.5, ACCENT_EMERALD);
        painter.circle_stroke(last, 4.5, Stroke::new(1.5_f32, Color32::WHITE));
    }
}
