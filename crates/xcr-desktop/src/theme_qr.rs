//! Limitless (`themes.kopyov.com/limitless/`) Light & Dark `ThemePalette` system,
//! `.gradient-8` top blue banner mesh renderer, procedural Double-Bar V (`∀`) window icon,
//! native `egui::Painter` QR code renderer, and live balance sparkline chart.

use eframe::egui::{
    self, Color32, CornerRadius, FontFamily, FontId, Mesh, Pos2, Rect, Shadow, Stroke, StrokeKind,
    TextStyle, Vec2,
};
use xcr_sdk::QrCode;

/// Limitless `.gradient-8` start stop (`#1bb6c3`, bottom-left ocean cyan-teal).
pub const BANNER_TEAL: Color32 = Color32::from_rgb(27, 182, 195);
/// Limitless `.gradient-8` end stop (`#0d6ac3`, top-right royal ocean blue).
pub const BANNER_BLUE: Color32 = Color32::from_rgb(13, 106, 195);
/// Limitless `.btn-yellow` (`#ffd648`) callout button fill for dark/blue banners.
pub const LIMITLESS_YELLOW: Color32 = Color32::from_rgb(255, 214, 72);
/// Dark charcoal label color for `.btn-yellow` buttons (`#1f2937`).
pub const BANNER_DARK_TEXT: Color32 = Color32::from_rgb(31, 41, 55);

/// Complete Light / Dark token palette preserving the 3-tier depth hierarchy:
/// `bg_backdrop` (~15–20% darker outer canvas) -> `bg_content` (2/3 container) -> `bg_card` (cards).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThemePalette {
    pub is_dark: bool,
    pub bg_backdrop: Color32,
    pub bg_content: Color32,
    pub border_container: Color32,
    pub bg_card: Color32,
    pub bg_input: Color32,
    pub border_subtle: Color32,
    pub text_primary: Color32,
    pub text_muted: Color32,
    pub text_hero: Color32,
    pub text_blue: Color32,
    pub text_emerald: Color32,
    pub text_gold: Color32,
    pub text_danger: Color32,
    pub btn_primary: Color32,
    pub btn_emerald: Color32,
    pub btn_danger: Color32,
    pub progress_emerald: Color32,
    pub progress_blue: Color32,
}

impl ThemePalette {
    pub const fn light() -> Self {
        Self {
            is_dark: false,
            bg_backdrop: Color32::from_rgb(204, 212, 225),
            bg_content: Color32::from_rgb(241, 244, 249),
            border_container: Color32::from_rgb(184, 195, 212),
            bg_card: Color32::from_rgb(255, 255, 255),
            bg_input: Color32::from_rgb(244, 247, 251),
            border_subtle: Color32::from_rgb(214, 222, 234),
            text_primary: Color32::from_rgb(31, 41, 55),
            text_muted: Color32::from_rgb(107, 114, 128),
            text_hero: Color32::from_rgb(13, 106, 195),
            text_blue: Color32::from_rgb(12, 131, 255),
            text_emerald: Color32::from_rgb(5, 150, 105),
            text_gold: Color32::from_rgb(194, 106, 18),
            text_danger: Color32::from_rgb(220, 38, 38),
            btn_primary: Color32::from_rgb(12, 131, 255),
            btn_emerald: Color32::from_rgb(5, 150, 105),
            btn_danger: Color32::from_rgb(239, 68, 68),
            progress_emerald: Color32::from_rgb(134, 239, 188),
            progress_blue: Color32::from_rgb(147, 207, 255),
        }
    }

    pub const fn dark() -> Self {
        Self {
            is_dark: true,
            bg_backdrop: Color32::from_rgb(14, 20, 30),
            bg_content: Color32::from_rgb(23, 31, 46),
            border_container: Color32::from_rgb(42, 56, 80),
            bg_card: Color32::from_rgb(32, 42, 61),
            bg_input: Color32::from_rgb(19, 26, 39),
            border_subtle: Color32::from_rgb(51, 66, 92),
            text_primary: Color32::from_rgb(241, 245, 249),
            text_muted: Color32::from_rgb(148, 163, 184),
            text_hero: Color32::from_rgb(56, 189, 248),
            text_blue: Color32::from_rgb(96, 165, 250),
            text_emerald: Color32::from_rgb(52, 211, 153),
            text_gold: Color32::from_rgb(251, 191, 36),
            text_danger: Color32::from_rgb(248, 113, 113),
            btn_primary: Color32::from_rgb(12, 131, 255),
            btn_emerald: Color32::from_rgb(5, 150, 105),
            btn_danger: Color32::from_rgb(225, 45, 57),
            progress_emerald: Color32::from_rgb(6, 118, 82),
            progress_blue: Color32::from_rgb(13, 106, 195),
        }
    }

    pub const fn for_mode(dark_mode: bool) -> Self {
        if dark_mode {
            Self::dark()
        } else {
            Self::light()
        }
    }

    /// Elevated Limitless `.card` frame adapted to Light or Dark mode.
    pub fn card_frame(&self, margin: i8) -> egui::Frame {
        let shadow_alpha = if self.is_dark { 48 } else { 16 };
        egui::Frame::NONE
            .fill(self.bg_card)
            .stroke(Stroke::new(1.0_f32, self.border_subtle))
            .corner_radius(CornerRadius::same(8))
            .shadow(Shadow {
                offset: [0, 1],
                blur: 3,
                spread: 0,
                color: Color32::from_rgba_unmultiplied(8, 12, 22, shadow_alpha),
            })
            .inner_margin(egui::Margin::same(margin))
    }

    /// Recessed nested well frame (`bg_input` + `border_subtle`) inside a card.
    pub fn well_frame(&self, margin: i8) -> egui::Frame {
        egui::Frame::NONE
            .fill(self.bg_input)
            .stroke(Stroke::new(1.0_f32, self.border_subtle))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(egui::Margin::same(margin))
    }
}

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

/// Applies the Limitless Light or Dark visual theme to `ctx`.
pub fn apply_credits_theme(ctx: &egui::Context, dark_mode: bool) {
    let pal = ThemePalette::for_mode(dark_mode);
    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = Vec2::new(10.0, 10.0);
    style.spacing.button_padding = Vec2::new(11.0, 7.0);
    style.spacing.window_margin = egui::Margin::same(16);

    style.text_styles.insert(
        TextStyle::Heading,
        FontId::new(21.0, FontFamily::Proportional),
    );
    style
        .text_styles
        .insert(TextStyle::Body, FontId::new(14.0, FontFamily::Proportional));
    style.text_styles.insert(
        TextStyle::Button,
        FontId::new(13.5, FontFamily::Proportional),
    );
    style.text_styles.insert(
        TextStyle::Monospace,
        FontId::new(12.5, FontFamily::Monospace),
    );
    style.text_styles.insert(
        TextStyle::Small,
        FontId::new(12.0, FontFamily::Proportional),
    );

    let mut vis = if dark_mode {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };

    vis.panel_fill = pal.bg_backdrop;
    vis.window_fill = pal.bg_card;
    vis.extreme_bg_color = if dark_mode {
        pal.bg_input
    } else {
        Color32::WHITE
    };
    vis.faint_bg_color = pal.bg_input;
    vis.override_text_color = None;

    vis.widgets.noninteractive.bg_fill = pal.bg_card;
    vis.widgets.noninteractive.weak_bg_fill = pal.bg_card;
    vis.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, pal.border_subtle);
    vis.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, pal.text_primary);
    vis.widgets.noninteractive.corner_radius = CornerRadius::same(8);

    let (inactive_bg, inactive_border, hover_bg, open_bg, open_fg) = if dark_mode {
        (
            Color32::from_rgb(41, 54, 78),
            Color32::from_rgb(60, 78, 108),
            Color32::from_rgb(52, 68, 98),
            Color32::from_rgb(35, 58, 94),
            Color32::WHITE,
        )
    } else {
        (
            Color32::from_rgb(243, 244, 246),
            Color32::from_rgb(209, 213, 219),
            Color32::from_rgb(229, 234, 242),
            Color32::from_rgb(232, 241, 255),
            BANNER_BLUE,
        )
    };

    vis.widgets.inactive.bg_fill = inactive_bg;
    vis.widgets.inactive.weak_bg_fill = inactive_bg;
    vis.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, inactive_border);
    vis.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, pal.text_primary);
    vis.widgets.inactive.corner_radius = CornerRadius::same(6);

    vis.widgets.hovered.bg_fill = hover_bg;
    vis.widgets.hovered.weak_bg_fill = hover_bg;
    vis.widgets.hovered.bg_stroke = Stroke::new(1.2_f32, pal.btn_primary);
    vis.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, pal.text_primary);
    vis.widgets.hovered.corner_radius = CornerRadius::same(6);

    vis.widgets.active.bg_fill = pal.btn_primary;
    vis.widgets.active.weak_bg_fill = pal.btn_primary;
    vis.widgets.active.bg_stroke = Stroke::new(1.2_f32, BANNER_BLUE);
    vis.widgets.active.fg_stroke = Stroke::new(1.2_f32, Color32::WHITE);
    vis.widgets.active.corner_radius = CornerRadius::same(6);

    vis.widgets.open.bg_fill = open_bg;
    vis.widgets.open.weak_bg_fill = open_bg;
    vis.widgets.open.bg_stroke = Stroke::new(1.2_f32, pal.btn_primary);
    vis.widgets.open.fg_stroke = Stroke::new(1.0_f32, open_fg);
    vis.widgets.open.corner_radius = CornerRadius::same(6);

    vis.selection.bg_fill = pal.btn_primary;
    vis.selection.stroke = Stroke::new(1.0_f32, Color32::WHITE);
    vis.window_shadow = Shadow {
        offset: [0, 4],
        blur: 12,
        spread: 0,
        color: Color32::from_rgba_unmultiplied(8, 12, 22, if dark_mode { 70 } else { 28 }),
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

            let dx = (fx - 32.0).abs() - 16.0;
            let dy = (fy - 32.0).abs() - 16.0;
            let out_d =
                (dx.max(0.0).powi(2) + dy.max(0.0).powi(2)).sqrt() + dx.max(dy).min(0.0) - 13.0;
            if out_d > 0.6 {
                continue;
            }

            let d_left = dist_to_segment(fx, fy, 16.5, 14.0, 32.0, 50.0);
            let d_right = dist_to_segment(fx, fy, 47.5, 14.0, 32.0, 50.0);
            let d_bar1 = dist_to_segment(fx, fy, 18.0, 25.5, 46.0, 25.5);
            let d_bar2 = dist_to_segment(fx, fy, 21.0, 33.5, 43.0, 33.5);
            let glyph_d = d_left.min(d_right).min(d_bar1).min(d_bar2);

            if glyph_d <= 2.4 {
                let t = (fy / 64.0).clamp(0.0, 1.0) * 0.35;
                rgba[idx] = 255;
                rgba[idx + 1] = (255.0 * (1.0 - t) + 214.0 * t) as u8;
                rgba[idx + 2] = (255.0 * (1.0 - t) + 72.0 * t) as u8;
                rgba[idx + 3] = 255;
            } else {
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

/// Paints a pre-encoded [`QrCode`] onto an `egui` canvas (always uses a crisp white pad for scanner contrast).
pub fn draw_qr_code(ui: &mut egui::Ui, qr: Option<&QrCode>, box_px: f32, border_col: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(box_px), egui::Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, CornerRadius::same(8), Color32::WHITE);
    painter.rect_stroke(
        rect,
        CornerRadius::same(8),
        Stroke::new(1.0_f32, border_col),
        StrokeKind::Inside,
    );

    let ink = Color32::from_rgb(17, 24, 39);
    let Some(qr) = qr else {
        painter.text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            "QR ready",
            FontId::proportional(13.0),
            ink,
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
                painter.rect_filled(Rect::from_min_max(min, max), CornerRadius::ZERO, ink);
            }
        }
    }
}

/// Draws a live Limitless-styled sparkline of recent wallet balance samples adapted to `pal`.
pub fn draw_earnings_sparkline(
    ui: &mut egui::Ui,
    points: &[f64],
    height: f32,
    hidden: bool,
    pal: &ThemePalette,
) {
    let width = ui.available_width().max(180.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), egui::Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, CornerRadius::same(8), pal.bg_input);
    painter.rect_stroke(
        rect,
        CornerRadius::same(8),
        Stroke::new(1.0_f32, pal.border_subtle),
        StrokeKind::Inside,
    );

    if hidden {
        painter.text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            "🙈 Balance chart hidden while 'Hide Figures' privacy mode is active",
            FontId::proportional(12.8),
            pal.text_muted,
        );
        return;
    }

    if points.len() < 2 {
        painter.text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            "Live earnings chart updates automatically every 60s epoch...",
            FontId::proportional(12.5),
            pal.text_muted,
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
    let line_col = if pal.is_dark {
        pal.text_hero
    } else {
        pal.btn_primary
    };
    let stroke = Stroke::new(2.3_f32, line_col);
    let fill_tint = Color32::from_rgba_unmultiplied(
        line_col.r(),
        line_col.g(),
        line_col.b(),
        if pal.is_dark { 38 } else { 22 },
    );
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
        painter.circle_filled(last, 4.5, pal.text_emerald);
        painter.circle_stroke(last, 4.5, Stroke::new(1.5_f32, pal.bg_card));
    }
}
