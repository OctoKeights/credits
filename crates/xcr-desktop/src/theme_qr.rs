//! Desktop density for the shared Credits look (`xcr-ui`): theme metrics, the procedural
//! Double-Bar V (`∀`) window icon, QR tiles and the kit-backed primary button.

use eframe::egui::{
    self, Color32, CornerRadius, FontFamily, FontId, Mesh, Pos2, Rect, Stroke, StrokeKind,
    TextStyle, Vec2,
};
use xcr_sdk::QrCode;

// The palette, brand colours, banner gradient, logo, QR tiles and font fallback live in
// `xcr-ui`, shared with Credits Mobile. This module keeps only desktop density and widgets.
pub use xcr_ui::{BANNER_BLUE, BANNER_TEAL, install_fonts};

/// The shared light and dark colour tokens.
pub type ThemePalette = xcr_ui::Palette;

/// Applies the Credits light or dark tokens (`xcr-ui`) to `ctx` at desktop density: egui's
/// own widgets (text edits, combo boxes, scroll bars, tooltips, menus) take the kit's visuals,
/// and spacing follows the 4-point grid with 32 px minimum pointer targets (`docs/DESIGN.md` §4).
pub fn apply_credits_theme(ctx: &egui::Context, dark_mode: bool) {
    let pal = ThemePalette::for_mode(dark_mode);
    let theme = crate::kit::theme(&pal);
    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = Vec2::new(xcr_ui::space::XS, xcr_ui::space::XS);
    style.spacing.button_padding = Vec2::new(xcr_ui::space::SM, 6.0);
    style.spacing.interact_size = Vec2::new(40.0, xcr_ui::Density::Desktop.min_target());
    style.spacing.window_margin = egui::Margin::same(xcr_ui::space::LG as i8);
    style.spacing.menu_margin = egui::Margin::same(xcr_ui::space::XS as i8);
    style.spacing.combo_height = 320.0;
    style.spacing.scroll = egui::style::ScrollStyle::thin();

    let body = FontId::new(14.0, FontFamily::Proportional);
    style
        .text_styles
        .insert(TextStyle::Heading, xcr_ui::TextRole::Headline.font());
    style.text_styles.insert(TextStyle::Body, body.clone());
    style.text_styles.insert(
        TextStyle::Button,
        FontId::new(14.0, xcr_ui::Weight::Medium.family()),
    );
    style.text_styles.insert(
        TextStyle::Monospace,
        FontId::new(13.0, FontFamily::Monospace),
    );
    style
        .text_styles
        .insert(TextStyle::Small, xcr_ui::TextRole::Caption.font());

    let mut vis = theme.visuals();
    // Selected text: a tint, so the text on it stays the text colour.
    vis.selection.bg_fill = pal
        .primary
        .gamma_multiply(if dark_mode { 0.45 } else { 0.25 });
    vis.selection.stroke = Stroke::new(1.0_f32, pal.text);
    // `.strong()` text takes the active colour; keep it the text colour.
    vis.widgets.active.fg_stroke = Stroke::new(1.0_f32, pal.text);
    vis.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, pal.text);
    vis.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, pal.border);
    vis.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, pal.text);
    vis.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, pal.primary);
    vis.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, pal.text);
    vis.widgets.inactive.expansion = 0.0;
    vis.widgets.hovered.expansion = 0.0;
    vis.widgets.active.expansion = 0.0;
    vis.override_text_color = None;
    vis.interact_cursor = Some(egui::CursorIcon::PointingHand);
    vis.striped = false;

    style.visuals = vis;
    // Pin the theme: egui keeps separate light and dark styles and follows the OS, so setting
    // only "the current" style lets a system theme switch bring back egui's defaults.
    let theme = if dark_mode {
        egui::Theme::Dark
    } else {
        egui::Theme::Light
    };
    ctx.set_style_of(theme, style);
    ctx.set_theme(theme);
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
                let bg = xcr_ui::lerp(BANNER_TEAL, BANNER_BLUE, gt);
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
    xcr_ui::qr(ui, qr, box_px, border_col, 8);
}

/// A full-width primary action from the kit. When `enabled` is false `label` must say what's
/// missing ("Enter an amount"): the button shows it instead of greying out (`docs/DESIGN.md`
/// §1.2).
pub fn primary_button(
    ui: &mut egui::Ui,
    pal: &ThemePalette,
    label: &str,
    enabled: bool,
) -> egui::Response {
    let th = crate::kit::theme(pal);
    xcr_ui::Button::primary(label)
        .blocked((!enabled).then_some(label))
        .full_width()
        .show(ui, &th)
}
