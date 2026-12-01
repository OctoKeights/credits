//! Desktop density for the shared Credits look (`xcr-ui`): theme metrics, the window icon,
//! QR tiles and the kit-backed primary button.

use eframe::egui::{self, Color32, FontFamily, FontId, Stroke, TextStyle, Vec2};
use xcr_sdk::QrCode;

// The palette, brand colours, banner gradient, logo, QR tiles and font fallback live in
// `xcr-ui`, shared with Credits Mobile. This module keeps only desktop density and widgets.
pub use xcr_ui::install_fonts;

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

/// The window and taskbar icon: the Credits mark (`assets/brand/credits-mark.svg`) rendered
/// at 256 px by `assets/brand/render`.
pub fn build_app_icon() -> egui::IconData {
    eframe::icon_data::from_png_bytes(include_bytes!("../../../assets/brand/png/credits-256.png"))
        .expect("the bundled app icon is a valid PNG")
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
