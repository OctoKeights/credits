//! The desktop's Limitless light / dark palette with a touch-first type scale and spacing.
//! See `docs/DESIGN.md` for the rules this implements.
//!
//! Both themes are installed once with [`install`]; [`set_appearance`] then picks Light, Dark
//! or the phone's setting. Screens get their colours from [`palette`], which reads the theme
//! egui is actually showing, so a system switch to dark mode is picked up immediately.

use egui::{
    Color32, CornerRadius, FontFamily, FontId, Shadow, Stroke, TextStyle, Theme, ThemePreference,
    Vec2,
};

use crate::core::Appearance;

pub use xcr_ui::{BANNER_BLUE, Palette, YELLOW};

/// Minimum size of anything tappable (meets iOS 44 pt and Android 48 dp).
pub const TOUCH: f32 = 48.0;

/// Spacing scale, on a 4 pt grid.
pub const SPACE_S: f32 = 8.0;
pub const SPACE_M: f32 = 12.0;
pub const SPACE_L: f32 = 16.0;

/// Type scale.
pub const DISPLAY: f32 = 36.0;
pub const TITLE: f32 = 22.0;
pub const HEADLINE: f32 = 17.0;
pub const BODY: f32 = 16.0;
pub const SUBHEAD: f32 = 14.0;
pub const CAPTION: f32 = 12.0;

/// The colours for the theme egui is currently showing.
pub fn palette(ctx: &egui::Context) -> Palette {
    match ctx.theme() {
        Theme::Dark => Palette::dark(),
        Theme::Light => Palette::light(),
    }
}

/// Installs both the light and the dark style. Call once.
pub fn install(ctx: &egui::Context) {
    xcr_ui::install_fonts(ctx);
    ctx.set_style_of(Theme::Light, style(Palette::light()));
    ctx.set_style_of(Theme::Dark, style(Palette::dark()));
    // Where the OS doesn't report a theme (Android NativeActivity), start light.
    ctx.options_mut(|o| o.fallback_theme = Theme::Light);
}

pub fn set_appearance(ctx: &egui::Context, appearance: Appearance) {
    ctx.set_theme(match appearance {
        Appearance::System => ThemePreference::System,
        Appearance::Light => ThemePreference::Light,
        Appearance::Dark => ThemePreference::Dark,
    });
}

fn style(pal: Palette) -> egui::Style {
    let mut style = egui::Style::default();
    style.spacing.item_spacing = Vec2::new(SPACE_S, SPACE_S);
    style.spacing.button_padding = Vec2::new(SPACE_L, SPACE_M);
    style.spacing.interact_size = Vec2::new(TOUCH, TOUCH);
    style.spacing.icon_width = 22.0;
    style.spacing.icon_width_inner = 12.0;
    style.spacing.scroll.floating = true;
    style.spacing.scroll.bar_width = 4.0;
    style.spacing.combo_height = 320.0;

    for (s, size, fam) in [
        (TextStyle::Heading, TITLE, FontFamily::Proportional),
        (TextStyle::Body, BODY, FontFamily::Proportional),
        (TextStyle::Button, BODY, FontFamily::Proportional),
        (TextStyle::Monospace, SUBHEAD, FontFamily::Monospace),
        (TextStyle::Small, CAPTION, FontFamily::Proportional),
    ] {
        style.text_styles.insert(s, FontId::new(size, fam));
    }

    let mut v = if pal.is_dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };
    v.panel_fill = pal.bg;
    v.window_fill = pal.card;
    v.window_stroke = Stroke::new(1.0_f32, pal.border);
    v.extreme_bg_color = pal.input;
    v.faint_bg_color = pal.input;
    v.window_corner_radius = CornerRadius::same(20);
    v.menu_corner_radius = CornerRadius::same(12);
    v.hyperlink_color = pal.blue;

    let (idle, idle_border, hover) = if pal.is_dark {
        (
            Color32::from_rgb(41, 54, 78),
            Color32::from_rgb(60, 78, 108),
            Color32::from_rgb(52, 68, 98),
        )
    } else {
        (
            Color32::from_rgb(243, 244, 246),
            Color32::from_rgb(209, 213, 219),
            Color32::from_rgb(229, 234, 242),
        )
    };
    let r = CornerRadius::same(12);
    let w = &mut v.widgets;
    w.noninteractive.bg_fill = pal.card;
    w.noninteractive.weak_bg_fill = pal.card;
    w.noninteractive.bg_stroke = Stroke::new(1.0_f32, pal.border);
    w.noninteractive.fg_stroke = Stroke::new(1.0_f32, pal.text);
    w.noninteractive.corner_radius = r;
    w.inactive.bg_fill = idle;
    w.inactive.weak_bg_fill = idle;
    w.inactive.bg_stroke = Stroke::new(1.0_f32, idle_border);
    w.inactive.fg_stroke = Stroke::new(1.0_f32, pal.text);
    w.inactive.corner_radius = r;
    w.hovered.bg_fill = hover;
    w.hovered.weak_bg_fill = hover;
    w.hovered.bg_stroke = Stroke::new(1.5_f32, pal.btn);
    w.hovered.fg_stroke = Stroke::new(1.0_f32, pal.text);
    w.hovered.corner_radius = r;
    // `.strong()` text uses the active colour, so it stays the text colour; pressed controls
    // show a tint instead of a solid fill.
    w.active.bg_fill = hover;
    w.active.weak_bg_fill = hover;
    w.active.bg_stroke = Stroke::new(1.5_f32, BANNER_BLUE);
    w.active.fg_stroke = Stroke::new(1.0_f32, pal.text);
    w.active.corner_radius = r;
    w.open = w.hovered;
    v.selection.bg_fill = pal.btn.gamma_multiply(0.35);
    v.selection.stroke = Stroke::new(1.0_f32, pal.text);
    v.text_cursor.stroke = Stroke::new(2.0_f32, pal.btn);
    v.popup_shadow = Shadow {
        offset: [0, 6],
        blur: 18,
        spread: 0,
        color: Color32::from_rgba_unmultiplied(0, 0, 0, if pal.is_dark { 90 } else { 36 }),
    };

    style.visuals = v;
    style
}
