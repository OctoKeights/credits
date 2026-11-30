//! The Credits light / dark tokens from `xcr-ui` at phone density: a touch-first type scale
//! and spacing. See `docs/DESIGN.md` for the rules this implements.
//!
//! Both themes are installed once with [`install`]; [`set_appearance`] then picks Light, Dark
//! or the phone's setting. Screens get their colours from [`palette`], which reads the theme
//! egui is actually showing, so a system switch to dark mode is picked up immediately.

use egui::{CornerRadius, Stroke, TextStyle, Theme, ThemePreference, Vec2};

use crate::core::Appearance;

pub use xcr_ui::{Density, Palette, TextRole, YELLOW};
use xcr_ui::{radius, space};

/// Minimum size of anything tappable (meets iOS 44 pt and Android 48 dp).
pub const TOUCH: f32 = Density::Phone.min_target();

/// Spacing scale, on a 4 pt grid.
pub const SPACE_S: f32 = space::XS;
pub const SPACE_M: f32 = space::SM;
pub const SPACE_L: f32 = space::MD;

/// Type scale (`xcr_ui::TextRole`).
pub const DISPLAY: f32 = TextRole::Display.size();
pub const TITLE: f32 = TextRole::Title2.size();
pub const HEADLINE: f32 = TextRole::Headline.size();
pub const BODY: f32 = TextRole::Body.size();
pub const SUBHEAD: f32 = TextRole::Subhead.size();
pub const CAPTION: f32 = TextRole::Caption.size();

/// The colours for the theme egui is currently showing.
pub fn palette(ctx: &egui::Context) -> Palette {
    Palette::of(ctx)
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

    for (s, font) in [
        (TextStyle::Heading, TextRole::Title2.font()),
        (TextStyle::Body, TextRole::Body.font()),
        (
            TextStyle::Button,
            TextRole::Body.font_weighted(xcr_ui::Weight::Semibold),
        ),
        (TextStyle::Monospace, xcr_ui::mono(SUBHEAD)),
        (TextStyle::Small, TextRole::Caption.font()),
    ] {
        style.text_styles.insert(s, font);
    }

    let mut v = if pal.is_dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };
    v.panel_fill = pal.bg;
    v.window_fill = pal.surface;
    v.window_stroke = Stroke::new(1.0_f32, pal.border);
    v.extreme_bg_color = pal.surface_sunken;
    v.faint_bg_color = pal.surface_sunken;
    v.window_corner_radius = CornerRadius::same(radius::SHEET);
    v.menu_corner_radius = CornerRadius::same(radius::CARD);
    v.hyperlink_color = pal.primary;

    let (idle, idle_border, hover) = (pal.surface_sunken, pal.border_strong, pal.primary_soft);
    let r = CornerRadius::same(radius::CONTROL);
    let w = &mut v.widgets;
    w.noninteractive.bg_fill = pal.surface;
    w.noninteractive.weak_bg_fill = pal.surface;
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
    w.hovered.bg_stroke = Stroke::new(1.5_f32, pal.primary);
    w.hovered.fg_stroke = Stroke::new(1.0_f32, pal.text);
    w.hovered.corner_radius = r;
    // `.strong()` text uses the active colour, so it stays the text colour; pressed controls
    // show a tint instead of a solid fill.
    w.active.bg_fill = hover;
    w.active.weak_bg_fill = hover;
    w.active.bg_stroke = Stroke::new(1.5_f32, pal.primary_hover);
    w.active.fg_stroke = Stroke::new(1.0_f32, pal.text);
    w.active.corner_radius = r;
    w.open = w.hovered;
    v.selection.bg_fill = pal.primary.gamma_multiply(0.35);
    v.selection.stroke = Stroke::new(1.0_f32, pal.text);
    v.text_cursor.stroke = Stroke::new(2.0_f32, pal.primary);
    v.popup_shadow = pal.sheet_shadow();
    v.window_shadow = pal.sheet_shadow();

    style.visuals = v;
    style
}
