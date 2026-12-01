//! The Credits design system (`xcr-ui`) at phone density. See `docs/DESIGN.md` for the rules.
//!
//! Both themes are installed once with [`install`]; [`set_appearance`] then picks Light, Dark
//! or the phone's setting. Screens get their colours from [`palette`] and the component theme
//! from [`kit`], which read the theme egui is actually showing, so a system switch to dark mode
//! is picked up immediately. [`set_reduce_motion`] passes the system's "reduce motion" setting
//! to every component.

use egui::{Id, TextStyle, Theme as EguiTheme, ThemePreference, Vec2};

use crate::core::Appearance;

pub use xcr_ui::{Density, Palette, TextRole};
use xcr_ui::{Theme, space};

/// Minimum size of anything tappable (meets iOS 44 pt and Android 48 dp).
pub const TOUCH: f32 = Density::Phone.min_target();

/// Spacing scale, on a 4 pt grid.
pub const SPACE_S: f32 = space::XS;
pub const SPACE_M: f32 = space::SM;
pub const SPACE_L: f32 = space::MD;

/// Type scale (`xcr_ui::TextRole`).
pub const TITLE: f32 = TextRole::Title2.size();
pub const BODY: f32 = TextRole::Body.size();
pub const SUBHEAD: f32 = TextRole::Subhead.size();
pub const CAPTION: f32 = TextRole::Caption.size();

const REDUCE_MOTION: &str = "xcr-mobile-reduce-motion";

/// The colours for the theme egui is currently showing.
pub fn palette(ctx: &egui::Context) -> Palette {
    Palette::of(ctx)
}

/// The component theme for the theme egui is showing: phone density, and the system's
/// reduce-motion setting.
pub fn kit(ctx: &egui::Context) -> Theme {
    Theme::new(Palette::of(ctx), Density::Phone).with_reduce_motion(reduce_motion(ctx))
}

/// Whether the system asks for less motion (set by the runner from the platform).
pub fn reduce_motion(ctx: &egui::Context) -> bool {
    ctx.data(|d| d.get_temp::<bool>(Id::new(REDUCE_MOTION)))
        .unwrap_or(false)
}

/// Passes the system's reduce-motion setting on: components stop animating and egui's own
/// animations finish at once.
pub fn set_reduce_motion(ctx: &egui::Context, reduce: bool) {
    if reduce == reduce_motion(ctx) {
        return;
    }
    ctx.data_mut(|d| d.insert_temp(Id::new(REDUCE_MOTION), reduce));
    let time = if reduce { 0.0 } else { xcr_ui::motion::BASE };
    for t in [EguiTheme::Light, EguiTheme::Dark] {
        ctx.style_mut_of(t, |s| s.animation_time = time);
    }
}

const INSTALLED: &str = "xcr-mobile-theme-installed";

/// Whether [`install`] ran on this context.
pub fn installed(ctx: &egui::Context) -> bool {
    ctx.data(|d| d.get_temp::<bool>(Id::new(INSTALLED)))
        .unwrap_or(false)
}

/// Installs both the light and the dark style and the Credits fonts, once per context. The
/// fonts are usable from the context's next frame.
pub fn install(ctx: &egui::Context) {
    if installed(ctx) {
        return;
    }
    ctx.data_mut(|d| d.insert_temp(Id::new(INSTALLED), true));
    xcr_ui::install_fonts(ctx);
    ctx.set_style_of(EguiTheme::Light, style(Palette::light()));
    ctx.set_style_of(EguiTheme::Dark, style(Palette::dark()));
    // Where the OS doesn't report a theme (Android NativeActivity), start light.
    ctx.options_mut(|o| o.fallback_theme = EguiTheme::Light);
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
    style.animation_time = xcr_ui::motion::BASE;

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

    style.visuals = Theme::new(pal, Density::Phone).visuals();
    style
}
