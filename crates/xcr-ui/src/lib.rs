//! **Credits UI (`xcr-ui`)**: the Credits design system for egui, shared by Credits Desktop
//! and Credits Mobile so the two apps can't drift apart. `docs/DESIGN.md` is the brief.
//!
//! - Tokens: [`Palette`] (light and dark colours), [`space`], [`radius`], [`motion`],
//!   elevation on [`Palette`], and [`Density`] for phone and desktop metrics.
//! - Type: [`TextRole`] (the type scale) and [`Weight`]; [`install_fonts`] embeds the fonts.
//! - Brand drawing: the [`gradient`], the [`logo`], [`qr`] codes and [`address_groups`].

#![forbid(unsafe_code)]

mod brand;
mod tokens;
mod typography;

pub use brand::{
    GRADIENT_DIM, address_chunks, address_groups, gradient, gradient_circle, gradient_rounded,
    gradient_stops, lerp, logo, paint_logo, qr, token_color,
};
pub use tokens::{
    ACCENT_YELLOW, BANNER_BLUE, BANNER_TEAL, BRAND_BLUE, BRAND_TEAL, DARK_TEXT, Density,
    ON_ACCENT_YELLOW, ON_GRADIENT, Palette, Tone, YELLOW, motion, radius, space,
};
pub use typography::{FAMILY_MEDIUM, FAMILY_SEMIBOLD, TextRole, Weight, mono};

use egui::FontFamily;

/// Installs the Credits fonts and every family [`Weight::family`] names. Call once.
///
/// egui's own fonts stay as fallbacks, so symbols the UI font lacks (the `∀` mark, some
/// arrows) render instead of showing as empty boxes.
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
    let prop = fonts.families[&FontFamily::Proportional].clone();
    for name in [FAMILY_MEDIUM, FAMILY_SEMIBOLD] {
        fonts
            .families
            .insert(FontFamily::Name(name.into()), prop.clone());
    }
    ctx.set_fonts(fonts);
}

#[cfg(test)]
mod tests;
