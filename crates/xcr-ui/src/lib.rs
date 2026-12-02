//! **Credits UI (`xcr-ui`)**: the Credits design system for egui, shared by Credits Desktop
//! and Credits Mobile so the two apps can't drift apart. `docs/DESIGN.md` is the brief.
//!
//! - Tokens: [`Palette`] (light and dark colours), [`space`], [`radius`], [`motion`],
//!   elevation on [`Palette`], and [`Density`] for phone and desktop metrics.
//! - Type: [`TextRole`] (the type scale) and [`Weight`]. [`install_fonts`] embeds Credits Inter
//!   (Inter with tabular digits), JetBrains Mono and the Phosphor icons; [`BUNDLED_ASSETS`]
//!   carries their licences for the apps' open-source notices.
//! - Icons: [`Icon`], outline or filled ([`IconStyle`]).
//! - Components (`docs/DESIGN.md` §6), drawn with a [`Theme`]: [`BalanceCard`], [`StatTile`],
//!   [`Card`], [`ListRow`], [`ActivityRow`], [`Button`], [`SegmentedControl`], [`StatusChip`],
//!   [`Banner`], [`TextField`], [`AmountInput`], [`EmptyState`], skeletons, [`Stepper`],
//!   [`Toast`] and [`review_content`].
//! - Brand drawing: the [`gradient`], the [`logo`], [`qr`] codes and [`address_groups`].
//! - [`gallery`]: every component on one page; `tests/snapshots/gallery_*.png` are its renders
//!   and `cargo run -p xcr-ui --example gallery` opens it.

#![forbid(unsafe_code)]

mod brand;
mod components;
mod fonts;
pub mod gallery;
mod icons;
mod notices;
mod tokens;
mod typography;

pub use brand::{
    GRADIENT_DIM, MARK_INNER, MARK_OUTER, MARK_STRETCH, address_chunks, address_groups, gradient,
    gradient_circle, gradient_rounded, gradient_stops, lerp, logo, mark, paint_logo, paint_mark,
    qr, token_color,
};
pub use components::{
    ActivityKind, ActivityRow, AmountInput, AmountInputResponse, Avatar, BalanceCard,
    BalanceCardResponse, Banner, BannerResponse, Button, ButtonKind, Card, CardResponse, Change,
    EmptyState, ListRow, QuickAction, Review, SegmentedControl, StatTile, StatusChip, Step,
    Stepper, TextField, Theme, Toast, Trend, day_header, icon_button, link_button, review_content,
    section_header, sheet_handle, skeleton_block, skeleton_row, skeleton_text,
};
pub use fonts::{font_definitions, install_fonts};
pub use icons::{FAMILY_ICONS, FAMILY_ICONS_FILL, Icon, IconStyle};
pub use notices::{BUNDLED_ASSETS, BundledAsset};
pub use tokens::{
    ACCENT_YELLOW, BANNER_BLUE, BANNER_TEAL, BRAND_BLUE, BRAND_TEAL, DARK_TEXT, Density,
    ON_ACCENT_YELLOW, ON_GRADIENT, Palette, Tone, YELLOW, motion, radius, space,
};
pub use typography::{FAMILY_MEDIUM, FAMILY_SEMIBOLD, TextRole, Weight, mono};

/// Pre-rendered 256x256 PNG Credits mark for window and taskbar icons (`xcr-desktop`).
pub const APP_ICON_256_PNG: &[u8] = include_bytes!("../assets/credits-256.png");

#[cfg(test)]
mod tests;
