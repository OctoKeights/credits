//! The type scale (`docs/DESIGN.md` §3) and the font families behind it.
//!
//! egui draws one weight per font file, so each weight is its own [`FontFamily`]:
//! [`Weight::family`] picks it. [`crate::install_fonts`] registers every family named here.

use egui::{FontFamily, FontId, RichText};

/// Family name of the Medium (500) weight.
pub const FAMILY_MEDIUM: &str = "credits-medium";
/// Family name of the SemiBold (600) weight.
pub const FAMILY_SEMIBOLD: &str = "credits-semibold";

/// A font weight the apps embed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Weight {
    /// 400: body text and inputs.
    Regular,
    /// 500: captions, chips, emphasised secondary lines.
    Medium,
    /// 600: titles, headlines, buttons, the balance.
    Semibold,
}

impl Weight {
    /// The egui family that draws this weight.
    pub fn family(self) -> FontFamily {
        match self {
            Self::Regular => FontFamily::Proportional,
            Self::Medium => FontFamily::Name(FAMILY_MEDIUM.into()),
            Self::Semibold => FontFamily::Name(FAMILY_SEMIBOLD.into()),
        }
    }
}

/// A role in the type scale. Sizes are points; egui's zoom factor applies the system text
/// size on top.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TextRole {
    /// 40 / 44, SemiBold: the portfolio balance.
    Display,
    /// 28 / 34, SemiBold: screen titles on desktop.
    Title1,
    /// 22 / 28, SemiBold: screen titles on phones, sheet titles.
    Title2,
    /// 17 / 24, SemiBold: card titles, list row titles.
    Headline,
    /// 16 / 24, Regular: text and inputs.
    Body,
    /// 14 / 20, Regular: secondary lines.
    Subhead,
    /// 12 / 16, Medium: labels, footnotes, chips.
    Caption,
}

impl TextRole {
    /// Every role, largest first.
    pub const ALL: [Self; 7] = [
        Self::Display,
        Self::Title1,
        Self::Title2,
        Self::Headline,
        Self::Body,
        Self::Subhead,
        Self::Caption,
    ];

    pub const fn size(self) -> f32 {
        match self {
            Self::Display => 40.0,
            Self::Title1 => 28.0,
            Self::Title2 => 22.0,
            Self::Headline => 17.0,
            Self::Body => 16.0,
            Self::Subhead => 14.0,
            Self::Caption => 12.0,
        }
    }

    pub const fn line_height(self) -> f32 {
        match self {
            Self::Display => 44.0,
            Self::Title1 => 34.0,
            Self::Title2 => 28.0,
            Self::Headline => 24.0,
            Self::Body => 24.0,
            Self::Subhead => 20.0,
            Self::Caption => 16.0,
        }
    }

    /// The doc asks for 650 on Display and Title 1; the apps embed 600, the nearest static
    /// weight (see `assets/fonts/README.md`).
    pub const fn weight(self) -> Weight {
        match self {
            Self::Display | Self::Title1 | Self::Title2 | Self::Headline => Weight::Semibold,
            Self::Body | Self::Subhead => Weight::Regular,
            Self::Caption => Weight::Medium,
        }
    }

    pub fn font(self) -> FontId {
        FontId::new(self.size(), self.weight().family())
    }

    /// The same size in another weight, e.g. a Medium subhead.
    pub fn font_weighted(self, weight: Weight) -> FontId {
        FontId::new(self.size(), weight.family())
    }

    /// `text` set in this role: size, weight and line height. Add a colour with `.color()`.
    pub fn text(self, text: impl Into<String>) -> RichText {
        RichText::new(text)
            .font(self.font())
            .line_height(Some(self.line_height()))
    }
}

/// JetBrains Mono at `size`: addresses, keys and hashes only.
pub fn mono(size: f32) -> FontId {
    FontId::monospace(size)
}
