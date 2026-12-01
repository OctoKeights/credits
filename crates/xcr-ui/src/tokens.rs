//! Design tokens from `docs/DESIGN.md` §2 and §4: colours, spacing, corner radii, elevation,
//! motion and the phone / desktop [`Density`].
//!
//! Names and values match `web/shared/credits.css`, so the apps and the websites read as one
//! product. Token `primary-soft` in the doc and the stylesheet is [`Palette::primary_soft`] here.

use egui::{Color32, CornerRadius, Margin, Shadow, Stroke};

// ---------------------------------------------------------------------------------------------
// Brand
// ---------------------------------------------------------------------------------------------

/// `brand-teal` (`#1888b8`): the gradient's start, the top of the logo's outer shield.
pub const BRAND_TEAL: Color32 = Color32::from_rgb(0x18, 0x88, 0xb8);
/// `brand-blue` (`#094d8e`): the gradient's end, the bottom of the logo's outer shield.
pub const BRAND_BLUE: Color32 = Color32::from_rgb(0x09, 0x4d, 0x8e);
/// `accent-yellow` (`#ffffff`): the one call to action on a gradient, white since the palette
/// was rebuilt from the logo (the name is kept so callers don't change).
pub const ACCENT_YELLOW: Color32 = Color32::from_rgb(0xff, 0xff, 0xff);
/// `accent-yellow-text` (`#0b5eaa`): text on [`ACCENT_YELLOW`].
pub const ON_ACCENT_YELLOW: Color32 = Color32::from_rgb(0x0b, 0x5e, 0xaa);

/// Text and icons drawn on the brand gradient. The gradient is darkened under text by
/// [`crate::gradient`]'s `dim` so white keeps at least 3:1 for large text (see the tests).
pub const ON_GRADIENT: Color32 = Color32::WHITE;

// Earlier names, kept so existing screens build. New code uses the names above.
/// Old name of [`BRAND_TEAL`].
pub const BANNER_TEAL: Color32 = BRAND_TEAL;
/// Old name of [`BRAND_BLUE`].
pub const BANNER_BLUE: Color32 = BRAND_BLUE;
/// Old name of [`ACCENT_YELLOW`].
pub const YELLOW: Color32 = ACCENT_YELLOW;
/// Old name of [`ON_ACCENT_YELLOW`].
pub const DARK_TEXT: Color32 = ON_ACCENT_YELLOW;

const fn hex(rgb: u32) -> Color32 {
    Color32::from_rgb((rgb >> 16) as u8, (rgb >> 8) as u8, rgb as u8)
}

// ---------------------------------------------------------------------------------------------
// Palette
// ---------------------------------------------------------------------------------------------

/// The light and dark colour tokens (`docs/DESIGN.md` §2).
///
/// The first group of fields are the design tokens; build new screens from those. The fields
/// after "Earlier names" keep screens written before the 2026-12 redesign compiling: each is
/// one of the new tokens under its old name, and goes away once the screens have moved over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Palette {
    pub is_dark: bool,

    /// `primary`: filled buttons, links, the selected tab, focus rings.
    pub primary: Color32,
    /// `primary-hover`: [`Self::primary`] under the pointer or pressed.
    pub primary_hover: Color32,
    /// `primary-soft`: tinted chips, icon tiles and secondary buttons.
    pub primary_soft: Color32,
    /// `on-primary`: text and icons on a [`Self::primary`] fill (white in light, near-black
    /// in dark, where the brighter blue needs dark text to pass AA).
    pub on_primary: Color32,

    /// `bg`: the app canvas.
    pub bg: Color32,
    /// `surface`: cards and sheets.
    pub surface: Color32,
    /// `surface-raised`: menus and popovers (lighter than a card in dark mode).
    pub surface_raised: Color32,
    /// `surface-sunken`: inputs and wells.
    pub surface_sunken: Color32,
    /// `border`: hairlines, card outlines in dark mode, dividers.
    pub border: Color32,
    /// `border-strong`: control outlines (3:1 against surfaces).
    pub border_strong: Color32,
    /// `text`: primary text.
    pub text: Color32,
    /// `text-muted`: secondary lines.
    pub text_muted: Color32,
    /// `text-faint`: captions and footnotes only.
    pub text_faint: Color32,

    /// `success`: "Received", "Confirmed".
    pub success: Color32,
    pub success_soft: Color32,
    /// `warning`: "Pending", "Check this".
    pub warning: Color32,
    pub warning_soft: Color32,
    /// `danger`: "Failed", "Cancelled", destructive actions.
    pub danger: Color32,
    pub danger_soft: Color32,
    /// `info`: the same as [`Self::primary`].
    pub info: Color32,
    pub info_soft: Color32,

    /// Dimming behind sheets and dialogs.
    pub scrim: Color32,

    // ---- Earlier names (pre-redesign screens) ----
    /// Earlier name: the desktop's outer canvas. Now [`Self::bg`].
    pub backdrop: Color32,
    /// Earlier name: the desktop content outline. Now [`Self::border`].
    pub container_border: Color32,
    /// Earlier name of [`Self::surface`].
    pub card: Color32,
    /// Earlier name of [`Self::surface_sunken`].
    pub input: Color32,
    /// Earlier name of [`Self::text_muted`].
    pub muted: Color32,
    /// Earlier name for headline numbers. Now [`Self::primary`].
    pub hero: Color32,
    /// Earlier name of [`Self::primary`] as text.
    pub blue: Color32,
    /// Earlier name of [`Self::success`].
    pub green: Color32,
    /// Earlier name of [`Self::warning`].
    pub gold: Color32,
    /// Earlier name of [`Self::danger`].
    pub red: Color32,
    /// Earlier name for a filled button that carries white text: the light-mode `primary`
    /// in both themes, so old white-on-blue labels keep passing AA.
    pub btn: Color32,
    /// Earlier name for a green fill with white text.
    pub btn_green: Color32,
    /// Earlier name for a red fill with white text.
    pub btn_red: Color32,
    /// Earlier name for a progress bar fill. Now [`Self::success`].
    pub progress_green: Color32,
    /// Earlier name for a progress bar fill. Now [`Self::primary`].
    pub progress_blue: Color32,
    /// Earlier name of [`Self::primary_soft`].
    pub tint: Color32,
}

/// Light-mode fills that carry white text, used for the earlier `btn*` names in both themes.
const FILL_BLUE: Color32 = hex(0x0b5eaa);
const FILL_GREEN: Color32 = hex(0x0e7c4e);
const FILL_RED: Color32 = hex(0xc8261b);

impl Palette {
    /// The light theme.
    pub const fn light() -> Self {
        let primary = hex(0x0b5eaa);
        let primary_soft = hex(0xe8f0f9);
        let bg = hex(0xf4f6fa);
        let surface = hex(0xffffff);
        let surface_sunken = hex(0xeef2f8);
        let border = hex(0xe3e8f0);
        let text_muted = hex(0x5b6678);
        let success = hex(0x0e7c4e);
        let warning = hex(0xa95500);
        let danger = hex(0xc8261b);
        Self {
            is_dark: false,
            primary,
            primary_hover: hex(0x094d8e),
            primary_soft,
            on_primary: hex(0xffffff),
            bg,
            surface,
            surface_raised: hex(0xffffff),
            surface_sunken,
            border,
            border_strong: hex(0x808b9e),
            text: hex(0x0f172a),
            text_muted,
            text_faint: hex(0x636d7f),
            success,
            success_soft: hex(0xe6f4ee),
            warning,
            warning_soft: hex(0xfbf0e4),
            danger,
            danger_soft: hex(0xfbe9e8),
            info: primary,
            info_soft: primary_soft,
            scrim: Color32::from_rgba_premultiplied(0, 0, 0, 102),

            backdrop: bg,
            container_border: border,
            card: surface,
            input: surface_sunken,
            muted: text_muted,
            hero: primary,
            blue: primary,
            green: success,
            gold: warning,
            red: danger,
            btn: FILL_BLUE,
            btn_green: FILL_GREEN,
            btn_red: FILL_RED,
            progress_green: success,
            progress_blue: primary,
            tint: primary_soft,
        }
    }

    /// The dark theme. Surfaces get lighter as they rise; borders replace shadows.
    pub const fn dark() -> Self {
        let primary = hex(0x4aa8de);
        let primary_soft = hex(0x12304d);
        let bg = hex(0x0b1220);
        let surface = hex(0x121a2b);
        let surface_sunken = hex(0x0e1626);
        let border = hex(0x26324a);
        let text_muted = hex(0x9ba7bd);
        let success = hex(0x34d399);
        let warning = hex(0xfbbf24);
        let danger = hex(0xf87171);
        Self {
            is_dark: true,
            primary,
            primary_hover: hex(0x73bce6),
            primary_soft,
            on_primary: hex(0x06121f),
            bg,
            surface,
            surface_raised: hex(0x18223a),
            surface_sunken,
            border,
            border_strong: hex(0x616e89),
            text: hex(0xe7ecf5),
            text_muted,
            text_faint: hex(0x8794ab),
            success,
            success_soft: hex(0x0f2e25),
            warning,
            warning_soft: hex(0x33280c),
            danger,
            danger_soft: hex(0x3a1717),
            info: primary,
            info_soft: primary_soft,
            scrim: Color32::from_rgba_premultiplied(0, 0, 0, 140),

            backdrop: bg,
            container_border: border,
            card: surface,
            input: surface_sunken,
            muted: text_muted,
            hero: primary,
            blue: primary,
            green: success,
            gold: warning,
            red: danger,
            btn: FILL_BLUE,
            btn_green: FILL_GREEN,
            btn_red: FILL_RED,
            progress_green: success,
            progress_blue: primary,
            tint: primary_soft,
        }
    }

    pub const fn for_mode(dark: bool) -> Self {
        if dark { Self::dark() } else { Self::light() }
    }

    /// The palette for the theme egui is showing in `ctx`.
    pub fn of(ctx: &egui::Context) -> Self {
        Self::for_mode(ctx.theme() == egui::Theme::Dark)
    }

    /// Foreground and soft background for a [`Tone`].
    pub const fn tone(&self, tone: Tone) -> (Color32, Color32) {
        match tone {
            Tone::Neutral => (self.text_muted, self.surface_sunken),
            Tone::Info => (self.info, self.info_soft),
            Tone::Success => (self.success, self.success_soft),
            Tone::Warning => (self.warning, self.warning_soft),
            Tone::Danger => (self.danger, self.danger_soft),
        }
    }

    /// Elevation of a card: a soft shadow in light mode, none in dark (cards get a border).
    pub fn card_shadow(&self) -> Shadow {
        if self.is_dark {
            Shadow::NONE
        } else {
            // 0 1px 2px rgba(15,23,42,.06)
            Shadow {
                offset: [0, 1],
                blur: 2,
                spread: 0,
                color: Color32::from_rgba_unmultiplied(15, 23, 42, 15),
            }
        }
    }

    /// Elevation of sheets, dialogs and menus.
    pub fn sheet_shadow(&self) -> Shadow {
        if self.is_dark {
            // A border does the work; a deep, faint shadow keeps the sheet off the scrim.
            Shadow {
                offset: [0, 12],
                blur: 32,
                spread: 0,
                color: Color32::from_rgba_unmultiplied(0, 0, 0, 115),
            }
        } else {
            // 0 8px 24px rgba(15,23,42,.12)
            Shadow {
                offset: [0, 8],
                blur: 24,
                spread: 0,
                color: Color32::from_rgba_unmultiplied(15, 23, 42, 31),
            }
        }
    }

    /// The outline of a card: the `border` hairline. In dark mode it replaces the shadow; in
    /// light mode it is the faint ring the website's `--shadow-card` also draws.
    pub fn card_stroke(&self) -> Stroke {
        Stroke::new(1.0_f32, self.border)
    }

    /// The standard card: `surface`, radius 14, padding 16, light shadow or dark border.
    pub fn card(&self) -> egui::Frame {
        egui::Frame::NONE
            .fill(self.surface)
            .stroke(self.card_stroke())
            .corner_radius(CornerRadius::same(radius::CARD))
            .shadow(self.card_shadow())
            .inner_margin(Margin::same(space::CARD_PADDING as i8))
    }

    /// A sheet or dialog surface.
    pub fn sheet(&self) -> egui::Frame {
        egui::Frame::NONE
            .fill(self.surface)
            .stroke(if self.is_dark {
                Stroke::new(1.0_f32, self.border)
            } else {
                Stroke::NONE
            })
            .corner_radius(CornerRadius::same(radius::SHEET))
            .shadow(self.sheet_shadow())
            .inner_margin(Margin::same(space::LG as i8))
    }

    /// A recessed well: inputs, summaries, address groups.
    pub fn well(&self) -> egui::Frame {
        egui::Frame::NONE
            .fill(self.surface_sunken)
            .stroke(Stroke::new(1.0_f32, self.border))
            .corner_radius(CornerRadius::same(radius::CONTROL))
            .inner_margin(Margin::same(space::SM as i8))
    }

    /// Earlier helper: a card with the caller's margin and radius. Prefer [`Self::card`].
    pub fn card_frame(&self, margin: i8, radius: u8) -> egui::Frame {
        egui::Frame::NONE
            .fill(self.surface)
            .stroke(Stroke::new(1.0_f32, self.border))
            .corner_radius(CornerRadius::same(radius))
            .shadow(self.card_shadow())
            .inner_margin(Margin::same(margin))
    }

    /// Earlier helper: a well with the caller's margin and radius. Prefer [`Self::well`].
    pub fn well_frame(&self, margin: i8, radius: u8) -> egui::Frame {
        egui::Frame::NONE
            .fill(self.surface_sunken)
            .stroke(Stroke::new(1.0_f32, self.border))
            .corner_radius(CornerRadius::same(radius))
            .inner_margin(Margin::same(margin))
    }
}

/// The meaning of a status colour. Status always pairs colour with an icon and a word.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Tone {
    Neutral,
    Info,
    Success,
    Warning,
    Danger,
}

// ---------------------------------------------------------------------------------------------
// Space, shape, motion
// ---------------------------------------------------------------------------------------------

/// The 4-point spacing scale (§4): 4, 8, 12, 16, 20, 24, 32, 40, 56.
pub mod space {
    pub const XXS: f32 = 4.0;
    pub const XS: f32 = 8.0;
    pub const SM: f32 = 12.0;
    pub const MD: f32 = 16.0;
    pub const LG: f32 = 20.0;
    pub const XL: f32 = 24.0;
    pub const XXL: f32 = 32.0;
    pub const XXXL: f32 = 40.0;
    pub const HUGE: f32 = 56.0;
    /// Every step, smallest first.
    pub const SCALE: [f32; 9] = [XXS, XS, SM, MD, LG, XL, XXL, XXXL, HUGE];

    /// Phone screen margin.
    pub const SCREEN_MARGIN: f32 = MD;
    /// Phone screen margin on larger phones (≥ 400 pt wide).
    pub const SCREEN_MARGIN_WIDE: f32 = LG;
    /// Inside a card.
    pub const CARD_PADDING: f32 = MD;
    /// Between cards.
    pub const CARD_GAP: f32 = SM;
    /// Between sections.
    pub const SECTION_GAP: f32 = XL;
    /// Desktop content gutter (24–32).
    pub const DESKTOP_GUTTER: f32 = XL;
    pub const DESKTOP_GUTTER_WIDE: f32 = XXL;
    /// Between touch targets on phones.
    pub const TARGET_GAP: f32 = XS;
}

/// Corner radii (§4), as egui's `u8` corner radius.
pub mod radius {
    /// Controls: buttons, inputs.
    pub const CONTROL: u8 = 8;
    /// Status chips and small tags.
    pub const CHIP: u8 = 8;
    /// Cards and stat tiles.
    pub const CARD: u8 = 14;
    /// Sheets, dialogs and the balance card.
    pub const SHEET: u8 = 20;
    pub const BALANCE_CARD: u8 = 20;
    /// A full pill: egui clamps the radius to half the shape's height.
    pub const PILL: u8 = u8::MAX;
}

/// Motion (§4): 150–250 ms. Use [`motion::duration`] so "reduce motion" turns
/// animation off.
pub mod motion {
    /// Hover and press feedback, chips.
    pub const FAST: f32 = 0.15;
    /// Most transitions.
    pub const BASE: f32 = 0.2;
    /// Sheets sliding in.
    pub const SLOW: f32 = 0.25;

    /// `seconds`, or zero when the system asks to reduce motion.
    pub fn duration(seconds: f32, reduce_motion: bool) -> f32 {
        if reduce_motion { 0.0 } else { seconds }
    }
}

// ---------------------------------------------------------------------------------------------
// Density
// ---------------------------------------------------------------------------------------------

/// Phone or desktop metrics. Components take a `Density` because §4 and §6 give different
/// heights for a thumb and a pointer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Density {
    /// Touch: 48 pt targets, Title 2 screen titles, 24 px icons.
    #[default]
    Phone,
    /// Pointer: 32 px minimum targets, 40 px buttons, Title 1 screen titles, 20 px icons.
    Desktop,
}

impl Density {
    /// Smallest hit target: 48 on phones, 32 on desktop.
    pub const fn min_target(self) -> f32 {
        match self {
            Self::Phone => 48.0,
            Self::Desktop => 32.0,
        }
    }

    /// Button height: 48 on phones, 40 on desktop (36 for [`Self::compact_height`]).
    pub const fn button_height(self) -> f32 {
        match self {
            Self::Phone => 48.0,
            Self::Desktop => 40.0,
        }
    }

    /// Small controls: segmented controls, toolbar buttons.
    pub const fn compact_height(self) -> f32 {
        match self {
            Self::Phone => 40.0,
            Self::Desktop => 32.0,
        }
    }

    /// Text inputs.
    pub const fn input_height(self) -> f32 {
        self.button_height()
    }

    /// A list or activity row with a title and a subtitle.
    pub const fn row_height(self) -> f32 {
        match self {
            Self::Phone => 64.0,
            Self::Desktop => 52.0,
        }
    }

    /// The avatar or icon tile at the start of a row.
    pub const fn avatar(self) -> f32 {
        match self {
            Self::Phone => 40.0,
            Self::Desktop => 32.0,
        }
    }

    /// Icon size in controls and rows.
    pub const fn icon(self) -> f32 {
        match self {
            Self::Phone => 24.0,
            Self::Desktop => 20.0,
        }
    }

    /// The round quick-action buttons on the balance card.
    pub const fn quick_action(self) -> f32 {
        match self {
            Self::Phone => 52.0,
            Self::Desktop => 44.0,
        }
    }

    /// Screen margin (phones) or content gutter (desktop).
    pub const fn gutter(self) -> f32 {
        match self {
            Self::Phone => space::SCREEN_MARGIN,
            Self::Desktop => space::DESKTOP_GUTTER,
        }
    }

    /// The type role for a screen title.
    pub const fn screen_title(self) -> crate::TextRole {
        match self {
            Self::Phone => crate::TextRole::Title2,
            Self::Desktop => crate::TextRole::Title1,
        }
    }
}
