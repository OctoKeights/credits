//! The desktop's Limitless light / dark palette, resized for touch.
//!
//! Colours match `xcr-desktop/src/theme_qr.rs` so both apps read as one product. Sizes don't:
//! text is larger and every control is at least 44 pt tall, Apple's and Google's minimum touch
//! target.

use egui::{Color32, CornerRadius, FontFamily, FontId, Shadow, Stroke, TextStyle, Vec2};

pub const BANNER_TEAL: Color32 = Color32::from_rgb(27, 182, 195);
pub const BANNER_BLUE: Color32 = Color32::from_rgb(13, 106, 195);
pub const YELLOW: Color32 = Color32::from_rgb(255, 214, 72);

/// Minimum height of anything tappable, in points.
pub const TOUCH: f32 = 44.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Palette {
    pub is_dark: bool,
    pub bg: Color32,
    pub card: Color32,
    pub input: Color32,
    pub border: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub hero: Color32,
    pub blue: Color32,
    pub green: Color32,
    pub gold: Color32,
    pub red: Color32,
    pub btn: Color32,
    pub btn_green: Color32,
    pub btn_red: Color32,
}

impl Palette {
    pub const fn light() -> Self {
        Self {
            is_dark: false,
            bg: Color32::from_rgb(241, 244, 249),
            card: Color32::from_rgb(255, 255, 255),
            input: Color32::from_rgb(244, 247, 251),
            border: Color32::from_rgb(214, 222, 234),
            text: Color32::from_rgb(31, 41, 55),
            muted: Color32::from_rgb(107, 114, 128),
            hero: Color32::from_rgb(13, 106, 195),
            blue: Color32::from_rgb(12, 131, 255),
            green: Color32::from_rgb(5, 150, 105),
            gold: Color32::from_rgb(194, 106, 18),
            red: Color32::from_rgb(220, 38, 38),
            btn: Color32::from_rgb(12, 131, 255),
            btn_green: Color32::from_rgb(5, 150, 105),
            btn_red: Color32::from_rgb(239, 68, 68),
        }
    }

    pub const fn dark() -> Self {
        Self {
            is_dark: true,
            bg: Color32::from_rgb(14, 20, 30),
            card: Color32::from_rgb(32, 42, 61),
            input: Color32::from_rgb(19, 26, 39),
            border: Color32::from_rgb(51, 66, 92),
            text: Color32::from_rgb(241, 245, 249),
            muted: Color32::from_rgb(148, 163, 184),
            hero: Color32::from_rgb(56, 189, 248),
            blue: Color32::from_rgb(96, 165, 250),
            green: Color32::from_rgb(52, 211, 153),
            gold: Color32::from_rgb(251, 191, 36),
            red: Color32::from_rgb(248, 113, 113),
            btn: Color32::from_rgb(12, 131, 255),
            btn_green: Color32::from_rgb(5, 150, 105),
            btn_red: Color32::from_rgb(225, 45, 57),
        }
    }

    pub const fn for_mode(dark: bool) -> Self {
        if dark { Self::dark() } else { Self::light() }
    }

    pub fn card_frame(&self) -> egui::Frame {
        egui::Frame::NONE
            .fill(self.card)
            .stroke(Stroke::new(1.0_f32, self.border))
            .corner_radius(CornerRadius::same(14))
            .shadow(Shadow {
                offset: [0, 1],
                blur: 4,
                spread: 0,
                color: Color32::from_rgba_unmultiplied(
                    8,
                    12,
                    22,
                    if self.is_dark { 48 } else { 14 },
                ),
            })
            .inner_margin(egui::Margin::same(16))
    }

    pub fn well_frame(&self) -> egui::Frame {
        egui::Frame::NONE
            .fill(self.input)
            .stroke(Stroke::new(1.0_f32, self.border))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(egui::Margin::same(12))
    }
}

pub fn apply(ctx: &egui::Context, dark: bool) {
    let pal = Palette::for_mode(dark);
    let mut style = (*ctx.style()).clone();

    style.spacing.item_spacing = Vec2::new(10.0, 12.0);
    style.spacing.button_padding = Vec2::new(16.0, 12.0);
    style.spacing.interact_size = Vec2::new(TOUCH, TOUCH);
    style.spacing.icon_width = 22.0;
    style.spacing.icon_width_inner = 12.0;
    style.spacing.scroll.floating = true;
    // Touch screens drag-scroll; a scrollbar is just in the way.
    style.spacing.scroll.bar_width = 4.0;

    for (s, size, fam) in [
        (TextStyle::Heading, 22.0, FontFamily::Proportional),
        (TextStyle::Body, 16.0, FontFamily::Proportional),
        (TextStyle::Button, 16.0, FontFamily::Proportional),
        (TextStyle::Monospace, 13.5, FontFamily::Monospace),
        (TextStyle::Small, 13.0, FontFamily::Proportional),
    ] {
        style.text_styles.insert(s, FontId::new(size, fam));
    }

    let mut v = if dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };
    v.panel_fill = pal.bg;
    v.window_fill = pal.card;
    v.extreme_bg_color = pal.input;
    v.faint_bg_color = pal.input;
    v.window_corner_radius = CornerRadius::same(18);

    let (idle, idle_border, hover) = if dark {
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
    let r = CornerRadius::same(10);
    v.widgets.noninteractive.bg_fill = pal.card;
    v.widgets.noninteractive.weak_bg_fill = pal.card;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, pal.border);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, pal.text);
    v.widgets.noninteractive.corner_radius = r;
    v.widgets.inactive.bg_fill = idle;
    v.widgets.inactive.weak_bg_fill = idle;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, idle_border);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, pal.text);
    v.widgets.inactive.corner_radius = r;
    v.widgets.hovered.bg_fill = hover;
    v.widgets.hovered.weak_bg_fill = hover;
    v.widgets.hovered.bg_stroke = Stroke::new(1.2_f32, pal.btn);
    v.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, pal.text);
    v.widgets.hovered.corner_radius = r;
    // `.strong()` text takes the active colour, so keep it readable on cards; pressed
    // buttons get a tint instead of a solid blue fill.
    v.widgets.active.bg_fill = hover;
    v.widgets.active.weak_bg_fill = hover;
    v.widgets.active.bg_stroke = Stroke::new(1.2_f32, BANNER_BLUE);
    v.widgets.active.fg_stroke = Stroke::new(1.2_f32, pal.text);
    v.widgets.active.corner_radius = r;
    v.widgets.open = v.widgets.hovered;
    v.selection.bg_fill = pal.btn;
    v.selection.stroke = Stroke::new(1.0_f32, Color32::WHITE);
    v.text_cursor.stroke = Stroke::new(2.0_f32, pal.btn);

    style.visuals = v;
    ctx.set_style(style);
}
