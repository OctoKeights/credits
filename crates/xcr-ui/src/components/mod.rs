//! Components from `docs/DESIGN.md` §6, built once here so screens don't hand-draw them.
//!
//! Every component takes a [`Theme`]: the [`Palette`], the [`Density`] (phone or desktop
//! metrics) and whether to reduce motion.

use std::sync::Arc;

use egui::text::{LayoutJob, TextWrapping};
use egui::{
    Color32, CornerRadius, FontId, Galley, Painter, Rect, Response, Stroke, StrokeKind, Ui,
};

use crate::{Density, Palette};

mod balance;
mod button;
mod card;
mod controls;
mod feedback;
mod list;
mod review;
mod status;

pub use balance::{BalanceCard, BalanceCardResponse, QuickAction};
pub use button::{Button, ButtonKind};
pub use card::{Card, CardResponse, Change, StatTile, Trend};
pub use controls::{
    AmountInput, AmountInputResponse, SegmentedControl, TextField, icon_button, link_button,
};
#[cfg(test)]
pub(crate) use feedback::toast_colours;
pub use feedback::{EmptyState, Step, Stepper, Toast, skeleton_block, skeleton_row, skeleton_text};
pub use list::{ActivityKind, ActivityRow, Avatar, ListRow, day_header, section_header};
pub use review::{Review, review_content, sheet_handle};
pub use status::{Banner, BannerResponse, StatusChip};

/// What every component needs to draw itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Theme {
    pub pal: Palette,
    pub density: Density,
    /// The system asks for less motion: skeletons stop pulsing, nothing animates.
    pub reduce_motion: bool,
}

impl Theme {
    pub const fn new(pal: Palette, density: Density) -> Self {
        Self {
            pal,
            density,
            reduce_motion: false,
        }
    }

    /// The theme egui is showing in `ctx`, at `density`.
    pub fn of(ctx: &egui::Context, density: Density) -> Self {
        Self::new(Palette::of(ctx), density)
    }

    pub const fn with_reduce_motion(mut self, reduce: bool) -> Self {
        self.reduce_motion = reduce;
        self
    }

    pub(crate) fn phone(&self) -> bool {
        self.density == Density::Phone
    }

    /// egui's own widgets (text edits, scroll bars, tooltips, menus, selection) in the Credits
    /// tokens. Apps start their style from this and add their density on top.
    pub fn visuals(&self) -> egui::Visuals {
        let pal = &self.pal;
        let mut v = if pal.is_dark {
            egui::Visuals::dark()
        } else {
            egui::Visuals::light()
        };
        v.panel_fill = pal.bg;
        v.window_fill = pal.surface_raised;
        v.window_stroke = Stroke::new(1.0_f32, pal.border);
        v.window_shadow = pal.sheet_shadow();
        v.popup_shadow = pal.sheet_shadow();
        v.window_corner_radius = CornerRadius::same(crate::radius::SHEET);
        v.menu_corner_radius = CornerRadius::same(crate::radius::CARD);
        v.extreme_bg_color = pal.surface_sunken;
        v.faint_bg_color = pal.surface_sunken;
        v.code_bg_color = pal.surface_sunken;
        v.hyperlink_color = pal.primary;
        v.warn_fg_color = pal.warning;
        v.error_fg_color = pal.danger;
        v.selection.bg_fill = pal.primary.gamma_multiply(0.3);
        v.selection.stroke = Stroke::new(1.0_f32, pal.text);
        v.text_cursor.stroke = Stroke::new(2.0_f32, pal.primary);
        let w = &mut v.widgets;
        let control = CornerRadius::same(crate::radius::CONTROL);
        for (state, fill, stroke) in [
            (&mut w.noninteractive, pal.surface, pal.border),
            (&mut w.inactive, pal.surface_sunken, pal.border_strong),
            (&mut w.hovered, pal.primary_soft, pal.primary),
            (&mut w.active, pal.primary_soft, pal.primary_hover),
            (&mut w.open, pal.primary_soft, pal.primary),
        ] {
            state.bg_fill = fill;
            state.weak_bg_fill = fill;
            state.bg_stroke = Stroke::new(1.0_f32, stroke);
            state.fg_stroke = Stroke::new(1.0_f32, pal.text);
            state.corner_radius = control;
        }
        v
    }
}

/// Lays `text` out on one line, cut with "…" if it's wider than `max_width`.
pub(crate) fn line(
    ui: &Ui,
    text: impl Into<String>,
    font: FontId,
    color: Color32,
    max_width: f32,
) -> Arc<Galley> {
    let mut job = LayoutJob::simple_singleline(text.into(), font, color);
    job.wrap = TextWrapping {
        max_width,
        max_rows: 1,
        break_anywhere: true,
        overflow_character: Some('…'),
    };
    ui.fonts(|f| f.layout_job(job))
}

/// Lays `text` out wrapped to `width`, centred or left-aligned.
pub(crate) fn wrapped(
    ui: &Ui,
    text: impl Into<String>,
    font: FontId,
    color: Color32,
    width: f32,
    centred: bool,
) -> Arc<Galley> {
    let mut job = LayoutJob::simple(text.into(), font, color, width);
    if centred {
        job.halign = egui::Align::Center;
    }
    ui.fonts(|f| f.layout_job(job))
}

/// The y of a galley's first baseline, relative to its top.
pub(crate) fn baseline(g: &Galley) -> f32 {
    g.rows
        .first()
        .and_then(|r| r.glyphs.first())
        .map_or(g.size().y * 0.8, |gl| gl.pos.y)
}

/// The keyboard focus ring: 2 px of `primary` just outside the control.
pub(crate) fn focus_ring(painter: &Painter, pal: &Palette, rect: Rect, radius: u8) {
    painter.rect_stroke(
        rect.expand(2.0),
        CornerRadius::same(radius.saturating_add(2)),
        Stroke::new(2.0_f32, pal.primary),
        StrokeKind::Outside,
    );
}

/// Pointer cursor and focus ring for a clickable response.
pub(crate) fn interact_feedback(ui: &Ui, resp: &Response, pal: &Palette, rect: Rect, radius: u8) {
    if resp.hovered() && resp.sense.senses_click() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    if resp.has_focus() {
        focus_ring(ui.painter(), pal, rect, radius);
    }
}
