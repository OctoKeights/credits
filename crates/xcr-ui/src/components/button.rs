//! Buttons: primary, secondary, tertiary and destructive.

use egui::{
    Color32, CornerRadius, Pos2, Rect, Response, Sense, Stroke, StrokeKind, Ui, Vec2, WidgetInfo,
    WidgetType,
};

use super::{Theme, interact_feedback, line};
use crate::{Icon, IconStyle, TextRole, Weight, lerp, radius};

/// How much a button asks for attention. One primary per screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ButtonKind {
    /// Filled with `primary`: the one main action.
    Primary,
    /// Tinted with `primary-soft`: other actions.
    Secondary,
    /// Text only: low-emphasis actions, card header links.
    Tertiary,
    /// Danger outline: an action that loses something. Never next to the primary button.
    Destructive,
    /// Filled with `danger`: only inside the destructive action's own confirmation.
    DestructiveConfirm,
}

/// A button. It can't simply be disabled: [`Button::blocked`] takes the reason, and the
/// button shows that reason as its label ("Enter an amount", "Not enough XCR").
#[must_use]
#[derive(Clone, Debug)]
pub struct Button {
    label: String,
    kind: ButtonKind,
    icon: Option<Icon>,
    blocked: Option<String>,
    full_width: bool,
    compact: bool,
}

impl Button {
    pub fn new(kind: ButtonKind, label: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            kind,
            icon: None,
            blocked: None,
            full_width: false,
            compact: false,
        }
    }

    pub fn primary(label: impl Into<String>) -> Self {
        Self::new(ButtonKind::Primary, label)
    }

    pub fn secondary(label: impl Into<String>) -> Self {
        Self::new(ButtonKind::Secondary, label)
    }

    pub fn tertiary(label: impl Into<String>) -> Self {
        Self::new(ButtonKind::Tertiary, label)
    }

    pub fn destructive(label: impl Into<String>) -> Self {
        Self::new(ButtonKind::Destructive, label)
    }

    /// The filled danger button, for the confirmation of a destructive action only.
    pub fn destructive_confirm(label: impl Into<String>) -> Self {
        Self::new(ButtonKind::DestructiveConfirm, label)
    }

    /// An icon before the label.
    pub fn icon(mut self, icon: Icon) -> Self {
        self.icon = Some(icon);
        self
    }

    /// `Some(reason)` disables the button and shows `reason` instead of the label, so a
    /// button never just greys out without saying what's missing. `None` leaves it enabled.
    pub fn blocked(mut self, reason: Option<&str>) -> Self {
        self.blocked = reason.map(str::to_owned);
        self
    }

    /// Fills the available width (phone flows: the main action at the bottom).
    pub fn full_width(mut self) -> Self {
        self.full_width = true;
        self
    }

    /// The shorter control height, for toolbars and dense rows. The hit area still meets the
    /// density's minimum target.
    pub fn compact(mut self) -> Self {
        self.compact = true;
        self
    }

    pub fn show(self, ui: &mut Ui, theme: &Theme) -> Response {
        let pal = &theme.pal;
        let d = theme.density;
        let enabled = self.blocked.is_none();
        let label = self.blocked.as_deref().unwrap_or(&self.label).to_owned();

        let height = if self.compact {
            d.compact_height()
        } else {
            d.button_height()
        };
        let text_size = if theme.phone() { 16.0 } else { 14.0 };
        let icon_size = if theme.phone() { 20.0 } else { 18.0 };
        let pad_x = if self.compact { 14.0 } else { 20.0 };

        let (fg, fill, hover_fill, stroke) = colours(pal, self.kind, enabled);
        let font = TextRole::Body.font_weighted(Weight::Semibold);
        let font = egui::FontId::new(text_size, font.family);
        let max_text = if self.full_width {
            ui.available_width() - 2.0 * pad_x
        } else {
            f32::INFINITY
        };
        let galley = line(ui, label.clone(), font, fg, max_text);
        let icon_w = self.icon.map_or(0.0, |_| icon_size + 8.0);
        let content_w = galley.size().x + icon_w;
        let width = if self.full_width {
            ui.available_width()
        } else {
            (content_w + 2.0 * pad_x).max(height * 1.5)
        };
        let hit_h = height.max(d.min_target());
        let sense = if enabled {
            Sense::click()
        } else {
            Sense::hover()
        };
        let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, hit_h), sense);
        let visual = Rect::from_center_size(rect.center(), Vec2::new(width, height));

        if ui.is_rect_visible(rect) {
            let cr = CornerRadius::same(radius::CONTROL);
            let bg = if enabled && (resp.hovered() || resp.is_pointer_button_down_on()) {
                hover_fill
            } else {
                fill
            };
            let painter = ui.painter();
            painter.rect_filled(visual, cr, bg);
            if stroke.width > 0.0 {
                painter.rect_stroke(visual, cr, stroke, StrokeKind::Inside);
            }
            let mut x = visual.center().x - content_w / 2.0;
            if let Some(icon) = self.icon {
                icon.paint(
                    painter,
                    Pos2::new(x + icon_size / 2.0, visual.center().y),
                    icon_size,
                    fg,
                    IconStyle::Regular,
                );
                x += icon_w;
            }
            let pos = Pos2::new(x, visual.center().y - galley.size().y / 2.0);
            painter.galley(pos, galley, fg);
            interact_feedback(ui, &resp, pal, visual, radius::CONTROL);
        }
        resp.widget_info(|| WidgetInfo::labeled(WidgetType::Button, enabled, &label));
        resp
    }
}

/// (text, fill, fill under the pointer, outline) for a kind of button.
fn colours(
    pal: &crate::Palette,
    kind: ButtonKind,
    enabled: bool,
) -> (Color32, Color32, Color32, Stroke) {
    let none = Stroke::NONE;
    if !enabled {
        return match kind {
            ButtonKind::Tertiary => (
                pal.text_muted,
                Color32::TRANSPARENT,
                Color32::TRANSPARENT,
                none,
            ),
            _ => (pal.text_muted, pal.surface_sunken, pal.surface_sunken, none),
        };
    }
    match kind {
        ButtonKind::Primary => (pal.on_primary, pal.primary, pal.primary_hover, none),
        ButtonKind::Secondary => (
            pal.primary,
            pal.primary_soft,
            lerp(pal.primary_soft, pal.primary, 0.08),
            none,
        ),
        ButtonKind::Tertiary => (pal.primary, Color32::TRANSPARENT, pal.primary_soft, none),
        ButtonKind::Destructive => (
            pal.danger,
            Color32::TRANSPARENT,
            pal.danger_soft,
            Stroke::new(1.5_f32, pal.danger),
        ),
        ButtonKind::DestructiveConfirm => {
            let hover = if pal.is_dark {
                lerp(pal.danger, Color32::WHITE, 0.12)
            } else {
                lerp(pal.danger, Color32::BLACK, 0.12)
            };
            (pal.on_primary, pal.danger, hover, none)
        }
    }
}
