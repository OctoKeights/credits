//! Empty states, loading skeletons, the stepper for multi-step flows, and the toast.

use egui::{
    Color32, CornerRadius, Pos2, Rect, Response, Sense, Stroke, Ui, Vec2, WidgetInfo, WidgetType,
};

use super::{Button, Theme, line, link_button, wrapped};
use crate::{
    ACCENT_YELLOW, BRAND_TEAL, Icon, IconStyle, Palette, TextRole, Tone, Weight, lerp, radius,
    space,
};

// ---------------------------------------------------------------------------------------------
// Empty state
// ---------------------------------------------------------------------------------------------

/// A small illustration, one sentence on what goes here, and one action.
#[must_use]
#[derive(Clone, Copy, Debug)]
pub struct EmptyState<'a> {
    icon: Icon,
    title: &'a str,
    message: &'a str,
    action: Option<&'a str>,
}

impl<'a> EmptyState<'a> {
    pub fn new(icon: Icon, title: &'a str, message: &'a str) -> Self {
        Self {
            icon,
            title,
            message,
            action: None,
        }
    }

    pub fn action(mut self, label: &'a str) -> Self {
        self.action = Some(label);
        self
    }

    /// `true` when the action was pressed.
    pub fn show(self, ui: &mut Ui, theme: &Theme) -> bool {
        let pal = &theme.pal;
        let mut clicked = false;
        ui.vertical_centered(|ui| {
            ui.spacing_mut().item_spacing.y = space::XS;
            ui.add_space(space::MD);
            let (r, _) = ui.allocate_exact_size(Vec2::splat(104.0), Sense::hover());
            illustration(ui, pal, r, self.icon);
            ui.add_space(space::XS);
            let w = ui.available_width().min(320.0);
            let title = wrapped(ui, self.title, TextRole::Headline.font(), pal.text, w, true);
            ui.label(title);
            let msg = wrapped(
                ui,
                self.message,
                TextRole::Body.font(),
                pal.text_muted,
                w,
                true,
            );
            ui.label(msg);
            if let Some(a) = self.action {
                ui.add_space(space::XS);
                clicked = Button::secondary(a).show(ui, theme).clicked();
            }
            ui.add_space(space::MD);
        });
        clicked
    }
}

/// Simple geometric shapes in brand colours around the icon (§5): a soft disc, a teal dot,
/// a yellow tile.
fn illustration(ui: &Ui, pal: &Palette, r: Rect, icon: Icon) {
    let p = ui.painter();
    let c = r.center();
    p.circle_filled(c, 44.0, pal.primary_soft);
    p.circle_stroke(c, 50.0, Stroke::new(1.0_f32, pal.primary_soft));
    p.circle_filled(c + Vec2::new(34.0, -34.0), 9.0, BRAND_TEAL);
    let tile = Rect::from_center_size(c + Vec2::new(-36.0, 30.0), Vec2::splat(14.0));
    p.rect_filled(tile, CornerRadius::same(4), ACCENT_YELLOW);
    icon.paint(p, c, 44.0, pal.primary, IconStyle::Regular);
}

// ---------------------------------------------------------------------------------------------
// Skeletons
// ---------------------------------------------------------------------------------------------

/// The skeleton colour: a slow pulse, or still when motion is reduced.
fn skeleton_colour(ui: &Ui, theme: &Theme) -> Color32 {
    let pal = &theme.pal;
    let (a, b) = (
        pal.surface_sunken,
        lerp(pal.surface_sunken, pal.border, 0.9),
    );
    if theme.reduce_motion {
        return lerp(a, b, 0.5);
    }
    let t = ui.input(|i| i.time) as f32;
    ui.ctx().request_repaint();
    lerp(a, b, (t * std::f32::consts::TAU / 1.4).sin() * 0.5 + 0.5)
}

/// A skeleton block of `size`.
pub fn skeleton_block(ui: &mut Ui, theme: &Theme, size: Vec2, corner: u8) -> Response {
    let (rect, resp) = ui.allocate_exact_size(size, Sense::hover());
    let c = skeleton_colour(ui, theme);
    ui.painter()
        .rect_filled(rect, CornerRadius::same(corner), c);
    resp.widget_info(|| WidgetInfo::labeled(WidgetType::Label, true, "Loading"));
    resp
}

/// A skeleton line the height of `role`'s text, `width` wide.
pub fn skeleton_text(ui: &mut Ui, theme: &Theme, role: TextRole, width: f32) -> Response {
    let h = role.size() * 0.75;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, role.line_height()), Sense::hover());
    let bar = Rect::from_center_size(rect.center(), Vec2::new(width, h));
    let c = skeleton_colour(ui, theme);
    ui.painter().rect_filled(bar, CornerRadius::same(4), c);
    resp
}

/// A skeleton in the shape of a list row: avatar, two lines, a value.
pub fn skeleton_row(ui: &mut Ui, theme: &Theme) -> Response {
    let d = theme.density;
    let (rect, resp) = ui.allocate_exact_size(
        Vec2::new(ui.available_width(), d.row_height()),
        Sense::hover(),
    );
    let c = skeleton_colour(ui, theme);
    let p = ui.painter();
    let a = d.avatar();
    let left = rect.left() + space::XS;
    p.circle_filled(Pos2::new(left + a / 2.0, rect.center().y), a / 2.0, c);
    let x = left + a + space::SM;
    let w = rect.width() * 0.4;
    let bar = |y: f32, w: f32, h: f32| Rect::from_min_size(Pos2::new(x, y), Vec2::new(w, h));
    p.rect_filled(
        bar(rect.center().y - 14.0, w, 12.0),
        CornerRadius::same(4),
        c,
    );
    p.rect_filled(
        bar(rect.center().y + 4.0, w * 0.6, 10.0),
        CornerRadius::same(4),
        c,
    );
    let v = Rect::from_min_size(
        Pos2::new(rect.right() - space::XS - 72.0, rect.center().y - 7.0),
        Vec2::new(72.0, 14.0),
    );
    p.rect_filled(v, CornerRadius::same(4), c);
    resp.widget_info(|| WidgetInfo::labeled(WidgetType::Label, true, "Loading"));
    resp
}

// ---------------------------------------------------------------------------------------------
// Stepper
// ---------------------------------------------------------------------------------------------

/// One step of a multi-step flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step<'a> {
    pub title: &'a str,
    /// What happens in this step, in plain words.
    pub detail: &'a str,
    /// Who acts: "You", "The seller", "The network".
    pub actor: &'a str,
}

/// A numbered stepper for multi-step flows (cash trades, recovery setup, cross-chain swaps):
/// done steps get a check, the current step is highlighted with what happens and who acts,
/// and later steps say what comes next.
#[must_use]
pub struct Stepper<'a> {
    steps: &'a [Step<'a>],
    current: usize,
}

impl<'a> Stepper<'a> {
    /// `current` is the index of the step in progress; `steps.len()` means all done.
    pub fn new(steps: &'a [Step<'a>], current: usize) -> Self {
        Self { steps, current }
    }

    pub fn show(self, ui: &mut Ui, theme: &Theme) -> Response {
        let pal = &theme.pal;
        let dot = 28.0;
        let gap = space::SM;
        let mut centres = Vec::new();
        let out = ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = space::MD;
            for (i, step) in self.steps.iter().enumerate() {
                let state = i.cmp(&self.current);
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = gap;
                    let (r, _) = ui.allocate_exact_size(Vec2::splat(dot), Sense::hover());
                    centres.push(r.center());
                    paint_dot(ui, pal, r, i, state);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
                        let w = ui.available_width();
                        let (font, color) = match state {
                            std::cmp::Ordering::Equal => (TextRole::Headline.font(), pal.text),
                            std::cmp::Ordering::Less => (TextRole::Body.font(), pal.text_muted),
                            std::cmp::Ordering::Greater => (TextRole::Body.font(), pal.text),
                        };
                        // Line the title up with the dot's centre.
                        let title = wrapped(ui, step.title, font, color, w, false);
                        ui.add_space(((dot - title.rows[0].rect.height()) / 2.0).max(0.0) - 2.0);
                        ui.label(title);
                        if state != std::cmp::Ordering::Less {
                            let detail = wrapped(
                                ui,
                                step.detail,
                                TextRole::Subhead.font(),
                                pal.text_muted,
                                w,
                                false,
                            );
                            ui.label(detail);
                        }
                        if state == std::cmp::Ordering::Equal {
                            ui.add_space(2.0);
                            super::StatusChip::new(
                                if step.actor == "You" {
                                    Tone::Info
                                } else {
                                    Tone::Neutral
                                },
                                Icon::You,
                                step.actor,
                            )
                            .show(ui, theme);
                        }
                    });
                });
            }
        });
        // Connectors between the dots, under them.
        for (i, w) in centres.windows(2).enumerate() {
            let color = if i < self.current {
                pal.success
            } else {
                pal.border
            };
            ui.painter().line_segment(
                [
                    w[0] + Vec2::new(0.0, dot / 2.0 + 3.0),
                    w[1] - Vec2::new(0.0, dot / 2.0 + 3.0),
                ],
                Stroke::new(2.0_f32, color),
            );
        }
        let label = format!(
            "Step {} of {}",
            (self.current + 1).min(self.steps.len()),
            self.steps.len()
        );
        out.response
            .widget_info(|| WidgetInfo::labeled(WidgetType::Label, true, &label));
        out.response
    }
}

fn paint_dot(ui: &Ui, pal: &Palette, r: Rect, i: usize, state: std::cmp::Ordering) {
    let p = ui.painter();
    let c = r.center();
    let rad = r.width() / 2.0;
    let font = TextRole::Subhead.font_weighted(Weight::Semibold);
    match state {
        std::cmp::Ordering::Less => {
            p.circle_filled(c, rad, pal.success);
            Icon::Check.paint(p, c, 16.0, pal.on_primary, IconStyle::Fill);
        }
        std::cmp::Ordering::Equal => {
            p.circle_filled(c, rad, pal.primary);
            let g = line(ui, (i + 1).to_string(), font, pal.on_primary, r.width());
            p.galley(c - g.size() / 2.0, g, pal.on_primary);
        }
        std::cmp::Ordering::Greater => {
            p.circle_stroke(c, rad - 1.0, Stroke::new(1.5_f32, pal.border_strong));
            let g = line(ui, (i + 1).to_string(), font, pal.text_muted, r.width());
            p.galley(c - g.size() / 2.0, g, pal.text_muted);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Toast
// ---------------------------------------------------------------------------------------------

/// (fill, text, action) of a toast: an inverse surface, `text` as the fill. The action uses the
/// other theme's blue that passes AA on that fill.
pub(crate) fn toast_colours(pal: &Palette) -> (Color32, Color32, Color32) {
    let action = if pal.is_dark {
        Palette::light().primary_hover
    } else {
        Palette::dark().primary
    };
    (pal.text, pal.surface, action)
}

/// The result of an action, shown for 4 s above the tab bar, with Undo where an undo exists.
/// Draws inline: the screen positions it (an `egui::Area` at the bottom) and times it out.
#[must_use]
#[derive(Clone, Copy, Debug)]
pub struct Toast<'a> {
    text: &'a str,
    action: Option<&'a str>,
}

impl<'a> Toast<'a> {
    /// How long a toast stays, in seconds.
    pub const DURATION: f32 = 4.0;

    pub fn new(text: &'a str) -> Self {
        Self { text, action: None }
    }

    /// "Undo", where an undo exists.
    pub fn action(mut self, label: &'a str) -> Self {
        self.action = Some(label);
        self
    }

    /// `true` when the action was pressed.
    pub fn show(self, ui: &mut Ui, theme: &Theme) -> bool {
        let pal = &theme.pal;
        let (fill, fg, action) = toast_colours(pal);
        let mut clicked = false;
        egui::Frame::NONE
            .fill(fill)
            .corner_radius(CornerRadius::same(radius::CONTROL))
            .shadow(pal.sheet_shadow())
            .inner_margin(egui::Margin::symmetric(space::MD as i8, space::XXS as i8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.set_min_height(theme.density.min_target());
                    ui.label(TextRole::Body.text(self.text).color(fg));
                    if let Some(a) = self.action {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            clicked = link_button(ui, theme, a, action).clicked();
                        });
                    }
                });
            });
        clicked
    }
}
