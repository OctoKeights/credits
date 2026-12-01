//! Cards and stat tiles.

use egui::{CornerRadius, Pos2, Response, Sense, Shape, Stroke, Ui, Vec2};

use super::{Theme, line, link_button};
use crate::{Icon, IconStyle, TextRole, Tone, Weight, space};

/// A card: `surface`, radius 14, padding 16, with an optional header of a title and one text
/// action ("See all").
#[must_use]
#[derive(Clone, Copy, Debug, Default)]
pub struct Card<'a> {
    title: Option<&'a str>,
    action: Option<&'a str>,
}

/// What a [`Card`] returns.
pub struct CardResponse<R> {
    pub inner: R,
    pub response: Response,
    /// The header action was pressed.
    pub action_clicked: bool,
}

impl<'a> Card<'a> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn title(mut self, title: &'a str) -> Self {
        self.title = Some(title);
        self
    }

    /// The header's one text action.
    pub fn action(mut self, label: &'a str) -> Self {
        self.action = Some(label);
        self
    }

    pub fn show<R>(
        self,
        ui: &mut Ui,
        theme: &Theme,
        add: impl FnOnce(&mut Ui) -> R,
    ) -> CardResponse<R> {
        let pal = &theme.pal;
        let mut action_clicked = false;
        let out = pal.card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            if self.title.is_some() || self.action.is_some() {
                ui.horizontal(|ui| {
                    // Row as tall as the action's hit area, so title and action centre together.
                    if self.action.is_some() {
                        ui.set_min_height(theme.density.min_target());
                    }
                    if let Some(t) = self.title {
                        ui.label(TextRole::Headline.text(t).color(pal.text));
                    }
                    if let Some(a) = self.action {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            action_clicked = link_button(ui, theme, a, pal.primary).clicked();
                        });
                    }
                });
                ui.add_space(space::XXS);
            }
            add(ui)
        });
        CardResponse {
            inner: out.inner,
            response: out.response,
            action_clicked,
        }
    }
}

/// Which way a [`StatTile`]'s change went. The words say it too; colour is never alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Trend {
    Up,
    Down,
    Flat,
}

/// A change under a stat: "Up 4.2% this week".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub trend: Trend,
    pub text: String,
}

impl Change {
    pub fn new(trend: Trend, text: impl Into<String>) -> Self {
        Self {
            trend,
            text: text.into(),
        }
    }
}

/// A stat tile: label, value, optional change and sparkline, and a tinted icon tile on the
/// right. For the desktop overview row and the network site.
#[must_use]
#[derive(Clone, Debug)]
pub struct StatTile<'a> {
    label: &'a str,
    value: &'a str,
    unit: Option<&'a str>,
    change: Option<Change>,
    sparkline: Option<&'a [f32]>,
    icon: Option<(Icon, Tone)>,
}

impl<'a> StatTile<'a> {
    pub fn new(label: &'a str, value: &'a str) -> Self {
        Self {
            label,
            value,
            unit: None,
            change: None,
            sparkline: None,
            icon: None,
        }
    }

    /// A unit after the value, smaller: "XCR".
    pub fn unit(mut self, unit: &'a str) -> Self {
        self.unit = Some(unit);
        self
    }

    pub fn change(mut self, change: Change) -> Self {
        self.change = Some(change);
        self
    }

    /// Recent values, oldest first, drawn as a line under the value.
    pub fn sparkline(mut self, values: &'a [f32]) -> Self {
        self.sparkline = Some(values);
        self
    }

    pub fn icon(mut self, icon: Icon, tone: Tone) -> Self {
        self.icon = Some((icon, tone));
        self
    }

    pub fn show(self, ui: &mut Ui, theme: &Theme) -> Response {
        let pal = &theme.pal;
        let out = pal.card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_top(|ui| {
                let tile = 40.0;
                let text_w = ui.available_width()
                    - if self.icon.is_some() {
                        tile + space::SM
                    } else {
                        0.0
                    };
                ui.vertical(|ui| {
                    ui.set_width(text_w);
                    ui.spacing_mut().item_spacing.y = space::XXS;
                    ui.label(
                        TextRole::Subhead
                            .text(self.label)
                            .font(TextRole::Subhead.font_weighted(Weight::Medium))
                            .color(pal.text_muted),
                    );
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = space::XXS + 2.0;
                        let role = if theme.phone() {
                            TextRole::Title2
                        } else {
                            TextRole::Title1
                        };
                        let value = line(ui, self.value, role.font(), pal.text, text_w);
                        let unit = self.unit.map(|u| {
                            line(
                                ui,
                                u,
                                TextRole::Subhead.font_weighted(Weight::Medium),
                                pal.text_muted,
                                f32::INFINITY,
                            )
                        });
                        let h = value.size().y;
                        let w = value.size().x + unit.as_ref().map_or(0.0, |u| u.size().x + 6.0);
                        let (r, _) = ui.allocate_exact_size(Vec2::new(w, h), Sense::hover());
                        let base = r.top() + super::baseline(&value);
                        ui.painter().galley(r.min, value.clone(), pal.text);
                        if let Some(u) = unit {
                            let pos = Pos2::new(
                                r.left() + value.size().x + 6.0,
                                base - super::baseline(&u),
                            );
                            ui.painter().galley(pos, u, pal.text_muted);
                        }
                    });
                    if let Some(c) = &self.change {
                        let (color, icon) = match c.trend {
                            Trend::Up => (pal.success, Icon::ArrowUp),
                            Trend::Down => (pal.danger, Icon::ArrowDown),
                            Trend::Flat => (pal.text_muted, Icon::Remove),
                        };
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = space::XXS;
                            ui.label(icon.text(14.0, IconStyle::Regular).color(color));
                            ui.label(TextRole::Caption.text(&c.text).color(color));
                        });
                    }
                });
                if let Some((icon, tone)) = self.icon {
                    let (fg, soft) = pal.tone(tone);
                    let (r, _) = ui.allocate_exact_size(Vec2::splat(tile), Sense::hover());
                    ui.painter().rect_filled(r, CornerRadius::same(10), soft);
                    icon.paint(ui.painter(), r.center(), 22.0, fg, IconStyle::Regular);
                }
            });
            if let Some(values) = self.sparkline {
                ui.add_space(space::XS);
                sparkline(ui, theme, values, 36.0);
            }
        });
        let label = format!("{}: {}", self.label, self.value);
        out.response
            .widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Label, true, &label));
        out.response
    }
}

/// A small line chart filling the available width.
fn sparkline(ui: &mut Ui, theme: &Theme, values: &[f32], height: f32) {
    let pal = &theme.pal;
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), height), Sense::hover());
    if values.len() < 2 {
        return;
    }
    let (lo, hi) = values
        .iter()
        .fold((f32::MAX, f32::MIN), |(a, b), v| (a.min(*v), b.max(*v)));
    let span = (hi - lo).max(f32::EPSILON);
    let inner = rect.shrink2(Vec2::new(0.0, 2.0));
    let points: Vec<Pos2> = values
        .iter()
        .enumerate()
        .map(|(i, v)| {
            Pos2::new(
                inner.left() + inner.width() * i as f32 / (values.len() - 1) as f32,
                inner.bottom() - inner.height() * (v - lo) / span,
            )
        })
        .collect();
    // A soft area under the line: one quad per segment, so it stays convex.
    let area = pal
        .primary
        .gamma_multiply(if pal.is_dark { 0.22 } else { 0.12 });
    for w in points.windows(2) {
        let quad = vec![
            w[0],
            w[1],
            Pos2::new(w[1].x, rect.bottom()),
            Pos2::new(w[0].x, rect.bottom()),
        ];
        ui.painter()
            .add(Shape::convex_polygon(quad, area, Stroke::NONE));
    }
    ui.painter()
        .add(Shape::line(points, Stroke::new(2.0_f32, pal.primary)));
}
