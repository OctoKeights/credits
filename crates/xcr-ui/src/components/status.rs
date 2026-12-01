//! Status chips and inline banners. Status is always colour, an icon and a word.

use std::sync::Arc;

use egui::{
    CornerRadius, Galley, Margin, Painter, Pos2, Rect, Response, Sense, Ui, Vec2, WidgetInfo,
    WidgetType,
};

use super::{Theme, line, wrapped};
use crate::{Icon, IconStyle, TextRole, Tone, Weight, radius, space};

/// A soft-tinted chip: icon + word. "Pending", "Confirmed", "Held", "Expires in 2 h".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusChip {
    pub tone: Tone,
    pub icon: Icon,
    pub text: String,
}

const CHIP_HEIGHT: f32 = 24.0;
const CHIP_ICON: f32 = 14.0;
const CHIP_PAD: f32 = 8.0;

impl StatusChip {
    pub fn new(tone: Tone, icon: Icon, text: impl Into<String>) -> Self {
        Self {
            tone,
            icon,
            text: text.into(),
        }
    }

    pub fn pending() -> Self {
        Self::new(Tone::Warning, Icon::Pending, "Pending")
    }

    pub fn confirmed() -> Self {
        Self::new(Tone::Success, Icon::Confirmed, "Confirmed")
    }

    pub fn received() -> Self {
        Self::new(Tone::Success, Icon::Confirmed, "Received")
    }

    pub fn held() -> Self {
        Self::new(Tone::Info, Icon::Held, "Held")
    }

    pub fn cancelled() -> Self {
        Self::new(Tone::Neutral, Icon::Cancelled, "Cancelled")
    }

    pub fn failed() -> Self {
        Self::new(Tone::Danger, Icon::Failed, "Failed")
    }

    /// A deadline, e.g. `StatusChip::expires("Expires in 2 h")`.
    pub fn expires(text: impl Into<String>) -> Self {
        Self::new(Tone::Warning, Icon::Timer, text)
    }

    pub(crate) fn layout(&self, ui: &Ui, theme: &Theme) -> (Vec2, Arc<Galley>) {
        let (fg, _) = theme.pal.tone(self.tone);
        let g = line(
            ui,
            self.text.clone(),
            TextRole::Caption.font(),
            fg,
            f32::INFINITY,
        );
        let w = CHIP_PAD + CHIP_ICON + space::XXS + g.size().x + CHIP_PAD;
        (Vec2::new(w, CHIP_HEIGHT), g)
    }

    pub(crate) fn paint(&self, painter: &Painter, theme: &Theme, rect: Rect, g: Arc<Galley>) {
        let (fg, soft) = theme.pal.tone(self.tone);
        painter.rect_filled(rect, CornerRadius::same(radius::CHIP), soft);
        let icon_c = Pos2::new(rect.left() + CHIP_PAD + CHIP_ICON / 2.0, rect.center().y);
        self.icon
            .paint(painter, icon_c, CHIP_ICON, fg, IconStyle::Fill);
        let pos = Pos2::new(
            rect.left() + CHIP_PAD + CHIP_ICON + space::XXS,
            rect.center().y - g.size().y / 2.0,
        );
        painter.galley(pos, g, fg);
    }

    pub fn show(&self, ui: &mut Ui, theme: &Theme) -> Response {
        let (size, g) = self.layout(ui, theme);
        let (rect, resp) = ui.allocate_exact_size(size, Sense::hover());
        if ui.is_rect_visible(rect) {
            self.paint(ui.painter(), theme, rect, g);
        }
        let text = self.text.clone();
        resp.widget_info(|| WidgetInfo::labeled(WidgetType::Label, true, &text));
        resp
    }
}

/// An inline banner, inside the card it's about: one icon, a title, an optional message and
/// at most one action. Make warnings specific; a generic "be careful" isn't a banner.
#[must_use]
#[derive(Clone, Debug)]
pub struct Banner<'a> {
    tone: Tone,
    icon: Option<Icon>,
    title: &'a str,
    message: Option<&'a str>,
    action: Option<&'a str>,
}

/// What happened to a [`Banner`].
pub struct BannerResponse {
    pub response: Response,
    /// The banner's action was pressed.
    pub action_clicked: bool,
}

impl<'a> Banner<'a> {
    pub fn new(tone: Tone, title: &'a str) -> Self {
        Self {
            tone,
            icon: None,
            title,
            message: None,
            action: None,
        }
    }

    pub fn info(title: &'a str) -> Self {
        Self::new(Tone::Info, title)
    }

    pub fn warning(title: &'a str) -> Self {
        Self::new(Tone::Warning, title)
    }

    pub fn danger(title: &'a str) -> Self {
        Self::new(Tone::Danger, title)
    }

    pub fn message(mut self, message: &'a str) -> Self {
        self.message = Some(message);
        self
    }

    /// The banner's one action.
    pub fn action(mut self, label: &'a str) -> Self {
        self.action = Some(label);
        self
    }

    /// Overrides the tone's icon.
    pub fn icon(mut self, icon: Icon) -> Self {
        self.icon = Some(icon);
        self
    }

    pub fn show(self, ui: &mut Ui, theme: &Theme) -> BannerResponse {
        let pal = &theme.pal;
        let (fg, soft) = pal.tone(self.tone);
        let icon = self.icon.unwrap_or(match self.tone {
            Tone::Neutral | Tone::Info => Icon::Info,
            Tone::Success => Icon::Confirmed,
            Tone::Warning => Icon::Warning,
            Tone::Danger => Icon::Alert,
        });
        let icon_size = 20.0;
        let mut action_clicked = false;
        let inner = egui::Frame::NONE
            .fill(soft)
            .corner_radius(CornerRadius::same(radius::CONTROL))
            .inner_margin(Margin::same(space::SM as i8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing = Vec2::new(space::SM, space::XXS);
                    let (r, _) = ui.allocate_exact_size(Vec2::splat(icon_size), Sense::hover());
                    icon.paint(ui.painter(), r.center(), icon_size, fg, IconStyle::Fill);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = space::XXS;
                        let w = ui.available_width();
                        let title = wrapped(
                            ui,
                            self.title,
                            TextRole::Subhead.font_weighted(Weight::Semibold),
                            pal.text,
                            w,
                            false,
                        );
                        ui.label(title);
                        if let Some(m) = self.message {
                            let g = wrapped(ui, m, TextRole::Subhead.font(), pal.text, w, false);
                            ui.label(g);
                        }
                        if let Some(a) = self.action {
                            let r = super::link_button(ui, theme, a, fg);
                            action_clicked = r.clicked();
                        }
                    });
                });
            });
        let title = self.title.to_owned();
        inner
            .response
            .widget_info(|| WidgetInfo::labeled(WidgetType::Label, true, &title));
        BannerResponse {
            response: inner.response,
            action_clicked,
        }
    }
}
