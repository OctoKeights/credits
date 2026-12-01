//! List rows, activity rows, avatars and section headers.

use egui::{Color32, CornerRadius, Pos2, Rect, Response, Sense, Ui, Vec2, WidgetInfo, WidgetType};

use super::{StatusChip, Theme, interact_feedback, line};
use crate::{Icon, IconStyle, Palette, TextRole, Tone, Weight, lerp, radius, space, token_color};

/// What sits at the start of a row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Avatar {
    /// An icon on a soft tile of its tone.
    Icon(Icon, Tone),
    /// A person: their initial in a soft-tinted circle.
    Person(String),
    /// A token: its colour from [`token_color`] with its first letter.
    Token(String),
    /// Nothing.
    None,
}

impl Avatar {
    /// Paints the avatar into a circle of `size` centred at `c`.
    pub fn paint(&self, ui: &Ui, pal: &Palette, c: Pos2, size: f32) {
        let painter = ui.painter();
        let r = size / 2.0;
        let letter = |s: &str| {
            s.trim_start_matches('@')
                .chars()
                .next()
                .map(|c| c.to_uppercase().collect::<String>())
                .unwrap_or_default()
        };
        let font = egui::FontId::new(size * 0.42, Weight::Semibold.family());
        match self {
            Avatar::Icon(icon, tone) => {
                let (fg, soft) = match tone {
                    Tone::Neutral => (pal.text, pal.surface_sunken),
                    t => pal.tone(*t),
                };
                painter.circle_filled(c, r, soft);
                icon.paint(painter, c, size * 0.5, fg, IconStyle::Regular);
            }
            Avatar::Person(name) => {
                painter.circle_filled(c, r, pal.primary_soft);
                let g = line(ui, letter(name), font, pal.primary, size);
                painter.galley(c - g.size() / 2.0, g, pal.primary);
            }
            Avatar::Token(ticker) => {
                painter.circle_filled(c, r, token_color(ticker));
                let g = line(ui, letter(ticker), font, Color32::WHITE, size);
                painter.galley(c - g.size() / 2.0, g, Color32::WHITE);
            }
            Avatar::None => {}
        }
    }
}

/// A row: avatar, title and subtitle, trailing value and status chip. The whole row is the
/// target; the chevron shows only when it opens a new screen.
#[must_use]
#[derive(Clone, Debug)]
pub struct ListRow<'a> {
    avatar: Avatar,
    title: &'a str,
    subtitle: Option<&'a str>,
    value: Option<&'a str>,
    value_color: Option<Color32>,
    detail: Option<&'a str>,
    chip: Option<StatusChip>,
    chevron: bool,
    clickable: bool,
}

impl<'a> ListRow<'a> {
    pub fn new(title: &'a str) -> Self {
        Self {
            avatar: Avatar::None,
            title,
            subtitle: None,
            value: None,
            value_color: None,
            detail: None,
            chip: None,
            chevron: false,
            clickable: true,
        }
    }

    pub fn avatar(mut self, avatar: Avatar) -> Self {
        self.avatar = avatar;
        self
    }

    pub fn subtitle(mut self, s: &'a str) -> Self {
        self.subtitle = Some(s);
        self
    }

    /// The trailing value, e.g. "1,034.52 XCR".
    pub fn value(mut self, v: &'a str) -> Self {
        self.value = Some(v);
        self
    }

    pub fn value_color(mut self, c: Color32) -> Self {
        self.value_color = Some(c);
        self
    }

    /// A second trailing line under the value, e.g. "$1,056.20".
    pub fn detail(mut self, d: &'a str) -> Self {
        self.detail = Some(d);
        self
    }

    /// A status chip under the value (instead of the detail).
    pub fn chip(mut self, chip: StatusChip) -> Self {
        self.chip = Some(chip);
        self
    }

    /// Shows a chevron: the row opens a new screen.
    pub fn chevron(mut self) -> Self {
        self.chevron = true;
        self
    }

    /// A row that only shows information, with no hover or press.
    pub fn static_row(mut self) -> Self {
        self.clickable = false;
        self
    }

    pub fn show(self, ui: &mut Ui, theme: &Theme) -> Response {
        let pal = &theme.pal;
        let d = theme.density;
        let width = ui.available_width();
        let height = if self.subtitle.is_some() || self.chip.is_some() || self.detail.is_some() {
            d.row_height()
        } else {
            d.row_height().min(52.0).max(d.min_target())
        };
        let sense = if self.clickable {
            Sense::click()
        } else {
            Sense::hover()
        };
        let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), sense);
        if !ui.is_rect_visible(rect) {
            return resp;
        }
        let pad = space::XXS;
        if self.clickable && (resp.hovered() || resp.is_pointer_button_down_on()) {
            ui.painter().rect_filled(
                rect,
                CornerRadius::same(radius::CONTROL),
                lerp(pal.surface, pal.surface_sunken, 0.9),
            );
        }

        let mut left = rect.left() + pad;
        if self.avatar != Avatar::None {
            let size = d.avatar();
            self.avatar
                .paint(ui, pal, Pos2::new(left + size / 2.0, rect.center().y), size);
            left += size + space::SM;
        }
        let mut right = rect.right() - pad;
        if self.chevron {
            Icon::Forward.paint(
                ui.painter(),
                Pos2::new(right - 8.0, rect.center().y),
                16.0,
                pal.text_faint,
                IconStyle::Regular,
            );
            right -= 16.0 + space::XS;
        }

        // Trailing column: value over chip or detail, right-aligned.
        let value_font = TextRole::Body.font_weighted(Weight::Semibold);
        let value_g = self.value.map(|v| {
            line(
                ui,
                v,
                value_font.clone(),
                self.value_color.unwrap_or(pal.text),
                width * 0.45,
            )
        });
        let chip = self.chip.as_ref().map(|c| (c, c.layout(ui, theme)));
        let detail_g = self.detail.map(|t| {
            line(
                ui,
                t,
                TextRole::Subhead.font(),
                pal.text_muted,
                width * 0.45,
            )
        });
        let second_h = chip
            .as_ref()
            .map(|(_, (s, _))| s.y)
            .or(detail_g.as_ref().map(|g| g.size().y));
        let trailing_w = [
            value_g.as_ref().map(|g| g.size().x),
            chip.as_ref().map(|(_, (s, _))| s.x),
            detail_g.as_ref().map(|g| g.size().x),
        ]
        .into_iter()
        .flatten()
        .fold(0.0, f32::max);
        let block_h =
            value_g.as_ref().map_or(0.0, |g| g.size().y) + second_h.map_or(0.0, |h| h + 2.0);
        let mut y = rect.center().y - block_h / 2.0;
        if let Some(g) = value_g {
            let h = g.size().y;
            let c = self.value_color.unwrap_or(pal.text);
            ui.painter().galley(Pos2::new(right - g.size().x, y), g, c);
            y += h + 2.0;
        }
        if let Some((chip, (size, g))) = chip {
            let r = Rect::from_min_size(Pos2::new(right - size.x, y), size);
            chip.paint(ui.painter(), theme, r, g);
        } else if let Some(g) = detail_g {
            ui.painter()
                .galley(Pos2::new(right - g.size().x, y), g, pal.text_muted);
        }
        if trailing_w > 0.0 {
            right -= trailing_w + space::SM;
        }

        // Title and subtitle.
        let text_w = (right - left).max(20.0);
        let title_font = TextRole::Body.font_weighted(Weight::Medium);
        let title = line(ui, self.title, title_font, pal.text, text_w);
        let sub = self
            .subtitle
            .map(|s| line(ui, s, TextRole::Subhead.font(), pal.text_muted, text_w));
        let block_h = title.size().y + sub.as_ref().map_or(0.0, |g| g.size().y + 2.0);
        let mut y = rect.center().y - block_h / 2.0;
        let th = title.size().y;
        ui.painter().galley(Pos2::new(left, y), title, pal.text);
        y += th + 2.0;
        if let Some(g) = sub {
            ui.painter().galley(Pos2::new(left, y), g, pal.text_muted);
        }

        if self.clickable {
            interact_feedback(ui, &resp, pal, rect, radius::CONTROL);
        }
        let label = match self.value {
            Some(v) => format!("{}, {v}", self.title),
            None => self.title.to_owned(),
        };
        let kind = if self.clickable {
            WidgetType::Button
        } else {
            WidgetType::Label
        };
        resp.widget_info(|| WidgetInfo::labeled(kind, true, &label));
        resp
    }
}

/// What an activity row is about; sets its icon and tone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ActivityKind {
    Received,
    Sent,
    Swapped,
    Held,
    Failed,
    Other(Icon),
}

impl ActivityKind {
    fn avatar(self) -> Avatar {
        match self {
            Self::Received => Avatar::Icon(Icon::Receive, Tone::Success),
            Self::Sent => Avatar::Icon(Icon::Send, Tone::Neutral),
            Self::Swapped => Avatar::Icon(Icon::Swap, Tone::Info),
            Self::Held => Avatar::Icon(Icon::Held, Tone::Info),
            Self::Failed => Avatar::Icon(Icon::Failed, Tone::Danger),
            Self::Other(icon) => Avatar::Icon(icon, Tone::Neutral),
        }
    }
}

/// One line of activity: direction icon and words ("Received from @sam", "Swap XCR → USDC"),
/// the time, the signed amount, and a status chip while it isn't final.
#[must_use]
#[derive(Clone, Debug)]
pub struct ActivityRow<'a> {
    kind: ActivityKind,
    words: &'a str,
    time: &'a str,
    amount: &'a str,
    status: Option<StatusChip>,
}

impl<'a> ActivityRow<'a> {
    /// `amount` is signed and formatted by the caller: "+25.00 XCR", "−12.50 XCR".
    pub fn new(kind: ActivityKind, words: &'a str, time: &'a str, amount: &'a str) -> Self {
        Self {
            kind,
            words,
            time,
            amount,
            status: None,
        }
    }

    /// A chip for an activity that isn't final yet (pending, held, expiring).
    pub fn status(mut self, chip: StatusChip) -> Self {
        self.status = Some(chip);
        self
    }

    pub fn show(self, ui: &mut Ui, theme: &Theme) -> Response {
        let pal = &theme.pal;
        let incoming = self.amount.starts_with('+');
        let mut row = ListRow::new(self.words)
            .avatar(self.kind.avatar())
            .subtitle(self.time)
            .value(self.amount)
            .value_color(if incoming { pal.success } else { pal.text });
        if let Some(chip) = self.status {
            row = row.chip(chip);
        }
        row.show(ui, theme)
    }
}

/// The day heading over a group of activity rows ("Today", "Mon 30 Nov").
pub fn day_header(ui: &mut Ui, theme: &Theme, text: &str) -> Response {
    let pal = &theme.pal;
    ui.add_space(space::XS);
    ui.label(
        TextRole::Subhead
            .text(text)
            .font(TextRole::Subhead.font_weighted(Weight::Semibold))
            .color(pal.text_muted),
    )
}

/// A section title between groups of cards.
pub fn section_header(ui: &mut Ui, theme: &Theme, text: &str) -> Response {
    ui.label(TextRole::Headline.text(text).color(theme.pal.text))
}
