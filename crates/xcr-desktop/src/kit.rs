//! Desktop building blocks on top of the shared design kit (`xcr-ui`).
//!
//! Screens are built from `xcr_ui` components (cards, buttons, rows, chips, banners). This module
//! adds what only the desktop needs (`docs/DESIGN.md` §9): page headers, responsive card
//! columns, sortable tables with sticky headers, switches, read-only values with a copy button,
//! text and form widths, and the earnings chart. Nothing here is drawn in colours of its own:
//! everything comes from the [`Theme`].

use std::hash::Hash;

use eframe::egui::{
    self, Align, Color32, CornerRadius, FontId, Layout, Pos2, Rect, Response, RichText, Sense,
    Shape, Stroke, StrokeKind, Ui, Vec2, WidgetInfo, WidgetType,
};
use xcr_ui::{
    Button, Card, Density, Icon, IconStyle, Palette, TextRole, Theme, Tone, Weight, radius, space,
};

/// Forms are held to this width (§9).
pub const FORM_WIDTH: f32 = 560.0;
/// Running text is held to about 72 characters (§9).
pub const TEXT_WIDTH: f32 = 620.0;
/// The window width under which the card grids drop to one column (§9).
pub const ONE_COLUMN_BELOW: f32 = 1100.0;

/// The desktop theme for `pal`.
pub fn theme(pal: &Palette) -> Theme {
    Theme::new(*pal, Density::Desktop)
}

/// Whether the window is wide enough for two card columns.
pub fn wide(ui: &Ui) -> bool {
    ui.ctx().screen_rect().width() >= ONE_COLUMN_BELOW
}

// ---------------------------------------------------------------------------------------------
// Text
// ---------------------------------------------------------------------------------------------

/// The screen title, its one-line description, and the screen's actions on the right.
pub fn page_header(
    ui: &mut Ui,
    th: &Theme,
    title: &str,
    blurb: &str,
    actions: impl FnOnce(&mut Ui),
) {
    let pal = &th.pal;
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = space::XXS;
            ui.label(TextRole::Title1.text(title).color(pal.text));
            if !blurb.is_empty() {
                ui.set_max_width(TEXT_WIDTH);
                ui.add(
                    egui::Label::new(TextRole::Subhead.text(blurb).color(pal.text_muted)).wrap(),
                );
            }
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.spacing_mut().item_spacing.x = space::XS;
            actions(ui);
        });
    });
    ui.add_space(space::MD);
}

/// A paragraph in `text-muted`, wrapped at [`TEXT_WIDTH`].
pub fn para(ui: &mut Ui, th: &Theme, text: &str) -> Response {
    let w = ui.available_width().min(TEXT_WIDTH);
    ui.scope(|ui| {
        ui.set_max_width(w);
        ui.add(egui::Label::new(TextRole::Subhead.text(text).color(th.pal.text_muted)).wrap())
    })
    .inner
}

/// A footnote in `text-faint`.
pub fn note(ui: &mut Ui, th: &Theme, text: &str) -> Response {
    let w = ui.available_width().min(TEXT_WIDTH);
    ui.scope(|ui| {
        ui.set_max_width(w);
        ui.add(egui::Label::new(TextRole::Caption.text(text).color(th.pal.text_faint)).wrap())
    })
    .inner
}

/// A small heading inside a card.
pub fn subheading(ui: &mut Ui, th: &Theme, text: &str) -> Response {
    ui.label(
        TextRole::Subhead
            .text(text)
            .font(TextRole::Subhead.font_weighted(Weight::Semibold))
            .color(th.pal.text),
    )
}

/// A line in a status colour with its icon: never colour alone (§2).
pub fn status_line(ui: &mut Ui, th: &Theme, tone: Tone, icon: Icon, text: &str) -> Response {
    let (fg, _) = th.pal.tone(tone);
    let fg = if tone == Tone::Neutral {
        th.pal.text_muted
    } else {
        fg
    };
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = space::XS - 2.0;
        icon.show(ui, 16.0, fg, IconStyle::Regular);
        ui.add(egui::Label::new(TextRole::Subhead.text(text).color(fg)).wrap());
    })
    .response
}

/// An amount in `text`, set in the Headline role with tabular digits.
pub fn figure(text: impl Into<String>, color: Color32) -> RichText {
    TextRole::Headline.text(text).color(color)
}

/// Strips the emoji and pictographs that backend messages may still start with, so the
/// activity feed and toasts read as plain words next to proper icons.
pub fn clean(text: &str) -> String {
    let keep = |c: char| {
        c.is_alphanumeric()
            || c.is_whitespace()
            || c.is_ascii_punctuation()
            || matches!(
                c,
                '·' | '…'
                    | '—'
                    | '–'
                    | '•'
                    | '≈'
                    | '→'
                    | '←'
                    | '€'
                    | '£'
                    | '“'
                    | '”'
                    | '’'
                    | '×'
                    | '±'
                    | '%'
            )
    };
    let mut out: String = text
        .chars()
        .filter(|c| keep(*c) && *c != '\u{fe0f}')
        .collect();
    let trimmed = out.trim_start_matches([' ', ':', '-']).trim_end();
    if trimmed.len() != out.len() {
        out = trimmed.to_owned();
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Layout
// ---------------------------------------------------------------------------------------------

/// A titled card.
pub fn card<R>(ui: &mut Ui, th: &Theme, title: &str, add: impl FnOnce(&mut Ui) -> R) -> R {
    let out = Card::new().title(title).show(ui, th, add).inner;
    ui.add_space(space::CARD_GAP);
    out
}

/// A titled card with one header action ("See all"). Returns whether it was pressed.
pub fn card_with_action<R>(
    ui: &mut Ui,
    th: &Theme,
    title: &str,
    action: &str,
    add: impl FnOnce(&mut Ui) -> R,
) -> (R, bool) {
    let out = Card::new().title(title).action(action).show(ui, th, add);
    ui.add_space(space::CARD_GAP);
    (out.inner, out.action_clicked)
}

/// A card without a header.
pub fn plain_card<R>(ui: &mut Ui, th: &Theme, add: impl FnOnce(&mut Ui) -> R) -> R {
    let out = Card::new().show(ui, th, add).inner;
    ui.add_space(space::CARD_GAP);
    out
}

/// `n` equal columns with the card gap between them.
pub fn columns<R>(ui: &mut Ui, n: usize, add: impl FnOnce(&mut [Ui]) -> R) -> R {
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.x = space::CARD_GAP;
        ui.columns(n, add)
    })
    .inner
}

/// Two columns on a wide window, one column (left above right) under [`ONE_COLUMN_BELOW`].
/// `s` is handed to each side in turn, so both can change the same state.
pub fn split<S: ?Sized>(
    ui: &mut Ui,
    s: &mut S,
    left: impl FnOnce(&mut Ui, &mut S),
    right: impl FnOnce(&mut Ui, &mut S),
) {
    split_ratio(ui, 0.5, s, left, right);
}

/// Like [`split`], with the left column `ratio` of the width.
pub fn split_ratio<S: ?Sized>(
    ui: &mut Ui,
    ratio: f32,
    s: &mut S,
    left: impl FnOnce(&mut Ui, &mut S),
    right: impl FnOnce(&mut Ui, &mut S),
) {
    if !wide(ui) {
        left(ui, s);
        right(ui, s);
        return;
    }
    let gap = space::CARD_GAP;
    let w = ui.available_width();
    let lw = ((w - gap) * ratio).floor();
    let rw = w - gap - lw;
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = gap;
        ui.allocate_ui_with_layout(Vec2::new(lw, 0.0), Layout::top_down(Align::Min), |ui| {
            ui.set_width(lw);
            left(ui, s);
        });
        ui.allocate_ui_with_layout(Vec2::new(rw, 0.0), Layout::top_down(Align::Min), |ui| {
            ui.set_width(rw);
            right(ui, s);
        });
    });
}

/// Holds a form to [`FORM_WIDTH`].
pub fn form<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
    let w = ui.available_width().min(FORM_WIDTH);
    ui.allocate_ui_with_layout(Vec2::new(w, 0.0), Layout::top_down(Align::Min), |ui| {
        ui.set_width(w);
        add(ui)
    })
    .inner
}

/// A row of buttons, left to right, wrapping when narrow.
pub fn button_row<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = Vec2::new(space::XS, space::XS);
        add(ui)
    })
    .inner
}

/// A hairline between groups inside a card.
pub fn divider(ui: &mut Ui, th: &Theme) {
    ui.add_space(space::XS);
    let (r, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
    ui.painter().line_segment(
        [r.left_center(), r.right_center()],
        Stroke::new(1.0_f32, th.pal.border),
    );
    ui.add_space(space::XS);
}

// ---------------------------------------------------------------------------------------------
// Controls
// ---------------------------------------------------------------------------------------------

/// The screen's main action. `blocked` names what's missing; the button never just greys out.
pub fn primary(ui: &mut Ui, th: &Theme, label: &str, blocked: Option<&str>) -> Response {
    Button::primary(label).blocked(blocked).show(ui, th)
}

/// A secondary action with an icon.
pub fn secondary(ui: &mut Ui, th: &Theme, icon: Icon, label: &str) -> Response {
    Button::secondary(label).icon(icon).compact().show(ui, th)
}

/// A secondary action that names what's missing when it can't run.
pub fn secondary_blocked(
    ui: &mut Ui,
    th: &Theme,
    icon: Icon,
    label: &str,
    blocked: Option<&str>,
) -> Response {
    Button::secondary(label)
        .icon(icon)
        .compact()
        .blocked(blocked)
        .show(ui, th)
}

/// A text-only action.
pub fn tertiary(ui: &mut Ui, th: &Theme, label: &str) -> Response {
    Button::tertiary(label).compact().show(ui, th)
}

/// An icon-only button with its own tooltip and accessible name (the kit's `icon_button` uses
/// the icon's generic label; the top bar and sidebar need to say more, like the shortcut).
pub fn icon_action(ui: &mut Ui, th: &Theme, icon: Icon, tooltip: &str) -> Response {
    let pal = &th.pal;
    let side = 40.0;
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(side), Sense::click());
    let p = ui.painter();
    let cr = CornerRadius::same(radius::CONTROL);
    if resp.hovered() || resp.is_pointer_button_down_on() {
        p.rect_filled(rect, cr, pal.surface_sunken);
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    icon.paint(p, rect.center(), 20.0, pal.text_muted, IconStyle::Regular);
    if resp.has_focus() {
        p.rect_stroke(
            rect.shrink(1.0),
            cr,
            Stroke::new(2.0_f32, pal.primary),
            StrokeKind::Inside,
        );
    }
    let label = tooltip.to_owned();
    resp.widget_info(|| WidgetInfo::labeled(WidgetType::Button, true, &label));
    resp.on_hover_text(tooltip)
}

/// "Copy": copies `value` and says so in the tooltip.
pub fn copy_button(ui: &mut Ui, th: &Theme, value: &str) -> Response {
    let r = Button::tertiary("Copy")
        .icon(Icon::Copy)
        .compact()
        .show(ui, th);
    if r.clicked() {
        ui.ctx().copy_text(value.to_owned());
    }
    r.on_hover_text("Copy to the clipboard")
}

/// A read-only value with its label above and a Copy button. Addresses and keys are mono.
pub fn copy_field(ui: &mut Ui, th: &Theme, label: &str, value: &str, mono: bool) {
    let pal = &th.pal;
    ui.label(TextRole::Caption.text(label).color(pal.text_muted));
    pal.well().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            let text = if mono {
                RichText::new(value)
                    .font(xcr_ui::mono(13.0))
                    .color(pal.text)
            } else {
                TextRole::Subhead.text(value).color(pal.text)
            };
            let w = ui.available_width() - 80.0;
            ui.scope(|ui| {
                ui.set_max_width(w.max(80.0));
                ui.add(egui::Label::new(text).wrap());
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                copy_button(ui, th, value);
            });
        });
    });
}

/// A label with a value on the right: summaries and details.
pub fn kv(ui: &mut Ui, th: &Theme, key: &str, value: &str) {
    kv_colored(ui, th, key, value, th.pal.text);
}

/// [`kv`] with the value in `color`.
pub fn kv_colored(ui: &mut Ui, th: &Theme, key: &str, value: &str, color: Color32) {
    ui.horizontal(|ui| {
        ui.label(TextRole::Subhead.text(key).color(th.pal.text_muted));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.add(
                egui::Label::new(
                    TextRole::Subhead
                        .text(value)
                        .font(TextRole::Subhead.font_weighted(Weight::Medium))
                        .color(color),
                )
                .truncate(),
            );
        });
    });
}

/// An on/off switch: the pill, its knob, and the accessible state.
pub fn switch(ui: &mut Ui, th: &Theme, on: &mut bool, label: &str) -> Response {
    let pal = &th.pal;
    let size = Vec2::new(40.0, 22.0);
    let (rect, mut resp) =
        ui.allocate_exact_size(Vec2::new(size.x, th.density.min_target()), Sense::click());
    if resp.clicked() {
        *on = !*on;
        resp.mark_changed();
    }
    let track = Rect::from_center_size(rect.center(), size);
    let t = ui.ctx().animate_bool_with_time(
        resp.id,
        *on,
        xcr_ui::motion::duration(xcr_ui::motion::FAST, th.reduce_motion),
    );
    let fill = xcr_ui::lerp(pal.border_strong, pal.primary, t);
    let p = ui.painter();
    p.rect_filled(track, CornerRadius::same(radius::PILL), fill);
    let knob_x = egui::lerp(track.left() + 11.0..=track.right() - 11.0, t);
    p.circle_filled(Pos2::new(knob_x, track.center().y), 8.0, pal.surface);
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    if resp.has_focus() {
        p.rect_stroke(
            track.expand(2.0),
            CornerRadius::same(radius::PILL),
            Stroke::new(2.0_f32, pal.primary),
            StrokeKind::Outside,
        );
    }
    let label = label.to_owned();
    let state = *on;
    resp.widget_info(|| WidgetInfo::selected(WidgetType::Checkbox, true, state, &label));
    resp
}

/// A setting row: title, explanation, and a switch on the right.
pub fn toggle_row(ui: &mut Ui, th: &Theme, on: &mut bool, title: &str, detail: &str) -> Response {
    let pal = &th.pal;
    let mut changed = None;
    ui.horizontal(|ui| {
        let w = (ui.available_width() - 56.0).max(120.0);
        ui.allocate_ui_with_layout(Vec2::new(w, 0.0), Layout::top_down(Align::Min), |ui| {
            ui.set_max_width(w.min(TEXT_WIDTH));
            ui.spacing_mut().item_spacing.y = 2.0;
            // Painted rather than a label: the switch carries the title as its accessible name,
            // so screen readers hear it once.
            let g = ui.painter().layout(
                title.to_owned(),
                TextRole::Body.font_weighted(Weight::Medium),
                pal.text,
                w,
            );
            let (r, _) = ui.allocate_exact_size(g.size(), Sense::hover());
            ui.painter().galley(r.min, g, pal.text);
            if !detail.is_empty() {
                ui.add(
                    egui::Label::new(TextRole::Subhead.text(detail).color(pal.text_muted)).wrap(),
                );
            }
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            changed = Some(switch(ui, th, on, title));
        });
    });
    changed.expect("switch drawn")
}

/// A picker for a few peers (segmented control) that returns the chosen index.
pub fn segments(ui: &mut Ui, th: &Theme, selected: &mut usize, options: &[&str]) -> Response {
    xcr_ui::SegmentedControl::new(selected, options).show(ui, th)
}

/// A progress bar in the tokens, with words beside it (never the bar alone).
pub fn progress(ui: &mut Ui, th: &Theme, fraction: f32, words: &str, tone: Tone) {
    let pal = &th.pal;
    let (fg, _) = pal.tone(tone);
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = space::XXS;
        let (r, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 8.0), Sense::hover());
        let p = ui.painter();
        p.rect_filled(r, CornerRadius::same(4), pal.surface_sunken);
        let f = fraction.clamp(0.0, 1.0);
        if f > 0.0 {
            let fill = Rect::from_min_size(r.min, Vec2::new((r.width() * f).max(8.0), r.height()));
            p.rect_filled(fill, CornerRadius::same(4), fg);
        }
        ui.label(TextRole::Caption.text(words).color(pal.text_muted));
    });
}

/// A home for a feature that isn't in this version yet: says what will live here, no action.
pub fn coming_later(ui: &mut Ui, th: &Theme, icon: Icon, title: &str, what: &str) {
    let pal = &th.pal;
    pal.well().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = space::SM;
            xcr_ui::Avatar::Icon(icon, Tone::Neutral).paint(
                ui,
                pal,
                ui.cursor().min + Vec2::splat(16.0),
                32.0,
            );
            ui.add_space(32.0);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.horizontal(|ui| {
                    ui.label(
                        TextRole::Subhead
                            .text(title)
                            .font(TextRole::Subhead.font_weighted(Weight::Semibold))
                            .color(pal.text),
                    );
                    xcr_ui::StatusChip::new(Tone::Neutral, Icon::Waiting, "In a later update")
                        .show(ui, th);
                });
                ui.add(egui::Label::new(TextRole::Subhead.text(what).color(pal.text_muted)).wrap());
            });
        });
    });
    ui.add_space(space::XS);
}

// ---------------------------------------------------------------------------------------------
// Tables
// ---------------------------------------------------------------------------------------------

/// A table column: its title, its share of the width, and whether it holds numbers (right
/// aligned, sorted as numbers).
#[derive(Clone, Copy, Debug)]
pub struct Col {
    pub title: &'static str,
    pub width: f32,
    pub numeric: bool,
    pub sortable: bool,
}

impl Col {
    pub const fn text(title: &'static str, width: f32) -> Self {
        Self {
            title,
            width,
            numeric: false,
            sortable: true,
        }
    }

    pub const fn num(title: &'static str, width: f32) -> Self {
        Self {
            title,
            width,
            numeric: true,
            sortable: true,
        }
    }

    /// A column of actions: no sorting.
    pub const fn actions(title: &'static str, width: f32) -> Self {
        Self {
            title,
            width,
            numeric: true,
            sortable: false,
        }
    }
}

/// What a row sorts by in one column.
#[derive(Clone, Debug, PartialEq, PartialOrd)]
pub enum SortKey {
    Num(f64),
    Text(String),
    None,
}

impl From<f64> for SortKey {
    fn from(v: f64) -> Self {
        Self::Num(v)
    }
}

impl From<u64> for SortKey {
    fn from(v: u64) -> Self {
        Self::Num(v as f64)
    }
}

impl From<&str> for SortKey {
    fn from(v: &str) -> Self {
        Self::Text(v.to_lowercase())
    }
}

impl From<String> for SortKey {
    fn from(v: String) -> Self {
        Self::Text(v.to_lowercase())
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct SortState {
    col: Option<usize>,
    descending: bool,
}

/// A table with a sticky header and sortable columns (§9). `key(row, col)` gives what a cell
/// sorts by; `cell(ui, row, col)` draws it. The body scrolls under the header once it is
/// taller than `max_height`. Returns the rows in the order shown.
pub fn table(
    ui: &mut Ui,
    th: &Theme,
    id: impl Hash,
    cols: &[Col],
    rows: usize,
    max_height: f32,
    key: impl Fn(usize, usize) -> SortKey,
    mut cell: impl FnMut(&mut Ui, usize, usize),
) {
    let pal = &th.pal;
    let id = ui.make_persistent_id(id);
    let mut sort: SortState = ui.data(|d| d.get_temp(id)).unwrap_or_default();
    let total: f32 = cols.iter().map(|c| c.width).sum::<f32>().max(0.0001);
    let width = ui.available_width();
    let gap = space::SM;
    let widths: Vec<f32> = cols
        .iter()
        .map(|c| ((width - gap * (cols.len() as f32 - 1.0)) * c.width / total).floor())
        .collect();

    // Header: stays put while the body scrolls.
    let header_h = 32.0;
    let (hr, _) = ui.allocate_exact_size(Vec2::new(width, header_h), Sense::hover());
    ui.painter().line_segment(
        [hr.left_bottom(), hr.right_bottom()],
        Stroke::new(1.0_f32, pal.border),
    );
    let mut x = hr.left();
    for (i, c) in cols.iter().enumerate() {
        let r = Rect::from_min_size(Pos2::new(x, hr.top()), Vec2::new(widths[i], header_h));
        x += widths[i] + gap;
        let active = sort.col == Some(i);
        let arrow = if active {
            if sort.descending {
                " \u{2193}"
            } else {
                " \u{2191}"
            }
        } else {
            ""
        };
        let text = format!("{}{arrow}", c.title);
        let color = if active { pal.text } else { pal.text_muted };
        let font = TextRole::Caption.font();
        let resp = ui.interact(
            r,
            id.with(("h", i)),
            if c.sortable {
                Sense::click()
            } else {
                Sense::hover()
            },
        );
        let hovered = c.sortable && resp.hovered();
        if hovered {
            ui.painter().rect_filled(
                r.shrink2(Vec2::new(0.0, 4.0)),
                CornerRadius::same(radius::CHIP),
                pal.surface_sunken,
            );
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        let (anchor, pos) = if c.numeric {
            (
                egui::Align2::RIGHT_CENTER,
                r.right_center() - Vec2::new(4.0, 0.0),
            )
        } else {
            (
                egui::Align2::LEFT_CENTER,
                r.left_center() + Vec2::new(4.0, 0.0),
            )
        };
        ui.painter().text(pos, anchor, text, font, color);
        if resp.has_focus() {
            ui.painter().rect_stroke(
                r.shrink(1.0),
                CornerRadius::same(radius::CHIP),
                Stroke::new(2.0_f32, pal.primary),
                StrokeKind::Inside,
            );
        }
        let title = c.title.to_owned();
        resp.widget_info(|| WidgetInfo::labeled(WidgetType::Button, c.sortable, &title));
        if c.sortable && resp.clicked() {
            sort = match sort.col {
                Some(j) if j == i && !sort.descending => SortState {
                    col: Some(i),
                    descending: true,
                },
                Some(j) if j == i => SortState::default(),
                _ => SortState {
                    col: Some(i),
                    descending: c.numeric,
                },
            };
            ui.data_mut(|d| d.insert_temp(id, sort));
        }
        if c.sortable {
            resp.on_hover_text(format!("Sort by {}", c.title.to_lowercase()));
        }
    }

    let mut order: Vec<usize> = (0..rows).collect();
    if let Some(c) = sort.col {
        order.sort_by(|a, b| {
            let o = key(*a, c)
                .partial_cmp(&key(*b, c))
                .unwrap_or(std::cmp::Ordering::Equal);
            if sort.descending { o.reverse() } else { o }
        });
    }

    egui::ScrollArea::vertical()
        .id_salt(id.with("body"))
        .max_height(max_height)
        .auto_shrink([false, true])
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            for (n, &row) in order.iter().enumerate() {
                let top = ui.cursor().top();
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = gap;
                    ui.set_min_height(40.0);
                    for (c, col) in cols.iter().enumerate() {
                        let layout = if col.numeric {
                            Layout::right_to_left(Align::Center)
                        } else {
                            Layout::left_to_right(Align::Center)
                        };
                        ui.allocate_ui_with_layout(Vec2::new(widths[c], 40.0), layout, |ui| {
                            ui.set_width(widths[c]);
                            ui.set_min_height(40.0);
                            cell(ui, row, c);
                        });
                    }
                });
                let bottom = ui.cursor().top();
                let r = Rect::from_x_y_ranges(ui.max_rect().x_range(), top..=bottom);
                if ui.rect_contains_pointer(r) {
                    ui.painter().rect_filled(
                        r,
                        CornerRadius::same(radius::CHIP),
                        pal.surface_sunken.gamma_multiply(0.6),
                    );
                }
                if n + 1 < order.len() {
                    ui.painter().line_segment(
                        [r.left_bottom(), r.right_bottom()],
                        Stroke::new(1.0_f32, pal.border),
                    );
                }
            }
        });
}

/// A table cell's text.
pub fn cell_text(ui: &mut Ui, th: &Theme, text: &str) {
    ui.add(egui::Label::new(TextRole::Subhead.text(text).color(th.pal.text)).truncate());
}

/// A muted table cell.
pub fn cell_muted(ui: &mut Ui, th: &Theme, text: &str) {
    ui.add(egui::Label::new(TextRole::Subhead.text(text).color(th.pal.text_muted)).truncate());
}

/// A table cell with an amount (tabular digits, medium weight).
pub fn cell_amount(ui: &mut Ui, th: &Theme, text: &str, color: Option<Color32>) {
    ui.add(
        egui::Label::new(
            TextRole::Subhead
                .text(text)
                .font(TextRole::Subhead.font_weighted(Weight::Medium))
                .color(color.unwrap_or(th.pal.text)),
        )
        .truncate(),
    );
}

/// A table cell in mono: ids and addresses.
pub fn cell_mono(ui: &mut Ui, th: &Theme, text: &str) {
    ui.add(
        egui::Label::new(
            RichText::new(text)
                .font(xcr_ui::mono(12.5))
                .color(th.pal.text_muted),
        )
        .truncate(),
    );
}

// ---------------------------------------------------------------------------------------------
// Charts
// ---------------------------------------------------------------------------------------------

/// An area chart of `points` (oldest first) with its range labelled, or a line saying there's
/// nothing yet. `hidden` hides the figures but keeps the shape.
pub fn area_chart(
    ui: &mut Ui,
    th: &Theme,
    points: &[f64],
    height: f32,
    hidden: bool,
    unit: &str,
    empty: &str,
) {
    let pal = &th.pal;
    let w = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(w, height), Sense::hover());
    let p = ui.painter_at(rect.expand(2.0));
    if points.len() < 2 {
        p.rect_filled(
            rect,
            CornerRadius::same(radius::CONTROL),
            pal.surface_sunken,
        );
        p.text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            empty,
            TextRole::Subhead.font(),
            pal.text_muted,
        );
        return;
    }
    let (lo, hi) = points
        .iter()
        .fold((f64::MAX, f64::MIN), |(a, b), v| (a.min(*v), b.max(*v)));
    let span = (hi - lo).max(1e-9);
    let label_w = 72.0;
    let plot = Rect::from_min_max(
        Pos2::new(rect.left(), rect.top() + 4.0),
        Pos2::new(rect.right() - label_w, rect.bottom() - 4.0),
    );
    // Grid lines and their labels.
    for (t, v) in [(0.0, hi), (1.0, lo)] {
        let y = egui::lerp(plot.top()..=plot.bottom(), t);
        p.line_segment(
            [Pos2::new(plot.left(), y), Pos2::new(plot.right(), y)],
            Stroke::new(1.0_f32, pal.border),
        );
        let text = if hidden {
            format!("•••• {unit}")
        } else {
            format!("{v:.2} {unit}")
        };
        p.text(
            Pos2::new(rect.right(), y),
            egui::Align2::RIGHT_CENTER,
            text,
            FontId::new(11.0, Weight::Medium.family()),
            pal.text_faint,
        );
    }
    let n = points.len();
    let pts: Vec<Pos2> = points
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let x = egui::lerp(plot.left()..=plot.right(), i as f32 / (n - 1) as f32);
            let y = egui::lerp(plot.bottom()..=plot.top(), ((v - lo) / span) as f32);
            Pos2::new(x, y)
        })
        .collect();
    let fill = pal
        .primary
        .gamma_multiply(if pal.is_dark { 0.22 } else { 0.12 });
    let mut mesh = egui::Mesh::default();
    for (i, pt) in pts.iter().enumerate() {
        mesh.colored_vertex(*pt, fill);
        mesh.colored_vertex(Pos2::new(pt.x, plot.bottom()), Color32::TRANSPARENT);
        if i > 0 {
            let b = (i as u32) * 2;
            mesh.add_triangle(b - 2, b - 1, b);
            mesh.add_triangle(b - 1, b + 1, b);
        }
    }
    p.add(Shape::mesh(mesh));
    p.add(Shape::line(pts.clone(), Stroke::new(2.0_f32, pal.primary)));
    if let Some(last) = pts.last() {
        p.circle_filled(*last, 4.0, pal.primary);
        p.circle_stroke(*last, 4.0, Stroke::new(2.0_f32, pal.surface));
    }
}

/// For tests: installs the Credits fonts and theme on the first frame and skips drawing it, so
/// components that use the named font families never draw before their fonts exist.
#[cfg(test)]
pub fn fonts_ready(ctx: &egui::Context) -> bool {
    let id = egui::Id::new("xcr-desktop-test-fonts");
    if ctx.data(|d| d.get_temp::<bool>(id)).is_some() {
        return true;
    }
    crate::theme_qr::install_fonts(ctx);
    crate::theme_qr::apply_credits_theme(ctx, false);
    ctx.data_mut(|d| d.insert_temp(id, true));
    ctx.request_repaint();
    false
}

/// Seconds since 1970, for "expires in" and "can take back" checks.
pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
