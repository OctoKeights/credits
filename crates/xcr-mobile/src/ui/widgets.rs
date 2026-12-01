//! Thin phone helpers over the `xcr-ui` components (`docs/DESIGN.md` §6), so every screen
//! draws the same kit widgets with one call. Only the few controls the kit doesn't have yet
//! (a switch, a selectable chip, a hold-to-confirm button) are drawn here, from kit tokens.

use egui::{
    Align, Color32, CornerRadius, Id, Layout, Pos2, Rect, Response, Sense, Stroke, Ui, Vec2,
};
use xcr_ui::{
    AmountInput, Avatar, Banner, Button, ButtonKind, EmptyState, Icon, IconStyle, ListRow,
    SegmentedControl, TextField, Theme, Tone as KitTone, Weight,
};

use super::theme::{self, Palette, SPACE_S, TOUCH, TextRole};

/// The component theme for `pal` at phone density, honouring reduce-motion.
pub fn th(ui: &Ui, pal: &Palette) -> Theme {
    Theme::new(*pal, xcr_ui::Density::Phone).with_reduce_motion(theme::reduce_motion(ui.ctx()))
}

// ------------------------------------------------------------------------------------------
// Buttons
// ------------------------------------------------------------------------------------------

/// The screen's one full-width primary action. When `enabled` is false, `text` must say what's
/// missing ("Enter an amount"): the kit shows it as the blocked reason instead of greying out.
pub fn primary(ui: &mut Ui, pal: &Palette, text: &str, enabled: bool) -> Response {
    Button::primary(text)
        .blocked((!enabled).then_some(text))
        .full_width()
        .show(ui, &th(ui, pal))
}

/// A primary action whose result is good news (release, move into the vault). Same look as
/// [`primary`]: one primary style per screen.
pub fn success(ui: &mut Ui, pal: &Palette, text: &str, enabled: bool) -> Response {
    primary(ui, pal, text, enabled)
}

/// The filled danger button, for an action that destroys something for good (a burn), inside
/// its own confirmation.
pub fn danger(ui: &mut Ui, pal: &Palette, text: &str, enabled: bool) -> Response {
    Button::destructive_confirm(text)
        .blocked((!enabled).then_some(text))
        .full_width()
        .show(ui, &th(ui, pal))
}

/// The outlined destructive button (end, remove). Its filled form is only for the
/// confirmation itself.
pub fn destructive(ui: &mut Ui, pal: &Palette, text: &str) -> Response {
    Button::destructive(text)
        .full_width()
        .show(ui, &th(ui, pal))
}

/// A full-width secondary (tinted) button.
pub fn secondary(ui: &mut Ui, pal: &Palette, text: &str) -> Response {
    Button::secondary(text).full_width().show(ui, &th(ui, pal))
}

/// A full-width text button, for the way out of a flow ("Back", "Not now").
pub fn tertiary(ui: &mut Ui, pal: &Palette, text: &str) -> Response {
    Button::tertiary(text).full_width().show(ui, &th(ui, pal))
}

/// A compact secondary button for inline actions such as "Copy" or "Paste".
pub fn pill(ui: &mut Ui, pal: &Palette, text: &str) -> Response {
    Button::secondary(text).compact().show(ui, &th(ui, pal))
}

/// A compact secondary button with an icon.
pub fn pill_icon(ui: &mut Ui, pal: &Palette, icon: Icon, text: &str) -> Response {
    Button::secondary(text)
        .icon(icon)
        .compact()
        .show(ui, &th(ui, pal))
}

/// A selectable chip, for picking a token or an option from a short list: primary when
/// selected, tinted otherwise, and announced as selected or not.
pub fn chip(ui: &mut Ui, pal: &Palette, text: &str, on: bool) -> Response {
    let kind = if on {
        ButtonKind::Primary
    } else {
        ButtonKind::Secondary
    };
    let mut b = Button::new(kind, text).compact();
    if on {
        b = b.icon(Icon::Check);
    }
    let r = b.show(ui, &th(ui, pal));
    let label = text.to_owned();
    r.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::Button, true, on, &label));
    r
}

/// A chip that opens a list of choices below it. Returns the picked index.
pub fn chip_picker(
    ui: &mut Ui,
    pal: &Palette,
    id: &str,
    current: &str,
    choices: &[String],
) -> Option<usize> {
    let resp = Button::secondary(current)
        .icon(Icon::Expand)
        .compact()
        .show(ui, &th(ui, pal));
    let popup = Id::new(("chip_picker", id));
    if resp.clicked() {
        ui.memory_mut(|m| m.toggle_popup(popup));
    }
    let mut picked = None;
    egui::popup_below_widget(
        ui,
        popup,
        &resp,
        egui::PopupCloseBehavior::CloseOnClick,
        |ui| {
            ui.set_min_width(180.0);
            for (i, c) in choices.iter().enumerate() {
                let r = ui.add(
                    egui::Button::new(TextRole::Body.text(c).color(pal.text))
                        .frame(false)
                        .min_size(Vec2::new(180.0, TOUCH)),
                );
                if r.clicked() {
                    picked = Some(i);
                }
            }
        },
    );
    picked
}

/// An on / off switch (the kit has none yet), in kit tokens. Returns its response; `changed()`
/// is true when toggled. `label` is its accessible name.
pub fn switch(ui: &mut Ui, pal: &Palette, on: &mut bool, label: &str) -> Response {
    let size = Vec2::new(52.0, 32.0);
    let (rect, mut resp) = ui.allocate_exact_size(Vec2::new(size.x, TOUCH), Sense::click());
    if resp.clicked() {
        *on = !*on;
        resp.mark_changed();
    }
    let value = *on;
    let name = label.to_owned();
    resp.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::Checkbox, true, value, &name));
    let t = if theme::reduce_motion(ui.ctx()) {
        f32::from(u8::from(*on))
    } else {
        ui.ctx().animate_bool_responsive(resp.id, *on)
    };
    let track = Rect::from_center_size(rect.center(), size);
    let fill = xcr_ui::lerp(pal.border_strong, pal.primary, t);
    let p = ui.painter();
    p.rect_filled(track, CornerRadius::same(255), fill);
    let x = egui::lerp(track.left() + 16.0..=track.right() - 16.0, t);
    let knob = if pal.is_dark && t > 0.5 {
        pal.on_primary
    } else {
        Color32::WHITE
    };
    p.circle_filled(Pos2::new(x, track.center().y), 12.0, knob);
    if resp.has_focus() {
        p.rect_stroke(
            track.expand(2.0),
            CornerRadius::same(255),
            Stroke::new(2.0_f32, pal.primary),
            egui::StrokeKind::Outside,
        );
    }
    resp
}

/// A settings row: title, optional subtitle and a switch on the right. Returns true when it
/// was toggled.
pub fn switch_row(ui: &mut Ui, pal: &Palette, title: &str, sub: &str, on: &mut bool) -> bool {
    ui.horizontal(|ui| {
        ui.set_min_height(56.0);
        let w = ui.available_width() - 60.0;
        ui.vertical(|ui| {
            ui.set_max_width(w);
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.add(egui::Label::new(TextRole::Body.text(title).color(pal.text)).wrap());
            if !sub.is_empty() {
                ui.add(egui::Label::new(TextRole::Subhead.text(sub).color(pal.text_muted)).wrap());
            }
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            switch(ui, pal, on, title).changed()
        })
        .inner
    })
    .inner
}

/// A row of equal-width segments (the kit's segmented control); returns true when the
/// selection changed.
pub fn segmented<T: Copy + PartialEq>(
    ui: &mut Ui,
    pal: &Palette,
    value: &mut T,
    options: &[(T, &str)],
) -> bool {
    let labels: Vec<&str> = options.iter().map(|(_, l)| *l).collect();
    let before = options.iter().position(|(v, _)| v == value).unwrap_or(0);
    let mut i = before;
    let _ = SegmentedControl::new(&mut i, &labels)
        .full_width()
        .show(ui, &th(ui, pal));
    if i != before
        && let Some((v, _)) = options.get(i)
    {
        *value = *v;
        return true;
    }
    false
}

// ------------------------------------------------------------------------------------------
// Inputs
// ------------------------------------------------------------------------------------------

/// A label above something that isn't a kit input (chips, a word grid).
pub fn label(ui: &mut Ui, pal: &Palette, text: &str) {
    ui.label(
        TextRole::Subhead
            .text(text)
            .font(TextRole::Subhead.font_weighted(Weight::Medium))
            .color(pal.text_muted),
    );
}

/// The kit gives an input the id of its label, so two "Amount" fields on one screen would
/// share one. Each input here gets an id from the string it edits instead, which lives in
/// the screen's state and so stays put from frame to frame.
#[allow(clippy::ptr_arg)] // The String itself, not its text: the text moves as it grows.
fn own_id(text: &String) -> Id {
    Id::new(("xcr-mobile-input", std::ptr::from_ref(text) as usize))
}

/// A labelled single-line input.
pub fn field(
    ui: &mut Ui,
    pal: &Palette,
    label_text: &str,
    text: &mut String,
    hint: &str,
) -> Response {
    let theme = th(ui, pal);
    ui.push_id(own_id(text), |ui| {
        TextField::new(label_text, text).hint(hint).show(ui, &theme)
    })
    .inner
}

/// A labelled input with an optional action under it (e.g. "Paste"). Returns the text
/// response and whether the action was tapped.
pub fn field_with_action(
    ui: &mut Ui,
    pal: &Palette,
    label_text: &str,
    text: &mut String,
    hint: &str,
    action: Option<&str>,
) -> (Response, bool) {
    let r = field(ui, pal, label_text, text, hint);
    let mut tapped = false;
    if let Some(a) = action {
        ui.horizontal(|ui| {
            let icon = if a == "Paste" { Icon::Copy } else { Icon::Add };
            tapped = pill_icon(ui, pal, icon, a).clicked();
        });
    }
    (r, tapped)
}

pub fn password(ui: &mut Ui, pal: &Palette, label_text: &str, text: &mut String) -> Response {
    let theme = th(ui, pal);
    ui.push_id(own_id(text), |ui| {
        TextField::new(label_text, text).password().show(ui, &theme)
    })
    .inner
}

/// The kit's amount input: a big number with its unit, and a "Max" chip when `pill_label` is
/// given. Returns the text response and whether "Max" was tapped.
pub fn amount(
    ui: &mut Ui,
    pal: &Palette,
    label_text: &str,
    text: &mut String,
    unit: &str,
    pill_label: Option<&str>,
) -> (Response, bool) {
    let theme = th(ui, pal);
    let id = own_id(text);
    let mut a = AmountInput::new(label_text, text, unit);
    if pill_label.is_some() {
        a = a.max();
    }
    let r = ui.push_id(id, |ui| a.show(ui, &theme)).inner;
    (r.response, r.max_clicked)
}

/// [`amount`] with the available balance under it and an error in its place when there is one.
#[allow(clippy::too_many_arguments)]
pub fn amount_full(
    ui: &mut Ui,
    pal: &Palette,
    label_text: &str,
    text: &mut String,
    unit: &str,
    available: &str,
    error: Option<&str>,
    max: bool,
) -> (Response, bool) {
    let theme = th(ui, pal);
    let id = own_id(text);
    let mut a = AmountInput::new(label_text, text, unit)
        .available(available)
        .error(error);
    if max {
        a = a.max();
    }
    let r = ui.push_id(id, |ui| a.show(ui, &theme)).inner;
    (r.response, r.max_clicked)
}

// ------------------------------------------------------------------------------------------
// Lists and content
// ------------------------------------------------------------------------------------------

/// What sits at the start of a list row.
pub enum Leading<'a> {
    /// A token's own colour and first letter.
    Token(&'a str),
    /// A person or handle: an initial in a soft circle.
    Person(&'a str),
    /// An icon on a tinted tile.
    Icon(Icon, KitTone),
    /// XCR itself.
    Brand,
}

impl Leading<'_> {
    fn avatar(&self) -> Avatar {
        match self {
            Leading::Token(t) => Avatar::Token((*t).to_owned()),
            Leading::Person(p) => Avatar::Person((*p).to_owned()),
            Leading::Icon(i, t) => Avatar::Icon(*i, *t),
            Leading::Brand => Avatar::Token("XCR".to_owned()),
        }
    }
}

/// A kit list row: leading avatar or icon, title and subtitle, trailing value and detail. A
/// trailing "›" shows the chevron (the row opens a new screen); the whole row is the target.
pub fn list_row(
    ui: &mut Ui,
    pal: &Palette,
    leading: Leading<'_>,
    title: &str,
    subtitle: &str,
    trailing: &str,
    trailing_sub: Option<&str>,
) -> Response {
    let mut row = ListRow::new(title).avatar(leading.avatar());
    if !subtitle.is_empty() {
        row = row.subtitle(subtitle);
    }
    if trailing == "›" {
        row = row.chevron();
    } else if !trailing.is_empty() {
        row = row.value(trailing);
    }
    if let Some(d) = trailing_sub {
        row = row.detail(d);
    }
    row.show(ui, &th(ui, pal))
}

/// A list row with a status chip under its value (icon + word, never colour alone).
pub fn status_row(
    ui: &mut Ui,
    pal: &Palette,
    leading: Leading<'_>,
    title: &str,
    subtitle: &str,
    value: &str,
    chip: xcr_ui::StatusChip,
) -> Response {
    let mut row = ListRow::new(title).avatar(leading.avatar()).chip(chip);
    if !subtitle.is_empty() {
        row = row.subtitle(subtitle);
    }
    if !value.is_empty() {
        row = row.value(value);
    }
    row.show(ui, &th(ui, pal))
}

/// A thin divider, indented past the leading avatar in lists.
pub fn row_divider(ui: &mut Ui, pal: &Palette, indent: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
    ui.painter().hline(
        (rect.left() + indent)..=rect.right(),
        rect.center().y,
        Stroke::new(1.0_f32, pal.border),
    );
}

/// The heading above a group of cards (the kit's section header).
pub fn group_header(ui: &mut Ui, pal: &Palette, text: &str) {
    ui.add_space(SPACE_S);
    let _ = xcr_ui::section_header(ui, &th(ui, pal), text);
}

/// A card's title (Headline).
pub fn card_title(ui: &mut Ui, pal: &Palette, text: &str) {
    ui.label(TextRole::Headline.text(text).color(pal.text));
}

/// A label / value row used in summaries.
pub fn kv(ui: &mut Ui, pal: &Palette, k: &str, v: impl Into<egui::RichText>) {
    ui.horizontal(|ui| {
        ui.set_min_height(28.0);
        ui.label(TextRole::Subhead.text(k).color(pal.text_muted));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(
                v.into()
                    .font(TextRole::Subhead.font_weighted(Weight::Medium)),
            );
        });
    });
}

/// A secondary line of explanation.
pub fn note(ui: &mut Ui, pal: &Palette, text: &str) {
    ui.add(egui::Label::new(TextRole::Subhead.text(text).color(pal.text_muted)).wrap());
}

/// An icon and wrapped words in one colour, so state is never colour alone.
fn icon_line(ui: &mut Ui, icon: Icon, color: Color32, text: &str) {
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        ui.label(icon.text(18.0, IconStyle::Regular).color(color));
        ui.add(egui::Label::new(TextRole::Subhead.text(text).color(color)).wrap());
    });
}

/// An inline problem with the current input.
pub fn error(ui: &mut Ui, pal: &Palette, text: &str) {
    icon_line(ui, Icon::Alert, pal.danger, text);
}

/// An inline confirmation.
pub fn ok_line(ui: &mut Ui, pal: &Palette, text: &str) {
    icon_line(ui, Icon::Confirmed, pal.success, text);
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Info,
    Warning,
    Danger,
}

/// A kit banner for an explanation or a warning. The first sentence is its title and the
/// rest its message, so long callouts read as a heading and detail.
pub fn callout(ui: &mut Ui, pal: &Palette, tone: Tone, text: &str) {
    let (title, rest) = split_sentence(text);
    let b = match tone {
        Tone::Info => Banner::info(title),
        Tone::Warning => Banner::warning(title),
        Tone::Danger => Banner::danger(title),
    };
    let b = if rest.is_empty() { b } else { b.message(rest) };
    let _ = b.show(ui, &th(ui, pal));
}

/// Callouts longer than this split into a title and a message.
const SPLIT_OVER: usize = 120;

/// A long callout reads as a heading and detail: "First. Then more." → ("First.", "Then
/// more."). Short ones (up to [`SPLIT_OVER`] bytes) stay whole.
fn split_sentence(text: &str) -> (&str, &str) {
    if text.len() <= SPLIT_OVER {
        return (text, "");
    }
    match text.find(". ") {
        Some(i) => (&text[..=i], text[i + 2..].trim_start()),
        None => (text, ""),
    }
}

/// The kit's empty state: an icon, a title and a line of guidance.
pub fn empty_state(ui: &mut Ui, pal: &Palette, icon: Icon, title: &str, body: &str) {
    let _ = EmptyState::new(icon, title, body).show(ui, &th(ui, pal));
}

// ------------------------------------------------------------------------------------------
// Brand and shared widgets (from xcr-ui, shared with Credits Desktop)
// ------------------------------------------------------------------------------------------

pub use xcr_ui::logo;

/// A QR code tile at phone radius.
pub fn qr(ui: &mut Ui, code: Option<&xcr_sdk::QrCode>, size: f32, border: Color32) {
    xcr_ui::qr(ui, code, size, border, 16);
}

/// The full address in groups of four, at phone size.
pub fn address_groups(ui: &mut Ui, pal: &Palette, text: &str) {
    xcr_ui::address_groups(ui, pal, text, 15.0, xcr_ui::radius::CONTROL);
}

#[cfg(test)]
mod tests {
    use super::split_sentence;

    #[test]
    fn callouts_split_into_a_title_and_detail() {
        let long = "One. Two three four five six seven eight nine ten eleven twelve thirteen fourteen \n                    fifteen sixteen seventeen eighteen nineteen twenty.";
        assert_eq!(split_sentence(long).0, "One.");
        assert_eq!(split_sentence("One. Two three."), ("One. Two three.", ""));
        assert_eq!(split_sentence("Only one."), ("Only one.", ""));
    }
}
