//! Touch-sized building blocks shared by every screen. See `docs/DESIGN.md`.

use egui::text::{LayoutJob, TextFormat};
use egui::{
    Align, Align2, Color32, CornerRadius, FontId, Id, Layout, Mesh, Pos2, Rect, Response, RichText,
    Sense, Stroke, StrokeKind, Ui, Vec2,
};

use super::theme::{
    BANNER_BLUE, BANNER_TEAL, BODY, CAPTION, HEADLINE, Palette, SPACE_S, SUBHEAD, TOUCH,
};

// ------------------------------------------------------------------------------------------
// Buttons
// ------------------------------------------------------------------------------------------

/// Full-width filled button. When `enabled` is false the label should say why (for example
/// "Enter an amount"), so it's drawn muted but fully legible rather than faded out.
pub fn primary(ui: &mut Ui, pal: &Palette, text: &str, enabled: bool) -> Response {
    filled(ui, pal, pal.btn, text, enabled)
}

pub fn success(ui: &mut Ui, pal: &Palette, text: &str, enabled: bool) -> Response {
    filled(ui, pal, pal.btn_green, text, enabled)
}

fn filled(ui: &mut Ui, pal: &Palette, fill: Color32, text: &str, enabled: bool) -> Response {
    let (bg, fg, stroke) = if enabled {
        (fill, Color32::WHITE, Stroke::NONE)
    } else {
        (pal.input, pal.muted, Stroke::new(1.0_f32, pal.border))
    };
    big_button(ui, text, bg, fg, stroke, 54.0, enabled, true)
}

/// Full-width outlined button.
pub fn secondary(ui: &mut Ui, pal: &Palette, text: &str) -> Response {
    big_button(
        ui,
        text,
        pal.card,
        pal.text,
        Stroke::new(1.0_f32, pal.border),
        50.0,
        true,
        false,
    )
}

/// A full-width button with its label centred, darkening while pressed.
#[allow(clippy::too_many_arguments)]
fn big_button(
    ui: &mut Ui,
    text: &str,
    bg: Color32,
    fg: Color32,
    stroke: Stroke,
    height: f32,
    enabled: bool,
    strong: bool,
) -> Response {
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), height), sense);
    let pressed = resp.is_pointer_button_down_on();
    let hovered = resp.hovered() && enabled;
    let fill = if pressed {
        bg.gamma_multiply(0.85)
    } else if hovered {
        bg.gamma_multiply(0.94)
    } else {
        bg
    };
    let p = ui.painter();
    p.rect(
        rect,
        CornerRadius::same(14),
        fill,
        stroke,
        StrokeKind::Inside,
    );
    let font = FontId::proportional(if strong { HEADLINE } else { BODY });
    let galley = p.layout(text.to_owned(), font, fg, rect.width() - 24.0);
    let pos = rect.center() - galley.size() / 2.0;
    p.galley(pos, galley, fg);
    if enabled {
        resp.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        resp
    }
}

/// A compact pill-shaped button for inline actions such as "Max" or "Paste".
pub fn pill(ui: &mut Ui, pal: &Palette, text: &str) -> Response {
    ui.add(
        egui::Button::new(RichText::new(text).size(SUBHEAD).strong().color(pal.blue))
            .fill(pal.tint)
            .stroke(Stroke::NONE)
            .corner_radius(CornerRadius::same(255))
            .min_size(Vec2::new(56.0, 36.0)),
    )
}

/// A frameless icon button with a full-size touch target.
pub fn icon_button(ui: &mut Ui, icon: &str, color: Color32, tooltip: &str) -> Response {
    ui.add(
        egui::Button::new(RichText::new(icon).size(20.0).color(color))
            .frame(false)
            .min_size(Vec2::splat(TOUCH)),
    )
    .on_hover_text(tooltip)
}

/// A circular quick-action button with a label under it, as on the wallet home screen.
pub fn quick_action(ui: &mut Ui, pal: &Palette, icon: &str, label: &str, width: f32) -> Response {
    let size = Vec2::new(width, 78.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    let p = ui.painter();
    let center = Pos2::new(rect.center().x, rect.top() + 26.0);
    let fill = if resp.is_pointer_button_down_on() {
        pal.btn.gamma_multiply(0.85)
    } else {
        pal.btn
    };
    p.circle_filled(center, 26.0, fill);
    p.text(
        center,
        Align2::CENTER_CENTER,
        icon,
        FontId::proportional(22.0),
        Color32::WHITE,
    );
    p.text(
        Pos2::new(rect.center().x, rect.bottom() - 10.0),
        Align2::CENTER_CENTER,
        label,
        FontId::proportional(SUBHEAD),
        pal.text,
    );
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// A selectable chip, for picking a token or an option from a short list.
pub fn chip(ui: &mut Ui, pal: &Palette, text: &str, on: bool) -> Response {
    ui.add(
        egui::Button::new(
            RichText::new(text)
                .size(SUBHEAD + 1.0)
                .strong()
                .color(if on { Color32::WHITE } else { pal.text }),
        )
        .fill(if on { pal.btn } else { pal.input })
        .stroke(Stroke::new(1.0_f32, if on { pal.btn } else { pal.border }))
        .corner_radius(255)
        .min_size(Vec2::new(64.0, 38.0)),
    )
}

/// A chip that opens a list of choices below it. Returns the picked index.
pub fn chip_picker(
    ui: &mut Ui,
    pal: &Palette,
    id: &str,
    current: &str,
    choices: &[String],
) -> Option<usize> {
    let resp = chip(ui, pal, &format!("{current}  ⏷"), false);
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
            ui.set_min_width(140.0);
            for (i, c) in choices.iter().enumerate() {
                let r = ui.add(
                    egui::Button::new(RichText::new(c).size(BODY).color(pal.text))
                        .frame(false)
                        .min_size(Vec2::new(140.0, 44.0)),
                );
                if r.clicked() {
                    picked = Some(i);
                }
            }
        },
    );
    picked
}

/// An iOS / Material style switch. Returns true when toggled.
pub fn switch(ui: &mut Ui, pal: &Palette, on: &mut bool) -> Response {
    let size = Vec2::new(52.0, 32.0);
    let (rect, mut resp) = ui.allocate_exact_size(Vec2::new(size.x, TOUCH), Sense::click());
    if resp.clicked() {
        *on = !*on;
        resp.mark_changed();
    }
    let t = ui.ctx().animate_bool_responsive(resp.id, *on);
    let track = Rect::from_center_size(rect.center(), size);
    let fill = lerp(pal.border, pal.btn_green, t);
    ui.painter()
        .rect_filled(track, CornerRadius::same(255), fill);
    let x = egui::lerp(track.left() + 16.0..=track.right() - 16.0, t);
    ui.painter()
        .circle_filled(Pos2::new(x, track.center().y), 13.0, Color32::WHITE);
    resp
}

/// A row of equal-width pills; returns true when the selection changed.
pub fn segmented<T: Copy + PartialEq>(
    ui: &mut Ui,
    pal: &Palette,
    value: &mut T,
    options: &[(T, &str)],
) -> bool {
    let mut changed = false;
    let pad = 3.0;
    let h = 40.0;
    let (outer, outer_resp) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), h), Sense::hover());
    ui.painter()
        .rect_filled(outer, CornerRadius::same(12), pal.input);
    let w = (outer.width() - pad * 2.0) / options.len() as f32;
    for (i, (opt, label)) in options.iter().enumerate() {
        let r = Rect::from_min_size(
            Pos2::new(outer.left() + pad + w * i as f32, outer.top() + pad),
            Vec2::new(w, h - pad * 2.0),
        );
        // Ids come from this control's own allocation, so two controls never collide.
        let resp = ui.interact(r, outer_resp.id.with(i), Sense::click());
        let on = *value == *opt;
        if on {
            ui.painter()
                .rect_filled(r, CornerRadius::same(10), pal.card);
            ui.painter().rect_stroke(
                r,
                CornerRadius::same(10),
                Stroke::new(1.0_f32, pal.border),
                StrokeKind::Inside,
            );
        }
        ui.painter().text(
            r.center(),
            Align2::CENTER_CENTER,
            *label,
            FontId::proportional(SUBHEAD + 1.0),
            if on { pal.text } else { pal.muted },
        );
        if resp.clicked() && !on {
            *value = *opt;
            changed = true;
        }
    }
    changed
}

// ------------------------------------------------------------------------------------------
// Inputs
// ------------------------------------------------------------------------------------------

pub fn label(ui: &mut Ui, pal: &Palette, text: &str) {
    ui.label(RichText::new(text).size(SUBHEAD).color(pal.muted));
}

/// The shared input frame: a bordered well whose border turns blue while it has focus.
fn input_frame<R>(ui: &mut Ui, pal: &Palette, id: Id, add: impl FnOnce(&mut Ui) -> R) -> R {
    let focused = ui.memory(|m| m.has_focus(id));
    egui::Frame::NONE
        .fill(pal.input)
        .stroke(if focused {
            Stroke::new(2.0_f32, pal.btn)
        } else {
            Stroke::new(1.0_f32, pal.border)
        })
        .corner_radius(CornerRadius::same(12))
        .inner_margin(egui::Margin::symmetric(14, 6))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.set_min_height(TOUCH - 4.0);
            add(ui)
        })
        .inner
}

fn text_edit(text: &mut String, id: Id, size: f32) -> egui::TextEdit<'_> {
    egui::TextEdit::singleline(text)
        .id(id)
        .frame(false)
        .margin(egui::Margin::symmetric(0, 8))
        .font(FontId::proportional(size))
}

/// A labelled single-line input.
pub fn field(
    ui: &mut Ui,
    pal: &Palette,
    label_text: &str,
    text: &mut String,
    hint: &str,
) -> Response {
    field_with_action(ui, pal, label_text, text, hint, None).0
}

/// A labelled input with an optional pill action inside it (e.g. "Paste").
/// Returns the text response and whether the action was tapped.
pub fn field_with_action(
    ui: &mut Ui,
    pal: &Palette,
    label_text: &str,
    text: &mut String,
    hint: &str,
    action: Option<&str>,
) -> (Response, bool) {
    label(ui, pal, label_text);
    let id = ui.id().with(("field", label_text));
    let mut tapped = false;
    let resp = input_frame(ui, pal, id, |ui| {
        ui.horizontal(|ui| {
            let room = if action.is_some() { 80.0 } else { 0.0 };
            let r = ui.add(
                text_edit(text, id, BODY)
                    .hint_text(RichText::new(hint).color(pal.muted))
                    .desired_width((ui.available_width() - room).max(60.0)),
            );
            if let Some(a) = action {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    tapped = pill(ui, pal, a).clicked();
                });
            }
            r
        })
        .inner
    });
    (resp, tapped)
}

pub fn password(ui: &mut Ui, pal: &Palette, label_text: &str, text: &mut String) -> Response {
    label(ui, pal, label_text);
    let id = ui.id().with(("password", label_text));
    input_frame(ui, pal, id, |ui| {
        ui.add(
            text_edit(text, id, BODY)
                .password(true)
                .desired_width(f32::INFINITY),
        )
    })
}

/// A large amount entry with its unit and an optional trailing pill (e.g. "Max").
/// Returns the text response and whether the pill was tapped.
pub fn amount(
    ui: &mut Ui,
    pal: &Palette,
    label_text: &str,
    text: &mut String,
    unit: &str,
    pill_label: Option<&str>,
) -> (Response, bool) {
    label(ui, pal, label_text);
    let id = ui.id().with(("amount", label_text));
    let mut tapped = false;
    let resp = input_frame(ui, pal, id, |ui| {
        ui.horizontal(|ui| {
            let trailing = 64.0 + if pill_label.is_some() { 68.0 } else { 0.0 };
            let r = ui.add(
                text_edit(text, id, 26.0)
                    .hint_text(RichText::new("0").color(pal.muted))
                    .desired_width((ui.available_width() - trailing).max(60.0)),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if let Some(p) = pill_label {
                    tapped = pill(ui, pal, p).clicked();
                }
                ui.label(RichText::new(unit).size(HEADLINE).strong().color(pal.muted));
            });
            r
        })
        .inner
    });
    (resp, tapped)
}

/// A balance in display type: big whole part, smaller fraction and unit, on one baseline.
pub fn display_amount(ui: &mut Ui, pal: &Palette, whole: &str, frac: &str, unit: &str, size: f32) {
    let mut job = LayoutJob::default();
    let fmt = |s: f32, c: Color32| TextFormat {
        font_id: FontId::proportional(s),
        color: c,
        valign: Align::BOTTOM,
        ..Default::default()
    };
    job.append(whole, 0.0, fmt(size, pal.text));
    job.append(frac, 0.0, fmt(size * 0.62, pal.text));
    job.append(unit, 8.0, fmt(size * 0.55, pal.muted));
    ui.label(job);
}

/// A colour for a ticker or name, stable across runs, from the brand-friendly set.
pub fn token_color(name: &str) -> Color32 {
    const SET: [Color32; 6] = [
        Color32::from_rgb(12, 131, 255),
        Color32::from_rgb(27, 182, 195),
        Color32::from_rgb(124, 92, 246),
        Color32::from_rgb(234, 128, 34),
        Color32::from_rgb(16, 163, 127),
        Color32::from_rgb(219, 61, 124),
    ];
    let h = name
        .bytes()
        .fold(7u32, |h, b| h.wrapping_mul(31).wrapping_add(b as u32));
    SET[h as usize % SET.len()]
}

// ------------------------------------------------------------------------------------------
// Lists and content
// ------------------------------------------------------------------------------------------

/// What sits at the start of a list row.
pub enum Leading<'a> {
    /// A coloured circle with the first letters of a name (tokens, contacts).
    Avatar(&'a str),
    /// An icon on a tinted circle.
    Icon(&'a str, Color32, Color32),
    /// The Credits mark on the brand gradient (XCR).
    Brand,
}

/// A list row: leading avatar or icon, title and subtitle, trailing value and sub-value.
/// Long titles wrap and the row grows; the whole row is one touch target.
pub fn list_row(
    ui: &mut Ui,
    pal: &Palette,
    leading: Leading<'_>,
    title: &str,
    subtitle: &str,
    trailing: &str,
    trailing_sub: Option<(&str, Color32)>,
) -> Response {
    let width = ui.available_width();
    let x0 = 52.0;
    let lay = |s: &str, size: f32, c: Color32, w: f32| {
        ui.painter()
            .layout(s.to_owned(), FontId::proportional(size), c, w)
    };
    let trailing_g = lay(trailing, BODY, pal.text, width);
    let trailing_sub_g = trailing_sub.map(|(s, c)| lay(s, SUBHEAD - 0.5, c, width));
    let right_w = trailing_g
        .size()
        .x
        .max(trailing_sub_g.as_ref().map_or(0.0, |g| g.size().x));
    let text_w = (width - x0 - right_w - SPACE_S * 2.0).max(60.0);
    let title_g = lay(title, BODY + 0.5, pal.text, text_w);
    let sub_g = (!subtitle.is_empty()).then(|| lay(subtitle, SUBHEAD - 0.5, pal.muted, text_w));
    let text_h = title_g.size().y + sub_g.as_ref().map_or(0.0, |g| g.size().y + 2.0);
    let height = (text_h + 20.0).max(if sub_g.is_some() { 62.0 } else { 52.0 });

    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::click());
    let p = ui.painter();
    if resp.is_pointer_button_down_on() {
        p.rect_filled(rect.expand2(Vec2::new(6.0, 0.0)), 10, pal.input);
    }
    let cy = rect.center().y;
    let c = Pos2::new(rect.left() + 20.0, cy);
    match leading {
        Leading::Avatar(name) => {
            p.circle_filled(c, 20.0, token_color(name));
            let initials: String = name
                .chars()
                .filter(|c| c.is_alphanumeric())
                .take(2)
                .collect();
            p.text(
                c,
                Align2::CENTER_CENTER,
                initials,
                FontId::proportional(SUBHEAD),
                Color32::WHITE,
            );
        }
        Leading::Icon(icon, fg, bg) => {
            p.circle_filled(c, 20.0, bg);
            p.text(
                c,
                Align2::CENTER_CENTER,
                icon,
                FontId::proportional(18.0),
                fg,
            );
        }
        Leading::Brand => {
            p.add(gradient_circle(Rect::from_center_size(
                c,
                Vec2::splat(40.0),
            )));
            paint_logo(
                p,
                Rect::from_center_size(c, Vec2::splat(24.0)),
                Color32::WHITE,
            );
        }
    }
    let x = rect.left() + x0;
    let mut y = cy - text_h / 2.0;
    let th = title_g.size().y;
    p.galley(Pos2::new(x, y), title_g, pal.text);
    y += th + 2.0;
    if let Some(g) = sub_g {
        p.galley(Pos2::new(x, y), g, pal.muted);
    }
    let right = rect.right();
    let tw = trailing_g.size();
    match trailing_sub_g {
        Some(sub) => {
            let top = cy - (tw.y + sub.size().y + 2.0) / 2.0;
            let sx = right - sub.size().x;
            p.galley(Pos2::new(right - tw.x, top), trailing_g, pal.text);
            p.galley(Pos2::new(sx, top + tw.y + 2.0), sub, pal.muted);
        }
        None => p.galley(
            Pos2::new(right - tw.x, cy - tw.y / 2.0),
            trailing_g,
            pal.text,
        ),
    }
    resp
}

/// A thin divider indented past the leading avatar, as in grouped lists.
pub fn row_divider(ui: &mut Ui, pal: &Palette, indent: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
    ui.painter().hline(
        (rect.left() + indent)..=rect.right(),
        rect.center().y,
        Stroke::new(1.0_f32, pal.border),
    );
}

/// A small uppercase heading above a group, as in iOS inset grouped lists.
pub fn group_header(ui: &mut Ui, pal: &Palette, text: &str) {
    ui.add_space(SPACE_S);
    ui.label(
        RichText::new(text.to_uppercase())
            .size(CAPTION)
            .strong()
            .color(pal.muted),
    );
}

pub fn card_title(ui: &mut Ui, pal: &Palette, text: &str) {
    ui.label(
        RichText::new(text)
            .size(HEADLINE + 1.0)
            .strong()
            .color(pal.text),
    );
}

/// A label / value row used in summaries.
pub fn kv(ui: &mut Ui, pal: &Palette, k: &str, v: impl Into<RichText>) {
    ui.horizontal(|ui| {
        ui.set_min_height(28.0);
        ui.label(RichText::new(k).size(SUBHEAD + 1.0).color(pal.muted));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(v.into().size(SUBHEAD + 1.0));
        });
    });
}

pub fn note(ui: &mut Ui, pal: &Palette, text: &str) {
    ui.add(egui::Label::new(RichText::new(text).size(SUBHEAD - 0.5).color(pal.muted)).wrap());
}

/// An inline problem with the current input, with an icon so it isn't colour-only.
pub fn error(ui: &mut Ui, pal: &Palette, text: &str) {
    ui.add(
        egui::Label::new(
            RichText::new(format!("⚠ {text}"))
                .size(SUBHEAD)
                .color(pal.red),
        )
        .wrap(),
    );
}

/// An inline confirmation, with an icon so it isn't colour-only.
pub fn ok_line(ui: &mut Ui, pal: &Palette, text: &str) {
    ui.add(
        egui::Label::new(
            RichText::new(format!("✔ {text}"))
                .size(SUBHEAD)
                .color(pal.green),
        )
        .wrap(),
    );
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Info,
    Warning,
    Danger,
}

/// A callout box for explanations and warnings. The icon is drawn, so it looks the same on
/// every platform.
pub fn callout(ui: &mut Ui, pal: &Palette, tone: Tone, text: &str) {
    let color = match tone {
        Tone::Info => pal.blue,
        Tone::Warning => pal.gold,
        Tone::Danger => pal.red,
    };
    egui::Frame::NONE
        .fill(color.gamma_multiply(if pal.is_dark { 0.18 } else { 0.10 }))
        .corner_radius(12)
        .inner_margin(egui::Margin::same(12))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_top(|ui| {
                let (r, _) = ui.allocate_exact_size(Vec2::splat(20.0), Sense::hover());
                let p = ui.painter();
                p.circle_filled(r.center(), 9.0, color);
                p.text(
                    r.center(),
                    Align2::CENTER_CENTER,
                    if tone == Tone::Info { "i" } else { "!" },
                    FontId::proportional(13.0),
                    Color32::WHITE,
                );
                ui.add(egui::Label::new(RichText::new(text).size(SUBHEAD).color(pal.text)).wrap());
            });
        });
}

/// An empty state: icon, title and a line of guidance.
pub fn empty_state(ui: &mut Ui, pal: &Palette, icon: &str, title: &str, body: &str) {
    ui.vertical_centered(|ui| {
        ui.add_space(SPACE_S);
        ui.label(RichText::new(icon).size(30.0).color(pal.muted));
        ui.label(RichText::new(title).size(BODY).strong().color(pal.text));
        ui.add(egui::Label::new(RichText::new(body).size(SUBHEAD).color(pal.muted)).wrap());
        ui.add_space(SPACE_S);
    });
}

/// A status dot, drawn rather than typed so it renders the same everywhere.
pub fn dot(ui: &mut Ui, color: Color32) {
    let (r, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
    ui.painter().circle_filled(r.center(), 4.0, color);
}

/// A long address shown in groups of four so people can compare it character by character.
/// The scheme prefix stays whole, and the first and last groups are emphasised: that's what
/// people check, and what address-poisoning scams imitate, so the whole address is shown.
pub fn address_groups(ui: &mut Ui, pal: &Palette, text: &str) {
    let (prefix, body) = ["xcrstealth1_", "xcr1_", "xcr:"]
        .iter()
        .find_map(|p| text.strip_prefix(p).map(|rest| (*p, rest)))
        .unwrap_or(("", text));
    let chunks: Vec<String> = body
        .as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect();
    let n = chunks.len();
    pal.well_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::new(7.0, 4.0);
            if !prefix.is_empty() {
                ui.label(
                    RichText::new(prefix)
                        .monospace()
                        .size(SUBHEAD + 1.0)
                        .color(pal.muted),
                );
            }
            for (i, c) in chunks.iter().enumerate() {
                let edge = i == 0 || i + 1 == n;
                let t = RichText::new(c).monospace().size(SUBHEAD + 1.0);
                ui.label(if edge {
                    t.strong().color(pal.btn)
                } else {
                    t.color(pal.text)
                });
            }
        });
    });
}

/// A placeholder bar shown while data loads, instead of a "Loading…" label.
pub fn skeleton(ui: &mut Ui, pal: &Palette, width: f32, height: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let t = ui.input(|i| i.time) as f32;
    let a = 0.55 + 0.25 * (t * 2.5).sin();
    ui.painter()
        .rect_filled(rect, 6, pal.border.gamma_multiply(a));
    ui.ctx()
        .request_repaint_after(std::time::Duration::from_millis(50));
}

// ------------------------------------------------------------------------------------------
// Brand
// ------------------------------------------------------------------------------------------

/// The teal-to-blue banner gradient filling `rect`, matching the desktop header.
pub fn gradient(rect: Rect, dark: bool) -> egui::Shape {
    let (a, b) = if dark {
        (
            BANNER_TEAL.gamma_multiply(0.75),
            BANNER_BLUE.gamma_multiply(0.75),
        )
    } else {
        (BANNER_TEAL, BANNER_BLUE)
    };
    let mut mesh = Mesh::default();
    mesh.colored_vertex(rect.left_bottom(), a);
    mesh.colored_vertex(rect.left_top(), lerp(a, b, 0.5));
    mesh.colored_vertex(rect.right_top(), b);
    mesh.colored_vertex(rect.right_bottom(), lerp(a, b, 0.5));
    mesh.add_triangle(0, 1, 2);
    mesh.add_triangle(0, 2, 3);
    egui::Shape::mesh(mesh)
}

fn gradient_circle(rect: Rect) -> egui::Shape {
    let mut mesh = Mesh::default();
    let c = rect.center();
    let r = rect.width() / 2.0;
    mesh.colored_vertex(c, lerp(BANNER_TEAL, BANNER_BLUE, 0.5));
    let n = 32;
    for i in 0..=n {
        let a = i as f32 / n as f32 * std::f32::consts::TAU;
        let p = c + Vec2::angled(a) * r;
        let t = ((p.x - rect.left()) / rect.width()).clamp(0.0, 1.0);
        mesh.colored_vertex(p, lerp(BANNER_TEAL, BANNER_BLUE, t));
        if i > 0 {
            mesh.add_triangle(0, i, i + 1);
        }
    }
    egui::Shape::mesh(mesh)
}

pub fn lerp(a: Color32, b: Color32, t: f32) -> Color32 {
    let m = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgb(m(a.r(), b.r()), m(a.g(), b.g()), m(a.b(), b.b()))
}

/// The Credits double-bar V (an upside-down A) drawn as strokes, since the `∀` glyph isn't
/// in egui's built-in fonts.
pub fn logo(ui: &mut Ui, size: f32, color: Color32) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    paint_logo(ui.painter(), rect, color);
    resp
}

fn paint_logo(p: &egui::Painter, rect: Rect, color: Color32) {
    let size = rect.width();
    let w = size * 0.11;
    let s = Stroke::new(w, color);
    let top_l = rect.left_top() + Vec2::new(size * 0.14, size * 0.12);
    let top_r = rect.right_top() + Vec2::new(-size * 0.14, size * 0.12);
    let bottom = rect.center_bottom() - Vec2::new(0.0, size * 0.1);
    p.line_segment([top_l, bottom], s);
    p.line_segment([top_r, bottom], s);
    for t in [0.36, 0.52] {
        let y = rect.top() + size * t;
        let half = (1.0 - (y - top_l.y) / (bottom.y - top_l.y)) * (top_r.x - top_l.x) / 2.0;
        p.line_segment(
            [
                Pos2::new(rect.center().x - half, y),
                Pos2::new(rect.center().x + half, y),
            ],
            Stroke::new(w * 0.7, color),
        );
    }
}

/// Draws a QR code on a white tile with a quiet zone.
pub fn qr(ui: &mut Ui, qr: Option<&xcr_sdk::QrCode>, size: f32, border: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let p = ui.painter_at(rect);
    p.rect_filled(rect, CornerRadius::same(16), Color32::WHITE);
    p.rect_stroke(
        rect,
        CornerRadius::same(16),
        Stroke::new(1.0_f32, border),
        StrokeKind::Inside,
    );
    let ink = Color32::from_rgb(17, 24, 39);
    let Some(qr) = qr else {
        p.text(
            rect.center(),
            Align2::CENTER_CENTER,
            "No QR",
            FontId::proportional(14.0),
            ink,
        );
        return;
    };
    let n = qr.size();
    let quiet = 3;
    let cell = size / (n + quiet * 2) as f32;
    for y in 0..n {
        for x in 0..n {
            if qr.is_dark(y, x) {
                let min = Pos2::new(
                    rect.min.x + (x + quiet) as f32 * cell,
                    rect.min.y + (y + quiet) as f32 * cell,
                );
                p.rect_filled(
                    Rect::from_min_size(min, Vec2::splat(cell + 0.35)),
                    CornerRadius::ZERO,
                    ink,
                );
            }
        }
    }
}
