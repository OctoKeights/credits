//! The balance card: the one gradient surface on Home.

use egui::{
    Color32, CornerRadius, Margin, Pos2, Rect, Response, Sense, Shape, Stroke, Ui, Vec2,
    WidgetInfo, WidgetType,
};

use super::{Theme, baseline, controls::icon_button_coloured, line};
use crate::{
    BRAND_BLUE, Icon, IconStyle, ON_GRADIENT, TextRole, Weight, gradient_rounded, lerp, radius,
    space,
};

/// A labelled round button under the balance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuickAction {
    pub icon: Icon,
    pub label: &'static str,
}

impl QuickAction {
    pub const SEND: Self = Self {
        icon: Icon::Send,
        label: "Send",
    };
    pub const RECEIVE: Self = Self {
        icon: Icon::Receive,
        label: "Receive",
    };
    pub const SWAP: Self = Self {
        icon: Icon::Swap,
        label: "Swap",
    };
    pub const SCAN: Self = Self {
        icon: Icon::Scan,
        label: "Scan",
    };
    /// Send, Receive, Swap, Scan.
    pub const HOME: [Self; 4] = [Self::SEND, Self::RECEIVE, Self::SWAP, Self::SCAN];
}

/// What happened on a [`BalanceCard`].
pub struct BalanceCardResponse {
    pub response: Response,
    /// Index into the card's quick actions of the one pressed this frame.
    pub action: Option<usize>,
    /// The hide-balance eye was pressed (the card has already flipped `hidden`).
    pub hide_toggled: bool,
}

/// The total in XCR (Display), the fiat estimate under it, available vs. in vault, the
/// hide-balance eye, and the quick actions as labelled round buttons.
#[must_use]
#[derive(Clone, Copy, Debug)]
pub struct BalanceCard<'a> {
    label: &'a str,
    amount: &'a str,
    unit: &'a str,
    fiat: Option<&'a str>,
    breakdown: &'a [(&'a str, &'a str)],
    actions: &'a [QuickAction],
}

/// What hidden figures look like.
const HIDDEN: &str = "••••••";

impl<'a> BalanceCard<'a> {
    /// `amount` is formatted by the caller ("1,284.52"); `unit` is shown smaller ("XCR").
    pub fn new(amount: &'a str, unit: &'a str) -> Self {
        Self {
            label: "Total balance",
            amount,
            unit,
            fiat: None,
            breakdown: &[],
            actions: &QuickAction::HOME,
        }
    }

    /// The caption over the amount (default "Total balance").
    pub fn label(mut self, label: &'a str) -> Self {
        self.label = label;
        self
    }

    /// The estimate in the person's currency: "≈ $1,312.40".
    pub fn fiat(mut self, fiat: &'a str) -> Self {
        self.fiat = Some(fiat);
        self
    }

    /// Label / value pairs under the total: `[("Available", "1,034.52 XCR"), ("In vault", …)]`.
    pub fn breakdown(mut self, pairs: &'a [(&'a str, &'a str)]) -> Self {
        self.breakdown = pairs;
        self
    }

    /// The quick actions (default [`QuickAction::HOME`]); empty for none.
    pub fn actions(mut self, actions: &'a [QuickAction]) -> Self {
        self.actions = actions;
        self
    }

    pub fn show(self, ui: &mut Ui, theme: &Theme, hidden: &mut bool) -> BalanceCardResponse {
        let pal = &theme.pal;
        let d = theme.density;
        let shadow_slot = ui.painter().add(Shape::Noop);
        let bg_slot = ui.painter().add(Shape::Noop);
        let mut action = None;
        let mut hide_toggled = false;
        let white = ON_GRADIENT;

        let out = egui::Frame::NONE
            .inner_margin(Margin::same(space::LG as i8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing = Vec2::new(space::XS, space::XXS);

                // Caption and the eye.
                ui.horizontal(|ui| {
                    ui.label(
                        TextRole::Subhead
                            .text(self.label)
                            .font(TextRole::Subhead.font_weighted(Weight::Medium))
                            .color(white),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let icon = if *hidden { Icon::Show } else { Icon::Hide };
                        let hover = Color32::from_white_alpha(40);
                        if icon_button_coloured(ui, theme, icon, white, hover).clicked() {
                            *hidden = !*hidden;
                            hide_toggled = true;
                        }
                    });
                });

                // The amount, with the unit on the same baseline.
                let amount = if *hidden { HIDDEN } else { self.amount };
                let big = line(
                    ui,
                    amount,
                    TextRole::Display.font(),
                    white,
                    ui.available_width(),
                );
                let unit = line(
                    ui,
                    self.unit,
                    TextRole::Title2.font_weighted(Weight::Medium),
                    white,
                    f32::INFINITY,
                );
                let w = big.size().x + space::XS + unit.size().x;
                let (r, _) = ui.allocate_exact_size(Vec2::new(w, big.size().y), Sense::hover());
                let base = r.top() + baseline(&big);
                let unit_pos =
                    Pos2::new(r.left() + big.size().x + space::XS, base - baseline(&unit));
                ui.painter().galley(r.min, big, white);
                ui.painter().galley(unit_pos, unit, white);

                if let Some(f) = self.fiat {
                    let f = if *hidden { HIDDEN } else { f };
                    ui.label(TextRole::Body.text(f).color(white));
                }

                if !self.breakdown.is_empty() {
                    ui.add_space(space::SM);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = space::XL;
                        for (label, value) in self.breakdown {
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 0.0;
                                ui.label(TextRole::Caption.text(*label).color(white));
                                let v = if *hidden { HIDDEN } else { value };
                                ui.label(
                                    TextRole::Subhead
                                        .text(v)
                                        .font(TextRole::Subhead.font_weighted(Weight::Semibold))
                                        .color(white),
                                );
                            });
                        }
                    });
                }

                if !self.actions.is_empty() {
                    ui.add_space(space::MD);
                    let n = self.actions.len();
                    let col_w = ui.available_width() / n as f32;
                    let dia = d.quick_action();
                    let label_h = 18.0;
                    let h = dia + space::XS + label_h;
                    let (row, _) =
                        ui.allocate_exact_size(Vec2::new(ui.available_width(), h), Sense::hover());
                    for (i, qa) in self.actions.iter().enumerate() {
                        let col = Rect::from_min_size(
                            Pos2::new(row.left() + col_w * i as f32, row.top()),
                            Vec2::new(col_w, h),
                        );
                        let r = ui.interact(col, row_id(ui, i), Sense::click());
                        let c = Pos2::new(col.center().x, col.top() + dia / 2.0);
                        let fill = if r.hovered() || r.is_pointer_button_down_on() {
                            lerp(Color32::WHITE, pal.primary_soft, 0.9)
                        } else {
                            Color32::WHITE
                        };
                        let painter = ui.painter();
                        painter.circle_filled(c, dia / 2.0, fill);
                        qa.icon
                            .paint(painter, c, d.icon(), BRAND_BLUE, IconStyle::Regular);
                        let g = line(
                            ui,
                            qa.label,
                            TextRole::Caption.font_weighted(Weight::Semibold),
                            white,
                            col_w,
                        );
                        let pos = Pos2::new(
                            col.center().x - g.size().x / 2.0,
                            col.top() + dia + space::XS,
                        );
                        ui.painter().galley(pos, g, white);
                        if r.hovered() {
                            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                        }
                        if r.has_focus() {
                            let ring = Rect::from_center_size(c, Vec2::splat(dia));
                            ui.painter().rect_stroke(
                                ring.expand(3.0),
                                CornerRadius::same(radius::PILL),
                                Stroke::new(2.0_f32, white),
                                egui::StrokeKind::Outside,
                            );
                        }
                        if r.clicked() {
                            action = Some(i);
                        }
                        let label = qa.label;
                        r.widget_info(|| WidgetInfo::labeled(WidgetType::Button, true, label));
                    }
                }
            });

        let rect = out.response.rect;
        let cr = CornerRadius::same(radius::BALANCE_CARD);
        ui.painter()
            .set(shadow_slot, pal.card_shadow().as_shape(rect, cr));
        ui.painter()
            .set(bg_slot, gradient_rounded(rect, radius::BALANCE_CARD, true));
        let label = format!(
            "{}: {} {}",
            self.label,
            if *hidden { "hidden" } else { self.amount },
            self.unit
        );
        out.response
            .widget_info(|| WidgetInfo::labeled(WidgetType::Label, true, &label));
        BalanceCardResponse {
            response: out.response,
            action,
            hide_toggled,
        }
    }
}

fn row_id(ui: &Ui, i: usize) -> egui::Id {
    ui.id().with(("xcr-quick-action", i))
}
