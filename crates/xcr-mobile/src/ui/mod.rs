//! Touch-first egui UI shared by Android and iOS.
//!
//! Layout is a classic mobile shell: a gradient header, one scrolling screen, and a bottom tab
//! bar (Wallet · Send · Receive · Trade · Invest) with Settings behind the gear. Anything that
//! signs a transaction goes through a review sheet first, so a stray tap never moves money.

mod invest;
mod onboarding;
mod receive;
mod send;
mod settings;
mod theme;
mod trade;
mod wallet;
mod widgets;

use std::sync::Arc;
use std::time::Duration;

use egui::{Color32, Id, RichText};

use crate::core::{Command, Controller, Snapshot};
use crate::runner::Insets;
use theme::Palette;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    Wallet,
    Send,
    Receive,
    Trade,
    Invest,
    Settings,
}

impl Tab {
    const BAR: [(Tab, &'static str, &'static str); 5] = [
        (Tab::Wallet, "💰", "Wallet"),
        (Tab::Send, "⬆", "Send"),
        (Tab::Receive, "⬇", "Receive"),
        (Tab::Trade, "🔀", "Trade"),
        (Tab::Invest, "📈", "Invest"),
    ];
}

/// A confirmation sheet shown before anything is signed.
pub struct Review {
    title: String,
    lines: Vec<(String, String)>,
    warning: Option<String>,
    confirm: String,
    command: Option<Command>,
}

impl Review {
    fn new(title: impl Into<String>, confirm: impl Into<String>, command: Command) -> Self {
        Self {
            title: title.into(),
            lines: Vec::new(),
            warning: None,
            confirm: confirm.into(),
            command: Some(command),
        }
    }

    fn line(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.lines.push((k.into(), v.into()));
        self
    }

    fn warn(mut self, w: impl Into<String>) -> Self {
        let w = w.into();
        self.warning = Some(match self.warning.take() {
            Some(prev) => format!("{prev}\n{w}"),
            None => w,
        });
        self
    }
}

pub struct MobileApp {
    ctrl: Controller,
    tab: Tab,
    applied_dark: Option<bool>,
    review: Option<Review>,
    onboarding: onboarding::State,
    send: send::State,
    receive: receive::State,
    trade: trade::State,
    invest: invest::State,
    settings: settings::State,
}

impl MobileApp {
    pub fn new(ctx: &egui::Context, ctrl: Controller) -> Self {
        let dark = ctrl.snapshot().dark_mode;
        theme::apply(ctx, dark);
        Self {
            ctrl,
            tab: Tab::Wallet,
            applied_dark: Some(dark),
            review: None,
            onboarding: Default::default(),
            send: Default::default(),
            receive: Default::default(),
            trade: Default::default(),
            invest: Default::default(),
            settings: Default::default(),
        }
    }

    pub fn set_foreground(&self, fg: bool) {
        self.ctrl.set_foreground(fg);
    }

    /// The colour behind everything, used to clear the surface.
    pub fn background(&self) -> Color32 {
        Palette::for_mode(self.applied_dark.unwrap_or(false)).bg
    }

    /// Draws one frame. `back` is true when the system back button (Android) was pressed.
    pub fn ui(&mut self, ctx: &egui::Context, insets: Insets, back: bool) {
        let snap = self.ctrl.snapshot();
        if self.applied_dark != Some(snap.dark_mode) {
            theme::apply(ctx, snap.dark_mode);
            self.applied_dark = Some(snap.dark_mode);
        }
        let pal = Palette::for_mode(snap.dark_mode);

        // Leaving the unlocked area drops any half-finished review.
        if !snap.ready() {
            self.review = None;
        }

        let escape = ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape));
        if back || escape {
            if self.review.is_some() {
                self.review = None;
            } else if self.tab != Tab::Wallet {
                self.tab = Tab::Wallet;
            }
        }

        if !snap.ready() || !snap.backup_confirmed {
            self.onboarding_shell(ctx, &snap, &pal, insets);
        } else {
            self.main_shell(ctx, &snap, &pal, insets);
        }
        self.toast(ctx, &snap, &pal, insets);
        self.review_sheet(ctx, &snap, &pal);
    }

    fn onboarding_shell(
        &mut self,
        ctx: &egui::Context,
        snap: &Snapshot,
        pal: &Palette,
        insets: Insets,
    ) {
        egui::CentralPanel::default()
            .frame(
                egui::Frame::NONE
                    .fill(pal.bg)
                    .inner_margin(margins(insets, 20.0, 20.0)),
            )
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    onboarding::show(ui, pal, snap, &self.ctrl, &mut self.onboarding);
                });
            });
    }

    fn main_shell(
        &mut self,
        ctx: &egui::Context,
        snap: &Arc<Snapshot>,
        pal: &Palette,
        insets: Insets,
    ) {
        self.header(ctx, snap, pal, insets);
        self.tab_bar(ctx, pal, insets);

        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(pal.bg).inner_margin(egui::Margin {
                left: (insets.left + 14.0) as i8,
                right: (insets.right + 14.0) as i8,
                top: 12,
                bottom: 8,
            }))
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt(self.tab as u8)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let mut nav = None;
                        let review = match self.tab {
                            Tab::Wallet => {
                                wallet::show(ui, pal, snap, &mut nav);
                                None
                            }
                            Tab::Send => send::show(ui, pal, snap, &mut self.send),
                            Tab::Receive => {
                                receive::show(ui, pal, snap, &self.ctrl, &mut self.receive);
                                None
                            }
                            Tab::Trade => trade::show(ui, pal, snap, &self.ctrl, &mut self.trade),
                            Tab::Invest => {
                                invest::show(ui, pal, snap, &self.ctrl, &mut self.invest)
                            }
                            Tab::Settings => {
                                settings::show(ui, pal, snap, &self.ctrl, &mut self.settings);
                                None
                            }
                        };
                        if let Some(r) = review {
                            self.review = Some(r);
                        }
                        if let Some(t) = nav {
                            self.tab = t;
                        }
                        ui.add_space(24.0);
                    });
            });
    }

    fn header(&mut self, ctx: &egui::Context, snap: &Snapshot, pal: &Palette, insets: Insets) {
        egui::TopBottomPanel::top("header")
            .frame(egui::Frame::NONE)
            .show_separator_line(false)
            .show(ctx, |ui| {
                let slot = ui.painter().add(egui::Shape::Noop);
                let inner = egui::Frame::NONE
                    .inner_margin(egui::Margin {
                        left: (insets.left + 16.0) as i8,
                        right: (insets.right + 12.0) as i8,
                        top: (insets.top + 10.0) as i8,
                        bottom: 12,
                    })
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            widgets::logo(ui, 24.0, Color32::WHITE);
                            ui.label(
                                RichText::new("Credits")
                                    .size(21.0)
                                    .strong()
                                    .color(Color32::WHITE),
                            );
                            let (dot, txt) = if snap.online {
                                (pal.green, snap.network.label())
                            } else {
                                (theme::YELLOW, "Connecting…")
                            };
                            ui.label(RichText::new("•").size(18.0).color(dot));
                            ui.label(RichText::new(txt).size(13.5).color(Color32::WHITE));

                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    let gear = ui.add(
                                        egui::Button::new(
                                            RichText::new("⚙").size(20.0).color(Color32::WHITE),
                                        )
                                        .frame(false)
                                        .min_size(egui::vec2(theme::TOUCH, theme::TOUCH)),
                                    );
                                    if gear.clicked() {
                                        self.tab = if self.tab == Tab::Settings {
                                            Tab::Wallet
                                        } else {
                                            Tab::Settings
                                        };
                                    }
                                    let eye_col = if snap.hide_figures {
                                        Color32::from_white_alpha(110)
                                    } else {
                                        Color32::WHITE
                                    };
                                    let eye_btn = ui.add(
                                        egui::Button::new(
                                            RichText::new("👁").size(19.0).color(eye_col),
                                        )
                                        .frame(false)
                                        .min_size(egui::vec2(theme::TOUCH, theme::TOUCH)),
                                    );
                                    if eye_btn.clicked() {
                                        self.ctrl.send(Command::SetHideFigures(!snap.hide_figures));
                                    }
                                },
                            );
                        });
                    });
                // Paint the gradient under the header, edge to edge and up under the status bar.
                let r = inner.response.rect;
                let full = egui::Rect::from_x_y_ranges(ui.max_rect().x_range(), r.y_range());
                ui.painter().set(slot, widgets::gradient(full, pal.is_dark));
            });
    }

    fn tab_bar(&mut self, ctx: &egui::Context, pal: &Palette, insets: Insets) {
        egui::TopBottomPanel::bottom("tabs")
            .frame(
                egui::Frame::NONE
                    .fill(pal.card)
                    .stroke(egui::Stroke::new(1.0_f32, pal.border))
                    .inner_margin(egui::Margin {
                        left: insets.left as i8,
                        right: insets.right as i8,
                        top: 4,
                        bottom: (insets.bottom + 4.0) as i8,
                    }),
            )
            .show_separator_line(false)
            .show(ctx, |ui| {
                let w = ui.available_width() / Tab::BAR.len() as f32;
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    for (tab, icon, label) in Tab::BAR {
                        let on = self.tab == tab;
                        let col = if on { pal.btn } else { pal.muted };
                        let (rect, resp) =
                            ui.allocate_exact_size(egui::vec2(w, 54.0), egui::Sense::click());
                        let p = ui.painter();
                        p.text(
                            rect.center() - egui::vec2(0.0, 9.0),
                            egui::Align2::CENTER_CENTER,
                            icon,
                            egui::FontId::proportional(20.0),
                            col,
                        );
                        p.text(
                            rect.center() + egui::vec2(0.0, 14.0),
                            egui::Align2::CENTER_CENTER,
                            label,
                            egui::FontId::proportional(12.0),
                            col,
                        );
                        if resp.clicked() {
                            self.tab = tab;
                        }
                    }
                });
            });
    }

    fn toast(&mut self, ctx: &egui::Context, snap: &Snapshot, pal: &Palette, insets: Insets) {
        let busy = snap.busy.as_deref();
        let toast = snap
            .toast
            .as_ref()
            .filter(|(_, _, at)| at.elapsed() < Duration::from_secs(5));
        if busy.is_none() && toast.is_none() {
            return;
        }
        if let Some((_, _, at)) = toast {
            ctx.request_repaint_after(Duration::from_secs(5).saturating_sub(at.elapsed()));
        }
        let bottom = insets.bottom + 76.0;
        egui::Area::new(Id::new("toast"))
            .order(egui::Order::Foreground)
            .anchor(egui::Align2::CENTER_BOTTOM, egui::vec2(0.0, -bottom))
            .show(ctx, |ui| {
                let width =
                    (ctx.screen_rect().width() - 32.0 - insets.left - insets.right).max(200.0);
                ui.set_max_width(width);
                let (text, fill) = match (busy, toast) {
                    (Some(b), _) => (b.to_owned(), pal.card),
                    (None, Some((t, ok, _))) => {
                        (t.clone(), if *ok { pal.btn_green } else { pal.btn_red })
                    }
                    (None, None) => return,
                };
                let txt_col = if busy.is_some() {
                    pal.text
                } else {
                    Color32::WHITE
                };
                let r = egui::Frame::NONE
                    .fill(fill)
                    .stroke(egui::Stroke::new(1.0_f32, pal.border))
                    .corner_radius(12)
                    .inner_margin(egui::Margin::symmetric(14, 12))
                    .show(ui, |ui| {
                        ui.set_width(width - 28.0);
                        ui.horizontal(|ui| {
                            if busy.is_some() {
                                ui.add(egui::Spinner::new().size(18.0));
                            }
                            ui.add(egui::Label::new(RichText::new(text).color(txt_col)).wrap());
                        });
                    });
                if busy.is_none() && r.response.interact(egui::Sense::click()).clicked() {
                    self.ctrl.send(Command::DismissToast);
                }
            });
    }

    fn review_sheet(&mut self, ctx: &egui::Context, snap: &Snapshot, pal: &Palette) {
        let Some(review) = self.review.as_mut() else {
            return;
        };
        let mut close = false;
        let modal = egui::Modal::new(Id::new("review")).show(ctx, |ui| {
            ui.set_width((ctx.screen_rect().width() - 48.0).clamp(260.0, 440.0));
            ui.label(RichText::new(&review.title).size(20.0).strong());
            ui.add_space(4.0);
            pal.well_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                for (k, v) in &review.lines {
                    ui.label(RichText::new(k).size(13.0).color(pal.muted));
                    ui.add(egui::Label::new(RichText::new(v).strong()).wrap());
                    ui.add_space(2.0);
                }
            });
            if let Some(w) = &review.warning {
                ui.label(RichText::new(w).size(13.5).color(pal.gold));
            }
            ui.add_space(6.0);
            let can = snap.busy.is_none();
            if widgets::primary(ui, pal, &review.confirm, can).clicked()
                && let Some(cmd) = review.command.take()
            {
                self.ctrl.send(cmd);
                close = true;
            }
            if widgets::secondary(ui, "Cancel").clicked() {
                close = true;
            }
        });
        if close || modal.should_close() {
            self.review = None;
        }
    }
}

fn margins(insets: Insets, h: f32, v: f32) -> egui::Margin {
    egui::Margin {
        left: (insets.left + h) as i8,
        right: (insets.right + h) as i8,
        top: (insets.top + v) as i8,
        bottom: (insets.bottom + v) as i8,
    }
}

#[cfg(test)]
mod tests {
    /// Every non-ASCII character in the UI must exist in egui's built-in fonts, or it renders
    /// as an empty box on the phone.
    #[test]
    fn every_ui_glyph_is_in_the_bundled_fonts() {
        let sources = [
            include_str!("mod.rs"),
            include_str!("invest.rs"),
            include_str!("onboarding.rs"),
            include_str!("receive.rs"),
            include_str!("send.rs"),
            include_str!("settings.rs"),
            include_str!("trade.rs"),
            include_str!("wallet.rs"),
            include_str!("widgets.rs"),
            include_str!("../core/controller.rs"),
            include_str!("../../../xcr-sdk/src/recipient.rs"),
            include_str!("../core/mod.rs"),
        ];
        let ctx = egui::Context::default();
        let _ = ctx.run(Default::default(), |_| {});
        let font = egui::FontId::proportional(16.0);
        let mut missing: Vec<char> = sources
            .iter()
            .flat_map(|s| {
                s.lines()
                    // Doc comments never reach the screen.
                    .filter(|l| !l.trim_start().starts_with("//"))
                    .flat_map(str::chars)
                    .collect::<Vec<_>>()
            })
            .filter(|c| !c.is_ascii() && *c != '\u{200d}')
            .filter(|c| !ctx.fonts(|f| f.has_glyph(&font, *c)))
            .collect();
        missing.sort_unstable();
        missing.dedup();
        assert!(
            missing.is_empty(),
            "glyphs missing from egui fonts: {missing:?}"
        );
    }
}
