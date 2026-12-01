//! The Credits Desktop shell (`docs/DESIGN.md` §9): a grouped left sidebar (240 px, or 72 px
//! of icons when collapsed), a top bar with search and the command palette (Ctrl+K), the
//! network and sync pill, hide balances and lock, and the screen in the middle.
//!
//! [`DesktopUi`] holds everything the screens remember between frames and draws a whole frame
//! from a [`UiSnapshot`]. It never talks to the node itself: commands go to the backend through
//! [`Host::cmd_tx`], and the two things that need the unlocked seed go through [`Secrets`]. That
//! keeps the whole UI drawable in tests.

use std::path::Path;
use std::sync::mpsc::Sender;
use std::time::Duration;

use eframe::egui::{
    self, Align, Align2, CornerRadius, Id, Key, KeyboardShortcut, Layout, Modifiers, Pos2, Rect,
    Sense, Stroke, StrokeKind, Ui, Vec2, WidgetInfo, WidgetType,
};
use xcr_ui::{Icon, IconStyle, Palette, StatusChip, TextRole, Theme, Tone, Weight, radius, space};

use crate::backend::{ActiveNetworkMode, UiSnapshot, UserCommand, mask_figures_in_line};
use crate::kit;
use crate::nav::{self, Action, GROUPS, Screen, Target};
use crate::review;
use crate::screens;
use crate::updater::AutoUpdateStatus;

/// Sidebar widths (§9).
pub const SIDEBAR_WIDTH: f32 = 240.0;
pub const SIDEBAR_COLLAPSED: f32 = 72.0;
/// The top bar's height.
const TOP_BAR: f32 = 64.0;
/// Content wider than this is centred, so lines and cards don't stretch across huge windows.
const CONTENT_MAX: f32 = 1440.0;

/// What needs the unlocked seed. The real app answers from the backend; tests answer `None`.
pub trait Secrets {
    /// The 24 words and the printable backup card, while unlocked.
    fn recovery_words(&self) -> Option<(String, String)>;
    /// A proof that this wallet owns its address, for an exchange's `challenge`.
    fn prove_ownership(&self, challenge: &str) -> Option<Result<String, String>>;
}

impl Secrets for crate::backend::DesktopController {
    fn recovery_words(&self) -> Option<(String, String)> {
        self.export_mnemonic_if_unlocked()
    }

    fn prove_ownership(&self, challenge: &str) -> Option<Result<String, String>> {
        self.prove_ownership_if_unlocked(challenge)
            .map(|r| r.map_err(|e| e.to_string()))
    }
}

/// No seed to hand: tests and screenshots.
#[cfg(test)]
pub struct NoSecrets;

#[cfg(test)]
impl Secrets for NoSecrets {
    fn recovery_words(&self) -> Option<(String, String)> {
        None
    }

    fn prove_ownership(&self, _challenge: &str) -> Option<Result<String, String>> {
        None
    }
}

/// What the UI talks to.
pub struct Host<'a> {
    pub cmd_tx: &'a Sender<UserCommand>,
    pub app_dir: &'a Path,
    pub secrets: &'a dyn Secrets,
}

impl Host<'_> {
    pub fn send(&self, cmd: UserCommand) {
        let _ = self.cmd_tx.send(cmd);
    }
}

/// What every screen gets: the theme, the snapshot, the host, and a way to ask to go somewhere.
pub struct Cx<'a> {
    pub th: Theme,
    pub snap: &'a UiSnapshot,
    pub host: &'a Host<'a>,
    /// Set by a screen to move to another screen after this frame.
    pub go: Option<Target>,
}

impl Cx<'_> {
    pub fn send(&self, cmd: UserCommand) {
        self.host.send(cmd);
    }
}

#[derive(Default)]
struct CommandPalette {
    open: bool,
    query: String,
    selected: usize,
    just_opened: bool,
}

/// Everything the UI remembers between frames.
pub struct DesktopUi {
    pub screen: Screen,
    pub sidebar_collapsed: bool,
    palette: CommandPalette,
    pub onboarding: screens::onboarding::OnboardingUi,
    pub home: screens::home::HomeUi,
    pub pay: screens::pay::PayUi,
    pub trade: crate::exchange::ExchangeUiState,
    pub trade_segment: usize,
    pub grow: screens::grow::GrowUi,
    pub together: crate::together_tab::TogetherUi,
    pub ownership: screens::ownership::OwnershipScreenUi,
    pub security: screens::security::SecurityUi,
    pub settings: screens::settings::SettingsUi,
    pub advanced: screens::advanced::AdvancedUi,
    /// Family pockets and recovery contacts (Security) and the vault guardian (Grow).
    pub family: crate::family_tab::FamilyUi,
}

impl DesktopUi {
    pub fn new(start: Target) -> Self {
        let mut ui = Self {
            screen: Screen::Home,
            sidebar_collapsed: false,
            palette: CommandPalette::default(),
            onboarding: Default::default(),
            home: Default::default(),
            pay: Default::default(),
            trade: Default::default(),
            trade_segment: 0,
            grow: Default::default(),
            together: Default::default(),
            ownership: Default::default(),
            security: Default::default(),
            settings: Default::default(),
            advanced: Default::default(),
            family: Default::default(),
        };
        ui.go(start);
        ui
    }

    /// Opens `t`'s screen and segment.
    pub fn go(&mut self, t: Target) {
        self.screen = t.screen;
        if let Some(seg) = t.segment {
            match t.screen {
                Screen::Pay => self.pay.segment = seg,
                Screen::Trade => self.trade_segment = seg,
                Screen::Grow => self.grow.segment = seg,
                _ => {}
            }
        }
    }

    /// Draws one frame.
    pub fn show(&mut self, ctx: &egui::Context, snap: &UiSnapshot, host: &Host) {
        let pal = Palette::for_mode(snap.dark_mode);
        let th = kit::theme(&pal).with_reduce_motion(reduce_motion(ctx));
        let ready = snap.initialized && snap.onboarding_done && !snap.locked;
        let mut cx = Cx {
            th,
            snap,
            host,
            go: None,
        };

        if !ready {
            egui::CentralPanel::default()
                .frame(egui::Frame::NONE.fill(pal.bg))
                .show(ctx, |ui| {
                    screens::onboarding::show(ui, &mut cx, &mut self.onboarding);
                });
            show_toast(ctx, &th, snap);
            return;
        }

        self.shortcuts(ctx, &cx);
        self.sidebar(ctx, &mut cx);
        self.top_bar(ctx, &mut cx);

        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(pal.bg))
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt(("content", self.screen))
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let gutter = if ui.available_width() > 1100.0 {
                            space::DESKTOP_GUTTER_WIDE
                        } else {
                            space::DESKTOP_GUTTER
                        };
                        let full = ui.available_width();
                        let w = (full - 2.0 * gutter).min(CONTENT_MAX);
                        let side = ((full - w) / 2.0).max(gutter);
                        ui.add_space(space::XL);
                        ui.horizontal_top(|ui| {
                            ui.add_space(side);
                            ui.vertical(|ui| {
                                ui.set_width(w);
                                self.screen_body(ui, &mut cx);
                                ui.add_space(space::HUGE);
                            });
                        });
                    });
            });

        review::show(ctx, &th.pal, host.cmd_tx);
        self.command_palette(ctx, &mut cx);
        show_toast(ctx, &th, snap);

        if let Some(t) = cx.go.take() {
            self.go(t);
        }
    }

    fn screen_body(&mut self, ui: &mut Ui, cx: &mut Cx) {
        use screens::*;
        match self.screen {
            Screen::Home => home::show(ui, cx, &mut self.home),
            Screen::Activity => activity::show(ui, cx),
            Screen::Pay => pay::show(ui, cx, &mut self.pay),
            Screen::Trade => trade::show(ui, cx, &mut self.trade, &mut self.trade_segment),
            Screen::Grow => grow::show(ui, cx, &mut self.grow, &mut self.trade, &mut self.family),
            Screen::Together => together::show(ui, cx, &mut self.together),
            Screen::Ownership => ownership::show(ui, cx, &mut self.ownership),
            Screen::Mining => mining::show(ui, cx),
            Screen::Node => node::show(ui, cx, &mut self.pay.offline),
            Screen::Security => security::show(ui, cx, &mut self.security, &mut self.family),
            Screen::Settings => settings::show(ui, cx, &mut self.settings),
            Screen::Advanced => advanced::show(ui, cx, &mut self.advanced),
        }
    }

    /// Ctrl+K, Ctrl+B, Ctrl+Shift+H, Ctrl+L and Ctrl+1 … Ctrl+9 (⌘ on a Mac).
    fn shortcuts(&mut self, ctx: &egui::Context, cx: &Cx) {
        let cmd = Modifiers::COMMAND;
        let shift = Modifiers::COMMAND | Modifiers::SHIFT;
        let consume = |m: Modifiers, k: Key| {
            ctx.input_mut(|i| i.consume_shortcut(&KeyboardShortcut::new(m, k)))
        };
        if consume(cmd, Key::K) {
            self.palette.open = !self.palette.open;
            self.palette.just_opened = self.palette.open;
            self.palette.query.clear();
            self.palette.selected = 0;
        }
        if review::is_open(ctx) || self.palette.open {
            return;
        }
        if consume(cmd, Key::B) {
            self.run(Action::ToggleSidebar, cx);
        }
        if consume(shift, Key::H) {
            self.run(Action::ToggleHideBalances, cx);
        }
        if consume(cmd, Key::L) {
            self.run(Action::Lock, cx);
        }
        let digits = [
            Key::Num1,
            Key::Num2,
            Key::Num3,
            Key::Num4,
            Key::Num5,
            Key::Num6,
            Key::Num7,
            Key::Num8,
            Key::Num9,
        ];
        for (i, k) in digits.into_iter().enumerate() {
            if consume(cmd, k) {
                self.go(Target::screen(Screen::ALL[i]));
            }
        }
    }

    fn run(&mut self, action: Action, cx: &Cx) {
        let snap = cx.snap;
        match action {
            Action::Go(t) => self.go(t),
            Action::ToggleHideBalances => cx.send(UserCommand::SetHideFigures(!snap.hide_figures)),
            Action::Lock => {
                if snap.encrypted_on_disk {
                    cx.send(UserCommand::LockWallet);
                } else {
                    self.go(Target::screen(Screen::Security));
                }
            }
            Action::ToggleTheme => cx.send(UserCommand::SetDarkMode(!snap.dark_mode)),
            Action::ToggleEarning => cx.send(UserCommand::SetEarningEnabled(!snap.earning_enabled)),
            Action::ToggleSidebar => self.sidebar_collapsed = !self.sidebar_collapsed,
            Action::CheckForUpdates => cx.send(UserCommand::CheckForUpdatesNow),
        }
    }

    // -----------------------------------------------------------------------------------------
    // Sidebar
    // -----------------------------------------------------------------------------------------

    fn sidebar(&mut self, ctx: &egui::Context, cx: &mut Cx) {
        let th = cx.th;
        let pal = th.pal;
        let collapsed = self.sidebar_collapsed;
        let width = if collapsed {
            SIDEBAR_COLLAPSED
        } else {
            SIDEBAR_WIDTH
        };
        egui::SidePanel::left("sidebar")
            .exact_width(width)
            .resizable(false)
            .show_separator_line(false)
            .frame(
                egui::Frame::NONE
                    .fill(pal.surface)
                    .inner_margin(egui::Margin::symmetric(space::SM as i8, 0)),
            )
            .show(ctx, |ui| {
                // The hairline on the right edge, not a box around the panel.
                let full = ui.max_rect().expand2(Vec2::new(space::SM, 0.0));
                ui.painter().line_segment(
                    [full.right_top(), full.right_bottom()],
                    Stroke::new(1.0_f32, pal.border),
                );

                // Brand
                let (r, _) = ui
                    .allocate_exact_size(Vec2::new(ui.available_width(), TOP_BAR), Sense::hover());
                let mark = Rect::from_center_size(
                    Pos2::new(
                        if collapsed {
                            r.center().x
                        } else {
                            r.left() + 20.0
                        },
                        r.center().y,
                    ),
                    Vec2::splat(32.0),
                );
                xcr_ui::paint_mark(ui.painter(), mark);
                if !collapsed {
                    ui.painter().text(
                        Pos2::new(mark.right() + space::SM, r.center().y),
                        Align2::LEFT_CENTER,
                        "Credits",
                        TextRole::Headline.font(),
                        pal.text,
                    );
                }

                let footer_h = if collapsed { 100.0 } else { 60.0 };
                let list_h = (ui.available_height() - footer_h).max(120.0);
                egui::ScrollArea::vertical()
                    .id_salt("sidebar_list")
                    .max_height(list_h)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        for (gi, g) in GROUPS.iter().enumerate() {
                            if collapsed {
                                if gi > 0 {
                                    kit::divider(ui, &th);
                                }
                            } else {
                                ui.add_space(if gi == 0 { 0.0 } else { space::SM });
                                let (r, _) = ui.allocate_exact_size(
                                    Vec2::new(ui.available_width(), 24.0),
                                    Sense::hover(),
                                );
                                ui.painter().text(
                                    Pos2::new(r.left() + space::SM, r.center().y),
                                    Align2::LEFT_CENTER,
                                    g.title,
                                    TextRole::Caption.font(),
                                    pal.text_faint,
                                );
                            }
                            for s in g.screens {
                                if nav_item(ui, &th, *s, self.screen == *s, collapsed).clicked() {
                                    cx.go = Some(Target::screen(*s));
                                }
                            }
                        }
                    });

                // Footer: earning state and the collapse switch.
                ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
                    ui.add_space(space::XS);
                    let snap = cx.snap;
                    let (tone, icon, words) = if snap.earning_enabled {
                        (Tone::Success, Icon::Earn, "Earning")
                    } else {
                        (Tone::Neutral, Icon::Held, "Earning paused")
                    };
                    let (fold_icon, fold_tip) = if collapsed {
                        (Icon::Forward, "Expand the sidebar (Ctrl+B)")
                    } else {
                        (Icon::Back, "Collapse the sidebar (Ctrl+B)")
                    };
                    let mut open_mining = false;
                    let mut fold = false;
                    if collapsed {
                        ui.vertical_centered(|ui| {
                            fold = kit::icon_action(ui, &th, fold_icon, fold_tip).clicked();
                            open_mining = kit::icon_action(ui, &th, icon, words).clicked();
                        });
                    } else {
                        ui.horizontal(|ui| {
                            ui.add_space(space::XS);
                            let r = StatusChip::new(tone, icon, words).show(ui, &th);
                            let r = ui.interact(r.rect, Id::new("sidebar_earning"), Sense::click());
                            if r.hovered() {
                                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                            }
                            open_mining = r.on_hover_text("Open Mining and proving").clicked();
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                fold = kit::icon_action(ui, &th, fold_icon, fold_tip).clicked();
                            });
                        });
                    }
                    if open_mining {
                        cx.go = Some(Target::screen(Screen::Mining));
                    }
                    if fold {
                        self.sidebar_collapsed = !collapsed;
                    }
                    kit::divider(ui, &th);
                });
            });
    }

    // -----------------------------------------------------------------------------------------
    // Top bar
    // -----------------------------------------------------------------------------------------

    fn top_bar(&mut self, ctx: &egui::Context, cx: &mut Cx) {
        let th = cx.th;
        let pal = th.pal;
        let snap = cx.snap;
        egui::TopBottomPanel::top("top_bar")
            .exact_height(TOP_BAR)
            .show_separator_line(false)
            .frame(
                egui::Frame::NONE
                    .fill(pal.bg)
                    .inner_margin(egui::Margin::symmetric(space::XL as i8, 0)),
            )
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    ui.spacing_mut().item_spacing.x = space::XS;
                    let search_w = (ui.available_width() * 0.42).clamp(220.0, 440.0);
                    if search_box(ui, &th, search_w).clicked() {
                        self.palette.open = true;
                        self.palette.just_opened = true;
                        self.palette.query.clear();
                        self.palette.selected = 0;
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = space::XS;
                        // Lock
                        let lock_tip = if snap.encrypted_on_disk {
                            "Lock (Ctrl+L)"
                        } else {
                            "Set a password in Security and recovery to lock"
                        };
                        if kit::icon_action(ui, &th, Icon::Lock, lock_tip).clicked() {
                            self.run(Action::Lock, cx);
                        }
                        // Hide balances
                        let (icon, tip) = if snap.hide_figures {
                            (Icon::Show, "Show balances (Ctrl+Shift+H)")
                        } else {
                            (Icon::Hide, "Hide balances (Ctrl+Shift+H)")
                        };
                        if kit::icon_action(ui, &th, icon, tip).clicked() {
                            self.run(Action::ToggleHideBalances, cx);
                        }
                        ui.add_space(space::XXS);
                        // Network and sync
                        let r = network_pill(ui, &th, snap);
                        if r.clicked() {
                            cx.go = Some(Target::screen(Screen::Node));
                        }
                        // Update
                        update_control(ui, &th, snap, cx);
                    });
                });
            });
    }

    // -----------------------------------------------------------------------------------------
    // Command palette
    // -----------------------------------------------------------------------------------------

    fn command_palette(&mut self, ctx: &egui::Context, cx: &mut Cx) {
        if !self.palette.open {
            return;
        }
        let th = cx.th;
        let pal = th.pal;

        // Entries: every screen, then every action, filtered by the query.
        let q = self.palette.query.trim().to_owned();
        let mut entries: Vec<(String, Icon, Action, Option<String>)> = Vec::new();
        for s in Screen::ALL {
            let title = format!("Go to {}", s.label());
            if q.is_empty() || nav::matches(&q, &format!("{title} {}", s.blurb())) {
                entries.push((
                    title,
                    s.icon(),
                    Action::Go(Target::screen(s)),
                    nav::screen_shortcut(s),
                ));
            }
        }
        for c in nav::COMMANDS {
            if q.is_empty() || nav::matches(&q, &format!("{} {}", c.title, c.keywords)) {
                entries.push((
                    c.title.to_owned(),
                    c.icon,
                    c.action,
                    c.shortcut.map(str::to_owned),
                ));
            }
        }
        let n = entries.len();
        if n > 0 {
            self.palette.selected = self.palette.selected.min(n - 1);
        }
        let (down, up, enter) = ctx.input(|i| {
            (
                i.key_pressed(Key::ArrowDown),
                i.key_pressed(Key::ArrowUp),
                i.key_pressed(Key::Enter),
            )
        });
        if down && n > 0 {
            self.palette.selected = (self.palette.selected + 1) % n;
        }
        if up && n > 0 {
            self.palette.selected = (self.palette.selected + n - 1) % n;
        }

        let mut chosen: Option<Action> = None;
        let width = 560.0_f32.min(ctx.screen_rect().width() - 2.0 * space::XXL);
        let area = egui::Modal::default_area(Id::new("command_palette_area"))
            .anchor(Align2::CENTER_TOP, Vec2::new(0.0, 88.0));
        let modal = egui::Modal::new(Id::new("command_palette"))
            .area(area)
            .backdrop_color(pal.scrim)
            .frame(pal.sheet().inner_margin(egui::Margin::same(space::XS as i8)))
            .show(ctx, |ui| {
                ui.set_width(width);
                ui.horizontal(|ui| {
                    ui.add_space(space::XS);
                    Icon::Search.show(ui, 20.0, pal.text_muted, IconStyle::Regular);
                    let edit = ui.add(
                        egui::TextEdit::singleline(&mut self.palette.query)
                            .id(Id::new("command_palette_query"))
                            .frame(false)
                            .font(TextRole::Body.font())
                            .desired_width(f32::INFINITY)
                            .margin(egui::Margin::symmetric(space::XS as i8, space::SM as i8))
                            .hint_text(
                                TextRole::Body
                                    .text("Search screens and actions")
                                    .color(pal.text_faint),
                            ),
                    );
                    if edit.changed() {
                        self.palette.selected = 0;
                    }
                    if self.palette.just_opened || !edit.has_focus() {
                        edit.request_focus();
                        self.palette.just_opened = false;
                    }
                });
                kit::divider(ui, &th);
                egui::ScrollArea::vertical()
                    .max_height(360.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        if entries.is_empty() {
                            ui.add_space(space::MD);
                            ui.vertical_centered(|ui| {
                                ui.label(
                                    TextRole::Subhead
                                        .text(format!("Nothing matches \u{201c}{q}\u{201d}"))
                                        .color(pal.text_muted),
                                );
                            });
                            ui.add_space(space::MD);
                        }
                        for (i, (title, icon, action, shortcut)) in entries.iter().enumerate() {
                            let r = palette_row(
                                ui,
                                &th,
                                *icon,
                                title,
                                shortcut.as_deref(),
                                i == self.palette.selected,
                            );
                            if i == self.palette.selected && (down || up) {
                                r.scroll_to_me(None);
                            }
                            if r.hovered() && ui.input(|i| i.pointer.delta() != Vec2::ZERO) {
                                self.palette.selected = i;
                            }
                            if r.clicked() {
                                chosen = Some(*action);
                            }
                        }
                    });
                kit::divider(ui, &th);
                ui.horizontal(|ui| {
                    ui.add_space(space::XS);
                    kit::note(
                        ui,
                        &th,
                        "Arrow keys move, Enter opens, Esc closes. Ctrl+K opens this from anywhere.",
                    );
                });
            });
        if enter && chosen.is_none() {
            chosen = entries.get(self.palette.selected).map(|e| e.2);
        }
        if let Some(a) = chosen {
            self.palette.open = false;
            self.run(a, cx);
        } else if modal.should_close() {
            self.palette.open = false;
        }
    }
}

/// Whether the system asks for less motion. egui has no such signal yet, so tests and
/// screenshots set `XCR_REDUCE_MOTION`.
fn reduce_motion(ctx: &egui::Context) -> bool {
    let _ = ctx;
    std::env::var_os("XCR_REDUCE_MOTION").is_some()
}

/// A sidebar destination: icon and label, selected with a tint and the filled icon.
fn nav_item(
    ui: &mut Ui,
    th: &Theme,
    screen: Screen,
    selected: bool,
    collapsed: bool,
) -> egui::Response {
    let pal = &th.pal;
    let h = 36.0;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), h), Sense::click());
    let painter = ui.painter();
    let cr = CornerRadius::same(radius::CONTROL);
    if selected {
        painter.rect_filled(rect, cr, pal.primary_soft);
    } else if resp.hovered() {
        painter.rect_filled(rect, cr, pal.surface_sunken);
    }
    let fg = if selected {
        pal.primary
    } else {
        pal.text_muted
    };
    let style = if selected {
        IconStyle::Fill
    } else {
        IconStyle::Regular
    };
    let icon_c = if collapsed {
        rect.center()
    } else {
        Pos2::new(rect.left() + 22.0, rect.center().y)
    };
    screen.icon().paint(painter, icon_c, 20.0, fg, style);
    if !collapsed {
        let font = TextRole::Subhead.font_weighted(if selected {
            Weight::Semibold
        } else {
            Weight::Medium
        });
        let text = if selected { pal.primary } else { pal.text };
        painter.text(
            Pos2::new(rect.left() + 44.0, rect.center().y),
            Align2::LEFT_CENTER,
            screen.label(),
            font,
            text,
        );
    }
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    if resp.has_focus() {
        painter.rect_stroke(
            rect.shrink(1.0),
            cr,
            Stroke::new(2.0_f32, pal.primary),
            StrokeKind::Inside,
        );
    }
    let label = screen.label();
    resp.widget_info(|| WidgetInfo::selected(WidgetType::Button, true, selected, label));
    let resp = if collapsed {
        resp.on_hover_text(label)
    } else {
        resp
    };
    ui.add_space(2.0);
    resp
}

/// The search box in the top bar: opens the command palette.
fn search_box(ui: &mut Ui, th: &Theme, width: f32) -> egui::Response {
    let pal = &th.pal;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 40.0), Sense::click());
    let p = ui.painter();
    let cr = CornerRadius::same(radius::CONTROL);
    p.rect_filled(rect, cr, pal.surface);
    p.rect_stroke(
        rect,
        cr,
        Stroke::new(
            1.0_f32,
            if resp.hovered() {
                pal.primary
            } else {
                pal.border
            },
        ),
        StrokeKind::Inside,
    );
    Icon::Search.paint(
        p,
        Pos2::new(rect.left() + 20.0, rect.center().y),
        18.0,
        pal.text_muted,
        IconStyle::Regular,
    );
    p.text(
        Pos2::new(rect.left() + 38.0, rect.center().y),
        Align2::LEFT_CENTER,
        "Search or jump to",
        TextRole::Subhead.font(),
        pal.text_faint,
    );
    // The shortcut, as a key cap.
    let kbd = "Ctrl K";
    let g = ui
        .painter()
        .layout_no_wrap(kbd.to_owned(), TextRole::Caption.font(), pal.text_muted);
    let cap = Rect::from_min_size(
        Pos2::new(rect.right() - g.size().x - 22.0, rect.center().y - 11.0),
        Vec2::new(g.size().x + 12.0, 22.0),
    );
    p.rect_filled(cap, CornerRadius::same(6), pal.surface_sunken);
    p.rect_stroke(
        cap,
        CornerRadius::same(6),
        Stroke::new(1.0_f32, pal.border),
        StrokeKind::Inside,
    );
    p.galley(cap.center() - g.size() / 2.0, g, pal.text_muted);
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    if resp.has_focus() {
        p.rect_stroke(
            rect.expand(2.0),
            CornerRadius::same(10),
            Stroke::new(2.0_f32, pal.primary),
            StrokeKind::Outside,
        );
    }
    resp.widget_info(|| {
        WidgetInfo::labeled(WidgetType::Button, true, "Search or jump to (Ctrl+K)")
    });
    resp.on_hover_text("Search screens and actions (Ctrl+K)")
}

/// The network and sync pill: which network, and whether it's connected.
fn network_pill(ui: &mut Ui, th: &Theme, snap: &UiSnapshot) -> egui::Response {
    let net = match snap.active_mode {
        ActiveNetworkMode::PracticeTestnet => "Practice network",
        ActiveNetworkMode::MainnetLiveOrStandby => "Main network",
    };
    let chip = if snap.node_online {
        StatusChip::new(
            Tone::Success,
            Icon::Online,
            format!("{net} \u{00b7} Synced"),
        )
    } else {
        StatusChip::new(
            Tone::Warning,
            Icon::Syncing,
            format!("{net} \u{00b7} Connecting"),
        )
    };
    let r = chip.show(ui, th);
    let tip = if snap.node_online {
        format!(
            "{} peers \u{00b7} {} computers earning. Open Node.",
            snap.connected_peers,
            snap.active_miners.max(1)
        )
    } else {
        String::from("Looking for other computers on the network. Open Node.")
    };
    let r = ui.interact(r.rect, Id::new("network_pill"), Sense::click());
    if r.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    r.on_hover_text(tip)
}

/// The update button or status, when there's an update.
fn update_control(ui: &mut Ui, th: &Theme, snap: &UiSnapshot, cx: &Cx) {
    match &snap.update_status {
        AutoUpdateStatus::StagedReady { manifest } => {
            let r = xcr_ui::Button::primary("Restart to update")
                .icon(Icon::Download)
                .compact()
                .show(ui, th)
                .on_hover_text(format!(
                    "Credits {} is ready. {}",
                    manifest.display_version(),
                    manifest.notes
                ));
            if r.clicked() {
                cx.send(UserCommand::ApplyUpdateAndRestart);
            }
            epoch_notice(ui, th, snap, manifest.required_by_epoch);
        }
        AutoUpdateStatus::Available { manifest } => {
            let r = xcr_ui::Button::secondary(format!("Update to {}", manifest.display_version()))
                .icon(Icon::Download)
                .compact()
                .show(ui, th);
            if r.clicked() {
                cx.send(UserCommand::CheckForUpdatesNow);
            }
            epoch_notice(ui, th, snap, manifest.required_by_epoch);
        }
        AutoUpdateStatus::Downloading {
            display_version,
            required_by_epoch,
        } => {
            StatusChip::new(
                Tone::Info,
                Icon::Download,
                format!("Downloading {display_version}"),
            )
            .show(ui, th);
            epoch_notice(ui, th, snap, *required_by_epoch);
        }
        _ => {}
    }
}

/// "Required by 14 March 2027" beside the update control, when the signed manifest says the
/// update is needed by a given epoch.
fn epoch_notice(ui: &mut Ui, th: &Theme, snap: &UiSnapshot, required_by_epoch: Option<u64>) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    if let Some(notice) = crate::updater::required_epoch_notice(required_by_epoch, snap.epoch, now)
    {
        StatusChip::new(Tone::Warning, Icon::Timer, notice)
            .show(ui, th)
            .on_hover_text(
                "The network changes its rules then, and this version is needed to keep working \
                 with it. Install it before then.",
            );
    }
}

/// A command palette row.
fn palette_row(
    ui: &mut Ui,
    th: &Theme,
    icon: Icon,
    title: &str,
    shortcut: Option<&str>,
    selected: bool,
) -> egui::Response {
    let pal = &th.pal;
    let (rect, resp) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), 40.0), Sense::click());
    let p = ui.painter();
    if selected || resp.hovered() {
        p.rect_filled(rect, CornerRadius::same(radius::CONTROL), pal.primary_soft);
    }
    let fg = if selected {
        pal.primary
    } else {
        pal.text_muted
    };
    icon.paint(
        p,
        Pos2::new(rect.left() + 22.0, rect.center().y),
        18.0,
        fg,
        IconStyle::Regular,
    );
    p.text(
        Pos2::new(rect.left() + 44.0, rect.center().y),
        Align2::LEFT_CENTER,
        title,
        TextRole::Subhead.font_weighted(Weight::Medium),
        pal.text,
    );
    if let Some(s) = shortcut {
        p.text(
            Pos2::new(rect.right() - space::SM, rect.center().y),
            Align2::RIGHT_CENTER,
            s,
            TextRole::Caption.font(),
            pal.text_muted,
        );
    }
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    let title = title.to_owned();
    resp.widget_info(|| WidgetInfo::selected(WidgetType::Button, true, selected, &title));
    resp
}

/// The result of the last action, for six seconds: the kit's toast, or a danger banner when it
/// failed.
fn show_toast(ctx: &egui::Context, th: &Theme, snap: &UiSnapshot) {
    let Some((msg, ok, ts)) = &snap.toast else {
        return;
    };
    if ts.elapsed() >= Duration::from_secs(6) {
        return;
    }
    let text = kit::clean(&mask_figures_in_line(msg, snap.hide_figures));
    let width = 480.0_f32.min(ctx.screen_rect().width() - 2.0 * space::XL);
    egui::Area::new(Id::new("bottom_toast_overlay"))
        .anchor(Align2::CENTER_BOTTOM, Vec2::new(0.0, -space::XL))
        .order(egui::Order::Foreground)
        .interactable(false)
        .show(ctx, |ui| {
            ui.set_width(width);
            if *ok {
                let _ = xcr_ui::Toast::new(&text).show(ui, th);
            } else {
                egui::Frame::NONE
                    .fill(th.pal.surface_raised)
                    .corner_radius(CornerRadius::same(radius::CARD))
                    .shadow(th.pal.sheet_shadow())
                    .show(ui, |ui| {
                        let _ = xcr_ui::Banner::danger(&text).show(ui, th);
                    });
            }
        });
    ctx.request_repaint_after(Duration::from_millis(500));
}

/// For tests: a [`Cx`] over `snap` that sends to `tx`, with no secrets.
#[cfg(test)]
pub fn with_cx<R>(snap: &UiSnapshot, tx: &Sender<UserCommand>, f: impl FnOnce(&mut Cx) -> R) -> R {
    let pal = Palette::for_mode(snap.dark_mode);
    let host = Host {
        cmd_tx: tx,
        app_dir: Path::new("."),
        secrets: &NoSecrets,
    };
    let mut cx = Cx {
        th: kit::theme(&pal),
        snap,
        host: &host,
        go: None,
    };
    f(&mut cx)
}
