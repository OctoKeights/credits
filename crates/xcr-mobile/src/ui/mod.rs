//! Touch-first egui UI shared by Android and iOS. Design rules: `docs/DESIGN.md`.
//!
//! Layout is the classic mobile shell: a gradient header, one scrolling screen, and a bottom
//! tab bar (Wallet · Send · Receive · Swap · Invest) with Settings behind the gear. Anything
//! that signs a transaction goes through a review sheet first, so a stray tap never moves
//! money.

mod bundle;
mod cancellable;
mod convert;
mod earn;
mod family;
mod invest;
mod merchant;
mod offline;
mod onboarding;
mod ownership;
mod p2p;
mod payments;
mod receive;
mod safety;
mod scan;
mod send;
mod settings;
mod theme;
mod together;
mod trade;
mod wallet;
mod wallet_move;
mod widgets;

use std::sync::Arc;
use std::time::Duration;

use egui::{Align2, Color32, CornerRadius, FontId, Id, Pos2, Rect, RichText, Sense, Vec2};

use crate::core::{Appearance, Command, Controller, Snapshot};
use crate::runner::Insets;
use theme::{BODY, CAPTION, DISPLAY, HEADLINE, Palette, SPACE_L, SPACE_M, SPACE_S, SUBHEAD};

pub use family::Section as FamilySection;
pub use merchant::Section as MerchantScreen;
pub use payments::Section as PaymentsScreen;

/// A screen inside the Swap tab, for deep links and screenshots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TradeScreen {
    Tokens,
    CoinOffers,
    MakeCoinOffer,
    MySwaps,
    BuyForCash,
    SellForCash,
    CashTrades,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    Wallet,
    Send,
    Receive,
    Trade,
    Invest,
    Settings,
    /// Held payments, group pledges, burn receipts and polls. Opened from the Wallet screen.
    Together,
    /// Paying and getting paid with no internet, and sending through someone else's connection.
    /// Opened from the Wallet screen.
    Offline,
    /// Family Pockets, as parent and as child. Opened from the Wallet screen.
    Family,
    /// Alerts, contacts, envelopes and the duress PIN. Opened from Settings.
    Safeguards,
    /// Phone mining while charging. Opened from the Wallet screen.
    Earn,
}

pub use offline::Section as OfflineSection;
pub use together::Section as TogetherSection;

impl Tab {
    const BAR: [(Tab, &'static str, &'static str); 5] = [
        (Tab::Wallet, "💰", "Wallet"),
        (Tab::Send, "⬆", "Send"),
        (Tab::Receive, "⬇", "Receive"),
        (Tab::Trade, "🔀", "Swap"),
        (Tab::Invest, "📈", "Invest"),
    ];
}

/// A confirmation sheet shown before anything is signed.
pub struct Review {
    title: String,
    /// The headline figure, e.g. "−25.00 XCR".
    hero: Option<String>,
    /// The full recipient address, shown in groups so it can be checked character by character.
    address: Option<(String, String)>,
    lines: Vec<(String, String)>,
    warnings: Vec<String>,
    confirm: String,
    command: Option<Command>,
    /// A cancel window the sender may put on this payment.
    cancel_window: Option<cancellable::CancelWindow>,
}

impl Review {
    fn new(title: impl Into<String>, confirm: impl Into<String>, command: Command) -> Self {
        Self {
            title: title.into(),
            hero: None,
            address: None,
            lines: Vec::new(),
            warnings: Vec::new(),
            confirm: confirm.into(),
            command: Some(command),
            cancel_window: None,
        }
    }

    fn hero(mut self, h: impl Into<String>) -> Self {
        self.hero = Some(h.into());
        self
    }

    fn address(mut self, label: impl Into<String>, addr: impl Into<String>) -> Self {
        self.address = Some((label.into(), addr.into()));
        self
    }

    fn line(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.lines.push((k.into(), v.into()));
        self
    }

    fn warn(mut self, w: impl Into<String>) -> Self {
        self.warnings.push(w.into());
        self
    }

    /// Offers a cancel window on this payment (`cancellable::offer`).
    fn cancel_window(mut self, w: Option<cancellable::CancelWindow>) -> Self {
        self.cancel_window = w;
        self
    }
}

/// Which Paste button asked for the clipboard.
enum PasteTo {
    Send,
    P2p(p2p::PasteField),
    Challenge,
    Payments(payments::PasteField),
    Merchant(merchant::PasteField),
    EndorsementProof,
    Together(together::PasteField),
    Offline(offline::PasteField),
    Family(family::PasteField),
}

pub struct MobileApp {
    ctrl: Controller,
    tab: Tab,
    applied: Option<Appearance>,
    review: Option<Review>,
    /// Where the clipboard text the runner is fetching should go.
    paste_into: PasteTo,
    onboarding: onboarding::State,
    send: send::State,
    receive: receive::State,
    trade: trade::State,
    invest: invest::State,
    settings: settings::State,
    wallet_move: wallet_move::State,
    ownership: ownership::State,
    camera: Option<Arc<dyn crate::core::Camera>>,
    scan: scan::State,
    payments: payments::State,
    merchant: merchant::State,
    together: together::State,
    offline: offline::State,
    family: family::State,
    safety: safety::State,
    cancellable: cancellable::State,
}

impl MobileApp {
    pub fn new(ctx: &egui::Context, ctrl: Controller) -> Self {
        theme::install(ctx);
        Self {
            ctrl,
            tab: Tab::Wallet,
            applied: None,
            review: None,
            paste_into: PasteTo::Send,
            onboarding: Default::default(),
            send: Default::default(),
            receive: Default::default(),
            trade: Default::default(),
            invest: Default::default(),
            settings: Default::default(),
            wallet_move: Default::default(),
            ownership: Default::default(),
            camera: None,
            scan: Default::default(),
            payments: Default::default(),
            merchant: Default::default(),
            together: Default::default(),
            offline: Default::default(),
            family: Default::default(),
            safety: Default::default(),
            cancellable: Default::default(),
        }
    }

    /// Opens a section of the Family screen, e.g. for screenshots or deep links.
    pub fn open_family(&mut self, section: FamilySection) {
        self.tab = Tab::Family;
        self.family.section = section;
    }

    /// Opens a part of "More ways to pay" under the Send tab, e.g. for screenshots.
    pub fn open_payments(&mut self, section: payments::Section) {
        self.tab = Tab::Send;
        self.payments.section = section;
    }

    /// Opens a part of "Receipts, refunds and reserves" under the Send tab.
    pub fn open_merchant(&mut self, section: merchant::Section) {
        self.tab = Tab::Send;
        self.merchant.section = section;
    }

    /// Opens a section of the Together screen, e.g. for screenshots or deep links.
    pub fn open_together(&mut self, section: TogetherSection) {
        self.tab = Tab::Together;
        self.together.open(section);
    }

    /// Opens a section of the Offline screen, e.g. for screenshots or deep links.
    pub fn open_offline(&mut self, section: OfflineSection) {
        self.tab = Tab::Offline;
        self.offline.open(section);
    }

    /// The platform camera, for the Send screen's Scan button. Without one the button is hidden.
    pub fn set_camera(&mut self, camera: Option<Arc<dyn crate::core::Camera>>) {
        self.camera = camera;
    }

    /// Opens the QR scanner, as the Send screen's Scan button does.
    pub fn open_scanner(&mut self, ctx: &egui::Context) {
        if let Some(cam) = &self.camera {
            self.tab = Tab::Send;
            self.scan.open(ctx, cam);
        }
    }

    /// Switches tab, e.g. for screenshots or deep links.
    pub fn set_tab(&mut self, tab: Tab) {
        self.tab = tab;
    }

    /// Opens a screen in the Swap tab.
    pub fn open_trade(&mut self, screen: TradeScreen) {
        self.tab = Tab::Trade;
        self.trade.open(screen);
    }

    /// Opens Settings with "Prove you own this wallet" expanded and `challenge` filled in, e.g.
    /// for screenshots or an exchange's deep link.
    pub fn open_ownership_proof(&mut self, challenge: &str) {
        self.tab = Tab::Settings;
        self.settings.open_proof(challenge);
    }

    /// Opens Settings with "Open-source licences" listed, e.g. for screenshots.
    pub fn open_licences(&mut self) {
        self.tab = Tab::Settings;
        self.settings.open_licences();
    }

    /// True once after a Paste button was tapped; the runner then reads the clipboard and
    /// calls [`Self::deliver_paste`].
    pub fn take_paste_request(&mut self) -> bool {
        if std::mem::take(&mut self.send.paste_requested) {
            self.paste_into = PasteTo::Send;
            return true;
        }
        if let Some(f) = self.trade.p2p.paste.take() {
            self.paste_into = PasteTo::P2p(f);
            return true;
        }
        if std::mem::take(&mut self.settings.paste_requested) {
            self.paste_into = PasteTo::Challenge;
            return true;
        }
        if let Some(f) = self.payments.paste.take() {
            self.paste_into = PasteTo::Payments(f);
            return true;
        }
        if let Some(f) = self.merchant.paste.take() {
            self.paste_into = PasteTo::Merchant(f);
            return true;
        }
        if std::mem::take(&mut self.ownership.paste_requested) {
            self.paste_into = PasteTo::EndorsementProof;
            return true;
        }
        if let Some(f) = self.together.paste.take() {
            self.paste_into = PasteTo::Together(f);
            return true;
        }
        if let Some(f) = self.offline.paste.take() {
            self.paste_into = PasteTo::Offline(f);
            return true;
        }
        if let Some(f) = self.family.paste.take() {
            self.paste_into = PasteTo::Family(f);
            return true;
        }
        false
    }

    /// Delivers clipboard text to whichever Paste button asked for it.
    pub fn deliver_paste(&mut self, text: &str) {
        match std::mem::replace(&mut self.paste_into, PasteTo::Send) {
            PasteTo::P2p(f) => self.trade.p2p.deliver_paste(f, text),
            PasteTo::Payments(f) => self.payments.deliver_paste(f, text),
            PasteTo::Merchant(f) => self.merchant.deliver_paste(f, text),
            PasteTo::Challenge => self.settings.deliver_challenge(text),
            PasteTo::EndorsementProof => self.ownership.proof_input = text.trim().to_owned(),
            PasteTo::Together(f) => self.together.deliver_paste(f, text),
            PasteTo::Offline(f) => self.offline.deliver_paste(f, text),
            PasteTo::Family(f) => self.family.deliver_paste(f, text),
            PasteTo::Send => self.send.to = text.trim().to_owned(),
        }
    }

    /// Opens a sample send review, for screenshots of the confirmation sheet.
    pub fn show_sample_review(&mut self) {
        let snap = self.ctrl.snapshot();
        self.review = Some(send::sample_review(&snap));
    }

    /// A review of a first, large payment to a new @handle, with its cancel window on.
    pub fn show_sample_cancellable_review(&mut self) {
        let snap = self.ctrl.snapshot();
        self.review = Some(send::sample_cancellable_review(&snap));
    }

    pub fn set_foreground(&self, fg: bool) {
        self.ctrl.set_foreground(fg);
    }

    /// The colour behind everything, used to clear the surface.
    pub fn background(&self, ctx: &egui::Context) -> Color32 {
        theme::palette(ctx).bg
    }

    /// Draws one frame. `back` is true when the system back button (Android) was pressed.
    pub fn ui(&mut self, ctx: &egui::Context, insets: Insets, back: bool) {
        let snap = self.ctrl.snapshot();
        if self.applied != Some(snap.appearance) {
            theme::set_appearance(ctx, snap.appearance);
            self.applied = Some(snap.appearance);
        }
        let pal = theme::palette(ctx);

        // Leaving the unlocked area drops any half-finished review.
        if !snap.ready() {
            self.review = None;
            self.scan.close();
        }

        let escape = ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape));
        if back || escape {
            if self.scan.is_open() {
                self.scan.close();
            } else if self.review.is_some() {
                self.review = None;
            } else if self.tab != Tab::Wallet {
                self.tab = Tab::Wallet;
            }
        }

        self.send.can_scan = self.camera.is_some();
        // The phone miner pauses while the camera is open.
        self.ctrl.set_busy_screen(self.scan.is_open());
        if !snap.ready() || !snap.backup_confirmed {
            self.onboarding_shell(ctx, &snap, &pal, insets);
        } else {
            self.main_shell(ctx, &snap, &pal, insets);
        }
        if std::mem::take(&mut self.send.scan_requested) {
            self.open_scanner(ctx);
        }
        if let Some(f) = self.offline.scan_requested.take()
            && let Some(cam) = &self.camera
        {
            self.scan.open(ctx, cam);
            self.offline.scanning_for(f);
        }
        let scanned = self.scan.show(ctx, insets);
        if scanned.is_none() && !self.scan.is_open() {
            self.offline.scan_cancelled();
        }
        if let Some(text) = scanned {
            // Offline payments and codes to pass on open the Offline screen, Family codes (a
            // join code, a child's request) the Family screen, and codes for "More ways to pay"
            // (a prepared transfer, a pay button...) and merchant codes the Send screen.
            if self.offline.accept_code(&text) {
                self.tab = Tab::Offline;
            } else if self.family.accept_code(&text) {
                self.tab = Tab::Family;
            } else {
                if !self.payments.accept_code(&text) && !self.merchant.accept_code(&text) {
                    self.send.to = text.trim().to_owned();
                }
                self.tab = Tab::Send;
            }
        }
        let to = self.send.to.trim();
        if (to.starts_with(xcr_sdk::offline_allowance::OFFLINE_PAYMENT_PREFIX)
            || to.starts_with(xcr_cli::offline::RELAY_PREFIX))
            && self.offline.accept_code(&self.send.to.clone())
        {
            self.send.to.clear();
            self.tab = Tab::Offline;
        }
        // The same for a code pasted or typed into the Send screen's recipient box.
        if self.payments.accept_code(&self.send.to) || self.merchant.accept_code(&self.send.to) {
            self.send.to.clear();
        }
        if self.family.accept_code(&self.send.to) {
            self.send.to.clear();
            self.tab = Tab::Family;
        }
        self.snackbar(ctx, &snap, &pal, insets);
        self.review_sheet(ctx, &snap, &pal, insets);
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
                    .inner_margin(margins(insets, 20.0, 16.0)),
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
                left: (insets.left + SPACE_L) as i8,
                right: (insets.right + SPACE_L) as i8,
                top: 0,
                bottom: 0,
            }))
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt(self.tab as u8)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = SPACE_M;
                        ui.add_space(SPACE_L);
                        let mut nav = None;
                        let review = match self.tab {
                            Tab::Wallet => {
                                wallet_move::show(ui, pal, snap, &self.ctrl, &mut self.wallet_move);
                                wallet::show(ui, pal, snap, &self.ctrl, &mut nav);
                                cancellable::pending(ui, pal, snap, &self.ctrl);
                                ownership::show(ui, pal, snap, &self.ctrl, &mut self.ownership)
                            }
                            Tab::Send => {
                                safety::send_extras(ui, pal, snap, &self.ctrl, &mut self.send.to);
                                let r = send::show(ui, pal, snap, &mut self.send);
                                cancellable::pending(ui, pal, snap, &self.ctrl);
                                let more =
                                    payments::show(ui, pal, snap, &self.ctrl, &mut self.payments);
                                let receipts =
                                    merchant::show(ui, pal, snap, &self.ctrl, &mut self.merchant);
                                r.or(more).or(receipts)
                            }
                            Tab::Receive => {
                                receive::show(ui, pal, snap, &self.ctrl, &mut self.receive);
                                None
                            }
                            Tab::Trade => trade::show(ui, pal, snap, &self.ctrl, &mut self.trade),
                            Tab::Invest => {
                                invest::show(ui, pal, snap, &self.ctrl, &mut self.invest)
                            }
                            Tab::Settings => {
                                if safety::entry_row(ui, pal, snap) {
                                    nav = Some(Tab::Safeguards);
                                }
                                settings::show(ui, pal, snap, &self.ctrl, &mut self.settings);
                                cancellable::threshold_setting(
                                    ui,
                                    pal,
                                    snap,
                                    &self.ctrl,
                                    &mut self.cancellable,
                                );
                                let filter = ownership::deposit_filter(
                                    ui,
                                    pal,
                                    snap,
                                    &self.ctrl,
                                    &mut self.ownership,
                                );
                                let guardian =
                                    family::guardian(ui, pal, snap, &self.ctrl, &mut self.family);
                                filter.or(guardian)
                            }
                            Tab::Family => {
                                family::show(ui, pal, snap, &self.ctrl, &mut self.family)
                            }
                            Tab::Together => {
                                together::show(ui, pal, snap, &self.ctrl, &mut self.together)
                            }
                            Tab::Offline => {
                                offline::show(ui, pal, snap, &self.ctrl, &mut self.offline)
                            }
                            Tab::Safeguards => {
                                safety::show(ui, pal, snap, &self.ctrl, &mut self.safety);
                                None
                            }
                            Tab::Earn => {
                                earn::show(ui, pal, snap, &self.ctrl);
                                None
                            }
                        };
                        if let Some(r) = review {
                            self.review = Some(r);
                        }
                        if let Some(t) = nav {
                            self.tab = t;
                        }
                        ui.add_space(SPACE_L * 2.0);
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
                        left: (insets.left + SPACE_L) as i8,
                        right: (insets.right + SPACE_S) as i8,
                        top: (insets.top + SPACE_S) as i8,
                        bottom: SPACE_S as i8,
                    })
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.set_min_height(theme::TOUCH);
                            widgets::logo(ui, 26.0, Color32::WHITE);
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 0.0;
                                let title = match self.tab {
                                    Tab::Settings => "Settings",
                                    Tab::Together => "Together",
                                    Tab::Offline => "Offline",
                                    Tab::Family => "Family",
                                    Tab::Safeguards => "Safeguards",
                                    Tab::Earn => "Earn",
                                    _ => "Credits",
                                };
                                ui.label(
                                    RichText::new(title)
                                        .size(20.0)
                                        .strong()
                                        .color(Color32::WHITE),
                                );
                                let (dot, txt) = if snap.online {
                                    (Color32::from_rgb(110, 231, 183), snap.network.label())
                                } else {
                                    (theme::YELLOW, "Connecting…")
                                };
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 4.0;
                                    widgets::dot(ui, dot);
                                    ui.label(
                                        RichText::new(txt)
                                            .size(CAPTION)
                                            .color(Color32::from_white_alpha(230)),
                                    );
                                });
                            });

                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    ui.spacing_mut().item_spacing.x = 0.0;
                                    let gear = if self.tab == Tab::Settings {
                                        "✖"
                                    } else {
                                        "⚙"
                                    };
                                    let tip = if self.tab == Tab::Settings {
                                        "Close settings"
                                    } else {
                                        "Settings"
                                    };
                                    if widgets::icon_button(ui, gear, Color32::WHITE, tip).clicked()
                                    {
                                        self.tab = if self.tab == Tab::Settings {
                                            Tab::Wallet
                                        } else {
                                            Tab::Settings
                                        };
                                    }
                                    let eye_col = if snap.hide_figures {
                                        Color32::from_white_alpha(120)
                                    } else {
                                        Color32::WHITE
                                    };
                                    let tip = if snap.hide_figures {
                                        "Show balances"
                                    } else {
                                        "Hide balances"
                                    };
                                    if widgets::icon_button(ui, "👁", eye_col, tip).clicked() {
                                        self.ctrl.send(Command::SetHideFigures(!snap.hide_figures));
                                    }
                                },
                            );
                        });
                    });
                let r = inner.response.rect;
                let full = Rect::from_x_y_ranges(ui.max_rect().x_range(), r.y_range());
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
                        top: 6,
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
                        let (rect, resp) =
                            ui.allocate_exact_size(Vec2::new(w, 56.0), Sense::click());
                        let p = ui.painter();
                        let icon_c = Pos2::new(rect.center().x, rect.top() + 16.0);
                        if on {
                            // Material 3 active indicator: a pill behind the icon.
                            p.rect_filled(
                                Rect::from_center_size(icon_c, Vec2::new(56.0, 30.0)),
                                CornerRadius::same(255),
                                pal.tint,
                            );
                        }
                        let col = if on { pal.btn } else { pal.muted };
                        p.text(
                            icon_c,
                            Align2::CENTER_CENTER,
                            icon,
                            FontId::proportional(19.0),
                            col,
                        );
                        p.text(
                            Pos2::new(rect.center().x, rect.bottom() - 9.0),
                            Align2::CENTER_CENTER,
                            label,
                            FontId::proportional(CAPTION),
                            if on { pal.text } else { pal.muted },
                        );
                        if resp.clicked() {
                            self.tab = tab;
                        }
                    }
                });
            });
    }

    fn snackbar(&mut self, ctx: &egui::Context, snap: &Snapshot, pal: &Palette, insets: Insets) {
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
        let above_tabs = if snap.ready() && snap.backup_confirmed {
            76.0
        } else {
            16.0
        };
        egui::Area::new(Id::new("snackbar"))
            .order(egui::Order::Foreground)
            .anchor(
                Align2::CENTER_BOTTOM,
                Vec2::new(0.0, -(insets.bottom + above_tabs)),
            )
            .show(ctx, |ui| {
                let width =
                    (ctx.screen_rect().width() - 32.0 - insets.left - insets.right).max(200.0);
                ui.set_max_width(width);
                // Inverse surface, as Material snackbars and iOS banners use.
                let (icon, text, icon_col) = match (busy, toast) {
                    (Some(b), _) => ("", b.to_owned(), pal.text),
                    (None, Some((t, ok, _))) => {
                        if *ok {
                            ("✔", t.clone(), Color32::from_rgb(110, 231, 183))
                        } else {
                            ("⚠", t.clone(), Color32::from_rgb(252, 165, 165))
                        }
                    }
                    (None, None) => return,
                };
                let surface = if pal.is_dark {
                    Color32::from_rgb(226, 232, 240)
                } else {
                    Color32::from_rgb(30, 41, 59)
                };
                let on_surface = if pal.is_dark { pal.bg } else { Color32::WHITE };
                let r = egui::Frame::NONE
                    .fill(surface)
                    .corner_radius(14)
                    .inner_margin(egui::Margin::symmetric(16, 14))
                    .show(ui, |ui| {
                        ui.set_width(width - 32.0);
                        ui.horizontal(|ui| {
                            if busy.is_some() {
                                ui.add(egui::Spinner::new().size(18.0).color(on_surface));
                            } else {
                                let c = if pal.is_dark {
                                    icon_col.gamma_multiply(0.6)
                                } else {
                                    icon_col
                                };
                                ui.label(RichText::new(icon).size(BODY).color(c));
                            }
                            ui.add(
                                egui::Label::new(
                                    RichText::new(text).size(SUBHEAD + 1.0).color(on_surface),
                                )
                                .wrap(),
                            );
                        });
                    });
                if busy.is_none() && r.response.interact(Sense::click()).clicked() {
                    self.ctrl.send(Command::DismissToast);
                }
            });
    }

    /// The review step before signing: a bottom sheet over a dimmed scrim.
    fn review_sheet(
        &mut self,
        ctx: &egui::Context,
        snap: &Snapshot,
        pal: &Palette,
        insets: Insets,
    ) {
        let open = self.review.is_some();
        let t = ctx.animate_bool_with_time(Id::new("sheet_anim"), open, 0.22);
        if t <= 0.0 {
            return;
        }
        let Some(review) = self.review.as_mut() else {
            return;
        };
        let screen = ctx.screen_rect();
        let mut close = false;

        // Scrim: tapping outside the sheet cancels.
        egui::Area::new(Id::new("scrim"))
            .order(egui::Order::Foreground)
            .fixed_pos(screen.min)
            .show(ctx, |ui| {
                let (r, resp) = ui.allocate_exact_size(screen.size(), Sense::click());
                ui.painter().rect_filled(r, 0, pal.scrim.gamma_multiply(t));
                if resp.clicked() {
                    close = true;
                }
            });

        let width = screen.width().min(560.0);
        let slide = (1.0 - t) * 400.0;
        egui::Area::new(Id::new("sheet"))
            .order(egui::Order::Tooltip)
            .anchor(Align2::CENTER_BOTTOM, Vec2::new(0.0, slide))
            .show(ctx, |ui| {
                egui::Frame::NONE
                    .fill(pal.card)
                    .corner_radius(CornerRadius {
                        nw: 24,
                        ne: 24,
                        sw: 0,
                        se: 0,
                    })
                    .inner_margin(egui::Margin {
                        left: 20,
                        right: 20,
                        top: 10,
                        bottom: (insets.bottom + 16.0) as i8,
                    })
                    .show(ui, |ui| {
                        ui.set_width(width - 40.0);
                        ui.spacing_mut().item_spacing.y = SPACE_M;
                        // Drag handle.
                        ui.vertical_centered(|ui| {
                            let (r, _) =
                                ui.allocate_exact_size(Vec2::new(36.0, 5.0), Sense::hover());
                            ui.painter()
                                .rect_filled(r, CornerRadius::same(3), pal.border);
                        });
                        ui.vertical_centered(|ui| {
                            ui.label(RichText::new(&review.title).size(HEADLINE).color(pal.muted));
                            if let Some(h) = &review.hero {
                                ui.label(
                                    RichText::new(h)
                                        .size(DISPLAY - 4.0)
                                        .strong()
                                        .color(pal.text),
                                );
                            }
                        });
                        if let Some((label, addr)) = &review.address {
                            widgets::label(ui, pal, label);
                            widgets::address_groups(ui, pal, addr);
                        }
                        if !review.lines.is_empty() {
                            pal.well_frame(12, 12).show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.spacing_mut().item_spacing.y = 2.0;
                                for (k, v) in &review.lines {
                                    widgets::kv(
                                        ui,
                                        pal,
                                        k,
                                        RichText::new(v).strong().color(pal.text),
                                    );
                                }
                            });
                        }
                        if let Some(w) = review.cancel_window.as_mut() {
                            cancellable::window_choice(ui, pal, w);
                        }
                        for w in &review.warnings {
                            widgets::callout(ui, pal, widgets::Tone::Warning, w);
                        }
                        let can = snap.busy.is_none();
                        let label = if can {
                            review.confirm.as_str()
                        } else {
                            "Please wait…"
                        };
                        if widgets::primary(ui, pal, label, can).clicked()
                            && let Some(cmd) = review.command.take()
                        {
                            let cmd = match &review.cancel_window {
                                Some(w) => w.command(cmd),
                                None => cmd,
                            };
                            self.ctrl.send(cmd);
                            close = true;
                        }
                        if widgets::secondary(ui, pal, "Cancel").clicked() {
                            close = true;
                        }
                    });
            });
        if close {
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
            include_str!("bundle.rs"),
            include_str!("cancellable.rs"),
            include_str!("../core/controller/cancellable.rs"),
            include_str!("../../../xcr-cli/src/cancellable.rs"),
            include_str!("../../../xcr-sdk/src/cancellable_sends.rs"),
            include_str!("../../../xcr-sdk/src/bundle_plans.rs"),
            include_str!("convert.rs"),
            include_str!("../../../xcr-sdk/src/payment_plans.rs"),
            include_str!("invest.rs"),
            include_str!("onboarding.rs"),
            include_str!("p2p.rs"),
            include_str!("receive.rs"),
            include_str!("scan.rs"),
            include_str!("send.rs"),
            include_str!("settings.rs"),
            include_str!("together.rs"),
            include_str!("offline.rs"),
            include_str!("../core/controller/offline.rs"),
            include_str!("../../../xcr-cli/src/offline.rs"),
            include_str!("../../../xcr-sdk/src/offline_allowance.rs"),
            include_str!("safety.rs"),
            include_str!("../core/controller/safety.rs"),
            include_str!("../../../xcr-cli/src/wallet_safety.rs"),
            include_str!("../../../xcr-sdk/src/wallet_notebook.rs"),
            include_str!("../../../xcr-sdk/src/duress.rs"),
            include_str!("merchant.rs"),
            include_str!("../../../xcr-cli/src/merchant.rs"),
            include_str!("../core/controller/together.rs"),
            include_str!("../../../xcr-cli/src/community.rs"),
            include_str!("trade.rs"),
            include_str!("wallet.rs"),
            include_str!("widgets.rs"),
            include_str!("../core/controller.rs"),
            include_str!("../core/demo.rs"),
            include_str!("../core/mod.rs"),
            include_str!("../../../xcr-sdk/src/recipient.rs"),
            // Licence texts shown in Settings.
            include_str!("../../assets/licences.txt"),
            include_str!("../../assets/APACHE-2.0.txt"),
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

#[cfg(test)]
mod scan_tests {
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;

    use super::*;
    use crate::core::StillCamera;
    use crate::core::demo::demo_snapshot;

    const LINK: &str = "xcr:@maya.xcr?chips=2500&memo=Lunch";

    #[test]
    fn scanning_a_payment_link_fills_in_the_send_screen() {
        let ctx = egui::Context::default();
        let mut app = MobileApp::new(&ctx, Controller::offline(demo_snapshot(Appearance::Light)));
        app.set_camera(Some(Arc::new(StillCamera::showing_qr(LINK).unwrap())));
        let mut h = Harness::builder()
            .with_size(egui::vec2(393.0, 852.0))
            .build_state(
                |ctx, app: &mut MobileApp| app.ui(ctx, Insets::default(), false),
                app,
            );
        h.state_mut().set_tab(Tab::Send);
        h.run_steps(2);
        h.get_by_label("Scan QR code").click();
        let start = Instant::now();
        while h.state().send.to.is_empty() {
            assert!(start.elapsed() < Duration::from_secs(10), "nothing scanned");
            h.step();
            std::thread::sleep(Duration::from_millis(20));
        }
        h.run_steps(3);
        assert_eq!(h.state().send.to, LINK);
        assert!(!h.state().scan.is_open(), "scanner stayed open");
        // The link's amount and note are filled in too.
        assert_eq!(h.state().send.amount, "25");
        assert_eq!(h.state().send.memo, "Lunch");
    }

    #[test]
    fn without_a_camera_there_is_no_scan_button() {
        let ctx = egui::Context::default();
        let mut app = MobileApp::new(&ctx, Controller::offline(demo_snapshot(Appearance::Light)));
        app.set_tab(Tab::Send);
        let mut h = Harness::builder()
            .with_size(egui::vec2(393.0, 852.0))
            .build_state(
                |ctx, app: &mut MobileApp| app.ui(ctx, Insets::default(), false),
                app,
            );
        h.run_steps(2);
        assert!(h.query_by_label("Scan QR code").is_none());
    }
}
