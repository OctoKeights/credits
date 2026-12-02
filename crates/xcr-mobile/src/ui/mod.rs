//! Touch-first egui UI shared by Android and iOS, built from the `xcr-ui` kit. Design rules:
//! `docs/DESIGN.md` (§7 information architecture, §8 phones).
//!
//! The shell is a bottom bar with five labelled destinations (Home, Pay, Trade, Grow, You) and
//! a stack of screens pushed over them (Together, Security, Settings…), which hide the bar and
//! show Back. Anything that signs a transaction goes through the review sheet ([`sheet`]) first,
//! so a stray tap never moves money. The system Back gesture closes the scanner, then the sheet,
//! then pops a screen, then returns to Home.

mod backup;
mod bundle;
mod cancellable;
mod convert;
mod earn;
mod family;
mod grow;
mod home;
mod merchant;
mod offline;
mod onboarding;
mod ownership;
mod p2p;
mod pay;
mod payments;
mod receive;
mod safety;
mod scan;
mod send;
mod settings;
mod sheet;
mod theme;
mod together;
mod trade;
mod wallet_move;
mod widgets;
mod you;

use std::sync::Arc;
use std::time::{Duration, Instant};

use egui::{Align2, CornerRadius, Id, Margin, Pos2, Rect, Sense, Stroke, Vec2};
use xcr_ui::{Icon, IconStyle, StatusChip, TextRole, Toast, Tone, Weight, space};

use crate::core::{Appearance, Command, Controller, Snapshot};
use crate::runner::{Haptic, Insets};
use theme::Palette;

pub use family::Section as FamilySection;
pub use merchant::Section as MerchantScreen;
pub use offline::Section as OfflineSection;
pub use payments::Section as PaymentsScreen;
pub use safety::Section as SafeguardsSection;
pub use sheet::Review;
pub use together::Section as TogetherSection;

/// Height of the bottom bar, above the home indicator.
const TAB_BAR_HEIGHT: f32 = 64.0;

/// A screen inside the Trade tab, for deep links and screenshots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TradeScreen {
    /// Best-price swap of tokens on Credits.
    Swap,
    /// Limit orders, the live book and your open orders.
    Orders,
    /// Several steps, all or nothing.
    Bundle,
    CoinOffers,
    MakeCoinOffer,
    MySwaps,
    BuyForCash,
    SellForCash,
    CashTrades,
}

/// The five destinations in the bottom bar (`docs/DESIGN.md` §8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    Home,
    Pay,
    Trade,
    Grow,
    You,
}

impl Tab {
    pub const ALL: [Tab; 5] = [Tab::Home, Tab::Pay, Tab::Trade, Tab::Grow, Tab::You];

    pub fn label(self) -> &'static str {
        match self {
            Tab::Home => "Home",
            Tab::Pay => "Pay",
            Tab::Trade => "Trade",
            Tab::Grow => "Grow",
            Tab::You => "You",
        }
    }

    fn icon(self) -> Icon {
        match self {
            Tab::Home => Icon::Home,
            Tab::Pay => Icon::Pay,
            Tab::Trade => Icon::Trade,
            Tab::Grow => Icon::Grow,
            Tab::You => Icon::You,
        }
    }
}

/// A screen pushed over a tab. Back pops it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    /// All recent activity, grouped by day.
    Activity,
    /// Writing down the recovery phrase, then checking it by choosing words.
    Backup,
    /// One of the "More ways to pay" (which one is in the payments state).
    Payments,
    /// Your `@handle`.
    Handle,
    /// Held payments, group pledges, burn receipts and polls.
    Together,
    /// Deeds, endorsements and the deposit filter.
    Ownership,
    /// Family pockets and guardian keys: a home for them, not yet filled.
    Family,
    /// The security checkup, lock and recovery phrase.
    Security,
    /// Network, sync and connection status.
    Connectivity,
    /// Appearance, hide balances, network.
    Settings,
    /// Open-source licences.
    Licences,
    /// Proving ownership to an exchange, tax records, the public address.
    Advanced,
    /// Paying and getting paid with no internet, and sending through someone else's connection.
    Offline,
    /// Receipts, refunds and exchange reserves: the merchant tools.
    Merchant,
}

impl Route {
    fn tab(self) -> Tab {
        match self {
            Route::Activity | Route::Backup => Tab::Home,
            Route::Payments | Route::Handle | Route::Offline | Route::Merchant => Tab::Pay,
            _ => Tab::You,
        }
    }
}

/// Where a screen asked to go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Go {
    Tab(Tab),
    Push(Route),
    Send,
    Receive,
    Swap,
    Scan,
    Payments(payments::Section),
    Trade(TradeScreen),
    /// Grow, on the Safety Vault.
    Vault,
}

/// Which Paste button asked for the clipboard.
enum PasteTo {
    Send,
    P2p(p2p::PasteField),
    Challenge,
    Payments(payments::PasteField),
    EndorsementProof,
    Together(together::PasteField),
    Merchant(merchant::PasteField),
    Offline(offline::PasteField),
    Family(family::PasteField),
    Safety(safety::PasteField),
}

pub struct MobileApp {
    ctrl: Controller,
    tab: Tab,
    stack: Vec<Route>,
    applied: Option<Appearance>,
    review: Option<Review>,
    /// Where the clipboard text the runner is fetching should go.
    paste_into: PasteTo,
    onboarding: onboarding::State,
    backup: backup::State,
    pay: pay::State,
    send: send::State,
    receive: receive::State,
    trade: trade::State,
    grow: grow::State,
    settings: settings::State,
    wallet_move: wallet_move::State,
    ownership: ownership::State,
    camera: Option<Arc<dyn crate::core::Camera>>,
    scan: scan::State,
    payments: payments::State,
    together: together::State,
    merchant: merchant::State,
    offline: offline::State,
    family: family::State,
    safety: safety::State,
    cancellable: cancellable::State,
    /// The last toast seen, so each one gives one haptic.
    toast_seen: Option<Instant>,
    haptic: Option<Haptic>,
}

impl MobileApp {
    pub fn new(ctx: &egui::Context, ctrl: Controller) -> Self {
        theme::install(ctx);
        Self {
            ctrl,
            tab: Tab::Home,
            stack: Vec::new(),
            applied: None,
            review: None,
            paste_into: PasteTo::Send,
            onboarding: Default::default(),
            backup: Default::default(),
            pay: Default::default(),
            send: Default::default(),
            receive: Default::default(),
            trade: Default::default(),
            grow: Default::default(),
            settings: Default::default(),
            wallet_move: Default::default(),
            ownership: Default::default(),
            camera: None,
            scan: Default::default(),
            payments: Default::default(),
            together: Default::default(),
            merchant: Default::default(),
            offline: Default::default(),
            family: Default::default(),
            safety: Default::default(),
            cancellable: Default::default(),
            toast_seen: None,
            haptic: None,
        }
    }

    /// The tab showing (under any pushed screens).
    pub fn tab(&self) -> Tab {
        self.tab
    }

    /// The pushed screen showing, if any.
    pub fn route(&self) -> Option<Route> {
        self.stack.last().copied()
    }

    /// Switches tab and clears pushed screens, e.g. for screenshots or deep links.
    pub fn set_tab(&mut self, tab: Tab) {
        self.tab = tab;
        self.stack.clear();
    }

    /// Opens a screen over its tab, e.g. for screenshots or deep links.
    pub fn open(&mut self, route: Route) {
        self.tab = route.tab();
        self.stack.clear();
        self.stack.push(route);
    }

    /// Opens Grow on the Safety Vault.
    pub fn open_vault(&mut self) {
        self.set_tab(Tab::Grow);
        self.grow.open_vault();
    }

    /// Opens Pay on Send.
    pub fn open_send(&mut self) {
        self.set_tab(Tab::Pay);
        self.pay.mode = pay::Mode::Send;
    }

    /// Opens Pay on Receive.
    pub fn open_receive(&mut self) {
        self.set_tab(Tab::Pay);
        self.pay.mode = pay::Mode::Receive;
    }

    /// Opens one of "More ways to pay" under Pay, e.g. for screenshots.
    pub fn open_payments(&mut self, section: payments::Section) {
        self.payments.section = section;
        if section == payments::Section::Closed {
            self.open_send();
        } else {
            self.open(Route::Payments);
        }
    }

    /// Opens a section of Family and recovery, e.g. for screenshots or deep links.
    pub fn open_family(&mut self, section: FamilySection) {
        self.open(Route::Family);
        self.family.section = section;
    }

    /// Opens a part of the merchant tools under Pay, e.g. for screenshots.
    pub fn open_merchant(&mut self, section: MerchantScreen) {
        self.open(Route::Merchant);
        self.merchant.section = section;
    }

    /// Opens a section of Offline under Pay, e.g. for screenshots or deep links.
    pub fn open_offline(&mut self, section: OfflineSection) {
        self.open(Route::Offline);
        self.offline.open(section);
    }

    /// Opens a section of the safeguards under Security, e.g. for screenshots.
    pub fn open_safeguards(&mut self, section: SafeguardsSection) {
        self.open(Route::Security);
        self.safety.section = section;
    }

    /// Opens Grow on phone mining.
    pub fn open_mining(&mut self) {
        self.set_tab(Tab::Grow);
        self.grow.open_mining();
    }

    /// Opens a section of Together, e.g. for screenshots or deep links.
    pub fn open_together(&mut self, section: TogetherSection) {
        self.open(Route::Together);
        self.together.open(section);
    }

    /// The platform camera, for Scan. Without one the Scan buttons are hidden.
    pub fn set_camera(&mut self, camera: Option<Arc<dyn crate::core::Camera>>) {
        self.camera = camera;
    }

    /// Opens the QR scanner, as Scan does. What it reads goes to Send.
    pub fn open_scanner(&mut self, ctx: &egui::Context) {
        if let Some(cam) = &self.camera {
            self.scan.open(ctx, cam);
        }
    }

    /// Opens a screen in the Trade tab.
    pub fn open_trade(&mut self, screen: TradeScreen) {
        self.set_tab(Tab::Trade);
        self.trade.open(screen);
    }

    /// Opens Advanced with "Prove you own this wallet" expanded and `challenge` filled in, e.g.
    /// for screenshots or an exchange's deep link.
    pub fn open_ownership_proof(&mut self, challenge: &str) {
        self.open(Route::Advanced);
        self.settings.open_proof(challenge);
    }

    /// Opens "Open-source licences", e.g. for screenshots.
    pub fn open_licences(&mut self) {
        self.open(Route::Licences);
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
        if std::mem::take(&mut self.ownership.paste_requested) {
            self.paste_into = PasteTo::EndorsementProof;
            return true;
        }
        if let Some(f) = self.together.paste.take() {
            self.paste_into = PasteTo::Together(f);
            return true;
        }
        if let Some(f) = self.merchant.paste.take() {
            self.paste_into = PasteTo::Merchant(f);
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
        if let Some(f) = self.safety.paste.take() {
            self.paste_into = PasteTo::Safety(f);
            return true;
        }
        false
    }

    /// Delivers clipboard text to whichever Paste button asked for it.
    pub fn deliver_paste(&mut self, text: &str) {
        match std::mem::replace(&mut self.paste_into, PasteTo::Send) {
            PasteTo::P2p(f) => self.trade.p2p.deliver_paste(f, text),
            PasteTo::Payments(f) => self.payments.deliver_paste(f, text),
            PasteTo::Challenge => self.settings.deliver_challenge(text),
            PasteTo::EndorsementProof => self.ownership.proof_input = text.trim().to_owned(),
            PasteTo::Together(f) => self.together.deliver_paste(f, text),
            PasteTo::Merchant(f) => self.merchant.deliver_paste(f, text),
            PasteTo::Offline(f) => self.offline.deliver_paste(f, text),
            PasteTo::Family(f) => self.family.deliver_paste(f, text),
            PasteTo::Safety(f) => self.safety.deliver_paste(f, text),
            PasteTo::Send => self.send.to = text.trim().to_owned(),
        }
    }

    /// The haptic the app asks for this frame, if any; the runner plays it.
    pub fn take_haptic(&mut self) -> Option<Haptic> {
        self.haptic.take()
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
    pub fn background(&self, ctx: &egui::Context) -> egui::Color32 {
        theme::palette(ctx).bg
    }

    /// Passes the system's reduce-motion setting on (the runner asks the platform).
    pub fn set_reduce_motion(&self, ctx: &egui::Context, reduce: bool) {
        theme::set_reduce_motion(ctx, reduce);
    }

    /// Draws one frame. `back` is true when the system back gesture or button was used.
    pub fn ui(&mut self, ctx: &egui::Context, insets: Insets, back: bool) {
        // Fonts set on a context take effect from its next frame, so a context the app hasn't
        // drawn on yet gets them now and this one frame stays blank.
        if !theme::installed(ctx) {
            theme::install(ctx);
            self.applied = None;
            ctx.request_repaint();
            return;
        }
        let snap = self.ctrl.snapshot();
        if self.applied != Some(snap.appearance) {
            theme::set_appearance(ctx, snap.appearance);
            self.applied = Some(snap.appearance);
        }
        let pal = theme::palette(ctx);

        // Leaving the unlocked area drops any half-finished review and pushed screens.
        if !snap.ready() {
            self.review = None;
            self.scan.close();
            self.stack.clear();
            self.tab = Tab::Home;
        }

        let escape = ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape));
        if back || escape {
            self.go_back(&snap);
        }

        self.send.can_scan = self.camera.is_some();
        // The phone miner pauses while the camera is open.
        self.ctrl.set_busy_screen(self.scan.is_open());
        if snap.ready() {
            self.main_shell(ctx, &snap, &pal, insets);
        } else {
            self.onboarding_shell(ctx, &snap, &pal, insets);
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
            // Offline payments and codes to pass on open Offline, Family codes (a join code, a
            // child's request) open Family, codes for "More ways to pay" and merchant codes
            // open there, and anything else goes to Send's recipient box.
            if self.offline.accept_code(&text) {
                self.open(Route::Offline);
            } else if self.family.accept_code(&text) {
                self.open(Route::Family);
            } else if self.merchant.accept_code(&text) {
                self.open(Route::Merchant);
            } else {
                if !self.payments.accept_code(&text) {
                    self.send.to = text.trim().to_owned();
                }
                self.open_send();
            }
        }
        // The same for a code pasted or typed into the Send screen's recipient box.
        let to = self.send.to.trim();
        if (to.starts_with(xcr_sdk::offline_allowance::OFFLINE_PAYMENT_PREFIX)
            || to.starts_with(xcr_cli::offline::RELAY_PREFIX))
            && self.offline.accept_code(&self.send.to.clone())
        {
            self.send.to.clear();
            self.open(Route::Offline);
        }
        if self.payments.accept_code(&self.send.to) {
            self.send.to.clear();
        }
        if self.merchant.accept_code(&self.send.to) {
            self.send.to.clear();
            self.open(Route::Merchant);
        }
        if self.family.accept_code(&self.send.to) {
            self.send.to.clear();
            self.open(Route::Family);
        }
        if self.payments.section != payments::Section::Closed
            && self.route() != Some(Route::Payments)
            && self.tab == Tab::Pay
        {
            self.open(Route::Payments);
        }
        self.feedback(&snap);
        self.snackbar(ctx, &snap, &pal, insets);
        self.review_sheet(ctx, &snap, insets);
    }

    /// Back: the scanner, then the sheet, then a pushed screen, then Home.
    fn go_back(&mut self, snap: &Snapshot) {
        if self.scan.is_open() {
            self.scan.close();
        } else if self.review.is_some() {
            self.review = None;
        } else if !snap.ready() {
            self.onboarding.back();
        } else if let Some(r) = self.stack.pop() {
            if r == Route::Payments {
                self.payments.section = payments::Section::Closed;
            }
        } else if self.tab != Tab::Home {
            self.tab = Tab::Home;
        }
    }

    fn navigate(&mut self, ctx: &egui::Context, go: Go) {
        match go {
            Go::Tab(t) => {
                if t != self.tab {
                    self.haptic = Some(Haptic::Selection);
                }
                self.set_tab(t);
            }
            Go::Push(r) => {
                if r.tab() != self.tab {
                    self.tab = r.tab();
                    self.stack.clear();
                }
                if self.route() != Some(r) {
                    self.stack.push(r);
                }
            }
            Go::Send => self.open_send(),
            Go::Receive => self.open_receive(),
            Go::Swap => self.open_trade(TradeScreen::Swap),
            Go::Scan => self.open_scanner(ctx),
            Go::Payments(s) => self.open_payments(s),
            Go::Trade(s) => self.open_trade(s),
            Go::Vault => {
                self.set_tab(Tab::Grow);
                self.grow.open_vault();
            }
        }
    }

    /// One haptic per toast: success after something went through, a warning when refused.
    fn feedback(&mut self, snap: &Snapshot) {
        if let Some((_, ok, at)) = &snap.toast
            && self.toast_seen != Some(*at)
        {
            self.toast_seen = Some(*at);
            self.haptic = Some(if *ok {
                Haptic::Success
            } else {
                Haptic::Warning
            });
        }
    }

    fn onboarding_shell(
        &mut self,
        ctx: &egui::Context,
        snap: &Snapshot,
        pal: &Palette,
        insets: Insets,
    ) {
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(pal.bg).inner_margin(margins(
                insets,
                space::LG,
                space::MD,
            )))
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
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
        let route = self.route();
        let mut go = self.header(ctx, snap, pal, insets, route);
        if route.is_none()
            && let Some(t) = self.tab_bar(ctx, pal, insets)
        {
            go = Some(Go::Tab(t));
        }

        let bottom = if route.is_none() { 0.0 } else { insets.bottom };
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(pal.bg).inner_margin(Margin {
                left: (insets.left + space::SCREEN_MARGIN) as i8,
                right: (insets.right + space::SCREEN_MARGIN) as i8,
                top: 0,
                bottom: bottom as i8,
            }))
            .show(ctx, |ui| {
                let salt = (self.tab as u8, route.map(|r| r as u8));
                egui::ScrollArea::vertical()
                    .id_salt(salt)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = space::CARD_GAP;
                        ui.add_space(space::XS);
                        let mut nav = None;
                        let review = self.screen(ui, snap, pal, route, &mut nav);
                        if let Some(r) = review {
                            self.review = Some(r);
                        }
                        if nav.is_some() {
                            go = nav;
                        }
                        ui.add_space(space::XXXL);
                    });
            });
        if let Some(g) = go {
            self.navigate(ctx, g);
        }
    }

    /// The screen under the header: a pushed route or the tab's own screen.
    fn screen(
        &mut self,
        ui: &mut egui::Ui,
        snap: &Arc<Snapshot>,
        pal: &Palette,
        route: Option<Route>,
        nav: &mut Option<Go>,
    ) -> Option<Review> {
        let ctrl = &self.ctrl;
        match route {
            None => match self.tab {
                Tab::Home => {
                    let can_scan = self.camera.is_some();
                    home::show(ui, pal, snap, ctrl, &mut self.wallet_move, can_scan, nav);
                    None
                }
                Tab::Pay => pay::show(
                    ui,
                    pal,
                    snap,
                    ctrl,
                    &mut self.pay,
                    &mut self.send,
                    &mut self.receive,
                    nav,
                ),
                Tab::Trade => trade::show(ui, pal, snap, ctrl, &mut self.trade),
                Tab::Grow => grow::show(ui, pal, snap, ctrl, &mut self.grow),
                Tab::You => {
                    you::show(ui, pal, snap, nav);
                    None
                }
            },
            Some(Route::Activity) => {
                home::activity(ui, pal, snap, usize::MAX, nav);
                None
            }
            Some(Route::Backup) => {
                if backup::show(ui, pal, ctrl, &mut self.backup) {
                    *nav = Some(Go::Tab(Tab::Home));
                }
                None
            }
            Some(Route::Payments) => payments::show(ui, pal, snap, ctrl, &mut self.payments),
            Some(Route::Handle) => receive::handle(ui, pal, snap, &mut self.receive),
            Some(Route::Together) => together::show(ui, pal, snap, ctrl, &mut self.together),
            Some(Route::Ownership) => {
                let r = ownership::show(ui, pal, snap, ctrl, &mut self.ownership);
                let f = ownership::deposit_filter(ui, pal, snap, ctrl, &mut self.ownership);
                r.or(f)
            }
            Some(Route::Family) => {
                let f = family::show(ui, pal, snap, ctrl, &mut self.family);
                let g = family::guardian(ui, pal, snap, ctrl, &mut self.family);
                f.or(g)
            }
            Some(Route::Security) => {
                settings::security(ui, pal, snap, ctrl, &mut self.settings, nav);
                safety::show(ui, pal, snap, ctrl, &mut self.safety);
                None
            }
            Some(Route::Offline) => offline::show(ui, pal, snap, ctrl, &mut self.offline),
            Some(Route::Merchant) => merchant::show(ui, pal, snap, ctrl, &mut self.merchant),
            Some(Route::Connectivity) => {
                you::connectivity(ui, pal, snap, ctrl);
                None
            }
            Some(Route::Settings) => {
                settings::show(ui, pal, snap, ctrl, &mut self.settings, nav);
                cancellable::threshold_setting(ui, pal, snap, ctrl, &mut self.cancellable);
                None
            }
            Some(Route::Licences) => {
                settings::licences(ui, pal, &mut self.settings);
                None
            }
            Some(Route::Advanced) => {
                settings::advanced(ui, pal, snap, ctrl, &mut self.settings);
                None
            }
        }
    }

    fn route_title(&self, route: Route) -> &'static str {
        match route {
            Route::Activity => "Activity",
            Route::Backup => "Back up your phrase",
            Route::Payments => self.payments.section.title(),
            Route::Handle => "Your handle",
            Route::Together => "Together",
            Route::Ownership => "Ownership",
            Route::Family => "Family and recovery",
            Route::Security => "Security",
            Route::Connectivity => "Offline and connectivity",
            Route::Settings => "Settings",
            Route::Licences => "Open-source licences",
            Route::Advanced => "Advanced",
            Route::Offline => "Offline",
            Route::Merchant => "Merchant tools",
        }
    }

    /// The top bar: on a tab its title (the Credits mark on Home), the network status and, on
    /// Home, Scan; on a pushed screen Back and the screen's title.
    fn header(
        &mut self,
        ctx: &egui::Context,
        snap: &Snapshot,
        pal: &Palette,
        insets: Insets,
        route: Option<Route>,
    ) -> Option<Go> {
        let theme = theme::kit(ctx);
        let mut go = None;
        let mut pop = false;
        egui::TopBottomPanel::top("header")
            .frame(egui::Frame::NONE.fill(pal.bg).inner_margin(Margin {
                left: (insets.left + space::SCREEN_MARGIN - 4.0) as i8,
                right: (insets.right + space::SCREEN_MARGIN - 4.0) as i8,
                top: (insets.top + space::XS) as i8,
                bottom: space::XS as i8,
            }))
            .show_separator_line(false)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.set_min_height(theme.density.min_target());
                    match route {
                        Some(r) => {
                            if xcr_ui::icon_button(ui, &theme, Icon::Back).clicked() {
                                pop = true;
                            }
                            ui.add(
                                egui::Label::new(
                                    TextRole::Title2.text(self.route_title(r)).color(pal.text),
                                )
                                .truncate(),
                            );
                        }
                        None if self.tab == Tab::Home => {
                            ui.add_space(4.0);
                            xcr_ui::mark(ui, 28.0);
                            ui.label(TextRole::Title2.text("Credits").color(pal.text));
                        }
                        None => {
                            ui.add_space(4.0);
                            ui.label(TextRole::Title2.text(self.tab.label()).color(pal.text));
                        }
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if route.is_none()
                            && self.tab == Tab::Home
                            && self.camera.is_some()
                            && xcr_ui::icon_button(ui, &theme, Icon::Scan).clicked()
                        {
                            go = Some(Go::Scan);
                        }
                        // On tabs only: pushed screens need the width for their title.
                        if route.is_none() {
                            let chip = network_chip(snap).show(ui, &theme);
                            let tap = ui.interact(
                                chip.rect.expand(8.0),
                                chip.id.with("tap"),
                                Sense::click(),
                            );
                            if tap.clicked() {
                                go = Some(Go::Push(Route::Connectivity));
                            }
                        }
                    });
                });
            });
        if pop {
            self.go_back(snap);
        }
        go
    }

    /// The bottom bar: five labelled destinations, the selected one with a filled icon, the
    /// accent colour and an indicator pill. Returns the tab tapped.
    fn tab_bar(&mut self, ctx: &egui::Context, pal: &Palette, insets: Insets) -> Option<Tab> {
        let mut picked = None;
        egui::TopBottomPanel::bottom("tabs")
            .frame(egui::Frame::NONE.fill(pal.surface).inner_margin(Margin {
                left: insets.left as i8,
                right: insets.right as i8,
                top: 0,
                bottom: insets.bottom as i8,
            }))
            .show_separator_line(false)
            .show(ctx, |ui| {
                let full = ui.max_rect();
                ui.painter()
                    .hline(full.x_range(), full.top(), Stroke::new(1.0_f32, pal.border));
                let w = ui.available_width() / Tab::ALL.len() as f32;
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    for tab in Tab::ALL {
                        let on = self.tab == tab;
                        let (rect, resp) =
                            ui.allocate_exact_size(Vec2::new(w, TAB_BAR_HEIGHT), Sense::click());
                        resp.widget_info(|| {
                            egui::WidgetInfo::selected(
                                egui::WidgetType::SelectableLabel,
                                true,
                                on,
                                tab.label(),
                            )
                        });
                        let p = ui.painter();
                        let icon_c = Pos2::new(rect.center().x, rect.top() + 22.0);
                        if on {
                            p.rect_filled(
                                Rect::from_center_size(icon_c, Vec2::new(56.0, 30.0)),
                                CornerRadius::same(xcr_ui::radius::PILL),
                                pal.primary_soft,
                            );
                        }
                        let (style, col) = if on {
                            (IconStyle::Fill, pal.primary)
                        } else {
                            (IconStyle::Regular, pal.text_muted)
                        };
                        tab.icon().paint(p, icon_c, 24.0, col, style);
                        let (weight, label_col) = if on {
                            (Weight::Semibold, pal.text)
                        } else {
                            (Weight::Medium, pal.text_muted)
                        };
                        p.text(
                            Pos2::new(rect.center().x, rect.bottom() - 13.0),
                            Align2::CENTER_CENTER,
                            tab.label(),
                            TextRole::Caption.font_weighted(weight),
                            label_col,
                        );
                        if resp.has_focus() {
                            p.rect_stroke(
                                rect.shrink(4.0),
                                CornerRadius::same(xcr_ui::radius::CONTROL),
                                Stroke::new(2.0_f32, pal.primary),
                                egui::StrokeKind::Inside,
                            );
                        }
                        if resp.clicked() {
                            picked = Some(tab);
                        }
                    }
                });
            });
        picked
    }

    /// The result of an action (4 s, above the tab bar) or, while signing, a spinner with words.
    fn snackbar(&mut self, ctx: &egui::Context, snap: &Snapshot, pal: &Palette, insets: Insets) {
        let busy = snap.busy.as_deref();
        let secs = Toast::DURATION as u64;
        let toast = snap
            .toast
            .as_ref()
            .filter(|(_, _, at)| at.elapsed() < Duration::from_secs(secs));
        if busy.is_none() && toast.is_none() {
            return;
        }
        if let Some((_, _, at)) = toast {
            ctx.request_repaint_after(Duration::from_secs(secs).saturating_sub(at.elapsed()));
        }
        let above = if snap.ready() && self.route().is_none() {
            TAB_BAR_HEIGHT + space::SM
        } else {
            space::MD
        };
        let theme = theme::kit(ctx);
        egui::Area::new(Id::new("snackbar"))
            .order(egui::Order::Foreground)
            .anchor(
                Align2::CENTER_BOTTOM,
                Vec2::new(0.0, -(insets.bottom + above)),
            )
            .show(ctx, |ui| {
                let width = (ctx.screen_rect().width()
                    - 2.0 * space::SCREEN_MARGIN
                    - insets.left
                    - insets.right)
                    .max(200.0);
                ui.set_width(width);
                match (busy, toast) {
                    (Some(b), _) => {
                        // A spinner with words, only while something is being signed or sent.
                        egui::Frame::NONE
                            .fill(pal.text)
                            .corner_radius(CornerRadius::same(xcr_ui::radius::CARD))
                            .inner_margin(Margin::symmetric(16, 14))
                            .show(ui, |ui| {
                                ui.set_width(width - 32.0);
                                ui.horizontal(|ui| {
                                    ui.add(egui::Spinner::new().size(18.0).color(pal.surface));
                                    ui.add(
                                        egui::Label::new(
                                            TextRole::Subhead.text(b).color(pal.surface),
                                        )
                                        .wrap(),
                                    );
                                });
                            });
                    }
                    (None, Some((t, _, _))) => {
                        let acted = Toast::new(t).show(ui, &theme);
                        let tapped = ui
                            .interact(ui.min_rect(), Id::new("toast-tap"), Sense::click())
                            .clicked();
                        if acted || tapped {
                            self.ctrl.send(Command::DismissToast);
                        }
                    }
                    (None, None) => {}
                }
            });
    }

    /// The review step before signing: a bottom sheet over a dimmed scrim.
    fn review_sheet(&mut self, ctx: &egui::Context, snap: &Snapshot, insets: Insets) {
        let open = self.review.is_some();
        let dur = xcr_ui::motion::duration(xcr_ui::motion::SLOW, theme::reduce_motion(ctx));
        let t = if dur <= 0.0 {
            f32::from(u8::from(open))
        } else {
            ctx.animate_bool_with_time(Id::new("sheet_anim"), open, dur)
        };
        if t <= 0.0 {
            // Closed: the next sheet measures itself afresh.
            ctx.data_mut(|d| d.remove_temp::<f32>(Id::new("sheet-height")));
            return;
        }
        let Some(review) = self.review.as_mut() else {
            return;
        };
        let out = sheet::show(ctx, review, snap, &self.ctrl, insets, t);
        if out.confirmed {
            self.haptic = Some(Haptic::Selection);
        }
        if out.close {
            self.review = None;
        }
    }
}

/// The network and sync state, with an icon and a word (`docs/DESIGN.md` §1.3).
fn network_chip(snap: &Snapshot) -> StatusChip {
    match (snap.online, snap.last_sync) {
        (true, Some(_)) => StatusChip::new(Tone::Success, Icon::Online, snap.network.label()),
        (true, None) => StatusChip::new(Tone::Info, Icon::Syncing, "Syncing"),
        (false, _) => StatusChip::new(Tone::Warning, Icon::Offline, "Offline"),
    }
}

fn margins(insets: Insets, h: f32, v: f32) -> Margin {
    Margin {
        left: (insets.left + h) as i8,
        right: (insets.right + h) as i8,
        top: (insets.top + v) as i8,
        bottom: (insets.bottom + v) as i8,
    }
}

#[cfg(test)]
mod tests {
    /// Every non-ASCII character in the UI must exist in the fonts the app embeds, or it
    /// renders as an empty box on the phone.
    #[test]
    fn every_ui_glyph_is_in_the_bundled_fonts() {
        let sources = [
            include_str!("mod.rs"),
            include_str!("backup.rs"),
            include_str!("bundle.rs"),
            include_str!("../../../xcr-sdk/src/bundle_plans.rs"),
            include_str!("convert.rs"),
            include_str!("../../../xcr-sdk/src/payment_plans.rs"),
            include_str!("grow.rs"),
            include_str!("home.rs"),
            include_str!("onboarding.rs"),
            include_str!("ownership.rs"),
            include_str!("p2p.rs"),
            include_str!("pay.rs"),
            include_str!("payments.rs"),
            include_str!("receive.rs"),
            include_str!("scan.rs"),
            include_str!("send.rs"),
            include_str!("settings.rs"),
            include_str!("sheet.rs"),
            include_str!("together.rs"),
            include_str!("../core/controller/together.rs"),
            include_str!("../../../xcr-cli/src/community.rs"),
            include_str!("trade.rs"),
            include_str!("wallet_move.rs"),
            include_str!("widgets.rs"),
            include_str!("you.rs"),
            include_str!("cancellable.rs"),
            include_str!("../core/controller/cancellable.rs"),
            include_str!("../../../xcr-cli/src/cancellable.rs"),
            include_str!("../../../xcr-sdk/src/cancellable_sends.rs"),
            include_str!("earn.rs"),
            include_str!("family.rs"),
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
            include_str!("../core/controller.rs"),
            include_str!("../core/demo.rs"),
            include_str!("../core/mod.rs"),
            include_str!("../../../xcr-sdk/src/recipient.rs"),
            // Licence texts shown in Settings.
            include_str!("../../assets/licences.txt"),
            include_str!("../../assets/APACHE-2.0.txt"),
        ];
        let ctx = egui::Context::default();
        xcr_ui::install_fonts(&ctx);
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
            "glyphs missing from the embedded fonts: {missing:?}"
        );
    }
}

#[cfg(test)]
mod shell_tests {
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;

    use super::*;
    use crate::core::StillCamera;
    use crate::core::demo::demo_snapshot;

    const LINK: &str = "xcr:@maya.xcr?chips=2500&memo=Lunch";
    const SIZE: egui::Vec2 = egui::vec2(393.0, 852.0);

    /// A harness whose frames see the system Back gesture when the test asks for it.
    fn harness(app: MobileApp) -> Harness<'static, MobileApp> {
        Harness::builder().with_size(SIZE).build_state(
            |ctx, app: &mut MobileApp| {
                let back = ctx.data_mut(|d| d.remove_temp::<bool>(Id::new("test-back")));
                app.ui(ctx, Insets::default(), back.unwrap_or(false));
            },
            app,
        )
    }

    fn back(h: &mut Harness<'static, MobileApp>) {
        h.ctx
            .data_mut(|d| d.insert_temp(Id::new("test-back"), true));
        h.run_steps(2);
    }

    fn pointer(h: &mut Harness<'static, MobileApp>, pos: Pos2, pressed: bool) {
        h.input_mut().events.push(egui::Event::PointerMoved(pos));
        h.input_mut().events.push(egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Default::default(),
        });
    }

    fn demo_app() -> MobileApp {
        let ctx = egui::Context::default();
        MobileApp::new(&ctx, Controller::offline(demo_snapshot(Appearance::Light)))
    }

    #[test]
    fn scanning_a_payment_link_fills_in_the_send_screen() {
        let mut app = demo_app();
        app.set_camera(Some(Arc::new(StillCamera::showing_qr(LINK).unwrap())));
        let mut h = harness(app);
        h.state_mut().open_send();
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
        assert_eq!(h.state().tab(), Tab::Pay);
        // The link's amount and note are filled in too.
        assert_eq!(h.state().send.amount, "25");
        assert_eq!(h.state().send.memo, "Lunch");
    }

    #[test]
    fn scan_in_the_home_header_opens_the_scanner() {
        let mut app = demo_app();
        app.set_camera(Some(Arc::new(StillCamera::showing_qr(LINK).unwrap())));
        let mut h = harness(app);
        h.run_steps(2);
        // The header's Scan comes first; the balance card's quick action is the second.
        let scans: Vec<_> = h.query_all_by_label("Scan").collect();
        assert_eq!(scans.len(), 2, "Scan in the header and on the balance card");
        scans[0].click();
        h.run_steps(2);
        assert!(h.state().scan.is_open());
        back(&mut h);
        assert!(!h.state().scan.is_open(), "Back left the scanner open");
    }

    #[test]
    fn without_a_camera_there_is_no_scan_button() {
        let mut app = demo_app();
        app.open_send();
        let mut h = harness(app);
        h.run_steps(2);
        assert!(h.query_by_label("Scan QR code").is_none());
        h.state_mut().set_tab(Tab::Home);
        h.run_steps(2);
        assert!(h.query_by_label("Scan").is_none());
    }

    #[test]
    fn the_tab_bar_switches_destinations() {
        let mut h = harness(demo_app());
        h.run_steps(2);
        let slot = SIZE.x / Tab::ALL.len() as f32;
        for (i, tab) in Tab::ALL.iter().enumerate().rev() {
            let pos = Pos2::new(slot * (i as f32 + 0.5), SIZE.y - TAB_BAR_HEIGHT / 2.0);
            pointer(&mut h, pos, true);
            h.step();
            pointer(&mut h, pos, false);
            h.run_steps(2);
            assert_eq!(h.state().tab(), *tab);
        }
    }

    #[test]
    fn back_closes_the_sheet_then_pops_the_screen_then_goes_home() {
        let mut app = demo_app();
        app.open(Route::Security);
        app.show_sample_review();
        let mut h = harness(app);
        h.run_steps(2);
        assert!(h.state().review.is_some());
        back(&mut h);
        assert!(h.state().review.is_none(), "sheet still open");
        assert_eq!(h.state().route(), Some(Route::Security));
        back(&mut h);
        assert_eq!(h.state().route(), None);
        assert_eq!(h.state().tab(), Tab::You);
        back(&mut h);
        assert_eq!(h.state().tab(), Tab::Home);
    }

    #[test]
    fn a_tap_on_confirm_does_not_sign_but_holding_does() {
        let mut h = harness(demo_app());
        h.state_mut().show_sample_review();
        h.run_steps(4);
        let label = h.state().review.as_ref().unwrap().confirm.clone();
        let b = h.get_by_label(&label).raw_bounds().expect("bounds");
        let c = Pos2::new(((b.x0 + b.x1) / 2.0) as f32, ((b.y0 + b.y1) / 2.0) as f32);
        // A quick tap: pressed and released at once.
        pointer(&mut h, c, true);
        h.step();
        pointer(&mut h, c, false);
        h.run_steps(2);
        assert!(h.state().review.is_some(), "a tap signed");
        // Held long enough: confirmed.
        pointer(&mut h, c, true);
        let start = Instant::now();
        while h.state().review.is_some() {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "holding never confirmed"
            );
            h.step();
            std::thread::sleep(Duration::from_millis(30));
        }
    }
}
