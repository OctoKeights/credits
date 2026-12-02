#![forbid(unsafe_code)]

//! **Credits Desktop (`xcr-desktop`)**: the Credits wallet, exchange and one-click node for
//! Windows, macOS and Linux, in `egui`.
//!
//! The look and layout follow `docs/DESIGN.md` (§9 for desktop) and are drawn with the shared
//! design kit `xcr-ui`: a grouped left sidebar, a top bar with search and the command palette,
//! and screens built from the kit's cards, rows, buttons and chips. [`shell`] is the frame,
//! [`screens`] the destinations, [`kit`] the desktop-only building blocks and [`review`] the
//! dialog every signing action goes through.

mod atomic_swap;
mod backend;
mod bundles;
mod cancellable_ui;
mod converting_pay;
mod exchange;
mod family_tab;
mod gpu_wgpu;
mod kit;
mod merchant_tab;
mod nav;
mod offline_tab;
mod ownership_ui;
mod p2p_fiat;
mod payments_tab;
mod review;
mod safety_tab;
mod screens;
mod shell;
pub mod state;
mod theme_qr;
mod together_tab;
mod updater;
mod wallet_move;
mod wallet_tab;

#[cfg(test)]
mod screenshots;

use std::time::Duration;

use backend::{DesktopController, UserCommand};
use eframe::egui::{self, Vec2};
use shell::{DesktopUi, Host};
use theme_qr::{apply_credits_theme, build_app_icon, install_fonts};
use updater::APP_FULL_VERSION;

struct CreditsDesktopApp {
    ctrl: DesktopController,
    ui: DesktopUi,
    applied_dark_mode: Option<bool>,
}

impl CreditsDesktopApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let ctrl = DesktopController::start(cc.egui_ctx.clone());
        let initial_dark = ctrl.state.lock().unwrap().dark_mode;
        install_fonts(&cc.egui_ctx);
        apply_credits_theme(&cc.egui_ctx, initial_dark);
        let args: Vec<String> = std::env::args().skip(1).collect();
        let env = std::env::var("XCR_DESKTOP_TAB").ok();
        Self {
            ctrl,
            ui: DesktopUi::new(nav::initial_target(&args, env.as_deref())),
            applied_dark_mode: Some(initial_dark),
        }
    }
}

impl eframe::App for CreditsDesktopApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        ctx.request_repaint_after(Duration::from_secs(1));
        let snap = std::sync::Arc::clone(&self.ctrl.state.lock().unwrap());
        if self.applied_dark_mode != Some(snap.dark_mode) {
            apply_credits_theme(ctx, snap.dark_mode);
            self.applied_dark_mode = Some(snap.dark_mode);
        }
        let host = Host {
            cmd_tx: &self.ctrl.cmd_tx,
            app_dir: &self.ctrl.app_dir,
            secrets: &self.ctrl,
        };
        self.ui.show(ctx, &snap, &host);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        let _ = self.ctrl.cmd_tx.send(UserCommand::ShutdownAll);
    }
}

/// Runs the native `eframe` Credits Desktop application (or prints `--version`).
pub fn run_desktop_main() -> eframe::Result<()> {
    if std::env::args()
        .skip(1)
        .any(|a| matches!(a.as_str(), "--version" | "-V" | "version"))
    {
        println!("xcr-desktop {APP_FULL_VERSION}");
        return Ok(());
    }
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(format!("Credits ({APP_FULL_VERSION})"))
            .with_inner_size(Vec2::new(1440.0, 900.0))
            .with_min_inner_size(Vec2::new(960.0, 600.0))
            .with_icon(build_app_icon()),
        ..Default::default()
    };
    eframe::run_native(
        "Credits (XCR)",
        options,
        Box::new(|cc| Ok(Box::new(CreditsDesktopApp::new(cc)))),
    )
}

#[cfg(test)]
mod glyph_tests {
    /// Every desktop source file the UI text comes from, by name.
    const SOURCES: [(&str, &str); 47] = [
        ("main.rs", include_str!("main.rs")),
        ("lib.rs", include_str!("lib.rs")),
        ("state.rs", include_str!("state.rs")),
        ("backend.rs", include_str!("backend.rs")),
        (
            "backend/trade_plans.rs",
            include_str!("backend/trade_plans.rs"),
        ),
        ("backend/together.rs", include_str!("backend/together.rs")),
        (
            "payment_plans.rs",
            include_str!("../../xcr-sdk/src/payment_plans.rs"),
        ),
        (
            "bundle_plans.rs",
            include_str!("../../xcr-sdk/src/bundle_plans.rs"),
        ),
        ("exchange.rs", include_str!("exchange.rs")),
        ("wallet_tab.rs", include_str!("wallet_tab.rs")),
        ("atomic_swap.rs", include_str!("atomic_swap.rs")),
        ("p2p_fiat.rs", include_str!("p2p_fiat.rs")),
        ("theme_qr.rs", include_str!("theme_qr.rs")),
        ("converting_pay.rs", include_str!("converting_pay.rs")),
        ("bundles.rs", include_str!("bundles.rs")),
        ("together_tab.rs", include_str!("together_tab.rs")),
        ("payments_tab.rs", include_str!("payments_tab.rs")),
        ("ownership_ui.rs", include_str!("ownership_ui.rs")),
        ("cancellable_ui.rs", include_str!("cancellable_ui.rs")),
        ("wallet_move.rs", include_str!("wallet_move.rs")),
        ("review.rs", include_str!("review.rs")),
        ("kit.rs", include_str!("kit.rs")),
        ("nav.rs", include_str!("nav.rs")),
        ("shell.rs", include_str!("shell.rs")),
        ("screens/mod.rs", include_str!("screens/mod.rs")),
        ("screens/home.rs", include_str!("screens/home.rs")),
        ("screens/activity.rs", include_str!("screens/activity.rs")),
        ("screens/pay.rs", include_str!("screens/pay.rs")),
        ("screens/trade.rs", include_str!("screens/trade.rs")),
        ("screens/grow.rs", include_str!("screens/grow.rs")),
        ("screens/together.rs", include_str!("screens/together.rs")),
        ("screens/ownership.rs", include_str!("screens/ownership.rs")),
        ("screens/mining.rs", include_str!("screens/mining.rs")),
        ("screens/node.rs", include_str!("screens/node.rs")),
        ("screens/security.rs", include_str!("screens/security.rs")),
        ("screens/settings.rs", include_str!("screens/settings.rs")),
        ("family_tab.rs", include_str!("family_tab.rs")),
        ("merchant_tab.rs", include_str!("merchant_tab.rs")),
        ("offline_tab.rs", include_str!("offline_tab.rs")),
        ("safety_tab.rs", include_str!("safety_tab.rs")),
        (
            "wallet_safety.rs",
            include_str!("../../xcr-cli/src/wallet_safety.rs"),
        ),
        (
            "wallet_notebook.rs",
            include_str!("../../xcr-sdk/src/wallet_notebook.rs"),
        ),
        ("duress.rs", include_str!("../../xcr-sdk/src/duress.rs")),
        ("merchant.rs", include_str!("../../xcr-cli/src/merchant.rs")),
        ("reserves.rs", include_str!("../../xcr-sdk/src/reserves.rs")),
        (
            "payment_receipts.rs",
            include_str!("../../xcr-sdk/src/payment_receipts.rs"),
        ),
        (
            "screens/onboarding.rs",
            include_str!("screens/onboarding.rs"),
        ),
    ];

    /// Files whose text is backend messages rather than screens: they may still start lines
    /// with an emoji, which the activity feed and toasts strip (`kit::clean`).
    const MESSAGES_ONLY: [&str; 11] = [
        "wallet_safety.rs",
        "wallet_notebook.rs",
        "duress.rs",
        "merchant.rs",
        "reserves.rs",
        "payment_receipts.rs",
        "backend.rs",
        "backend/trade_plans.rs",
        "backend/together.rs",
        "payment_plans.rs",
        "bundle_plans.rs",
    ];

    fn drawn_lines(src: &str) -> impl Iterator<Item = (usize, &str)> {
        src.lines()
            .enumerate()
            .filter(|(_, l)| !l.trim_start().starts_with("//"))
    }

    /// Every non-ASCII character the desktop UI draws must exist in the installed fonts, or it
    /// renders as an empty box.
    #[test]
    fn every_ui_glyph_is_in_the_installed_fonts() {
        let ctx = eframe::egui::Context::default();
        crate::theme_qr::install_fonts(&ctx);
        let _ = ctx.run(Default::default(), |_| {});
        let font = eframe::egui::FontId::proportional(14.0);
        let mut missing: Vec<char> = SOURCES
            .iter()
            .flat_map(|(_, s)| drawn_lines(s).flat_map(|(_, l)| l.chars()))
            .filter(|c| !c.is_ascii() && *c != '\u{200d}' && *c != '\u{fe0f}')
            .filter(|c| !ctx.fonts(|f| f.has_glyph(&font, *c)))
            .collect();
        missing.sort_unstable();
        missing.dedup();
        assert!(
            missing.is_empty(),
            "glyphs missing from the fonts: {missing:?}"
        );
    }

    /// Icons come from `xcr_ui::Icon`, not emoji: emoji render differently on every OS and
    /// look blurry next to text (`docs/DESIGN.md` §5). Typographic marks are fine.
    #[test]
    fn screens_draw_no_emoji() {
        let allowed = "·…—–•≈→←“”‘’×±€£≥≤⇄∀↑↓−";
        let mut found = Vec::new();
        for (name, src) in SOURCES {
            if MESSAGES_ONLY.contains(&name) {
                continue;
            }
            for (n, line) in drawn_lines(src) {
                for c in line.chars() {
                    if !c.is_ascii() && !allowed.contains(c) {
                        found.push(format!("{name}:{}: {c:?}", n + 1));
                    }
                }
            }
        }
        assert!(found.is_empty(), "emoji or stray symbols: {found:#?}");
    }
}
