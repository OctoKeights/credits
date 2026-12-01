#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! **Credits Desktop (`xcr-desktop`)** — Native `egui` Consumer Wallet, Exchange & 1-Click Miner.
//!
//! Styled after the Limitless Application Kit (`themes.kopyov.com/limitless/`) with an edge-to-edge
//! `.gradient-8` (`#1bb6c3 -> #0d6ac3`) top blue banner, 1-click Light/Dark mode toggle, and a
//! centered `2/3`-width content container over a ~15–20% darker outer backdrop.

mod atomic_swap;
mod backend;
mod bundles;
mod cancellable_ui;
mod converting_pay;
mod exchange;
mod family_tab;
mod gpu_wgpu;
mod merchant_tab;
mod offline_tab;
mod ownership_ui;
mod p2p_fiat;
mod payments_tab;
mod review;
mod safety_tab;
mod theme_qr;
mod together_tab;
mod updater;
mod wallet_move;
mod wallet_tab;

use std::fs;
use std::time::Duration;

use backend::cancellable::CancellableCommand;
use backend::{
    ActiveNetworkMode, CpuPowerMode, DesktopController, UiSnapshot, UserCommand, format_countdown,
    format_vault_remaining, mask_figures_in_line, vault_unlock_progress,
};
use eframe::egui::{self, Color32, CornerRadius, Pos2, Rect, RichText, Stroke, Vec2};
use exchange::{ExchangeUiState, render_exchange_tab};
use review::Review;
use theme_qr::{
    BANNER_BLUE, BANNER_DARK_TEXT, LIMITLESS_YELLOW, ThemePalette, apply_credits_theme,
    banner_cta_button, banner_nav_pill, build_app_icon, draw_earnings_sparkline, draw_qr_code,
    install_fonts, limitless_blue_banner_shape, primary_button,
};
use updater::{
    APP_FULL_VERSION, APP_GIT_SHA, AutoUpdateStatus, OFFICIAL_RELEASE_PUBKEY_HEX,
    required_epoch_notice,
};
use wallet_tab::{WalletNavAction, WalletTabUiState, render_wallet_tab};

#[derive(Clone, Copy, PartialEq, Eq)]
enum MainTab {
    HomeAndEarnings,
    Wallet,
    SendAndReceive,
    Exchange,
    SavingsVault,
    AdvancedPrivacy,
    /// Held payments, group pledges, burn receipts and (where allowed) polls.
    Together,
    /// Alerts, contacts and check words, envelopes, and the duress PIN.
    Safeguards,
}

struct CreditsDesktopApp {
    ctrl: DesktopController,
    tab: MainTab,
    applied_dark_mode: Option<bool>,
    wallet_ui: WalletTabUiState,
    exchange_ui: ExchangeUiState,
    wizard_step: u8,
    setup_use_recovery: bool,
    setup_password: String,
    setup_words: String,
    wizard_enable_earning: bool,
    wizard_arm_mainnet: bool,
    wizard_gift_code: String,
    unlock_password: String,
    send_to: String,
    send_amount: String,
    send_memo: String,
    handle_input: String,
    gift_amount: String,
    gift_claims: u16,
    redeem_input: String,
    vault_amount: String,
    shield_amount: String,
    ownership_challenge: String,
    ownership_proof: Option<Result<String, String>>,
    show_recovery_modal: bool,
    qr_cache: Option<(String, xcr_sdk::QrCode)>,
    mnemonic_modal_cache: Option<(xcr_types::Address, String, String)>,
    move_ui: wallet_move::MoveUi,
    payments_ui: payments_tab::PaymentsUi,
    offline_ui: offline_tab::OfflineUi,
    merchant_ui: merchant_tab::MerchantUi,
    ownership_ui: ownership_ui::OwnershipUi,
    together_ui: together_tab::TogetherUi,
    family_ui: family_tab::FamilyUi,
    safety_ui: safety_tab::SafetyUi,
    cancellable_ui: cancellable_ui::CancellableUi,
}

impl CreditsDesktopApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let ctrl = DesktopController::start(cc.egui_ctx.clone());
        let initial_dark = ctrl.state.lock().unwrap().dark_mode;
        install_fonts(&cc.egui_ctx);
        apply_credits_theme(&cc.egui_ctx, initial_dark);
        Self {
            ctrl,
            tab: initial_tab(),
            applied_dark_mode: Some(initial_dark),
            wallet_ui: WalletTabUiState::default(),
            exchange_ui: ExchangeUiState::default(),
            wizard_step: 1,
            setup_use_recovery: false,
            setup_password: String::new(),
            setup_words: String::new(),
            wizard_enable_earning: true,
            wizard_arm_mainnet: true,
            wizard_gift_code: String::new(),
            unlock_password: String::new(),
            send_to: String::new(),
            send_amount: String::from("5.00"),
            send_memo: String::new(),
            handle_input: String::from("@"),
            gift_amount: String::from("1.00"),
            gift_claims: 1,
            redeem_input: String::new(),
            vault_amount: String::from("10.00"),
            shield_amount: String::from("2.00"),
            ownership_challenge: String::new(),
            ownership_proof: None,
            show_recovery_modal: false,
            qr_cache: None,
            mnemonic_modal_cache: None,
            move_ui: wallet_move::MoveUi::default(),
            payments_ui: payments_tab::PaymentsUi::default(),
            offline_ui: offline_tab::OfflineUi::default(),
            merchant_ui: merchant_tab::MerchantUi::default(),
            ownership_ui: ownership_ui::OwnershipUi::default(),
            together_ui: together_tab::TogetherUi::default(),
            family_ui: family_tab::FamilyUi::default(),
            safety_ui: safety_tab::SafetyUi::default(),
            cancellable_ui: cancellable_ui::CancellableUi::default(),
        }
    }

    fn ensure_mnemonic_cache(&mut self, snap: &UiSnapshot) {
        if snap.locked || !snap.initialized {
            self.mnemonic_modal_cache = None;
            return;
        }
        if self
            .mnemonic_modal_cache
            .as_ref()
            .is_some_and(|(addr, _, _)| *addr == snap.pocket_address)
        {
            return;
        }
        self.mnemonic_modal_cache = self
            .ctrl
            .export_mnemonic_if_unlocked()
            .map(|(words, card)| (snap.pocket_address, words, card));
    }

    /// Renders the edge-to-edge Limitless `.gradient-8` blue header banner (`#1bb6c3 -> #0d6ac3`)
    /// with top `bg-black/10` utility navbar (including the Dark/Light mode toggle right next to
    /// `Hide Figures`), summary band, and integrated bottom navigation strip.
    fn render_limitless_top_banner(
        &mut self,
        ctx: &egui::Context,
        snap: &UiSnapshot,
        pal: &ThemePalette,
    ) {
        let unlocked_ready = snap.initialized && snap.onboarding_done && !snap.locked;

        egui::TopBottomPanel::top("limitless_top_banner")
            .frame(egui::Frame::NONE)
            .show_separator_line(false)
            .show(ctx, |ui| {
                let painter = ui.painter();
                let grad_slot = painter.add(egui::Shape::Noop);
                let top_strip_slot = painter.add(egui::Shape::Noop);
                let top_div_slot = painter.add(egui::Shape::Noop);
                let tab_strip_slot = painter.add(egui::Shape::Noop);
                let bottom_edge_slot = painter.add(egui::Shape::Noop);

                ui.spacing_mut().item_spacing.y = 0.0;

                // 1. Top Utility Navbar
                let top_nav = egui::Frame::NONE
                    .inner_margin(egui::Margin::symmetric(18, 7))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("∀ Credits")
                                    .size(20.0)
                                    .strong()
                                    .color(Color32::WHITE),
                            )
                            .on_hover_text(format!(
                                "Credits Desktop {APP_FULL_VERSION} (Commit {APP_GIT_SHA})"
                            ));
                            if !snap.claimed_handle.is_empty() {
                                ui.label(
                                    RichText::new(&snap.claimed_handle)
                                        .strong()
                                        .color(LIMITLESS_YELLOW),
                                );
                            }

                            if snap.initialized && snap.onboarding_done {
                                ui.add_space(4.0);
                                let net_label = match snap.active_mode {
                                    ActiveNetworkMode::PracticeTestnet => {
                                        "🌐 Practice Network (Live)"
                                    }
                                    ActiveNetworkMode::MainnetLiveOrStandby => {
                                        "🚀 Mainnet (Jan 1, 2027)"
                                    }
                                };
                                let combo_txt_col = if pal.is_dark {
                                    Color32::WHITE
                                } else {
                                    BANNER_BLUE
                                };
                                egui::ComboBox::from_id_salt("net_mode_box")
                                    .selected_text(
                                        RichText::new(net_label).strong().color(combo_txt_col),
                                    )
                                    .show_ui(ui, |ui| {
                                        if ui
                                            .selectable_label(
                                                snap.active_mode
                                                    == ActiveNetworkMode::PracticeTestnet,
                                                "Practice Network (Live Today — Earn & Test)",
                                            )
                                            .clicked()
                                        {
                                            let _ = self.ctrl.cmd_tx.send(
                                                UserCommand::SetActiveNetwork(
                                                    ActiveNetworkMode::PracticeTestnet,
                                                ),
                                            );
                                        }
                                        if ui
                                            .selectable_label(
                                                snap.active_mode
                                                    == ActiveNetworkMode::MainnetLiveOrStandby,
                                                format!(
                                                    "Mainnet (Auto-Launches in {})",
                                                    format_countdown(snap.seconds_to_mainnet)
                                                ),
                                            )
                                            .clicked()
                                        {
                                            let _ = self.ctrl.cmd_tx.send(
                                                UserCommand::SetActiveNetwork(
                                                    ActiveNetworkMode::MainnetLiveOrStandby,
                                                ),
                                            );
                                        }
                                    });
                            }

                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    match &snap.update_status {
                                        AutoUpdateStatus::StagedReady { manifest } => {
                                            let lbl = format!(
                                                "✨ Update Ready ({}) — Restart",
                                                manifest.display_version()
                                            );
                                            if banner_cta_button(
                                                ui,
                                                &lbl,
                                                Color32::WHITE,
                                                BANNER_BLUE,
                                                Vec2::new(11.0, 5.5),
                                                13.0,
                                            )
                                            .on_hover_text(&manifest.notes)
                                            .clicked()
                                            {
                                                let _ = self
                                                    .ctrl
                                                    .cmd_tx
                                                    .send(UserCommand::ApplyUpdateAndRestart);
                                            }
                                            update_epoch_notice(ui, manifest.required_by_epoch);
                                        }
                                        AutoUpdateStatus::Available { manifest } => {
                                            let lbl =
                                                format!("⬇ Update {}", manifest.display_version());
                                            if banner_cta_button(
                                                ui,
                                                &lbl,
                                                Color32::WHITE,
                                                BANNER_BLUE,
                                                Vec2::new(11.0, 5.5),
                                                13.0,
                                            )
                                            .clicked()
                                            {
                                                let _ = self
                                                    .ctrl
                                                    .cmd_tx
                                                    .send(UserCommand::CheckForUpdatesNow);
                                            }
                                            update_epoch_notice(ui, manifest.required_by_epoch);
                                        }
                                        AutoUpdateStatus::Downloading {
                                            display_version,
                                            required_by_epoch,
                                        } => {
                                            ui.label(
                                                RichText::new(format!(
                                                    "⬇ Downloading {display_version}..."
                                                ))
                                                .small()
                                                .color(LIMITLESS_YELLOW),
                                            );
                                            update_epoch_notice(ui, *required_by_epoch);
                                        }
                                        _ => {}
                                    }

                                    if snap.initialized && snap.onboarding_done {
                                        if snap.locked {
                                            ui.label(
                                                RichText::new("🔒 Locked")
                                                    .strong()
                                                    .color(LIMITLESS_YELLOW),
                                            );
                                        } else if snap.encrypted_on_disk
                                            && banner_nav_pill(
                                                ui,
                                                "🔒 Lock",
                                                false,
                                                Vec2::new(10.0, 5.0),
                                                13.0,
                                            )
                                            .clicked()
                                        {
                                            let _ = self.ctrl.cmd_tx.send(UserCommand::LockWallet);
                                        }
                                    }

                                    // Dark / Light mode toggle right next to Hide Figures:
                                    let theme_lbl = if snap.dark_mode {
                                        "☀ Light"
                                    } else {
                                        "🌙 Dark"
                                    };
                                    if banner_nav_pill(
                                        ui,
                                        theme_lbl,
                                        snap.dark_mode,
                                        Vec2::new(10.0, 5.0),
                                        13.0,
                                    )
                                    .on_hover_text("Switch between Limitless Light and Dark theme")
                                    .clicked()
                                    {
                                        let _ = self
                                            .ctrl
                                            .cmd_tx
                                            .send(UserCommand::SetDarkMode(!snap.dark_mode));
                                    }

                                    if snap.initialized && snap.onboarding_done {
                                        let privacy_lbl = if snap.hide_figures {
                                            "🙈 Show Figures"
                                        } else {
                                            "👁 Hide Figures"
                                        };
                                        if banner_nav_pill(
                                            ui,
                                            privacy_lbl,
                                            snap.hide_figures,
                                            Vec2::new(10.0, 5.0),
                                            13.0,
                                        )
                                        .clicked()
                                        {
                                            let _ = self.ctrl.cmd_tx.send(
                                                UserCommand::SetHideFigures(!snap.hide_figures),
                                            );
                                        }

                                        let clicked_earn = if snap.earning_enabled {
                                            banner_cta_button(
                                                ui,
                                                "⚡ Earning: ON",
                                                LIMITLESS_YELLOW,
                                                BANNER_DARK_TEXT,
                                                Vec2::new(11.0, 5.5),
                                                13.0,
                                            )
                                            .clicked()
                                        } else {
                                            banner_nav_pill(
                                                ui,
                                                "⏸ Earning: Paused",
                                                false,
                                                Vec2::new(10.0, 5.0),
                                                13.0,
                                            )
                                            .clicked()
                                        };
                                        if clicked_earn {
                                            let _ = self.ctrl.cmd_tx.send(
                                                UserCommand::SetEarningEnabled(
                                                    !snap.earning_enabled,
                                                ),
                                            );
                                        }
                                    }

                                    let status_dot = if snap.node_online {
                                        RichText::new(format!(
                                            "● Online · {} nodes · Epoch #{}",
                                            snap.active_miners.max(1),
                                            snap.epoch
                                        ))
                                        .small()
                                        .strong()
                                        .color(Color32::from_rgb(209, 250, 229))
                                    } else {
                                        RichText::new("◌ Connecting to mesh...")
                                            .small()
                                            .color(LIMITLESS_YELLOW)
                                    };
                                    ui.label(status_dot);
                                },
                            );
                        });
                    });

                // 2. Middle Hero / Summary Band (`text-white` inside `.gradient-8`)
                egui::Frame::NONE
                    .inner_margin(egui::Margin::symmetric(18, 10))
                    .show(ui, |ui| {
                        if !snap.initialized || !snap.onboarding_done {
                            ui.horizontal(|ui| {
                                ui.vertical(|ui| {
                                    ui.label(
                                        RichText::new("Welcome to Credits")
                                            .size(19.5)
                                            .strong()
                                            .color(Color32::WHITE),
                                    );
                                    ui.label(
                                        RichText::new(
                                            "No premine · Payments settle in under a second · Your PC earns XCR automatically.",
                                        )
                                        .size(13.2)
                                        .color(Color32::from_rgba_unmultiplied(255, 255, 255, 225)),
                                    );
                                });
                            });
                        } else if snap.locked {
                            ui.horizontal(|ui| {
                                ui.vertical(|ui| {
                                    ui.label(
                                        RichText::new("🔒 Wallet Spending Key Locked")
                                            .size(19.0)
                                            .strong()
                                            .color(Color32::WHITE),
                                    );
                                    ui.label(
                                        RichText::new(
                                            "Your background node continues earning epoch rewards safely while locked.",
                                        )
                                        .size(13.2)
                                        .color(Color32::from_rgba_unmultiplied(255, 255, 255, 225)),
                                    );
                                });
                            });
                        } else {
                            let (hero_title, hero_sub) = match self.tab {
                                MainTab::HomeAndEarnings => (
                                    format!(
                                        "Available Balance: {}",
                                        snap.display_amount(snap.available_wallet_balance())
                                    ),
                                    format!(
                                        "Safety Vault: {}  ·  Session Earned: +{}",
                                        snap.display_amount(snap.total_in_vault()),
                                        if snap.hide_figures {
                                            String::from("•••• XCR")
                                        } else {
                                            snap.session_earned.format_display()
                                        }
                                    ),
                                ),
                                MainTab::Wallet => (
                                    String::from("Wallet"),
                                    String::from(
                                        "Everything you hold: XCR, your Safety Vault, private balance and tokens.",
                                    ),
                                ),
                                MainTab::SendAndReceive => (
                                    String::from("Send & Receive"),
                                    String::from(
                                        "Your first 3 transfers each day settle in about 200 ms, with no fee.",
                                    ),
                                ),
                                MainTab::Exchange => (
                                    String::from("Exchange"),
                                    String::from(
                                        "Swap tokens at the best available price, trade across chains, or buy and sell for cash.",
                                    ),
                                ),
                                MainTab::SavingsVault => (
                                    String::from("Safety Vault"),
                                    String::from(
                                        "Savings that take 24 hours to withdraw, so you can cancel anything you didn't start.",
                                    ),
                                ),
                                MainTab::AdvancedPrivacy => (
                                    String::from("Privacy & Updates"),
                                    String::from(
                                        "Hide amounts and who you pay, and keep the app up to date with signed updates.",
                                    ),
                                ),
                                MainTab::Together => (
                                    String::from("Together"),
                                    String::from(
                                        "Hold a payment for someone, pool money towards a goal, or burn coins with a public receipt.",
                                    ),
                                ),
                                MainTab::Safeguards => (
                                    String::from("Safeguards"),
                                    String::from(
                                        "Alerts, contacts you have checked, budget envelopes, and a duress PIN.",
                                    ),
                                ),
                            };

                            ui.horizontal(|ui| {
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 2.0;
                                    ui.label(
                                        RichText::new(hero_title)
                                            .size(19.0)
                                            .strong()
                                            .color(Color32::WHITE),
                                    );
                                    ui.label(
                                        RichText::new(hero_sub).size(12.8).color(
                                            Color32::from_rgba_unmultiplied(255, 255, 255, 224),
                                        ),
                                    );
                                });

                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if banner_cta_button(
                                            ui,
                                            "⇄ Exchange",
                                            LIMITLESS_YELLOW,
                                            BANNER_DARK_TEXT,
                                            Vec2::new(12.5, 6.0),
                                            13.2,
                                        )
                                        .clicked()
                                        {
                                            self.tab = MainTab::Exchange;
                                        }
                                        if banner_cta_button(
                                            ui,
                                            "💸 Quick Send",
                                            Color32::WHITE,
                                            BANNER_BLUE,
                                            Vec2::new(12.5, 6.0),
                                            13.2,
                                        )
                                        .clicked()
                                        {
                                            self.tab = MainTab::SendAndReceive;
                                        }
                                        ui.label(
                                            RichText::new(format!(
                                                "🚀 Mainnet: {}",
                                                format_countdown(snap.seconds_to_mainnet)
                                            ))
                                            .small()
                                            .color(Color32::from_rgba_unmultiplied(
                                                255, 255, 255, 228,
                                            )),
                                        );
                                    },
                                );
                            });
                        }
                    });

                // 3. Integrated Bottom Navigation Bar
                let mut maybe_tab_rect: Option<Rect> = None;
                if unlocked_ready {
                    let tab_resp = egui::Frame::NONE
                        .inner_margin(egui::Margin::symmetric(18, 6))
                        .show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 8.0;
                                for (target, label) in [
                                    (MainTab::HomeAndEarnings, "🏠 Home & Earnings"),
                                    (MainTab::Wallet, "💼 Wallet"),
                                    (MainTab::SendAndReceive, "💸 Send & Receive"),
                                    (MainTab::Exchange, "⇄ Exchange"),
                                    (MainTab::SavingsVault, "🛡 Safety Vault"),
                                    (MainTab::Together, "👥 Together"),
                                    (MainTab::Safeguards, "🔒 Safeguards"),
                                    (MainTab::AdvancedPrivacy, "⚙ Advanced"),
                                ] {
                                    if banner_nav_pill(
                                        ui,
                                        label,
                                        self.tab == target,
                                        Vec2::new(13.0, 6.0),
                                        13.5,
                                    )
                                    .clicked()
                                    {
                                        self.tab = target;
                                    }
                                }
                            });
                        });
                    maybe_tab_rect = Some(tab_resp.response.rect);
                }

                // Fill reserved background shape slots edge-to-edge behind all banner widgets:
                let full_rect = ui.min_rect();
                let top_rect = Rect::from_min_max(
                    Pos2::new(full_rect.min.x, full_rect.min.y),
                    Pos2::new(full_rect.max.x, top_nav.response.rect.max.y),
                );
                let painter = ui.painter();
                painter.set(grad_slot, limitless_blue_banner_shape(full_rect));
                painter.set(
                    top_strip_slot,
                    egui::Shape::rect_filled(
                        top_rect,
                        CornerRadius::ZERO,
                        Color32::from_rgba_unmultiplied(0, 0, 0, 26),
                    ),
                );
                painter.set(
                    top_div_slot,
                    egui::Shape::line_segment(
                        [
                            Pos2::new(top_rect.min.x, top_rect.max.y),
                            Pos2::new(top_rect.max.x, top_rect.max.y),
                        ],
                        Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 58)),
                    ),
                );
                if let Some(t_rect) = maybe_tab_rect {
                    let full_tab_rect = Rect::from_min_max(
                        Pos2::new(full_rect.min.x, t_rect.min.y),
                        Pos2::new(full_rect.max.x, full_rect.max.y),
                    );
                    painter.set(
                        tab_strip_slot,
                        egui::Shape::rect_filled(
                            full_tab_rect,
                            CornerRadius::ZERO,
                            Color32::from_rgba_unmultiplied(0, 0, 0, 32),
                        ),
                    );
                }
                painter.set(
                    bottom_edge_slot,
                    egui::Shape::line_segment(
                        [
                            Pos2::new(full_rect.min.x, full_rect.max.y),
                            Pos2::new(full_rect.max.x, full_rect.max.y),
                        ],
                        Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(9, 76, 145, 130)),
                    ),
                );
            });
    }

    fn render_wizard(&mut self, ui: &mut egui::Ui, snap: &UiSnapshot, pal: &ThemePalette) {
        let step = if !snap.initialized {
            1
        } else {
            self.wizard_step.max(2)
        };

        ui.add_space(4.0);
        pal.card_frame(22, 8).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            match step {
                1 => {
                    ui.label(
                        RichText::new("Step 1 of 3 — Create Your Personal Wallet")
                            .size(18.5)
                            .strong()
                            .color(pal.hero),
                    );
                    ui.label(
                        RichText::new(
                            "Your wallet lives strictly on your computer. No email, phone number, or ID required.",
                        )
                        .color(pal.muted),
                    );
                    ui.add_space(10.0);

                    ui.horizontal(|ui| {
                        ui.selectable_value(
                            &mut self.setup_use_recovery,
                            false,
                            "Create Brand-New Wallet",
                        );
                        ui.selectable_value(
                            &mut self.setup_use_recovery,
                            true,
                            "Restore from 24 Words",
                        );
                    });

                    if self.setup_use_recovery {
                        ui.label("Paste your 24 recovery words:");
                        ui.add(
                            egui::TextEdit::multiline(&mut self.setup_words)
                                .desired_rows(3)
                                .desired_width(f32::INFINITY),
                        );
                    }

                    ui.add_space(6.0);
                    ui.label("Optional PIN / Password to lock wallet on this PC (leave blank for instant open):");
                    let field = ui.add(
                        egui::TextEdit::singleline(&mut self.setup_password).margin(egui::Margin::symmetric(8, 7))
                            .password(true)
                            .hint_text("Optional password...")
                            .desired_width(ui.available_width().min(340.0)),
                    );
                    // Enter in the password field creates the wallet, like the button.
                    let enter = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    ui.add_space(14.0);

                    let clicked = ui
                        .add_sized(
                            [250.0, 40.0],
                            egui::Button::new(
                                RichText::new("Create My Wallet  ->")
                                    .strong()
                                    .color(Color32::WHITE),
                            )
                            .fill(pal.btn),
                        )
                        .clicked();
                    if clicked || enter {
                        let _ = self.ctrl.cmd_tx.send(UserCommand::CreateOrSetupWallet {
                            password: (!self.setup_password.is_empty())
                                .then(|| self.setup_password.clone()),
                            recovery_words: self
                                .setup_use_recovery
                                .then(|| self.setup_words.clone()),
                        });
                        self.wizard_step = 2;
                    }
                }

                2 => {
                    ui.label(
                        RichText::new("Step 2 of 3 — Save Your 24-Word Recovery Key")
                            .size(18.5)
                            .strong()
                            .color(pal.gold),
                    );
                    ui.label(
                        RichText::new(
                            "Write these 24 words down or save a backup file. Anyone with these words can recover your money if you ever buy a new computer.",
                        )
                        .color(pal.muted),
                    );
                    ui.add_space(8.0);

                    self.ensure_mnemonic_cache(snap);
                    if let Some((_, ref words, ref card)) = self.mnemonic_modal_cache {
                        pal.well_frame(14, 8).show(ui, |ui| {
                            ui.label(RichText::new(words).monospace().color(pal.text));
                        });
                        ui.horizontal_wrapped(|ui| {
                            if ui.button("📋 Copy 24 Words").clicked() {
                                ui.ctx().copy_text(words.clone());
                            }
                            if ui.button("💾 Save Backup Card to Folder").clicked() {
                                // In a decoy session this goes to its throwaway folder, so the
                                // real wallet's card is never overwritten.
                                let out = safety_tab::data_dir(&self.ctrl.app_dir)
                                    .join("Credits-Recovery-Card.txt");
                                let _ = fs::write(&out, card);
                            }
                            ui.label(
                                RichText::new(format!("Address: {}", snap.short_address))
                                    .monospace()
                                    .color(pal.muted),
                            );
                        });
                    }

                    ui.add_space(12.0);
                    if ui
                        .add_sized(
                            [230.0, 40.0],
                            egui::Button::new(
                                RichText::new("I Saved My Words  ->")
                                    .strong()
                                    .color(Color32::WHITE),
                            )
                            .fill(pal.btn),
                        )
                        .clicked()
                    {
                        self.wizard_step = 3;
                    }
                }

                _ => {
                    ui.label(
                        RichText::new("Step 3 of 3 — Start Earning Credits Automatically")
                            .size(18.5)
                            .strong()
                            .color(pal.green),
                    );
                    ui.label(
                        RichText::new(
                            "Credits has zero premine and zero insider coins — 100% of new coins are earned every 60 seconds by everyday computers like yours.",
                        )
                        .color(pal.muted),
                    );
                    ui.add_space(10.0);

                    ui.checkbox(
                        &mut self.wizard_enable_earning,
                        RichText::new("⚡ Join the network & earn Credits automatically in the background")
                            .strong(),
                    );
                    ui.checkbox(
                        &mut self.wizard_arm_mainnet,
                        RichText::new("🚀 Auto-start earning real Mainnet XCR on Jan 1, 2027 (00:00 UTC)")
                            .color(pal.hero),
                    );

                    ui.add_space(8.0);
                    ui.label(
                        RichText::new("Have a drop (xcrdrop1_...) from a friend? Paste it here (optional):")
                            .color(pal.muted),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.wizard_gift_code).margin(egui::Margin::symmetric(8, 7))
                            .hint_text("Optional xcrdrop1_... drop")
                            .desired_width(ui.available_width().min(420.0)),
                    );

                    ui.add_space(14.0);
                    if ui
                        .add_sized(
                            [270.0, 42.0],
                            egui::Button::new(
                                RichText::new("Start Earning & Open Wallet")
                                    .size(15.0)
                                    .strong()
                                    .color(Color32::WHITE),
                            )
                            .fill(pal.btn_green),
                        )
                        .clicked()
                    {
                        let _ = self.ctrl.cmd_tx.send(UserCommand::CompleteOnboarding {
                            enable_earning: self.wizard_enable_earning,
                            arm_mainnet: self.wizard_arm_mainnet,
                        });
                        if !self.wizard_gift_code.trim().is_empty() {
                            let _ = self.ctrl.cmd_tx.send(UserCommand::RedeemGiftOrHeldPayment {
                                code_or_id: self.wizard_gift_code.clone(),
                            });
                        }
                    }
                }
            }
        });
    }

    fn render_home_balance_card(
        &mut self,
        ui: &mut egui::Ui,
        snap: &UiSnapshot,
        pal: &ThemePalette,
        val_size: f32,
    ) {
        let avail_bal = snap.available_wallet_balance();
        pal.card_frame(14, 8).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Available Balance")
                        .small()
                        .strong()
                        .color(pal.muted),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let eye = if snap.hide_figures { "🙈" } else { "👁" };
                    if ui
                        .button(eye)
                        .on_hover_text("Hide or show all money figures")
                        .clicked()
                    {
                        let _ = self
                            .ctrl
                            .cmd_tx
                            .send(UserCommand::SetHideFigures(!snap.hide_figures));
                    }
                });
            });
            ui.label(
                RichText::new(snap.display_amount(avail_bal))
                    .size(val_size)
                    .strong()
                    .color(pal.hero),
            );
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                ui.label(
                    RichText::new(&snap.short_address)
                        .small()
                        .monospace()
                        .color(pal.muted),
                );
                if ui.button("📋 Copy").clicked() {
                    ui.ctx().copy_text(snap.short_address.clone());
                }
                if ui.button("🔑 Words").clicked() {
                    self.show_recovery_modal = !self.show_recovery_modal;
                }
            });
        });
    }

    fn render_home_vault_card(
        &mut self,
        ui: &mut egui::Ui,
        snap: &UiSnapshot,
        pal: &ThemePalette,
        val_size: f32,
    ) {
        let vault_total = snap.total_in_vault();
        pal.card_frame(14, 8).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("🛡 Safety Vault")
                        .small()
                        .strong()
                        .color(pal.muted),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Manage ->").clicked() {
                        self.tab = MainTab::SavingsVault;
                    }
                });
            });
            ui.label(
                RichText::new(snap.display_amount(vault_total))
                    .size(val_size)
                    .strong()
                    .color(pal.blue),
            );
            ui.add_space(4.0);
            if let Some(earliest) = snap.vault.pending.iter().min_by_key(|w| w.unlock_at_ms) {
                ui.label(
                    RichText::new(format!(
                        "⏳ {}",
                        format_vault_remaining(earliest.unlock_at_ms)
                    ))
                    .small()
                    .strong()
                    .color(pal.gold),
                );
            } else {
                ui.label(
                    RichText::new("Protected by 24h undo timer")
                        .small()
                        .color(pal.muted),
                );
            }
        });
    }

    fn render_home_session_card(
        ui: &mut egui::Ui,
        snap: &UiSnapshot,
        pal: &ThemePalette,
        val_size: f32,
    ) {
        pal.card_frame(14, 8).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                RichText::new("Earned This Session")
                    .small()
                    .strong()
                    .color(pal.muted),
            );
            let earned_str = if snap.hide_figures {
                String::from("+•••• XCR")
            } else {
                format!("+{}", snap.session_earned.format_display())
            };
            ui.label(
                RichText::new(earned_str)
                    .size(val_size)
                    .strong()
                    .color(pal.green),
            );
            let elapsed = snap.last_epoch_change.elapsed().as_secs_f32();
            let progress = (elapsed / 60.0).clamp(0.0, 0.99);
            let secs_left = 60u64.saturating_sub(elapsed as u64);
            ui.add_space(4.0);
            // Drawn directly: a full-width track, the fill, and a centred label.
            let (rect, _) =
                ui.allocate_exact_size(Vec2::new(ui.available_width(), 22.0), egui::Sense::hover());
            let p = ui.painter();
            p.rect_filled(rect, CornerRadius::same(11), pal.input);
            let done = if snap.earning_enabled { progress } else { 0.0 };
            if done > 0.0 {
                let fill = Rect::from_min_size(
                    rect.min,
                    Vec2::new((rect.width() * done).max(22.0), rect.height()),
                );
                p.rect_filled(fill, CornerRadius::same(11), pal.progress_green);
            }
            p.text(
                rect.center(),
                egui::Align2::CENTER_CENTER,
                if snap.earning_enabled {
                    format!(
                        "Next payout in about {secs_left}s (epoch {})",
                        snap.epoch + 1
                    )
                } else {
                    "Earning paused".to_owned()
                },
                egui::FontId::proportional(12.0),
                pal.text,
            );
        });
    }

    fn render_home_tab(&mut self, ui: &mut egui::Ui, snap: &UiSnapshot, pal: &ThemePalette) {
        // Adaptive Top Summary Grid: 3 crisp columns when >= 710px, or 1 Hero + 2 columns when narrower
        if ui.available_width() >= 710.0 {
            ui.columns(3, |cols| {
                self.render_home_balance_card(&mut cols[0], snap, pal, 19.5);
                self.render_home_vault_card(&mut cols[1], snap, pal, 19.5);
                Self::render_home_session_card(&mut cols[2], snap, pal, 19.5);
            });
        } else {
            self.render_home_balance_card(ui, snap, pal, 22.0);
            ui.columns(2, |cols| {
                self.render_home_vault_card(&mut cols[0], snap, pal, 19.5);
                Self::render_home_session_card(&mut cols[1], snap, pal, 19.5);
            });
        }

        // Balanced Hardware Compute Strip (CPU Power Mode + GPU ZK Boost)
        pal.card_frame(12, 8).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 7.0;
                ui.label(RichText::new("CPU:").small().strong().color(pal.muted));
                for (mode, label) in [
                    (CpuPowerMode::Eco, "🌱 Eco"),
                    (CpuPowerMode::Balanced, "⚖ Balanced"),
                    (CpuPowerMode::Max, "🚀 Max"),
                ] {
                    if ui
                        .selectable_label(snap.cpu_power_mode == mode, label)
                        .clicked()
                    {
                        let _ = self.ctrl.cmd_tx.send(UserCommand::SetCpuPowerMode(mode));
                    }
                }
                ui.label(
                    RichText::new(format!(
                        "{}T · {} H/s · Wt {}",
                        snap.active_threads, snap.hashrate_hps, snap.local_epoch_weight
                    ))
                    .small()
                    .monospace()
                    .color(pal.muted),
                );
                ui.separator();
                let gpu_btn = if snap.gpu_boost_enabled {
                    "🎮 GPU Boost: ON"
                } else {
                    "⏸ GPU Boost: OFF"
                };
                if ui
                    .selectable_label(snap.gpu_boost_enabled, gpu_btn)
                    .clicked()
                {
                    let _ = self
                        .ctrl
                        .cmd_tx
                        .send(UserCommand::SetGpuBoostEnabled(!snap.gpu_boost_enabled));
                }
                let gpu_stat = if snap.gpu_evals_per_sec > 0 {
                    format!(
                        "{} · ⚡ {} ZK/s",
                        snap.gpu_device_name, snap.gpu_evals_per_sec
                    )
                } else {
                    format!("{} · 0W idle", snap.gpu_device_name)
                };
                ui.label(RichText::new(gpu_stat).small().color(pal.muted));
            });
        });

        if self.show_recovery_modal {
            self.ensure_mnemonic_cache(snap);
            if let Some((_, ref words, _)) = self.mnemonic_modal_cache {
                let words_to_copy = words.clone();
                let mut hide_clicked = false;
                egui::Frame::NONE
                    .fill(pal.input)
                    .stroke(Stroke::new(1.0_f32, pal.gold))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(egui::Margin::same(12))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("24 Recovery Words (Keep Private!):")
                                    .strong()
                                    .color(pal.gold),
                            );
                            if ui.button("Copy").clicked() {
                                ui.ctx().copy_text(words_to_copy);
                            }
                            if ui.button("Hide").clicked() {
                                hide_clicked = true;
                            }
                        });
                        ui.label(RichText::new(words).monospace().color(pal.text));
                    });
                if hide_clicked {
                    self.show_recovery_modal = false;
                }
            }
        }

        // Balance Growth Chart + Mainnet Launch Banner
        pal.card_frame(15, 8).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Live Balance & Earnings Activity").strong());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!(
                            "🚀 Mainnet Epoch 0: {}",
                            format_countdown(snap.seconds_to_mainnet)
                        ))
                        .small()
                        .strong()
                        .color(pal.hero),
                    );
                });
            });
            draw_earnings_sparkline(ui, &snap.balance_history, 92.0, snap.hide_figures, pal);
        });

        // Claim Username + Recent Activity Feed (adapts cleanly to narrow widths)
        let render_handle_card = |app: &mut Self, ui: &mut egui::Ui| {
            pal.card_frame(14, 8).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(RichText::new("Claim Your Friendly @name.xcr").strong());
                ui.label(
                    RichText::new("Receive payments at '@yourname.xcr' instead of hex addresses.")
                        .small()
                        .color(pal.muted),
                );
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    let btn_w = 96.0_f32;
                    let input_w = (ui.available_width() - btn_w - 10.0).max(95.0);
                    ui.add(
                        egui::TextEdit::singleline(&mut app.handle_input)
                            .margin(egui::Margin::symmetric(8, 7))
                            .hint_text("@alice.xcr")
                            .desired_width(input_w),
                    );
                    if ui
                        .add_sized(
                            [btn_w, 32.0],
                            egui::Button::new(
                                RichText::new("Register").strong().color(Color32::WHITE),
                            )
                            .fill(pal.btn),
                        )
                        .clicked()
                    {
                        let cmd = UserCommand::ClaimHandle {
                            handle: app.handle_input.clone(),
                        };
                        match xcr_sdk::normalize_xcr_handle(&app.handle_input) {
                            Some(name) => review::request(
                                ui.ctx(),
                                Review::new("You're registering a handle", "Register handle", cmd)
                                    .hero(xcr_sdk::format_xcr_handle(&name))
                                    .line(
                                        "Registration fee",
                                        xcr_sdk::registration_fee_for_handle(&name)
                                            .format_display(),
                                    )
                                    .warn("The fee goes to the network and isn't refunded."),
                            ),
                            None => {
                                let _ = app.ctrl.cmd_tx.send(cmd);
                            }
                        }
                    }
                });
            });
        };

        let render_activity_card = |ui: &mut egui::Ui| {
            pal.card_frame(14, 8).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(RichText::new("Recent Activity").strong());
                if snap.recent_events.is_empty() {
                    ui.label(
                        RichText::new("Waiting for your next 60s reward or transfer...")
                            .small()
                            .color(pal.muted),
                    );
                } else {
                    egui::ScrollArea::vertical()
                        .id_salt("home_recent_activity_scroll")
                        .max_height(88.0)
                        .show(ui, |ui| {
                            for ev in snap.recent_events.iter().take(6) {
                                ui.label(
                                    RichText::new(mask_figures_in_line(ev, snap.hide_figures))
                                        .small(),
                                );
                            }
                        });
                }
            });
        };

        if ui.available_width() >= 620.0 {
            ui.columns(2, |cols| {
                render_handle_card(self, &mut cols[0]);
                render_activity_card(&mut cols[1]);
            });
        } else {
            render_handle_card(self, ui);
            render_activity_card(ui);
        }
    }

    fn render_send_card(&mut self, ui: &mut egui::Ui, snap: &UiSnapshot, pal: &ThemePalette) {
        pal.card_frame(16, 8).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                RichText::new("💸 Send Credits Instantly")
                    .size(17.0)
                    .strong(),
            );
            ui.label(
                RichText::new("Your first 3 sends each day are free.")
                    .small()
                    .strong()
                    .color(pal.green),
            );
            ui.add_space(6.0);
            ui.label("To (@username.xcr, xcr1_..., or stealth URI):");
            ui.add(
                egui::TextEdit::singleline(&mut self.send_to)
                    .margin(egui::Margin::symmetric(8, 7))
                    .hint_text("@alice.xcr or xcr1_...")
                    .desired_width(f32::INFINITY),
            );
            // Check the recipient as it's typed; the button says what's missing until it's valid.
            let parsed = xcr_sdk::parse_recipient(&self.send_to);
            let kind = match &parsed {
                Ok(p) => {
                    let kind = match p.recipient {
                        xcr_sdk::Recipient::Pocket(_) => "Public address",
                        xcr_sdk::Recipient::Handle(_) => {
                            "Handle (fee-free if within today's 3, otherwise private)"
                        }
                        _ => "Private address",
                    };
                    ui.label(RichText::new(format!("✔ {kind}")).small().color(pal.green));
                    Some(kind)
                }
                Err(_) if self.send_to.trim().is_empty() => None,
                Err(e) => {
                    ui.label(RichText::new(format!("⚠ {e}")).small().color(pal.red));
                    None
                }
            };
            ui.columns(2, |c| {
                c[0].label("Amount (XCR):");
                c[0].add(
                    egui::TextEdit::singleline(&mut self.send_amount)
                        .margin(egui::Margin::symmetric(8, 7))
                        .hint_text("5.00")
                        .desired_width(f32::INFINITY),
                );
                c[1].label("Encrypted Note:");
                c[1].add(
                    egui::TextEdit::singleline(&mut self.send_memo)
                        .margin(egui::Margin::symmetric(8, 7))
                        .hint_text("Optional memo")
                        .desired_width(f32::INFINITY),
                );
            });
            safety_tab::send_extras(ui, snap, pal, &self.ctrl.cmd_tx, &mut self.send_to);
            ui.add_space(8.0);
            // A payment request's amount wins, as the send itself does.
            let amount = parsed
                .as_ref()
                .ok()
                .and_then(|p| p.amount)
                .or_else(|| xcr_sdk::parse_decimal_xcr(self.send_amount.trim()))
                .filter(|a| !a.is_zero());
            let fee = xcr_types::Amount::from_bits(xcr_types::MIN_BASE_FEE_BITS);
            let (label, can) = if self.send_to.trim().is_empty() {
                ("Enter a recipient", false)
            } else if kind.is_none() {
                ("Check the address", false)
            } else if amount.is_none() {
                ("Enter an amount", false)
            } else if amount
                .is_some_and(|a| a.saturating_add(fee) > snap.available_wallet_balance())
            {
                ("Not enough XCR available", false)
            } else {
                ("Review payment", true)
            };
            if primary_button(ui, pal, label, can).clicked()
                && let (Some(kind), Some(amount)) = (kind, amount)
            {
                let fee = xcr_types::Amount::from_bits(xcr_types::MIN_BASE_FEE_BITS);
                let to = self.send_to.trim().to_owned();
                let memo = self.send_memo.trim().to_owned();
                let mut r = Review::new(
                    "You're sending",
                    format!("Send {}", amount.format_display()),
                    UserCommand::SendSimplePayment {
                        to: to.clone(),
                        amount_str: amount.to_decimal_string(),
                        memo: memo.clone(),
                    },
                )
                .hero(amount.format_display())
                .address("To", to.clone())
                .line("Type", kind)
                .line("Network fee (at most)", fee.format_display())
                .line("Total (at most)", amount.saturating_add(fee).format_display());
                if !memo.is_empty() {
                    r = r.line("Note", memo);
                }
                // Look-alike and first-payment checks, then the cancel window where it applies.
                r = safety_tab::annotate_review(r, snap, self.send_to.trim(), amount);
                let r = match cancellable_ui::window_option(snap, &to, amount) {
                    // Public addresses and @handles can take a cancel window.
                    Some((on, why)) => r
                        .cancel_window(on, why, move |window_secs| {
                            UserCommand::Cancellable(CancellableCommand::Send {
                                to: to.clone(),
                                amount_str: amount.to_decimal_string(),
                                window_secs,
                            })
                        })
                        .warn("Check the first and last characters and the middle."),
                    None => r.warn(
                        "Check the first and last characters and the middle. Payments can't be undone.",
                    ),
                };
                review::request(ui.ctx(), r);
            }
        });
    }

    fn render_receive_card(&mut self, ui: &mut egui::Ui, snap: &UiSnapshot, pal: &ThemePalette) {
        pal.card_frame(16, 8).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(RichText::new("📲 Receive Credits").size(17.0).strong());
            let target_suffix = if !snap.claimed_handle.is_empty() {
                snap.claimed_handle.as_str()
            } else {
                snap.short_address.as_str()
            };
            let cache_hit = self
                .qr_cache
                .as_ref()
                .is_some_and(|(s, _)| s.strip_prefix("xcr:") == Some(target_suffix));
            if !cache_hit {
                let qr_target = format!("xcr:{target_suffix}");
                if let Ok(code) = xcr_sdk::QrCode::encode_str(&qr_target) {
                    self.qr_cache = Some((qr_target, code));
                } else {
                    self.qr_cache = None;
                }
            }
            let cached_qr = self.qr_cache.as_ref().map(|(_, code)| code);
            ui.add_space(4.0);
            ui.vertical_centered(|ui| {
                draw_qr_code(ui, cached_qr, 140.0, pal.border);
                ui.add_space(4.0);
                ui.label(
                    RichText::new(target_suffix)
                        .small()
                        .monospace()
                        .color(pal.muted),
                );
            });
            ui.add_space(6.0);
            ui.columns(2, |btns| {
                if btns[0]
                    .add_sized(
                        [btns[0].available_width(), 34.0],
                        egui::Button::new("📋 Copy Address"),
                    )
                    .clicked()
                {
                    btns[0].ctx().copy_text(snap.short_address.clone());
                }
                if btns[1]
                    .add_sized(
                        [btns[1].available_width(), 34.0],
                        egui::Button::new("🕵 Stealth Link"),
                    )
                    .clicked()
                {
                    btns[1].ctx().copy_text(snap.stealth_uri.clone());
                }
            });
        });
    }

    fn render_send_receive_tab(
        &mut self,
        ui: &mut egui::Ui,
        snap: &UiSnapshot,
        pal: &ThemePalette,
    ) {
        if ui.available_width() >= 640.0 {
            ui.columns(2, |cols| {
                self.render_send_card(&mut cols[0], snap, pal);
                self.render_receive_card(&mut cols[1], snap, pal);
            });
        } else {
            self.render_send_card(ui, snap, pal);
            self.render_receive_card(ui, snap, pal);
        }
        cancellable_ui::render(ui, snap, pal, &mut self.cancellable_ui, &self.ctrl.cmd_tx);

        // Drops card — responsive 2-column without horizontal overflow
        pal.card_frame(16, 8).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            let mut render_create_gift = |ui: &mut egui::Ui| {
                ui.label(RichText::new("🎁 Send a Drop to Friends").strong());
                ui.label(
                    RichText::new("Works even before your friend installs Credits!")
                        .small()
                        .color(pal.muted),
                );
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label("Amount each:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.gift_amount)
                            .margin(egui::Margin::symmetric(8, 7))
                            .desired_width(72.0),
                    );
                    ui.label("Claims:");
                    ui.add(egui::DragValue::new(&mut self.gift_claims).range(1..=50));
                });
                if ui
                    .add_sized(
                        [ui.available_width(), 34.0],
                        egui::Button::new("🎁 Create a Drop"),
                    )
                    .clicked()
                {
                    let cmd = UserCommand::CreateDrop {
                        each_amount_str: self.gift_amount.clone(),
                        claims: self.gift_claims,
                    };
                    match xcr_sdk::parse_decimal_xcr(self.gift_amount.trim()).filter(|a| !a.is_zero()) {
                        Some(each) => {
                            let n = u64::from(self.gift_claims.max(1));
                            let total = xcr_types::Amount::from_bits(each.bits().saturating_mul(n));
                            review::request(
                                ui.ctx(),
                                Review::new("You're creating a drop", format!("Create link for {}", total.format_display()), cmd)
                                    .hero(total.format_display())
                                    .line("Each claim", each.format_display())
                                    .line("Number of claims", n.to_string())
                                    .line("Link expires", "In 7 days")
                                    .warn("Anyone who has the link can claim it. Share it only with the people it's for."),
                            );
                        }
                        // Nothing can be spent; the backend reports the problem.
                        None => {
                            let _ = self.ctrl.cmd_tx.send(cmd);
                        }
                    }
                }
                if !snap.latest_drop.is_empty() {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "{}...",
                                &snap.latest_drop[..24.min(snap.latest_drop.len())]
                            ))
                            .small()
                            .monospace()
                            .color(pal.gold),
                        );
                        if ui.button("📋 Copy Link").clicked() {
                            ui.ctx().copy_text(snap.latest_drop.clone());
                        }
                    });
                }
            };

            let redeem_input = &mut self.redeem_input;
            let cmd_tx = &self.ctrl.cmd_tx;
            let mut render_redeem_gift = |ui: &mut egui::Ui| {
                ui.label(RichText::new("✨ Claim a Drop or Held Payment").strong());
                ui.label(
                    RichText::new("Paste an xcrdrop1_... link or 64-hex Claim ID:")
                        .small()
                        .color(pal.muted),
                );
                ui.add_space(4.0);
                ui.add(
                    egui::TextEdit::singleline(redeem_input)
                        .hint_text("xcrdrop1_...")
                        .desired_width(f32::INFINITY),
                );
                if ui
                    .add_sized(
                        [ui.available_width(), 34.0],
                        egui::Button::new(
                            RichText::new("Claim Now").strong().color(Color32::WHITE),
                        )
                        .fill(pal.btn_green),
                    )
                    .clicked()
                {
                    let _ = cmd_tx.send(UserCommand::RedeemGiftOrHeldPayment {
                        code_or_id: redeem_input.clone(),
                    });
                }
            };

            if ui.available_width() >= 620.0 {
                ui.columns(2, |cols| {
                    render_create_gift(&mut cols[0]);
                    render_redeem_gift(&mut cols[1]);
                });
            } else {
                render_create_gift(ui);
                ui.separator();
                render_redeem_gift(ui);
            }
        });

        payments_tab::take_code_from_send_box(&mut self.payments_ui, &mut self.send_to);
        offline_tab::take_code_from_send_box(&mut self.offline_ui, &mut self.send_to);
        payments_tab::render(ui, snap, pal, &mut self.payments_ui, &self.ctrl.cmd_tx);
        offline_tab::render(ui, snap, pal, &mut self.offline_ui, &self.ctrl.cmd_tx);
        merchant_tab::take_code_from_send_box(&mut self.merchant_ui, &mut self.send_to);
        merchant_tab::render(ui, snap, pal, &mut self.merchant_ui, &self.ctrl.cmd_tx);
    }

    fn render_vault_tab(&mut self, ui: &mut egui::Ui, snap: &UiSnapshot, pal: &ThemePalette) {
        pal.card_frame(18, 8).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                RichText::new("🛡 24-Hour Anti-Scam Safety Vault")
                    .size(19.0)
                    .strong(),
            );
            ui.label(
                RichText::new(
                    "Funds in your Safety Vault enforce a 24-hour release timer. If anyone ever tricks you or compromises your PC, click 'Emergency Undo' to cancel the withdrawal and keep 100% of your savings.",
                )
                .color(pal.muted),
            );
            ui.add_space(10.0);

            ui.columns(2, |cols| {
                pal.well_frame(12, 8).show(&mut cols[0], |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(
                        RichText::new("Available Wallet Balance")
                            .small()
                            .color(pal.muted),
                    );
                    ui.label(
                        RichText::new(snap.display_amount(snap.available_wallet_balance()))
                            .size(20.0)
                            .strong()
                            .color(pal.hero),
                    );
                });
                pal.well_frame(12, 8).show(&mut cols[1], |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(
                        RichText::new("Protected in Safety Vault")
                            .small()
                            .color(pal.muted),
                    );
                    ui.label(
                        RichText::new(snap.display_amount(snap.vault.balance))
                            .size(20.0)
                            .strong()
                            .color(pal.blue),
                    );
                });
            });

            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                ui.label("Amount (XCR):");
                ui.add(egui::TextEdit::singleline(&mut self.vault_amount).margin(egui::Margin::symmetric(8, 7)).desired_width(110.0));
                if ui
                    .add(
                        egui::Button::new(
                            RichText::new("🛡 Move into Safety Vault")
                                .strong()
                                .color(Color32::WHITE),
                        )
                        .fill(pal.btn),
                    )
                    .clicked()
                {
                    let _ = self.ctrl.cmd_tx.send(UserCommand::VaultDeposit {
                        amount_str: self.vault_amount.clone(),
                    });
                }
                if ui.button("⏳ Queue 24h Withdrawal").clicked() {
                    let _ = self.ctrl.cmd_tx.send(UserCommand::VaultQueueWithdraw {
                        amount_str: self.vault_amount.clone(),
                    });
                }
            });

            if !snap.vault.pending.is_empty() {
                ui.add_space(12.0);
                ui.label(RichText::new("Pending 24-Hour Withdrawals:").strong());
                for w in &snap.vault.pending {
                    let rem_label = format_vault_remaining(w.unlock_at_ms);
                    let prog = vault_unlock_progress(w.unlock_at_ms);
                    pal.well_frame(12, 8).show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(format!(
                                    "Withdrawal #{}: {}",
                                    w.id,
                                    snap.display_amount(w.amount)
                                ))
                                .strong(),
                            );
                            ui.label(
                                RichText::new(format!("⏳ {rem_label}"))
                                    .strong()
                                    .color(pal.gold),
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui
                                        .add(
                                            egui::Button::new(
                                                RichText::new("🚨 Emergency Undo")
                                                    .strong()
                                                    .color(Color32::WHITE),
                                            )
                                            .fill(pal.btn_red),
                                        )
                                        .clicked()
                                    {
                                        let _ = self
                                            .ctrl
                                            .cmd_tx
                                            .send(UserCommand::VaultEmergencyUndo { id: w.id });
                                    }
                                },
                            );
                        });
                        ui.add_space(4.0);
                        ui.add(
                            egui::ProgressBar::new(prog)
                                .fill(pal.progress_blue)
                                .text(format!("⏳ {rem_label} before release")),
                        );
                    });
                }
            }
        });
    }

    /// "Prove you own this wallet": signs an exchange's challenge so it can check a self-hosted
    /// wallet before sending to it (`docs/FINANCIAL_REGULATION.md` 2.2).
    fn render_ownership_card(&mut self, ui: &mut egui::Ui, pal: &ThemePalette) {
        pal.card_frame(16, 8).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(RichText::new("🔑 Prove You Own This Wallet").size(17.5).strong());
            ui.label(
                RichText::new(
                    "An exchange may ask you to prove this wallet is yours before it sends you money. Paste the challenge text it gives you. The proof shows you control your address and reveals nothing else: no balance, no history.",
                )
                .color(pal.muted),
            );
            ui.add_space(8.0);
            ui.label("Challenge from the exchange:");
            let edit = ui.add(
                egui::TextEdit::singleline(&mut self.ownership_challenge)
                    .hint_text("e.g. ExampleX withdrawal 4f1c")
                    .margin(egui::Margin::symmetric(8, 7))
                    .desired_width(f32::INFINITY),
            );
            if edit.changed() {
                self.ownership_proof = None;
            }
            ui.add_space(4.0);
            let submit = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let create = ui
                .add(
                    egui::Button::new(RichText::new("Create Proof").strong().color(Color32::WHITE))
                        .fill(pal.btn),
                )
                .clicked();
            if create || submit {
                self.ownership_proof = Some(
                    match self.ctrl.prove_ownership_if_unlocked(&self.ownership_challenge) {
                        Some(Ok(proof)) => Ok(proof),
                        Some(Err(e)) => Err(e.to_string()),
                        None => Err("Unlock your wallet first.".into()),
                    },
                );
            }
            match &self.ownership_proof {
                Some(Ok(proof)) => {
                    ui.add_space(6.0);
                    pal.well_frame(10, 8).show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(format!(
                                    "✔ Proof ready ({} characters). Copy it and paste it where the exchange asks.",
                                    proof.len()
                                ))
                                .color(pal.green),
                            );
                            if ui.button("📋 Copy Proof").clicked() {
                                ui.ctx().copy_text(proof.clone());
                            }
                        });
                    });
                }
                Some(Err(msg)) => {
                    ui.add_space(6.0);
                    ui.label(RichText::new(msg).color(pal.red));
                }
                None => {}
            }
        });
    }

    /// "Tax Records": saves a CSV of the wallet's encrypted history to Downloads.
    fn render_tax_card(&mut self, ui: &mut egui::Ui, snap: &UiSnapshot, pal: &ThemePalette) {
        pal.card_frame(16, 8).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(RichText::new("📄 Tax Records").size(17.5).strong());
            let network = if snap.active_mode == ActiveNetworkMode::PracticeTestnet {
                " This is the practice network, so these records are for testing only."
            } else {
                ""
            };
            ui.label(
                RichText::new(format!(
                    "Save your payments in and out as a spreadsheet (CSV) for your tax return. It's built on this computer from your encrypted history, and nothing is sent anywhere. Records start from when this version of the app first saw your balance.{network}"
                ))
                .color(pal.muted),
            );
            ui.add_space(8.0);
            let this_year = xcr_sdk::current_utc_year();
            let mut pick = None;
            ui.horizontal_wrapped(|ui| {
                for (label, year) in [
                    (format!("Save {this_year}"), Some(this_year)),
                    (format!("Save {}", this_year - 1), Some(this_year - 1)),
                    ("Save All Years".to_string(), None),
                ] {
                    if ui.button(label).clicked() {
                        pick = Some(year);
                    }
                }
            });
            if let Some(year) = pick {
                let _ = self.ctrl.cmd_tx.send(UserCommand::ExportTaxRecords { year });
            }
            if !snap.last_tax_export.is_empty() {
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(format!("Last saved to {}", snap.last_tax_export))
                            .small()
                            .monospace()
                            .color(pal.muted),
                    );
                    if ui.button("📋 Copy Path").clicked() {
                        ui.ctx().copy_text(snap.last_tax_export.clone());
                    }
                });
            }
            ui.label(
                RichText::new("Money out is negative and times are UTC. Check your local rules for how to report it.")
                    .small()
                    .color(pal.muted),
            );
        });
    }

    fn render_advanced_tab(&mut self, ui: &mut egui::Ui, snap: &UiSnapshot, pal: &ThemePalette) {
        pal.card_frame(16, 8).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                RichText::new("🕵 Private Balance")
                    .size(17.5)
                    .strong(),
            );
            ui.label(
                RichText::new(
                    "XCR in your private balance hides who sent it, who received it and how much. No trusted setup.",
                )
                .color(pal.muted),
            );
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format!(
                        "Owned Shielded Balance: {}",
                        snap.display_amount(snap.shielded_balance)
                    ))
                    .strong()
                    .color(pal.green),
                );
                if ui.button("Scan Shielded Pool").clicked() {
                    let _ = self.ctrl.cmd_tx.send(UserCommand::RefreshShieldedScan);
                }
                if ui.button("📋 Copy Auditor View-Key").clicked() {
                    ui.ctx().copy_text(snap.viewing_key_uri.clone());
                }
            });
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.label("Shield Amount (XCR):");
                ui.add(egui::TextEdit::singleline(&mut self.shield_amount).margin(egui::Margin::symmetric(8, 7)).desired_width(100.0));
                if ui
                    .add(
                        egui::Button::new(
                            RichText::new("Deposit into Shielded Pool")
                                .strong()
                                .color(Color32::WHITE),
                        )
                        .fill(pal.btn),
                    )
                    .clicked()
                {
                    let cmd = UserCommand::ShieldDeposit {
                        amount_str: self.shield_amount.clone(),
                    };
                    match xcr_sdk::parse_decimal_xcr(self.shield_amount.trim()).filter(|a| !a.is_zero()) {
                        Some(amt) => review::request(
                            ui.ctx(),
                            Review::new("You're moving XCR into the shielded pool", format!("Shield {}", amt.format_display()), cmd)
                                .hero(amt.format_display())
                                .line("From", "Your available balance")
                                .line("To", "Your shielded balance"),
                        ),
                        None => {
                            let _ = self.ctrl.cmd_tx.send(cmd);
                        }
                    }
                }
            });
        });

        self.render_ownership_card(ui, pal);
        self.render_tax_card(ui, snap, pal);
        ownership_ui::render_deposit_filter_card(
            ui,
            snap,
            &mut self.ownership_ui,
            &self.ctrl.cmd_tx,
            pal,
        );

        pal.card_frame(16, 8).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format!("🔄 App Version: {APP_FULL_VERSION}"))
                        .strong()
                        .monospace(),
                );
                if ui
                    .button("📋 Copy")
                    .on_hover_text("Copy exact version + build + Git SHA")
                    .clicked()
                {
                    ui.ctx().copy_text(String::from(APP_FULL_VERSION));
                }
                let mut auto_up = snap.auto_update_enabled;
                if ui
                    .checkbox(&mut auto_up, "Auto-download signed updates")
                    .changed()
                {
                    let _ = self
                        .ctrl
                        .cmd_tx
                        .send(UserCommand::SetAutoUpdateEnabled(auto_up));
                }
                if ui.button("Check for Updates Now").clicked() {
                    let _ = self.ctrl.cmd_tx.send(UserCommand::CheckForUpdatesNow);
                }
            });

            ui.add_space(6.0);
            pal.well_frame(10, 8).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(
                    RichText::new(format!(
                        "Pinned Release Key : {}...",
                        &OFFICIAL_RELEASE_PUBKEY_HEX[..32]
                    ))
                    .small()
                    .monospace()
                    .color(pal.muted),
                );
                ui.label(
                    RichText::new(format!(
                        "Local Data Folder  : {}",
                        self.ctrl.app_dir.display()
                    ))
                    .small()
                    .monospace()
                    .color(pal.muted),
                );
                ui.horizontal_wrapped(|ui| {
                    let short_id = if snap.full_address_hex.len() > 28 {
                        format!(
                            "{}...{}",
                            &snap.full_address_hex[..16],
                            &snap.full_address_hex[snap.full_address_hex.len() - 12..]
                        )
                    } else {
                        snap.full_address_hex.clone()
                    };
                    ui.label(
                        RichText::new(format!("64-Hex Pocket ID   : {short_id}"))
                            .small()
                            .monospace()
                            .color(pal.muted),
                    );
                    if ui.button("📋 Copy Full ID").clicked() {
                        ui.ctx().copy_text(snap.full_address_hex.clone());
                    }
                });
            });
        });
    }
}

impl eframe::App for CreditsDesktopApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        ctx.request_repaint_after(Duration::from_secs(1));
        let snap = std::sync::Arc::clone(&self.ctrl.state.lock().unwrap());
        if snap.locked {
            self.mnemonic_modal_cache = None;
        }
        if self.applied_dark_mode != Some(snap.dark_mode) {
            apply_credits_theme(ctx, snap.dark_mode);
            self.applied_dark_mode = Some(snap.dark_mode);
        }
        let pal = ThemePalette::for_mode(snap.dark_mode);

        // Full-width Limitless `.gradient-8` blue top banner (always spans edge-to-edge):
        self.render_limitless_top_banner(ctx, &snap, &pal);
        review::show(ctx, &pal, &self.ctrl.cmd_tx);

        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(pal.backdrop))
            .show(ctx, |ui| {
                let panel_h = ui.available_height();
                egui::ScrollArea::vertical()
                    .id_salt("main_app_outer_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let avail_w = ui.available_width();
                        let container_w = (avail_w * (2.0_f32 / 3.0_f32)).round().min(avail_w);
                        let side_pad = ((avail_w - container_w) * 0.5_f32).max(0.0_f32);
                        let inner_margin_x: i8 = 18;
                        let inner_margin_y: i8 = 16;
                        let inner_w =
                            (container_w - (inner_margin_x as f32 * 2.0)).max(320.0_f32);
                        let min_inner_h =
                            (panel_h - (inner_margin_y as f32 * 2.0)).max(200.0_f32);

                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 0.0;
                            ui.add_space(side_pad);

                            egui::Frame::NONE
                                .fill(pal.bg)
                                .stroke(Stroke::new(1.0_f32, pal.container_border))
                                .shadow(egui::Shadow {
                                    offset: [0, 2],
                                    blur: 10,
                                    spread: 0,
                                    color: Color32::from_rgba_unmultiplied(
                                        8,
                                        12,
                                        22,
                                        if pal.is_dark { 65 } else { 18 },
                                    ),
                                })
                                .inner_margin(egui::Margin::symmetric(
                                    inner_margin_x,
                                    inner_margin_y,
                                ))
                                .show(ui, |ui| {
                                    ui.vertical(|ui| {
                                        ui.set_width(inner_w);
                                        ui.set_min_height(min_inner_h);

                                        if !snap.initialized || !snap.onboarding_done {
                                            self.render_wizard(ui, &snap, &pal);
                                        } else if snap.locked {
                                            ui.add_space(28.0);
                                            ui.vertical_centered(|ui| {
                                                pal.card_frame(28, 8).show(ui, |ui| {
                                                    ui.set_max_width(420.0);
                                                    ui.vertical_centered(|ui| {
                                                        ui.label(
                                                            RichText::new("🔒 Unlock Your Wallet")
                                                                .size(21.0)
                                                                .strong()
                                                                .color(pal.text),
                                                        );
                                                        ui.label(
                                                            RichText::new(
                                                                "Enter your wallet password to unlock spending, vault controls, and exchange trading.",
                                                            )
                                                            .color(pal.muted),
                                                        );
                                                        ui.add_space(12.0);
                                                        if unlock_form(ui, &pal, &mut self.unlock_password) {
                                                            let _ = self.ctrl.cmd_tx.send(
                                                                UserCommand::UnlockWallet {
                                                                    password: std::mem::take(
                                                                        &mut self.unlock_password,
                                                                    ),
                                                                },
                                                            );
                                                        }
                                                    });
                                                });
                                            });
                                        } else {
                                            wallet_move::render(
                                                ui,
                                                &snap,
                                                &mut self.move_ui,
                                                &self.ctrl.cmd_tx,
                                                &pal,
                                            );
                                            match self.tab {
                                                MainTab::HomeAndEarnings => {
                                                    self.render_home_tab(ui, &snap, &pal);
                                                }
                                                MainTab::Wallet => {
                                                    match render_wallet_tab(
                                                        ui,
                                                        &snap,
                                                        &mut self.wallet_ui,
                                                        &self.ctrl.cmd_tx,
                                                        &pal,
                                                    ) {
                                                        WalletNavAction::None => {}
                                                        WalletNavAction::GoToSendXcr => {
                                                            self.tab = MainTab::SendAndReceive;
                                                        }
                                                        WalletNavAction::GoToVault => {
                                                            self.tab = MainTab::SavingsVault;
                                                        }
                                                        WalletNavAction::GoToShielded => {
                                                            self.tab = MainTab::AdvancedPrivacy;
                                                        }
                                                        WalletNavAction::GoToExchangeAsset(
                                                            maybe_id,
                                                        ) => {
                                                            if let Some(id) = maybe_id {
                                                                let _ = self.ctrl.cmd_tx.send(
                                                                    UserCommand::SelectExchangeAsset(
                                                                        id,
                                                                    ),
                                                                );
                                                            }
                                                            self.tab = MainTab::Exchange;
                                                        }
                                                    }
                                                    ownership_ui::render_deeds_and_endorsements(
                                                        ui,
                                                        &snap,
                                                        &mut self.ownership_ui,
                                                        &self.ctrl.cmd_tx,
                                                        &pal,
                                                    );
                                                    family_tab::render(
                                                        ui,
                                                        &snap,
                                                        &mut self.family_ui,
                                                        &self.ctrl.cmd_tx,
                                                        &pal,
                                                    );
                                                }
                                                MainTab::SendAndReceive => {
                                                    self.render_send_receive_tab(ui, &snap, &pal);
                                                }
                                                MainTab::Exchange => {
                                                    render_exchange_tab(
                                                        ui,
                                                        &snap,
                                                        &mut self.exchange_ui,
                                                        &self.ctrl.cmd_tx,
                                                        &pal,
                                                    );
                                                }
                                                MainTab::SavingsVault => {
                                                    self.render_vault_tab(ui, &snap, &pal);
                                                    family_tab::render_guardian(
                                                        ui,
                                                        &snap,
                                                        &mut self.family_ui,
                                                        &self.ctrl.cmd_tx,
                                                        &pal,
                                                    );
                                                }
                                                MainTab::AdvancedPrivacy => {
                                                    self.render_advanced_tab(ui, &snap, &pal);
                                                }
                                                MainTab::Together => {
                                                    together_tab::render(
                                                        ui,
                                                        &snap,
                                                        &mut self.together_ui,
                                                        &self.ctrl.cmd_tx,
                                                        &pal,
                                                    );
                                                }
                                                MainTab::Safeguards => {
                                                    safety_tab::render(
                                                        ui,
                                                        &snap,
                                                        &pal,
                                                        &mut self.safety_ui,
                                                        &self.ctrl.cmd_tx,
                                                    );
                                                }
                                            }
                                        }
                                    });
                                });
                        });
                    });
            });

        if let Some((ref msg, ok, ts)) = snap.toast
            && ts.elapsed() < Duration::from_secs(6)
        {
            egui::Area::new(egui::Id::new("bottom_toast_overlay"))
                .anchor(egui::Align2::CENTER_BOTTOM, Vec2::new(0.0, -16.0))
                .interactable(false)
                .show(ctx, |ui| {
                    egui::Frame::NONE
                        .fill(if ok { BANNER_BLUE } else { pal.btn_red })
                        .stroke(Stroke::new(1.0_f32, if ok { pal.btn } else { pal.btn_red }))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(egui::Margin::symmetric(18, 9))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(mask_figures_in_line(msg, snap.hide_figures))
                                    .strong()
                                    .color(Color32::WHITE),
                            );
                        });
                });
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        let _ = self.ctrl.cmd_tx.send(UserCommand::ShutdownAll);
    }
}

fn main() -> eframe::Result<()> {
    if std::env::args()
        .skip(1)
        .any(|a| matches!(a.as_str(), "--version" | "-V" | "version"))
    {
        println!("xcr-desktop {APP_FULL_VERSION}");
        return Ok(());
    }
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(format!(
                "Credits (∀ / XCR) — Wallet, Exchange & Node ({APP_FULL_VERSION})"
            ))
            .with_inner_size(Vec2::new(1280.0, 760.0))
            .with_min_inner_size(Vec2::new(820.0, 560.0))
            .with_icon(build_app_icon()),
        ..Default::default()
    };
    eframe::run_native(
        "Credits (XCR)",
        options,
        Box::new(|cc| Ok(Box::new(CreditsDesktopApp::new(cc)))),
    )
}

/// The passcode field and Unlock button. Returns true when the user asks to unlock, by
/// clicking the button or pressing Enter in the field, with something typed. The field takes
/// keyboard focus as soon as it appears, so people can type straight away.
fn unlock_form(ui: &mut egui::Ui, pal: &ThemePalette, password: &mut String) -> bool {
    let field = ui.add(
        egui::TextEdit::singleline(password)
            .password(true)
            .hint_text("Enter wallet password...")
            .margin(egui::Margin::symmetric(8, 7))
            .desired_width(280.0),
    );
    // Check Enter before refocusing: pressing Enter makes the field give up focus, and grabbing
    // it back first would hide that it was ever pressed.
    let enter = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
    if !field.has_focus() && ui.memory(|m| m.focused().is_none()) {
        field.request_focus();
    }
    ui.add_space(10.0);
    let clicked = ui
        .add_sized(
            [220.0, 40.0],
            egui::Button::new(
                RichText::new("Unlock Wallet")
                    .strong()
                    .color(Color32::WHITE),
            )
            .fill(pal.btn),
        )
        .clicked();
    (clicked || enter) && !password.is_empty()
}

/// "Required before epoch N" beside the update button or status, when the signed manifest
/// names an epoch. The top bar lays out right to left, so this lands just left of the button.
fn update_epoch_notice(ui: &mut egui::Ui, required_by_epoch: Option<u64>) {
    if let Some(notice) = required_epoch_notice(required_by_epoch) {
        ui.label(
            RichText::new(notice)
                .small()
                .strong()
                .color(LIMITLESS_YELLOW),
        )
        .on_hover_text(
            "This update is needed to keep following the network after that epoch. \
             Install it before then.",
        );
    }
}

/// The tab to open on. `XCR_DESKTOP_TAB` (wallet, send, exchange, vault, advanced) lets
/// support, screenshots and tests open a specific screen; anything else opens Home.
fn initial_tab() -> MainTab {
    match std::env::var("XCR_DESKTOP_TAB").as_deref() {
        Ok("wallet") => MainTab::Wallet,
        Ok("send") => MainTab::SendAndReceive,
        Ok("exchange") => MainTab::Exchange,
        Ok("vault") => MainTab::SavingsVault,
        Ok("advanced") => MainTab::AdvancedPrivacy,
        Ok("together") => MainTab::Together,
        _ => MainTab::HomeAndEarnings,
    }
}

#[cfg(test)]
mod glyph_tests {
    /// Every non-ASCII character the desktop UI draws must exist in the installed fonts, or it
    /// renders as an empty box.
    #[test]
    fn every_ui_glyph_is_in_the_installed_fonts() {
        let sources = [
            include_str!("main.rs"),
            include_str!("backend.rs"),
            include_str!("offline_tab.rs"),
            include_str!("exchange.rs"),
            include_str!("wallet_tab.rs"),
            include_str!("atomic_swap.rs"),
            include_str!("p2p_fiat.rs"),
            include_str!("theme_qr.rs"),
            include_str!("converting_pay.rs"),
            include_str!("bundles.rs"),
            include_str!("backend/trade_plans.rs"),
            include_str!("../../xcr-sdk/src/payment_plans.rs"),
            include_str!("../../xcr-sdk/src/bundle_plans.rs"),
            include_str!("together_tab.rs"),
            include_str!("backend/together.rs"),
            include_str!("safety_tab.rs"),
            include_str!("../../xcr-cli/src/wallet_safety.rs"),
            include_str!("../../xcr-sdk/src/wallet_notebook.rs"),
            include_str!("../../xcr-sdk/src/duress.rs"),
            include_str!("merchant_tab.rs"),
            include_str!("../../xcr-cli/src/merchant.rs"),
            include_str!("../../xcr-sdk/src/reserves.rs"),
            include_str!("../../xcr-sdk/src/payment_receipts.rs"),
        ];
        let ctx = eframe::egui::Context::default();
        crate::theme_qr::install_fonts(&ctx);
        let _ = ctx.run(Default::default(), |_| {});
        let font = eframe::egui::FontId::proportional(14.0);
        let mut missing: Vec<char> = sources
            .iter()
            .flat_map(|s| {
                s.lines()
                    .filter(|l| !l.trim_start().starts_with("//"))
                    .flat_map(str::chars)
                    .collect::<Vec<_>>()
            })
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
}

#[cfg(test)]
mod unlock_tests {
    use super::*;
    use egui_kittest::Harness;
    use egui_kittest::kittest::{Key as KKey, Queryable};

    /// Renders the unlock form and counts how many times it asks to unlock.
    fn form() -> Harness<'static, (String, u32)> {
        Harness::new_ui_state(
            |ui, (pw, n): &mut (String, u32)| {
                if unlock_form(ui, &ThemePalette::light(), pw) {
                    *n += 1;
                    pw.clear();
                }
            },
            (String::new(), 0),
        )
    }

    #[test]
    fn enter_after_typing_the_passcode_unlocks() {
        let mut h = form();
        h.run();
        h.get_by_role(egui::accesskit::Role::PasswordInput)
            .type_text("hunter22");
        h.run();
        assert_eq!(h.state().0, "hunter22", "typing didn't reach the field");
        h.get_by_role(egui::accesskit::Role::PasswordInput)
            .press_keys(&[KKey::Enter]);
        h.run();
        assert_eq!(h.state().1, 1, "Enter didn't unlock");
        assert!(h.state().0.is_empty(), "passcode wasn't cleared");
    }

    #[test]
    fn enter_with_an_empty_field_does_nothing() {
        let mut h = form();
        h.run();
        h.get_by_role(egui::accesskit::Role::PasswordInput)
            .press_keys(&[KKey::Enter]);
        h.run();
        assert_eq!(h.state().1, 0);
    }

    #[test]
    fn the_field_has_focus_without_clicking() {
        let mut h = form();
        h.run();
        h.run();
        assert!(
            h.get_by_role(egui::accesskit::Role::PasswordInput)
                .is_focused()
        );
    }
}
