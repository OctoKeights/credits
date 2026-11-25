#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! **Credits Desktop (`xcr-desktop`)** — Native `egui` Consumer Wallet, Exchange & 1-Click Miner.
//!
//! Styled after the Limitless Application Kit (`themes.kopyov.com/limitless/`) with an edge-to-edge
//! `.gradient-8` (`#1bb6c3 -> #0d6ac3`) top blue banner, integrated navbar + tab strip, `#f1f4f9`
//! cool-slate canvas, and `#ffffff` cards:
//! - **30-Second First-Launch Wizard:** Creates an `XCRENC01`-protected wallet, displays a printable
//!   24-word recovery card, and starts automatic background earning in 1 click.
//! - **Home & Live Earnings Dashboard:** Real-time `∀ XCR` balance, session earnings counter, 60s
//!   epoch reward progress bar, balance sparkline, and automatic Mainnet Epoch-0 readiness (`2027-01-01`).
//! - **Multi-Currency Wallet & Exchange:** Portfolio breakdown, direct Native Asset transfers,
//!   Hybrid AMM + CLOB Swap, Cross-Chain Atomic Swaps, and 250ms P2P Fiat Escrow.
//! - **24-Hour Savings Vault + Optional Pro Tab:** Emergency Undo scam protection up front, with
//!   Shielded RingCT privacy tucked cleanly under `Advanced`.

mod atomic_swap;
mod backend;
mod exchange;
mod gpu_wgpu;
mod p2p_fiat;
mod theme_qr;
mod updater;
mod wallet_tab;

use std::fs;
use std::time::Duration;

use backend::{
    ActiveNetworkMode, CpuPowerMode, DesktopController, UiSnapshot, UserCommand, format_countdown,
    format_vault_remaining, mask_figures_in_line, vault_unlock_progress,
};
use eframe::egui::{self, Color32, CornerRadius, Pos2, Rect, RichText, Stroke, Vec2};
use exchange::{ExchangeUiState, render_exchange_tab};
use theme_qr::{
    ACCENT_BLUE, ACCENT_EMERALD, ACCENT_GOLD, BANNER_BLUE, BG_CONTENT, BG_INPUT, BG_OBSIDIAN,
    BORDER_CONTAINER, BORDER_SUBTLE, DANGER_RED, LIMITLESS_YELLOW, PROGRESS_BLUE_FILL,
    PROGRESS_EMERALD_FILL, TEXT_MUTED, TEXT_PRIMARY, apply_credits_theme, banner_cta_button,
    banner_nav_pill, build_app_icon, draw_earnings_sparkline, draw_qr_code,
    limitless_blue_banner_shape, limitless_card_frame,
};
use updater::{APP_FULL_VERSION, APP_GIT_SHA, AutoUpdateStatus, OFFICIAL_RELEASE_PUBKEY_HEX};
use wallet_tab::{WalletNavAction, WalletTabUiState, render_wallet_tab};

#[derive(Clone, Copy, PartialEq, Eq)]
enum MainTab {
    HomeAndEarnings,
    Wallet,
    SendAndReceive,
    Exchange,
    SavingsVault,
    AdvancedPrivacy,
}

struct CreditsDesktopApp {
    ctrl: DesktopController,
    tab: MainTab,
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
    show_recovery_modal: bool,
    qr_cache: Option<(String, xcr_sdk::QrCode)>,
    mnemonic_modal_cache: Option<(xcr_types::Address, String, String)>,
}

impl CreditsDesktopApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        apply_credits_theme(&cc.egui_ctx);
        let ctrl = DesktopController::start(cc.egui_ctx.clone());
        Self {
            ctrl,
            tab: MainTab::HomeAndEarnings,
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
            show_recovery_modal: false,
            qr_cache: None,
            mnemonic_modal_cache: None,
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
    /// with top `bg-black/10` utility navbar, crisp white summary band, and integrated bottom tab bar.
    fn render_limitless_top_banner(&mut self, ctx: &egui::Context, snap: &UiSnapshot) {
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

                // 1. Top Utility Navbar (`bg-black bg-opacity-10 border-bottom border-bottom-white border-opacity-25`)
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
                                egui::ComboBox::from_id_salt("net_mode_box")
                                    .selected_text(
                                        RichText::new(net_label).strong().color(BANNER_BLUE),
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
                                        }
                                        AutoUpdateStatus::Downloading { display_version } => {
                                            ui.label(
                                                RichText::new(format!(
                                                    "⬇ Downloading {display_version}..."
                                                ))
                                                .small()
                                                .color(LIMITLESS_YELLOW),
                                            );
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
                                                TEXT_PRIMARY,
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
                                        RichText::new("Welcome to Credits — Sovereign Electronic Cash")
                                            .size(19.5)
                                            .strong()
                                            .color(Color32::WHITE),
                                    );
                                    ui.label(
                                        RichText::new(
                                            "Zero premine (∀ 0.000000 XCR) · Sub-second 1-RTT finality · Earned automatically by your PC.",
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
                                            String::from("∀ •••••• XCR")
                                        } else {
                                            snap.session_earned.format_symbolic()
                                        }
                                    ),
                                ),
                                MainTab::Wallet => (
                                    String::from("Multi-Currency Portfolio & Transfers"),
                                    String::from(
                                        "View XCR, Safety Vault, Shielded Pool, and all Layer-1 Native Currencies in one place.",
                                    ),
                                ),
                                MainTab::SendAndReceive => (
                                    String::from("Instant 1-RTT Payments & Shareable Gift Links"),
                                    String::from(
                                        "Your first 3 daily transfers settle in ~200 ms with ∀ 0.000000 XCR fee.",
                                    ),
                                ),
                                MainTab::Exchange => (
                                    String::from("Sovereign Layer-1 Exchange"),
                                    String::from(
                                        "Hybrid AMM + CLOB Smart Router · Cross-Chain Atomic Swaps · 250ms P2P Fiat Escrow.",
                                    ),
                                ),
                                MainTab::SavingsVault => (
                                    String::from("24-Hour Anti-Scam Safety Vault"),
                                    String::from(
                                        "Time-locked savings protection with 1-click Emergency Undo.",
                                    ),
                                ),
                                MainTab::AdvancedPrivacy => (
                                    String::from("Shielded RingCT Privacy & App Updates"),
                                    String::from(
                                        "Curve25519 MLSAG RingCT privacy pool and Ed25519-signed automatic updates.",
                                    ),
                                ),
                            };

                            ui.horizontal(|ui| {
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 2.0;
                                    ui.label(
                                        RichText::new(hero_title)
                                            .size(19.5)
                                            .strong()
                                            .color(Color32::WHITE),
                                    );
                                    ui.label(
                                        RichText::new(hero_sub).size(13.0).color(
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
                                            TEXT_PRIMARY,
                                            Vec2::new(13.0, 6.5),
                                            13.5,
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
                                            Vec2::new(13.0, 6.5),
                                            13.5,
                                        )
                                        .clicked()
                                        {
                                            self.tab = MainTab::SendAndReceive;
                                        }
                                        ui.label(
                                            RichText::new(format!(
                                                "🚀 Mainnet Genesis: {}",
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

                // 3. Integrated Bottom Navigation Bar (`navbar navbar-dark bg-black bg-opacity-10`)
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
                                    (MainTab::AdvancedPrivacy, "⚙ Advanced"),
                                ] {
                                    if banner_nav_pill(
                                        ui,
                                        label,
                                        self.tab == target,
                                        Vec2::new(14.0, 6.5),
                                        13.8,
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

    fn render_wizard(&mut self, ui: &mut egui::Ui, snap: &UiSnapshot) {
        let step = if !snap.initialized {
            1
        } else {
            self.wizard_step.max(2)
        };

        ui.add_space(8.0);
        limitless_card_frame(24).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            match step {
                1 => {
                    ui.label(
                        RichText::new("Step 1 of 3 — Create Your Personal Wallet")
                            .size(19.0)
                            .strong()
                            .color(BANNER_BLUE),
                    );
                    ui.label(
                        RichText::new(
                            "Your wallet lives strictly on your computer. No email, phone number, or ID required.",
                        )
                        .color(TEXT_MUTED),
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
                    ui.add(
                        egui::TextEdit::singleline(&mut self.setup_password)
                            .password(true)
                            .hint_text("Optional password...")
                            .desired_width(340.0),
                    );
                    ui.add_space(14.0);

                    if ui
                        .add_sized(
                            [260.0, 42.0],
                            egui::Button::new(
                                RichText::new("Create My Wallet  ->")
                                    .strong()
                                    .color(Color32::WHITE),
                            )
                            .fill(ACCENT_BLUE),
                        )
                        .clicked()
                    {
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
                            .size(19.0)
                            .strong()
                            .color(ACCENT_GOLD),
                    );
                    ui.label(
                        RichText::new(
                            "Write these 24 words down or save a backup file. Anyone with these words can recover your money if you ever buy a new computer.",
                        )
                        .color(TEXT_MUTED),
                    );
                    ui.add_space(8.0);

                    self.ensure_mnemonic_cache(snap);
                    if let Some((_, ref words, ref card)) = self.mnemonic_modal_cache {
                        egui::Frame::NONE
                            .fill(BG_INPUT)
                            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(egui::Margin::same(14))
                            .show(ui, |ui| {
                                ui.label(RichText::new(words).monospace().color(TEXT_PRIMARY));
                            });
                        ui.horizontal(|ui| {
                            if ui.button("📋 Copy 24 Words").clicked() {
                                ui.ctx().copy_text(words.clone());
                            }
                            if ui.button("💾 Save Backup Card to Folder").clicked() {
                                let out = self.ctrl.app_dir.join("Credits-Recovery-Card.txt");
                                let _ = fs::write(&out, card);
                            }
                            ui.label(
                                RichText::new(format!("Address: {}", snap.short_address))
                                    .monospace()
                                    .color(TEXT_MUTED),
                            );
                        });
                    }

                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add_sized(
                                [240.0, 42.0],
                                egui::Button::new(
                                    RichText::new("I Saved My Words  ->")
                                        .strong()
                                        .color(Color32::WHITE),
                                )
                                .fill(ACCENT_BLUE),
                            )
                            .clicked()
                        {
                            self.wizard_step = 3;
                        }
                    });
                }

                _ => {
                    ui.label(
                        RichText::new("Step 3 of 3 — Start Earning Credits Automatically")
                            .size(19.0)
                            .strong()
                            .color(ACCENT_EMERALD),
                    );
                    ui.label(
                        RichText::new(
                            "Credits has zero premine and zero insider coins — 100% of new coins are earned every 60 seconds by everyday computers like yours.",
                        )
                        .color(TEXT_MUTED),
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
                            .color(BANNER_BLUE),
                    );

                    ui.add_space(8.0);
                    ui.label(
                        RichText::new("Have a Gift Link (xcrdrop1_...) from a friend? Paste it here (optional):")
                            .color(TEXT_MUTED),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.wizard_gift_code)
                            .hint_text("Optional xcrdrop1_... gift link")
                            .desired_width(420.0),
                    );

                    ui.add_space(14.0);
                    if ui
                        .add_sized(
                            [280.0, 44.0],
                            egui::Button::new(
                                RichText::new("Start Earning & Open Wallet")
                                    .size(15.5)
                                    .strong()
                                    .color(Color32::WHITE),
                            )
                            .fill(ACCENT_EMERALD),
                        )
                        .clicked()
                    {
                        let _ = self.ctrl.cmd_tx.send(UserCommand::CompleteOnboarding {
                            enable_earning: self.wizard_enable_earning,
                            arm_mainnet: self.wizard_arm_mainnet,
                        });
                        if !self.wizard_gift_code.trim().is_empty() {
                            let _ = self.ctrl.cmd_tx.send(UserCommand::RedeemGiftOrClaimable {
                                code_or_id: self.wizard_gift_code.clone(),
                            });
                        }
                    }
                }
            }
        });
    }

    fn render_home_tab(&mut self, ui: &mut egui::Ui, snap: &UiSnapshot) {
        let avail_bal = snap.available_wallet_balance();
        let vault_total = snap.total_in_vault();

        // Top Row: 3 side-by-side Limitless summary cards — Available Wallet Balance | Safety Vault | Session Earnings
        ui.columns(3, |cols| {
            // 1. Available Wallet Balance (spendable right now)
            limitless_card_frame(16).show(&mut cols[0], |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Available Wallet Balance").color(TEXT_MUTED));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let eye = if snap.hide_figures { "🙈" } else { "👁" };
                        if ui
                            .small_button(eye)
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
                        .size(25.0)
                        .strong()
                        .color(BANNER_BLUE),
                );
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(snap.short_address.clone())
                            .small()
                            .monospace()
                            .color(TEXT_MUTED),
                    );
                    if ui.small_button("Copy").clicked() {
                        ui.ctx().copy_text(snap.short_address.clone());
                    }
                    if ui.small_button("🔑 Words").clicked() {
                        self.show_recovery_modal = !self.show_recovery_modal;
                    }
                });
            });

            // 2. Safety Vault Balance (protected by 24-hour anti-scam timer)
            limitless_card_frame(16).show(&mut cols[1], |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(RichText::new("🛡 Safety Vault").color(TEXT_MUTED));
                ui.label(
                    RichText::new(snap.display_amount(vault_total))
                        .size(25.0)
                        .strong()
                        .color(ACCENT_BLUE),
                );
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if let Some(earliest) = snap.vault.pending.iter().min_by_key(|w| w.unlock_at_ms)
                    {
                        ui.label(
                            RichText::new(format!(
                                "⏳ {}",
                                format_vault_remaining(earliest.unlock_at_ms)
                            ))
                            .small()
                            .strong()
                            .color(ACCENT_GOLD),
                        );
                    } else {
                        ui.label(
                            RichText::new("24h anti-scam lock")
                                .small()
                                .color(TEXT_MUTED),
                        );
                    }
                    if ui.small_button("Manage ->").clicked() {
                        self.tab = MainTab::SavingsVault;
                    }
                });
            });

            // 3. Earned / Net Gain This Session
            limitless_card_frame(16).show(&mut cols[2], |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(RichText::new("Earned This Session").color(TEXT_MUTED));
                let earned_str = if snap.hide_figures {
                    String::from("+∀ •••••• XCR")
                } else {
                    format!("+{}", snap.session_earned.format_symbolic())
                };
                ui.label(
                    RichText::new(earned_str)
                        .size(24.0)
                        .strong()
                        .color(ACCENT_EMERALD),
                );
                let elapsed = snap.last_epoch_change.elapsed().as_secs_f32();
                let progress = (elapsed / 60.0).clamp(0.0, 0.99);
                let secs_left = 60u64.saturating_sub(elapsed as u64);
                ui.add_space(6.0);
                ui.add(
                    egui::ProgressBar::new(if snap.earning_enabled { progress } else { 0.0 })
                        .fill(PROGRESS_EMERALD_FILL)
                        .text(if snap.earning_enabled {
                            format!("Next payout ~{secs_left}s (#{})", snap.epoch + 1)
                        } else {
                            "Earning paused".to_owned()
                        }),
                );
            });
        });

        // Compact Hardware Compute Strip (CPU Power Mode + GPU ZK Boost)
        limitless_card_frame(10).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("CPU Power:").small().color(TEXT_MUTED));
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
                    .color(TEXT_MUTED),
                );
                ui.separator();
                let gpu_btn = if snap.gpu_boost_enabled {
                    "🎮 GPU ZK Boost: ON"
                } else {
                    "⏸ GPU ZK Boost: OFF"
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
                ui.label(RichText::new(gpu_stat).small().color(TEXT_MUTED));
            });
        });

        if self.show_recovery_modal {
            self.ensure_mnemonic_cache(snap);
            if let Some((_, ref words, _)) = self.mnemonic_modal_cache {
                let words_to_copy = words.clone();
                let mut hide_clicked = false;
                egui::Frame::NONE
                    .fill(BG_INPUT)
                    .stroke(Stroke::new(1.0_f32, ACCENT_GOLD))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(egui::Margin::same(12))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("24 Recovery Words (Keep Private!):")
                                    .strong()
                                    .color(ACCENT_GOLD),
                            );
                            if ui.small_button("Copy").clicked() {
                                ui.ctx().copy_text(words_to_copy);
                            }
                            if ui.small_button("Hide").clicked() {
                                hide_clicked = true;
                            }
                        });
                        ui.label(RichText::new(words).monospace().color(TEXT_PRIMARY));
                    });
                if hide_clicked {
                    self.show_recovery_modal = false;
                }
            }
        }

        // Balance Growth Chart + Mainnet Launch Banner
        limitless_card_frame(16).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Live Balance & Earnings Activity").strong());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!(
                            "🚀 Mainnet Epoch 0 Countdown: {}",
                            format_countdown(snap.seconds_to_mainnet)
                        ))
                        .strong()
                        .color(BANNER_BLUE),
                    );
                });
            });
            draw_earnings_sparkline(ui, &snap.balance_history, 92.0, snap.hide_figures);
        });

        // Claim Username + Recent Activity Feed
        ui.columns(2, |cols| {
            limitless_card_frame(14).show(&mut cols[0], |ui| {
                ui.label(RichText::new("Claim Your Friendly @name.xcr").strong());
                ui.label(
                    RichText::new(
                        "Let friends pay '@yourname.xcr' instead of copying hex addresses.",
                    )
                    .small()
                    .color(TEXT_MUTED),
                );
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.handle_input)
                            .hint_text("@alice.xcr")
                            .desired_width(170.0),
                    );
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new("Register Username")
                                    .strong()
                                    .color(Color32::WHITE),
                            )
                            .fill(ACCENT_BLUE),
                        )
                        .clicked()
                    {
                        let _ = self.ctrl.cmd_tx.send(UserCommand::ClaimHandle {
                            handle: self.handle_input.clone(),
                        });
                    }
                });
            });

            limitless_card_frame(14).show(&mut cols[1], |ui| {
                ui.label(RichText::new("Recent Activity").strong());
                if snap.recent_events.is_empty() {
                    ui.label(
                        RichText::new("Waiting for your next 60s reward or transfer...")
                            .small()
                            .color(TEXT_MUTED),
                    );
                } else {
                    egui::ScrollArea::vertical()
                        .id_salt("home_recent_activity_scroll")
                        .max_height(85.0)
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
        });
    }

    fn render_send_receive_tab(&mut self, ui: &mut egui::Ui, snap: &UiSnapshot) {
        ui.columns(2, |cols| {
            // Send Money Card
            limitless_card_frame(18).show(&mut cols[0], |ui| {
                ui.label(
                    RichText::new("💸 Send Credits Instantly")
                        .size(18.0)
                        .strong(),
                );
                ui.label(
                    RichText::new(
                        "Your first 3 sends every day are 100% FREE (∀ 0.000000 XCR fee).",
                    )
                    .small()
                    .strong()
                    .color(ACCENT_EMERALD),
                );
                ui.add_space(6.0);
                ui.label("To (@username.xcr, xcr1_..., or stealth URI):");
                ui.add(
                    egui::TextEdit::singleline(&mut self.send_to)
                        .hint_text("@alice.xcr or xcr1_...")
                        .desired_width(f32::INFINITY),
                );
                ui.label("Amount (XCR):");
                ui.add(
                    egui::TextEdit::singleline(&mut self.send_amount)
                        .hint_text("5.00")
                        .desired_width(160.0),
                );
                ui.label("Note (optional, end-to-end encrypted):");
                ui.add(
                    egui::TextEdit::singleline(&mut self.send_memo)
                        .hint_text("Dinner / Coffee")
                        .desired_width(f32::INFINITY),
                );
                ui.add_space(8.0);
                if ui
                    .add_sized(
                        [ui.available_width(), 40.0],
                        egui::Button::new(
                            RichText::new("Send Instant Payment")
                                .strong()
                                .color(Color32::WHITE),
                        )
                        .fill(ACCENT_BLUE),
                    )
                    .clicked()
                {
                    let _ = self.ctrl.cmd_tx.send(UserCommand::SendSimplePayment {
                        to: self.send_to.clone(),
                        amount_str: self.send_amount.clone(),
                        memo: self.send_memo.clone(),
                    });
                }
            });

            // Receive & QR Card
            limitless_card_frame(18).show(&mut cols[1], |ui| {
                ui.label(RichText::new("📲 Receive Credits").size(18.0).strong());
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
                ui.vertical_centered(|ui| {
                    draw_qr_code(ui, cached_qr, 148.0);
                });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.button("📋 Copy My Address").clicked() {
                        ui.ctx().copy_text(snap.short_address.clone());
                    }
                    if ui.button("🕵 Copy Private Stealth Link").clicked() {
                        ui.ctx().copy_text(snap.stealth_uri.clone());
                    }
                });
            });
        });

        // Gift Links (`RedPacket`) for onboarding friends with zero wallet yet!
        limitless_card_frame(16).show(ui, |ui| {
            ui.columns(2, |cols| {
                cols[0].label(RichText::new("🎁 Text a Gift Link to a Friend").strong());
                cols[0].label(
                    RichText::new("Works even if your friend hasn't installed Credits yet!")
                        .small()
                        .color(TEXT_MUTED),
                );
                cols[0].horizontal(|ui| {
                    ui.label("Each:");
                    ui.add(egui::TextEdit::singleline(&mut self.gift_amount).desired_width(70.0));
                    ui.label("People:");
                    ui.add(egui::DragValue::new(&mut self.gift_claims).range(1..=50));
                    if ui.button("Create Gift Link").clicked() {
                        let _ = self.ctrl.cmd_tx.send(UserCommand::CreateGiftLink {
                            each_amount_str: self.gift_amount.clone(),
                            claims: self.gift_claims,
                        });
                    }
                });
                if !snap.latest_gift_link.is_empty() {
                    cols[0].horizontal(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "{}...",
                                &snap.latest_gift_link[..26.min(snap.latest_gift_link.len())]
                            ))
                            .monospace()
                            .color(ACCENT_GOLD),
                        );
                        if ui.small_button("📋 Copy Gift Link").clicked() {
                            ui.ctx().copy_text(snap.latest_gift_link.clone());
                        }
                    });
                }

                cols[1].label(RichText::new("✨ Redeem a Gift Link or Claim ID").strong());
                cols[1].label(
                    RichText::new("Paste an xcrdrop1_... link or 64-hex Claim ID:")
                        .small()
                        .color(TEXT_MUTED),
                );
                cols[1].horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.redeem_input)
                            .hint_text("xcrdrop1_...")
                            .desired_width(210.0),
                    );
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new("Claim Now").strong().color(Color32::WHITE),
                            )
                            .fill(ACCENT_EMERALD),
                        )
                        .clicked()
                    {
                        let _ = self.ctrl.cmd_tx.send(UserCommand::RedeemGiftOrClaimable {
                            code_or_id: self.redeem_input.clone(),
                        });
                    }
                });
            });
        });
    }

    fn render_vault_tab(&mut self, ui: &mut egui::Ui, snap: &UiSnapshot) {
        limitless_card_frame(20).show(ui, |ui| {
            ui.label(
                RichText::new("🛡 24-Hour Anti-Scam Safety Vault")
                    .size(20.0)
                    .strong(),
            );
            ui.label(
                RichText::new(
                    "Money in your Safety Vault has a 24-hour safety timer on withdrawals. If anyone ever steals your laptop or tricks you, click 'Emergency Undo' to cancel the withdrawal and keep 100% of your savings.",
                )
                .color(TEXT_MUTED),
            );
            ui.add_space(10.0);
            ui.columns(2, |cols| {
                cols[0].label(RichText::new("Available Wallet Balance:").color(TEXT_MUTED));
                cols[0].label(
                    RichText::new(snap.display_amount(snap.available_wallet_balance()))
                        .size(22.0)
                        .strong()
                        .color(BANNER_BLUE),
                );
                cols[1].label(RichText::new("Protected in Safety Vault:").color(TEXT_MUTED));
                cols[1].label(
                    RichText::new(snap.display_amount(snap.vault.balance))
                        .size(22.0)
                        .strong()
                        .color(ACCENT_BLUE),
                );
            });
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.label("Amount (XCR):");
                ui.add(egui::TextEdit::singleline(&mut self.vault_amount).desired_width(110.0));
                if ui
                    .add(
                        egui::Button::new(
                            RichText::new("Move into Safety Vault")
                                .strong()
                                .color(Color32::WHITE),
                        )
                        .fill(ACCENT_BLUE),
                    )
                    .clicked()
                {
                    let _ = self.ctrl.cmd_tx.send(UserCommand::VaultDeposit {
                        amount_str: self.vault_amount.clone(),
                    });
                }
                if ui.button("Queue 24h Withdrawal").clicked() {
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
                    egui::Frame::NONE
                        .fill(BG_INPUT)
                        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(egui::Margin::same(12))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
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
                                        .color(ACCENT_GOLD),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui
                                            .add(
                                                egui::Button::new(
                                                    RichText::new("🚨 Emergency Undo / Cancel")
                                                        .strong()
                                                        .color(Color32::WHITE),
                                                )
                                                .fill(DANGER_RED),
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
                                egui::ProgressBar::new(prog).fill(PROGRESS_BLUE_FILL).text(
                                    format!(
                                        "⏳ {rem_label} before release to Available Wallet Balance"
                                    ),
                                ),
                            );
                        });
                }
            }
        });
    }

    fn render_advanced_tab(&mut self, ui: &mut egui::Ui, snap: &UiSnapshot) {
        limitless_card_frame(18).show(ui, |ui| {
            ui.label(
                RichText::new("🕵 Shielded RingCT Privacy Pool (Monero + Zcash Grade)")
                    .size(18.0)
                    .strong(),
            );
            ui.label(
                RichText::new(
                    "Hides sender, receiver, and amount simultaneously using 1-of-N Curve25519 MLSAG RingCT + Pedersen Commitments with zero trusted setup.",
                )
                .color(TEXT_MUTED),
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!(
                        "Owned Shielded Balance: {}",
                        snap.display_amount(snap.shielded_balance)
                    ))
                    .strong()
                    .color(ACCENT_EMERALD),
                );
                if ui.button("Scan Shielded Pool").clicked() {
                    let _ = self.ctrl.cmd_tx.send(UserCommand::RefreshShieldedScan);
                }
                if ui.button("📋 Copy Auditor View-Key (xcrview1_)").clicked() {
                    ui.ctx().copy_text(snap.viewing_key_uri.clone());
                }
            });
            ui.horizontal(|ui| {
                ui.label("Shield Amount (XCR):");
                ui.add(egui::TextEdit::singleline(&mut self.shield_amount).desired_width(100.0));
                if ui
                    .add(
                        egui::Button::new(
                            RichText::new("Deposit into Shielded Pool")
                                .strong()
                                .color(Color32::WHITE),
                        )
                        .fill(ACCENT_BLUE),
                    )
                    .clicked()
                {
                    let _ = self.ctrl.cmd_tx.send(UserCommand::ShieldDeposit {
                        amount_str: self.shield_amount.clone(),
                    });
                }
            });
            ui.add_space(10.0);
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format!("🔄 App Version: {APP_FULL_VERSION}"))
                        .strong()
                        .monospace(),
                );
                if ui
                    .small_button("📋 Copy")
                    .on_hover_text("Copy exact SemVer + Build + Git SHA version string")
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
                ui.label(
                    RichText::new(format!(
                        "Pinned Release Key: {}...",
                        &OFFICIAL_RELEASE_PUBKEY_HEX[..16]
                    ))
                    .small()
                    .monospace()
                    .color(TEXT_MUTED),
                );
            });
            ui.add_space(6.0);
            ui.label(
                RichText::new(format!(
                    "Data Folder: {}   |   Full 64-Hex Pocket ID: {}",
                    self.ctrl.app_dir.display(),
                    snap.full_address_hex
                ))
                .small()
                .monospace()
                .color(TEXT_MUTED),
            );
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

        // Full-width Limitless `.gradient-8` blue top banner (always spans edge-to-edge):
        self.render_limitless_top_banner(ctx, &snap);

        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(BG_OBSIDIAN))
            .show(ctx, |ui| {
                let panel_h = ui.available_height();
                egui::ScrollArea::vertical()
                    .id_salt("main_app_outer_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let avail_w = ui.available_width();
                        let container_w = (avail_w * (2.0_f32 / 3.0_f32)).round().min(avail_w);
                        let side_pad = ((avail_w - container_w) * 0.5_f32).max(0.0_f32);
                        let inner_margin_x: i8 = 20;
                        let inner_margin_y: i8 = 18;
                        let inner_w =
                            (container_w - (inner_margin_x as f32 * 2.0)).max(320.0_f32);
                        let min_inner_h =
                            (panel_h - (inner_margin_y as f32 * 2.0)).max(200.0_f32);

                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 0.0;
                            ui.add_space(side_pad);

                            egui::Frame::NONE
                                .fill(BG_CONTENT)
                                .stroke(Stroke::new(1.0_f32, BORDER_CONTAINER))
                                .shadow(egui::Shadow {
                                    offset: [0, 2],
                                    blur: 10,
                                    spread: 0,
                                    color: Color32::from_rgba_unmultiplied(15, 23, 42, 18),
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
                                            self.render_wizard(ui, &snap);
                                        } else if snap.locked {
                                            ui.add_space(28.0);
                                            ui.vertical_centered(|ui| {
                                                limitless_card_frame(28).show(ui, |ui| {
                                                    ui.set_max_width(420.0);
                                                    ui.vertical_centered(|ui| {
                                                        ui.label(
                                                            RichText::new("🔒 Unlock Your Wallet")
                                                                .size(22.0)
                                                                .strong()
                                                                .color(TEXT_PRIMARY),
                                                        );
                                                        ui.label(
                                                            RichText::new(
                                                                "Enter your wallet password to unlock spending, vault controls, and exchange trading.",
                                                            )
                                                            .color(TEXT_MUTED),
                                                        );
                                                        ui.add_space(12.0);
                                                        ui.add(
                                                            egui::TextEdit::singleline(
                                                                &mut self.unlock_password,
                                                            )
                                                            .password(true)
                                                            .hint_text("Enter wallet password...")
                                                            .desired_width(280.0),
                                                        );
                                                        ui.add_space(10.0);
                                                        if ui
                                                            .add_sized(
                                                                [220.0, 40.0],
                                                                egui::Button::new(
                                                                    RichText::new("Unlock Wallet")
                                                                        .strong()
                                                                        .color(Color32::WHITE),
                                                                )
                                                                .fill(ACCENT_BLUE),
                                                            )
                                                            .clicked()
                                                        {
                                                            let _ = self.ctrl.cmd_tx.send(
                                                                UserCommand::UnlockWallet {
                                                                    password: self
                                                                        .unlock_password
                                                                        .clone(),
                                                                },
                                                            );
                                                            self.unlock_password.clear();
                                                        }
                                                    });
                                                });
                                            });
                                        } else {
                                            match self.tab {
                                                MainTab::HomeAndEarnings => {
                                                    self.render_home_tab(ui, &snap);
                                                }
                                                MainTab::Wallet => {
                                                    match render_wallet_tab(
                                                        ui,
                                                        &snap,
                                                        &mut self.wallet_ui,
                                                        &self.ctrl.cmd_tx,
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
                                                }
                                                MainTab::SendAndReceive => {
                                                    self.render_send_receive_tab(ui, &snap);
                                                }
                                                MainTab::Exchange => {
                                                    render_exchange_tab(
                                                        ui,
                                                        &snap,
                                                        &mut self.exchange_ui,
                                                        &self.ctrl.cmd_tx,
                                                    );
                                                }
                                                MainTab::SavingsVault => {
                                                    self.render_vault_tab(ui, &snap);
                                                }
                                                MainTab::AdvancedPrivacy => {
                                                    self.render_advanced_tab(ui, &snap);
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
                        .fill(if ok { BANNER_BLUE } else { DANGER_RED })
                        .stroke(Stroke::new(
                            1.0_f32,
                            if ok { ACCENT_BLUE } else { DANGER_RED },
                        ))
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
