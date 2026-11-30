//! **Dedicated Multi-Currency Portfolio & Asset Transfer Tab (`wallet_tab.rs`)**.
//!
//! Gives users a single, clear view of every currency and asset held by their wallet:
//! - **Credits (`XCR`) Breakdown:** Spendable Pocket, 24-Hour Safety Vault, Shielded Privacy Pool,
//!   and any funds currently reserved in open Limit Orders or Escrows.
//! - **Layer-1 Native Currencies (`USDX`, `BTCX`, `GOLD`, etc.):** Shows owned balances, live
//!   Exchange mid-prices, estimated `XCR` value, and 1-click **Send** / **Trade** actions.
//! - **Direct Multi-Currency Transfers (`SendToken` & `TokenFeeTransfer`):** Send any
//!   owned currency to `@username.xcr` or `xcr1_...`, with the network fee optionally paid in the token
//!   itself when `XCR` balance is zero.

use eframe::egui::{self, Color32, RichText};
use xcr_types::{Amount, Hash32};

use crate::backend::{UiSnapshot, UserCommand, format_vault_remaining};
use crate::exchange::MarketAssetInfo;
use crate::review::{self, Review};
use crate::theme_qr::ThemePalette;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalletNavAction {
    None,
    GoToSendXcr,
    GoToVault,
    GoToShielded,
    GoToExchangeAsset(Option<Hash32>),
}

pub struct WalletTabUiState {
    pub show_zero_balances: bool,
    pub filter_query: String,
    pub send_asset_id: Option<Hash32>,
    pub send_recipient: String,
    pub send_units_str: String,
    pub fee_in_token: bool,
    /// "They receive" for a converting payment (`crate::converting_pay`).
    pub convert: crate::converting_pay::ConvertPayUiState,
}

impl Default for WalletTabUiState {
    fn default() -> Self {
        Self {
            show_zero_balances: false,
            filter_query: String::new(),
            send_asset_id: None,
            send_recipient: String::new(),
            send_units_str: String::from("10"),
            fee_in_token: false,
            convert: Default::default(),
        }
    }
}

/// Computes total `XCR` value reserved across open buy orders, active outgoing HTLCs,
/// and unsettled Seller P2P Fiat Escrows belonging to `snap.pocket_address`.
pub fn reserved_in_orders_and_escrows(snap: &UiSnapshot) -> Amount {
    let owner = snap.pocket_address;
    let dex_xcr = snap
        .exchange
        .orders
        .iter()
        .filter(|o| o.maker == owner && !o.is_sell_asset && o.remaining_units > 0)
        .fold(Amount::ZERO, |acc, o| acc.saturating_add(o.escrowed_xcr));

    let htlc_xcr = snap
        .atomic_swaps
        .htlcs
        .iter()
        .filter(|h| h.sender == owner && h.status == 0)
        .fold(Amount::ZERO, |acc, h| acc.saturating_add(h.amount));

    let fiat_xcr = snap
        .p2p_fiat
        .escrows
        .iter()
        .filter(|e| e.seller_address == owner && !e.settled)
        .fold(Amount::ZERO, |acc, e| acc.saturating_add(e.total_locked()));

    dex_xcr.saturating_add(htlc_xcr).saturating_add(fiat_xcr)
}

/// Estimates total portfolio value in `XCR` across Pocket, Vault, Shielded Pool, Escrows,
/// and all owned Layer-1 Native Currencies valued at current Exchange mid-prices.
pub fn estimated_total_portfolio_xcr(snap: &UiSnapshot) -> Amount {
    let mut total_bits: u128 = (snap.balance.bits() as u128)
        .saturating_add(snap.shielded_balance.bits() as u128)
        .saturating_add(reserved_in_orders_and_escrows(snap).bits() as u128);

    for asset in &snap.exchange.assets {
        if asset.owner_balance > 0
            && let Some(mid_bits) = snap.exchange.mid_price_bits(&asset.asset_id)
        {
            total_bits =
                total_bits.saturating_add((asset.owner_balance as u128) * (mid_bits as u128));
        }
    }

    Amount::from_bits(total_bits.min(u64::MAX as u128) as u64)
}

fn format_units_masked(units: u64, ticker: &str, hide: bool) -> String {
    if hide {
        format!("•••• {ticker}")
    } else {
        format!("{units} {ticker}")
    }
}

fn format_mid_price(bits: u64, hide: bool) -> String {
    if hide {
        String::from("•••• XCR")
    } else {
        Amount::from_bits(bits).format_display()
    }
}

pub fn render_wallet_tab(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    w_ui: &mut WalletTabUiState,
    cmd_tx: &std::sync::mpsc::Sender<UserCommand>,
    pal: &ThemePalette,
) -> WalletNavAction {
    let mut nav = WalletNavAction::None;
    let avail_xcr = snap.available_wallet_balance();
    let vault_xcr = snap.total_in_vault();
    let reserved_xcr = reserved_in_orders_and_escrows(snap);
    let est_total = estimated_total_portfolio_xcr(snap);
    let owned_token_count = snap
        .exchange
        .assets
        .iter()
        .filter(|a| a.owner_balance > 0)
        .count();

    // 1. Adaptive Portfolio Summary Cards (3 columns when >= 710px, 1 + 2 when narrower)
    let render_total_card = |ui: &mut egui::Ui, sz: f32| {
        pal.card_frame(14, 8).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                RichText::new("Estimated Total Portfolio")
                    .small()
                    .strong()
                    .color(pal.muted),
            );
            ui.label(
                RichText::new(snap.display_amount(est_total))
                    .size(sz)
                    .strong()
                    .color(pal.hero),
            );
            ui.label(
                RichText::new("Pocket + Vault + Shielded + Currencies")
                    .small()
                    .color(pal.muted),
            );
        });
    };

    let render_spendable_card = |ui: &mut egui::Ui, sz: f32| {
        pal.card_frame(14, 8).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                RichText::new("Spendable XCR Right Now")
                    .small()
                    .strong()
                    .color(pal.muted),
            );
            ui.label(
                RichText::new(snap.display_amount(avail_xcr))
                    .size(sz)
                    .strong()
                    .color(pal.green),
            );
            ui.label(
                RichText::new(format!(
                    "Vault: {} · Reserved: {}",
                    snap.display_amount(vault_xcr),
                    snap.display_amount(reserved_xcr)
                ))
                .small()
                .color(pal.muted),
            );
        });
    };

    let render_count_card = |ui: &mut egui::Ui, w_ui: &mut WalletTabUiState, sz: f32| {
        pal.card_frame(14, 8).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Owned Currencies")
                        .small()
                        .strong()
                        .color(pal.muted),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("🔄 Refresh").clicked() {
                        let _ = cmd_tx.send(UserCommand::RefreshExchangeNow);
                    }
                });
            });
            ui.label(
                RichText::new(format!(
                    "{} Active Currenc{}",
                    1 + owned_token_count,
                    if owned_token_count == 0 { "y" } else { "ies" }
                ))
                .size(sz)
                .strong()
                .color(pal.blue),
            );
            ui.checkbox(
                &mut w_ui.show_zero_balances,
                RichText::new("Show zero-balance assets").small(),
            );
        });
    };

    if ui.available_width() >= 710.0 {
        ui.columns(3, |cols| {
            render_total_card(&mut cols[0], 19.5);
            render_spendable_card(&mut cols[1], 19.5);
            render_count_card(&mut cols[2], w_ui, 19.5);
        });
    } else {
        render_total_card(ui, 22.0);
        ui.columns(2, |cols| {
            render_spendable_card(&mut cols[0], 19.5);
            render_count_card(&mut cols[1], w_ui, 19.5);
        });
    }

    // 2. Holdings List (2-line bank-statement rows so balances & buttons never collide)
    pal.card_frame(15, 8).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Your Currency Holdings").size(17.0).strong());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut w_ui.filter_query).margin(egui::Margin::symmetric(8, 7))
                        .hint_text("Filter ticker (USDX, BTCX)...")
                        .desired_width(185.0),
                );
            });
        });
        ui.add_space(6.0);

        egui::ScrollArea::vertical()
            .id_salt("wallet_holdings_list_scroll")
            .max_height(250.0)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let q = w_ui.filter_query.trim().to_ascii_lowercase();
                if q.is_empty() || "xcr".contains(&q) || "credits".contains(&q) {
                    pal.well_frame(12, 8).show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("∀  XCR — Credits")
                                    .size(15.5)
                                    .strong()
                                    .color(pal.hero),
                            );
                            ui.separator();
                            ui.label(
                                RichText::new(format!(
                                    "Spendable: {}",
                                    snap.display_amount(avail_xcr)
                                ))
                                .strong()
                                .color(pal.green),
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui.button("⇄ Trade").clicked() {
                                        nav = WalletNavAction::GoToExchangeAsset(None);
                                    }
                                    if ui.button("🛡 Vault").clicked() {
                                        nav = WalletNavAction::GoToVault;
                                    }
                                    if ui.button("🕵 Shielded").clicked() {
                                        nav = WalletNavAction::GoToShielded;
                                    }
                                    if ui.button("💸 Send").clicked() {
                                        nav = WalletNavAction::GoToSendXcr;
                                    }
                                },
                            );
                        });
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(format!(
                                    "Safety Vault: {}",
                                    snap.display_amount(vault_xcr)
                                ))
                                .small()
                                .color(pal.blue),
                            );
                            if let Some(earliest) =
                                snap.vault.pending.iter().min_by_key(|w| w.unlock_at_ms)
                            {
                                ui.label(
                                    RichText::new(format!(
                                        "(⏳ {})",
                                        format_vault_remaining(earliest.unlock_at_ms)
                                    ))
                                    .small()
                                    .color(pal.gold),
                                );
                            }
                            if !snap.shielded_balance.is_zero() {
                                ui.label(
                                    RichText::new(format!(
                                        "· Shielded Pool: {}",
                                        snap.display_amount(snap.shielded_balance)
                                    ))
                                    .small()
                                    .color(pal.muted),
                                );
                            }
                            if !reserved_xcr.is_zero() {
                                ui.label(
                                    RichText::new(format!(
                                        "· In Open Orders/Escrows: {}",
                                        snap.display_amount(reserved_xcr)
                                    ))
                                    .small()
                                    .color(pal.muted),
                                );
                            }
                        });
                    });
                }

                let filtered_assets: Vec<&MarketAssetInfo> = snap
                    .exchange
                    .assets
                    .iter()
                    .filter(|a| w_ui.show_zero_balances || a.owner_balance > 0)
                    .filter(|a| {
                        q.is_empty()
                            || a.ticker.to_ascii_lowercase().contains(&q)
                            || a.asset_id_hex.contains(&q)
                    })
                    .collect();

                if filtered_assets.is_empty()
                    && !snap.exchange.assets.is_empty()
                    && !w_ui.show_zero_balances
                {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(
                            "No other Layer-1 currencies held yet — swap into one on the Exchange tab, or check 'Show zero-balance assets' above.",
                        )
                        .small()
                        .color(pal.muted),
                    );
                }

                for asset in filtered_assets {
                    ui.add_space(5.0);
                    let mid_opt = snap.exchange.mid_price_bits(&asset.asset_id);
                    let est_val = mid_opt.map(|m| {
                        Amount::from_bits(asset.owner_balance.saturating_mul(m))
                    });

                    pal.well_frame(12, 8).show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(asset.ticker.as_str())
                                    .size(15.0)
                                    .strong()
                                    .color(pal.green),
                            );
                            ui.separator();
                            ui.label(
                                RichText::new(format!(
                                    "Balance: {}",
                                    format_units_masked(
                                        asset.owner_balance,
                                        &asset.ticker,
                                        snap.hide_figures
                                    )
                                ))
                                .strong(),
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui.button("⇄ Trade").clicked() {
                                        nav = WalletNavAction::GoToExchangeAsset(Some(
                                            asset.asset_id,
                                        ));
                                    }
                                    if asset.owner_balance > 0
                                        && ui.button("💸 Send").clicked()
                                    {
                                        w_ui.send_asset_id = Some(asset.asset_id);
                                    }
                                },
                            );
                        });
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(format!(
                                    "Asset ID: {}...",
                                    &asset.asset_id_hex[..12.min(asset.asset_id_hex.len())]
                                ))
                                .small()
                                .monospace()
                                .color(pal.muted),
                            );
                            if let (Some(mid), Some(val)) = (mid_opt, est_val) {
                                ui.label(
                                    RichText::new(format!(
                                        "· Mid Rate: {} · Est Value: {}",
                                        format_mid_price(mid, snap.hide_figures),
                                        snap.display_amount(val)
                                    ))
                                    .small()
                                    .color(pal.muted),
                                );
                            }
                        });
                    });
                }
            });
    });

    // 3. Clean 2-Row Native Currency Transfer Form
    let owned_assets: Vec<&MarketAssetInfo> = snap
        .exchange
        .assets
        .iter()
        .filter(|a| a.owner_balance > 0)
        .collect();

    if !owned_assets.is_empty() {
        let active_send = w_ui
            .send_asset_id
            .and_then(|id| owned_assets.iter().copied().find(|a| a.asset_id == id))
            .unwrap_or(owned_assets[0]);
        w_ui.send_asset_id = Some(active_send.asset_id);

        pal.card_frame(15, 8).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(RichText::new("💸 Send Owned Currency").strong());
            ui.add_space(4.0);
            ui.columns(3, |cols| {
                cols[0].label(RichText::new("Currency:").small().color(pal.muted));
                egui::ComboBox::from_id_salt("wallet_send_currency_combo")
                    .selected_text(format!(
                        "{} ({})",
                        active_send.ticker,
                        format_units_masked(
                            active_send.owner_balance,
                            &active_send.ticker,
                            snap.hide_figures
                        )
                    ))
                    .show_ui(&mut cols[0], |ui| {
                        for a in &owned_assets {
                            if ui
                                .selectable_label(
                                    active_send.asset_id == a.asset_id,
                                    format!("{} ({})", a.ticker, a.owner_balance),
                                )
                                .clicked()
                            {
                                w_ui.send_asset_id = Some(a.asset_id);
                            }
                        }
                    });

                cols[1].label(RichText::new("Recipient:").small().color(pal.muted));
                cols[1].add(
                    egui::TextEdit::singleline(&mut w_ui.send_recipient)
                        .margin(egui::Margin::symmetric(8, 7))
                        .hint_text("@alice.xcr or xcr1_...")
                        .desired_width(f32::INFINITY),
                );

                cols[2].label(RichText::new("Units:").small().color(pal.muted));
                cols[2].add(
                    egui::TextEdit::singleline(&mut w_ui.send_units_str)
                        .margin(egui::Margin::symmetric(8, 7))
                        .desired_width(f32::INFINITY),
                );
            });

            ui.add_space(4.0);
            // Converting payment: they receive XCR or another token instead.
            if crate::converting_pay::render_send_option(
                ui,
                snap,
                active_send,
                w_ui.send_recipient.trim(),
                &mut w_ui.convert,
                pal,
            ) {
                return;
            }
            ui.horizontal(|ui| {
                ui.checkbox(
                    &mut w_ui.fee_in_token,
                    RichText::new("Pay network fee in token").small(),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add_sized(
                            [150.0, 34.0],
                            egui::Button::new(
                                RichText::new(format!("Send {}", active_send.ticker))
                                    .strong()
                                    .color(Color32::WHITE),
                            )
                            .fill(pal.btn),
                        )
                        .clicked()
                    {
                        let units = w_ui.send_units_str.trim().parse::<u64>().unwrap_or(0);
                        let to = w_ui.send_recipient.trim().to_owned();
                        let cmd = UserCommand::SendNativeCurrency {
                            asset_id: active_send.asset_id,
                            ticker: active_send.ticker.clone(),
                            recipient: to.clone(),
                            units,
                            fee_in_token: w_ui.fee_in_token,
                        };
                        if units == 0 || to.is_empty() {
                            // Nothing can be sent; the backend reports what's missing.
                            let _ = cmd_tx.send(cmd);
                        } else {
                            let amount = format!(
                                "{} {}",
                                xcr_types::group_thousands(units),
                                active_send.ticker
                            );
                            review::request(
                                ui.ctx(),
                                Review::new("You're sending", format!("Send {amount}"), cmd)
                                    .hero(amount)
                                    .address("To", to)
                                    .line(
                                        "Network fee paid in",
                                        if w_ui.fee_in_token {
                                            active_send.ticker.clone()
                                        } else {
                                            String::from("XCR")
                                        },
                                    )
                                    .warn("Check the first and last characters and the middle. Transfers can't be undone."),
                            );
                        }
                    }
                });
            });
        });
    }

    nav
}

#[cfg(test)]
mod tests {
    use crate::exchange::{ExchangeSnapshot, LiquidityPoolView};

    use super::*;

    #[test]
    fn portfolio_valuation_sums_xcr_and_owned_assets_accurately() {
        let aid = Hash32([0x33; 32]);
        let mut snap = UiSnapshot {
            balance: Amount::from_credits(50).unwrap(),
            shielded_balance: Amount::from_credits(10).unwrap(),
            exchange: ExchangeSnapshot {
                assets: vec![MarketAssetInfo {
                    asset_id: aid,
                    asset_id_hex: aid.to_hex(),
                    ticker: String::from("USDX"),
                    total_supply: 1_000_000,
                    decimals: 0,
                    owner_balance: 20, // 20 USDX
                }],
                pools: vec![LiquidityPoolView {
                    asset_id: aid,
                    ticker: String::from("USDX"),
                    reserve_xcr: Amount::from_credits(100).unwrap(),
                    reserve_asset: 50, // Mid price = 2.00 XCR per USDX
                    total_lp_shares: 1_000,
                }],
                ..ExchangeSnapshot::default()
            },
            ..UiSnapshot::default()
        };
        snap.exchange.rebuild_derived_caches();
        snap.vault.balance = Amount::from_credits(15).unwrap();
        // 50 XCR pocket + 10 XCR shielded + (20 USDX * 2.00 XCR = 40 XCR) = 100.000000 XCR
        assert_eq!(
            estimated_total_portfolio_xcr(&snap),
            Amount::from_credits(100).unwrap()
        );
    }
}
