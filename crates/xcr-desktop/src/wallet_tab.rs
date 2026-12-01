//! What the wallet holds, and sending tokens other than XCR.
//!
//! - Portfolio maths for Home's stat tiles and holdings: XCR available, in the Safety Vault, in
//!   the private balance, reserved in orders and escrows, and tokens valued at their market price.
//! - The "Send another token" card on Pay: send any owned token to an `@handle` or `xcr1_`
//!   address, with the network fee optionally paid in the token, or convert on the way
//!   ([`crate::converting_pay`]).

use eframe::egui;
use xcr_types::{Amount, Hash32};
use xcr_ui::{Button, TextField, TextRole, space};

use crate::backend::{UiSnapshot, UserCommand};
use crate::exchange::MarketAssetInfo;
use crate::kit;
use crate::review::{self, Review};
use crate::shell::Cx;

pub struct WalletTabUiState {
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

/// "Send another token": shown when the wallet holds a token other than XCR.
pub fn token_send_card(ui: &mut egui::Ui, cx: &mut Cx, w_ui: &mut WalletTabUiState) {
    let th = cx.th;
    let snap = cx.snap;
    let owned_assets: Vec<&MarketAssetInfo> = snap
        .exchange
        .assets
        .iter()
        .filter(|a| a.owner_balance > 0)
        .collect();
    let Some(first) = owned_assets.first().copied() else {
        return;
    };
    let active = w_ui
        .send_asset_id
        .and_then(|id| owned_assets.iter().copied().find(|a| a.asset_id == id))
        .unwrap_or(first);
    w_ui.send_asset_id = Some(active.asset_id);
    let units_text = |a: &MarketAssetInfo| {
        if snap.hide_figures {
            format!("•••• {}", a.ticker)
        } else {
            format!(
                "{} {}",
                xcr_types::group_thousands(a.owner_balance),
                a.ticker
            )
        }
    };

    kit::card(ui, &th, "Send another token", |ui| {
        kit::form(ui, |ui| {
            ui.label(TextRole::Caption.text("Token").color(th.pal.text_muted));
            egui::ComboBox::from_id_salt("wallet_send_currency_combo")
                .width(ui.available_width())
                .selected_text(format!(
                    "{}  \u{00b7}  {}",
                    active.ticker,
                    units_text(active)
                ))
                .show_ui(ui, |ui| {
                    for a in &owned_assets {
                        if ui
                            .selectable_label(
                                active.asset_id == a.asset_id,
                                format!("{}  \u{00b7}  {}", a.ticker, units_text(a)),
                            )
                            .clicked()
                        {
                            w_ui.send_asset_id = Some(a.asset_id);
                        }
                    }
                });
            ui.add_space(space::SM);
            ui.push_id("token_send", |ui| {
                TextField::new("To", &mut w_ui.send_recipient)
                    .hint("@handle or xcr1_ address")
                    .mono()
                    .show(ui, &th);
                ui.add_space(space::SM);
                TextField::new("Units", &mut w_ui.send_units_str)
                    .hint("10")
                    .show(ui, &th);
            });
            ui.add_space(space::SM);
            // Converting payment: they receive XCR or another token instead.
            if crate::converting_pay::render_send_option(
                ui,
                cx,
                active,
                w_ui.send_recipient.trim(),
                &mut w_ui.convert,
            ) {
                return;
            }
            kit::toggle_row(
                ui,
                &th,
                &mut w_ui.fee_in_token,
                "Pay the network fee in this token",
                "Useful when you have no XCR.",
            );
            ui.add_space(space::SM);
            let units = w_ui.send_units_str.trim().parse::<u64>().unwrap_or(0);
            let to = w_ui.send_recipient.trim().to_owned();
            let blocked = if to.is_empty() {
                Some("Enter a recipient")
            } else if units == 0 {
                Some("Enter how many")
            } else if units > active.owner_balance {
                Some("You don't have that many")
            } else {
                None
            };
            let label = format!("Send {}", active.ticker);
            if Button::primary(&label)
                .blocked(blocked)
                .full_width()
                .show(ui, &th)
                .clicked()
                && blocked.is_none()
            {
                let amount = format!("{} {}", xcr_types::group_thousands(units), active.ticker);
                let cmd = UserCommand::SendNativeCurrency {
                    asset_id: active.asset_id,
                    ticker: active.ticker.clone(),
                    recipient: to.clone(),
                    units,
                    fee_in_token: w_ui.fee_in_token,
                };
                review::request(
                    ui.ctx(),
                    Review::new("You're sending", format!("Send {amount}"), cmd)
                        .summary(format!("You send {amount}."))
                        .detail(format!("They receive {amount}."))
                        .hero(amount)
                        .address("To", to)
                        .line(
                            "Network fee paid in",
                            if w_ui.fee_in_token {
                                active.ticker.clone()
                            } else {
                                String::from("XCR")
                            },
                        )
                        .warn("Transfers can't be undone."),
                );
            }
        });
    });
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
