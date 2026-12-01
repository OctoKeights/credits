//! **Credits Desktop exchange (`exchange.rs`)**: order book, liquidity pools and the Spread Bot.
//!
//! Combines four zero-custody Layer-1 trading engines under a single `⇄ Exchange` tab:
//! 1. **Best-price swap (`BestPriceSwap`):** Quotes both the constant-product liquidity pool
//!    (`x * y = k`, `0.30%` LP fee) and the Layer-1 Central Limit Orderbook (`CLOB`) in real time
//!    and atomically executes against whichever venue delivers more output (`0` MEV sandwiching).
//! 2. **Pro Central Limit Orderbook (`PlaceOrder` / `CancelOrder`):** Live visual green/red
//!    bid-ask depth ladder, click-to-fill price levels, `Immediate-Or-Cancel` (`IOC`), and 1-click
//!    order cancellations.
//! 3. **Liquidity pools (`PoolLiquidity`):** Anyone can add `XCR <-> token` liquidity for an LP share
//!    minting and burning with exact integer `isqrt_u128` conservation.
//! 4. **1-Click Spread Earner Bot (`KEY_ROLE_TRADE_ONLY`):** Automates two-sided market-making
//!    using an on-chain `TradeOnly` restricted key (`0` withdrawal power) while strictly
//!    respecting the user's 24-Hour Safety Vault boundary.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use eframe::egui::{self, Color32, RichText};
use xcr_crypto::{Keypair, PublicKey, domain_hash};
use xcr_net::{
    AssetWireRecord, LiquidityPoolWireRecord, NodeRpcRequest, NodeRpcResponse, OrderWireRecord,
    PriceFeedWireRecord, rpc_call,
};
use xcr_sdk::{
    BookLevel, KEY_ROLE_REVOKE, KEY_ROLE_TRADE_ONLY, parse_decimal_xcr, reference_mid_price,
    sign_restricted_key_bind, sign_restricted_key_use,
};
use xcr_types::{Address, Amount, BITS_PER_CREDIT, Hash32, MIN_BASE_FEE_BITS};

use crate::atomic_swap::AtomicSwapUiState;
use crate::backend::{PollerRpcPool, UiSnapshot, UserCommand, rpc_call_prefer_primary_pooled};
use crate::kit;
use crate::p2p_fiat::P2pFiatUiState;
use crate::review::{self, Review};
use crate::shell::Cx;
use crate::theme_qr::ThemePalette;
use xcr_ui::TextRole;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MarketAssetInfo {
    pub asset_id: Hash32,
    pub asset_id_hex: String,
    pub ticker: String,
    pub total_supply: u64,
    pub decimals: u8,
    pub owner_balance: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiquidityPoolView {
    pub asset_id: Hash32,
    pub ticker: String,
    pub reserve_xcr: Amount,
    pub reserve_asset: u64,
    pub total_lp_shares: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderbookRow {
    pub order_id: Hash32,
    pub maker: Address,
    pub asset_id: Hash32,
    pub is_sell_asset: bool,
    pub remaining_units: u64,
    pub price_bits_per_unit: u64,
    pub escrowed_xcr: Amount,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PriceFeedView {
    pub feed_id: String,
    pub median_micros: u64,
    pub reporter_count: u32,
}

/// The swap quote lives in `xcr_sdk::liquidity_pools` so desktop and mobile quote identically.
pub use xcr_sdk::{BestPriceQuote as BestPricePreview, SwapVenue as BestPriceVenue};
#[derive(Clone, Debug)]
pub struct SpreadBotConfig {
    pub enabled: bool,
    pub asset_id: Option<Hash32>,
    pub half_spread_bps: u64,
    pub units_per_side: u64,
    pub max_xcr_budget: Amount,
    pub proxy_address_short: String,
    pub quotes_placed: u64,
    pub last_status: String,
}

impl Default for SpreadBotConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            asset_id: None,
            half_spread_bps: 75, // 0.75% each side = 1.50% round-trip spread
            units_per_side: 5,
            max_xcr_budget: Amount::from_credits(25).unwrap(),
            proxy_address_short: String::new(),
            quotes_placed: 0,
            last_status: String::from(
                "Idle — toggle ON to quote automatic Bid/Ask spreads safely.",
            ),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ExchangeSnapshot {
    pub assets: Vec<MarketAssetInfo>,
    pub pools: Vec<LiquidityPoolView>,
    pub orders: Vec<OrderbookRow>,
    pub price_feeds: Vec<PriceFeedView>,
    pub selected_asset: Option<Hash32>,
    pub spread_bot: SpreadBotConfig,
    pub asks_by_asset: std::collections::HashMap<Hash32, Vec<OrderbookRow>>,
    pub bids_by_asset: std::collections::HashMap<Hash32, Vec<OrderbookRow>>,
    pub mid_prices: std::collections::HashMap<Hash32, u64>,
}

impl ExchangeSnapshot {
    /// Pre-sorts orderbooks (`asks_by_asset`, `bids_by_asset`) and pre-computes `mid_prices`
    /// once per background poll so 60 FPS UI rendering does `0` allocations or sorting per frame.
    pub fn rebuild_derived_caches(&mut self) {
        self.asks_by_asset.clear();
        self.bids_by_asset.clear();
        self.mid_prices.clear();

        for o in &self.orders {
            if o.remaining_units == 0 {
                continue;
            }
            if o.is_sell_asset {
                self.asks_by_asset
                    .entry(o.asset_id)
                    .or_default()
                    .push(o.clone());
            } else {
                self.bids_by_asset
                    .entry(o.asset_id)
                    .or_default()
                    .push(o.clone());
            }
        }
        for asks in self.asks_by_asset.values_mut() {
            asks.sort_by_key(|o| o.price_bits_per_unit);
        }
        for bids in self.bids_by_asset.values_mut() {
            bids.sort_by_key(|b| std::cmp::Reverse(b.price_bits_per_unit));
        }

        let mut asset_ids = std::collections::HashSet::with_capacity(
            self.assets.len()
                + self.pools.len()
                + self.asks_by_asset.len()
                + self.bids_by_asset.len(),
        );
        for a in &self.assets {
            asset_ids.insert(a.asset_id);
        }
        for p in &self.pools {
            asset_ids.insert(p.asset_id);
        }
        for &id in self.asks_by_asset.keys() {
            asset_ids.insert(id);
        }
        for &id in self.bids_by_asset.keys() {
            asset_ids.insert(id);
        }

        for aid in asset_ids {
            let best_ask = self
                .asks_by_asset
                .get(&aid)
                .and_then(|v| v.first())
                .map(|o| o.price_bits_per_unit);
            let best_bid = self
                .bids_by_asset
                .get(&aid)
                .and_then(|v| v.first())
                .map(|o| o.price_bits_per_unit);
            let pool = self
                .pool_for(&aid)
                .map(|p| (p.reserve_xcr.bits(), p.reserve_asset));
            let mid = reference_mid_price(best_ask, best_bid, pool);
            if let Some(m) = mid {
                self.mid_prices.insert(aid, m);
            }
        }
    }

    pub fn active_asset(&self) -> Option<&MarketAssetInfo> {
        if let Some(sel) = self.selected_asset
            && let Some(found) = self.assets.iter().find(|a| a.asset_id == sel)
        {
            return Some(found);
        }
        self.assets.first()
    }

    pub fn pool_for(&self, asset_id: &Hash32) -> Option<&LiquidityPoolView> {
        self.pools.iter().find(|p| &p.asset_id == asset_id)
    }

    /// Returns pre-sorted open `Ask` (sell) orders for `asset_id` (`0` allocations/sorting per frame).
    pub fn sorted_asks(&self, asset_id: &Hash32) -> &[OrderbookRow] {
        self.asks_by_asset
            .get(asset_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Returns pre-sorted open `Bid` (buy) orders for `asset_id` (`0` allocations/sorting per frame).
    pub fn sorted_bids(&self, asset_id: &Hash32) -> &[OrderbookRow] {
        self.bids_by_asset
            .get(asset_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Returns cached reference mid-price (`bits per 1 asset unit`) in `O(1)` (`0` allocations per frame).
    pub fn mid_price_bits(&self, asset_id: &Hash32) -> Option<u64> {
        self.mid_prices.get(asset_id).copied()
    }

    /// Client-side mirror of `BestPriceSwap` (`pools_and_onboarding.rs`) so the UI previews exact
    /// output across both the liquidity pool (`x * y = k`) and the order book before signing.
    pub fn quote_best_price_swap(
        &self,
        asset_id: &Hash32,
        is_buy_asset: bool,
        amount_in_bits_or_units: u64,
        slippage_bps: u64,
    ) -> BestPricePreview {
        let pool = self
            .pool_for(asset_id)
            .map(|p| (p.reserve_xcr.bits(), p.reserve_asset));
        let level = |o: &OrderbookRow| BookLevel {
            price_bits_per_unit: o.price_bits_per_unit,
            remaining_units: o.remaining_units,
            escrowed_xcr_bits: o.escrowed_xcr.bits(),
        };
        xcr_sdk::quote_best_price_swap(
            pool,
            self.sorted_asks(asset_id).iter().map(level),
            self.sorted_bids(asset_id).iter().map(level),
            is_buy_asset,
            amount_in_bits_or_units,
            slippage_bps,
        )
    }
}

// ============================================================================
// Deterministic Scoped `TradeOnly` RestrictedKey Helpers (`0` Withdrawal Power)
// ============================================================================

pub fn derive_trade_key_seed(master_seed: &[u8; 32]) -> [u8; 32] {
    domain_hash("XCR.DESKTOP.TRADE_KEY_BOT.V1", &[master_seed]).0
}

pub fn trade_key_pubkey(proxy_seed: &[u8; 32]) -> PublicKey {
    let sk = xcr_sdk::pocket_secret(proxy_seed);
    Keypair::from_seed(xcr_sdk::ACCOUNT_SCHEME, sk).public_key()
}

pub use xcr_sdk::random_salt16;

/// Binds (`enable = true`) or revokes (`enable = false`) the local `TradeOnly` RestrictedKey on Layer-1.
pub fn bind_or_revoke_trade_key(
    master_seed: &[u8; 32],
    enable: bool,
    node_addr: SocketAddr,
) -> io::Result<(PublicKey, NodeRpcResponse)> {
    let proxy_seed = derive_trade_key_seed(master_seed);
    let proxy_pubkey = trade_key_pubkey(&proxy_seed);
    let role = if enable {
        KEY_ROLE_TRADE_ONLY
    } else {
        KEY_ROLE_REVOKE
    };
    let salt = random_salt16("XCR.DESKTOP.ROLE_BIND_SALT.V1");
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (owner, actor_pubkey, tx_id, sig65) =
        sign_restricted_key_bind(master_seed, &proxy_pubkey, role, salt)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::BindOrUseRestrictedKey {
            is_execute: false,
            tx_id,
            owner,
            actor_pubkey,
            proxy_pubkey,
            role,
            target_id: Hash32::ZERO,
            vote_choice_or_side: 0,
            units: 0,
            price_bits: 0,
            fee,
            salt,
            sig65,
        },
        Duration::from_secs(3),
    )?;
    Ok((proxy_pubkey, resp))
}

/// Places a limit order strictly via the non-withdrawal `KEY_ROLE_TRADE_ONLY` delegate key.
#[allow(clippy::too_many_arguments)]
pub fn submit_proxy_dex_quote(
    proxy_seed: &[u8; 32],
    owner: Address,
    asset_id: Hash32,
    is_sell: bool,
    units: u64,
    price_bits: u64,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let salt = random_salt16("XCR.DESKTOP.TRADE_KEY_QUOTE_SALT.V1");
    let side_u8 = u8::from(is_sell);
    let (actor_pubkey, tx_id, sig65) = sign_restricted_key_use(
        proxy_seed,
        &owner,
        KEY_ROLE_TRADE_ONLY,
        &asset_id,
        side_u8,
        units,
        price_bits,
        salt,
    );
    rpc_call(
        node_addr,
        &NodeRpcRequest::BindOrUseRestrictedKey {
            is_execute: true,
            tx_id,
            owner,
            actor_pubkey,
            proxy_pubkey: actor_pubkey,
            role: KEY_ROLE_TRADE_ONLY,
            target_id: asset_id,
            vote_choice_or_side: side_u8,
            units,
            price_bits,
            fee: Amount::from_bits(MIN_BASE_FEE_BITS),
            salt,
            sig65,
        },
        Duration::from_secs(3),
    )
}

pub type ExchangeNetworkPayload = (
    Vec<MarketAssetInfo>,
    Vec<LiquidityPoolView>,
    Vec<OrderbookRow>,
    Vec<PriceFeedView>,
);

/// Polls token balances, liquidity pools, reference prices and open limit orders in non-blocking RPCs.
#[allow(dead_code)]
pub fn fetch_exchange_network_data(
    owner: Address,
    primary: SocketAddr,
    fallback: SocketAddr,
) -> Option<ExchangeNetworkPayload> {
    fetch_exchange_network_data_pooled(owner, primary, fallback, None)
}

/// Pooled variant of [`fetch_exchange_network_data`] preferring loopback `primary` (~200ms) before WAN `fallback`.
pub fn fetch_exchange_network_data_pooled(
    owner: Address,
    primary: SocketAddr,
    fallback: SocketAddr,
    mut pool: Option<&mut PollerRpcPool>,
) -> Option<ExchangeNetworkPayload> {
    let assets_resp = rpc_call_prefer_primary_pooled(
        pool.as_deref_mut(),
        primary,
        fallback,
        &NodeRpcRequest::GetTokenBalances { owner: Some(owner) },
    )
    .ok()?;

    let NodeRpcResponse::AssetPortfolio { assets: raw_assets } = assets_resp else {
        return None;
    };

    let amm_resp = rpc_call_prefer_primary_pooled(
        pool.as_deref_mut(),
        primary,
        fallback,
        &NodeRpcRequest::GetPoolsAndPrices,
    )
    .ok();

    let book_resp = rpc_call_prefer_primary_pooled(
        pool,
        primary,
        fallback,
        &NodeRpcRequest::GetOrderBook { asset_id: None },
    )
    .ok();

    let assets: Vec<MarketAssetInfo> = raw_assets
        .into_iter()
        .map(
            |(asset_id, ticker, total_supply, decimals, owner_balance): AssetWireRecord| {
                MarketAssetInfo {
                    asset_id,
                    asset_id_hex: asset_id.to_hex(),
                    ticker,
                    total_supply,
                    decimals,
                    owner_balance,
                }
            },
        )
        .collect();

    let mut pools = Vec::new();
    let mut price_feeds = Vec::new();
    if let Some(NodeRpcResponse::PoolsAndPricesSnapshot {
        pools: raw_pools,
        feeds: raw_feeds,
    }) = amm_resp
    {
        pools = raw_pools
            .into_iter()
            .map(
                |(asset_id, ticker, reserve_xcr, reserve_asset, total_lp_shares): LiquidityPoolWireRecord| {
                    LiquidityPoolView {
                        asset_id,
                        ticker,
                        reserve_xcr,
                        reserve_asset,
                        total_lp_shares,
                    }
                },
            )
            .collect();
        price_feeds = raw_feeds
            .into_iter()
            .map(
                |(feed_id, median_micros, reporter_count, _ts): PriceFeedWireRecord| {
                    PriceFeedView {
                        feed_id,
                        median_micros,
                        reporter_count,
                    }
                },
            )
            .collect();
    }

    let mut orders = Vec::new();
    if let Some(NodeRpcResponse::OrderBookSnapshot { orders: raw_orders }) = book_resp {
        orders = raw_orders
            .into_iter()
            .map(
                |(
                    order_id,
                    maker,
                    asset_id,
                    is_sell_asset,
                    remaining_units,
                    price_bits_per_unit,
                    escrowed_xcr,
                ): OrderWireRecord| OrderbookRow {
                    order_id,
                    maker,
                    asset_id,
                    is_sell_asset,
                    remaining_units,
                    price_bits_per_unit,
                    escrowed_xcr,
                },
            )
            .collect();
    }

    Some((assets, pools, orders, price_feeds))
}

// ============================================================================
// Native `egui` Exchange Tab UI State & Renderer
// ============================================================================

pub struct ExchangeUiState {
    pub swap_buy_asset: bool,
    pub swap_input_str: String,
    pub swap_slippage_bps: u64,
    pub order_is_sell: bool,
    pub order_units_str: String,
    pub order_price_xcr_str: String,
    pub order_ioc: bool,
    pub amm_xcr_str: String,
    pub amm_units_str: String,
    pub amm_burn_lp_str: String,
    pub bot_half_spread_bps: u64,
    pub bot_units_per_side: u64,
    pub bot_max_xcr_str: String,
    pub launch_ticker: String,
    pub launch_supply_str: String,
    pub launch_pool_xcr_str: String,
    pub launch_pool_units_str: String,
    pub atomic_ui: AtomicSwapUiState,
    pub fiat_ui: P2pFiatUiState,
    pub bundle_ui: crate::bundles::BundleUiState,
}

impl Default for ExchangeUiState {
    fn default() -> Self {
        Self {
            swap_buy_asset: true,
            swap_input_str: String::from("2.00"),
            swap_slippage_bps: 100, // 1.00%
            order_is_sell: false,
            order_units_str: String::from("10"),
            order_price_xcr_str: String::from("0.500000"),
            order_ioc: false,
            amm_xcr_str: String::from("5.00"),
            amm_units_str: String::from("10"),
            amm_burn_lp_str: String::from("100"),
            bot_half_spread_bps: 75,
            bot_units_per_side: 5,
            bot_max_xcr_str: String::from("20.00"),
            launch_ticker: String::from("USDX"),
            launch_supply_str: String::from("1000000"),
            launch_pool_xcr_str: String::from("10.00"),
            launch_pool_units_str: String::from("20"),
            atomic_ui: AtomicSwapUiState::default(),
            fiat_ui: P2pFiatUiState::default(),
            bundle_ui: Default::default(),
        }
    }
}

/// A price as a number only (`10,012.00`); every caller adds the unit.
fn format_price_bits(bits: u64, hide: bool) -> String {
    if hide {
        String::from("••••")
    } else {
        let (whole, frac) = Amount::from_bits(bits).display_parts();
        format!("{whole}{frac}")
    }
}

fn format_units(units: u64, ticker: &str, hide: bool) -> String {
    if hide {
        format!("•••• {ticker}")
    } else {
        format!("{units} {ticker}")
    }
}

/// The market picker and its figures, above Swap, Orders and Pools.
pub fn market_bar(ui: &mut egui::Ui, cx: &Cx, _ex_ui: &mut ExchangeUiState) {
    let snap = cx.snap;
    let th = cx.th;
    let pal = th.pal;
    let ex = &snap.exchange;
    let Some(cur) = ex.active_asset() else {
        return;
    };
    kit::plain_card(ui, &th, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = egui::vec2(xcr_ui::space::XL, xcr_ui::space::SM);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.label(TextRole::Caption.text("Market").color(pal.text_muted));
                egui::ComboBox::from_id_salt("dex_market_pair")
                    .width(180.0)
                    .selected_text(
                        TextRole::Headline
                            .text(format!("{} / XCR", cur.ticker))
                            .color(pal.text),
                    )
                    .show_ui(ui, |ui| {
                        for asset in &ex.assets {
                            let row_txt = format!(
                                "{} / XCR  \u{00b7}  you have {}",
                                asset.ticker,
                                format_units(asset.owner_balance, &asset.ticker, snap.hide_figures)
                            );
                            if ui
                                .selectable_label(cur.asset_id == asset.asset_id, row_txt)
                                .clicked()
                            {
                                cx.send(UserCommand::SelectExchangeAsset(asset.asset_id));
                            }
                        }
                    });
            });
            let price = ex.mid_price_bits(&cur.asset_id).map_or_else(
                || String::from("No price yet"),
                |mid| format!("{} XCR", format_price_bits(mid, snap.hide_figures)),
            );
            figure_block(ui, &th, "Price per token", &price);
            if let Some(pool) = ex.pool_for(&cur.asset_id) {
                figure_block(
                    ui,
                    &th,
                    "Pool",
                    &format!(
                        "{} + {}",
                        snap.display_amount(pool.reserve_xcr),
                        format_units(pool.reserve_asset, &cur.ticker, snap.hide_figures)
                    ),
                );
            }
            figure_block(
                ui,
                &th,
                &format!("Your {}", cur.ticker),
                &format_units(cur.owner_balance, &cur.ticker, snap.hide_figures),
            );
            figure_block(
                ui,
                &th,
                "Spendable XCR",
                &snap.display_amount(snap.available_wallet_balance()),
            );
        });
    });
}

/// A label over a figure, for the market bar.
/// Measured first, so a narrow window wraps whole blocks onto the next line.
fn figure_block(ui: &mut egui::Ui, th: &xcr_ui::Theme, label: &str, value: &str) {
    let pal = &th.pal;
    let value_font = TextRole::Body.font_weighted(xcr_ui::Weight::Semibold);
    let lg =
        ui.painter()
            .layout_no_wrap(label.to_owned(), TextRole::Caption.font(), pal.text_muted);
    let vg = ui
        .painter()
        .layout_no_wrap(value.to_owned(), value_font, pal.text);
    let size = egui::vec2(
        lg.size().x.max(vg.size().x),
        lg.size().y + 2.0 + vg.size().y,
    );
    let (r, resp) = ui.allocate_exact_size(size, egui::Sense::hover());
    let name = format!("{label}: {value}");
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Label, true, &name));
    ui.painter().galley(r.min, lg.clone(), pal.text_muted);
    ui.painter()
        .galley(r.min + egui::vec2(0.0, lg.size().y + 2.0), vg, pal.text);
}

/// Trade › Swap: the swap ticket, the depth beside it, and several trades at once.
pub fn swap_segment(ui: &mut egui::Ui, cx: &Cx, ex_ui: &mut ExchangeUiState) {
    let (snap, pal) = (cx.snap, &cx.th.pal);
    let ex = &snap.exchange;
    let Some(asset) = ex.active_asset() else {
        render_empty_market_prompt(ui, pal);
        render_launch_asset(ui, snap, ex_ui, pal);
        return;
    };
    if kit::wide(ui) {
        kit::columns(ui, 2, |cols| {
            render_simple_swap_ticket_card(&mut cols[0], snap, asset, ex_ui, pal);
            render_simple_swap_depth_card(&mut cols[1], snap, asset, ex_ui, pal);
        });
    } else {
        render_simple_swap_ticket_card(ui, snap, asset, ex_ui, pal);
        render_simple_swap_depth_card(ui, snap, asset, ex_ui, pal);
    }
    crate::bundles::render_bundle_subtab(ui, cx, &mut ex_ui.bundle_ui);
}

/// Trade › Orders: the order book and a new order, the spread bot, and listing a token.
pub fn orders_segment(ui: &mut egui::Ui, cx: &Cx, ex_ui: &mut ExchangeUiState) {
    let (snap, cmd_tx, pal) = (cx.snap, cx.host.cmd_tx, &cx.th.pal);
    let ex = &snap.exchange;
    let Some(asset) = ex.active_asset() else {
        render_empty_market_prompt(ui, pal);
        render_launch_asset(ui, snap, ex_ui, pal);
        return;
    };
    if kit::wide(ui) {
        kit::columns(ui, 2, |cols| {
            render_orderbook_book_card(&mut cols[0], snap, asset, ex_ui, cmd_tx, pal);
            render_orderbook_entry_card(&mut cols[1], snap, asset, ex_ui, pal);
        });
    } else {
        render_orderbook_book_card(ui, snap, asset, ex_ui, cmd_tx, pal);
        render_orderbook_entry_card(ui, snap, asset, ex_ui, pal);
    }
    if kit::wide(ui) {
        kit::columns(ui, 2, |cols| {
            render_spread_bot(&mut cols[0], snap, ex_ui, cmd_tx, pal);
            render_launch_asset(&mut cols[1], snap, ex_ui, pal);
        });
    } else {
        render_spread_bot(ui, snap, ex_ui, cmd_tx, pal);
        render_launch_asset(ui, snap, ex_ui, pal);
    }
}

/// Grow › Pools: every pool in a sortable table, then adding to and taking from the chosen one.
pub fn pools_segment(ui: &mut egui::Ui, cx: &Cx, ex_ui: &mut ExchangeUiState) {
    let (snap, pal) = (cx.snap, &cx.th.pal);
    let th = cx.th;
    let ex = &snap.exchange;
    kit::card(ui, &th, "Pools", |ui| {
        kit::para(
            ui,
            &th,
            "A pool holds XCR and a token side by side. Anyone can swap against it, and the people who added to it share the trading fees.",
        );
        ui.add_space(xcr_ui::space::XS);
        if ex.pools.is_empty() {
            xcr_ui::EmptyState::new(
                xcr_ui::Icon::Invest,
                "No pools yet",
                "When someone lists a token with a pool, it shows up here.",
            )
            .show(ui, &th);
            return;
        }
        let cols = [
            kit::Col::text("Pool", 2.0),
            kit::Col::num("XCR in it", 2.0),
            kit::Col::num("Tokens in it", 2.0),
            kit::Col::num("Price per token", 2.0),
            kit::Col::actions("", 1.2),
        ];
        let price = |p: &LiquidityPoolView| {
            (p.reserve_asset > 0).then(|| p.reserve_xcr.bits() as f64 / p.reserve_asset as f64)
        };
        kit::table(
            ui,
            &th,
            "pools_table",
            &cols,
            ex.pools.len(),
            320.0,
            |r, c| {
                let p = &ex.pools[r];
                match c {
                    0 => p.ticker.as_str().into(),
                    1 => p.reserve_xcr.bits().into(),
                    2 => p.reserve_asset.into(),
                    3 => price(p).map_or(kit::SortKey::None, kit::SortKey::Num),
                    _ => kit::SortKey::None,
                }
            },
            |ui, r, c| {
                let p = &ex.pools[r];
                match c {
                    0 => kit::cell_text(ui, &th, &format!("{} / XCR", p.ticker)),
                    1 => kit::cell_amount(ui, &th, &snap.display_amount(p.reserve_xcr), None),
                    2 => kit::cell_amount(
                        ui,
                        &th,
                        &format_units(p.reserve_asset, &p.ticker, snap.hide_figures),
                        None,
                    ),
                    3 => kit::cell_amount(
                        ui,
                        &th,
                        &price(p).map_or_else(
                            || String::from("\u{2014}"),
                            |v| {
                                if snap.hide_figures {
                                    String::from("•••• XCR")
                                } else {
                                    Amount::from_bits(v.round() as u64).format_display()
                                }
                            },
                        ),
                        None,
                    ),
                    _ => {
                        let chosen = ex.selected_asset == Some(p.asset_id);
                        if chosen {
                            xcr_ui::StatusChip::new(
                                xcr_ui::Tone::Info,
                                xcr_ui::Icon::Check,
                                "Chosen",
                            )
                            .show(ui, &th);
                        } else if kit::tertiary(ui, &th, "Choose").clicked() {
                            cx.send(UserCommand::SelectExchangeAsset(p.asset_id));
                        }
                    }
                }
            },
        );
    });
    let Some(asset) = ex.active_asset() else {
        return;
    };
    if kit::wide(ui) {
        kit::columns(ui, 2, |cols| {
            render_pool_add_card(&mut cols[0], snap, asset, ex_ui, pal);
            render_pool_withdraw_card(&mut cols[1], asset, ex_ui, pal);
        });
    } else {
        render_pool_add_card(ui, snap, asset, ex_ui, pal);
        render_pool_withdraw_card(ui, asset, ex_ui, pal);
    }
}

fn render_simple_swap_ticket_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    asset: &MarketAssetInfo,
    ex_ui: &mut ExchangeUiState,
    pal: &ThemePalette,
) {
    let ex = &snap.exchange;
    let th = kit::theme(pal);
    let pay_ticker = if ex_ui.swap_buy_asset {
        "XCR"
    } else {
        asset.ticker.as_str()
    };
    let get_ticker = if ex_ui.swap_buy_asset {
        asset.ticker.as_str()
    } else {
        "XCR"
    };
    let (_, flip) = kit::card_with_action(ui, &th, "Swap", "Flip direction", |ui| {
        kit::para(
            ui,
            &th,
            "Uses the pool or the order book, whichever pays you more. Settles in about 200 ms.",
        );
        ui.add_space(xcr_ui::space::SM);

        let have = if ex_ui.swap_buy_asset {
            format!(
                "Spendable: {}",
                snap.display_amount(snap.available_wallet_balance())
            )
        } else {
            format!(
                "You have {}",
                format_units(asset.owner_balance, &asset.ticker, snap.hide_figures)
            )
        };
        let label = format!("You pay ({pay_ticker})");
        xcr_ui::AmountInput::new(&label, &mut ex_ui.swap_input_str, pay_ticker)
            .available(&have)
            .show(ui, &th);
        let amount_in_raw: u64 = if ex_ui.swap_buy_asset {
            parse_decimal_xcr(&ex_ui.swap_input_str)
                .map(|a| a.bits())
                .unwrap_or(0)
        } else {
            ex_ui.swap_input_str.trim().parse::<u64>().unwrap_or(0)
        };

        ui.add_space(xcr_ui::space::SM);
        ui.horizontal(|ui| {
            ui.label(TextRole::Subhead.text("Price room").color(pal.text_muted))
                .on_hover_text("How far the price may move before the swap is cancelled");
            let choices = [50u64, 100, 250];
            let mut sel = choices
                .iter()
                .position(|b| *b == ex_ui.swap_slippage_bps)
                .unwrap_or(1);
            if kit::segments(ui, &th, &mut sel, &["0.5%", "1%", "2.5%"]).changed() {
                ex_ui.swap_slippage_bps = choices[sel];
            }
        });

        let quote = ex.quote_best_price_swap(
            &asset.asset_id,
            ex_ui.swap_buy_asset,
            amount_in_raw,
            ex_ui.swap_slippage_bps,
        );

        ui.add_space(xcr_ui::space::SM);
        pal.well().show(ui, |ui| {
            ui.set_width(ui.available_width());
            let out_display = if ex_ui.swap_buy_asset {
                format_units(quote.best_out, &asset.ticker, snap.hide_figures)
            } else {
                snap.display_amount(Amount::from_bits(quote.best_out))
            };
            ui.label(
                TextRole::Caption
                    .text("You get about")
                    .color(pal.text_muted),
            );
            ui.label(TextRole::Title2.text(out_display).color(pal.text));
            let (tone, icon, route) = match quote.venue {
                BestPriceVenue::LiquidityPool => (
                    xcr_ui::Tone::Info,
                    xcr_ui::Icon::Invest,
                    format!(
                        "Best price: the pool \u{00b7} moves the price {:.2}%",
                        quote.price_impact_bps as f64 / 100.0
                    ),
                ),
                BestPriceVenue::LimitOrderbook => (
                    xcr_ui::Tone::Info,
                    xcr_ui::Icon::Trade,
                    String::from("Best price: the order book \u{00b7} no price impact"),
                ),
                BestPriceVenue::NoLiquidity => (
                    xcr_ui::Tone::Warning,
                    xcr_ui::Icon::Warning,
                    String::from("Not enough on offer for this amount"),
                ),
            };
            if amount_in_raw > 0 {
                kit::status_line(ui, &th, tone, icon, &route);
            }
        });

        ui.add_space(xcr_ui::space::MD);
        // The button says what's missing instead of just greying out.
        let over = if ex_ui.swap_buy_asset {
            amount_in_raw.saturating_add(MIN_BASE_FEE_BITS) > snap.available_wallet_balance().bits()
        } else {
            amount_in_raw > asset.owner_balance
        };
        let (btn_lbl, can_exec) = if amount_in_raw == 0 {
            (String::from("Enter an amount"), false)
        } else if over {
            (format!("Not enough {pay_ticker}"), false)
        } else if quote.best_out == 0 {
            (String::from("Not enough on offer"), false)
        } else {
            (format!("Review swap: {pay_ticker} to {get_ticker}"), true)
        };
        if crate::theme_qr::primary_button(ui, pal, &btn_lbl, can_exec).clicked() {
            let buy = ex_ui.swap_buy_asset;
            let xcr = |b: u64| Amount::from_bits(b).format_display();
            let units = |u: u64| format!("{} {}", xcr_types::group_thousands(u), asset.ticker);
            let (pay, get, min) = if buy {
                (
                    xcr(amount_in_raw),
                    units(quote.best_out),
                    units(quote.min_out_after_slippage),
                )
            } else {
                (
                    units(amount_in_raw),
                    xcr(quote.best_out),
                    xcr(quote.min_out_after_slippage),
                )
            };
            let route = match quote.venue {
                BestPriceVenue::LiquidityPool => "Pool",
                BestPriceVenue::LimitOrderbook => "Order book",
                BestPriceVenue::NoLiquidity => "None",
            };
            let mut r = Review::new(
                "You're swapping",
                format!("Swap {pay}"),
                UserCommand::ExecuteBestPriceSwap {
                    asset_id: asset.asset_id,
                    ticker: asset.ticker.clone(),
                    is_buy_asset: buy,
                    amount_in_bits_or_units: amount_in_raw,
                    min_out_units_or_bits: quote.min_out_after_slippage,
                },
            )
            .summary(format!("You swap {pay} for about {get}."))
            .detail(format!("You get at least {min}, or the swap is cancelled."))
            .hero(format!("{pay} \u{2192} {get}"))
            .line("You pay", pay)
            .line("You receive about", get)
            .line("Guaranteed at least", min)
            .line("Route", route);
            if quote.price_impact_bps > 300 {
                r = r.warn(format!(
                    "This trade moves the price by {}.{:02}%. A smaller trade gets a better rate.",
                    quote.price_impact_bps / 100,
                    quote.price_impact_bps % 100
                ));
            }
            review::request(ui.ctx(), r);
        }
    });
    if flip {
        ex_ui.swap_buy_asset = !ex_ui.swap_buy_asset;
        ex_ui.swap_input_str = if ex_ui.swap_buy_asset {
            String::from("2.00")
        } else {
            String::from("5")
        };
    }
}

fn render_simple_swap_depth_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    asset: &MarketAssetInfo,
    ex_ui: &mut ExchangeUiState,
    pal: &ThemePalette,
) {
    let th = kit::theme(pal);
    kit::card(
        ui,
        &th,
        &format!("{} / XCR market depth", asset.ticker),
        |ui| {
            render_compact_depth_ladder(
                ui,
                &snap.exchange,
                &asset.asset_id,
                &asset.ticker,
                ex_ui,
                snap.hide_figures,
                pal,
            );
            kit::divider(ui, &th);
            kit::subheading(ui, &th, "Your money stays yours");
            for line in [
                "It stays in your wallet until the trade settles.",
                "Your Safety Vault can never be spent by a trade.",
                "You get at least the minimum you signed for, or the trade is cancelled.",
            ] {
                kit::status_line(ui, &th, xcr_ui::Tone::Neutral, xcr_ui::Icon::Check, line);
            }
        },
    );
}

/// The best five sell and buy orders around the middle price, each with a bar for its size.
/// Clicking a row puts its price into the order ticket.
fn render_compact_depth_ladder(
    ui: &mut egui::Ui,
    ex: &ExchangeSnapshot,
    asset_id: &Hash32,
    ticker: &str,
    ex_ui: &mut ExchangeUiState,
    hide: bool,
    pal: &ThemePalette,
) {
    let asks = ex.sorted_asks(asset_id);
    let bids = ex.sorted_bids(asset_id);
    let max_units = asks
        .iter()
        .chain(bids.iter())
        .map(|o| o.remaining_units)
        .max()
        .unwrap_or(1)
        .max(1);
    let w = ui.available_width();
    let header = |ui: &mut egui::Ui| {
        let (r, _) = ui.allocate_exact_size(egui::vec2(w, 24.0), egui::Sense::hover());
        let f = TextRole::Caption.font();
        let p = ui.painter();
        p.text(
            r.left_center() + egui::vec2(8.0, 0.0),
            egui::Align2::LEFT_CENTER,
            "Side",
            f.clone(),
            pal.text_muted,
        );
        p.text(
            egui::pos2(r.left() + w * 0.62, r.center().y),
            egui::Align2::RIGHT_CENTER,
            "Price (XCR)",
            f.clone(),
            pal.text_muted,
        );
        p.text(
            r.right_center() - egui::vec2(8.0, 0.0),
            egui::Align2::RIGHT_CENTER,
            format!("Amount ({ticker})"),
            f,
            pal.text_muted,
        );
    };
    let mut row = |ui: &mut egui::Ui, o: &OrderbookRow, sell: bool| {
        let (fg, soft) = if sell {
            (pal.danger, pal.danger_soft)
        } else {
            (pal.success, pal.success_soft)
        };
        let (r, resp) = ui.allocate_exact_size(egui::vec2(w, 30.0), egui::Sense::click());
        let p = ui.painter();
        let ratio = (o.remaining_units as f32 / max_units as f32).clamp(0.04, 1.0);
        let bar = egui::Rect::from_min_max(
            egui::pos2(r.right() - r.width() * ratio, r.top() + 2.0),
            egui::pos2(r.right(), r.bottom() - 2.0),
        );
        p.rect_filled(bar, egui::CornerRadius::same(4), soft);
        if resp.hovered() {
            p.rect_stroke(
                r.shrink(1.0),
                egui::CornerRadius::same(4),
                egui::Stroke::new(1.0_f32, pal.border_strong),
                egui::StrokeKind::Inside,
            );
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        let f = TextRole::Subhead.font_weighted(xcr_ui::Weight::Medium);
        p.text(
            r.left_center() + egui::vec2(8.0, 0.0),
            egui::Align2::LEFT_CENTER,
            if sell { "Sell" } else { "Buy" },
            f.clone(),
            fg,
        );
        p.text(
            egui::pos2(r.left() + w * 0.62, r.center().y),
            egui::Align2::RIGHT_CENTER,
            format_price_bits(o.price_bits_per_unit, hide),
            f.clone(),
            pal.text,
        );
        p.text(
            r.right_center() - egui::vec2(8.0, 0.0),
            egui::Align2::RIGHT_CENTER,
            if hide {
                String::from("•••")
            } else {
                xcr_types::group_thousands(o.remaining_units)
            },
            f,
            pal.text,
        );
        let label = format!(
            "{} {} at {} XCR",
            if sell { "Sell" } else { "Buy" },
            o.remaining_units,
            format_price_bits(o.price_bits_per_unit, hide)
        );
        resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, &label));
        if resp
            .on_hover_text("Use this price in a new order")
            .clicked()
        {
            let w = o.price_bits_per_unit / BITS_PER_CREDIT;
            let f = o.price_bits_per_unit % BITS_PER_CREDIT;
            ex_ui.order_price_xcr_str = format!("{w}.{f:06}");
        }
    };

    header(ui);
    if asks.is_empty() {
        kit::note(ui, &kit::theme(pal), "Nobody is selling right now.");
    }
    for ask in asks.iter().take(5).rev() {
        row(ui, ask, true);
    }
    if let Some(mid) = ex.mid_price_bits(asset_id) {
        let (r, _) = ui.allocate_exact_size(egui::vec2(w, 28.0), egui::Sense::hover());
        let p = ui.painter();
        p.line_segment(
            [r.left_center(), r.right_center()],
            egui::Stroke::new(1.0_f32, pal.border),
        );
        let text = format!("Middle price {} XCR", format_price_bits(mid, hide));
        let g = p.layout_no_wrap(
            text,
            TextRole::Caption.font_weighted(xcr_ui::Weight::Semibold),
            pal.primary,
        );
        let tr = egui::Rect::from_center_size(r.center(), g.size() + egui::vec2(16.0, 6.0));
        p.rect_filled(
            tr,
            egui::CornerRadius::same(xcr_ui::radius::CHIP),
            pal.primary_soft,
        );
        p.galley(tr.center() - g.size() / 2.0, g, pal.primary);
    }
    for bid in bids.iter().take(5) {
        row(ui, bid, false);
    }
    if bids.is_empty() {
        kit::note(ui, &kit::theme(pal), "Nobody is buying right now.");
    }
}

fn render_orderbook_book_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    asset: &MarketAssetInfo,
    ex_ui: &mut ExchangeUiState,
    cmd_tx: &std::sync::mpsc::Sender<UserCommand>,
    pal: &ThemePalette,
) {
    let ex = &snap.exchange;
    kit::card(
        ui,
        &kit::theme(pal),
        &format!("{} / XCR order book", asset.ticker),
        |ui| {
            render_compact_depth_ladder(
                ui,
                ex,
                &asset.asset_id,
                &asset.ticker,
                ex_ui,
                snap.hide_figures,
                pal,
            );

            ui.add_space(10.0);
            ui.separator();
            ui.label(RichText::new("My Open Limit Orders:").strong());
            let my_orders: Vec<&OrderbookRow> = ex
                .orders
                .iter()
                .filter(|o| o.maker == snap.pocket_address && o.remaining_units > 0)
                .collect();
            if my_orders.is_empty() {
                ui.label(
                    RichText::new("You have no active open limit orders.")
                        .small()
                        .color(pal.muted),
                );
            } else {
                for ord in my_orders {
                    let side_str = if ord.is_sell_asset { "SELL" } else { "BUY" };
                    let side_col = if ord.is_sell_asset {
                        pal.red
                    } else {
                        pal.green
                    };
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(side_str).small().strong().color(side_col));
                        ui.label(
                            RichText::new(format!(
                                "{} @ {} XCR",
                                format_units(ord.remaining_units, &asset.ticker, snap.hide_figures),
                                format_price_bits(ord.price_bits_per_unit, snap.hide_figures)
                            ))
                            .small()
                            .monospace(),
                        );
                        if ui.button("Cancel order").clicked() {
                            review::request(
                                ui.ctx(),
                                Review::new(
                                    "You're cancelling an order",
                                    "Cancel order",
                                    UserCommand::CancelLimitOrder {
                                        order_id: ord.order_id,
                                    },
                                )
                                .summary(format!(
                                    "You cancel your order for {} at {} XCR.",
                                    format_units(ord.remaining_units, &asset.ticker, false),
                                    format_price_bits(ord.price_bits_per_unit, false)
                                ))
                                .detail("Whatever it was holding comes back to you."),
                            );
                        }
                    });
                }
            }
        },
    );
}

fn render_orderbook_entry_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    asset: &MarketAssetInfo,
    ex_ui: &mut ExchangeUiState,
    pal: &ThemePalette,
) {
    kit::card(ui, &kit::theme(pal), "Place an order", |ui| {
        let buy_txt_col = if !ex_ui.order_is_sell {
            Color32::WHITE
        } else {
            pal.green
        };
        let sell_txt_col = if ex_ui.order_is_sell {
            Color32::WHITE
        } else {
            pal.red
        };
        ui.horizontal(|ui| {
            ui.selectable_value(
                &mut ex_ui.order_is_sell,
                false,
                RichText::new(format!("Buy {}", asset.ticker))
                    .strong()
                    .color(buy_txt_col),
            );
            ui.selectable_value(
                &mut ex_ui.order_is_sell,
                true,
                RichText::new(format!("Sell {}", asset.ticker))
                    .strong()
                    .color(sell_txt_col),
            );
        });

        ui.add_space(6.0);
        ui.label(format!("Quantity ({} whole units):", asset.ticker));
        ui.add(
            egui::TextEdit::singleline(&mut ex_ui.order_units_str)
                .margin(egui::Margin::symmetric(8, 7))
                .hint_text("10")
                .desired_width(ui.available_width() - 16.0),
        );

        ui.add_space(4.0);
        ui.label("Limit Price per Unit (XCR):");
        ui.add(
            egui::TextEdit::singleline(&mut ex_ui.order_price_xcr_str)
                .margin(egui::Margin::symmetric(8, 7))
                .hint_text("0.500000")
                .desired_width(ui.available_width() - 16.0),
        );

        ui.add_space(4.0);
        ui.checkbox(
            &mut ex_ui.order_ioc,
            "Immediate-Or-Cancel (IOC — fill now or cancel remainder)",
        );

        let units = ex_ui.order_units_str.trim().parse::<u64>().unwrap_or(0);
        let price_bits = parse_decimal_xcr(&ex_ui.order_price_xcr_str)
            .map(|a| a.bits())
            .unwrap_or(0);
        let total_quote_bits = units.saturating_mul(price_bits);

        ui.add_space(6.0);
        ui.label(
            RichText::new(format!(
                "Order Value: {}",
                snap.display_amount(Amount::from_bits(total_quote_bits))
            ))
            .strong()
            .color(pal.gold),
        );

        ui.add_space(8.0);
        let action_color = if ex_ui.order_is_sell {
            pal.btn_red
        } else {
            pal.btn_green
        };
        let btn_txt = if ex_ui.order_is_sell {
            format!("Place Limit SELL ({} {})", units, asset.ticker)
        } else {
            format!("Place Limit BUY ({} {})", units, asset.ticker)
        };
        if ui
            .add_sized(
                [ui.available_width(), 40.0],
                egui::Button::new(RichText::new(btn_txt).strong().color(Color32::WHITE))
                    .fill(action_color),
            )
            .clicked()
        {
            let sell = ex_ui.order_is_sell;
            let total = Amount::from_bits(units.saturating_mul(price_bits)).format_display();
            review::request(
                ui.ctx(),
                Review::new(
                    "You're placing an order",
                    "Place order",
                    UserCommand::PlaceLimitOrder {
                        asset_id: asset.asset_id,
                        ticker: asset.ticker.clone(),
                        is_sell_asset: sell,
                        units,
                        price_bits_per_unit: price_bits,
                        immediate_or_cancel: ex_ui.order_ioc,
                    },
                )
                .hero(format!(
                    "{} {} {}",
                    if sell { "Sell" } else { "Buy" },
                    xcr_types::group_thousands(units),
                    asset.ticker
                ))
                .line(
                    "Price",
                    format!("{} each", Amount::from_bits(price_bits).format_display()),
                )
                .line(if sell { "You receive" } else { "Total cost" }, total)
                .line(
                    "Order type",
                    if ex_ui.order_ioc {
                        "Fill now or cancel"
                    } else {
                        "Waits on the book until filled or cancelled"
                    },
                )
                .warn(if sell {
                    "These tokens are held until the order fills or you cancel it."
                } else {
                    "The XCR for this order is held until it fills or you cancel it."
                }),
            );
        }
    });
}

fn render_pool_add_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    asset: &MarketAssetInfo,
    ex_ui: &mut ExchangeUiState,
    pal: &ThemePalette,
) {
    let ex = &snap.exchange;
    kit::card(
        ui,
        &kit::theme(pal),
        &format!("Add to the {} pool", asset.ticker),
        |ui| {
            ui.label(
                RichText::new(
                    "Earn 0.30% LP fees, kept in the pool, on every swap (k_after >= k_before).",
                )
                .small()
                .color(pal.muted),
            );
            ui.add_space(8.0);
            if let Some(pool) = ex.pool_for(&asset.asset_id) {
                ui.label(
                    RichText::new(format!(
                        "Reserves: {} + {}  (LP Shares: {})",
                        snap.display_amount(pool.reserve_xcr),
                        format_units(pool.reserve_asset, &asset.ticker, snap.hide_figures),
                        pool.total_lp_shares
                    ))
                    .small(),
                );
            } else {
                ui.label(
                    RichText::new(
                        "No liquidity pool yet. Your first deposit sets the starting price.",
                    )
                    .small()
                    .color(pal.gold),
                );
            }
            ui.add_space(6.0);
            ui.columns(2, |cols| {
                cols[0].label("Deposit XCR:");
                cols[0].add(
                    egui::TextEdit::singleline(&mut ex_ui.amm_xcr_str)
                        .margin(egui::Margin::symmetric(8, 7))
                        .desired_width(f32::INFINITY),
                );
                cols[1].label(format!("Deposit {}:", asset.ticker));
                cols[1].add(
                    egui::TextEdit::singleline(&mut ex_ui.amm_units_str)
                        .margin(egui::Margin::symmetric(8, 7))
                        .desired_width(f32::INFINITY),
                );
            });
            ui.add_space(8.0);
            if ui
                .add_sized(
                    [ui.available_width(), 38.0],
                    egui::Button::new(
                        RichText::new("Add Liquidity")
                            .strong()
                            .color(Color32::WHITE),
                    )
                    .fill(pal.btn_green),
                )
                .clicked()
            {
                review::request(
                    ui.ctx(),
                    Review::new(
                        "You're adding liquidity",
                        "Add liquidity",
                        UserCommand::ModifyPoolLiquidity {
                            asset_id: asset.asset_id,
                            ticker: asset.ticker.clone(),
                            is_remove: false,
                            xcr_amount_str: ex_ui.amm_xcr_str.clone(),
                            units_or_lp_str: ex_ui.amm_units_str.clone(),
                        },
                    )
                    .hero(format!("XCR / {}", asset.ticker))
                    .line("XCR", format!("{} XCR", ex_ui.amm_xcr_str.trim()))
                    .line(asset.ticker.clone(), ex_ui.amm_units_str.trim().to_owned())
                    .warn("You can withdraw any time. You get back your share of the pool then, which can be less than you put in if the token's price moves."),
                );
            }
        },
    );
}

fn render_pool_withdraw_card(
    ui: &mut egui::Ui,
    asset: &MarketAssetInfo,
    ex_ui: &mut ExchangeUiState,
    pal: &ThemePalette,
) {
    kit::card(ui, &kit::theme(pal), "Take money out of the pool", |ui| {
        ui.label(
            RichText::new(
                "Redeem your LP shares at any time for your proportional share of XCR + Asset reserves.",
            )
            .small()
            .color(pal.muted),
        );
        ui.add_space(12.0);
        ui.label("LP Shares to Redeem:");
        ui.add(
            egui::TextEdit::singleline(&mut ex_ui.amm_burn_lp_str)
                .margin(egui::Margin::symmetric(8, 7))
                .desired_width(ui.available_width() - 16.0),
        );
        ui.add_space(10.0);
        if ui
            .add_sized(
                [ui.available_width(), 38.0],
                egui::Button::new(
                    RichText::new("Withdraw Liquidity")
                        .strong()
                        .color(Color32::WHITE),
                )
                .fill(pal.btn),
            )
            .clicked()
        {
            review::request(
                ui.ctx(),
                Review::new(
                    "You're withdrawing liquidity",
                    "Withdraw",
                    UserCommand::ModifyPoolLiquidity {
                        asset_id: asset.asset_id,
                        ticker: asset.ticker.clone(),
                        is_remove: true,
                        xcr_amount_str: String::from("0"),
                        units_or_lp_str: ex_ui.amm_burn_lp_str.clone(),
                    },
                )
                .hero(format!("{} pool shares", ex_ui.amm_burn_lp_str.trim()))
                .line("Pool", format!("XCR / {}", asset.ticker))
                .line("You get back", "Your share of both sides of the pool"),
            );
        }
    });
}

fn render_spread_bot(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    ex_ui: &mut ExchangeUiState,
    cmd_tx: &std::sync::mpsc::Sender<UserCommand>,
    pal: &ThemePalette,
) {
    let ex = &snap.exchange;
    let Some(asset) = ex.active_asset() else {
        render_empty_market_prompt(ui, pal);
        return;
    };

    pal.card_frame(18, 8).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("1-Click Automated Market-Maker (Zero-Withdrawal RestrictedKey)")
                    .size(17.0)
                    .strong(),
            );
            let badge = if ex.spread_bot.enabled {
                RichText::new("ACTIVE").strong().color(pal.green)
            } else {
                RichText::new("STOPPED").color(pal.muted)
            };
            ui.label(badge);
        });
        ui.label(
            RichText::new(
                "Two-sided spread quoting built into Credits Desktop. Binds an on-chain `TradeOnly` restricted key (`0` transfer/withdrawal power) and strictly excludes your 24-Hour Safety Vault.",
            )
            .small()
            .color(pal.muted),
        );
        ui.add_space(10.0);

        if ui.available_width() >= 640.0 {
            ui.columns(3, |cols| {
                cols[0].label("Half-Spread (bps):");
                cols[0].add(
                    egui::DragValue::new(&mut ex_ui.bot_half_spread_bps)
                        .range(10..=1_000)
                        .suffix(" bps"),
                );
                cols[0].label(
                    RichText::new(format!(
                        "Round-trip: {:.2}%",
                        (ex_ui.bot_half_spread_bps * 2) as f64 / 100.0
                    ))
                    .small()
                    .color(pal.gold),
                );

                cols[1].label(format!("Order Size ({} / side):", asset.ticker));
                cols[1].add(egui::DragValue::new(&mut ex_ui.bot_units_per_side).range(1..=10_000));

                cols[2].label("Max Pocket XCR Budget:");
                cols[2].add(
                    egui::TextEdit::singleline(&mut ex_ui.bot_max_xcr_str).margin(egui::Margin::symmetric(8, 7))
                        .desired_width(f32::INFINITY),
                );
            });
        } else {
            ui.horizontal(|ui| {
                ui.label("Half-Spread:");
                ui.add(
                    egui::DragValue::new(&mut ex_ui.bot_half_spread_bps)
                        .range(10..=1_000)
                        .suffix(" bps"),
                );
                ui.label(format!("Size ({}):", asset.ticker));
                ui.add(egui::DragValue::new(&mut ex_ui.bot_units_per_side).range(1..=10_000));
            });
            ui.label("Max Pocket XCR Budget:");
            ui.add(
                egui::TextEdit::singleline(&mut ex_ui.bot_max_xcr_str).margin(egui::Margin::symmetric(8, 7))
                    .desired_width(ui.available_width() - 16.0),
            );
        }

        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            let cta_w = 260.0_f32.min(ui.available_width());
            if !ex.spread_bot.enabled {
                if ui
                    .add_sized(
                        [cta_w, 38.0],
                        egui::Button::new(
                            RichText::new(format!(
                                "Bind Trade Key & Start Quoting {}",
                                asset.ticker
                            ))
                            .strong()
                            .color(Color32::WHITE),
                        )
                        .fill(pal.btn_green),
                    )
                    .clicked()
                {
                    review::request(
                            ui.ctx(),
                            Review::new(
                                "You're starting the spread bot",
                                "Start bot",
                                UserCommand::ConfigureSpreadBot {
                                    enable: true,
                                    asset_id: asset.asset_id,
                                    half_spread_bps: ex_ui.bot_half_spread_bps,
                                    units_per_side: ex_ui.bot_units_per_side,
                                    max_xcr_str: ex_ui.bot_max_xcr_str.clone(),
                                },
                            )
                            .hero(format!("XCR / {}", asset.ticker))
                            .line(
                                "Spread each side",
                                format!("{}.{:02}%", ex_ui.bot_half_spread_bps / 100, ex_ui.bot_half_spread_bps % 100),
                            )
                            .line("Order size", format!("{} {}", ex_ui.bot_units_per_side, asset.ticker))
                            .line("Most XCR it can use", format!("{} XCR", ex_ui.bot_max_xcr_str.trim()))
                            .warn("The bot trades on its own with a key that can trade but never withdraw. Stop it any time."),
                        );
                }
            } else if ui
                .add_sized(
                    [cta_w, 38.0],
                    egui::Button::new(
                        RichText::new("Stop Bot & Revoke Trade Key")
                            .strong()
                            .color(Color32::WHITE),
                    )
                    .fill(pal.btn_red),
                )
                .clicked()
            {
                review::request(
                    ui.ctx(),
                    Review::new(
                        "You're stopping the spread bot",
                        "Stop bot",
                        UserCommand::ConfigureSpreadBot {
                            enable: false,
                            asset_id: asset.asset_id,
                            half_spread_bps: ex_ui.bot_half_spread_bps,
                            units_per_side: ex_ui.bot_units_per_side,
                            max_xcr_str: ex_ui.bot_max_xcr_str.clone(),
                        },
                    )
                    .summary("You stop the bot and take away its trading key.")
                    .detail("Its open quotes are cancelled; anything they held comes back to you."),
                );
            }

            ui.label(
                RichText::new(format!(
                    "Quotes Placed: {}   Delegate: {}",
                    ex.spread_bot.quotes_placed,
                    if ex.spread_bot.proxy_address_short.is_empty() {
                        "Not bound"
                    } else {
                        &ex.spread_bot.proxy_address_short
                    }
                ))
                .small()
                .monospace()
                .color(pal.blue),
            );
        });

        ui.add_space(6.0);
        ui.label(
            RichText::new(&ex.spread_bot.last_status)
                .small()
                .color(pal.muted),
        );
    });
}

fn render_launch_asset(
    ui: &mut egui::Ui,
    _snap: &UiSnapshot,
    ex_ui: &mut ExchangeUiState,
    pal: &ThemePalette,
) {
    kit::card(ui, &kit::theme(pal), "List a new token", |ui| {
        ui.label(
            RichText::new(
                "Create a token with a fixed supply (no smart contract, no admin keys that could freeze it) and, if you like, open a pool so people can trade it straight away.",
            )
            .small()
            .color(pal.muted),
        );
        ui.add_space(10.0);

        if ui.available_width() >= 600.0 {
            ui.columns(2, |cols| {
                cols[0].label("Ticker Symbol (e.g. USDX, BTCX, GOLD):");
                cols[0].add(
                    egui::TextEdit::singleline(&mut ex_ui.launch_ticker)
                        .margin(egui::Margin::symmetric(8, 7))
                        .desired_width(f32::INFINITY),
                );
                cols[0].add_space(4.0);
                cols[0].label("Fixed Total Supply (whole units):");
                cols[0].add(
                    egui::TextEdit::singleline(&mut ex_ui.launch_supply_str)
                        .margin(egui::Margin::symmetric(8, 7))
                        .desired_width(f32::INFINITY),
                );

                cols[1].label("Optional starting pool XCR (0 to skip):");
                cols[1].add(
                    egui::TextEdit::singleline(&mut ex_ui.launch_pool_xcr_str)
                        .margin(egui::Margin::symmetric(8, 7))
                        .desired_width(f32::INFINITY),
                );
                cols[1].add_space(4.0);
                cols[1].label("Optional starting pool token units:");
                cols[1].add(
                    egui::TextEdit::singleline(&mut ex_ui.launch_pool_units_str)
                        .margin(egui::Margin::symmetric(8, 7))
                        .desired_width(f32::INFINITY),
                );
            });
        } else {
            ui.label("Ticker Symbol (e.g. USDX, BTCX, GOLD):");
            ui.add(
                egui::TextEdit::singleline(&mut ex_ui.launch_ticker)
                    .margin(egui::Margin::symmetric(8, 7))
                    .desired_width(ui.available_width() - 16.0),
            );
            ui.label("Fixed Total Supply (whole units):");
            ui.add(
                egui::TextEdit::singleline(&mut ex_ui.launch_supply_str)
                    .margin(egui::Margin::symmetric(8, 7))
                    .desired_width(ui.available_width() - 16.0),
            );
            ui.label("Optional starting pool XCR (0 to skip):");
            ui.add(
                egui::TextEdit::singleline(&mut ex_ui.launch_pool_xcr_str)
                    .margin(egui::Margin::symmetric(8, 7))
                    .desired_width(ui.available_width() - 16.0),
            );
            ui.label("Optional starting pool token units:");
            ui.add(
                egui::TextEdit::singleline(&mut ex_ui.launch_pool_units_str)
                    .margin(egui::Margin::symmetric(8, 7))
                    .desired_width(ui.available_width() - 16.0),
            );
        }

        ui.add_space(12.0);
        let cta_w = 280.0_f32.min(ui.available_width());
        if ui
            .add_sized(
                [cta_w, 40.0],
                egui::Button::new(
                    RichText::new("Mint Asset & Open Trading")
                        .strong()
                        .color(Color32::WHITE),
                )
                .fill(pal.btn),
            )
            .clicked()
        {
            let supply = ex_ui.launch_supply_str.trim().parse::<u64>().unwrap_or(0);
            let pool_units = ex_ui
                .launch_pool_units_str
                .trim()
                .parse::<u64>()
                .unwrap_or(0);
            review::request(
                ui.ctx(),
                launch_review(
                    ex_ui.launch_ticker.trim().to_ascii_uppercase(),
                    supply,
                    ex_ui.launch_pool_xcr_str.clone(),
                    pool_units,
                ),
            );
        }
    });
}

fn render_empty_market_prompt(ui: &mut egui::Ui, pal: &ThemePalette) {
    kit::card(ui, &kit::theme(pal), "No markets yet", |ui| {
        ui.label(
            RichText::new(
                "Nothing is listed on this network yet. Make a practice USDX token with a pool in one step, or list your own token below.",
            )
            .color(pal.muted),
        );
        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            if ui
                .add(
                    egui::Button::new(
                        RichText::new("Seed Demo Market (USDX / XCR)")
                            .strong()
                            .color(Color32::WHITE),
                    )
                    .fill(pal.btn_green),
                )
                .clicked()
            {
                review::request(
                    ui.ctx(),
                    launch_review(String::from("USDX"), 1_000_000, String::from("5.00"), 100),
                );
            }
        });
    });
}

/// The review for launching a token, with or without seeding a pool.
fn launch_review(
    ticker: String,
    total_supply: u64,
    pool_xcr_str: String,
    pool_units: u64,
) -> Review {
    let mut r = Review::new(
        "You're launching a token",
        format!("Launch {ticker}"),
        UserCommand::LaunchAssetAndOptionalPool {
            ticker: ticker.clone(),
            total_supply,
            pool_xcr_str: pool_xcr_str.clone(),
            pool_units,
        },
    )
    .hero(ticker.clone())
    .line(
        "Total supply",
        format!("{} {ticker}", xcr_types::group_thousands(total_supply)),
    );
    if pool_units > 0 {
        r = r
            .line("Pool: XCR", format!("{} XCR", pool_xcr_str.trim()))
            .line(
                format!("Pool: {ticker}"),
                format!("{} {ticker}", xcr_types::group_thousands(pool_units)),
            )
            .warn("The XCR you put in the pool is locked as liquidity until you withdraw it.");
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smart_router_preview_picks_best_venue_between_amm_and_orderbook() {
        let asset_id = Hash32([0x42; 32]);
        let mut snap = ExchangeSnapshot {
            assets: vec![MarketAssetInfo {
                asset_id,
                asset_id_hex: asset_id.to_hex(),
                ticker: String::from("USDX"),
                total_supply: 1_000_000,
                decimals: 0,
                owner_balance: 500,
            }],
            pools: vec![LiquidityPoolView {
                asset_id,
                ticker: String::from("USDX"),
                reserve_xcr: Amount::from_credits(100).unwrap(), // 100 XCR
                reserve_asset: 100,                              // 100 USDX -> ~1.00 XCR spot
                total_lp_shares: 100_000,
            }],
            orders: vec![OrderbookRow {
                order_id: Hash32([0x11; 32]),
                maker: Address([0x99; 32]),
                asset_id,
                is_sell_asset: true,
                remaining_units: 20,
                price_bits_per_unit: 800_000, // 0.80 XCR cheap Ask on book!
                escrowed_xcr: Amount::ZERO,
            }],
            price_feeds: Vec::new(),
            selected_asset: Some(asset_id),
            spread_bot: SpreadBotConfig::default(),
            ..ExchangeSnapshot::default()
        };
        snap.rebuild_derived_caches();

        // Buying with 8.00 XCR:
        // - Orderbook @ 0.80 XCR/unit gives 10 USDX!
        // - The pool (100 XCR / 100 USDX) gives (100 * 8_000_000 * 997) / (100_000_000*1000 + 8_000_000*997) = 7 USDX!
        let buy_q = snap.quote_best_price_swap(&asset_id, true, 8_000_000, 100);
        assert_eq!(buy_q.orderbook_out, 10);
        assert_eq!(buy_q.amm_out, 7);
        assert_eq!(buy_q.best_out, 10);
        assert_eq!(buy_q.venue, BestPriceVenue::LimitOrderbook);

        // Remove the cheap order book ask, and the pool wins.
        snap.orders.clear();
        snap.rebuild_derived_caches();
        let buy_amm = snap.quote_best_price_swap(&asset_id, true, 8_000_000, 100);
        assert_eq!(buy_amm.best_out, 7);
        assert_eq!(buy_amm.venue, BestPriceVenue::LiquidityPool);
    }
}
