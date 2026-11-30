//! Market data for the mobile UI: tokens, liquidity pools and the order book.
//!
//! This module only fetches and caches. The pricing maths (swap quote, mid price, pool
//! ratio) lives in `xcr_sdk::liquidity_pools`, shared with Credits Desktop.

use std::collections::HashMap;

use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::{BestPriceQuote, BookLevel, ConvertingQuote};
use xcr_types::{Address, Amount, Hash32};

use super::net::RpcPool;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MarketAsset {
    pub asset_id: Hash32,
    pub ticker: String,
    pub total_supply: u64,
    pub decimals: u8,
    pub owner_balance: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolView {
    pub asset_id: Hash32,
    pub ticker: String,
    pub reserve_xcr: Amount,
    pub reserve_asset: u64,
    pub total_lp_shares: u64,
}

impl PoolView {
    fn reserves(&self) -> (u64, u64) {
        (self.reserve_xcr.bits(), self.reserve_asset)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderRow {
    pub order_id: Hash32,
    pub maker: Address,
    pub asset_id: Hash32,
    pub is_sell_asset: bool,
    pub remaining_units: u64,
    pub price_bits_per_unit: u64,
    pub escrowed_xcr: Amount,
}

impl OrderRow {
    fn level(&self) -> BookLevel {
        BookLevel {
            price_bits_per_unit: self.price_bits_per_unit,
            remaining_units: self.remaining_units,
            escrowed_xcr_bits: self.escrowed_xcr.bits(),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct MarketSnapshot {
    pub assets: Vec<MarketAsset>,
    pub pools: Vec<PoolView>,
    pub orders: Vec<OrderRow>,
    asks: HashMap<Hash32, Vec<OrderRow>>,
    bids: HashMap<Hash32, Vec<OrderRow>>,
    mids: HashMap<Hash32, u64>,
}

impl MarketSnapshot {
    pub fn new(assets: Vec<MarketAsset>, pools: Vec<PoolView>, orders: Vec<OrderRow>) -> Self {
        let mut m = Self {
            assets,
            pools,
            orders,
            ..Self::default()
        };
        m.rebuild();
        m
    }

    /// Sorts the book and caches mid prices once per poll, so drawing a frame never sorts.
    fn rebuild(&mut self) {
        for o in self.orders.iter().filter(|o| o.remaining_units > 0) {
            let side = if o.is_sell_asset {
                &mut self.asks
            } else {
                &mut self.bids
            };
            side.entry(o.asset_id).or_default().push(o.clone());
        }
        for v in self.asks.values_mut() {
            v.sort_by_key(|o| o.price_bits_per_unit);
        }
        for v in self.bids.values_mut() {
            v.sort_by_key(|o| std::cmp::Reverse(o.price_bits_per_unit));
        }

        let mut ids: Vec<Hash32> = self.assets.iter().map(|a| a.asset_id).collect();
        ids.extend(self.pools.iter().map(|p| p.asset_id));
        ids.extend(self.asks.keys().copied());
        ids.extend(self.bids.keys().copied());
        ids.sort();
        ids.dedup();
        for id in ids {
            let ask = self.asks(&id).first().map(|o| o.price_bits_per_unit);
            let bid = self.bids(&id).first().map(|o| o.price_bits_per_unit);
            let pool = self.pool(&id).map(PoolView::reserves);
            if let Some(m) = xcr_sdk::reference_mid_price(ask, bid, pool) {
                self.mids.insert(id, m);
            }
        }
    }

    pub fn asset(&self, id: &Hash32) -> Option<&MarketAsset> {
        self.assets.iter().find(|a| &a.asset_id == id)
    }

    pub fn pool(&self, id: &Hash32) -> Option<&PoolView> {
        self.pools.iter().find(|p| &p.asset_id == id)
    }

    /// Open sell orders, cheapest first.
    pub fn asks(&self, id: &Hash32) -> &[OrderRow] {
        self.asks.get(id).map_or(&[], Vec::as_slice)
    }

    /// Open buy orders, highest first.
    pub fn bids(&self, id: &Hash32) -> &[OrderRow] {
        self.bids.get(id).map_or(&[], Vec::as_slice)
    }

    /// Reference price in bits per whole asset unit.
    pub fn mid_price_bits(&self, id: &Hash32) -> Option<u64> {
        self.mids.get(id).copied()
    }

    /// Quotes a best-price swap (see `xcr_sdk::quote_best_price_swap`).
    pub fn quote_best_price_swap(
        &self,
        id: &Hash32,
        buy_asset: bool,
        amount_in: u64,
        slippage_bps: u64,
    ) -> BestPriceQuote {
        xcr_sdk::quote_best_price_swap(
            self.pool(id).map(PoolView::reserves),
            self.asks(id).iter().map(OrderRow::level),
            self.bids(id).iter().map(OrderRow::level),
            buy_asset,
            amount_in,
            slippage_bps,
        )
    }

    /// Quotes paying with token `pay` so the recipient gets `out_amount`: XCR bits when `out`
    /// is `None`, otherwise units of token `out` (see `xcr_sdk::quote_converting_payment`).
    pub fn quote_converting_payment(
        &self,
        pay: &Hash32,
        out: Option<&Hash32>,
        out_amount: u64,
        slippage_bps: u64,
    ) -> Option<ConvertingQuote> {
        let bids: Vec<BookLevel> = self.bids(pay).iter().map(OrderRow::level).collect();
        let asks: Option<Vec<BookLevel>> =
            out.map(|b| self.asks(b).iter().map(OrderRow::level).collect());
        xcr_sdk::quote_converting_payment(&bids, asks.as_deref(), out_amount, slippage_bps)
    }

    /// Asset units that match `xcr_bits` at the pool's current ratio, for adding liquidity.
    pub fn pool_matching_units(&self, id: &Hash32, xcr_bits: u64) -> Option<u64> {
        xcr_sdk::pool_matching_units(self.pool(id)?.reserves(), xcr_bits)
    }
}

/// Fetches assets (with this wallet's balances), pools and the full orderbook.
pub fn fetch_market(pool: &mut RpcPool, owner: Address) -> Option<MarketSnapshot> {
    let NodeRpcResponse::AssetPortfolio { assets: raw } = pool
        .call(&NodeRpcRequest::GetTokenBalances { owner: Some(owner) })
        .ok()?
    else {
        return None;
    };
    let assets = raw
        .into_iter()
        .map(
            |(asset_id, ticker, total_supply, decimals, owner_balance)| MarketAsset {
                asset_id,
                ticker,
                total_supply,
                decimals,
                owner_balance,
            },
        )
        .collect();

    let pools = match pool.call(&NodeRpcRequest::GetPoolsAndPrices) {
        Ok(NodeRpcResponse::PoolsAndPricesSnapshot { pools, .. }) => pools
            .into_iter()
            .map(
                |(asset_id, ticker, reserve_xcr, reserve_asset, total_lp_shares)| PoolView {
                    asset_id,
                    ticker,
                    reserve_xcr,
                    reserve_asset,
                    total_lp_shares,
                },
            )
            .collect(),
        _ => Vec::new(),
    };

    let orders = match pool.call(&NodeRpcRequest::GetOrderBook { asset_id: None }) {
        Ok(NodeRpcResponse::OrderBookSnapshot { orders }) => orders
            .into_iter()
            .map(
                |(order_id, maker, asset_id, is_sell_asset, remaining_units, price, escrowed)| {
                    OrderRow {
                        order_id,
                        maker,
                        asset_id,
                        is_sell_asset,
                        remaining_units,
                        price_bits_per_unit: price,
                        escrowed_xcr: escrowed,
                    }
                },
            )
            .collect(),
        _ => Vec::new(),
    };

    Some(MarketSnapshot::new(assets, pools, orders))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(b: u8) -> Hash32 {
        Hash32([b; 32])
    }

    fn order(asset: u8, sell: bool, units: u64, price: u64) -> OrderRow {
        OrderRow {
            order_id: Hash32([units as u8 ^ price as u8; 32]),
            maker: Address::default(),
            asset_id: id(asset),
            is_sell_asset: sell,
            remaining_units: units,
            price_bits_per_unit: price,
            escrowed_xcr: Amount::from_bits(units * price),
        }
    }

    #[test]
    fn caches_a_sorted_book_and_mid_price() {
        let m = MarketSnapshot::new(
            vec![],
            vec![],
            vec![
                order(1, true, 5, 300),
                order(1, true, 5, 200),
                order(1, false, 5, 100),
                order(1, false, 5, 150),
                order(1, true, 0, 1),
            ],
        );
        assert_eq!(m.asks(&id(1)).len(), 2, "empty orders are dropped");
        assert_eq!(m.asks(&id(1))[0].price_bits_per_unit, 200);
        assert_eq!(m.bids(&id(1))[0].price_bits_per_unit, 150);
        assert_eq!(m.mid_price_bits(&id(1)), Some(175));
    }

    #[test]
    fn quotes_converting_payments_from_the_cached_book() {
        let m = MarketSnapshot::new(
            vec![],
            vec![],
            vec![order(1, false, 50, 500_000), order(2, true, 50, 250_000)],
        );
        // They get exactly 5.00 XCR: 10 token-1 at 0.50, no room.
        let q = m
            .quote_converting_payment(&id(1), None, 5_000_000, 0)
            .unwrap();
        assert_eq!(q.max_in_units, 10);
        // They get at least 8 of token 2 (2.00 XCR): 4 of token 1.
        let q = m
            .quote_converting_payment(&id(1), Some(&id(2)), 8, 0)
            .unwrap();
        assert_eq!((q.max_in_units, q.min_out), (4, 8));
        assert!(
            m.quote_converting_payment(&id(2), None, 1, 0).is_none(),
            "no bids for token 2"
        );
    }
}
