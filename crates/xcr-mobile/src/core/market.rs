//! DEX market data: native assets, AMM pools, the limit orderbook, and the smart-swap quote.
//!
//! `quote_smart_swap` mirrors `ExchangeSnapshot::quote_smart_swap` in `xcr-desktop` (and the
//! on-chain `HybridSmartSwap` contract) so mobile shows the same numbers the desktop does.

use std::collections::HashMap;

use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::amm_constant_product_out;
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwapVenue {
    AmmPool,
    Orderbook,
    NoLiquidity,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwapQuote {
    pub best_out: u64,
    pub min_out: u64,
    pub venue: SwapVenue,
    pub price_impact_bps: u64,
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
            let mid = match (ask, bid) {
                (Some(a), Some(b)) => Some(((a as u128 + b as u128) / 2) as u64),
                _ => self
                    .pool(&id)
                    .filter(|p| p.reserve_asset > 0 && !p.reserve_xcr.is_zero())
                    .map(|p| (p.reserve_xcr.bits() / p.reserve_asset).max(1))
                    .or(ask)
                    .or(bid),
            };
            if let Some(m) = mid {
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

    /// Quotes a swap against both the AMM pool and the orderbook and picks the better venue.
    ///
    /// `amount_in` is bits of XCR when buying the asset, or whole asset units when selling it.
    /// `best_out` and `min_out` are in the other unit.
    pub fn quote_smart_swap(
        &self,
        id: &Hash32,
        buy_asset: bool,
        amount_in: u64,
        slippage_bps: u64,
    ) -> SwapQuote {
        let none = SwapQuote {
            best_out: 0,
            min_out: 0,
            venue: SwapVenue::NoLiquidity,
            price_impact_bps: 0,
        };
        if amount_in == 0 {
            return none;
        }
        let pool = self.pool(id);

        let (amm_out, book_out, impact_bps) = if buy_asset {
            let amm = pool
                .and_then(|p| {
                    amm_constant_product_out(p.reserve_xcr.bits(), p.reserve_asset, amount_in)
                })
                .unwrap_or(0);
            let mut left = amount_in;
            let mut units = 0u64;
            for ask in self.asks(id) {
                if ask.price_bits_per_unit == 0 || left < ask.price_bits_per_unit {
                    break;
                }
                let take = (left / ask.price_bits_per_unit).min(ask.remaining_units);
                units = units.saturating_add(take);
                left = left.saturating_sub(take.saturating_mul(ask.price_bits_per_unit));
            }
            let impact = pool.filter(|p| !p.reserve_xcr.is_zero()).map_or(0, |p| {
                ((amount_in as u128 * 10_000) / (p.reserve_xcr.bits() as u128 + amount_in as u128))
                    as u64
            });
            (amm, units, impact)
        } else {
            let amm = pool
                .and_then(|p| {
                    amm_constant_product_out(p.reserve_asset, p.reserve_xcr.bits(), amount_in)
                })
                .unwrap_or(0);
            let mut left = amount_in;
            let mut bits = 0u64;
            for bid in self.bids(id) {
                if left == 0 {
                    break;
                }
                let take = left.min(bid.remaining_units);
                let payout = take.saturating_mul(bid.price_bits_per_unit);
                if payout > bid.escrowed_xcr.bits() {
                    continue;
                }
                bits = bits.saturating_add(payout);
                left -= take;
            }
            // The contract only fills the book when the whole order fits.
            let book = if left == 0 { bits } else { 0 };
            let impact = pool.filter(|p| p.reserve_asset > 0).map_or(0, |p| {
                ((amount_in as u128 * 10_000) / (p.reserve_asset as u128 + amount_in as u128))
                    as u64
            });
            (amm, book, impact)
        };

        let (best_out, venue) = if amm_out >= book_out && amm_out > 0 {
            (amm_out, SwapVenue::AmmPool)
        } else if book_out > 0 {
            (book_out, SwapVenue::Orderbook)
        } else {
            return none;
        };
        let slip = slippage_bps.min(5_000);
        let min_out = ((best_out as u128 * (10_000 - slip) as u128) / 10_000) as u64;
        SwapQuote {
            best_out,
            min_out: min_out.max(1),
            venue,
            price_impact_bps: if venue == SwapVenue::AmmPool {
                impact_bps
            } else {
                0
            },
        }
    }

    /// Asset units that match `xcr_bits` at the pool's current ratio, for adding liquidity.
    pub fn pool_matching_units(&self, id: &Hash32, xcr_bits: u64) -> Option<u64> {
        let p = self.pool(id)?;
        if p.reserve_xcr.is_zero() || p.reserve_asset == 0 {
            return None;
        }
        Some(((xcr_bits as u128 * p.reserve_asset as u128) / p.reserve_xcr.bits() as u128) as u64)
    }
}

/// Fetches assets (with this wallet's balances), pools and the full orderbook.
pub fn fetch_market(pool: &mut RpcPool, owner: Address) -> Option<MarketSnapshot> {
    let NodeRpcResponse::AssetPortfolio { assets: raw } = pool
        .call(&NodeRpcRequest::GetAssetBalances { owner: Some(owner) })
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

    let pools = match pool.call(&NodeRpcRequest::GetAmmAndOracleSnapshot) {
        Ok(NodeRpcResponse::AmmAndOracleSnapshot { pools, .. }) => pools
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

    let orders = match pool.call(&NodeRpcRequest::GetDexOrderbook { asset_id: None }) {
        Ok(NodeRpcResponse::DexOrderbookSnapshot { orders }) => orders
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

    fn pool(asset: u8, xcr_bits: u64, units: u64) -> PoolView {
        PoolView {
            asset_id: id(asset),
            ticker: "TOK".into(),
            reserve_xcr: Amount::from_bits(xcr_bits),
            reserve_asset: units,
            total_lp_shares: 1_000,
        }
    }

    #[test]
    fn book_is_sorted_and_mid_uses_best_bid_and_ask() {
        let m = MarketSnapshot::new(
            vec![],
            vec![],
            vec![
                order(1, true, 5, 300),
                order(1, true, 5, 200),
                order(1, false, 5, 100),
                order(1, false, 5, 150),
            ],
        );
        assert_eq!(m.asks(&id(1))[0].price_bits_per_unit, 200);
        assert_eq!(m.bids(&id(1))[0].price_bits_per_unit, 150);
        assert_eq!(m.mid_price_bits(&id(1)), Some(175));
    }

    #[test]
    fn mid_falls_back_to_pool_ratio() {
        let m = MarketSnapshot::new(vec![], vec![pool(2, 10_000_000, 1_000)], vec![]);
        assert_eq!(m.mid_price_bits(&id(2)), Some(10_000));
        assert_eq!(m.pool_matching_units(&id(2), 5_000_000), Some(500));
    }

    #[test]
    fn quote_picks_the_venue_with_more_output() {
        // Deep pool: 1 XCR buys ~99 units. Thin book: 1 unit at 10_000 bits.
        let m = MarketSnapshot::new(
            vec![],
            vec![pool(3, 10_000_000, 1_000)],
            vec![order(3, true, 1, 10_000)],
        );
        let q = m.quote_smart_swap(&id(3), true, 1_000_000, 100);
        assert_eq!(q.venue, SwapVenue::AmmPool);
        assert!(q.best_out > 1);
        assert!(q.min_out < q.best_out);

        // No pool: the book is the only venue.
        let m = MarketSnapshot::new(vec![], vec![], vec![order(4, true, 10, 1_000)]);
        let q = m.quote_smart_swap(&id(4), true, 5_000, 0);
        assert_eq!(
            (q.venue, q.best_out, q.price_impact_bps),
            (SwapVenue::Orderbook, 5, 0)
        );
    }

    #[test]
    fn partial_book_fill_on_sell_is_not_quoted() {
        let m = MarketSnapshot::new(vec![], vec![], vec![order(5, false, 3, 1_000)]);
        assert_eq!(
            m.quote_smart_swap(&id(5), false, 5, 0).venue,
            SwapVenue::NoLiquidity
        );
        assert_eq!(m.quote_smart_swap(&id(5), false, 3, 0).best_out, 3_000);
    }

    #[test]
    fn zero_input_quotes_nothing() {
        let m = MarketSnapshot::new(vec![], vec![pool(6, 1_000, 1_000)], vec![]);
        assert_eq!(
            m.quote_smart_swap(&id(6), true, 0, 50).venue,
            SwapVenue::NoLiquidity
        );
    }
}
