// ============================================================================================== //
//                          ..::-----::..                                                         //
//                    ..::--=============--::..                     CREDITS (XCR)                 //
//              ..::--=========================--::..               ----------------------------- //
//        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  //
//  ..::--==================-------------==================--::..                                 //
// :==================-------------------------==================:  INTEGRITY                     //
// :==============---------------------------------==============:  INNOVATION                    //
// :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           //
// :=========--------###---------------------###--------=========:                                //
// :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      //
// :=========--------#####-----------------#####--------=========:  Apache-2.0                    //
// :=================#####=================#####=================:  Copyright (c) 2026 Credits    //
// :---------======###############################======---------:                                //
// :---------======###############################======---------:  ----------------------------- //
// :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci //
// :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy //
//  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe //
//  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs //
//  :----------=============######+######=============----------:   xgdo xgfu                     //
//   :----------=============###########=============----------:    ----------------------------- //
//    :----------=============#########=============----------:                                   //
//     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  //
//      :-----------============#####============-----------:                                     //
//        :-----------===========###===========-----------:                                       //
//         :------------==========#==========------------:                                        //
//           :-------------===============-------------:                                          //
//             ::---------------=====---------------::                                            //
//                ::-------------------------------::                                             //
//                   ::-------------------------::                                                //
//                       :::---------------:::                                                    //
//                            :::::::::::                                                         //
// ============================================================================================== //

//! A scratch view of the ledger that collects an operation's changes before any of them is
//! written: the order book, converting payments, fees paid in tokens, lane payments and bundles
//! compute their whole effect here and then write it as one record, or refuse with nothing
//! written.

use std::collections::BTreeMap;

use xcr_contracts::order_book::LimitOrder;
use xcr_state::{LedgerState, StoredOrder};
use xcr_types::{Address, Amount, Hash32};

/// Transactional staging buffer ensuring bundle, order-book and fee-in-token operations
/// either succeed 100% with exact delta conservation or revert with zero partial state.
pub(crate) struct StagedLedger<'a> {
    pub(crate) base: &'a LedgerState,
    pub(crate) pockets: BTreeMap<Address, Amount>,
    pub(crate) assets: BTreeMap<(Address, Hash32), u64>,
    pub(crate) orders: BTreeMap<Hash32, StoredOrder>,
    pub(crate) next_seq: u64,
}

/// The order, token-balance and Pocket updates a staged operation writes.
pub(crate) type StagedDeltas = (
    Vec<StoredOrder>,
    Vec<(Address, Hash32, u64)>,
    Vec<(Address, Amount)>,
);

impl<'a> StagedLedger<'a> {
    pub(crate) fn new(base: &'a LedgerState) -> Self {
        Self {
            base,
            pockets: BTreeMap::new(),
            assets: BTreeMap::new(),
            orders: BTreeMap::new(),
            next_seq: base.max_order_seq + 1,
        }
    }

    pub(crate) fn get_order(&self, oid: &Hash32) -> Option<&StoredOrder> {
        self.orders
            .get(oid)
            .or_else(|| self.base.book_orders.get(oid))
    }

    pub(crate) fn get_order_mut(&mut self, oid: &Hash32) -> Option<&mut StoredOrder> {
        if !self.orders.contains_key(oid) {
            let cloned = self.base.book_orders.get(oid)?.clone();
            self.orders.insert(*oid, cloned);
        }
        self.orders.get_mut(oid)
    }

    pub(crate) fn pocket_exists(&self, addr: &Address) -> bool {
        self.base.pockets.contains_key(addr)
    }

    pub(crate) fn pocket_bal(&self, addr: &Address) -> Option<Amount> {
        if let Some(&b) = self.pockets.get(addr) {
            Some(b)
        } else {
            self.base.pockets.get(addr).map(|p| p.state.balance)
        }
    }

    pub(crate) fn debit_xcr(&mut self, addr: &Address, amt: Amount) -> Result<(), &'static str> {
        let cur = self.pocket_bal(addr).ok_or("Pocket not found")?;
        let new_bal = cur.checked_sub(amt).ok_or("insufficient XCR balance")?;
        self.pockets.insert(*addr, new_bal);
        Ok(())
    }

    pub(crate) fn credit_xcr(&mut self, addr: &Address, amt: Amount) -> Result<(), &'static str> {
        if amt.is_zero() {
            return Ok(());
        }
        let cur = self.pocket_bal(addr).ok_or("recipient Pocket not found")?;
        let new_bal = cur.checked_add(amt).ok_or("XCR balance overflow")?;
        self.pockets.insert(*addr, new_bal);
        Ok(())
    }

    pub(crate) fn asset_bal(&self, owner: &Address, aid: &Hash32) -> u64 {
        if let Some(&u) = self.assets.get(&(*owner, *aid)) {
            u
        } else {
            self.base
                .asset_balances
                .get(&(*owner, *aid))
                .copied()
                .unwrap_or(0)
        }
    }

    pub(crate) fn debit_asset(
        &mut self,
        owner: &Address,
        aid: &Hash32,
        units: u64,
    ) -> Result<(), &'static str> {
        let cur = self.asset_bal(owner, aid);
        if cur < units {
            return Err("insufficient token units");
        }
        self.assets.insert((*owner, *aid), cur - units);
        Ok(())
    }

    pub(crate) fn credit_asset(&mut self, owner: &Address, aid: &Hash32, units: u64) {
        if units == 0 {
            return;
        }
        let cur = self.asset_bal(owner, aid);
        self.assets
            .insert((*owner, *aid), cur.saturating_add(units));
    }

    /// Sells up to `units_to_sell` of `asset_id` into resting `Bid`s (`price >= min_price_bits`).
    /// Returns `(units_sold, xcr_proceeds_bits)`.
    pub(crate) fn sell_into_bids(
        &mut self,
        asset_id: &Hash32,
        mut rem_units: u64,
        min_price_bits: u64,
    ) -> Result<(u64, u64), &'static str> {
        let mut candidate_ids: Vec<(u64, u64, Hash32)> = self
            .base
            .book_orders
            .iter()
            .map(|(oid, base_ord)| self.orders.get(oid).unwrap_or(base_ord))
            .chain(
                self.orders
                    .iter()
                    .filter(|(oid, _)| !self.base.book_orders.contains_key(oid))
                    .map(|(_, ord)| ord),
            )
            .filter(|o| {
                !o.closed
                    && !o.is_sell_asset
                    && o.asset_id == *asset_id
                    && o.remaining_units > 0
                    && o.price_bits_per_unit >= min_price_bits
            })
            .map(|o| (o.price_bits_per_unit, o.seq_priority, o.order_id))
            .collect();
        // Highest bid price first, then earliest seq_priority:
        candidate_ids.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

        let mut total_sold = 0u64;
        let mut total_xcr_bits = 0u64;
        for (_, _, oid) in candidate_ids {
            if rem_units == 0 {
                break;
            }
            let ord = self.get_order_mut(&oid).unwrap();
            let fill = rem_units.min(ord.remaining_units);
            let trade_bits = LimitOrder::checked_quote_bits(fill, ord.price_bits_per_unit)
                .ok_or("order quote overflow")?;
            let new_esc = ord
                .escrowed_xcr
                .checked_sub(Amount::from_bits(trade_bits))
                .ok_or("corrupt bid escrow")?;
            let bid_maker = ord.maker;
            ord.remaining_units -= fill;
            ord.escrowed_xcr = new_esc;
            if ord.remaining_units == 0 {
                ord.closed = true;
            }
            self.credit_asset(&bid_maker, asset_id, fill);
            rem_units -= fill;
            total_sold += fill;
            total_xcr_bits = total_xcr_bits
                .checked_add(trade_bits)
                .ok_or("XCR proceeds overflow")?;
        }
        Ok((total_sold, total_xcr_bits))
    }

    /// Buys up to `units_to_buy` of `asset_id` from resting `Ask`s (`price <= max_price_bits`),
    /// spending at most `budget_xcr_bits`. Returns `(units_bought, xcr_spent_bits)`.
    pub(crate) fn buy_from_asks(
        &mut self,
        asset_id: &Hash32,
        mut rem_units: u64,
        max_price_bits: u64,
        mut rem_budget_bits: u64,
    ) -> Result<(u64, u64), &'static str> {
        let mut candidate_ids: Vec<(u64, u64, Hash32)> = self
            .base
            .book_orders
            .iter()
            .map(|(oid, base_ord)| self.orders.get(oid).unwrap_or(base_ord))
            .chain(
                self.orders
                    .iter()
                    .filter(|(oid, _)| !self.base.book_orders.contains_key(oid))
                    .map(|(_, ord)| ord),
            )
            .filter(|o| {
                !o.closed
                    && o.is_sell_asset
                    && o.asset_id == *asset_id
                    && o.remaining_units > 0
                    && o.price_bits_per_unit <= max_price_bits
            })
            .map(|o| (o.price_bits_per_unit, o.seq_priority, o.order_id))
            .collect();
        // Lowest ask price first, then earliest seq_priority:
        candidate_ids.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        let mut total_bought = 0u64;
        let mut total_spent_bits = 0u64;
        for (_, _, oid) in candidate_ids {
            if rem_units == 0 {
                break;
            }
            let price = self.get_order(&oid).unwrap().price_bits_per_unit;
            let Some(affordable) = rem_budget_bits.checked_div(price) else {
                continue;
            };
            if affordable == 0 {
                break;
            }
            let ord = self.get_order_mut(&oid).unwrap();
            let fill = rem_units.min(ord.remaining_units).min(affordable);
            let cost_bits =
                LimitOrder::checked_quote_bits(fill, price).ok_or("order quote overflow")?;
            let ask_maker = ord.maker;
            ord.remaining_units -= fill;
            if ord.remaining_units == 0 {
                ord.closed = true;
            }
            self.credit_xcr(&ask_maker, Amount::from_bits(cost_bits))?;
            rem_units -= fill;
            rem_budget_bits -= cost_bits;
            total_bought += fill;
            total_spent_bits += cost_bits;
        }
        Ok((total_bought, total_spent_bits))
    }

    pub(crate) fn into_deltas(self) -> StagedDeltas {
        let order_updates = self.orders.into_values().collect();
        let asset_updates = self
            .assets
            .into_iter()
            .map(|((o, a), u)| (o, a, u))
            .collect();
        let pocket_updates = self.pockets.into_iter().collect();
        (order_updates, asset_updates, pocket_updates)
    }
}
