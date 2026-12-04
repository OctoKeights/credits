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

//! Quoting a buy or a sell against the resting orders.

use super::*;

pub(super) type OrderbookBuyQuote = (u64, u64, Vec<StoredOrder>, Vec<(Address, u64)>);
pub(super) type OrderbookSellQuote = (u64, u64, Vec<StoredOrder>, Vec<(Address, u64)>);

pub(super) fn quote_orderbook_buy(
    ledger: &PersistentLedger,
    asset_id: &Hash32,
    mut rem_budget_bits: u64,
) -> OrderbookBuyQuote {
    let mut ask_keys: Vec<(u64, u64, Hash32)> = ledger
        .book_orders
        .values()
        .filter(|o| {
            !o.closed
                && o.is_sell_asset
                && o.asset_id == *asset_id
                && o.remaining_units > 0
                && o.price_bits_per_unit > 0
        })
        .map(|o| (o.price_bits_per_unit, o.seq_priority, o.order_id))
        .collect();
    ask_keys.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let mut bought = 0u64;
    let mut spent = 0u64;
    let mut touched = Vec::new();
    let mut maker_credits = Vec::new();
    for (price, _, oid) in ask_keys {
        let affordable = rem_budget_bits / price;
        if affordable == 0 {
            break;
        }
        let base_ask = &ledger.book_orders[&oid];
        let fill = base_ask.remaining_units.min(affordable);
        let Some(cost) = LimitOrder::checked_quote_bits(fill, price) else {
            break;
        };
        let mut ask = base_ask.clone();
        ask.remaining_units -= fill;
        if ask.remaining_units == 0 {
            ask.closed = true;
        }
        maker_credits.push((ask.maker, cost));
        touched.push(ask);
        bought += fill;
        spent += cost;
        rem_budget_bits -= cost;
    }
    (bought, spent, touched, maker_credits)
}

pub(super) fn quote_orderbook_sell(
    ledger: &PersistentLedger,
    asset_id: &Hash32,
    mut rem_units: u64,
) -> OrderbookSellQuote {
    let mut bid_keys: Vec<(u64, u64, Hash32)> = ledger
        .book_orders
        .values()
        .filter(|o| {
            !o.closed && !o.is_sell_asset && o.asset_id == *asset_id && o.remaining_units > 0
        })
        .map(|o| (o.price_bits_per_unit, o.seq_priority, o.order_id))
        .collect();
    bid_keys.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let mut sold = 0u64;
    let mut out_bits = 0u64;
    let mut touched = Vec::new();
    let mut maker_assets = Vec::new();
    for (price, _, oid) in bid_keys {
        if rem_units == 0 {
            break;
        }
        let base_bid = &ledger.book_orders[&oid];
        let fill = rem_units.min(base_bid.remaining_units);
        let Some(proceeds) = LimitOrder::checked_quote_bits(fill, price) else {
            break;
        };
        let Some(new_esc) = base_bid
            .escrowed_xcr
            .checked_sub(Amount::from_bits(proceeds))
        else {
            break;
        };
        let mut bid = base_bid.clone();
        bid.remaining_units -= fill;
        bid.escrowed_xcr = new_esc;
        if bid.remaining_units == 0 {
            bid.closed = true;
        }
        maker_assets.push((bid.maker, fill));
        touched.push(bid);
        rem_units -= fill;
        sold += fill;
        out_bits += proceeds;
    }
    (sold, out_bits, touched, maker_assets)
}
