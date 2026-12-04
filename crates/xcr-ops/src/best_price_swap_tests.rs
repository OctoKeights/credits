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

//! The best-price swap as a pure function: with no resting orders, a buy and a sell go to the
//! pool at its `x * y = k` price, and a minimum above what either offers is refused.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::keys::pocket_keypair;
use xcr_contracts::liquidity_pools::{pool_swap_out, sign_best_price_swap, sign_pool_liquidity};
use xcr_contracts::tokens::TokenIssue;
use xcr_state::{LedgerState, WalRecord};
use xcr_types::{Amount, ChainDomain, EpochId, Hash32, PocketState};
use xcr_wire::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::{Ctx, Outcome, charge_split};

const NOW: u64 = 1_900_000_000;
const ISSUER: [u8; 32] = [0x01; 32];

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn with_pockets(seeds: &[[u8; 32]], balance: Amount) -> LedgerState {
    let mut state = LedgerState::new();
    for seed in seeds {
        let kp = pocket_keypair(seed);
        state.apply_in_memory(
            WalRecord::UpsertPocket {
                address: kp.address(),
                public_key: kp.public_key(),
                state: PocketState::new(balance, balance),
            },
            true,
        );
    }
    state
}

fn ctx(supply_floor_bps: u16) -> Ctx {
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    Ctx {
        supply_floor_bps,
        ..Ctx::new(schedule.rules_at(EpochId(0)), NOW)
    }
}

fn run(chain: &ChainDomain, req: &NodeRpcRequest, state: &mut LedgerState, ctx: &Ctx) -> Outcome {
    let outcome = crate::execute(chain, req, state, ctx).expect("an operation");
    if let Outcome::Write(change) = &outcome {
        for record in change.records.clone() {
            state.apply_in_memory(record, true);
        }
    }
    outcome
}

fn accepted(outcome: &Outcome) -> bool {
    match outcome {
        Outcome::Write(_) => true,
        Outcome::Answer(NodeRpcResponse::ContractReceipt { accepted, .. }) => *accepted,
        Outcome::Answer(_) => false,
    }
}

/// A token of `ISSUER`'s with a pool of 4 XCR and 400 units.
fn pooled(chain: &ChainDomain, ctx: &Ctx) -> (LedgerState, Hash32) {
    let mut state = with_pockets(&[ISSUER], xcr(10));
    let fee = ctx.min_fee;
    let m = TokenIssue::sign_new(chain, &ISSUER, "TOK", 1_000, 0, fee, [3; 16]).unwrap();
    let issue = NodeRpcRequest::IssueToken {
        asset_id: m.asset_id,
        issuer: m.issuer,
        issuer_pubkey: m.issuer_pubkey,
        ticker: m.ticker,
        total_supply: m.total_supply,
        decimals: m.decimals,
        fee: m.fee,
        salt: m.salt,
        sig65: m.sig65,
    };
    assert!(accepted(&run(chain, &issue, &mut state, ctx)));
    let (provider, provider_pubkey, tx_id, sig65) = sign_pool_liquidity(
        chain,
        &ISSUER,
        false,
        &m.asset_id,
        xcr(4),
        400,
        fee,
        [4; 16],
    )
    .unwrap();
    let add = NodeRpcRequest::PoolLiquidity {
        is_remove: false,
        tx_id,
        provider,
        provider_pubkey,
        asset_id: m.asset_id,
        xcr_amount: xcr(4),
        asset_units_or_lp_shares: 400,
        fee,
        salt: [4; 16],
        sig65,
    };
    assert!(accepted(&run(chain, &add, &mut state, ctx)));
    (state, m.asset_id)
}

fn swap(
    chain: &ChainDomain,
    asset_id: &Hash32,
    buy: bool,
    amount_in: u64,
    min_out: u64,
    fee: Amount,
    salt: u8,
) -> NodeRpcRequest {
    let (trader, trader_pubkey, tx_id, sig65) = sign_best_price_swap(
        chain, &ISSUER, asset_id, buy, amount_in, min_out, fee, [salt; 16],
    )
    .unwrap();
    NodeRpcRequest::BestPriceSwap {
        tx_id,
        trader,
        trader_pubkey,
        asset_id: *asset_id,
        is_buy_asset: buy,
        amount_in_bits_or_units: amount_in,
        min_out_units_or_bits: min_out,
        fee,
        salt: [salt; 16],
        sig65,
    }
}

#[test]
fn with_no_orders_a_swap_goes_to_the_pool_at_its_price() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let ctx = ctx(5_000);
    let fee = ctx.min_fee;
    let (mut state, asset_id) = pooled(&chain, &ctx);
    let trader = pocket_keypair(&ISSUER).address();
    let dx = xcr(1).bits();
    let out = pool_swap_out(xcr(4).bits(), 400, dx).unwrap();

    assert!(!accepted(&run(
        &chain,
        &swap(&chain, &asset_id, true, dx, out + 1, fee, 1),
        &mut state,
        &ctx
    )));
    let units_before = state.asset_balances[&(trader, asset_id)];
    let Outcome::Write(change) = run(
        &chain,
        &swap(&chain, &asset_id, true, dx, out, fee, 2),
        &mut state,
        &ctx,
    ) else {
        panic!("a buy at the pool's price writes");
    };
    assert_eq!(change.fees, vec![charge_split(5_000, fee)]);
    assert_eq!(
        state.asset_balances[&(trader, asset_id)],
        units_before + out
    );
    assert_eq!(state.liquidity_pools[&asset_id].reserve_xcr, xcr(5));

    let pool = state.liquidity_pools[&asset_id].clone();
    let back = pool_swap_out(pool.reserve_asset, pool.reserve_xcr.bits(), out).unwrap();
    let coins_before = state.pockets[&trader].state.balance;
    assert!(accepted(&run(
        &chain,
        &swap(&chain, &asset_id, false, out, back, fee, 3),
        &mut state,
        &ctx
    )));
    assert_eq!(
        state.pockets[&trader].state.balance,
        coins_before
            .checked_add(Amount::from_bits(back))
            .unwrap()
            .checked_sub(fee)
            .unwrap()
    );
}
