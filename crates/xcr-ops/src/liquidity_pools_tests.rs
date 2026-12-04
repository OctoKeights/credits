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

//! The liquidity pool operation as a pure function: a first deposit mints the geometric mean
//! of what it adds in LP shares, burning every share takes the reserves back out, and each
//! side pays the network's fee split by the supply rule.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::keys::pocket_keypair;
use xcr_contracts::liquidity_pools::{isqrt_u128, sign_pool_liquidity};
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

fn liquidity(
    chain: &ChainDomain,
    is_remove: bool,
    asset_id: &Hash32,
    xcr_amount: Amount,
    units_or_shares: u64,
    fee: Amount,
) -> NodeRpcRequest {
    let salt = [u8::from(is_remove); 16];
    let (provider, provider_pubkey, tx_id, sig65) = sign_pool_liquidity(
        chain,
        &ISSUER,
        is_remove,
        asset_id,
        xcr_amount,
        units_or_shares,
        fee,
        salt,
    )
    .unwrap();
    NodeRpcRequest::PoolLiquidity {
        is_remove,
        tx_id,
        provider,
        provider_pubkey,
        asset_id: *asset_id,
        xcr_amount,
        asset_units_or_lp_shares: units_or_shares,
        fee,
        salt,
        sig65,
    }
}

#[test]
fn a_pool_mints_the_geometric_mean_and_gives_the_reserves_back() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let ctx = ctx(5_000);
    let fee = ctx.min_fee;
    let mut state = with_pockets(&[ISSUER], xcr(10));
    let m = TokenIssue::sign_new(&chain, &ISSUER, "TOK", 1_000, 0, fee, [3; 16]).unwrap();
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
    assert!(accepted(&run(&chain, &issue, &mut state, &ctx)));
    let provider = pocket_keypair(&ISSUER).address();
    let before = state.pockets[&provider].state.balance;

    let add = liquidity(&chain, false, &m.asset_id, xcr(2), 400, fee);
    let Outcome::Write(change) = run(&chain, &add, &mut state, &ctx) else {
        panic!("a deposit writes");
    };
    assert_eq!(change.fees, vec![charge_split(5_000, fee)]);
    let minted = isqrt_u128(u128::from(xcr(2).bits()) * 400);
    assert_eq!(state.amm_lp_shares[&(provider, m.asset_id)], minted);
    assert_eq!(state.asset_balances[&(provider, m.asset_id)], 600);

    let remove = liquidity(&chain, true, &m.asset_id, Amount::ZERO, minted, fee);
    assert!(accepted(&run(&chain, &remove, &mut state, &ctx)));
    assert_eq!(state.asset_balances[&(provider, m.asset_id)], 1_000);
    let two_fees = fee.checked_add(fee).unwrap();
    assert_eq!(
        state.pockets[&provider].state.balance,
        before.checked_sub(two_fees).unwrap()
    );
}
