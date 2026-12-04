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

//! Native bearer tokens: issue a fixed supply, send units, and list balances.

use xcr_contracts::key_rotation::may_act;
use xcr_contracts::tokens::{TokenIssue, token_send_digest};
use xcr_crypto::Signature;
use xcr_state::{LedgerState, StoredToken, WalRecord};
use xcr_types::{Amount, ChainDomain};
use xcr_wire::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::{Change, Ctx, Outcome, charge_split, reject, unchanged};

/// `IssueToken`: mints a fixed supply of a new token to its issuer, who pays the fee.
pub fn issue(chain: &ChainDomain, req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let NodeRpcRequest::IssueToken {
        asset_id,
        issuer,
        issuer_pubkey,
        ticker,
        total_supply,
        decimals,
        fee,
        salt,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    if state.tokens.contains_key(asset_id) {
        return unchanged(state, *asset_id, Amount::ZERO, "token already issued");
    }
    let mint = TokenIssue {
        asset_id: *asset_id,
        issuer: *issuer,
        issuer_pubkey: *issuer_pubkey,
        ticker: ticker.clone(),
        total_supply: *total_supply,
        decimals: *decimals,
        fee: *fee,
        salt: *salt,
        sig65: sig65.clone(),
    };
    if !mint.verify_in(state, chain) || *fee < ctx.min_fee {
        return reject(state, *asset_id, "invalid TokenIssue signature or params");
    }
    let Some(iss_bal) = state.pockets.get(issuer).map(|p| p.state.balance) else {
        return reject(state, *asset_id, "issuer Pocket not found");
    };
    let Some(new_iss_bal) = iss_bal.checked_sub(*fee) else {
        return reject(state, *asset_id, "insufficient fee balance");
    };
    let fs = charge_split(ctx.supply_floor_bps, *fee);
    Change::receipt(
        vec![WalRecord::UpsertToken {
            tx_id: *asset_id,
            asset: Some(StoredToken {
                asset_id: *asset_id,
                issuer: *issuer,
                ticker: ticker.clone(),
                total_supply: *total_supply,
                decimals: *decimals,
            }),
            balance_updates: vec![(*issuer, *asset_id, *total_supply)],
            pocket_updates: vec![(*issuer, new_iss_bal)],
            fee_burned: fs.burned,
        }],
        Some(fs),
        *asset_id,
        Amount::ZERO,
        format!("minted fixed-supply native bearer asset `{ticker}` (supply={total_supply})"),
    )
}

/// `SendToken`: moves token units from the sender to a registered recipient; the sender pays
/// the fee in XCR.
pub fn send(chain: &ChainDomain, req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let NodeRpcRequest::SendToken {
        xfer_id,
        asset_id,
        sender,
        sender_pubkey,
        recipient,
        units,
        fee,
        salt,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    if state.spent_nullifiers.contains(xfer_id) {
        // Not accepted, and not prefixed "rejected:" either.
        return Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            contract_id: *xfer_id,
            amount: Amount::ZERO,
            new_state_root: state.state_merkle_root(),
            message: "asset transfer already finalized".to_owned(),
        });
    }
    let expected = token_send_digest(chain, asset_id, sender, recipient, *units, *fee, salt);
    let sig_ok =
        Signature::from_bytes(sig65).is_some_and(|s| sender_pubkey.verify(expected.as_bytes(), &s));
    if !may_act(state, sender, sender_pubkey)
        || expected != *xfer_id
        || !sig_ok
        || *units == 0
        || *fee < ctx.min_fee
        || !state.tokens.contains_key(asset_id)
        || !state.pockets.contains_key(recipient)
    {
        return reject(state, *xfer_id, "invalid token transfer");
    }
    let cur_units = state
        .asset_balances
        .get(&(*sender, *asset_id))
        .copied()
        .unwrap_or(0);
    if cur_units < *units {
        return reject(state, *xfer_id, "insufficient token units");
    }
    let Some(snd_bal) = state.pockets.get(sender).map(|p| p.state.balance) else {
        return reject(state, *xfer_id, "sender Pocket not found");
    };
    let Some(new_snd_bal) = snd_bal.checked_sub(*fee) else {
        return reject(state, *xfer_id, "insufficient fee balance");
    };
    let bal_updates = if sender == recipient {
        vec![(*sender, *asset_id, cur_units)]
    } else {
        let rcv_units = state
            .asset_balances
            .get(&(*recipient, *asset_id))
            .copied()
            .unwrap_or(0);
        vec![
            (*sender, *asset_id, cur_units - *units),
            (*recipient, *asset_id, rcv_units.saturating_add(*units)),
        ]
    };
    let ticker = &state.tokens[asset_id].ticker;
    let fs = charge_split(ctx.supply_floor_bps, *fee);
    Change::receipt(
        vec![WalRecord::UpsertToken {
            tx_id: *xfer_id,
            asset: None,
            balance_updates: bal_updates,
            pocket_updates: vec![(*sender, new_snd_bal)],
            fee_burned: fs.burned,
        }],
        Some(fs),
        *xfer_id,
        Amount::ZERO,
        format!("transferred {units} `{ticker}` bearer units"),
    )
}

/// `GetTokenBalances`: the first 32 tokens by id, each with `owner`'s balance, or its total
/// supply when no owner is given (or the owner holds none of it).
pub fn balances(req: &NodeRpcRequest, state: &LedgerState) -> Outcome {
    let NodeRpcRequest::GetTokenBalances { owner } = req else {
        unreachable!("dispatched by request type")
    };
    let assets = state
        .tokens
        .values()
        .take(32)
        .map(|a| {
            let bal = owner
                .and_then(|o| state.asset_balances.get(&(o, a.asset_id)).copied())
                .unwrap_or(a.total_supply);
            (
                a.asset_id,
                a.ticker.clone(),
                a.total_supply,
                a.decimals,
                bal,
            )
        })
        .collect();
    Outcome::Answer(NodeRpcResponse::AssetPortfolio { assets })
}
