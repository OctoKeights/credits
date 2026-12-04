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

//! Tokens: issue and send.

use super::*;
use xcr_types::ChainDomain;

pub(super) fn handle_issue_token(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { min_fee, .. } = *ctx;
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
    {
        if ledger.tokens.contains_key(asset_id) {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: *asset_id,
                    amount: Amount::ZERO,
                    new_state_root: ledger.state_merkle_root(),
                    message: "token already issued".to_owned(),
                },
                false,
            ));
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
        if !mint.verify(chain) || *fee < min_fee {
            return Ok((
                reject(ledger, *asset_id, "invalid TokenIssue signature or params"),
                false,
            ));
        }
        let Some(iss_bal) = ledger.pockets.get(issuer).map(|p| p.state.balance) else {
            return Ok((reject(ledger, *asset_id, "issuer Pocket not found"), false));
        };
        let Some(new_iss_bal) = iss_bal.checked_sub(*fee) else {
            return Ok((reject(ledger, *asset_id, "insufficient fee balance"), false));
        };
        let fs = crate::charge_split(ctx.supply_floor_bps, *fee);
        crate::add_unsettled_fee(unsettled_fee_bits, &fs);
        ledger.append_nosync(WalRecord::UpsertToken {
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
        })?;
        ledger.flush_wal()?;
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *asset_id,
                amount: Amount::ZERO,
                new_state_root: ledger.state_merkle_root(),
                message: format!(
                    "minted fixed-supply native bearer asset `{ticker}` (supply={total_supply})"
                ),
            },
            true,
        ))
    }
}

pub(super) fn handle_send_token(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { min_fee, .. } = *ctx;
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
    {
        if ledger.spent_nullifiers.contains(xfer_id) {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    contract_id: *xfer_id,
                    amount: Amount::ZERO,
                    new_state_root: ledger.state_merkle_root(),
                    message: "asset transfer already finalized".to_owned(),
                },
                false,
            ));
        }
        let expected = token_send_digest(chain, asset_id, sender, recipient, *units, *fee, salt);
        let sig_ok = Signature::from_bytes(sig65)
            .is_some_and(|s| sender_pubkey.verify(expected.as_bytes(), &s));
        if sender_pubkey.to_address() != *sender
            || expected != *xfer_id
            || !sig_ok
            || *units == 0
            || *fee < min_fee
            || !ledger.tokens.contains_key(asset_id)
            || !ledger.pockets.contains_key(recipient)
        {
            return Ok((reject(ledger, *xfer_id, "invalid token transfer"), false));
        }
        let cur_units = ledger
            .asset_balances
            .get(&(*sender, *asset_id))
            .copied()
            .unwrap_or(0);
        if cur_units < *units {
            return Ok((reject(ledger, *xfer_id, "insufficient token units"), false));
        }
        let Some(snd_bal) = ledger.pockets.get(sender).map(|p| p.state.balance) else {
            return Ok((reject(ledger, *xfer_id, "sender Pocket not found"), false));
        };
        let Some(new_snd_bal) = snd_bal.checked_sub(*fee) else {
            return Ok((reject(ledger, *xfer_id, "insufficient fee balance"), false));
        };
        let bal_updates = if sender == recipient {
            vec![(*sender, *asset_id, cur_units)]
        } else {
            let rcv_units = ledger
                .asset_balances
                .get(&(*recipient, *asset_id))
                .copied()
                .unwrap_or(0);
            vec![
                (*sender, *asset_id, cur_units - *units),
                (*recipient, *asset_id, rcv_units.saturating_add(*units)),
            ]
        };
        let ticker = ledger.tokens[asset_id].ticker.clone();
        let fs = crate::charge_split(ctx.supply_floor_bps, *fee);
        crate::add_unsettled_fee(unsettled_fee_bits, &fs);
        ledger.append_nosync(WalRecord::UpsertToken {
            tx_id: *xfer_id,
            asset: None,
            balance_updates: bal_updates,
            pocket_updates: vec![(*sender, new_snd_bal)],
            fee_burned: fs.burned,
        })?;
        ledger.flush_wal()?;
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *xfer_id,
                amount: Amount::ZERO,
                new_state_root: ledger.state_merkle_root(),
                message: format!("transferred {units} `{ticker}` bearer units"),
            },
            true,
        ))
    }
}
