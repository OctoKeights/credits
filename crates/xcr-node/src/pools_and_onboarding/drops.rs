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

//! Drops: create, claim and take back.

use super::*;
use xcr_types::ChainDomain;

pub(super) fn handle_create_drop(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { min_fee, .. } = *ctx;
    let NodeRpcRequest::CreateDrop {
        drop_id,
        creator,
        creator_pubkey,
        each_amount,
        max_claims,
        claim_key_root,
        expiry_unix,
        fee,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        if ledger.spent_nullifiers.contains(drop_id) {
            return Ok((
                already_ok(ledger, *drop_id, *each_amount, "drop recorded"),
                false,
            ));
        }
        let expected = drop_create_digest(
            chain,
            creator,
            *each_amount,
            *max_claims,
            claim_key_root,
            *expiry_unix,
            *fee,
        );
        if expected != *drop_id
            || !verify_gift_or_burn_sig(creator_pubkey, creator, drop_id, sig65)
            || each_amount.is_zero()
            || !(1..=100).contains(max_claims)
            || *fee < min_fee
            || *expiry_unix <= ctx.now_unix
        {
            return Ok((reject(ledger, *drop_id, "invalid CreateDrop"), false));
        }
        let Some(total_pool_bits) = each_amount.bits().checked_mul(*max_claims as u64) else {
            return Ok((reject(ledger, *drop_id, "drop amount overflow"), false));
        };
        let pool_amt = Amount::from_bits(total_pool_bits);
        let Some(tot) = pool_amt.checked_add(*fee) else {
            return Ok((reject(ledger, *drop_id, "overflow"), false));
        };
        let Some(c_cur) = ledger.pockets.get(creator).map(|p| p.state.balance) else {
            return Ok((reject(ledger, *drop_id, "creator Pocket not found"), false));
        };
        let Some(c_new) = c_cur.checked_sub(tot) else {
            return Ok((
                reject(ledger, *drop_id, "insufficient creator balance"),
                false,
            ));
        };
        let fs = crate::charge_split(ctx.supply_floor_bps, *fee);
        crate::add_unsettled_fee(unsettled_fee_bits, &fs);
        ledger.append_nosync(WalRecord::UpsertHeldGiftOrBurn {
            tx_id: *drop_id,
            held_payment: None,
            drop_entry: Some(StoredDrop {
                drop_id: *drop_id,
                creator: *creator,
                each_amount: *each_amount,
                remaining_claims: *max_claims,
                claim_key_root: *claim_key_root,
                expiry_unix: *expiry_unix,
                claimants: Vec::new(),
            }),
            auto_onboard_pocket: None,
            asset_supply_update: None,
            asset_updates: Vec::new(),
            pocket_updates: vec![(*creator, c_new)],
            total_burned_delta: fs.burned,
        })?;
        ledger.flush_wal()?;
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *drop_id,
                amount: pool_amt,
                new_state_root: ledger.state_merkle_root(),
                message: format!(
                    "funded drop ({max_claims} claims x {} = {})",
                    each_amount.format_symbolic(),
                    pool_amt.format_symbolic()
                ),
            },
            true,
        ))
    }
}

pub(super) fn handle_claim_drop(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { now_unix, .. } = *ctx;
    let NodeRpcRequest::ClaimDrop {
        drop_id,
        claimant,
        claimant_pubkey,
        claimant_sig,
        claim_pubkey,
        claim_sig,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    let claim_tx = drop_claim_tx_id(drop_id, claimant);
    if ledger.spent_nullifiers.contains(&claim_tx) {
        return Ok((
            already_ok(ledger, claim_tx, Amount::ZERO, "drop claimed"),
            false,
        ));
    }
    if claimant_pubkey.to_address() != *claimant {
        return Ok((reject(ledger, claim_tx, "claimant pubkey mismatch"), false));
    }
    let Some(mut rp) = ledger.drops.get(drop_id).cloned() else {
        return Ok((reject(ledger, *drop_id, "drop not found or empty"), false));
    };
    if rp.remaining_claims == 0 {
        return Ok((reject(ledger, *drop_id, "drop fully claimed"), false));
    }
    if now_unix >= rp.expiry_unix {
        return Ok((reject(ledger, *drop_id, "drop expired"), false));
    }
    if !verify_drop_claim(
        chain,
        &rp.claim_key_root,
        drop_id,
        claimant,
        claimant_pubkey,
        claimant_sig,
        claim_pubkey,
        claim_sig,
    ) {
        return Ok((
            reject(ledger, *drop_id, "invalid drop claim signature"),
            false,
        ));
    }
    if rp.claimants.contains(claimant) {
        return Ok((
            reject(ledger, *drop_id, "Pocket already claimed this drop"),
            false,
        ));
    }
    let each = rp.each_amount;
    rp.remaining_claims -= 1;
    rp.claimants.push(*claimant);
    let rem = rp.remaining_claims;
    let (onboard, pocket_updates, msg) = if let Some(sp) = ledger.pockets.get(claimant) {
        let Some(new_bal) = sp.state.balance.checked_add(each) else {
            return Ok((reject(ledger, *drop_id, "overflow"), false));
        };
        (
            None,
            vec![(*claimant, new_bal)],
            format!(
                "claimed {} from drop ({rem} claims remaining)",
                each.format_symbolic()
            ),
        )
    } else {
        let st = PocketState::new(each, xcr_types::DEFAULT_POCKET_DAILY_LIMIT);
        (
            Some((*claimant, *claimant_pubkey, st)),
            Vec::new(),
            format!(
                "auto-onboarded Pocket & claimed {} ({rem} claims remaining)",
                each.format_symbolic()
            ),
        )
    };
    write_drop_record(ledger, claim_tx, rp, onboard, pocket_updates, each, msg)
}

pub(super) fn handle_reclaim_drop(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { now_unix, .. } = *ctx;
    let NodeRpcRequest::ReclaimDrop {
        drop_id,
        creator,
        creator_pubkey,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    let reclaim_tx = drop_claim_tx_id(drop_id, creator);
    if ledger.spent_nullifiers.contains(&reclaim_tx) {
        return Ok((
            already_ok(ledger, reclaim_tx, Amount::ZERO, "drop reclaimed"),
            false,
        ));
    }
    let Some(mut rp) = ledger.drops.get(drop_id).cloned() else {
        return Ok((reject(ledger, *drop_id, "drop not found or empty"), false));
    };
    if *creator != rp.creator
        || !verify_gift_or_burn_sig(
            creator_pubkey,
            creator,
            &drop_reclaim_digest(chain, drop_id, creator),
            sig65,
        )
    {
        return Ok((
            reject(ledger, *drop_id, "only the drop's creator can reclaim it"),
            false,
        ));
    }
    if now_unix < rp.expiry_unix {
        return Ok((reject(ledger, *drop_id, "drop has not expired yet"), false));
    }
    if rp.remaining_claims == 0 {
        return Ok((reject(ledger, *drop_id, "drop fully claimed"), false));
    }
    let Some(refund_bits) = rp
        .each_amount
        .bits()
        .checked_mul(u64::from(rp.remaining_claims))
    else {
        return Ok((reject(ledger, *drop_id, "overflow"), false));
    };
    let refund = Amount::from_bits(refund_bits);
    let Some(cur) = ledger.pockets.get(creator).map(|p| p.state.balance) else {
        return Ok((
            reject(
                ledger,
                *drop_id,
                "the creator has no Pocket to be refunded into",
            ),
            false,
        ));
    };
    let Some(new_bal) = cur.checked_add(refund) else {
        return Ok((reject(ledger, *drop_id, "overflow"), false));
    };
    rp.remaining_claims = 0;
    let msg = format!(
        "reclaimed {} left in expired drop",
        refund.format_symbolic()
    );
    write_drop_record(
        ledger,
        reclaim_tx,
        rp,
        None,
        vec![(*creator, new_bal)],
        refund,
        msg,
    )
}

/// Id recorded for one Pocket's claim (or the creator's reclaim) of a drop, so a retried
/// request is answered as already done.
fn drop_claim_tx_id(drop_id: &Hash32, actor: &Address) -> Hash32 {
    domain_hash(
        "XCR.DROP.CLAIM_TX.V1",
        &[drop_id.as_bytes(), actor.as_bytes()],
    )
}

fn write_drop_record(
    ledger: &mut PersistentLedger,
    tx_id: Hash32,
    rp: StoredDrop,
    onboard: Option<(Address, xcr_crypto::PublicKey, PocketState)>,
    pocket_updates: Vec<(Address, Amount)>,
    payout: Amount,
    msg: String,
) -> io::Result<(NodeRpcResponse, bool)> {
    let drop_id = rp.drop_id;
    ledger.append_nosync(WalRecord::UpsertHeldGiftOrBurn {
        tx_id,
        held_payment: None,
        drop_entry: Some(rp),
        auto_onboard_pocket: onboard,
        asset_supply_update: None,
        asset_updates: Vec::new(),
        pocket_updates,
        total_burned_delta: Amount::ZERO,
    })?;
    ledger.flush_wal()?;
    Ok((
        NodeRpcResponse::ContractReceipt {
            accepted: true,
            contract_id: drop_id,
            amount: payout,
            new_state_root: ledger.state_merkle_root(),
            message: msg,
        },
        true,
    ))
}
