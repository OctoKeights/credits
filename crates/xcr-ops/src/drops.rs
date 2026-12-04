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

//! **Drops** (`xcrdrop1_`): a sum split into equal claims for whoever holds a claim key.
//!
//! [`NodeRpcRequest::CreateDrop`] takes every claim's amount and the fee from the creator.
//! [`NodeRpcRequest::ClaimDrop`] pays one claim to a Pocket (opening it with the protocol's
//! default daily limit if need be), once per Pocket, before the expiry.
//! [`NodeRpcRequest::ReclaimDrop`] gives the creator what is left after the expiry.

use xcr_contracts::held_payments_and_drops::{
    drop_create_digest, drop_reclaim_digest, verify_drop_claim, verify_gift_or_burn_sig_in,
};
use xcr_contracts::key_rotation::may_act;
use xcr_crypto::domain_hash;
use xcr_state::{LedgerState, StoredDrop, WalRecord};
use xcr_types::{Address, Amount, ChainDomain, Hash32, PocketState};
use xcr_wire::rpc::NodeRpcRequest;

use crate::{Change, Ctx, Outcome, charge_split, reject, unchanged};

/// Runs a [`NodeRpcRequest::CreateDrop`] at the seal's time.
pub fn create(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let mut records: Vec<WalRecord> = Vec::new();
    let min_fee = ctx.min_fee;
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
        if state.spent_nullifiers.contains(drop_id) {
            return unchanged(state, *drop_id, *each_amount, "drop recorded");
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
            || !verify_gift_or_burn_sig_in(state, creator_pubkey, creator, drop_id, sig65)
            || each_amount.is_zero()
            || !(1..=100).contains(max_claims)
            || *fee < min_fee
            || *expiry_unix <= ctx.now_unix
        {
            return reject(state, *drop_id, "invalid CreateDrop");
        }
        let Some(total_pool_bits) = each_amount.bits().checked_mul(*max_claims as u64) else {
            return reject(state, *drop_id, "drop amount overflow");
        };
        let pool_amt = Amount::from_bits(total_pool_bits);
        let Some(tot) = pool_amt.checked_add(*fee) else {
            return reject(state, *drop_id, "overflow");
        };
        let Some(c_cur) = state.pockets.get(creator).map(|p| p.state.balance) else {
            return reject(state, *drop_id, "creator Pocket not found");
        };
        let Some(c_new) = c_cur.checked_sub(tot) else {
            return reject(state, *drop_id, "insufficient creator balance");
        };
        let fs = charge_split(ctx.supply_floor_bps, *fee);
        records.push(WalRecord::UpsertHeldGiftOrBurn {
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
        });
        Change::receipt(
            records,
            Some(fs),
            *drop_id,
            pool_amt,
            format!(
                "funded drop ({max_claims} claims x {} = {})",
                each_amount.format_symbolic(),
                pool_amt.format_symbolic()
            ),
        )
    }
}

/// Runs a [`NodeRpcRequest::ClaimDrop`] at the seal's time.
pub fn claim(chain: &ChainDomain, req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let now_unix = ctx.now_unix;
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
    if state.spent_nullifiers.contains(&claim_tx) {
        return unchanged(state, claim_tx, Amount::ZERO, "drop claimed");
    }
    if !may_act(state, claimant, claimant_pubkey) {
        return reject(state, claim_tx, "claimant pubkey mismatch");
    }
    let Some(mut rp) = state.drops.get(drop_id).cloned() else {
        return reject(state, *drop_id, "drop not found or empty");
    };
    if rp.remaining_claims == 0 {
        return reject(state, *drop_id, "drop fully claimed");
    }
    if now_unix >= rp.expiry_unix {
        return reject(state, *drop_id, "drop expired");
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
        return reject(state, *drop_id, "invalid drop claim signature");
    }
    if rp.claimants.contains(claimant) {
        return reject(state, *drop_id, "Pocket already claimed this drop");
    }
    let each = rp.each_amount;
    rp.remaining_claims -= 1;
    rp.claimants.push(*claimant);
    let rem = rp.remaining_claims;
    let (onboard, pocket_updates, msg) = if let Some(sp) = state.pockets.get(claimant) {
        let Some(new_bal) = sp.state.balance.checked_add(each) else {
            return reject(state, *drop_id, "overflow");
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
    write_drop_record(claim_tx, rp, onboard, pocket_updates, each, msg)
}

/// Runs a [`NodeRpcRequest::ReclaimDrop`] at the seal's time.
pub fn reclaim(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let now_unix = ctx.now_unix;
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
    if state.spent_nullifiers.contains(&reclaim_tx) {
        return unchanged(state, reclaim_tx, Amount::ZERO, "drop reclaimed");
    }
    let Some(mut rp) = state.drops.get(drop_id).cloned() else {
        return reject(state, *drop_id, "drop not found or empty");
    };
    if *creator != rp.creator
        || !verify_gift_or_burn_sig_in(
            state,
            creator_pubkey,
            creator,
            &drop_reclaim_digest(chain, drop_id, creator),
            sig65,
        )
    {
        return reject(state, *drop_id, "only the drop's creator can reclaim it");
    }
    if now_unix < rp.expiry_unix {
        return reject(state, *drop_id, "drop has not expired yet");
    }
    if rp.remaining_claims == 0 {
        return reject(state, *drop_id, "drop fully claimed");
    }
    let Some(refund_bits) = rp
        .each_amount
        .bits()
        .checked_mul(u64::from(rp.remaining_claims))
    else {
        return reject(state, *drop_id, "overflow");
    };
    let refund = Amount::from_bits(refund_bits);
    let Some(cur) = state.pockets.get(creator).map(|p| p.state.balance) else {
        return reject(
            state,
            *drop_id,
            "the creator has no Pocket to be refunded into",
        );
    };
    let Some(new_bal) = cur.checked_add(refund) else {
        return reject(state, *drop_id, "overflow");
    };
    rp.remaining_claims = 0;
    let msg = format!(
        "reclaimed {} left in expired drop",
        refund.format_symbolic()
    );
    write_drop_record(reclaim_tx, rp, None, vec![(*creator, new_bal)], refund, msg)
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
    tx_id: Hash32,
    rp: StoredDrop,
    onboard: Option<(Address, xcr_crypto::PublicKey, PocketState)>,
    pocket_updates: Vec<(Address, Amount)>,
    payout: Amount,
    msg: String,
) -> Outcome {
    let drop_id = rp.drop_id;
    let record = WalRecord::UpsertHeldGiftOrBurn {
        tx_id,
        held_payment: None,
        drop_entry: Some(rp),
        auto_onboard_pocket: onboard,
        asset_supply_update: None,
        asset_updates: Vec::new(),
        pocket_updates,
        total_burned_delta: Amount::ZERO,
    };
    Change::receipt(vec![record], None, drop_id, payout, msg)
}
