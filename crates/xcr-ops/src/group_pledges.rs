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

//! Group pledges: create one for a beneficiary with a goal and a deadline, join it, and
//! finalize it (paid to the beneficiary once the goal is met, or refunded to every backer once
//! the deadline has passed without it).

use std::collections::BTreeMap;

use xcr_contracts::group_pledges::{
    group_pledge_create_digest, group_pledge_deadline_ok, group_pledge_join_digest,
    group_pledge_total,
};
use xcr_contracts::key_rotation::may_act;
use xcr_crypto::Signature;
use xcr_state::{LedgerState, StoredGroupPledge, WalRecord};
use xcr_types::{Address, Amount, ChainDomain};
use xcr_wire::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::{Change, Ctx, Outcome, charge_split, reject, unchanged};

/// `CreateGroupPledge`: records a new pledge; the creator pays the fee.
pub fn create(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let NodeRpcRequest::CreateGroupPledge {
        group_pledge_id,
        creator,
        creator_pubkey,
        beneficiary,
        title,
        goal_amount,
        deadline_unix,
        fee,
        salt,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    if state.group_pledges.contains_key(group_pledge_id) {
        return unchanged(
            state,
            *group_pledge_id,
            *goal_amount,
            "group pledge already created",
        );
    }
    // A finished pledge is cleared away in time; its id stays recorded so the signed
    // request that created it cannot create it again.
    if state.spent_nullifiers.contains(group_pledge_id) {
        return reject(
            state,
            *group_pledge_id,
            "this group pledge was created before and has since finished",
        );
    }
    let expected = group_pledge_create_digest(
        chain,
        creator,
        beneficiary,
        title,
        *goal_amount,
        *deadline_unix,
        *fee,
        salt,
    );
    let sig_ok = Signature::from_bytes(sig65)
        .is_some_and(|s| creator_pubkey.verify(expected.as_bytes(), &s));
    if !may_act(state, creator, creator_pubkey)
        || expected != *group_pledge_id
        || !sig_ok
        || goal_amount.is_zero()
        || title.is_empty()
        || title.len() > 48
        || !state.pockets.contains_key(beneficiary)
    {
        return reject(
            state,
            *group_pledge_id,
            "invalid group pledge signature or beneficiary",
        );
    }
    if !group_pledge_deadline_ok(ctx.now_unix, *deadline_unix) {
        return reject(
            state,
            *group_pledge_id,
            "a group pledge's deadline must be in the future and at most a year away",
        );
    }
    if *fee < ctx.min_fee {
        return reject(state, *group_pledge_id, "fee below the network minimum");
    }
    let Some(c_bal) = state.pockets.get(creator).map(|p| p.state.balance) else {
        return reject(state, *group_pledge_id, "creator Pocket not found");
    };
    let Some(new_c_bal) = c_bal.checked_sub(*fee) else {
        return reject(
            state,
            *group_pledge_id,
            "insufficient creator balance for the fee",
        );
    };
    let fs = charge_split(ctx.supply_floor_bps, *fee);
    Change::receipt(
        vec![WalRecord::UpsertGroupPledge {
            tx_id: *group_pledge_id,
            group_pledge: StoredGroupPledge {
                group_pledge_id: *group_pledge_id,
                creator: *creator,
                beneficiary: *beneficiary,
                title: title.clone(),
                goal_amount: *goal_amount,
                deadline_unix: *deadline_unix,
                status: 0,
                pledges: Vec::new(),
            },
            pocket_updates: vec![(*creator, new_c_bal)],
            fee_burned: fs.burned,
        }],
        Some(fs),
        *group_pledge_id,
        *goal_amount,
        format!(
            "created group pledge `{title}` (goal {})",
            goal_amount.format_symbolic()
        ),
    )
}

/// `JoinGroupPledge` (of a plain group pledge): adds the backer's amount to an open pledge
/// before its deadline; the backer pays amount and fee.
pub fn join(chain: &ChainDomain, req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let NodeRpcRequest::JoinGroupPledge {
        pledge_id,
        group_pledge_id,
        backer,
        backer_pubkey,
        amount,
        fee,
        salt,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    if state.spent_nullifiers.contains(pledge_id) {
        // Not accepted, and not prefixed "rejected:" either.
        return Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            contract_id: *pledge_id,
            amount: *amount,
            new_state_root: state.state_merkle_root(),
            message: "pledge already recorded".to_owned(),
        });
    }
    let Some(camp) = state.group_pledges.get(group_pledge_id) else {
        return reject(state, *group_pledge_id, "group pledge not found");
    };
    // From the deadline on the total is final. A pledge that missed its goal can only be
    // refunded; a late backer must not be able to push it over the goal so that the
    // beneficiary is paid money whose backers were promised it back.
    if ctx.now_unix >= camp.deadline_unix {
        return reject(
            state,
            *pledge_id,
            "this pledge's deadline has passed, so it takes no more backers",
        );
    }
    let expected = group_pledge_join_digest(chain, group_pledge_id, backer, *amount, *fee, salt);
    let sig_ok =
        Signature::from_bytes(sig65).is_some_and(|s| backer_pubkey.verify(expected.as_bytes(), &s));
    if camp.status != 0
        || !may_act(state, backer, backer_pubkey)
        || expected != *pledge_id
        || !sig_ok
        || amount.is_zero()
        || *fee < ctx.min_fee
        || camp.pledges.len() >= 500
    {
        return reject(state, *pledge_id, "invalid contribution to a group pledge");
    }
    let Some(tot) = amount.checked_add(*fee) else {
        return reject(state, *pledge_id, "overflow");
    };
    let Some(b_bal) = state.pockets.get(backer).map(|p| p.state.balance) else {
        return reject(state, *pledge_id, "backer Pocket not found");
    };
    let Some(new_b_bal) = b_bal.checked_sub(tot) else {
        return reject(state, *pledge_id, "insufficient backer balance");
    };
    let mut camp = camp.clone();
    camp.pledges.push((*backer, *amount));
    let Some(total_now) = group_pledge_total(&camp.pledges) else {
        return reject(state, *pledge_id, "the pledged total would overflow");
    };
    let fs = charge_split(ctx.supply_floor_bps, *fee);
    let message = format!(
        "pledged {} -> `{}` ({} / {})",
        amount.format_symbolic(),
        camp.title,
        total_now.format_symbolic(),
        camp.goal_amount.format_symbolic()
    );
    Change::receipt(
        vec![WalRecord::UpsertGroupPledge {
            tx_id: *pledge_id,
            group_pledge: camp,
            pocket_updates: vec![(*backer, new_b_bal)],
            fee_burned: fs.burned,
        }],
        Some(fs),
        *group_pledge_id,
        total_now,
        message,
    )
}

/// `FinalizeGroupPledge` (of a plain group pledge): pays everything pledged to the
/// beneficiary once the goal is met, or, once the deadline has passed without it, refunds
/// every backer in full.
pub fn finalize(req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let NodeRpcRequest::FinalizeGroupPledge { group_pledge_id } = req else {
        unreachable!("dispatched by request type")
    };
    let Some(camp) = state.group_pledges.get(group_pledge_id) else {
        return reject(state, *group_pledge_id, "group pledge not found");
    };
    if camp.status != 0 {
        return unchanged(
            state,
            *group_pledge_id,
            Amount::ZERO,
            "group pledge already finalized",
        );
    }
    let Some(total_pledged) = group_pledge_total(&camp.pledges) else {
        return reject(state, *group_pledge_id, "the pledged total overflows");
    };
    let fin_tx = xcr_crypto::domain_hash(
        "XCR.GROUP_PLEDGE.FINALIZE.V1",
        &[group_pledge_id.as_bytes()],
    );
    if total_pledged >= camp.goal_amount {
        // The pledges stay locked until the beneficiary has a Pocket to receive them.
        let Some(ben_bal) = state
            .pockets
            .get(&camp.beneficiary)
            .map(|p| p.state.balance)
        else {
            return reject(
                state,
                *group_pledge_id,
                "the beneficiary has no Pocket to be paid into",
            );
        };
        let Some(new_ben_bal) = ben_bal.checked_add(total_pledged) else {
            return reject(state, *group_pledge_id, "overflow");
        };
        let mut camp = camp.clone();
        camp.status = 1;
        let message = format!(
            "group pledge `{}` FUNDED! Released {} to beneficiary",
            camp.title,
            total_pledged.format_symbolic()
        );
        let beneficiary = camp.beneficiary;
        Change::receipt(
            vec![WalRecord::UpsertGroupPledge {
                tx_id: fin_tx,
                group_pledge: camp,
                pocket_updates: vec![(beneficiary, new_ben_bal)],
                fee_burned: Amount::ZERO,
            }],
            None,
            *group_pledge_id,
            total_pledged,
            message,
        )
    } else if ctx.now_unix >= camp.deadline_unix {
        let mut refund_map: BTreeMap<Address, Amount> = BTreeMap::new();
        for (backer, amt) in &camp.pledges {
            let held = refund_map
                .get(backer)
                .copied()
                .or_else(|| state.pockets.get(backer).map(|p| p.state.balance));
            let Some(cur) = held else {
                return reject(
                    state,
                    *group_pledge_id,
                    "a backer has no Pocket to be refunded into",
                );
            };
            let Some(refunded) = cur.checked_add(*amt) else {
                return reject(state, *group_pledge_id, "overflow");
            };
            refund_map.insert(*backer, refunded);
        }
        let updates: Vec<_> = refund_map.into_iter().collect();
        let mut camp = camp.clone();
        camp.status = 2;
        let message = format!(
            "group pledge `{}` missed goal — refunded 100% ({}) to all backers",
            camp.title,
            total_pledged.format_symbolic()
        );
        Change::receipt(
            vec![WalRecord::UpsertGroupPledge {
                tx_id: fin_tx,
                group_pledge: camp,
                pocket_updates: updates,
                fee_burned: Amount::ZERO,
            }],
            None,
            *group_pledge_id,
            total_pledged,
            message,
        )
    } else {
        reject(
            state,
            *group_pledge_id,
            "goal not yet met and deadline has not expired",
        )
    }
}
