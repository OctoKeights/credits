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

//! What the node knows: handing payments in, and checking allowances, lanes and settlement.

use super::*;

/// A claim's status in [`xcr_net::OfflineClaimWire`]: held until the allowance closes.
pub(super) const CLAIM_HELD: u8 = 0;
/// A claim's status in [`xcr_net::OfflineClaimWire`]: settled when the allowance closed.
pub(super) const CLAIM_SETTLED_AT_CLOSE: u8 = 2;

/// Talks to the network for everything waiting. Returns whether it was reachable.
pub(super) fn refresh_network(s: &mut Session<'_>) -> bool {
    let before = s.book.clone();
    let online = refresh_inner(s);
    if s.book != before {
        let _ = s.save();
    }
    online
}

pub(super) fn refresh_inner(s: &mut Session<'_>) -> bool {
    // 1. Hand in what this phone received.
    for i in 0..s.book.received.len() {
        let st = s.book.received[i].status.clone();
        if (st.is_empty() || st == "held") && hand_in(s, i, QUICK_TIMEOUT).is_none() {
            return false;
        }
    }
    // 2. Allowances this phone was paid from: did held payments settle?
    let mut ids: Vec<Hash32> = Vec::new();
    for r in &s.book.received {
        let id = r.payment.allowance_id(&crate::cli_chain());
        if r.status == "held" && !ids.contains(&id) {
            ids.push(id);
        }
    }
    for chunk in ids.chunks(MAX_OFFLINE_ALLOWANCE_QUERY) {
        let Some(states) = query_states(s.ctx.node, chunk) else {
            return false;
        };
        for st in states.iter().filter(|st| st.found) {
            for r in s.book.received.iter_mut() {
                let pid = r.payment.payment_id(&crate::cli_chain());
                if let Some(c) = st.claims.iter().find(|c| c.payment_id == pid)
                    && c.status == CLAIM_SETTLED_AT_CLOSE
                {
                    r.status = format!("settled:{}", c.paid.bits());
                }
            }
        }
    }
    // 3. This wallet's own allowances: find any it has no record of, and close those due.
    let own: Vec<Hash32> = s
        .book
        .allowances
        .iter()
        .map(|t| t.id(&crate::cli_chain()))
        .collect();
    let listed = match rpc_call(
        s.ctx.node,
        &NodeRpcRequest::ListOfflineAllowances { owner: s.me },
        QUICK_TIMEOUT,
    ) {
        Ok(NodeRpcResponse::OfflineAllowanceStates { states }) => states,
        Ok(_) => Vec::new(),
        Err(e) if is_unreachable(&e) => return false,
        Err(_) => Vec::new(),
    };
    for st in listed
        .iter()
        .filter(|st| st.found && !own.contains(&st.allowance_id))
    {
        if !s.book.found.iter().any(|f| f.0 == st.allowance_id) {
            let returns = st
                .claims_until_unix
                .saturating_add(xcr_sdk::offline_allowance::OFFLINE_CLOSE_DELAY_SECS);
            s.book
                .found
                .push((st.allowance_id, st.amount, st.pay_until_unix, returns));
        }
    }
    let mut all_ids = own.clone();
    all_ids.extend(s.book.found.iter().map(|f| f.0));
    for chunk in all_ids.chunks(MAX_OFFLINE_ALLOWANCE_QUERY) {
        let Some(states) = query_states(s.ctx.node, chunk) else {
            return false;
        };
        for st in states {
            let returns = st
                .claims_until_unix
                .saturating_add(xcr_sdk::offline_allowance::OFFLINE_CLOSE_DELAY_SECS);
            if st.found && !st.closed && s.ctx.now_unix >= returns {
                let _ = rpc_call(
                    s.ctx.node,
                    &NodeRpcRequest::CloseOfflineAllowance {
                        allowance_id: st.allowance_id,
                    },
                    QUICK_TIMEOUT,
                );
            }
        }
    }
    // 4. The outbox: note what settled and what can never settle, and send what is due, each
    //    transaction once.
    forward_outbox(s)
}

/// Works through the outbox once. Returns whether the network was reachable.
pub(super) fn forward_outbox(s: &mut Session<'_>) -> bool {
    let node = s.ctx.node;
    let now = s.ctx.now_unix;
    let mut seen: Vec<Hash32> = Vec::new();
    for i in 0..s.book.outbox.len() {
        let o = &s.book.outbox[i];
        if !is_waiting(&o.status) || seen.contains(&o.tx_id) {
            continue;
        }
        seen.push(o.tx_id);
        let Ok(r) = read_relay_code(&o.code) else {
            continue;
        };
        // Someone may have passed it on already: then it is never sent again.
        match relay_state_io(node, &r, QUICK_TIMEOUT) {
            Err(e) if is_unreachable(&e) => return false,
            Ok(RelayState::Settled) => {
                s.book.outbox[i].status = "settled".into();
                continue;
            }
            Ok(RelayState::Held) => {
                s.book.outbox[i].status = "held".into();
                continue;
            }
            Ok(RelayState::NotThere) | Err(_) => {}
        }
        if let NodeRpcRequest::ParallelLanePay {
            sender,
            lane_id,
            lane_seq,
            ..
        } = &r.request
            && lane_next_seq(node, sender, *lane_id).is_some_and(|next| next > *lane_seq)
        {
            s.book.outbox[i].status = if *sender == s.me {
                "refused:its payment lane was used by another payment, so it can never settle. \
                 Sign it again"
                    .into()
            } else {
                "refused:the sender's wallet used its payment lane for another payment, so it \
                 can never settle"
                    .into()
            };
            continue;
        }
        if s.book.outbox[i].next_try_unix > now {
            continue;
        }
        let outcome = send_relay(node, &r, QUICK_TIMEOUT);
        note_try(&mut s.book.outbox[i], &outcome, now);
        if matches!(outcome, RelayOutcome::Unreachable { .. }) {
            // The rest weren't tried, so they don't count a try.
            return false;
        }
    }
    true
}

/// Where these allowances stand on the network, `None` if it can't be reached.
pub fn query_states(node: SocketAddr, ids: &[Hash32]) -> Option<Vec<OfflineAllowanceWire>> {
    match rpc_call(
        node,
        &NodeRpcRequest::GetOfflineAllowances {
            allowance_ids: ids.to_vec(),
        },
        QUICK_TIMEOUT,
    ) {
        Ok(NodeRpcResponse::OfflineAllowanceStates { states }) => Some(states),
        _ => None,
    }
}

/// Fetches [`query_states`] for this wallet's allowances into the view (after a refresh).
pub fn load_on_chain(node: SocketAddr, view: &mut OfflineView) {
    let ids: Vec<Hash32> = view.allowances.iter().map(|a| a.id).collect();
    for chunk in ids.chunks(MAX_OFFLINE_ALLOWANCE_QUERY) {
        let Some(states) = query_states(node, chunk) else {
            return;
        };
        for st in states.into_iter().filter(|st| st.found) {
            if let Some(a) = view.allowances.iter_mut().find(|a| a.id == st.allowance_id) {
                a.on_chain = Some(AllowanceOnChain {
                    paid_out: st.paid_out,
                    handed_in: st.claims.len(),
                    double_spent: st.double_spent,
                    closed: st.closed,
                });
            }
        }
    }
}

/// Whether a transaction id is settled: `None` if the network can't be reached. For a relayed
/// payment (`xcrrelay1_`), whose id is its transaction's. An offline payment is a claim against
/// an allowance, not a transaction of its own: use [`relay_state`], which looks for it there.
pub fn is_settled(node: SocketAddr, tx_id: &Hash32) -> Option<bool> {
    match rpc_call(
        node,
        &NodeRpcRequest::InspectQuery {
            query: tx_id.to_hex(),
        },
        QUICK_TIMEOUT,
    ) {
        Ok(NodeRpcResponse::InspectResult {
            kind, target_hex, ..
        }) => Some(kind == 2 && target_hex == tx_id.to_hex()),
        Ok(_) => Some(false),
        Err(_) => None,
    }
}

/// The next sequence number of `owner`'s payment lane: a payment on it with a lower one can
/// never settle. `None` if the network can't be reached.
pub(super) fn lane_next_seq(node: SocketAddr, owner: &Address, lane_id: u32) -> Option<u64> {
    match rpc_call(
        node,
        &NodeRpcRequest::GetDeedsAndEndorsements {
            owner_or_subject: Some(*owner),
            lane_id,
        },
        QUICK_TIMEOUT,
    ) {
        Ok(NodeRpcResponse::LaneAndDeedSnapshot { next_lane_seq, .. }) => Some(next_lane_seq),
        _ => None,
    }
}
