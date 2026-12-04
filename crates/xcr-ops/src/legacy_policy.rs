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

//! **Inheritance plans** (Heartbeat Legacy Splits, `LegacySplitPolicy`).
//!
//! An owner sets a plan ([`set_policy`]) naming who inherits what share. Every operation of the
//! owner's, and a free check-in ([`heartbeat`]), marks them alive. Once the plan's inactivity
//! window passes, the seal starts a grace countdown ([`begin_claim`]) that the owner or their
//! guardian may veto ([`cancel_claim`]); when it ends the node pays the estate out
//! (`xcr_node::vault_and_legacy`, which also writes the heirs' stealth announcements). Nobody
//! but the owner learns whether a living account has a plan ([`own_status`]); finalized plans
//! are public ([`finalized_legacies`]).
//!
//! The operations take the seal's epoch, which is not in [`Ctx`], so the node runs them, and
//! the Safety Vault's ([`crate::vault`]), through [`execute_at_epoch`] rather than
//! [`crate::execute`].

use xcr_contracts::legacy_and_vault::{
    LEGACY_STATUS_QUERY_EPOCH_SLACK, heartbeat_ping_digest, legacy_cancel_claim_digest,
    legacy_set_policy_digest, legacy_status_query_digest, verify_owner_or_guardian_sig_in,
};
use xcr_crypto::domain_hash;
use xcr_state::{LedgerState, StoredLegacyState, WalRecord};
use xcr_types::{Address, Amount, ChainDomain, EpochId, Hash32};
use xcr_wire::rpc::{NodeRpcRequest, NodeRpcResponse};
use xcr_wire::rpc_vault_and_legacy::{
    FinalizedLegacyEntryWire, HeartbeatPingWire, LegacyCancelClaimWire, LegacyOwnerStatusWire,
    LegacySetPolicyWire, LegacyStatusQueryWire, MAX_FINALIZED_LEGACY_PAGE,
    MAX_FINALIZED_LEGACY_PAGE_BYTES,
};

use crate::vault::owner_or_guardian_authorizes;
use crate::{Change, Ctx, Outcome, charge_split, vault};

/// A Safety Vault or inheritance plan request run in the seal of `epoch`, or `None` for any
/// other request.
pub fn execute_at_epoch(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
    epoch: EpochId,
) -> Option<Outcome> {
    Some(match req {
        NodeRpcRequest::VaultDeposit(v) => vault::deposit(chain, v, state, ctx, epoch),
        NodeRpcRequest::VaultQueueWithdrawal(v) => {
            vault::queue_withdrawal(chain, v, state, ctx, epoch)
        }
        NodeRpcRequest::VaultEmergencyCancel(v) => {
            vault::emergency_cancel(chain, v, state, ctx, epoch)
        }
        NodeRpcRequest::GetVaultState { owner } => {
            Outcome::Answer(vault::state_info(owner, state, ctx.now_unix))
        }
        NodeRpcRequest::SetLegacySplitPolicy(s) => set_policy(chain, s, state, ctx, epoch),
        NodeRpcRequest::HeartbeatPing(p) => heartbeat(chain, p, state, epoch),
        NodeRpcRequest::CancelLegacyClaim(c) => cancel_claim(chain, c, state, ctx, epoch),
        NodeRpcRequest::GetFinalizedLegacies { start_index } => {
            Outcome::Answer(finalized_legacies(*start_index, state))
        }
        NodeRpcRequest::GetOwnLegacyStatus(q) => {
            Outcome::Answer(own_status(chain, q, state, epoch))
        }
        _ => return None,
    })
}

/// A receipt with the current state root; a refused one says why after `rejected: `.
pub(crate) fn receipt(
    state: &LedgerState,
    accepted: bool,
    id: Hash32,
    amount: Amount,
    msg: String,
) -> NodeRpcResponse {
    NodeRpcResponse::ContractReceipt {
        accepted,
        contract_id: id,
        amount,
        new_state_root: state.state_merkle_root(),
        message: if accepted {
            msg
        } else {
            format!("rejected: {msg}")
        },
    }
}

/// The record that marks `owner` alive at `epoch` for their inheritance plan, if they have one
/// and it moves.
pub(crate) fn touch_owner_liveness(
    state: &LedgerState,
    owner: &Address,
    epoch: EpochId,
) -> Option<WalRecord> {
    let mut st = state.legacy_states.get(owner).cloned()?;
    st.record_heartbeat(epoch.0)
        .then_some(WalRecord::UpsertLegacyState {
            owner: *owner,
            state: st,
        })
}

/// Runs a `NodeRpcRequest::SetLegacySplitPolicy` in the seal of `epoch`: sets or clears the
/// owner's plan and restarts its inactivity count.
pub fn set_policy(
    chain: &ChainDomain,
    s: &LegacySetPolicyWire,
    state: &LedgerState,
    ctx: &Ctx,
    epoch: EpochId,
) -> Outcome {
    let mut records = Vec::new();
    if state.spent_nullifiers.contains(&s.tx_id) {
        return Outcome::Answer(receipt(
            state,
            true,
            s.tx_id,
            Amount::ZERO,
            "Legacy Split policy update already recorded".to_owned(),
        ));
    }
    let expected =
        legacy_set_policy_digest(chain, &s.owner, s.clear, s.policy.as_ref(), s.fee, &s.salt);
    if expected != s.tx_id
        || !verify_owner_or_guardian_sig_in(
            state,
            &s.owner,
            &s.owner_pubkey,
            false,
            None,
            &s.tx_id,
            &s.sig,
        )
    {
        return Outcome::Answer(receipt(
            state,
            false,
            s.tx_id,
            Amount::ZERO,
            "invalid Legacy Split policy signature".to_owned(),
        ));
    }
    if state
        .legacy_states
        .get(&s.owner)
        .is_some_and(StoredLegacyState::is_finalized)
    {
        return Outcome::Answer(receipt(
            state,
            false,
            s.tx_id,
            Amount::ZERO,
            "estate Legacy Split has already finalized".to_owned(),
        ));
    }
    if s.fee.bits() < ctx.min_fee.bits() {
        return Outcome::Answer(receipt(
            state,
            false,
            s.tx_id,
            Amount::ZERO,
            "fee below network minimum".to_owned(),
        ));
    }
    let next_policy = if s.clear {
        None
    } else {
        let Some(pol) = s.policy.clone() else {
            return Outcome::Answer(receipt(
                state,
                false,
                s.tx_id,
                Amount::ZERO,
                "missing LegacySplitPolicy payload".to_owned(),
            ));
        };
        if pol.owner != s.owner {
            return Outcome::Answer(receipt(
                state,
                false,
                s.tx_id,
                Amount::ZERO,
                "policy owner does not match signer".to_owned(),
            ));
        }
        if let Err(err) = pol.validate(
            ctx.legacy_window.min_inactivity_epochs,
            ctx.legacy_window.max_inactivity_epochs,
            ctx.legacy_window.min_grace_epochs,
            ctx.legacy_window.max_grace_epochs,
        ) {
            return Outcome::Answer(receipt(
                state,
                false,
                s.tx_id,
                Amount::ZERO,
                format!("invalid LegacySplitPolicy: {err}"),
            ));
        }
        Some(pol)
    };

    let Some(pocket_bal) = state.pockets.get(&s.owner).map(|p| p.state.balance) else {
        return Outcome::Answer(receipt(
            state,
            false,
            s.tx_id,
            Amount::ZERO,
            "owner Pocket not found".to_owned(),
        ));
    };
    let Some(new_pocket_bal) = pocket_bal.checked_sub(s.fee) else {
        return Outcome::Answer(receipt(
            state,
            false,
            s.tx_id,
            Amount::ZERO,
            "insufficient Pocket balance for fee".to_owned(),
        ));
    };

    let fs = charge_split(ctx.supply_floor_bps, s.fee);
    records.push(WalRecord::UpsertPriceOrFreeTransfer {
        tx_id: s.tx_id,
        oracle_report: None,
        free_slot: None,
        pocket_updates: vec![(s.owner, new_pocket_bal)],
        fee_burned: fs.burned,
    });
    let count = next_policy.as_ref().map_or(0, |p| p.allocations.len());
    let state = StoredLegacyState::new(next_policy, epoch.0);
    records.push(WalRecord::UpsertLegacyState {
        owner: s.owner,
        state,
    });

    let msg = if s.clear {
        "cleared Heartbeat Legacy Split plan".to_owned()
    } else {
        format!(
            "configured Heartbeat Legacy Split plan ({count} stealth-blinded recipient(s), 100.00%)"
        )
    };
    Change::receipt(records, Some(fs), s.tx_id, Amount::ZERO, msg)
}

/// Runs a `NodeRpcRequest::HeartbeatPing` in the seal of `epoch`: the owner checks in, which
/// ends any claim's grace countdown.
pub fn heartbeat(
    chain: &ChainDomain,
    p: &HeartbeatPingWire,
    state: &LedgerState,
    epoch: EpochId,
) -> Outcome {
    let mut records = Vec::new();
    if state.spent_nullifiers.contains(&p.tx_id) {
        return Outcome::Answer(receipt(
            state,
            true,
            p.tx_id,
            Amount::ZERO,
            "heartbeat check-in already recorded".to_owned(),
        ));
    }
    let expected = heartbeat_ping_digest(chain, &p.owner, p.epoch, &p.salt);
    if expected != p.tx_id
        || !verify_owner_or_guardian_sig_in(
            state,
            &p.owner,
            &p.owner_pubkey,
            false,
            None,
            &p.tx_id,
            &p.sig,
        )
    {
        return Outcome::Answer(receipt(
            state,
            false,
            p.tx_id,
            Amount::ZERO,
            "invalid HeartbeatPing signature".to_owned(),
        ));
    }
    // Bound replay window around current epoch (`-60..=+4` epochs).
    if p.epoch.0 > epoch.0.saturating_add(4) || epoch.0.saturating_sub(p.epoch.0) > 60 {
        return Outcome::Answer(receipt(
            state,
            false,
            p.tx_id,
            Amount::ZERO,
            "HeartbeatPing epoch outside active window".to_owned(),
        ));
    }
    let Some(mut st) = state.legacy_states.get(&p.owner).cloned() else {
        return Outcome::Answer(receipt(
            state,
            false,
            p.tx_id,
            Amount::ZERO,
            "no Heartbeat Legacy Split configured for account".to_owned(),
        ));
    };
    if st.is_finalized() {
        return Outcome::Answer(receipt(
            state,
            false,
            p.tx_id,
            Amount::ZERO,
            "Legacy Split has already finalized".to_owned(),
        ));
    }
    st.last_active_epoch = epoch.0.max(st.last_active_epoch);
    st.claim_started_epoch = None;
    records.push(WalRecord::RecordSpentNullifiers {
        nullifiers: vec![p.tx_id],
    });
    records.push(WalRecord::UpsertLegacyState {
        owner: p.owner,
        state: st,
    });
    Change::receipt(
        records,
        None,
        p.tx_id,
        Amount::ZERO,
        format!("heartbeat recorded at epoch {} (0 XCR fee)", epoch.0),
    )
}

/// Starts the grace countdown of `target_owner`'s plan at `epoch` if its inactivity window has
/// passed. The seal that opens `epoch` does this for every plan due.
pub fn begin_claim(target_owner: &Address, state: &LedgerState, epoch: EpochId) -> Outcome {
    let mut records = Vec::new();
    let claim_id = domain_hash(
        "XCR.LEGACY.BEGIN_CLAIM.V1",
        &[target_owner.as_bytes(), &epoch.0.to_le_bytes()],
    );
    let Some(mut st) = state.legacy_states.get(target_owner).cloned() else {
        return Outcome::Answer(receipt(
            state,
            false,
            claim_id,
            Amount::ZERO,
            "no Legacy Split policy found for account".to_owned(),
        ));
    };
    if st.is_claim_in_grace() {
        return Outcome::Answer(receipt(
            state,
            true,
            claim_id,
            Amount::ZERO,
            "Legacy Split grace countdown already active".to_owned(),
        ));
    }
    if !st.can_start_claim(epoch.0) {
        return Outcome::Answer(receipt(
            state,
            false,
            claim_id,
            Amount::ZERO,
            "inactivity window has not elapsed yet".to_owned(),
        ));
    }
    let grace = st.policy.as_ref().map_or(0, |p| p.grace_epochs);
    st.claim_started_epoch = Some(epoch.0);
    records.push(WalRecord::UpsertLegacyState {
        owner: *target_owner,
        state: st,
    });
    Change::receipt(
        records,
        None,
        claim_id,
        Amount::ZERO,
        format!(
            "started Legacy Split grace window at epoch {} ({grace} epochs for live owner veto)",
            epoch.0
        ),
    )
}

/// Runs a `NodeRpcRequest::CancelLegacyClaim` by the owner or the guardian in force, in the
/// seal of `epoch`: vetoes a claim and restarts the inactivity count.
pub fn cancel_claim(
    chain: &ChainDomain,
    c: &LegacyCancelClaimWire,
    state: &LedgerState,
    ctx: &Ctx,
    epoch: EpochId,
) -> Outcome {
    let mut records = Vec::new();
    if state.spent_nullifiers.contains(&c.tx_id) {
        return Outcome::Answer(receipt(
            state,
            true,
            c.tx_id,
            Amount::ZERO,
            "Legacy Split claim already cancelled".to_owned(),
        ));
    }
    let expected =
        legacy_cancel_claim_digest(chain, &c.owner, c.is_guardian_wots, c.epoch, &c.salt);
    if expected != c.tx_id
        || !owner_or_guardian_authorizes(
            state,
            &c.owner,
            &c.actor_pubkey,
            c.is_guardian_wots,
            &c.tx_id,
            &c.sig,
            ctx,
        )
    {
        return Outcome::Answer(receipt(
            state,
            false,
            c.tx_id,
            Amount::ZERO,
            "invalid owner or Guardian cancel signature".to_owned(),
        ));
    }
    if c.epoch.0 > epoch.0.saturating_add(4) || epoch.0.saturating_sub(c.epoch.0) > 1_440 {
        return Outcome::Answer(receipt(
            state,
            false,
            c.tx_id,
            Amount::ZERO,
            "CancelLegacyClaim epoch outside 24h replay window".to_owned(),
        ));
    }
    let Some(mut st) = state.legacy_states.get(&c.owner).cloned() else {
        return Outcome::Answer(receipt(
            state,
            false,
            c.tx_id,
            Amount::ZERO,
            "no Legacy Split state found".to_owned(),
        ));
    };
    if st.is_finalized() {
        return Outcome::Answer(receipt(
            state,
            false,
            c.tx_id,
            Amount::ZERO,
            "Legacy Split has already finalized".to_owned(),
        ));
    }
    st.last_active_epoch = epoch.0.max(st.last_active_epoch);
    st.claim_started_epoch = None;
    records.push(WalRecord::RecordSpentNullifiers {
        nullifiers: vec![c.tx_id],
    });
    records.push(WalRecord::UpsertLegacyState {
        owner: c.owner,
        state: st,
    });
    let actor_label = if c.is_guardian_wots {
        "Guardian key"
    } else {
        "account key"
    };
    Change::receipt(
        records,
        None,
        c.tx_id,
        Amount::ZERO,
        format!(
            "Legacy Split claim vetoed via {actor_label}; timer reset at epoch {}",
            epoch.0
        ),
    )
}

/// The status of the asker's own plan. The query must be signed by the owner over
/// `(network, epoch, owner)`, for an epoch within [`LEGACY_STATUS_QUERY_EPOCH_SLACK`] of this
/// node's, so nobody but the owner learns whether a living account has a plan, or how far its
/// countdown has run ("Never Inform While Alive").
pub fn own_status(
    chain: &ChainDomain,
    q: &LegacyStatusQueryWire,
    state: &LedgerState,
    epoch: EpochId,
) -> NodeRpcResponse {
    if q.epoch.0.abs_diff(epoch.0) > LEGACY_STATUS_QUERY_EPOCH_SLACK {
        return NodeRpcResponse::Error(format!(
            "Legacy status query for epoch {}, this node is at epoch {}: sign it again",
            q.epoch.0, epoch.0
        ));
    }
    let digest = legacy_status_query_digest(chain, &q.owner, q.epoch);
    if !verify_owner_or_guardian_sig_in(
        state,
        &q.owner,
        &q.owner_pubkey,
        false,
        None,
        &digest,
        &q.sig,
    ) {
        return NodeRpcResponse::Error(
            "Legacy status is answered only to its owner: invalid signature".to_owned(),
        );
    }
    let owner_addr = q.owner;
    let status = match state.legacy_states.get(&owner_addr) {
        Some(st) => LegacyOwnerStatusWire {
            owner: owner_addr,
            has_policy: st.policy.is_some(),
            recipient_count: st.policy.as_ref().map_or(0, |p| p.allocations.len() as u8),
            inactivity_epochs: st.policy.as_ref().map_or(0, |p| p.inactivity_epochs),
            grace_epochs: st.policy.as_ref().map_or(0, |p| p.grace_epochs),
            last_active_epoch: st.last_active_epoch,
            claim_started_epoch: st.claim_started_epoch,
            finalized_epoch: st.finalized_epoch,
            active_epoch: epoch.0,
        },
        None => LegacyOwnerStatusWire {
            owner: owner_addr,
            active_epoch: epoch.0,
            ..LegacyOwnerStatusWire::default()
        },
    };
    NodeRpcResponse::LegacyOwnerStatus(status)
}

/// A page of finalized plans from `start_index`. Strict "Never Inform While Alive" rule: only
/// plans with `finalized_epoch.is_some()` are ever listed.
pub fn finalized_legacies(start_index: u32, state: &LedgerState) -> NodeRpcResponse {
    let finalized = state.finalized_legacies();
    let total_finalized = finalized.len().min(u32::MAX as usize) as u32;
    let start = (start_index as usize).min(finalized.len());
    let entries = finalized_legacy_page(finalized.into_iter().skip(start).filter_map(|st| {
        let (Some(fin_ep), Some(pol)) = (st.finalized_epoch, &st.policy) else {
            return None;
        };
        Some(FinalizedLegacyEntryWire {
            deceased_owner: pol.owner,
            finalized_epoch: fin_ep,
            pool_owner_commitment: pol.pool_owner_commitment,
            allocations: pol.allocations.clone(),
        })
    }));
    NodeRpcResponse::FinalizedLegacyPage {
        total_finalized,
        start_index: start as u32,
        entries,
    }
}

/// One page of finalized legacies, taken from the front of `entries`: at most
/// [`MAX_FINALIZED_LEGACY_PAGE`] of them and at most [`MAX_FINALIZED_LEGACY_PAGE_BYTES`], so
/// the reply always fits one packet. A page always holds its first entry, so a reader that
/// asks again from where the page ended always moves forward.
pub fn finalized_legacy_page(
    entries: impl Iterator<Item = FinalizedLegacyEntryWire>,
) -> Vec<FinalizedLegacyEntryWire> {
    let mut page = Vec::new();
    let mut used = 0usize;
    for entry in entries.take(MAX_FINALIZED_LEGACY_PAGE) {
        used += entry.wire_len();
        if !page.is_empty() && used > MAX_FINALIZED_LEGACY_PAGE_BYTES {
            break;
        }
        page.push(entry);
    }
    page
}
