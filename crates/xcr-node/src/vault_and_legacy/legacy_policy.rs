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

//! Legacy (inheritance) policy: setting it, owner check-ins, and starting or cancelling a claim.

use super::*;
use xcr_types::ChainDomain;

pub(super) fn touch_owner_liveness(
    ledger: &mut PersistentLedger,
    owner: &Address,
    active_epoch: EpochId,
) -> io::Result<()> {
    if let Some(mut st) = ledger.legacy_states.get(owner).cloned()
        && st.record_heartbeat(active_epoch.0)
    {
        ledger.append_nosync(WalRecord::UpsertLegacyState {
            owner: *owner,
            state: st,
        })?;
    }
    Ok(())
}

pub(super) fn handle_set_legacy_policy(
    chain: &ChainDomain,
    s: &LegacySetPolicyWire,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    active_epoch: EpochId,
    rules: &ProtocolRules,
) -> io::Result<(NodeRpcResponse, bool)> {
    if ledger.spent_nullifiers.contains(&s.tx_id) {
        return Ok((
            receipt(
                ledger,
                true,
                s.tx_id,
                Amount::ZERO,
                "Legacy Split policy update already recorded".to_owned(),
            ),
            false,
        ));
    }
    let expected =
        legacy_set_policy_digest(chain, &s.owner, s.clear, s.policy.as_ref(), s.fee, &s.salt);
    if expected != s.tx_id
        || !verify_owner_or_guardian_sig(&s.owner, &s.owner_pubkey, false, None, &s.tx_id, &s.sig)
    {
        return Ok((
            receipt(
                ledger,
                false,
                s.tx_id,
                Amount::ZERO,
                "invalid Legacy Split policy signature".to_owned(),
            ),
            false,
        ));
    }
    if ledger
        .legacy_states
        .get(&s.owner)
        .is_some_and(StoredLegacyState::is_finalized)
    {
        return Ok((
            receipt(
                ledger,
                false,
                s.tx_id,
                Amount::ZERO,
                "estate Legacy Split has already finalized".to_owned(),
            ),
            false,
        ));
    }
    if s.fee.bits() < rules.min_base_fee_bits {
        return Ok((
            receipt(
                ledger,
                false,
                s.tx_id,
                Amount::ZERO,
                "fee below network minimum".to_owned(),
            ),
            false,
        ));
    }
    let next_policy = if s.clear {
        None
    } else {
        let Some(pol) = s.policy.clone() else {
            return Ok((
                receipt(
                    ledger,
                    false,
                    s.tx_id,
                    Amount::ZERO,
                    "missing LegacySplitPolicy payload".to_owned(),
                ),
                false,
            ));
        };
        if pol.owner != s.owner {
            return Ok((
                receipt(
                    ledger,
                    false,
                    s.tx_id,
                    Amount::ZERO,
                    "policy owner does not match signer".to_owned(),
                ),
                false,
            ));
        }
        if let Err(err) = pol.validate(
            rules.legacy_window.min_inactivity_epochs,
            rules.legacy_window.max_inactivity_epochs,
            rules.legacy_window.min_grace_epochs,
            rules.legacy_window.max_grace_epochs,
        ) {
            return Ok((
                receipt(
                    ledger,
                    false,
                    s.tx_id,
                    Amount::ZERO,
                    format!("invalid LegacySplitPolicy: {err}"),
                ),
                false,
            ));
        }
        Some(pol)
    };

    let Some(pocket_bal) = ledger.pockets.get(&s.owner).map(|p| p.state.balance) else {
        return Ok((
            receipt(
                ledger,
                false,
                s.tx_id,
                Amount::ZERO,
                "owner Pocket not found".to_owned(),
            ),
            false,
        ));
    };
    let Some(new_pocket_bal) = pocket_bal.checked_sub(s.fee) else {
        return Ok((
            receipt(
                ledger,
                false,
                s.tx_id,
                Amount::ZERO,
                "insufficient Pocket balance for fee".to_owned(),
            ),
            false,
        ));
    };

    let fs = crate::charge_split(rules.supply_floor_bps, s.fee);
    crate::add_unsettled_fee(unsettled_fee_bits, &fs);
    ledger.append_nosync(WalRecord::UpsertPriceOrFreeTransfer {
        tx_id: s.tx_id,
        oracle_report: None,
        free_slot: None,
        pocket_updates: vec![(s.owner, new_pocket_bal)],
        fee_burned: fs.burned,
    })?;
    let count = next_policy.as_ref().map_or(0, |p| p.allocations.len());
    let state = StoredLegacyState::new(next_policy, active_epoch.0);
    ledger.append_nosync(WalRecord::UpsertLegacyState {
        owner: s.owner,
        state,
    })?;

    let msg = if s.clear {
        "cleared Heartbeat Legacy Split plan".to_owned()
    } else {
        format!(
            "configured Heartbeat Legacy Split plan ({count} stealth-blinded recipient(s), 100.00%)"
        )
    };
    Ok((receipt(ledger, true, s.tx_id, Amount::ZERO, msg), true))
}

pub(super) fn handle_heartbeat_ping(
    chain: &ChainDomain,
    p: &HeartbeatPingWire,
    ledger: &mut PersistentLedger,
    active_epoch: EpochId,
) -> io::Result<(NodeRpcResponse, bool)> {
    if ledger.spent_nullifiers.contains(&p.tx_id) {
        return Ok((
            receipt(
                ledger,
                true,
                p.tx_id,
                Amount::ZERO,
                "heartbeat check-in already recorded".to_owned(),
            ),
            false,
        ));
    }
    let expected = heartbeat_ping_digest(chain, &p.owner, p.epoch, &p.salt);
    if expected != p.tx_id
        || !verify_owner_or_guardian_sig(&p.owner, &p.owner_pubkey, false, None, &p.tx_id, &p.sig)
    {
        return Ok((
            receipt(
                ledger,
                false,
                p.tx_id,
                Amount::ZERO,
                "invalid HeartbeatPing signature".to_owned(),
            ),
            false,
        ));
    }
    // Bound replay window around current epoch (`-60..=+4` epochs).
    if p.epoch.0 > active_epoch.0.saturating_add(4) || active_epoch.0.saturating_sub(p.epoch.0) > 60
    {
        return Ok((
            receipt(
                ledger,
                false,
                p.tx_id,
                Amount::ZERO,
                "HeartbeatPing epoch outside active window".to_owned(),
            ),
            false,
        ));
    }
    let Some(mut st) = ledger.legacy_states.get(&p.owner).cloned() else {
        return Ok((
            receipt(
                ledger,
                false,
                p.tx_id,
                Amount::ZERO,
                "no Heartbeat Legacy Split configured for account".to_owned(),
            ),
            false,
        ));
    };
    if st.is_finalized() {
        return Ok((
            receipt(
                ledger,
                false,
                p.tx_id,
                Amount::ZERO,
                "Legacy Split has already finalized".to_owned(),
            ),
            false,
        ));
    }
    st.last_active_epoch = active_epoch.0.max(st.last_active_epoch);
    st.claim_started_epoch = None;
    ledger.append_nosync(WalRecord::RecordSpentNullifiers {
        nullifiers: vec![p.tx_id],
    })?;
    ledger.append_nosync(WalRecord::UpsertLegacyState {
        owner: p.owner,
        state: st,
    })?;
    Ok((
        receipt(
            ledger,
            true,
            p.tx_id,
            Amount::ZERO,
            format!("heartbeat recorded at epoch {} (0 XCR fee)", active_epoch.0),
        ),
        true,
    ))
}

pub(super) fn handle_begin_legacy_claim(
    target_owner: &Address,
    ledger: &mut PersistentLedger,
    active_epoch: EpochId,
) -> io::Result<(NodeRpcResponse, bool)> {
    let claim_id = domain_hash(
        "XCR.LEGACY.BEGIN_CLAIM.V1",
        &[target_owner.as_bytes(), &active_epoch.0.to_le_bytes()],
    );
    let Some(mut st) = ledger.legacy_states.get(target_owner).cloned() else {
        return Ok((
            receipt(
                ledger,
                false,
                claim_id,
                Amount::ZERO,
                "no Legacy Split policy found for account".to_owned(),
            ),
            false,
        ));
    };
    if st.is_claim_in_grace() {
        return Ok((
            receipt(
                ledger,
                true,
                claim_id,
                Amount::ZERO,
                "Legacy Split grace countdown already active".to_owned(),
            ),
            false,
        ));
    }
    if !st.can_start_claim(active_epoch.0) {
        return Ok((
            receipt(
                ledger,
                false,
                claim_id,
                Amount::ZERO,
                "inactivity window has not elapsed yet".to_owned(),
            ),
            false,
        ));
    }
    let grace = st.policy.as_ref().map_or(0, |p| p.grace_epochs);
    st.claim_started_epoch = Some(active_epoch.0);
    ledger.append_nosync(WalRecord::UpsertLegacyState {
        owner: *target_owner,
        state: st,
    })?;
    Ok((
        receipt(
            ledger,
            true,
            claim_id,
            Amount::ZERO,
            format!(
                "started Legacy Split grace window at epoch {} ({grace} epochs for live owner veto)",
                active_epoch.0
            ),
        ),
        true,
    ))
}

pub(super) fn handle_cancel_legacy_claim(
    chain: &ChainDomain,
    c: &LegacyCancelClaimWire,
    ledger: &mut PersistentLedger,
    active_epoch: EpochId,
    now_unix: u64,
    rules: &ProtocolRules,
) -> io::Result<(NodeRpcResponse, bool)> {
    if ledger.spent_nullifiers.contains(&c.tx_id) {
        return Ok((
            receipt(
                ledger,
                true,
                c.tx_id,
                Amount::ZERO,
                "Legacy Split claim already cancelled".to_owned(),
            ),
            false,
        ));
    }
    let expected =
        legacy_cancel_claim_digest(chain, &c.owner, c.is_guardian_wots, c.epoch, &c.salt);
    if expected != c.tx_id
        || !owner_or_guardian_authorizes(
            ledger,
            &c.owner,
            &c.actor_pubkey,
            c.is_guardian_wots,
            &c.tx_id,
            &c.sig,
            now_unix,
            rules,
        )
    {
        return Ok((
            receipt(
                ledger,
                false,
                c.tx_id,
                Amount::ZERO,
                "invalid owner or Guardian cancel signature".to_owned(),
            ),
            false,
        ));
    }
    if c.epoch.0 > active_epoch.0.saturating_add(4)
        || active_epoch.0.saturating_sub(c.epoch.0) > 1_440
    {
        return Ok((
            receipt(
                ledger,
                false,
                c.tx_id,
                Amount::ZERO,
                "CancelLegacyClaim epoch outside 24h replay window".to_owned(),
            ),
            false,
        ));
    }
    let Some(mut st) = ledger.legacy_states.get(&c.owner).cloned() else {
        return Ok((
            receipt(
                ledger,
                false,
                c.tx_id,
                Amount::ZERO,
                "no Legacy Split state found".to_owned(),
            ),
            false,
        ));
    };
    if st.is_finalized() {
        return Ok((
            receipt(
                ledger,
                false,
                c.tx_id,
                Amount::ZERO,
                "Legacy Split has already finalized".to_owned(),
            ),
            false,
        ));
    }
    st.last_active_epoch = active_epoch.0.max(st.last_active_epoch);
    st.claim_started_epoch = None;
    ledger.append_nosync(WalRecord::RecordSpentNullifiers {
        nullifiers: vec![c.tx_id],
    })?;
    ledger.append_nosync(WalRecord::UpsertLegacyState {
        owner: c.owner,
        state: st,
    })?;
    let actor_label = if c.is_guardian_wots {
        "Guardian key"
    } else {
        "account key"
    };
    Ok((
        receipt(
            ledger,
            true,
            c.tx_id,
            Amount::ZERO,
            format!(
                "Legacy Split claim vetoed via {actor_label}; timer reset at epoch {}",
                active_epoch.0
            ),
        ),
        true,
    ))
}
