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

//! Deeds and endorsements: issue, transfer, revoke and look up.

use super::*;
use xcr_types::ChainDomain;

pub(super) fn handle_get_deeds_and_endorsements(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _unsettled_fee_bits: &mut i64,
) -> io::Result<(NodeRpcResponse, bool)> {
    let NodeRpcRequest::GetDeedsAndEndorsements {
        owner_or_subject,
        lane_id,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        let next_lane_seq = owner_or_subject
            .and_then(|o| ledger.lane_nonces.get(&(o, *lane_id)).copied())
            .unwrap_or(0);
        let deeds = ledger
            .deeds
            .values()
            .filter(|a| owner_or_subject.is_none_or(|o| a.owner == o))
            .take(32)
            .map(|a| {
                (
                    a.deed_id,
                    a.issuer,
                    a.owner,
                    a.collection.clone(),
                    a.title.clone(),
                    a.content_hash,
                )
            })
            .collect();
        let endorsements = ledger
            .endorsements
            .values()
            .filter(|att| owner_or_subject.is_none_or(|s| att.subject == s || att.endorser == s))
            .take(32)
            .map(|att| {
                (
                    att.endorsement_id,
                    att.endorser,
                    att.subject,
                    att.schema.clone(),
                    att.claim_commitment,
                    att.expiry_unix,
                    att.revoked,
                )
            })
            .collect();
        Ok((
            NodeRpcResponse::LaneAndDeedSnapshot {
                next_lane_seq,
                deeds,
                endorsements,
            },
            false,
        ))
    }
}

/// One deed or endorsement by id, for checking a deed someone offers you or an endorsement
/// someone shows you. Read-only.
pub(super) fn lookup_deed_or_endorsement(
    ledger: &PersistentLedger,
    id: &Hash32,
) -> NodeRpcResponse {
    let deeds = ledger
        .deeds
        .get(id)
        .map(|a| {
            (
                a.deed_id,
                a.issuer,
                a.owner,
                a.collection.clone(),
                a.title.clone(),
                a.content_hash,
            )
        })
        .into_iter()
        .collect();
    let endorsements = ledger
        .endorsements
        .get(id)
        .map(|att| {
            (
                att.endorsement_id,
                att.endorser,
                att.subject,
                att.schema.clone(),
                att.claim_commitment,
                att.expiry_unix,
                att.revoked,
            )
        })
        .into_iter()
        .collect();
    NodeRpcResponse::LaneAndDeedSnapshot {
        next_lane_seq: 0,
        deeds,
        endorsements,
    }
}

/// An account's deposit filter. A filter set to "no minimum, no allowlist" is reported as
/// inactive, since it refuses nothing: that is how a filter is cleared.
pub(super) fn deposit_filter_record(ledger: &PersistentLedger, owner: &Address) -> NodeRpcResponse {
    match ledger.deposit_filters.get(owner) {
        Some(f) => NodeRpcResponse::DepositFilterRecord {
            owner: *owner,
            active: !f.min_deposit.is_zero() || f.strict_allowlist_only,
            min_deposit: f.min_deposit,
            strict_allowlist_only: f.strict_allowlist_only,
            allowlist: f.allowlist.clone(),
        },
        None => NodeRpcResponse::DepositFilterRecord {
            owner: *owner,
            active: false,
            min_deposit: Amount::ZERO,
            strict_allowlist_only: false,
            allowlist: Vec::new(),
        },
    }
}

pub(super) fn handle_issue_or_transfer_deed(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { min_fee, .. } = *ctx;
    let NodeRpcRequest::IssueOrTransferDeed {
        is_transfer,
        tx_id,
        deed_id,
        actor,
        actor_pubkey,
        recipient,
        collection,
        title,
        content_hash,
        fee,
        salt,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        if ledger.spent_nullifiers.contains(tx_id) {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: *deed_id,
                    amount: Amount::ZERO,
                    new_state_root: ledger.state_merkle_root(),
                    message: "deed op already finalized".to_owned(),
                },
                false,
            ));
        }
        if *fee < min_fee || !ledger.pockets.contains_key(recipient) {
            return Ok((reject(ledger, *tx_id, "invalid fee or recipient"), false));
        }
        let Some(cur_bal) = ledger.pockets.get(actor).map(|p| p.state.balance) else {
            return Ok((reject(ledger, *tx_id, "actor Pocket not found"), false));
        };
        let Some(new_bal) = cur_bal.checked_sub(*fee) else {
            return Ok((reject(ledger, *tx_id, "insufficient fee balance"), false));
        };

        let stored_art = if !*is_transfer {
            if ledger.deeds.contains_key(deed_id) {
                return Ok((reject(ledger, *deed_id, "deed already minted"), false));
            }
            let expected = deed_issue_digest(
                chain,
                actor,
                recipient,
                collection,
                title,
                content_hash,
                *fee,
                salt,
            );
            if expected != *deed_id
                || *tx_id != *deed_id
                || collection.is_empty()
                || title.is_empty()
                || !verify_deed_or_endorsement_sig(actor_pubkey, actor, deed_id, sig65)
            {
                return Ok((reject(ledger, *deed_id, "invalid deed mint"), false));
            }
            StoredDeed {
                deed_id: *deed_id,
                issuer: *actor,
                owner: *recipient,
                collection: collection.clone(),
                title: title.clone(),
                content_hash: *content_hash,
            }
        } else {
            let Some(mut cur_art) = ledger.deeds.get(deed_id).cloned() else {
                return Ok((reject(ledger, *deed_id, "deed not found"), false));
            };
            let expected = deed_transfer_digest(chain, deed_id, actor, recipient, *fee, salt);
            if cur_art.owner != *actor
                || expected != *tx_id
                || !verify_deed_or_endorsement_sig(actor_pubkey, actor, tx_id, sig65)
            {
                return Ok((reject(ledger, *tx_id, "invalid deed transfer"), false));
            }
            cur_art.owner = *recipient;
            cur_art
        };

        let fs = crate::charge_split(ctx.supply_floor_bps, *fee);
        crate::add_unsettled_fee(unsettled_fee_bits, &fs);
        let art_title = stored_art.title.clone();
        ledger.append_nosync(WalRecord::UpsertDeedOrEndorsement {
            tx_id: *tx_id,
            deed: Some(stored_art),
            endorsement: None,
            pocket_updates: vec![(*actor, new_bal)],
            fee_burned: fs.burned,
        })?;
        ledger.flush_wal()?;
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *deed_id,
                amount: Amount::ZERO,
                new_state_root: ledger.state_merkle_root(),
                message: format!(
                    "1-of-1 bearer deed `{art_title}` owned by {}",
                    recipient.short_hex()
                ),
            },
            true,
        ))
    }
}

pub(super) fn handle_issue_or_revoke_endorsement(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { min_fee, .. } = *ctx;
    let NodeRpcRequest::IssueOrRevokeEndorsement {
        is_revoke,
        tx_id,
        endorsement_id,
        endorser,
        endorser_pubkey,
        subject,
        schema,
        claim_commitment,
        expiry_unix,
        fee,
        salt,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        if ledger.spent_nullifiers.contains(tx_id) {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: *endorsement_id,
                    amount: Amount::ZERO,
                    new_state_root: ledger.state_merkle_root(),
                    message: "endorsement op already finalized".to_owned(),
                },
                false,
            ));
        }
        if *is_revoke {
            let Some(mut cur_att) = ledger.endorsements.get(endorsement_id).cloned() else {
                return Ok((
                    reject(ledger, *endorsement_id, "endorsement not found"),
                    false,
                ));
            };
            if cur_att.revoked {
                return Ok((
                    NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        contract_id: *endorsement_id,
                        amount: Amount::ZERO,
                        new_state_root: ledger.state_merkle_root(),
                        message: "endorsement already revoked".to_owned(),
                    },
                    false,
                ));
            }
            let expected = endorsement_revoke_digest(chain, endorser, endorsement_id);
            if cur_att.endorser != *endorser
                || expected != *tx_id
                || !verify_deed_or_endorsement_sig(endorser_pubkey, endorser, tx_id, sig65)
            {
                return Ok((
                    reject(ledger, *endorsement_id, "invalid endorsement revoke sig"),
                    false,
                ));
            }
            cur_att.revoked = true;
            ledger.append_nosync(WalRecord::UpsertDeedOrEndorsement {
                tx_id: *tx_id,
                deed: None,
                endorsement: Some(cur_att),
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })?;
            ledger.flush_wal()?;
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: *endorsement_id,
                    amount: Amount::ZERO,
                    new_state_root: ledger.state_merkle_root(),
                    message: "zero-PII endorsement revoked in 1-RTT".to_owned(),
                },
                true,
            ));
        }

        let expected = endorsement_issue_digest(
            chain,
            endorser,
            subject,
            schema,
            claim_commitment,
            *expiry_unix,
            *fee,
            salt,
        );
        if ledger.endorsements.contains_key(endorsement_id)
            || expected != *endorsement_id
            || *tx_id != *endorsement_id
            || schema.is_empty()
            || *fee < min_fee
            || !verify_deed_or_endorsement_sig(endorser_pubkey, endorser, endorsement_id, sig65)
        {
            return Ok((
                reject(ledger, *endorsement_id, "invalid endorsement issue"),
                false,
            ));
        }
        let Some(cur_bal) = ledger.pockets.get(endorser).map(|p| p.state.balance) else {
            return Ok((
                reject(ledger, *endorsement_id, "endorser Pocket not found"),
                false,
            ));
        };
        let Some(new_bal) = cur_bal.checked_sub(*fee) else {
            return Ok((reject(ledger, *endorsement_id, "insufficient fee"), false));
        };
        let fs = crate::charge_split(ctx.supply_floor_bps, *fee);
        crate::add_unsettled_fee(unsettled_fee_bits, &fs);
        ledger.append_nosync(WalRecord::UpsertDeedOrEndorsement {
            tx_id: *tx_id,
            deed: None,
            endorsement: Some(StoredEndorsement {
                endorsement_id: *endorsement_id,
                endorser: *endorser,
                subject: *subject,
                schema: schema.clone(),
                claim_commitment: *claim_commitment,
                expiry_unix: *expiry_unix,
                revoked: false,
            }),
            pocket_updates: vec![(*endorser, new_bal)],
            fee_burned: fs.burned,
        })?;
        ledger.flush_wal()?;
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *endorsement_id,
                amount: Amount::ZERO,
                new_state_root: ledger.state_merkle_root(),
                message: format!("issued endorsement `{schema}` for {}", subject.short_hex()),
            },
            true,
        ))
    }
}
