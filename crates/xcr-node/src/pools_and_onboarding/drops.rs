// SPDX-License-Identifier: Apache-2.0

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
        secret_hash,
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
            secret_hash,
            *expiry_unix,
            *fee,
        );
        if expected != *drop_id
            || !verify_gift_or_burn_sig(creator_pubkey, creator, drop_id, sig65)
            || each_amount.is_zero()
            || !(1..=100).contains(max_claims)
            || *fee < min_fee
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
        let fs = FeeSplit::compute(*fee);
        *unsettled_fee_bits = unsettled_fee_bits.saturating_add(fs.worker_reward.bits() as i64);
        ledger.append_nosync(WalRecord::UpsertHeldGiftOrBurn {
            tx_id: *drop_id,
            held_payment: None,
            drop_entry: Some(StoredDrop {
                drop_id: *drop_id,
                creator: *creator,
                each_amount: *each_amount,
                remaining_claims: *max_claims,
                secret_hash: *secret_hash,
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

pub(super) fn handle_claim_or_reclaim_drop(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { now_unix, .. } = *ctx;
    let NodeRpcRequest::ClaimOrReclaimDrop {
        drop_id,
        actor,
        actor_pubkey,
        drop_secret,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        let claim_tx = domain_hash(
            "XCR.DROP.CLAIM_TX.V1",
            &[drop_id.as_bytes(), actor.as_bytes()],
        );
        if ledger.spent_nullifiers.contains(&claim_tx) {
            return Ok((
                already_ok(ledger, claim_tx, Amount::ZERO, "drop claimed"),
                false,
            ));
        }
        if actor_pubkey.to_address() != *actor {
            return Ok((reject(ledger, claim_tx, "actor pubkey mismatch"), false));
        }
        let Some(mut rp) = ledger.drops.get(drop_id).cloned() else {
            return Ok((reject(ledger, *drop_id, "drop not found or empty"), false));
        };
        if rp.remaining_claims == 0 {
            return Ok((reject(ledger, *drop_id, "drop fully claimed"), false));
        }
        let (payout, onboard, pocket_updates, msg) =
            if drop_secret_hash(drop_secret) == rp.secret_hash {
                if rp.claimants.contains(actor) {
                    return Ok((
                        reject(ledger, *drop_id, "Pocket already claimed this drop"),
                        false,
                    ));
                }
                let each = rp.each_amount;
                rp.remaining_claims -= 1;
                rp.claimants.push(*actor);
                let rem = rp.remaining_claims;
                if let Some(sp) = ledger.pockets.get(actor) {
                    (
                        each,
                        None,
                        vec![(*actor, sp.state.balance.saturating_add(each))],
                        format!(
                            "claimed {} from drop ({rem} claims remaining)",
                            each.format_symbolic()
                        ),
                    )
                } else {
                    let st = PocketState::new(each, xcr_types::DEFAULT_POCKET_DAILY_LIMIT);
                    (
                        each,
                        Some((*actor, *actor_pubkey, st)),
                        Vec::new(),
                        format!(
                            "auto-onboarded Pocket & claimed {} ({rem} claims remaining)",
                            each.format_symbolic()
                        ),
                    )
                }
            } else if *actor == rp.creator && now_unix >= rp.expiry_unix {
                let refund = Amount::from_bits(
                    rp.each_amount
                        .bits()
                        .saturating_mul(rp.remaining_claims as u64),
                );
                let Some(cur) = ledger.pockets.get(actor).map(|p| p.state.balance) else {
                    return Ok((
                        reject(
                            ledger,
                            *drop_id,
                            "the creator has no Pocket to be refunded into",
                        ),
                        false,
                    ));
                };
                rp.remaining_claims = 0;
                (
                    refund,
                    None,
                    vec![(*actor, cur.saturating_add(refund))],
                    format!(
                        "reclaimed {} left in expired drop",
                        refund.format_symbolic()
                    ),
                )
            } else {
                return Ok((reject(ledger, *drop_id, "invalid drop secret"), false));
            };

        ledger.append_nosync(WalRecord::UpsertHeldGiftOrBurn {
            tx_id: claim_tx,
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
                contract_id: *drop_id,
                amount: payout,
                new_state_root: ledger.state_merkle_root(),
                message: msg,
            },
            true,
        ))
    }
}
