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

//! Limited keys: spending within an owner's grant, revoking it, and reading its state.

use super::*;
use xcr_types::ChainDomain;

/// Most an uncovered limited-key spend may pay in fees, as a multiple of the minimum fee.
pub(super) const LIMITED_KEY_MAX_FEE_MULTIPLE: u64 = 4;

/// Answers `GetLimitedKeyStates`: how much of each limited key has been spent and whether it
/// was revoked. Read-only. A key the ledger has never seen reports nothing spent.
pub fn limited_key_states(ledger: &PersistentLedger, session_ids: &[Hash32]) -> NodeRpcResponse {
    let states = session_ids
        .iter()
        .take(xcr_net::MAX_LIMITED_KEY_QUERY)
        .map(|id| match ledger.session_states.get(id) {
            Some(s) => (*id, s.cumulative_spent, s.revoked),
            None => (*id, Amount::ZERO, false),
        })
        .collect();
    NodeRpcResponse::LimitedKeyStates { states }
}

pub(super) fn handle_execute_limited_key(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx {
        now_unix, min_fee, ..
    } = *ctx;
    let NodeRpcRequest::ExecuteLimitedKey {
        is_revoke,
        grant_bytes,
        session_id,
        spend_id,
        recipient,
        amount,
        fee,
        spend_salt,
        actor_pubkey,
        actor_sig65,
        sponsor,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        let Some(grant) = LimitedKeyGrant::from_bytes(chain, grant_bytes) else {
            return Ok((
                reject(ledger, *session_id, "invalid LimitedKeyGrant"),
                false,
            ));
        };
        if grant.session_id != *session_id {
            return Ok((reject(ledger, *session_id, "session_id mismatch"), false));
        }
        let Some(actor_sig) = Signature::from_bytes(actor_sig65) else {
            return Ok((reject(ledger, *session_id, "malformed signature"), false));
        };
        let cur_state =
            ledger
                .session_states
                .get(session_id)
                .cloned()
                .unwrap_or(StoredSessionState {
                    session_id: *session_id,
                    cumulative_spent: Amount::ZERO,
                    revoked: false,
                });

        if *is_revoke {
            if cur_state.revoked {
                return Ok((
                    NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        contract_id: *session_id,
                        amount: Amount::ZERO,
                        new_state_root: ledger.state_merkle_root(),
                        message: "limited key already revoked".to_owned(),
                    },
                    false,
                ));
            }
            if actor_pubkey.to_address() != grant.owner
                || !actor_pubkey.verify(
                    limited_key_revoke_digest(chain, session_id).as_bytes(),
                    &actor_sig,
                )
            {
                return Ok((
                    reject(
                        ledger,
                        *session_id,
                        "only Pocket owner can revoke limited key",
                    ),
                    false,
                ));
            }
            let mut rev = cur_state;
            rev.revoked = true;
            let rev_tx = limited_key_revoke_digest(chain, session_id);
            ledger.append_nosync(WalRecord::UpsertSessionState {
                tx_id: rev_tx,
                state: rev,
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })?;
            ledger.flush_wal()?;
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: *session_id,
                    amount: Amount::ZERO,
                    new_state_root: ledger.state_merkle_root(),
                    message: "limited key revoked in 1-RTT".to_owned(),
                },
                true,
            ));
        }

        if ledger.spent_nullifiers.contains(spend_id) {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    contract_id: *spend_id,
                    amount: *amount,
                    new_state_root: ledger.state_merkle_root(),
                    message: "session spend already finalized".to_owned(),
                },
                false,
            ));
        }
        // The owner may have changed the cap and end date since issuing the key.
        let (max_spend, expiry_unix) = crate::guardian_and_family::effective_limits(ledger, &grant);
        if cur_state.revoked || now_unix > expiry_unix {
            return Ok((
                reject(ledger, *spend_id, "limited key revoked or expired"),
                false,
            ));
        }
        if let Some(allowed) = grant.allowed_recipient
            && allowed != *recipient
        {
            return Ok((
                reject(ledger, *spend_id, "recipient violates session policy"),
                false,
            ));
        }
        let expected_spend =
            limited_key_spend_digest(chain, session_id, recipient, *amount, spend_salt);
        if amount.is_zero()
            || *fee < min_fee
            || *actor_pubkey != grant.session_pubkey
            || expected_spend != *spend_id
            || !actor_pubkey.verify(expected_spend.as_bytes(), &actor_sig)
        {
            return Ok((
                reject(ledger, *spend_id, "invalid limited key spend signature"),
                false,
            ));
        }
        // The key's signature doesn't cover the fee, so whoever relays a spend could pick it.
        // Unless someone covers it (their signature binds the fee), the fee comes out of the
        // key's limit and may be at most a few times the minimum. Otherwise a relayer could
        // charge the owner any fee, outside the limit they agreed to.
        if sponsor.is_none()
            && fee.bits() > min_fee.bits().saturating_mul(LIMITED_KEY_MAX_FEE_MULTIPLE)
        {
            return Ok((
                reject(ledger, *spend_id, "limited key spend fee too high"),
                false,
            ));
        }
        let charged = if sponsor.is_some() {
            Some(*amount)
        } else {
            amount.checked_add(*fee)
        };
        let Some(new_cum) = charged.and_then(|c| cur_state.cumulative_spent.checked_add(c)) else {
            return Ok((
                reject(ledger, *spend_id, "cumulative spend overflow"),
                false,
            ));
        };
        if new_cum > max_spend {
            return Ok((
                reject(ledger, *spend_id, "exceeds limited key max_spend allowance"),
                false,
            ));
        }
        if !ledger.pockets.contains_key(recipient) {
            return Ok((
                reject(ledger, *spend_id, "recipient Pocket not found"),
                false,
            ));
        }

        let mut bal_map: BTreeMap<xcr_types::Address, Amount> = BTreeMap::new();
        let Some(owner_cur) = ledger.pockets.get(&grant.owner).map(|p| p.state.balance) else {
            return Ok((reject(ledger, *spend_id, "owner Pocket not found"), false));
        };

        if let Some((sp_addr, sp_pk, sp_sig_bytes)) = sponsor {
            let Some(sp_sig) = Signature::from_bytes(sp_sig_bytes) else {
                return Ok((reject(ledger, *spend_id, "malformed sponsor sig"), false));
            };
            if sp_pk.to_address() != *sp_addr
                || !sp_pk.verify(
                    covered_fee_digest(chain, spend_id, *fee).as_bytes(),
                    &sp_sig,
                )
            {
                return Ok((
                    reject(ledger, *spend_id, "invalid covered-fee signature"),
                    false,
                ));
            }
            let Some(new_owner_bal) = owner_cur.checked_sub(*amount) else {
                return Ok((
                    reject(ledger, *spend_id, "insufficient owner balance"),
                    false,
                ));
            };
            bal_map.insert(grant.owner, new_owner_bal);
            let sp_cur = bal_map
                .get(sp_addr)
                .copied()
                .or_else(|| ledger.pockets.get(sp_addr).map(|p| p.state.balance))
                .unwrap_or(Amount::ZERO);
            let Some(new_sp_bal) = sp_cur.checked_sub(*fee) else {
                return Ok((
                    reject(ledger, *spend_id, "fee coverer has insufficient balance"),
                    false,
                ));
            };
            bal_map.insert(*sp_addr, new_sp_bal);
        } else {
            let Some(tot) = amount.checked_add(*fee) else {
                return Ok((reject(ledger, *spend_id, "overflow"), false));
            };
            let Some(new_owner_bal) = owner_cur.checked_sub(tot) else {
                return Ok((
                    reject(ledger, *spend_id, "insufficient owner balance"),
                    false,
                ));
            };
            bal_map.insert(grant.owner, new_owner_bal);
        }

        let held = bal_map
            .get(recipient)
            .copied()
            .or_else(|| ledger.pockets.get(recipient).map(|p| p.state.balance));
        let Some(rcv_cur) = held else {
            return Ok((
                reject(
                    ledger,
                    *spend_id,
                    "the recipient has no Pocket to be paid into",
                ),
                false,
            ));
        };
        bal_map.insert(*recipient, rcv_cur.saturating_add(*amount));

        let fs = crate::charge_split(ctx.supply_floor_bps, *fee);
        crate::add_unsettled_fee(unsettled_fee_bits, &fs);
        ledger.append_nosync(WalRecord::UpsertSessionState {
            tx_id: *spend_id,
            state: StoredSessionState {
                session_id: *session_id,
                cumulative_spent: new_cum,
                revoked: false,
            },
            pocket_updates: bal_map.into_iter().collect(),
            fee_burned: fs.burned,
        })?;
        // A note of the payment, so the key's owner can see what it was spent on.
        ledger.append_nosync(WalRecord::LimitedKeySpendNote(
            xcr_storage::StoredLimitedKeySpend {
                session_id: *session_id,
                spend_id: *spend_id,
                recipient: *recipient,
                amount: *amount,
                fee: if sponsor.is_some() {
                    Amount::ZERO
                } else {
                    *fee
                },
                unix: now_unix,
            },
        ))?;
        ledger.flush_wal()?;
        let sponsored_tag = if sponsor.is_some() {
            " [fee covered]"
        } else {
            ""
        };
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *spend_id,
                amount: *amount,
                new_state_root: ledger.state_merkle_root(),
                message: format!(
                    "scoped session spend settled ({} / {} used){sponsored_tag}",
                    new_cum.format_symbolic(),
                    max_spend.format_symbolic()
                ),
            },
            true,
        ))
    }
}
