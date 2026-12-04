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

//! Script vaults: lock funds under a script and spend them with a witness.

use super::*;
use xcr_types::ChainDomain;

pub(super) fn handle_lock_script_vault(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { min_fee, .. } = *ctx;
    let NodeRpcRequest::LockScriptVault {
        vault_id,
        depositor,
        depositor_pubkey,
        script_hash,
        amount,
        fee,
        salt,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        if ledger.script_vaults.contains_key(vault_id) {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: *vault_id,
                    amount: *amount,
                    new_state_root: ledger.state_merkle_root(),
                    message: "CredScript vault already locked".to_owned(),
                },
                false,
            ));
        }
        if ledger.spent_nullifiers.contains(&opened_marker(vault_id)) {
            return Ok((
                reject(
                    ledger,
                    *vault_id,
                    "this vault was locked before and has since been spent",
                ),
                false,
            ));
        }
        let expected_id =
            script_vault_lock_digest(chain, depositor, script_hash, *amount, *fee, salt);
        let sig_ok = Signature::from_bytes(sig65)
            .is_some_and(|s| depositor_pubkey.verify(expected_id.as_bytes(), &s));
        if depositor_pubkey.to_address() != *depositor
            || expected_id != *vault_id
            || !sig_ok
            || amount.is_zero()
            || *fee < min_fee
        {
            return Ok((
                reject(ledger, *vault_id, "invalid CredScript vault lock signature"),
                false,
            ));
        }
        let Some(total_debit) = amount.checked_add(*fee) else {
            return Ok((reject(ledger, *vault_id, "amount overflow"), false));
        };
        let Some(dep_bal) = ledger.pockets.get(depositor).map(|p| p.state.balance) else {
            return Ok((
                reject(ledger, *vault_id, "depositor Pocket not found"),
                false,
            ));
        };
        let Some(new_dep_bal) = dep_bal.checked_sub(total_debit) else {
            return Ok((
                reject(ledger, *vault_id, "insufficient Pocket balance"),
                false,
            ));
        };
        let before_bits = ledger.total_live_accounted_bits();
        let fs = crate::charge_split(ctx.supply_floor_bps, *fee);
        crate::add_unsettled_fee(unsettled_fee_bits, &fs);
        ledger.append_nosync(WalRecord::UpsertScriptVault {
            vault: StoredScriptVault {
                vault_id: *vault_id,
                depositor: *depositor,
                script_hash: *script_hash,
                amount: *amount,
                spent: false,
            },
            pocket_updates: vec![(*depositor, new_dep_bal)],
            fee_burned: fs.burned,
        })?;
        ledger.append_nosync(WalRecord::RecordSpentNullifiers {
            nullifiers: vec![opened_marker(vault_id)],
        })?;
        debug_assert_eq!(
            before_bits.saturating_sub(ledger.total_live_accounted_bits()),
            fee.bits() as u128
        );
        ledger.flush_wal()?;
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *vault_id,
                amount: *amount,
                new_state_root: ledger.state_merkle_root(),
                message: "CredScript P2SH smart vault locked on-chain".to_owned(),
            },
            true,
        ))
    }
}

pub(super) fn handle_spend_script_vault(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    _unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx {
        now_unix,
        demo_fiat_mediator_enabled,
        ..
    } = *ctx;
    let NodeRpcRequest::SpendScriptVault {
        vault_id,
        script_bytes,
        witness_bytes,
        payouts,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        if !demo_fiat_mediator_enabled {
            let demo_med_seed = xcr_crypto::domain_hash(
                "XCR.P2P_FIAT.COMMUNITY_MEDIATOR.V1",
                &[b"xcr-mainnet-2027-bisq-mediator-council"],
            )
            .0;
            let demo_med_pk = xcr_crypto::Keypair::from_seed(
                xcr_crypto::SignatureScheme::PocketSchnorr25519,
                demo_med_seed,
            )
            .public_key();
            if script_bytes
                .windows(32)
                .any(|w| w == demo_med_pk.merkle_root.as_bytes())
            {
                return Ok((
                    reject(
                        ledger,
                        *vault_id,
                        "demo P2P fiat mediator key is disabled on Mainnet",
                    ),
                    false,
                ));
            }
        }
        let Some(existing) = ledger.script_vaults.get(vault_id).cloned() else {
            return Ok((
                reject(ledger, *vault_id, "CredScript vault not found"),
                false,
            ));
        };
        if existing.spent {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    contract_id: *vault_id,
                    amount: existing.amount,
                    new_state_root: ledger.state_merkle_root(),
                    message: "CredScript vault already spent".to_owned(),
                },
                false,
            ));
        }
        let Some(script) = CredScript::from_bytes(script_bytes) else {
            return Ok((
                reject(ledger, *vault_id, "malformed CredScript bytecode"),
                false,
            ));
        };
        if script.script_hash() != existing.script_hash {
            return Ok((
                reject(ledger, *vault_id, "script_hash mismatch against P2SH vault"),
                false,
            ));
        }
        let Some(witness) = decode_witness_stack(witness_bytes) else {
            return Ok((
                reject(ledger, *vault_id, "malformed CredScript witness"),
                false,
            ));
        };
        let mut sum_payout = Amount::ZERO;
        for (dest, amt) in payouts {
            if amt.is_zero() || !ledger.pockets.contains_key(dest) {
                return Ok((
                    reject(ledger, *vault_id, "unregistered or zero payout recipient"),
                    false,
                ));
            }
            let Some(next) = sum_payout.checked_add(*amt) else {
                return Ok((reject(ledger, *vault_id, "payout sum overflow"), false));
            };
            sum_payout = next;
        }
        if sum_payout != existing.amount {
            return Ok((
                reject(
                    ledger,
                    *vault_id,
                    "payout sum must equal exact vault balance",
                ),
                false,
            ));
        }
        let ctx = CredEvalContext {
            spend_digest: script_vault_spend_digest(chain, vault_id, payouts),
            now_unix,
            primary_recipient: payouts[0].0,
        };
        if !script.evaluate(&witness, &ctx) {
            return Ok((
                reject(ledger, *vault_id, "CredScript predicate evaluated to false"),
                false,
            ));
        }
        let before_bits = ledger.total_live_accounted_bits();
        let mut bal_map: BTreeMap<xcr_types::Address, Amount> = BTreeMap::new();
        for (dest, amt) in payouts {
            let held = bal_map
                .get(dest)
                .copied()
                .or_else(|| ledger.pockets.get(dest).map(|p| p.state.balance));
            let Some(cur) = held else {
                return Ok((
                    reject(ledger, *vault_id, "a payout has no Pocket to be paid into"),
                    false,
                ));
            };
            bal_map.insert(*dest, cur.saturating_add(*amt));
        }
        let updates: Vec<_> = bal_map.into_iter().collect();
        let mut spent_vault = existing.clone();
        spent_vault.spent = true;
        ledger.append_nosync(WalRecord::UpsertScriptVault {
            vault: spent_vault,
            pocket_updates: updates,
            fee_burned: Amount::ZERO,
        })?;
        debug_assert_eq!(before_bits, ledger.total_live_accounted_bits());
        ledger.flush_wal()?;
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *vault_id,
                amount: existing.amount,
                new_state_root: ledger.state_merkle_root(),
                message: format!(
                    "CredScript smart vault spent across {} recipient(s)",
                    payouts.len()
                ),
            },
            true,
        ))
    }
}
