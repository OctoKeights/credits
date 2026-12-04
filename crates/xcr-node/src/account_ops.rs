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

//! **Creating and crediting Pockets** as contract operations (`docs/CONSENSUS_PONC.md` §4.2).
//!
//! Two requests change a Pocket from outside it: [`NodeRpcRequest::RegisterPocket`] creates
//! one, and [`NodeRpcRequest::ClaimStealthUtxo`] moves a stealth output into one (creating it
//! if need be). Both are contract operations: a node holds them, a seal lists them, and every
//! node runs them at that seal in the seal's order. So every node agrees which Pockets exist
//! and what each holds at each seal. A Pocket's balance then changes in two ways only: at a
//! seal, and by the Pocket's own payments, which its owner signs one after another.
//!
//! A registration is signed by the Pocket's own key over the address, the daily limit, the
//! starting grant and the network (`xcr_contracts::pocket_registration`). Nobody can open a
//! Pocket for someone else's key or choose its limit for them. A Pocket opened while being
//! credited (a stealth claim, a held payment, a drop, a cheque) is opened by its owner's own
//! signed claim and gets the protocol's [`DEFAULT_POCKET_DAILY_LIMIT`].

use std::collections::BTreeMap;
use std::io;
use xcr_types::ChainDomain;

use xcr_consensus::{NetworkProfile, ProtocolRules};
use xcr_crypto::{PublicKey, domain_hash, verify_stealth_claim};
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_storage::{PersistentLedger, WalRecord};
use xcr_types::{
    Address, Amount, DEFAULT_POCKET_DAILY_LIMIT, FeeSplit, MIN_BASE_FEE_BITS, PocketState,
};

use crate::mesh_node::StealthAnnouncement;
use crate::pq_pool::PoolRpcOutcome;

/// Runs `req` if it creates or credits a Pocket; `None` if it is some other request.
#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_account_rpc(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    unsettled_fee_bits: &mut i64,
    rules_now: &ProtocolRules,
    network: NetworkProfile,
    reserved_stealth: Option<&mut BTreeMap<Address, Amount>>,
) -> io::Result<Option<PoolRpcOutcome>> {
    if matches!(req, NodeRpcRequest::RegisterPocket { .. }) {
        // The one operation that makes money: a test network's capped starting grant (none on
        // Mainnet, `capped_starting_grant`). It charges no fee.
        return execute_account_rpc_unchecked(
            chain,
            req,
            ledger,
            stealth_announcements,
            unsettled_fee_bits,
            rules_now,
            network,
            reserved_stealth,
        );
    }
    crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
        execute_account_rpc_unchecked(
            chain,
            req,
            ledger,
            stealth_announcements,
            unsettled_fee_bits,
            rules_now,
            network,
            reserved_stealth,
        )
    })
}

#[allow(clippy::too_many_arguments)]
fn execute_account_rpc_unchecked(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    unsettled_fee_bits: &mut i64,
    rules_now: &ProtocolRules,
    network: NetworkProfile,
    reserved_stealth: Option<&mut BTreeMap<Address, Amount>>,
) -> io::Result<Option<PoolRpcOutcome>> {
    match req {
        NodeRpcRequest::RegisterPocket {
            address,
            public_key,
            grant_from_miner,
            daily_limit,
            signature,
        } => {
            if !xcr_contracts::pocket_registration::verify_pocket_registration(
                chain,
                address,
                public_key,
                *daily_limit,
                *grant_from_miner,
                signature,
            ) {
                return Ok(Some((
                    NodeRpcResponse::Error(
                        "a Pocket is opened only by its own key: the registration signature \
                         does not verify"
                            .to_owned(),
                    ),
                    false,
                    Vec::new(),
                )));
            }
            let (resp, mutated) = register_pocket(
                *address,
                *public_key,
                *grant_from_miner,
                *daily_limit,
                ledger,
                rules_now,
                network,
            )?;
            Ok(Some((resp, mutated, Vec::new())))
        }
        NodeRpcRequest::ClaimStealthUtxo {
            one_time_address,
            claimant_pocket,
            claimant_pubkey,
            spend_pub,
            kdf,
            claim_signature,
        } => {
            // At a seal a claim takes exactly what the seal reserved of the output, once.
            let take = reserved_stealth
                .map(|reserved| reserved.remove(one_time_address).unwrap_or(Amount::ZERO));
            let outcome = apply_verified_stealth_claim(
                chain,
                *one_time_address,
                *claimant_pocket,
                *claimant_pubkey,
                spend_pub,
                kdf,
                claim_signature,
                rules_now.hybrid_accounts_only,
                take,
                ledger,
                stealth_announcements,
                unsettled_fee_bits,
            )?;
            let mutated = outcome.is_ok();
            let resp = match outcome {
                Ok((claimed_amount, fee_burned, new_pocket_balance)) => {
                    NodeRpcResponse::StealthClaimReceipt {
                        accepted: true,
                        claimed_amount,
                        fee_burned,
                        new_pocket_balance,
                        new_state_root: ledger.state_merkle_root(),
                        message: "stealth output claimed into Pocket".to_owned(),
                    }
                }
                Err(message) => NodeRpcResponse::StealthClaimReceipt {
                    accepted: false,
                    claimed_amount: Amount::ZERO,
                    fee_burned: Amount::ZERO,
                    new_pocket_balance: Amount::ZERO,
                    new_state_root: ledger.state_merkle_root(),
                    message,
                },
            };
            Ok(Some((resp, mutated, Vec::new())))
        }
        _ => Ok(None),
    }
}

/// Creates the Pocket of `public_key` if it does not exist, and answers with the Pocket as it
/// now stands. Asking for a Pocket that exists changes nothing.
fn register_pocket(
    address: Address,
    public_key: PublicKey,
    grant_from_miner: Amount,
    daily_limit: Amount,
    ledger: &mut PersistentLedger,
    rules_now: &ProtocolRules,
    network: NetworkProfile,
) -> io::Result<(NodeRpcResponse, bool)> {
    if public_key.to_address() != address {
        return Ok((
            NodeRpcResponse::Error("address/pubkey mismatch".to_owned()),
            false,
        ));
    }
    if rules_now.hybrid_accounts_only && !public_key.scheme.is_quantum_safe_account() {
        // D1: every mainnet account is quantum-safe from genesis.
        return Ok((
            NodeRpcResponse::Error(
                "mainnet accounts must use hybrid Schnorr + ML-DSA-65 or hybrid multisig keys"
                    .to_owned(),
            ),
            false,
        ));
    }
    let created = !ledger.pockets.contains_key(&address);
    if created {
        // An address with an archived pocket isn't new: it gets no second starting grant, and
        // the ledger starts it at its archived nonce floor.
        let grant = if ledger.is_archived(&address) {
            Amount::ZERO
        } else {
            crate::capped_starting_grant(network, grant_from_miner)
        };
        ledger.append_nosync(WalRecord::UpsertPocket {
            address,
            public_key,
            state: PocketState::new(grant, daily_limit),
        })?;
    }
    let state = &ledger.pockets[&address].state;
    Ok((
        NodeRpcResponse::PocketInfo {
            found: true,
            balance: state.balance,
            nonce: state.nonce,
            daily_limit: state.daily_limit,
        },
        created,
    ))
}

/// Moves the stealth output at `one_time_address` into `claimant_pocket`, less the base fee, if
/// the claim proves ownership of the output. The inner `Err` is the reason it was refused.
///
/// `take` is how much of the output to claim: `None` for all this ledger holds (used only to
/// check a claim before it is sent on), and at a seal the amount the seal reserved. An instant
/// payment into the output may have reached this node and not another, so the two hold
/// different amounts when the seal runs; claiming exactly the reserved amount, and leaving
/// the rest in the output for a later claim, gives the same result on both.
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_verified_stealth_claim(
    chain: &ChainDomain,
    one_time_address: Address,
    claimant_pocket: Address,
    claimant_pubkey: PublicKey,
    spend_pub: &[u8; 32],
    kdf: &[u8; 32],
    claim_signature: &[u8],
    hybrid_accounts_only: bool,
    take: Option<Amount>,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    unsettled_fee_bits: &mut i64,
) -> io::Result<Result<(Amount, Amount, Amount), String>> {
    if claimant_pubkey.to_address() != claimant_pocket {
        return Ok(Err(
            "rejected: claimant pubkey does not match pocket address".to_owned(),
        ));
    }
    if hybrid_accounts_only && !claimant_pubkey.scheme.is_quantum_safe_account() {
        return Ok(Err(
            "rejected: mainnet claimant Pocket must use a quantum-safe hybrid key".to_owned(),
        ));
    }
    let base_nullifier = domain_hash("XCR.STEALTH.CLAIM_NULL.V1", &[one_time_address.as_bytes()]);
    let utxo_opt = ledger
        .stealth_utxos
        .get(&one_time_address)
        .copied()
        .filter(|a| !a.is_zero());
    if utxo_opt.is_none() && ledger.spent_nullifiers.contains(&base_nullifier) {
        return Ok(Err("rejected: stealth output already claimed".to_owned()));
    }
    if !verify_stealth_claim(
        chain,
        &one_time_address,
        &claimant_pocket,
        spend_pub,
        kdf,
        claim_signature,
    ) {
        return Ok(Err(
            "rejected: invalid hybrid stealth ownership proof".to_owned()
        ));
    }
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let Some(held) = utxo_opt else {
        return Ok(Err("rejected: unspent stealth output not found".to_owned()));
    };
    let utxo_amt = match take {
        None => held,
        Some(reserved) if !reserved.is_zero() && reserved <= held => reserved,
        Some(_) => {
            return Ok(Err(
                "rejected: the seal reserved nothing of this stealth output for this claim; \
                 send the claim again"
                    .to_owned(),
            ));
        }
    };
    let remainder = held.checked_sub(utxo_amt).unwrap_or(Amount::ZERO);
    let Some(net_credit) = utxo_amt.checked_sub(fee).filter(|a| !a.is_zero()) else {
        return Ok(Err(
            "rejected: stealth output smaller than base fee".to_owned()
        ));
    };
    let mut wave = 0u64;
    let (claim_nullifier, tx_id) = loop {
        let nf = if wave == 0 {
            base_nullifier
        } else {
            domain_hash(
                "XCR.STEALTH.CLAIM_NULL.V2",
                &[one_time_address.as_bytes(), &wave.to_le_bytes()],
            )
        };
        if !ledger.spent_nullifiers.contains(&nf) {
            let tid = if wave == 0 {
                domain_hash(
                    "XCR.STEALTH.CLAIM_TX.V1",
                    &[one_time_address.as_bytes(), claimant_pocket.as_bytes()],
                )
            } else {
                domain_hash(
                    "XCR.STEALTH.CLAIM_TX.V2",
                    &[
                        one_time_address.as_bytes(),
                        claimant_pocket.as_bytes(),
                        &wave.to_le_bytes(),
                    ],
                )
            };
            break (nf, tid);
        }
        wave += 1;
        if wave > 1024 {
            return Ok(Err("rejected: stealth output already claimed".to_owned()));
        }
    };
    if !ledger.pockets.contains_key(&claimant_pocket) {
        let st = PocketState::new(Amount::ZERO, DEFAULT_POCKET_DAILY_LIMIT);
        ledger.append_nosync(WalRecord::UpsertPocket {
            address: claimant_pocket,
            public_key: claimant_pubkey,
            state: st,
        })?;
    }
    let mut next_state = ledger.pockets[&claimant_pocket].state.clone();
    let _ = next_state.credit(net_credit);
    let fs = FeeSplit::compute(fee);
    ledger.append_nosync(WalRecord::ClaimStealthUtxo {
        tx_id,
        one_time_address,
        claimant_pocket,
        new_pocket_balance: next_state.balance,
        fee_burned: fs.burned,
        claim_nullifier,
    })?;
    if remainder.is_zero() {
        stealth_announcements.remove(&one_time_address);
    } else {
        // The claim record empties the output; what the seal did not reserve goes back.
        ledger.append_nosync(WalRecord::KeepStealthRemainder {
            one_time_address,
            amount: remainder,
        })?;
    }
    crate::add_unsettled_fee(unsettled_fee_bits, &fs);
    Ok(Ok((net_credit, fs.burned, next_state.balance)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ledger(name: &str) -> PersistentLedger {
        let dir =
            std::env::temp_dir().join(format!("xcr_account_ops_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        PersistentLedger::open(dir.join("ledger.wal")).unwrap()
    }

    fn register(
        ledger: &mut PersistentLedger,
        address: Address,
        public_key: PublicKey,
        daily_limit: Amount,
        signature: Vec<u8>,
    ) -> NodeRpcResponse {
        let req = NodeRpcRequest::RegisterPocket {
            address,
            public_key,
            grant_from_miner: Amount::ZERO,
            daily_limit,
            signature,
        };
        let mut fees = 0;
        execute_account_rpc(
            &crate::test_chain(),
            &req,
            ledger,
            &mut BTreeMap::new(),
            &mut fees,
            &crate::test_genesis_rules(),
            NetworkProfile::LocalDevnet,
            None,
        )
        .unwrap()
        .unwrap()
        .0
    }

    #[test]
    fn nobody_but_the_pockets_own_key_can_open_it_or_choose_its_limit() {
        use xcr_contracts::pocket_registration::sign_pocket_registration;
        let mut ledger = ledger("third_party");
        let chain = crate::test_chain();
        let victim = [0x61; 32];
        let attacker = [0x62; 32];
        let victim_kp = xcr_contracts::keys::pocket_keypair(&victim);
        let tiny = Amount::from_bits(1);

        // A third party presents the victim's address and key with its own signature.
        let (_, _, attacker_sig) = sign_pocket_registration(&chain, &attacker, tiny, Amount::ZERO);
        let resp = register(
            &mut ledger,
            victim_kp.address(),
            victim_kp.public_key(),
            tiny,
            attacker_sig,
        );
        assert!(matches!(resp, NodeRpcResponse::Error(_)), "{resp:?}");
        // With no signature at all.
        let resp = register(
            &mut ledger,
            victim_kp.address(),
            victim_kp.public_key(),
            tiny,
            Vec::new(),
        );
        assert!(matches!(resp, NodeRpcResponse::Error(_)), "{resp:?}");
        // Replaying the owner's own registration with another limit.
        let limit = Amount::from_credits(40).unwrap();
        let (address, public_key, sig) =
            sign_pocket_registration(&chain, &victim, limit, Amount::ZERO);
        let resp = register(&mut ledger, address, public_key, tiny, sig.clone());
        assert!(matches!(resp, NodeRpcResponse::Error(_)), "{resp:?}");
        assert!(!ledger.pockets.contains_key(&address));

        // The owner's own registration opens it with the limit the owner signed.
        let resp = register(&mut ledger, address, public_key, limit, sig);
        assert!(
            matches!(resp, NodeRpcResponse::PocketInfo { found: true, daily_limit, .. } if daily_limit == limit),
            "{resp:?}"
        );
        assert_eq!(ledger.pockets[&address].state.daily_limit, limit);
    }
}
