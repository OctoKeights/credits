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

//! Instant payments: checking a fast transfer against the ledger, the RPC that submits one and writing a finalized one to the log.

use super::*;

/// The quick checks of a payment against the ledger: not a duplicate, the commitment and fee
/// are right, no conflicting lock, and the sender can afford it. The signature is checked
/// separately, off the main loop, by [`check_fast_transfer_signature`].
#[allow(clippy::too_many_arguments)]
pub(super) fn validate_fast_transfer_state(
    chain: &ChainDomain,
    tx: &Transaction,
    value_commitment: &[u8; 32],
    ledger: &PersistentLedger,
    locks: &mut BTreeMap<(Address, u64), Hash32>,
    record_lock: bool,
    min_fee_bits: u64,
    day: u64,
    frozen: Option<&BTreeSet<Address>>,
) -> Result<(), PaymentRejection> {
    if ledger.finalized_txs.contains(&tx.id) {
        return Err(PaymentRejection::Duplicate);
    }
    let TransactionKind::FastTransfer {
        from,
        amount,
        fee,
        nonce,
        commitment,
        ..
    } = &tx.kind
    else {
        return Err(PaymentRejection::NotFastTransfer);
    };
    let expected_commitment = domain_hash("XCR.CLI.COMMIT_TAG.V1", &[value_commitment]);
    if *commitment != expected_commitment {
        return Err(PaymentRejection::CommitmentMismatch);
    }
    if fee.bits() < min_fee_bits {
        return Err(PaymentRejection::FeeTooLow);
    }

    if let Some(&locked) = locks.get(&(*from, *nonce))
        && locked != tx.id
    {
        return Err(PaymentRejection::EquivocationLock);
    }
    // This validator voted for a seal that reserves the sender's Pocket: it votes for none of
    // the Pocket's payments until the epoch is sealed (`payment_guards`, rule 2).
    if frozen.is_some_and(|frozen| frozen.contains(from)) {
        return Err(PaymentRejection::HeldForSeal);
    }

    let stored = ledger
        .pockets
        .get(from)
        .ok_or(PaymentRejection::UnknownSender)?;
    if tx.id != tx_signing_digest(chain, &tx.kind) {
        return Err(PaymentRejection::InvalidSignature);
    }

    let mut dry_run = stored.state.clone();
    let debit = amount
        .checked_add(*fee)
        .ok_or(PaymentRejection::AmountOverflow)?;
    dry_run
        .spend_fast(debit, *nonce, day)
        .map_err(PaymentRejection::Account)?;

    if record_lock {
        locks.insert((*from, *nonce), tx.id);
    }
    Ok(())
}

/// Checks a payment's sender signature. Hybrid accounts verify against the key bundle on
/// record, or must publish it with their first spend (D4).
pub(super) fn check_fast_transfer_signature(
    chain: &ChainDomain,
    tx: &Transaction,
    sender: &SenderKey,
) -> Verdict {
    let sig =
        Signature::from_bytes(&tx.signature_bytes).ok_or(PaymentRejection::MalformedSignature)?;
    let digest = tx_signing_digest(chain, &tx.kind);
    if tx.id != digest {
        return Err(PaymentRejection::InvalidSignature);
    }
    verify_account_spend(
        &sender.public_key,
        digest.as_bytes(),
        &sig,
        sender.bundle.as_ref(),
    )
    .map_err(|e| match e {
        SpendSignatureError::Invalid => PaymentRejection::InvalidSignature,
        SpendSignatureError::KeyBundleRequired => PaymentRejection::KeyBundleRequired(e),
    })
    .map(|_| ())
}

/// Writes a certified payment to the log. `epoch` is the epoch it was certified in and `day`
/// the day that epoch opened, so every node writes the same record whenever it applies it.
/// The record burns the fee's burned share, as the rules of `epoch` split it
/// ([`crate::charge_split`] with their `supply_floor_bps`); the caller counts the rest as
/// unsettled ([`crate::add_unsettled_fee`]).
pub(super) fn apply_finalized_tx_to_wal(
    tx: &Transaction,
    epoch: EpochId,
    day: u64,
    supply_floor_bps: u16,
    ledger: &mut PersistentLedger,
    locks: &mut BTreeMap<(Address, u64), Hash32>,
) -> io::Result<bool> {
    let TransactionKind::FastTransfer {
        from,
        to_stealth,
        amount,
        fee,
        nonce,
        innocence_nullifier,
        ..
    } = &tx.kind
    else {
        return Ok(false);
    };

    if let Some(stored) = ledger.pockets.get(from) {
        let split = crate::charge_split(supply_floor_bps, *fee);
        let mut next_state = stored.state.clone();
        let Some(debit) = amount.checked_add(*fee) else {
            return Ok(false);
        };
        if next_state.spend_fast(debit, *nonce, day).is_err() {
            return Ok(false);
        }
        locks.insert((*from, *nonce), tx.id);
        // First spend of a hybrid account: persist the key bundle it published (D4). The ledger
        // only accepts a bundle that hashes to the account's stored commitment.
        let sig = Signature::from_bytes(&tx.signature_bytes);
        if let Some(bundle) = sig.as_ref().and_then(Signature::hybrid_key_bundle)
            && ledger.key_bundle_fits(from, bundle)
        {
            ledger.append_nosync(WalRecord::PublishKeyBundle {
                address: *from,
                bundle: bundle.clone(),
            })?;
        }
        ledger.append_nosync(WalRecord::RecordFastFinality {
            tx_id: tx.id,
            sender: *from,
            new_nonce: next_state.nonce,
            new_balance: next_state.balance,
            new_daily_spent: next_state.daily_spent,
            day_index: next_state.current_day,
            recipient_stealth: *to_stealth,
            stealth_amount: *amount,
            fee_worker: split.worker_reward,
            fee_burned: split.burned,
            nullifier: *innocence_nullifier,
            epoch,
        })?;
        return Ok(true);
    }
    Ok(false)
}

impl NodeState {
    pub(super) fn rpc_submit_bulletproof_fast_pay(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::SubmitBulletproofFastPay {
            tx,
            value_commitment,
            bulletproof_672,
        } = req
        else {
            unreachable!("dispatched by message type")
        };
        {
            if self.standby_locked {
                let _ = send_rpc_reply(
                    &mut self.endpoint,
                    src,
                    &NodeRpcResponse::FastPayReceipt {
                        accepted: false,
                        tx_id: tx.id,
                        finality_latency_ms: 0,
                        fee_worker: Amount::ZERO,
                        fee_burned: Amount::ZERO,
                        new_state_root: self.ledger.state_merkle_root(),
                        message: "Mainnet locked in Genesis Standby until 2027-01-01T00:00:00Z"
                            .to_owned(),
                    },
                );
                return Ok(Flow::Continue);
            }
            if self.ledger.finalized_txs.contains(&tx.id) {
                let fs = crate::charge_split(
                    self.rules.rules_at(self.active_epoch).supply_floor_bps,
                    tx.fee(),
                );
                let _ = send_rpc_reply(
                    &mut self.endpoint,
                    src,
                    &NodeRpcResponse::FastPayReceipt {
                        accepted: true,
                        tx_id: tx.id,
                        finality_latency_ms: 1,
                        fee_worker: fs.worker_reward,
                        fee_burned: fs.burned,
                        new_state_root: self.ledger.state_merkle_root(),
                        message: "already finalized (idempotent receipt)".to_owned(),
                    },
                );
                return Ok(Flow::Continue);
            }
            if self.committee.is_none() {
                let _ = send_rpc_reply(
                    &mut self.endpoint,
                    src,
                    &NodeRpcResponse::FastPayReceipt {
                        accepted: false,
                        tx_id: tx.id,
                        finality_latency_ms: 0,
                        fee_worker: Amount::ZERO,
                        fee_burned: Amount::ZERO,
                        new_state_root: self.ledger.state_merkle_root(),
                        message: "mesh quorum still bootstrapping Epoch 0".to_owned(),
                    },
                );
                return Ok(Flow::Continue);
            }
            if let Err(reason) = validate_fast_transfer_state(
                &self.chain,
                &tx,
                &value_commitment,
                &self.ledger,
                &mut self.non_equivocation_locks,
                false,
                self.rules.rules_at(self.active_epoch).min_base_fee_bits,
                self.seal.last_seal_time_unix / 86_400,
                self.payment_guards.frozen_in(self.active_epoch),
            ) {
                let _ = send_rpc_reply(
                    &mut self.endpoint,
                    src,
                    &NodeRpcResponse::FastPayReceipt {
                        accepted: false,
                        tx_id: tx.id,
                        finality_latency_ms: 0,
                        fee_worker: Amount::ZERO,
                        fee_burned: Amount::ZERO,
                        new_state_root: self.ledger.state_merkle_root(),
                        message: reason.to_string(),
                    },
                );
                return Ok(Flow::Continue);
            }
            if let Some(sender) = SenderKey::of(&tx, &self.ledger)
                && self.in_flight_client_txs.insert(tx.id)
            {
                let _ = self.bp_pool.job_tx.send(VerifyTask::ClientFastPay {
                    client_addr: src,
                    tx,
                    sender,
                    value_commitment,
                    bulletproof_672,
                });
            }
        }
        Ok(Flow::Continue)
    }
}
