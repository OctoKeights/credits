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

//! Certified payment commits and the tracker that remembers them per sender and per epoch.

use super::*;

/// A transaction finalized by a quorum, kept with the certificate that proves it so it can be
/// re-sent to peers that missed it (`docs/QUANTUM_READINESS.md` item 7).
#[derive(Clone)]
pub(super) struct CertifiedCommit {
    pub(super) tx: Transaction,
    pub(super) fee_worker: Amount,
    pub(super) fee_burned: Amount,
    pub(super) certificate: QuorumCertificate,
}

impl CertifiedCommit {
    pub(super) fn to_message(&self) -> P2pMessage {
        P2pMessage::FinalityCommit {
            tx: self.tx.clone(),
            fee_worker: self.fee_worker,
            fee_burned: self.fee_burned,
            certificate: self.certificate.clone(),
        }
    }
}

#[derive(Default)]
pub(super) struct CommitTracker {
    pub(super) by_id: BTreeMap<Hash32, CertifiedCommit>,
    pub(super) by_sender_nonce: BTreeMap<(Address, u64), Hash32>,
    pub(super) recent_order: VecDeque<Hash32>,
    /// Certified payments this node cannot apply yet: an earlier payment of the sender, the
    /// seal that creates or funds the sender's Pocket, or the seal that opens the payment's
    /// epoch has not arrived. A certified payment is final, so it waits here until it applies;
    /// it is never dropped.
    pub(super) deferred: BTreeMap<(Address, u64), CertifiedCommit>,
    /// The time of the seal that opened each recent epoch, by epoch number.
    pub(super) epoch_opened_unix: BTreeMap<u64, u64>,
    /// Where the next summary of older payments starts ([`Self::recent_summary`]).
    pub(super) summary_cursor: usize,
}

/// Epochs whose opening time is kept, to date payments certified in them.
pub(super) const EPOCH_TIMES_KEPT: usize = 16;

impl CommitTracker {
    pub(super) fn record_committed(&mut self, commit: &CertifiedCommit) {
        let tx = &commit.tx;
        if self.by_id.contains_key(&tx.id) {
            return;
        }
        if let TransactionKind::FastTransfer { from, nonce, .. } = &tx.kind {
            self.by_sender_nonce.insert((*from, *nonce), tx.id);
        }
        self.by_id.insert(tx.id, commit.clone());
        self.recent_order.push_back(tx.id);
        while self.recent_order.len() > 512 {
            if let Some(evicted) = self.recent_order.pop_front()
                && let Some(old) = self.by_id.remove(&evicted)
                && let TransactionKind::FastTransfer { from, nonce, .. } = &old.tx.kind
            {
                self.by_sender_nonce.remove(&(*from, *nonce));
            }
        }
    }

    /// Records that `epoch` opened at `time_unix`: the time of the seal that closed the epoch
    /// before it (zero for the first epoch).
    pub(super) fn note_epoch_opened(&mut self, epoch: EpochId, time_unix: u64) {
        self.epoch_opened_unix.insert(epoch.0, time_unix);
        while self.epoch_opened_unix.len() > EPOCH_TIMES_KEPT {
            self.epoch_opened_unix.pop_first();
        }
    }

    /// The day a payment certified in `epoch` is counted on for the sender's daily limit: the
    /// day the epoch opened, by the time of the seal that opened it. Every node dates a
    /// payment by the same seal, so every node resets and fills a daily limit alike, whatever
    /// its own clock says and whenever the payment reaches it. `None` if this node has not
    /// applied that seal yet.
    pub(super) fn payment_day(&self, epoch: EpochId) -> Option<u64> {
        self.epoch_opened_unix
            .get(&epoch.0)
            .map(|opened| opened / 86_400)
    }

    /// `true` if this exact transaction is already waiting to be applied.
    pub(super) fn is_deferred(&self, tx: &Transaction) -> bool {
        let TransactionKind::FastTransfer { from, nonce, .. } = &tx.kind else {
            return false;
        };
        self.deferred
            .get(&(*from, *nonce))
            .is_some_and(|c| c.tx.id == tx.id)
    }

    pub(super) fn apply_or_defer(
        &mut self,
        commit: &CertifiedCommit,
        ledger: &mut PersistentLedger,
        locks: &mut BTreeMap<(Address, u64), Hash32>,
        unsettled_fee_bits: &mut i64,
    ) -> io::Result<bool> {
        let tx = &commit.tx;
        if ledger.finalized_txs.contains(&tx.id) {
            return Ok(false);
        }
        let TransactionKind::FastTransfer { from, nonce, .. } = &tx.kind else {
            return Ok(false);
        };
        let sender = *from;
        let tx_nonce = *nonce;

        let local_nonce = ledger.pockets.get(&sender).map(|sp| sp.state.nonce);
        if local_nonce.is_some_and(|cur| cur > tx_nonce) {
            // A payment with this number was applied already.
            return Ok(false);
        }
        // Whatever stops it applying now (an earlier payment, the seal that creates or funds
        // the Pocket, or the seal that opens its epoch has not arrived), it waits.
        self.deferred.insert((sender, tx_nonce), commit.clone());
        let before = ledger.finalized_txs.len();
        self.drain_deferred_for_sender(sender, ledger, locks, unsettled_fee_bits)?;
        Ok(ledger.finalized_txs.len() > before && ledger.finalized_txs.contains(&tx.id))
    }

    /// Applies every waiting payment that can now be applied. Called after a seal, which may
    /// have created or funded a Pocket, or opened the epoch a payment was certified in.
    pub(super) fn retry_deferred(
        &mut self,
        ledger: &mut PersistentLedger,
        locks: &mut BTreeMap<(Address, u64), Hash32>,
        unsettled_fee_bits: &mut i64,
    ) -> io::Result<()> {
        // A payment whose number the Pocket has passed can never apply: another payment with
        // that number was certified and applied, which only a dishonest committee allows.
        self.deferred.retain(|(sender, nonce), _| {
            ledger
                .pockets
                .get(sender)
                .is_none_or(|sp| sp.state.nonce <= *nonce)
        });
        let senders: BTreeSet<Address> = self.deferred.keys().map(|&(sender, _)| sender).collect();
        for sender in senders {
            self.drain_deferred_for_sender(sender, ledger, locks, unsettled_fee_bits)?;
        }
        Ok(())
    }

    pub(super) fn drain_deferred_for_sender(
        &mut self,
        sender: Address,
        ledger: &mut PersistentLedger,
        locks: &mut BTreeMap<(Address, u64), Hash32>,
        unsettled_fee_bits: &mut i64,
    ) -> io::Result<()> {
        while let Some(expected_nonce) = ledger.pockets.get(&sender).map(|sp| sp.state.nonce) {
            let key = (sender, expected_nonce);
            let Some(queued) = self.deferred.get(&key) else {
                break;
            };
            if ledger.finalized_txs.contains(&queued.tx.id) {
                self.deferred.remove(&key);
                continue;
            }
            let Some(day) = self.payment_day(queued.certificate.epoch) else {
                break;
            };
            if !apply_finalized_tx_to_wal(&queued.tx, queued.certificate.epoch, day, ledger, locks)?
            {
                // Not yet: it stays, and is tried again after the next seal.
                break;
            }
            let applied = self.deferred.remove(&key).expect("looked up above");
            // The payment's record burned the fee's burned share; the seal settles the rest.
            crate::add_unsettled_fee(unsettled_fee_bits, &FeeSplit::compute(applied.tx.fee()));
            self.record_committed(&applied);
        }
        Ok(())
    }

    /// The payments to tell peers about now, so that one who missed any asks for it: the newest
    /// ones, and a stretch of the older ones this node still keeps, a different stretch each
    /// time. A peer that missed a payment while it was among the newest (a lost packet, a busy
    /// moment) therefore still hears of it a few seconds later.
    pub(super) fn recent_summary(&mut self, max_ids: usize) -> Vec<Hash32> {
        let newest = max_ids / 2;
        let mut out: Vec<Hash32> = self
            .recent_order
            .iter()
            .rev()
            .take(newest)
            .copied()
            .collect();
        let older = self.recent_order.len().saturating_sub(newest);
        if older > 0 {
            let take = (max_ids - out.len()).min(older);
            let start = self.summary_cursor % older;
            out.extend((0..take).map(|i| self.recent_order[(start + i) % older]));
            self.summary_cursor = (start + take) % older;
        }
        out
    }
}
