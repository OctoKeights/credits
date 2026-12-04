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

/// The file beside the WAL that keeps certified payments across a restart (E4).
pub(super) const COMMITS_FILE: &str = "certified_commits.bin";
const COMMITS_MAGIC: [u8; 8] = *b"XCRCMT01";
const COMMITS_DOMAIN: &str = "XCR.NODE.CERTIFIED_COMMITS.V1";
/// The newest payments told to peers in summaries; a commit with no sender and number (none
/// today) is kept only while it is among them.
const RECENT_COMMITS: usize = 512;
/// Most certified payments kept at all. A payment is normally dropped once sealed states have
/// passed it; this bounds memory and disk if seals stop for a long time.
pub(super) const MAX_KEPT_COMMITS: usize = 16_384;
/// A record that keeps a payment (followed by its `FinalityCommit` message), and one that
/// drops it (followed by its id).
const COMMIT_KEEP: u8 = 1;
const COMMIT_DROP: u8 = 0;

/// The certified payments this node keeps to re-serve to peers that missed them. A payment
/// is kept, in memory and in [`COMMITS_FILE`], until the sender's number has passed it in
/// [`SEAL_SNAPSHOTS_KEPT`] sealed states in a row: by then a peer catching up from any seal this
/// node serves gets it in the state, and needs no copy of the payment.
#[derive(Default)]
pub(super) struct CommitTracker {
    pub(super) by_id: BTreeMap<Hash32, CertifiedCommit>,
    pub(super) by_sender_nonce: BTreeMap<(Address, u64), Hash32>,
    pub(super) recent_order: VecDeque<Hash32>,
    /// Every kept payment, oldest first (ids already dropped are skipped).
    kept_order: VecDeque<Hash32>,
    /// For each of the last sealed states, the payments it was the first to pass.
    passed: VecDeque<Vec<(Address, u64)>>,
    /// The payments a sealed state has passed, that are still kept.
    marked: BTreeSet<(Address, u64)>,
    store: Option<side_log::SideLog>,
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

fn keep_record(commit: &CertifiedCommit) -> Vec<u8> {
    let mut body = vec![COMMIT_KEEP];
    body.extend_from_slice(&commit.to_message().encode());
    body
}

fn sender_nonce(tx: &Transaction) -> Option<(Address, u64)> {
    match &tx.kind {
        TransactionKind::FastTransfer { from, nonce, .. } => Some((*from, *nonce)),
        _ => None,
    }
}

impl CommitTracker {
    /// The tracker of a node whose data directory is `data_dir`, with the certified payments
    /// it kept before it last stopped.
    pub(super) fn open(data_dir: &Path) -> Self {
        let (log, bodies) =
            side_log::SideLog::open(data_dir.join(COMMITS_FILE), COMMITS_MAGIC, COMMITS_DOMAIN);
        let mut tracker = Self::default();
        for body in &bodies {
            match body.split_first() {
                Some((&COMMIT_KEEP, message)) => {
                    if let Some(P2pMessage::FinalityCommit {
                        tx,
                        fee_worker,
                        fee_burned,
                        certificate,
                    }) = P2pMessage::decode(message)
                    {
                        tracker.keep(&CertifiedCommit {
                            tx,
                            fee_worker,
                            fee_burned,
                            certificate,
                        });
                    }
                }
                Some((&COMMIT_DROP, id)) => {
                    if let Ok(id) = <[u8; 32]>::try_from(id) {
                        tracker.forget(&Hash32::from_bytes(id));
                    }
                }
                _ => {}
            }
        }
        tracker.store = Some(log);
        tracker.compact_store();
        tracker
    }

    pub(super) fn record_committed(&mut self, commit: &CertifiedCommit) {
        if self.keep(commit)
            && let Some(store) = &mut self.store
        {
            store.append(&keep_record(commit));
        }
    }

    /// Keeps `commit` in memory. `false` if it was kept already.
    fn keep(&mut self, commit: &CertifiedCommit) -> bool {
        let tx = &commit.tx;
        if self.by_id.contains_key(&tx.id) {
            return false;
        }
        if let Some(key) = sender_nonce(tx) {
            self.by_sender_nonce.insert(key, tx.id);
        }
        self.by_id.insert(tx.id, commit.clone());
        self.recent_order.push_back(tx.id);
        self.kept_order.push_back(tx.id);
        while self.recent_order.len() > RECENT_COMMITS {
            if let Some(evicted) = self.recent_order.pop_front()
                && self
                    .by_id
                    .get(&evicted)
                    .is_some_and(|old| sender_nonce(&old.tx).is_none())
            {
                self.forget(&evicted);
            }
        }
        while self.by_id.len() > MAX_KEPT_COMMITS {
            let Some(oldest) = self.kept_order.pop_front() else {
                break;
            };
            self.forget(&oldest);
        }
        if self.kept_order.len() > 2 * self.by_id.len() + 1_024 {
            let by_id = &self.by_id;
            self.kept_order.retain(|id| by_id.contains_key(id));
        }
        true
    }

    fn forget(&mut self, id: &Hash32) {
        if let Some(old) = self.by_id.remove(id)
            && let Some(key) = sender_nonce(&old.tx)
        {
            if self.by_sender_nonce.get(&key) == Some(id) {
                self.by_sender_nonce.remove(&key);
            }
            self.marked.remove(&key);
        }
    }

    /// Called with each sealed state this node serves: `sealed_nonce` gives a sender's
    /// number in it. A payment whose number the state has passed is dropped once
    /// [`SEAL_SNAPSHOTS_KEPT`] sealed states have passed it, so a peer catching up from any
    /// seal this node still serves has it either in the state or from this node.
    pub(super) fn note_sealed_state(&mut self, sealed_nonce: impl Fn(&Address) -> Option<u64>) {
        let newly: Vec<(Address, u64)> = self
            .by_sender_nonce
            .keys()
            .filter(|key| !self.marked.contains(*key))
            .filter(|(sender, nonce)| sealed_nonce(sender).is_some_and(|n| n > *nonce))
            .copied()
            .collect();
        self.marked.extend(newly.iter().copied());
        self.passed.push_back(newly);
        let mut dropped = Vec::new();
        while self.passed.len() > SEAL_SNAPSHOTS_KEPT {
            for key in self.passed.pop_front().unwrap_or_default() {
                if let Some(id) = self.by_sender_nonce.get(&key).copied() {
                    self.forget(&id);
                    dropped.push(id);
                }
                self.marked.remove(&key);
            }
        }
        if !dropped.is_empty() {
            if let Some(store) = &mut self.store {
                for id in &dropped {
                    let mut body = vec![COMMIT_DROP];
                    body.extend_from_slice(id.as_bytes());
                    store.append(&body);
                }
            }
            let by_id = &self.by_id;
            self.recent_order.retain(|id| by_id.contains_key(id));
            self.kept_order.retain(|id| by_id.contains_key(id));
            self.compact_store();
        }
    }

    /// Rewrites the file of kept payments once most of its records are dropped ones.
    fn compact_store(&mut self) {
        let Some(store) = &mut self.store else {
            return;
        };
        if store.records <= 2 * self.by_id.len() + 256 {
            return;
        }
        let bodies: Vec<Vec<u8>> = self
            .kept_order
            .iter()
            .filter_map(|id| self.by_id.get(id))
            .map(keep_record)
            .collect();
        store.rewrite(bodies.iter().map(Vec::as_slice));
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
        rules: &RuleSchedule,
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
        self.drain_deferred_for_sender(sender, ledger, locks, unsettled_fee_bits, rules)?;
        Ok(ledger.finalized_txs.len() > before && ledger.finalized_txs.contains(&tx.id))
    }

    /// Applies every waiting payment that can now be applied. Called after a seal, which may
    /// have created or funded a Pocket, or opened the epoch a payment was certified in.
    pub(super) fn retry_deferred(
        &mut self,
        ledger: &mut PersistentLedger,
        locks: &mut BTreeMap<(Address, u64), Hash32>,
        unsettled_fee_bits: &mut i64,
        rules: &RuleSchedule,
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
            self.drain_deferred_for_sender(sender, ledger, locks, unsettled_fee_bits, rules)?;
        }
        Ok(())
    }

    pub(super) fn drain_deferred_for_sender(
        &mut self,
        sender: Address,
        ledger: &mut PersistentLedger,
        locks: &mut BTreeMap<(Address, u64), Hash32>,
        unsettled_fee_bits: &mut i64,
        rules: &RuleSchedule,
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
            // The payment is charged by the rules of the epoch it was certified in.
            let supply_floor_bps = rules.rules_at(queued.certificate.epoch).supply_floor_bps;
            if !apply_finalized_tx_to_wal(
                &queued.tx,
                queued.certificate.epoch,
                day,
                supply_floor_bps,
                ledger,
                locks,
            )? {
                // Not yet: it stays, and is tried again after the next seal.
                break;
            }
            let applied = self.deferred.remove(&key).expect("looked up above");
            // The payment's record burned the fee's burned share; the seal settles the rest.
            crate::add_unsettled_fee(
                unsettled_fee_bits,
                &crate::charge_split(supply_floor_bps, applied.tx.fee()),
            );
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
