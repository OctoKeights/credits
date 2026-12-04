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

//! Private payments: shielded-pool spends confirmed by committee vote in one round trip and
//! settled at the epoch seal (`docs/CONSENSUS_PONC.md` §4.3.1).
//!
//! A member locks a spend's nullifiers and votes for it; votes worth a quorum certify it, and
//! it is final. The seal of the epoch must list every spend its committee voted for: a member
//! prevotes only for a seal whose list names every spend it voted for itself, and votes for no
//! spend once it has begun voting on the seal. So a certified spend is always listed, and every
//! node applies the listed spends in the seal's order, checking each again. Two listed spends of
//! one nullifier freeze it until a certificate for one of them is shown.

use super::*;

use xcr_net::{MAX_SEAL_POOL_RELEASES, MAX_SEAL_POOL_SPENDS, SealPoolSpendList};
use xcr_stark::pool::{NoteFrontier, anchor_key, digest_bytes};
use xcr_stark::pool_tx::{PoolTx, note_bytes};
use xcr_storage::{PqPoolFastState, pq_nullifier_key};

/// Seals whose note-tree roots a pool spend may prove against.
pub(crate) const POOL_ANCHOR_WINDOW: usize = 32;
/// The file in which a member records its pool-spend votes before signing them.
pub(super) const POOL_SPEND_VOTES_FILE: &str = "pool_spend_votes.bin";
const POOL_SPEND_VOTES_MAGIC: [u8; 8] = *b"XCRPSV01";
/// Request ids of pool-spend votes this node collects have this bit set, so a vote reply is
/// never taken for a payment's.
pub(super) const POOL_REQUEST_BIT: u64 = 1 << 63;
/// Most spends a node holds that no seal has applied yet.
const MAX_HELD_SPENDS: usize = 4 * MAX_SEAL_POOL_SPENDS;
/// Most statuses a node remembers for wallets asking about a spend.
const MAX_KEPT_STATUS: usize = 16_384;
/// Most settled spends whose encrypted outputs a node keeps for wallets asking after them.
const MAX_KEPT_OUTPUTS: usize = 4_096;
/// Most seal pool-spend lists a node keeps for the active epoch.
const MAX_KEPT_LISTS: usize = 16;

/// What a pool-spend vote signs: the spend's transaction id, bound to the network and its
/// genesis under its own domain, so a pool-spend vote never counts as a payment vote.
pub(crate) fn pool_spend_vote_digest(chain: &ChainDomain, tx_id: &Hash32) -> Hash32 {
    xcr_crypto::chain_domain_hash("XCR.POOL.SPEND_VOTE.V1", chain, &[tx_id.as_bytes()])
}

/// Most pool spends one member votes for in an epoch: the union of every member's votes then
/// always fits one seal's list.
pub(crate) fn member_vote_cap(max_committee_members: usize) -> usize {
    MAX_SEAL_POOL_SPENDS / max_committee_members.max(1)
}

/// Whether a pool transaction goes through the fast path: it spends notes, takes nothing from
/// a Pocket (a deposit stays a contract operation) and is no estate sweep.
pub(crate) fn is_fast_spend(tx: &PoolTx) -> bool {
    !tx.nullifiers.is_empty() && tx.deposit.is_none() && tx.legacy_sweep.is_none()
}

/// A pool transaction the fast path takes, with its id and nullifier keys.
#[derive(Clone, Debug)]
pub(crate) struct PoolSpend {
    pub(crate) tx: PoolTx,
    /// The transaction's canonical bytes.
    pub(crate) bytes: Vec<u8>,
    pub(crate) id: Hash32,
    pub(crate) nullifiers: Vec<Hash32>,
}

impl PoolSpend {
    /// Reads a pool spend, refusing one the fast path does not take or that names a nullifier
    /// twice.
    pub(crate) fn decode(chain: &ChainDomain, bytes: &[u8]) -> Option<Self> {
        let tx = PoolTx::from_bytes(bytes)?;
        if !is_fast_spend(&tx) {
            return None;
        }
        let nullifiers: Vec<Hash32> = tx
            .nullifiers
            .iter()
            .map(|nf| pq_nullifier_key(&digest_bytes(nf)))
            .collect();
        if nullifiers.len() == 2 && nullifiers[0] == nullifiers[1] {
            return None;
        }
        Some(Self {
            id: tx.tx_id(chain),
            bytes: tx.to_bytes(),
            tx,
            nullifiers,
        })
    }
}

/// The note-tree root as the ledger holds it now.
pub(crate) fn current_note_root(ledger: &PersistentLedger) -> Option<Hash32> {
    let frontier = if ledger.pq_pool_frontier.is_empty() {
        NoteFrontier::default()
    } else {
        NoteFrontier::from_bytes(&ledger.pq_pool_frontier)?
    };
    // The era being filled: eras roll over only when full, so the notes before the current
    // tree's are a whole number of eras. Anchors are keyed by era as the pool keys its roots.
    let era = (ledger.pq_pool_notes.len() as u64).saturating_sub(frontier.len()) >> 32;
    Some(anchor_key(u32::try_from(era).ok()?, &frontier.root()))
}

/// The checks a member makes before it votes, and every node again when a seal applies the
/// spend, against the ledger as the seal that opened the epoch left it: not recorded already,
/// the fee, the turnstile, a root among `anchors`, nullifiers unspent and not frozen, the
/// withdrawal's Pocket, and (with `verify_proof`) the proof.
pub(crate) fn check_spend(
    chain: &ChainDomain,
    spend: &PoolSpend,
    ledger: &PersistentLedger,
    min_fee_bits: u64,
    anchors: &[Hash32],
    verify_proof: bool,
) -> Result<(), &'static str> {
    if ledger.spent_nullifiers.contains(&spend.id) {
        return Err("pool spend already recorded");
    }
    // A deposit or a legacy sweep is a contract operation, whatever list names it: it never
    // enters the pool through the fast path, so the deposit gate of the contract path holds.
    if !is_fast_spend(&spend.tx) {
        return Err("not a pool spend: deposits and legacy sweeps are contract operations");
    }
    if spend.tx.fee < min_fee_bits {
        return Err("fee below the minimum");
    }
    let value_balance = spend.tx.value_balance().ok_or("amounts out of range")?;
    if i128::from(ledger.pq_pool_balance.bits()) < i128::from(value_balance) {
        return Err("turnstile: the pool doesn't hold that much");
    }
    if !anchors.contains(&anchor_key(spend.tx.era, &spend.tx.root)) {
        return Err("the root it proves against is not a recent seal's (stale or unknown anchor)");
    }
    for nf in &spend.nullifiers {
        if ledger.spent_nullifiers.contains(nf) {
            return Err("double spend: nullifier already used");
        }
        if ledger.pq_pool_fast.is_frozen(nf) {
            return Err("nullifier frozen: its owner signed two competing spends");
        }
    }
    if let Some(w) = &spend.tx.withdrawal
        && !ledger.pockets.contains_key(&w.to)
    {
        return Err("withdrawal recipient Pocket not found");
    }
    if verify_proof && spend.tx.verify_proof(chain).is_err() {
        return Err("invalid spend proof");
    }
    Ok(())
}

/// A member's verdict on a seal's pool-spend list.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ListVerdict {
    /// The member may vote for the seal.
    Fine,
    /// The member lacks these transactions (or certificates); it asks for them and waits.
    Missing(Vec<Hash32>),
    /// The member must not vote for the seal.
    Refused(&'static str),
}

/// What a node knows of pool spends: the spends it holds, their certificates, this member's own
/// votes, and the lists seals name.
#[derive(Default)]
pub(crate) struct PoolSpendBook {
    /// Spends held and not yet applied, with the epoch they were first seen in.
    pub(crate) held: BTreeMap<Hash32, (PoolSpend, EpochId)>,
    /// Certificates of held spends.
    pub(crate) certs: BTreeMap<Hash32, QuorumCertificate>,
    /// The epoch of [`Self::my_votes`] and [`Self::seal_began`].
    pub(crate) votes_epoch: EpochId,
    /// This member's votes in `votes_epoch`: each spend with its nullifiers.
    pub(crate) my_votes: BTreeMap<Hash32, Vec<Hash32>>,
    /// Whether this member has begun voting on `votes_epoch`'s seal: it votes for no more spends.
    pub(crate) seal_began: bool,
    /// What happened to recent spends, for wallets: `(state, epoch)`.
    pub(crate) status: BTreeMap<Hash32, (u8, u64)>,
    status_order: VecDeque<Hash32>,
    /// Seal pool-spend lists by digest.
    pub(crate) lists: BTreeMap<Hash32, SealPoolSpendList>,
    /// The encrypted outputs of recently settled spends, so a recipient that asks after the
    /// seal still learns what it was paid.
    pub(crate) settled_outputs: BTreeMap<Hash32, Vec<Vec<u8>>>,
    settled_order: VecDeque<Hash32>,
    data_dir: Option<PathBuf>,
}

impl PoolSpendBook {
    /// The book of a node whose data directory is `data_dir`, with the votes it recorded before
    /// it last stopped.
    pub(crate) fn open(data_dir: &Path) -> Self {
        let mut book = Self {
            data_dir: Some(data_dir.to_path_buf()),
            ..Self::default()
        };
        if let Ok(bytes) = fs::read(data_dir.join(POOL_SPEND_VOTES_FILE))
            && let Some((epoch, began, votes)) = decode_votes(&bytes)
        {
            book.votes_epoch = epoch;
            book.seal_began = began;
            book.my_votes = votes;
        }
        book
    }

    /// Moves this member's record to `epoch`: votes of an earlier epoch no longer bind once its
    /// seal is applied.
    fn roll_to(&mut self, epoch: EpochId) {
        if self.votes_epoch != epoch {
            self.votes_epoch = epoch;
            self.my_votes.clear();
            self.seal_began = false;
        }
    }

    /// Whether this member may vote for `spend` in `epoch`: it has not begun voting on the
    /// epoch's seal, has room for another vote, and has locked none of the spend's nullifiers to
    /// another spend. Voting again for a spend it already voted for is allowed.
    pub(crate) fn may_vote(
        &self,
        epoch: EpochId,
        spend: &PoolSpend,
        cap: usize,
    ) -> Result<(), &'static str> {
        let (votes, began) = if self.votes_epoch == epoch {
            (&self.my_votes, self.seal_began)
        } else {
            (&BTreeMap::new(), false)
        };
        if votes.contains_key(&spend.id) {
            return if began {
                Err("this epoch's seal vote has begun; send again in the next epoch")
            } else {
                Ok(())
            };
        }
        if began {
            return Err("this epoch's seal vote has begun; send again in the next epoch");
        }
        if votes.len() >= cap {
            return Err("this member has voted for as many pool spends as an epoch allows");
        }
        for (other, nullifiers) in votes {
            if nullifiers.iter().any(|nf| spend.nullifiers.contains(nf)) {
                let _ = other;
                return Err("a nullifier is locked to another spend");
            }
        }
        Ok(())
    }

    /// Records a vote for `spend` in `epoch`, on disk before the caller signs it.
    pub(crate) fn record_vote(&mut self, epoch: EpochId, spend: &PoolSpend) -> io::Result<()> {
        self.roll_to(epoch);
        if self
            .my_votes
            .insert(spend.id, spend.nullifiers.clone())
            .is_none()
        {
            self.save()?;
        }
        Ok(())
    }

    /// Records, on disk, that this member has begun voting on the seal of `epoch`: it votes for
    /// no more spends of that epoch. Called before any seal vote is decided on.
    pub(crate) fn begin_seal(&mut self, epoch: EpochId) -> io::Result<()> {
        self.roll_to(epoch);
        if !self.seal_began {
            self.seal_began = true;
            self.save()?;
        }
        Ok(())
    }

    fn save(&mut self) -> io::Result<()> {
        let Some(dir) = &self.data_dir else {
            return Ok(());
        };
        let tmp = dir.join(format!("{POOL_SPEND_VOTES_FILE}.tmp"));
        let path = dir.join(POOL_SPEND_VOTES_FILE);
        let mut file = fs::File::create(&tmp)?;
        file.write_all(&encode_votes(
            self.votes_epoch,
            self.seal_began,
            &self.my_votes,
        ))?;
        file.sync_all()?;
        drop(file);
        xcr_durable_fs::rename_durably(&tmp, &path)
    }

    /// Keeps a spend this node has checked. `false` if it was held already or there is no room.
    pub(crate) fn hold(&mut self, spend: PoolSpend, epoch: EpochId) -> bool {
        if self.held.contains_key(&spend.id) || self.held.len() >= MAX_HELD_SPENDS {
            return false;
        }
        self.note_status(spend.id, xcr_net::POOL_SPEND_VOTING, epoch.0);
        self.held.insert(spend.id, (spend, epoch));
        true
    }

    /// Keeps a spend's certificate (already verified). `false` if one was kept already.
    /// Whether another spend this node holds a certificate for uses one of `spend`'s nullifiers.
    /// Such a spend can never be certified in the same epoch, so the wallet is told at once.
    pub(crate) fn conflicts_with_final(&self, spend: &PoolSpend) -> bool {
        self.certs.keys().any(|id| {
            *id != spend.id
                && self.held.get(id).is_some_and(|(other, _)| {
                    other
                        .nullifiers
                        .iter()
                        .any(|nf| spend.nullifiers.contains(nf))
                })
        })
    }

    pub(crate) fn certify(&mut self, id: Hash32, certificate: QuorumCertificate) -> bool {
        if self.certs.contains_key(&id) {
            return false;
        }
        let epoch = certificate.epoch.0;
        self.certs.insert(id, certificate);
        if self
            .status
            .get(&id)
            .is_none_or(|(state, _)| *state == xcr_net::POOL_SPEND_VOTING)
        {
            self.note_status(id, xcr_net::POOL_SPEND_FINAL, epoch);
        }
        true
    }

    /// Records what a seal did to a spend, replacing what was known before.
    pub(crate) fn note_status_now(&mut self, id: Hash32, state: u8, epoch: u64) {
        self.status.remove(&id);
        self.note_status(id, state, epoch);
    }

    pub(crate) fn note_status(&mut self, id: Hash32, state: u8, epoch: u64) {
        if self.status.insert(id, (state, epoch)).is_none() {
            self.status_order.push_back(id);
            while self.status_order.len() > MAX_KEPT_STATUS {
                if let Some(old) = self.status_order.pop_front() {
                    self.status.remove(&old);
                }
            }
        }
    }

    /// Keeps a seal's pool-spend list. `false` if it is malformed or kept already.
    pub(crate) fn keep_list(&mut self, list: SealPoolSpendList) -> bool {
        if !list.is_well_formed() || list.is_empty() {
            return false;
        }
        let digest = list.digest();
        if self.lists.contains_key(&digest) {
            return false;
        }
        while self.lists.len() >= MAX_KEPT_LISTS {
            self.lists.pop_first();
        }
        self.lists.insert(digest, list);
        true
    }

    /// The list a proposer puts in its seal for `epoch`: every held spend that still passes its
    /// checks (this member's own votes first, then certified ones, then the rest, up to the
    /// limit), and every frozen spend it holds a certificate for from the epoch it was frozen
    /// in.
    pub(crate) fn build_list(
        &self,
        chain: &ChainDomain,
        epoch: EpochId,
        ledger: &PersistentLedger,
        min_fee_bits: u64,
    ) -> SealPoolSpendList {
        let anchors = &ledger.pq_pool_fast.anchors;
        let mine = |id: &Hash32| self.votes_epoch == epoch && self.my_votes.contains_key(id);
        let mut ranked: Vec<(u8, Hash32)> = self
            .held
            .values()
            .filter(|(spend, _)| {
                check_spend(chain, spend, ledger, min_fee_bits, anchors, false).is_ok()
            })
            .map(|(spend, _)| {
                let rank = if mine(&spend.id) {
                    0
                } else if self.certs.contains_key(&spend.id) {
                    1
                } else {
                    2
                };
                (rank, spend.id)
            })
            .collect();
        ranked.sort();
        let mut spends: Vec<Hash32> = ranked
            .into_iter()
            .take(MAX_SEAL_POOL_SPENDS)
            .map(|(_, id)| id)
            .collect();
        spends.sort();
        let mut releases: Vec<Hash32> = self
            .certs
            .iter()
            .filter(|(id, cert)| {
                self.held
                    .get(*id)
                    .is_some_and(|(spend, _)| releasable(spend, cert, &ledger.pq_pool_fast))
            })
            .map(|(id, _)| *id)
            .take(MAX_SEAL_POOL_RELEASES)
            .collect();
        releases.sort();
        SealPoolSpendList { spends, releases }
    }

    /// A member's verdict on the pool-spend list of a seal for `epoch`: it must name every spend
    /// the member voted for in that epoch, and the member must hold every listed transaction
    /// and a certificate for every release.
    pub(crate) fn judge_list(
        &self,
        epoch: EpochId,
        list: &SealPoolSpendList,
        frozen: &PqPoolFastState,
    ) -> ListVerdict {
        if !list.is_well_formed() {
            return ListVerdict::Refused("malformed pool-spend list");
        }
        if self.votes_epoch == epoch {
            for id in self.my_votes.keys() {
                if list.spends.binary_search(id).is_err()
                    && list.releases.binary_search(id).is_err()
                {
                    return ListVerdict::Refused(
                        "the seal leaves out a pool spend this member voted for",
                    );
                }
            }
        }
        let mut missing: Vec<Hash32> = list
            .spends
            .iter()
            .chain(&list.releases)
            .filter(|id| !self.held.contains_key(*id))
            .copied()
            .collect();
        for id in &list.releases {
            match (self.held.get(id), self.certs.get(id)) {
                (Some((spend, _)), Some(cert)) => {
                    if !releasable(spend, cert, frozen) {
                        return ListVerdict::Refused("a release has no certificate from its epoch");
                    }
                }
                (Some(_), None) => missing.push(*id),
                (None, _) => {}
            }
        }
        if missing.is_empty() {
            ListVerdict::Fine
        } else {
            missing.sort();
            missing.dedup();
            ListVerdict::Missing(missing)
        }
    }

    /// The listed transactions this node does not hold.
    pub(crate) fn missing(&self, list: &SealPoolSpendList) -> Vec<Hash32> {
        list.spends
            .iter()
            .chain(&list.releases)
            .filter(|id| !self.held.contains_key(*id))
            .copied()
            .collect()
    }

    /// After a seal: forgets the spends it applied or that can no longer apply, except frozen
    /// ones still waiting for a certificate, and the seal's lists.
    pub(crate) fn after_seal(&mut self, ledger: &PersistentLedger, sealed: EpochId) {
        let fast = &ledger.pq_pool_fast;
        let mut settled = Vec::new();
        self.held.retain(|id, (spend, seen)| {
            let done = ledger.spent_nullifiers.contains(id)
                || spend
                    .nullifiers
                    .iter()
                    .any(|nf| ledger.spent_nullifiers.contains(nf));
            let waits_for_certificate = spend.nullifiers.iter().any(|nf| {
                fast.frozen_candidates(nf)
                    .is_some_and(|(_, candidates)| candidates.contains(id))
            });
            if ledger.spent_nullifiers.contains(id) {
                settled.push((
                    *id,
                    spend.tx.outputs.iter().map(note_bytes).collect::<Vec<_>>(),
                ));
            }
            !done && (waits_for_certificate || seen.0 + 1 >= sealed.0)
        });
        for (id, outputs) in settled {
            if self.settled_outputs.insert(id, outputs).is_none() {
                self.settled_order.push_back(id);
            }
            while self.settled_order.len() > MAX_KEPT_OUTPUTS {
                if let Some(old) = self.settled_order.pop_front() {
                    self.settled_outputs.remove(&old);
                }
            }
        }
        let held = &self.held;
        self.certs.retain(|id, _| held.contains_key(id));
        self.lists.clear();
    }
}

/// Whether `cert` releases the frozen spend `spend`: each of its nullifiers is frozen with the
/// spend among the competitors, in the epoch the certificate is from.
fn releasable(spend: &PoolSpend, cert: &QuorumCertificate, fast: &PqPoolFastState) -> bool {
    spend.nullifiers.iter().all(|nf| {
        fast.frozen_candidates(nf)
            .is_some_and(|(epoch, candidates)| {
                epoch == cert.epoch && candidates.contains(&spend.id)
            })
    })
}

fn encode_votes(epoch: EpochId, began: bool, votes: &BTreeMap<Hash32, Vec<Hash32>>) -> Vec<u8> {
    let mut out = POOL_SPEND_VOTES_MAGIC.to_vec();
    out.extend_from_slice(&epoch.0.to_le_bytes());
    out.push(u8::from(began));
    out.extend_from_slice(&(votes.len() as u32).to_le_bytes());
    for (id, nullifiers) in votes {
        out.extend_from_slice(id.as_bytes());
        out.push(nullifiers.len() as u8);
        for nf in nullifiers {
            out.extend_from_slice(nf.as_bytes());
        }
    }
    let check = xcr_crypto::domain_hash("XCR.NODE.POOL_SPEND_VOTES.V1", &[&out]);
    out.extend_from_slice(check.as_bytes());
    out
}

type RecordedVotes = (EpochId, bool, BTreeMap<Hash32, Vec<Hash32>>);

fn decode_votes(bytes: &[u8]) -> Option<RecordedVotes> {
    let (body, check) = bytes.split_at_checked(bytes.len().checked_sub(32)?)?;
    if xcr_crypto::domain_hash("XCR.NODE.POOL_SPEND_VOTES.V1", &[body]).as_bytes() != check {
        return None;
    }
    let rest = body.strip_prefix(&POOL_SPEND_VOTES_MAGIC)?;
    let take32 = |b: &[u8], at: usize| -> Option<Hash32> {
        Some(Hash32::from_bytes(b.get(at..at + 32)?.try_into().ok()?))
    };
    let epoch = EpochId(u64::from_le_bytes(rest.get(0..8)?.try_into().ok()?));
    let began = *rest.get(8)? != 0;
    let count = u32::from_le_bytes(rest.get(9..13)?.try_into().ok()?) as usize;
    let mut at = 13;
    let mut votes = BTreeMap::new();
    for _ in 0..count {
        let id = take32(rest, at)?;
        let n = *rest.get(at + 32)? as usize;
        at += 33;
        let mut nullifiers = Vec::with_capacity(n);
        for _ in 0..n {
            nullifiers.push(take32(rest, at)?);
            at += 32;
        }
        votes.insert(id, nullifiers);
    }
    Some((epoch, began, votes))
}

/// What applying a seal's pool spends did to each listed spend.
pub(crate) type PoolSpendOutcomes = Vec<(Hash32, u8)>;

/// Applies the pool spends a seal for `epoch` lists, before its contract operations: releases
/// first, then each listed spend in order, every one checked again against the anchors as they
/// stood before the seal. Spends of one nullifier that more than one valid listed spend uses
/// are not applied; their nullifiers are frozen. `lookup` gives each listed transaction, which
/// the caller has made sure it holds. Every node that applies the seal does exactly the same.
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_seal_pool_spends(
    chain: &ChainDomain,
    epoch: EpochId,
    list: &SealPoolSpendList,
    lookup: &dyn Fn(&Hash32) -> Option<PoolSpend>,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    data_dir: Option<&Path>,
    unsettled_fee_bits: &mut i64,
    rules: &ProtocolRules,
) -> io::Result<PoolSpendOutcomes> {
    let min_fee_bits = rules.min_base_fee_bits;
    crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
        let mut outcomes = Vec::new();
        let anchors = ledger.pq_pool_fast.anchors.clone();
        let mut fast = ledger.pq_pool_fast.clone();
        // Releases: a frozen spend with a certificate from the epoch it was frozen in. At most
        // one competitor can have one; the members that voted for the seal checked it.
        for id in &list.releases {
            let Some(spend) = lookup(id) else {
                outcomes.push((*id, xcr_net::POOL_SPEND_REFUSED));
                continue;
            };
            let candidate = spend.nullifiers.iter().all(|nf| {
                fast.frozen_candidates(nf)
                    .is_some_and(|(_, candidates)| candidates.contains(id))
            });
            if !candidate || spend.tx.verify_proof(chain).is_err() {
                outcomes.push((*id, xcr_net::POOL_SPEND_REFUSED));
                continue;
            }
            // Thaw its nullifiers, then apply it as any pool transaction against the roots the
            // tree has had (its root was an anchor when it was frozen).
            fast.frozen
                .retain(|(nf, _, _)| !spend.nullifiers.contains(nf));
            ledger.append_nosync(fast.to_record())?;
            let (answer, applied, _) = crate::pq_pool::apply_decoded_pool_tx(
                chain,
                &spend.tx,
                ledger,
                stealth_announcements,
                data_dir,
                unsettled_fee_bits,
                rules,
                crate::pq_pool::RootCheck::AnyKnown,
                true,
            )?;
            let _ = answer;
            outcomes.push((
                *id,
                if applied {
                    xcr_net::POOL_SPEND_SETTLED
                } else {
                    xcr_net::POOL_SPEND_REFUSED
                },
            ));
        }
        // The listed spends that pass every check against the ledger before the seal.
        let mut valid: Vec<PoolSpend> = Vec::with_capacity(list.spends.len());
        for id in &list.spends {
            match lookup(id) {
                Some(spend)
                    if check_spend(chain, &spend, ledger, min_fee_bits, &anchors, true).is_ok() =>
                {
                    valid.push(spend);
                }
                _ => outcomes.push((*id, xcr_net::POOL_SPEND_REFUSED)),
            }
        }
        let mut uses: BTreeMap<Hash32, usize> = BTreeMap::new();
        for spend in &valid {
            for nf in &spend.nullifiers {
                *uses.entry(*nf).or_default() += 1;
            }
        }
        let mut newly_frozen = Vec::new();
        for spend in &valid {
            if spend.nullifiers.iter().any(|nf| uses[nf] > 1) {
                for nf in &spend.nullifiers {
                    newly_frozen.push((*nf, epoch, spend.id));
                }
                outcomes.push((spend.id, xcr_net::POOL_SPEND_FROZEN));
                continue;
            }
            let (_, applied, _) = crate::pq_pool::apply_decoded_pool_tx(
                chain,
                &spend.tx,
                ledger,
                stealth_announcements,
                data_dir,
                unsettled_fee_bits,
                rules,
                crate::pq_pool::RootCheck::Anchors(&anchors),
                true,
            )?;
            outcomes.push((
                spend.id,
                if applied {
                    xcr_net::POOL_SPEND_SETTLED
                } else {
                    xcr_net::POOL_SPEND_REFUSED
                },
            ));
        }
        if !newly_frozen.is_empty() {
            fast.frozen.extend(newly_frozen);
            fast.frozen.sort();
            fast.frozen.dedup();
            fast.frozen.truncate(xcr_storage::MAX_PQ_POOL_FROZEN_ROWS);
        }
        if fast != ledger.pq_pool_fast {
            ledger.append_nosync(fast.to_record())?;
        }
        Ok(outcomes)
    })
}

/// After a seal, records the note-tree root as the newest anchor and drops the oldest beyond
/// [`POOL_ANCHOR_WINDOW`].
pub(crate) fn record_seal_anchor(ledger: &mut PersistentLedger) -> io::Result<()> {
    let Some(root) = current_note_root(ledger) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "corrupted pq_pool_frontier in ledger",
        ));
    };
    let mut fast = ledger.pq_pool_fast.clone();
    fast.anchors.push(root);
    let excess = fast.anchors.len().saturating_sub(POOL_ANCHOR_WINDOW);
    fast.anchors.drain(..excess);
    ledger.append_nosync(fast.to_record())?;
    Ok(())
}
