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

//! Ledger sync over the WAN: the in-flight download, paging, served snapshots and building or importing sync items.

use super::*;
use xcr_crypto::Sha256;

/// The contents of the seal a snapshot was taken right after: its epoch, contract operations,
/// reserves, settled fees and shares.
pub(super) type SyncedSealBody = (
    EpochId,
    Vec<Hash32>,
    SealReserves,
    Amount,
    Vec<(ComputeShare, PublicKey, PublicKey)>,
);

/// The ledger as it stood right after one seal this node applied, kept to serve joiners once
/// the next seal's certificate attests its root.
pub(super) struct SealSnapshot {
    /// The epoch of the seal it was taken right after.
    pub(super) epoch: EpochId,
    pub(super) root: Hash32,
    pub(super) items: Arc<Vec<SyncItem>>,
}

/// Snapshots kept: the one the latest certificate attests, and the one the next will.
pub(super) const SEAL_SNAPSHOTS_KEPT: usize = 2;

/// The root a validator's precommit attests for the state it held right after a seal: the
/// ledger's state root together with the digest of every item of its catch-up snapshot
/// ([`SnapshotDigest`]). The state root alone leaves out what the ledger tree does not hold,
/// such as the fees waiting for the next seal, the finalized transaction ids and the reward
/// tallies; with the digest, nothing a joiner adopts from a snapshot is left unproven.
pub(super) fn attested_snapshot_root(ledger_root: &Hash32, items_digest: &Hash32) -> Hash32 {
    domain_hash(
        "XCR.NODE.SNAPSHOT_ROOT.V1",
        &[ledger_root.as_bytes(), items_digest.as_bytes()],
    )
}

/// A running digest of a snapshot's state items, in the order they are served. It leaves out
/// what is proven another way: the chain of seals and the validator key bundles its
/// certificates need (checked against the certificates), and hybrid account key bundles (each
/// must hash to its account's key commitment, `PersistentLedger::key_bundle_fits`).
pub(super) struct SnapshotDigest {
    hasher: Sha256,
    buf: Vec<u8>,
}

impl SnapshotDigest {
    pub(super) fn new() -> Self {
        let mut hasher = Sha256::new();
        let domain = "XCR.NODE.SNAPSHOT_ITEMS.V1";
        hasher.update(&(domain.len() as u32).to_le_bytes());
        hasher.update(domain.as_bytes());
        Self {
            hasher,
            buf: Vec::new(),
        }
    }

    /// Whether `item` is part of the digest.
    pub(super) fn covers(item: &SyncItem) -> bool {
        !matches!(
            item,
            SyncItem::KeyBundle { .. }
                | SyncItem::ValidatorKeyBundle(_)
                | SyncItem::GenesisSealLink { .. }
                | SyncItem::SealLink { .. }
                | SyncItem::HandoverSealLink { .. }
                | SyncItem::Unrecognized { .. }
        )
    }

    pub(super) fn add(&mut self, item: &SyncItem) {
        if !Self::covers(item) {
            return;
        }
        self.buf.clear();
        item.encode_into(&mut self.buf);
        self.hasher.update(&(self.buf.len() as u64).to_le_bytes());
        self.hasher.update(&self.buf);
    }

    pub(super) fn finish(self) -> Hash32 {
        Hash32(self.hasher.finalize())
    }
}

#[derive(Default)]
pub(super) struct InFlightWanSync {
    /// The digest of the state items received so far, in order ([`SnapshotDigest`]); taken
    /// when the last page is in.
    pub(super) items_digest: Option<SnapshotDigest>,
    /// [`Self::items_digest`] once every page is in.
    pub(super) digest: Hash32,
    pub(super) peer: Option<SocketAddr>,
    /// The source peer's snapshot being paged through; 0 until its first page arrives.
    pub(super) snapshot_id: u64,
    /// Pages in the snapshot, known from its first page.
    pub(super) total_pages: u32,
    /// The next page to apply. Pages are applied strictly in order.
    pub(super) next_apply: u32,
    /// The next page not yet requested.
    pub(super) next_request: u32,
    /// Pages that arrived ahead of `next_apply`, waiting their turn.
    pub(super) received: BTreeMap<u32, Vec<SyncItem>>,
    /// Bytes of sync items kept for this snapshot, whether applied or still waiting.
    /// See [`MAX_UNCERTIFIED_SYNC_BYTES`].
    pub(super) held_bytes: usize,
    /// Pages asked for and not yet received, with when they were last asked for.
    pub(super) requested: BTreeMap<u32, Instant>,
    pub(super) last_progress_at: Option<Instant>,
    pub(super) active_epoch: EpochId,
    pub(super) settled_epoch: EpochId,
    pub(super) active_epoch_seed: Hash32,
    pub(super) circulating_supply: Amount,
    pub(super) total_burned: Amount,
    pub(super) endurance_balance: Amount,
    pub(super) unsettled_fee_bits: i64,
    /// The time of the seal that opened `active_epoch`.
    pub(super) seal_time_unix: u64,
    pub(super) pockets: BTreeMap<Address, StoredPocket>,
    pub(super) stealth_utxos: BTreeMap<Address, Amount>,
    pub(super) spent_nullifiers: BTreeSet<Hash32>,
    pub(super) finalized_txs: BTreeSet<Hash32>,
    pub(super) key_bundles: BTreeMap<Address, HybridKeyBundle>,
    /// Validator key bundles the chain's certificates need, by address.
    pub(super) validator_bundles: BTreeMap<Address, HybridKeyBundle>,
    pub(super) contract_records: Vec<Vec<u8>>,
    pub(super) miner_balances: BTreeMap<Address, Amount>,
    /// The chain of seals from Epoch 0 through the seal after the snapshot's.
    pub(super) links: Vec<SealLink>,
    pub(super) seal_body: Option<SyncedSealBody>,
    /// Tag of the first critical item the peer sent that this release doesn't know.
    pub(super) unrecognized_critical_tag: Option<u8>,
}

impl InFlightWanSync {
    /// Starts syncing from `peer`. The caller sends the first request (page 0 of a new
    /// snapshot), which this records as in flight.
    pub(super) fn begin(&mut self, peer: SocketAddr) {
        let now = Instant::now();
        *self = Self {
            peer: Some(peer),
            last_progress_at: Some(now),
            requested: BTreeMap::from([(0, now)]),
            ..Self::default()
        };
    }

    /// Starts over on snapshot `snapshot_id`, dropping everything gathered so far. Every
    /// item must come from one snapshot, or the joiner could miss or repeat state.
    pub(super) fn restart_on_snapshot(&mut self, snapshot_id: u64, total_pages: u32) {
        let (peer, progress) = (self.peer, self.last_progress_at);
        *self = Self {
            peer,
            snapshot_id,
            total_pages,
            next_request: 1,
            last_progress_at: progress,
            ..Self::default()
        };
    }

    /// Takes one page from the source peer. Pages may arrive in any order; they are applied
    /// in order, and the sync is complete once the last one is applied.
    ///
    /// A page more than [`SYNC_PAGE_WINDOW`] ahead of the next one to apply is ignored, so a
    /// peer cannot fill memory with pages it was never going to be asked for yet. A snapshot
    /// that names more than [`MAX_SYNC_PAGES`] pages, or whose items pass
    /// [`MAX_UNCERTIFIED_SYNC_BYTES`] before the last page, is [`SyncProgress::OverLimit`]:
    /// the certificate check runs only when the snapshot is complete, and until then this is
    /// the peer's word. An empty page is ignored. Page 0 of a different snapshot replaces
    /// what was gathered, but it does not count as progress: the stall timer stays where the
    /// previous snapshot left it, so a peer cannot postpone the stall by restarting forever.
    pub(super) fn accept(
        &mut self,
        snapshot_id: u64,
        page: u32,
        total_pages: u32,
        items: Vec<SyncItem>,
        now: Instant,
    ) -> SyncProgress {
        self.accept_bounded(
            snapshot_id,
            page,
            total_pages,
            items,
            now,
            MAX_SYNC_PAGES,
            MAX_UNCERTIFIED_SYNC_BYTES,
        )
    }

    /// [`Self::accept`] with the page-count and byte caps passed in, so tests can trip them
    /// without building a snapshot of hundreds of megabytes.
    pub(super) fn accept_bounded(
        &mut self,
        snapshot_id: u64,
        page: u32,
        total_pages: u32,
        items: Vec<SyncItem>,
        now: Instant,
        max_pages: u32,
        max_bytes: usize,
    ) -> SyncProgress {
        // A page with nothing in it is not a snapshot. Honest pages always carry at least
        // one item (`paginate_sync_items` only opens a page for an item).
        if items.is_empty() {
            return SyncProgress::Ignored;
        }
        let page_bytes = items
            .iter()
            .fold(0usize, |n, item| n.saturating_add(item.framed_len()));
        // A snapshot already under way is being replaced. `restart_on_snapshot` keeps the
        // stall time; this page must not move it forward either.
        let replacing = self.snapshot_id != 0 && snapshot_id != self.snapshot_id;
        if snapshot_id != self.snapshot_id {
            // The first page, or the peer no longer has our snapshot and sent page 0 of a
            // new one. Either way, start again from it — unless the new snapshot is already
            // past what this node will hold before a certificate.
            if snapshot_id == 0 || page != 0 {
                return SyncProgress::Ignored;
            }
            if total_pages == 0 || total_pages > max_pages || page_bytes > max_bytes {
                return SyncProgress::OverLimit;
            }
            self.restart_on_snapshot(snapshot_id, total_pages);
        } else if total_pages != self.total_pages
            || page < self.next_apply
            || self.received.contains_key(&page)
        {
            return SyncProgress::Ignored;
        } else if page.saturating_sub(self.next_apply) >= SYNC_PAGE_WINDOW as u32 {
            return SyncProgress::Ignored;
        } else if self.held_bytes.saturating_add(page_bytes) > max_bytes {
            return SyncProgress::OverLimit;
        }
        self.held_bytes = self.held_bytes.saturating_add(page_bytes);
        self.requested.remove(&page);
        self.received.insert(page, items);
        while let Some(items) = self.received.remove(&self.next_apply) {
            self.absorb(items);
            self.next_apply += 1;
        }
        if !replacing {
            self.last_progress_at = Some(now);
        }
        if self.next_apply >= self.total_pages {
            if let Some(digest) = self.items_digest.take() {
                self.digest = digest.finish();
            }
            SyncProgress::Complete
        } else {
            SyncProgress::Progress
        }
    }

    /// The page requests to send now: pages asked for over `SYNC_PAGE_RETRY` ago again, then
    /// new pages until `SYNC_PAGE_WINDOW` are outstanding.
    pub(super) fn requests_due(&mut self, now: Instant) -> Vec<P2pMessage> {
        let mut out = Vec::new();
        for (&page, asked) in &mut self.requested {
            if now.saturating_duration_since(*asked) >= SYNC_PAGE_RETRY {
                *asked = now;
                out.push(P2pMessage::SyncChunkRequest {
                    snapshot_id: self.snapshot_id,
                    page,
                });
            }
        }
        if self.snapshot_id == 0 {
            return out; // the first page tells us the snapshot and its size
        }
        while self.next_request < self.total_pages
            && self.requested.len() + self.received.len() < SYNC_PAGE_WINDOW
        {
            let page = self.next_request;
            self.next_request += 1;
            self.requested.insert(page, now);
            out.push(P2pMessage::SyncChunkRequest {
                snapshot_id: self.snapshot_id,
                page,
            });
        }
        out
    }

    /// Adds one page's items to the state being gathered.
    pub(super) fn absorb(&mut self, items: Vec<SyncItem>) {
        let digest = self.items_digest.get_or_insert_with(SnapshotDigest::new);
        for item in items {
            digest.add(&item);
            match item {
                SyncItem::Header {
                    active_epoch: ae,
                    settled_epoch: se,
                    active_epoch_seed: seed,
                    circulating_supply,
                    total_burned,
                    endurance_balance,
                    unsettled_fee_bits: synced_fee_bits,
                    seal_time_unix,
                } => {
                    self.active_epoch = ae;
                    self.settled_epoch = se;
                    self.active_epoch_seed = seed;
                    self.circulating_supply = circulating_supply;
                    self.total_burned = total_burned;
                    self.endurance_balance = endurance_balance;
                    self.unsettled_fee_bits = synced_fee_bits;
                    self.seal_time_unix = seal_time_unix;
                }
                // The committee comes from the chain of seals, and shares of the epoch from
                // gossip: a peer's word for either is not taken.
                SyncItem::CommitteeMember { .. } | SyncItem::ActiveShare { .. } => {}
                SyncItem::Pocket {
                    address,
                    public_key,
                    state,
                } => {
                    self.pockets
                        .insert(address, StoredPocket { public_key, state });
                }
                SyncItem::StealthUtxo { address, amount } => {
                    self.stealth_utxos.insert(address, amount);
                }
                SyncItem::SpentNullifier(h) => {
                    self.spent_nullifiers.insert(h);
                }
                SyncItem::FinalizedTx(h) => {
                    self.finalized_txs.insert(h);
                }
                SyncItem::KeyBundle { address, bundle } => {
                    self.key_bundles.insert(address, bundle);
                }
                SyncItem::ValidatorKeyBundle(bundle) => {
                    self.validator_bundles
                        .insert(seal_chain_store::bundle_address(&bundle), bundle);
                }
                SyncItem::ContractRecord(rec) => self.contract_records.push(rec),
                SyncItem::MinerBalance { address, amount } => {
                    self.miner_balances.insert(address, amount);
                }
                SyncItem::SealBody {
                    epoch,
                    ops,
                    reserves,
                    settled_fees,
                    shares,
                } => {
                    self.seal_body = Some((epoch, ops, reserves, settled_fees, shares));
                }
                link @ (SyncItem::GenesisSealLink { .. }
                | SyncItem::SealLink { .. }
                | SyncItem::HandoverSealLink { .. }) => {
                    self.links.extend(seal_chain_store::item_link(link));
                }
                // State this release can't read: importing without it would leave this node
                // with wrong state, so the sync is refused once complete (`on_sync_chunk_response`).
                SyncItem::Unrecognized {
                    critical: true,
                    body,
                } => {
                    self.unrecognized_critical_tag
                        .get_or_insert(body.first().copied().unwrap_or(0));
                }
                // Optional data from a newer release: safe to go without.
                SyncItem::Unrecognized {
                    critical: false, ..
                } => {}
            }
        }
    }
}

/// What to add to `local` lifetime reward tallies so they match a peer's `synced` ones.
/// Tallies only grow, so a peer's lower or equal tally adds nothing.
pub(super) fn tally_deltas(
    local: &BTreeMap<Address, Amount>,
    synced: &BTreeMap<Address, Amount>,
) -> Vec<(Address, Amount)> {
    synced
        .iter()
        .filter_map(|(addr, &theirs)| {
            let ours = local.get(addr).copied().unwrap_or(Amount::ZERO);
            theirs
                .checked_sub(ours)
                .filter(|d| !d.is_zero())
                .map(|d| (*addr, d))
        })
        .collect()
}

/// What a catch-up page did to the sync in progress.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum SyncProgress {
    /// Not part of this sync (wrong snapshot, a duplicate, already applied, or too far ahead).
    Ignored,
    Progress,
    Complete,
    /// The peer's snapshot is larger than this node will hold before a certificate proves it.
    /// The page that crossed the limit was not kept.
    OverLimit,
}

/// Catch-up pages a joiner keeps in flight at once (each up to `MAX_SYNC_PAGE_BYTES`).
/// A page further than this ahead of the next page to apply is not stored.
pub(super) const SYNC_PAGE_WINDOW: usize = 8;
/// Most pages one catch-up snapshot may name. The peer chooses the count, and the
/// certificate check runs only after the last page; `u32::MAX` would keep the joiner
/// applying pages until it runs out of memory. A full page holds about 1,500 of the
/// smallest items, so this is on the order of a hundred million such records, and
/// [`MAX_UNCERTIFIED_SYNC_BYTES`] stops a snapshot of full pages well before that.
pub(super) const MAX_SYNC_PAGES: u32 = 65_536;
/// Most bytes of sync items held before the snapshot's seals are checked. The joiner
/// keeps the peer's state in memory until the last page, then certifies it. Past this,
/// the snapshot is refused. The cap belongs to this node, not to consensus: a later
/// release can raise it when honest ledgers grow past it.
pub(super) const MAX_UNCERTIFIED_SYNC_BYTES: usize = 512 * 1024 * 1024;
/// How long a joiner waits for a page before asking for it again.
pub(super) const SYNC_PAGE_RETRY: Duration = Duration::from_millis(300);

/// A catch-up snapshot split into pages once, so every request for page `p` gets the same items.
pub(super) struct SyncPages {
    pub(super) items: Vec<SyncItem>,
    pub(super) starts: Vec<u32>,
}

impl SyncPages {
    pub(super) fn new(items: Vec<SyncItem>) -> Self {
        let starts = paginate_sync_items(&items);
        Self { items, starts }
    }

    pub(super) fn page_count(&self) -> u32 {
        (self.starts.len() - 1) as u32
    }

    pub(super) fn page(&self, page: u32) -> Option<&[SyncItem]> {
        let p = page as usize;
        let (from, to) = (*self.starts.get(p)?, *self.starts.get(p + 1)?);
        self.items.get(from as usize..to as usize)
    }
}

/// How long a catch-up snapshot stays pinned after its last page was requested.
pub(super) const SYNC_SNAPSHOT_IDLE: Duration = Duration::from_secs(30);
/// The most catch-up snapshots a node keeps at once.
pub(super) const MAX_PINNED_SYNC_SNAPSHOTS: usize = 4;

/// The catch-up snapshots this node is serving.
///
/// A joiner pages through one snapshot from start to finish. New transactions keep changing
/// the ledger meanwhile, so each snapshot stays pinned, under its own id, while joiners use it.
/// New joiners share the latest snapshot while the state it was built from is unchanged.
pub(super) struct SyncSnapshotCache<K, V> {
    pub(super) next_id: u64,
    pub(super) latest: Option<(K, u64)>,
    pub(super) pinned: BTreeMap<u64, (Arc<V>, Instant)>,
}

/// One page request's answer from [`SyncSnapshotCache::serve`].
pub(super) struct ServedSnapshot<V> {
    pub(super) id: u64,
    pub(super) items: Arc<V>,
    /// True when the joiner must start this snapshot from index 0.
    pub(super) restart: bool,
}

impl<K: PartialEq, V> SyncSnapshotCache<K, V> {
    pub(super) fn new(first_id: u64) -> Self {
        Self {
            next_id: first_id.max(1),
            latest: None,
            pinned: BTreeMap::new(),
        }
    }

    /// Serves a request for snapshot `requested` (0 asks for a new one). The joiner keeps
    /// its pinned snapshot if it still exists; otherwise it gets the latest snapshot, built
    /// with `build` only if the state, as described by `key`, has changed.
    pub(super) fn serve(
        &mut self,
        requested: u64,
        now: Instant,
        key: impl FnOnce() -> K,
        build: impl FnOnce() -> V,
    ) -> ServedSnapshot<V> {
        self.pinned
            .retain(|_, (_, used)| now.saturating_duration_since(*used) < SYNC_SNAPSHOT_IDLE);
        if requested != 0
            && let Some((items, used)) = self.pinned.get_mut(&requested)
        {
            *used = now;
            return ServedSnapshot {
                id: requested,
                items: Arc::clone(items),
                restart: false,
            };
        }
        let key = key();
        if let Some((latest_key, id)) = &self.latest
            && *latest_key == key
            && let Some((items, used)) = self.pinned.get_mut(id)
        {
            *used = now;
            return ServedSnapshot {
                id: *id,
                items: Arc::clone(items),
                restart: true,
            };
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let items = Arc::new(build());
        while self.pinned.len() >= MAX_PINNED_SYNC_SNAPSHOTS {
            let Some(oldest) = self
                .pinned
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(id, _)| *id)
            else {
                break;
            };
            self.pinned.remove(&oldest);
        }
        self.pinned.insert(id, (Arc::clone(&items), now));
        self.latest = Some((key, id));
        ServedSnapshot {
            id,
            items,
            restart: true,
        }
    }
}

/// The state a catch-up snapshot carries, taken right after the seal of epoch
/// `active_epoch - 1` (`body`) was applied: the epoch the seal opened, the ledger, and the seal's
/// contents. The chain of seals that proves it is added when the snapshot is served.
#[allow(clippy::too_many_arguments)]
pub(super) fn build_sync_items(
    active_epoch: EpochId,
    active_epoch_seed: Hash32,
    endurance_pool: &SecurityEndurancePool,
    unsettled_fee_bits: i64,
    seal_time_unix: u64,
    ledger: &PersistentLedger,
    body: SyncItem,
) -> Vec<SyncItem> {
    let mut items = Vec::with_capacity(2 + ledger.pockets.len() + ledger.stealth_utxos.len() + 8);
    items.push(SyncItem::Header {
        active_epoch,
        settled_epoch: ledger.latest_epoch,
        active_epoch_seed,
        circulating_supply: ledger.circulating_supply,
        total_burned: ledger.total_burned,
        endurance_balance: endurance_pool.balance,
        unsettled_fee_bits,
        seal_time_unix,
    });
    items.push(body);
    for (&address, sp) in &ledger.pockets {
        items.push(SyncItem::Pocket {
            address,
            public_key: sp.public_key,
            state: sp.state.clone(),
        });
    }
    for (&address, bundle) in &ledger.key_bundles {
        items.push(SyncItem::KeyBundle {
            address,
            bundle: bundle.clone(),
        });
    }
    for (&address, &amount) in &ledger.stealth_utxos {
        items.push(SyncItem::StealthUtxo { address, amount });
    }
    for &nullifier in &ledger.spent_nullifiers {
        items.push(SyncItem::SpentNullifier(nullifier));
    }
    // Every contract's state, as the same records WAL compaction writes. They are anchored to a
    // transaction id the joiner already gets as both spent and finalized, so applying them
    // changes nothing but the contract state.
    let anchor = ledger
        .spent_nullifiers
        .iter()
        .find(|h| ledger.finalized_txs.contains(h))
        .or_else(|| ledger.spent_nullifiers.iter().next())
        .copied();
    for rec in ledger.contract_snapshot_records(anchor) {
        items.push(SyncItem::ContractRecord(rec.to_tagged_bytes()));
    }
    for (&address, &amount) in &ledger.miner_balances {
        items.push(SyncItem::MinerBalance { address, amount });
    }
    for &tx_id in &ledger.finalized_txs {
        items.push(SyncItem::FinalizedTx(tx_id));
    }
    items
}

/// Parses a peer's contract-state records (see `build_sync_items`). `None` if any record
/// doesn't parse: a newer release wrote it, or it is of a retired kind
/// ([`xcr_storage::is_retired_wal_tag`]), and importing the rest without it would leave this node
/// with wrong contract state.
pub(super) fn parse_synced_contracts(records: &[Vec<u8>]) -> Option<Vec<WalRecord>> {
    records
        .iter()
        .map(|raw| WalRecord::from_tagged_bytes(raw))
        .collect()
}

/// Applies parsed contract-state records after a catch-up sync, through the normal WAL apply.
pub(super) fn import_synced_contracts(
    ledger: &mut PersistentLedger,
    records: Vec<WalRecord>,
) -> io::Result<()> {
    for rec in records {
        ledger.append_nosync(rec)?;
    }
    Ok(())
}
