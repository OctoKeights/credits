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

//! **Sovereign Dormant Account Cold-Archival & `<1 KB` Stateless Revival** (`archival`).
//!
//! Keeps validator hot RAM flat on consumer laptops over decades without ever confiscating,
//! taxing, or freezing inactive user funds:
//! - Accounts untouched for `>= dormant_threshold_epochs` (default `1,051,200` = 2 years of
//!   1-minute epochs) are compacted out of hot `PersistentLedger.pockets` into an immutable
//!   32-byte `ArchiveRoot` (`DormantArchiveTree`).
//! - Whenever the owner returns—even 50 years later—presenting `(ArchivedPocketLeaf,
//!   ArchiveInclusionProof)` revives 100% of their `balance`, `nonce`, and `public_key` into hot
//!   state in 1 RTT while recording a one-time `revival_nullifier` so the snapshot cannot be
//!   replayed twice.
//!
//! # What stays in hot state
//!
//! Archiving is part of the ledger: [`LedgerState::archive_plan`] and
//! [`LedgerState::revival_record`] give the records that are logged ([`ArchiveRecord`]), replayed, kept by
//! compaction, sent in catch-up sync and covered by the state root.
//!
//! An archived address keeps a 20-byte [`ArchivedPocketStub`] in hot state until every one of
//! its archived pockets has been revived. The stub holds the address's **nonce floor**: the
//! highest nonce it had reached when archived. A pocket created for that address while the stub
//! exists (someone pays it before its owner returns) starts at the floor, never at `0`, so none
//! of the owner's earlier signed payments can be replayed against the new balance. Reviving
//! then **merges** the archived balance into whatever the address holds by now and keeps the
//! higher nonce.

use std::collections::{BTreeMap, BTreeSet};

use xcr_crypto::{HybridKeyBundle, PublicKey, SignatureScheme, domain_hash};
use xcr_types::{Address, Amount, EpochId, Hash32, PocketState};

use crate::radix_merkle::RadixMerkleSet;
use crate::{LedgerState, StoredPocket, WalRecord};

pub mod wire;

/// WAL tag of [`WalRecord::Archive`].
pub const TAG_ARCHIVE: u8 = 47;
/// Most pockets one [`ArchiveRecord::Archive`] may compact. Keeps the record (64 KiB) within
/// what catch-up sync carries in one contract record (96 KiB).
pub const MAX_ARCHIVE_BATCH: usize = 2_048;
/// Roots and stubs per [`ArchiveRecord::Snapshot`]: at most 70 KiB a record, for the same reason.
const SNAPSHOT_CHUNK: usize = 800;

/// Default inactivity horizon before cold-archiving (`2 years` = `1,051,200` 1-minute epochs).
pub const DEFAULT_DORMANT_THRESHOLD_EPOCHS: u64 = 1_051_200;

/// Full lossless snapshot of a cold-archived `Spending Pocket`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArchivedPocketLeaf {
    pub address: Address,
    pub public_key: PublicKey,
    pub balance: Amount,
    pub nonce: u64,
    pub daily_limit: Amount,
    pub archived_at_epoch: EpochId,
    /// The Pocket's spare commitment (`PocketState::aux_commitment`), so that it comes back
    /// with the Pocket. [`Hash32::ZERO`] while unset.
    pub aux_commitment: Hash32,
}

/// How many bytes an archived Pocket takes: 97 for the Pocket and 32 for its spare commitment.
pub const ARCHIVED_POCKET_LEAF_BYTES: usize = 129;

impl ArchivedPocketLeaf {
    /// A leaf whose spare commitment is unset hashes under V1 as it did before the slot
    /// existed; one whose slot is set hashes under V2 with the commitment.
    pub fn hash(&self) -> Hash32 {
        let epoch = self.archived_at_epoch.0.to_le_bytes();
        let balance = self.balance.bits().to_le_bytes();
        let nonce = self.nonce.to_le_bytes();
        let daily_limit = self.daily_limit.bits().to_le_bytes();
        let scheme = [self.public_key.scheme as u8];
        let mut parts: Vec<&[u8]> = vec![
            self.address.as_bytes(),
            &scheme,
            self.public_key.merkle_root.as_bytes(),
            &balance,
            &nonce,
            &daily_limit,
            &epoch,
        ];
        if self.aux_commitment == Hash32::ZERO {
            return domain_hash("XCR.ARCHIVE.POCKET_LEAF.V1", &parts);
        }
        parts.push(self.aux_commitment.as_bytes());
        domain_hash("XCR.ARCHIVE.POCKET_LEAF.V2", &parts)
    }

    /// The one-time mark that this exact archived pocket was revived from `archive_root`. It is
    /// keyed by the archive, the epoch it was made in and the whole leaf, so an address archived
    /// more than once has a distinct mark for each of its archived pockets.
    pub fn revival_nullifier(&self, archive_root: &Hash32) -> Hash32 {
        domain_hash(
            "XCR.ARCHIVE.REVIVE_NULLIFIER.V2",
            &[
                archive_root.as_bytes(),
                &self.archived_at_epoch.0.to_le_bytes(),
                self.hash().as_bytes(),
            ],
        )
    }

    /// The leaf in [`ARCHIVED_POCKET_LEAF_BYTES`] bytes.
    pub fn to_bytes(&self) -> [u8; ARCHIVED_POCKET_LEAF_BYTES] {
        let mut out = [0u8; ARCHIVED_POCKET_LEAF_BYTES];
        out[0..32].copy_from_slice(self.address.as_bytes());
        out[32] = self.public_key.scheme as u8;
        out[33..65].copy_from_slice(self.public_key.merkle_root.as_bytes());
        out[65..73].copy_from_slice(&self.balance.bits().to_le_bytes());
        out[73..81].copy_from_slice(&self.nonce.to_le_bytes());
        out[81..89].copy_from_slice(&self.daily_limit.bits().to_le_bytes());
        out[89..97].copy_from_slice(&self.archived_at_epoch.0.to_le_bytes());
        out[97..129].copy_from_slice(self.aux_commitment.as_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != ARCHIVED_POCKET_LEAF_BYTES {
            return None;
        }
        let scheme = SignatureScheme::from_u8(bytes[32])?;
        Some(Self {
            address: Address::from_bytes(bytes[0..32].try_into().ok()?),
            public_key: PublicKey {
                scheme,
                merkle_root: Hash32::from_bytes(bytes[33..65].try_into().ok()?),
            },
            balance: Amount::from_bits(u64::from_le_bytes(bytes[65..73].try_into().ok()?)),
            nonce: u64::from_le_bytes(bytes[73..81].try_into().ok()?),
            daily_limit: Amount::from_bits(u64::from_le_bytes(bytes[81..89].try_into().ok()?)),
            archived_at_epoch: EpochId(u64::from_le_bytes(bytes[89..97].try_into().ok()?)),
            aux_commitment: Hash32::from_bytes(bytes[97..129].try_into().ok()?),
        })
    }
}

/// Compact `O(log2 N)` Merkle inclusion proof inside a `DormantArchiveTree`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveInclusionProof {
    pub leaf_index: u32,
    pub siblings: Vec<Hash32>,
}

impl ArchiveInclusionProof {
    pub fn verify(&self, leaf: &ArchivedPocketLeaf, expected_archive_root: &Hash32) -> bool {
        let mut cur = leaf.hash();
        let mut idx = self.leaf_index as usize;
        for sibling in &self.siblings {
            cur = if idx & 1 == 0 {
                domain_hash(
                    "XCR.ARCHIVE.MERKLE_NODE.V1",
                    &[cur.as_bytes(), sibling.as_bytes()],
                )
            } else {
                domain_hash(
                    "XCR.ARCHIVE.MERKLE_NODE.V1",
                    &[sibling.as_bytes(), cur.as_bytes()],
                )
            };
            idx >>= 1;
        }
        &cur == expected_archive_root
    }

    pub fn byte_len(&self) -> usize {
        4 + self.siblings.len() * 32
    }
}

/// Immutable cold-archive Merkle tree built over a batch of dormant accounts.
#[derive(Clone, Debug)]
pub struct DormantArchiveTree {
    leaves: Vec<ArchivedPocketLeaf>,
    levels: Vec<Vec<Hash32>>,
}

impl DormantArchiveTree {
    pub fn build(mut leaves: Vec<ArchivedPocketLeaf>) -> Self {
        leaves.sort_by_key(|l| l.address);
        leaves.dedup_by(|a, b| a.address == b.address);

        let empty = domain_hash("XCR.ARCHIVE.EMPTY.V1", &[]);
        let padded = leaves.len().max(2).next_power_of_two();
        let mut lvl0 = Vec::with_capacity(padded);
        for l in &leaves {
            lvl0.push(l.hash());
        }
        lvl0.resize(padded, empty);

        let mut levels = vec![lvl0];
        while levels.last().unwrap().len() > 1 {
            let prev = levels.last().unwrap();
            let mut next = Vec::with_capacity(prev.len() / 2);
            for pair in prev.as_chunks::<2>().0 {
                next.push(domain_hash(
                    "XCR.ARCHIVE.MERKLE_NODE.V1",
                    &[pair[0].as_bytes(), pair[1].as_bytes()],
                ));
            }
            levels.push(next);
        }
        Self { leaves, levels }
    }

    #[inline]
    pub fn root(&self) -> Hash32 {
        self.levels.last().unwrap()[0]
    }

    pub fn prove(&self, address: &Address) -> Option<(ArchivedPocketLeaf, ArchiveInclusionProof)> {
        let pos = self
            .leaves
            .binary_search_by(|l| l.address.cmp(address))
            .ok()?;
        let leaf = self.leaves[pos];
        let mut siblings = Vec::with_capacity(self.levels.len() - 1);
        let mut idx = pos;
        for lvl_nodes in self.levels.iter().take(self.levels.len() - 1) {
            siblings.push(lvl_nodes[idx ^ 1]);
            idx >>= 1;
        }
        Some((
            leaf,
            ArchiveInclusionProof {
                leaf_index: pos as u32,
                siblings,
            },
        ))
    }
}

/// Errors returned when attempting to wake a cold-archived account back into hot validator RAM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RevivalError {
    UnknownArchiveRoot(Hash32),
    InvalidMerkleProof,
    InvalidKeyBundleCommitment,
    AlreadyRevived(Hash32),
    /// The address has no archived pocket left to revive.
    NotArchived(Address),
    /// The archived balance added to what the address holds now doesn't fit an `Amount`.
    BalanceOverflow(Address),
    StorageIo(String),
}

/// What hot state keeps for an address while it has archived pockets not yet revived.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ArchivedPocketStub {
    /// The lowest nonce the address may use next: the highest it had reached when archived.
    /// Any pocket created for the address while this stub exists starts here.
    pub nonce_floor: u64,
    /// Archived pockets of this address that haven't been revived.
    pub outstanding: u32,
    /// What those archived pockets hold in total, in bits.
    pub archived_bits: u64,
}

/// A logged change to the cold archive ([`WalRecord::Archive`], tag 47).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArchiveRecord {
    /// Moves the hot pockets of `addresses` into the archive tree with root `archive_root`,
    /// leaving a stub for each. With `evict_key_bundles` their key bundles leave hot state too.
    Archive {
        archive_root: Hash32,
        evict_key_bundles: bool,
        addresses: Vec<Address>,
    },
    /// Brings `leaf`, proven to be in `archive_root`, back into hot state.
    Revive {
        archive_root: Hash32,
        leaf: ArchivedPocketLeaf,
    },
    /// The whole archive state, as compaction and catch-up sync carry it: every archive root
    /// with the number of its pockets not yet revived, and every stub.
    Snapshot {
        roots: Vec<(Hash32, u32)>,
        stubs: Vec<(Address, ArchivedPocketStub)>,
    },
}

fn stub_leaf_hash(addr: &Address, stub: &ArchivedPocketStub) -> Hash32 {
    domain_hash(
        "XCR.STATE.ARCHIVE_STUB.V1",
        &[
            addr.as_bytes(),
            &stub.nonce_floor.to_le_bytes(),
            &stub.outstanding.to_le_bytes(),
            &stub.archived_bits.to_le_bytes(),
        ],
    )
}

fn archive_root_leaf_hash(root: &Hash32, outstanding: u32) -> Hash32 {
    domain_hash(
        "XCR.STATE.ARCHIVE_ROOT.V1",
        &[root.as_bytes(), &outstanding.to_le_bytes()],
    )
}

/// What [`LedgerState::archive_plan`] hands back: the tree whose proofs the owners
/// need to revive, and the key bundles that left hot state with their pockets.
#[derive(Clone, Debug)]
pub struct ArchivedBatch {
    pub tree: DormantArchiveTree,
    pub evicted_key_bundles: BTreeMap<Address, HybridKeyBundle>,
}

impl LedgerState {
    /// The stub kept for `address` while it has archived pockets not yet revived.
    #[inline]
    pub fn archived_stub(&self, address: &Address) -> Option<&ArchivedPocketStub> {
        self.archived_stubs.get(address)
    }

    /// `true` while `address` has an archived pocket that hasn't been revived.
    #[inline]
    pub fn is_archived(&self, address: &Address) -> bool {
        self.archived_stubs.contains_key(address)
    }

    /// The lowest nonce a pocket created for `address` now may start at: its archived nonce
    /// floor, or `0` if it has nothing archived.
    #[inline]
    pub fn archived_nonce_floor(&self, address: &Address) -> u64 {
        self.archived_stubs
            .get(address)
            .map_or(0, |s| s.nonce_floor)
    }

    /// Every archive root that still has pockets to revive, with how many.
    pub fn archive_roots(&self) -> impl Iterator<Item = (&Hash32, u32)> {
        self.archive_roots.iter().map(|(r, &n)| (r, n))
    }

    /// Stubs currently kept in hot state.
    #[inline]
    pub fn archived_stub_count(&self) -> usize {
        self.archived_stubs.len()
    }

    /// The record that compacts the hot pockets of `addresses` into one [`DormantArchiveTree`],
    /// leaving each address a stub carrying its nonce floor, with the tree whose proofs the
    /// owners need. With `evict_key_bundles` their hybrid key bundles leave hot state too and
    /// are returned for cold storage. Addresses with no hot pocket are skipped; `None` if none
    /// had one. Refused when there are more pockets than one batch may hold.
    pub fn archive_plan(
        &self,
        addresses: &[Address],
        current_epoch: EpochId,
        evict_key_bundles: bool,
    ) -> Result<Option<(WalRecord, ArchivedBatch)>, &'static str> {
        let distinct: BTreeSet<Address> = addresses.iter().copied().collect();
        let mut leaves = Vec::with_capacity(distinct.len());
        let mut evicted_key_bundles = BTreeMap::new();
        for addr in &distinct {
            let Some(StoredPocket { public_key, state }) = self.pockets.get(addr) else {
                continue;
            };
            leaves.push(ArchivedPocketLeaf {
                address: *addr,
                public_key: *public_key,
                balance: state.balance,
                nonce: state.nonce,
                daily_limit: state.daily_limit,
                archived_at_epoch: current_epoch,
                aux_commitment: state.aux_commitment,
            });
            if evict_key_bundles && let Some(bundle) = self.key_bundles.get(addr) {
                evicted_key_bundles.insert(*addr, bundle.clone());
            }
        }
        if leaves.is_empty() {
            return Ok(None);
        }
        if leaves.len() > MAX_ARCHIVE_BATCH {
            return Err("too many pockets for one archive batch");
        }
        let archived: Vec<Address> = leaves.iter().map(|l| l.address).collect();
        let tree = DormantArchiveTree::build(leaves);
        let record = WalRecord::Archive(ArchiveRecord::Archive {
            archive_root: tree.root(),
            evict_key_bundles,
            addresses: archived,
        });
        Ok(Some((
            record,
            ArchivedBatch {
                tree,
                evicted_key_bundles,
            },
        )))
    }

    /// The record that wakes an archived pocket, after checking its `<1 KB` inclusion proof and
    /// that it was not revived before. Applied, it **adds** the pocket's balance to whatever the
    /// address holds by then, and the address keeps the higher of its current nonce and its
    /// archived nonce floor, so payments it received while archived are neither lost nor
    /// spendable with an old nonce. `key_bundle`, if given, must be the one the pocket's key
    /// commits to.
    ///
    /// An address with a key record (it changed its key) comes back under the record's active
    /// key, whatever key the archived leaf names: the leaf is proven by the archive root, and the
    /// record outlives the Pocket (`key_records`). Without a record the leaf's key must hash to
    /// the address, as before.
    pub fn revival_record(
        &self,
        archive_root: Hash32,
        leaf: &ArchivedPocketLeaf,
        proof: &ArchiveInclusionProof,
        key_bundle: Option<&HybridKeyBundle>,
    ) -> Result<WalRecord, RevivalError> {
        let record = self.key_records.get(&leaf.address);
        let revived_key = record.map_or(leaf.public_key, |r| r.active_pubkey);
        if let Some(b) = key_bundle
            && (revived_key.scheme != SignatureScheme::HybridSchnorr25519MlDsa65
                || b.commitment() != revived_key.merkle_root)
        {
            return Err(RevivalError::InvalidKeyBundleCommitment);
        }
        if record.is_none() && leaf.public_key.to_address() != leaf.address {
            return Err(RevivalError::InvalidMerkleProof);
        }
        let nullifier = leaf.revival_nullifier(&archive_root);
        if self.spent_nullifiers.contains(&nullifier) {
            return Err(RevivalError::AlreadyRevived(nullifier));
        }
        if !self.archive_roots.contains_key(&archive_root) {
            return Err(RevivalError::UnknownArchiveRoot(archive_root));
        }
        if !proof.verify(leaf, &archive_root) {
            return Err(RevivalError::InvalidMerkleProof);
        }
        let Some(stub) = self.archived_stubs.get(&leaf.address) else {
            return Err(RevivalError::NotArchived(leaf.address));
        };
        if stub.archived_bits < leaf.balance.bits() {
            return Err(RevivalError::NotArchived(leaf.address));
        }
        if let Some(hot) = self.pockets.get(&leaf.address)
            && hot.state.balance.checked_add(leaf.balance).is_none()
        {
            return Err(RevivalError::BalanceOverflow(leaf.address));
        }
        Ok(WalRecord::Archive(ArchiveRecord::Revive {
            archive_root,
            leaf: *leaf,
        }))
    }

    fn set_stub_mem(
        &mut self,
        address: Address,
        new: Option<ArchivedPocketStub>,
        update_tree: bool,
    ) {
        let old = match new {
            Some(stub) => self.archived_stubs.insert(address, stub),
            None => self.archived_stubs.remove(&address),
        };
        self.archived_total_bits = self.archived_total_bits
            - old.map_or(0, |s| s.archived_bits as u128)
            + new.map_or(0, |s| s.archived_bits as u128);
        if update_tree {
            let old_leaf = old.as_ref().map(|s| stub_leaf_hash(&address, s));
            let new_leaf = new.as_ref().map(|s| stub_leaf_hash(&address, s));
            self.state_tree.replace(old_leaf.as_ref(), new_leaf);
        }
    }

    fn set_archive_root_mem(&mut self, root: Hash32, new: Option<u32>, update_tree: bool) {
        let old = match new {
            Some(n) => self.archive_roots.insert(root, n),
            None => self.archive_roots.remove(&root),
        };
        if update_tree {
            let old_leaf = old.map(|n| archive_root_leaf_hash(&root, n));
            let new_leaf = new.map(|n| archive_root_leaf_hash(&root, n));
            self.state_tree.replace(old_leaf.as_ref(), new_leaf);
        }
    }

    /// Applies a logged archive change to memory. Everything it needs was checked before the
    /// record was written, so replay only repeats it.
    pub fn apply_archive_mem(&mut self, record: ArchiveRecord, update_tree: bool) {
        match record {
            ArchiveRecord::Archive {
                archive_root,
                evict_key_bundles,
                addresses,
            } => {
                let mut archived = 0u32;
                for addr in addresses {
                    let Some(old) = self.remove_pocket_mem(&addr, update_tree) else {
                        continue;
                    };
                    if evict_key_bundles {
                        self.key_bundles.remove(&addr);
                    }
                    let prev = self.archived_stubs.get(&addr).copied().unwrap_or_default();
                    let stub = ArchivedPocketStub {
                        nonce_floor: prev.nonce_floor.max(old.state.nonce),
                        outstanding: prev.outstanding.saturating_add(1),
                        archived_bits: prev.archived_bits.saturating_add(old.state.balance.bits()),
                    };
                    self.set_stub_mem(addr, Some(stub), update_tree);
                    archived += 1;
                }
                if archived > 0 {
                    let had = self.archive_roots.get(&archive_root).copied().unwrap_or(0);
                    self.set_archive_root_mem(
                        archive_root,
                        Some(had.saturating_add(archived)),
                        update_tree,
                    );
                }
            }
            ArchiveRecord::Revive { archive_root, leaf } => {
                let Some(stub) = self.archived_stubs.get(&leaf.address).copied() else {
                    return;
                };
                let hot = self.pockets.get(&leaf.address);
                let state = match hot {
                    Some(sp) => PocketState {
                        balance: sp.state.balance.saturating_add(leaf.balance),
                        nonce: sp.state.nonce.max(stub.nonce_floor),
                        daily_spent: sp.state.daily_spent,
                        daily_limit: sp.state.daily_limit,
                        current_day: sp.state.current_day,
                        // A Pocket opened again at this address since the archive starts
                        // with its slot unset, so the archived commitment is the one to keep
                        // unless the hot Pocket has set its own.
                        aux_commitment: if sp.state.aux_commitment == Hash32::ZERO {
                            leaf.aux_commitment
                        } else {
                            sp.state.aux_commitment
                        },
                    },
                    None => PocketState {
                        balance: leaf.balance,
                        nonce: leaf.nonce.max(stub.nonce_floor),
                        daily_spent: Amount::ZERO,
                        daily_limit: leaf.daily_limit,
                        current_day: 0,
                        aux_commitment: leaf.aux_commitment,
                    },
                };
                let public_key = hot.map_or(leaf.public_key, |sp| sp.public_key);
                // The pocket goes in while the stub still stands, so it can't start below the
                // floor even if this leaf is not the address's most recent archive.
                self.upsert_pocket_mem(
                    leaf.address,
                    StoredPocket { public_key, state },
                    update_tree,
                );
                let left = ArchivedPocketStub {
                    nonce_floor: stub.nonce_floor,
                    outstanding: stub.outstanding.saturating_sub(1),
                    archived_bits: stub.archived_bits.saturating_sub(leaf.balance.bits()),
                };
                self.set_stub_mem(
                    leaf.address,
                    (left.outstanding > 0).then_some(left),
                    update_tree,
                );
                if let Some(&n) = self.archive_roots.get(&archive_root) {
                    self.set_archive_root_mem(archive_root, (n > 1).then(|| n - 1), update_tree);
                }
                self.insert_nullifier_mem(leaf.revival_nullifier(&archive_root), update_tree);
            }
            ArchiveRecord::Snapshot { roots, stubs } => {
                for (root, outstanding) in roots {
                    self.set_archive_root_mem(
                        root,
                        (outstanding > 0).then_some(outstanding),
                        update_tree,
                    );
                }
                for (addr, stub) in stubs {
                    self.set_stub_mem(addr, (stub.outstanding > 0).then_some(stub), update_tree);
                }
            }
        }
    }

    /// Adds the archive's leaves to a state tree being rebuilt, and returns what the archived
    /// pockets hold in total.
    pub fn add_archive_leaves(&self, tree: &mut RadixMerkleSet) -> u128 {
        for (root, &outstanding) in &self.archive_roots {
            tree.insert(archive_root_leaf_hash(root, outstanding));
        }
        let mut bits = 0u128;
        for (addr, stub) in &self.archived_stubs {
            tree.insert(stub_leaf_hash(addr, stub));
            bits += stub.archived_bits as u128;
        }
        bits
    }

    /// The archive state as one or more records, for compaction and catch-up sync.
    pub fn push_archive_snapshot(&self, out: &mut Vec<WalRecord>) {
        if self.archive_roots.is_empty() && self.archived_stubs.is_empty() {
            return;
        }
        let roots: Vec<(Hash32, u32)> = self.archive_roots.iter().map(|(r, &n)| (*r, n)).collect();
        let stubs: Vec<(Address, ArchivedPocketStub)> =
            self.archived_stubs.iter().map(|(a, s)| (*a, *s)).collect();
        let mut root_chunks = roots.chunks(SNAPSHOT_CHUNK);
        let mut stub_chunks = stubs.chunks(SNAPSHOT_CHUNK);
        loop {
            let (r, s) = (root_chunks.next(), stub_chunks.next());
            if r.is_none() && s.is_none() {
                break;
            }
            out.push(WalRecord::Archive(ArchiveRecord::Snapshot {
                roots: r.unwrap_or_default().to_vec(),
                stubs: s.unwrap_or_default().to_vec(),
            }));
        }
    }
}

/// Epoch-windowed spent-nullifier cold accumulator (`docs/LONG_TERM_SUSTAINABILITY.md` #2):
/// compacts historical nullifier batches out of hot `BTreeSet<Hash32>` RAM into immutable 32-byte
/// sorted Merkle roots (`O(log2 N)` membership proofs).
#[derive(Clone, Debug)]
pub struct EpochNullifierArchive {
    sorted_nullifiers: Vec<Hash32>,
    levels: Vec<Vec<Hash32>>,
}

impl EpochNullifierArchive {
    pub fn build(mut nullifiers: Vec<Hash32>) -> Option<Self> {
        if nullifiers.is_empty() {
            return None;
        }
        nullifiers.sort_unstable();
        nullifiers.dedup();
        let empty = domain_hash("XCR.NULLIFIER_ARCHIVE.EMPTY.V1", &[]);
        let padded = nullifiers.len().max(2).next_power_of_two();
        let mut lvl0 = Vec::with_capacity(padded);
        for nf in &nullifiers {
            lvl0.push(domain_hash(
                "XCR.NULLIFIER_ARCHIVE.LEAF.V1",
                &[nf.as_bytes()],
            ));
        }
        lvl0.resize(padded, empty);
        let mut levels = vec![lvl0];
        while levels.last().unwrap().len() > 1 {
            let prev = levels.last().unwrap();
            let mut next = Vec::with_capacity(prev.len() / 2);
            for pair in prev.as_chunks::<2>().0 {
                next.push(domain_hash(
                    "XCR.NULLIFIER_ARCHIVE.NODE.V1",
                    &[pair[0].as_bytes(), pair[1].as_bytes()],
                ));
            }
            levels.push(next);
        }
        Some(Self {
            sorted_nullifiers: nullifiers,
            levels,
        })
    }

    #[inline]
    pub fn root(&self) -> Hash32 {
        self.levels.last().unwrap()[0]
    }

    pub fn prove_membership(&self, nullifier: &Hash32) -> Option<(u32, Vec<Hash32>)> {
        let pos = self.sorted_nullifiers.binary_search(nullifier).ok()?;
        let mut siblings = Vec::with_capacity(self.levels.len() - 1);
        let mut idx = pos;
        for lvl in self.levels.iter().take(self.levels.len() - 1) {
            siblings.push(lvl[idx ^ 1]);
            idx >>= 1;
        }
        Some((pos as u32, siblings))
    }

    pub fn verify_membership(
        nullifier: &Hash32,
        leaf_index: u32,
        siblings: &[Hash32],
        expected_root: &Hash32,
    ) -> bool {
        let mut cur = domain_hash("XCR.NULLIFIER_ARCHIVE.LEAF.V1", &[nullifier.as_bytes()]);
        let mut idx = leaf_index as usize;
        for sib in siblings {
            cur = if (idx & 1) == 0 {
                domain_hash(
                    "XCR.NULLIFIER_ARCHIVE.NODE.V1",
                    &[cur.as_bytes(), sib.as_bytes()],
                )
            } else {
                domain_hash(
                    "XCR.NULLIFIER_ARCHIVE.NODE.V1",
                    &[sib.as_bytes(), cur.as_bytes()],
                )
            };
            idx >>= 1;
        }
        &cur == expected_root
    }
}
