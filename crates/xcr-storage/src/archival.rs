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
//! Archiving is part of the ledger: [`PersistentLedger::archive_pockets`] and
//! [`PersistentLedger::revive_archived_pocket`] are logged ([`ArchiveRecord`]), replayed, kept by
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
use std::io;

use xcr_crypto::{HybridKeyBundle, PublicKey, SignatureScheme, domain_hash};
use xcr_types::{Address, Amount, EpochId, Hash32, PocketState};

use crate::radix_merkle::RadixMerkleSet;
use crate::{PersistentLedger, StoredPocket, WalRecord};

pub(crate) mod wire;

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

/// What [`PersistentLedger::archive_pockets`] hands back: the tree whose proofs the owners
/// need to revive, and the key bundles that left hot state with their pockets.
#[derive(Clone, Debug)]
pub struct ArchivedBatch {
    pub tree: DormantArchiveTree,
    pub evicted_key_bundles: BTreeMap<Address, HybridKeyBundle>,
}

impl PersistentLedger {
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

    /// Compacts the hot pockets of `addresses` into one [`DormantArchiveTree`], durably, and
    /// leaves each address a stub carrying its nonce floor. With `evict_key_bundles` their
    /// hybrid key bundles leave hot state too and are returned for cold storage. Addresses with
    /// no hot pocket are skipped; `None` if none had one.
    pub fn archive_pockets(
        &mut self,
        addresses: &[Address],
        current_epoch: EpochId,
        evict_key_bundles: bool,
    ) -> io::Result<Option<ArchivedBatch>> {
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
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "too many pockets for one archive batch",
            ));
        }
        let archived: Vec<Address> = leaves.iter().map(|l| l.address).collect();
        let tree = DormantArchiveTree::build(leaves);
        self.append(WalRecord::Archive(ArchiveRecord::Archive {
            archive_root: tree.root(),
            evict_key_bundles,
            addresses: archived,
        }))?;
        Ok(Some(ArchivedBatch {
            tree,
            evicted_key_bundles,
        }))
    }

    /// Wakes an archived pocket, durably, after checking its `<1 KB` inclusion proof and that it
    /// was not revived before. Its balance is **added** to whatever the address holds by now,
    /// and the address keeps the higher of its current nonce and its archived nonce floor, so
    /// payments it received while archived are neither lost nor spendable with an old nonce.
    /// `key_bundle`, if given, must be the one the pocket's key commits to and is published
    /// with it.
    pub fn revive_archived_pocket(
        &mut self,
        archive_root: Hash32,
        leaf: &ArchivedPocketLeaf,
        proof: &ArchiveInclusionProof,
        key_bundle: Option<HybridKeyBundle>,
    ) -> Result<(), RevivalError> {
        if let Some(ref b) = key_bundle
            && (leaf.public_key.scheme != SignatureScheme::HybridSchnorr25519MlDsa65
                || b.commitment() != leaf.public_key.merkle_root)
        {
            return Err(RevivalError::InvalidKeyBundleCommitment);
        }
        if leaf.public_key.to_address() != leaf.address {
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
        let io_err = |e: io::Error| RevivalError::StorageIo(e.to_string());
        self.append(WalRecord::Archive(ArchiveRecord::Revive {
            archive_root,
            leaf: *leaf,
        }))
        .map_err(io_err)?;
        if let Some(bundle) = key_bundle
            && self.key_bundle_fits(&leaf.address, &bundle)
        {
            self.append(WalRecord::PublishKeyBundle {
                address: leaf.address,
                bundle,
            })
            .map_err(io_err)?;
        }
        Ok(())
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
    pub(crate) fn apply_archive_mem(&mut self, record: ArchiveRecord, update_tree: bool) {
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
    pub(crate) fn add_archive_leaves(&self, tree: &mut RadixMerkleSet) -> u128 {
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
    pub(crate) fn push_archive_snapshot(&self, out: &mut Vec<WalRecord>) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::fs;
    use std::path::PathBuf;
    use xcr_crypto::Keypair;

    fn xcr(n: u64) -> Amount {
        Amount::from_credits(n).unwrap()
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let mut dir = env::temp_dir();
        dir.push(format!("xcr_archive_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn keypair(seed: u8) -> Keypair {
        Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [seed; 32])
    }

    fn put(ledger: &mut PersistentLedger, kp: &Keypair, balance: Amount, nonce: u64) {
        let mut state = PocketState::new(balance, xcr(25));
        state.nonce = nonce;
        ledger
            .append(WalRecord::UpsertPocket {
                address: kp.address(),
                public_key: kp.public_key(),
                state,
            })
            .unwrap();
    }

    /// What every pocket-creating path in the node does for an address it finds no pocket
    /// for: a fresh `PocketState`, which starts at nonce `0`.
    fn pay_into_missing_pocket(ledger: &mut PersistentLedger, kp: &Keypair, amount: Amount) {
        assert!(!ledger.pockets.contains_key(&kp.address()));
        ledger
            .append(WalRecord::UpsertPocket {
                address: kp.address(),
                public_key: kp.public_key(),
                state: PocketState::new(amount, xcr(250)),
            })
            .unwrap();
    }

    #[test]
    fn dormant_accounts_compact_to_32b_root_and_revive_decades_later_with_zero_loss() {
        let dir = temp_dir("revive");
        let mut ledger = PersistentLedger::open(dir.join("archive.wal")).unwrap();
        let kp_a = keypair(0x31);
        let kp_b = keypair(0x32);
        let (addr_a, addr_b) = (kp_a.address(), kp_b.address());
        put(&mut ledger, &kp_a, xcr(142), 7);
        put(&mut ledger, &kp_b, Amount::from_bits(250), 0); // 0.025 cents dust account
        assert_eq!(ledger.pockets.len(), 2);
        let accounted = ledger.total_live_accounted_bits();

        // Cold-archive both inactive accounts out of validator hot RAM:
        let batch = ledger
            .archive_pockets(&[addr_a, addr_b, addr_a], EpochId(2_000_000), false)
            .unwrap()
            .unwrap();
        assert_eq!(ledger.pockets.len(), 0); // Hot RAM freed completely!
        assert_eq!(ledger.archived_stub_count(), 2);
        assert_eq!(ledger.archived_nonce_floor(&addr_a), 7);
        // Nothing left the books: the archived balances are still accounted for.
        assert_eq!(ledger.total_live_accounted_bits(), accounted);
        assert_eq!(
            ledger.supply_check_report().archived_pockets_total,
            xcr(142).checked_add(Amount::from_bits(250)).unwrap()
        );

        // Owner A returns years later with `<1 KB` Merkle proof -> 100% balance & nonce=7 restored!
        let root = batch.tree.root();
        let (leaf_a, proof_a) = batch.tree.prove(&addr_a).unwrap();
        assert!(proof_a.byte_len() < 256);
        ledger
            .revive_archived_pocket(root, &leaf_a, &proof_a, None)
            .unwrap();
        assert_eq!(ledger.pockets[&addr_a].state.balance, xcr(142));
        assert_eq!(ledger.pockets[&addr_a].state.nonce, 7);
        assert!(!ledger.is_archived(&addr_a));
        assert!(ledger.is_archived(&addr_b));
        assert_eq!(ledger.total_live_accounted_bits(), accounted);

        // The same proof can't be used twice, and a proof for another tree is refused.
        assert!(matches!(
            ledger.revive_archived_pocket(root, &leaf_a, &proof_a, None),
            Err(RevivalError::AlreadyRevived(_))
        ));
        let (leaf_b, proof_b) = batch.tree.prove(&addr_b).unwrap();
        assert_eq!(
            ledger.revive_archived_pocket(Hash32::from_bytes([9; 32]), &leaf_b, &proof_b, None),
            Err(RevivalError::UnknownArchiveRoot(Hash32::from_bytes(
                [9; 32]
            )))
        );
        let mut richer = leaf_b;
        richer.balance = xcr(1_000_000);
        assert_eq!(
            ledger.revive_archived_pocket(root, &richer, &proof_b, None),
            Err(RevivalError::InvalidMerkleProof)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// XCR-10: an archived address that is paid before its owner returns must not come back at
    /// nonce `0`, where every payment the owner signed before the archive could be replayed.
    #[test]
    fn a_refunded_archived_address_keeps_its_nonce_and_revival_merges_the_balances() {
        let dir = temp_dir("nonce_floor");
        let mut ledger = PersistentLedger::open(dir.join("archive.wal")).unwrap();
        let owner = keypair(0x41);
        let addr = owner.address();
        // The owner has signed payments with nonces 0..=6, all public history.
        put(&mut ledger, &owner, xcr(142), 7);
        let batch = ledger
            .archive_pockets(&[addr], EpochId(1_051_200), false)
            .unwrap()
            .unwrap();
        assert!(!ledger.pockets.contains_key(&addr));

        // Someone pays the archived address. Its new pocket starts at the floor, not at 0, so
        // none of the old payments (nonces 0..=6) is valid against it.
        pay_into_missing_pocket(&mut ledger, &owner, xcr(30));
        assert_eq!(ledger.pockets[&addr].state.nonce, 7);
        assert_eq!(ledger.pockets[&addr].state.balance, xcr(30));

        // The owner spends some of it with a new signature, then revives the old pocket: the
        // archived balance is added to what is there, and the nonce never goes back.
        let mut spent = ledger.pockets[&addr].state.clone();
        spent.nonce = 9;
        spent.balance = xcr(20);
        ledger
            .append(WalRecord::UpsertPocket {
                address: addr,
                public_key: owner.public_key(),
                state: spent,
            })
            .unwrap();
        let (leaf, proof) = batch.tree.prove(&addr).unwrap();
        ledger
            .revive_archived_pocket(batch.tree.root(), &leaf, &proof, None)
            .unwrap();
        assert_eq!(ledger.pockets[&addr].state.balance, xcr(162));
        assert_eq!(ledger.pockets[&addr].state.nonce, 9);
        assert!(!ledger.is_archived(&addr));
        assert_eq!(ledger.archive_roots().count(), 0);

        // All of it survives a restart, and a rebuilt state tree agrees with the running one.
        let root_before = ledger.state_merkle_root();
        drop(ledger);
        let reopened = PersistentLedger::open(dir.join("archive.wal")).unwrap();
        assert_eq!(reopened.state_merkle_root(), root_before);
        assert_eq!(reopened.pockets[&addr].state.nonce, 9);
        assert_eq!(reopened.pockets[&addr].state.balance, xcr(162));
        let _ = fs::remove_dir_all(&dir);
    }

    /// XCR-10: a second dormancy cycle before the first archive is revived. Both archived
    /// pockets stay revivable, once each, and the floor follows the higher nonce.
    #[test]
    fn two_dormancy_cycles_keep_both_balances_and_the_higher_floor() {
        let dir = temp_dir("two_cycles");
        let wal = dir.join("archive.wal");
        let mut ledger = PersistentLedger::open(&wal).unwrap();
        let owner = keypair(0x51);
        let bystander = keypair(0x52);
        let addr = owner.address();
        put(&mut ledger, &owner, xcr(100), 7);
        put(&mut ledger, &bystander, xcr(1), 3);
        let first = ledger
            .archive_pockets(&[addr, bystander.address()], EpochId(1_051_200), false)
            .unwrap()
            .unwrap();

        // Paid again, spends once (nonce 8), goes dormant again and is archived a second time.
        pay_into_missing_pocket(&mut ledger, &owner, xcr(40));
        let mut st = ledger.pockets[&addr].state.clone();
        st.nonce = 8;
        st.balance = xcr(35);
        ledger
            .append(WalRecord::UpsertPocket {
                address: addr,
                public_key: owner.public_key(),
                state: st,
            })
            .unwrap();
        let second = ledger
            .archive_pockets(&[addr], EpochId(2_102_400), false)
            .unwrap()
            .unwrap();
        let stub = *ledger.archived_stub(&addr).unwrap();
        assert_eq!(
            stub,
            ArchivedPocketStub {
                nonce_floor: 8,
                outstanding: 2,
                archived_bits: xcr(135).bits(),
            }
        );

        // The state survives compaction and a restart exactly.
        let root_before = ledger.state_merkle_root();
        ledger.compact_checkpoint().unwrap();
        drop(ledger);
        let mut ledger = PersistentLedger::open(&wal).unwrap();
        assert_eq!(ledger.state_merkle_root(), root_before);
        assert_eq!(ledger.archived_stub(&addr), Some(&stub));
        assert_eq!(ledger.archive_roots().count(), 2);

        // A third payment in: still not below the floor of the *later* archive.
        pay_into_missing_pocket(&mut ledger, &owner, xcr(2));
        assert_eq!(ledger.pockets[&addr].state.nonce, 8);

        // Reviving the older pocket first can't pull the nonce back to 7.
        let (leaf1, proof1) = first.tree.prove(&addr).unwrap();
        assert_eq!(leaf1.nonce, 7);
        ledger
            .revive_archived_pocket(first.tree.root(), &leaf1, &proof1, None)
            .unwrap();
        assert_eq!(ledger.pockets[&addr].state.nonce, 8);
        assert_eq!(ledger.pockets[&addr].state.balance, xcr(102));
        assert_eq!(ledger.archived_stub(&addr).unwrap().outstanding, 1);
        assert!(matches!(
            ledger.revive_archived_pocket(first.tree.root(), &leaf1, &proof1, None),
            Err(RevivalError::AlreadyRevived(_))
        ));

        let (leaf2, proof2) = second.tree.prove(&addr).unwrap();
        ledger
            .revive_archived_pocket(second.tree.root(), &leaf2, &proof2, None)
            .unwrap();
        assert_eq!(ledger.pockets[&addr].state.balance, xcr(137));
        assert_eq!(ledger.pockets[&addr].state.nonce, 8);
        assert!(!ledger.is_archived(&addr));
        // The first tree still holds the bystander's pocket; the second is used up.
        let roots: Vec<(Hash32, u32)> = ledger.archive_roots().map(|(r, n)| (*r, n)).collect();
        assert_eq!(roots, vec![(first.tree.root(), 1)]);
        assert!(matches!(
            ledger.revive_archived_pocket(second.tree.root(), &leaf2, &proof2, None),
            Err(RevivalError::AlreadyRevived(_))
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    /// Catch-up sync carries the archive: a node that imports a peer's snapshot records holds
    /// the same stubs and the same state root, and enforces the same floor.
    #[test]
    fn the_archive_travels_in_snapshot_records() {
        let dir = temp_dir("snapshot");
        let mut source = PersistentLedger::open(dir.join("source.wal")).unwrap();
        let owner = keypair(0x61);
        let other = keypair(0x62);
        put(&mut source, &owner, xcr(9), 4);
        put(&mut source, &other, xcr(3), 1);
        source
            .archive_pockets(&[owner.address()], EpochId(5), false)
            .unwrap()
            .unwrap();

        let mut joiner = PersistentLedger::open(dir.join("joiner.wal")).unwrap();
        put(&mut joiner, &other, xcr(3), 1);
        for rec in source.contract_snapshot_records(None) {
            let bytes = rec.to_tagged_bytes();
            joiner
                .append(WalRecord::from_tagged_bytes(&bytes).unwrap())
                .unwrap();
        }
        assert_eq!(joiner.state_merkle_root(), source.state_merkle_root());
        assert_eq!(joiner.archived_nonce_floor(&owner.address()), 4);
        pay_into_missing_pocket(&mut joiner, &owner, xcr(1));
        assert_eq!(joiner.pockets[&owner.address()].state.nonce, 4);
        let _ = fs::remove_dir_all(&dir);
    }

    /// The spare commitment is part of what a Pocket is: it changes the state root, survives
    /// a restart, a snapshot, an archive and a revival, and a record that changes it counts as
    /// spending from the Pocket, so a seal has to reserve the Pocket first.
    #[test]
    fn a_pocket_keeps_its_spare_commitment_everywhere_it_goes() {
        let dir = temp_dir("aux");
        let path = dir.join("aux.wal");
        let mut ledger = PersistentLedger::open(&path).unwrap();
        let owner = keypair(0x81);
        let addr = owner.address();
        put(&mut ledger, &owner, xcr(9), 4);
        let root_unset = ledger.state_merkle_root();

        let commitment = Hash32::from_bytes([0x5A; 32]);
        let mut state = ledger.pockets[&addr].state.clone();
        state.aux_commitment = commitment;
        let set = WalRecord::UpsertPocket {
            address: addr,
            public_key: owner.public_key(),
            state: state.clone(),
        };
        // Changing the slot is not a credit.
        assert_eq!(ledger.spenders_of(&set), vec![addr]);
        ledger.append(set).unwrap();
        let root_set = ledger.state_merkle_root();
        assert_ne!(root_set, root_unset);
        // A balance-only update keeps the slot, and is a credit.
        let mut richer = state.clone();
        richer.balance = xcr(10);
        let credit = WalRecord::UpsertPocket {
            address: addr,
            public_key: owner.public_key(),
            state: richer,
        };
        assert!(ledger.spenders_of(&credit).is_empty());

        // Restart.
        drop(ledger);
        let mut ledger = PersistentLedger::open(&path).unwrap();
        assert_eq!(ledger.pockets[&addr].state.aux_commitment, commitment);
        assert_eq!(ledger.state_merkle_root(), root_set);

        // Archive, then a payment opens a fresh Pocket at the address, then the owner returns.
        let batch = ledger
            .archive_pockets(&[addr], EpochId(5), false)
            .unwrap()
            .unwrap();
        let (leaf, proof) = batch.tree.prove(&addr).unwrap();
        assert_eq!(leaf.aux_commitment, commitment);
        assert_eq!(ArchivedPocketLeaf::from_bytes(&leaf.to_bytes()), Some(leaf));
        let mut forged = leaf;
        forged.aux_commitment = Hash32::ZERO;
        assert_ne!(forged.hash(), leaf.hash());
        assert_eq!(
            ledger.revive_archived_pocket(batch.tree.root(), &forged, &proof, None),
            Err(RevivalError::InvalidMerkleProof)
        );
        pay_into_missing_pocket(&mut ledger, &owner, xcr(1));
        assert_eq!(ledger.pockets[&addr].state.aux_commitment, Hash32::ZERO);
        ledger
            .revive_archived_pocket(batch.tree.root(), &leaf, &proof, None)
            .unwrap();
        assert_eq!(ledger.pockets[&addr].state.aux_commitment, commitment);
        assert_eq!(ledger.pockets[&addr].state.balance, xcr(10));

        // A joining node that imports the Pocket's record holds the same Pocket.
        let mut joiner = PersistentLedger::open(dir.join("joiner.wal")).unwrap();
        let sp = &ledger.pockets[&addr];
        let bytes = WalRecord::UpsertPocket {
            address: addr,
            public_key: sp.public_key,
            state: sp.state.clone(),
        }
        .to_tagged_bytes();
        joiner
            .append(WalRecord::from_tagged_bytes(&bytes).unwrap())
            .unwrap();
        assert_eq!(joiner.pockets[&addr].state, sp.state);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Setting a Pocket's spare commitment changes its leaf, and two commitments give two
    /// leaves, so one proof of a Pocket also proves whether its slot is set and to what.
    #[test]
    fn the_spare_commitment_is_in_the_pocket_leaf() {
        use crate::state_leaves::pocket_leaf_hash;
        let addr = keypair(0x82).address();
        let mut state = PocketState::new(xcr(3), xcr(25));
        state.nonce = 7;
        let unset = pocket_leaf_hash(&addr, &state);
        state.aux_commitment = Hash32::from_bytes([1; 32]);
        let set = pocket_leaf_hash(&addr, &state);
        assert_ne!(set, unset);
        state.aux_commitment = Hash32::from_bytes([2; 32]);
        assert_ne!(set, pocket_leaf_hash(&addr, &state));
    }

    /// Catch-up sync carries contract records of at most 96 KiB
    /// (`xcr_net::p2p::MAX_SYNC_CONTRACT_RECORD_BYTES`); a large archive is split to fit.
    #[test]
    fn a_large_archive_is_snapshotted_in_records_that_fit_a_sync_item() {
        let dir = temp_dir("large");
        let mut ledger = PersistentLedger::open(dir.join("large.wal")).unwrap();
        let mut addrs = Vec::new();
        for i in 0..(MAX_ARCHIVE_BATCH as u32 + 300) {
            let mut seed = [0x80u8; 32];
            seed[..4].copy_from_slice(&i.to_le_bytes());
            let kp = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, seed);
            ledger
                .append_nosync(WalRecord::UpsertPocket {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    state: PocketState::new(Amount::from_bits(u64::from(i) + 1), xcr(1)),
                })
                .unwrap();
            addrs.push(kp.address());
        }
        // One batch is capped; the caller archives in batches.
        assert!(ledger.archive_pockets(&addrs, EpochId(9), false).is_err());
        for batch in addrs.chunks(MAX_ARCHIVE_BATCH) {
            ledger.archive_pockets(batch, EpochId(9), false).unwrap();
        }
        assert_eq!(ledger.archived_stub_count(), addrs.len());
        let snapshot: Vec<WalRecord> = ledger
            .contract_snapshot_records(None)
            .into_iter()
            .filter(|r| matches!(r, WalRecord::Archive(_)))
            .collect();
        assert!(snapshot.len() >= 3);
        let mut joiner = PersistentLedger::open(dir.join("joiner.wal")).unwrap();
        for rec in snapshot {
            let bytes = rec.to_tagged_bytes();
            assert!(bytes.len() <= 96 * 1024, "{} bytes", bytes.len());
            joiner
                .append_nosync(WalRecord::from_tagged_bytes(&bytes).unwrap())
                .unwrap();
        }
        assert_eq!(joiner.state_merkle_root(), ledger.state_merkle_root());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn archive_records_round_trip_and_refuse_damage() {
        let leaf = ArchivedPocketLeaf {
            address: keypair(0x71).address(),
            public_key: keypair(0x71).public_key(),
            balance: xcr(5),
            nonce: 3,
            daily_limit: xcr(25),
            archived_at_epoch: EpochId(77),
            aux_commitment: Hash32::ZERO,
        };
        let records = [
            ArchiveRecord::Archive {
                archive_root: Hash32::from_bytes([1; 32]),
                evict_key_bundles: true,
                addresses: vec![leaf.address, keypair(0x72).address()],
            },
            ArchiveRecord::Revive {
                archive_root: Hash32::from_bytes([2; 32]),
                leaf,
            },
            ArchiveRecord::Snapshot {
                roots: vec![(Hash32::from_bytes([3; 32]), 2)],
                stubs: vec![(
                    leaf.address,
                    ArchivedPocketStub {
                        nonce_floor: 3,
                        outstanding: 1,
                        archived_bits: 50,
                    },
                )],
            },
            ArchiveRecord::Snapshot {
                roots: Vec::new(),
                stubs: Vec::new(),
            },
        ];
        let decode_payload = |bytes: &[u8]| WalRecord::decode(TAG_ARCHIVE, bytes);
        for rec in records {
            let wal = WalRecord::Archive(rec);
            let mut payload = Vec::new();
            assert_eq!(wal.encode_payload_into(&mut payload), TAG_ARCHIVE);
            assert_eq!(payload.len(), wal.payload_size_hint());
            assert_eq!(decode_payload(&payload), Some(wal.clone()));
            // A truncated or padded payload is never read as something else.
            assert_eq!(decode_payload(&payload[..payload.len() - 1]), None);
            let mut padded = payload.clone();
            padded.push(0);
            assert_eq!(decode_payload(&padded), None);
            assert_eq!(
                WalRecord::from_tagged_bytes(&wal.to_tagged_bytes()),
                Some(wal)
            );
        }
        assert_eq!(decode_payload(&[9]), None);
        assert_eq!(decode_payload(&[]), None);
    }
}
