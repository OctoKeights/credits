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

//! `archival` through the ledger store.

use xcr_crypto::SignatureScheme;
use xcr_state::WalRecord;
use xcr_types::{Amount, EpochId, Hash32, PocketState};

use crate::*;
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

/// The pool fast path's anchors and frozen nullifiers travel in a snapshot even when it has no
/// transaction to anchor the other records to, so a joiner computes the attested state root
/// (`docs/CONSENSUS_PONC.md` §4.3.1).
#[test]
fn the_pool_fast_path_state_travels_in_snapshot_records_without_an_anchor() {
    let dir = temp_dir("pool_fast");
    let mut source = PersistentLedger::open(dir.join("source.wal")).unwrap();
    let fast = PqPoolFastState {
        anchors: vec![Hash32([1; 32]), Hash32([2; 32])],
        frozen: vec![(Hash32([3; 32]), EpochId(7), Hash32([4; 32]))],
    };
    source.append(fast.to_record()).unwrap();
    assert_eq!(source.pq_pool_fast, fast);

    let mut joiner = PersistentLedger::open(dir.join("joiner.wal")).unwrap();
    assert_ne!(joiner.state_merkle_root(), source.state_merkle_root());
    for rec in source.contract_snapshot_records(None) {
        let bytes = rec.to_tagged_bytes();
        joiner
            .append(WalRecord::from_tagged_bytes(&bytes).unwrap())
            .unwrap();
    }
    assert_eq!(joiner.pq_pool_fast, fast);
    assert_eq!(joiner.state_merkle_root(), source.state_merkle_root());
    let _ = fs::remove_dir_all(&dir);
}
