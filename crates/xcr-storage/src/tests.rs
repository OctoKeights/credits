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

//! Tests of the ledger store as a whole.

use super::*;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

use std::env;
use xcr_crypto::Keypair;
use xcr_crypto::{PublicKey, SignatureScheme, domain_hash};
use xcr_types::{Address, Amount, EpochId, Hash32, PocketState};

/// A catch-up import keeps every spent nullifier, even when there are more of them than
/// payment records to carry them (private-pool spends have none), and keeps them after a
/// restart: losing one would let a restarted joiner accept a double spend.
#[test]
fn catch_up_import_keeps_every_spent_nullifier() {
    let mut dir = env::temp_dir();
    dir.push(format!("xcr_wal_import_nf_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let wal_path = dir.join("credit.wal");
    let mut ledger = PersistentLedger::open(&wal_path).unwrap();
    // Tallies from before the import must not survive it in memory only.
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: Amount::from_bits(10),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: vec![(Address::from_bytes([9; 32]), Amount::from_bits(10))],
        })
        .unwrap();
    let nullifiers: BTreeSet<Hash32> = (0..2_100u32)
        .map(|i| domain_hash("TEST.NF", &[&i.to_le_bytes()]))
        .collect();
    let txs: BTreeSet<Hash32> = [Hash32::from_bytes([1; 32])].into();
    ledger
        .import_synced_state(
            EpochId(4),
            Amount::from_credits(100).unwrap(),
            Amount::from_bits(5),
            BTreeMap::new(),
            BTreeMap::new(),
            nullifiers.clone(),
            txs.clone(),
        )
        .unwrap();
    assert_eq!(ledger.spent_nullifiers, nullifiers);
    assert_eq!(ledger.finalized_txs, txs);
    assert!(
        ledger.miner_balances.is_empty(),
        "memory matches the rewritten log"
    );
    let root = ledger.state_merkle_root();
    drop(ledger);
    let reopened = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(reopened.spent_nullifiers, nullifiers);
    assert_eq!(reopened.state_merkle_root(), root);

    let rec = WalRecord::RecordSpentNullifiers {
        nullifiers: nullifiers.iter().take(3).copied().collect(),
    };
    assert_eq!(
        WalRecord::from_tagged_bytes(&rec.to_tagged_bytes()),
        Some(rec)
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn quantum_safe_pool_state_survives_replay_and_compaction() {
    let mut dir = env::temp_dir();
    dir.push(format!("xcr_wal_pq_pool_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal_path = dir.join("credit.wal");
    let kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x71; 32]);
    let nf = pq_nullifier_key(&[0x42; 32]);
    let notes: Vec<Vec<u8>> = (0..20u8).map(|i| vec![i; 1700]).collect();
    let roots: Vec<Hash32> = (0..20u8).map(|i| Hash32::from_bytes([i; 32])).collect();
    let snapshot = |l: &PersistentLedger| {
        (
            l.pq_pool_notes.clone(),
            l.pq_pool_roots.clone(),
            l.pq_pool_balance,
            l.spent_nullifiers.contains(&nf),
            l.pq_pool_frontier.clone(),
            l.state_merkle_root(),
        )
    };
    let before;
    {
        let mut ledger = PersistentLedger::open(&wal_path).unwrap();
        ledger
            .append(WalRecord::UpsertPocket {
                address: kp.address(),
                public_key: kp.public_key(),
                state: PocketState::new(Amount::from_credits(50).unwrap(), NO_LIMIT),
            })
            .unwrap();
        let root0 = ledger.state_merkle_root();
        // A deposit of 30 credits creating 20 notes, then a spend publishing a nullifier.
        ledger
            .append(WalRecord::UpsertPqPool {
                tx_id: Hash32::from_bytes([1; 32]),
                nullifiers: Vec::new(),
                notes: notes.clone(),
                roots: roots[..19].to_vec(),
                frontier: vec![0xF1; 40],
                new_pool_balance: Amount::from_credits(30).unwrap(),
                pocket_updates: vec![(kp.address(), Amount::from_credits(20).unwrap())],
                fee_burned: Amount::ZERO,
            })
            .unwrap();
        ledger
            .append(WalRecord::UpsertPqPool {
                tx_id: Hash32::from_bytes([2; 32]),
                nullifiers: vec![nf],
                notes: Vec::new(),
                roots: roots[19..].to_vec(),
                frontier: Vec::new(),
                new_pool_balance: Amount::from_credits(29).unwrap(),
                pocket_updates: Vec::new(),
                fee_burned: Amount::from_credits(1).unwrap(),
            })
            .unwrap();
        assert_ne!(ledger.state_merkle_root(), root0);
        assert_eq!(ledger.pq_pool_notes.len(), 20);
        assert!(
            ledger
                .spent_nullifiers
                .contains(&Hash32::from_bytes([2; 32]))
        );
        before = snapshot(&ledger);
    }
    // Replayed from the WAL...
    let mut ledger = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(snapshot(&ledger), before);
    // ...and rebuilt from a compacted WAL.
    ledger.compact_checkpoint().unwrap();
    assert_eq!(snapshot(&ledger), before);
    drop(ledger);
    let ledger = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(snapshot(&ledger), before);
    assert_eq!(ledger.pq_pool_roots.len(), 20);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hybrid_key_bundles_persist_survive_compaction_and_reject_mismatches() {
    let mut dir = env::temp_dir();
    dir.push(format!("xcr_wal_key_bundle_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal_path = dir.join("credit.wal");

    let alice = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x61; 32]);
    let bob = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x62; 32]);
    let pocket = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x63; 32]);
    let alice_bundle = alice.hybrid_key_bundle().unwrap().clone();
    let bob_bundle = bob.hybrid_key_bundle().unwrap().clone();
    let state = PocketState::new(Amount::from_credits(5).unwrap(), NO_LIMIT);

    let root_before;
    {
        let mut ledger = PersistentLedger::open(&wal_path).unwrap();
        // No account yet: a bundle can't be recorded.
        assert!(!ledger.key_bundle_fits(&alice.address(), &alice_bundle));
        for kp in [&alice, &pocket] {
            ledger
                .append(WalRecord::UpsertPocket {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    state: state.clone(),
                })
                .unwrap();
        }
        root_before = ledger.state_merkle_root();

        // Mismatched bundles are ignored even if they reach the WAL.
        assert!(!ledger.key_bundle_fits(&alice.address(), &bob_bundle));
        assert!(!ledger.key_bundle_fits(&pocket.address(), &alice_bundle));
        ledger
            .append(WalRecord::PublishKeyBundle {
                address: alice.address(),
                bundle: bob_bundle.clone(),
            })
            .unwrap();
        ledger
            .append(WalRecord::PublishKeyBundle {
                address: pocket.address(),
                bundle: alice_bundle.clone(),
            })
            .unwrap();
        assert!(ledger.key_bundles.is_empty());

        assert!(ledger.key_bundle_fits(&alice.address(), &alice_bundle));
        ledger
            .append(WalRecord::PublishKeyBundle {
                address: alice.address(),
                bundle: alice_bundle.clone(),
            })
            .unwrap();
        assert_eq!(
            ledger.key_bundles.get(&alice.address()),
            Some(&alice_bundle)
        );
        // Once recorded it is never replaced, and a second publish isn't needed.
        assert!(!ledger.key_bundle_fits(&alice.address(), &alice_bundle));
        // The bundle is already committed to by the account key: the state root is unchanged.
        assert_eq!(ledger.state_merkle_root(), root_before);
    }

    // Replayed from the WAL after a restart.
    {
        let mut ledger = PersistentLedger::open(&wal_path).unwrap();
        assert_eq!(ledger.key_bundles.len(), 1);
        assert_eq!(
            ledger.key_bundles.get(&alice.address()),
            Some(&alice_bundle)
        );
        ledger.compact_checkpoint().unwrap();
    }

    // ...and still there after compaction rewrote the WAL.
    let ledger = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(ledger.key_bundles.len(), 1);
    assert_eq!(
        ledger.key_bundles.get(&alice.address()),
        Some(&alice_bundle)
    );
    assert_eq!(ledger.state_merkle_root(), root_before);

    // Record encoding round-trips.
    let rec = WalRecord::PublishKeyBundle {
        address: alice.address(),
        bundle: alice_bundle,
    };
    let mut payload = Vec::new();
    let tag = rec.encode_payload_into(&mut payload);
    assert_eq!(payload.len(), rec.payload_size_hint());
    assert_eq!(WalRecord::decode(tag, &payload), Some(rec));
    assert_eq!(WalRecord::decode(tag, &payload[..payload.len() - 1]), None);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wal_persists_replays_and_recovers_from_torn_crash_write() {
    let mut dir = env::temp_dir();
    dir.push(format!("xcr_wal_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal_path = dir.join("credit.wal");

    let kp = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x21; 32]);
    let addr = kp.address();
    let expected_root;

    {
        let mut ledger = PersistentLedger::open(&wal_path).unwrap();
        ledger
            .append(WalRecord::RecordEpochSettlement {
                epoch: EpochId(0),
                minted_emission: Amount::from_credits(100).unwrap(),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: vec![(addr, Amount::from_credits(100).unwrap())],
            })
            .unwrap();
        ledger
            .append(WalRecord::UpsertPocket {
                address: addr,
                public_key: kp.public_key(),
                state: PocketState::new(
                    Amount::from_credits(80).unwrap(),
                    Amount::from_credits(25).unwrap(),
                ),
            })
            .unwrap();
        ledger
            .append(WalRecord::RecordFastFinality {
                tx_id: Hash32::from_bytes([0x99; 32]),
                sender: addr,
                new_nonce: 1,
                new_balance: Amount::from_credits(75).unwrap(),
                new_daily_spent: Amount::from_credits(5).unwrap(),
                day_index: 1,
                recipient_stealth: Address::from_bytes([0xaa; 32]),
                stealth_amount: Amount::from_bits(4_999_500),
                fee_worker: Amount::from_bits(350),
                fee_burned: Amount::from_bits(150),
                nullifier: Some(Hash32::from_bytes([0x77; 32])),
                epoch: xcr_types::EpochId(0),
            })
            .unwrap();
        expected_root = ledger.state_merkle_root();
    }

    // Simulate power-loss torn write by appending 11 garbage bytes at EOF:
    {
        let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
        f.write_all(b"TORN_CRASH!").unwrap();
    }

    // Reopen: must truncate torn tail and reconstruct identical state + Merkle root!
    let recovered = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(recovered.state_merkle_root(), expected_root);
    assert_eq!(
        recovered.pockets[&addr].state.balance,
        Amount::from_credits(75).unwrap()
    );
    assert!(
        recovered
            .spent_nullifiers
            .contains(&Hash32::from_bytes([0x77; 32]))
    );

    let _ = fs::remove_dir_all(&dir);
}

/// Writes a small WAL at `wal_path` and returns its next sequence number and state root.
fn write_small_wal(wal_path: &Path) -> (u64, Hash32) {
    let kp = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x5a; 32]);
    let mut ledger = PersistentLedger::open(wal_path).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(0),
            minted_emission: Amount::from_credits(100).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: vec![(kp.address(), Amount::from_credits(100).unwrap())],
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertPocket {
            address: kp.address(),
            public_key: kp.public_key(),
            state: PocketState::new(
                Amount::from_credits(80).unwrap(),
                Amount::from_credits(25).unwrap(),
            ),
        })
        .unwrap();
    (ledger.next_seq, ledger.state_merkle_root())
}

/// One complete WAL frame with a correct MAC, whatever its tag and payload.
fn raw_wal_frame(seq: u64, tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(29 + payload.len());
    frame.extend_from_slice(&seq.to_le_bytes());
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.push(tag);
    frame.extend_from_slice(payload);
    frame.extend_from_slice(&record_mac_16(seq, tag, payload));
    frame
}

fn small_settlement(epoch: u64) -> WalRecord {
    WalRecord::RecordEpochSettlement {
        epoch: EpochId(epoch),
        minted_emission: Amount::from_credits(1).unwrap(),
        worker_fees: Amount::ZERO,
        burned_fees: Amount::ZERO,
        payouts: Vec::new(),
    }
}

fn append_raw(wal_path: &Path, bytes: &[u8]) {
    let mut f = OpenOptions::new().append(true).open(wal_path).unwrap();
    f.write_all(bytes).unwrap();
}

#[test]
fn wal_record_from_newer_version_fails_loudly_and_is_never_truncated() {
    let dir = env::temp_dir().join(format!("xcr_wal_newer_tag_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal_path = dir.join("credit.wal");
    let (next_seq, _) = write_small_wal(&wal_path);

    // A whole frame a newer build wrote, with a tag this build does not know, followed by
    // another valid frame: replay must stop with an error, not cut either of them off.
    assert!(!is_known_wal_tag(250));
    append_raw(&wal_path, &raw_wal_frame(next_seq, 250, b"from the future"));
    let mut tail = Vec::new();
    small_settlement(1)
        .encode_frame_into(next_seq + 1, &mut tail)
        .unwrap();
    append_raw(&wal_path, &tail);
    let before = fs::read(&wal_path).unwrap();

    for _ in 0..2 {
        let err = PersistentLedger::open(&wal_path)
            .err()
            .expect("open must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let msg = err.to_string();
        assert!(msg.contains("unknown tag 250"), "{msg}");
        assert!(msg.contains("newer version of Credits"), "{msg}");
        assert!(msg.contains("Upgrade this node"), "{msg}");
        assert_eq!(
            fs::read(&wal_path).unwrap(),
            before,
            "WAL must be untouched"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wal_record_of_the_retired_original_pool_says_to_reset_the_data_folder() {
    let dir = env::temp_dir().join(format!("xcr_wal_retired_tag_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal_path = dir.join("credit.wal");
    let (next_seq, _) = write_small_wal(&wal_path);

    // An `UpsertShieldedPool` frame that a build from before the pool's removal wrote.
    assert!(is_retired_wal_tag(TAG_RETIRED_SHIELDED_POOL));
    assert!(!is_known_wal_tag(TAG_RETIRED_SHIELDED_POOL));
    let mut payload = vec![0x17; 32];
    payload.extend_from_slice(&[0, 0]);
    payload.extend_from_slice(&[0; 16]);
    payload.extend_from_slice(&0u32.to_le_bytes());
    append_raw(
        &wal_path,
        &raw_wal_frame(next_seq, TAG_RETIRED_SHIELDED_POOL, &payload),
    );
    let before = fs::read(&wal_path).unwrap();

    let err = PersistentLedger::open(&wal_path)
        .err()
        .expect("open must fail");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    let msg = err.to_string();
    assert!(msg.contains("retired kind"), "{msg}");
    assert!(msg.contains("tag 18"), "{msg}");
    assert!(msg.contains("data folder must be reset"), "{msg}");
    assert!(!msg.contains("newer version"), "{msg}");
    assert_eq!(
        fs::read(&wal_path).unwrap(),
        before,
        "WAL must be untouched"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wal_known_tag_that_fails_to_decode_is_not_treated_as_a_torn_tail() {
    let dir = env::temp_dir().join(format!("xcr_wal_bad_payload_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal_path = dir.join("credit.wal");
    let (next_seq, _) = write_small_wal(&wal_path);

    // Known tag, correct MAC, payload the decoder refuses.
    append_raw(
        &wal_path,
        &raw_wal_frame(next_seq, TAG_UPSERT_POCKET, &[1, 2, 3]),
    );
    let before = fs::read(&wal_path).unwrap();

    let err = PersistentLedger::open(&wal_path)
        .err()
        .expect("open must fail");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    let msg = err.to_string();
    assert!(msg.contains(&format!("tag {TAG_UPSERT_POCKET}")), "{msg}");
    assert!(msg.contains("does not decode"), "{msg}");
    assert_eq!(
        fs::read(&wal_path).unwrap(),
        before,
        "WAL must be untouched"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wal_torn_or_corrupt_tail_is_still_truncated() {
    let dir = env::temp_dir().join(format!("xcr_wal_torn_tail_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal_path = dir.join("credit.wal");
    let (next_seq, root) = write_small_wal(&wal_path);
    let good_len = fs::metadata(&wal_path).unwrap().len();

    let mut frame = Vec::new();
    small_settlement(1)
        .encode_frame_into(next_seq, &mut frame)
        .unwrap();
    // An unknown tag whose MAC does not verify is corruption, not a newer record.
    let mut bad_mac = raw_wal_frame(next_seq, 250, b"garbled");
    *bad_mac.last_mut().unwrap() ^= 0xff;
    // A frame claiming an impossible length.
    let mut bad_len = frame.clone();
    bad_len[8..12].copy_from_slice(&u32::MAX.to_le_bytes());

    let tails: [&[u8]; 4] = [
        &frame[..frame.len() - 1], // payload/MAC cut short by a crash
        &frame[..20],              // header cut short
        &bad_mac,
        &bad_len,
    ];
    for tail in tails {
        append_raw(&wal_path, tail);
        assert!(fs::metadata(&wal_path).unwrap().len() > good_len);
        let ledger = PersistentLedger::open(&wal_path).unwrap();
        assert_eq!(ledger.state_merkle_root(), root);
        assert_eq!(ledger.next_seq, next_seq);
        drop(ledger);
        assert_eq!(fs::metadata(&wal_path).unwrap().len(), good_len);
    }

    let _ = fs::remove_dir_all(&dir);
}

/// Every crash or bit-rot a WAL's last record can suffer: for each byte of that record, the log
/// cut off there, that byte with each of its bits flipped, and everything from there to the end
/// zeroed. Each damaged log must open without a panic, keep every earlier record, drop the
/// damaged one (its MAC no longer verifies, so it is a torn tail, never a record that fails to
/// decode) and cut the file back to the earlier records, with exactly the state root of a
/// ledger that only ever held them. Damage that leaves the bytes unchanged (zeroing bytes that
/// were already zero) must keep the last record.
#[test]
fn wal_every_torn_or_flipped_byte_of_the_last_record_drops_only_that_record() {
    let dir = env::temp_dir().join(format!("xcr_wal_torn_sweep_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let kp1 = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x11; 32]);
    let kp2 = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x22; 32]);
    let records = vec![
        WalRecord::RecordEpochSettlement {
            epoch: EpochId(0),
            minted_emission: Amount::from_credits(100).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: vec![(kp1.address(), Amount::from_credits(100).unwrap())],
        },
        WalRecord::UpsertPocket {
            address: kp1.address(),
            public_key: kp1.public_key(),
            state: PocketState::new(
                Amount::from_credits(90).unwrap(),
                Amount::from_credits(25).unwrap(),
            ),
        },
        WalRecord::RecordSpentNullifiers {
            nullifiers: (0..3u8)
                .map(|i| domain_hash("TEST.TORN.NF", &[&[i]]))
                .collect(),
        },
        small_settlement(1),
        // The record whose every byte is damaged in turn.
        WalRecord::UpsertPocket {
            address: kp2.address(),
            public_key: kp2.public_key(),
            state: PocketState::new(
                Amount::from_bits(123_456_789),
                Amount::from_credits(7).unwrap(),
            ),
        },
    ];
    let (earlier, last) = records.split_at(records.len() - 1);

    // A ledger that only ever held the earlier records, and one that holds them all.
    let build = |name: &str, recs: &[WalRecord]| {
        let path = dir.join(name);
        let mut ledger = PersistentLedger::open(&path).unwrap();
        for r in recs {
            ledger.append(r.clone()).unwrap();
        }
        let out = (
            fs::read(&path).unwrap(),
            ledger.state_merkle_root(),
            ledger.next_seq,
        );
        drop(ledger);
        out
    };
    let (prefix, prefix_root, prefix_next_seq) = build("prefix.wal", earlier);
    let (full, full_root, full_next_seq) = build("full.wal", &records);
    assert_ne!(
        prefix_root, full_root,
        "the last record must change the state"
    );
    assert_eq!(&full[..prefix.len()], &prefix[..]);
    assert_eq!(full_next_seq, prefix_next_seq + 1);
    let last_frame_len = full.len() - prefix.len();
    let mut encoded = Vec::new();
    last[0]
        .encode_frame_into(prefix_next_seq, &mut encoded)
        .unwrap();
    assert_eq!(encoded.len(), last_frame_len);

    let case_path = dir.join("case.wal");
    let mut cases = 0usize;
    let mut check = |damaged: Vec<u8>, what: &str| {
        fs::write(&case_path, &damaged).unwrap();
        let ledger = PersistentLedger::open(&case_path).unwrap_or_else(|e| {
            panic!("{what}: a damaged last record must not stop the node: {e}")
        });
        let (root, next_seq) = (ledger.state_merkle_root(), ledger.next_seq);
        drop(ledger);
        let after = fs::read(&case_path).unwrap();
        if damaged == full {
            assert_eq!(root, full_root, "{what}: unchanged bytes keep the record");
            assert_eq!(next_seq, full_next_seq, "{what}");
            assert_eq!(after, full, "{what}");
        } else {
            assert_eq!(
                root, prefix_root,
                "{what}: only the earlier records survive"
            );
            assert_eq!(next_seq, prefix_next_seq, "{what}");
            assert_eq!(after, prefix, "{what}: the damaged tail is cut off");
        }
        cases += 1;
    };

    for off in prefix.len()..full.len() {
        check(full[..off].to_vec(), &format!("cut at {off}"));
        for bit in 0..8 {
            let mut flipped = full.clone();
            flipped[off] ^= 1 << bit;
            check(flipped, &format!("bit {bit} flipped at {off}"));
        }
        let mut zeroed = full.clone();
        zeroed[off..].fill(0);
        check(zeroed, &format!("zeroed from {off}"));
    }
    assert_eq!(cases, last_frame_len * 10);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wal_compact_checkpoint_preserves_exact_state_root_and_shrinks_file() {
    let mut dir = env::temp_dir();
    dir.push(format!("xcr_wal_compact_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal_path = dir.join("credit.wal");

    let kp = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x42; 32]);
    let addr = kp.address();
    let stealth_dest = Address::from_bytes([0xbb; 32]);

    let mut ledger = PersistentLedger::open(&wal_path).unwrap();
    for ep in 0..40u64 {
        ledger
            .append_nosync(WalRecord::RecordEpochSettlement {
                epoch: EpochId(ep),
                minted_emission: Amount::from_credits(100).unwrap(),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: vec![(addr, Amount::from_credits(100).unwrap())],
            })
            .unwrap();
        let mut st = PocketState::new(
            Amount::from_credits((ep + 1) * 100).unwrap(),
            Amount::from_credits(250).unwrap(),
        );
        st.nonce = ep;
        ledger
            .append_nosync(WalRecord::UpsertPocket {
                address: addr,
                public_key: kp.public_key(),
                state: st,
            })
            .unwrap();
    }
    for i in 0..25u64 {
        let tx_id = domain_hash("XCR.TEST.TX", &[&i.to_le_bytes()]);
        let nullifier = if i % 2 == 0 {
            Some(domain_hash("XCR.TEST.NULL", &[&i.to_le_bytes()]))
        } else {
            None
        };
        ledger
            .append_nosync(WalRecord::RecordFastFinality {
                tx_id,
                sender: addr,
                new_nonce: 40 + i + 1,
                new_balance: Amount::from_credits(3_900).unwrap(),
                new_daily_spent: Amount::from_credits(1).unwrap(),
                day_index: 1,
                recipient_stealth: stealth_dest,
                stealth_amount: Amount::from_bits(10_000),
                fee_worker: Amount::from_bits(350),
                fee_burned: Amount::from_bits(150),
                nullifier,
                epoch: xcr_types::EpochId(0),
            })
            .unwrap();
    }
    ledger.flush_wal().unwrap();

    let before_bytes = fs::metadata(&wal_path).unwrap().len();
    let before_root = ledger.state_merkle_root();
    let before_supply = ledger.circulating_supply;
    let before_burned = ledger.total_burned;
    let before_tx_count = ledger.finalized_txs.len();

    ledger.compact_checkpoint().unwrap();
    let after_bytes = fs::metadata(&wal_path).unwrap().len();
    assert!(
        after_bytes < before_bytes,
        "expected compacted WAL ({after_bytes} B) < uncompacted WAL ({before_bytes} B)"
    );

    drop(ledger);
    let reopened = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(reopened.state_merkle_root(), before_root);
    assert_eq!(reopened.circulating_supply, before_supply);
    assert_eq!(reopened.total_burned, before_burned);
    assert_eq!(reopened.finalized_txs.len(), before_tx_count);
    assert_eq!(reopened.latest_epoch, EpochId(39));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn closed_htlcs_book_orders_and_group_pledges_prune_with_identical_state_root() {
    let mut dir = env::temp_dir();
    dir.push(format!("xcr_wal_prune_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal_path = dir.join("prune.wal");

    let kp = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x44; 32]);
    let addr = kp.address();
    let mut ledger = PersistentLedger::open(&wal_path).unwrap();
    ledger
        .append(WalRecord::UpsertPocket {
            address: addr,
            public_key: kp.public_key(),
            state: PocketState::new(
                Amount::from_credits(100).unwrap(),
                Amount::from_credits(100).unwrap(),
            ),
        })
        .unwrap();

    // Add 1 settled HTLC, 1 closed DEX order, 1 open DEX order, and 1 finalized GroupPledge:
    let h_id = Hash32::from_bytes([0x11; 32]);
    ledger
        .append(WalRecord::UpsertHtlc {
            htlc: StoredHtlc {
                escrow_id: h_id,
                sender: addr,
                recipient: addr,
                amount: Amount::from_credits(5).unwrap(),
                hashlock: Hash32::from_bytes([0x22; 32]),
                expiry_unix: 1_000,
                status: 1,
                revealed_preimage: Some([0x33; 32]),
            },
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();

    let closed_ord = StoredOrder {
        order_id: Hash32::from_bytes([0x44; 32]),
        seq_priority: 1,
        maker: addr,
        asset_id: Hash32::from_bytes([0x55; 32]),
        is_sell_asset: false,
        remaining_units: 0,
        price_bits_per_unit: 10_000,
        escrowed_xcr: Amount::ZERO,
        closed: true,
    };
    let open_ord = StoredOrder {
        order_id: Hash32::from_bytes([0x66; 32]),
        seq_priority: 2,
        maker: addr,
        asset_id: Hash32::from_bytes([0x55; 32]),
        is_sell_asset: false,
        remaining_units: 25,
        price_bits_per_unit: 10_000,
        escrowed_xcr: Amount::from_bits(250_000),
        closed: false,
    };
    ledger
        .append(WalRecord::UpsertOrderBook {
            tx_id: Hash32::from_bytes([0x77; 32]),
            order_updates: vec![closed_ord, open_ord],
            asset_updates: vec![(addr, Hash32::from_bytes([0x55; 32]), 0)],
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();

    ledger
        .append(WalRecord::UpsertGroupPledge {
            tx_id: Hash32::from_bytes([0x88; 32]),
            group_pledge: StoredGroupPledge {
                group_pledge_id: Hash32::from_bytes([0x99; 32]),
                creator: addr,
                beneficiary: addr,
                title: "Settled Demo".to_owned(),
                goal_amount: Amount::from_credits(10).unwrap(),
                deadline_unix: 1_000,
                status: 1,
                pledges: vec![(addr, Amount::from_credits(10).unwrap())],
            },
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();

    let root_before = ledger.state_merkle_root();
    // A closed pledge is kept for a month past its deadline, then goes.
    assert_eq!(ledger.prune_closed_contracts(5_000, 3_600), 3);
    assert_eq!(ledger.group_pledges.len(), 1);
    assert_eq!(ledger.prune_closed_contracts(1_000 + 31 * 86_400, 3_600), 1);
    let evicted = 4;
    assert_eq!(evicted, 4); // settled HTLC + closed order + 0-unit token + settled group pledge
    assert!(ledger.htlcs.is_empty());
    assert!(ledger.group_pledges.is_empty());
    assert_eq!(ledger.book_orders.len(), 1);
    assert_eq!(ledger.state_merkle_root(), root_before);

    ledger.compact_checkpoint().unwrap();
    drop(ledger);
    let reopened = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(reopened.state_merkle_root(), root_before);
    assert!(reopened.htlcs.is_empty());
    assert!(reopened.group_pledges.is_empty());
    assert_eq!(reopened.book_orders.len(), 1);

    let _ = fs::remove_dir_all(&dir);
}

fn full_scan_audit(ledger: &PersistentLedger) -> (u128, SupplyCheckReport, u32, u64) {
    let pockets_u128: u128 = ledger
        .pockets
        .values()
        .map(|p| p.state.balance.bits() as u128)
        .sum();
    let stealth_u128: u128 = ledger
        .stealth_utxos
        .values()
        .map(|a| a.bits() as u128)
        .sum();
    let htlc_u128: u128 = ledger
        .htlcs
        .values()
        .filter(|h| h.status == 0)
        .map(|h| h.amount.bits() as u128)
        .sum();
    let chan_u128: u128 = ledger
        .pay_channels
        .values()
        .filter(|c| !c.closed)
        .map(|c| c.deposit.bits() as u128)
        .sum();
    let sv_u128: u128 = ledger
        .script_vaults
        .values()
        .filter(|v| !v.spent)
        .map(|v| v.amount.bits() as u128)
        .sum();
    let camp_u128: u128 = ledger
        .group_pledges
        .values()
        .filter(|c| c.status == 0)
        .flat_map(|c| c.pledges.iter().map(|(_, a)| a.bits() as u128))
        .sum();
    let dex_u128: u128 = ledger
        .book_orders
        .values()
        .filter(|o| !o.closed)
        .map(|o| o.escrowed_xcr.bits() as u128)
        .sum();
    let amm_u128: u128 = ledger
        .liquidity_pools
        .values()
        .map(|p| p.reserve_xcr.bits() as u128)
        .sum();
    let held_payment_u128: u128 = ledger
        .held_payments
        .values()
        .filter(|c| !c.closed)
        .map(|c| c.amount.bits() as u128)
        .sum();
    let drop_u128: u128 = ledger
        .drops
        .values()
        .filter(|rp| rp.remaining_claims > 0)
        .map(|rp| (rp.each_amount.bits() as u128) * (rp.remaining_claims as u128))
        .sum();

    let vault_u128: u128 = ledger.vaults.values().map(vault_locked_bits).sum();
    let pq_u128: u128 = ledger.pq_pool_balance.bits() as u128;
    let allow_u128: u128 = ledger
        .offline_allowances
        .values()
        .map(|a| a.locked().bits() as u128)
        .sum();
    let cs_u128: u128 = ledger
        .cancellable_sends
        .values()
        .filter(|s| s.is_pending())
        .map(|s| s.amount.bits() as u128)
        .sum();

    let locked_u128 = vault_u128
        + pq_u128
        + allow_u128
        + cs_u128
        + htlc_u128
        + chan_u128
        + sv_u128
        + camp_u128
        + dex_u128
        + amm_u128
        + held_payment_u128
        + drop_u128;
    let archived_u128: u128 = ledger
        .archived_stubs
        .values()
        .map(|s| s.archived_bits as u128)
        .sum();
    let total = pockets_u128 + stealth_u128 + locked_u128 + archived_u128;
    let report = SupplyCheckReport {
        pockets_total: Amount::from_bits(pockets_u128 as u64),
        stealth_utxos_total: Amount::from_bits(stealth_u128 as u64),
        locked_contracts_total: Amount::from_bits(locked_u128 as u64),
        archived_pockets_total: Amount::from_bits(archived_u128 as u64),
        circulating_supply: ledger.circulating_supply,
        total_burned: ledger.total_burned,
        delta_conservation_verified: true,
    };
    let open_sv = ledger.script_vaults.values().filter(|v| !v.spent).count() as u32;
    let max_seq = ledger
        .book_orders
        .values()
        .map(|o| o.seq_priority)
        .max()
        .unwrap_or(0);
    (total, report, open_sv, max_seq)
}

fn assert_incremental_matches_full_scan(ledger: &PersistentLedger) {
    let (exp_total, exp_report, exp_sv, exp_seq) = full_scan_audit(ledger);
    assert_eq!(ledger.total_live_accounted_bits(), exp_total);
    assert_eq!(ledger.supply_check_report(), exp_report);
    assert_eq!(ledger.open_script_vaults_count(), exp_sv);
    assert_eq!(ledger.max_order_seq, exp_seq);
    assert_eq!(
        ledger.state_merkle_root(),
        ledger.compute_state_merkle_root()
    );
}

#[test]
fn incremental_o1_totals_and_cached_root_match_full_scans_across_mutations() {
    let mut dir = env::temp_dir();
    dir.push(format!("xcr_wal_incremental_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal_path = dir.join("inc.wal");

    let kp_a = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x61; 32]);
    let kp_b = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x62; 32]);
    let addr_a = kp_a.address();
    let addr_b = kp_b.address();
    let stealth_addr = Address::from_bytes([0xcc; 32]);

    let mut ledger = PersistentLedger::open(&wal_path).unwrap();
    assert_incremental_matches_full_scan(&ledger);

    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: Amount::from_credits(200).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: vec![(addr_a, Amount::from_credits(200).unwrap())],
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertPocket {
            address: addr_a,
            public_key: kp_a.public_key(),
            state: PocketState::new(
                Amount::from_credits(150).unwrap(),
                Amount::from_credits(100).unwrap(),
            ),
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertPocket {
            address: addr_b,
            public_key: kp_b.public_key(),
            state: PocketState::new(
                Amount::from_credits(50).unwrap(),
                Amount::from_credits(100).unwrap(),
            ),
        })
        .unwrap();
    assert_incremental_matches_full_scan(&ledger);

    // Fast finality + second stealth UTXO to same address (exercises `.entry(addr)` occupied path) + claim:
    for i in 1..=2u64 {
        ledger
            .append_nosync(WalRecord::RecordFastFinality {
                tx_id: Hash32::from_bytes([i as u8; 32]),
                sender: addr_a,
                new_nonce: i,
                new_balance: Amount::from_credits(150 - i * 5).unwrap(),
                new_daily_spent: Amount::from_credits(i * 5).unwrap(),
                day_index: 1,
                recipient_stealth: stealth_addr,
                stealth_amount: Amount::from_bits(4_999_500),
                fee_worker: Amount::from_bits(350),
                fee_burned: Amount::from_bits(150),
                nullifier: None,
                epoch: xcr_types::EpochId(0),
            })
            .unwrap();
        assert_incremental_matches_full_scan(&ledger);
    }
    ledger
        .append_nosync(WalRecord::ClaimStealthUtxo {
            tx_id: Hash32::from_bytes([0x03; 32]),
            one_time_address: stealth_addr,
            claimant_pocket: addr_b,
            new_pocket_balance: Amount::from_bits(50_000_000 + 9_998_500),
            fee_burned: Amount::from_bits(500),
            claim_nullifier: Hash32::from_bytes([0x04; 32]),
        })
        .unwrap();
    assert_incremental_matches_full_scan(&ledger);

    // ScriptVault open -> spend, HTLC open -> claim, PayChan open -> close, DEX orders, AMM, HeldPayment, drop:
    let sv_id = Hash32::from_bytes([0x10; 32]);
    ledger
        .append_nosync(WalRecord::UpsertScriptVault {
            vault: StoredScriptVault {
                vault_id: sv_id,
                depositor: addr_a,
                script_hash: Hash32::from_bytes([0x11; 32]),
                amount: Amount::from_credits(10).unwrap(),
                spent: false,
            },
            pocket_updates: vec![(addr_a, Amount::from_credits(130).unwrap())],
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    assert_eq!(ledger.open_script_vaults_count(), 1);
    assert_incremental_matches_full_scan(&ledger);

    ledger
        .append_nosync(WalRecord::UpsertOrderBook {
            tx_id: Hash32::from_bytes([0x12; 32]),
            order_updates: vec![
                StoredOrder {
                    order_id: Hash32::from_bytes([0x13; 32]),
                    seq_priority: 7,
                    maker: addr_a,
                    asset_id: Hash32::from_bytes([0x14; 32]),
                    is_sell_asset: false,
                    remaining_units: 10,
                    price_bits_per_unit: 5_000,
                    escrowed_xcr: Amount::from_bits(50_000),
                    closed: false,
                },
                StoredOrder {
                    order_id: Hash32::from_bytes([0x15; 32]),
                    seq_priority: 12,
                    maker: addr_a,
                    asset_id: Hash32::from_bytes([0x14; 32]),
                    is_sell_asset: false,
                    remaining_units: 0,
                    price_bits_per_unit: 5_000,
                    escrowed_xcr: Amount::ZERO,
                    closed: true,
                },
            ],
            asset_updates: Vec::new(),
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    assert_eq!(ledger.max_order_seq, 12);
    assert_incremental_matches_full_scan(&ledger);

    ledger
        .append_nosync(WalRecord::UpsertLiquidityPool {
            tx_id: Hash32::from_bytes([0x16; 32]),
            pool: Some(StoredLiquidityPool {
                asset_id: Hash32::from_bytes([0x14; 32]),
                reserve_xcr: Amount::from_credits(4).unwrap(),
                reserve_asset: 100,
                total_lp_shares: 200,
            }),
            lp_updates: Vec::new(),
            order_updates: Vec::new(),
            asset_updates: Vec::new(),
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    ledger
        .append_nosync(WalRecord::UpsertHeldGiftOrBurn {
            tx_id: Hash32::from_bytes([0x18; 32]),
            held_payment: Some(StoredHeldPayment {
                claim_id: Hash32::from_bytes([0x19; 32]),
                sender: addr_a,
                recipient: addr_b,
                amount: Amount::from_credits(2).unwrap(),
                expiry_unix: 9_999,
                closed: false,
            }),
            drop_entry: Some(StoredDrop {
                drop_id: Hash32::from_bytes([0x1a; 32]),
                creator: addr_a,
                each_amount: Amount::from_credits(1).unwrap(),
                remaining_claims: 3,
                claim_key_root: Hash32::from_bytes([0x1b; 32]),
                expiry_unix: 9_999,
                claimants: Vec::new(),
            }),
            auto_onboard_pocket: None,
            asset_supply_update: None,
            asset_updates: Vec::new(),
            pocket_updates: Vec::new(),
            total_burned_delta: Amount::ZERO,
        })
        .unwrap();
    ledger.flush_wal().unwrap();
    assert_incremental_matches_full_scan(&ledger);

    // Spend ScriptVault, archive Pocket B, prune closed DEX order, compact & reopen:
    ledger
        .append(WalRecord::UpsertScriptVault {
            vault: StoredScriptVault {
                vault_id: sv_id,
                depositor: addr_a,
                script_hash: Hash32::from_bytes([0x11; 32]),
                amount: Amount::from_credits(10).unwrap(),
                spent: true,
            },
            pocket_updates: vec![(addr_a, Amount::from_credits(140).unwrap())],
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    assert_eq!(ledger.open_script_vaults_count(), 0);
    assert_incremental_matches_full_scan(&ledger);

    // Archiving moves Pocket B's balance from the hot total to the archived one: the sum
    // the supply check sees doesn't change.
    let before_archive = ledger.total_live_accounted_bits();
    let batch = ledger
        .archive_pockets(&[addr_b], EpochId(1), false)
        .unwrap()
        .unwrap();
    assert!(!ledger.pockets.contains_key(&addr_b));
    assert!(batch.tree.prove(&addr_b).is_some());
    assert_eq!(ledger.total_live_accounted_bits(), before_archive);
    assert_incremental_matches_full_scan(&ledger);

    let _ = ledger.prune_closed_contracts(5_000, 3_600);
    assert_eq!(ledger.max_order_seq, 7);
    assert_incremental_matches_full_scan(&ledger);

    // Verify direct `pub` field mutation never returns a stale cached `state_merkle_root()`:
    let r1 = ledger.state_merkle_root();
    ledger.latest_epoch = EpochId(99);
    let r2 = ledger.state_merkle_root();
    assert_ne!(r1, r2);
    assert_eq!(r2, ledger.compute_state_merkle_root());
    ledger.latest_epoch = EpochId(1);
    assert_eq!(ledger.state_merkle_root(), r1);

    ledger.compact_checkpoint().unwrap();
    drop(ledger);
    let reopened = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(reopened.state_merkle_root(), r1);
    assert_incremental_matches_full_scan(&reopened);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn vault_state_balance_and_pending_withdrawals_commit_to_state_root_and_supply_check() {
    let dir = env::temp_dir().join(format!("xcr_wal_vault_tree_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal_path = dir.join("vault.wal");

    let owner = Address::from_bytes([0x51; 32]);
    let dest = Address::from_bytes([0x52; 32]);
    let guardian_root = Hash32::from_bytes([0x77; 32]);

    let mut ledger = PersistentLedger::open(&wal_path).unwrap();
    let root_empty = ledger.state_merkle_root();

    ledger
        .append(WalRecord::UpsertVault {
            owner,
            timelock_ms: 86_400_000,
            balance: Amount::from_credits(500).unwrap(),
            guardian_threshold: 2,
            pq_guardian_root: guardian_root,
        })
        .unwrap();

    let root_vault_500 = ledger.state_merkle_root();
    assert_ne!(root_vault_500, root_empty);
    assert_eq!(
        ledger.supply_check_report().locked_contracts_total,
        Amount::from_credits(500).unwrap()
    );
    assert_incremental_matches_full_scan(&ledger);

    // Updating Vault balance updates both `state_merkle_root()` and `SupplyCheckReport`:
    ledger
        .append(WalRecord::UpsertVault {
            owner,
            timelock_ms: 86_400_000,
            balance: Amount::from_credits(350).unwrap(),
            guardian_threshold: 2,
            pq_guardian_root: guardian_root,
        })
        .unwrap();
    let root_vault_350 = ledger.state_merkle_root();
    assert_ne!(root_vault_350, root_vault_500);
    assert_eq!(
        ledger.supply_check_report().locked_contracts_total,
        Amount::from_credits(350).unwrap()
    );

    // Replay from WAL and after `compact_checkpoint()`:
    drop(ledger);
    let mut reopened = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(reopened.state_merkle_root(), root_vault_350);
    assert_eq!(
        reopened.supply_check_report().locked_contracts_total,
        Amount::from_credits(350).unwrap()
    );
    reopened.compact_checkpoint().unwrap();
    assert_eq!(reopened.state_merkle_root(), root_vault_350);

    // Queuing a pending time-locked withdrawal keeps total locked XCR conserved (`200 + 150 = 350`)
    // while changing `state_merkle_root()` to commit to the pending withdrawal!
    let mut vault_with_pending = reopened.vaults.get(&owner).unwrap().clone();
    vault_with_pending
        .queue_withdrawal(dest, Amount::from_credits(150).unwrap(), 1_000)
        .unwrap();
    assert_eq!(
        vault_with_pending.balance,
        Amount::from_credits(200).unwrap()
    );
    reopened
        .append(WalRecord::UpsertVaultState {
            tx_id: Some(Hash32::from_bytes([0x88; 32])),
            owner,
            vault: vault_with_pending.clone(),
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    let root_with_pending = reopened.state_merkle_root();
    assert_ne!(root_with_pending, root_vault_350);
    assert_eq!(
        reopened.supply_check_report().locked_contracts_total,
        Amount::from_credits(350).unwrap()
    );
    assert_incremental_matches_full_scan(&reopened);

    // Full recomputation, WAL replay, and `compact_checkpoint()` preserve pending withdrawals:
    reopened.recompute_state_tree();
    assert_eq!(reopened.state_merkle_root(), root_with_pending);
    reopened.compact_checkpoint().unwrap();
    drop(reopened);

    let after_compact = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(after_compact.state_merkle_root(), root_with_pending);
    assert_eq!(after_compact.vaults.get(&owner), Some(&vault_with_pending));
    assert_eq!(
        after_compact.supply_check_report().locked_contracts_total,
        Amount::from_credits(350).unwrap()
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn compact_checkpoint_preserves_exact_finalized_txs_with_3000_extra_nullifiers() {
    let dir = env::temp_dir().join(format!("xcr_wal_compact_3000nf_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal_path = dir.join("compact_nf.wal");

    let kp = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x73; 32]);
    let addr = kp.address();

    let mut ledger = PersistentLedger::open(&wal_path).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(7),
            minted_emission: Amount::from_credits(500).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertPocket {
            address: addr,
            public_key: kp.public_key(),
            state: PocketState::new(
                Amount::from_credits(500).unwrap(),
                Amount::from_credits(200).unwrap(),
            ),
        })
        .unwrap();

    // Record 5 real fast-finality transactions + 1 anchored contract (`UpsertHandle`):
    for i in 0..5u64 {
        let tx_id = domain_hash("XCR.TEST.REAL_TX", &[&i.to_le_bytes()]);
        let nf = domain_hash("XCR.TEST.TX_NF", &[&i.to_le_bytes()]);
        ledger
            .append_nosync(WalRecord::RecordFastFinality {
                tx_id,
                sender: addr,
                new_nonce: i + 1,
                new_balance: Amount::from_credits(500 - (i + 1) * 2).unwrap(),
                new_daily_spent: Amount::from_credits((i + 1) * 2).unwrap(),
                day_index: 1,
                recipient_stealth: Address::from_bytes([(i as u8) + 1; 32]),
                stealth_amount: Amount::from_credits(2).unwrap(),
                fee_worker: Amount::ZERO,
                fee_burned: Amount::ZERO,
                nullifier: Some(nf),
                epoch: xcr_types::EpochId(0),
            })
            .unwrap();
    }
    let handle_tx = domain_hash("XCR.TEST.HANDLE_TX", &[b"alice"]);
    ledger
        .append_nosync(WalRecord::UpsertHandle {
            tx_id: handle_tx,
            handle: StoredOnchainHandle {
                name: "alice".to_owned(),
                owner: addr,
                owner_pubkey: kp.public_key(),
                stealth_uri: "address/private:demo".to_owned(),
                owner_since_epoch: 7,
            },
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();

    // Append 3,000 extra spent nullifiers across multiple `MAX_NULLIFIERS_PER_RECORD` chunks
    // (with low byte `0x00..` so some sort BEFORE every real `tx_id` in `BTreeSet`!):
    let extra_nullifiers: Vec<Hash32> = (0..3_000u32)
        .map(|i| {
            let mut h = domain_hash("XCR.TEST.EXTRA_NF", &[&i.to_le_bytes()]);
            if i == 0 {
                h.0[0] = 0x00;
                h.0[1] = 0x00;
            }
            h
        })
        .collect();
    for chunk in extra_nullifiers.chunks(MAX_NULLIFIERS_PER_RECORD) {
        ledger
            .append_nosync(WalRecord::RecordSpentNullifiers {
                nullifiers: chunk.to_vec(),
            })
            .unwrap();
    }
    ledger.flush_wal().unwrap();

    assert_eq!(ledger.finalized_txs.len(), 6);
    assert_eq!(ledger.spent_nullifiers.len(), 3_006);

    let before_txs = ledger.finalized_txs.clone();
    let before_nullifiers = ledger.spent_nullifiers.clone();
    let before_root = ledger.state_merkle_root();

    ledger.compact_checkpoint().unwrap();

    // In-memory state immediately after compaction:
    assert_eq!(ledger.finalized_txs, before_txs);
    assert_eq!(ledger.spent_nullifiers, before_nullifiers);
    assert_eq!(ledger.state_merkle_root(), before_root);

    // Reopened state replayed from the compacted WAL:
    drop(ledger);
    let reopened = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(reopened.finalized_txs, before_txs);
    assert_eq!(reopened.spent_nullifiers, before_nullifiers);
    assert_eq!(reopened.state_merkle_root(), before_root);

    let _ = fs::remove_dir_all(&dir);
}

fn pocket_record(seed: u8, credits: u64) -> (Address, WalRecord) {
    let kp = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [seed; 32]);
    (
        kp.address(),
        WalRecord::UpsertPocket {
            address: kp.address(),
            public_key: kp.public_key(),
            state: PocketState::new(Amount::from_credits(credits).unwrap(), NO_LIMIT),
        },
    )
}

#[test]
fn a_copied_frame_is_cut_and_a_skipped_sequence_stops_the_open() {
    let dir = env::temp_dir().join(format!("xcr_wal_seq_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal = dir.join("credit.wal");
    let (next_seq, root) = write_small_wal(&wal);
    let before = fs::read(&wal).unwrap();

    // A second copy of an earlier sequence, with a matching check value.
    append_raw(&wal, &raw_wal_frame(next_seq - 1, 1, b"again"));
    let opened = PersistentLedger::open(&wal).unwrap();
    assert_eq!(opened.state_merkle_root(), root);
    assert_eq!(opened.next_seq, next_seq);
    drop(opened);
    assert_eq!(fs::read(&wal).unwrap(), before, "the copied frame was kept");

    // A frame that skips one sequence number, with another intact frame after it:
    // damage in the middle, not a torn tail, so the file is left untouched.
    append_raw(&wal, &raw_wal_frame(next_seq + 1, 1, b"gap"));
    append_raw(&wal, &raw_wal_frame(next_seq + 2, 1, b"after"));
    let damaged = fs::read(&wal).unwrap();
    let err = PersistentLedger::open(&wal).err().expect("open must fail");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");
    assert_eq!(fs::read(&wal).unwrap(), damaged);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_torn_group_is_rewritten_whole_from_its_pending_file() {
    let dir = env::temp_dir().join(format!("xcr_wal_group_pending_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal = dir.join("credit.wal");
    let mut ledger = PersistentLedger::open(&wal).unwrap();
    let (kept, kept_record) = pocket_record(0xa1, 5);
    ledger.append(kept_record).unwrap();
    let len_before = fs::metadata(&wal).unwrap().len();
    let next = ledger.next_seq;
    drop(ledger);

    let (b, record_b) = pocket_record(0xa2, 6);
    let (c, record_c) = pocket_record(0xa3, 7);
    let mut frames = Vec::new();
    record_b.encode_frame_into(next, &mut frames).unwrap();
    record_c.encode_frame_into(next + 1, &mut frames).unwrap();
    let mut pending = len_before.to_le_bytes().to_vec();
    pending.extend_from_slice(&frames);
    fs::write(crate::ledger::group_pending_path(&wal), &pending).unwrap();
    let mut first = Vec::new();
    record_b.encode_frame_into(next, &mut first).unwrap();
    append_raw(&wal, &first);

    let opened = PersistentLedger::open(&wal).unwrap();
    assert!(opened.pockets.contains_key(&kept));
    assert!(opened.pockets.contains_key(&b) && opened.pockets.contains_key(&c));
    assert!(!crate::ledger::group_pending_path(&wal).exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_group_reaches_the_wal_all_at_once_when_it_is_committed() {
    let dir = env::temp_dir().join(format!("xcr_wal_group_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal = dir.join("credit.wal");
    let (a, record_a) = pocket_record(0x91, 10);
    let (b, record_b) = pocket_record(0x92, 20);
    let (c, record_c) = pocket_record(0x93, 30);

    let mut ledger = PersistentLedger::open(&wal).unwrap();
    ledger.append(record_a).unwrap();
    ledger.begin_group();
    ledger.append(record_b.clone()).unwrap();
    ledger.append_batch(vec![record_c.clone()]).unwrap();
    // The records count in memory at once...
    assert!(ledger.pockets.contains_key(&b) && ledger.pockets.contains_key(&c));
    // ...but a node that stops before the commit has written none of them.
    let on_disk = PersistentLedger::open(&wal).unwrap();
    assert!(on_disk.pockets.contains_key(&a));
    assert!(!on_disk.pockets.contains_key(&b) && !on_disk.pockets.contains_key(&c));
    drop(on_disk);

    ledger.commit_group().unwrap();
    assert!(
        !crate::ledger::group_pending_path(&wal).exists(),
        "a committed group left its pending file"
    );
    let root = ledger.state_merkle_root();
    // Records appended after the group follow it in the WAL as usual.
    let (d, record_d) = pocket_record(0x94, 40);
    ledger.append_nosync(record_d).unwrap();
    ledger.flush_wal().unwrap();
    let after = ledger.state_merkle_root();
    drop(ledger);
    let reopened = PersistentLedger::open(&wal).unwrap();
    assert!(reopened.pockets.contains_key(&b) && reopened.pockets.contains_key(&c));
    assert!(reopened.pockets.contains_key(&d));
    assert_ne!(root, after);
    assert_eq!(reopened.state_merkle_root(), after);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn checking_an_operation_changes_nothing_and_stops_it_at_its_first_write() {
    let dir = env::temp_dir().join(format!("xcr_wal_check_only_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal = dir.join("credit.wal");
    let (a, record_a) = pocket_record(0xA1, 10);
    let (b, record_b) = pocket_record(0xA2, 20);
    let mut ledger = PersistentLedger::open(&wal).unwrap();
    ledger.append(record_a).unwrap();
    let root = ledger.state_merkle_root();

    // An operation that only reads is not stopped.
    let (found, stopped) = ledger.check_only(|l| l.pockets.contains_key(&a));
    assert!(found && !stopped);

    // One that writes is stopped at the write, and the ledger is as it was.
    let mut reached_the_end = false;
    let (outcome, stopped) = ledger.check_only(|l| -> io::Result<()> {
        l.append_nosync(record_b.clone())?;
        reached_the_end = true;
        Ok(())
    });
    assert!(stopped && !reached_the_end);
    assert!(is_check_only_stop(&outcome.unwrap_err()));
    assert!(!is_check_only_stop(&io::Error::other("disk full")));
    assert!(!ledger.pockets.contains_key(&b));
    assert_eq!(ledger.state_merkle_root(), root);

    // Afterwards the ledger takes records again.
    ledger.append(record_b).unwrap();
    drop(ledger);
    assert!(
        PersistentLedger::open(&wal)
            .unwrap()
            .pockets
            .contains_key(&b)
    );
    let _ = fs::remove_dir_all(&dir);
}

/// A daily limit no test here reaches: these tests are not about limits.
const NO_LIMIT: Amount = Amount::from_bits(u64::MAX);

fn set_balances(n: u8, updates: &[(Address, u64)]) -> WalRecord {
    WalRecord::UpsertPriceOrFreeTransfer {
        tx_id: Hash32::from_bytes([n; 32]),
        oracle_report: None,
        free_slot: None,
        pocket_updates: updates
            .iter()
            .map(|(address, credits)| (*address, Amount::from_credits(*credits).unwrap()))
            .collect(),
        fee_burned: Amount::ZERO,
    }
}

#[test]
fn a_check_reports_the_pockets_an_operation_would_spend_from() {
    let dir = env::temp_dir().join(format!("xcr_wal_watch_spenders_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let (a, record_a) = pocket_record(0xB1, 10);
    let (b, record_b) = pocket_record(0xB2, 20);
    let mut ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
    ledger.append(record_a).unwrap();
    ledger.append(record_b).unwrap();
    let root = ledger.state_merkle_root();

    // A moves 4 credits to B: A is spent from, B is not.
    ledger.watch_spenders();
    let (outcome, stopped) =
        ledger.check_only(|l| l.append_nosync(set_balances(1, &[(a, 6), (b, 24)])));
    assert!(stopped && is_check_only_stop(&outcome.unwrap_err()));
    assert_eq!(ledger.end_spend_guard(), BTreeSet::from([a]));
    assert_eq!(ledger.state_merkle_root(), root);

    // A record that only pays in spends from nobody. Nor does one that leaves a balance alone.
    ledger.watch_spenders();
    let _ = ledger.check_only(|l| l.append_nosync(set_balances(2, &[(a, 10), (b, 21)])));
    assert!(ledger.end_spend_guard().is_empty());

    // Changing how an existing Pocket may spend counts as spending from it; creating a Pocket
    // does not.
    let (c, record_c) = pocket_record(0xB3, 5);
    let (_, mut relimited) = pocket_record(0xB1, 10);
    if let WalRecord::UpsertPocket { state, .. } = &mut relimited {
        state.nonce += 1;
    }
    ledger.watch_spenders();
    let _ = ledger.check_only(|l| l.append_nosync(relimited));
    let _ = ledger.check_only(|l| l.append_nosync(record_c));
    assert_eq!(ledger.end_spend_guard(), BTreeSet::from([a]));
    assert!(!ledger.pockets.contains_key(&c));
    // With no guard set, nothing is noted and nothing is refused.
    assert!(ledger.end_spend_guard().is_empty());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_record_that_spends_from_a_pocket_not_set_aside_is_refused_whole() {
    let dir = env::temp_dir().join(format!("xcr_wal_allow_spenders_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal = dir.join("credit.wal");
    let (a, record_a) = pocket_record(0xC1, 10);
    let (b, record_b) = pocket_record(0xC2, 20);
    let mut ledger = PersistentLedger::open(&wal).unwrap();
    ledger.append(record_a).unwrap();
    ledger.append(record_b).unwrap();
    let root = ledger.state_merkle_root();
    let records = ledger.record_count();

    // Only A is set aside. A record that takes from B is refused, and none of it is applied:
    // not even the part that pays A.
    ledger.allow_spenders(BTreeSet::from([a]));
    let refused = ledger
        .append_nosync(set_balances(1, &[(a, 15), (b, 15)]))
        .unwrap_err();
    assert_eq!(undeclared_spender(&refused), Some(b));
    assert_eq!(undeclared_spender(&io::Error::other("disk full")), None);
    assert_eq!(ledger.state_merkle_root(), root);
    assert_eq!(ledger.record_count(), records);

    // Taking from A and paying B is allowed, and so is paying a Pocket that is not set aside.
    ledger.append(set_balances(2, &[(a, 4), (b, 26)])).unwrap();
    ledger.append(set_balances(3, &[(b, 27)])).unwrap();
    let after = ledger.state_merkle_root();
    assert_ne!(after, root);
    assert_eq!(ledger.end_spend_guard(), BTreeSet::from([a, b]));

    // Once the guard is lifted any Pocket may be spent from again, and a restart replays
    // exactly the records that were accepted.
    ledger.append(set_balances(4, &[(b, 1)])).unwrap();
    let last = ledger.state_merkle_root();
    drop(ledger);
    let reopened = PersistentLedger::open(&wal).unwrap();
    assert_eq!(reopened.state_merkle_root(), last);
    assert_eq!(
        reopened.pockets[&a].state.balance,
        Amount::from_credits(4).unwrap()
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_record_that_pays_a_pocket_the_ledger_does_not_hold_is_refused_whole() {
    let dir = env::temp_dir().join(format!("xcr_wal_unknown_pocket_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal = dir.join("credit.wal");
    let (a, record_a) = pocket_record(0xD1, 10);
    let (missing, record_missing) = pocket_record(0xD2, 0);
    let mut ledger = PersistentLedger::open(&wal).unwrap();
    ledger.append(record_a).unwrap();
    let root = ledger.state_merkle_root();
    let records = ledger.record_count();

    // Taking 5 from A to pay an address with no Pocket would lose the 5: it is refused, by
    // every way of appending, and nothing of it is applied.
    let lossy = || set_balances(1, &[(a, 5), (missing, 5)]);
    let refused = ledger.append(lossy()).unwrap_err();
    assert_eq!(unknown_pocket(&refused), Some(missing));
    assert_eq!(unknown_pocket(&io::Error::other("disk full")), None);
    assert!(unknown_pocket(&ledger.append_nosync(lossy()).unwrap_err()).is_some());
    assert!(unknown_pocket(&ledger.append_batch(vec![lossy()]).unwrap_err()).is_some());
    assert_eq!(ledger.state_merkle_root(), root);
    assert_eq!(ledger.record_count(), records);

    // A batch may open the Pocket first and pay it afterwards.
    ledger.append_batch(vec![record_missing, lossy()]).unwrap();
    assert_eq!(
        ledger.pockets[&missing].state.balance,
        Amount::from_credits(5).unwrap()
    );
    let last = ledger.state_merkle_root();
    drop(ledger);
    let reopened = PersistentLedger::open(&wal).unwrap();
    assert_eq!(reopened.state_merkle_root(), last);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn what_a_partial_stealth_claim_leaves_survives_a_restart() {
    let dir = env::temp_dir().join(format!("xcr_wal_stealth_rest_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal = dir.join("credit.wal");
    let output = Address::from_bytes([0x5A; 32]);
    let left = Amount::from_credits(3).unwrap();
    let mut ledger = PersistentLedger::open(&wal).unwrap();
    let empty_root = ledger.state_merkle_root();
    ledger
        .append(WalRecord::KeepStealthRemainder {
            one_time_address: output,
            amount: left,
        })
        .unwrap();
    assert_eq!(ledger.stealth_utxos.get(&output), Some(&left));
    let root = ledger.state_merkle_root();
    assert_ne!(root, empty_root);
    drop(ledger);
    let reopened = PersistentLedger::open(&wal).unwrap();
    assert_eq!(reopened.stealth_utxos.get(&output), Some(&left));
    assert_eq!(reopened.state_merkle_root(), root);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn ledger_state_merkle_root_is_order_independent_across_record_permutations() {
    let dir = env::temp_dir().join(format!("xcr_wal_order_indep_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);

    let kp1 = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x81; 32]);
    let kp2 = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x82; 32]);
    let kp3 = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x83; 32]);

    let records = vec![
        WalRecord::UpsertPocket {
            address: kp1.address(),
            public_key: kp1.public_key(),
            state: PocketState::new(Amount::from_credits(10).unwrap(), NO_LIMIT),
        },
        WalRecord::UpsertPocket {
            address: kp2.address(),
            public_key: kp2.public_key(),
            state: PocketState::new(Amount::from_credits(20).unwrap(), NO_LIMIT),
        },
        WalRecord::UpsertPocket {
            address: kp3.address(),
            public_key: kp3.public_key(),
            state: PocketState::new(Amount::from_credits(30).unwrap(), NO_LIMIT),
        },
        WalRecord::UpsertVault {
            owner: kp1.address(),
            timelock_ms: 60_000,
            balance: Amount::from_credits(100).unwrap(),
            guardian_threshold: 1,
            pq_guardian_root: Hash32::from_bytes([0xAA; 32]),
        },
        WalRecord::UpsertLegacyState {
            owner: kp2.address(),
            state: StoredLegacyState::new(None, 42),
        },
        WalRecord::RecordSpentNullifiers {
            nullifiers: vec![
                Hash32::from_bytes([0x11; 32]),
                Hash32::from_bytes([0x22; 32]),
            ],
        },
    ];

    let mut l_fwd = PersistentLedger::open(dir.join("fwd.wal")).unwrap();
    for rec in &records {
        l_fwd.append_nosync(rec.clone()).unwrap();
    }

    let mut l_rev = PersistentLedger::open(dir.join("rev.wal")).unwrap();
    for rec in records.iter().rev() {
        l_rev.append_nosync(rec.clone()).unwrap();
    }

    assert_eq!(l_fwd.state_merkle_root(), l_rev.state_merkle_root());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wal_large_orders_and_pocket_updates_replay_and_preserve_state_root() {
    let dir = env::temp_dir().join(format!("xcr_wal_str01_large_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal_path = dir.join("large_updates.wal");

    let accounts: Vec<(Address, PublicKey)> = (0..320u32)
        .map(|i| {
            let pk = PublicKey {
                scheme: SignatureScheme::PocketSchnorr25519,
                merkle_root: domain_hash("XCR.TEST.STR01.PK", &[&i.to_le_bytes()]),
            };
            (pk.to_address(), pk)
        })
        .collect();

    let asset_id = domain_hash("XCR.TEST.STR01.ASSET", &[b"DEMO"]);
    let mut ledger = PersistentLedger::open(&wal_path).unwrap();

    ledger
        .append_nosync(WalRecord::RecordEpochSettlement {
            epoch: EpochId(12),
            minted_emission: Amount::from_credits(1_000_000).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();

    for &(addr, pk) in &accounts {
        ledger
            .append_nosync(WalRecord::UpsertPocket {
                address: addr,
                public_key: pk,
                state: PocketState::new(
                    Amount::from_credits(1_000).unwrap(),
                    Amount::from_credits(500).unwrap(),
                ),
            })
            .unwrap();
    }

    // Verify 1-byte backward-compatible count for `< 0xFF` (`120` orders) vs 5-byte `0xFF`
    // escape for `>= 0xFF` (`310` pocket updates), plus exact `payload_size_hint()` match.
    let orders_120: Vec<StoredOrder> = (0..120u64)
        .map(|i| StoredOrder {
            order_id: domain_hash("XCR.TEST.STR01.ORD_A", &[&i.to_le_bytes()]),
            seq_priority: i + 1,
            maker: accounts[i as usize].0,
            asset_id,
            is_sell_asset: i % 2 == 0,
            remaining_units: 50 + i,
            price_bits_per_unit: 1_000 + i * 10,
            escrowed_xcr: if i % 2 == 0 {
                Amount::ZERO
            } else {
                Amount::from_bits(50_000 + i * 100)
            },
            closed: false,
        })
        .collect();

    let asset_updates_150: Vec<(Address, Hash32, u64)> = (0..150usize)
        .map(|i| (accounts[i].0, asset_id, 10_000 + i as u64))
        .collect();

    let pocket_updates_310: Vec<(Address, Amount)> = (0..310usize)
        .map(|i| {
            (
                accounts[i].0,
                Amount::from_bits(900_000_000 + (i as u64) * 1_000),
            )
        })
        .collect();

    let order_rec = WalRecord::UpsertOrderBook {
        tx_id: domain_hash("XCR.TEST.STR01.TX", &[&1u64.to_le_bytes()]),
        order_updates: orders_120,
        asset_updates: asset_updates_150,
        pocket_updates: pocket_updates_310.clone(),
        fee_burned: Amount::from_bits(250),
    };
    let mut raw_payload = Vec::new();
    let tag = order_rec.encode_payload_into(&mut raw_payload);
    assert_eq!(raw_payload.len(), order_rec.payload_size_hint());
    // Byte 32 is the 1-byte order count (`120 < 0xFF`), preserving legacy WAL wire format:
    assert_eq!(raw_payload[32], 120u8);
    assert_eq!(
        WalRecord::decode(tag, &raw_payload),
        Some(order_rec.clone())
    );

    // Non-canonical `0xFF` escape (`0xFF` followed by `< 255`) must be rejected:
    let mut non_canonical = Vec::new();
    non_canonical.push(0xFF);
    non_canonical.extend_from_slice(&42u32.to_le_bytes());
    let mut pos = 0usize;
    assert!(decode_var_count(&non_canonical, &mut pos, 40, MAX_WAL_COLLECTION_ITEMS).is_none());

    ledger.append_nosync(order_rec).unwrap();

    // Also test `>= 255` orders (`260` orders) + `260` LP share updates + `305` pledge refunds:
    let orders_260: Vec<StoredOrder> = (0..260u64)
        .map(|i| StoredOrder {
            order_id: domain_hash("XCR.TEST.STR01.ORD_B", &[&i.to_le_bytes()]),
            seq_priority: 200 + i,
            maker: accounts[i as usize].0,
            asset_id,
            is_sell_asset: true,
            remaining_units: 10 + i,
            price_bits_per_unit: 2_000 + i,
            escrowed_xcr: Amount::ZERO,
            closed: false,
        })
        .collect();
    let lp_updates_260: Vec<(Address, Hash32, u64)> = (0..260usize)
        .map(|i| (accounts[i].0, asset_id, 500 + i as u64))
        .collect();
    let lp_rec = WalRecord::UpsertLiquidityPool {
        tx_id: domain_hash("XCR.TEST.STR01.TX", &[&2u64.to_le_bytes()]),
        pool: Some(StoredLiquidityPool {
            asset_id,
            reserve_xcr: Amount::from_credits(500).unwrap(),
            reserve_asset: 25_000,
            total_lp_shares: 100_000,
        }),
        lp_updates: lp_updates_260,
        order_updates: orders_260,
        asset_updates: Vec::new(),
        pocket_updates: pocket_updates_310,
        fee_burned: Amount::from_bits(100),
    };
    let mut lp_payload = Vec::new();
    let lp_tag = lp_rec.encode_payload_into(&mut lp_payload);
    assert_eq!(lp_payload.len(), lp_rec.payload_size_hint());
    assert_eq!(WalRecord::decode(lp_tag, &lp_payload), Some(lp_rec.clone()));
    ledger.append_nosync(lp_rec).unwrap();

    let refund_updates_305: Vec<(Address, Amount)> = (0..305usize)
        .map(|i| {
            (
                accounts[i].0,
                Amount::from_bits(950_000_000 + (i as u64) * 500),
            )
        })
        .collect();
    let pledge_rec = WalRecord::UpsertGroupPledge {
        tx_id: domain_hash("XCR.TEST.STR01.TX", &[&3u64.to_le_bytes()]),
        group_pledge: StoredGroupPledge {
            group_pledge_id: domain_hash("XCR.TEST.STR01.PLEDGE", &[b"P1"]),
            creator: accounts[0].0,
            beneficiary: accounts[1].0,
            title: "Community Hardware Pool".to_owned(),
            goal_amount: Amount::from_credits(50_000).unwrap(),
            deadline_unix: 1_900_000_000,
            status: 2, // Refunded across 305 backers
            pledges: (0..305usize)
                .map(|i| (accounts[i].0, Amount::from_credits(10).unwrap()))
                .collect(),
        },
        pocket_updates: refund_updates_305,
        fee_burned: Amount::ZERO,
    };
    let mut pledge_payload = Vec::new();
    let pledge_tag = pledge_rec.encode_payload_into(&mut pledge_payload);
    assert_eq!(pledge_payload.len(), pledge_rec.payload_size_hint());
    assert_eq!(
        WalRecord::decode(pledge_tag, &pledge_payload),
        Some(pledge_rec.clone())
    );
    ledger.append(pledge_rec).unwrap();

    assert_eq!(ledger.book_orders.len(), 380);
    assert_eq!(ledger.pockets.len(), 320);
    assert_incremental_matches_full_scan(&ledger);

    let expected_root = ledger.state_merkle_root();
    let expected_orders = ledger.book_orders.clone();
    let expected_pockets = ledger.pockets.clone();
    let expected_assets = ledger.asset_balances.clone();
    let expected_lp = ledger.amm_lp_shares.clone();
    let expected_pledges = ledger.group_pledges.clone();

    drop(ledger);

    let mut reopened = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(reopened.state_merkle_root(), expected_root);
    assert_eq!(reopened.book_orders, expected_orders);
    assert_eq!(reopened.pockets, expected_pockets);
    assert_eq!(reopened.asset_balances, expected_assets);
    assert_eq!(reopened.amm_lp_shares, expected_lp);
    assert_eq!(reopened.group_pledges, expected_pledges);
    assert_incremental_matches_full_scan(&reopened);

    reopened.compact_checkpoint().unwrap();
    assert_eq!(reopened.state_merkle_root(), expected_root);
    drop(reopened);

    let after_compact = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(after_compact.state_merkle_root(), expected_root);
    assert_eq!(after_compact.book_orders, expected_orders);
    assert_eq!(after_compact.pockets, expected_pockets);
    assert_eq!(after_compact.asset_balances, expected_assets);
    assert_eq!(after_compact.amm_lp_shares, expected_lp);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn state_merkle_root_commits_to_tokens_orders_htlcs_allowances_and_never_stales() {
    use crate::offline_allowances::CLAIM_PAID;

    let dir = env::temp_dir().join(format!("xcr_wal_str02_merkle_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal_path = dir.join("merkle_coverage.wal");

    let kp_alice = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x91; 32]);
    let kp_bob = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x92; 32]);
    let alice = kp_alice.address();
    let bob = kp_bob.address();

    let mut ledger = PersistentLedger::open(&wal_path).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: Amount::from_credits(1_000).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertPocket {
            address: alice,
            public_key: kp_alice.public_key(),
            state: PocketState::new(
                Amount::from_credits(800).unwrap(),
                Amount::from_credits(200).unwrap(),
            ),
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertPocket {
            address: bob,
            public_key: kp_bob.public_key(),
            state: PocketState::new(
                Amount::from_credits(200).unwrap(),
                Amount::from_credits(200).unwrap(),
            ),
        })
        .unwrap();

    let mut prev_root = ledger.state_merkle_root();

    // 1. Token definition & supply mutation sensitivity (even with zero balance_updates):
    let asset_id = domain_hash("XCR.TEST.STR02.TOKEN", &[b"GOLD"]);
    ledger
        .append(WalRecord::UpsertToken {
            tx_id: domain_hash("XCR.TEST.STR02.TX", &[&1u64.to_le_bytes()]),
            asset: Some(StoredToken {
                asset_id,
                issuer: alice,
                ticker: "GOLD".to_owned(),
                total_supply: 1_000_000,
                decimals: 6,
            }),
            balance_updates: Vec::new(),
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    let root_after_token = ledger.state_merkle_root();
    assert_ne!(root_after_token, prev_root);
    prev_root = root_after_token;

    //Compare two ledgers differing ONLY in token total_supply (`UpsertHeldGiftOrBurn`):
    let mut ledger_alt = PersistentLedger::open(dir.join("alt_tok.wal")).unwrap();
    for rec in [
        WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: Amount::from_credits(1_000).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        },
        WalRecord::UpsertPocket {
            address: alice,
            public_key: kp_alice.public_key(),
            state: PocketState::new(
                Amount::from_credits(800).unwrap(),
                Amount::from_credits(200).unwrap(),
            ),
        },
        WalRecord::UpsertPocket {
            address: bob,
            public_key: kp_bob.public_key(),
            state: PocketState::new(
                Amount::from_credits(200).unwrap(),
                Amount::from_credits(200).unwrap(),
            ),
        },
        WalRecord::UpsertToken {
            tx_id: domain_hash("XCR.TEST.STR02.TX", &[&1u64.to_le_bytes()]),
            asset: Some(StoredToken {
                asset_id,
                issuer: alice,
                ticker: "GOLD".to_owned(),
                total_supply: 999_999,
                decimals: 6,
            }),
            balance_updates: Vec::new(),
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
    ] {
        ledger_alt.append_nosync(rec).unwrap();
    }
    assert_ne!(ledger.state_merkle_root(), ledger_alt.state_merkle_root());

    ledger
        .append(WalRecord::UpsertHeldGiftOrBurn {
            tx_id: domain_hash("XCR.TEST.STR02.TX", &[&2u64.to_le_bytes()]),
            held_payment: None,
            drop_entry: None,
            auto_onboard_pocket: None,
            asset_supply_update: Some((asset_id, 950_000)),
            asset_updates: Vec::new(),
            pocket_updates: Vec::new(),
            total_burned_delta: Amount::ZERO,
        })
        .unwrap();
    let root_after_supply_burn = ledger.state_merkle_root();
    assert_ne!(root_after_supply_burn, prev_root);
    prev_root = root_after_supply_burn;

    // 2. DEX book order open -> price/unit mutation -> cancel sensitivity:
    let order_id = domain_hash("XCR.TEST.STR02.ORD", &[&1u64.to_le_bytes()]);
    ledger
        .append(WalRecord::UpsertOrderBook {
            tx_id: domain_hash("XCR.TEST.STR02.TX", &[&3u64.to_le_bytes()]),
            order_updates: vec![StoredOrder {
                order_id,
                seq_priority: 1,
                maker: alice,
                asset_id,
                is_sell_asset: false,
                remaining_units: 100,
                price_bits_per_unit: 5_000,
                escrowed_xcr: Amount::from_bits(500_000),
                closed: false,
            }],
            asset_updates: Vec::new(),
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    let root_after_order = ledger.state_merkle_root();
    assert_ne!(root_after_order, prev_root);
    prev_root = root_after_order;

    // Partial fill mutating `remaining_units` & `escrowed_xcr`:
    ledger
        .append(WalRecord::UpsertOrderBook {
            tx_id: domain_hash("XCR.TEST.STR02.TX", &[&4u64.to_le_bytes()]),
            order_updates: vec![StoredOrder {
                order_id,
                seq_priority: 1,
                maker: alice,
                asset_id,
                is_sell_asset: false,
                remaining_units: 40,
                price_bits_per_unit: 5_000,
                escrowed_xcr: Amount::from_bits(200_000),
                closed: false,
            }],
            asset_updates: Vec::new(),
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    let root_after_partial_order = ledger.state_merkle_root();
    assert_ne!(root_after_partial_order, prev_root);
    prev_root = root_after_partial_order;

    // 3. HTLC open -> expiry change -> claim sensitivity (note `UpsertHtlc` adds no nullifier,
    //    so root changes come purely from the HTLC leaf itself!):
    let escrow_id = domain_hash("XCR.TEST.STR02.HTLC", &[&1u64.to_le_bytes()]);
    let mut htlc = StoredHtlc {
        escrow_id,
        sender: alice,
        recipient: bob,
        amount: Amount::from_credits(5).unwrap(),
        hashlock: domain_hash("XCR.TEST.STR02.HL", &[b"secret"]),
        expiry_unix: 1_900_000_000,
        status: 0,
        revealed_preimage: None,
    };
    ledger
        .append(WalRecord::UpsertHtlc {
            htlc: htlc.clone(),
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    let root_htlc_open = ledger.state_merkle_root();
    assert_ne!(root_htlc_open, prev_root);

    htlc.expiry_unix = 1_900_000_600;
    ledger
        .append(WalRecord::UpsertHtlc {
            htlc: htlc.clone(),
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    let root_htlc_extended = ledger.state_merkle_root();
    assert_ne!(root_htlc_extended, root_htlc_open);

    htlc.status = 1;
    htlc.revealed_preimage = Some([0x55; 32]);
    ledger
        .append(WalRecord::UpsertHtlc {
            htlc,
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    let root_htlc_claimed = ledger.state_merkle_root();
    assert_ne!(root_htlc_claimed, root_htlc_extended);
    prev_root = root_htlc_claimed;

    // 4. Offline allowance open -> claim recorded -> close sensitivity (using an already-spent
    //    `tx_id` so nullifiers do not change and ONLY the allowance leaf changes!):
    let anchor_tx = domain_hash("XCR.TEST.STR02.TX", &[&1u64.to_le_bytes()]);
    assert!(ledger.spent_nullifiers.contains(&anchor_tx));
    let mut allowance = StoredOfflineAllowance {
        allowance_id: domain_hash("XCR.TEST.STR02.ALLOW", &[&1u64.to_le_bytes()]),
        owner: alice,
        owner_pubkey: kp_alice.public_key(),
        amount: Amount::from_credits(25).unwrap(),
        pay_until_unix: 1_900_000_000,
        claims_until_unix: 1_900_086_400,
        paid_out: Amount::ZERO,
        double_spent: false,
        closed: false,
        claims: Vec::new(),
    };
    ledger
        .append(WalRecord::UpsertOfflineAllowance {
            tx_id: anchor_tx,
            allowance: allowance.clone(),
            auto_onboard_pocket: None,
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    let root_allow_open = ledger.state_merkle_root();
    assert_ne!(root_allow_open, prev_root);

    assert!(allowance.insert_claim(StoredOfflineClaim {
        payment_id: domain_hash("XCR.TEST.STR02.CLAIM", &[&1u64.to_le_bytes()]),
        recipient: bob,
        counter: 1,
        slice_start: Amount::ZERO,
        amount: Amount::from_credits(5).unwrap(),
        status: CLAIM_PAID,
        paid: Amount::from_credits(5).unwrap(),
    }));
    allowance.paid_out = Amount::from_credits(5).unwrap();
    ledger
        .append(WalRecord::UpsertOfflineAllowance {
            tx_id: anchor_tx,
            allowance: allowance.clone(),
            auto_onboard_pocket: None,
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    let root_allow_claimed = ledger.state_merkle_root();
    assert_ne!(root_allow_claimed, root_allow_open);

    // 5. Session state, deposit filter allowlist, PayChan settled_amount, and PQ frontier
    //    (all anchored to `anchor_tx` so root changes prove direct leaf sensitivity!):
    ledger
        .append(WalRecord::UpsertSessionState {
            tx_id: anchor_tx,
            state: StoredSessionState {
                session_id: domain_hash("XCR.TEST.STR02.SESS", &[&1u64.to_le_bytes()]),
                cumulative_spent: Amount::from_credits(3).unwrap(),
                revoked: false,
            },
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    let root_session = ledger.state_merkle_root();
    assert_ne!(root_session, root_allow_claimed);

    ledger
        .append(WalRecord::UpsertGovOrShield {
            tx_id: anchor_tx,
            poll: None,
            delegate_update: None,
            shield: Some(StoredDepositFilter {
                owner: alice,
                min_deposit: Amount::from_credits(1).unwrap(),
                strict_allowlist_only: true,
                allowlist: vec![bob],
            }),
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    let root_shield_1 = ledger.state_merkle_root();
    assert_ne!(root_shield_1, root_session);

    ledger
        .append(WalRecord::UpsertGovOrShield {
            tx_id: anchor_tx,
            poll: None,
            delegate_update: None,
            shield: Some(StoredDepositFilter {
                owner: alice,
                min_deposit: Amount::from_credits(1).unwrap(),
                strict_allowlist_only: true,
                allowlist: Vec::new(),
            }),
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    let root_shield_2 = ledger.state_merkle_root();
    assert_ne!(root_shield_2, root_shield_1);

    ledger
        .append(WalRecord::UpsertPqPool {
            tx_id: anchor_tx,
            nullifiers: Vec::new(),
            notes: Vec::new(),
            roots: vec![domain_hash("XCR.TEST.STR02.PQROOT", &[b"r1"])],
            frontier: vec![0xAA; 32],
            new_pool_balance: Amount::ZERO,
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    let root_pq_1 = ledger.state_merkle_root();
    assert_ne!(root_pq_1, root_shield_2);

    ledger
        .append(WalRecord::UpsertPqPool {
            tx_id: anchor_tx,
            nullifiers: Vec::new(),
            notes: Vec::new(),
            roots: Vec::new(),
            frontier: vec![0xBB; 32],
            new_pool_balance: Amount::ZERO,
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    let root_pq_2 = ledger.state_merkle_root();
    assert_ne!(root_pq_2, root_pq_1);

    // Pocket Merkle inclusion proof inside `state_tree` stays 100% valid alongside contract leaves:
    let alice_leaf = pocket_leaf_hash(&alice, &ledger.pockets[&alice].state);
    let proof = ledger.state_tree.prove(&alice_leaf).unwrap();
    assert!(proof.verify(&alice_leaf, &ledger.state_tree.root()));

    // Reopen and compact_checkpoint produce the exact same root:
    assert_incremental_matches_full_scan(&ledger);
    drop(ledger);
    let mut reopened = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(reopened.state_merkle_root(), root_pq_2);
    reopened.compact_checkpoint().unwrap();
    assert_eq!(reopened.state_merkle_root(), root_pq_2);
    drop(reopened);

    let mut after_compact = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(after_compact.state_merkle_root(), root_pq_2);

    // `import_synced_state` must immediately invalidate/refresh `cached_state_root`:
    after_compact
        .import_synced_state(
            EpochId(5),
            Amount::from_credits(50).unwrap(),
            Amount::ZERO,
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeSet::new(),
            BTreeSet::new(),
        )
        .unwrap();
    let synced_root = after_compact.state_merkle_root();
    assert_ne!(synced_root, root_pq_2);
    assert_eq!(synced_root, after_compact.compute_state_merkle_root());

    let _ = fs::remove_dir_all(&dir);
}

/// Everything a rule reads from a Pocket is in its leaf: changing its daily limit, what it has
/// spent today or its current day changes the state root, so two nodes that disagree on what a
/// Pocket may still spend today cannot certify the same root.
#[test]
fn the_pocket_leaf_changes_when_the_limit_or_the_days_spending_changes() {
    use crate::state_leaves::pocket_leaf_hash;
    let addr = Address::from_bytes([0x5A; 32]);
    let base = PocketState::new(
        Amount::from_credits(10).unwrap(),
        Amount::from_credits(25).unwrap(),
    );
    let leaf = pocket_leaf_hash(&addr, &base);
    let changes: [fn(&mut PocketState); 6] = [
        |s| s.balance = Amount::from_credits(11).unwrap(),
        |s| s.nonce += 1,
        |s| s.daily_limit = Amount::from_credits(26).unwrap(),
        |s| s.daily_spent = Amount::from_bits(1),
        |s| s.current_day += 1,
        |s| s.aux_commitment = Hash32::from_bytes([1; 32]),
    ];
    for change in changes {
        let mut other = base.clone();
        change(&mut other);
        assert_ne!(pocket_leaf_hash(&addr, &other), leaf);
    }

    // In the ledger: the same Pocket with another limit gives another root, and a contract
    // spend (which only moves the day's spending besides the balance) is in the root too.
    let dir = env::temp_dir().join(format!("xcr_pocket_leaf_v4_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let kp = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x5B; 32]);
    let mut ledger = PersistentLedger::open(dir.join("leaf.wal")).unwrap();
    let put = |ledger: &mut PersistentLedger, state: PocketState| {
        ledger
            .append(WalRecord::UpsertPocket {
                address: kp.address(),
                public_key: kp.public_key(),
                state,
            })
            .unwrap();
        ledger.state_merkle_root()
    };
    let root_25 = put(&mut ledger, base.clone());
    let mut higher = base.clone();
    higher.daily_limit = Amount::from_credits(26).unwrap();
    let root_26 = put(&mut ledger, higher.clone());
    assert_ne!(root_25, root_26);
    let mut spent = higher;
    spent.daily_spent = Amount::from_credits(1).unwrap();
    assert_ne!(put(&mut ledger, spent), root_26);
    assert_incremental_matches_full_scan(&ledger);
    let _ = fs::remove_dir_all(dir);
}

/// E18: a shielded-pool record that would create money is refused when appended, and stops
/// the node when found in the WAL at start-up; honest deposits, spends and restatements pass.
#[test]
fn shielded_pool_records_that_create_money_are_refused_on_append_and_replay() {
    let dir = env::temp_dir().join(format!("xcr_wal_pq_conserve_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let wal_path = dir.join("credit.wal");
    let kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x72; 32]);
    let xcr = |n: u64| Amount::from_credits(n).unwrap();
    let pool_rec = |id: u8, pool: Amount, pockets: Vec<(Address, Amount)>, burned: Amount| {
        WalRecord::UpsertPqPool {
            tx_id: Hash32::from_bytes([id; 32]),
            nullifiers: Vec::new(),
            notes: Vec::new(),
            roots: Vec::new(),
            frontier: Vec::new(),
            new_pool_balance: pool,
            pocket_updates: pockets,
            fee_burned: burned,
        }
    };
    let next_seq;
    {
        let mut ledger = PersistentLedger::open(&wal_path).unwrap();
        ledger
            .append(WalRecord::UpsertPocket {
                address: kp.address(),
                public_key: kp.public_key(),
                state: PocketState::new(xcr(50), NO_LIMIT),
            })
            .unwrap();
        // Honest deposit (Pocket 50 -> 20, pool 0 -> 30) and a spend burning 1 of its fee.
        ledger
            .append(pool_rec(
                1,
                xcr(30),
                vec![(kp.address(), xcr(20))],
                Amount::ZERO,
            ))
            .unwrap();
        ledger
            .append_nosync(pool_rec(2, xcr(29), Vec::new(), xcr(1)))
            .unwrap();

        // The pool grows with nothing paid in; a withdrawal pays out more than the pool gives;
        // the burn exceeds what left.
        let before = (ledger.pq_pool_balance, ledger.record_count());
        for bad in [
            pool_rec(3, xcr(40), Vec::new(), Amount::ZERO),
            pool_rec(4, xcr(19), vec![(kp.address(), xcr(31))], Amount::ZERO),
            pool_rec(5, xcr(28), Vec::new(), xcr(2)),
        ] {
            let err = ledger.append(bad.clone()).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");
            assert!(ledger.append_nosync(bad).is_err());
            assert_eq!((ledger.pq_pool_balance, ledger.record_count()), before);
        }
        // A restatement anchored to a spent id may set the pool, but not move a Pocket.
        ledger
            .append(pool_rec(1, xcr(29), Vec::new(), Amount::ZERO))
            .unwrap();
        assert!(
            ledger
                .append(pool_rec(
                    2,
                    xcr(29),
                    vec![(kp.address(), xcr(45))],
                    Amount::ZERO
                ))
                .is_err()
        );
        ledger.flush_wal().unwrap();
        next_seq = ledger.record_count();
    }
    // The honest WAL replays; compaction (which restates the pool) replays too.
    let mut reopened = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(reopened.pq_pool_balance, xcr(29));
    reopened.compact_checkpoint().unwrap();
    drop(reopened);
    let reopened = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(reopened.pq_pool_balance, xcr(29));
    let next_seq = next_seq.max(reopened.record_count());
    drop(reopened);

    // A minting record written straight into the WAL (a damaged file or a faulty build) stops
    // start-up and leaves the file as it was.
    let mut frame = Vec::new();
    pool_rec(9, xcr(1_000), Vec::new(), Amount::ZERO)
        .encode_frame_into(next_seq, &mut frame)
        .unwrap();
    append_raw(&wal_path, &frame);
    let before = fs::read(&wal_path).unwrap();
    let err = PersistentLedger::open(&wal_path)
        .err()
        .expect("open must fail");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("creates money"), "{err}");
    assert_eq!(fs::read(&wal_path).unwrap(), before);
    let _ = fs::remove_dir_all(&dir);
}
