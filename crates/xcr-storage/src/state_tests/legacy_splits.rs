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

//! `legacy_splits` through the ledger store.

use xcr_state::WalRecord;
use xcr_types::{Address, Hash32, LEGACY_KEM_CT_BYTES, LegacyAllocation, LegacySplitPolicy};

use crate::*;
use std::collections::{BTreeMap, BTreeSet};
use xcr_crypto::{Keypair, SignatureScheme};
use xcr_types::{Amount, EpochId, LEGACY_NOTE_SEALED_BYTES, PocketState};

fn temp_wal(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("xcr_legacy_splits_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("ledger.wal")
}

fn sample_policy(owner: Address) -> LegacySplitPolicy {
    let mut note_a = [0u8; LEGACY_NOTE_SEALED_BYTES];
    note_a[0] = 0xAA;
    note_a[LEGACY_NOTE_SEALED_BYTES - 1] = 0x55;
    let mut note_b = [0u8; LEGACY_NOTE_SEALED_BYTES];
    note_b[0] = 0xBB;

    LegacySplitPolicy {
        owner,
        allocations: vec![
            LegacyAllocation {
                destination: Address::from_bytes([0x11; 32]),
                share_bps: 6_500,
                ephemeral_pub: [0x22; 32],
                view_tag: 0x7f,
                kem_ciphertext: vec![0x33; LEGACY_KEM_CT_BYTES],
                sealed_note: note_a,
            },
            LegacyAllocation {
                destination: Address::from_bytes([0x44; 32]),
                share_bps: 3_500,
                ephemeral_pub: [0u8; 32],
                view_tag: 0,
                kem_ciphertext: Vec::new(),
                sealed_note: note_b,
            },
        ],
        inactivity_epochs: 525_600,
        grace_epochs: 43_200,
        deeds_recipient_index: 0,
        pool_owner_commitment: Hash32::from_bytes([0x99; 32]),
    }
}

#[test]
fn wal_record_upsert_legacy_state_roundtrips_and_rejects_malformed_payloads() {
    assert!(crate::is_known_wal_tag(TAG_UPSERT_LEGACY_STATE));

    let owner = Address::from_bytes([0x07; 32]);
    let states = [
        StoredLegacyState::new(Some(sample_policy(owner)), 120),
        StoredLegacyState {
            policy: Some(sample_policy(owner)),
            last_active_epoch: 120,
            claim_started_epoch: Some(645_720),
            finalized_epoch: None,
        },
        StoredLegacyState {
            policy: Some(sample_policy(owner)),
            last_active_epoch: 120,
            claim_started_epoch: Some(645_720),
            finalized_epoch: Some(688_920),
        },
        StoredLegacyState::new(None, 500),
    ];

    for st in states {
        let rec = WalRecord::UpsertLegacyState {
            owner,
            state: st.clone(),
        };
        let mut payload = Vec::new();
        let tag = rec.encode_payload_into(&mut payload);
        assert_eq!(tag, TAG_UPSERT_LEGACY_STATE);
        assert_eq!(payload.len(), rec.payload_size_hint());
        assert_eq!(WalRecord::decode(tag, &payload), Some(rec.clone()));
        assert_eq!(
            WalRecord::from_tagged_bytes(&rec.to_tagged_bytes()),
            Some(rec)
        );
        assert_eq!(WalRecord::decode(tag, &payload[..payload.len() - 1]), None);
    }

    // Reject invalid basis-point total (!= 10,000 bps):
    let mut bad_policy = sample_policy(owner);
    bad_policy.allocations[1].share_bps = 3_499;
    let bad_rec = WalRecord::UpsertLegacyState {
        owner,
        state: StoredLegacyState::new(Some(bad_policy), 1),
    };
    let mut bad_bytes = Vec::new();
    let tag = bad_rec.encode_payload_into(&mut bad_bytes);
    assert_eq!(WalRecord::decode(tag, &bad_bytes), None);
}

#[test]
fn legacy_states_persist_replay_compact_reset_and_filter_finalized_only() {
    let wal_path = temp_wal("lifecycle");
    let kp_living = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x01; 32]);
    let kp_grace = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x02; 32]);
    let kp_final = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x03; 32]);

    let addr_living = kp_living.address();
    let addr_grace = kp_grace.address();
    let addr_final = kp_final.address();

    let mut ledger = PersistentLedger::open(&wal_path).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(10),
            minted_emission: Amount::from_credits(300).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertPocket {
            address: addr_living,
            public_key: kp_living.public_key(),
            state: PocketState::new(
                Amount::from_credits(100).unwrap(),
                Amount::from_credits(50).unwrap(),
            ),
        })
        .unwrap();

    let root_before_legacy = ledger.state_merkle_root();

    // 1. Living policy
    ledger
        .upsert_legacy_state(
            addr_living,
            StoredLegacyState::new(Some(sample_policy(addr_living)), 10),
        )
        .unwrap();
    assert_ne!(ledger.state_merkle_root(), root_before_legacy);

    // 2. Grace-period policy (claim started, NOT finalized)
    ledger
        .upsert_legacy_state(
            addr_grace,
            StoredLegacyState {
                policy: Some(sample_policy(addr_grace)),
                last_active_epoch: 5,
                claim_started_epoch: Some(525_605),
                finalized_epoch: None,
            },
        )
        .unwrap();

    // Strict privacy check: neither living nor grace-window policy appears in `finalized_legacies()`!
    assert!(ledger.finalized_legacies().is_empty());

    // 3. Finalized policy
    let finalized_state = StoredLegacyState {
        policy: Some(sample_policy(addr_final)),
        last_active_epoch: 1,
        claim_started_epoch: Some(525_601),
        finalized_epoch: Some(568_801),
    };
    ledger
        .upsert_legacy_state(addr_final, finalized_state.clone())
        .unwrap();

    assert_eq!(ledger.finalized_legacies(), vec![&finalized_state]);

    // A payment certified in epoch 25 from `addr_living`: `last_active_epoch` advances
    // from 10 to 25, the payment's own epoch, whatever epoch the ledger has reached.
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(25),
            minted_emission: Amount::ZERO,
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    ledger
        .append(WalRecord::RecordFastFinality {
            tx_id: Hash32::from_bytes([0xAB; 32]),
            sender: addr_living,
            new_nonce: 1,
            new_balance: Amount::from_credits(95).unwrap(),
            new_daily_spent: Amount::from_credits(5).unwrap(),
            day_index: 1,
            recipient_stealth: Address::from_bytes([0xCD; 32]),
            stealth_amount: Amount::from_credits(5).unwrap(),
            fee_worker: Amount::ZERO,
            fee_burned: Amount::ZERO,
            nullifier: None,
            epoch: EpochId(25),
        })
        .unwrap();
    assert_eq!(
        ledger.legacy_state(&addr_living).unwrap().last_active_epoch,
        25
    );

    // Heartbeat cancels an active grace-period claim for `addr_grace`:
    assert!(ledger.record_legacy_heartbeat(&addr_grace, 30).unwrap());
    assert_eq!(
        ledger.legacy_state(&addr_grace).unwrap().last_active_epoch,
        30
    );
    assert_eq!(
        ledger
            .legacy_state(&addr_grace)
            .unwrap()
            .claim_started_epoch,
        None
    );

    let expected_root = ledger.state_merkle_root();
    let expected_map = ledger.legacy_states.clone();

    // Reopen (WAL replay):
    drop(ledger);
    let mut reopened = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(reopened.legacy_states, expected_map);
    assert_eq!(reopened.state_merkle_root(), expected_root);
    assert_eq!(reopened.finalized_legacies(), vec![&finalized_state]);

    // Compact checkpoint + reopen:
    reopened.compact_checkpoint().unwrap();
    assert_eq!(reopened.legacy_states, expected_map);
    assert_eq!(reopened.state_merkle_root(), expected_root);
    assert_eq!(reopened.finalized_legacies(), vec![&finalized_state]);
    drop(reopened);

    let mut after_compact = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(after_compact.legacy_states, expected_map);
    assert_eq!(after_compact.state_merkle_root(), expected_root);
    assert_eq!(after_compact.finalized_legacies(), vec![&finalized_state]);

    // `import_synced_state` resets `legacy_states` and `finalized_legacies()` cleanly:
    after_compact
        .import_synced_state(
            EpochId(1),
            Amount::ZERO,
            Amount::ZERO,
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeSet::new(),
            BTreeSet::new(),
        )
        .unwrap();
    assert!(after_compact.legacy_states.is_empty());
    assert!(after_compact.finalized_legacies().is_empty());

    let _ = std::fs::remove_dir_all(wal_path.parent().unwrap());
}

#[test]
fn cascading_estate_escrow_redistributes_predeceased_heir_shares_with_exact_conservation() {
    let finalized_at = 1_000_000;
    let mut escrow = CascadingEstateEscrow::new(
        finalized_at,
        DEFAULT_HEIR_CLAIM_WINDOW_EPOCHS,
        vec![5_000, 3_000, 2_000], // Heir A: 50%, Heir B: 30% (pre-deceased), Heir C: 20%
    )
    .unwrap();
    let total_estate = xcr_types::Amount::from_credits(100).unwrap();

    // Living heirs A (0) and C (2) prove liveness and claim their initial allocations:
    assert_eq!(
        escrow.claim_initial_share(0, total_estate),
        Some(xcr_types::Amount::from_credits(50).unwrap())
    );
    assert_eq!(
        escrow.claim_initial_share(2, total_estate),
        Some(xcr_types::Amount::from_credits(20).unwrap())
    );
    // Double claim rejected:
    assert_eq!(escrow.claim_initial_share(0, total_estate), None);

    // Before the 2-year claim window closes, unclaimed Heir B's 30 XCR cannot be cascaded:
    assert!(
        escrow
            .cascade_unclaimed_to_survivors(finalized_at + 100, total_estate)
            .is_none()
    );

    // After the claim window closes, Heir B's unclaimed 30 XCR cascades pro-rata across A (5/7) and C (2/7):
    let payouts = escrow
        .cascade_unclaimed_to_survivors(
            finalized_at + DEFAULT_HEIR_CLAIM_WINDOW_EPOCHS,
            total_estate,
        )
        .unwrap();
    assert_eq!(payouts.len(), 2);
    let cascaded_sum: u64 = payouts.iter().map(|(_, a)| a.bits()).sum();
    assert_eq!(
        cascaded_sum,
        xcr_types::Amount::from_credits(30).unwrap().bits()
    );
}
