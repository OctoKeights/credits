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

//! Contract spends are charged to the seal's day and refresh liveness at the seal's epoch, and
//! a payment refreshes liveness at the epoch it was certified in: two nodes that apply the same
//! seal and the same payments at different moments of their own clocks end with the same
//! ledger.

use super::*;
use std::fs;

use xcr_contracts::free_transfers::sign_free_transfer;
use xcr_contracts::legacy_and_vault::build_direct_legacy_allocation;
use xcr_storage::StoredLegacyState;
use xcr_types::LegacySplitPolicy;

const ALICE: [u8; 32] = [0xA1; 32];
const BOB: [u8; 32] = [0xB0; 32];
const DAY: u64 = 20_500;
/// The seal of epoch 5 closes at this time; nodes see it at other moments of their own clocks.
const SEAL_TIME: u64 = DAY * 86_400 + 3_000;

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn addr(seed: &[u8; 32]) -> Address {
    xcr_contracts::keys::pocket_keypair(seed).address()
}

/// Alice may spend 10 XCR a day; Bob has an inheritance plan, so his payments show him alive.
fn world(name: &str) -> (PersistentLedger, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("xcr_seal_clock_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let mut ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(4),
            minted_emission: xcr(300),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    for (seed, balance) in [(&ALICE, xcr(100)), (&BOB, xcr(200))] {
        let kp = xcr_contracts::keys::pocket_keypair(seed);
        ledger
            .append(WalRecord::UpsertPocket {
                address: kp.address(),
                public_key: kp.public_key(),
                state: PocketState::new(balance, xcr(10)),
            })
            .unwrap();
    }
    let policy = LegacySplitPolicy {
        owner: addr(&BOB),
        allocations: vec![build_direct_legacy_allocation(addr(&ALICE), 10_000).unwrap()],
        inactivity_epochs: 1_000,
        grace_epochs: 100,
        deeds_recipient_index: 0,
        pool_owner_commitment: Hash32([0xAB; 32]),
    };
    ledger
        .upsert_legacy_state(addr(&BOB), StoredLegacyState::new(Some(policy), 1))
        .unwrap();
    (ledger, dir)
}

/// Bob's first payment, certified in epoch 5.
fn bob_payment() -> Transaction {
    let kind = TransactionKind::FastTransfer {
        from: addr(&BOB),
        to_stealth: Address::from_bytes([7; 32]),
        stealth_view_tag: 0,
        amount: xcr(1),
        fee: Amount::from_bits(xcr_types::MIN_BASE_FEE_BITS),
        nonce: 0,
        commitment: Hash32::ZERO,
        innocence_nullifier: None,
    };
    Transaction {
        id: tx_signing_digest(&crate::test_chain(), &kind),
        kind,
        signature_bytes: Vec::new(),
    }
}

fn apply_bob_payment(ledger: &mut PersistentLedger) {
    let tx = bob_payment();
    assert!(
        apply_finalized_tx_to_wal(&tx, EpochId(5), DAY, 0, ledger, &mut BTreeMap::new(),).unwrap()
    );
}

/// Alice's free transfer of `amount` to Bob in slot `slot`.
fn free_transfer(amount: Amount, slot: u8) -> NodeRpcRequest {
    free_transfer_on(DAY, amount, slot)
}

/// Alice's free transfer of `amount` to Bob in slot `slot` of `day`.
fn free_transfer_on(day: u64, amount: Amount, slot: u8) -> NodeRpcRequest {
    let (sender, sender_pubkey, tx_id, sig65) =
        sign_free_transfer(&crate::test_chain(), &ALICE, &addr(&BOB), day, slot, amount).unwrap();
    NodeRpcRequest::FreeDailyTransfer {
        tx_id,
        sender,
        sender_pubkey,
        recipient: addr(&BOB),
        utc_day: day,
        slot_index: slot,
        amount,
        sig65,
    }
}

/// Runs `req` as a seal's operation does: at the seal's time, whatever this node's clock says.
fn run_op(ledger: &mut PersistentLedger, req: &NodeRpcRequest) -> io::Result<bool> {
    run_contract_request(
        &crate::test_chain(),
        req,
        ledger,
        &mut BTreeMap::new(),
        None,
        &mut 0,
        &mut BTreeMap::new(),
        EpochId(5),
        &crate::test_genesis_rules(),
        NetworkProfile::LocalDevnet,
        None,
        SEAL_TIME,
    )
    .map(|(_, mutated, _)| mutated)
}

/// The seal of epoch 5: it opens, runs Alice's free transfers, and settles.
fn apply_seal_5(ledger: &mut PersistentLedger) {
    ledger.begin_group();
    ledger
        .append_nosync(WalRecord::OpenSeal {
            epoch: EpochId(5),
            time_unix: SEAL_TIME,
        })
        .unwrap();
    assert!(run_op(ledger, &free_transfer(xcr(3), 0)).unwrap());
    // 3 spent today, 10 allowed: 8 more is refused, whole, by the ledger itself.
    let over = run_op(ledger, &free_transfer(xcr(8), 1)).unwrap_err();
    assert_eq!(xcr_storage::over_daily_limit(&over), Some(addr(&ALICE)));
    ledger
        .append_nosync(WalRecord::RecordEpochSettlement {
            epoch: EpochId(5),
            minted_emission: Amount::ZERO,
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    ledger.commit_group().unwrap();
}

#[test]
fn two_nodes_applying_the_same_seal_at_different_moments_reach_the_same_root() {
    // Node A hears Bob's payment before the seal of epoch 5; node B after it, when its ledger
    // has already moved on to epoch 5. Their clocks differ too: nothing reads them.
    let (mut a, dir_a) = world("a");
    let (mut b, dir_b) = world("b");
    apply_bob_payment(&mut a);
    apply_seal_5(&mut a);
    apply_seal_5(&mut b);
    apply_bob_payment(&mut b);

    assert_eq!(a.state_merkle_root(), b.state_merkle_root());
    assert_eq!(a.pockets, b.pockets);
    assert_eq!(a.legacy_states, b.legacy_states);
    // Bob was alive at the epoch his payment was certified in, on both.
    assert_eq!(a.legacy_states[&addr(&BOB)].last_active_epoch, 5);
    // Alice's free transfer counted against her limit, on the seal's day.
    let alice = &a.pockets[&addr(&ALICE)].state;
    assert_eq!(
        (alice.balance, alice.daily_spent, alice.current_day),
        (xcr(97), xcr(3), DAY)
    );

    // Replaying the log gives the same state: the seal's day is in it.
    let root = a.state_merkle_root();
    let pockets = a.pockets.clone();
    drop(a);
    let a = PersistentLedger::open(dir_a.join("credit.wal")).unwrap();
    assert_eq!(a.pockets, pockets);
    assert_eq!(a.state_merkle_root(), root);
    let _ = fs::remove_dir_all(dir_a);
    let _ = fs::remove_dir_all(dir_b);
}

#[test]
fn a_contract_spend_over_the_daily_limit_is_refused_and_the_next_seal_day_resets_it() {
    let (mut ledger, dir) = world("limit");
    apply_seal_5(&mut ledger);
    // The dry run a node makes before listing an operation sees the same refusal.
    let refused = ledger.with_seal_clock(EpochId(6), SEAL_TIME + 60, |l| {
        l.check_only(|l| run_op(l, &free_transfer(xcr(8), 1)))
    });
    assert!(xcr_storage::over_daily_limit(&refused.0.unwrap_err()).is_some());
    // A seal on the next day: the limit is fresh.
    ledger
        .append(WalRecord::OpenSeal {
            epoch: EpochId(6),
            time_unix: SEAL_TIME + 86_400,
        })
        .unwrap();
    let next_day = (SEAL_TIME + 86_400) / 86_400;
    let (sender, sender_pubkey, tx_id, sig65) = sign_free_transfer(
        &crate::test_chain(),
        &ALICE,
        &addr(&BOB),
        next_day,
        0,
        xcr(8),
    )
    .unwrap();
    let req = NodeRpcRequest::FreeDailyTransfer {
        tx_id,
        sender,
        sender_pubkey,
        recipient: addr(&BOB),
        utc_day: next_day,
        slot_index: 0,
        amount: xcr(8),
        sig65,
    };
    let mutated = run_contract_request(
        &crate::test_chain(),
        &req,
        &mut ledger,
        &mut BTreeMap::new(),
        None,
        &mut 0,
        &mut BTreeMap::new(),
        EpochId(6),
        &crate::test_genesis_rules(),
        NetworkProfile::LocalDevnet,
        None,
        SEAL_TIME + 86_400,
    )
    .unwrap()
    .1;
    assert!(mutated);
    let alice = &ledger.pockets[&addr(&ALICE)].state;
    assert_eq!((alice.daily_spent, alice.current_day), (xcr(8), next_day));
    let _ = fs::remove_dir_all(dir);
}

/// Proves CLAIM-ATK-03: three free transfers a day means three per seal day: a transfer signed for the day before
/// or after the seal's is refused by the ledger, whole, so a sender cannot spend the slots of
/// three days on one.
#[test]
fn a_free_transfer_runs_only_in_a_seal_of_its_own_day() {
    let (mut ledger, dir) = world("free_day");
    ledger.begin_group();
    ledger
        .append_nosync(WalRecord::OpenSeal {
            epoch: EpochId(5),
            time_unix: SEAL_TIME,
        })
        .unwrap();
    for day in [DAY - 1, DAY + 1] {
        let records = ledger.record_count();
        let refused = run_op(&mut ledger, &free_transfer_on(day, xcr(1), 0)).unwrap_err();
        assert_eq!(
            xcr_storage::free_transfer_off_seal_day(&refused),
            Some(addr(&ALICE))
        );
        assert_eq!(ledger.record_count(), records, "nothing is written");
    }
    // The dry run a node makes before listing the operation sees the same refusal.
    let checked = ledger.check_only(|l| run_op(l, &free_transfer_on(DAY + 1, xcr(1), 0)));
    assert!(xcr_storage::free_transfer_off_seal_day(&checked.0.unwrap_err()).is_some());
    for slot in 0..3 {
        assert!(run_op(&mut ledger, &free_transfer(xcr(1), slot)).unwrap());
    }
    ledger.commit_group().unwrap();
    assert_eq!(ledger.pockets[&addr(&ALICE)].state.balance, xcr(97));
    let _ = fs::remove_dir_all(dir);
}
