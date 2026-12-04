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

use std::env;
use std::fs;
use std::path::PathBuf;

use xcr_contracts::offline_allowance::{
    OFFLINE_CLOSE_DELAY_SECS, OfflineAllowanceTerms, sign_allowance_open, sign_offline_payment,
};
use xcr_storage::offline_allowances::{CLAIM_HELD, CLAIM_PAID, CLAIM_SETTLED_AT_CLOSE};
use xcr_types::EpochId;

use super::*;

const NOW: u64 = 1_900_000_000;
const PAY_UNTIL: u64 = NOW + 7 * 86_400;
const PAYER: [u8; 32] = [0x11; 32];
const BOB: [u8; 32] = [0x22; 32];
const CAROL: [u8; 32] = [0x33; 32];
const DAVE: [u8; 32] = [0x44; 32];
const FEE: Amount = Amount::from_bits(10);

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn addr(seed: &[u8; 32]) -> Address {
    xcr_contracts::keys::pocket_keypair(seed).address()
}

fn rules() -> ProtocolRules {
    crate::test_genesis_rules()
}

fn wal(name: &str) -> PathBuf {
    let dir = env::temp_dir().join(format!(
        "xcr_offline_allowance_{name}_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir.join("offline.wal")
}

/// A ledger where the payer has 100 XCR and Bob and Carol have accounts; Dave has none.
fn ledger(name: &str) -> (PersistentLedger, PathBuf) {
    let path = wal(name);
    let mut l = PersistentLedger::open(&path).unwrap();
    l.append(WalRecord::RecordEpochSettlement {
        epoch: EpochId(1),
        minted_emission: xcr(120),
        worker_fees: Amount::ZERO,
        burned_fees: Amount::ZERO,
        payouts: Vec::new(),
    })
    .unwrap();
    for (seed, n) in [(PAYER, 100), (BOB, 10), (CAROL, 10)] {
        let kp = xcr_contracts::keys::pocket_keypair(&seed);
        l.append(WalRecord::UpsertPocket {
            address: kp.address(),
            public_key: kp.public_key(),
            state: PocketState::new(xcr(n), xcr(1_000)),
        })
        .unwrap();
    }
    (l, path)
}

fn open_req(terms: &OfflineAllowanceTerms, sig: Vec<u8>) -> NodeRpcRequest {
    NodeRpcRequest::OpenOfflineAllowance {
        allowance_id: terms.id(&crate::test_chain()),
        owner: terms.owner,
        owner_pubkey: terms.owner_pubkey,
        amount: terms.amount,
        pay_until_unix: terms.pay_until_unix,
        fee: terms.fee,
        salt: terms.salt,
        sig65: sig,
    }
}

fn claim_req(p: &OfflinePayment, recipient_seed: Option<&[u8; 32]>) -> NodeRpcRequest {
    NodeRpcRequest::ClaimOfflinePayment {
        payment_bytes: p.encode(),
        recipient_pubkey: recipient_seed
            .map(|s| xcr_contracts::keys::pocket_keypair(s).public_key()),
    }
}

fn run(l: &mut PersistentLedger, req: &NodeRpcRequest, now: u64) -> (NodeRpcResponse, bool) {
    let mut fees = 0i64;
    execute_at(&crate::test_chain(), req, l, &mut fees, &rules(), now)
        .unwrap()
        .expect("an offline allowance request")
}

fn accepted(resp: &NodeRpcResponse) -> bool {
    matches!(
        resp,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    )
}

fn message(resp: &NodeRpcResponse) -> String {
    match resp {
        NodeRpcResponse::ContractReceipt { message, .. } => message.clone(),
        other => format!("{other:?}"),
    }
}

fn balance(l: &PersistentLedger, seed: &[u8; 32]) -> Amount {
    l.pockets
        .get(&addr(seed))
        .map_or(Amount::ZERO, |p| p.state.balance)
}

/// Everything in accounts and locked in contracts, plus fees and burns: never changes.
fn total(l: &PersistentLedger) -> u128 {
    let r = l.supply_check_report();
    r.pockets_total.bits() as u128 + r.locked_contracts_total.bits() as u128
}

fn open_allowance(l: &mut PersistentLedger, amount: Amount) -> OfflineAllowanceTerms {
    let (terms, sig) = sign_allowance_open(
        &crate::test_chain(),
        &PAYER,
        amount,
        PAY_UNTIL,
        FEE,
        [5; 16],
    );
    let (resp, mutated) = run(l, &open_req(&terms, sig), NOW);
    assert!(accepted(&resp) && mutated, "{}", message(&resp));
    terms
}

fn pay(
    terms: &OfflineAllowanceTerms,
    counter: u32,
    start: u64,
    amount: u64,
    to: &[u8; 32],
) -> OfflinePayment {
    sign_offline_payment(
        &crate::test_chain(),
        &PAYER,
        terms,
        counter,
        xcr(start),
        xcr(amount),
        &addr(to),
        NOW + 60,
    )
    .unwrap()
}

#[test]
fn honest_payments_settle_in_any_order_and_the_rest_comes_back() {
    let (mut l, path) = ledger("honest");
    let start_total = total(&l);
    let terms = open_allowance(&mut l, xcr(20));
    assert_eq!(balance(&l, &PAYER), xcr(80).checked_sub(FEE).unwrap());
    assert_eq!(l.supply_check_report().locked_contracts_total, xcr(20));

    // Three payments made offline, handed in out of order; Dave had no account.
    let p1 = pay(&terms, 1, 0, 5, &BOB);
    let p2 = pay(&terms, 2, 5, 3, &CAROL);
    let p3 = pay(&terms, 3, 8, 4, &DAVE);
    let (r, _) = run(&mut l, &claim_req(&p3, None), NOW + 100);
    assert!(!accepted(&r), "no account and no key to open one");
    for (p, seed) in [(&p3, &DAVE), (&p1, &BOB), (&p2, &CAROL)] {
        let (r, mutated) = run(&mut l, &claim_req(p, Some(seed)), NOW + 100);
        assert!(accepted(&r) && mutated, "{}", message(&r));
        assert!(message(&r).contains("paid"));
    }
    assert_eq!(balance(&l, &BOB), xcr(15));
    assert_eq!(balance(&l, &CAROL), xcr(13));
    assert_eq!(balance(&l, &DAVE), xcr(4));
    let a = &l.offline_allowances[&terms.id(&crate::test_chain())];
    assert_eq!((a.paid_out, a.double_spent), (xcr(12), false));
    assert!(a.claims.iter().all(|c| c.status == CLAIM_PAID));

    // Handing the same payment in again changes nothing and isn't gossiped again.
    let root = l.state_merkle_root();
    let (r, mutated) = run(&mut l, &claim_req(&p1, Some(&BOB)), NOW + 200);
    assert!(accepted(&r) && !mutated);
    assert_eq!(l.state_merkle_root(), root);

    // Another node that receives the same payments in another order agrees exactly.
    let (mut other, _) = ledger("honest_other");
    let mut fees = 0i64;
    for req in [
        open_req(
            &terms,
            sign_allowance_open(
                &crate::test_chain(),
                &PAYER,
                xcr(20),
                PAY_UNTIL,
                FEE,
                [5; 16],
            )
            .1,
        ),
        claim_req(&p2, Some(&CAROL)),
        claim_req(&p1, Some(&BOB)),
        claim_req(&p3, Some(&DAVE)),
    ] {
        execute_at(
            &crate::test_chain(),
            &req,
            &mut other,
            &mut fees,
            &rules(),
            NOW + 300,
        )
        .unwrap();
    }
    assert_eq!(other.state_merkle_root(), l.state_merkle_root());

    // Nobody can close it early: an offline receiver may still be on the way.
    let close = NodeRpcRequest::CloseOfflineAllowance {
        allowance_id: terms.id(&crate::test_chain()),
    };
    let (r, _) = run(&mut l, &close, terms.claims_until_unix());
    assert!(!accepted(&r) && message(&r).contains("too early"));
    // A late payment is refused once the claim window is over.
    let late = pay(&terms, 4, 12, 1, &BOB);
    let (r, _) = run(
        &mut l,
        &claim_req(&late, None),
        terms.claims_until_unix() + 1,
    );
    assert!(!accepted(&r) && message(&r).contains("too late"));

    let (r, mutated) = run(&mut l, &close, terms.closes_from_unix());
    assert!(accepted(&r) && mutated, "{}", message(&r));
    assert_eq!(balance(&l, &PAYER), xcr(88).checked_sub(FEE).unwrap());
    assert_eq!(l.supply_check_report().locked_contracts_total, Amount::ZERO);
    assert_eq!(total(&l) + FEE.bits() as u128, start_total);
    let (r, mutated) = run(&mut l, &close, terms.closes_from_unix());
    assert!(accepted(&r) && !mutated, "closing twice does nothing");
    let (r, _) = run(&mut l, &claim_req(&late, None), terms.closes_from_unix());
    assert!(!accepted(&r), "a closed allowance pays nothing more");

    // Replaying the log rebuilds the same state.
    let root = l.state_merkle_root();
    drop(l);
    let reopened = PersistentLedger::open(&path).unwrap();
    assert_eq!(reopened.state_merkle_root(), root);
}

#[test]
fn a_double_spend_never_pays_out_more_than_the_allowance() {
    let (mut l, _) = ledger("double");
    let start_total = total(&l);
    let terms = open_allowance(&mut l, xcr(20));

    // The payer gives the same first 10 XCR to Bob and to Carol, then pays Dave honestly.
    let to_bob = pay(&terms, 1, 0, 10, &BOB);
    let to_carol = pay(&terms, 1, 0, 10, &CAROL);
    let to_dave = pay(&terms, 2, 10, 5, &DAVE);
    // Each receiver's own offline checks pass: none of them can see the others.
    for (p, seed) in [(&to_bob, &BOB), (&to_carol, &CAROL), (&to_dave, &DAVE)] {
        assert_eq!(
            xcr_contracts::offline_allowance::check_offline_payment(
                &crate::test_chain(),
                p,
                &addr(seed),
                NOW + 70,
                xcr(100),
                None,
                &[]
            ),
            Ok(())
        );
    }

    let (r, _) = run(&mut l, &claim_req(&to_bob, None), NOW + 100);
    assert!(message(&r).contains("paid"));
    let (r, _) = run(&mut l, &claim_req(&to_carol, None), NOW + 100);
    assert!(
        accepted(&r) && message(&r).contains("held"),
        "{}",
        message(&r)
    );
    let (r, _) = run(&mut l, &claim_req(&to_dave, Some(&DAVE)), NOW + 100);
    assert!(accepted(&r) && message(&r).contains("held"));
    assert_eq!(
        balance(&l, &CAROL),
        xcr(10),
        "nothing paid to a held payment yet"
    );
    assert_eq!(balance(&l, &DAVE), Amount::ZERO);
    let a = &l.offline_allowances[&terms.id(&crate::test_chain())];
    assert!(a.double_spent);
    assert_eq!(
        a.claims.iter().filter(|c| c.status == CLAIM_HELD).count(),
        2
    );

    // At close, the 10 XCR left is shared between the 15 XCR held, in proportion, and
    // nothing goes back to the payer who cheated.
    let payer_before = balance(&l, &PAYER);
    let close = NodeRpcRequest::CloseOfflineAllowance {
        allowance_id: terms.id(&crate::test_chain()),
    };
    let (r, _) = run(&mut l, &close, terms.closes_from_unix());
    assert!(accepted(&r), "{}", message(&r));
    assert_eq!(balance(&l, &PAYER), payer_before);
    let carol_got = balance(&l, &CAROL).bits() - xcr(10).bits();
    let dave_got = balance(&l, &DAVE).bits();
    assert_eq!(carol_got, 6_666_666);
    assert_eq!(dave_got, 3_333_333);
    let a = &l.offline_allowances[&terms.id(&crate::test_chain())];
    assert!(a.closed && a.paid_out <= a.amount);
    assert!(a.claims.iter().all(|c| c.status != CLAIM_HELD));
    assert_eq!(
        a.claims
            .iter()
            .filter(|c| c.status == CLAIM_SETTLED_AT_CLOSE)
            .count(),
        2
    );
    // Total paid out of the allowance is the allowance less one bit of rounding, which is
    // burned: no money is created.
    let paid_total = xcr(10).bits() + carol_got + dave_got;
    assert_eq!(paid_total, xcr(20).bits() - 1);
    assert_eq!(total(&l) + FEE.bits() as u128 + 1, start_total);
}

#[test]
fn a_partial_double_spend_is_made_whole_from_what_is_left() {
    let (mut l, _) = ledger("partial");
    let terms = open_allowance(&mut l, xcr(20));
    // The payer reuses 4 XCR of a slice (by a phone restored from backup, say) but signs
    // only 9 XCR in total: everyone is paid in full and the rest goes back.
    let a = pay(&terms, 1, 0, 5, &BOB);
    let b = pay(&terms, 1, 0, 4, &CAROL);
    for p in [&a, &b] {
        run(&mut l, &claim_req(p, None), NOW + 100);
    }
    let close = NodeRpcRequest::CloseOfflineAllowance {
        allowance_id: terms.id(&crate::test_chain()),
    };
    let payer_before = balance(&l, &PAYER);
    run(&mut l, &close, terms.closes_from_unix());
    assert_eq!(balance(&l, &BOB), xcr(15));
    assert_eq!(balance(&l, &CAROL), xcr(14));
    assert_eq!(
        balance(&l, &PAYER),
        payer_before.checked_add(xcr(11)).unwrap()
    );
}

#[test]
fn bad_opens_and_payments_are_refused() {
    let (mut l, _) = ledger("refused");
    // Over the network's cap, signed by someone else, or not in the future.
    let (big, sig) = sign_allowance_open(
        &crate::test_chain(),
        &PAYER,
        xcr(101),
        PAY_UNTIL,
        FEE,
        [1; 16],
    );
    assert!(message(&run(&mut l, &open_req(&big, sig), NOW).0).contains("at most"));
    let (terms, _) = sign_allowance_open(
        &crate::test_chain(),
        &PAYER,
        xcr(5),
        PAY_UNTIL,
        FEE,
        [2; 16],
    );
    let (_, other_sig) =
        sign_allowance_open(&crate::test_chain(), &BOB, xcr(5), PAY_UNTIL, FEE, [2; 16]);
    assert!(!accepted(&run(&mut l, &open_req(&terms, other_sig), NOW).0));
    let (past, sig) =
        sign_allowance_open(&crate::test_chain(), &PAYER, xcr(5), NOW - 1, FEE, [3; 16]);
    assert!(!accepted(&run(&mut l, &open_req(&past, sig), NOW).0));
    let (far, sig) = sign_allowance_open(
        &crate::test_chain(),
        &PAYER,
        xcr(5),
        NOW + 31 * 86_400,
        FEE,
        [4; 16],
    );
    assert!(!accepted(&run(&mut l, &open_req(&far, sig), NOW).0));
    let mut off = rules();
    off.max_offline_allowance_bits = 0;
    let (t, sig) = sign_allowance_open(
        &crate::test_chain(),
        &PAYER,
        xcr(5),
        PAY_UNTIL,
        FEE,
        [6; 16],
    );
    let mut fees = 0i64;
    let (r, _) = execute_at(
        &crate::test_chain(),
        &open_req(&t, sig),
        &mut l,
        &mut fees,
        &off,
        NOW,
    )
    .unwrap()
    .unwrap();
    assert!(message(&r).contains("not enabled"));
    assert_eq!(balance(&l, &PAYER), xcr(100), "nothing was locked");

    let terms = open_allowance(&mut l, xcr(10));
    // A payment for an allowance the network never saw.
    let (ghost, _) = sign_allowance_open(
        &crate::test_chain(),
        &PAYER,
        xcr(10),
        PAY_UNTIL,
        FEE,
        [9; 16],
    );
    let p = pay(&ghost, 1, 0, 1, &BOB);
    assert!(message(&run(&mut l, &claim_req(&p, None), NOW).0).contains("not found"));
    // Changed after signing: amount, recipient.
    let mut p = pay(&terms, 1, 0, 2, &BOB);
    p.amount = xcr(3);
    assert!(message(&run(&mut l, &claim_req(&p, None), NOW).0).contains("signature"));
    let mut p = pay(&terms, 1, 0, 2, &BOB);
    p.recipient = addr(&CAROL);
    assert!(message(&run(&mut l, &claim_req(&p, None), NOW).0).contains("signature"));
    // Garbage.
    let junk = NodeRpcRequest::ClaimOfflinePayment {
        payment_bytes: vec![1, 2, 3],
        recipient_pubkey: None,
    };
    assert!(message(&run(&mut l, &junk, NOW).0).contains("malformed"));
    assert_eq!(l.supply_check_report().locked_contracts_total, xcr(10));
}

#[test]
fn a_claim_counts_only_if_its_seal_is_dated_inside_the_claim_window() {
    // Every node runs a claim at the time of the seal that lists it, so the window ends at the
    // same moment everywhere, and the allowance cannot close for another hour after it.
    let (mut l, _) = ledger("claim_window");
    let terms = open_allowance(&mut l, xcr(10));
    let at_end = terms.claims_until_unix();
    let late = pay(&terms, 1, 0, 3, &BOB);
    let (resp, mutated) = run(&mut l, &claim_req(&late, None), at_end + 1);
    assert!(!accepted(&resp) && !mutated);
    let in_time = pay(&terms, 2, 0, 3, &BOB);
    assert!(accepted(&run(&mut l, &claim_req(&in_time, None), at_end).0));
    assert!(terms.closes_from_unix() >= at_end + OFFLINE_CLOSE_DELAY_SECS);
}

#[test]
fn shares_are_whole_when_covered_and_proportional_otherwise() {
    let b = Amount::from_bits;
    assert_eq!(
        share_remaining(b(10), &[b(3), b(4)]),
        (vec![b(3), b(4)], b(0))
    );
    assert_eq!(
        share_remaining(b(10), &[b(10), b(5)]),
        (vec![b(6), b(3)], b(1))
    );
    assert_eq!(share_remaining(b(0), &[b(1)]), (vec![b(0)], b(0)));
    assert_eq!(share_remaining(b(7), &[]), (vec![], b(0)));
}

#[test]
fn states_report_each_payment() {
    let (mut l, _) = ledger("states");
    let terms = open_allowance(&mut l, xcr(10));
    let p = pay(&terms, 1, 0, 2, &BOB);
    run(&mut l, &claim_req(&p, None), NOW);
    let NodeRpcResponse::OfflineAllowanceStates { states } = offline_allowance_states(
        &l,
        &[terms.id(&crate::test_chain()), Hash32::from_bytes([7; 32])],
    ) else {
        panic!("wrong reply")
    };
    assert!(states[0].found && !states[1].found);
    assert_eq!(states[0].claims.len(), 1);
    assert_eq!(
        states[0].claims[0].payment_id,
        p.payment_id(&crate::test_chain())
    );
    assert_eq!(
        (states[0].claims[0].status, states[0].claims[0].paid),
        (CLAIM_PAID, xcr(2))
    );
}

#[test]
fn an_owner_can_find_their_allowances_without_their_ids() {
    let (mut l, _) = ledger("by_owner");
    let terms = open_allowance(&mut l, xcr(10));
    assert_eq!(
        allowances_of(&l, &addr(&PAYER)),
        vec![terms.id(&crate::test_chain())]
    );
    assert!(allowances_of(&l, &addr(&BOB)).is_empty());
}
