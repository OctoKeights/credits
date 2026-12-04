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

use std::path::PathBuf;

use super::*;
use crate::cancellable_sends::{execute_cancellable_send_rpc, settle_due_cancellable_sends};
use xcr_contracts::cancel_copilot::{sign_copilot_cancel, sign_copilot_register};
use xcr_contracts::cancellable_sends::{sign_cancellable_send, sign_cancellable_send_cancel};
use xcr_crypto::PublicKey;
use xcr_storage::CANCELLABLE_PENDING;
use xcr_types::{EpochId, Hash32, PocketState};

const ALICE: [u8; 32] = [0xA1; 32];
const BOB: [u8; 32] = [0xB0; 32];
const CAROL: [u8; 32] = [0xC4; 32];
const DAVE: [u8; 32] = [0xD5; 32];
const MALLORY: [u8; 32] = [0x3E; 32];
const T0: u64 = 1_900_000_000;
/// The longest cancel window on the public networks: how long a removal or replacement waits.
const DELAY: u64 = 86_400;

fn rules() -> ProtocolRules {
    *xcr_consensus::RuleSchedule::for_network(xcr_consensus::NetworkProfile::TestnetBeta)
        .rules_at(EpochId(0))
}

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn fee() -> Amount {
    Amount::from_bits(rules().min_base_fee_bits)
}

fn addr(seed: &[u8; 32]) -> Address {
    xcr_contracts::keys::pocket_keypair(seed).address()
}

fn key(seed: &[u8; 32]) -> PublicKey {
    xcr_contracts::keys::pocket_keypair(seed).public_key()
}

fn ledger(name: &str) -> (PersistentLedger, PathBuf) {
    let dir = std::env::temp_dir().join(format!("xcr_node_copilot_{name}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("credit.wal");
    let mut ledger = PersistentLedger::open(&path).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: xcr(1_000),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    for seed in [ALICE, BOB, CAROL, DAVE, MALLORY] {
        let kp = xcr_contracts::keys::pocket_keypair(&seed);
        ledger
            .append(WalRecord::UpsertPocket {
                address: kp.address(),
                public_key: kp.public_key(),
                state: PocketState::new(xcr(200), xcr(1_000)),
            })
            .unwrap();
    }
    (ledger, path)
}

fn balance(l: &PersistentLedger, seed: &[u8; 32]) -> Amount {
    l.pockets[&addr(seed)].state.balance
}

/// `owner`'s signed registration of `copilot` (`None` removes the co-pilot).
fn register_req(owner: &[u8; 32], copilot: Option<&[u8; 32]>, salt: u8) -> NodeRpcRequest {
    let change = match copilot {
        Some(seed) => CopilotChange::Set(key(seed)),
        None => CopilotChange::Remove,
    };
    let s =
        sign_copilot_register(&crate::test_chain(), owner, change, 0, fee(), [salt; 16]).unwrap();
    NodeRpcRequest::RegisterCopilot {
        tx_id: s.tx_id,
        owner: s.owner,
        owner_pubkey: s.owner_pubkey,
        copilot: s.change.target(),
        effective_from_unix: s.effective_from_unix,
        fee: s.fee,
        salt: s.salt,
        sig: s.sig,
    }
}

/// Alice's signed send of `amount` to Bob, cancellable until `until`.
fn create_req(amount: Amount, until: u64, salt: u8) -> (NodeRpcRequest, Hash32) {
    let s = sign_cancellable_send(
        &crate::test_chain(),
        &ALICE,
        &addr(&BOB),
        amount,
        until,
        fee(),
        [salt; 16],
    )
    .unwrap();
    let id = s.send_id;
    (
        NodeRpcRequest::CreateCancellableSend {
            send_id: s.send_id,
            sender: s.sender,
            sender_pubkey: s.sender_pubkey,
            recipient: s.recipient,
            amount: s.amount,
            cancel_until_unix: s.cancel_until_unix,
            fee: s.fee,
            salt: s.salt,
            sig: s.sig,
        },
        id,
    )
}

/// The cancel of Alice's send `send_id`, signed by the co-pilot key of `copilot`.
fn copilot_cancel_req(copilot: &[u8; 32], send_id: &Hash32) -> NodeRpcRequest {
    let (copilot_pubkey, _, sig) =
        sign_copilot_cancel(&crate::test_chain(), copilot, send_id, &addr(&ALICE));
    NodeRpcRequest::CopilotCancelSend {
        send_id: *send_id,
        sender: addr(&ALICE),
        copilot_pubkey,
        sig,
    }
}

fn sender_cancel_req(send_id: &Hash32) -> NodeRpcRequest {
    let (sender, sender_pubkey, _, sig) =
        sign_cancellable_send_cancel(&crate::test_chain(), &ALICE, send_id);
    NodeRpcRequest::CancelCancellableSend {
        send_id: *send_id,
        sender,
        sender_pubkey,
        sig,
    }
}

/// Runs `req` at seal time `now`: `(accepted, message, changed the ledger)`.
fn run(l: &mut PersistentLedger, req: &NodeRpcRequest, now: u64) -> (bool, String, bool) {
    let mut fees = 0i64;
    let (resp, mutated) =
        execute_cancellable_send_rpc(&crate::test_chain(), req, l, &mut fees, &rules(), now)
            .unwrap();
    match resp {
        NodeRpcResponse::ContractReceipt {
            accepted, message, ..
        } => (accepted, message, mutated),
        other => panic!("unexpected {other:?}"),
    }
}

fn in_force(l: &PersistentLedger, at: u64) -> Option<PublicKey> {
    effective_copilot(l.copilot_record(&addr(&ALICE)).as_ref(), at)
}

/// Everything the ledger accounts for: Pockets, locked money and burned fees never change in
/// sum, whatever a co-pilot does.
fn accounted(l: &PersistentLedger) -> u128 {
    l.total_live_accounted_bits() + l.total_burned.bits() as u128
}

#[test]
fn adding_is_immediate_while_changing_and_clearing_wait_for_the_longest_window() {
    let (mut l, _) = ledger("delay");
    assert_eq!(in_force(&l, T0), None);

    // Adding a co-pilot where there is none: in force at the seal that runs it. The owner pays
    // the fee; the co-pilot pays and gets nothing.
    let add = register_req(&ALICE, Some(&CAROL), 1);
    let (ok, msg, mutated) = run(&mut l, &add, T0);
    assert!(ok && mutated, "{msg}");
    assert_eq!(in_force(&l, T0), Some(key(&CAROL)));
    assert_eq!(balance(&l, &ALICE), xcr(200).checked_sub(fee()).unwrap());
    assert_eq!(balance(&l, &CAROL), xcr(200));

    // Replacing the co-pilot in force: recorded, but Carol stays in force until the longest
    // cancel window has passed since the seal that accepted it.
    let replace = register_req(&ALICE, Some(&DAVE), 2);
    let (ok, msg, mutated) = run(&mut l, &replace, T0 + 10);
    assert!(ok && mutated && msg.contains("86400 s"), "{msg}");
    assert_eq!(in_force(&l, T0 + 10), Some(key(&CAROL)));
    assert_eq!(in_force(&l, T0 + 10 + DELAY - 1), Some(key(&CAROL)));
    assert_eq!(in_force(&l, T0 + 10 + DELAY), Some(key(&DAVE)));
    match copilot_status_reply(&l, &addr(&ALICE), &rules(), T0 + 20) {
        NodeRpcResponse::CopilotStatus {
            now_unix,
            change_delay_secs,
            in_force,
            current,
            pending,
        } => {
            assert_eq!((now_unix, change_delay_secs), (T0 + 20, DELAY));
            assert_eq!(in_force, Some(key(&CAROL)));
            assert_eq!(current, Some(key(&CAROL)));
            assert_eq!(pending, Some((Some(key(&DAVE)), T0 + 10 + DELAY)));
        }
        other => panic!("unexpected {other:?}"),
    }

    // Clearing the co-pilot waits the same way, counted from its own seal.
    let t1 = T0 + 10 + DELAY + 5;
    let clear = register_req(&ALICE, None, 3);
    let (ok, msg, mutated) = run(&mut l, &clear, t1);
    assert!(ok && mutated, "{msg}");
    assert_eq!(in_force(&l, t1), Some(key(&DAVE)));
    assert_eq!(in_force(&l, t1 + DELAY - 1), Some(key(&DAVE)));
    assert_eq!(in_force(&l, t1 + DELAY), None);

    // Asking for the co-pilot in force again takes the removal back at once.
    let keep = register_req(&ALICE, Some(&DAVE), 4);
    let (ok, msg, mutated) = run(&mut l, &keep, t1 + 100);
    assert!(ok && mutated, "{msg}");
    assert_eq!(in_force(&l, t1 + DELAY), Some(key(&DAVE)));
    assert_eq!(l.copilot_record(&addr(&ALICE)).unwrap().pending, None);

    // Asking for what is already so changes nothing and costs nothing.
    let before = balance(&l, &ALICE);
    let same = register_req(&ALICE, Some(&DAVE), 5);
    let (ok, msg, mutated) = run(&mut l, &same, t1 + 200);
    assert!(
        !ok && !mutated && msg.contains("already your co-pilot"),
        "{msg}"
    );
    assert_eq!(balance(&l, &ALICE), before);

    // An old registration sent again does nothing: Carol does not come back.
    for old in [&add, &replace, &clear] {
        let (_, msg, mutated) = run(&mut l, old, t1 + 300);
        assert!(!mutated, "{msg}");
    }
    assert_eq!(in_force(&l, t1 + 300), Some(key(&DAVE)));
    assert_eq!(in_force(&l, t1 + 300 + 2 * DELAY), Some(key(&DAVE)));
    assert_eq!(balance(&l, &ALICE), before);
}

#[test]
fn a_registration_needs_the_owners_own_signature_and_fee() {
    let (mut l, _) = ledger("register_checks");
    let root = l.state_merkle_root();

    // Mallory signs a registration and names Alice as the owner.
    let NodeRpcRequest::RegisterCopilot {
        owner_pubkey,
        copilot,
        effective_from_unix,
        fee: f,
        salt,
        sig,
        ..
    } = register_req(&MALLORY, Some(&CAROL), 1)
    else {
        unreachable!()
    };
    let change = CopilotChange::Set(copilot.unwrap());
    let forged = NodeRpcRequest::RegisterCopilot {
        tx_id: copilot_register_digest(
            &crate::test_chain(),
            &addr(&ALICE),
            &change,
            effective_from_unix,
            f,
            &salt,
        ),
        owner: addr(&ALICE),
        owner_pubkey,
        copilot,
        effective_from_unix,
        fee: f,
        salt,
        sig,
    };
    let (ok, msg, mutated) = run(&mut l, &forged, T0);
    assert!(!ok && !mutated && msg.contains("signature"), "{msg}");

    // A request whose fields were changed after signing no longer matches its id.
    let NodeRpcRequest::RegisterCopilot {
        tx_id,
        owner,
        owner_pubkey,
        effective_from_unix,
        fee: f,
        salt,
        sig,
        ..
    } = register_req(&ALICE, Some(&CAROL), 2)
    else {
        unreachable!()
    };
    let swapped = NodeRpcRequest::RegisterCopilot {
        tx_id,
        owner,
        owner_pubkey,
        copilot: Some(key(&MALLORY)),
        effective_from_unix,
        fee: f,
        salt,
        sig,
    };
    let (ok, msg, mutated) = run(&mut l, &swapped, T0);
    assert!(!ok && !mutated && msg.contains("signature"), "{msg}");

    // A fee below the minimum.
    let cheap = sign_copilot_register(
        &crate::test_chain(),
        &ALICE,
        CopilotChange::Set(key(&CAROL)),
        0,
        Amount::from_bits(rules().min_base_fee_bits - 1),
        [3; 16],
    )
    .unwrap();
    let cheap = NodeRpcRequest::RegisterCopilot {
        tx_id: cheap.tx_id,
        owner: cheap.owner,
        owner_pubkey: cheap.owner_pubkey,
        copilot: cheap.change.target(),
        effective_from_unix: cheap.effective_from_unix,
        fee: cheap.fee,
        salt: cheap.salt,
        sig: cheap.sig,
    };
    let (ok, msg, mutated) = run(&mut l, &cheap, T0);
    assert!(!ok && !mutated && msg.contains("fee"), "{msg}");

    // Removing a co-pilot when there is none.
    let (ok, msg, mutated) = run(&mut l, &register_req(&ALICE, None, 4), T0);
    assert!(!ok && !mutated, "{msg}");

    assert_eq!(l.state_merkle_root(), root);
    assert_eq!(in_force(&l, T0 + 2 * DELAY), None);
}

/// The first record a registration writes takes its fee from the owner, and a co-pilot's cancel
/// takes money from nobody: this is what lets a seal reserve the right Pockets for them
/// (`docs/CONSENSUS_PONC.md` §4.2.2).
#[test]
fn a_registration_spends_only_from_the_owner_and_a_copilot_cancel_from_nobody() {
    let (mut l, _) = ledger("spenders");
    l.watch_spenders();
    assert!(run(&mut l, &register_req(&ALICE, Some(&CAROL), 1), T0).2);
    assert_eq!(
        l.end_spend_guard().into_iter().collect::<Vec<_>>(),
        vec![addr(&ALICE)]
    );
    let (create, id) = create_req(xcr(5), T0 + 3_600, 2);
    assert!(run(&mut l, &create, T0 + 1).2);
    l.watch_spenders();
    assert!(run(&mut l, &copilot_cancel_req(&CAROL, &id), T0 + 2).2);
    assert!(l.end_spend_guard().is_empty());
}

#[test]
fn a_send_keeps_the_copilot_it_was_created_with() {
    let (mut l, _) = ledger("snapshot");

    // A send made before any co-pilot is registered has none, for good.
    let (create0, id0) = create_req(xcr(1), T0 + 3_600, 10);
    assert!(run(&mut l, &create0, T0).2);
    assert_eq!(l.cancellable_sends[&id0].copilot_at_creation, None);

    // Carol becomes the co-pilot; Dave is registered to replace her and waits.
    assert!(run(&mut l, &register_req(&ALICE, Some(&CAROL), 1), T0 + 1).2);
    assert!(run(&mut l, &register_req(&ALICE, Some(&DAVE), 2), T0 + 2).2);
    let dave_from = T0 + 2 + DELAY;

    // Carol cannot cancel the send made before she was registered.
    let (ok, msg, mutated) = run(&mut l, &copilot_cancel_req(&CAROL, &id0), T0 + 3);
    assert!(!ok && !mutated && msg.contains("no co-pilot"), "{msg}");

    // A send made while Carol is in force carries Carol, although Dave is already on record.
    let (create1, id1) = create_req(xcr(30), dave_from + 3_000, 11);
    assert!(run(&mut l, &create1, dave_from - 100).2);
    assert_eq!(
        l.cancellable_sends[&id1].copilot_at_creation,
        Some(key(&CAROL))
    );
    // A send made at the seal where Dave takes over carries Dave.
    let (create2, id2) = create_req(xcr(40), dave_from + 3_000, 12);
    assert!(run(&mut l, &create2, dave_from).2);
    assert_eq!(
        l.cancellable_sends[&id2].copilot_at_creation,
        Some(key(&DAVE))
    );

    let now = dave_from + 60;
    assert_eq!(in_force(&l, now), Some(key(&DAVE)));
    // The later co-pilot has no say over the earlier send, and the earlier one none over the
    // later send.
    let (ok, msg, mutated) = run(&mut l, &copilot_cancel_req(&DAVE, &id1), now);
    assert!(
        !ok && !mutated && msg.contains("co-pilot at the time"),
        "{msg}"
    );
    let (ok, msg, mutated) = run(&mut l, &copilot_cancel_req(&CAROL, &id2), now);
    assert!(
        !ok && !mutated && msg.contains("co-pilot at the time"),
        "{msg}"
    );
    assert!(l.cancellable_sends[&id1].is_pending() && l.cancellable_sends[&id2].is_pending());

    // Each can still cancel the send made on their watch, Carol although she has been replaced.
    let alice_before = balance(&l, &ALICE);
    let (ok, msg, mutated) = run(&mut l, &copilot_cancel_req(&CAROL, &id1), now);
    assert!(ok && mutated, "{msg}");
    let (ok, msg, mutated) = run(&mut l, &copilot_cancel_req(&DAVE, &id2), now);
    assert!(ok && mutated, "{msg}");
    assert_eq!(
        balance(&l, &ALICE),
        alice_before.checked_add(xcr(70)).unwrap()
    );
}

#[test]
fn a_copilot_cancel_refunds_only_the_sender_and_cannot_be_replayed() {
    let (mut l, _) = ledger("refund");
    assert!(run(&mut l, &register_req(&ALICE, Some(&CAROL), 1), T0).2);
    let (create, id) = create_req(xcr(50), T0 + 3_600, 2);
    assert!(run(&mut l, &create, T0 + 1).2);
    let alice_locked = xcr(150)
        .checked_sub(fee())
        .unwrap()
        .checked_sub(fee())
        .unwrap();
    assert_eq!(balance(&l, &ALICE), alice_locked);
    let total = accounted(&l);
    let others: Vec<Amount> = [BOB, CAROL, DAVE, MALLORY]
        .iter()
        .map(|s| balance(&l, s))
        .collect();

    let cancel = copilot_cancel_req(&CAROL, &id);
    let (ok, msg, mutated) = run(&mut l, &cancel, T0 + 3_599);
    assert!(ok && mutated, "{msg}");
    // The whole amount is back with the sender; nobody else's balance moved, the co-pilot's
    // included, and no fee was taken.
    assert_eq!(
        balance(&l, &ALICE),
        alice_locked.checked_add(xcr(50)).unwrap()
    );
    let after: Vec<Amount> = [BOB, CAROL, DAVE, MALLORY]
        .iter()
        .map(|s| balance(&l, s))
        .collect();
    assert_eq!(after, others);
    assert_eq!(accounted(&l), total);
    assert_eq!(l.cancellable_sends[&id].status, CANCELLABLE_CANCELLED);

    // The same cancel again, the sender's own cancel, and the settlement all move nothing.
    let settled_balance = balance(&l, &ALICE);
    let (_, msg, mutated) = run(&mut l, &cancel, T0 + 3_599);
    assert!(!mutated, "{msg}");
    let (_, msg, mutated) = run(&mut l, &sender_cancel_req(&id), T0 + 3_599);
    assert!(!mutated && msg.contains("already cancelled"), "{msg}");
    // Both ids are on record: the one the co-pilot signed, and the send's own cancel id, which
    // is what the sender's wallet looks for to learn that the send ended cancelled.
    let signed_id = copilot_cancel_digest(&crate::test_chain(), &id, &addr(&ALICE), &addr(&CAROL));
    let cancel_id = xcr_contracts::cancellable_sends::cancellable_send_cancel_id(
        &crate::test_chain(),
        &id,
        &addr(&ALICE),
    );
    assert!(l.spent_nullifiers.contains(&signed_id) && l.spent_nullifiers.contains(&cancel_id));
    assert!(l.finalized_txs.contains(&cancel_id));
    assert_eq!(
        settle_due_cancellable_sends(&mut l, &rules(), T0 + 99_999).unwrap(),
        0
    );
    assert_eq!(balance(&l, &ALICE), settled_balance);
    assert_eq!(balance(&l, &BOB), xcr(200));

    // Once the ended send has been cleared away, neither the cancel nor the request that made
    // the send does anything.
    assert!(l.prune_closed_contracts(T0 + 100_000, 3_600) >= 1);
    assert!(!l.cancellable_sends.contains_key(&id));
    let (_, msg, mutated) = run(&mut l, &cancel, T0 + 100_001);
    assert!(!mutated, "{msg}");
    let (_, msg, mutated) = run(&mut l, &create, T0 + 100_001);
    assert!(!mutated, "{msg}");
    assert_eq!(balance(&l, &ALICE), settled_balance);
    assert_eq!(accounted(&l), total);
}

#[test]
fn a_stranger_a_forger_and_a_late_copilot_are_refused() {
    let (mut l, _) = ledger("refused");
    assert!(run(&mut l, &register_req(&ALICE, Some(&CAROL), 1), T0).2);
    let (create, id) = create_req(xcr(20), T0 + 600, 2);
    assert!(run(&mut l, &create, T0 + 1).2);
    let root = l.state_merkle_root();

    // A stranger, and the recipient, signing with their own keys.
    for seed in [MALLORY, BOB, DAVE] {
        let (ok, msg, mutated) = run(&mut l, &copilot_cancel_req(&seed, &id), T0 + 2);
        assert!(
            !ok && !mutated && msg.contains("co-pilot at the time"),
            "{msg}"
        );
    }
    // The sender's own key is not a co-pilot key either: the sender cancels the usual way.
    let (ok, _, mutated) = run(&mut l, &copilot_cancel_req(&ALICE, &id), T0 + 2);
    assert!(!ok && !mutated);

    // Mallory's signature under Carol's key.
    let NodeRpcRequest::CopilotCancelSend { sig, .. } = copilot_cancel_req(&MALLORY, &id) else {
        unreachable!()
    };
    let forged = NodeRpcRequest::CopilotCancelSend {
        send_id: id,
        sender: addr(&ALICE),
        copilot_pubkey: key(&CAROL),
        sig,
    };
    let (ok, msg, mutated) = run(&mut l, &forged, T0 + 2);
    assert!(!ok && !mutated && msg.contains("signature"), "{msg}");

    // Carol's signature for another send does not cancel this one.
    let other_id = Hash32::from_bytes([0x77; 32]);
    let NodeRpcRequest::CopilotCancelSend { sig, .. } = copilot_cancel_req(&CAROL, &other_id)
    else {
        unreachable!()
    };
    let moved = NodeRpcRequest::CopilotCancelSend {
        send_id: id,
        sender: addr(&ALICE),
        copilot_pubkey: key(&CAROL),
        sig,
    };
    let (ok, msg, mutated) = run(&mut l, &moved, T0 + 2);
    assert!(!ok && !mutated && msg.contains("signature"), "{msg}");

    // Carol's signature over this send as if someone else had sent it.
    let (copilot_pubkey, _, sig) =
        sign_copilot_cancel(&crate::test_chain(), &CAROL, &id, &addr(&MALLORY));
    let wrong_sender = NodeRpcRequest::CopilotCancelSend {
        send_id: id,
        sender: addr(&MALLORY),
        copilot_pubkey,
        sig,
    };
    let (ok, msg, mutated) = run(&mut l, &wrong_sender, T0 + 2);
    assert!(!ok && !mutated && msg.contains("named sender"), "{msg}");

    // A send that does not exist.
    let (ok, msg, mutated) = run(&mut l, &copilot_cancel_req(&CAROL, &other_id), T0 + 2);
    assert!(!ok && !mutated && msg.contains("no such"), "{msg}");
    assert_eq!(l.state_merkle_root(), root);

    // Carol herself at the deadline: the window has ended.
    let cancel = copilot_cancel_req(&CAROL, &id);
    let (ok, msg, mutated) = run(&mut l, &cancel, T0 + 600);
    assert!(!ok && !mutated && msg.contains("window has ended"), "{msg}");
    assert_eq!(l.cancellable_sends[&id].status, CANCELLABLE_PENDING);

    // The send settles to the recipient; after that it is final for Carol too.
    assert_eq!(
        settle_due_cancellable_sends(&mut l, &rules(), T0 + 900).unwrap(),
        1
    );
    assert_eq!(balance(&l, &BOB), xcr(220));
    let (ok, msg, mutated) = run(&mut l, &cancel, T0 + 900);
    assert!(!ok && !mutated && msg.contains("final"), "{msg}");
    // Even dated back inside the window, a settled send stays settled.
    let (ok, msg, mutated) = run(&mut l, &cancel, T0 + 2);
    assert!(!ok && !mutated && msg.contains("already settled"), "{msg}");
    assert_eq!(balance(&l, &BOB), xcr(220));
}

#[test]
fn after_the_senders_own_cancel_the_copilot_has_nothing_to_cancel() {
    let (mut l, _) = ledger("sender_first");
    assert!(run(&mut l, &register_req(&ALICE, Some(&CAROL), 1), T0).2);
    let (create, id) = create_req(xcr(20), T0 + 3_600, 2);
    assert!(run(&mut l, &create, T0 + 1).2);
    assert!(run(&mut l, &sender_cancel_req(&id), T0 + 5).2);
    let alice = balance(&l, &ALICE);
    let (ok, msg, mutated) = run(&mut l, &copilot_cancel_req(&CAROL, &id), T0 + 6);
    assert!(
        !ok && !mutated && msg.contains("already cancelled"),
        "{msg}"
    );
    assert_eq!(balance(&l, &ALICE), alice);
}

/// Two nodes that run the same operations at the same seal times hold the same state root, the
/// root covers the co-pilot record and the co-pilot stored on each send, and a node that
/// restarts (WAL replay) or compacts its log comes back to the same root.
#[test]
fn state_root_is_the_same_on_every_node_and_after_wal_reopen() {
    let (mut a, path_a) = ledger("root_a");
    let (mut b, _) = ledger("root_b");
    let (create1, id1) = create_req(xcr(10), T0 + 3_600, 3);
    let (create2, id2) = create_req(xcr(11), T0 + 3_600, 4);
    for node in [&mut a, &mut b] {
        assert!(run(node, &register_req(&ALICE, Some(&CAROL), 1), T0).2);
        assert!(run(node, &register_req(&ALICE, None, 2), T0 + 1).2);
        assert!(run(node, &create1, T0 + 2).2);
        assert!(run(node, &create2, T0 + 3).2);
        assert!(run(node, &copilot_cancel_req(&CAROL, &id1), T0 + 4).2);
    }
    let root = a.state_merkle_root();
    assert_eq!(root, b.state_merkle_root());

    // A node that stored another co-pilot on the pending send disagrees about the root.
    let mut other = b.cancellable_sends[&id2].clone();
    other.copilot_at_creation = Some(key(&DAVE));
    b.append(WalRecord::UpsertCancellableSend {
        tx_id: Hash32::from_bytes([0x99; 32]),
        send: other,
        pocket_updates: Vec::new(),
        fee_burned: Amount::ZERO,
    })
    .unwrap();
    assert_ne!(b.state_merkle_root(), root);

    let record = a.copilot_record(&addr(&ALICE));
    assert!(record.is_some_and(|r| r.pending == Some(CopilotChange::Remove)));
    drop(a);
    let mut a = PersistentLedger::open(&path_a).unwrap();
    assert_eq!(a.state_merkle_root(), root);
    assert_eq!(a.copilot_record(&addr(&ALICE)), record);
    assert_eq!(
        a.cancellable_sends[&id2].copilot_at_creation,
        Some(key(&CAROL))
    );
    a.compact_checkpoint().unwrap();
    drop(a);
    let mut a = PersistentLedger::open(&path_a).unwrap();
    assert_eq!(a.state_merkle_root(), root);
    assert_eq!(a.copilot_record(&addr(&ALICE)), record);
    // After the restart the stored co-pilot can still cancel the pending send, and the old
    // registrations and the old cancel still do nothing.
    assert!(!run(&mut a, &register_req(&ALICE, Some(&CAROL), 1), T0 + 5).2);
    assert!(!run(&mut a, &copilot_cancel_req(&CAROL, &id1), T0 + 5).2);
    assert!(run(&mut a, &copilot_cancel_req(&CAROL, &id2), T0 + 5).2);
}
