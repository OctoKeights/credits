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

//! **Cancellable sends** on the node. The operations are sealed rules
//! (`xcr_ops::cancellable_sends`, with the co-pilot's cancel in `xcr_ops::cancel_copilot`);
//! this module runs them for the contract dispatch, settles the sends that have fallen due at
//! each seal, and answers `GetCancellableSends`.

use std::io;
use std::time::{SystemTime, UNIX_EPOCH};
use xcr_types::ChainDomain;

use xcr_consensus::ProtocolRules;
#[cfg(test)]
use xcr_contracts::cancellable_sends::cancellable_send_settle_id;
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_storage::PersistentLedger;
#[cfg(test)]
use xcr_storage::{CANCELLABLE_CANCELLED, CANCELLABLE_SETTLED, WalRecord};
#[cfg(test)]
use xcr_types::{Address, Amount, Hash32};

pub use xcr_ops::cancellable_sends::cancellable_sends_reply;

/// Seconds since 1970 by this node's clock.
pub fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Runs [`NodeRpcRequest::CreateCancellableSend`], [`NodeRpcRequest::CancelCancellableSend`],
/// [`NodeRpcRequest::RegisterCopilot`] or [`NodeRpcRequest::CopilotCancelSend`] at `now_unix`,
/// the time of the seal that runs the operation, through the sealed operations. Returns
/// `(response, newly_mutated)`.
pub fn execute_cancellable_send_rpc(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    match req {
        NodeRpcRequest::CreateCancellableSend { .. }
        | NodeRpcRequest::CancelCancellableSend { .. }
        | NodeRpcRequest::RegisterCopilot { .. }
        | NodeRpcRequest::CopilotCancelSend { .. } => {
            match xcr_ops::execute(chain, req, ledger, &xcr_ops::Ctx::new(rules, now_unix)) {
                Some(outcome) => {
                    crate::contracts::write_outcome(ledger, unsettled_fee_bits, outcome)
                }
                None => unreachable!("a sealed operation"),
            }
        }
        _ => Ok((
            NodeRpcResponse::Error("not a cancellable send request".to_owned()),
            false,
        )),
    }
}

/// Settles every pending send whose deadline and grace have passed at `now_unix`, a seal's
/// time (`xcr_ops::cancellable_sends::settle_due` decides): the recipient gets the amount and
/// it is final. Returns how many settled.
pub fn settle_due_cancellable_sends(
    ledger: &mut PersistentLedger,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<usize> {
    let records = xcr_ops::cancellable_sends::settle_due(
        ledger,
        rules.cancel_window.settle_grace_secs,
        now_unix,
    );
    let settled = records.len();
    for record in records {
        ledger.append_nosync(record)?;
    }
    if settled > 0 {
        ledger.flush_wal()?;
    }
    Ok(settled)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    use xcr_contracts::cancellable_sends::{sign_cancellable_send, sign_cancellable_send_cancel};
    use xcr_types::{EpochId, PocketState};

    const ALICE: [u8; 32] = [0xA1; 32];
    const BOB: [u8; 32] = [0xB0; 32];
    const MALLORY: [u8; 32] = [0x3E; 32];
    const T0: u64 = 1_900_000_000;

    fn rules() -> ProtocolRules {
        // Public-network windows, so the numbers read like real ones.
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

    fn ledger(name: &str) -> (PersistentLedger, PathBuf) {
        let dir = std::env::temp_dir().join(format!("xcr_node_cs_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("credit.wal");
        let mut ledger = PersistentLedger::open(&path).unwrap();
        ledger
            .append(WalRecord::RecordEpochSettlement {
                epoch: EpochId(1),
                minted_emission: xcr(600),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: Vec::new(),
            })
            .unwrap();
        for seed in [ALICE, BOB, MALLORY] {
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

    /// Alice's signed send of `amount` to Bob, cancellable for `window` seconds from `T0`.
    fn create_req(amount: Amount, window: u64, salt: u8) -> (NodeRpcRequest, Hash32) {
        let s = sign_cancellable_send(
            &crate::test_chain(),
            &ALICE,
            &addr(&BOB),
            amount,
            T0 + window,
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

    fn cancel_req(seed: &[u8; 32], send_id: &Hash32) -> NodeRpcRequest {
        let (sender, sender_pubkey, _, sig) =
            sign_cancellable_send_cancel(&crate::test_chain(), seed, send_id);
        NodeRpcRequest::CancelCancellableSend {
            send_id: *send_id,
            sender,
            sender_pubkey,
            sig,
        }
    }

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

    #[test]
    fn cancel_inside_the_window_returns_the_money_and_nothing_settles() {
        let (mut l, _) = ledger("cancel_inside");
        let (create, id) = create_req(xcr(50), 3_600, 1);
        let (ok, _, mutated) = run(&mut l, &create, T0);
        assert!(ok && mutated);
        assert_eq!(balance(&l, &ALICE), xcr(150).checked_sub(fee()).unwrap());
        assert_eq!(balance(&l, &BOB), xcr(200), "not yet Bob's");

        // The recipient sees it as pending, and so does the sender.
        match cancellable_sends_reply(&l, &addr(&BOB), &rules(), T0 + 5) {
            NodeRpcResponse::CancellableSends {
                sends,
                now_unix,
                settle_grace_secs,
            } => {
                assert_eq!(
                    sends,
                    vec![(id, addr(&ALICE), addr(&BOB), xcr(50), T0 + 3_600)]
                );
                assert_eq!((now_unix, settle_grace_secs), (T0 + 5, 300));
            }
            other => panic!("unexpected {other:?}"),
        }

        let (ok, msg, mutated) = run(&mut l, &cancel_req(&ALICE, &id), T0 + 3_599);
        assert!(ok && mutated, "{msg}");
        assert_eq!(balance(&l, &ALICE), xcr(200).checked_sub(fee()).unwrap());
        // Cancelling again is an idempotent no-op; settling later moves nothing.
        let (ok, _, mutated) = run(&mut l, &cancel_req(&ALICE, &id), T0 + 3_599);
        assert!(ok && !mutated);
        assert_eq!(
            settle_due_cancellable_sends(&mut l, &rules(), T0 + 99_999).unwrap(),
            0
        );
        assert_eq!(balance(&l, &BOB), xcr(200));
        assert_eq!(l.cancellable_sends[&id].status, CANCELLABLE_CANCELLED);
        assert_eq!(
            l.total_live_accounted_bits(),
            (xcr(600).checked_sub(fee()).unwrap()).bits() as u128
        );
    }

    #[test]
    fn after_the_window_cancel_is_refused_and_the_send_settles_to_the_recipient() {
        let (mut l, _) = ledger("after_window");
        let (create, id) = create_req(xcr(70), 600, 2);
        assert!(run(&mut l, &create, T0).0);

        // From a wallet, the deadline is exact.
        let (ok, msg, _) = run(&mut l, &cancel_req(&ALICE, &id), T0 + 600);
        assert!(!ok && msg.contains("window has ended"), "{msg}");
        // Inside the grace it is not settled yet...
        assert_eq!(
            settle_due_cancellable_sends(&mut l, &rules(), T0 + 899).unwrap(),
            0
        );
        assert_eq!(balance(&l, &BOB), xcr(200));
        // ...and from the end of the grace it is, exactly once.
        assert_eq!(
            settle_due_cancellable_sends(&mut l, &rules(), T0 + 900).unwrap(),
            1
        );
        assert_eq!(
            settle_due_cancellable_sends(&mut l, &rules(), T0 + 901).unwrap(),
            0
        );
        assert_eq!(balance(&l, &BOB), xcr(270));
        assert!(
            l.spent_nullifiers
                .contains(&cancellable_send_settle_id(&id))
        );
        // A late cancel can no longer touch it.
        let (ok, msg, _) = run(&mut l, &cancel_req(&ALICE, &id), T0 + 901);
        assert!(!ok && msg.contains("final"), "{msg}");
        assert_eq!(balance(&l, &BOB), xcr(270));
    }

    #[test]
    fn nobody_but_the_sender_can_cancel() {
        let (mut l, _) = ledger("only_sender");
        let (create, id) = create_req(xcr(10), 3_600, 3);
        assert!(run(&mut l, &create, T0).0);
        for seed in [BOB, MALLORY] {
            let (ok, msg, _) = run(&mut l, &cancel_req(&seed, &id), T0 + 1);
            assert!(!ok && msg.contains("only the sender"), "{msg}");
        }
        // Claiming to be Alice without her key fails the signature check.
        let NodeRpcRequest::CancelCancellableSend {
            sender_pubkey, sig, ..
        } = cancel_req(&MALLORY, &id)
        else {
            unreachable!()
        };
        let forged = NodeRpcRequest::CancelCancellableSend {
            send_id: id,
            sender: addr(&ALICE),
            sender_pubkey,
            sig,
        };
        let (ok, msg, _) = run(&mut l, &forged, T0 + 1);
        assert!(!ok && msg.contains("signature"), "{msg}");
        assert!(l.cancellable_sends[&id].is_pending());
    }

    #[test]
    fn creation_checks_window_recipient_balance_and_replays() {
        let (mut l, _) = ledger("create_checks");
        let (short, _) = create_req(xcr(1), 299, 4);
        let (ok, msg, _) = run(&mut l, &short, T0);
        assert!(!ok && msg.contains("shorter"), "{msg}");
        let (long, _) = create_req(xcr(1), 86_400 + 301, 5);
        let (ok, msg, _) = run(&mut l, &long, T0);
        assert!(!ok && msg.contains("longer"), "{msg}");

        let (too_much, _) = create_req(xcr(201), 3_600, 6);
        let (ok, msg, _) = run(&mut l, &too_much, T0);
        assert!(!ok && msg.contains("insufficient"), "{msg}");

        let stranger = Address::from_bytes([0x99; 32]);
        let s = sign_cancellable_send(
            &crate::test_chain(),
            &ALICE,
            &stranger,
            xcr(1),
            T0 + 3_600,
            fee(),
            [7; 16],
        )
        .unwrap();
        let to_stranger = NodeRpcRequest::CreateCancellableSend {
            send_id: s.send_id,
            sender: s.sender,
            sender_pubkey: s.sender_pubkey,
            recipient: s.recipient,
            amount: s.amount,
            cancel_until_unix: s.cancel_until_unix,
            fee: s.fee,
            salt: s.salt,
            sig: s.sig,
        };
        let (ok, msg, _) = run(&mut l, &to_stranger, T0);
        assert!(!ok && msg.contains("no Pocket"), "{msg}");

        // A replay takes the money once.
        let (create, _) = create_req(xcr(5), 3_600, 8);
        assert!(run(&mut l, &create, T0).2);
        let (ok, _, mutated) = run(&mut l, &create, T0 + 1);
        assert!(ok && !mutated);
        assert_eq!(balance(&l, &ALICE), xcr(195).checked_sub(fee()).unwrap());
    }

    /// The race between a cancel and the settlement. Nodes run a cancel at the time of the seal
    /// that lists it and settle at a seal's time too, so two nodes given the same operations at
    /// the same times end the same way: cancelled if the cancel's seal is dated inside the
    /// window, settled if it is not. No node ever applies both.
    #[test]
    fn cancel_and_settle_race_ends_the_same_way_on_every_node_and_never_both() {
        let (create, id) = create_req(xcr(80), 600, 9);
        let cancel = cancel_req(&ALICE, &id);

        // A cancel sealed in the last second of the window wins on every node.
        let (mut a, _) = ledger("race_a");
        let (mut b, _) = ledger("race_b");
        for node in [&mut a, &mut b] {
            assert!(run(node, &create, T0).0);
            assert!(run(node, &cancel, T0 + 599).0);
            assert_eq!(
                settle_due_cancellable_sends(node, &rules(), T0 + 900).unwrap(),
                0
            );
            assert_eq!(balance(node, &ALICE), xcr(200).checked_sub(fee()).unwrap());
            assert_eq!(balance(node, &BOB), xcr(200));
        }
        assert_eq!(a.state_merkle_root(), b.state_merkle_root());

        // A cancel sealed at the deadline is too late on every node, whenever it was sent; the
        // send then settles, and a cancel after that finds it final.
        let (mut c, _) = ledger("race_c");
        let (mut d, _) = ledger("race_d");
        for node in [&mut c, &mut d] {
            assert!(run(node, &create, T0).0);
            let (ok, msg, mutated) = run(node, &cancel, T0 + 600);
            assert!(!ok && !mutated && msg.contains("final"), "{msg}");
            assert_eq!(
                settle_due_cancellable_sends(node, &rules(), T0 + 900).unwrap(),
                1
            );
            let (ok, msg, _) = run(node, &cancel, T0 + 900);
            assert!(!ok && msg.contains("final"), "{msg}");
            assert_eq!(balance(node, &BOB), xcr(280));
            assert_eq!(balance(node, &ALICE), xcr(120).checked_sub(fee()).unwrap());
            assert_eq!(node.cancellable_sends[&id].status, CANCELLABLE_SETTLED);
        }
        assert_eq!(c.state_merkle_root(), d.state_merkle_root());
    }

    #[test]
    fn a_pending_send_survives_a_restart_and_can_still_be_cancelled() {
        let (mut l, path) = ledger("restart");
        let (create, id) = create_req(xcr(25), 3_600, 10);
        assert!(run(&mut l, &create, T0).0);
        let root = l.state_merkle_root();
        drop(l);

        let mut l = PersistentLedger::open(&path).unwrap();
        assert_eq!(l.state_merkle_root(), root);
        assert!(l.cancellable_sends[&id].is_pending());
        assert!(run(&mut l, &cancel_req(&ALICE, &id), T0 + 60).0);
        drop(l);

        let l = PersistentLedger::open(&path).unwrap();
        assert_eq!(l.cancellable_sends[&id].status, CANCELLABLE_CANCELLED);
        assert_eq!(balance(&l, &ALICE), xcr(200).checked_sub(fee()).unwrap());
    }
}
