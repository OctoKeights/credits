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

//! **Cancellable sends** on the node (`xcr_sdk::cancellable_sends` has the wallet side).
//!
//! A sender may put a cancel window on a payment. The node:
//!
//! 1. **Creates** it ([`NodeRpcRequest::CreateCancellableSend`]): checks the sender's signature
//!    over the send id, that the deadline is inside the network's limits
//!    ([`xcr_consensus::CancelWindowRules`]) by its own clock, and that the recipient has a
//!    Pocket; then takes the amount and the ordinary fee from the sender. The money is now held
//!    by the ledger: no longer the sender's, not yet the recipient's.
//! 2. **Cancels** it only before the deadline, and only with the sender's own signature
//!    ([`NodeRpcRequest::CancelCancellableSend`]) or that of the co-pilot the sender had when
//!    the send was made ([`NodeRpcRequest::CopilotCancelSend`], `crate::cancel_copilot`).
//!    Either way the sender gets the amount back, and nobody else gets anything.
//! 3. **Settles** it once the deadline and the grace after it have passed
//!    ([`settle_due_cancellable_sends`]); the recipient gets the amount and it is final. This
//!    is not a transaction and nobody signs it: every node does it when it applies the first
//!    seal dated at or after that moment.
//!
//! **Why cancel and settle can never both happen.** A send's record ends exactly once: the
//! first ending recorded wins, and a record that is no longer pending never changes again. A
//! cancel is a contract operation, so it runs at the time of the seal that lists it, and a
//! settlement happens at a seal's time too (`docs/CONSENSUS_PONC.md` §4.2.1). Every node sees
//! the same seals, so every node ends each send the same way; no node's own clock is involved.
//! A cancel must reach a seal dated before the deadline, so a sender who waits until the last
//! minute of the window may be too late.
//!
//! **Nobody but the sender and their co-pilot can cancel**, and a cancel only ever returns the
//! money to the sender. When a send is created the node stores on it the co-pilot the sender
//! had registered at that seal's time (`copilot_at_creation`, none for most senders); that key
//! and the sender's own are the only two that can cancel it, whatever is registered later.
//! Nobody can hold, freeze or redirect a send: there is no other key, role or vote that
//! touches it. After the window it is final.

use std::io;
use std::time::{SystemTime, UNIX_EPOCH};
use xcr_types::ChainDomain;

use xcr_consensus::ProtocolRules;
use xcr_contracts::cancel_copilot::effective_copilot;
use xcr_contracts::cancellable_sends::{
    cancellable_send_cancel_id, cancellable_send_id, cancellable_send_settle_id,
};
use xcr_contracts::held_payments_and_drops::verify_gift_or_burn_sig;
use xcr_net::{MAX_CANCELLABLE_SENDS_REPLY, NodeRpcRequest, NodeRpcResponse};
use xcr_storage::{
    CANCELLABLE_CANCELLED, CANCELLABLE_PENDING, CANCELLABLE_SETTLED, PersistentLedger,
    StoredCancellableSend, WalRecord,
};
use xcr_types::{Address, Amount, Hash32};

/// Seconds since 1970 by this node's clock.
pub fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Handles [`NodeRpcRequest::CreateCancellableSend`], [`NodeRpcRequest::CancelCancellableSend`],
/// [`NodeRpcRequest::RegisterCopilot`] and [`NodeRpcRequest::CopilotCancelSend`] at `now_unix`,
/// the time of the seal that runs the operation. Returns `(response, newly_mutated)`.
pub fn execute_cancellable_send_rpc(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    match req {
        NodeRpcRequest::CreateCancellableSend { .. } => {
            create(chain, req, ledger, unsettled_fee_bits, rules, now_unix)
        }
        NodeRpcRequest::CancelCancellableSend { .. } => cancel(chain, req, ledger, now_unix),
        NodeRpcRequest::RegisterCopilot { .. } => {
            crate::cancel_copilot::register(chain, req, ledger, unsettled_fee_bits, rules, now_unix)
        }
        NodeRpcRequest::CopilotCancelSend { .. } => {
            crate::cancel_copilot::cancel(chain, req, ledger, now_unix)
        }
        _ => Ok((
            NodeRpcResponse::Error("not a cancellable send request".to_owned()),
            false,
        )),
    }
}

pub(crate) fn receipt(
    ledger: &PersistentLedger,
    id: Hash32,
    amount: Amount,
    message: String,
) -> NodeRpcResponse {
    NodeRpcResponse::ContractReceipt {
        accepted: true,
        contract_id: id,
        amount,
        new_state_root: ledger.state_merkle_root(),
        message,
    }
}

pub(crate) fn reject(
    ledger: &PersistentLedger,
    id: Hash32,
    msg: &str,
) -> io::Result<(NodeRpcResponse, bool)> {
    Ok((
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            contract_id: id,
            amount: Amount::ZERO,
            new_state_root: ledger.state_merkle_root(),
            message: format!("rejected: {msg}"),
        },
        false,
    ))
}

fn create(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    let NodeRpcRequest::CreateCancellableSend {
        send_id,
        sender,
        sender_pubkey,
        recipient,
        amount,
        cancel_until_unix,
        fee,
        salt,
        sig,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    let id = *send_id;
    if ledger.spent_nullifiers.contains(&id) {
        return Ok((
            receipt(
                ledger,
                id,
                *amount,
                "cancellable send already recorded".to_owned(),
            ),
            false,
        ));
    }
    let expected = cancellable_send_id(
        chain,
        sender,
        recipient,
        *amount,
        *cancel_until_unix,
        *fee,
        salt,
    );
    if expected != id || !verify_gift_or_burn_sig(sender_pubkey, sender, &id, sig) {
        return reject(ledger, id, "invalid cancellable send signature");
    }
    if amount.is_zero() {
        return reject(ledger, id, "a cancellable send must move more than 0 XCR");
    }
    if *fee < Amount::from_bits(rules.min_base_fee_bits) {
        return reject(ledger, id, "fee below the network minimum");
    }
    if sender == recipient {
        return reject(ledger, id, "sender and recipient are the same");
    }
    // The deadline is checked against this node's clock, allowing the grace for clock
    // differences. A peer only checks the upper limit: time only moves forward, so a send this
    // node accepted is never too long for a peer that sees it later, while a peer that sees it
    // late would wrongly find it too short.
    let w = rules.cancel_window;
    if *cancel_until_unix > now_unix.saturating_add(w.max_secs + w.settle_grace_secs) {
        return reject(ledger, id, "cancel window longer than this network allows");
    }
    if cancel_until_unix.saturating_add(w.settle_grace_secs) < now_unix.saturating_add(w.min_secs) {
        return reject(ledger, id, "cancel window shorter than this network allows");
    }
    if !ledger.pockets.contains_key(recipient) {
        return reject(
            ledger,
            id,
            "the recipient has no Pocket yet (send a held payment instead)",
        );
    }
    if let Err(e) = ledger.check_deposit_filter_allowed(sender, recipient, *amount) {
        return reject(ledger, id, e);
    }
    let Some(total) = amount.checked_add(*fee) else {
        return reject(ledger, id, "amount overflow");
    };
    let Some(balance) = ledger.pockets.get(sender).map(|p| p.state.balance) else {
        return reject(ledger, id, "sender Pocket not found");
    };
    let Some(new_balance) = balance.checked_sub(total) else {
        return reject(ledger, id, "insufficient balance");
    };

    // The co-pilot the sender has at this seal's time is fixed on the send: a co-pilot
    // registered later has no say over it, and removing this one later does not take its say
    // away.
    let copilot_at_creation = effective_copilot(ledger.copilot_record(sender).as_ref(), now_unix);

    let split = crate::charge_split(rules.supply_floor_bps, *fee);
    crate::add_unsettled_fee(unsettled_fee_bits, &split);
    ledger.append_nosync(WalRecord::UpsertCancellableSend {
        tx_id: id,
        send: StoredCancellableSend {
            send_id: id,
            sender: *sender,
            recipient: *recipient,
            amount: *amount,
            cancel_until_unix: *cancel_until_unix,
            status: CANCELLABLE_PENDING,
            copilot_at_creation,
        },
        pocket_updates: vec![(*sender, new_balance)],
        fee_burned: split.burned,
    })?;
    ledger.flush_wal()?;
    Ok((
        receipt(
            ledger,
            id,
            *amount,
            format!(
                "sent {} to {}: you can cancel for {} s; after that it settles and is final",
                amount.format_symbolic(),
                recipient.short_hex(),
                cancel_until_unix.saturating_sub(now_unix)
            ),
        ),
        true,
    ))
}

fn cancel(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    let NodeRpcRequest::CancelCancellableSend {
        send_id,
        sender,
        sender_pubkey,
        sig,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    let cancel_id = cancellable_send_cancel_id(chain, send_id, sender);
    if ledger.spent_nullifiers.contains(&cancel_id) {
        return Ok((
            receipt(
                ledger,
                *send_id,
                Amount::ZERO,
                "already cancelled".to_owned(),
            ),
            false,
        ));
    }
    if !verify_gift_or_burn_sig(sender_pubkey, sender, &cancel_id, sig) {
        return reject(ledger, *send_id, "invalid cancel signature");
    }
    let Some(send) = ledger.cancellable_sends.get(send_id).cloned() else {
        return reject(ledger, *send_id, "no such cancellable send");
    };
    if send.sender != *sender {
        return reject(ledger, *send_id, "only the sender can cancel a payment");
    }
    match send.status {
        CANCELLABLE_SETTLED => {
            return reject(ledger, *send_id, "already settled: the payment is final");
        }
        CANCELLABLE_CANCELLED => return reject(ledger, *send_id, "already cancelled"),
        _ => {}
    }
    let deadline = send.cancel_until_unix;
    if now_unix >= deadline {
        return reject(
            ledger,
            *send_id,
            "the cancel window has ended: the payment is final",
        );
    }
    let amount = send.amount;
    refund_to_sender(
        chain,
        ledger,
        send,
        None,
        format!(
            "cancelled: {} is back in your Pocket",
            amount.format_symbolic()
        ),
    )
}

/// Ends a pending send as cancelled and pays its amount back to its sender. Every cancel goes
/// through here, the sender's own and their co-pilot's, so there is one place that decides
/// where a cancelled send's money goes: the Pocket of `send.sender`, read from the ledger's own
/// record, and nowhere else. A cancel takes no fee.
///
/// The cancel is recorded under the send's cancel id (`cancellable_send_cancel_id`), whoever
/// cancelled: that id on the ledger means "this send ended cancelled", and it is what a wallet
/// looks for to learn how a send ended. `also_spent` is a second id to mark as used with it:
/// the id a co-pilot signed.
///
/// The caller has checked who is cancelling, that the send is still pending and that the
/// window is open.
pub(crate) fn refund_to_sender(
    chain: &ChainDomain,
    ledger: &mut PersistentLedger,
    send: StoredCancellableSend,
    also_spent: Option<Hash32>,
    message: String,
) -> io::Result<(NodeRpcResponse, bool)> {
    let send_id = send.send_id;
    let sender = send.sender;
    let amount = send.amount;
    let cancel_id = cancellable_send_cancel_id(chain, &send_id, &sender);
    let Some(balance) = ledger.pockets.get(&sender).map(|p| p.state.balance) else {
        return reject(ledger, send_id, "sender Pocket not found");
    };
    let Some(refunded) = balance.checked_add(amount) else {
        return reject(ledger, send_id, "amount overflow");
    };
    ledger.append_nosync(WalRecord::UpsertCancellableSend {
        tx_id: cancel_id,
        send: StoredCancellableSend {
            status: CANCELLABLE_CANCELLED,
            ..send
        },
        pocket_updates: vec![(sender, refunded)],
        fee_burned: Amount::ZERO,
    })?;
    if let Some(id) = also_spent {
        ledger.append_nosync(WalRecord::RecordSpentNullifiers {
            nullifiers: vec![id],
        })?;
    }
    ledger.flush_wal()?;
    Ok((receipt(ledger, send_id, amount, message), true))
}

/// Settles every pending send whose deadline and grace have passed at `now_unix`: the recipient
/// gets the amount and it is final. Returns how many settled. A send whose recipient has no
/// Pocket on this node (archived since) waits, still pending, until it has one; it can no
/// longer be cancelled either way.
pub fn settle_due_cancellable_sends(
    ledger: &mut PersistentLedger,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<usize> {
    let due = ledger.cancellable_sends_due(now_unix, rules.cancel_window.settle_grace_secs);
    let mut settled = 0;
    for send_id in due {
        let Some(send) = ledger.cancellable_sends.get(&send_id).cloned() else {
            continue;
        };
        let Some(balance) = ledger.pockets.get(&send.recipient).map(|p| p.state.balance) else {
            continue;
        };
        let Some(credited) = balance.checked_add(send.amount) else {
            continue;
        };
        let recipient = send.recipient;
        ledger.append_nosync(WalRecord::UpsertCancellableSend {
            tx_id: cancellable_send_settle_id(&send_id),
            send: StoredCancellableSend {
                status: CANCELLABLE_SETTLED,
                ..send
            },
            pocket_updates: vec![(recipient, credited)],
            fee_burned: Amount::ZERO,
        })?;
        settled += 1;
    }
    if settled > 0 {
        ledger.flush_wal()?;
    }
    Ok(settled)
}

/// The reply to [`NodeRpcRequest::GetCancellableSends`]: pending sends from or to `address`.
pub fn cancellable_sends_reply(
    ledger: &PersistentLedger,
    address: &Address,
    rules: &ProtocolRules,
    now_unix: u64,
) -> NodeRpcResponse {
    let sends = ledger
        .pending_cancellable_sends_for(address)
        .into_iter()
        .take(MAX_CANCELLABLE_SENDS_REPLY)
        .map(|s| {
            (
                s.send_id,
                s.sender,
                s.recipient,
                s.amount,
                s.cancel_until_unix,
            )
        })
        .collect();
    NodeRpcResponse::CancellableSends {
        now_unix,
        settle_grace_secs: rules.cancel_window.settle_grace_secs,
        sends,
    }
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
