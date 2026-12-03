// SPDX-License-Identifier: Apache-2.0

//! **Cancellable sends** on the node (`xcr_sdk::cancellable_sends` has the wallet side).
//!
//! A sender may put a cancel window on a payment. The node:
//!
//! 1. **Creates** it ([`NodeRpcRequest::CreateCancellableSend`]): checks the sender's signature
//!    over the send id, that the deadline is inside the network's limits
//!    ([`xcr_consensus::CancelWindowRules`]) by its own clock, and that the recipient has a
//!    Pocket; then takes the amount and the ordinary fee from the sender. The money is now held
//!    by the ledger: no longer the sender's, not yet the recipient's.
//! 2. **Cancels** it ([`NodeRpcRequest::CancelCancellableSend`]) only with the sender's own
//!    signature and only before the deadline; the sender gets the amount back. A node taking a
//!    cancel from a peer allows the grace after the deadline, since the peer accepted it by its
//!    own clock and gossip takes a moment.
//! 3. **Settles** it by itself once the deadline and the grace after it have passed
//!    ([`settle_due_cancellable_sends`]); the recipient gets the amount and it is final. This
//!    is not a transaction and nobody signs it: every node does it on its own clock.
//!
//! **Why cancel and settle can never both happen.** A send's record ends exactly once: the
//! first ending recorded wins, and a record that is no longer pending never changes again. And
//! the two endings live in separate times: a node accepts a cancel from a wallet only before the
//! deadline `T`, from a peer only before `T + grace`, and settles only from `T + grace`. As long
//! as nodes' clocks and gossip are within the grace (5 minutes on public networks), a cancel
//! accepted anywhere reaches every node before any node settles, so all nodes end the same way.
//!
//! **Nobody but the sender can cancel**, and nobody can hold, freeze or reverse a send: there is
//! no other key, role or vote that touches it. After the window it is final.

use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use xcr_consensus::ProtocolRules;
use xcr_net::{MAX_CANCELLABLE_SENDS_REPLY, NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::cancellable_sends::{
    cancellable_send_cancel_id, cancellable_send_id, cancellable_send_settle_id,
};
use xcr_sdk::verify_gift_or_burn_sig;
use xcr_storage::{
    CANCELLABLE_CANCELLED, CANCELLABLE_PENDING, CANCELLABLE_SETTLED, PersistentLedger,
    StoredCancellableSend, WalRecord,
};
use xcr_types::{Address, Amount, FeeSplit, Hash32};

/// Seconds since 1970 by this node's clock.
pub fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Handles [`NodeRpcRequest::CreateCancellableSend`] and
/// [`NodeRpcRequest::CancelCancellableSend`] at `now_unix`. Returns `(response, newly_mutated)`;
/// a mutation is gossiped to peers.
pub fn execute_cancellable_send_rpc(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    from_p2p_gossip: bool,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    match req {
        NodeRpcRequest::CreateCancellableSend { .. } => create(
            req,
            ledger,
            unsettled_fee_bits,
            from_p2p_gossip,
            rules,
            now_unix,
        ),
        NodeRpcRequest::CancelCancellableSend { .. } => {
            cancel(req, ledger, from_p2p_gossip, rules, now_unix)
        }
        _ => Ok((
            NodeRpcResponse::Error("not a cancellable send request".to_owned()),
            false,
        )),
    }
}

fn receipt(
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

fn reject(ledger: &PersistentLedger, id: Hash32, msg: &str) -> io::Result<(NodeRpcResponse, bool)> {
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
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    from_p2p_gossip: bool,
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
    let expected = cancellable_send_id(sender, recipient, *amount, *cancel_until_unix, *fee, salt);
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
    if !from_p2p_gossip
        && cancel_until_unix.saturating_add(w.settle_grace_secs)
            < now_unix.saturating_add(w.min_secs)
    {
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

    let split = FeeSplit::compute(*fee);
    *unsettled_fee_bits = unsettled_fee_bits.saturating_add(split.worker_reward.bits() as i64);
    ledger.append_nosync(WalRecord::UpsertCancellableSend {
        tx_id: id,
        send: StoredCancellableSend {
            send_id: id,
            sender: *sender,
            recipient: *recipient,
            amount: *amount,
            cancel_until_unix: *cancel_until_unix,
            status: CANCELLABLE_PENDING,
        },
        pocket_updates: vec![(*sender, new_balance)],
        fee_burned: split.burned,
    })?;
    if !from_p2p_gossip {
        ledger.flush_wal()?;
    }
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
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    from_p2p_gossip: bool,
    rules: &ProtocolRules,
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
    let cancel_id = cancellable_send_cancel_id(send_id, sender);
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
    let deadline = if from_p2p_gossip {
        send.cancel_until_unix
            .saturating_add(rules.cancel_window.settle_grace_secs)
    } else {
        send.cancel_until_unix
    };
    if now_unix >= deadline {
        return reject(
            ledger,
            *send_id,
            "the cancel window has ended: the payment is final",
        );
    }
    let Some(balance) = ledger.pockets.get(sender).map(|p| p.state.balance) else {
        return reject(ledger, *send_id, "sender Pocket not found");
    };
    let Some(refunded) = balance.checked_add(send.amount) else {
        return reject(ledger, *send_id, "amount overflow");
    };
    let amount = send.amount;
    ledger.append_nosync(WalRecord::UpsertCancellableSend {
        tx_id: cancel_id,
        send: StoredCancellableSend {
            status: CANCELLABLE_CANCELLED,
            ..send
        },
        pocket_updates: vec![(*sender, refunded)],
        fee_burned: Amount::ZERO,
    })?;
    if !from_p2p_gossip {
        ledger.flush_wal()?;
    }
    Ok((
        receipt(
            ledger,
            *send_id,
            amount,
            format!(
                "cancelled: {} is back in your Pocket",
                amount.format_symbolic()
            ),
        ),
        true,
    ))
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

    use xcr_sdk::cancellable_sends::{sign_cancellable_send, sign_cancellable_send_cancel};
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
        xcr_sdk::pocket_keypair(seed).address()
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
            let kp = xcr_sdk::pocket_keypair(&seed);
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
        let s = sign_cancellable_send(&ALICE, &addr(&BOB), amount, T0 + window, fee(), [salt; 16])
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
        let (sender, sender_pubkey, _, sig) = sign_cancellable_send_cancel(seed, send_id);
        NodeRpcRequest::CancelCancellableSend {
            send_id: *send_id,
            sender,
            sender_pubkey,
            sig,
        }
    }

    fn run(
        l: &mut PersistentLedger,
        req: &NodeRpcRequest,
        gossip: bool,
        now: u64,
    ) -> (bool, String, bool) {
        let mut fees = 0i64;
        let (resp, mutated) =
            execute_cancellable_send_rpc(req, l, &mut fees, gossip, &rules(), now).unwrap();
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
        let (ok, _, mutated) = run(&mut l, &create, false, T0);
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

        let (ok, msg, mutated) = run(&mut l, &cancel_req(&ALICE, &id), false, T0 + 3_599);
        assert!(ok && mutated, "{msg}");
        assert_eq!(balance(&l, &ALICE), xcr(200).checked_sub(fee()).unwrap());
        // Cancelling again is an idempotent no-op; settling later moves nothing.
        let (ok, _, mutated) = run(&mut l, &cancel_req(&ALICE, &id), false, T0 + 3_599);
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
        assert!(run(&mut l, &create, false, T0).0);

        // From a wallet, the deadline is exact.
        let (ok, msg, _) = run(&mut l, &cancel_req(&ALICE, &id), false, T0 + 600);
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
        // A late cancel, even one gossiped by a peer, can no longer touch it.
        let (ok, msg, _) = run(&mut l, &cancel_req(&ALICE, &id), true, T0 + 901);
        assert!(!ok && msg.contains("final"), "{msg}");
        assert_eq!(balance(&l, &BOB), xcr(270));
    }

    #[test]
    fn nobody_but_the_sender_can_cancel() {
        let (mut l, _) = ledger("only_sender");
        let (create, id) = create_req(xcr(10), 3_600, 3);
        assert!(run(&mut l, &create, false, T0).0);
        for seed in [BOB, MALLORY] {
            let (ok, msg, _) = run(&mut l, &cancel_req(&seed, &id), false, T0 + 1);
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
        let (ok, msg, _) = run(&mut l, &forged, false, T0 + 1);
        assert!(!ok && msg.contains("signature"), "{msg}");
        assert!(l.cancellable_sends[&id].is_pending());
    }

    #[test]
    fn creation_checks_window_recipient_balance_and_replays() {
        let (mut l, _) = ledger("create_checks");
        let (short, _) = create_req(xcr(1), 299, 4);
        let (ok, msg, _) = run(&mut l, &short, false, T0);
        assert!(!ok && msg.contains("shorter"), "{msg}");
        // A peer that sees it later doesn't apply the lower limit (it arrived after the origin
        // checked it), but every node applies the upper one.
        let (long, _) = create_req(xcr(1), 86_400 + 301, 5);
        let (ok, msg, _) = run(&mut l, &long, true, T0);
        assert!(!ok && msg.contains("longer"), "{msg}");

        let (too_much, _) = create_req(xcr(201), 3_600, 6);
        let (ok, msg, _) = run(&mut l, &too_much, false, T0);
        assert!(!ok && msg.contains("insufficient"), "{msg}");

        let stranger = Address::from_bytes([0x99; 32]);
        let s =
            sign_cancellable_send(&ALICE, &stranger, xcr(1), T0 + 3_600, fee(), [7; 16]).unwrap();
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
        let (ok, msg, _) = run(&mut l, &to_stranger, false, T0);
        assert!(!ok && msg.contains("no Pocket"), "{msg}");

        // A replay takes the money once.
        let (create, _) = create_req(xcr(5), 3_600, 8);
        assert!(run(&mut l, &create, false, T0).2);
        let (ok, _, mutated) = run(&mut l, &create, true, T0 + 1);
        assert!(ok && !mutated);
        assert_eq!(balance(&l, &ALICE), xcr(195).checked_sub(fee()).unwrap());
    }

    /// The race. Alice cancels in the last second of the window at node A; node B gets the
    /// cancel by gossip just after the deadline, inside the grace. Both nodes then pass the
    /// settlement time. Both end with the send cancelled, the same balances and the same state
    /// root. And on a node where settlement did come first, the late cancel is refused, so no
    /// node ever applies both.
    #[test]
    fn cancel_and_settle_race_ends_the_same_way_on_every_node_and_never_both() {
        let (mut a, _) = ledger("race_a");
        let (mut b, _) = ledger("race_b");
        let (create, id) = create_req(xcr(80), 600, 9);
        assert!(run(&mut a, &create, false, T0).0);
        assert!(run(&mut b, &create, true, T0 + 1).0);
        assert_eq!(a.state_merkle_root(), b.state_merkle_root());

        let cancel = cancel_req(&ALICE, &id);
        assert!(run(&mut a, &cancel, false, T0 + 599).0);
        // Node B's clock is 2 minutes ahead: past the deadline, inside the grace.
        assert!(run(&mut b, &cancel, true, T0 + 599 + 120).0);
        for node in [&mut a, &mut b] {
            assert_eq!(
                settle_due_cancellable_sends(node, &rules(), T0 + 900).unwrap(),
                0
            );
            assert_eq!(balance(node, &ALICE), xcr(200).checked_sub(fee()).unwrap());
            assert_eq!(balance(node, &BOB), xcr(200));
        }
        assert_eq!(a.state_merkle_root(), b.state_merkle_root());

        // A node whose clock ran past the grace settles first; the cancel then finds it final.
        let (mut c, _) = ledger("race_c");
        assert!(run(&mut c, &create, true, T0 + 1).0);
        assert_eq!(
            settle_due_cancellable_sends(&mut c, &rules(), T0 + 900).unwrap(),
            1
        );
        let (ok, msg, _) = run(&mut c, &cancel, true, T0 + 900);
        assert!(!ok && msg.contains("final"), "{msg}");
        assert_eq!(balance(&c, &BOB), xcr(280));
        assert_eq!(balance(&c, &ALICE), xcr(120).checked_sub(fee()).unwrap());
        assert_eq!(c.cancellable_sends[&id].status, CANCELLABLE_SETTLED);
    }

    #[test]
    fn a_pending_send_survives_a_restart_and_can_still_be_cancelled() {
        let (mut l, path) = ledger("restart");
        let (create, id) = create_req(xcr(25), 3_600, 10);
        assert!(run(&mut l, &create, false, T0).0);
        let root = l.state_merkle_root();
        drop(l);

        let mut l = PersistentLedger::open(&path).unwrap();
        assert_eq!(l.state_merkle_root(), root);
        assert!(l.cancellable_sends[&id].is_pending());
        assert!(run(&mut l, &cancel_req(&ALICE, &id), false, T0 + 60).0);
        drop(l);

        let l = PersistentLedger::open(&path).unwrap();
        assert_eq!(l.cancellable_sends[&id].status, CANCELLABLE_CANCELLED);
        assert_eq!(balance(&l, &ALICE), xcr(200).checked_sub(fee()).unwrap());
    }
}
