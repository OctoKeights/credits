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

//! **Cancellable sends** held by the ledger (`xcr_sdk::cancellable_sends`).
//!
//! A pending send has left the sender's Pocket and is not yet the recipient's: it is counted
//! with contract-locked money, and its leaf is in the state root. It ends exactly once, as
//! either [`CANCELLABLE_CANCELLED`] (the sender got it back) or [`CANCELLABLE_SETTLED`] (the
//! recipient got it). A record that is no longer pending never changes again, so a node can
//! never apply both endings to one send.
//!
//! Every change is one WAL record (`UpsertCancellableSend`, tag 44) carrying the send's new
//! state and the Pocket balances it moved.

use std::collections::BTreeMap;

use xcr_codec::struct_codec;
use xcr_contracts::wire::{Addr, Amt, Hash, Opt, Pubkey, U64};
use xcr_crypto::{PublicKey, domain_hash};
use xcr_types::{Address, Amount, Hash32};

use crate::radix_merkle::RadixMerkleSet;
use crate::wal_fields::AtMost;
use crate::{PersistentLedger, WalRecord};

/// Inside its window, or past it and waiting to settle.
pub const CANCELLABLE_PENDING: u8 = 0;
/// Final: the recipient has it.
pub const CANCELLABLE_SETTLED: u8 = 1;
/// The sender cancelled inside the window and got it back.
pub const CANCELLABLE_CANCELLED: u8 = 2;

/// A cancellable send as the ledger keeps it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredCancellableSend {
    pub send_id: Hash32,
    pub sender: Address,
    pub recipient: Address,
    pub amount: Amount,
    /// The sender may cancel before this time; it settles `settle_grace_secs` after it.
    pub cancel_until_unix: u64,
    /// [`CANCELLABLE_PENDING`], [`CANCELLABLE_SETTLED`] or [`CANCELLABLE_CANCELLED`].
    pub status: u8,
    /// The sender's co-pilot in force at the seal that created the send
    /// (`xcr_contracts::cancel_copilot`). Only this key, besides the sender, may cancel the
    /// send, whatever the sender registers later. It never changes once the send is made.
    pub copilot_at_creation: Option<PublicKey>,
}

impl StoredCancellableSend {
    pub const fn is_pending(&self) -> bool {
        self.status == CANCELLABLE_PENDING
    }
}

struct_codec! {
    /// A send as a log record stores it. A status past [`CANCELLABLE_CANCELLED`] is refused.
    pub(crate) CancellableSend for StoredCancellableSend {
        send_id: Hash, sender: Addr, recipient: Addr, amount: Amt, cancel_until_unix: U64,
        status: AtMost(CANCELLABLE_CANCELLED), copilot_at_creation: Opt(Pubkey),
    }
}

/// A pending send's leaf in the state root. Settled and cancelled sends have none.
///
/// A send with no co-pilot keeps the leaf it had before co-pilots existed. A send with one
/// has a leaf under its own domain that also covers the co-pilot's key, so nodes that disagree
/// about who may cancel a send disagree about the state root.
pub(crate) fn leaf_hash(send: &StoredCancellableSend) -> Hash32 {
    let amount = send.amount.bits().to_le_bytes();
    let until = send.cancel_until_unix.to_le_bytes();
    match &send.copilot_at_creation {
        None => domain_hash(
            "XCR.STATE.CANCELLABLE_SEND.V1",
            &[
                send.send_id.as_bytes(),
                send.sender.as_bytes(),
                send.recipient.as_bytes(),
                &amount,
                &until,
            ],
        ),
        Some(copilot) => domain_hash(
            "XCR.STATE.CANCELLABLE_SEND.WITH_COPILOT.V1",
            &[
                send.send_id.as_bytes(),
                send.sender.as_bytes(),
                send.recipient.as_bytes(),
                &amount,
                &until,
                &[copilot.scheme as u8],
                copilot.merkle_root.as_bytes(),
            ],
        ),
    }
}

/// Adds every pending send to a state tree being rebuilt; returns the money they hold.
pub(crate) fn accumulate(
    sends: &BTreeMap<Hash32, StoredCancellableSend>,
    tree: &mut RadixMerkleSet,
) -> u128 {
    let mut locked = 0u128;
    for s in sends.values().filter(|s| s.is_pending()) {
        locked += s.amount.bits() as u128;
        tree.insert(leaf_hash(s));
    }
    locked
}

impl PersistentLedger {
    /// Records a send's new state: its money stays counted as locked while it is pending.
    pub(crate) fn apply_cancellable_send_mem(
        &mut self,
        send: StoredCancellableSend,
        update_acc: bool,
    ) {
        let new_locked = if send.is_pending() {
            send.amount.bits() as u128
        } else {
            0
        };
        let new_leaf = send.is_pending().then(|| leaf_hash(&send));
        let old = self.cancellable_sends.insert(send.send_id, send);
        let old_pending = old.filter(StoredCancellableSend::is_pending);
        let old_locked = old_pending.as_ref().map_or(0, |o| o.amount.bits() as u128);
        self.locked_contracts_total_bits =
            self.locked_contracts_total_bits - old_locked + new_locked;
        if update_acc {
            let old_leaf = old_pending.as_ref().map(leaf_hash);
            self.state_tree.replace(old_leaf.as_ref(), new_leaf);
        }
    }

    /// Pending sends from or to `address`, soonest deadline first.
    pub fn pending_cancellable_sends_for(&self, address: &Address) -> Vec<&StoredCancellableSend> {
        let mut out: Vec<_> = self
            .cancellable_sends
            .values()
            .filter(|s| s.is_pending() && (s.sender == *address || s.recipient == *address))
            .collect();
        out.sort_by_key(|s| (s.cancel_until_unix, s.send_id));
        out
    }

    /// Pending sends whose window and grace are over at `now_unix`: they settle now.
    pub fn cancellable_sends_due(&self, now_unix: u64, settle_grace_secs: u64) -> Vec<Hash32> {
        self.cancellable_sends
            .values()
            .filter(|s| {
                s.is_pending() && now_unix >= s.cancel_until_unix.saturating_add(settle_grace_secs)
            })
            .map(|s| s.send_id)
            .collect()
    }

    /// Snapshot records for every pending send, anchored to an already-spent id.
    pub(crate) fn cancellable_send_snapshot(&self, anchor_tx: Hash32) -> Vec<WalRecord> {
        self.cancellable_sends
            .values()
            .filter(|s| s.is_pending())
            .map(|s| WalRecord::UpsertCancellableSend {
                tx_id: anchor_tx,
                send: s.clone(),
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::{Keypair, SignatureScheme};
    use xcr_types::{EpochId, PocketState};

    fn xcr(n: u64) -> Amount {
        Amount::from_credits(n).unwrap()
    }

    fn temp_wal(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("xcr_cs_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("ledger.wal")
    }

    fn funded_ledger(path: &std::path::Path) -> (PersistentLedger, Address, Address) {
        let mut ledger = PersistentLedger::open(path).unwrap();
        ledger
            .append(WalRecord::RecordEpochSettlement {
                epoch: EpochId(1),
                minted_emission: xcr(300),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: Vec::new(),
            })
            .unwrap();
        let mut addrs = Vec::new();
        for (seed, credits) in [([1u8; 32], 200u64), ([2u8; 32], 100)] {
            let kp = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, seed);
            ledger
                .append(WalRecord::UpsertPocket {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    state: PocketState::new(xcr(credits), xcr(500)),
                })
                .unwrap();
            addrs.push(kp.address());
        }
        (ledger, addrs[0], addrs[1])
    }

    fn send(sender: Address, recipient: Address, status: u8) -> StoredCancellableSend {
        StoredCancellableSend {
            send_id: Hash32::from_bytes([0x5e; 32]),
            sender,
            recipient,
            amount: xcr(40),
            cancel_until_unix: 1_900_000_000,
            status,
            copilot_at_creation: None,
        }
    }

    #[test]
    fn record_round_trips_and_rejects_unknown_status() {
        let rec = WalRecord::UpsertCancellableSend {
            tx_id: Hash32::from_bytes([1; 32]),
            send: send(
                Address::from_bytes([2; 32]),
                Address::from_bytes([3; 32]),
                2,
            ),
            pocket_updates: vec![(Address::from_bytes([2; 32]), xcr(7))],
            fee_burned: Amount::from_bits(3),
        };
        let mut out = Vec::new();
        let tag = rec.encode_payload_into(&mut out);
        assert_eq!(tag, 44);
        assert_eq!(out.len(), rec.payload_size_hint());
        assert_eq!(WalRecord::decode(tag, &out), Some(rec));
        out[144] = 3;
        assert_eq!(WalRecord::decode(tag, &out), None);
        assert!(super::super::is_known_wal_tag(44));
    }

    /// A pending send keeps its money counted and its leaf in the state root; settling moves it
    /// to the recipient. Reopening (WAL replay) and compaction give the same root and totals.
    #[test]
    fn pending_send_survives_restart_and_compaction_then_settles() {
        let path = temp_wal("restart");
        let (mut ledger, alice, bob) = funded_ledger(&path);
        let before = ledger.total_live_accounted_bits();
        let fee = Amount::from_bits(10);

        let pending = send(alice, bob, CANCELLABLE_PENDING);
        ledger
            .append(WalRecord::UpsertCancellableSend {
                tx_id: pending.send_id,
                send: pending.clone(),
                pocket_updates: vec![(alice, xcr(160).checked_sub(fee).unwrap())],
                fee_burned: fee,
            })
            .unwrap();
        assert_eq!(
            ledger.total_live_accounted_bits(),
            before - fee.bits() as u128
        );
        let root = ledger.state_merkle_root();
        assert_eq!(ledger.pending_cancellable_sends_for(&bob).len(), 1);
        assert_eq!(ledger.pending_cancellable_sends_for(&alice).len(), 1);
        assert!(ledger.cancellable_sends_due(1_900_000_001, 300).is_empty());
        assert_eq!(
            ledger.cancellable_sends_due(1_900_000_300, 300),
            vec![pending.send_id]
        );
        drop(ledger);

        let mut ledger = PersistentLedger::open(&path).unwrap();
        assert_eq!(ledger.state_merkle_root(), root);
        assert_eq!(ledger.cancellable_sends[&pending.send_id], pending);
        ledger.compact_checkpoint().unwrap();
        drop(ledger);
        let mut ledger = PersistentLedger::open(&path).unwrap();
        assert_eq!(ledger.state_merkle_root(), root);
        assert_eq!(
            ledger.total_live_accounted_bits(),
            before - fee.bits() as u128
        );
        assert!(ledger.cancellable_sends[&pending.send_id].is_pending());

        let settled = StoredCancellableSend {
            status: CANCELLABLE_SETTLED,
            ..pending.clone()
        };
        let bob_bal = ledger.pockets[&bob].state.balance;
        ledger
            .append(WalRecord::UpsertCancellableSend {
                tx_id: Hash32::from_bytes([0x77; 32]),
                send: settled,
                pocket_updates: vec![(bob, bob_bal.checked_add(xcr(40)).unwrap())],
                fee_burned: Amount::ZERO,
            })
            .unwrap();
        assert_eq!(ledger.pockets[&bob].state.balance, xcr(140));
        assert_eq!(
            ledger.total_live_accounted_bits(),
            before - fee.bits() as u128
        );
        assert!(ledger.pending_cancellable_sends_for(&bob).is_empty());
        let settled_root = ledger.state_merkle_root();
        assert_ne!(settled_root, root);
        drop(ledger);

        let mut ledger = PersistentLedger::open(&path).unwrap();
        assert_eq!(ledger.state_merkle_root(), settled_root);
        assert_eq!(ledger.prune_closed_contracts(0, 0), 1);
        assert!(ledger.cancellable_sends.is_empty());
        assert_eq!(ledger.state_merkle_root(), settled_root);
    }
}
