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

//! The shielded pool's turnstile and money supply against a cheating client, through the node's
//! real pool handler (`docs/ZK_COMPLIANCE.md` §3): a withdrawal the pool's total cannot cover is
//! refused by every node whatever its proof, every pool operation conserves money to the bit,
//! the total survives a restart and compaction, and deposits wait for the rule that opens them.

use xcr_consensus::{NetworkProfile, ProtocolRules, RuleSchedule, SHIELDED_DEPOSITS_CLOSED};
use xcr_crypto::{Keypair, SignatureScheme};
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_stark::pool::{NoteTree, SpendingKey, create_note};
use xcr_stark::pool_air::SpendInput;
use xcr_stark::pool_tx::{Deposit, PoolTx, Withdrawal, build_pool_tx, note_from_bytes};
use xcr_storage::{PersistentLedger, WalRecord};
use xcr_types::{Address, Amount, ChainDomain, Hash32, PocketState};

use crate::pq_pool::execute_pq_pool_rpc;

const FEE: u64 = 10;
const START_BITS: u64 = 100 * xcr_types::BITS_PER_CREDIT;

/// One node: its ledger and the fees its seal has yet to settle.
struct Node {
    dir: std::path::PathBuf,
    ledger: PersistentLedger,
    fees: i64,
}

impl Node {
    fn new(name: &str, pocket: &Keypair) -> Self {
        let dir = std::env::temp_dir().join(format!("xcr_turnstile_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
        ledger
            .append(WalRecord::UpsertPocket {
                address: pocket.address(),
                public_key: pocket.public_key(),
                state: PocketState::new(
                    Amount::from_bits(START_BITS),
                    Amount::from_bits(START_BITS),
                ),
            })
            .unwrap();
        Self {
            dir,
            ledger,
            fees: 0,
        }
    }

    /// Runs `tx` through the pool handler under `rules`: whether it was accepted, and why not.
    fn submit_with(&mut self, tx: &PoolTx, rules: &ProtocolRules) -> (bool, String) {
        let req = NodeRpcRequest::PqPoolTransact {
            tx_bytes: tx.to_bytes(),
        };
        match execute_pq_pool_rpc(
            &crate::test_chain(),
            &req,
            &mut self.ledger,
            &mut self.fees,
            rules,
        )
        .unwrap()
        .unwrap()
        .0
        {
            NodeRpcResponse::ContractReceipt {
                accepted, message, ..
            } => (accepted, message),
            other => panic!("unexpected response {other:?}"),
        }
    }

    fn submit(&mut self, tx: &PoolTx) -> (bool, String) {
        self.submit_with(tx, &crate::test_genesis_rules())
    }

    /// Pocket balances, the pool, everything burned and the fees waiting for the seal: all the
    /// money there is, since these tests issue none.
    fn all_money(&self) -> u128 {
        let pockets: u128 = self
            .ledger
            .pockets
            .values()
            .map(|p| u128::from(p.state.balance.bits()))
            .sum();
        pockets
            + u128::from(self.ledger.pq_pool_balance.bits())
            + u128::from(self.ledger.total_burned.bits())
            + u128::try_from(self.fees).unwrap()
    }

    /// What a cheating client cannot change by sending a refused transaction.
    fn snapshot(&self) -> (Amount, u64, Hash32, i64) {
        (
            self.ledger.pq_pool_balance,
            self.ledger.record_count(),
            self.ledger.state_merkle_root(),
            self.fees,
        )
    }

    /// The note at `pos` for `key`, with a path against the node's note tree.
    fn input(&self, key: &SpendingKey, pos: u32) -> SpendInput {
        let mut tree = NoteTree::new();
        for n in &self.ledger.pq_pool_notes {
            tree.append(note_from_bytes(n).unwrap().cm);
        }
        let enc = note_from_bytes(&self.ledger.pq_pool_notes[pos as usize]).unwrap();
        SpendInput {
            note: key.incoming_viewing_key().decrypt(&enc).unwrap(),
            position: pos,
            path: tree.path(pos).unwrap(),
            ask: key.ask,
            nk: key.nk,
        }
    }

    fn tree_root(&self) -> xcr_stark::rpo::Digest {
        let mut tree = NoteTree::new();
        for n in &self.ledger.pq_pool_notes {
            tree.append(note_from_bytes(n).unwrap().cm);
        }
        tree.root()
    }
}

fn pocket() -> Keypair {
    Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xc1; 32])
}

fn alice() -> SpendingKey {
    SpendingKey::from_seed(&[0xc2; 32])
}

fn chain() -> ChainDomain {
    crate::test_chain()
}

/// A deposit of `amount` from `pocket` into a note for Alice worth `amount - FEE`.
fn deposit_tx(node: &Node, pocket: &mut Keypair, amount: u64, seed: u8) -> PoolTx {
    let out = create_note(&alice().address(), amount - FEE, b"", &[seed; 32]).unwrap();
    let deposit = Deposit {
        from: pocket.address(),
        amount,
        public_key: pocket.public_key(),
        signature: Vec::new(),
    };
    let mut tx = build_pool_tx(
        &chain(),
        node.tree_root(),
        &[],
        &[out],
        FEE,
        Some(deposit),
        None,
        [seed; 32],
    )
    .unwrap();
    let sig = pocket
        .sign_publishing_key_bundle(tx.tx_id(&chain()).as_bytes())
        .unwrap();
    tx.deposit.as_mut().unwrap().signature = sig.to_bytes();
    tx
}

/// Spends Alice's note at `pos`: `withdraw` to `to`, the change (if any) back to Alice.
fn spend_tx(node: &Node, pos: u32, withdraw: u64, to: Address, seed: u8) -> PoolTx {
    let input = node.input(&alice(), pos);
    let change = input.note.value - withdraw - FEE;
    let out = create_note(&alice().address(), change, b"", &[seed; 32]).unwrap();
    build_pool_tx(
        &chain(),
        node.tree_root(),
        &[input],
        &[out],
        FEE,
        None,
        (withdraw > 0).then_some(Withdrawal {
            to,
            amount: withdraw,
        }),
        [seed; 32],
    )
    .unwrap()
}

/// Proves CLAIM-PRIV-05: a withdrawal with a valid proof that the pool's total cannot cover is
/// refused by every node, changing nothing. The pool is made to hold less than its notes (as a
/// past bug, or a forged note, would leave it) by a restatement, on every node alike; the
/// totals then differ from an honest node's, and so do the state roots, so nodes that disagree
/// about the pool's total cannot certify the same seal. The same withdrawal passes on the honest
/// node, whose pool covers it.
#[test]
fn a_withdrawal_the_pool_cannot_cover_is_refused_by_every_node() {
    let mut key = pocket();
    let mut nodes: Vec<Node> = ["a", "b", "honest"]
        .iter()
        .map(|n| Node::new(&format!("cover_{n}"), &key))
        .collect();
    let dep = deposit_tx(&nodes[0], &mut key, 1_000_000, 0x10);
    for n in &mut nodes {
        assert!(n.submit(&dep).0);
        assert_eq!(n.ledger.pq_pool_balance, Amount::from_bits(1_000_000 - FEE));
    }

    // The pool on nodes a and b now holds a tenth of its one note, by the same restatement.
    let short = Amount::from_bits(100_000);
    for n in &mut nodes[..2] {
        n.ledger
            .append(WalRecord::UpsertPqPool {
                tx_id: dep.tx_id(&chain()),
                nullifiers: Vec::new(),
                notes: Vec::new(),
                roots: Vec::new(),
                frontier: Vec::new(),
                new_pool_balance: short,
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })
            .unwrap();
    }
    assert_eq!(
        nodes[0].ledger.state_merkle_root(),
        nodes[1].ledger.state_merkle_root()
    );
    assert_ne!(
        nodes[0].ledger.state_merkle_root(),
        nodes[2].ledger.state_merkle_root(),
        "the pool's total is part of the state root"
    );

    // Alice withdraws the whole note: a valid proof, a known root, unspent nullifiers.
    let to = key.address();
    let tx = spend_tx(&nodes[0], 0, 1_000_000 - 3 * FEE, to, 0x11);
    assert_eq!(tx.verify_proof(&chain()), Ok(()));
    for n in &mut nodes[..2] {
        let before = n.snapshot();
        let (accepted, msg) = n.submit(&tx);
        assert!(!accepted);
        assert!(msg.contains("turnstile"), "{msg}");
        assert_eq!(n.snapshot(), before);
        assert!(
            !n.ledger
                .spent_nullifiers
                .contains(&xcr_storage::pq_nullifier_key(
                    &xcr_stark::pool::digest_bytes(&tx.nullifiers[0])
                ))
        );
    }
    assert_eq!(nodes[0].snapshot(), nodes[1].snapshot());

    // The honest node's pool covers the same withdrawal.
    let honest = &mut nodes[2];
    let (accepted, msg) = honest.submit(&tx);
    assert!(accepted, "{msg}");
    assert_eq!(honest.ledger.pq_pool_balance, Amount::from_bits(FEE));
    for n in &nodes {
        let _ = std::fs::remove_dir_all(&n.dir);
    }
}

fn xorshift(s: &mut u64) -> u64 {
    *s ^= *s << 13;
    *s ^= *s >> 7;
    *s ^= *s << 17;
    *s
}

/// Proves CLAIM-PRIV-05: after random deposits, private transfers, withdrawals, overdrawn
/// deposits and double spends, Pocket balances plus the pool's total plus everything burned plus
/// the fees waiting for the seal equal the money there was at the start, to the bit, after every
/// step; the pool's total is the sum of the unspent notes; and a restart from the log, and again
/// after compaction, gives the same total and state root.
#[test]
fn pool_operations_conserve_money_and_the_pool_total_survives_restart() {
    let mut key = pocket();
    let mut node = Node::new("conserve", &key);
    let to = key.address();
    let start = node.all_money();
    assert_eq!(start, u128::from(START_BITS));
    // Alice's unspent notes: position and value.
    let mut notes: Vec<(u32, u64)> = Vec::new();
    let mut spent: Vec<u32> = Vec::new();
    let mut rng = 0x5eed_u64;
    let mut seed = 0x20u8;
    let mut seen = [0u32; 4];
    for step in 0..9 {
        seed += 1;
        let op = if notes.is_empty() {
            0
        } else {
            xorshift(&mut rng) % 4
        };
        let before = node.snapshot();
        match op {
            // A deposit of a random amount.
            0 => {
                let amount = 1_000 + xorshift(&mut rng) % 2_000_000;
                let tx = deposit_tx(&node, &mut key, amount, seed);
                let (ok, msg) = node.submit(&tx);
                assert!(ok, "step {step}: {msg}");
                assert_eq!(
                    node.ledger.pq_pool_balance.bits(),
                    before.0.bits() + amount - FEE,
                    "a deposit adds exactly its amount, less the fee"
                );
                let pos = node.ledger.pq_pool_notes.len() as u32 - 1;
                notes.push((pos, amount - FEE));
            }
            // A deposit of more than the Pocket holds.
            1 => {
                let held = node.ledger.pockets[&key.address()].state.balance.bits();
                let tx = deposit_tx(&node, &mut key, held + 1, seed);
                assert!(!node.submit(&tx).0, "step {step}");
                assert_eq!(node.snapshot(), before);
            }
            // A withdrawal (or, for zero, a private transfer) of part of a note.
            2 => {
                let (pos, value) = notes.remove((xorshift(&mut rng) % notes.len() as u64) as usize);
                let withdraw = xorshift(&mut rng) % (value - FEE);
                let tx = spend_tx(&node, pos, withdraw, to, seed);
                let (ok, msg) = node.submit(&tx);
                assert!(ok, "step {step}: {msg}");
                assert_eq!(
                    node.ledger.pq_pool_balance.bits(),
                    before.0.bits() - withdraw - FEE
                );
                spent.push(pos);
                let new_pos = node.ledger.pq_pool_notes.len() as u32 - 1;
                notes.push((new_pos, value - withdraw - FEE));
            }
            // Spending a note that is already spent.
            _ => {
                let Some(&pos) = spent.last() else {
                    continue;
                };
                let stale = node.input(&alice(), pos);
                let out = create_note(&alice().address(), stale.note.value - FEE, b"", &[seed; 32])
                    .unwrap();
                let tx = build_pool_tx(
                    &chain(),
                    node.tree_root(),
                    &[stale],
                    &[out],
                    FEE,
                    None,
                    None,
                    [seed; 32],
                )
                .unwrap();
                let (ok, msg) = node.submit(&tx);
                assert!(!ok && msg.contains("double spend"), "step {step}: {msg}");
                assert_eq!(node.snapshot(), before);
            }
        }
        seen[op as usize] += 1;
        assert_eq!(
            node.all_money(),
            start,
            "step {step}: money was created or lost"
        );
        assert_eq!(
            u128::from(node.ledger.pq_pool_balance.bits()),
            notes.iter().map(|(_, v)| u128::from(*v)).sum::<u128>(),
            "step {step}: the pool holds exactly its unspent notes"
        );
    }
    assert!(
        seen.iter().all(|&n| n > 0),
        "every kind of step ran: {seen:?}"
    );

    // A restart replays the log to the same total and root; so does one after compaction.
    let (pool, root) = (node.ledger.pq_pool_balance, node.ledger.state_merkle_root());
    let wal = node.dir.join("credit.wal");
    drop(node.ledger);
    let mut reopened = PersistentLedger::open(&wal).unwrap();
    assert_eq!(
        (reopened.pq_pool_balance, reopened.state_merkle_root()),
        (pool, root)
    );
    reopened.compact_checkpoint().unwrap();
    drop(reopened);
    let reopened = PersistentLedger::open(&wal).unwrap();
    assert_eq!(
        (reopened.pq_pool_balance, reopened.state_merkle_root()),
        (pool, root)
    );
    drop(reopened);
    let _ = std::fs::remove_dir_all(&node.dir);
}

/// Proves CLAIM-PRIV-04: under rules that keep shielded-pool deposits closed (Mainnet's until a
/// signalled entry opens them), every node refuses a deposit with the reason, changing nothing;
/// a deposit that also withdraws is refused too. Spending and withdrawing a note that exists are
/// never gated, and the same deposit is accepted once the rules open deposits.
#[test]
fn a_deposit_before_the_pool_opens_is_refused_but_spends_and_withdrawals_are_not() {
    let mainnet =
        *RuleSchedule::for_network(NetworkProfile::Mainnet).rules_at(xcr_types::EpochId(0));
    assert!(!mainnet.shielded_pool_deposits);
    let open = crate::test_genesis_rules();
    assert!(open.shielded_pool_deposits);
    let closed = ProtocolRules {
        shielded_pool_deposits: false,
        ..open
    };

    let mut key = pocket();
    let mut node = Node::new("gate", &key);
    // A note from before (on Mainnet there is none until deposits open).
    let first = deposit_tx(&node, &mut key, 500_000, 0x40);
    assert!(node.submit_with(&first, &open).0);

    let tx = deposit_tx(&node, &mut key, 300_000, 0x41);
    let before = node.snapshot();
    let (accepted, msg) = node.submit_with(&tx, &closed);
    assert!(!accepted);
    assert!(msg.contains(SHIELDED_DEPOSITS_CLOSED), "{msg}");
    assert!(msg.contains("shielded deposits open after the external audit"));
    assert_eq!(node.snapshot(), before);

    // A deposit that withdraws at the same time is a deposit all the same.
    let to = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xc9; 32]);
    let out = create_note(&alice().address(), 1_000, b"", &[0x42; 32]).unwrap();
    let mut both = build_pool_tx(
        &chain(),
        node.tree_root(),
        &[],
        &[out],
        FEE,
        Some(Deposit {
            from: key.address(),
            amount: 2_000,
            public_key: key.public_key(),
            signature: Vec::new(),
        }),
        Some(Withdrawal {
            to: to.address(),
            amount: 990,
        }),
        [0x42; 32],
    )
    .unwrap();
    let sig = key
        .sign_publishing_key_bundle(both.tx_id(&chain()).as_bytes())
        .unwrap();
    both.deposit.as_mut().unwrap().signature = sig.to_bytes();
    let (accepted, msg) = node.submit_with(&both, &closed);
    assert!(!accepted && msg.contains(SHIELDED_DEPOSITS_CLOSED), "{msg}");
    assert_eq!(node.snapshot(), before);

    // Private transfers and withdrawals of the note that exists still go through.
    let pocket_before = node.ledger.pockets[&key.address()].state.balance;
    let spend = spend_tx(&node, 0, 200_000, key.address(), 0x43);
    let (accepted, msg) = node.submit_with(&spend, &closed);
    assert!(accepted, "{msg}");
    assert_eq!(
        node.ledger.pockets[&key.address()].state.balance,
        pocket_before
            .checked_add(Amount::from_bits(200_000))
            .unwrap()
    );
    let transfer = spend_tx(&node, 1, 0, key.address(), 0x44);
    assert!(node.submit_with(&transfer, &closed).0);

    // Once the rules open deposits, the refused deposit (proven against an older anchor) is
    // accepted as it is.
    let (accepted, msg) = node.submit_with(&tx, &open);
    assert!(accepted, "{msg}");
    let _ = std::fs::remove_dir_all(&node.dir);
}
