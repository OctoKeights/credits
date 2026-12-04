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

//! **The quantum-safe shielded pool on the node** (`docs/QUANTUM_READINESS.md` item 14, stage 5),
//! including **Cheat-Proof Branch-B Legacy Estate Sweeps** (`PoolTx::legacy_sweep`).

use std::collections::BTreeMap;
use std::io;
use std::path::Path;

use xcr_consensus::ProtocolRules;
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_ops::pq_pool::CorruptFrontier;
use xcr_storage::PersistentLedger;
use xcr_types::{Address, ChainDomain};

use crate::mesh_node::StealthAnnouncement;
use crate::vault_and_legacy::pay_estate;

// For the tests, which `use super::*`.
#[cfg(test)]
use xcr_stark::pool_tx::PoolTx;
#[cfg(test)]
use xcr_storage::WalRecord;
#[cfg(test)]
use xcr_types::{Amount, Hash32};

fn corrupt(_: CorruptFrontier) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, CorruptFrontier::MESSAGE)
}

/// Handles the pool's RPCs, for callers that keep no stealth announcements. A deposit is
/// charged to its Pocket's daily limit by the ledger, on the day of the seal it runs in.
pub fn execute_pq_pool_rpc(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    rules: &ProtocolRules,
) -> io::Result<Option<(NodeRpcResponse, bool)>> {
    let mut dummy_anns = BTreeMap::new();
    Ok(execute_pq_pool_rpc_full(
        chain,
        req,
        ledger,
        &mut dummy_anns,
        None,
        unsettled_fee_bits,
        rules,
    )?
    .map(|(r, m, _)| (r, m)))
}

/// Outcome of an RPC that may mutate ledger state and emit new stealth announcements.
pub type PoolRpcOutcome = (NodeRpcResponse, bool, Vec<(Address, StealthAnnouncement)>);

/// Full quantum-safe pool RPC handler (the rules are `xcr_ops::pq_pool`), supporting Branch-B
/// `LegacyPoolSweep` stealth announcements: a legacy sweep's estate is paid out here, after
/// the pool record and before the reply.
#[allow(clippy::too_many_arguments)]
pub fn execute_pq_pool_rpc_full(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    data_dir: Option<&Path>,
    unsettled_fee_bits: &mut i64,
    rules: &ProtocolRules,
) -> io::Result<Option<PoolRpcOutcome>> {
    crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
        execute_pq_pool_rpc_full_unchecked(
            chain,
            req,
            ledger,
            stealth_announcements,
            data_dir,
            unsettled_fee_bits,
            // The pool's rules read no clock (a deposit's daily limit is the ledger's), so the
            // context's time is never used here.
            &xcr_ops::Ctx::new(rules, 0),
        )
    })
}

fn execute_pq_pool_rpc_full_unchecked(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    data_dir: Option<&Path>,
    unsettled_fee_bits: &mut i64,
    ctx: &xcr_ops::Ctx,
) -> io::Result<Option<PoolRpcOutcome>> {
    let (outcome, estate) = match req {
        NodeRpcRequest::PqPoolTransact { tx_bytes } => {
            let t = xcr_ops::pq_pool::transact(chain, tx_bytes, ledger, ctx).map_err(corrupt)?;
            (t.outcome, t.estate)
        }
        NodeRpcRequest::GetPqPoolNotes { start_index } => (
            xcr_ops::pq_pool::notes(*start_index, ledger).map_err(corrupt)?,
            None,
        ),
        NodeRpcRequest::CheckPqNullifiers { nullifiers } => {
            (xcr_ops::pq_pool::nullifier_status(nullifiers, ledger), None)
        }
        _ => return Ok(None),
    };
    write_outcome(
        outcome,
        estate,
        ledger,
        stealth_announcements,
        data_dir,
        unsettled_fee_bits,
    )
    .map(Some)
}

pub(crate) use xcr_ops::pq_pool::RootCheck;

/// Applies a decoded pool transaction: every check of the pool's rules (`xcr_ops::pq_pool`),
/// the deposit gate included, with the roots `roots` allows. `proof_verified` skips verifying
/// the proof a second time when the caller has just verified it against the same transaction.
/// The caller wraps it in [`crate::conserving`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_decoded_pool_tx(
    chain: &ChainDomain,
    tx: &xcr_stark::pool_tx::PoolTx,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    data_dir: Option<&Path>,
    unsettled_fee_bits: &mut i64,
    rules: &ProtocolRules,
    roots: RootCheck<'_>,
    proof_verified: bool,
) -> io::Result<PoolRpcOutcome> {
    let ctx = xcr_ops::Ctx::new(rules, 0);
    let t = xcr_ops::pq_pool::transact_decoded(chain, tx, ledger, &ctx, roots, proof_verified)
        .map_err(corrupt)?;
    write_outcome(
        t.outcome,
        t.estate,
        ledger,
        stealth_announcements,
        data_dir,
        unsettled_fee_bits,
    )
}

/// Writes what the pool's rules decided, pays a legacy sweep's estate, and returns the reply.
fn write_outcome(
    outcome: xcr_ops::Outcome,
    estate: Option<xcr_ops::pq_pool::EstatePayout>,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    data_dir: Option<&Path>,
    unsettled_fee_bits: &mut i64,
) -> io::Result<PoolRpcOutcome> {
    let change = match outcome {
        xcr_ops::Outcome::Answer(response) => return Ok((response, false, Vec::new())),
        xcr_ops::Outcome::Write(change) => change,
    };
    for split in &change.fees {
        crate::add_unsettled_fee(unsettled_fee_bits, split);
    }
    for record in change.records {
        ledger.append_nosync(record)?;
    }
    let mut new_announcements = Vec::new();
    if let Some(e) = estate {
        new_announcements = pay_estate(
            e.tx_id,
            e.deceased,
            &e.policy,
            e.amount,
            ledger,
            stealth_announcements,
            data_dir,
        )?;
    }
    ledger.flush_wal()?;
    Ok((
        change.reply.into_response(ledger.state_merkle_root()),
        true,
        new_announcements,
    ))
}

/// The node's side of the pool against a cheating client: a forged note tree, a note spent
/// twice, and a transaction proven for another network or run of it.
#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::{Keypair, SignatureScheme};
    use xcr_stark::pool::{NoteFrontier, NoteTree, SpendingKey, anchor_key, create_note};
    use xcr_stark::pool_air::SpendInput;
    use xcr_stark::pool_tx::{Deposit, build_pool_tx, build_pool_tx_in_era};
    use xcr_types::PocketState;

    const FEE: u64 = 10;

    struct World {
        _dir: std::path::PathBuf,
        ledger: PersistentLedger,
        fees: i64,
        pocket: Keypair,
        alice: SpendingKey,
        /// The note tree as the node holds it.
        tree: NoteTree,
    }

    fn world(name: &str) -> World {
        let dir = std::env::temp_dir().join(format!("xcr_pq_pool_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
        let pocket = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x91; 32]);
        ledger
            .append(WalRecord::UpsertPocket {
                address: pocket.address(),
                public_key: pocket.public_key(),
                state: PocketState::new(
                    Amount::from_credits(100).unwrap(),
                    Amount::from_credits(100).unwrap(),
                ),
            })
            .unwrap();
        World {
            _dir: dir,
            ledger,
            fees: 0,
            pocket,
            alice: SpendingKey::from_seed(&[0x92; 32]),
            tree: NoteTree::new(),
        }
    }

    fn submit(w: &mut World, chain: &ChainDomain, tx: &PoolTx) -> (bool, String) {
        let req = NodeRpcRequest::PqPoolTransact {
            tx_bytes: tx.to_bytes(),
        };
        match execute_pq_pool_rpc(
            chain,
            &req,
            &mut w.ledger,
            &mut w.fees,
            &crate::test_genesis_rules(),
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

    /// A deposit of `amount` into a note for Alice, proven and signed for `chain`.
    fn deposit_tx(w: &mut World, chain: &ChainDomain, amount: u64, seed: u8) -> PoolTx {
        let out = create_note(&w.alice.address(), amount - FEE, b"", &[seed; 32]).unwrap();
        let deposit = Deposit {
            from: w.pocket.address(),
            amount,
            public_key: w.pocket.public_key(),
            signature: Vec::new(),
        };
        let mut tx = build_pool_tx(
            chain,
            w.tree.root(),
            &[],
            &[out],
            FEE,
            Some(deposit),
            None,
            [seed; 32],
        )
        .unwrap();
        let sig = w
            .pocket
            .sign_publishing_key_bundle(tx.tx_id(chain).as_bytes())
            .unwrap();
        tx.deposit.as_mut().unwrap().signature = sig.to_bytes();
        tx
    }

    /// Spends Alice's note at `pos` in `tree` to a fresh note of `value - FEE`.
    fn spend_tx(w: &World, tree: &NoteTree, pos: u32, value: u64, seed: u8) -> PoolTx {
        let note = w
            .alice
            .incoming_viewing_key()
            .decrypt(&note_from_ledger(w, pos))
            .unwrap();
        assert_eq!(note.value, value);
        let input = SpendInput {
            note,
            position: pos,
            path: tree.path(pos).unwrap(),
            ask: w.alice.ask,
            nk: w.alice.nk,
        };
        let out = create_note(&w.alice.address(), value - FEE, b"", &[seed; 32]).unwrap();
        build_pool_tx(
            &crate::test_chain(),
            tree.root(),
            &[input],
            &[out],
            FEE,
            None,
            None,
            [seed; 32],
        )
        .unwrap()
    }

    /// The encrypted note at `pos`, as the node serves it.
    fn note_from_ledger(w: &World, pos: u32) -> xcr_stark::pool::EncryptedNote {
        xcr_stark::pool_tx::note_from_bytes(&w.ledger.pq_pool_notes[pos as usize]).unwrap()
    }

    fn accept_deposit(w: &mut World, amount: u64, seed: u8) -> u32 {
        let chain = crate::test_chain();
        let tx = deposit_tx(w, &chain, amount, seed);
        assert!(submit(w, &chain, &tx).0);
        w.tree.append(tx.outputs[0].cm)
    }

    /// A deposit of `amount` into two notes for Alice, under `rules`.
    fn two_note_deposit(
        w: &mut World,
        amount: u64,
        seed: u8,
    ) -> (PoolTx, Vec<xcr_stark::pool::Note>) {
        let chain = crate::test_chain();
        let half = (amount - FEE) / 2;
        let a = create_note(&w.alice.address(), half, b"", &[seed; 32]).unwrap();
        let b = create_note(
            &w.alice.address(),
            amount - FEE - half,
            b"",
            &[seed ^ 0xff; 32],
        )
        .unwrap();
        let notes = vec![a.0.clone(), b.0.clone()];
        let deposit = Deposit {
            from: w.pocket.address(),
            amount,
            public_key: w.pocket.public_key(),
            signature: Vec::new(),
        };
        let mut tx = build_pool_tx(
            &chain,
            w.tree.root(),
            &[],
            &[a, b],
            FEE,
            Some(deposit),
            None,
            [seed; 32],
        )
        .unwrap();
        let sig = w
            .pocket
            .sign_publishing_key_bundle(tx.tx_id(&chain).as_bytes())
            .unwrap();
        tx.deposit.as_mut().unwrap().signature = sig.to_bytes();
        (tx, notes)
    }

    fn submit_under(w: &mut World, tx: &PoolTx, rules: &ProtocolRules) -> (bool, String) {
        let req = NodeRpcRequest::PqPoolTransact {
            tx_bytes: tx.to_bytes(),
        };
        match execute_pq_pool_rpc(
            &crate::test_chain(),
            &req,
            &mut w.ledger,
            &mut w.fees,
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

    /// Proves CLAIM-SAFE-17.
    #[test]
    fn a_full_note_tree_starts_a_new_era_whose_notes_are_spendable() {
        let mut w = world("note_eras");
        // A note tree one note short of full (`2^32 - 1` notes), as the ledger would hold it.
        let mut almost_full = ((1u64 << 32) - 1).to_le_bytes().to_vec();
        almost_full.extend(std::iter::repeat_n(0u8, 32 * xcr_stark::pool::TREE_DEPTH));
        let start = NoteFrontier::from_bytes(&almost_full).unwrap();
        w.ledger
            .append(WalRecord::UpsertPqPool {
                tx_id: Hash32([0x5e; 32]),
                nullifiers: Vec::new(),
                notes: Vec::new(),
                roots: Vec::new(),
                frontier: almost_full,
                new_pool_balance: Amount::ZERO,
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })
            .unwrap();

        // Refused: without eras, a deposit whose second note does not fit is refused whole.
        let (tx, notes) = two_note_deposit(&mut w, 2_000, 0x50);
        let no_eras = ProtocolRules {
            pool_note_eras: false,
            ..crate::test_genesis_rules()
        };
        let before = (w.ledger.pq_pool_balance, w.ledger.record_count());
        let (accepted, msg) = submit_under(&mut w, &tx, &no_eras);
        assert!(!accepted && msg.contains("note tree full"), "{msg}");
        assert_eq!((w.ledger.pq_pool_balance, w.ledger.record_count()), before);

        // With eras: the first note fills the tree, whose root becomes an anchor for good, and
        // the second starts era 1 at position 0.
        let eras = crate::test_genesis_rules();
        assert!(eras.pool_note_eras);
        let (accepted, msg) = submit_under(&mut w, &tx, &eras);
        assert!(accepted, "{msg}");
        let mut full = start.clone();
        full.append(notes[0].commitment()).unwrap();
        assert!(
            w.ledger
                .pq_pool_roots
                .contains(&anchor_key(0, &full.root()))
        );
        let mut era1 = NoteTree::new();
        let pos = era1.append(notes[1].commitment());
        assert_eq!(pos, 0);
        // The era-1 root is an anchor of era 1 only.
        assert!(
            w.ledger
                .pq_pool_roots
                .contains(&anchor_key(1, &era1.root()))
        );
        assert!(
            !w.ledger
                .pq_pool_roots
                .contains(&anchor_key(0, &era1.root()))
        );
        assert_eq!(
            NoteFrontier::from_bytes(&w.ledger.pq_pool_frontier)
                .unwrap()
                .len(),
            1
        );

        // The new era's note is spent against the new era's root, in era 1. Claimed as an era-0
        // spend (whose nullifier would be the one an era-0 note at index 0 with this commitment
        // has), the same root is refused.
        let input = SpendInput {
            note: notes[1].clone(),
            position: pos,
            path: era1.path(pos).unwrap(),
            ask: w.alice.ask,
            nk: w.alice.nk,
        };
        let out = create_note(&w.alice.address(), notes[1].value - FEE, b"", &[0x52; 32]).unwrap();
        let spend_in = |era: u32| {
            build_pool_tx_in_era(
                &crate::test_chain(),
                era,
                era1.root(),
                std::slice::from_ref(&input),
                std::slice::from_ref(&out),
                FEE,
                None,
                None,
                [0x53; 32],
            )
            .unwrap()
        };
        let as_era0 = spend_in(0);
        let (accepted, msg) = submit_under(&mut w, &as_era0, &eras);
        assert!(!accepted && msg.contains("unknown note-tree root"), "{msg}");
        let spend = spend_in(1);
        assert_ne!(spend.nullifiers, as_era0.nullifiers);
        let (accepted, msg) = submit_under(&mut w, &spend, &eras);
        assert!(accepted, "{msg}");
    }

    /// Proves CLAIM-SAFE-17.
    #[test]
    fn a_spend_claiming_a_later_era_for_an_era_0_root_is_refused() {
        let mut w = world("era_claim");
        let pos = accept_deposit(&mut w, 1_000, 0x61);
        let note = w
            .alice
            .incoming_viewing_key()
            .decrypt(&note_from_ledger(&w, pos))
            .unwrap();
        let input = SpendInput {
            note,
            position: pos,
            path: w.tree.path(pos).unwrap(),
            ask: w.alice.ask,
            nk: w.alice.nk,
        };
        let out = create_note(&w.alice.address(), 1_000 - 2 * FEE, b"", &[0x62; 32]).unwrap();
        let spend_in = |era: u32| {
            build_pool_tx_in_era(
                &crate::test_chain(),
                era,
                w.tree.root(),
                std::slice::from_ref(&input),
                std::slice::from_ref(&out),
                FEE,
                None,
                None,
                [0x63; 32],
            )
            .unwrap()
        };
        // A well-formed proof for era 1 over an era-0 root: its nullifier differs from the
        // note's real one, so accepting it would let the note be spent twice.
        let claimed = spend_in(1);
        assert_eq!(claimed.verify_proof(&crate::test_chain()), Ok(()));
        let honest = spend_in(0);
        assert_ne!(claimed.nullifiers, honest.nullifiers);
        let before = (w.ledger.pq_pool_balance, w.ledger.record_count());
        let (accepted, msg) = submit(&mut w, &crate::test_chain(), &claimed);
        assert!(!accepted && msg.contains("unknown note-tree root"), "{msg}");
        assert_eq!((w.ledger.pq_pool_balance, w.ledger.record_count()), before);
        // The same note spent in its own era goes through, and then never again.
        assert!(submit(&mut w, &crate::test_chain(), &honest).0);
        let (accepted, msg) = submit(&mut w, &crate::test_chain(), &claimed);
        assert!(!accepted, "{msg}");
    }

    #[test]
    fn a_pool_transaction_for_another_network_or_run_is_refused() {
        let mut w = world("network");
        let here = crate::test_chain();
        let other_network = ChainDomain::new("xcr-other-network", here.genesis_hash);
        let other_run = ChainDomain::new(here.chain_id, Hash32([0xee; 32]));
        for other in [other_network, other_run] {
            let tx = deposit_tx(&mut w, &other, 1_000, 0x10);
            let before = (w.ledger.pq_pool_balance, w.ledger.record_count());
            let (accepted, msg) = submit(&mut w, &here, &tx);
            assert!(!accepted, "{msg}");
            assert_eq!((w.ledger.pq_pool_balance, w.ledger.record_count()), before);
            // The same transaction is accepted on the network it was made for.
            let mut there = world("network_there");
            assert!(submit(&mut there, &other, &tx).0);
        }
        let tx = deposit_tx(&mut w, &here, 1_000, 0x11);
        assert!(submit(&mut w, &here, &tx).0);
        assert_eq!(w.ledger.pq_pool_balance, Amount::from_bits(1_000 - FEE));
    }

    #[test]
    fn a_proof_against_a_forged_note_tree_is_refused() {
        let mut w = world("forged_root");
        accept_deposit(&mut w, 1_000, 0x20);
        // A tree only the cheater holds, with a note of a million credits in it. The proof is
        // valid for that tree; its root is one the node never had.
        let mut forged = NoteTree::new();
        let (fake, fake_enc) =
            create_note(&w.alice.address(), 1_000_000, b"", &[0x21; 32]).unwrap();
        let pos = forged.append(fake_enc.cm);
        let input = SpendInput {
            note: fake,
            position: pos,
            path: forged.path(pos).unwrap(),
            ask: w.alice.ask,
            nk: w.alice.nk,
        };
        let out = create_note(&w.alice.address(), 999_000, b"", &[0x22; 32]).unwrap();
        let tx = build_pool_tx(
            &crate::test_chain(),
            forged.root(),
            &[input],
            &[out],
            1_000,
            None,
            None,
            [0x23; 32],
        )
        .unwrap();
        assert_eq!(tx.verify_proof(&crate::test_chain()), Ok(()));
        let before = (w.ledger.pq_pool_balance, w.ledger.record_count());
        let (accepted, msg) = submit(&mut w, &crate::test_chain(), &tx);
        assert!(!accepted);
        assert!(msg.contains("unknown note-tree root"), "{msg}");
        assert_eq!((w.ledger.pq_pool_balance, w.ledger.record_count()), before);
    }

    #[test]
    fn a_note_cannot_be_spent_by_two_transactions() {
        let mut w = world("double_spend");
        let pos = accept_deposit(&mut w, 1_000, 0x30);
        let tree = w.tree.clone();
        let first = spend_tx(&w, &tree, pos, 1_000 - FEE, 0x31);
        // A second, different transaction spending the same note (other output, other id).
        let second = spend_tx(&w, &tree, pos, 1_000 - FEE, 0x32);
        assert_ne!(
            first.tx_id(&crate::test_chain()),
            second.tx_id(&crate::test_chain())
        );
        assert_eq!(first.nullifiers, second.nullifiers);
        assert!(submit(&mut w, &crate::test_chain(), &first).0);
        let pool = w.ledger.pq_pool_balance;
        let (accepted, msg) = submit(&mut w, &crate::test_chain(), &second);
        assert!(!accepted);
        assert!(msg.contains("double spend"), "{msg}");
        assert_eq!(w.ledger.pq_pool_balance, pool);
    }
}

#[cfg(test)]
#[path = "pq_pool_innocence_attack_tests.rs"]
mod innocence_attack_tests;

#[cfg(test)]
#[path = "pq_pool_turnstile_attack_tests.rs"]
mod turnstile_tests;
