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
use xcr_contracts::keys::verify_pocket_sig;
use xcr_net::{
    MAX_PQ_NULLIFIER_QUERY, NodeRpcRequest, NodeRpcResponse, PQ_POOL_NOTES_PER_PAGE,
    PQ_POOL_PAGE_BYTES,
};
use xcr_stark::pool::{MultiEraNoteForest, NoteFrontier, digest_bytes};
use xcr_stark::pool_tx::{PoolTx, note_bytes};
use xcr_storage::{PersistentLedger, StoredLegacyState, WalRecord, pq_nullifier_key};
use xcr_types::{Address, Amount, ChainDomain, Hash32};

use crate::mesh_node::StealthAnnouncement;
use crate::vault_and_legacy::pay_estate;

fn receipt(
    ledger: &PersistentLedger,
    id: Hash32,
    accepted: bool,
    amount: Amount,
    msg: String,
) -> NodeRpcResponse {
    NodeRpcResponse::ContractReceipt {
        accepted,
        contract_id: id,
        amount,
        new_state_root: ledger.state_merkle_root(),
        message: if accepted {
            msg
        } else {
            format!("rejected: {msg}")
        },
    }
}

fn decode_frontier(ledger: &PersistentLedger) -> Option<NoteFrontier> {
    if ledger.pq_pool_frontier.is_empty() {
        Some(NoteFrontier::default())
    } else {
        NoteFrontier::from_bytes(&ledger.pq_pool_frontier)
    }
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

/// Full quantum-safe pool RPC handler, supporting Branch-B `LegacyPoolSweep` stealth
/// announcements.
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
            rules,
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
    rules: &ProtocolRules,
) -> io::Result<Option<PoolRpcOutcome>> {
    Ok(Some(match req {
        NodeRpcRequest::PqPoolTransact { tx_bytes } => apply_pool_tx(
            chain,
            tx_bytes,
            ledger,
            stealth_announcements,
            data_dir,
            unsettled_fee_bits,
            rules,
        )?,
        NodeRpcRequest::GetPqPoolNotes { start_index } => {
            let start = (*start_index as usize).min(ledger.pq_pool_notes.len());
            let mut bytes = 0usize;
            let notes = ledger.pq_pool_notes[start..]
                .iter()
                .take(PQ_POOL_NOTES_PER_PAGE)
                .take_while(|n| {
                    bytes += n.len();
                    bytes == n.len() || bytes <= PQ_POOL_PAGE_BYTES
                })
                .cloned()
                .collect();
            let Some(frontier) = decode_frontier(ledger) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "corrupted pq_pool_frontier in ledger",
                ));
            };
            (
                NodeRpcResponse::PqPoolNotes {
                    total_notes: ledger.pq_pool_notes.len() as u32,
                    start_index: start as u32,
                    pool_balance: ledger.pq_pool_balance,
                    root: digest_bytes(&frontier.root()),
                    notes,
                },
                false,
                Vec::new(),
            )
        }
        NodeRpcRequest::CheckPqNullifiers { nullifiers } => (
            NodeRpcResponse::PqNullifierStatus {
                spent: nullifiers
                    .iter()
                    .take(MAX_PQ_NULLIFIER_QUERY)
                    .map(|nf| ledger.spent_nullifiers.contains(&pq_nullifier_key(nf)))
                    .collect(),
            },
            false,
            Vec::new(),
        ),
        _ => return Ok(None),
    }))
}

#[allow(clippy::too_many_arguments)]
fn apply_pool_tx(
    chain: &ChainDomain,
    tx_bytes: &[u8],
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    data_dir: Option<&Path>,
    unsettled_fee_bits: &mut i64,
    rules: &ProtocolRules,
) -> io::Result<PoolRpcOutcome> {
    let Some(tx) = PoolTx::from_bytes(tx_bytes) else {
        return Ok((
            receipt(
                ledger,
                Hash32::ZERO,
                false,
                Amount::ZERO,
                "malformed pool transaction".into(),
            ),
            false,
            Vec::new(),
        ));
    };
    // The id, the proof's statement and the deposit signature all commit to this network and
    // its genesis, so a pool transaction made for another network or run is refused here.
    let id = tx.tx_id(chain);
    let no = |ledger: &PersistentLedger, msg: &str| {
        Ok((
            receipt(ledger, id, false, Amount::ZERO, msg.into()),
            false,
            Vec::new(),
        ))
    };
    if ledger.spent_nullifiers.contains(&id) {
        return Ok((
            receipt(
                ledger,
                id,
                true,
                Amount::ZERO,
                "pool transaction already recorded".into(),
            ),
            false,
            Vec::new(),
        ));
    }
    let Some(value_balance) = tx.value_balance() else {
        return no(ledger, "amounts out of range");
    };
    if tx.fee < rules.min_base_fee_bits {
        return no(ledger, "fee below the minimum");
    }

    let Some(frontier) = decode_frontier(ledger) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "corrupted pq_pool_frontier in ledger",
        ));
    };
    let root_key = Hash32::from_bytes(digest_bytes(&tx.root));
    if !tx.nullifiers.is_empty()
        && !ledger.pq_pool_roots.contains(&root_key)
        && tx.root != frontier.root()
    {
        return no(ledger, "unknown note-tree root");
    }
    let nf_keys: Vec<Hash32> = tx
        .nullifiers
        .iter()
        .map(|nf| pq_nullifier_key(&digest_bytes(nf)))
        .collect();
    if nf_keys.iter().any(|k| ledger.spent_nullifiers.contains(k))
        || (nf_keys.len() == 2 && nf_keys[0] == nf_keys[1])
    {
        return no(ledger, "double spend: nullifier already used");
    }
    let mut pocket_updates = Vec::new();
    let deposit = tx.deposit.as_ref().map_or(0, |d| d.amount);
    if let Some(d) = &tx.deposit {
        if !verify_pocket_sig(&d.public_key, &d.from, &id, &d.signature) {
            return no(ledger, "invalid deposit signature");
        }
        // A deposit of nothing would still reset the Pocket's daily spend without lowering its
        // balance, which is how a seal knows which Pockets an operation spends from.
        if d.amount == 0 {
            return no(ledger, "a deposit must move an amount");
        }
        if !ledger.pockets.contains_key(&d.from) {
            return no(ledger, "depositing Pocket not found");
        }
        // The ledger charges the deposit to the Pocket's daily limit on the seal's day.
        let Ok(dry) = ledger.contract_debit_preview(&d.from, Amount::from_bits(d.amount)) else {
            return no(
                ledger,
                "insufficient Pocket balance or exceeds daily spend limit for the deposit",
            );
        };
        pocket_updates.push((d.from, dry.balance));
    }

    let mut legacy_policy = None;
    let withdrawn = if let Some(w) = tx.withdrawal {
        let Some(bal) = ledger.pockets.get(&w.to).map(|p| p.state.balance) else {
            return no(ledger, "withdrawal recipient Pocket not found");
        };
        let Some(new_bal) = bal.checked_add(Amount::from_bits(w.amount)) else {
            return no(ledger, "recipient balance overflow");
        };
        if pocket_updates.iter().any(|(a, _)| *a == w.to) {
            return no(ledger, "deposit and withdrawal to the same Pocket");
        }
        pocket_updates.push((w.to, new_bal));
        w.amount
    } else if let Some(ls) = tx.legacy_sweep {
        let Some(st) = ledger.legacy_states.get(&ls.account) else {
            return no(ledger, "legacy sweep account has no LegacySplitPolicy");
        };
        if !StoredLegacyState::is_finalized(st) {
            return no(
                ledger,
                "legacy sweep refused: owner's LegacySplitPolicy has not finalized",
            );
        }
        let Some(pol) = st.policy.clone() else {
            return no(ledger, "legacy sweep account has no active policy");
        };
        if pol.pool_owner_commitment == Hash32::ZERO
            || pol.pool_owner_commitment != ls.pool_owner_commitment()
        {
            return no(
                ledger,
                "legacy sweep pool_owner_commitment does not match finalized policy",
            );
        }
        legacy_policy = Some((ls.account, ls.amount, pol));
        ls.amount
    } else {
        0
    };

    // Turnstile: the pool can never pay out more than it holds.
    let new_pool = i128::from(ledger.pq_pool_balance.bits()) - i128::from(value_balance);
    let Ok(new_pool) = u64::try_from(new_pool) else {
        return no(ledger, "turnstile: the pool doesn't hold that much");
    };
    // The proven balance must be exactly what the public amounts move: deposits in, withdrawals
    // (or a legacy sweep) and the fee out. Checked in every build, not only in debug builds
    // (E18); the ledger checks the same rule again when it appends the record.
    if i128::from(new_pool)
        != i128::from(ledger.pq_pool_balance.bits()) + i128::from(deposit)
            - i128::from(withdrawn)
            - i128::from(tx.fee)
    {
        return no(ledger, "pool balance does not add up");
    }

    // Verify STARK proof (`SpendAir` Branch A or `LegacySweepAir` Branch B).
    if let Err(e) = tx.verify_proof(chain) {
        return no(ledger, &format!("invalid spend proof: {e}"));
    }

    // A full note tree starts a new era where the rules allow it (#17). The full era's root
    // is recorded as an anchor like any other, so the notes in it stay spendable.
    let mut forest = MultiEraNoteForest {
        active_frontier: frontier,
        ..MultiEraNoteForest::default()
    };
    for o in &tx.outputs {
        let fits = forest.active_frontier.clone().append(o.cm).is_some();
        if (!fits && !rules.pool_note_eras) || forest.append(o.cm).is_none() {
            return no(ledger, "note tree full");
        }
    }
    let frontier = forest.active_frontier;
    let new_root = frontier.root();
    let mut roots: Vec<Hash32> = forest
        .frozen_era_roots
        .iter()
        .map(|r| Hash32::from_bytes(digest_bytes(r)))
        .collect();
    roots.push(Hash32::from_bytes(digest_bytes(&new_root)));
    let fs = crate::charge_split(rules.supply_floor_bps, Amount::from_bits(tx.fee));
    crate::add_unsettled_fee(unsettled_fee_bits, &fs);
    ledger.append_nosync(WalRecord::UpsertPqPool {
        tx_id: id,
        nullifiers: nf_keys,
        notes: tx.outputs.iter().map(note_bytes).collect(),
        roots,
        frontier: frontier.to_bytes(),
        new_pool_balance: Amount::from_bits(new_pool),
        pocket_updates,
        fee_burned: fs.burned,
    })?;

    let mut new_announcements = Vec::new();
    if let Some((deceased, sweep_bits, pol)) = legacy_policy {
        new_announcements = pay_estate(
            id,
            deceased,
            &pol,
            Amount::from_bits(sweep_bits),
            ledger,
            stealth_announcements,
            data_dir,
        )?;
    }

    ledger.flush_wal()?;
    let kind = if tx.legacy_sweep.is_some() {
        "legacy estate split"
    } else {
        match (deposit > 0, withdrawn > 0) {
            (true, _) => "shielded",
            (_, true) => "unshielded",
            _ => "private transfer",
        }
    };
    Ok((
        receipt(
            ledger,
            id,
            true,
            Amount::from_bits(deposit.max(withdrawn)),
            format!(
                "quantum-safe pool {kind}: {} notes, pool={}",
                tx.outputs.len(),
                Amount::from_bits(new_pool).format_symbolic()
            ),
        ),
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
    use xcr_stark::pool::{NoteTree, SpendingKey, create_note};
    use xcr_stark::pool_air::SpendInput;
    use xcr_stark::pool_tx::{Deposit, build_pool_tx};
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
        let frozen = Hash32::from_bytes(digest_bytes(&full.root()));
        assert!(w.ledger.pq_pool_roots.contains(&frozen));
        let mut era1 = NoteTree::new();
        let pos = era1.append(notes[1].commitment());
        assert_eq!(pos, 0);
        let era1_root = Hash32::from_bytes(digest_bytes(&era1.root()));
        assert!(w.ledger.pq_pool_roots.contains(&era1_root));
        assert_eq!(
            NoteFrontier::from_bytes(&w.ledger.pq_pool_frontier)
                .unwrap()
                .len(),
            1
        );

        // The new era's note is spent against the new era's root.
        let input = SpendInput {
            note: notes[1].clone(),
            position: pos,
            path: era1.path(pos).unwrap(),
            ask: w.alice.ask,
            nk: w.alice.nk,
        };
        let out = create_note(&w.alice.address(), notes[1].value - FEE, b"", &[0x52; 32]).unwrap();
        let spend = build_pool_tx(
            &crate::test_chain(),
            era1.root(),
            &[input],
            &[out],
            FEE,
            None,
            None,
            [0x53; 32],
        )
        .unwrap();
        let (accepted, msg) = submit_under(&mut w, &spend, &eras);
        assert!(accepted, "{msg}");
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
