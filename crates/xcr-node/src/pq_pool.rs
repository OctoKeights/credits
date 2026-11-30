//! **The quantum-safe shielded pool on the node** (`docs/QUANTUM_READINESS.md` item 14, stage 5).
//!
//! A [`PoolTx`] is checked against the ledger and applied as one `UpsertPqPool` WAL record:
//!
//! - the STARK proof verifies against the transaction's statement;
//! - the anchor (tree root) is one the pool has had, unless the transaction spends nothing;
//! - every nullifier is new;
//! - the fee meets the minimum; a deposit is signed by its Pocket, which can afford it; a
//!   withdrawal's recipient Pocket exists;
//! - the turnstile holds: the pool's public balance never goes negative, so even a forged
//!   proof couldn't take out more than went in.
//!
//! The record carries the new notes, the new root and the updated tree frontier, so replaying
//! or compacting the WAL rebuilds the pool exactly. Requests reach this module through the
//! ordinary contract-RPC path, which also gossips accepted transactions to peers.

use std::io;

use xcr_net::{
    MAX_PQ_NULLIFIER_QUERY, NodeRpcRequest, NodeRpcResponse, PQ_POOL_NOTES_PER_PAGE,
    PQ_POOL_PAGE_BYTES,
};
use xcr_sdk::verify_pocket_sig;
use xcr_stark::pool::{NoteFrontier, digest_bytes};
use xcr_stark::pool_tx::{PoolTx, note_bytes};
use xcr_storage::{PersistentLedger, WalRecord, pq_nullifier_key};
use xcr_types::{Amount, FeeSplit, Hash32};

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

/// Handles the pool's RPCs. Returns the response and whether the ledger changed (which makes
/// the caller gossip the request).
pub fn execute_pq_pool_rpc(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    from_p2p_gossip: bool,
    min_fee_bits: u64,
) -> io::Result<Option<(NodeRpcResponse, bool)>> {
    Ok(Some(match req {
        NodeRpcRequest::PqPoolTransact { tx_bytes } => apply_pool_tx(
            tx_bytes,
            ledger,
            unsettled_fee_bits,
            from_p2p_gossip,
            min_fee_bits,
        )?,
        NodeRpcRequest::GetPqPoolNotes { start_index } => {
            let start = (*start_index as usize).min(ledger.pq_pool_notes.len());
            // Up to 64 notes or 96 KiB a page (it was 24 notes), always at least one note.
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
            let frontier = NoteFrontier::from_bytes(&ledger.pq_pool_frontier).unwrap_or_default();
            (
                NodeRpcResponse::PqPoolNotes {
                    total_notes: ledger.pq_pool_notes.len() as u32,
                    start_index: start as u32,
                    pool_balance: ledger.pq_pool_balance,
                    root: digest_bytes(&frontier.root()),
                    notes,
                },
                false,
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
        ),
        _ => return Ok(None),
    }))
}

fn apply_pool_tx(
    tx_bytes: &[u8],
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    from_p2p_gossip: bool,
    min_fee_bits: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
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
        ));
    };
    let id = tx.tx_id();
    let no = |ledger: &PersistentLedger, msg: &str| {
        Ok((receipt(ledger, id, false, Amount::ZERO, msg.into()), false))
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
        ));
    }
    let Some(value_balance) = tx.value_balance() else {
        return no(ledger, "amounts out of range");
    };
    if tx.fee < min_fee_bits {
        return no(ledger, "fee below the minimum");
    }

    // Ledger checks: anchor, nullifiers, deposit and withdrawal accounts, turnstile.
    let frontier = NoteFrontier::from_bytes(&ledger.pq_pool_frontier).unwrap_or_default();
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
        let Some(bal) = ledger.pockets.get(&d.from).map(|p| p.state.balance) else {
            return no(ledger, "depositing Pocket not found");
        };
        let Some(new_bal) = bal.checked_sub(Amount::from_bits(d.amount)) else {
            return no(ledger, "insufficient Pocket balance for the deposit");
        };
        pocket_updates.push((d.from, new_bal));
    }
    let withdrawn = tx.withdrawal.map_or(0, |w| w.amount);
    if let Some(w) = tx.withdrawal {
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
    }
    // Turnstile: the pool can never pay out more than it holds.
    let new_pool = i128::from(ledger.pq_pool_balance.bits()) - i128::from(value_balance);
    let Ok(new_pool) = u64::try_from(new_pool) else {
        return no(ledger, "turnstile: the pool doesn't hold that much");
    };
    debug_assert_eq!(
        i128::from(new_pool),
        i128::from(ledger.pq_pool_balance.bits()) + i128::from(deposit)
            - i128::from(withdrawn)
            - i128::from(tx.fee)
    );

    // The proof, last (it's the expensive check).
    if let Err(e) = tx.verify_proof() {
        return no(ledger, &format!("invalid spend proof: {e}"));
    }

    let mut frontier = frontier;
    for o in &tx.outputs {
        if frontier.append(o.cm).is_none() {
            return no(ledger, "note tree full");
        }
    }
    let new_root = frontier.root();
    let fs = FeeSplit::compute(Amount::from_bits(tx.fee));
    *unsettled_fee_bits = unsettled_fee_bits.saturating_add(fs.worker_reward.bits() as i64);
    ledger.append_nosync(WalRecord::UpsertPqPool {
        tx_id: id,
        nullifiers: nf_keys,
        notes: tx.outputs.iter().map(note_bytes).collect(),
        roots: vec![Hash32::from_bytes(digest_bytes(&new_root))],
        frontier: frontier.to_bytes(),
        new_pool_balance: Amount::from_bits(new_pool),
        pocket_updates,
        fee_burned: fs.burned,
    })?;
    if !from_p2p_gossip {
        ledger.flush_wal()?;
    }
    let kind = match (deposit > 0, withdrawn > 0) {
        (true, _) => "shielded",
        (_, true) => "unshielded",
        _ => "private transfer",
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
    ))
}
