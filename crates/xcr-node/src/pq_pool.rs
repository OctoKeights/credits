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

use xcr_contracts::keys::verify_pocket_sig;
use xcr_net::{
    MAX_PQ_NULLIFIER_QUERY, NodeRpcRequest, NodeRpcResponse, PQ_POOL_NOTES_PER_PAGE,
    PQ_POOL_PAGE_BYTES,
};
use xcr_stark::pool::{NoteFrontier, digest_bytes};
use xcr_stark::pool_tx::{PoolTx, note_bytes};
use xcr_storage::{PersistentLedger, StoredLegacyState, WalRecord, pq_nullifier_key};
use xcr_types::{Address, Amount, FeeSplit, Hash32};

use crate::mesh_node::StealthAnnouncement;
use crate::vault_and_legacy::distribute_amount_to_legacy_allocations;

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
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    min_fee_bits: u64,
) -> io::Result<Option<(NodeRpcResponse, bool)>> {
    let mut dummy_anns = BTreeMap::new();
    Ok(execute_pq_pool_rpc_full(
        req,
        ledger,
        &mut dummy_anns,
        None,
        unsettled_fee_bits,
        min_fee_bits,
    )?
    .map(|(r, m, _)| (r, m)))
}

/// Outcome of an RPC that may mutate ledger state and emit new stealth announcements.
pub type PoolRpcOutcome = (NodeRpcResponse, bool, Vec<(Address, StealthAnnouncement)>);

/// Full quantum-safe pool RPC handler, supporting Branch-B `LegacyPoolSweep` stealth
/// announcements.
pub fn execute_pq_pool_rpc_full(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    data_dir: Option<&Path>,
    unsettled_fee_bits: &mut i64,
    min_fee_bits: u64,
) -> io::Result<Option<PoolRpcOutcome>> {
    crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
        execute_pq_pool_rpc_full_unchecked(
            req,
            ledger,
            stealth_announcements,
            data_dir,
            unsettled_fee_bits,
            min_fee_bits,
        )
    })
}

fn execute_pq_pool_rpc_full_unchecked(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    data_dir: Option<&Path>,
    unsettled_fee_bits: &mut i64,
    min_fee_bits: u64,
) -> io::Result<Option<PoolRpcOutcome>> {
    Ok(Some(match req {
        NodeRpcRequest::PqPoolTransact { tx_bytes } => apply_pool_tx(
            tx_bytes,
            ledger,
            stealth_announcements,
            data_dir,
            unsettled_fee_bits,
            min_fee_bits,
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
    tx_bytes: &[u8],
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    data_dir: Option<&Path>,
    unsettled_fee_bits: &mut i64,
    min_fee_bits: u64,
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
    let id = tx.tx_id();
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
    if tx.fee < min_fee_bits {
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
    debug_assert_eq!(
        i128::from(new_pool),
        i128::from(ledger.pq_pool_balance.bits()) + i128::from(deposit)
            - i128::from(withdrawn)
            - i128::from(tx.fee)
    );

    // Verify STARK proof (`SpendAir` Branch A or `LegacySweepAir` Branch B).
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
    crate::add_unsettled_fee(unsettled_fee_bits, &fs);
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

    let mut new_announcements = Vec::new();
    if let Some((deceased, sweep_bits, pol)) = legacy_policy
        && let Some(splits) = pol.split_amount(Amount::from_bits(sweep_bits))
    {
        new_announcements = distribute_amount_to_legacy_allocations(
            id,
            deceased,
            &pol.allocations,
            splits,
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
