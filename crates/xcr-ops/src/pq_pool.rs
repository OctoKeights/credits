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

//! **The quantum-safe shielded pool** (`docs/QUANTUM_READINESS.md` item 14, stage 5),
//! including **Cheat-Proof Branch-B Legacy Estate Sweeps** (`PoolTx::legacy_sweep`).
//!
//! `NodeRpcRequest::PqPoolTransact` runs one pool transaction ([`transact`]): it checks the
//! fee, the note-tree root it spends against, that no nullifier is spent twice, the deposit's
//! signature and the Pocket's daily limit, the recipient of a withdrawal, or for a legacy sweep
//! the finalized plan it pays, then that the pool can pay out what it moves (the turnstile),
//! that the proven balance is exactly what the public amounts move (E18), and the STARK
//! proof. `NodeRpcRequest::GetPqPoolNotes` and `NodeRpcRequest::CheckPqNullifiers` read
//! the pool ([`notes`], [`nullifier_status`]). The ledger checks the pool record again when it
//! appends it (`xcr_state::pq_pool_check`).
//!
//! A legacy sweep pays the estate out after the pool record. The node does that
//! ([`Transact::estate`]), because paying an estate also writes the heirs' stealth
//! announcements.

use xcr_contracts::keys::verify_pocket_sig_in;
use xcr_stark::pool::{MultiEraNoteForest, NoteFrontier, anchor_key, digest_bytes};
use xcr_stark::pool_tx::{PoolTx, note_bytes};
use xcr_state::{LedgerState, StoredLegacyState, WalRecord, pq_nullifier_key};
use xcr_types::{Address, Amount, ChainDomain, Hash32, LegacySplitPolicy};
use xcr_wire::rpc::{
    MAX_PQ_NULLIFIER_QUERY, NodeRpcResponse, PQ_POOL_NOTES_PER_PAGE, PQ_POOL_PAGE_BYTES,
};

use crate::{Change, Ctx, Outcome, charge_split};

/// The ledger's note-tree frontier does not decode: the ledger is corrupt, and no answer about
/// the pool can be trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CorruptFrontier;

impl CorruptFrontier {
    /// What the node reports.
    pub const MESSAGE: &'static str = "corrupted pq_pool_frontier in ledger";
}

/// The estate a legacy sweep pays out once its pool record is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EstatePayout {
    /// The pool transaction's id, which anchors the payout's records.
    pub tx_id: Hash32,
    /// The account whose plan finalized.
    pub deceased: Address,
    /// The finalized plan.
    pub policy: LegacySplitPolicy,
    /// What the sweep takes out of the pool for the heirs.
    pub amount: Amount,
}

/// What a pool transaction does: the outcome, and for a legacy sweep that writes, the estate
/// the node then pays out (before it replies, so the reply's state root includes the payout).
#[derive(Debug)]
pub struct Transact {
    pub outcome: Outcome,
    pub estate: Option<EstatePayout>,
}

fn receipt(
    state: &LedgerState,
    id: Hash32,
    accepted: bool,
    amount: Amount,
    msg: String,
) -> NodeRpcResponse {
    NodeRpcResponse::ContractReceipt {
        accepted,
        contract_id: id,
        amount,
        new_state_root: state.state_merkle_root(),
        message: if accepted {
            msg
        } else {
            format!("rejected: {msg}")
        },
    }
}

/// The ledger's note-tree frontier.
pub fn frontier(state: &LedgerState) -> Result<NoteFrontier, CorruptFrontier> {
    if state.pq_pool_frontier.is_empty() {
        Ok(NoteFrontier::default())
    } else {
        NoteFrontier::from_bytes(&state.pq_pool_frontier).ok_or(CorruptFrontier)
    }
}

/// Answers a `NodeRpcRequest::GetPqPoolNotes`: a page of notes from `start_index`, at most
/// [`PQ_POOL_NOTES_PER_PAGE`] and about [`PQ_POOL_PAGE_BYTES`] (a page always holds its first
/// note), with the pool's balance and the note tree's root.
pub fn notes(start_index: u32, state: &LedgerState) -> Result<Outcome, CorruptFrontier> {
    let start = (start_index as usize).min(state.pq_pool_notes.len());
    let mut bytes = 0usize;
    let notes = state.pq_pool_notes[start..]
        .iter()
        .take(PQ_POOL_NOTES_PER_PAGE)
        .take_while(|n| {
            bytes += n.len();
            bytes == n.len() || bytes <= PQ_POOL_PAGE_BYTES
        })
        .cloned()
        .collect();
    let frontier = frontier(state)?;
    Ok(Outcome::Answer(NodeRpcResponse::PqPoolNotes {
        total_notes: state.pq_pool_notes.len() as u32,
        start_index: start as u32,
        pool_balance: state.pq_pool_balance,
        root: digest_bytes(&frontier.root()),
        notes,
    }))
}

/// Answers a `NodeRpcRequest::CheckPqNullifiers`: whether each of the first
/// [`MAX_PQ_NULLIFIER_QUERY`] nullifiers is spent.
pub fn nullifier_status(nullifiers: &[[u8; 32]], state: &LedgerState) -> Outcome {
    Outcome::Answer(NodeRpcResponse::PqNullifierStatus {
        spent: nullifiers
            .iter()
            .take(MAX_PQ_NULLIFIER_QUERY)
            .map(|nf| state.spent_nullifiers.contains(&pq_nullifier_key(nf)))
            .collect(),
    })
}

/// Runs a `NodeRpcRequest::PqPoolTransact` of `tx_bytes`. A deposit is charged to its
/// Pocket's daily limit on the day of the seal it runs in.
pub fn transact(
    chain: &ChainDomain,
    tx_bytes: &[u8],
    state: &LedgerState,
    ctx: &Ctx,
) -> Result<Transact, CorruptFrontier> {
    let Some(tx) = PoolTx::from_bytes(tx_bytes) else {
        return Ok(Transact {
            outcome: Outcome::Answer(receipt(
                state,
                Hash32::ZERO,
                false,
                Amount::ZERO,
                "malformed pool transaction".into(),
            )),
            estate: None,
        });
    };
    transact_decoded(chain, &tx, state, ctx, RootCheck::AnyKnown, false)
}

/// Which note-tree roots a pool transaction may prove against.
#[derive(Clone, Copy, Debug)]
pub enum RootCheck<'a> {
    /// Any root the tree has had, or its current root: a pool transaction run as a contract
    /// operation.
    AnyKnown,
    /// Only these anchors: a pool spend confirmed by committee vote, as the ledger stood before
    /// the seal that applies it (`docs/CONSENSUS_PONC.md` §4.3.1).
    Anchors(&'a [Hash32]),
}

/// [`transact`] for a decoded transaction, with the roots `roots` allows. `proof_verified`
/// skips verifying the proof a second time when the caller has just verified it against the
/// same transaction. Every check of [`transact`] applies, the deposit gate included.
pub fn transact_decoded(
    chain: &ChainDomain,
    tx: &PoolTx,
    state: &LedgerState,
    ctx: &Ctx,
    roots: RootCheck<'_>,
    proof_verified: bool,
) -> Result<Transact, CorruptFrontier> {
    let answer = |response| {
        Ok(Transact {
            outcome: Outcome::Answer(response),
            estate: None,
        })
    };
    let tx = tx.clone();
    // The id, the proof's statement and the deposit signature all commit to this network and
    // its genesis, so a pool transaction made for another network or run is refused here.
    let id = tx.tx_id(chain);
    let no = |msg: &str| answer(receipt(state, id, false, Amount::ZERO, msg.into()));
    if state.spent_nullifiers.contains(&id) {
        return answer(receipt(
            state,
            id,
            true,
            Amount::ZERO,
            "pool transaction already recorded".into(),
        ));
    }
    // Deposits wait for the rule that opens them (Mainnet: after the external audit); spends
    // and withdrawals of notes that exist are never gated.
    if tx.deposit.is_some() && !ctx.shielded_pool_deposits {
        return no(xcr_consensus::SHIELDED_DEPOSITS_CLOSED);
    }
    let Some(value_balance) = tx.value_balance() else {
        return no("amounts out of range");
    };
    if tx.fee < ctx.min_fee.bits() {
        return no("fee below the minimum");
    }

    let frontier = frontier(state)?;
    // The note-tree era being filled. Eras roll over only when full (2^32 notes each), so the
    // notes before the current tree's are a whole number of eras.
    let active_era = (state.pq_pool_notes.len() as u64).saturating_sub(frontier.len()) >> 32;
    let Ok(active_era) = u32::try_from(active_era) else {
        return no("note tree full");
    };
    if tx.nullifiers.is_empty() && tx.era != 0 {
        return no("a transaction without inputs has no note-tree era");
    }
    // The anchor must be a root of the era the transaction claims (its nullifiers are scoped by
    // that era), so an era-0 root never passes as an era-1 anchor, nor the other way round.
    // Every root a pool record makes is stored under its era's key; the current root is also
    // accepted as is while the pool is still in its first tree.
    let first_tree = state.pq_pool_notes.len() as u64 == frontier.len();
    // The pool fast path accepts only the anchors of recent seals, keyed the same way
    // (`docs/CONSENSUS_PONC.md` §4.3.1).
    if !tx.nullifiers.is_empty() {
        let key = anchor_key(tx.era, &tx.root);
        let known = match roots {
            RootCheck::AnyKnown => {
                state.pq_pool_roots.contains(&key)
                    || (tx.era == 0 && first_tree && tx.root == frontier.root())
            }
            RootCheck::Anchors(anchors) => anchors.contains(&key),
        };
        if !known {
            return no("unknown note-tree root");
        }
    }
    let nf_keys: Vec<Hash32> = tx
        .nullifiers
        .iter()
        .map(|nf| pq_nullifier_key(&digest_bytes(nf)))
        .collect();
    if nf_keys.iter().any(|k| state.spent_nullifiers.contains(k))
        || (nf_keys.len() == 2 && nf_keys[0] == nf_keys[1])
    {
        return no("double spend: nullifier already used");
    }
    // A nullifier whose owner signed two competing spends waits for the certificate of one of
    // them (`docs/CONSENSUS_PONC.md` §4.3.1); nothing else may spend it.
    if nf_keys.iter().any(|k| state.pq_pool_fast.is_frozen(k)) {
        return no("nullifier frozen: its owner signed two competing spends");
    }
    let mut pocket_updates = Vec::new();
    let deposit = tx.deposit.as_ref().map_or(0, |d| d.amount);
    if let Some(d) = &tx.deposit {
        if !verify_pocket_sig_in(state, &d.public_key, &d.from, &id, &d.signature) {
            return no("invalid deposit signature");
        }
        // A deposit of nothing would still reset the Pocket's daily spend without lowering its
        // balance, which is how a seal knows which Pockets an operation spends from.
        if d.amount == 0 {
            return no("a deposit must move an amount");
        }
        if !state.pockets.contains_key(&d.from) {
            return no("depositing Pocket not found");
        }
        // The ledger charges the deposit to the Pocket's daily limit on the seal's day.
        let Ok(dry) = state.contract_debit_preview(&d.from, Amount::from_bits(d.amount)) else {
            return no("insufficient Pocket balance or exceeds daily spend limit for the deposit");
        };
        pocket_updates.push((d.from, dry.balance));
    }

    let mut estate = None;
    let withdrawn = if let Some(w) = tx.withdrawal {
        let Some(bal) = state.pockets.get(&w.to).map(|p| p.state.balance) else {
            return no("withdrawal recipient Pocket not found");
        };
        let Some(new_bal) = bal.checked_add(Amount::from_bits(w.amount)) else {
            return no("recipient balance overflow");
        };
        if pocket_updates.iter().any(|(a, _)| *a == w.to) {
            return no("deposit and withdrawal to the same Pocket");
        }
        pocket_updates.push((w.to, new_bal));
        w.amount
    } else if let Some(ls) = tx.legacy_sweep {
        let Some(st) = state.legacy_states.get(&ls.account) else {
            return no("legacy sweep account has no LegacySplitPolicy");
        };
        if !StoredLegacyState::is_finalized(st) {
            return no("legacy sweep refused: owner's LegacySplitPolicy has not finalized");
        }
        let Some(pol) = st.policy.clone() else {
            return no("legacy sweep account has no active policy");
        };
        if pol.pool_owner_commitment == Hash32::ZERO
            || pol.pool_owner_commitment != ls.pool_owner_commitment()
        {
            return no("legacy sweep pool_owner_commitment does not match finalized policy");
        }
        estate = Some(EstatePayout {
            tx_id: id,
            deceased: ls.account,
            policy: pol,
            amount: Amount::from_bits(ls.amount),
        });
        ls.amount
    } else {
        0
    };

    // Turnstile: the pool can never pay out more than it holds.
    let new_pool = i128::from(state.pq_pool_balance.bits()) - i128::from(value_balance);
    let Ok(new_pool) = u64::try_from(new_pool) else {
        return no("turnstile: the pool doesn't hold that much");
    };
    // The proven balance must be exactly what the public amounts move: deposits in, withdrawals
    // (or a legacy sweep) and the fee out. Checked in every build, not only in debug builds
    // (E18); the ledger checks the same rule again when it appends the record.
    if i128::from(new_pool)
        != i128::from(state.pq_pool_balance.bits()) + i128::from(deposit)
            - i128::from(withdrawn)
            - i128::from(tx.fee)
    {
        return no("pool balance does not add up");
    }

    // Verify STARK proof (`SpendAir` Branch A or `LegacySweepAir` Branch B).
    if !proof_verified && let Err(e) = tx.verify_proof(chain) {
        return no(&format!("invalid spend proof: {e}"));
    }

    // A full note tree starts a new era where the rules allow it (#17). The full era's root
    // is recorded as an anchor like any other, so the notes in it stay spendable.
    let mut forest = MultiEraNoteForest {
        active_era,
        active_frontier: frontier,
        ..MultiEraNoteForest::default()
    };
    for o in &tx.outputs {
        let fits = forest.active_frontier.clone().append(o.cm).is_some();
        if (!fits && !ctx.pool_note_eras) || forest.append(o.cm).is_none() {
            return no("note tree full");
        }
    }
    let frontier = forest.active_frontier;
    let new_root = frontier.root();
    // Each frozen tree's last root stays an anchor of its own era; the new root is the current
    // era's. Era 0 roots keep their old keys.
    let mut roots: Vec<Hash32> = (active_era..)
        .zip(&forest.frozen_era_roots)
        .map(|(era, r)| anchor_key(era, r))
        .collect();
    roots.push(anchor_key(forest.active_era, &new_root));
    let fs = charge_split(ctx.supply_floor_bps, Amount::from_bits(tx.fee));
    let record = WalRecord::UpsertPqPool {
        tx_id: id,
        nullifiers: nf_keys,
        notes: tx.outputs.iter().map(note_bytes).collect(),
        roots,
        frontier: frontier.to_bytes(),
        new_pool_balance: Amount::from_bits(new_pool),
        pocket_updates,
        fee_burned: fs.burned,
    };
    let kind = if tx.legacy_sweep.is_some() {
        "legacy estate split"
    } else {
        match (deposit > 0, withdrawn > 0) {
            (true, _) => "shielded",
            (_, true) => "unshielded",
            _ => "private transfer",
        }
    };
    Ok(Transact {
        outcome: Change::receipt(
            vec![record],
            Some(fs),
            id,
            Amount::from_bits(deposit.max(withdrawn)),
            format!(
                "quantum-safe pool {kind}: {} notes, pool={}",
                tx.outputs.len(),
                Amount::from_bits(new_pool).format_symbolic()
            ),
        ),
        estate,
    })
}
