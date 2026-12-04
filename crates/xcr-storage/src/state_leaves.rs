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

//! Canonical leaf hashes of the state tree. Every node must compute these identically.

use xcr_crypto::{PublicKey, domain_hash};
use xcr_types::{Address, Amount, Hash32, VaultState};

use crate::records::{
    StoredDeed, StoredDepositFilter, StoredDrop, StoredEndorsement, StoredGroupPledge,
    StoredHeldPayment, StoredHtlc, StoredLiquidityPool, StoredOnchainHandle, StoredOrder,
    StoredPayChannel, StoredPoll, StoredScriptVault, StoredSessionState, StoredToken,
};

#[inline]
pub(crate) fn script_vault_leaf_hash(sv: &StoredScriptVault) -> Hash32 {
    domain_hash(
        "XCR.STATE.SCRIPT_VAULT.V1",
        &[
            sv.vault_id.as_bytes(),
            sv.depositor.as_bytes(),
            &sv.amount.bits().to_le_bytes(),
            sv.script_hash.as_bytes(),
        ],
    )
}

#[inline]
pub(crate) fn session_state_leaf_hash(s: &StoredSessionState) -> Hash32 {
    domain_hash(
        "XCR.STATE.SESSION_STATE.V1",
        &[
            s.session_id.as_bytes(),
            &s.cumulative_spent.bits().to_le_bytes(),
            &[u8::from(s.revoked)],
        ],
    )
}

#[inline]
pub(crate) fn token_leaf_hash(t: &StoredToken) -> Hash32 {
    let ticker_len = u32::try_from(t.ticker.len()).unwrap_or(u32::MAX);
    domain_hash(
        "XCR.STATE.TOKEN_DEF.V1",
        &[
            t.asset_id.as_bytes(),
            t.issuer.as_bytes(),
            &ticker_len.to_le_bytes(),
            t.ticker.as_bytes(),
            &t.total_supply.to_le_bytes(),
            &[t.decimals],
        ],
    )
}

#[inline]
pub(crate) fn asset_bal_leaf_hash(owner: &Address, asset_id: &Hash32, units: u64) -> Hash32 {
    domain_hash(
        "XCR.STATE.TOKEN_BAL.V1",
        &[owner.as_bytes(), asset_id.as_bytes(), &units.to_le_bytes()],
    )
}

pub(crate) fn group_pledge_leaf_hash(c: &StoredGroupPledge) -> Hash32 {
    let title_len = u32::try_from(c.title.len()).unwrap_or(u32::MAX);
    let pledge_count = u32::try_from(c.pledges.len()).unwrap_or(u32::MAX);
    let mut pledges_buf = Vec::with_capacity(4 + c.pledges.len() * 40);
    pledges_buf.extend_from_slice(&pledge_count.to_le_bytes());
    for (addr, amt) in &c.pledges {
        pledges_buf.extend_from_slice(addr.as_bytes());
        pledges_buf.extend_from_slice(&amt.bits().to_le_bytes());
    }
    domain_hash(
        "XCR.STATE.GROUP_PLEDGE.V1",
        &[
            c.group_pledge_id.as_bytes(),
            c.creator.as_bytes(),
            c.beneficiary.as_bytes(),
            &title_len.to_le_bytes(),
            c.title.as_bytes(),
            &c.goal_amount.bits().to_le_bytes(),
            &c.deadline_unix.to_le_bytes(),
            &pledges_buf,
        ],
    )
}

#[inline]
pub(crate) fn order_leaf_hash(o: &StoredOrder) -> Hash32 {
    domain_hash(
        "XCR.STATE.ORDER.V1",
        &[
            o.order_id.as_bytes(),
            &o.seq_priority.to_le_bytes(),
            o.maker.as_bytes(),
            o.asset_id.as_bytes(),
            &[u8::from(o.is_sell_asset)],
            &o.remaining_units.to_le_bytes(),
            &o.price_bits_per_unit.to_le_bytes(),
            &o.escrowed_xcr.bits().to_le_bytes(),
        ],
    )
}

#[inline]
pub(crate) fn handle_leaf_hash(h: &StoredOnchainHandle) -> Hash32 {
    let name_len = u32::try_from(h.name.len()).unwrap_or(u32::MAX);
    let uri_len = u32::try_from(h.stealth_uri.len()).unwrap_or(u32::MAX);
    domain_hash(
        "XCR.STATE.HANDLE.V1",
        &[
            &name_len.to_le_bytes(),
            h.name.as_bytes(),
            h.owner.as_bytes(),
            &[h.owner_pubkey.scheme as u8],
            h.owner_pubkey.merkle_root.as_bytes(),
            &uri_len.to_le_bytes(),
            h.stealth_uri.as_bytes(),
            &h.registered_epoch.to_le_bytes(),
        ],
    )
}

#[inline]
pub(crate) fn lane_leaf_hash(owner: &Address, lane_id: u32, seq: u64) -> Hash32 {
    domain_hash(
        "XCR.STATE.LANE.V1",
        &[owner.as_bytes(), &lane_id.to_le_bytes(), &seq.to_le_bytes()],
    )
}

#[inline]
pub(crate) fn deed_leaf_hash(d: &StoredDeed) -> Hash32 {
    let col_len = u32::try_from(d.collection.len()).unwrap_or(u32::MAX);
    let title_len = u32::try_from(d.title.len()).unwrap_or(u32::MAX);
    domain_hash(
        "XCR.STATE.DEED.V1",
        &[
            d.deed_id.as_bytes(),
            d.issuer.as_bytes(),
            d.owner.as_bytes(),
            &col_len.to_le_bytes(),
            d.collection.as_bytes(),
            &title_len.to_le_bytes(),
            d.title.as_bytes(),
            d.content_hash.as_bytes(),
        ],
    )
}

#[inline]
pub(crate) fn endorsement_leaf_hash(e: &StoredEndorsement) -> Hash32 {
    let schema_len = u32::try_from(e.schema.len()).unwrap_or(u32::MAX);
    domain_hash(
        "XCR.STATE.ENDORSEMENT.V1",
        &[
            e.endorsement_id.as_bytes(),
            e.endorser.as_bytes(),
            e.subject.as_bytes(),
            &schema_len.to_le_bytes(),
            e.schema.as_bytes(),
            e.claim_commitment.as_bytes(),
            &e.expiry_unix.to_le_bytes(),
            &[u8::from(e.revoked)],
        ],
    )
}

pub(crate) fn poll_leaf_hash(p: &StoredPoll) -> Hash32 {
    let title_len = u32::try_from(p.title.len()).unwrap_or(u32::MAX);
    let key_len = u32::try_from(p.param_key.len()).unwrap_or(u32::MAX);
    let vote_count = u32::try_from(p.votes.len()).unwrap_or(u32::MAX);
    let mut votes_buf = Vec::with_capacity(4 + p.votes.len() * 33);
    votes_buf.extend_from_slice(&vote_count.to_le_bytes());
    for (voter, choice) in &p.votes {
        votes_buf.extend_from_slice(voter.as_bytes());
        votes_buf.push(*choice);
    }
    domain_hash(
        "XCR.STATE.POLL.V1",
        &[
            p.poll_id.as_bytes(),
            p.proposer.as_bytes(),
            &title_len.to_le_bytes(),
            p.title.as_bytes(),
            &key_len.to_le_bytes(),
            p.param_key.as_bytes(),
            &p.param_value.to_le_bytes(),
            &p.deadline_unix.to_le_bytes(),
            &votes_buf,
        ],
    )
}

#[inline]
pub(crate) fn delegate_leaf_hash(delegator: &Address, delegate: &Address) -> Hash32 {
    domain_hash(
        "XCR.STATE.POLL_DELEGATE.V1",
        &[delegator.as_bytes(), delegate.as_bytes()],
    )
}

pub(crate) fn shield_leaf_hash(sh: &StoredDepositFilter) -> Hash32 {
    let count = u32::try_from(sh.allowlist.len()).unwrap_or(u32::MAX);
    let mut allow_buf = Vec::with_capacity(4 + sh.allowlist.len() * 32);
    allow_buf.extend_from_slice(&count.to_le_bytes());
    for addr in &sh.allowlist {
        allow_buf.extend_from_slice(addr.as_bytes());
    }
    domain_hash(
        "XCR.STATE.SHIELD.V1",
        &[
            sh.owner.as_bytes(),
            &sh.min_deposit.bits().to_le_bytes(),
            &[u8::from(sh.strict_allowlist_only)],
            &allow_buf,
        ],
    )
}

/// The key a quantum-safe pool nullifier is stored under in `spent_nullifiers` (its own
/// domain, so it can never collide with a transaction id).
pub fn pq_nullifier_key(nf: &[u8; 32]) -> Hash32 {
    domain_hash("XCR.POOL.NULLIFIER.KEY.V1", &[nf])
}

pub(crate) fn pq_note_leaf_hash(idx: u64, note: &[u8]) -> Hash32 {
    domain_hash("XCR.STATE.PQ_NOTE.V2", &[&idx.to_le_bytes(), note])
}

#[inline]
pub(crate) fn pq_root_leaf_hash(root: &Hash32) -> Hash32 {
    domain_hash("XCR.STATE.PQ_ROOT.V1", &[root.as_bytes()])
}

#[inline]
pub(crate) fn pq_frontier_leaf_hash(frontier: &[u8]) -> Hash32 {
    domain_hash("XCR.STATE.PQ_FRONTIER.V1", &[frontier])
}

pub(crate) fn pq_bal_leaf_hash(bal: Amount) -> Hash32 {
    domain_hash("XCR.STATE.PQ_BAL.V1", &[&bal.bits().to_le_bytes()])
}

#[inline]
pub(crate) fn amm_pool_leaf_hash(p: &StoredLiquidityPool) -> Hash32 {
    domain_hash(
        "XCR.STATE.LIQUIDITY_POOL.V1",
        &[
            p.asset_id.as_bytes(),
            &p.reserve_xcr.bits().to_le_bytes(),
            &p.reserve_asset.to_le_bytes(),
            &p.total_lp_shares.to_le_bytes(),
        ],
    )
}

#[inline]
pub(crate) fn amm_lp_leaf_hash(owner: &Address, asset_id: &Hash32, shares: u64) -> Hash32 {
    domain_hash(
        "XCR.STATE.POOL_LP.V1",
        &[owner.as_bytes(), asset_id.as_bytes(), &shares.to_le_bytes()],
    )
}

#[inline]
pub(crate) fn price_feed_leaf_hash(feed: &str, reporter: &Address, price: u64, ts: u64) -> Hash32 {
    domain_hash(
        "XCR.STATE.PRICE_FEED.V1",
        &[
            feed.as_bytes(),
            reporter.as_bytes(),
            &price.to_le_bytes(),
            &ts.to_le_bytes(),
        ],
    )
}

#[inline]
pub(crate) fn held_payment_leaf_hash(cl: &StoredHeldPayment) -> Hash32 {
    domain_hash(
        "XCR.STATE.HELD_PAYMENT.V1",
        &[
            cl.claim_id.as_bytes(),
            cl.sender.as_bytes(),
            cl.recipient.as_bytes(),
            &cl.amount.bits().to_le_bytes(),
            &cl.expiry_unix.to_le_bytes(),
        ],
    )
}

pub(crate) fn drop_leaf_hash(rp: &StoredDrop) -> Hash32 {
    let count = u32::try_from(rp.claimants.len()).unwrap_or(u32::MAX);
    let mut claimants_buf = Vec::with_capacity(4 + rp.claimants.len() * 32);
    claimants_buf.extend_from_slice(&count.to_le_bytes());
    for addr in &rp.claimants {
        claimants_buf.extend_from_slice(addr.as_bytes());
    }
    domain_hash(
        "XCR.STATE.DROP.V1",
        &[
            rp.drop_id.as_bytes(),
            rp.creator.as_bytes(),
            &rp.each_amount.bits().to_le_bytes(),
            &rp.remaining_claims.to_le_bytes(),
            rp.claim_key_root.as_bytes(),
            &rp.expiry_unix.to_le_bytes(),
            &claimants_buf,
        ],
    )
}

#[inline]
pub(crate) fn restricted_key_leaf_hash(
    owner: &Address,
    delegate: &Address,
    pk: &PublicKey,
    role: u8,
    bind_id: &Hash32,
) -> Hash32 {
    domain_hash(
        "XCR.STATE.RESTRICTED_KEY.V2",
        &[
            owner.as_bytes(),
            delegate.as_bytes(),
            &[pk.scheme as u8],
            pk.merkle_root.as_bytes(),
            &[role],
            bind_id.as_bytes(),
        ],
    )
}

#[inline]
pub(crate) fn htlc_leaf_hash(h: &StoredHtlc) -> Hash32 {
    domain_hash(
        "XCR.STATE.HTLC_LEAF.V1",
        &[
            h.escrow_id.as_bytes(),
            h.sender.as_bytes(),
            h.recipient.as_bytes(),
            &h.amount.bits().to_le_bytes(),
            h.hashlock.as_bytes(),
            &h.expiry_unix.to_le_bytes(),
        ],
    )
}

#[inline]
pub(crate) fn paychan_leaf_hash(ch: &StoredPayChannel) -> Hash32 {
    domain_hash(
        "XCR.STATE.PAYCHAN_LEAF.V1",
        &[
            ch.channel_id.as_bytes(),
            ch.payer.as_bytes(),
            &[ch.payer_pubkey.scheme as u8],
            ch.payer_pubkey.merkle_root.as_bytes(),
            ch.payee.as_bytes(),
            &ch.deposit.bits().to_le_bytes(),
            &ch.expiry_unix.to_le_bytes(),
            &ch.settled_amount.bits().to_le_bytes(),
        ],
    )
}

/// A Pocket's leaf: everything the ledger rules read from a Pocket. Its balance and nonce, its
/// daily limit with what it has spent on its current day (so a proof of a Pocket proves what it
/// may still spend today, and two nodes that disagree on a daily spend have different roots),
/// and its spare commitment ([`Hash32::ZERO`] while unset, so setting it later changes only that
/// Pocket's leaf).
///
/// The Pocket's public key is not in the leaf: the address is the hash of the key, so the
/// address pins the key. Until accounts can rotate keys (the spare commitment is reserved for
/// that), a leaf for an address is a leaf for exactly one key.
pub(crate) fn pocket_leaf_hash(addr: &Address, state: &xcr_types::PocketState) -> Hash32 {
    domain_hash(
        "XCR.STATE.POCKET_LEAF.V4",
        &[
            addr.as_bytes(),
            &state.balance.bits().to_le_bytes(),
            &state.nonce.to_le_bytes(),
            &state.daily_limit.bits().to_le_bytes(),
            &state.daily_spent.bits().to_le_bytes(),
            &state.current_day.to_le_bytes(),
            state.aux_commitment.as_bytes(),
        ],
    )
}

#[inline]
pub(crate) fn utxo_leaf_hash(addr: &Address, amount: Amount) -> Hash32 {
    domain_hash(
        "XCR.STATE.UTXO_LEAF.V2",
        &[addr.as_bytes(), &amount.bits().to_le_bytes()],
    )
}

#[inline]
pub(crate) fn null_leaf_hash(n: &Hash32) -> Hash32 {
    domain_hash("XCR.STATE.NULL_LEAF.V2", &[n.as_bytes()])
}

#[inline]
pub(crate) fn vault_locked_bits(v: &VaultState) -> u128 {
    let pending_bits: u128 = v.pending.iter().map(|w| w.amount.bits() as u128).sum();
    (v.balance.bits() as u128) + pending_bits
}

pub(crate) fn vault_leaf_hash(owner: &Address, v: &VaultState) -> Hash32 {
    let mut pending_buf = Vec::with_capacity(v.pending.len() * 56);
    for w in &v.pending {
        pending_buf.extend_from_slice(&w.id.to_le_bytes());
        pending_buf.extend_from_slice(w.destination.as_bytes());
        pending_buf.extend_from_slice(&w.amount.bits().to_le_bytes());
        pending_buf.extend_from_slice(&w.unlock_at_ms.to_le_bytes());
    }
    domain_hash(
        "XCR.STATE.VAULT_LEAF.V1",
        &[
            owner.as_bytes(),
            &v.balance.bits().to_le_bytes(),
            &v.timelock_ms.to_le_bytes(),
            &[v.guardian_threshold],
            v.pq_guardian_root.as_bytes(),
            &v.next_withdrawal_id.to_le_bytes(),
            &pending_buf,
        ],
    )
}
