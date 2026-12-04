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

//! The state commitment: when it is recomputed and how the tree is rebuilt.

use xcr_crypto::domain_hash;
use xcr_types::Hash32;

use crate::cancellable_sends;
use crate::ledger_state::LedgerState;
use crate::radix_merkle::RadixMerkleSet;
use crate::state_leaves::{
    amm_lp_leaf_hash, amm_pool_leaf_hash, asset_bal_leaf_hash, deed_leaf_hash, delegate_leaf_hash,
    drop_leaf_hash, endorsement_leaf_hash, group_pledge_leaf_hash, handle_leaf_hash,
    held_payment_leaf_hash, htlc_leaf_hash, lane_leaf_hash, null_leaf_hash, order_leaf_hash,
    paychan_leaf_hash, pocket_leaf_hash, poll_leaf_hash, pq_bal_leaf_hash, pq_frontier_leaf_hash,
    pq_note_leaf_hash, pq_root_leaf_hash, price_feed_leaf_hash, restricted_key_leaf_hash,
    script_vault_leaf_hash, session_state_leaf_hash, shield_leaf_hash, token_leaf_hash,
    utxo_leaf_hash, vault_leaf_hash, vault_locked_bits,
};

/// What the cached state root was computed from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateRootCacheKey {
    pub latest_epoch: u64,
    pub circulating_supply_bits: u64,
    pub total_burned_bits: u64,
    pub tree_root: Hash32,
}

impl LedgerState {
    #[inline]
    pub fn mark_state_dirty(&mut self) {
        self.cached_state_root.take();
    }

    /// Computes a deterministic O(1) 256-bit state commitment across all materialized accounts,
    /// vaults, stealth UTXOs, spent nullifiers, contracts, legacy policies, and supply counters
    /// backed by a canonical 256-bit [`RadixMerkleSet`].
    #[inline]
    pub fn state_merkle_root(&self) -> Hash32 {
        let key = StateRootCacheKey {
            latest_epoch: self.latest_epoch.0,
            circulating_supply_bits: self.circulating_supply.bits(),
            total_burned_bits: self.total_burned.bits(),
            tree_root: self.state_tree.root(),
        };
        let &(cached_key, cached_root) = self
            .cached_state_root
            .get_or_init(|| (key, self.compute_state_merkle_root()));
        if cached_key == key {
            cached_root
        } else {
            self.compute_state_merkle_root()
        }
    }

    #[inline]
    pub fn compute_state_merkle_root(&self) -> Hash32 {
        domain_hash(
            "XCR.STORAGE.STATE_ROOT.V3",
            &[
                &self.latest_epoch.0.to_le_bytes(),
                &self.circulating_supply.bits().to_le_bytes(),
                &self.total_burned.bits().to_le_bytes(),
                self.state_tree.root().as_bytes(),
            ],
        )
    }

    pub fn recompute_state_tree(&mut self) {
        self.mark_state_dirty();
        let approx_leaves = self.pockets.len()
            + self.stealth_utxos.len()
            + self.spent_nullifiers.len()
            + self.vaults.len()
            + self.tokens.len()
            + self.asset_balances.len()
            + self.book_orders.len()
            + self.htlcs.len()
            + self.session_states.len()
            + self.offline_allowances.len()
            + self.cancellable_sends.len()
            + self.cancel_copilots.len()
            + self.milestone_pledges.len()
            + self.legacy_states.len()
            + self.estate_escrows.len();
        let mut tree = RadixMerkleSet::with_capacity(approx_leaves);
        let mut pockets_bits = 0u128;
        let mut stealth_bits = 0u128;
        let mut locked_bits = self.pq_pool_balance.bits() as u128;
        let mut open_sv_count = 0u32;
        let mut max_order_seq = 0u64;

        for (addr, sp) in &self.pockets {
            pockets_bits += sp.state.balance.bits() as u128;
            tree.insert(pocket_leaf_hash(addr, &sp.state));
        }
        for (addr, &amt) in &self.stealth_utxos {
            stealth_bits += amt.bits() as u128;
            if !amt.is_zero() {
                tree.insert(utxo_leaf_hash(addr, amt));
            }
        }
        for nullifier in &self.spent_nullifiers {
            tree.insert(null_leaf_hash(nullifier));
        }
        for (owner, vault) in &self.vaults {
            locked_bits += vault_locked_bits(vault);
            tree.insert(vault_leaf_hash(owner, vault));
        }
        for htlc in self.htlcs.values() {
            if htlc.status == 0 {
                locked_bits += htlc.amount.bits() as u128;
                tree.insert(htlc_leaf_hash(htlc));
            }
        }
        for ch in self.pay_channels.values() {
            if !ch.closed {
                locked_bits += ch.deposit.bits() as u128;
                tree.insert(paychan_leaf_hash(ch));
            }
        }
        for sv in self.script_vaults.values() {
            if !sv.spent {
                open_sv_count += 1;
                locked_bits += sv.amount.bits() as u128;
                tree.insert(script_vault_leaf_hash(sv));
            }
        }
        for st in self.session_states.values() {
            tree.insert(session_state_leaf_hash(st));
        }
        for tok in self.tokens.values() {
            tree.insert(token_leaf_hash(tok));
        }
        for (&(owner, aid), &units) in &self.asset_balances {
            if units > 0 {
                tree.insert(asset_bal_leaf_hash(&owner, &aid, units));
            }
        }
        for c in self.group_pledges.values() {
            if c.status == 0 {
                let pledged_u128: u128 = c.pledges.iter().map(|(_, a)| a.bits() as u128).sum();
                locked_bits += pledged_u128;
                tree.insert(group_pledge_leaf_hash(c));
            }
        }
        for o in self.book_orders.values() {
            if o.seq_priority > max_order_seq {
                max_order_seq = o.seq_priority;
            }
            if !o.closed {
                locked_bits += o.escrowed_xcr.bits() as u128;
                if o.remaining_units > 0 {
                    tree.insert(order_leaf_hash(o));
                }
            }
        }
        for h in self.handles.values() {
            tree.insert(handle_leaf_hash(h));
        }
        for (&(owner, lane), &seq) in &self.lane_nonces {
            tree.insert(lane_leaf_hash(&owner, lane, seq));
        }
        for art in self.deeds.values() {
            tree.insert(deed_leaf_hash(art));
        }
        for att in self.endorsements.values() {
            tree.insert(endorsement_leaf_hash(att));
        }
        for prop in self.polls.values() {
            tree.insert(poll_leaf_hash(prop));
        }
        for (del, delegate) in &self.poll_delegations {
            tree.insert(delegate_leaf_hash(del, delegate));
        }
        for sh in self.deposit_filters.values() {
            tree.insert(shield_leaf_hash(sh));
        }
        for (idx, n) in self.pq_pool_notes.iter().enumerate() {
            tree.insert(pq_note_leaf_hash(idx as u64, n));
        }
        for root in &self.pq_pool_roots {
            tree.insert(pq_root_leaf_hash(root));
        }
        if !self.pq_pool_frontier.is_empty() {
            tree.insert(pq_frontier_leaf_hash(&self.pq_pool_frontier));
        }
        if !self.pq_pool_fast.is_empty() {
            tree.insert(self.pq_pool_fast.leaf_hash());
        }
        if !self.signal_tally.is_empty() {
            tree.insert(self.signal_tally.leaf_hash());
        }
        if !self.pq_pool_balance.is_zero() {
            tree.insert(pq_bal_leaf_hash(self.pq_pool_balance));
        }
        for pool in self.liquidity_pools.values() {
            locked_bits += pool.reserve_xcr.bits() as u128;
            if pool.total_lp_shares > 0 || !pool.reserve_xcr.is_zero() || pool.reserve_asset > 0 {
                tree.insert(amm_pool_leaf_hash(pool));
            }
        }
        for (&(owner, aid), &shares) in &self.amm_lp_shares {
            if shares > 0 {
                tree.insert(amm_lp_leaf_hash(&owner, &aid, shares));
            }
        }
        for (feed, reps) in &self.price_feeds {
            for (&rep, &(price, ts)) in reps {
                tree.insert(price_feed_leaf_hash(feed, &rep, price, ts));
            }
        }
        for cl in self.held_payments.values() {
            if !cl.closed {
                locked_bits += cl.amount.bits() as u128;
                tree.insert(held_payment_leaf_hash(cl));
            }
        }
        for rp in self.drops.values() {
            if rp.remaining_claims > 0 {
                locked_bits += (rp.each_amount.bits() as u128) * (rp.remaining_claims as u128);
                tree.insert(drop_leaf_hash(rp));
            }
        }
        for (&(owner, del), &(pk, role, bind_id)) in &self.role_proxies {
            if role > 0 {
                tree.insert(restricted_key_leaf_hash(&owner, &del, &pk, role, &bind_id));
            }
        }
        self.add_trade_key_leaves(&mut tree);
        locked_bits += self.offline_allowances_into_tree(&mut tree);
        self.add_guardian_and_family_leaves(&mut tree);
        self.add_legacy_leaves(&mut tree);
        self.add_estate_escrow_leaves(&mut tree);
        locked_bits += cancellable_sends::accumulate(&self.cancellable_sends, &mut tree);
        self.add_copilot_leaves(&mut tree);
        locked_bits += self.milestone_pledges_into_tree(&mut tree);
        self.archived_total_bits = self.add_archive_leaves(&mut tree);
        self.release_handover.add_leaves(&mut tree);
        self.state_tree = tree;
        self.pockets_total_bits = pockets_bits;
        self.stealth_utxos_total_bits = stealth_bits;
        self.locked_contracts_total_bits = locked_bits;
        self.open_script_vaults_count = open_sv_count;
        self.max_order_seq = max_order_seq;
    }
}
