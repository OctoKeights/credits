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

//! Applying a log record to the in-memory state.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use xcr_types::{Address, Amount, Hash32, VaultState};

use crate::ledger_state::LedgerState;
use crate::records::{StoredOrder, StoredPocket};
use crate::state_leaves::{
    amm_lp_leaf_hash, amm_pool_leaf_hash, asset_bal_leaf_hash, deed_leaf_hash, delegate_leaf_hash,
    drop_leaf_hash, endorsement_leaf_hash, group_pledge_leaf_hash, handle_leaf_hash,
    held_payment_leaf_hash, htlc_leaf_hash, lane_leaf_hash, null_leaf_hash, order_leaf_hash,
    paychan_leaf_hash, pocket_leaf_hash, poll_leaf_hash, pq_bal_leaf_hash, pq_frontier_leaf_hash,
    pq_note_leaf_hash, pq_root_leaf_hash, price_feed_leaf_hash, restricted_key_leaf_hash,
    script_vault_leaf_hash, session_state_leaf_hash, shield_leaf_hash, token_leaf_hash,
    utxo_leaf_hash, vault_leaf_hash, vault_locked_bits,
};
use crate::wal_record::WalRecord;

impl LedgerState {
    /// Takes `address` out of hot `pockets`, keeping the totals and (with `update_acc`) the
    /// state tree in step. Only archiving removes a pocket ([`Self::archive_pockets`]).
    pub fn remove_pocket_mem(
        &mut self,
        address: &Address,
        update_acc: bool,
    ) -> Option<StoredPocket> {
        let old = self.pockets.remove(address)?;
        self.pockets_total_bits -= old.state.balance.bits() as u128;
        if update_acc {
            self.state_tree
                .remove(&pocket_leaf_hash(address, &old.state));
        }
        Some(old)
    }

    /// The only place a pocket enters hot state. An address with archived pockets awaiting
    /// revival never gets a pocket below its archived nonce floor here, whoever creates it and
    /// for whatever reason (a payment in, a reward, a registration): starting it at `0` would
    /// let every payment its owner signed before the archive be replayed (`archival`).
    pub fn upsert_pocket_mem(
        &mut self,
        address: Address,
        mut stored: StoredPocket,
        update_acc: bool,
    ) {
        if let Some(stub) = self.archived_stubs.get(&address)
            && stored.state.nonce < stub.nonce_floor
        {
            stored.state.nonce = stub.nonce_floor;
        }
        // An address with a key record answers to the record's key, whatever wrote its Pocket:
        // a Pocket created again by a reward, a claim or a revival never comes back under the
        // address's first key (`key_records`).
        if let Some(record) = self.key_records.get(&address) {
            stored.public_key = record.active_pubkey;
            stored.state.aux_commitment =
                xcr_contracts::key_rotation::key_record_commitment(&address, Some(record));
        }
        let new_bal = stored.state.balance;
        let new_h = update_acc.then(|| pocket_leaf_hash(&address, &stored.state));
        let old = self.pockets.insert(address, stored);
        if let Some(ref old) = old {
            self.pockets_total_bits = self.pockets_total_bits - (old.state.balance.bits() as u128)
                + (new_bal.bits() as u128);
        } else {
            self.pockets_total_bits += new_bal.bits() as u128;
        }
        if let Some(new_h) = new_h {
            let old_h = old.as_ref().map(|o| pocket_leaf_hash(&address, &o.state));
            self.state_tree.replace(old_h.as_ref(), Some(new_h));
        }
    }

    /// Updates a `Savings Vault` (`balance` + queued `pending` withdrawals) in memory while
    /// maintaining `locked_contracts_total_bits` and the [`RadixMerkleSet`] state commitment.
    pub fn set_vault_state(&mut self, owner: Address, vault: VaultState) {
        self.mark_state_dirty();
        self.upsert_vault_mem(owner, vault, true);
    }

    pub fn upsert_vault_mem(&mut self, owner: Address, vault: VaultState, update_acc: bool) {
        let new_locked = vault_locked_bits(&vault);
        let new_h = update_acc.then(|| vault_leaf_hash(&owner, &vault));
        let old = self.vaults.insert(owner, vault);
        let old_locked = old.as_ref().map_or(0, vault_locked_bits);
        self.locked_contracts_total_bits =
            self.locked_contracts_total_bits - old_locked + new_locked;
        if update_acc {
            let old_h = old.as_ref().map(|o| vault_leaf_hash(&owner, o));
            self.state_tree.replace(old_h.as_ref(), new_h);
        }
    }

    pub fn add_stealth_utxo_mem(&mut self, addr: Address, delta: Amount, update_acc: bool) {
        if delta.is_zero() {
            return;
        }
        match self.stealth_utxos.entry(addr) {
            Entry::Occupied(mut occ) => {
                let old_amt = *occ.get();
                let new_amt = old_amt.saturating_add(delta);
                *occ.get_mut() = new_amt;
                self.stealth_utxos_total_bits = self.stealth_utxos_total_bits
                    - (old_amt.bits() as u128)
                    + (new_amt.bits() as u128);
                if update_acc {
                    let old_h = (!old_amt.is_zero()).then(|| utxo_leaf_hash(&addr, old_amt));
                    let new_h = (!new_amt.is_zero()).then(|| utxo_leaf_hash(&addr, new_amt));
                    self.state_tree.replace(old_h.as_ref(), new_h);
                }
            }
            Entry::Vacant(vac) => {
                vac.insert(delta);
                self.stealth_utxos_total_bits += delta.bits() as u128;
                if update_acc {
                    self.state_tree.insert(utxo_leaf_hash(&addr, delta));
                }
            }
        }
    }

    pub fn remove_stealth_utxo_mem(&mut self, addr: &Address, update_acc: bool) {
        if let Some(old_amt) = self.stealth_utxos.remove(addr) {
            self.stealth_utxos_total_bits -= old_amt.bits() as u128;
            if update_acc && !old_amt.is_zero() {
                self.state_tree.remove(&utxo_leaf_hash(addr, old_amt));
            }
        }
    }

    pub fn insert_nullifier_mem(&mut self, n: Hash32, update_acc: bool) {
        if self.spent_nullifiers.insert(n) && update_acc {
            self.state_tree.insert(null_leaf_hash(&n));
        }
    }

    pub fn apply_in_memory(&mut self, record: WalRecord, update_acc: bool) {
        self.mark_state_dirty();
        let debits = crate::pocket_spending::contract_debits(&self.pockets, &record);
        self.apply_record_in_memory(record, update_acc);
        if !debits.is_empty() {
            self.charge_contract_debits(debits, update_acc);
        }
    }

    fn apply_record_in_memory(&mut self, record: WalRecord, update_acc: bool) {
        match record {
            WalRecord::OpenSeal { epoch, time_unix } => {
                self.seal_clock = Some(crate::pocket_spending::SealClock::at(epoch, time_unix));
            }
            WalRecord::RecordSealCompute {
                epoch,
                settled_fees,
                authors,
            } => self.apply_seal_compute_mem(epoch.0, settled_fees.bits(), &authors, update_acc),
            WalRecord::RestoreReleaseHandover {
                summary,
                day_compute,
            } => self.apply_restore_release_handover_mem(summary, &day_compute, update_acc),
            WalRecord::UpsertPocket {
                address,
                public_key,
                state,
            } => {
                self.upsert_pocket_mem(address, StoredPocket { public_key, state }, update_acc);
            }
            WalRecord::PublishKeyBundle { address, bundle } => {
                if self.key_bundle_fits(&address, &bundle) {
                    self.key_bundles.entry(address).or_insert(bundle);
                }
            }
            WalRecord::RecordFastFinality {
                tx_id,
                sender,
                new_nonce,
                new_balance,
                new_daily_spent,
                day_index,
                recipient_stealth,
                stealth_amount,
                fee_worker: _,
                fee_burned,
                nullifier,
                epoch,
            } => {
                if let Some(sp) = self.pockets.get_mut(&sender) {
                    let old_bal = sp.state.balance;
                    let old_h = pocket_leaf_hash(&sender, &sp.state);
                    sp.state.nonce = new_nonce;
                    sp.state.balance = new_balance;
                    sp.state.daily_spent = new_daily_spent;
                    sp.state.current_day = day_index;
                    self.pockets_total_bits = self.pockets_total_bits - (old_bal.bits() as u128)
                        + (new_balance.bits() as u128);
                    if update_acc {
                        let new_h = pocket_leaf_hash(&sender, &sp.state);
                        self.state_tree.replace(Some(&old_h), Some(new_h));
                    }
                }
                if !stealth_amount.is_zero() {
                    self.add_stealth_utxo_mem(recipient_stealth, stealth_amount, update_acc);
                }
                self.circulating_supply = self
                    .circulating_supply
                    .checked_sub(fee_burned)
                    .unwrap_or(Amount::ZERO);
                self.total_burned = self.total_burned.saturating_add(fee_burned);
                if let Some(n) = nullifier {
                    self.insert_nullifier_mem(n, update_acc);
                }
                if sender != Address::from_bytes([0u8; 32]) {
                    // The epoch the payment was certified in, never the epoch this node has
                    // reached: nodes apply a payment at different moments.
                    self.touch_legacy_activity_mem(&sender, epoch.0, update_acc);
                }
                self.finalized_txs.insert(tx_id);
            }
            WalRecord::RecordEpochSettlement {
                epoch,
                minted_emission,
                worker_fees: _,
                burned_fees,
                payouts,
            } => {
                self.latest_epoch = epoch;
                self.circulating_supply = self
                    .circulating_supply
                    .saturating_add(minted_emission)
                    .checked_sub(burned_fees)
                    .unwrap_or(Amount::ZERO);
                self.total_burned = self.total_burned.saturating_add(burned_fees);
                for (addr, amt) in payouts {
                    let entry = self.miner_balances.entry(addr).or_default();
                    *entry = entry.saturating_add(amt);
                }
            }
            WalRecord::UpsertVault {
                owner,
                timelock_ms,
                balance,
                guardian_threshold,
                pq_guardian_root,
            } => {
                self.upsert_vault_mem(
                    owner,
                    VaultState::new(balance, timelock_ms, guardian_threshold, pq_guardian_root),
                    update_acc,
                );
            }
            WalRecord::UpsertVaultState {
                tx_id,
                owner,
                vault,
                pocket_updates,
                fee_burned,
            } => {
                self.upsert_vault_mem(owner, vault, update_acc);
                self.apply_pocket_and_burn_updates(pocket_updates, fee_burned, update_acc);
                if let Some(id) = tx_id {
                    self.insert_nullifier_mem(id, update_acc);
                    self.finalized_txs.insert(id);
                }
            }
            WalRecord::KeepStealthRemainder {
                one_time_address,
                amount,
            } => {
                self.add_stealth_utxo_mem(one_time_address, amount, update_acc);
            }
            WalRecord::ClaimStealthUtxo {
                tx_id,
                one_time_address,
                claimant_pocket,
                new_pocket_balance,
                fee_burned,
                claim_nullifier,
            } => {
                self.remove_stealth_utxo_mem(&one_time_address, update_acc);
                if let Some(sp) = self.pockets.get_mut(&claimant_pocket) {
                    let old_bal = sp.state.balance;
                    let old_h = pocket_leaf_hash(&claimant_pocket, &sp.state);
                    sp.state.balance = new_pocket_balance;
                    self.pockets_total_bits = self.pockets_total_bits - (old_bal.bits() as u128)
                        + (new_pocket_balance.bits() as u128);
                    if update_acc {
                        let new_h = pocket_leaf_hash(&claimant_pocket, &sp.state);
                        self.state_tree.replace(Some(&old_h), Some(new_h));
                    }
                }
                self.circulating_supply = self
                    .circulating_supply
                    .checked_sub(fee_burned)
                    .unwrap_or(Amount::ZERO);
                self.total_burned = self.total_burned.saturating_add(fee_burned);
                self.insert_nullifier_mem(claim_nullifier, update_acc);
                // A claim runs only at a seal, so it shows its claimant alive at the seal's epoch.
                if let Some(clock) = self.seal_clock {
                    self.touch_legacy_activity_mem(&claimant_pocket, clock.epoch.0, update_acc);
                }
                self.finalized_txs.insert(tx_id);
            }
            WalRecord::UpsertHtlc {
                htlc,
                pocket_updates,
                fee_burned,
            } => {
                let eid = htlc.escrow_id;
                let new_locked = if htlc.status == 0 {
                    htlc.amount.bits() as u128
                } else {
                    0
                };
                let new_h = (update_acc && htlc.status == 0).then(|| htlc_leaf_hash(&htlc));
                let old = self.htlcs.insert(eid, htlc);
                let old_locked = old
                    .as_ref()
                    .filter(|o| o.status == 0)
                    .map_or(0, |o| o.amount.bits() as u128);
                self.locked_contracts_total_bits =
                    self.locked_contracts_total_bits - old_locked + new_locked;
                if update_acc {
                    let old_h = old.as_ref().filter(|o| o.status == 0).map(htlc_leaf_hash);
                    self.state_tree.replace(old_h.as_ref(), new_h);
                }
                self.apply_pocket_and_burn_updates(pocket_updates, fee_burned, update_acc);
                self.finalized_txs.insert(eid);
            }
            WalRecord::UpsertPayChan {
                channel,
                pocket_updates,
                fee_burned,
            } => {
                let cid = channel.channel_id;
                let new_locked = if !channel.closed {
                    channel.deposit.bits() as u128
                } else {
                    0
                };
                let new_h = (update_acc && !channel.closed).then(|| paychan_leaf_hash(&channel));
                let old = self.pay_channels.insert(cid, channel);
                let old_locked = old
                    .as_ref()
                    .filter(|o| !o.closed)
                    .map_or(0, |o| o.deposit.bits() as u128);
                self.locked_contracts_total_bits =
                    self.locked_contracts_total_bits - old_locked + new_locked;
                if update_acc {
                    let old_h = old.as_ref().filter(|o| !o.closed).map(paychan_leaf_hash);
                    self.state_tree.replace(old_h.as_ref(), new_h);
                }
                self.apply_pocket_and_burn_updates(pocket_updates, fee_burned, update_acc);
                self.finalized_txs.insert(cid);
            }
            WalRecord::SettleCheck {
                check_id,
                pocket_updates,
                fee_burned,
                auto_onboard_pocket,
            } => {
                if let Some((addr, public_key, state)) = auto_onboard_pocket {
                    self.upsert_pocket_mem(addr, StoredPocket { public_key, state }, update_acc);
                }
                self.apply_pocket_and_burn_updates(pocket_updates, fee_burned, update_acc);
                self.insert_nullifier_mem(check_id, update_acc);
                self.finalized_txs.insert(check_id);
            }
            WalRecord::UpsertScriptVault {
                vault,
                pocket_updates,
                fee_burned,
            } => {
                let vid = vault.vault_id;
                let now_unspent = !vault.spent;
                let new_locked = if now_unspent {
                    vault.amount.bits() as u128
                } else {
                    0
                };
                let new_h = (update_acc && now_unspent).then(|| script_vault_leaf_hash(&vault));
                let old = self.script_vaults.insert(vid, vault);
                let was_unspent = old.as_ref().is_some_and(|o| !o.spent);
                let old_locked = if was_unspent {
                    old.as_ref().unwrap().amount.bits() as u128
                } else {
                    0
                };
                self.locked_contracts_total_bits =
                    self.locked_contracts_total_bits - old_locked + new_locked;
                if was_unspent && !now_unspent {
                    self.open_script_vaults_count -= 1;
                } else if !was_unspent && now_unspent {
                    self.open_script_vaults_count += 1;
                }
                if update_acc {
                    let old_h = old
                        .as_ref()
                        .filter(|o| !o.spent)
                        .map(script_vault_leaf_hash);
                    self.state_tree.replace(old_h.as_ref(), new_h);
                }
                self.apply_pocket_and_burn_updates(pocket_updates, fee_burned, update_acc);
                self.finalized_txs.insert(vid);
            }
            WalRecord::UpsertSessionState {
                tx_id,
                state,
                pocket_updates,
                fee_burned,
            } => {
                let new_h = update_acc.then(|| session_state_leaf_hash(&state));
                let old = self.session_states.insert(state.session_id, state);
                if update_acc {
                    let old_h = old.as_ref().map(session_state_leaf_hash);
                    self.state_tree.replace(old_h.as_ref(), new_h);
                }
                self.apply_pocket_and_burn_updates(pocket_updates, fee_burned, update_acc);
                self.insert_nullifier_mem(tx_id, update_acc);
                self.finalized_txs.insert(tx_id);
            }
            WalRecord::UpsertToken {
                tx_id,
                asset,
                balance_updates,
                pocket_updates,
                fee_burned,
            } => {
                if let Some(a) = asset {
                    let new_h = update_acc.then(|| token_leaf_hash(&a));
                    let old = self.tokens.insert(a.asset_id, a);
                    if update_acc {
                        let old_h = old.as_ref().map(token_leaf_hash);
                        self.state_tree.replace(old_h.as_ref(), new_h);
                    }
                }
                for (owner, aid, new_units) in balance_updates {
                    let old_units = self.asset_balances.insert((owner, aid), new_units);
                    if update_acc {
                        let old_h = old_units
                            .filter(|&u| u > 0)
                            .map(|u| asset_bal_leaf_hash(&owner, &aid, u));
                        let new_h =
                            (new_units > 0).then(|| asset_bal_leaf_hash(&owner, &aid, new_units));
                        self.state_tree.replace(old_h.as_ref(), new_h);
                    }
                }
                self.apply_pocket_and_burn_updates(pocket_updates, fee_burned, update_acc);
                self.insert_nullifier_mem(tx_id, update_acc);
                self.finalized_txs.insert(tx_id);
            }
            WalRecord::UpsertGroupPledge {
                tx_id,
                group_pledge,
                pocket_updates,
                fee_burned,
            } => {
                let cid = group_pledge.group_pledge_id;
                let new_pledged_u128: u128 = if group_pledge.status == 0 {
                    group_pledge
                        .pledges
                        .iter()
                        .map(|(_, a)| a.bits() as u128)
                        .sum()
                } else {
                    0
                };
                let new_h = (update_acc && group_pledge.status == 0)
                    .then(|| group_pledge_leaf_hash(&group_pledge));
                let old = self.group_pledges.insert(cid, group_pledge);
                let old_pledged_u128: u128 = old
                    .as_ref()
                    .filter(|o| o.status == 0)
                    .map_or(0, |o| o.pledges.iter().map(|(_, a)| a.bits() as u128).sum());
                self.locked_contracts_total_bits =
                    self.locked_contracts_total_bits - old_pledged_u128 + new_pledged_u128;
                if update_acc {
                    let old_h = old
                        .as_ref()
                        .filter(|o| o.status == 0)
                        .map(group_pledge_leaf_hash);
                    self.state_tree.replace(old_h.as_ref(), new_h);
                }
                self.apply_pocket_and_burn_updates(pocket_updates, fee_burned, update_acc);
                self.insert_nullifier_mem(tx_id, update_acc);
                self.finalized_txs.insert(tx_id);
            }
            WalRecord::UpsertOrderBook {
                tx_id,
                order_updates,
                asset_updates,
                pocket_updates,
                fee_burned,
            } => {
                self.apply_dex_and_asset_updates(order_updates, asset_updates, update_acc);
                self.apply_pocket_and_burn_updates(pocket_updates, fee_burned, update_acc);
                self.insert_nullifier_mem(tx_id, update_acc);
                self.finalized_txs.insert(tx_id);
            }
            WalRecord::UpsertHandle {
                tx_id,
                handle,
                pocket_updates,
                fee_burned,
            } => {
                let new_h = update_acc.then(|| handle_leaf_hash(&handle));
                let old = self.handles.insert(handle.name.clone(), handle);
                if update_acc {
                    let old_h = old.as_ref().map(handle_leaf_hash);
                    self.state_tree.replace(old_h.as_ref(), new_h);
                }
                self.apply_pocket_and_burn_updates(pocket_updates, fee_burned, update_acc);
                self.insert_nullifier_mem(tx_id, update_acc);
                self.finalized_txs.insert(tx_id);
            }
            WalRecord::ReleaseHandle {
                tx_id,
                name,
                pocket_updates,
                fee_burned,
            } => {
                if let Some(old) = self.handles.remove(&name)
                    && update_acc
                {
                    self.state_tree.replace(Some(&handle_leaf_hash(&old)), None);
                }
                self.apply_pocket_and_burn_updates(pocket_updates, fee_burned, update_acc);
                self.insert_nullifier_mem(tx_id, update_acc);
                self.finalized_txs.insert(tx_id);
            }
            WalRecord::UpsertLaneOrBundle {
                tx_id,
                lane_update,
                order_updates,
                asset_updates,
                pocket_updates,
                fee_burned,
            } => {
                if let Some((owner, lane_id, new_seq)) = lane_update {
                    let old_seq = self.lane_nonces.insert((owner, lane_id), new_seq);
                    if update_acc {
                        let old_h = old_seq.map(|os| lane_leaf_hash(&owner, lane_id, os));
                        let new_h = lane_leaf_hash(&owner, lane_id, new_seq);
                        self.state_tree.replace(old_h.as_ref(), Some(new_h));
                    }
                }
                self.apply_dex_and_asset_updates(order_updates, asset_updates, update_acc);
                self.apply_pocket_and_burn_updates(pocket_updates, fee_burned, update_acc);
                self.insert_nullifier_mem(tx_id, update_acc);
                self.finalized_txs.insert(tx_id);
            }
            WalRecord::UpsertDeedOrEndorsement {
                tx_id,
                deed,
                endorsement,
                pocket_updates,
                fee_burned,
            } => {
                if let Some(art) = deed {
                    let new_h = update_acc.then(|| deed_leaf_hash(&art));
                    let old = self.deeds.insert(art.deed_id, art);
                    if update_acc {
                        let old_h = old.as_ref().map(deed_leaf_hash);
                        self.state_tree.replace(old_h.as_ref(), new_h);
                    }
                }
                if let Some(att) = endorsement {
                    let new_h = update_acc.then(|| endorsement_leaf_hash(&att));
                    let old = self.endorsements.insert(att.endorsement_id, att);
                    if update_acc {
                        let old_h = old.as_ref().map(endorsement_leaf_hash);
                        self.state_tree.replace(old_h.as_ref(), new_h);
                    }
                }
                self.apply_pocket_and_burn_updates(pocket_updates, fee_burned, update_acc);
                self.insert_nullifier_mem(tx_id, update_acc);
                self.finalized_txs.insert(tx_id);
            }
            WalRecord::UpsertGovOrShield {
                tx_id,
                poll,
                delegate_update,
                shield,
                pocket_updates,
                fee_burned,
            } => {
                if let Some(prop) = poll {
                    let new_h = update_acc.then(|| poll_leaf_hash(&prop));
                    let old = self.polls.insert(prop.poll_id, prop);
                    if update_acc {
                        let old_h = old.as_ref().map(poll_leaf_hash);
                        self.state_tree.replace(old_h.as_ref(), new_h);
                    }
                }
                if let Some((del, delegate)) = delegate_update {
                    let old_delegate = self.poll_delegations.insert(del, delegate);
                    if update_acc {
                        let old_h = old_delegate.as_ref().map(|od| delegate_leaf_hash(&del, od));
                        let new_h = delegate_leaf_hash(&del, &delegate);
                        self.state_tree.replace(old_h.as_ref(), Some(new_h));
                    }
                }
                if let Some(sh) = shield {
                    let new_h = update_acc.then(|| shield_leaf_hash(&sh));
                    let old = self.deposit_filters.insert(sh.owner, sh);
                    if update_acc {
                        let old_h = old.as_ref().map(shield_leaf_hash);
                        self.state_tree.replace(old_h.as_ref(), new_h);
                    }
                }
                self.apply_pocket_and_burn_updates(pocket_updates, fee_burned, update_acc);
                self.insert_nullifier_mem(tx_id, update_acc);
                self.finalized_txs.insert(tx_id);
            }
            WalRecord::UpsertOfflineAllowance {
                tx_id,
                allowance,
                auto_onboard_pocket,
                pocket_updates,
                fee_burned,
            } => self.apply_offline_allowance(
                tx_id,
                allowance,
                auto_onboard_pocket,
                pocket_updates,
                fee_burned,
                update_acc,
            ),
            WalRecord::UpsertCancellableSend {
                tx_id,
                send,
                pocket_updates,
                fee_burned,
            } => {
                self.apply_cancellable_send_mem(send, update_acc);
                self.apply_pocket_and_burn_updates(pocket_updates, fee_burned, update_acc);
                self.insert_nullifier_mem(tx_id, update_acc);
                self.finalized_txs.insert(tx_id);
            }
            WalRecord::UpsertCopilot {
                tx_id,
                copilot,
                pocket_updates,
                fee_burned,
            } => {
                self.apply_copilot_mem(copilot, update_acc);
                self.apply_pocket_and_burn_updates(pocket_updates, fee_burned, update_acc);
                self.insert_nullifier_mem(tx_id, update_acc);
                self.finalized_txs.insert(tx_id);
            }
            WalRecord::UpsertMilestonePledge {
                tx_id,
                pledge,
                pocket_updates,
                fee_burned,
            } => {
                self.apply_milestone_pledge_mem(pledge, update_acc);
                self.apply_pocket_and_burn_updates(pocket_updates, fee_burned, update_acc);
                self.insert_nullifier_mem(tx_id, update_acc);
                self.finalized_txs.insert(tx_id);
            }
            WalRecord::UpsertLegacyState { owner, state } => {
                self.apply_legacy_state_mem(owner, state, update_acc);
            }
            WalRecord::UpsertEstateEscrow { owner, escrow } => {
                self.apply_estate_escrow_mem(owner, escrow, update_acc);
            }
            WalRecord::SetKeyRecord {
                tx_id,
                address,
                record,
                fee_burned,
                pocket_updates,
            } => {
                self.apply_key_record_mem(address, record, update_acc);
                self.apply_pocket_and_burn_updates(pocket_updates, fee_burned, update_acc);
                if let Some(tx_id) = tx_id {
                    self.insert_nullifier_mem(tx_id, update_acc);
                    self.finalized_txs.insert(tx_id);
                }
            }
            WalRecord::Archive(rec) => self.apply_archive_mem(rec, update_acc),
            WalRecord::SetPqPoolFastState { anchors, frozen } => {
                let next = crate::PqPoolFastState { anchors, frozen };
                if update_acc && self.pq_pool_fast != next {
                    let old_h =
                        (!self.pq_pool_fast.is_empty()).then(|| self.pq_pool_fast.leaf_hash());
                    let new_h = (!next.is_empty()).then(|| next.leaf_hash());
                    self.state_tree.replace(old_h.as_ref(), new_h);
                }
                self.pq_pool_fast = next;
            }
            WalRecord::SetSignalTally { last_epoch, rows } => {
                let next = crate::SignalTallyState { last_epoch, rows };
                if update_acc && self.signal_tally != next {
                    let old_h =
                        (!self.signal_tally.is_empty()).then(|| self.signal_tally.leaf_hash());
                    let new_h = (!next.is_empty()).then(|| next.leaf_hash());
                    self.state_tree.replace(old_h.as_ref(), new_h);
                }
                self.signal_tally = next;
            }
            WalRecord::RecordSpentNullifiers { nullifiers } => {
                for nf in nullifiers {
                    self.insert_nullifier_mem(nf, update_acc);
                }
            }
            rec @ (WalRecord::UpsertGuardianKey { .. }
            | WalRecord::UpsertLimitedKeyLimits { .. }
            | WalRecord::LimitedKeySpendNote(_)) => {
                self.apply_guardian_or_family(rec, update_acc);
            }
            WalRecord::UpsertPqPool {
                tx_id,
                nullifiers,
                notes,
                roots,
                frontier,
                new_pool_balance,
                pocket_updates,
                fee_burned,
            } => {
                if !frontier.is_empty() {
                    if update_acc && self.pq_pool_frontier != frontier {
                        let old_h = (!self.pq_pool_frontier.is_empty())
                            .then(|| pq_frontier_leaf_hash(&self.pq_pool_frontier));
                        let new_h = pq_frontier_leaf_hash(&frontier);
                        self.state_tree.replace(old_h.as_ref(), Some(new_h));
                    }
                    self.pq_pool_frontier = frontier;
                }
                for nf in nullifiers {
                    self.insert_nullifier_mem(nf, update_acc);
                }
                for n in notes {
                    let idx = self.pq_pool_notes.len() as u64;
                    if update_acc {
                        self.state_tree.insert(pq_note_leaf_hash(idx, &n));
                    }
                    self.pq_pool_notes.push(n);
                }
                for r in roots {
                    if self.pq_pool_roots.insert(r) && update_acc {
                        self.state_tree.insert(pq_root_leaf_hash(&r));
                    }
                }
                if self.pq_pool_balance != new_pool_balance {
                    let old_pool = self.pq_pool_balance;
                    self.locked_contracts_total_bits = self.locked_contracts_total_bits
                        - (old_pool.bits() as u128)
                        + (new_pool_balance.bits() as u128);
                    self.pq_pool_balance = new_pool_balance;
                    if update_acc {
                        let old_h = (!old_pool.is_zero()).then(|| pq_bal_leaf_hash(old_pool));
                        let new_h = (!new_pool_balance.is_zero())
                            .then(|| pq_bal_leaf_hash(new_pool_balance));
                        self.state_tree.replace(old_h.as_ref(), new_h);
                    }
                }
                self.apply_pocket_and_burn_updates(pocket_updates, fee_burned, update_acc);
                self.insert_nullifier_mem(tx_id, update_acc);
                self.finalized_txs.insert(tx_id);
            }
            WalRecord::UpsertLiquidityPool {
                tx_id,
                pool,
                lp_updates,
                order_updates,
                asset_updates,
                pocket_updates,
                fee_burned,
            } => {
                if let Some(p) = pool {
                    let new_active =
                        p.total_lp_shares > 0 || !p.reserve_xcr.is_zero() || p.reserve_asset > 0;
                    let new_locked = p.reserve_xcr.bits() as u128;
                    let new_h = (update_acc && new_active).then(|| amm_pool_leaf_hash(&p));
                    let old = self.liquidity_pools.insert(p.asset_id, p);
                    let old_locked = old.as_ref().map_or(0, |o| o.reserve_xcr.bits() as u128);
                    self.locked_contracts_total_bits =
                        self.locked_contracts_total_bits - old_locked + new_locked;
                    if update_acc {
                        let old_h = old
                            .as_ref()
                            .filter(|o| {
                                o.total_lp_shares > 0
                                    || !o.reserve_xcr.is_zero()
                                    || o.reserve_asset > 0
                            })
                            .map(amm_pool_leaf_hash);
                        self.state_tree.replace(old_h.as_ref(), new_h);
                    }
                }
                for (owner, aid, new_shares) in lp_updates {
                    let old_s = self.amm_lp_shares.insert((owner, aid), new_shares);
                    if update_acc {
                        let old_h = old_s
                            .filter(|&s| s > 0)
                            .map(|s| amm_lp_leaf_hash(&owner, &aid, s));
                        let new_h =
                            (new_shares > 0).then(|| amm_lp_leaf_hash(&owner, &aid, new_shares));
                        self.state_tree.replace(old_h.as_ref(), new_h);
                    }
                }
                self.apply_dex_and_asset_updates(order_updates, asset_updates, update_acc);
                self.apply_pocket_and_burn_updates(pocket_updates, fee_burned, update_acc);
                self.insert_nullifier_mem(tx_id, update_acc);
                self.finalized_txs.insert(tx_id);
            }
            WalRecord::UpsertPriceOrFreeTransfer {
                tx_id,
                oracle_report,
                free_slot,
                pocket_updates,
                fee_burned,
            } => {
                if let Some((feed, rep, price, ts)) = oracle_report {
                    let new_h = update_acc.then(|| price_feed_leaf_hash(&feed, &rep, price, ts));
                    let old_entry = if let Some(reps) = self.price_feeds.get_mut(&feed) {
                        reps.insert(rep, (price, ts))
                    } else {
                        let mut reps = BTreeMap::new();
                        reps.insert(rep, (price, ts));
                        self.price_feeds.insert(feed.clone(), reps);
                        None
                    };
                    if update_acc {
                        let old_h = old_entry.map(|(old_p, old_ts)| {
                            price_feed_leaf_hash(&feed, &rep, old_p, old_ts)
                        });
                        self.state_tree.replace(old_h.as_ref(), new_h);
                    }
                }
                if let Some((snd, day, used)) = free_slot {
                    self.free_transfers_used_today.insert((snd, day), used);
                }
                self.apply_pocket_and_burn_updates(pocket_updates, fee_burned, update_acc);
                self.insert_nullifier_mem(tx_id, update_acc);
                self.finalized_txs.insert(tx_id);
            }
            WalRecord::UpsertHeldGiftOrBurn {
                tx_id,
                held_payment,
                drop_entry,
                auto_onboard_pocket,
                asset_supply_update,
                asset_updates,
                pocket_updates,
                total_burned_delta,
            } => {
                if let Some((addr, public_key, state)) = auto_onboard_pocket {
                    self.upsert_pocket_mem(addr, StoredPocket { public_key, state }, update_acc);
                }
                if let Some(cl) = held_payment {
                    let cid = cl.claim_id;
                    let new_locked = if !cl.closed {
                        cl.amount.bits() as u128
                    } else {
                        0
                    };
                    let new_h = (update_acc && !cl.closed).then(|| held_payment_leaf_hash(&cl));
                    let old = self.held_payments.insert(cid, cl);
                    let old_locked = old
                        .as_ref()
                        .filter(|o| !o.closed)
                        .map_or(0, |o| o.amount.bits() as u128);
                    self.locked_contracts_total_bits =
                        self.locked_contracts_total_bits - old_locked + new_locked;
                    if update_acc {
                        let old_h = old
                            .as_ref()
                            .filter(|o| !o.closed)
                            .map(held_payment_leaf_hash);
                        self.state_tree.replace(old_h.as_ref(), new_h);
                    }
                }
                if let Some(rp) = drop_entry {
                    let did = rp.drop_id;
                    let new_locked = if rp.remaining_claims > 0 {
                        (rp.each_amount.bits() as u128) * (rp.remaining_claims as u128)
                    } else {
                        0
                    };
                    let new_h =
                        (update_acc && rp.remaining_claims > 0).then(|| drop_leaf_hash(&rp));
                    let old = self.drops.insert(did, rp);
                    let old_locked = old
                        .as_ref()
                        .filter(|o| o.remaining_claims > 0)
                        .map_or(0, |o| {
                            (o.each_amount.bits() as u128) * (o.remaining_claims as u128)
                        });
                    self.locked_contracts_total_bits =
                        self.locked_contracts_total_bits - old_locked + new_locked;
                    if update_acc {
                        let old_h = old
                            .as_ref()
                            .filter(|o| o.remaining_claims > 0)
                            .map(drop_leaf_hash);
                        self.state_tree.replace(old_h.as_ref(), new_h);
                    }
                }
                if let Some((aid, new_sup)) = asset_supply_update
                    && let Some(na) = self.tokens.get_mut(&aid)
                {
                    let old_h = update_acc.then(|| token_leaf_hash(na));
                    na.total_supply = new_sup;
                    if update_acc {
                        let new_h = token_leaf_hash(na);
                        self.state_tree.replace(old_h.as_ref(), Some(new_h));
                    }
                }
                self.apply_dex_and_asset_updates(Vec::new(), asset_updates, update_acc);
                self.apply_pocket_and_burn_updates(pocket_updates, total_burned_delta, update_acc);
                self.insert_nullifier_mem(tx_id, update_acc);
                self.finalized_txs.insert(tx_id);
            }
            WalRecord::UpsertTradeKey {
                tx_id,
                key,
                order_updates,
                asset_updates,
                pocket_updates,
                fee_burned,
            } => {
                self.apply_trade_key_mem(key, update_acc);
                self.apply_dex_and_asset_updates(order_updates, asset_updates, update_acc);
                self.apply_pocket_and_burn_updates(pocket_updates, fee_burned, update_acc);
                self.insert_nullifier_mem(tx_id, update_acc);
                self.finalized_txs.insert(tx_id);
            }
            WalRecord::UpsertRestrictedKey {
                tx_id,
                proxy_bind,
                poll,
                order_updates,
                asset_updates,
                pocket_updates,
                fee_burned,
            } => {
                if let Some((owner, pk, role, bind_id)) = proxy_bind {
                    let del = pk.to_address();
                    // A bind without limits replaces whatever the key was: a trade-only key's
                    // band goes with it (`trade_keys`).
                    self.remove_trade_key_mem(&owner, &del, update_acc);
                    if role == 0 {
                        if let Some((old_pk, old_r, old_bind)) =
                            self.role_proxies.remove(&(owner, del))
                            && update_acc
                            && old_r > 0
                        {
                            self.state_tree.remove(&restricted_key_leaf_hash(
                                &owner, &del, &old_pk, old_r, &old_bind,
                            ));
                        }
                    } else {
                        let old = self.role_proxies.insert((owner, del), (pk, role, bind_id));
                        if update_acc {
                            let old_h = old.filter(|&(_, r, _)| r > 0).map(|(old_pk, r, b)| {
                                restricted_key_leaf_hash(&owner, &del, &old_pk, r, &b)
                            });
                            let new_h = restricted_key_leaf_hash(&owner, &del, &pk, role, &bind_id);
                            self.state_tree.replace(old_h.as_ref(), Some(new_h));
                        }
                    }
                }
                if let Some(prop) = poll {
                    let new_h = update_acc.then(|| poll_leaf_hash(&prop));
                    let old = self.polls.insert(prop.poll_id, prop);
                    if update_acc {
                        let old_h = old.as_ref().map(poll_leaf_hash);
                        self.state_tree.replace(old_h.as_ref(), new_h);
                    }
                }
                self.apply_dex_and_asset_updates(order_updates, asset_updates, update_acc);
                self.apply_pocket_and_burn_updates(pocket_updates, fee_burned, update_acc);
                self.insert_nullifier_mem(tx_id, update_acc);
                self.finalized_txs.insert(tx_id);
            }
        }
    }

    pub fn apply_dex_and_asset_updates(
        &mut self,
        order_updates: Vec<StoredOrder>,
        asset_updates: Vec<(Address, Hash32, u64)>,
        update_acc: bool,
    ) {
        for ord in order_updates {
            let oid = ord.order_id;
            let ord_seq = ord.seq_priority;
            let new_active = !ord.closed && ord.remaining_units > 0;
            let new_locked = if !ord.closed {
                ord.escrowed_xcr.bits() as u128
            } else {
                0
            };
            let new_h = (update_acc && new_active).then(|| order_leaf_hash(&ord));
            let old = self.book_orders.insert(oid, ord);
            let old_locked = old
                .as_ref()
                .filter(|o| !o.closed)
                .map_or(0, |o| o.escrowed_xcr.bits() as u128);
            self.locked_contracts_total_bits =
                self.locked_contracts_total_bits - old_locked + new_locked;
            if ord_seq > self.max_order_seq {
                self.max_order_seq = ord_seq;
            } else if old
                .as_ref()
                .is_some_and(|o| o.seq_priority == self.max_order_seq && ord_seq < o.seq_priority)
            {
                self.max_order_seq = self
                    .book_orders
                    .values()
                    .map(|o| o.seq_priority)
                    .max()
                    .unwrap_or(0);
            }
            if update_acc {
                let old_h = old
                    .as_ref()
                    .filter(|o| !o.closed && o.remaining_units > 0)
                    .map(order_leaf_hash);
                self.state_tree.replace(old_h.as_ref(), new_h);
            }
        }
        for (owner, aid, new_units) in asset_updates {
            let old_units = self.asset_balances.insert((owner, aid), new_units);
            if update_acc {
                let old_h = old_units
                    .filter(|&u| u > 0)
                    .map(|u| asset_bal_leaf_hash(&owner, &aid, u));
                let new_h = (new_units > 0).then(|| asset_bal_leaf_hash(&owner, &aid, new_units));
                self.state_tree.replace(old_h.as_ref(), new_h);
            }
        }
    }

    pub fn apply_pocket_and_burn_updates(
        &mut self,
        pocket_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
        update_acc: bool,
    ) {
        for (addr, new_bal) in pocket_updates {
            if let Some(sp) = self.pockets.get_mut(&addr) {
                let old_bal = sp.state.balance;
                let old_p = pocket_leaf_hash(&addr, &sp.state);
                sp.state.balance = new_bal;
                self.pockets_total_bits =
                    self.pockets_total_bits - (old_bal.bits() as u128) + (new_bal.bits() as u128);
                if update_acc {
                    let new_p = pocket_leaf_hash(&addr, &sp.state);
                    self.state_tree.replace(Some(&old_p), Some(new_p));
                }
            }
        }
        if !fee_burned.is_zero() {
            self.circulating_supply = self
                .circulating_supply
                .checked_sub(fee_burned)
                .unwrap_or(Amount::ZERO);
            self.total_burned = self.total_burned.saturating_add(fee_burned);
        }
    }
}
