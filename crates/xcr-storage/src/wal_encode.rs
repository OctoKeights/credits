// SPDX-License-Identifier: Apache-2.0

//! Byte encoding of each write-ahead log record.

use xcr_crypto::HYBRID_KEY_BUNDLE_BYTES;

use crate::wal_codec::{
    encode_asset_updates, encode_book_orders, encode_pocket_updates, encode_var_count,
    encoded_var_count_len,
};
use crate::wal_record::{
    TAG_CLAIM_STEALTH_UTXO, TAG_PUBLISH_KEY_BUNDLE, TAG_RECORD_EPOCH_SETTLEMENT,
    TAG_RECORD_FAST_FINALITY, TAG_RECORD_SPENT_NULLIFIERS, TAG_SETTLE_CHECK,
    TAG_UPSERT_CANCELLABLE_SEND, TAG_UPSERT_DEED_OR_ENDORSEMENT, TAG_UPSERT_GOV_OR_SHIELD,
    TAG_UPSERT_GROUP_PLEDGE, TAG_UPSERT_HANDLE, TAG_UPSERT_HELD_GIFT_OR_BURN, TAG_UPSERT_HTLC,
    TAG_UPSERT_LANE_OR_BUNDLE, TAG_UPSERT_LIQUIDITY_POOL, TAG_UPSERT_ORDER_BOOK,
    TAG_UPSERT_PAYCHAN, TAG_UPSERT_POCKET, TAG_UPSERT_PQ_POOL, TAG_UPSERT_PRICE_OR_FREE_TRANSFER,
    TAG_UPSERT_RESTRICTED_KEY, TAG_UPSERT_SCRIPT_VAULT, TAG_UPSERT_SESSION_STATE, TAG_UPSERT_TOKEN,
    TAG_UPSERT_VAULT, TAG_UPSERT_VAULT_STATE, WalRecord,
};
use crate::{cancellable_sends, guardian_and_family, legacy_splits, offline_allowances};

impl WalRecord {
    pub fn payload_size_hint(&self) -> usize {
        match self {
            Self::PublishKeyBundle { .. } => 32 + HYBRID_KEY_BUNDLE_BYTES,
            Self::RecordSpentNullifiers { nullifiers } => 4 + nullifiers.len() * 32,
            Self::UpsertOfflineAllowance {
                allowance,
                auto_onboard_pocket,
                pocket_updates,
                ..
            } => offline_allowances::payload_size_hint(
                allowance,
                auto_onboard_pocket.is_some(),
                pocket_updates.len(),
            ),
            Self::UpsertGuardianKey { .. }
            | Self::UpsertLimitedKeyLimits { .. }
            | Self::LimitedKeySpendNote(_) => guardian_and_family::payload_size_hint(self),
            Self::UpsertCancellableSend { pocket_updates, .. } => {
                cancellable_sends::record_size(pocket_updates.len())
            }
            Self::UpsertLegacyState { state, .. } => legacy_splits::payload_size_hint(state),
            Self::Archive(rec) => rec.payload_size_hint(),
            Self::UpsertVaultState {
                tx_id,
                vault,
                pocket_updates,
                ..
            } => {
                100 + if tx_id.is_some() { 32 } else { 0 }
                    + vault.pending.len() * 56
                    + encoded_var_count_len(pocket_updates.len())
                    + pocket_updates.len() * 40
            }
            Self::UpsertPqPool {
                nullifiers,
                notes,
                roots,
                frontier,
                pocket_updates,
                ..
            } => {
                56 + encoded_var_count_len(nullifiers.len())
                    + nullifiers.len() * 32
                    + frontier.len()
                    + notes.iter().map(|n| 2 + n.len()).sum::<usize>()
                    + roots.len() * 32
                    + encoded_var_count_len(pocket_updates.len())
                    + pocket_updates.len() * 40
            }
            Self::UpsertPocket { .. } => 105,
            Self::RecordFastFinality { nullifier, .. } => {
                153 + if nullifier.is_some() { 32 } else { 0 }
            }
            Self::RecordEpochSettlement { payouts, .. } => 36 + payouts.len() * 40,
            Self::UpsertVault { .. } => 81,
            Self::ClaimStealthUtxo { .. } => 144,
            Self::KeepStealthRemainder { .. } => 40,
            Self::UpsertHtlc {
                htlc,
                pocket_updates,
                ..
            } => {
                154 + if htlc.revealed_preimage.is_some() {
                    32
                } else {
                    0
                } + encoded_var_count_len(pocket_updates.len())
                    + pocket_updates.len() * 40
            }
            Self::UpsertPayChan { pocket_updates, .. } => {
                162 + encoded_var_count_len(pocket_updates.len()) + pocket_updates.len() * 40
            }
            Self::SettleCheck { pocket_updates, .. } => {
                40 + encoded_var_count_len(pocket_updates.len()) + pocket_updates.len() * 40
            }
            Self::UpsertScriptVault { pocket_updates, .. } => {
                113 + encoded_var_count_len(pocket_updates.len()) + pocket_updates.len() * 40
            }
            Self::UpsertSessionState { pocket_updates, .. } => {
                81 + encoded_var_count_len(pocket_updates.len()) + pocket_updates.len() * 40
            }
            Self::UpsertToken {
                asset,
                balance_updates,
                pocket_updates,
                ..
            } => {
                33 + asset.as_ref().map_or(0, |a| 74 + a.ticker.len())
                    + encoded_var_count_len(balance_updates.len())
                    + balance_updates.len() * 72
                    + 8
                    + encoded_var_count_len(pocket_updates.len())
                    + pocket_updates.len() * 40
            }
            Self::UpsertGroupPledge {
                group_pledge,
                pocket_updates,
                ..
            } => {
                129 + group_pledge.title.len()
                    + 19
                    + group_pledge.pledges.len() * 40
                    + 8
                    + encoded_var_count_len(pocket_updates.len())
                    + pocket_updates.len() * 40
            }
            Self::UpsertOrderBook {
                order_updates,
                asset_updates,
                pocket_updates,
                ..
            } => {
                40 + encoded_var_count_len(order_updates.len())
                    + order_updates.len() * 130
                    + encoded_var_count_len(asset_updates.len())
                    + asset_updates.len() * 72
                    + encoded_var_count_len(pocket_updates.len())
                    + pocket_updates.len() * 40
            }
            Self::UpsertHandle {
                handle,
                pocket_updates,
                ..
            } => {
                116 + handle.name.len()
                    + handle.stealth_uri.len()
                    + encoded_var_count_len(pocket_updates.len())
                    + pocket_updates.len() * 40
            }
            Self::UpsertLaneOrBundle {
                lane_update,
                order_updates,
                asset_updates,
                pocket_updates,
                ..
            } => {
                41 + if lane_update.is_some() { 44 } else { 0 }
                    + encoded_var_count_len(order_updates.len())
                    + order_updates.len() * 130
                    + encoded_var_count_len(asset_updates.len())
                    + asset_updates.len() * 72
                    + encoded_var_count_len(pocket_updates.len())
                    + pocket_updates.len() * 40
            }
            Self::UpsertDeedOrEndorsement {
                deed,
                endorsement,
                pocket_updates,
                ..
            } => {
                42 + deed
                    .as_ref()
                    .map_or(0, |a| 130 + a.collection.len() + a.title.len())
                    + endorsement.as_ref().map_or(0, |att| 138 + att.schema.len())
                    + encoded_var_count_len(pocket_updates.len())
                    + pocket_updates.len() * 40
            }
            Self::UpsertGovOrShield {
                poll,
                delegate_update,
                shield,
                pocket_updates,
                ..
            } => {
                43 + poll.as_ref().map_or(0, |p| {
                    84 + p.title.len() + p.param_key.len() + p.votes.len() * 33
                }) + if delegate_update.is_some() { 64 } else { 0 }
                    + shield.as_ref().map_or(0, |sh| {
                        41 + encoded_var_count_len(sh.allowlist.len()) + sh.allowlist.len() * 32
                    })
                    + encoded_var_count_len(pocket_updates.len())
                    + pocket_updates.len() * 40
            }
            Self::UpsertLiquidityPool {
                pool,
                lp_updates,
                order_updates,
                asset_updates,
                pocket_updates,
                ..
            } => {
                41 + if pool.is_some() { 56 } else { 0 }
                    + encoded_var_count_len(lp_updates.len())
                    + lp_updates.len() * 72
                    + encoded_var_count_len(order_updates.len())
                    + order_updates.len() * 130
                    + encoded_var_count_len(asset_updates.len())
                    + asset_updates.len() * 72
                    + encoded_var_count_len(pocket_updates.len())
                    + pocket_updates.len() * 40
            }
            Self::UpsertPriceOrFreeTransfer {
                oracle_report,
                free_slot,
                pocket_updates,
                ..
            } => {
                42 + oracle_report
                    .as_ref()
                    .map_or(0, |(feed, _, _, _)| 49 + feed.len())
                    + if free_slot.is_some() { 41 } else { 0 }
                    + encoded_var_count_len(pocket_updates.len())
                    + pocket_updates.len() * 40
            }
            Self::UpsertHeldGiftOrBurn {
                held_payment,
                drop_entry,
                auto_onboard_pocket,
                asset_supply_update,
                asset_updates,
                pocket_updates,
                ..
            } => {
                44 + if held_payment.is_some() { 113 } else { 0 }
                    + drop_entry
                        .as_ref()
                        .map_or(0, |rp| 116 + rp.claimants.len() * 32)
                    + if auto_onboard_pocket.is_some() {
                        105
                    } else {
                        0
                    }
                    + if asset_supply_update.is_some() { 40 } else { 0 }
                    + encoded_var_count_len(asset_updates.len())
                    + asset_updates.len() * 72
                    + encoded_var_count_len(pocket_updates.len())
                    + pocket_updates.len() * 40
            }
            Self::UpsertRestrictedKey {
                proxy_bind,
                poll,
                order_updates,
                asset_updates,
                pocket_updates,
                ..
            } => {
                42 + if proxy_bind.is_some() { 66 } else { 0 }
                    + poll.as_ref().map_or(0, |p| {
                        84 + p.title.len() + p.param_key.len() + p.votes.len() * 33
                    })
                    + encoded_var_count_len(order_updates.len())
                    + order_updates.len() * 130
                    + encoded_var_count_len(asset_updates.len())
                    + asset_updates.len() * 72
                    + encoded_var_count_len(pocket_updates.len())
                    + pocket_updates.len() * 40
            }
        }
    }

    pub fn encode_payload_into(&self, out: &mut Vec<u8>) -> u8 {
        out.reserve(self.payload_size_hint());
        match self {
            Self::PublishKeyBundle { address, bundle } => {
                out.extend_from_slice(address.as_bytes());
                out.extend_from_slice(&bundle.to_bytes());
                TAG_PUBLISH_KEY_BUNDLE
            }
            Self::UpsertPqPool {
                tx_id,
                nullifiers,
                notes,
                roots,
                frontier,
                new_pool_balance,
                pocket_updates,
                fee_burned,
            } => {
                out.extend_from_slice(tx_id.as_bytes());
                encode_var_count(out, nullifiers.len());
                nullifiers
                    .iter()
                    .for_each(|n| out.extend_from_slice(n.as_bytes()));
                out.extend_from_slice(
                    &u16::try_from(notes.len()).unwrap_or(u16::MAX).to_le_bytes(),
                );
                for n in notes {
                    out.extend_from_slice(
                        &u16::try_from(n.len()).unwrap_or(u16::MAX).to_le_bytes(),
                    );
                    out.extend_from_slice(n);
                }
                out.extend_from_slice(
                    &u32::try_from(roots.len()).unwrap_or(u32::MAX).to_le_bytes(),
                );
                roots
                    .iter()
                    .for_each(|r| out.extend_from_slice(r.as_bytes()));
                out.extend_from_slice(
                    &u16::try_from(frontier.len())
                        .unwrap_or(u16::MAX)
                        .to_le_bytes(),
                );
                out.extend_from_slice(frontier);
                out.extend_from_slice(&new_pool_balance.bits().to_le_bytes());
                out.extend_from_slice(&fee_burned.bits().to_le_bytes());
                encode_pocket_updates(out, pocket_updates);
                TAG_UPSERT_PQ_POOL
            }
            Self::UpsertOfflineAllowance {
                tx_id,
                allowance,
                auto_onboard_pocket,
                pocket_updates,
                fee_burned,
            } => offline_allowances::encode_payload(
                out,
                tx_id,
                allowance,
                auto_onboard_pocket,
                pocket_updates,
                *fee_burned,
            ),
            Self::RecordSpentNullifiers { nullifiers } => {
                out.extend_from_slice(
                    &u32::try_from(nullifiers.len())
                        .unwrap_or(u32::MAX)
                        .to_le_bytes(),
                );
                nullifiers
                    .iter()
                    .for_each(|n| out.extend_from_slice(n.as_bytes()));
                TAG_RECORD_SPENT_NULLIFIERS
            }
            Self::UpsertGuardianKey { .. }
            | Self::UpsertLimitedKeyLimits { .. }
            | Self::LimitedKeySpendNote(_) => guardian_and_family::encode(self, out),
            Self::UpsertCancellableSend {
                tx_id,
                send,
                pocket_updates,
                fee_burned,
            } => {
                cancellable_sends::encode_record(out, tx_id, send, pocket_updates, *fee_burned);
                TAG_UPSERT_CANCELLABLE_SEND
            }
            Self::UpsertLegacyState { owner, state } => {
                legacy_splits::encode_payload(out, owner, state)
            }
            Self::Archive(rec) => rec.encode_payload(out),
            Self::UpsertVaultState {
                tx_id,
                owner,
                vault,
                pocket_updates,
                fee_burned,
            } => {
                match tx_id {
                    Some(id) => {
                        out.push(1);
                        out.extend_from_slice(id.as_bytes());
                    }
                    None => out.push(0),
                }
                out.extend_from_slice(owner.as_bytes());
                out.extend_from_slice(&vault.balance.bits().to_le_bytes());
                out.extend_from_slice(&vault.timelock_ms.to_le_bytes());
                out.push(vault.guardian_threshold);
                out.extend_from_slice(vault.pq_guardian_root.as_bytes());
                out.extend_from_slice(&vault.next_withdrawal_id.to_le_bytes());
                out.extend_from_slice(
                    &u16::try_from(vault.pending.len())
                        .unwrap_or(u16::MAX)
                        .to_le_bytes(),
                );
                for w in &vault.pending {
                    out.extend_from_slice(&w.id.to_le_bytes());
                    out.extend_from_slice(w.destination.as_bytes());
                    out.extend_from_slice(&w.amount.bits().to_le_bytes());
                    out.extend_from_slice(&w.unlock_at_ms.to_le_bytes());
                }
                out.extend_from_slice(&fee_burned.bits().to_le_bytes());
                encode_pocket_updates(out, pocket_updates);
                TAG_UPSERT_VAULT_STATE
            }
            Self::UpsertPocket {
                address,
                public_key,
                state,
            } => {
                out.extend_from_slice(address.as_bytes());
                out.push(public_key.scheme as u8);
                out.extend_from_slice(public_key.merkle_root.as_bytes());
                out.extend_from_slice(&state.balance.bits().to_le_bytes());
                out.extend_from_slice(&state.nonce.to_le_bytes());
                out.extend_from_slice(&state.daily_spent.bits().to_le_bytes());
                out.extend_from_slice(&state.daily_limit.bits().to_le_bytes());
                out.extend_from_slice(&state.current_day.to_le_bytes());
                TAG_UPSERT_POCKET
            }
            Self::RecordFastFinality {
                tx_id,
                sender,
                new_nonce,
                new_balance,
                new_daily_spent,
                day_index,
                recipient_stealth,
                stealth_amount,
                fee_worker,
                fee_burned,
                nullifier,
            } => {
                out.extend_from_slice(tx_id.as_bytes());
                out.extend_from_slice(sender.as_bytes());
                out.extend_from_slice(&new_nonce.to_le_bytes());
                out.extend_from_slice(&new_balance.bits().to_le_bytes());
                out.extend_from_slice(&new_daily_spent.bits().to_le_bytes());
                out.extend_from_slice(&day_index.to_le_bytes());
                out.extend_from_slice(recipient_stealth.as_bytes());
                out.extend_from_slice(&stealth_amount.bits().to_le_bytes());
                out.extend_from_slice(&fee_worker.bits().to_le_bytes());
                out.extend_from_slice(&fee_burned.bits().to_le_bytes());
                match nullifier {
                    Some(n) => {
                        out.push(1);
                        out.extend_from_slice(n.as_bytes());
                    }
                    None => out.push(0),
                }
                TAG_RECORD_FAST_FINALITY
            }
            Self::RecordEpochSettlement {
                epoch,
                minted_emission,
                worker_fees,
                burned_fees,
                payouts,
            } => {
                out.extend_from_slice(&epoch.0.to_le_bytes());
                out.extend_from_slice(&minted_emission.bits().to_le_bytes());
                out.extend_from_slice(&worker_fees.bits().to_le_bytes());
                out.extend_from_slice(&burned_fees.bits().to_le_bytes());
                out.extend_from_slice(
                    &u32::try_from(payouts.len())
                        .unwrap_or(u32::MAX)
                        .to_le_bytes(),
                );
                for (addr, amt) in payouts {
                    out.extend_from_slice(addr.as_bytes());
                    out.extend_from_slice(&amt.bits().to_le_bytes());
                }
                TAG_RECORD_EPOCH_SETTLEMENT
            }
            Self::UpsertVault {
                owner,
                timelock_ms,
                balance,
                guardian_threshold,
                pq_guardian_root,
            } => {
                out.extend_from_slice(owner.as_bytes());
                out.extend_from_slice(&timelock_ms.to_le_bytes());
                out.extend_from_slice(&balance.bits().to_le_bytes());
                out.push(*guardian_threshold);
                out.extend_from_slice(pq_guardian_root.as_bytes());
                TAG_UPSERT_VAULT
            }
            Self::ClaimStealthUtxo {
                tx_id,
                one_time_address,
                claimant_pocket,
                new_pocket_balance,
                fee_burned,
                claim_nullifier,
            } => {
                out.extend_from_slice(tx_id.as_bytes());
                out.extend_from_slice(one_time_address.as_bytes());
                out.extend_from_slice(claimant_pocket.as_bytes());
                out.extend_from_slice(&new_pocket_balance.bits().to_le_bytes());
                out.extend_from_slice(&fee_burned.bits().to_le_bytes());
                out.extend_from_slice(claim_nullifier.as_bytes());
                TAG_CLAIM_STEALTH_UTXO
            }
            Self::KeepStealthRemainder {
                one_time_address,
                amount,
            } => {
                out.extend_from_slice(one_time_address.as_bytes());
                out.extend_from_slice(&amount.bits().to_le_bytes());
                crate::wal_record::TAG_KEEP_STEALTH_REMAINDER
            }
            Self::UpsertHtlc {
                htlc,
                pocket_updates,
                fee_burned,
            } => {
                out.extend_from_slice(htlc.escrow_id.as_bytes());
                out.extend_from_slice(htlc.sender.as_bytes());
                out.extend_from_slice(htlc.recipient.as_bytes());
                out.extend_from_slice(&htlc.amount.bits().to_le_bytes());
                out.extend_from_slice(htlc.hashlock.as_bytes());
                out.extend_from_slice(&htlc.expiry_unix.to_le_bytes());
                out.push(htlc.status);
                match htlc.revealed_preimage {
                    Some(pre) => {
                        out.push(1);
                        out.extend_from_slice(&pre);
                    }
                    None => out.push(0),
                }
                out.extend_from_slice(&fee_burned.bits().to_le_bytes());
                encode_pocket_updates(out, pocket_updates);
                TAG_UPSERT_HTLC
            }
            Self::UpsertPayChan {
                channel,
                pocket_updates,
                fee_burned,
            } => {
                out.extend_from_slice(channel.channel_id.as_bytes());
                out.extend_from_slice(channel.payer.as_bytes());
                out.push(channel.payer_pubkey.scheme as u8);
                out.extend_from_slice(channel.payer_pubkey.merkle_root.as_bytes());
                out.extend_from_slice(channel.payee.as_bytes());
                out.extend_from_slice(&channel.deposit.bits().to_le_bytes());
                out.extend_from_slice(&channel.expiry_unix.to_le_bytes());
                out.push(channel.closed as u8);
                out.extend_from_slice(&channel.settled_amount.bits().to_le_bytes());
                out.extend_from_slice(&fee_burned.bits().to_le_bytes());
                encode_pocket_updates(out, pocket_updates);
                TAG_UPSERT_PAYCHAN
            }
            Self::SettleCheck {
                check_id,
                pocket_updates,
                fee_burned,
            } => {
                out.extend_from_slice(check_id.as_bytes());
                out.extend_from_slice(&fee_burned.bits().to_le_bytes());
                encode_pocket_updates(out, pocket_updates);
                TAG_SETTLE_CHECK
            }
            Self::UpsertScriptVault {
                vault,
                pocket_updates,
                fee_burned,
            } => {
                out.extend_from_slice(vault.vault_id.as_bytes());
                out.extend_from_slice(vault.depositor.as_bytes());
                out.extend_from_slice(vault.script_hash.as_bytes());
                out.extend_from_slice(&vault.amount.bits().to_le_bytes());
                out.push(vault.spent as u8);
                out.extend_from_slice(&fee_burned.bits().to_le_bytes());
                encode_pocket_updates(out, pocket_updates);
                TAG_UPSERT_SCRIPT_VAULT
            }
            Self::UpsertSessionState {
                tx_id,
                state,
                pocket_updates,
                fee_burned,
            } => {
                out.extend_from_slice(tx_id.as_bytes());
                out.extend_from_slice(state.session_id.as_bytes());
                out.extend_from_slice(&state.cumulative_spent.bits().to_le_bytes());
                out.push(state.revoked as u8);
                out.extend_from_slice(&fee_burned.bits().to_le_bytes());
                encode_pocket_updates(out, pocket_updates);
                TAG_UPSERT_SESSION_STATE
            }
            Self::UpsertToken {
                tx_id,
                asset,
                balance_updates,
                pocket_updates,
                fee_burned,
            } => {
                out.extend_from_slice(tx_id.as_bytes());
                match asset {
                    Some(a) => {
                        out.push(1);
                        out.extend_from_slice(a.asset_id.as_bytes());
                        out.extend_from_slice(a.issuer.as_bytes());
                        out.push(u8::try_from(a.ticker.len()).unwrap_or(u8::MAX));
                        out.extend_from_slice(a.ticker.as_bytes());
                        out.extend_from_slice(&a.total_supply.to_le_bytes());
                        out.push(a.decimals);
                    }
                    None => out.push(0),
                }
                encode_asset_updates(out, balance_updates);
                out.extend_from_slice(&fee_burned.bits().to_le_bytes());
                encode_pocket_updates(out, pocket_updates);
                TAG_UPSERT_TOKEN
            }
            Self::UpsertGroupPledge {
                tx_id,
                group_pledge,
                pocket_updates,
                fee_burned,
            } => {
                out.extend_from_slice(tx_id.as_bytes());
                out.extend_from_slice(group_pledge.group_pledge_id.as_bytes());
                out.extend_from_slice(group_pledge.creator.as_bytes());
                out.extend_from_slice(group_pledge.beneficiary.as_bytes());
                out.push(u8::try_from(group_pledge.title.len()).unwrap_or(u8::MAX));
                out.extend_from_slice(group_pledge.title.as_bytes());
                out.extend_from_slice(&group_pledge.goal_amount.bits().to_le_bytes());
                out.extend_from_slice(&group_pledge.deadline_unix.to_le_bytes());
                out.push(group_pledge.status);
                out.extend_from_slice(
                    &u16::try_from(group_pledge.pledges.len())
                        .unwrap_or(u16::MAX)
                        .to_le_bytes(),
                );
                for (b, amt) in &group_pledge.pledges {
                    out.extend_from_slice(b.as_bytes());
                    out.extend_from_slice(&amt.bits().to_le_bytes());
                }
                out.extend_from_slice(&fee_burned.bits().to_le_bytes());
                encode_pocket_updates(out, pocket_updates);
                TAG_UPSERT_GROUP_PLEDGE
            }
            Self::UpsertOrderBook {
                tx_id,
                order_updates,
                asset_updates,
                pocket_updates,
                fee_burned,
            } => {
                out.extend_from_slice(tx_id.as_bytes());
                encode_book_orders(out, order_updates);
                encode_asset_updates(out, asset_updates);
                out.extend_from_slice(&fee_burned.bits().to_le_bytes());
                encode_pocket_updates(out, pocket_updates);
                TAG_UPSERT_ORDER_BOOK
            }
            Self::UpsertHandle {
                tx_id,
                handle,
                pocket_updates,
                fee_burned,
            } => {
                out.extend_from_slice(tx_id.as_bytes());
                out.push(u8::try_from(handle.name.len()).unwrap_or(u8::MAX));
                out.extend_from_slice(handle.name.as_bytes());
                out.extend_from_slice(handle.owner.as_bytes());
                out.push(handle.owner_pubkey.scheme as u8);
                out.extend_from_slice(handle.owner_pubkey.merkle_root.as_bytes());
                out.extend_from_slice(
                    &u16::try_from(handle.stealth_uri.len())
                        .unwrap_or(u16::MAX)
                        .to_le_bytes(),
                );
                out.extend_from_slice(handle.stealth_uri.as_bytes());
                out.extend_from_slice(&handle.registered_epoch.to_le_bytes());
                out.extend_from_slice(&fee_burned.bits().to_le_bytes());
                encode_pocket_updates(out, pocket_updates);
                TAG_UPSERT_HANDLE
            }
            Self::UpsertLaneOrBundle {
                tx_id,
                lane_update,
                order_updates,
                asset_updates,
                pocket_updates,
                fee_burned,
            } => {
                out.extend_from_slice(tx_id.as_bytes());
                match lane_update {
                    Some((owner, lane_id, seq)) => {
                        out.push(1);
                        out.extend_from_slice(owner.as_bytes());
                        out.extend_from_slice(&lane_id.to_le_bytes());
                        out.extend_from_slice(&seq.to_le_bytes());
                    }
                    None => out.push(0),
                }
                encode_book_orders(out, order_updates);
                encode_asset_updates(out, asset_updates);
                out.extend_from_slice(&fee_burned.bits().to_le_bytes());
                encode_pocket_updates(out, pocket_updates);
                TAG_UPSERT_LANE_OR_BUNDLE
            }
            Self::UpsertDeedOrEndorsement {
                tx_id,
                deed,
                endorsement,
                pocket_updates,
                fee_burned,
            } => {
                out.extend_from_slice(tx_id.as_bytes());
                match deed {
                    Some(a) => {
                        out.push(1);
                        out.extend_from_slice(a.deed_id.as_bytes());
                        out.extend_from_slice(a.issuer.as_bytes());
                        out.extend_from_slice(a.owner.as_bytes());
                        out.push(u8::try_from(a.collection.len()).unwrap_or(u8::MAX));
                        out.extend_from_slice(a.collection.as_bytes());
                        out.push(u8::try_from(a.title.len()).unwrap_or(u8::MAX));
                        out.extend_from_slice(a.title.as_bytes());
                        out.extend_from_slice(a.content_hash.as_bytes());
                    }
                    None => out.push(0),
                }
                match endorsement {
                    Some(att) => {
                        out.push(1);
                        out.extend_from_slice(att.endorsement_id.as_bytes());
                        out.extend_from_slice(att.endorser.as_bytes());
                        out.extend_from_slice(att.subject.as_bytes());
                        out.push(u8::try_from(att.schema.len()).unwrap_or(u8::MAX));
                        out.extend_from_slice(att.schema.as_bytes());
                        out.extend_from_slice(att.claim_commitment.as_bytes());
                        out.extend_from_slice(&att.expiry_unix.to_le_bytes());
                        out.push(att.revoked as u8);
                    }
                    None => out.push(0),
                }
                out.extend_from_slice(&fee_burned.bits().to_le_bytes());
                encode_pocket_updates(out, pocket_updates);
                TAG_UPSERT_DEED_OR_ENDORSEMENT
            }
            Self::UpsertGovOrShield {
                tx_id,
                poll,
                delegate_update,
                shield,
                pocket_updates,
                fee_burned,
            } => {
                out.extend_from_slice(tx_id.as_bytes());
                match poll {
                    Some(p) => {
                        out.push(1);
                        out.extend_from_slice(p.poll_id.as_bytes());
                        out.extend_from_slice(p.proposer.as_bytes());
                        out.push(u8::try_from(p.title.len()).unwrap_or(u8::MAX));
                        out.extend_from_slice(p.title.as_bytes());
                        out.push(u8::try_from(p.param_key.len()).unwrap_or(u8::MAX));
                        out.extend_from_slice(p.param_key.as_bytes());
                        out.extend_from_slice(&p.param_value.to_le_bytes());
                        out.extend_from_slice(&p.deadline_unix.to_le_bytes());
                        out.extend_from_slice(
                            &u16::try_from(p.votes.len())
                                .unwrap_or(u16::MAX)
                                .to_le_bytes(),
                        );
                        for (v, ch) in &p.votes {
                            out.extend_from_slice(v.as_bytes());
                            out.push(*ch);
                        }
                    }
                    None => out.push(0),
                }
                match delegate_update {
                    Some((del, delegate)) => {
                        out.push(1);
                        out.extend_from_slice(del.as_bytes());
                        out.extend_from_slice(delegate.as_bytes());
                    }
                    None => out.push(0),
                }
                match shield {
                    Some(sh) => {
                        out.push(1);
                        out.extend_from_slice(sh.owner.as_bytes());
                        out.extend_from_slice(&sh.min_deposit.bits().to_le_bytes());
                        out.push(sh.strict_allowlist_only as u8);
                        encode_var_count(out, sh.allowlist.len());
                        for a in &sh.allowlist {
                            out.extend_from_slice(a.as_bytes());
                        }
                    }
                    None => out.push(0),
                }
                out.extend_from_slice(&fee_burned.bits().to_le_bytes());
                encode_pocket_updates(out, pocket_updates);
                TAG_UPSERT_GOV_OR_SHIELD
            }
            Self::UpsertLiquidityPool {
                tx_id,
                pool,
                lp_updates,
                order_updates,
                asset_updates,
                pocket_updates,
                fee_burned,
            } => {
                out.extend_from_slice(tx_id.as_bytes());
                match pool {
                    Some(p) => {
                        out.push(1);
                        out.extend_from_slice(p.asset_id.as_bytes());
                        out.extend_from_slice(&p.reserve_xcr.bits().to_le_bytes());
                        out.extend_from_slice(&p.reserve_asset.to_le_bytes());
                        out.extend_from_slice(&p.total_lp_shares.to_le_bytes());
                    }
                    None => out.push(0),
                }
                encode_asset_updates(out, lp_updates);
                encode_book_orders(out, order_updates);
                encode_asset_updates(out, asset_updates);
                out.extend_from_slice(&fee_burned.bits().to_le_bytes());
                encode_pocket_updates(out, pocket_updates);
                TAG_UPSERT_LIQUIDITY_POOL
            }
            Self::UpsertPriceOrFreeTransfer {
                tx_id,
                oracle_report,
                free_slot,
                pocket_updates,
                fee_burned,
            } => {
                out.extend_from_slice(tx_id.as_bytes());
                match oracle_report {
                    Some((feed, rep, price, ts)) => {
                        out.push(1);
                        out.push(u8::try_from(feed.len()).unwrap_or(u8::MAX));
                        out.extend_from_slice(feed.as_bytes());
                        out.extend_from_slice(rep.as_bytes());
                        out.extend_from_slice(&price.to_le_bytes());
                        out.extend_from_slice(&ts.to_le_bytes());
                    }
                    None => out.push(0),
                }
                match free_slot {
                    Some((snd, day, used)) => {
                        out.push(1);
                        out.extend_from_slice(snd.as_bytes());
                        out.extend_from_slice(&day.to_le_bytes());
                        out.push(*used);
                    }
                    None => out.push(0),
                }
                out.extend_from_slice(&fee_burned.bits().to_le_bytes());
                encode_pocket_updates(out, pocket_updates);
                TAG_UPSERT_PRICE_OR_FREE_TRANSFER
            }
            Self::UpsertHeldGiftOrBurn {
                tx_id,
                held_payment,
                drop_entry,
                auto_onboard_pocket,
                asset_supply_update,
                asset_updates,
                pocket_updates,
                total_burned_delta,
            } => {
                out.extend_from_slice(tx_id.as_bytes());
                match held_payment {
                    Some(c) => {
                        out.push(1);
                        out.extend_from_slice(c.claim_id.as_bytes());
                        out.extend_from_slice(c.sender.as_bytes());
                        out.extend_from_slice(c.recipient.as_bytes());
                        out.extend_from_slice(&c.amount.bits().to_le_bytes());
                        out.extend_from_slice(&c.expiry_unix.to_le_bytes());
                        out.push(c.closed as u8);
                    }
                    None => out.push(0),
                }
                match drop_entry {
                    Some(rp) => {
                        out.push(1);
                        out.extend_from_slice(rp.drop_id.as_bytes());
                        out.extend_from_slice(rp.creator.as_bytes());
                        out.extend_from_slice(&rp.each_amount.bits().to_le_bytes());
                        out.extend_from_slice(&rp.remaining_claims.to_le_bytes());
                        out.extend_from_slice(rp.secret_hash.as_bytes());
                        out.extend_from_slice(&rp.expiry_unix.to_le_bytes());
                        out.extend_from_slice(
                            &u16::try_from(rp.claimants.len())
                                .unwrap_or(u16::MAX)
                                .to_le_bytes(),
                        );
                        for cl in &rp.claimants {
                            out.extend_from_slice(cl.as_bytes());
                        }
                    }
                    None => out.push(0),
                }
                match auto_onboard_pocket {
                    Some((addr, pk, st)) => {
                        out.push(1);
                        out.extend_from_slice(addr.as_bytes());
                        out.push(pk.scheme as u8);
                        out.extend_from_slice(pk.merkle_root.as_bytes());
                        out.extend_from_slice(&st.balance.bits().to_le_bytes());
                        out.extend_from_slice(&st.nonce.to_le_bytes());
                        out.extend_from_slice(&st.daily_spent.bits().to_le_bytes());
                        out.extend_from_slice(&st.daily_limit.bits().to_le_bytes());
                        out.extend_from_slice(&st.current_day.to_le_bytes());
                    }
                    None => out.push(0),
                }
                match asset_supply_update {
                    Some((aid, new_sup)) => {
                        out.push(1);
                        out.extend_from_slice(aid.as_bytes());
                        out.extend_from_slice(&new_sup.to_le_bytes());
                    }
                    None => out.push(0),
                }
                encode_asset_updates(out, asset_updates);
                out.extend_from_slice(&total_burned_delta.bits().to_le_bytes());
                encode_pocket_updates(out, pocket_updates);
                TAG_UPSERT_HELD_GIFT_OR_BURN
            }
            Self::UpsertRestrictedKey {
                tx_id,
                proxy_bind,
                poll,
                order_updates,
                asset_updates,
                pocket_updates,
                fee_burned,
            } => {
                out.extend_from_slice(tx_id.as_bytes());
                match proxy_bind {
                    Some((owner, pk, role)) => {
                        out.push(1);
                        out.extend_from_slice(owner.as_bytes());
                        out.push(pk.scheme as u8);
                        out.extend_from_slice(pk.merkle_root.as_bytes());
                        out.push(*role);
                    }
                    None => out.push(0),
                }
                match poll {
                    Some(p) => {
                        out.push(1);
                        out.extend_from_slice(p.poll_id.as_bytes());
                        out.extend_from_slice(p.proposer.as_bytes());
                        out.push(u8::try_from(p.title.len()).unwrap_or(u8::MAX));
                        out.extend_from_slice(p.title.as_bytes());
                        out.push(u8::try_from(p.param_key.len()).unwrap_or(u8::MAX));
                        out.extend_from_slice(p.param_key.as_bytes());
                        out.extend_from_slice(&p.param_value.to_le_bytes());
                        out.extend_from_slice(&p.deadline_unix.to_le_bytes());
                        out.extend_from_slice(
                            &u16::try_from(p.votes.len())
                                .unwrap_or(u16::MAX)
                                .to_le_bytes(),
                        );
                        for (v, ch) in &p.votes {
                            out.extend_from_slice(v.as_bytes());
                            out.push(*ch);
                        }
                    }
                    None => out.push(0),
                }
                encode_book_orders(out, order_updates);
                encode_asset_updates(out, asset_updates);
                out.extend_from_slice(&fee_burned.bits().to_le_bytes());
                encode_pocket_updates(out, pocket_updates);
                TAG_UPSERT_RESTRICTED_KEY
            }
        }
    }
}
