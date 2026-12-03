// SPDX-License-Identifier: Apache-2.0

//! Decoding of write-ahead log records read back from disk or from a peer.

use xcr_crypto::{HYBRID_KEY_BUNDLE_BYTES, HybridKeyBundle, PublicKey, SignatureScheme};
use xcr_types::{Address, Amount, EpochId, Hash32, PendingWithdrawal, PocketState, VaultState};

use crate::archival::{ArchiveRecord, TAG_ARCHIVE};
use crate::legacy_splits::TAG_UPSERT_LEGACY_STATE;
use crate::records::{
    StoredDeed, StoredDepositFilter, StoredDrop, StoredEndorsement, StoredGroupPledge,
    StoredHeldPayment, StoredHtlc, StoredLiquidityPool, StoredOnchainHandle, StoredPayChannel,
    StoredPoll, StoredScriptVault, StoredSessionState, StoredToken,
};
use crate::wal_codec::{
    decode_asset_updates, decode_book_orders, decode_pocket_updates, decode_utf8_str,
    decode_var_count, read_u64,
};
use crate::wal_record::{
    MAX_NULLIFIERS_PER_RECORD, MAX_PQ_NOTE_BYTES, MAX_WAL_COLLECTION_ITEMS, TAG_CLAIM_STEALTH_UTXO,
    TAG_PUBLISH_KEY_BUNDLE, TAG_RECORD_EPOCH_SETTLEMENT, TAG_RECORD_FAST_FINALITY,
    TAG_RECORD_SPENT_NULLIFIERS, TAG_SETTLE_CHECK, TAG_UPSERT_CANCELLABLE_SEND,
    TAG_UPSERT_DEED_OR_ENDORSEMENT, TAG_UPSERT_GOV_OR_SHIELD, TAG_UPSERT_GROUP_PLEDGE,
    TAG_UPSERT_HANDLE, TAG_UPSERT_HELD_GIFT_OR_BURN, TAG_UPSERT_HTLC, TAG_UPSERT_LANE_OR_BUNDLE,
    TAG_UPSERT_LIQUIDITY_POOL, TAG_UPSERT_ORDER_BOOK, TAG_UPSERT_PAYCHAN, TAG_UPSERT_POCKET,
    TAG_UPSERT_PQ_POOL, TAG_UPSERT_PRICE_OR_FREE_TRANSFER, TAG_UPSERT_RESTRICTED_KEY,
    TAG_UPSERT_SCRIPT_VAULT, TAG_UPSERT_SESSION_STATE, TAG_UPSERT_TOKEN, TAG_UPSERT_VAULT,
    TAG_UPSERT_VAULT_STATE, WalRecord,
};
use crate::{cancellable_sends, guardian_and_family, legacy_splits, offline_allowances};

impl WalRecord {
    pub(crate) fn decode(tag: u8, bytes: &[u8]) -> Option<Self> {
        match tag {
            TAG_UPSERT_POCKET => {
                if bytes.len() != 32 + 1 + 32 + 8 * 5 {
                    return None;
                }
                let address = Address::from_bytes(bytes[0..32].try_into().ok()?);
                let scheme = SignatureScheme::from_u8(bytes[32])?;
                let merkle_root = Hash32::from_bytes(bytes[33..65].try_into().ok()?);
                let balance = Amount::from_bits(read_u64(bytes, 65)?);
                let nonce = read_u64(bytes, 73)?;
                let daily_spent = Amount::from_bits(read_u64(bytes, 81)?);
                let daily_limit = Amount::from_bits(read_u64(bytes, 89)?);
                let current_day = read_u64(bytes, 97)?;
                Some(Self::UpsertPocket {
                    address,
                    public_key: PublicKey {
                        scheme,
                        merkle_root,
                    },
                    state: PocketState {
                        balance,
                        nonce,
                        daily_spent,
                        daily_limit,
                        current_day,
                    },
                })
            }
            TAG_RECORD_FAST_FINALITY => {
                if bytes.len() < 32 + 32 + 8 * 4 + 32 + 8 * 3 + 1 {
                    return None;
                }
                let tx_id = Hash32::from_bytes(bytes[0..32].try_into().ok()?);
                let sender = Address::from_bytes(bytes[32..64].try_into().ok()?);
                let new_nonce = read_u64(bytes, 64)?;
                let new_balance = Amount::from_bits(read_u64(bytes, 72)?);
                let new_daily_spent = Amount::from_bits(read_u64(bytes, 80)?);
                let day_index = read_u64(bytes, 88)?;
                let recipient_stealth = Address::from_bytes(bytes[96..128].try_into().ok()?);
                let stealth_amount = Amount::from_bits(read_u64(bytes, 128)?);
                let fee_worker = Amount::from_bits(read_u64(bytes, 136)?);
                let fee_burned = Amount::from_bits(read_u64(bytes, 144)?);
                let has_null = bytes[152];
                let nullifier = if has_null == 0 {
                    if bytes.len() != 153 {
                        return None;
                    }
                    None
                } else if has_null == 1 && bytes.len() == 185 {
                    Some(Hash32::from_bytes(bytes[153..185].try_into().ok()?))
                } else {
                    return None;
                };
                Some(Self::RecordFastFinality {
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
                })
            }
            TAG_RECORD_EPOCH_SETTLEMENT => {
                if bytes.len() < 36 {
                    return None;
                }
                let epoch = EpochId(read_u64(bytes, 0)?);
                let minted_emission = Amount::from_bits(read_u64(bytes, 8)?);
                let worker_fees = Amount::from_bits(read_u64(bytes, 16)?);
                let burned_fees = Amount::from_bits(read_u64(bytes, 24)?);
                let count = u32::from_le_bytes(bytes[32..36].try_into().ok()?) as usize;
                if count.checked_mul(40).and_then(|n| n.checked_add(36)) != Some(bytes.len()) {
                    return None;
                }
                let mut payouts = Vec::with_capacity(count);
                let mut pos = 36;
                for _ in 0..count {
                    let addr = Address::from_bytes(bytes[pos..pos + 32].try_into().ok()?);
                    let amt = Amount::from_bits(read_u64(bytes, pos + 32)?);
                    payouts.push((addr, amt));
                    pos += 40;
                }
                Some(Self::RecordEpochSettlement {
                    epoch,
                    minted_emission,
                    worker_fees,
                    burned_fees,
                    payouts,
                })
            }
            TAG_UPSERT_VAULT => {
                if bytes.len() != 32 + 8 + 8 + 1 + 32 {
                    return None;
                }
                let owner = Address::from_bytes(bytes[0..32].try_into().ok()?);
                let timelock_ms = read_u64(bytes, 32)?;
                let balance = Amount::from_bits(read_u64(bytes, 40)?);
                let guardian_threshold = bytes[48];
                let pq_guardian_root = Hash32::from_bytes(bytes[49..81].try_into().ok()?);
                Some(Self::UpsertVault {
                    owner,
                    timelock_ms,
                    balance,
                    guardian_threshold,
                    pq_guardian_root,
                })
            }
            TAG_CLAIM_STEALTH_UTXO => {
                if bytes.len() != 32 + 32 + 32 + 8 + 8 + 32 {
                    return None;
                }
                let tx_id = Hash32::from_bytes(bytes[0..32].try_into().ok()?);
                let one_time_address = Address::from_bytes(bytes[32..64].try_into().ok()?);
                let claimant_pocket = Address::from_bytes(bytes[64..96].try_into().ok()?);
                let new_pocket_balance = Amount::from_bits(read_u64(bytes, 96)?);
                let fee_burned = Amount::from_bits(read_u64(bytes, 104)?);
                let claim_nullifier = Hash32::from_bytes(bytes[112..144].try_into().ok()?);
                Some(Self::ClaimStealthUtxo {
                    tx_id,
                    one_time_address,
                    claimant_pocket,
                    new_pocket_balance,
                    fee_burned,
                    claim_nullifier,
                })
            }
            crate::wal_record::TAG_KEEP_STEALTH_REMAINDER => {
                if bytes.len() != 32 + 8 {
                    return None;
                }
                Some(Self::KeepStealthRemainder {
                    one_time_address: Address::from_bytes(bytes[0..32].try_into().ok()?),
                    amount: Amount::from_bits(read_u64(bytes, 32)?),
                })
            }
            TAG_UPSERT_HTLC => {
                if bytes.len() < 32 * 4 + 16 + 2 + 8 + 1 {
                    return None;
                }
                let escrow_id = Hash32::from_bytes(bytes[0..32].try_into().ok()?);
                let sender = Address::from_bytes(bytes[32..64].try_into().ok()?);
                let recipient = Address::from_bytes(bytes[64..96].try_into().ok()?);
                let amount = Amount::from_bits(read_u64(bytes, 96)?);
                let hashlock = Hash32::from_bytes(bytes[104..136].try_into().ok()?);
                let expiry_unix = read_u64(bytes, 136)?;
                let status = bytes[144];
                let has_pre = bytes[145];
                let mut pos = 146usize;
                let revealed_preimage = if has_pre == 1 {
                    let pre: [u8; 32] = bytes.get(pos..pos + 32)?.try_into().ok()?;
                    pos += 32;
                    Some(pre)
                } else if has_pre == 0 {
                    None
                } else {
                    return None;
                };
                let fee_burned = Amount::from_bits(read_u64(bytes, pos)?);
                pos += 8;
                let pocket_updates = decode_pocket_updates(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::UpsertHtlc {
                    htlc: StoredHtlc {
                        escrow_id,
                        sender,
                        recipient,
                        amount,
                        hashlock,
                        expiry_unix,
                        status,
                        revealed_preimage,
                    },
                    pocket_updates,
                    fee_burned,
                })
            }
            TAG_UPSERT_PAYCHAN => {
                if bytes.len() < 32 + 32 + 1 + 32 + 32 + 16 + 1 + 16 + 1 {
                    return None;
                }
                let channel_id = Hash32::from_bytes(bytes[0..32].try_into().ok()?);
                let payer = Address::from_bytes(bytes[32..64].try_into().ok()?);
                let scheme = SignatureScheme::from_u8(bytes[64])?;
                let merkle_root = Hash32::from_bytes(bytes[65..97].try_into().ok()?);
                let payee = Address::from_bytes(bytes[97..129].try_into().ok()?);
                let deposit = Amount::from_bits(read_u64(bytes, 129)?);
                let expiry_unix = read_u64(bytes, 137)?;
                let closed = bytes[145] != 0;
                let settled_amount = Amount::from_bits(read_u64(bytes, 146)?);
                let fee_burned = Amount::from_bits(read_u64(bytes, 154)?);
                let mut pos = 162usize;
                let pocket_updates = decode_pocket_updates(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::UpsertPayChan {
                    channel: StoredPayChannel {
                        channel_id,
                        payer,
                        payer_pubkey: PublicKey {
                            scheme,
                            merkle_root,
                        },
                        payee,
                        deposit,
                        expiry_unix,
                        closed,
                        settled_amount,
                    },
                    pocket_updates,
                    fee_burned,
                })
            }
            TAG_SETTLE_CHECK => {
                if bytes.len() < 32 + 8 + 1 {
                    return None;
                }
                let check_id = Hash32::from_bytes(bytes[0..32].try_into().ok()?);
                let fee_burned = Amount::from_bits(read_u64(bytes, 32)?);
                let mut pos = 40usize;
                let pocket_updates = decode_pocket_updates(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::SettleCheck {
                    check_id,
                    pocket_updates,
                    fee_burned,
                })
            }
            TAG_UPSERT_SCRIPT_VAULT => {
                if bytes.len() < 32 * 3 + 8 + 1 + 8 + 1 {
                    return None;
                }
                let vault_id = Hash32::from_bytes(bytes[0..32].try_into().ok()?);
                let depositor = Address::from_bytes(bytes[32..64].try_into().ok()?);
                let script_hash = Hash32::from_bytes(bytes[64..96].try_into().ok()?);
                let amount = Amount::from_bits(read_u64(bytes, 96)?);
                let spent = bytes[104] != 0;
                let fee_burned = Amount::from_bits(read_u64(bytes, 105)?);
                let mut pos = 113usize;
                let pocket_updates = decode_pocket_updates(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::UpsertScriptVault {
                    vault: StoredScriptVault {
                        vault_id,
                        depositor,
                        script_hash,
                        amount,
                        spent,
                    },
                    pocket_updates,
                    fee_burned,
                })
            }
            TAG_UPSERT_SESSION_STATE => {
                if bytes.len() < 32 + 32 + 8 + 1 + 8 + 1 {
                    return None;
                }
                let tx_id = Hash32::from_bytes(bytes[0..32].try_into().ok()?);
                let session_id = Hash32::from_bytes(bytes[32..64].try_into().ok()?);
                let cumulative_spent = Amount::from_bits(read_u64(bytes, 64)?);
                let revoked = bytes[72] != 0;
                let fee_burned = Amount::from_bits(read_u64(bytes, 73)?);
                let mut pos = 81usize;
                let pocket_updates = decode_pocket_updates(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::UpsertSessionState {
                    tx_id,
                    state: StoredSessionState {
                        session_id,
                        cumulative_spent,
                        revoked,
                    },
                    pocket_updates,
                    fee_burned,
                })
            }
            TAG_UPSERT_TOKEN => {
                if bytes.len() < 34 {
                    return None;
                }
                let tx_id = Hash32::from_bytes(bytes[0..32].try_into().ok()?);
                let mut pos = 32usize;
                let has_asset = *bytes.get(pos)?;
                pos += 1;
                let asset = if has_asset == 1 {
                    let asset_id = Hash32::from_bytes(bytes.get(pos..pos + 32)?.try_into().ok()?);
                    pos += 32;
                    let issuer = Address::from_bytes(bytes.get(pos..pos + 32)?.try_into().ok()?);
                    pos += 32;
                    let t_len = *bytes.get(pos)? as usize;
                    pos += 1;
                    if t_len == 0 || t_len > 12 || pos + t_len + 9 > bytes.len() {
                        return None;
                    }
                    let ticker = decode_utf8_str(bytes, pos, t_len)?;
                    pos += t_len;
                    let total_supply = read_u64(bytes, pos)?;
                    pos += 8;
                    let decimals = *bytes.get(pos)?;
                    pos += 1;
                    Some(StoredToken {
                        asset_id,
                        issuer,
                        ticker,
                        total_supply,
                        decimals,
                    })
                } else if has_asset == 0 {
                    None
                } else {
                    return None;
                };
                let balance_updates = decode_asset_updates(bytes, &mut pos)?;
                let fee_burned = Amount::from_bits(read_u64(bytes, pos)?);
                pos += 8;
                let pocket_updates = decode_pocket_updates(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::UpsertToken {
                    tx_id,
                    asset,
                    balance_updates,
                    pocket_updates,
                    fee_burned,
                })
            }
            TAG_UPSERT_GROUP_PLEDGE => {
                if bytes.len() < 32 * 4 + 22 {
                    return None;
                }
                let tx_id = Hash32::from_bytes(bytes[0..32].try_into().ok()?);
                let group_pledge_id = Hash32::from_bytes(bytes[32..64].try_into().ok()?);
                let creator = Address::from_bytes(bytes[64..96].try_into().ok()?);
                let beneficiary = Address::from_bytes(bytes[96..128].try_into().ok()?);
                let t_len = bytes[128] as usize;
                let mut pos = 129usize;
                if t_len == 0 || t_len > 48 || pos + t_len + 19 > bytes.len() {
                    return None;
                }
                let title = decode_utf8_str(bytes, pos, t_len)?;
                pos += t_len;
                let goal_amount = Amount::from_bits(read_u64(bytes, pos)?);
                pos += 8;
                let deadline_unix = read_u64(bytes, pos)?;
                pos += 8;
                let status = *bytes.get(pos)?;
                pos += 1;
                let p_count =
                    u16::from_le_bytes(bytes.get(pos..pos + 2)?.try_into().ok()?) as usize;
                pos += 2;
                let pledges_bytes = p_count.checked_mul(40)?;
                if pos.checked_add(pledges_bytes)?.checked_add(9)? > bytes.len() {
                    return None;
                }
                let mut pledges = Vec::with_capacity(p_count);
                for _ in 0..p_count {
                    let b = Address::from_bytes(bytes[pos..pos + 32].try_into().ok()?);
                    let amt = Amount::from_bits(read_u64(bytes, pos + 32)?);
                    pledges.push((b, amt));
                    pos += 40;
                }
                let fee_burned = Amount::from_bits(read_u64(bytes, pos)?);
                pos += 8;
                let pocket_updates = decode_pocket_updates(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::UpsertGroupPledge {
                    tx_id,
                    group_pledge: StoredGroupPledge {
                        group_pledge_id,
                        creator,
                        beneficiary,
                        title,
                        goal_amount,
                        deadline_unix,
                        status,
                        pledges,
                    },
                    pocket_updates,
                    fee_burned,
                })
            }
            TAG_UPSERT_ORDER_BOOK => {
                if bytes.len() < 32 + 1 + 1 + 8 + 1 {
                    return None;
                }
                let tx_id = Hash32::from_bytes(bytes[0..32].try_into().ok()?);
                let mut pos = 32usize;
                let order_updates = decode_book_orders(bytes, &mut pos)?;
                let asset_updates = decode_asset_updates(bytes, &mut pos)?;
                let fee_burned = Amount::from_bits(read_u64(bytes, pos)?);
                pos += 8;
                let pocket_updates = decode_pocket_updates(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::UpsertOrderBook {
                    tx_id,
                    order_updates,
                    asset_updates,
                    pocket_updates,
                    fee_burned,
                })
            }
            TAG_UPSERT_HANDLE => {
                if bytes.len() < 32 + 4 + 32 + 1 + 32 + 1 + 8 + 8 + 1 {
                    return None;
                }
                let tx_id = Hash32::from_bytes(bytes[0..32].try_into().ok()?);
                let mut pos = 32usize;
                let n_len = *bytes.get(pos)? as usize;
                pos += 1;
                if !(3..=24).contains(&n_len) || pos + n_len + 82 > bytes.len() {
                    return None;
                }
                let name = decode_utf8_str(bytes, pos, n_len)?;
                pos += n_len;
                let owner = Address::from_bytes(bytes[pos..pos + 32].try_into().ok()?);
                pos += 32;
                let scheme = SignatureScheme::from_u8(*bytes.get(pos)?)?;
                pos += 1;
                let merkle_root = Hash32::from_bytes(bytes[pos..pos + 32].try_into().ok()?);
                pos += 32;
                let u_len = u16::from_le_bytes(bytes.get(pos..pos + 2)?.try_into().ok()?) as usize;
                pos += 2;
                if u_len > xcr_crypto::STEALTH_URI_MAX_LEN || pos + u_len + 17 > bytes.len() {
                    return None;
                }
                let stealth_uri = decode_utf8_str(bytes, pos, u_len)?;
                pos += u_len;
                let registered_epoch = read_u64(bytes, pos)?;
                pos += 8;
                let fee_burned = Amount::from_bits(read_u64(bytes, pos)?);
                pos += 8;
                let pocket_updates = decode_pocket_updates(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::UpsertHandle {
                    tx_id,
                    handle: StoredOnchainHandle {
                        name,
                        owner,
                        owner_pubkey: PublicKey {
                            scheme,
                            merkle_root,
                        },
                        stealth_uri,
                        registered_epoch,
                    },
                    pocket_updates,
                    fee_burned,
                })
            }
            TAG_UPSERT_LANE_OR_BUNDLE => {
                if bytes.len() < 33 {
                    return None;
                }
                let tx_id = Hash32::from_bytes(bytes[0..32].try_into().ok()?);
                let mut pos = 32usize;
                let has_lane = *bytes.get(pos)?;
                pos += 1;
                let lane_update = if has_lane == 1 {
                    let owner = Address::from_bytes(bytes.get(pos..pos + 32)?.try_into().ok()?);
                    pos += 32;
                    let lane_id = u32::from_le_bytes(bytes.get(pos..pos + 4)?.try_into().ok()?);
                    pos += 4;
                    let seq = read_u64(bytes, pos)?;
                    pos += 8;
                    Some((owner, lane_id, seq))
                } else if has_lane == 0 {
                    None
                } else {
                    return None;
                };
                let order_updates = decode_book_orders(bytes, &mut pos)?;
                let asset_updates = decode_asset_updates(bytes, &mut pos)?;
                let fee_burned = Amount::from_bits(read_u64(bytes, pos)?);
                pos += 8;
                let pocket_updates = decode_pocket_updates(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::UpsertLaneOrBundle {
                    tx_id,
                    lane_update,
                    order_updates,
                    asset_updates,
                    pocket_updates,
                    fee_burned,
                })
            }
            TAG_UPSERT_DEED_OR_ENDORSEMENT => {
                if bytes.len() < 34 {
                    return None;
                }
                let tx_id = Hash32::from_bytes(bytes[0..32].try_into().ok()?);
                let mut pos = 32usize;
                let has_art = *bytes.get(pos)?;
                pos += 1;
                let deed = if has_art == 1 {
                    let deed_id = Hash32::from_bytes(bytes.get(pos..pos + 32)?.try_into().ok()?);
                    pos += 32;
                    let issuer = Address::from_bytes(bytes.get(pos..pos + 32)?.try_into().ok()?);
                    pos += 32;
                    let owner = Address::from_bytes(bytes.get(pos..pos + 32)?.try_into().ok()?);
                    pos += 32;
                    let c_len = *bytes.get(pos)? as usize;
                    pos += 1;
                    if c_len == 0 || c_len > 24 {
                        return None;
                    }
                    let collection = decode_utf8_str(bytes, pos, c_len)?;
                    pos += c_len;
                    let t_len = *bytes.get(pos)? as usize;
                    pos += 1;
                    if t_len == 0 || t_len > 48 {
                        return None;
                    }
                    let title = decode_utf8_str(bytes, pos, t_len)?;
                    pos += t_len;
                    let content_hash =
                        Hash32::from_bytes(bytes.get(pos..pos + 32)?.try_into().ok()?);
                    pos += 32;
                    Some(StoredDeed {
                        deed_id,
                        issuer,
                        owner,
                        collection,
                        title,
                        content_hash,
                    })
                } else if has_art == 0 {
                    None
                } else {
                    return None;
                };
                let has_att = *bytes.get(pos)?;
                pos += 1;
                let endorsement = if has_att == 1 {
                    let endorsement_id =
                        Hash32::from_bytes(bytes.get(pos..pos + 32)?.try_into().ok()?);
                    pos += 32;
                    let endorser = Address::from_bytes(bytes.get(pos..pos + 32)?.try_into().ok()?);
                    pos += 32;
                    let subject = Address::from_bytes(bytes.get(pos..pos + 32)?.try_into().ok()?);
                    pos += 32;
                    let s_len = *bytes.get(pos)? as usize;
                    pos += 1;
                    if s_len == 0 || s_len > 32 {
                        return None;
                    }
                    let schema = decode_utf8_str(bytes, pos, s_len)?;
                    pos += s_len;
                    let claim_commitment =
                        Hash32::from_bytes(bytes.get(pos..pos + 32)?.try_into().ok()?);
                    pos += 32;
                    let expiry_unix = read_u64(bytes, pos)?;
                    pos += 8;
                    let revoked = *bytes.get(pos)? != 0;
                    pos += 1;
                    Some(StoredEndorsement {
                        endorsement_id,
                        endorser,
                        subject,
                        schema,
                        claim_commitment,
                        expiry_unix,
                        revoked,
                    })
                } else if has_att == 0 {
                    None
                } else {
                    return None;
                };
                let fee_burned = Amount::from_bits(read_u64(bytes, pos)?);
                pos += 8;
                let pocket_updates = decode_pocket_updates(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::UpsertDeedOrEndorsement {
                    tx_id,
                    deed,
                    endorsement,
                    pocket_updates,
                    fee_burned,
                })
            }
            TAG_UPSERT_GOV_OR_SHIELD => {
                if bytes.len() < 35 {
                    return None;
                }
                let tx_id = Hash32::from_bytes(bytes[0..32].try_into().ok()?);
                let mut pos = 32usize;
                let has_prop = *bytes.get(pos)?;
                pos += 1;
                let poll = if has_prop == 1 {
                    let poll_id = Hash32::from_bytes(bytes.get(pos..pos + 32)?.try_into().ok()?);
                    pos += 32;
                    let proposer = Address::from_bytes(bytes.get(pos..pos + 32)?.try_into().ok()?);
                    pos += 32;
                    let t_len = *bytes.get(pos)? as usize;
                    pos += 1;
                    if t_len == 0 || t_len > 48 {
                        return None;
                    }
                    let title = decode_utf8_str(bytes, pos, t_len)?;
                    pos += t_len;
                    let k_len = *bytes.get(pos)? as usize;
                    pos += 1;
                    if k_len == 0 || k_len > 40 {
                        return None;
                    }
                    let param_key = decode_utf8_str(bytes, pos, k_len)?;
                    pos += k_len;
                    let param_value = read_u64(bytes, pos)?;
                    pos += 8;
                    let deadline_unix = read_u64(bytes, pos)?;
                    pos += 8;
                    let v_count =
                        u16::from_le_bytes(bytes.get(pos..pos + 2)?.try_into().ok()?) as usize;
                    pos += 2;
                    if pos.checked_add(v_count.checked_mul(33)?)? > bytes.len() {
                        return None;
                    }
                    let mut votes = Vec::with_capacity(v_count);
                    for _ in 0..v_count {
                        let v = Address::from_bytes(bytes[pos..pos + 32].try_into().ok()?);
                        let ch = bytes[pos + 32];
                        votes.push((v, ch));
                        pos += 33;
                    }
                    Some(StoredPoll {
                        poll_id,
                        proposer,
                        title,
                        param_key,
                        param_value,
                        deadline_unix,
                        votes,
                    })
                } else if has_prop == 0 {
                    None
                } else {
                    return None;
                };
                let has_delegate = *bytes.get(pos)?;
                pos += 1;
                let delegate_update = if has_delegate == 1 {
                    let del = Address::from_bytes(bytes.get(pos..pos + 32)?.try_into().ok()?);
                    pos += 32;
                    let delegate = Address::from_bytes(bytes.get(pos..pos + 32)?.try_into().ok()?);
                    pos += 32;
                    Some((del, delegate))
                } else if has_delegate == 0 {
                    None
                } else {
                    return None;
                };
                let has_sh = *bytes.get(pos)?;
                pos += 1;
                let shield = if has_sh == 1 {
                    let owner = Address::from_bytes(bytes.get(pos..pos + 32)?.try_into().ok()?);
                    pos += 32;
                    let min_deposit = Amount::from_bits(read_u64(bytes, pos)?);
                    pos += 8;
                    let strict_allowlist_only = *bytes.get(pos)? != 0;
                    pos += 1;
                    let a_count = decode_var_count(bytes, &mut pos, 32, MAX_WAL_COLLECTION_ITEMS)?;
                    let mut allowlist = Vec::with_capacity(a_count);
                    for _ in 0..a_count {
                        allowlist.push(Address::from_bytes(bytes[pos..pos + 32].try_into().ok()?));
                        pos += 32;
                    }
                    Some(StoredDepositFilter {
                        owner,
                        min_deposit,
                        strict_allowlist_only,
                        allowlist,
                    })
                } else if has_sh == 0 {
                    None
                } else {
                    return None;
                };
                let fee_burned = Amount::from_bits(read_u64(bytes, pos)?);
                pos += 8;
                let pocket_updates = decode_pocket_updates(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::UpsertGovOrShield {
                    tx_id,
                    poll,
                    delegate_update,
                    shield,
                    pocket_updates,
                    fee_burned,
                })
            }
            TAG_UPSERT_LIQUIDITY_POOL => {
                if bytes.len() < 34 {
                    return None;
                }
                let tx_id = Hash32::from_bytes(bytes[0..32].try_into().ok()?);
                let mut pos = 32usize;
                let has_pool = *bytes.get(pos)?;
                pos += 1;
                let pool = if has_pool == 1 {
                    let asset_id = Hash32::from_bytes(bytes.get(pos..pos + 32)?.try_into().ok()?);
                    pos += 32;
                    let reserve_xcr = Amount::from_bits(read_u64(bytes, pos)?);
                    pos += 8;
                    let reserve_asset = read_u64(bytes, pos)?;
                    pos += 8;
                    let total_lp_shares = read_u64(bytes, pos)?;
                    pos += 8;
                    Some(StoredLiquidityPool {
                        asset_id,
                        reserve_xcr,
                        reserve_asset,
                        total_lp_shares,
                    })
                } else if has_pool == 0 {
                    None
                } else {
                    return None;
                };
                let lp_updates = decode_asset_updates(bytes, &mut pos)?;
                let order_updates = decode_book_orders(bytes, &mut pos)?;
                let asset_updates = decode_asset_updates(bytes, &mut pos)?;
                let fee_burned = Amount::from_bits(read_u64(bytes, pos)?);
                pos += 8;
                let pocket_updates = decode_pocket_updates(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::UpsertLiquidityPool {
                    tx_id,
                    pool,
                    lp_updates,
                    order_updates,
                    asset_updates,
                    pocket_updates,
                    fee_burned,
                })
            }
            TAG_UPSERT_PRICE_OR_FREE_TRANSFER => {
                if bytes.len() < 34 {
                    return None;
                }
                let tx_id = Hash32::from_bytes(bytes[0..32].try_into().ok()?);
                let mut pos = 32usize;
                let has_or = *bytes.get(pos)?;
                pos += 1;
                let oracle_report = if has_or == 1 {
                    let f_len = *bytes.get(pos)? as usize;
                    pos += 1;
                    if !(3..=20).contains(&f_len) || pos + f_len + 48 > bytes.len() {
                        return None;
                    }
                    let feed = decode_utf8_str(bytes, pos, f_len)?;
                    pos += f_len;
                    let rep = Address::from_bytes(bytes[pos..pos + 32].try_into().ok()?);
                    pos += 32;
                    let price = read_u64(bytes, pos)?;
                    pos += 8;
                    let ts = read_u64(bytes, pos)?;
                    pos += 8;
                    Some((feed, rep, price, ts))
                } else if has_or == 0 {
                    None
                } else {
                    return None;
                };
                let has_bw = *bytes.get(pos)?;
                pos += 1;
                let free_slot = if has_bw == 1 {
                    let snd = Address::from_bytes(bytes.get(pos..pos + 32)?.try_into().ok()?);
                    pos += 32;
                    let day = read_u64(bytes, pos)?;
                    pos += 8;
                    let used = *bytes.get(pos)?;
                    pos += 1;
                    Some((snd, day, used))
                } else if has_bw == 0 {
                    None
                } else {
                    return None;
                };
                let fee_burned = Amount::from_bits(read_u64(bytes, pos)?);
                pos += 8;
                let pocket_updates = decode_pocket_updates(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::UpsertPriceOrFreeTransfer {
                    tx_id,
                    oracle_report,
                    free_slot,
                    pocket_updates,
                    fee_burned,
                })
            }
            TAG_UPSERT_HELD_GIFT_OR_BURN => {
                if bytes.len() < 36 {
                    return None;
                }
                let tx_id = Hash32::from_bytes(bytes[0..32].try_into().ok()?);
                let mut pos = 32usize;
                let has_cl = *bytes.get(pos)?;
                pos += 1;
                let held_payment = if has_cl == 1 {
                    let claim_id = Hash32::from_bytes(bytes.get(pos..pos + 32)?.try_into().ok()?);
                    pos += 32;
                    let sender = Address::from_bytes(bytes.get(pos..pos + 32)?.try_into().ok()?);
                    pos += 32;
                    let recipient = Address::from_bytes(bytes.get(pos..pos + 32)?.try_into().ok()?);
                    pos += 32;
                    let amount = Amount::from_bits(read_u64(bytes, pos)?);
                    pos += 8;
                    let expiry_unix = read_u64(bytes, pos)?;
                    pos += 8;
                    let closed = *bytes.get(pos)? != 0;
                    pos += 1;
                    Some(StoredHeldPayment {
                        claim_id,
                        sender,
                        recipient,
                        amount,
                        expiry_unix,
                        closed,
                    })
                } else if has_cl == 0 {
                    None
                } else {
                    return None;
                };
                let has_rp = *bytes.get(pos)?;
                pos += 1;
                let drop_entry = if has_rp == 1 {
                    let drop_id = Hash32::from_bytes(bytes.get(pos..pos + 32)?.try_into().ok()?);
                    pos += 32;
                    let creator = Address::from_bytes(bytes.get(pos..pos + 32)?.try_into().ok()?);
                    pos += 32;
                    let each_amount = Amount::from_bits(read_u64(bytes, pos)?);
                    pos += 8;
                    let remaining_claims =
                        u16::from_le_bytes(bytes.get(pos..pos + 2)?.try_into().ok()?);
                    pos += 2;
                    let secret_hash =
                        Hash32::from_bytes(bytes.get(pos..pos + 32)?.try_into().ok()?);
                    pos += 32;
                    let expiry_unix = read_u64(bytes, pos)?;
                    pos += 8;
                    let c_cnt =
                        u16::from_le_bytes(bytes.get(pos..pos + 2)?.try_into().ok()?) as usize;
                    pos += 2;
                    if pos.checked_add(c_cnt.checked_mul(32)?)? > bytes.len() {
                        return None;
                    }
                    let mut claimants = Vec::with_capacity(c_cnt);
                    for _ in 0..c_cnt {
                        claimants.push(Address::from_bytes(bytes[pos..pos + 32].try_into().ok()?));
                        pos += 32;
                    }
                    Some(StoredDrop {
                        drop_id,
                        creator,
                        each_amount,
                        remaining_claims,
                        secret_hash,
                        expiry_unix,
                        claimants,
                    })
                } else if has_rp == 0 {
                    None
                } else {
                    return None;
                };
                let has_ob = *bytes.get(pos)?;
                pos += 1;
                let auto_onboard_pocket = if has_ob == 1 {
                    let addr = Address::from_bytes(bytes.get(pos..pos + 32)?.try_into().ok()?);
                    pos += 32;
                    let scheme = SignatureScheme::from_u8(*bytes.get(pos)?)?;
                    pos += 1;
                    let merkle_root =
                        Hash32::from_bytes(bytes.get(pos..pos + 32)?.try_into().ok()?);
                    pos += 32;
                    let balance = Amount::from_bits(read_u64(bytes, pos)?);
                    pos += 8;
                    let nonce = read_u64(bytes, pos)?;
                    pos += 8;
                    let daily_spent = Amount::from_bits(read_u64(bytes, pos)?);
                    pos += 8;
                    let daily_limit = Amount::from_bits(read_u64(bytes, pos)?);
                    pos += 8;
                    let current_day = read_u64(bytes, pos)?;
                    pos += 8;
                    Some((
                        addr,
                        PublicKey {
                            scheme,
                            merkle_root,
                        },
                        PocketState {
                            balance,
                            nonce,
                            daily_spent,
                            daily_limit,
                            current_day,
                        },
                    ))
                } else if has_ob == 0 {
                    None
                } else {
                    return None;
                };
                let has_as = *bytes.get(pos)?;
                pos += 1;
                let asset_supply_update = if has_as == 1 {
                    let aid = Hash32::from_bytes(bytes.get(pos..pos + 32)?.try_into().ok()?);
                    pos += 32;
                    let new_sup = read_u64(bytes, pos)?;
                    pos += 8;
                    Some((aid, new_sup))
                } else if has_as == 0 {
                    None
                } else {
                    return None;
                };
                let asset_updates = decode_asset_updates(bytes, &mut pos)?;
                let total_burned_delta = Amount::from_bits(read_u64(bytes, pos)?);
                pos += 8;
                let pocket_updates = decode_pocket_updates(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::UpsertHeldGiftOrBurn {
                    tx_id,
                    held_payment,
                    drop_entry,
                    auto_onboard_pocket,
                    asset_supply_update,
                    asset_updates,
                    pocket_updates,
                    total_burned_delta,
                })
            }
            TAG_UPSERT_RESTRICTED_KEY => {
                if bytes.len() < 34 {
                    return None;
                }
                let tx_id = Hash32::from_bytes(bytes[0..32].try_into().ok()?);
                let mut pos = 32usize;
                let has_pb = *bytes.get(pos)?;
                pos += 1;
                let proxy_bind = if has_pb == 1 {
                    let owner = Address::from_bytes(bytes.get(pos..pos + 32)?.try_into().ok()?);
                    pos += 32;
                    let scheme = SignatureScheme::from_u8(*bytes.get(pos)?)?;
                    pos += 1;
                    let merkle_root =
                        Hash32::from_bytes(bytes.get(pos..pos + 32)?.try_into().ok()?);
                    pos += 32;
                    let role = *bytes.get(pos)?;
                    pos += 1;
                    Some((
                        owner,
                        PublicKey {
                            scheme,
                            merkle_root,
                        },
                        role,
                    ))
                } else if has_pb == 0 {
                    None
                } else {
                    return None;
                };
                let has_prop = *bytes.get(pos)?;
                pos += 1;
                let poll = if has_prop == 1 {
                    let poll_id = Hash32::from_bytes(bytes.get(pos..pos + 32)?.try_into().ok()?);
                    pos += 32;
                    let proposer = Address::from_bytes(bytes.get(pos..pos + 32)?.try_into().ok()?);
                    pos += 32;
                    let t_len = *bytes.get(pos)? as usize;
                    pos += 1;
                    if t_len == 0 || t_len > 48 {
                        return None;
                    }
                    let title = decode_utf8_str(bytes, pos, t_len)?;
                    pos += t_len;
                    let k_len = *bytes.get(pos)? as usize;
                    pos += 1;
                    if k_len == 0 || k_len > 40 {
                        return None;
                    }
                    let param_key = decode_utf8_str(bytes, pos, k_len)?;
                    pos += k_len;
                    let param_value = read_u64(bytes, pos)?;
                    pos += 8;
                    let deadline_unix = read_u64(bytes, pos)?;
                    pos += 8;
                    let v_count =
                        u16::from_le_bytes(bytes.get(pos..pos + 2)?.try_into().ok()?) as usize;
                    pos += 2;
                    if pos.checked_add(v_count.checked_mul(33)?)? > bytes.len() {
                        return None;
                    }
                    let mut votes = Vec::with_capacity(v_count);
                    for _ in 0..v_count {
                        let v = Address::from_bytes(bytes[pos..pos + 32].try_into().ok()?);
                        let ch = bytes[pos + 32];
                        votes.push((v, ch));
                        pos += 33;
                    }
                    Some(StoredPoll {
                        poll_id,
                        proposer,
                        title,
                        param_key,
                        param_value,
                        deadline_unix,
                        votes,
                    })
                } else if has_prop == 0 {
                    None
                } else {
                    return None;
                };
                let order_updates = decode_book_orders(bytes, &mut pos)?;
                let asset_updates = decode_asset_updates(bytes, &mut pos)?;
                let fee_burned = Amount::from_bits(read_u64(bytes, pos)?);
                pos += 8;
                let pocket_updates = decode_pocket_updates(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::UpsertRestrictedKey {
                    tx_id,
                    proxy_bind,
                    poll,
                    order_updates,
                    asset_updates,
                    pocket_updates,
                    fee_burned,
                })
            }
            TAG_PUBLISH_KEY_BUNDLE => {
                if bytes.len() != 32 + HYBRID_KEY_BUNDLE_BYTES {
                    return None;
                }
                let address = Address::from_bytes(bytes[0..32].try_into().ok()?);
                let bundle = HybridKeyBundle::from_bytes(&bytes[32..])?;
                Some(Self::PublishKeyBundle { address, bundle })
            }
            TAG_UPSERT_PQ_POOL => {
                let mut pos = 0usize;
                let take = |pos: &mut usize, n: usize| -> Option<&[u8]> {
                    let s = bytes.get(*pos..pos.checked_add(n)?)?;
                    *pos += n;
                    Some(s)
                };
                let hash = |pos: &mut usize| -> Option<Hash32> {
                    Some(Hash32::from_bytes(take(pos, 32)?.try_into().ok()?))
                };
                let tx_id = hash(&mut pos)?;
                let nn = decode_var_count(bytes, &mut pos, 32, MAX_WAL_COLLECTION_ITEMS)?;
                let nullifiers = (0..nn)
                    .map(|_| hash(&mut pos))
                    .collect::<Option<Vec<_>>>()?;
                let n_notes = u16::from_le_bytes(take(&mut pos, 2)?.try_into().ok()?) as usize;
                if n_notes.checked_mul(2)? > bytes.len().saturating_sub(pos) {
                    return None;
                }
                let mut notes =
                    Vec::with_capacity(n_notes.min(bytes.len().saturating_sub(pos) / 2));
                for _ in 0..n_notes {
                    let len = u16::from_le_bytes(take(&mut pos, 2)?.try_into().ok()?) as usize;
                    if len > MAX_PQ_NOTE_BYTES {
                        return None;
                    }
                    notes.push(take(&mut pos, len)?.to_vec());
                }
                let n_roots = u32::from_le_bytes(take(&mut pos, 4)?.try_into().ok()?) as usize;
                if n_roots > bytes.len().saturating_sub(pos) / 32 {
                    return None;
                }
                let roots = (0..n_roots)
                    .map(|_| hash(&mut pos))
                    .collect::<Option<Vec<_>>>()?;
                let f_len = u16::from_le_bytes(take(&mut pos, 2)?.try_into().ok()?) as usize;
                let frontier = take(&mut pos, f_len)?.to_vec();
                let new_pool_balance = Amount::from_bits(read_u64(bytes, pos)?);
                pos += 8;
                let fee_burned = Amount::from_bits(read_u64(bytes, pos)?);
                pos += 8;
                let pocket_updates = decode_pocket_updates(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::UpsertPqPool {
                    tx_id,
                    nullifiers,
                    notes,
                    roots,
                    frontier,
                    new_pool_balance,
                    pocket_updates,
                    fee_burned,
                })
            }
            offline_allowances::TAG_UPSERT_OFFLINE_ALLOWANCE => {
                offline_allowances::decode_payload(bytes)
            }
            TAG_RECORD_SPENT_NULLIFIERS => {
                let count = u32::from_le_bytes(bytes.get(0..4)?.try_into().ok()?) as usize;
                if count > MAX_NULLIFIERS_PER_RECORD
                    || count.checked_mul(32).and_then(|n| n.checked_add(4)) != Some(bytes.len())
                {
                    return None;
                }
                let nullifiers = bytes[4..]
                    .as_chunks::<32>()
                    .0
                    .iter()
                    .map(|c| Hash32::from_bytes(*c))
                    .collect();
                Some(Self::RecordSpentNullifiers { nullifiers })
            }
            32..=34 => guardian_and_family::decode(tag, bytes),
            TAG_UPSERT_CANCELLABLE_SEND => cancellable_sends::decode_record(bytes),
            TAG_UPSERT_LEGACY_STATE => legacy_splits::decode_payload(bytes),
            TAG_ARCHIVE => ArchiveRecord::decode_payload(bytes).map(Self::Archive),
            TAG_UPSERT_VAULT_STATE => {
                let mut pos = 0usize;
                let tx_id = match *bytes.first()? {
                    0 => {
                        pos += 1;
                        None
                    }
                    1 => {
                        let id = Hash32::from_bytes(bytes.get(1..33)?.try_into().ok()?);
                        pos += 33;
                        Some(id)
                    }
                    _ => return None,
                };
                let hdr = bytes.get(pos..pos + 91)?;
                pos += 91;
                let owner = Address::from_bytes(hdr[0..32].try_into().ok()?);
                let balance = Amount::from_bits(read_u64(hdr, 32)?);
                let timelock_ms = read_u64(hdr, 40)?;
                let guardian_threshold = hdr[48];
                let pq_guardian_root = Hash32::from_bytes(hdr[49..81].try_into().ok()?);
                let next_withdrawal_id = read_u64(hdr, 81)?;
                let pending_count = u16::from_le_bytes(hdr[89..91].try_into().ok()?) as usize;
                if pos
                    .checked_add(pending_count.checked_mul(56)?)?
                    .checked_add(9)?
                    > bytes.len()
                {
                    return None;
                }
                let mut pending = Vec::with_capacity(pending_count);
                for _ in 0..pending_count {
                    let item = bytes.get(pos..pos + 56)?;
                    pos += 56;
                    pending.push(PendingWithdrawal {
                        id: read_u64(item, 0)?,
                        destination: Address::from_bytes(item[8..40].try_into().ok()?),
                        amount: Amount::from_bits(read_u64(item, 40)?),
                        unlock_at_ms: read_u64(item, 48)?,
                    });
                }
                let fee_burned = Amount::from_bits(read_u64(bytes, pos)?);
                pos += 8;
                let pocket_updates = decode_pocket_updates(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::UpsertVaultState {
                    tx_id,
                    owner,
                    vault: VaultState {
                        balance,
                        timelock_ms,
                        guardian_threshold,
                        pq_guardian_root,
                        next_withdrawal_id,
                        pending,
                    },
                    pocket_updates,
                    fee_burned,
                })
            }
            _ => None,
        }
    }
}
