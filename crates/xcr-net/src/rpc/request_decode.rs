// SPDX-License-Identifier: Apache-2.0

//! Decoding of node RPC requests received from a client or peer.

use xcr_crypto::{PublicKey, STEALTH_META_ADDRESS_BYTES, SignatureScheme};
use xcr_types::{Address, Amount, EpochId, Hash32, Transaction, TransactionKind};

use super::wire::{
    MAX_LIMITED_KEY_GRANT_BYTES, MAX_LIMITED_KEY_QUERY, MAX_PQ_NULLIFIER_QUERY,
    MAX_PQ_POOL_TX_BYTES, take_account_sig, take_bytes_bounded, take_kem_ciphertext, take_pubkey,
    take_str_bounded, take_u32, take_u64, take32,
};
use super::{NodeRpcRequest, offline_wire};

impl NodeRpcRequest {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let &tag = bytes.first()?;
        let mut pos = 1usize;
        match tag {
            1 if bytes.len() == 1 => Some(Self::GetStatus),
            2 => {
                let address = Address::from_bytes(take32(bytes, &mut pos)?);
                let scheme = SignatureScheme::from_u8(*bytes.get(pos)?)?;
                pos += 1;
                let merkle_root = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let grant_from_miner = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let daily_limit = Amount::from_bits(take_u64(bytes, &mut pos)?);
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::RegisterPocket {
                    address,
                    public_key: PublicKey {
                        scheme,
                        merkle_root,
                    },
                    grant_from_miner,
                    daily_limit,
                })
            }
            3 => {
                let address = Address::from_bytes(take32(bytes, &mut pos)?);
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::GetPocket { address })
            }
            4 => {
                let id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let from = Address::from_bytes(take32(bytes, &mut pos)?);
                let to_stealth = Address::from_bytes(take32(bytes, &mut pos)?);
                let stealth_view_tag = *bytes.get(pos)?;
                pos += 1;
                let amount = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let fee = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let nonce = take_u64(bytes, &mut pos)?;
                let commitment = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let has_null = *bytes.get(pos)?;
                pos += 1;
                let innocence_nullifier = if has_null == 1 {
                    Some(Hash32::from_bytes(take32(bytes, &mut pos)?))
                } else if has_null == 0 {
                    None
                } else {
                    return None;
                };
                let signature_bytes = take_bytes_bounded(bytes, &mut pos, 65_535)?;
                let value_commitment = take32(bytes, &mut pos)?;
                let bulletproof_672 = take_bytes_bounded(bytes, &mut pos, 65_535)?;
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::SubmitBulletproofFastPay {
                    tx: Transaction {
                        id,
                        kind: TransactionKind::FastTransfer {
                            from,
                            to_stealth,
                            stealth_view_tag,
                            amount,
                            fee,
                            nonce,
                            commitment,
                            innocence_nullifier,
                        },
                        signature_bytes,
                    },
                    value_commitment,
                    bulletproof_672,
                })
            }
            5 if bytes.len() == 1 => Some(Self::ShutdownDaemon),
            6 => {
                let address = Address::from_bytes(take32(bytes, &mut pos)?);
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::GetLightAccountProof { address })
            }
            7 => {
                let b_hex = take_str_bounded(bytes, &mut pos, 256)?;
                let headline = take_str_bounded(bytes, &mut pos, 512)?;
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::UnlockMainnetGenesis {
                    btc_block_hash_hex: b_hex,
                    public_headline: headline,
                })
            }
            8 => {
                let one_time_address = Address::from_bytes(take32(bytes, &mut pos)?);
                let ephemeral_pub = take32(bytes, &mut pos)?;
                let view_tag = *bytes.get(pos)?;
                pos += 1;
                let kem_ciphertext = take_kem_ciphertext(bytes, &mut pos)?;
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::AnnounceStealthOutput {
                    one_time_address,
                    ephemeral_pub,
                    view_tag,
                    kem_ciphertext,
                })
            }
            9 if bytes.len() == 1 => Some(Self::GetStealthOutputs),
            10 => {
                let one_time_address = Address::from_bytes(take32(bytes, &mut pos)?);
                let claimant_pocket = Address::from_bytes(take32(bytes, &mut pos)?);
                let scheme = SignatureScheme::from_u8(*bytes.get(pos)?)?;
                pos += 1;
                let merkle_root = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let spend_pub = take32(bytes, &mut pos)?;
                let kdf = take32(bytes, &mut pos)?;
                let claim_signature = take_account_sig(bytes, &mut pos)?;
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::ClaimStealthUtxo {
                    one_time_address,
                    claimant_pocket,
                    claimant_pubkey: PublicKey {
                        scheme,
                        merkle_root,
                    },
                    spend_pub,
                    kdf,
                    claim_signature,
                })
            }
            11 if bytes.len() == 1 => Some(Self::GetNetworkTelemetry),
            12 => {
                let one_time_address = Address::from_bytes(take32(bytes, &mut pos)?);
                let ephemeral_pub = take32(bytes, &mut pos)?;
                let view_tag = *bytes.get(pos)?;
                pos += 1;
                let encrypted_memo = take_bytes_bounded(bytes, &mut pos, 80)?;
                let kem_ciphertext = take_kem_ciphertext(bytes, &mut pos)?;
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::AnnounceStealthOutputV2 {
                    one_time_address,
                    ephemeral_pub,
                    view_tag,
                    encrypted_memo,
                    kem_ciphertext,
                })
            }
            13 if bytes.len() == 1 => Some(Self::GetStealthOutputsV2),
            70 if bytes.len() == 33 => Some(Self::GetStealthOutputsAfter {
                after: Address::from_bytes(bytes[1..33].try_into().ok()?),
            }),
            14 => {
                let q = take_str_bounded(bytes, &mut pos, 160)?;
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::InspectQuery { query: q })
            }
            15 => {
                let escrow_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let sender = Address::from_bytes(take32(bytes, &mut pos)?);
                let scheme = SignatureScheme::from_u8(*bytes.get(pos)?)?;
                pos += 1;
                let merkle_root = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let recipient = Address::from_bytes(take32(bytes, &mut pos)?);
                let amount = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let fee = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let hashlock = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let expiry_unix = take_u64(bytes, &mut pos)?;
                let salt_s = bytes.get(pos..pos + 16)?;
                pos += 16;
                let sig_s = take_account_sig(bytes, &mut pos)?;
                if pos != bytes.len() {
                    return None;
                }
                let mut salt = [0u8; 16];
                salt.copy_from_slice(salt_s);
                let sig65 = sig_s;
                Some(Self::LockHtlc {
                    escrow_id,
                    sender,
                    sender_pubkey: PublicKey {
                        scheme,
                        merkle_root,
                    },
                    recipient,
                    amount,
                    fee,
                    hashlock,
                    expiry_unix,
                    salt,
                    sig65,
                })
            }
            16 => {
                let escrow_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let preimage = take32(bytes, &mut pos)?;
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::ClaimHtlc {
                    escrow_id,
                    preimage,
                })
            }
            17 => {
                let escrow_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::RefundHtlc { escrow_id })
            }
            18 if bytes.len() == 1 => Some(Self::GetHtlcs),
            19 => {
                let channel_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let payer = Address::from_bytes(take32(bytes, &mut pos)?);
                let scheme = SignatureScheme::from_u8(*bytes.get(pos)?)?;
                pos += 1;
                let merkle_root = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let payee = Address::from_bytes(take32(bytes, &mut pos)?);
                let deposit = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let fee = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let expiry_unix = take_u64(bytes, &mut pos)?;
                let salt_s = bytes.get(pos..pos + 16)?;
                pos += 16;
                let sig_s = take_account_sig(bytes, &mut pos)?;
                if pos != bytes.len() {
                    return None;
                }
                let mut salt = [0u8; 16];
                salt.copy_from_slice(salt_s);
                let sig65 = sig_s;
                Some(Self::OpenPayChannel {
                    channel_id,
                    payer,
                    payer_pubkey: PublicKey {
                        scheme,
                        merkle_root,
                    },
                    payee,
                    deposit,
                    fee,
                    expiry_unix,
                    salt,
                    sig65,
                })
            }
            20 => {
                let channel_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let cumulative_amount = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let sig_s = take_account_sig(bytes, &mut pos)?;
                if pos != bytes.len() {
                    return None;
                }
                let voucher_sig65 = sig_s;
                Some(Self::ClosePayChannel {
                    channel_id,
                    cumulative_amount,
                    voucher_sig65,
                })
            }
            21 if bytes.len() == 1 => Some(Self::GetPayChannels),
            22 => {
                let is_cancel = *bytes.get(pos)? != 0;
                pos += 1;
                let check_bytes = take_bytes_bounded(bytes, &mut pos, 300)?;
                let check_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let scheme = SignatureScheme::from_u8(*bytes.get(pos)?)?;
                pos += 1;
                let merkle_root = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let actual_amount = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let sig_s = take_account_sig(bytes, &mut pos)?;
                if pos != bytes.len() {
                    return None;
                }
                let actor_sig65 = sig_s;
                Some(Self::CashOrCancelCheck {
                    is_cancel,
                    check_bytes,
                    check_id,
                    actor_pubkey: PublicKey {
                        scheme,
                        merkle_root,
                    },
                    actual_amount,
                    actor_sig65,
                })
            }
            23 => {
                let offer_bytes = take_bytes_bounded(bytes, &mut pos, 360)?;
                if pos != bytes.len() || offer_bytes.is_empty() {
                    return None;
                }
                Some(Self::PostSwapOffer { offer_bytes })
            }
            24 if bytes.len() == 1 => Some(Self::GetSwapOffers),
            25 => {
                let vault_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let depositor = Address::from_bytes(take32(bytes, &mut pos)?);
                let scheme = SignatureScheme::from_u8(*bytes.get(pos)?)?;
                pos += 1;
                let merkle_root = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let script_hash = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let amount = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let fee = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let salt: [u8; 16] = bytes.get(pos..pos + 16)?.try_into().ok()?;
                pos += 16;
                let sig65 = take_account_sig(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::LockScriptVault {
                    vault_id,
                    depositor,
                    depositor_pubkey: PublicKey {
                        scheme,
                        merkle_root,
                    },
                    script_hash,
                    amount,
                    fee,
                    salt,
                    sig65,
                })
            }
            26 => {
                let vault_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let script_bytes = take_bytes_bounded(bytes, &mut pos, 1024)?;
                let witness_bytes = take_bytes_bounded(bytes, &mut pos, 65_535)?;
                let p_count = *bytes.get(pos)? as usize;
                pos += 1;
                if p_count == 0 || p_count > 16 {
                    return None;
                }
                let mut payouts = Vec::with_capacity(p_count);
                for _ in 0..p_count {
                    let a = Address::from_bytes(take32(bytes, &mut pos)?);
                    let amt = Amount::from_bits(take_u64(bytes, &mut pos)?);
                    payouts.push((a, amt));
                }
                (pos == bytes.len()).then_some(Self::SpendScriptVault {
                    vault_id,
                    script_bytes,
                    witness_bytes,
                    payouts,
                })
            }
            27 => {
                let is_revoke = *bytes.get(pos)? != 0;
                pos += 1;
                let grant_bytes = take_bytes_bounded(bytes, &mut pos, MAX_LIMITED_KEY_GRANT_BYTES)?;
                let session_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let spend_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let recipient = Address::from_bytes(take32(bytes, &mut pos)?);
                let amount = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let fee = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let spend_salt: [u8; 16] = bytes.get(pos..pos + 16)?.try_into().ok()?;
                pos += 16;
                let scheme = SignatureScheme::from_u8(*bytes.get(pos)?)?;
                pos += 1;
                let merkle_root = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let actor_sig65 = take_account_sig(bytes, &mut pos)?;
                let has_sp = *bytes.get(pos)?;
                pos += 1;
                let sponsor = if has_sp == 1 {
                    let sp_addr = Address::from_bytes(take32(bytes, &mut pos)?);
                    let sp_sch = SignatureScheme::from_u8(*bytes.get(pos)?)?;
                    pos += 1;
                    let sp_root = Hash32::from_bytes(take32(bytes, &mut pos)?);
                    let sp_sig = take_account_sig(bytes, &mut pos)?;
                    Some((
                        sp_addr,
                        PublicKey {
                            scheme: sp_sch,
                            merkle_root: sp_root,
                        },
                        sp_sig,
                    ))
                } else if has_sp == 0 {
                    None
                } else {
                    return None;
                };
                (pos == bytes.len()).then_some(Self::ExecuteLimitedKey {
                    is_revoke,
                    grant_bytes,
                    session_id,
                    spend_id,
                    recipient,
                    amount,
                    fee,
                    spend_salt,
                    actor_pubkey: PublicKey {
                        scheme,
                        merkle_root,
                    },
                    actor_sig65,
                    sponsor,
                })
            }
            28 => {
                let asset_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let issuer = Address::from_bytes(take32(bytes, &mut pos)?);
                let scheme = SignatureScheme::from_u8(*bytes.get(pos)?)?;
                pos += 1;
                let merkle_root = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let ticker = take_str_bounded(bytes, &mut pos, 12)?;
                let total_supply = take_u64(bytes, &mut pos)?;
                let decimals = *bytes.get(pos)?;
                pos += 1;
                let fee = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let salt: [u8; 16] = bytes.get(pos..pos + 16)?.try_into().ok()?;
                pos += 16;
                let sig65 = take_account_sig(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::IssueToken {
                    asset_id,
                    issuer,
                    issuer_pubkey: PublicKey {
                        scheme,
                        merkle_root,
                    },
                    ticker,
                    total_supply,
                    decimals,
                    fee,
                    salt,
                    sig65,
                })
            }
            29 => {
                let xfer_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let asset_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let sender = Address::from_bytes(take32(bytes, &mut pos)?);
                let scheme = SignatureScheme::from_u8(*bytes.get(pos)?)?;
                pos += 1;
                let merkle_root = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let recipient = Address::from_bytes(take32(bytes, &mut pos)?);
                let units = take_u64(bytes, &mut pos)?;
                let fee = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let salt: [u8; 16] = bytes.get(pos..pos + 16)?.try_into().ok()?;
                pos += 16;
                let sig65 = take_account_sig(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::SendToken {
                    xfer_id,
                    asset_id,
                    sender,
                    sender_pubkey: PublicKey {
                        scheme,
                        merkle_root,
                    },
                    recipient,
                    units,
                    fee,
                    salt,
                    sig65,
                })
            }
            30 => {
                let has_o = *bytes.get(pos)?;
                pos += 1;
                let owner = if has_o == 1 {
                    Some(Address::from_bytes(take32(bytes, &mut pos)?))
                } else if has_o == 0 {
                    None
                } else {
                    return None;
                };
                (pos == bytes.len()).then_some(Self::GetTokenBalances { owner })
            }
            31 => {
                let group_pledge_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let creator = Address::from_bytes(take32(bytes, &mut pos)?);
                let scheme = SignatureScheme::from_u8(*bytes.get(pos)?)?;
                pos += 1;
                let merkle_root = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let beneficiary = Address::from_bytes(take32(bytes, &mut pos)?);
                let title = take_str_bounded(bytes, &mut pos, 48)?;
                let goal_amount = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let deadline_unix = take_u64(bytes, &mut pos)?;
                let salt: [u8; 16] = bytes.get(pos..pos + 16)?.try_into().ok()?;
                pos += 16;
                let sig65 = take_account_sig(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::CreateGroupPledge {
                    group_pledge_id,
                    creator,
                    creator_pubkey: PublicKey {
                        scheme,
                        merkle_root,
                    },
                    beneficiary,
                    title,
                    goal_amount,
                    deadline_unix,
                    salt,
                    sig65,
                })
            }
            32 => {
                let pledge_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let group_pledge_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let backer = Address::from_bytes(take32(bytes, &mut pos)?);
                let scheme = SignatureScheme::from_u8(*bytes.get(pos)?)?;
                pos += 1;
                let merkle_root = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let amount = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let fee = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let salt: [u8; 16] = bytes.get(pos..pos + 16)?.try_into().ok()?;
                pos += 16;
                let sig65 = take_account_sig(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::JoinGroupPledge {
                    pledge_id,
                    group_pledge_id,
                    backer,
                    backer_pubkey: PublicKey {
                        scheme,
                        merkle_root,
                    },
                    amount,
                    fee,
                    salt,
                    sig65,
                })
            }
            33 => {
                let group_pledge_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                (pos == bytes.len()).then_some(Self::FinalizeGroupPledge { group_pledge_id })
            }
            34 if bytes.len() == 1 => Some(Self::GetSupplyAndContractsSummary),
            35 => {
                let order_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let maker = Address::from_bytes(take32(bytes, &mut pos)?);
                let maker_pubkey = take_pubkey(bytes, &mut pos)?;
                let asset_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let is_sell_asset = *bytes.get(pos)? != 0;
                pos += 1;
                let asset_units = take_u64(bytes, &mut pos)?;
                let price_bits_per_unit = take_u64(bytes, &mut pos)?;
                let immediate_or_cancel = *bytes.get(pos)? != 0;
                pos += 1;
                let fee = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let salt: [u8; 16] = bytes.get(pos..pos + 16)?.try_into().ok()?;
                pos += 16;
                let sig65 = take_account_sig(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::PlaceOrder {
                    order_id,
                    maker,
                    maker_pubkey,
                    asset_id,
                    is_sell_asset,
                    asset_units,
                    price_bits_per_unit,
                    immediate_or_cancel,
                    fee,
                    salt,
                    sig65,
                })
            }
            36 => {
                let order_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let maker = Address::from_bytes(take32(bytes, &mut pos)?);
                let maker_pubkey = take_pubkey(bytes, &mut pos)?;
                let sig65 = take_account_sig(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::CancelOrder {
                    order_id,
                    maker,
                    maker_pubkey,
                    sig65,
                })
            }
            37 => {
                let tx_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let payer = Address::from_bytes(take32(bytes, &mut pos)?);
                let payer_pubkey = take_pubkey(bytes, &mut pos)?;
                let recipient = Address::from_bytes(take32(bytes, &mut pos)?);
                let in_asset_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let max_in_units = take_u64(bytes, &mut pos)?;
                let has_out = *bytes.get(pos)?;
                pos += 1;
                let out_asset_id = if has_out == 1 {
                    Some(Hash32::from_bytes(take32(bytes, &mut pos)?))
                } else if has_out == 0 {
                    None
                } else {
                    return None;
                };
                let min_out_amount_or_units = take_u64(bytes, &mut pos)?;
                let fee = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let salt: [u8; 16] = bytes.get(pos..pos + 16)?.try_into().ok()?;
                pos += 16;
                let sig65 = take_account_sig(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::ConvertingPayment {
                    tx_id,
                    payer,
                    payer_pubkey,
                    recipient,
                    in_asset_id,
                    max_in_units,
                    out_asset_id,
                    min_out_amount_or_units,
                    fee,
                    salt,
                    sig65,
                })
            }
            38 => {
                let xfer_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let asset_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let sender = Address::from_bytes(take32(bytes, &mut pos)?);
                let sender_pubkey = take_pubkey(bytes, &mut pos)?;
                let recipient = Address::from_bytes(take32(bytes, &mut pos)?);
                let units = take_u64(bytes, &mut pos)?;
                let fee_token_units = take_u64(bytes, &mut pos)?;
                let salt: [u8; 16] = bytes.get(pos..pos + 16)?.try_into().ok()?;
                pos += 16;
                let sig65 = take_account_sig(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::TokenFeeTransfer {
                    xfer_id,
                    asset_id,
                    sender,
                    sender_pubkey,
                    recipient,
                    units,
                    fee_token_units,
                    salt,
                    sig65,
                })
            }
            39 => {
                let has_aid = *bytes.get(pos)?;
                pos += 1;
                let asset_id = if has_aid == 1 {
                    Some(Hash32::from_bytes(take32(bytes, &mut pos)?))
                } else if has_aid == 0 {
                    None
                } else {
                    return None;
                };
                (pos == bytes.len()).then_some(Self::GetOrderBook { asset_id })
            }
            40 => {
                let is_transfer = *bytes.get(pos)? != 0;
                pos += 1;
                let tx_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let normalized_name = take_str_bounded(bytes, &mut pos, 24)?;
                let actor = Address::from_bytes(take32(bytes, &mut pos)?);
                let actor_pubkey = take_pubkey(bytes, &mut pos)?;
                let target_owner = Address::from_bytes(take32(bytes, &mut pos)?);
                let stealth_uri =
                    take_str_bounded(bytes, &mut pos, xcr_crypto::STEALTH_URI_MAX_LEN)?;
                let fee = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let salt: [u8; 16] = bytes.get(pos..pos + 16)?.try_into().ok()?;
                pos += 16;
                let sig65 = take_account_sig(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::RegisterOrTransferHandle {
                    is_transfer,
                    tx_id,
                    normalized_name,
                    actor,
                    actor_pubkey,
                    target_owner,
                    stealth_uri,
                    fee,
                    salt,
                    sig65,
                })
            }
            41 => {
                let name = take_str_bounded(bytes, &mut pos, 40)?;
                (pos == bytes.len()).then_some(Self::ResolveHandle { name })
            }
            42 => {
                let tx_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let sender = Address::from_bytes(take32(bytes, &mut pos)?);
                let sender_pubkey = take_pubkey(bytes, &mut pos)?;
                let recipient = Address::from_bytes(take32(bytes, &mut pos)?);
                let lane_id = u32::from_le_bytes(bytes.get(pos..pos + 4)?.try_into().ok()?);
                pos += 4;
                let lane_seq = take_u64(bytes, &mut pos)?;
                let amount = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let fee = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let sig65 = take_account_sig(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::ParallelLanePay {
                    tx_id,
                    sender,
                    sender_pubkey,
                    recipient,
                    lane_id,
                    lane_seq,
                    amount,
                    fee,
                    sig65,
                })
            }
            43 => {
                let has_o = *bytes.get(pos)?;
                pos += 1;
                let owner_or_subject = if has_o == 1 {
                    Some(Address::from_bytes(take32(bytes, &mut pos)?))
                } else if has_o == 0 {
                    None
                } else {
                    return None;
                };
                let lane_id = u32::from_le_bytes(bytes.get(pos..pos + 4)?.try_into().ok()?);
                pos += 4;
                (pos == bytes.len()).then_some(Self::GetDeedsAndEndorsements {
                    owner_or_subject,
                    lane_id,
                })
            }
            44 => {
                let batch_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let sender = Address::from_bytes(take32(bytes, &mut pos)?);
                let sender_pubkey = take_pubkey(bytes, &mut pos)?;
                let ops_bytes = take_bytes_bounded(bytes, &mut pos, 1400)?;
                if ops_bytes.is_empty() {
                    return None;
                }
                let max_xcr_debit = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let fee = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let salt: [u8; 16] = bytes.get(pos..pos + 16)?.try_into().ok()?;
                pos += 16;
                let sig65 = take_account_sig(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::ExecuteBundle {
                    batch_id,
                    sender,
                    sender_pubkey,
                    ops_bytes,
                    max_xcr_debit,
                    fee,
                    salt,
                    sig65,
                })
            }
            45 => {
                let is_transfer = *bytes.get(pos)? != 0;
                pos += 1;
                let tx_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let deed_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let actor = Address::from_bytes(take32(bytes, &mut pos)?);
                let actor_pubkey = take_pubkey(bytes, &mut pos)?;
                let recipient = Address::from_bytes(take32(bytes, &mut pos)?);
                let collection = take_str_bounded(bytes, &mut pos, 24)?;
                let title = take_str_bounded(bytes, &mut pos, 48)?;
                let content_hash = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let fee = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let salt: [u8; 16] = bytes.get(pos..pos + 16)?.try_into().ok()?;
                pos += 16;
                let sig65 = take_account_sig(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::IssueOrTransferDeed {
                    is_transfer,
                    tx_id,
                    deed_id,
                    actor,
                    actor_pubkey,
                    recipient,
                    collection,
                    title,
                    content_hash,
                    fee,
                    salt,
                    sig65,
                })
            }
            46 => {
                let is_revoke = *bytes.get(pos)? != 0;
                pos += 1;
                let tx_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let endorsement_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let endorser = Address::from_bytes(take32(bytes, &mut pos)?);
                let endorser_pubkey = take_pubkey(bytes, &mut pos)?;
                let subject = Address::from_bytes(take32(bytes, &mut pos)?);
                let schema = take_str_bounded(bytes, &mut pos, 32)?;
                let claim_commitment = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let expiry_unix = take_u64(bytes, &mut pos)?;
                let fee = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let salt: [u8; 16] = bytes.get(pos..pos + 16)?.try_into().ok()?;
                pos += 16;
                let sig65 = take_account_sig(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::IssueOrRevokeEndorsement {
                    is_revoke,
                    tx_id,
                    endorsement_id,
                    endorser,
                    endorser_pubkey,
                    subject,
                    schema,
                    claim_commitment,
                    expiry_unix,
                    fee,
                    salt,
                    sig65,
                })
            }
            47 => {
                let kind = *bytes.get(pos)?;
                pos += 1;
                let tx_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let actor = Address::from_bytes(take32(bytes, &mut pos)?);
                let actor_pubkey = take_pubkey(bytes, &mut pos)?;
                let target_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let title = take_str_bounded(bytes, &mut pos, 48)?;
                let param_key = take_str_bounded(bytes, &mut pos, 40)?;
                let param_value = take_u64(bytes, &mut pos)?;
                let deadline_unix = take_u64(bytes, &mut pos)?;
                let choice = *bytes.get(pos)?;
                pos += 1;
                let salt: [u8; 16] = bytes.get(pos..pos + 16)?.try_into().ok()?;
                pos += 16;
                let sig65 = take_account_sig(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::PollAction {
                    kind,
                    tx_id,
                    actor,
                    actor_pubkey,
                    target_id,
                    title,
                    param_key,
                    param_value,
                    deadline_unix,
                    choice,
                    salt,
                    sig65,
                })
            }
            48 => {
                let tx_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let owner = Address::from_bytes(take32(bytes, &mut pos)?);
                let owner_pubkey = take_pubkey(bytes, &mut pos)?;
                let min_deposit = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let strict_allowlist_only = *bytes.get(pos)? != 0;
                pos += 1;
                let a_count = *bytes.get(pos)? as usize;
                pos += 1;
                if a_count > 16 {
                    return None;
                }
                let mut allowlist = Vec::with_capacity(a_count);
                for _ in 0..a_count {
                    allowlist.push(Address::from_bytes(take32(bytes, &mut pos)?));
                }
                let salt: [u8; 16] = bytes.get(pos..pos + 16)?.try_into().ok()?;
                pos += 16;
                let sig65 = take_account_sig(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::SetDepositFilter {
                    tx_id,
                    owner,
                    owner_pubkey,
                    min_deposit,
                    strict_allowlist_only,
                    allowlist,
                    salt,
                    sig65,
                })
            }
            49 if bytes.len() == 1 => Some(Self::GetPollSummary),
            // 50, 51 and 52 are retired (`RETIRED_REQUEST_TAGS`) and decode as unknown.
            53 => {
                let is_remove = *bytes.get(pos)? != 0;
                pos += 1;
                let tx_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let provider = Address::from_bytes(take32(bytes, &mut pos)?);
                let provider_pubkey = take_pubkey(bytes, &mut pos)?;
                let asset_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let xcr_amount = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let asset_units_or_lp_shares = take_u64(bytes, &mut pos)?;
                let fee = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let salt: [u8; 16] = bytes.get(pos..pos + 16)?.try_into().ok()?;
                pos += 16;
                let sig65 = take_account_sig(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::PoolLiquidity {
                    is_remove,
                    tx_id,
                    provider,
                    provider_pubkey,
                    asset_id,
                    xcr_amount,
                    asset_units_or_lp_shares,
                    fee,
                    salt,
                    sig65,
                })
            }
            54 => {
                let tx_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let trader = Address::from_bytes(take32(bytes, &mut pos)?);
                let trader_pubkey = take_pubkey(bytes, &mut pos)?;
                let asset_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let is_buy_asset = *bytes.get(pos)? != 0;
                pos += 1;
                let amount_in_bits_or_units = take_u64(bytes, &mut pos)?;
                let min_out_units_or_bits = take_u64(bytes, &mut pos)?;
                let fee = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let salt: [u8; 16] = bytes.get(pos..pos + 16)?.try_into().ok()?;
                pos += 16;
                let sig65 = take_account_sig(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::BestPriceSwap {
                    tx_id,
                    trader,
                    trader_pubkey,
                    asset_id,
                    is_buy_asset,
                    amount_in_bits_or_units,
                    min_out_units_or_bits,
                    fee,
                    salt,
                    sig65,
                })
            }
            55 if bytes.len() == 1 => Some(Self::GetPoolsAndPrices),
            56 => {
                let tx_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let reporter = Address::from_bytes(take32(bytes, &mut pos)?);
                let reporter_pubkey = take_pubkey(bytes, &mut pos)?;
                let feed_id = take_str_bounded(bytes, &mut pos, 24)?;
                let price_micros = take_u64(bytes, &mut pos)?;
                let timestamp_unix = take_u64(bytes, &mut pos)?;
                let sig65 = take_account_sig(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::SubmitPriceReport {
                    tx_id,
                    reporter,
                    reporter_pubkey,
                    feed_id,
                    price_micros,
                    timestamp_unix,
                    sig65,
                })
            }
            57 => {
                let tx_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let payer = Address::from_bytes(take32(bytes, &mut pos)?);
                let payer_pubkey = take_pubkey(bytes, &mut pos)?;
                let recipient = Address::from_bytes(take32(bytes, &mut pos)?);
                let feed_id = take_str_bounded(bytes, &mut pos, 24)?;
                let fiat_cents = take_u64(bytes, &mut pos)?;
                let max_xcr_spend = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let fee = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let salt: [u8; 16] = bytes.get(pos..pos + 16)?.try_into().ok()?;
                pos += 16;
                let sig65 = take_account_sig(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::LocalCurrencyPayment {
                    tx_id,
                    payer,
                    payer_pubkey,
                    recipient,
                    feed_id,
                    fiat_cents,
                    max_xcr_spend,
                    fee,
                    salt,
                    sig65,
                })
            }
            58 => {
                let tx_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let sender = Address::from_bytes(take32(bytes, &mut pos)?);
                let sender_pubkey = take_pubkey(bytes, &mut pos)?;
                let recipient = Address::from_bytes(take32(bytes, &mut pos)?);
                let utc_day = take_u64(bytes, &mut pos)?;
                let slot_index = *bytes.get(pos)?;
                pos += 1;
                let amount = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let sig65 = take_account_sig(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::FreeDailyTransfer {
                    tx_id,
                    sender,
                    sender_pubkey,
                    recipient,
                    utc_day,
                    slot_index,
                    amount,
                    sig65,
                })
            }
            59 => {
                let claim_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let sender = Address::from_bytes(take32(bytes, &mut pos)?);
                let sender_pubkey = take_pubkey(bytes, &mut pos)?;
                let recipient = Address::from_bytes(take32(bytes, &mut pos)?);
                let amount = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let expiry_unix = take_u64(bytes, &mut pos)?;
                let fee = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let salt: [u8; 16] = bytes.get(pos..pos + 16)?.try_into().ok()?;
                pos += 16;
                let sig65 = take_account_sig(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::CreateHeldPayment {
                    claim_id,
                    sender,
                    sender_pubkey,
                    recipient,
                    amount,
                    expiry_unix,
                    fee,
                    salt,
                    sig65,
                })
            }
            65 => {
                let meta_bytes = take_bytes_bounded(bytes, &mut pos, STEALTH_META_ADDRESS_BYTES)?;
                (pos == bytes.len() && meta_bytes.len() == STEALTH_META_ADDRESS_BYTES)
                    .then_some(Self::PublishStealthAddress { meta_bytes })
            }
            66 => {
                let id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                (pos == bytes.len()).then_some(Self::LookupStealthAddress { id })
            }
            67 => {
                let tx_bytes = take_bytes_bounded(bytes, &mut pos, MAX_PQ_POOL_TX_BYTES)?;
                (pos == bytes.len()).then_some(Self::PqPoolTransact { tx_bytes })
            }
            68 => {
                let start_index = u32::from_le_bytes(bytes.get(pos..pos + 4)?.try_into().ok()?);
                pos += 4;
                (pos == bytes.len()).then_some(Self::GetPqPoolNotes { start_index })
            }
            69 => {
                let n = *bytes.get(pos)? as usize;
                pos += 1;
                if n > MAX_PQ_NULLIFIER_QUERY {
                    return None;
                }
                let nullifiers = (0..n)
                    .map(|_| take32(bytes, &mut pos))
                    .collect::<Option<Vec<_>>>()?;
                (pos == bytes.len()).then_some(Self::CheckPqNullifiers { nullifiers })
            }
            60 => {
                let claim_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let actor = Address::from_bytes(take32(bytes, &mut pos)?);
                let actor_pubkey = take_pubkey(bytes, &mut pos)?;
                let sig65 = take_account_sig(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::ClaimOrReclaimHeldPayment {
                    claim_id,
                    actor,
                    actor_pubkey,
                    sig65,
                })
            }
            61 => {
                let drop_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let creator = Address::from_bytes(take32(bytes, &mut pos)?);
                let creator_pubkey = take_pubkey(bytes, &mut pos)?;
                let each_amount = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let max_claims = u16::from_le_bytes(bytes.get(pos..pos + 2)?.try_into().ok()?);
                pos += 2;
                let secret_hash = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let expiry_unix = take_u64(bytes, &mut pos)?;
                let fee = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let sig65 = take_account_sig(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::CreateDrop {
                    drop_id,
                    creator,
                    creator_pubkey,
                    each_amount,
                    max_claims,
                    secret_hash,
                    expiry_unix,
                    fee,
                    sig65,
                })
            }
            62 => {
                let drop_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let actor = Address::from_bytes(take32(bytes, &mut pos)?);
                let actor_pubkey = take_pubkey(bytes, &mut pos)?;
                let drop_secret = take32(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::ClaimOrReclaimDrop {
                    drop_id,
                    actor,
                    actor_pubkey,
                    drop_secret,
                })
            }
            63 => {
                let burn_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let burner = Address::from_bytes(take32(bytes, &mut pos)?);
                let burner_pubkey = take_pubkey(bytes, &mut pos)?;
                let has_aid = *bytes.get(pos)?;
                pos += 1;
                let asset_id = if has_aid == 1 {
                    Some(Hash32::from_bytes(take32(bytes, &mut pos)?))
                } else if has_aid == 0 {
                    None
                } else {
                    return None;
                };
                let amount_bits_or_units = take_u64(bytes, &mut pos)?;
                let memo = take_str_bounded(bytes, &mut pos, 64)?;
                let fee = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let salt: [u8; 16] = bytes.get(pos..pos + 16)?.try_into().ok()?;
                pos += 16;
                let sig65 = take_account_sig(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::BurnWithReceipt {
                    burn_id,
                    burner,
                    burner_pubkey,
                    asset_id,
                    amount_bits_or_units,
                    memo,
                    fee,
                    salt,
                    sig65,
                })
            }
            64 => {
                let is_execute = *bytes.get(pos)? != 0;
                pos += 1;
                let tx_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let owner = Address::from_bytes(take32(bytes, &mut pos)?);
                let actor_pubkey = take_pubkey(bytes, &mut pos)?;
                let proxy_pubkey = take_pubkey(bytes, &mut pos)?;
                let role = *bytes.get(pos)?;
                pos += 1;
                let target_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let vote_choice_or_side = *bytes.get(pos)?;
                pos += 1;
                let units = take_u64(bytes, &mut pos)?;
                let price_bits = take_u64(bytes, &mut pos)?;
                let fee = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let salt: [u8; 16] = bytes.get(pos..pos + 16)?.try_into().ok()?;
                pos += 16;
                let sig65 = take_account_sig(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::BindOrUseRestrictedKey {
                    is_execute,
                    tx_id,
                    owner,
                    actor_pubkey,
                    proxy_pubkey,
                    role,
                    target_id,
                    vote_choice_or_side,
                    units,
                    price_bits,
                    fee,
                    salt,
                    sig65,
                })
            }
            101 => {
                let n = *bytes.get(pos)? as usize;
                pos += 1;
                if n > MAX_LIMITED_KEY_QUERY {
                    return None;
                }
                let session_ids = (0..n)
                    .map(|_| take32(bytes, &mut pos).map(Hash32::from_bytes))
                    .collect::<Option<Vec<_>>>()?;
                (pos == bytes.len()).then_some(Self::GetLimitedKeyStates { session_ids })
            }
            170 => {
                let limit = u16::from_le_bytes(bytes.get(pos..pos + 2)?.try_into().ok()?);
                pos += 2;
                (pos == bytes.len()).then_some(Self::GetPeers { limit })
            }
            160 => (pos == bytes.len()).then_some(Self::GetMiningJob),
            161 => {
                let epoch = EpochId(take_u64(bytes, &mut pos)?);
                let nonce = take_u64(bytes, &mut pos)?;
                let signal_bits = take_u32(bytes, &mut pos)?;
                let author_pubkey = take_pubkey(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::SubmitEarnOnlyShare {
                    epoch,
                    nonce,
                    signal_bits,
                    author_pubkey,
                })
            }
            90 => {
                let id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                (pos == bytes.len()).then_some(Self::LookupDeedOrEndorsement { id })
            }
            91 => {
                let owner = Address::from_bytes(take32(bytes, &mut pos)?);
                (pos == bytes.len()).then_some(Self::GetDepositFilter { owner })
            }
            92 => {
                let escrow_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                (pos == bytes.len()).then_some(Self::GetHtlcById { escrow_id })
            }
            130..=134 => offline_wire::decode_request(tag, bytes),
            120..=123 => crate::rpc_family_guardian::decode_request(tag, bytes),
            150 => {
                let send_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let sender = Address::from_bytes(take32(bytes, &mut pos)?);
                let sender_pubkey = take_pubkey(bytes, &mut pos)?;
                let recipient = Address::from_bytes(take32(bytes, &mut pos)?);
                let amount = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let cancel_until_unix = take_u64(bytes, &mut pos)?;
                let fee = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let salt: [u8; 16] = bytes.get(pos..pos + 16)?.try_into().ok()?;
                pos += 16;
                let sig = take_account_sig(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::CreateCancellableSend {
                    send_id,
                    sender,
                    sender_pubkey,
                    recipient,
                    amount,
                    cancel_until_unix,
                    fee,
                    salt,
                    sig,
                })
            }
            151 => {
                let send_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let sender = Address::from_bytes(take32(bytes, &mut pos)?);
                let sender_pubkey = take_pubkey(bytes, &mut pos)?;
                let sig = take_account_sig(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::CancelCancellableSend {
                    send_id,
                    sender,
                    sender_pubkey,
                    sig,
                })
            }
            152 => {
                let address = Address::from_bytes(take32(bytes, &mut pos)?);
                (pos == bytes.len()).then_some(Self::GetCancellableSends { address })
            }
            153 => {
                let op_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                (pos == bytes.len()).then_some(Self::GetContractReceipt { op_id })
            }
            175 | 180..=190 => crate::rpc_vault_and_legacy::decode_request(tag, bytes),
            191..=192 => crate::rpc_node_update::decode_request(tag, bytes),
            193 => {
                let token = take32(bytes, &mut pos)?;
                let inner_bytes = take_bytes_bounded(bytes, &mut pos, 112 * 1024)?;
                if pos != bytes.len() || matches!(inner_bytes.first(), Some(&193 | &175)) {
                    return None;
                }
                let inner = Box::new(Self::decode(&inner_bytes)?);
                Some(Self::WithAdminToken { token, inner })
            }
            _ => None,
        }
    }
}
