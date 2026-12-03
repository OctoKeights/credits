// SPDX-License-Identifier: Apache-2.0

//! The hand-written vault, legacy split, cookie and genesis header codec as it was before
//! the tables, kept for the comparison in `old_codecs.rs`.

use xcr_crypto::{HYBRID_SIGNATURE_WITH_KEY_BYTES, PublicKey, SignatureScheme};
use xcr_types::{
    Address, Amount, EpochId, Hash32, LEGACY_KEM_CT_BYTES, LEGACY_NOTE_SEALED_BYTES,
    LegacyAllocation, LegacySplitPolicy, MAX_LEGACY_RECIPIENTS,
};

use crate::p2p::{btc_header_chain_encoded_len, decode_btc_header_chain, encode_btc_header_chain};
use crate::rpc::{NodeRpcRequest, NodeRpcResponse};
use crate::rpc_vault_and_legacy::*;

// Request tags:
const TAG_WITH_COOKIE: u8 = 175;
const TAG_VAULT_DEPOSIT: u8 = 180;
const TAG_VAULT_QUEUE_WITHDRAWAL: u8 = 181;
const TAG_VAULT_EMERGENCY_CANCEL: u8 = 182;
const TAG_GET_VAULT_STATE: u8 = 183;
const TAG_SET_LEGACY_SPLIT_POLICY: u8 = 184;
const TAG_HEARTBEAT_PING: u8 = 185;
const TAG_BEGIN_LEGACY_CLAIM: u8 = 186;
const TAG_CANCEL_LEGACY_CLAIM: u8 = 187;
const TAG_FINALIZE_LEGACY_DISTRIBUTION: u8 = 188;
const TAG_GET_LEGACY_STATUS: u8 = 189;
const TAG_UNLOCK_GENESIS_WITH_HEADERS: u8 = 190;

// Response tags:
const TAG_RETRY_WITH_COOKIE: u8 = 105;
const TAG_CONTRACT_PENDING: u8 = 106;
const TAG_VAULT_INFO: u8 = 110;
const TAG_LEGACY_OWNER_STATUS: u8 = 111;
const TAG_FINALIZED_LEGACY_PAGE: u8 = 112;

#[inline]
fn push_pubkey(out: &mut Vec<u8>, pk: &PublicKey) {
    out.push(pk.scheme as u8);
    out.extend_from_slice(pk.merkle_root.as_bytes());
}

#[inline]
fn take_pubkey(bytes: &[u8], pos: &mut usize) -> Option<PublicKey> {
    let scheme = SignatureScheme::from_u8(*bytes.get(*pos)?)?;
    *pos += 1;
    let root: [u8; 32] = bytes.get(*pos..*pos + 32)?.try_into().ok()?;
    *pos += 32;
    Some(PublicKey {
        scheme,
        merkle_root: Hash32::from_bytes(root),
    })
}

#[inline]
fn push_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    out.extend_from_slice(b);
}

#[inline]
fn take_bytes_bounded(bytes: &[u8], pos: &mut usize, max_len: usize) -> Option<Vec<u8>> {
    let len = u32::from_le_bytes(bytes.get(*pos..*pos + 4)?.try_into().ok()?) as usize;
    *pos += 4;
    if len > max_len {
        return None;
    }
    let slice = bytes.get(*pos..pos.checked_add(len)?)?;
    *pos += len;
    Some(slice.to_vec())
}

#[inline]
fn take32(bytes: &[u8], pos: &mut usize) -> Option<[u8; 32]> {
    let out: [u8; 32] = bytes.get(*pos..*pos + 32)?.try_into().ok()?;
    *pos += 32;
    Some(out)
}

#[inline]
fn take_u64(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let out = u64::from_le_bytes(bytes.get(*pos..*pos + 8)?.try_into().ok()?);
    *pos += 8;
    Some(out)
}

fn encode_allocation(a: &LegacyAllocation, out: &mut Vec<u8>) {
    out.extend_from_slice(a.destination.as_bytes());
    out.extend_from_slice(&a.share_bps.to_le_bytes());
    out.extend_from_slice(&a.ephemeral_pub);
    out.push(a.view_tag);
    push_bytes(out, &a.kem_ciphertext);
    out.extend_from_slice(&a.sealed_note);
}

fn decode_allocation(bytes: &[u8], pos: &mut usize) -> Option<LegacyAllocation> {
    let destination = Address::from_bytes(take32(bytes, pos)?);
    let share_bps = u16::from_le_bytes(bytes.get(*pos..*pos + 2)?.try_into().ok()?);
    *pos += 2;
    if share_bps == 0 || share_bps > 10_000 {
        return None;
    }
    let ephemeral_pub = take32(bytes, pos)?;
    let view_tag = *bytes.get(*pos)?;
    *pos += 1;
    let kem_ciphertext = take_bytes_bounded(bytes, pos, LEGACY_KEM_CT_BYTES)?;
    if !kem_ciphertext.is_empty() && kem_ciphertext.len() != LEGACY_KEM_CT_BYTES {
        return None;
    }
    let sealed_note: [u8; LEGACY_NOTE_SEALED_BYTES] = bytes
        .get(*pos..*pos + LEGACY_NOTE_SEALED_BYTES)?
        .try_into()
        .ok()?;
    *pos += LEGACY_NOTE_SEALED_BYTES;
    Some(LegacyAllocation {
        destination,
        share_bps,
        ephemeral_pub,
        view_tag,
        kem_ciphertext,
        sealed_note,
    })
}

fn encode_policy(p: &LegacySplitPolicy, out: &mut Vec<u8>) {
    out.extend_from_slice(p.owner.as_bytes());
    out.extend_from_slice(&p.inactivity_epochs.to_le_bytes());
    out.extend_from_slice(&p.grace_epochs.to_le_bytes());
    out.push(p.deeds_recipient_index);
    out.extend_from_slice(p.pool_owner_commitment.as_bytes());
    out.push(p.allocations.len() as u8);
    for a in &p.allocations {
        encode_allocation(a, out);
    }
}

fn decode_policy(bytes: &[u8], pos: &mut usize) -> Option<LegacySplitPolicy> {
    let owner = Address::from_bytes(take32(bytes, pos)?);
    let inactivity_epochs = take_u64(bytes, pos)?;
    let grace_epochs = take_u64(bytes, pos)?;
    let deeds_recipient_index = *bytes.get(*pos)?;
    *pos += 1;
    let pool_owner_commitment = Hash32::from_bytes(take32(bytes, pos)?);
    let count = *bytes.get(*pos)? as usize;
    *pos += 1;
    if count == 0 || count > MAX_LEGACY_RECIPIENTS {
        return None;
    }
    let mut allocations = Vec::with_capacity(count);
    for _ in 0..count {
        allocations.push(decode_allocation(bytes, pos)?);
    }
    Some(LegacySplitPolicy {
        owner,
        allocations,
        inactivity_epochs,
        grace_epochs,
        deeds_recipient_index,
        pool_owner_commitment,
    })
}

pub(crate) fn request_size_hint(req: &NodeRpcRequest) -> usize {
    match req {
        NodeRpcRequest::WithCookie { inner, .. } => 1 + 8 + 4 + inner.encoded_size_hint(),
        NodeRpcRequest::VaultDeposit(v) => 150 + v.sig.len(),
        NodeRpcRequest::VaultQueueWithdrawal(v) => 182 + v.sig.len(),
        NodeRpcRequest::VaultEmergencyCancel(v) => 130 + v.sig.len(),
        NodeRpcRequest::GetVaultState { .. }
        | NodeRpcRequest::BeginLegacyClaim { .. }
        | NodeRpcRequest::FinalizeLegacyDistribution { .. } => 33,
        NodeRpcRequest::SetLegacySplitPolicy(s) => {
            let pol_len = s.policy.as_ref().map_or(0, |p| {
                82 + p
                    .allocations
                    .iter()
                    .map(|a| 611 + a.kem_ciphertext.len())
                    .sum::<usize>()
            });
            135 + pol_len + s.sig.len()
        }
        NodeRpcRequest::HeartbeatPing(p) => 130 + p.sig.len(),
        NodeRpcRequest::CancelLegacyClaim(c) => 131 + c.sig.len(),
        NodeRpcRequest::GetLegacyStatus { .. } => 38,
        NodeRpcRequest::UnlockGenesisWithHeaders { headers } => {
            1 + btc_header_chain_encoded_len(headers)
        }
        _ => 0,
    }
}

pub(crate) fn response_size_hint(resp: &NodeRpcResponse) -> usize {
    match resp {
        NodeRpcResponse::RetryWithCookie { .. } => 9,
        NodeRpcResponse::ContractPending { .. } => 37,
        NodeRpcResponse::VaultInfo(v) => 62 + v.pending.len() * 56,
        NodeRpcResponse::LegacyOwnerStatus(_) => 84,
        NodeRpcResponse::FinalizedLegacyPage { entries, .. } => {
            10 + entries
                .iter()
                .map(|e| {
                    73 + e
                        .allocations
                        .iter()
                        .map(|a| 611 + a.kem_ciphertext.len())
                        .sum::<usize>()
                })
                .sum::<usize>()
        }
        _ => 0,
    }
}

pub(crate) fn encode_request(req: &NodeRpcRequest, out: &mut Vec<u8>) {
    match req {
        NodeRpcRequest::WithCookie { cookie, inner } => {
            out.push(TAG_WITH_COOKIE);
            out.extend_from_slice(cookie);
            let inner_bytes = inner.encode();
            push_bytes(out, &inner_bytes);
        }
        NodeRpcRequest::VaultDeposit(v) => {
            out.push(TAG_VAULT_DEPOSIT);
            out.extend_from_slice(v.tx_id.as_bytes());
            out.extend_from_slice(v.owner.as_bytes());
            push_pubkey(out, &v.owner_pubkey);
            out.extend_from_slice(&v.amount.bits().to_le_bytes());
            out.extend_from_slice(&v.timelock_ms.to_le_bytes());
            out.extend_from_slice(&v.fee.bits().to_le_bytes());
            out.extend_from_slice(&v.salt);
            push_bytes(out, &v.sig);
        }
        NodeRpcRequest::VaultQueueWithdrawal(v) => {
            out.push(TAG_VAULT_QUEUE_WITHDRAWAL);
            out.extend_from_slice(v.tx_id.as_bytes());
            out.extend_from_slice(v.owner.as_bytes());
            push_pubkey(out, &v.owner_pubkey);
            out.extend_from_slice(v.destination.as_bytes());
            out.extend_from_slice(&v.amount.bits().to_le_bytes());
            out.extend_from_slice(&v.fee.bits().to_le_bytes());
            out.extend_from_slice(&v.salt);
            push_bytes(out, &v.sig);
        }
        NodeRpcRequest::VaultEmergencyCancel(v) => {
            out.push(TAG_VAULT_EMERGENCY_CANCEL);
            out.extend_from_slice(v.tx_id.as_bytes());
            out.extend_from_slice(v.owner.as_bytes());
            out.extend_from_slice(&v.withdrawal_id.to_le_bytes());
            push_pubkey(out, &v.actor_pubkey);
            out.push(u8::from(v.is_guardian_wots));
            out.extend_from_slice(&v.salt);
            push_bytes(out, &v.sig);
        }
        NodeRpcRequest::GetVaultState { owner } => {
            out.push(TAG_GET_VAULT_STATE);
            out.extend_from_slice(owner.as_bytes());
        }
        NodeRpcRequest::SetLegacySplitPolicy(s) => {
            out.push(TAG_SET_LEGACY_SPLIT_POLICY);
            out.extend_from_slice(s.tx_id.as_bytes());
            out.extend_from_slice(s.owner.as_bytes());
            push_pubkey(out, &s.owner_pubkey);
            out.push(u8::from(s.clear));
            match &s.policy {
                Some(p) => {
                    out.push(1);
                    encode_policy(p, out);
                }
                None => out.push(0),
            }
            out.extend_from_slice(&s.fee.bits().to_le_bytes());
            out.extend_from_slice(&s.salt);
            push_bytes(out, &s.sig);
        }
        NodeRpcRequest::HeartbeatPing(p) => {
            out.push(TAG_HEARTBEAT_PING);
            out.extend_from_slice(p.tx_id.as_bytes());
            out.extend_from_slice(p.owner.as_bytes());
            push_pubkey(out, &p.owner_pubkey);
            out.extend_from_slice(&p.epoch.0.to_le_bytes());
            out.extend_from_slice(&p.salt);
            push_bytes(out, &p.sig);
        }
        NodeRpcRequest::BeginLegacyClaim { target_owner } => {
            out.push(TAG_BEGIN_LEGACY_CLAIM);
            out.extend_from_slice(target_owner.as_bytes());
        }
        NodeRpcRequest::CancelLegacyClaim(c) => {
            out.push(TAG_CANCEL_LEGACY_CLAIM);
            out.extend_from_slice(c.tx_id.as_bytes());
            out.extend_from_slice(c.owner.as_bytes());
            push_pubkey(out, &c.actor_pubkey);
            out.push(u8::from(c.is_guardian_wots));
            out.extend_from_slice(&c.epoch.0.to_le_bytes());
            out.extend_from_slice(&c.salt);
            push_bytes(out, &c.sig);
        }
        NodeRpcRequest::FinalizeLegacyDistribution { target_owner } => {
            out.push(TAG_FINALIZE_LEGACY_DISTRIBUTION);
            out.extend_from_slice(target_owner.as_bytes());
        }
        NodeRpcRequest::GetLegacyStatus {
            owner,
            finalized_start_index,
        } => {
            out.push(TAG_GET_LEGACY_STATUS);
            match owner {
                Some(a) => {
                    out.push(1);
                    out.extend_from_slice(a.as_bytes());
                }
                None => out.push(0),
            }
            out.extend_from_slice(&finalized_start_index.to_le_bytes());
        }
        NodeRpcRequest::UnlockGenesisWithHeaders { headers } => {
            out.push(TAG_UNLOCK_GENESIS_WITH_HEADERS);
            encode_btc_header_chain(headers, out);
        }
        _ => unreachable!("non-vault/legacy request routed to rpc_vault_and_legacy"),
    }
}

pub(crate) fn decode_request(tag: u8, bytes: &[u8]) -> Option<NodeRpcRequest> {
    let mut pos = 1usize;
    let req = match tag {
        TAG_WITH_COOKIE => {
            let cookie: [u8; 8] = bytes.get(pos..pos + 8)?.try_into().ok()?;
            pos += 8;
            let inner_bytes = take_bytes_bounded(bytes, &mut pos, 112 * 1024)?;
            if inner_bytes.first() == Some(&TAG_WITH_COOKIE) {
                return None; // Forbid nested cookies
            }
            let inner = Box::new(NodeRpcRequest::decode(&inner_bytes)?);
            NodeRpcRequest::WithCookie { cookie, inner }
        }
        TAG_VAULT_DEPOSIT => {
            let tx_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
            let owner = Address::from_bytes(take32(bytes, &mut pos)?);
            let owner_pubkey = take_pubkey(bytes, &mut pos)?;
            let amount = Amount::from_bits(take_u64(bytes, &mut pos)?);
            let timelock_ms = take_u64(bytes, &mut pos)?;
            let fee = Amount::from_bits(take_u64(bytes, &mut pos)?);
            let salt: [u8; 16] = bytes.get(pos..pos + 16)?.try_into().ok()?;
            pos += 16;
            let sig = take_bytes_bounded(bytes, &mut pos, MAX_VAULT_OR_LEGACY_SIG_BYTES)?;
            NodeRpcRequest::VaultDeposit(VaultDepositWire {
                tx_id,
                owner,
                owner_pubkey,
                amount,
                timelock_ms,
                fee,
                salt,
                sig,
            })
        }
        TAG_VAULT_QUEUE_WITHDRAWAL => {
            let tx_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
            let owner = Address::from_bytes(take32(bytes, &mut pos)?);
            let owner_pubkey = take_pubkey(bytes, &mut pos)?;
            let destination = Address::from_bytes(take32(bytes, &mut pos)?);
            let amount = Amount::from_bits(take_u64(bytes, &mut pos)?);
            let fee = Amount::from_bits(take_u64(bytes, &mut pos)?);
            let salt: [u8; 16] = bytes.get(pos..pos + 16)?.try_into().ok()?;
            pos += 16;
            let sig = take_bytes_bounded(bytes, &mut pos, MAX_VAULT_OR_LEGACY_SIG_BYTES)?;
            NodeRpcRequest::VaultQueueWithdrawal(VaultQueueWire {
                tx_id,
                owner,
                owner_pubkey,
                destination,
                amount,
                fee,
                salt,
                sig,
            })
        }
        TAG_VAULT_EMERGENCY_CANCEL => {
            let tx_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
            let owner = Address::from_bytes(take32(bytes, &mut pos)?);
            let withdrawal_id = take_u64(bytes, &mut pos)?;
            let actor_pubkey = take_pubkey(bytes, &mut pos)?;
            let is_guardian_wots = match *bytes.get(pos)? {
                0 => false,
                1 => true,
                _ => return None,
            };
            pos += 1;
            let salt: [u8; 16] = bytes.get(pos..pos + 16)?.try_into().ok()?;
            pos += 16;
            let sig = take_bytes_bounded(bytes, &mut pos, MAX_VAULT_OR_LEGACY_SIG_BYTES)?;
            NodeRpcRequest::VaultEmergencyCancel(VaultCancelWire {
                tx_id,
                owner,
                withdrawal_id,
                actor_pubkey,
                is_guardian_wots,
                salt,
                sig,
            })
        }
        TAG_GET_VAULT_STATE => {
            let owner = Address::from_bytes(take32(bytes, &mut pos)?);
            NodeRpcRequest::GetVaultState { owner }
        }
        TAG_SET_LEGACY_SPLIT_POLICY => {
            let tx_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
            let owner = Address::from_bytes(take32(bytes, &mut pos)?);
            let owner_pubkey = take_pubkey(bytes, &mut pos)?;
            let clear = match *bytes.get(pos)? {
                0 => false,
                1 => true,
                _ => return None,
            };
            pos += 1;
            let policy = match *bytes.get(pos)? {
                0 => {
                    pos += 1;
                    None
                }
                1 => {
                    pos += 1;
                    Some(decode_policy(bytes, &mut pos)?)
                }
                _ => return None,
            };
            if clear == policy.is_some() {
                return None;
            }
            let fee = Amount::from_bits(take_u64(bytes, &mut pos)?);
            let salt: [u8; 16] = bytes.get(pos..pos + 16)?.try_into().ok()?;
            pos += 16;
            let sig = take_bytes_bounded(bytes, &mut pos, HYBRID_SIGNATURE_WITH_KEY_BYTES)?;
            NodeRpcRequest::SetLegacySplitPolicy(LegacySetPolicyWire {
                tx_id,
                owner,
                owner_pubkey,
                clear,
                policy,
                fee,
                salt,
                sig,
            })
        }
        TAG_HEARTBEAT_PING => {
            let tx_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
            let owner = Address::from_bytes(take32(bytes, &mut pos)?);
            let owner_pubkey = take_pubkey(bytes, &mut pos)?;
            let epoch = EpochId(take_u64(bytes, &mut pos)?);
            let salt: [u8; 16] = bytes.get(pos..pos + 16)?.try_into().ok()?;
            pos += 16;
            let sig = take_bytes_bounded(bytes, &mut pos, HYBRID_SIGNATURE_WITH_KEY_BYTES)?;
            NodeRpcRequest::HeartbeatPing(HeartbeatPingWire {
                tx_id,
                owner,
                owner_pubkey,
                epoch,
                salt,
                sig,
            })
        }
        TAG_BEGIN_LEGACY_CLAIM => {
            let target_owner = Address::from_bytes(take32(bytes, &mut pos)?);
            NodeRpcRequest::BeginLegacyClaim { target_owner }
        }
        TAG_CANCEL_LEGACY_CLAIM => {
            let tx_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
            let owner = Address::from_bytes(take32(bytes, &mut pos)?);
            let actor_pubkey = take_pubkey(bytes, &mut pos)?;
            let is_guardian_wots = match *bytes.get(pos)? {
                0 => false,
                1 => true,
                _ => return None,
            };
            pos += 1;
            let epoch = EpochId(take_u64(bytes, &mut pos)?);
            let salt: [u8; 16] = bytes.get(pos..pos + 16)?.try_into().ok()?;
            pos += 16;
            let sig = take_bytes_bounded(bytes, &mut pos, MAX_VAULT_OR_LEGACY_SIG_BYTES)?;
            NodeRpcRequest::CancelLegacyClaim(LegacyCancelClaimWire {
                tx_id,
                owner,
                actor_pubkey,
                is_guardian_wots,
                epoch,
                salt,
                sig,
            })
        }
        TAG_FINALIZE_LEGACY_DISTRIBUTION => {
            let target_owner = Address::from_bytes(take32(bytes, &mut pos)?);
            NodeRpcRequest::FinalizeLegacyDistribution { target_owner }
        }
        TAG_GET_LEGACY_STATUS => {
            let owner = match *bytes.get(pos)? {
                0 => {
                    pos += 1;
                    None
                }
                1 => {
                    pos += 1;
                    Some(Address::from_bytes(take32(bytes, &mut pos)?))
                }
                _ => return None,
            };
            let finalized_start_index =
                u32::from_le_bytes(bytes.get(pos..pos + 4)?.try_into().ok()?);
            pos += 4;
            NodeRpcRequest::GetLegacyStatus {
                owner,
                finalized_start_index,
            }
        }
        TAG_UNLOCK_GENESIS_WITH_HEADERS => NodeRpcRequest::UnlockGenesisWithHeaders {
            headers: decode_btc_header_chain(bytes, &mut pos)?,
        },
        _ => return None,
    };
    (pos == bytes.len()).then_some(req)
}

pub(crate) fn encode_response(resp: &NodeRpcResponse, out: &mut Vec<u8>) {
    match resp {
        NodeRpcResponse::RetryWithCookie { cookie } => {
            out.push(TAG_RETRY_WITH_COOKIE);
            out.extend_from_slice(cookie);
        }
        NodeRpcResponse::ContractPending {
            op_id,
            retry_after_ms,
        } => {
            out.push(TAG_CONTRACT_PENDING);
            out.extend_from_slice(op_id.as_bytes());
            out.extend_from_slice(&retry_after_ms.to_le_bytes());
        }
        NodeRpcResponse::VaultInfo(v) => {
            out.push(TAG_VAULT_INFO);
            out.extend_from_slice(v.owner.as_bytes());
            out.extend_from_slice(&v.balance.bits().to_le_bytes());
            out.extend_from_slice(&v.timelock_ms.to_le_bytes());
            out.extend_from_slice(&v.now_ms.to_le_bytes());
            out.push(u8::from(v.has_active_guardian));
            out.push(v.pending.len() as u8);
            for (id, dest, amt, unlock) in &v.pending {
                out.extend_from_slice(&id.to_le_bytes());
                out.extend_from_slice(dest.as_bytes());
                out.extend_from_slice(&amt.bits().to_le_bytes());
                out.extend_from_slice(&unlock.to_le_bytes());
            }
        }
        NodeRpcResponse::LegacyOwnerStatus(s) => {
            out.push(TAG_LEGACY_OWNER_STATUS);
            out.extend_from_slice(s.owner.as_bytes());
            out.push(u8::from(s.has_policy));
            out.push(s.recipient_count);
            out.extend_from_slice(&s.inactivity_epochs.to_le_bytes());
            out.extend_from_slice(&s.grace_epochs.to_le_bytes());
            out.extend_from_slice(&s.last_active_epoch.to_le_bytes());
            match s.claim_started_epoch {
                Some(ep) => {
                    out.push(1);
                    out.extend_from_slice(&ep.to_le_bytes());
                }
                None => out.push(0),
            }
            match s.finalized_epoch {
                Some(ep) => {
                    out.push(1);
                    out.extend_from_slice(&ep.to_le_bytes());
                }
                None => out.push(0),
            }
            out.extend_from_slice(&s.active_epoch.to_le_bytes());
        }
        NodeRpcResponse::FinalizedLegacyPage {
            total_finalized,
            start_index,
            entries,
        } => {
            out.push(TAG_FINALIZED_LEGACY_PAGE);
            out.extend_from_slice(&total_finalized.to_le_bytes());
            out.extend_from_slice(&start_index.to_le_bytes());
            out.push(entries.len() as u8);
            for e in entries {
                out.extend_from_slice(e.deceased_owner.as_bytes());
                out.extend_from_slice(&e.finalized_epoch.to_le_bytes());
                out.extend_from_slice(e.pool_owner_commitment.as_bytes());
                out.push(e.allocations.len() as u8);
                for a in &e.allocations {
                    encode_allocation(a, out);
                }
            }
        }
        _ => unreachable!("non-vault/legacy response routed to rpc_vault_and_legacy"),
    }
}

pub(crate) fn decode_response(tag: u8, bytes: &[u8]) -> Option<NodeRpcResponse> {
    let mut pos = 1usize;
    let resp = match tag {
        TAG_RETRY_WITH_COOKIE => {
            let cookie: [u8; 8] = bytes.get(pos..pos + 8)?.try_into().ok()?;
            pos += 8;
            NodeRpcResponse::RetryWithCookie { cookie }
        }
        TAG_CONTRACT_PENDING => {
            let op_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
            let retry_after_ms = u32::from_le_bytes(bytes.get(pos..pos + 4)?.try_into().ok()?);
            pos += 4;
            NodeRpcResponse::ContractPending {
                op_id,
                retry_after_ms,
            }
        }
        TAG_VAULT_INFO => {
            let owner = Address::from_bytes(take32(bytes, &mut pos)?);
            let balance = Amount::from_bits(take_u64(bytes, &mut pos)?);
            let timelock_ms = take_u64(bytes, &mut pos)?;
            let now_ms = take_u64(bytes, &mut pos)?;
            let has_active_guardian = match *bytes.get(pos)? {
                0 => false,
                1 => true,
                _ => return None,
            };
            pos += 1;
            let n = *bytes.get(pos)? as usize;
            pos += 1;
            if n > MAX_VAULT_PENDING_WIRE {
                return None;
            }
            let mut pending = Vec::with_capacity(n);
            for _ in 0..n {
                let id = take_u64(bytes, &mut pos)?;
                let dest = Address::from_bytes(take32(bytes, &mut pos)?);
                let amt = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let unlock = take_u64(bytes, &mut pos)?;
                pending.push((id, dest, amt, unlock));
            }
            NodeRpcResponse::VaultInfo(VaultInfoWire {
                owner,
                balance,
                timelock_ms,
                now_ms,
                has_active_guardian,
                pending,
            })
        }
        TAG_LEGACY_OWNER_STATUS => {
            let owner = Address::from_bytes(take32(bytes, &mut pos)?);
            let has_policy = match *bytes.get(pos)? {
                0 => false,
                1 => true,
                _ => return None,
            };
            pos += 1;
            let recipient_count = *bytes.get(pos)?;
            pos += 1;
            if recipient_count as usize > MAX_LEGACY_RECIPIENTS {
                return None;
            }
            let inactivity_epochs = take_u64(bytes, &mut pos)?;
            let grace_epochs = take_u64(bytes, &mut pos)?;
            let last_active_epoch = take_u64(bytes, &mut pos)?;
            let claim_started_epoch = match *bytes.get(pos)? {
                0 => {
                    pos += 1;
                    None
                }
                1 => {
                    pos += 1;
                    Some(take_u64(bytes, &mut pos)?)
                }
                _ => return None,
            };
            let finalized_epoch = match *bytes.get(pos)? {
                0 => {
                    pos += 1;
                    None
                }
                1 => {
                    pos += 1;
                    Some(take_u64(bytes, &mut pos)?)
                }
                _ => return None,
            };
            let active_epoch = take_u64(bytes, &mut pos)?;
            NodeRpcResponse::LegacyOwnerStatus(LegacyOwnerStatusWire {
                owner,
                has_policy,
                recipient_count,
                inactivity_epochs,
                grace_epochs,
                last_active_epoch,
                claim_started_epoch,
                finalized_epoch,
                active_epoch,
            })
        }
        TAG_FINALIZED_LEGACY_PAGE => {
            let total_finalized = u32::from_le_bytes(bytes.get(pos..pos + 4)?.try_into().ok()?);
            pos += 4;
            let start_index = u32::from_le_bytes(bytes.get(pos..pos + 4)?.try_into().ok()?);
            pos += 4;
            let count = *bytes.get(pos)? as usize;
            pos += 1;
            if count > MAX_FINALIZED_LEGACY_PAGE {
                return None;
            }
            let mut entries = Vec::with_capacity(count);
            for _ in 0..count {
                let deceased_owner = Address::from_bytes(take32(bytes, &mut pos)?);
                let finalized_epoch = take_u64(bytes, &mut pos)?;
                let pool_owner_commitment = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let ac = *bytes.get(pos)? as usize;
                pos += 1;
                if ac == 0 || ac > MAX_LEGACY_RECIPIENTS {
                    return None;
                }
                let mut allocations = Vec::with_capacity(ac);
                for _ in 0..ac {
                    allocations.push(decode_allocation(bytes, &mut pos)?);
                }
                entries.push(FinalizedLegacyEntryWire {
                    deceased_owner,
                    finalized_epoch,
                    pool_owner_commitment,
                    allocations,
                });
            }
            NodeRpcResponse::FinalizedLegacyPage {
                total_finalized,
                start_index,
                entries,
            }
        }
        _ => return None,
    };
    (pos == bytes.len()).then_some(resp)
}
