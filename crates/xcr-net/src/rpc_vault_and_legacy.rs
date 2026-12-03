// SPDX-License-Identifier: Apache-2.0

//! Wire format for **On-Chain Safety Vaults (`VaultState` + WOTS+ Guardian Cancel)**,
//! **Protocol-Native Multi-Recipient Heartbeat Legacy Splits (`LegacySplitPolicy`)**,
//! **Checkpointed Bitcoin Header-Chain Genesis Proof**, and **Stateless Anti-Amplification
//! Retry Cookies** (`NodeRpcRequest` tags `175`, `180..=190`; `NodeRpcResponse` tags `105`, `110..=112`).

use xcr_crypto::{HYBRID_SIGNATURE_WITH_KEY_BYTES, PublicKey, SignatureScheme};
use xcr_types::{
    Address, Amount, EpochId, Hash32, LEGACY_KEM_CT_BYTES, LEGACY_NOTE_SEALED_BYTES,
    LegacyAllocation, LegacySplitPolicy, MAX_LEGACY_RECIPIENTS,
};

use crate::p2p::{btc_header_chain_encoded_len, decode_btc_header_chain, encode_btc_header_chain};
use crate::rpc::{NodeRpcRequest, NodeRpcResponse};

// Request tags:
pub(crate) const TAG_WITH_COOKIE: u8 = 175;
pub(crate) const TAG_VAULT_DEPOSIT: u8 = 180;
pub(crate) const TAG_VAULT_QUEUE_WITHDRAWAL: u8 = 181;
pub(crate) const TAG_VAULT_EMERGENCY_CANCEL: u8 = 182;
pub(crate) const TAG_GET_VAULT_STATE: u8 = 183;
pub(crate) const TAG_SET_LEGACY_SPLIT_POLICY: u8 = 184;
pub(crate) const TAG_HEARTBEAT_PING: u8 = 185;
pub(crate) const TAG_BEGIN_LEGACY_CLAIM: u8 = 186;
pub(crate) const TAG_CANCEL_LEGACY_CLAIM: u8 = 187;
pub(crate) const TAG_FINALIZE_LEGACY_DISTRIBUTION: u8 = 188;
pub(crate) const TAG_GET_LEGACY_STATUS: u8 = 189;
pub(crate) const TAG_UNLOCK_GENESIS_WITH_HEADERS: u8 = 190;

// Response tags:
pub(crate) const TAG_RETRY_WITH_COOKIE: u8 = 105;
pub(crate) const TAG_CONTRACT_PENDING: u8 = 106;
pub(crate) const TAG_VAULT_INFO: u8 = 110;
pub(crate) const TAG_LEGACY_OWNER_STATUS: u8 = 111;
pub(crate) const TAG_FINALIZED_LEGACY_PAGE: u8 = 112;

/// Maximum WOTS+ or hybrid multisig signature bytes accepted on Vault/Legacy actions.
pub const MAX_VAULT_OR_LEGACY_SIG_BYTES: usize = xcr_crypto::MAX_MULTISIG_SIGNATURE_BYTES;
/// Maximum pending withdrawals returned in a `VaultInfo` snapshot.
pub const MAX_VAULT_PENDING_WIRE: usize = 64;
/// Maximum finalized legacy entries returned per `FinalizedLegacyPage`.
pub const MAX_FINALIZED_LEGACY_PAGE: usize = 16;

/// Deposits `amount` from `owner`'s `Pocket` into their on-chain 24-hour `Savings Vault`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultDepositWire {
    pub tx_id: Hash32,
    pub owner: Address,
    pub owner_pubkey: PublicKey,
    pub amount: Amount,
    pub timelock_ms: u64,
    pub fee: Amount,
    pub salt: [u8; 16],
    pub sig: Vec<u8>,
}

/// Queues a time-locked withdrawal of `amount` to `destination` from `owner`'s on-chain `VaultState`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultQueueWire {
    pub tx_id: Hash32,
    pub owner: Address,
    pub owner_pubkey: PublicKey,
    pub destination: Address,
    pub amount: Amount,
    pub fee: Amount,
    pub salt: [u8; 16],
    pub sig: Vec<u8>,
}

/// Immediately cancels queued withdrawal `withdrawal_id` on `owner`'s `VaultState`, signed by
/// either `owner`'s hybrid account key OR `owner`'s registered WOTS+ `GuardianKey`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultCancelWire {
    pub tx_id: Hash32,
    pub owner: Address,
    pub withdrawal_id: u64,
    pub actor_pubkey: PublicKey,
    pub is_guardian_wots: bool,
    pub salt: [u8; 16],
    pub sig: Vec<u8>,
}

/// Snapshot of an account's on-chain `VaultState` (`(id, destination, amount, unlock_at_ms)`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VaultInfoWire {
    pub owner: Address,
    pub balance: Amount,
    pub timelock_ms: u64,
    pub now_ms: u64,
    pub has_active_guardian: bool,
    pub pending: Vec<(u64, Address, Amount, u64)>,
}

/// Sets, updates, or clears (`clear = true`) an account's stealth-blinded `LegacySplitPolicy`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacySetPolicyWire {
    pub tx_id: Hash32,
    pub owner: Address,
    pub owner_pubkey: PublicKey,
    pub clear: bool,
    pub policy: Option<LegacySplitPolicy>,
    pub fee: Amount,
    pub salt: [u8; 16],
    pub sig: Vec<u8>,
}

/// Zero-fee signed check-in resetting `last_active_epoch` for `owner`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeartbeatPingWire {
    pub tx_id: Hash32,
    pub owner: Address,
    pub owner_pubkey: PublicKey,
    pub epoch: EpochId,
    pub salt: [u8; 16],
    pub sig: Vec<u8>,
}

/// Live owner (or WOTS+ Guardian) veto aborting a pending legacy claim during `grace_epochs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyCancelClaimWire {
    pub tx_id: Hash32,
    pub owner: Address,
    pub actor_pubkey: PublicKey,
    pub is_guardian_wots: bool,
    pub epoch: EpochId,
    pub salt: [u8; 16],
    pub sig: Vec<u8>,
}

/// Metadata-only status for `owner` checking their own Heartbeat Legacy Split plan (never exposes
/// recipient ciphertexts or percentages over RPC while the owner is alive).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LegacyOwnerStatusWire {
    pub owner: Address,
    pub has_policy: bool,
    pub recipient_count: u8,
    pub inactivity_epochs: u64,
    pub grace_epochs: u64,
    pub last_active_epoch: u64,
    pub claim_started_epoch: Option<u64>,
    pub finalized_epoch: Option<u64>,
    pub active_epoch: u64,
}

/// One **finalized** legacy distribution entry (`finalized_epoch.is_some()` strictly!), allowing
/// recipients (family, friends, charities, foundations) to scan their stealth envelopes and
/// decrypt their fixed-size `512`-byte personal notes *only* after distribution has completed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalizedLegacyEntryWire {
    pub deceased_owner: Address,
    pub finalized_epoch: u64,
    pub pool_owner_commitment: Hash32,
    pub allocations: Vec<LegacyAllocation>,
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_legacy_cookie_and_genesis_header_rpcs_roundtrip_exact() {
        let kp =
            xcr_crypto::Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x15; 32]);
        let pk = kp.public_key();
        let owner = kp.address();
        let alloc1 = LegacyAllocation {
            destination: Address::from_bytes([0x21; 32]),
            share_bps: 6_000,
            ephemeral_pub: [0x31; 32],
            view_tag: 7,
            kem_ciphertext: vec![0x42; LEGACY_KEM_CT_BYTES],
            sealed_note: [0x55; LEGACY_NOTE_SEALED_BYTES],
        };
        let alloc2 = LegacyAllocation {
            destination: Address::from_bytes([0x22; 32]),
            share_bps: 4_000,
            ephemeral_pub: [0; 32],
            view_tag: 0,
            kem_ciphertext: Vec::new(),
            sealed_note: [0; LEGACY_NOTE_SEALED_BYTES],
        };
        let policy = LegacySplitPolicy {
            owner,
            allocations: vec![alloc1.clone(), alloc2.clone()],
            inactivity_epochs: 525_600,
            grace_epochs: 43_200,
            deeds_recipient_index: 0,
            pool_owner_commitment: Hash32::from_bytes([0x77; 32]),
        };

        let requests = vec![
            NodeRpcRequest::WithCookie {
                cookie: [1, 2, 3, 4, 5, 6, 7, 8],
                inner: Box::new(NodeRpcRequest::GetPqPoolNotes { start_index: 0 }),
            },
            NodeRpcRequest::VaultDeposit(VaultDepositWire {
                tx_id: Hash32([1; 32]),
                owner,
                owner_pubkey: pk,
                amount: Amount::from_credits(100).unwrap(),
                timelock_ms: 86_400_000,
                fee: Amount::from_bits(10),
                salt: [2; 16],
                sig: vec![3; 65],
            }),
            NodeRpcRequest::VaultQueueWithdrawal(VaultQueueWire {
                tx_id: Hash32([4; 32]),
                owner,
                owner_pubkey: pk,
                destination: Address::from_bytes([5; 32]),
                amount: Amount::from_credits(25).unwrap(),
                fee: Amount::from_bits(10),
                salt: [6; 16],
                sig: vec![7; 65],
            }),
            NodeRpcRequest::VaultEmergencyCancel(VaultCancelWire {
                tx_id: Hash32([8; 32]),
                owner,
                withdrawal_id: 1,
                actor_pubkey: pk,
                is_guardian_wots: true,
                salt: [9; 16],
                sig: vec![10; 2469],
            }),
            NodeRpcRequest::GetVaultState { owner },
            NodeRpcRequest::SetLegacySplitPolicy(LegacySetPolicyWire {
                tx_id: Hash32([11; 32]),
                owner,
                owner_pubkey: pk,
                clear: false,
                policy: Some(policy),
                fee: Amount::from_bits(10),
                salt: [12; 16],
                sig: vec![13; 65],
            }),
            NodeRpcRequest::HeartbeatPing(HeartbeatPingWire {
                tx_id: Hash32([14; 32]),
                owner,
                owner_pubkey: pk,
                epoch: EpochId(99),
                salt: [15; 16],
                sig: vec![16; 65],
            }),
            NodeRpcRequest::BeginLegacyClaim {
                target_owner: owner,
            },
            NodeRpcRequest::CancelLegacyClaim(LegacyCancelClaimWire {
                tx_id: Hash32([17; 32]),
                owner,
                actor_pubkey: pk,
                is_guardian_wots: false,
                epoch: EpochId(100),
                salt: [18; 16],
                sig: vec![19; 65],
            }),
            NodeRpcRequest::FinalizeLegacyDistribution {
                target_owner: owner,
            },
            NodeRpcRequest::GetLegacyStatus {
                owner: Some(owner),
                finalized_start_index: 0,
            },
            NodeRpcRequest::GetLegacyStatus {
                owner: None,
                finalized_start_index: 5,
            },
            NodeRpcRequest::UnlockGenesisWithHeaders {
                headers: (0..9u8).map(|i| [0xa0 | i; 80]).collect(),
            },
        ];

        for req in requests {
            let raw = req.encode();
            assert_eq!(NodeRpcRequest::decode(&raw), Some(req));
        }

        let responses = vec![
            NodeRpcResponse::RetryWithCookie {
                cookie: [9, 8, 7, 6, 5, 4, 3, 2],
            },
            NodeRpcResponse::ContractPending {
                op_id: Hash32([7u8; 32]),
                retry_after_ms: 250,
            },
            NodeRpcResponse::VaultInfo(VaultInfoWire {
                owner,
                balance: Amount::from_credits(75).unwrap(),
                timelock_ms: 86_400_000,
                now_ms: 1_799_000_000_000,
                has_active_guardian: true,
                pending: vec![(
                    1,
                    Address::from_bytes([5; 32]),
                    Amount::from_credits(25).unwrap(),
                    1_799_086_400_000,
                )],
            }),
            NodeRpcResponse::LegacyOwnerStatus(LegacyOwnerStatusWire {
                owner,
                has_policy: true,
                recipient_count: 2,
                inactivity_epochs: 525_600,
                grace_epochs: 43_200,
                last_active_epoch: 10,
                claim_started_epoch: Some(525_615),
                finalized_epoch: None,
                active_epoch: 525_700,
            }),
            NodeRpcResponse::FinalizedLegacyPage {
                total_finalized: 1,
                start_index: 0,
                entries: vec![FinalizedLegacyEntryWire {
                    deceased_owner: owner,
                    finalized_epoch: 568_820,
                    pool_owner_commitment: Hash32::from_bytes([0x77; 32]),
                    allocations: vec![alloc1, alloc2],
                }],
            },
        ];

        for resp in responses {
            let raw = resp.encode();
            assert_eq!(NodeRpcResponse::decode(&raw), Some(resp));
        }
    }

    #[test]
    fn unlock_genesis_with_headers_is_bounded_and_refuses_the_old_header_pair() {
        use xcr_consensus::{MAX_GENESIS_CHAIN_HEADERS, MIN_GENESIS_CHAIN_HEADERS};
        let request = |n: usize| NodeRpcRequest::UnlockGenesisWithHeaders {
            headers: (0..n).map(|i| [i as u8; 80]).collect(),
        };
        for n in [MIN_GENESIS_CHAIN_HEADERS, MAX_GENESIS_CHAIN_HEADERS] {
            let raw = request(n).encode();
            assert_eq!(raw.len(), 1 + 2 + n * 80);
            assert_eq!(NodeRpcRequest::decode(&raw), Some(request(n)));
            // The loopback admin wrapper every caller uses carries the largest proof.
            let wrapped = NodeRpcRequest::WithAdminToken {
                token: [7; 32],
                inner: Box::new(request(n)),
            };
            assert_eq!(NodeRpcRequest::decode(&wrapped.encode()), Some(wrapped));
        }

        let mut raw = Vec::new();
        for n in [
            0,
            2,
            MIN_GENESIS_CHAIN_HEADERS - 1,
            MAX_GENESIS_CHAIN_HEADERS + 1,
        ] {
            raw.clear();
            encode_request(&request(n), &mut raw);
            assert!(NodeRpcRequest::decode(&raw).is_none(), "{n} headers");
        }
        let good = request(8).encode();
        assert!(NodeRpcRequest::decode(&good[..good.len() - 80]).is_none());
        let mut trailing = good.clone();
        trailing.extend_from_slice(&[0u8; 80]);
        assert!(NodeRpcRequest::decode(&trailing).is_none());

        // The retired request: tag 190 followed by exactly two headers and no count.
        let mut legacy = vec![TAG_UNLOCK_GENESIS_WITH_HEADERS];
        legacy.extend_from_slice(&[0xaa; 80]);
        legacy.extend_from_slice(&[0xbb; 80]);
        assert_eq!(legacy.len(), 161);
        assert!(NodeRpcRequest::decode(&legacy).is_none());
    }
}
