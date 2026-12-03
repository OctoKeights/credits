// SPDX-License-Identifier: Apache-2.0

//! Protocol-Native **Multi-Recipient Heartbeat Legacy Splits** Ledger Storage (`TAG_UPSERT_LEGACY_STATE = 45`).
//!
//! Stores per-account [`StoredLegacyState`] (`policy`, `last_active_epoch`, `claim_started_epoch`,
//! `finalized_epoch`) inside [`PersistentLedger::legacy_states`]:
//! - While an owner is active or inside the grace window (`finalized_epoch.is_none()`), recipient
//!   allocations use one-time stealth destinations + quantum-encrypted `540`-byte personal notes,
//!   and [`PersistentLedger::finalized_legacies`] strictly excludes every unfinalized policy so
//!   recipient wallets never scan or learn about living plans.
//! - Every `StoredLegacyState` is committed into the ledger's [`RadixMerkleSet`] (`legacy_leaf_hash`)
//!   and survives WAL replay and `compact_checkpoint()`.

use std::io;

use xcr_codec::struct_codec;
use xcr_contracts::wire::{Addr, Codec, Hash, Opt, Raw, SampleMode, Sampler, U8, U16, U64};
use xcr_crypto::domain_hash;
use xcr_types::{
    Address, Hash32, LEGACY_BPS_TOTAL, LEGACY_KEM_CT_BYTES, LEGACY_NOTE_SEALED_BYTES,
    LegacyAllocation, LegacySplitPolicy, MAX_LEGACY_RECIPIENTS,
};

use crate::radix_merkle::RadixMerkleSet;
use crate::wal_fields::{ANY, Blob16, Counted8};
use crate::{PersistentLedger, WalRecord, read_u64};

/// WAL record tag for [`WalRecord::UpsertLegacyState`].
pub const TAG_UPSERT_LEGACY_STATE: u8 = 45;

/// Fixed byte overhead of one encoded [`LegacyAllocation`] excluding `kem_ciphertext` bytes:
/// `32B destination + 2B share_bps + 32B ephemeral_pub + 1B view_tag + 2B kem_len + 540B sealed_note = 609B`.
const ALLOCATION_FIXED_BYTES: usize = 32 + 2 + 32 + 1 + 2 + LEGACY_NOTE_SEALED_BYTES;

/// Fixed header of an encoded [`LegacySplitPolicy`] before its allocations list:
/// `32B owner + 8B inactivity_epochs + 8B grace_epochs + 1B deeds_recipient_index + 32B pool_owner_commitment + 1B alloc_count = 82B`.
const POLICY_HEADER_BYTES: usize = 32 + 8 + 8 + 1 + 32 + 1;

/// Materialized Heartbeat Legacy Split state for an account owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredLegacyState {
    /// Active or finalized multi-recipient split configuration (`None` if cleared/unconfigured).
    pub policy: Option<LegacySplitPolicy>,
    /// Latest epoch in which `owner` proved liveness on-chain.
    pub last_active_epoch: u64,
    /// Epoch when the inactivity threshold elapsed and the grace window began (`None` while active).
    pub claim_started_epoch: Option<u64>,
    /// Epoch when the grace window completed and estate distribution finalized (`None` until finalized).
    pub finalized_epoch: Option<u64>,
}

impl StoredLegacyState {
    /// Creates an active [`StoredLegacyState`] anchored at `last_active_epoch`.
    #[inline]
    pub const fn new(policy: Option<LegacySplitPolicy>, last_active_epoch: u64) -> Self {
        Self {
            policy,
            last_active_epoch,
            claim_started_epoch: None,
            finalized_epoch: None,
        }
    }

    /// Returns `true` once estate distribution has finalized (`finalized_epoch.is_some()`).
    #[inline]
    pub const fn is_finalized(&self) -> bool {
        self.finalized_epoch.is_some()
    }

    /// Returns `true` if a claim has entered its grace period and has not yet finalized.
    #[inline]
    pub const fn is_claim_in_grace(&self) -> bool {
        self.claim_started_epoch.is_some() && self.finalized_epoch.is_none()
    }

    /// Returns `true` if `policy` is configured, no claim is active or finalized, and
    /// `current_epoch >= last_active_epoch + inactivity_epochs`.
    pub fn can_start_claim(&self, current_epoch: u64) -> bool {
        let Some(policy) = &self.policy else {
            return false;
        };
        self.claim_started_epoch.is_none()
            && self.finalized_epoch.is_none()
            && current_epoch
                >= self
                    .last_active_epoch
                    .saturating_add(policy.inactivity_epochs)
    }

    /// Returns `true` if a grace-period claim is in progress and
    /// `current_epoch >= claim_started_epoch + grace_epochs`.
    pub fn can_finalize(&self, current_epoch: u64) -> bool {
        let (Some(policy), Some(started), None) =
            (&self.policy, self.claim_started_epoch, self.finalized_epoch)
        else {
            return false;
        };
        current_epoch >= started.saturating_add(policy.grace_epochs)
    }

    /// Records owner liveness at `epoch`, advancing `last_active_epoch` and cancelling any
    /// in-progress grace-window claim if not yet finalized. Returns `true` if mutated.
    pub fn record_heartbeat(&mut self, epoch: u64) -> bool {
        if self.finalized_epoch.is_some() {
            return false;
        }
        let mut changed = false;
        if epoch > self.last_active_epoch {
            self.last_active_epoch = epoch;
            changed = true;
        }
        if self.claim_started_epoch.take().is_some() {
            changed = true;
        }
        changed
    }
}

/// An allocation's ML-KEM ciphertext: a `u16` length, then the bytes. It is either absent
/// (length 0) or exactly [`LEGACY_KEM_CT_BYTES`]; any other length is refused.
struct KemCiphertext;
impl Codec<Vec<u8>> for KemCiphertext {
    fn put(&self, value: &Vec<u8>, out: &mut Vec<u8>) {
        Blob16(ANY).put(value, out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
        Blob16(LEGACY_KEM_CT_BYTES)
            .take(bytes, pos)
            .filter(|v| v.is_empty() || v.len() == LEGACY_KEM_CT_BYTES)
    }
    fn len(&self, value: &Vec<u8>) -> usize {
        2 + value.len()
    }
    fn sample(&self, s: &mut Sampler) -> Vec<u8> {
        let present = match s.mode {
            SampleMode::Smallest => false,
            SampleMode::Typical => s.next() & 1 == 1,
            SampleMode::Largest => true,
        };
        s.bytes(if present { LEGACY_KEM_CT_BYTES } else { 0 })
    }
}

struct_codec! {
    /// One recipient's share. A share of zero is refused.
    Allocation for LegacyAllocation {
        destination: Addr, share_bps: U16, ephemeral_pub: Raw, view_tag: U8,
        kem_ciphertext: KemCiphertext, sealed_note: Raw,
    } accept has_a_share
}

fn has_a_share(a: &LegacyAllocation) -> bool {
    a.share_bps != 0
}

struct_codec! {
    PolicyFields for LegacySplitPolicy {
        owner: Addr, inactivity_epochs: U64, grace_epochs: U64, deeds_recipient_index: U8,
        pool_owner_commitment: Hash, allocations: Counted8(MAX_LEGACY_RECIPIENTS, Allocation),
    }
}

/// A split policy. Its fields are those of [`PolicyFields`]; it is refused unless it has a
/// recipient, the deeds go to one of its recipients, and the shares add up to the whole.
/// Written by hand for those checks, and so that samples have shares that add up.
struct Policy;
impl Codec<LegacySplitPolicy> for Policy {
    fn put(&self, value: &LegacySplitPolicy, out: &mut Vec<u8>) {
        PolicyFields.put(value, out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<LegacySplitPolicy> {
        let policy = PolicyFields.take(bytes, pos)?;
        let shares: u32 = policy
            .allocations
            .iter()
            .map(|a| u32::from(a.share_bps))
            .sum();
        let valid = usize::from(policy.deeds_recipient_index) < policy.allocations.len()
            && shares == u32::from(LEGACY_BPS_TOTAL);
        valid.then_some(policy)
    }
    fn len(&self, value: &LegacySplitPolicy) -> usize {
        PolicyFields.len(value)
    }
    fn sample(&self, s: &mut Sampler) -> LegacySplitPolicy {
        let mut policy = PolicyFields.sample(s);
        if policy.allocations.is_empty() {
            policy.allocations.push(Allocation.sample(s));
        }
        let count = policy.allocations.len() as u16;
        for a in &mut policy.allocations {
            a.share_bps = LEGACY_BPS_TOTAL / count;
        }
        policy.allocations[0].share_bps += LEGACY_BPS_TOTAL % count;
        policy.deeds_recipient_index %= count as u8;
        policy
    }
}

struct_codec! {
    /// An owner's legacy state as a log record stores it, after the owner's address.
    pub(crate) LegacyState for StoredLegacyState {
        last_active_epoch: U64, claim_started_epoch: Opt(U64), finalized_epoch: Opt(U64),
        policy: Opt(Policy),
    }
}

pub(crate) fn payload_size_hint(state: &StoredLegacyState) -> usize {
    let mut len = 32 + 8 + 1 + 1 + 1;
    if state.claim_started_epoch.is_some() {
        len += 8;
    }
    if state.finalized_epoch.is_some() {
        len += 8;
    }
    if let Some(policy) = &state.policy {
        len += POLICY_HEADER_BYTES;
        for a in &policy.allocations {
            len += ALLOCATION_FIXED_BYTES + a.kem_ciphertext.len();
        }
    }
    len
}

pub(crate) fn encode_payload(out: &mut Vec<u8>, owner: &Address, state: &StoredLegacyState) -> u8 {
    out.extend_from_slice(owner.as_bytes());
    out.extend_from_slice(&state.last_active_epoch.to_le_bytes());
    match state.claim_started_epoch {
        Some(ep) => {
            out.push(1);
            out.extend_from_slice(&ep.to_le_bytes());
        }
        None => out.push(0),
    }
    match state.finalized_epoch {
        Some(ep) => {
            out.push(1);
            out.extend_from_slice(&ep.to_le_bytes());
        }
        None => out.push(0),
    }
    match &state.policy {
        Some(policy) => {
            out.push(1);
            out.extend_from_slice(policy.owner.as_bytes());
            out.extend_from_slice(&policy.inactivity_epochs.to_le_bytes());
            out.extend_from_slice(&policy.grace_epochs.to_le_bytes());
            out.push(policy.deeds_recipient_index);
            out.extend_from_slice(policy.pool_owner_commitment.as_bytes());
            out.push(u8::try_from(policy.allocations.len()).unwrap_or(u8::MAX));
            for a in &policy.allocations {
                out.extend_from_slice(a.destination.as_bytes());
                out.extend_from_slice(&a.share_bps.to_le_bytes());
                out.extend_from_slice(&a.ephemeral_pub);
                out.push(a.view_tag);
                let kem_len = u16::try_from(a.kem_ciphertext.len()).unwrap_or(u16::MAX);
                out.extend_from_slice(&kem_len.to_le_bytes());
                out.extend_from_slice(&a.kem_ciphertext);
                out.extend_from_slice(&a.sealed_note);
            }
        }
        None => out.push(0),
    }
    TAG_UPSERT_LEGACY_STATE
}

pub(crate) fn decode_payload(bytes: &[u8]) -> Option<WalRecord> {
    if bytes.len() < 32 + 8 + 3 {
        return None;
    }
    let owner = Address::from_bytes(bytes[0..32].try_into().ok()?);
    let last_active_epoch = read_u64(bytes, 32)?;
    let mut pos = 40usize;

    let claim_started_epoch = decode_opt_u64(bytes, &mut pos)?;
    let finalized_epoch = decode_opt_u64(bytes, &mut pos)?;

    let has_policy = *bytes.get(pos)?;
    pos += 1;
    let policy = match has_policy {
        0 => None,
        1 => {
            let hdr = bytes.get(pos..pos + POLICY_HEADER_BYTES)?;
            pos += POLICY_HEADER_BYTES;
            let pol_owner = Address::from_bytes(hdr[0..32].try_into().ok()?);
            let inactivity_epochs = read_u64(hdr, 32)?;
            let grace_epochs = read_u64(hdr, 40)?;
            let deeds_recipient_index = hdr[48];
            let pool_owner_commitment = Hash32::from_bytes(hdr[49..81].try_into().ok()?);
            let count = hdr[81] as usize;
            if count == 0
                || count > MAX_LEGACY_RECIPIENTS
                || (deeds_recipient_index as usize) >= count
            {
                return None;
            }
            let mut allocations = Vec::with_capacity(count);
            let mut bps_sum = 0u32;
            for _ in 0..count {
                let fixed_pre = bytes.get(pos..pos + 32 + 2 + 32 + 1 + 2)?;
                pos += 32 + 2 + 32 + 1 + 2;
                let destination = Address::from_bytes(fixed_pre[0..32].try_into().ok()?);
                let share_bps = u16::from_le_bytes(fixed_pre[32..34].try_into().ok()?);
                if share_bps == 0 {
                    return None;
                }
                bps_sum += u32::from(share_bps);
                let ephemeral_pub: [u8; 32] = fixed_pre[34..66].try_into().ok()?;
                let view_tag = fixed_pre[66];
                let kem_len = u16::from_le_bytes(fixed_pre[67..69].try_into().ok()?) as usize;
                if kem_len != 0 && kem_len != LEGACY_KEM_CT_BYTES {
                    return None;
                }
                let kem_ciphertext = bytes.get(pos..pos + kem_len)?.to_vec();
                pos += kem_len;
                let sealed_note: [u8; LEGACY_NOTE_SEALED_BYTES] = bytes
                    .get(pos..pos + LEGACY_NOTE_SEALED_BYTES)?
                    .try_into()
                    .ok()?;
                pos += LEGACY_NOTE_SEALED_BYTES;
                allocations.push(LegacyAllocation {
                    destination,
                    share_bps,
                    ephemeral_pub,
                    view_tag,
                    kem_ciphertext,
                    sealed_note,
                });
            }
            if bps_sum != u32::from(LEGACY_BPS_TOTAL) {
                return None;
            }
            Some(LegacySplitPolicy {
                owner: pol_owner,
                allocations,
                inactivity_epochs,
                grace_epochs,
                deeds_recipient_index,
                pool_owner_commitment,
            })
        }
        _ => return None,
    };

    (pos == bytes.len()).then_some(WalRecord::UpsertLegacyState {
        owner,
        state: StoredLegacyState {
            policy,
            last_active_epoch,
            claim_started_epoch,
            finalized_epoch,
        },
    })
}

fn decode_opt_u64(bytes: &[u8], pos: &mut usize) -> Option<Option<u64>> {
    match *bytes.get(*pos)? {
        0 => {
            *pos += 1;
            Some(None)
        }
        1 => {
            let val = read_u64(bytes, *pos + 1)?;
            *pos += 9;
            Some(Some(val))
        }
        _ => None,
    }
}

/// Computes the canonical state-tree leaf digest for `(owner, state)`.
pub fn legacy_leaf_hash(owner: &Address, state: &StoredLegacyState) -> Hash32 {
    let mut encoded = Vec::with_capacity(payload_size_hint(state));
    encode_payload(&mut encoded, owner, state);
    domain_hash("XCR.STATE.LEGACY_SPLIT.V1", &[&encoded])
}

impl PersistentLedger {
    /// Applies a [`StoredLegacyState`] update in memory, maintaining the finalized index and
    /// [`RadixMerkleSet`] state commitment.
    pub(crate) fn apply_legacy_state_mem(
        &mut self,
        owner: Address,
        state: StoredLegacyState,
        update_tree: bool,
    ) {
        if state.finalized_epoch.is_some() {
            self.finalized_legacy_owners.insert(owner);
        } else {
            self.finalized_legacy_owners.remove(&owner);
        }
        let new_leaf = update_tree.then(|| legacy_leaf_hash(&owner, &state));
        let old = self.legacy_states.insert(owner, state);
        if update_tree {
            let old_leaf = old.as_ref().map(|o| legacy_leaf_hash(&owner, o));
            self.state_tree.replace(old_leaf.as_ref(), new_leaf);
        }
    }

    /// Automatically refreshes `owner`'s `last_active_epoch` (and cancels any pending grace-period
    /// claim) when `owner` signs an active transaction in a newer epoch while unfinalized.
    pub(crate) fn touch_legacy_activity_mem(&mut self, owner: &Address, update_tree: bool) {
        let cur_epoch = self.latest_epoch.0;
        let Some(existing) = self.legacy_states.get_mut(owner) else {
            return;
        };
        if existing.finalized_epoch.is_some()
            || (cur_epoch <= existing.last_active_epoch && existing.claim_started_epoch.is_none())
        {
            return;
        }
        let old_leaf = update_tree.then(|| legacy_leaf_hash(owner, existing));
        if existing.record_heartbeat(cur_epoch) && update_tree {
            let new_leaf = legacy_leaf_hash(owner, existing);
            self.state_tree.replace(old_leaf.as_ref(), Some(new_leaf));
        }
    }

    /// Durably upserts `state` for `owner` via [`WalRecord::UpsertLegacyState`].
    pub fn upsert_legacy_state(
        &mut self,
        owner: Address,
        state: StoredLegacyState,
    ) -> io::Result<u64> {
        self.append(WalRecord::UpsertLegacyState { owner, state })
    }

    /// Durably records a standalone heartbeat for `owner` at `epoch` if `owner` has an unfinalized
    /// legacy entry whose `last_active_epoch < epoch` or `claim_started_epoch.is_some()`.
    pub fn record_legacy_heartbeat(&mut self, owner: &Address, epoch: u64) -> io::Result<bool> {
        let Some(mut next_state) = self.legacy_states.get(owner).cloned() else {
            return Ok(false);
        };
        if !next_state.record_heartbeat(epoch) {
            return Ok(false);
        }
        self.append(WalRecord::UpsertLegacyState {
            owner: *owner,
            state: next_state,
        })?;
        Ok(true)
    }

    /// Looks up the [`StoredLegacyState`] for `owner`, if any.
    #[inline]
    pub fn legacy_state(&self, owner: &Address) -> Option<&StoredLegacyState> {
        self.legacy_states.get(owner)
    }

    /// Returns **only** finalized [`StoredLegacyState`] entries (`finalized_epoch.is_some()`)
    /// using the `O(|finalized|)` index, enforcing the privacy rule that wallets never scan
    /// living or grace-period policies.
    pub fn finalized_legacies(&self) -> Vec<&StoredLegacyState> {
        self.finalized_legacy_owners
            .iter()
            .filter_map(|owner| {
                self.legacy_states
                    .get(owner)
                    .filter(|s| s.finalized_epoch.is_some())
            })
            .collect()
    }

    /// Returns unfinalized legacy entries whose inactivity threshold has elapsed at `current_epoch`.
    pub fn legacies_ready_for_claim(
        &self,
        current_epoch: u64,
    ) -> Vec<(Address, &StoredLegacyState)> {
        self.legacy_states
            .iter()
            .filter(|(_, s)| s.can_start_claim(current_epoch))
            .map(|(&owner, s)| (owner, s))
            .collect()
    }

    /// Returns grace-period legacy entries ready to finalize distribution at `current_epoch`.
    pub fn legacies_ready_to_finalize(
        &self,
        current_epoch: u64,
    ) -> Vec<(Address, &StoredLegacyState)> {
        self.legacy_states
            .iter()
            .filter(|(_, s)| s.can_finalize(current_epoch))
            .map(|(&owner, s)| (owner, s))
            .collect()
    }

    pub(crate) fn add_legacy_leaves(&self, tree: &mut RadixMerkleSet) {
        for (owner, state) in &self.legacy_states {
            tree.insert(legacy_leaf_hash(owner, state));
        }
    }

    pub(crate) fn push_legacy_snapshot(&self, out: &mut Vec<WalRecord>) {
        for (&owner, state) in &self.legacy_states {
            out.push(WalRecord::UpsertLegacyState {
                owner,
                state: state.clone(),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};
    use xcr_crypto::{Keypair, SignatureScheme};
    use xcr_types::{Amount, EpochId, PocketState};

    fn temp_wal(tag: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("xcr_legacy_splits_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("ledger.wal")
    }

    fn sample_policy(owner: Address) -> LegacySplitPolicy {
        let mut note_a = [0u8; LEGACY_NOTE_SEALED_BYTES];
        note_a[0] = 0xAA;
        note_a[LEGACY_NOTE_SEALED_BYTES - 1] = 0x55;
        let mut note_b = [0u8; LEGACY_NOTE_SEALED_BYTES];
        note_b[0] = 0xBB;

        LegacySplitPolicy {
            owner,
            allocations: vec![
                LegacyAllocation {
                    destination: Address::from_bytes([0x11; 32]),
                    share_bps: 6_500,
                    ephemeral_pub: [0x22; 32],
                    view_tag: 0x7f,
                    kem_ciphertext: vec![0x33; LEGACY_KEM_CT_BYTES],
                    sealed_note: note_a,
                },
                LegacyAllocation {
                    destination: Address::from_bytes([0x44; 32]),
                    share_bps: 3_500,
                    ephemeral_pub: [0u8; 32],
                    view_tag: 0,
                    kem_ciphertext: Vec::new(),
                    sealed_note: note_b,
                },
            ],
            inactivity_epochs: 525_600,
            grace_epochs: 43_200,
            deeds_recipient_index: 0,
            pool_owner_commitment: Hash32::from_bytes([0x99; 32]),
        }
    }

    #[test]
    fn wal_record_upsert_legacy_state_roundtrips_and_rejects_malformed_payloads() {
        assert!(crate::is_known_wal_tag(TAG_UPSERT_LEGACY_STATE));

        let owner = Address::from_bytes([0x07; 32]);
        let states = [
            StoredLegacyState::new(Some(sample_policy(owner)), 120),
            StoredLegacyState {
                policy: Some(sample_policy(owner)),
                last_active_epoch: 120,
                claim_started_epoch: Some(645_720),
                finalized_epoch: None,
            },
            StoredLegacyState {
                policy: Some(sample_policy(owner)),
                last_active_epoch: 120,
                claim_started_epoch: Some(645_720),
                finalized_epoch: Some(688_920),
            },
            StoredLegacyState::new(None, 500),
        ];

        for st in states {
            let rec = WalRecord::UpsertLegacyState {
                owner,
                state: st.clone(),
            };
            let mut payload = Vec::new();
            let tag = rec.encode_payload_into(&mut payload);
            assert_eq!(tag, TAG_UPSERT_LEGACY_STATE);
            assert_eq!(payload.len(), rec.payload_size_hint());
            assert_eq!(WalRecord::decode(tag, &payload), Some(rec.clone()));
            assert_eq!(
                WalRecord::from_tagged_bytes(&rec.to_tagged_bytes()),
                Some(rec)
            );
            assert_eq!(WalRecord::decode(tag, &payload[..payload.len() - 1]), None);
        }

        // Reject invalid basis-point total (!= 10,000 bps):
        let mut bad_policy = sample_policy(owner);
        bad_policy.allocations[1].share_bps = 3_499;
        let bad_rec = WalRecord::UpsertLegacyState {
            owner,
            state: StoredLegacyState::new(Some(bad_policy), 1),
        };
        let mut bad_bytes = Vec::new();
        let tag = bad_rec.encode_payload_into(&mut bad_bytes);
        assert_eq!(WalRecord::decode(tag, &bad_bytes), None);
    }

    #[test]
    fn legacy_states_persist_replay_compact_reset_and_filter_finalized_only() {
        let wal_path = temp_wal("lifecycle");
        let kp_living = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x01; 32]);
        let kp_grace = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x02; 32]);
        let kp_final = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x03; 32]);

        let addr_living = kp_living.address();
        let addr_grace = kp_grace.address();
        let addr_final = kp_final.address();

        let mut ledger = PersistentLedger::open(&wal_path).unwrap();
        ledger
            .append(WalRecord::RecordEpochSettlement {
                epoch: EpochId(10),
                minted_emission: Amount::from_credits(300).unwrap(),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: Vec::new(),
            })
            .unwrap();
        ledger
            .append(WalRecord::UpsertPocket {
                address: addr_living,
                public_key: kp_living.public_key(),
                state: PocketState::new(
                    Amount::from_credits(100).unwrap(),
                    Amount::from_credits(50).unwrap(),
                ),
            })
            .unwrap();

        let root_before_legacy = ledger.state_merkle_root();

        // 1. Living policy
        ledger
            .upsert_legacy_state(
                addr_living,
                StoredLegacyState::new(Some(sample_policy(addr_living)), 10),
            )
            .unwrap();
        assert_ne!(ledger.state_merkle_root(), root_before_legacy);

        // 2. Grace-period policy (claim started, NOT finalized)
        ledger
            .upsert_legacy_state(
                addr_grace,
                StoredLegacyState {
                    policy: Some(sample_policy(addr_grace)),
                    last_active_epoch: 5,
                    claim_started_epoch: Some(525_605),
                    finalized_epoch: None,
                },
            )
            .unwrap();

        // Strict privacy check: neither living nor grace-window policy appears in `finalized_legacies()`!
        assert!(ledger.finalized_legacies().is_empty());

        // 3. Finalized policy
        let finalized_state = StoredLegacyState {
            policy: Some(sample_policy(addr_final)),
            last_active_epoch: 1,
            claim_started_epoch: Some(525_601),
            finalized_epoch: Some(568_801),
        };
        ledger
            .upsert_legacy_state(addr_final, finalized_state.clone())
            .unwrap();

        assert_eq!(ledger.finalized_legacies(), vec![&finalized_state]);

        // Advance epoch to 25 and execute a FastTransfer from `addr_living`:
        // `last_active_epoch` automatically advances from 10 -> 25!
        ledger
            .append(WalRecord::RecordEpochSettlement {
                epoch: EpochId(25),
                minted_emission: Amount::ZERO,
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: Vec::new(),
            })
            .unwrap();
        ledger
            .append(WalRecord::RecordFastFinality {
                tx_id: Hash32::from_bytes([0xAB; 32]),
                sender: addr_living,
                new_nonce: 1,
                new_balance: Amount::from_credits(95).unwrap(),
                new_daily_spent: Amount::from_credits(5).unwrap(),
                day_index: 1,
                recipient_stealth: Address::from_bytes([0xCD; 32]),
                stealth_amount: Amount::from_credits(5).unwrap(),
                fee_worker: Amount::ZERO,
                fee_burned: Amount::ZERO,
                nullifier: None,
            })
            .unwrap();
        assert_eq!(
            ledger.legacy_state(&addr_living).unwrap().last_active_epoch,
            25
        );

        // Heartbeat cancels an active grace-period claim for `addr_grace`:
        assert!(ledger.record_legacy_heartbeat(&addr_grace, 30).unwrap());
        assert_eq!(
            ledger.legacy_state(&addr_grace).unwrap().last_active_epoch,
            30
        );
        assert_eq!(
            ledger
                .legacy_state(&addr_grace)
                .unwrap()
                .claim_started_epoch,
            None
        );

        let expected_root = ledger.state_merkle_root();
        let expected_map = ledger.legacy_states.clone();

        // Reopen (WAL replay):
        drop(ledger);
        let mut reopened = PersistentLedger::open(&wal_path).unwrap();
        assert_eq!(reopened.legacy_states, expected_map);
        assert_eq!(reopened.state_merkle_root(), expected_root);
        assert_eq!(reopened.finalized_legacies(), vec![&finalized_state]);

        // Compact checkpoint + reopen:
        reopened.compact_checkpoint().unwrap();
        assert_eq!(reopened.legacy_states, expected_map);
        assert_eq!(reopened.state_merkle_root(), expected_root);
        assert_eq!(reopened.finalized_legacies(), vec![&finalized_state]);
        drop(reopened);

        let mut after_compact = PersistentLedger::open(&wal_path).unwrap();
        assert_eq!(after_compact.legacy_states, expected_map);
        assert_eq!(after_compact.state_merkle_root(), expected_root);
        assert_eq!(after_compact.finalized_legacies(), vec![&finalized_state]);

        // `import_synced_state` resets `legacy_states` and `finalized_legacies()` cleanly:
        after_compact
            .import_synced_state(
                EpochId(1),
                Amount::ZERO,
                Amount::ZERO,
                BTreeMap::new(),
                BTreeMap::new(),
                BTreeSet::new(),
                BTreeSet::new(),
            )
            .unwrap();
        assert!(after_compact.legacy_states.is_empty());
        assert!(after_compact.finalized_legacies().is_empty());

        let _ = std::fs::remove_dir_all(wal_path.parent().unwrap());
    }

    #[test]
    fn cascading_estate_escrow_redistributes_predeceased_heir_shares_with_exact_conservation() {
        let finalized_at = 1_000_000;
        let mut escrow = CascadingEstateEscrow::new(
            finalized_at,
            DEFAULT_HEIR_CLAIM_WINDOW_EPOCHS,
            vec![5_000, 3_000, 2_000], // Heir A: 50%, Heir B: 30% (pre-deceased), Heir C: 20%
        )
        .unwrap();
        let total_estate = xcr_types::Amount::from_credits(100).unwrap();

        // Living heirs A (0) and C (2) prove liveness and claim their initial allocations:
        assert_eq!(
            escrow.claim_initial_share(0, total_estate),
            Some(xcr_types::Amount::from_credits(50).unwrap())
        );
        assert_eq!(
            escrow.claim_initial_share(2, total_estate),
            Some(xcr_types::Amount::from_credits(20).unwrap())
        );
        // Double claim rejected:
        assert_eq!(escrow.claim_initial_share(0, total_estate), None);

        // Before the 2-year claim window closes, unclaimed Heir B's 30 XCR cannot be cascaded:
        assert!(
            escrow
                .cascade_unclaimed_to_survivors(finalized_at + 100, total_estate)
                .is_none()
        );

        // After the claim window closes, Heir B's unclaimed 30 XCR cascades pro-rata across A (5/7) and C (2/7):
        let payouts = escrow
            .cascade_unclaimed_to_survivors(
                finalized_at + DEFAULT_HEIR_CLAIM_WINDOW_EPOCHS,
                total_estate,
            )
            .unwrap();
        assert_eq!(payouts.len(), 2);
        let cascaded_sum: u64 = payouts.iter().map(|(_, a)| a.bits()).sum();
        assert_eq!(
            cascaded_sum,
            xcr_types::Amount::from_credits(30).unwrap().bits()
        );
    }
}

/// Default post-finalization window (`2 years` = `1,051,200` 1-minute epochs) for named heirs to
/// claim before unclaimed (pre-deceased / lost-key) shares cascade pro-rata to surviving heirs
/// (`docs/LONG_TERM_SUSTAINABILITY.md` #19).
pub const DEFAULT_HEIR_CLAIM_WINDOW_EPOCHS: u64 = 1_051_200;

/// Claimable cascading estate distribution tracker preventing pre-deceased or co-disaster heir
/// allocations from burning permanently into unspendable black-hole addresses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CascadingEstateEscrow {
    pub finalized_epoch: u64,
    pub claim_window_epochs: u64,
    pub shares_bps: Vec<u16>,
    pub claimed: Vec<bool>,
    pub cascaded: bool,
}

impl CascadingEstateEscrow {
    pub fn new(
        finalized_epoch: u64,
        claim_window_epochs: u64,
        shares_bps: Vec<u16>,
    ) -> Option<Self> {
        if shares_bps.is_empty()
            || claim_window_epochs == 0
            || shares_bps.iter().map(|&b| b as u32).sum::<u32>() != LEGACY_BPS_TOTAL as u32
        {
            return None;
        }
        let n = shares_bps.len();
        Some(Self {
            finalized_epoch,
            claim_window_epochs,
            shares_bps,
            claimed: vec![false; n],
            cascaded: false,
        })
    }

    pub fn claim_initial_share(
        &mut self,
        recipient_index: usize,
        total_estate: xcr_types::Amount,
    ) -> Option<xcr_types::Amount> {
        if self.cascaded || *self.claimed.get(recipient_index)? {
            return None;
        }
        self.claimed[recipient_index] = true;
        let bps = self.shares_bps[recipient_index] as u128;
        let bits = ((total_estate.bits() as u128) * bps / (LEGACY_BPS_TOTAL as u128)) as u64;
        Some(xcr_types::Amount::from_bits(bits))
    }

    /// After `finalized_epoch + claim_window_epochs`, distributes 100% of remaining unclaimed
    /// estate bits pro-rata across all surviving heirs who proved liveness (`claimed[i] == true`).
    pub fn cascade_unclaimed_to_survivors(
        &mut self,
        current_epoch: u64,
        total_estate: xcr_types::Amount,
    ) -> Option<Vec<(usize, xcr_types::Amount)>> {
        if self.cascaded
            || current_epoch
                < self
                    .finalized_epoch
                    .saturating_add(self.claim_window_epochs)
        {
            return None;
        }
        let mut already_paid_bits: u64 = 0;
        let mut survivor_weight_sum: u128 = 0;
        let mut survivors = Vec::new();
        for (idx, (&bps, &is_claimed)) in
            self.shares_bps.iter().zip(self.claimed.iter()).enumerate()
        {
            if is_claimed {
                let paid = ((total_estate.bits() as u128) * (bps as u128)
                    / (LEGACY_BPS_TOTAL as u128)) as u64;
                already_paid_bits = already_paid_bits.saturating_add(paid);
                survivor_weight_sum += bps as u128;
                survivors.push((idx, bps as u128));
            }
        }
        if survivors.is_empty() || survivor_weight_sum == 0 {
            return None;
        }
        self.cascaded = true;
        let remaining_bits = total_estate.bits().saturating_sub(already_paid_bits);
        if remaining_bits == 0 {
            return Some(Vec::new());
        }
        let mut allocated: u64 = 0;
        let mut payouts = Vec::with_capacity(survivors.len());
        for &(idx, w) in &survivors {
            let bonus = ((remaining_bits as u128) * w / survivor_weight_sum) as u64;
            allocated += bonus;
            payouts.push((idx, xcr_types::Amount::from_bits(bonus)));
        }
        let rem = remaining_bits.saturating_sub(allocated);
        if rem > 0
            && let Some(first) = payouts.first_mut()
        {
            first.1 = first.1.saturating_add(xcr_types::Amount::from_bits(rem));
        }
        Some(payouts)
    }
}
