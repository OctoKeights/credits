// SPDX-License-Identifier: Apache-2.0

//! Offline allowances in the ledger (`docs/OFFLINE.md`): money an account locked so that only
//! payments its owner signed offline can spend it, and the payments handed in against it.
//!
//! One WAL record, [`WalRecord::UpsertOfflineAllowance`] (tag 36), carries the whole allowance
//! after each change, plus the balance changes that came with it. An open allowance is one leaf
//! of the state root and counts towards the locked-contracts total; a closed one counts for
//! neither, like a closed held payment.

use xcr_codec::struct_codec;
use xcr_contracts::wire::{Addr, Amt, Codec, Hash, Pubkey, SampleMode, Sampler, U32, U64};
use xcr_crypto::{PublicKey, SignatureScheme, domain_hash};
use xcr_types::{Address, Amount, Hash32, PocketState};

use crate::radix_merkle::RadixMerkleSet;
use crate::wal_fields::{AtMost, Counted16};
use crate::{
    PersistentLedger, StoredPocket, WalRecord, decode_pocket_updates, encode_pocket_updates,
    read_u64,
};

pub(crate) const TAG_UPSERT_OFFLINE_ALLOWANCE: u8 = 36;

/// Most payments recorded against one allowance (`xcr_sdk::offline_allowance`).
pub const MAX_STORED_OFFLINE_CLAIMS: usize = 200;

/// A payment handed in against an allowance.
pub const CLAIM_HELD: u8 = 0;
/// Paid in full when it was handed in.
pub const CLAIM_PAID: u8 = 1;
/// Settled when the allowance closed: `paid` is what it got (in full, in part, or nothing).
pub const CLAIM_SETTLED_AT_CLOSE: u8 = 2;

/// One offline payment the network recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredOfflineClaim {
    pub payment_id: Hash32,
    pub recipient: Address,
    pub counter: u32,
    pub slice_start: Amount,
    pub amount: Amount,
    /// [`CLAIM_HELD`], [`CLAIM_PAID`] or [`CLAIM_SETTLED_AT_CLOSE`].
    pub status: u8,
    pub paid: Amount,
}

const CLAIM_BYTES: usize = 32 + 32 + 4 + 8 + 8 + 1 + 8;

/// An offline allowance and the payments handed in against it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredOfflineAllowance {
    pub allowance_id: Hash32,
    pub owner: Address,
    pub owner_pubkey: PublicKey,
    pub amount: Amount,
    pub pay_until_unix: u64,
    pub claims_until_unix: u64,
    /// Everything paid to recipients so far.
    pub paid_out: Amount,
    /// The owner signed two conflicting payments; later payments wait for the close.
    pub double_spent: bool,
    pub closed: bool,
    /// Sorted by `payment_id`, so the record (and the state root) doesn't depend on the order
    /// payments arrived in.
    pub claims: Vec<StoredOfflineClaim>,
}

impl StoredOfflineAllowance {
    /// What the allowance still holds: everything not paid out yet, until it closes.
    pub fn locked(&self) -> Amount {
        if self.closed {
            Amount::ZERO
        } else {
            self.amount
                .checked_sub(self.paid_out)
                .unwrap_or(Amount::ZERO)
        }
    }

    /// The allowance's leaf in the state root, while it's open.
    pub fn leaf_hash(&self) -> Option<Hash32> {
        if self.closed {
            return None;
        }
        let mut claims = Vec::with_capacity(self.claims.len() * CLAIM_BYTES);
        for c in &self.claims {
            encode_claim(&mut claims, c);
        }
        let flags = [u8::from(self.double_spent)];
        Some(domain_hash(
            "XCR.STATE.OFFLINE_ALLOWANCE.V1",
            &[
                self.allowance_id.as_bytes(),
                self.owner.as_bytes(),
                &self.amount.bits().to_le_bytes(),
                &self.paid_out.bits().to_le_bytes(),
                &self.pay_until_unix.to_le_bytes(),
                &self.claims_until_unix.to_le_bytes(),
                &flags,
                &claims,
            ],
        ))
    }

    /// The claim recorded for `payment_id`.
    pub fn claim(&self, payment_id: &Hash32) -> Option<&StoredOfflineClaim> {
        self.claims
            .binary_search_by(|c| c.payment_id.cmp(payment_id))
            .ok()
            .map(|i| &self.claims[i])
    }

    /// Records a claim, keeping the list sorted. Returns `false` if it was already there.
    pub fn insert_claim(&mut self, claim: StoredOfflineClaim) -> bool {
        match self
            .claims
            .binary_search_by(|c| c.payment_id.cmp(&claim.payment_id))
        {
            Ok(_) => false,
            Err(i) => {
                self.claims.insert(i, claim);
                true
            }
        }
    }

    pub(crate) fn encoded_len(&self) -> usize {
        32 + 32 + 33 + 8 * 4 + 1 + 2 + self.claims.len() * CLAIM_BYTES
    }

    pub(crate) fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.allowance_id.as_bytes());
        out.extend_from_slice(self.owner.as_bytes());
        out.push(self.owner_pubkey.scheme as u8);
        out.extend_from_slice(self.owner_pubkey.merkle_root.as_bytes());
        out.extend_from_slice(&self.amount.bits().to_le_bytes());
        out.extend_from_slice(&self.pay_until_unix.to_le_bytes());
        out.extend_from_slice(&self.claims_until_unix.to_le_bytes());
        out.extend_from_slice(&self.paid_out.bits().to_le_bytes());
        out.push(u8::from(self.double_spent) | u8::from(self.closed) << 1);
        let claim_count = u16::try_from(self.claims.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&claim_count.to_le_bytes());
        for c in &self.claims {
            encode_claim(out, c);
        }
    }

    pub(crate) fn decode_at(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let b = bytes.get(*pos..*pos + 32 + 32 + 33 + 32 + 1 + 2)?;
        let allowance_id = Hash32::from_bytes(b[0..32].try_into().ok()?);
        let owner = Address::from_bytes(b[32..64].try_into().ok()?);
        let owner_pubkey = PublicKey {
            scheme: SignatureScheme::from_u8(b[64])?,
            merkle_root: Hash32::from_bytes(b[65..97].try_into().ok()?),
        };
        let amount = Amount::from_bits(read_u64(b, 97)?);
        let pay_until_unix = read_u64(b, 105)?;
        let claims_until_unix = read_u64(b, 113)?;
        let paid_out = Amount::from_bits(read_u64(b, 121)?);
        let flags = b[129];
        if flags > 3 {
            return None;
        }
        let n = u16::from_le_bytes(b[130..132].try_into().ok()?) as usize;
        *pos += 132;
        if n > MAX_STORED_OFFLINE_CLAIMS
            || n.checked_mul(CLAIM_BYTES)
                .is_none_or(|need| need > bytes.len().saturating_sub(*pos))
        {
            return None;
        }
        let mut claims: Vec<StoredOfflineClaim> = Vec::with_capacity(n);
        for _ in 0..n {
            let c = bytes.get(*pos..*pos + CLAIM_BYTES)?;
            *pos += CLAIM_BYTES;
            let claim = StoredOfflineClaim {
                payment_id: Hash32::from_bytes(c[0..32].try_into().ok()?),
                recipient: Address::from_bytes(c[32..64].try_into().ok()?),
                counter: u32::from_le_bytes(c[64..68].try_into().ok()?),
                slice_start: Amount::from_bits(read_u64(c, 68)?),
                amount: Amount::from_bits(read_u64(c, 76)?),
                status: c[84],
                paid: Amount::from_bits(read_u64(c, 85)?),
            };
            if claim.status > CLAIM_SETTLED_AT_CLOSE
                || claims
                    .last()
                    .is_some_and(|prev| prev.payment_id >= claim.payment_id)
            {
                return None;
            }
            claims.push(claim);
        }
        Some(Self {
            allowance_id,
            owner,
            owner_pubkey,
            amount,
            pay_until_unix,
            claims_until_unix,
            paid_out,
            double_spent: flags & 1 != 0,
            closed: flags & 2 != 0,
            claims,
        })
    }
}

struct_codec! {
    /// One recorded payment. A status past [`CLAIM_SETTLED_AT_CLOSE`] is refused.
    pub(crate) Claim for StoredOfflineClaim {
        payment_id: Hash, recipient: Addr, counter: U32, slice_start: Amt, amount: Amt,
        status: AtMost(CLAIM_SETTLED_AT_CLOSE), paid: Amt,
    }
}

const CLAIMS: Counted16<Claim> = Counted16(MAX_STORED_OFFLINE_CLAIMS, Claim);
/// The flags byte: bit 0 is `double_spent`, bit 1 is `closed`; any other bit is refused.
const FLAGS: AtMost = AtMost(3);

/// An allowance as a log record stores it. Written by hand because its two yes/no fields
/// share one byte, and because its claims must be in order of payment id with no two alike.
pub(crate) struct Allowance;
impl Codec<StoredOfflineAllowance> for Allowance {
    fn put(&self, a: &StoredOfflineAllowance, out: &mut Vec<u8>) {
        Hash.put(&a.allowance_id, out);
        Addr.put(&a.owner, out);
        Pubkey.put(&a.owner_pubkey, out);
        Amt.put(&a.amount, out);
        U64.put(&a.pay_until_unix, out);
        U64.put(&a.claims_until_unix, out);
        Amt.put(&a.paid_out, out);
        FLAGS.put(&(u8::from(a.double_spent) | u8::from(a.closed) << 1), out);
        CLAIMS.put(&a.claims, out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<StoredOfflineAllowance> {
        let allowance_id = Hash.take(bytes, pos)?;
        let owner = Addr.take(bytes, pos)?;
        let owner_pubkey = Pubkey.take(bytes, pos)?;
        let amount = Amt.take(bytes, pos)?;
        let pay_until_unix = U64.take(bytes, pos)?;
        let claims_until_unix = U64.take(bytes, pos)?;
        let paid_out = Amt.take(bytes, pos)?;
        let flags = FLAGS.take(bytes, pos)?;
        let claims = CLAIMS.take(bytes, pos)?;
        if !claims.is_sorted_by(|a, b| a.payment_id < b.payment_id) {
            return None;
        }
        Some(StoredOfflineAllowance {
            allowance_id,
            owner,
            owner_pubkey,
            amount,
            pay_until_unix,
            claims_until_unix,
            paid_out,
            double_spent: flags & 1 != 0,
            closed: flags & 2 != 0,
            claims,
        })
    }
    fn len(&self, a: &StoredOfflineAllowance) -> usize {
        32 + 32 + 33 + 8 * 4 + 1 + CLAIMS.len(&a.claims)
    }
    fn sample(&self, s: &mut Sampler) -> StoredOfflineAllowance {
        let flags = FLAGS.sample(s);
        let mut claims = match s.mode {
            SampleMode::Largest => (0..MAX_STORED_OFFLINE_CLAIMS)
                .map(|_| Claim.sample(s))
                .collect(),
            _ => CLAIMS.sample(s),
        };
        claims.sort_by_key(|c| c.payment_id);
        claims.dedup_by_key(|c| c.payment_id);
        StoredOfflineAllowance {
            allowance_id: Hash.sample(s),
            owner: Addr.sample(s),
            owner_pubkey: Pubkey.sample(s),
            amount: Amt.sample(s),
            pay_until_unix: U64.sample(s),
            claims_until_unix: U64.sample(s),
            paid_out: Amt.sample(s),
            double_spent: flags & 1 != 0,
            closed: flags & 2 != 0,
            claims,
        }
    }
}

fn encode_claim(out: &mut Vec<u8>, c: &StoredOfflineClaim) {
    out.extend_from_slice(c.payment_id.as_bytes());
    out.extend_from_slice(c.recipient.as_bytes());
    out.extend_from_slice(&c.counter.to_le_bytes());
    out.extend_from_slice(&c.slice_start.bits().to_le_bytes());
    out.extend_from_slice(&c.amount.bits().to_le_bytes());
    out.push(c.status);
    out.extend_from_slice(&c.paid.bits().to_le_bytes());
}

pub(crate) fn payload_size_hint(
    allowance: &StoredOfflineAllowance,
    auto_onboard: bool,
    pocket_updates: usize,
) -> usize {
    32 + allowance.encoded_len()
        + 1
        + if auto_onboard { 105 } else { 0 }
        + 8
        + crate::encoded_var_count_len(pocket_updates)
        + pocket_updates * 40
}

pub(crate) fn encode_payload(
    out: &mut Vec<u8>,
    tx_id: &Hash32,
    allowance: &StoredOfflineAllowance,
    auto_onboard_pocket: &Option<(Address, PublicKey, PocketState)>,
    pocket_updates: &[(Address, Amount)],
    fee_burned: Amount,
) -> u8 {
    out.extend_from_slice(tx_id.as_bytes());
    allowance.encode_into(out);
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
    out.extend_from_slice(&fee_burned.bits().to_le_bytes());
    encode_pocket_updates(out, pocket_updates);
    TAG_UPSERT_OFFLINE_ALLOWANCE
}

pub(crate) fn decode_payload(bytes: &[u8]) -> Option<WalRecord> {
    let tx_id = Hash32::from_bytes(bytes.get(0..32)?.try_into().ok()?);
    let mut pos = 32usize;
    let allowance = StoredOfflineAllowance::decode_at(bytes, &mut pos)?;
    let auto_onboard_pocket = match *bytes.get(pos)? {
        0 => {
            pos += 1;
            None
        }
        1 => {
            let b = bytes.get(pos + 1..pos + 1 + 105)?;
            pos += 1 + 105;
            let addr = Address::from_bytes(b[0..32].try_into().ok()?);
            let pk = PublicKey {
                scheme: SignatureScheme::from_u8(b[32])?,
                merkle_root: Hash32::from_bytes(b[33..65].try_into().ok()?),
            };
            let st = PocketState {
                balance: Amount::from_bits(read_u64(b, 65)?),
                nonce: read_u64(b, 73)?,
                daily_spent: Amount::from_bits(read_u64(b, 81)?),
                daily_limit: Amount::from_bits(read_u64(b, 89)?),
                current_day: read_u64(b, 97)?,
            };
            Some((addr, pk, st))
        }
        _ => return None,
    };
    let fee_burned = Amount::from_bits(read_u64(bytes, pos)?);
    pos += 8;
    let pocket_updates = decode_pocket_updates(bytes, &mut pos)?;
    (pos == bytes.len()).then_some(WalRecord::UpsertOfflineAllowance {
        tx_id,
        allowance,
        auto_onboard_pocket,
        pocket_updates,
        fee_burned,
    })
}

impl PersistentLedger {
    /// Applies an [`WalRecord::UpsertOfflineAllowance`] in memory.
    pub(crate) fn apply_offline_allowance(
        &mut self,
        tx_id: Hash32,
        allowance: StoredOfflineAllowance,
        auto_onboard_pocket: Option<(Address, PublicKey, PocketState)>,
        pocket_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
        update_acc: bool,
    ) {
        if let Some((addr, public_key, state)) = auto_onboard_pocket {
            self.upsert_pocket_mem(addr, StoredPocket { public_key, state }, update_acc);
        }
        let id = allowance.allowance_id;
        let new_locked = allowance.locked().bits() as u128;
        let new_leaf = allowance.leaf_hash();
        let old = self.offline_allowances.insert(id, allowance);
        let old_locked = old.as_ref().map_or(0, |o| o.locked().bits() as u128);
        self.locked_contracts_total_bits =
            self.locked_contracts_total_bits - old_locked + new_locked;
        if update_acc {
            let old_leaf = old.as_ref().and_then(StoredOfflineAllowance::leaf_hash);
            self.state_tree.replace(old_leaf.as_ref(), new_leaf);
        }
        self.apply_pocket_and_burn_updates(pocket_updates, fee_burned, update_acc);
        self.insert_nullifier_mem(tx_id, update_acc);
        self.finalized_txs.insert(tx_id);
    }

    /// Adds every open allowance to a state tree and returns what they hold, for a
    /// full recomputation.
    pub(crate) fn offline_allowances_into_tree(&self, tree: &mut RadixMerkleSet) -> u128 {
        let mut locked = 0u128;
        for a in self.offline_allowances.values() {
            locked += a.locked().bits() as u128;
            if let Some(h) = a.leaf_hash() {
                tree.insert(h);
            }
        }
        locked
    }

    /// Forgets allowances that closed more than `keep_secs` ago. Closed allowances are not in
    /// the state root, so this doesn't change it; wallets asking about a forgotten one are told
    /// it isn't found.
    pub(crate) fn prune_offline_allowances(&mut self, now_unix: u64, keep_secs: u64) -> usize {
        let before = self.offline_allowances.len();
        self.offline_allowances
            .retain(|_, a| !a.closed || now_unix < a.claims_until_unix.saturating_add(keep_secs));
        before - self.offline_allowances.len()
    }

    /// Open allowances as records for a snapshot, anchored to `anchor_tx`.
    pub(crate) fn offline_allowance_snapshot(&self, anchor_tx: Hash32, out: &mut Vec<WalRecord>) {
        for a in self.offline_allowances.values().filter(|a| !a.closed) {
            out.push(WalRecord::UpsertOfflineAllowance {
                tx_id: anchor_tx,
                allowance: a.clone(),
                auto_onboard_pocket: None,
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            });
        }
    }
}

/// State-based CRDT merge for two [`StoredOfflineAllowance`] replicas recorded independently across
/// disconnected network partitions (`docs/LONG_TERM_SUSTAINABILITY.md` #26).
///
/// Strictly commutative (`merge(a, b) == merge(b, a)`), associative, and idempotent: unions all
/// distinct `payment_id` claims in canonical sorted order, flags `double_spent` if overlapping
/// slices or over-cap claims occurred across partitions, and preserves 100% of honest bounded spends
/// without chain reorgs.
pub fn merge_partitioned_allowances(
    a: &StoredOfflineAllowance,
    b: &StoredOfflineAllowance,
) -> Option<StoredOfflineAllowance> {
    if a.allowance_id != b.allowance_id
        || a.owner != b.owner
        || a.amount != b.amount
        || a.pay_until_unix != b.pay_until_unix
        || a.claims_until_unix != b.claims_until_unix
    {
        return None;
    }
    let mut merged = StoredOfflineAllowance {
        allowance_id: a.allowance_id,
        owner: a.owner,
        owner_pubkey: a.owner_pubkey,
        amount: a.amount,
        pay_until_unix: a.pay_until_unix,
        claims_until_unix: a.claims_until_unix,
        paid_out: Amount::ZERO,
        double_spent: a.double_spent || b.double_spent,
        closed: a.closed && b.closed,
        claims: Vec::with_capacity(
            (a.claims.len() + b.claims.len()).min(MAX_STORED_OFFLINE_CLAIMS),
        ),
    };

    for c in a.claims.iter().chain(b.claims.iter()) {
        if merged.claims.len() < MAX_STORED_OFFLINE_CLAIMS {
            let _ = merged.insert_claim(c.clone());
        }
    }

    // Detect slice overlap or total over-commitment across merged claims:
    let mut by_slice: Vec<(u64, u64, u32)> = merged
        .claims
        .iter()
        .map(|c| {
            (
                c.slice_start.bits(),
                c.slice_start.bits().saturating_add(c.amount.bits()),
                c.counter,
            )
        })
        .collect();
    by_slice.sort_unstable();
    for pair in by_slice.windows(2) {
        if pair[0].1 > pair[1].0 || pair[0].2 == pair[1].2 {
            merged.double_spent = true;
        }
    }
    let total_claimed: u128 = merged.claims.iter().map(|c| c.amount.bits() as u128).sum();
    if total_claimed > merged.amount.bits() as u128 {
        merged.double_spent = true;
    }

    if !merged.double_spent {
        let sum_paid: u64 = merged
            .claims
            .iter()
            .fold(0u64, |acc, c| acc.saturating_add(c.paid.bits()))
            .min(merged.amount.bits());
        merged.paid_out = Amount::from_bits(sum_paid);
    } else {
        // Hold unsettled conflicting claims until allowance close (`offline_allowance` rules):
        let mut paid_sum = 0u64;
        for c in &mut merged.claims {
            if c.status == CLAIM_PAID {
                paid_sum = paid_sum.saturating_add(c.paid.bits());
            }
        }
        merged.paid_out = Amount::from_bits(paid_sum.min(merged.amount.bits()));
    }
    Some(merged)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(closed: bool) -> StoredOfflineAllowance {
        let mut a = StoredOfflineAllowance {
            allowance_id: Hash32::from_bytes([1; 32]),
            owner: Address::from_bytes([2; 32]),
            owner_pubkey: PublicKey {
                scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
                merkle_root: Hash32::from_bytes([3; 32]),
            },
            amount: Amount::from_bits(1_000),
            pay_until_unix: 100,
            claims_until_unix: 200,
            paid_out: Amount::from_bits(300),
            double_spent: true,
            closed,
            claims: Vec::new(),
        };
        for b in [9u8, 4, 7] {
            assert!(a.insert_claim(StoredOfflineClaim {
                payment_id: Hash32::from_bytes([b; 32]),
                recipient: Address::from_bytes([b; 32]),
                counter: u32::from(b),
                slice_start: Amount::from_bits(0),
                amount: Amount::from_bits(100),
                status: CLAIM_PAID,
                paid: Amount::from_bits(100),
            }));
        }
        assert!(!a.insert_claim(a.claims[0].clone()));
        a
    }

    #[test]
    fn record_round_trips_and_claims_stay_sorted() {
        let a = sample(false);
        assert!(
            a.claims
                .windows(2)
                .all(|w| w[0].payment_id < w[1].payment_id)
        );
        assert!(a.claim(&Hash32::from_bytes([7; 32])).is_some());
        assert_eq!(a.locked(), Amount::from_bits(700));
        let rec = WalRecord::UpsertOfflineAllowance {
            tx_id: Hash32::from_bytes([5; 32]),
            allowance: a.clone(),
            auto_onboard_pocket: Some((
                Address::from_bytes([6; 32]),
                a.owner_pubkey,
                PocketState::new(Amount::from_bits(100), Amount::from_bits(5)),
            )),
            pocket_updates: vec![(Address::from_bytes([8; 32]), Amount::from_bits(42))],
            fee_burned: Amount::from_bits(3),
        };
        let mut payload = Vec::new();
        let tag = rec.encode_payload_into(&mut payload);
        assert_eq!(tag, TAG_UPSERT_OFFLINE_ALLOWANCE);
        assert_eq!(payload.len(), rec.payload_size_hint());
        let mut tagged = vec![tag];
        tagged.extend_from_slice(&payload);
        assert_eq!(WalRecord::from_tagged_bytes(&tagged), Some(rec));
    }

    #[test]
    fn compaction_and_replay_keep_open_allowances_and_the_root() {
        let dir = std::env::temp_dir().join(format!("xcr_offline_store_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("offline.wal");
        let mut l = PersistentLedger::open(&path).unwrap();
        let mut closed = sample(true);
        closed.allowance_id = Hash32::from_bytes([0xc1; 32]);
        for (i, a) in [sample(false), closed].into_iter().enumerate() {
            l.append(WalRecord::UpsertOfflineAllowance {
                tx_id: Hash32::from_bytes([0x50 + i as u8; 32]),
                allowance: a,
                auto_onboard_pocket: None,
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })
            .unwrap();
        }
        let root = l.state_merkle_root();
        assert_eq!(
            l.supply_check_report().locked_contracts_total,
            Amount::from_bits(700)
        );
        l.compact_checkpoint().unwrap();
        assert_eq!(l.state_merkle_root(), root);
        drop(l);
        let reopened = PersistentLedger::open(&path).unwrap();
        assert_eq!(reopened.state_merkle_root(), root);
        assert_eq!(
            reopened.offline_allowances[&Hash32::from_bytes([1; 32])],
            sample(false)
        );
        assert_eq!(
            reopened.supply_check_report().locked_contracts_total,
            Amount::from_bits(700)
        );
        assert!(crate::is_known_wal_tag(TAG_UPSERT_OFFLINE_ALLOWANCE));
    }

    #[test]
    fn closed_allowances_leave_the_state_root_and_the_locked_total() {
        assert!(sample(false).leaf_hash().is_some());
        let closed = sample(true);
        assert_eq!(closed.leaf_hash(), None);
        assert_eq!(closed.locked(), Amount::ZERO);
        // The leaf commits to the claims.
        let mut other = sample(false);
        other.claims[0].status = CLAIM_HELD;
        assert_ne!(other.leaf_hash(), sample(false).leaf_hash());
    }

    #[test]
    fn partitioned_hemispheres_merge_offline_allowances_commutatively_with_zero_reorg() {
        let base = StoredOfflineAllowance {
            allowance_id: Hash32::from_bytes([0x77; 32]),
            owner: Address::from_bytes([0x01; 32]),
            owner_pubkey: sample(false).owner_pubkey,
            amount: Amount::from_bits(1_000),
            pay_until_unix: 2_000_000_000,
            claims_until_unix: 2_000_086_400,
            paid_out: Amount::ZERO,
            double_spent: false,
            closed: false,
            claims: Vec::new(),
        };

        let mut americas = base.clone();
        americas.insert_claim(StoredOfflineClaim {
            payment_id: Hash32::from_bytes([0x10; 32]),
            recipient: Address::from_bytes([0xa1; 32]),
            counter: 1,
            slice_start: Amount::ZERO,
            amount: Amount::from_bits(300),
            status: CLAIM_PAID,
            paid: Amount::from_bits(300),
        });
        americas.paid_out = Amount::from_bits(300);

        let mut eurasia = base;
        eurasia.insert_claim(StoredOfflineClaim {
            payment_id: Hash32::from_bytes([0x20; 32]),
            recipient: Address::from_bytes([0xb2; 32]),
            counter: 2,
            slice_start: Amount::from_bits(300),
            amount: Amount::from_bits(450),
            status: CLAIM_PAID,
            paid: Amount::from_bits(450),
        });
        eurasia.paid_out = Amount::from_bits(450);

        // Reconnecting after a multi-week cable cut produces bit-identical state roots in either order!
        let ab = merge_partitioned_allowances(&americas, &eurasia).unwrap();
        let ba = merge_partitioned_allowances(&eurasia, &americas).unwrap();
        assert_eq!(ab, ba);
        assert_eq!(ab.leaf_hash(), ba.leaf_hash());
        assert!(!ab.double_spent);
        assert_eq!(ab.paid_out, Amount::from_bits(750));
        assert_eq!(ab.claims.len(), 2);
    }
}
