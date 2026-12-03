// SPDX-License-Identifier: Apache-2.0

//! Hand-built samples of every write-ahead log record, for the pinned vectors and the codec
//! tests. Each kind of record is built at three sizes; records with several optional parts
//! are also built with each part on its own. Nothing here is random: a seed gives the same
//! record on every run.

use xcr_contracts::wire::{SampleMode, Sampler};
use xcr_crypto::{Keypair, PublicKey, SignatureScheme};
use xcr_types::{
    Address, Amount, EpochId, Hash32, LEGACY_KEM_CT_BYTES, LEGACY_NOTE_SEALED_BYTES,
    LegacyAllocation, LegacySplitPolicy, MAX_LEGACY_RECIPIENTS, PendingWithdrawal, PocketState,
    VaultState,
};

use crate::archival::{ArchiveRecord, ArchivedPocketLeaf, ArchivedPocketStub, MAX_ARCHIVE_BATCH};
use crate::cancellable_sends::StoredCancellableSend;
use crate::guardian_and_family::{
    StoredGuardianKey, StoredLimitedKeyLimits, StoredLimitedKeySpend,
};
use crate::legacy_splits::StoredLegacyState;
use crate::offline_allowances::{
    MAX_STORED_OFFLINE_CLAIMS, StoredOfflineAllowance, StoredOfflineClaim,
};
use crate::records::*;
use crate::wal_record::{MAX_NULLIFIERS_PER_RECORD, MAX_PQ_NOTE_BYTES, WalRecord};

pub(crate) const MODES: [SampleMode; 3] = [
    SampleMode::Smallest,
    SampleMode::Typical,
    SampleMode::Largest,
];

/// A named record. `mode` is `smallest`, `typical`, `largest`, or `edge` for the extra cases.
pub(crate) struct Sample {
    pub name: String,
    pub mode: &'static str,
    pub record: WalRecord,
}

/// Builds field values for one sample.
pub(crate) struct Maker {
    s: Sampler,
    /// Which optional parts are present, one bit per call to [`Maker::opt`], in call order.
    present: u32,
    opt_calls: u32,
}

impl Maker {
    pub(crate) fn new(seed: u64, mode: SampleMode) -> Self {
        let present = if mode == SampleMode::Smallest {
            0
        } else {
            u32::MAX
        };
        Self {
            s: Sampler::new(seed, mode),
            present,
            opt_calls: 0,
        }
    }

    /// One of three sizes, by mode.
    fn pick(&self, smallest: usize, typical: usize, largest: usize) -> usize {
        match self.s.mode {
            SampleMode::Smallest => smallest,
            SampleMode::Typical => typical,
            SampleMode::Largest => largest,
        }
    }

    /// Length of a list whose count takes one byte below 255 items and five from there on.
    fn many(&self) -> usize {
        self.pick(0, 2, 300)
    }

    /// Length of a list with a two-byte count.
    fn few(&self) -> usize {
        self.pick(0, 3, 40)
    }

    fn opt<T>(&mut self, make: impl FnOnce(&mut Self) -> T) -> Option<T> {
        let on = self.present >> self.opt_calls & 1 == 1;
        self.opt_calls += 1;
        on.then(|| make(self))
    }

    fn u64(&mut self) -> u64 {
        self.s.next()
    }

    fn u8(&mut self) -> u8 {
        self.s.next() as u8
    }

    fn flag(&mut self) -> bool {
        self.s.next() & 1 == 1
    }

    fn arr<const N: usize>(&mut self) -> [u8; N] {
        let mut a = [0u8; N];
        self.s.fill(&mut a);
        a
    }

    fn hash(&mut self) -> Hash32 {
        Hash32::from_bytes(self.arr())
    }

    fn addr(&mut self) -> Address {
        Address::from_bytes(self.arr())
    }

    fn amt(&mut self) -> Amount {
        Amount::from_bits(self.s.next())
    }

    fn text(&mut self, min: usize, max: usize) -> String {
        let len = self.pick(min, min.midpoint(max), max);
        self.s.text(len)
    }

    fn pubkey(&mut self) -> PublicKey {
        let scheme = loop {
            if let Some(scheme) = SignatureScheme::from_u8(self.u8() % 8) {
                break scheme;
            }
        };
        PublicKey {
            scheme,
            merkle_root: self.hash(),
        }
    }

    fn pocket_state(&mut self) -> PocketState {
        PocketState {
            balance: self.amt(),
            nonce: self.u64(),
            daily_spent: self.amt(),
            daily_limit: self.amt(),
            current_day: self.u64(),
        }
    }

    fn onboard(&mut self) -> (Address, PublicKey, PocketState) {
        (self.addr(), self.pubkey(), self.pocket_state())
    }

    pub(crate) fn pockets(&mut self, n: usize) -> Vec<(Address, Amount)> {
        (0..n).map(|_| (self.addr(), self.amt())).collect()
    }

    pub(crate) fn assets(&mut self, n: usize) -> Vec<(Address, Hash32, u64)> {
        (0..n)
            .map(|_| (self.addr(), self.hash(), self.u64()))
            .collect()
    }

    /// Orders the decoder accepts: an open order has a price, and an open bid's cost fits.
    pub(crate) fn orders(&mut self, n: usize) -> Vec<StoredOrder> {
        (0..n)
            .map(|_| StoredOrder {
                order_id: self.hash(),
                seq_priority: self.u64(),
                maker: self.addr(),
                asset_id: self.hash(),
                is_sell_asset: self.flag(),
                remaining_units: self.u64() % 1_000_000,
                price_bits_per_unit: 1 + self.u64() % 1_000_000_000,
                escrowed_xcr: self.amt(),
                closed: self.flag(),
            })
            .collect()
    }

    pub(crate) fn hashes(&mut self, n: usize) -> Vec<Hash32> {
        (0..n).map(|_| self.hash()).collect()
    }

    pub(crate) fn addrs(&mut self, n: usize) -> Vec<Address> {
        (0..n).map(|_| self.addr()).collect()
    }

    fn poll(&mut self) -> StoredPoll {
        StoredPoll {
            poll_id: self.hash(),
            proposer: self.addr(),
            title: self.text(1, 48),
            param_key: self.text(1, 40),
            param_value: self.u64(),
            deadline_unix: self.u64(),
            votes: (0..self.few())
                .map(|_| (self.addr(), self.u8() % 3))
                .collect(),
        }
    }
}

type Build = fn(&mut Maker) -> WalRecord;

/// Every kind of record: its name, how to build it, and its optional parts in the order the
/// builder asks for them.
const KINDS: &[(&str, Build, &[&str])] = &[
    ("PublishKeyBundle", key_bundle, &[]),
    ("UpsertPocket", pocket, &[]),
    ("RecordFastFinality", fast_finality, &["nullifier"]),
    ("RecordEpochSettlement", epoch_settlement, &[]),
    ("UpsertVault", vault, &[]),
    ("ClaimStealthUtxo", claim_stealth, &[]),
    ("KeepStealthRemainder", keep_remainder, &[]),
    ("UpsertHtlc", htlc, &["preimage"]),
    ("UpsertPayChan", paychan, &[]),
    ("SettleCheck", settle_check, &[]),
    ("UpsertScriptVault", script_vault, &[]),
    ("UpsertSessionState", session_state, &[]),
    ("UpsertToken", token, &["asset"]),
    ("UpsertGroupPledge", group_pledge, &[]),
    ("UpsertOrderBook", order_book, &[]),
    ("UpsertHandle", handle, &[]),
    ("UpsertLaneOrBundle", lane_or_bundle, &["lane"]),
    (
        "UpsertDeedOrEndorsement",
        deed_or_endorsement,
        &["deed", "endorsement"],
    ),
    (
        "UpsertGovOrShield",
        gov_or_shield,
        &["poll", "delegate", "shield"],
    ),
    ("UpsertLiquidityPool", liquidity_pool, &["pool"]),
    (
        "UpsertPriceOrFreeTransfer",
        price_or_free_transfer,
        &["oracle_report", "free_slot"],
    ),
    (
        "UpsertHeldGiftOrBurn",
        held_gift_or_burn,
        &["held_payment", "drop", "auto_onboard", "asset_supply"],
    ),
    (
        "UpsertRestrictedKey",
        restricted_key,
        &["proxy_bind", "poll"],
    ),
    ("UpsertPqPool", pq_pool, &[]),
    ("RecordSpentNullifiers", spent_nullifiers, &[]),
    (
        "UpsertOfflineAllowance",
        offline_allowance,
        &["auto_onboard"],
    ),
    ("UpsertGuardianKey", guardian_key, &[]),
    ("UpsertLimitedKeyLimits", limited_key_limits, &[]),
    ("LimitedKeySpendNote", limited_key_spend, &[]),
    ("UpsertCancellableSend", cancellable_send, &[]),
    (
        "UpsertLegacyState",
        legacy_state,
        &["claim_started", "finalized", "policy"],
    ),
    ("UpsertVaultState", vault_state, &["tx_id"]),
    ("Archive.Archive", archive_batch, &[]),
    ("Archive.Revive", archive_revive, &[]),
    ("Archive.Snapshot", archive_snapshot, &[]),
];

/// Every sample: each kind at each size, each optional part alone, and the extra cases.
pub(crate) fn all() -> Vec<Sample> {
    let mut out = Vec::new();
    for (index, (name, build, parts)) in KINDS.iter().enumerate() {
        let seed = 1_000 * (index as u64 + 1);
        for (m, mode) in MODES.into_iter().enumerate() {
            out.push(Sample {
                name: (*name).to_owned(),
                mode: ["smallest", "typical", "largest"][m],
                record: build(&mut Maker::new(seed + m as u64, mode)),
            });
        }
        if parts.len() > 1 {
            for (bit, part) in parts.iter().enumerate() {
                let mut maker = Maker::new(seed + 10 + bit as u64, SampleMode::Typical);
                maker.present = 1 << bit;
                out.push(Sample {
                    name: format!("{name}.only_{part}"),
                    mode: "edge",
                    record: build(&mut maker),
                });
            }
        }
    }
    out.extend(edge_cases());
    out
}

/// Lists just below, at and above 255 items, where the count grows from one byte to five;
/// every flag combination of an offline allowance; every status of a cancellable send.
fn edge_cases() -> Vec<Sample> {
    let mut out = Vec::new();
    let mut edge = |name: String, record: WalRecord| {
        out.push(Sample {
            name,
            mode: "edge",
            record,
        });
    };
    for n in [1usize, 254, 255, 256] {
        let mut m = Maker::new(50_000 + n as u64, SampleMode::Typical);
        edge(
            format!("SettleCheck.pockets{n}"),
            WalRecord::SettleCheck {
                check_id: m.hash(),
                pocket_updates: m.pockets(n),
                fee_burned: m.amt(),
            },
        );
        edge(
            format!("UpsertOrderBook.orders{n}"),
            WalRecord::UpsertOrderBook {
                tx_id: m.hash(),
                order_updates: m.orders(n),
                asset_updates: vec![],
                pocket_updates: vec![],
                fee_burned: m.amt(),
            },
        );
        edge(
            format!("UpsertOrderBook.assets{n}"),
            WalRecord::UpsertOrderBook {
                tx_id: m.hash(),
                order_updates: vec![],
                asset_updates: m.assets(n),
                pocket_updates: vec![],
                fee_burned: m.amt(),
            },
        );
        edge(
            format!("UpsertLiquidityPool.lp{n}"),
            WalRecord::UpsertLiquidityPool {
                tx_id: m.hash(),
                pool: None,
                lp_updates: m.assets(n),
                order_updates: vec![],
                asset_updates: vec![],
                pocket_updates: vec![],
                fee_burned: m.amt(),
            },
        );
        edge(
            format!("UpsertGovOrShield.allowlist{n}"),
            WalRecord::UpsertGovOrShield {
                tx_id: m.hash(),
                poll: None,
                delegate_update: None,
                shield: Some(StoredDepositFilter {
                    owner: m.addr(),
                    min_deposit: m.amt(),
                    strict_allowlist_only: true,
                    allowlist: m.addrs(n),
                }),
                pocket_updates: vec![],
                fee_burned: m.amt(),
            },
        );
        edge(
            format!("UpsertPqPool.nullifiers{n}"),
            WalRecord::UpsertPqPool {
                tx_id: m.hash(),
                nullifiers: m.hashes(n),
                notes: vec![],
                roots: vec![],
                frontier: vec![],
                new_pool_balance: m.amt(),
                pocket_updates: vec![],
                fee_burned: m.amt(),
            },
        );
    }
    for flags in 0..4u8 {
        let mut m = Maker::new(60_000 + u64::from(flags), SampleMode::Typical);
        let mut record = offline_allowance(&mut m);
        if let WalRecord::UpsertOfflineAllowance { allowance, .. } = &mut record {
            allowance.double_spent = flags & 1 != 0;
            allowance.closed = flags & 2 != 0;
        }
        edge(format!("UpsertOfflineAllowance.flags{flags}"), record);
    }
    for status in 0..3u8 {
        let mut m = Maker::new(61_000 + u64::from(status), SampleMode::Typical);
        let mut record = cancellable_send(&mut m);
        if let WalRecord::UpsertCancellableSend { send, .. } = &mut record {
            send.status = status;
        }
        edge(format!("UpsertCancellableSend.status{status}"), record);
    }
    out
}

/// Records whose bytes are pinned but which the decoder refuses: text or lists too long for
/// their length field (the encoder writes the largest length the field can hold, then every
/// byte), and values the decoder checks.
pub(crate) fn refused() -> Vec<Sample> {
    let mut out = Vec::new();
    let mut m = Maker::new(70_000, SampleMode::Typical);
    let mut push = |name: &str, record: WalRecord| {
        out.push(Sample {
            name: name.to_owned(),
            mode: "refused",
            record,
        });
    };
    let long_text = |m: &mut Maker, len: usize| m.s.text(len);

    let mut rec = token(&mut m);
    if let WalRecord::UpsertToken { asset, .. } = &mut rec {
        asset.as_mut().unwrap().ticker = long_text(&mut m, 300);
    }
    push("UpsertToken.ticker300", rec);

    let mut rec = handle(&mut m);
    if let WalRecord::UpsertHandle { handle, .. } = &mut rec {
        handle.stealth_uri = long_text(&mut m, 70_000);
    }
    push("UpsertHandle.uri70000", rec);
    let mut rec = handle(&mut m);
    if let WalRecord::UpsertHandle { handle, .. } = &mut rec {
        handle.name = long_text(&mut m, 2);
    }
    push("UpsertHandle.name2", rec);

    let mut rec = group_pledge(&mut m);
    if let WalRecord::UpsertGroupPledge { group_pledge, .. } = &mut rec {
        group_pledge.pledges = m.pockets(65_540);
    }
    push("UpsertGroupPledge.pledges65540", rec);

    let mut rec = gov_or_shield(&mut m);
    if let WalRecord::UpsertGovOrShield { poll, .. } = &mut rec {
        let poll = poll.as_mut().unwrap();
        poll.votes = (0..65_540).map(|_| (m.addr(), 1)).collect();
        poll.title = long_text(&mut m, 256);
    }
    push("UpsertGovOrShield.votes65540", rec);

    let mut rec = held_gift_or_burn(&mut m);
    if let WalRecord::UpsertHeldGiftOrBurn { drop_entry, .. } = &mut rec {
        drop_entry.as_mut().unwrap().claimants = m.addrs(65_540);
    }
    push("UpsertHeldGiftOrBurn.claimants65540", rec);

    let mut rec = pq_pool(&mut m);
    if let WalRecord::UpsertPqPool {
        notes, frontier, ..
    } = &mut rec
    {
        *notes = vec![m.s.bytes(70_000), m.s.bytes(MAX_PQ_NOTE_BYTES + 1)];
        *frontier = m.s.bytes(70_000);
    }
    push("UpsertPqPool.note70000", rec);
    let mut rec = pq_pool(&mut m);
    if let WalRecord::UpsertPqPool { notes, .. } = &mut rec {
        *notes = vec![vec![7]; 65_540];
    }
    push("UpsertPqPool.notes65540", rec);

    push(
        "RecordSpentNullifiers.over_limit",
        WalRecord::RecordSpentNullifiers {
            nullifiers: m.hashes(MAX_NULLIFIERS_PER_RECORD + 1),
        },
    );

    let mut rec = vault_state(&mut m);
    if let WalRecord::UpsertVaultState { vault, .. } = &mut rec {
        vault.pending = (0..65_540).map(|_| pending(&mut m)).collect();
    }
    push("UpsertVaultState.pending65540", rec);

    let mut rec = offline_allowance(&mut m);
    if let WalRecord::UpsertOfflineAllowance { allowance, .. } = &mut rec {
        allowance.claims = claims(&mut m, 65_540);
    }
    push("UpsertOfflineAllowance.claims65540", rec);
    let mut rec = offline_allowance(&mut m);
    if let WalRecord::UpsertOfflineAllowance { allowance, .. } = &mut rec {
        allowance.claims.reverse();
        allowance.claims[0].status = 9;
    }
    push("UpsertOfflineAllowance.unsorted", rec);

    let mut rec = cancellable_send(&mut m);
    if let WalRecord::UpsertCancellableSend { send, .. } = &mut rec {
        send.status = 3;
    }
    push("UpsertCancellableSend.status3", rec);

    let mut rec = legacy_state(&mut m);
    if let WalRecord::UpsertLegacyState { state, .. } = &mut rec {
        let policy = state.policy.as_mut().unwrap();
        policy.allocations = (0..300).map(|_| allocation(&mut m, 1, false)).collect();
    }
    push("UpsertLegacyState.allocations300", rec);
    let mut rec = legacy_state(&mut m);
    if let WalRecord::UpsertLegacyState { state, .. } = &mut rec {
        let policy = state.policy.as_mut().unwrap();
        policy.allocations[0].kem_ciphertext = m.s.bytes(70_000);
        policy.allocations[1].kem_ciphertext = m.s.bytes(5);
    }
    push("UpsertLegacyState.kem70000", rec);
    let mut rec = legacy_state(&mut m);
    if let WalRecord::UpsertLegacyState { state, .. } = &mut rec {
        state.policy.as_mut().unwrap().allocations[0].share_bps += 1;
    }
    push("UpsertLegacyState.bps10001", rec);

    let mut rec = order_book(&mut m);
    if let WalRecord::UpsertOrderBook { order_updates, .. } = &mut rec {
        let order = &mut order_updates[0];
        (order.closed, order.is_sell_asset) = (false, false);
        (order.remaining_units, order.price_bits_per_unit) = (u64::MAX, 2);
    }
    push("UpsertOrderBook.bid_overflow", rec);

    push(
        "Archive.Archive.empty",
        WalRecord::Archive(ArchiveRecord::Archive {
            archive_root: m.hash(),
            evict_key_bundles: false,
            addresses: vec![],
        }),
    );
    push(
        "Archive.Archive.over_limit",
        WalRecord::Archive(ArchiveRecord::Archive {
            archive_root: m.hash(),
            evict_key_bundles: true,
            addresses: m.addrs(MAX_ARCHIVE_BATCH + 1),
        }),
    );
    push(
        "Archive.Snapshot.over_limit",
        WalRecord::Archive(ArchiveRecord::Snapshot {
            roots: (0..801).map(|_| (m.hash(), 1)).collect(),
            stubs: vec![],
        }),
    );
    out
}

fn key_bundle(m: &mut Maker) -> WalRecord {
    let keypair = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, m.arr());
    WalRecord::PublishKeyBundle {
        address: m.addr(),
        bundle: keypair.hybrid_key_bundle().expect("hybrid key").clone(),
    }
}

fn pocket(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertPocket {
        address: m.addr(),
        public_key: m.pubkey(),
        state: m.pocket_state(),
    }
}

fn fast_finality(m: &mut Maker) -> WalRecord {
    WalRecord::RecordFastFinality {
        tx_id: m.hash(),
        sender: m.addr(),
        new_nonce: m.u64(),
        new_balance: m.amt(),
        new_daily_spent: m.amt(),
        day_index: m.u64(),
        recipient_stealth: m.addr(),
        stealth_amount: m.amt(),
        fee_worker: m.amt(),
        fee_burned: m.amt(),
        nullifier: m.opt(Maker::hash),
    }
}

fn epoch_settlement(m: &mut Maker) -> WalRecord {
    WalRecord::RecordEpochSettlement {
        epoch: EpochId(m.u64()),
        minted_emission: m.amt(),
        worker_fees: m.amt(),
        burned_fees: m.amt(),
        payouts: m.pockets(m.many()),
    }
}

fn vault(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertVault {
        owner: m.addr(),
        timelock_ms: m.u64(),
        balance: m.amt(),
        guardian_threshold: m.u8(),
        pq_guardian_root: m.hash(),
    }
}

fn claim_stealth(m: &mut Maker) -> WalRecord {
    WalRecord::ClaimStealthUtxo {
        tx_id: m.hash(),
        one_time_address: m.addr(),
        claimant_pocket: m.addr(),
        new_pocket_balance: m.amt(),
        fee_burned: m.amt(),
        claim_nullifier: m.hash(),
    }
}

fn keep_remainder(m: &mut Maker) -> WalRecord {
    WalRecord::KeepStealthRemainder {
        one_time_address: m.addr(),
        amount: m.amt(),
    }
}

fn htlc(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertHtlc {
        htlc: StoredHtlc {
            escrow_id: m.hash(),
            sender: m.addr(),
            recipient: m.addr(),
            amount: m.amt(),
            hashlock: m.hash(),
            expiry_unix: m.u64(),
            status: m.u8(),
            revealed_preimage: m.opt(Maker::arr),
        },
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

fn paychan(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertPayChan {
        channel: StoredPayChannel {
            channel_id: m.hash(),
            payer: m.addr(),
            payer_pubkey: m.pubkey(),
            payee: m.addr(),
            deposit: m.amt(),
            expiry_unix: m.u64(),
            closed: m.flag(),
            settled_amount: m.amt(),
        },
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

fn settle_check(m: &mut Maker) -> WalRecord {
    WalRecord::SettleCheck {
        check_id: m.hash(),
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

fn script_vault(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertScriptVault {
        vault: StoredScriptVault {
            vault_id: m.hash(),
            depositor: m.addr(),
            script_hash: m.hash(),
            amount: m.amt(),
            spent: m.flag(),
        },
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

fn session_state(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertSessionState {
        tx_id: m.hash(),
        state: StoredSessionState {
            session_id: m.hash(),
            cumulative_spent: m.amt(),
            revoked: m.flag(),
        },
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

fn token(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertToken {
        tx_id: m.hash(),
        asset: m.opt(|m| StoredToken {
            asset_id: m.hash(),
            issuer: m.addr(),
            ticker: m.text(1, 12),
            total_supply: m.u64(),
            decimals: m.u8(),
        }),
        balance_updates: m.assets(m.many()),
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

fn group_pledge(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertGroupPledge {
        tx_id: m.hash(),
        group_pledge: StoredGroupPledge {
            group_pledge_id: m.hash(),
            creator: m.addr(),
            beneficiary: m.addr(),
            title: m.text(1, 48),
            goal_amount: m.amt(),
            deadline_unix: m.u64(),
            status: m.u8(),
            pledges: m.pockets(m.few()),
        },
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

fn order_book(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertOrderBook {
        tx_id: m.hash(),
        order_updates: m.orders(m.many().max(1)),
        asset_updates: m.assets(m.many()),
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

fn handle(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertHandle {
        tx_id: m.hash(),
        handle: StoredOnchainHandle {
            name: m.text(3, 24),
            owner: m.addr(),
            owner_pubkey: m.pubkey(),
            stealth_uri: m.text(0, xcr_crypto::STEALTH_URI_MAX_LEN),
            registered_epoch: m.u64(),
        },
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

fn lane_or_bundle(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertLaneOrBundle {
        tx_id: m.hash(),
        lane_update: m.opt(|m| (m.addr(), m.u64() as u32, m.u64())),
        order_updates: m.orders(m.many()),
        asset_updates: m.assets(m.many()),
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

fn deed_or_endorsement(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertDeedOrEndorsement {
        tx_id: m.hash(),
        deed: m.opt(|m| StoredDeed {
            deed_id: m.hash(),
            issuer: m.addr(),
            owner: m.addr(),
            collection: m.text(1, 24),
            title: m.text(1, 48),
            content_hash: m.hash(),
        }),
        endorsement: m.opt(|m| StoredEndorsement {
            endorsement_id: m.hash(),
            endorser: m.addr(),
            subject: m.addr(),
            schema: m.text(1, 32),
            claim_commitment: m.hash(),
            expiry_unix: m.u64(),
            revoked: m.flag(),
        }),
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

fn gov_or_shield(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertGovOrShield {
        tx_id: m.hash(),
        poll: m.opt(Maker::poll),
        delegate_update: m.opt(|m| (m.addr(), m.addr())),
        shield: m.opt(|m| StoredDepositFilter {
            owner: m.addr(),
            min_deposit: m.amt(),
            strict_allowlist_only: m.flag(),
            allowlist: m.addrs(m.many()),
        }),
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

fn liquidity_pool(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertLiquidityPool {
        tx_id: m.hash(),
        pool: m.opt(|m| StoredLiquidityPool {
            asset_id: m.hash(),
            reserve_xcr: m.amt(),
            reserve_asset: m.u64(),
            total_lp_shares: m.u64(),
        }),
        lp_updates: m.assets(m.many()),
        order_updates: m.orders(m.many()),
        asset_updates: m.assets(m.many()),
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

fn price_or_free_transfer(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertPriceOrFreeTransfer {
        tx_id: m.hash(),
        oracle_report: m.opt(|m| (m.text(3, 20), m.addr(), m.u64(), m.u64())),
        free_slot: m.opt(|m| (m.addr(), m.u64(), m.u8())),
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

fn held_gift_or_burn(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertHeldGiftOrBurn {
        tx_id: m.hash(),
        held_payment: m.opt(|m| StoredHeldPayment {
            claim_id: m.hash(),
            sender: m.addr(),
            recipient: m.addr(),
            amount: m.amt(),
            expiry_unix: m.u64(),
            closed: m.flag(),
        }),
        drop_entry: m.opt(|m| StoredDrop {
            drop_id: m.hash(),
            creator: m.addr(),
            each_amount: m.amt(),
            remaining_claims: m.u64() as u16,
            secret_hash: m.hash(),
            expiry_unix: m.u64(),
            claimants: m.addrs(m.few()),
        }),
        auto_onboard_pocket: m.opt(Maker::onboard),
        asset_supply_update: m.opt(|m| (m.hash(), m.u64())),
        asset_updates: m.assets(m.many()),
        pocket_updates: m.pockets(m.many()),
        total_burned_delta: m.amt(),
    }
}

fn restricted_key(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertRestrictedKey {
        tx_id: m.hash(),
        proxy_bind: m.opt(|m| (m.addr(), m.pubkey(), m.u8())),
        poll: m.opt(Maker::poll),
        order_updates: m.orders(m.many()),
        asset_updates: m.assets(m.many()),
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

fn pq_pool(m: &mut Maker) -> WalRecord {
    let note_len = m.pick(0, 600, MAX_PQ_NOTE_BYTES);
    let frontier_len = m.pick(0, 200, 65_535);
    WalRecord::UpsertPqPool {
        tx_id: m.hash(),
        nullifiers: m.hashes(m.many()),
        notes: (0..m.pick(0, 2, 5))
            .map(|i| m.s.bytes(note_len.saturating_sub(i)))
            .collect(),
        roots: m.hashes(m.many()),
        frontier: m.s.bytes(frontier_len),
        new_pool_balance: m.amt(),
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

fn spent_nullifiers(m: &mut Maker) -> WalRecord {
    WalRecord::RecordSpentNullifiers {
        nullifiers: m.hashes(m.pick(0, 3, MAX_NULLIFIERS_PER_RECORD)),
    }
}

/// Claims in the order the decoder requires: by payment id, no two alike.
fn claims(m: &mut Maker, n: usize) -> Vec<StoredOfflineClaim> {
    let mut claims: Vec<StoredOfflineClaim> = (0..n)
        .map(|_| StoredOfflineClaim {
            payment_id: m.hash(),
            recipient: m.addr(),
            counter: m.u64() as u32,
            slice_start: m.amt(),
            amount: m.amt(),
            status: m.u8() % 3,
            paid: m.amt(),
        })
        .collect();
    claims.sort_by_key(|c| c.payment_id);
    claims
}

fn offline_allowance(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertOfflineAllowance {
        tx_id: m.hash(),
        allowance: StoredOfflineAllowance {
            allowance_id: m.hash(),
            owner: m.addr(),
            owner_pubkey: m.pubkey(),
            amount: m.amt(),
            pay_until_unix: m.u64(),
            claims_until_unix: m.u64(),
            paid_out: m.amt(),
            double_spent: m.flag(),
            closed: m.flag(),
            claims: claims(m, m.pick(0, 3, MAX_STORED_OFFLINE_CLAIMS)),
        },
        auto_onboard_pocket: m.opt(Maker::onboard),
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

fn guardian_key(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertGuardianKey {
        tx_id: m.hash(),
        key: StoredGuardianKey {
            owner: m.addr(),
            generation: m.u64() as u32,
            root: m.hash(),
            active_from_unix: m.u64(),
            previous_root: m.hash(),
        },
    }
}

fn limited_key_limits(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertLimitedKeyLimits {
        tx_id: m.hash(),
        limits: StoredLimitedKeyLimits {
            session_id: m.hash(),
            max_spend: m.amt(),
            expiry_unix: m.u64(),
            version: m.u64() as u32,
        },
    }
}

fn limited_key_spend(m: &mut Maker) -> WalRecord {
    WalRecord::LimitedKeySpendNote(StoredLimitedKeySpend {
        session_id: m.hash(),
        spend_id: m.hash(),
        recipient: m.addr(),
        amount: m.amt(),
        fee: m.amt(),
        unix: m.u64(),
    })
}

fn cancellable_send(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertCancellableSend {
        tx_id: m.hash(),
        send: StoredCancellableSend {
            send_id: m.hash(),
            sender: m.addr(),
            recipient: m.addr(),
            amount: m.amt(),
            cancel_until_unix: m.u64(),
            status: m.u8() % 3,
        },
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

fn allocation(m: &mut Maker, share_bps: u16, with_kem: bool) -> LegacyAllocation {
    let kem_len = if with_kem { LEGACY_KEM_CT_BYTES } else { 0 };
    LegacyAllocation {
        destination: m.addr(),
        share_bps,
        ephemeral_pub: m.arr(),
        view_tag: m.u8(),
        kem_ciphertext: m.s.bytes(kem_len),
        sealed_note: m.arr::<LEGACY_NOTE_SEALED_BYTES>(),
    }
}

fn legacy_state(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertLegacyState {
        owner: m.addr(),
        state: StoredLegacyState {
            last_active_epoch: m.u64(),
            claim_started_epoch: m.opt(Maker::u64),
            finalized_epoch: m.opt(Maker::u64),
            policy: m.opt(|m| {
                let count = m.pick(1, 3, MAX_LEGACY_RECIPIENTS);
                let each = 10_000 / count as u16;
                let last = 10_000 - each * (count as u16 - 1);
                LegacySplitPolicy {
                    owner: m.addr(),
                    allocations: (0..count)
                        .map(|i| {
                            let share = if i + 1 == count { last } else { each };
                            let with_kem = m.pick(0, i % 2, 1) == 1;
                            allocation(m, share, with_kem)
                        })
                        .collect(),
                    inactivity_epochs: m.u64(),
                    grace_epochs: m.u64(),
                    deeds_recipient_index: (m.u64() % count as u64) as u8,
                    pool_owner_commitment: m.hash(),
                }
            }),
        },
    }
}

fn pending(m: &mut Maker) -> PendingWithdrawal {
    PendingWithdrawal {
        id: m.u64(),
        destination: m.addr(),
        amount: m.amt(),
        unlock_at_ms: m.u64(),
    }
}

fn vault_state(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertVaultState {
        tx_id: m.opt(Maker::hash),
        owner: m.addr(),
        vault: VaultState {
            balance: m.amt(),
            timelock_ms: m.u64(),
            guardian_threshold: m.u8(),
            pq_guardian_root: m.hash(),
            next_withdrawal_id: m.u64(),
            pending: (0..m.few()).map(|_| pending(m)).collect(),
        },
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

fn archive_batch(m: &mut Maker) -> WalRecord {
    WalRecord::Archive(ArchiveRecord::Archive {
        archive_root: m.hash(),
        evict_key_bundles: m.pick(0, 1, 1) == 1,
        addresses: m.addrs(m.pick(1, 3, MAX_ARCHIVE_BATCH)),
    })
}

fn archive_revive(m: &mut Maker) -> WalRecord {
    WalRecord::Archive(ArchiveRecord::Revive {
        archive_root: m.hash(),
        leaf: ArchivedPocketLeaf {
            address: m.addr(),
            public_key: m.pubkey(),
            balance: m.amt(),
            nonce: m.u64(),
            daily_limit: m.amt(),
            archived_at_epoch: EpochId(m.u64()),
        },
    })
}

fn archive_snapshot(m: &mut Maker) -> WalRecord {
    WalRecord::Archive(ArchiveRecord::Snapshot {
        roots: (0..m.pick(0, 2, 800))
            .map(|_| (m.hash(), m.u64() as u32))
            .collect(),
        stubs: (0..m.pick(0, 3, 800))
            .map(|_| {
                let stub = ArchivedPocketStub {
                    nonce_floor: m.u64(),
                    outstanding: m.u64() as u32,
                    archived_bits: m.u64(),
                };
                (m.addr(), stub)
            })
            .collect(),
    })
}
