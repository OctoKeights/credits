//
// ==================================================================================================
// ==================================================================================================
// ===============================================++++===============================================
// ========================================++**************++========================================
// =================================++****************************++=================================
// ==============================+***********++++++++++++++***********+==============================
// ==============================+*****+++++*++++++++++++++*+++++*****+==============================
// ==============================+****++++*@@%*++++++++++*%@@*++++****+==============================
// ==============================+****+++++*@@%*++++++++*%@@*+++++****+==============================
// ==============================++++++***%@@@@@@@@@@@@@@@@@@@***++++++==============================
// ==============================++++++*******%@@#****#@@%*******++++++==============================
// ==============================++++++*****%@@@@@@@@@@@@@@%*****++++++==============================
// ===============================++++++********%@@##@@%*********+++++===============================
// ================================++++++********%@@@@%*********+++++================================
// =================================++++++********%@@%********++++++=================================
// ==================================++++++++******%%******++++++++==================================
// ====================================+++++++++********+++++++++====================================
// =======================================++++++++++++++++++++=======================================
// ==========================================++++++++++++++==========================================
// ===============================================++++===============================================
// ==================================================================================================
// ==================================================================================================
//
//                                SPDX-License-Identifier: Apache-2.0
//

//! Crash-Safe Append-Only **Write-Ahead Log (`XCRWAL01`)** & Materialized Ledger Store.
//!
//! - Every state transition (`Pocket` registration, `1-RTT` finality settlement, `Epoch` PoNC
//!   payout, `Vault` update, and spent Privacy Pool `nullifier`) is journaled with a 16-byte
//!   domain-separated SHA-256 authentication tag and `sync_data()` (`fsync`).
//! - On startup, `PersistentLedger::open` replays all valid records and automatically truncates
//!   any trailing torn write caused by sudden power loss or OS crash.
//! - Computes a deterministic canonical `state_merkle_root()` across accounts, stealth outputs,
//!   nullifiers, contracts, and supply counters.

#![forbid(unsafe_code)]

pub mod archival;
pub mod cancellable_sends;
mod guardian_and_family;
pub mod legacy_splits;
pub mod offline_allowances;
pub mod radix_merkle;
pub mod wal_scrub;

pub use archival::{
    ArchiveInclusionProof, ArchiveRecord, ArchivedBatch, ArchivedPocketLeaf, ArchivedPocketStub,
    DEFAULT_DORMANT_THRESHOLD_EPOCHS, DormantArchiveTree, EpochNullifierArchive, MAX_ARCHIVE_BATCH,
    RevivalError, TAG_ARCHIVE,
};
pub use cancellable_sends::{
    CANCELLABLE_CANCELLED, CANCELLABLE_PENDING, CANCELLABLE_SETTLED, StoredCancellableSend,
};
pub use guardian_and_family::{
    MAX_SPENDS_KEPT_PER_KEY, StoredGuardianKey, StoredLimitedKeyLimits, StoredLimitedKeySpend,
};
pub use legacy_splits::{
    CascadingEstateEscrow, DEFAULT_HEIR_CLAIM_WINDOW_EPOCHS, StoredLegacyState,
    TAG_UPSERT_LEGACY_STATE, legacy_leaf_hash,
};
pub use offline_allowances::{
    StoredOfflineAllowance, StoredOfflineClaim, merge_partitioned_allowances,
};
pub use radix_merkle::{
    RadixInclusionProof, RadixMerkleSet, RadixProofStep, smt_branch_hash, smt_leaf_hash,
};
pub use wal_scrub::{
    SCRUB_SECTOR_BYTES, SCRUB_STRIPE_SECTORS, parity_sidecar_path, verify_and_heal_wal_file,
    write_wal_parity_sidecar,
};

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use xcr_crypto::{
    HYBRID_KEY_BUNDLE_BYTES, HybridKeyBundle, PublicKey, SignatureScheme, domain_hash,
};
use xcr_types::{Address, Amount, EpochId, Hash32, PendingWithdrawal, PocketState, VaultState};

/// 8-byte binary header identifying a Credits v1 Write-Ahead Log.
pub const WAL_MAGIC: [u8; 8] = *b"XCRWAL01";

const TAG_UPSERT_POCKET: u8 = 1;
const TAG_RECORD_FAST_FINALITY: u8 = 2;
const TAG_RECORD_EPOCH_SETTLEMENT: u8 = 3;
const TAG_UPSERT_VAULT: u8 = 4;
const TAG_CLAIM_STEALTH_UTXO: u8 = 5;
const TAG_UPSERT_HTLC: u8 = 6;
const TAG_UPSERT_PAYCHAN: u8 = 7;
const TAG_SETTLE_CHECK: u8 = 8;
const TAG_UPSERT_SCRIPT_VAULT: u8 = 9;
const TAG_UPSERT_SESSION_STATE: u8 = 10;
const TAG_UPSERT_TOKEN: u8 = 11;
const TAG_UPSERT_GROUP_PLEDGE: u8 = 12;
const TAG_UPSERT_ORDER_BOOK: u8 = 13;
const TAG_UPSERT_HANDLE: u8 = 14;
const TAG_UPSERT_LANE_OR_BUNDLE: u8 = 15;
const TAG_UPSERT_DEED_OR_ENDORSEMENT: u8 = 16;
const TAG_UPSERT_GOV_OR_SHIELD: u8 = 17;
/// Retired: was `UpsertShieldedPool`, the original RingCT shielded pool, removed before mainnet
/// genesis. Never reused (`docs/UPGRADES.md` §8); a WAL holding one is refused
/// ([`is_retired_wal_tag`]).
const TAG_RETIRED_SHIELDED_POOL: u8 = 18;
const TAG_UPSERT_LIQUIDITY_POOL: u8 = 19;
const TAG_UPSERT_PRICE_OR_FREE_TRANSFER: u8 = 20;
const TAG_UPSERT_HELD_GIFT_OR_BURN: u8 = 21;
const TAG_UPSERT_RESTRICTED_KEY: u8 = 22;
const TAG_PUBLISH_KEY_BUNDLE: u8 = 23;
const TAG_UPSERT_PQ_POOL: u8 = 24;
const TAG_RECORD_SPENT_NULLIFIERS: u8 = 25;
// Phase 2 features take tags from their own blocks, so branches never collide.
const TAG_UPSERT_CANCELLABLE_SEND: u8 = 44;
/// WAL record tag for [`WalRecord::UpsertVaultState`] (full `VaultState` including `pending` withdrawals).
pub const TAG_UPSERT_VAULT_STATE: u8 = 46;
// A new tag goes after the last one; extend `is_known_wal_tag` to cover it.
/// Most nullifiers in one `RecordSpentNullifiers` record (64 KiB).
pub const MAX_NULLIFIERS_PER_RECORD: usize = 2_048;
/// Largest encoded note in a pool record.
pub const MAX_PQ_NOTE_BYTES: usize = 4096;
/// Maximum items decoded for variable-length WAL update slices (`orders`, `assets`, `pockets`, etc.).
pub const MAX_WAL_COLLECTION_ITEMS: usize = 65_536;

/// Stored `Spending Pocket` entry pairing public verification key with live balance/nonce state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredPocket {
    pub public_key: PublicKey,
    pub state: PocketState,
}

/// Materialized Layer-1 Hash-Time-Locked Conditional Escrow (`HTLC`) for cross-chain atomic swaps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredHtlc {
    pub escrow_id: Hash32,
    pub sender: Address,
    pub recipient: Address,
    pub amount: Amount,
    pub hashlock: Hash32,
    pub expiry_unix: u64,
    /// `0 = Open`, `1 = Claimed (preimage revealed)`, `2 = Refunded (expired)`.
    pub status: u8,
    pub revealed_preimage: Option<[u8; 32]>,
}

/// Materialized Layer-1 unidirectional streaming micropayment channel (`PayChan`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredPayChannel {
    pub channel_id: Hash32,
    pub payer: Address,
    pub payer_pubkey: PublicKey,
    pub payee: Address,
    pub deposit: Amount,
    pub expiry_unix: u64,
    pub closed: bool,
    pub settled_amount: Amount,
}

/// Materialized `CredScript` Pay-to-Script-Hash (`P2SH`) smart vault.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredScriptVault {
    pub vault_id: Hash32,
    pub depositor: Address,
    pub script_hash: Hash32,
    pub amount: Amount,
    pub spent: bool,
}

/// Materialized cumulative spend & revocation tracker for a `LimitedKeyGrant`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredSessionState {
    pub session_id: Hash32,
    pub cumulative_spent: Amount,
    pub revoked: bool,
}

/// Materialized fixed-supply token definition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredToken {
    pub asset_id: Hash32,
    pub issuer: Address,
    pub ticker: String,
    pub total_supply: u64,
    pub decimals: u8,
}

/// Materialized group pledge: all-or-nothing funding (`PledgeVault`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredGroupPledge {
    pub group_pledge_id: Hash32,
    pub creator: Address,
    pub beneficiary: Address,
    pub title: String,
    pub goal_amount: Amount,
    pub deadline_unix: u64,
    /// `0 = Open`, `1 = Funded (goal met)`, `2 = Refunded (expired below goal)`.
    pub status: u8,
    pub pledges: Vec<(Address, Amount)>,
}

/// Supply check: ledger balance sheet and conservation summary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SupplyCheckReport {
    pub pockets_total: Amount,
    pub stealth_utxos_total: Amount,
    pub locked_contracts_total: Amount,
    /// Held by cold-archived pockets awaiting revival (`archival`).
    pub archived_pockets_total: Amount,
    pub circulating_supply: Amount,
    pub total_burned: Amount,
    pub delta_conservation_verified: bool,
}

/// Materialized limit order (`Ask` escrows `remaining_units` of `asset_id`;
/// `Bid` escrows `escrowed_xcr` in `XCR` bits).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredOrder {
    pub order_id: Hash32,
    pub seq_priority: u64,
    pub maker: Address,
    pub asset_id: Hash32,
    pub is_sell_asset: bool,
    pub remaining_units: u64,
    pub price_bits_per_unit: u64,
    pub escrowed_xcr: Amount,
    pub closed: bool,
}

/// Materialized `@name.xcr` handle record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredOnchainHandle {
    pub name: String,
    pub owner: Address,
    pub owner_pubkey: PublicKey,
    pub stealth_uri: String,
    pub registered_epoch: u64,
}

impl StoredOnchainHandle {
    /// Returns `true` once `current_epoch >= registered_epoch + lease_epochs + grace_epochs`,
    /// releasing handles abandoned by dead/lost keys back into the human-readable namespace
    /// (`docs/LONG_TERM_SUSTAINABILITY.md` #9).
    #[inline]
    pub const fn is_lease_expired(
        &self,
        current_epoch: u64,
        lease_epochs: u64,
        grace_epochs: u64,
    ) -> bool {
        current_epoch
            >= self
                .registered_epoch
                .saturating_add(lease_epochs)
                .saturating_add(grace_epochs)
    }
}

/// Materialized deed: a unique, one-of-a-kind bearer item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredDeed {
    pub deed_id: Hash32,
    pub issuer: Address,
    pub owner: Address,
    pub collection: String,
    pub title: String,
    pub content_hash: Hash32,
}

/// Materialized endorsement (a signed claim; only its hash is on-chain).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredEndorsement {
    pub endorsement_id: Hash32,
    pub endorser: Address,
    pub subject: Address,
    pub schema: String,
    pub claim_commitment: Hash32,
    pub expiry_unix: u64,
    pub revoked: bool,
}

/// Materialized advisory poll (practice network only; changes no rule).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredPoll {
    pub poll_id: Hash32,
    pub proposer: Address,
    pub title: String,
    pub param_key: String,
    pub param_value: u64,
    pub deadline_unix: u64,
    /// `(voter_address, choice: 0=No, 1=Yes, 2=Abstain)`.
    pub votes: Vec<(Address, u8)>,
}

/// Materialized deposit filter: a recipient's opt-in limits on incoming deposits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredDepositFilter {
    pub owner: Address,
    pub min_deposit: Amount,
    pub strict_allowlist_only: bool,
    pub allowlist: Vec<Address>,
}

/// Materialized constant-product (`x * y = k`) liquidity pool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredLiquidityPool {
    pub asset_id: Hash32,
    pub reserve_xcr: Amount,
    pub reserve_asset: u64,
    pub total_lp_shares: u64,
}

/// Materialized held payment, waiting for a recipient who may not be registered yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredHeldPayment {
    pub claim_id: Hash32,
    pub sender: Address,
    pub recipient: Address,
    pub amount: Amount,
    pub expiry_unix: u64,
    pub closed: bool,
}

/// Materialized drop (`xcrdrop1_`): equal shares, one claim per Pocket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredDrop {
    pub drop_id: Hash32,
    pub creator: Address,
    pub each_amount: Amount,
    pub remaining_claims: u16,
    pub secret_hash: Hash32,
    pub expiry_unix: u64,
    pub claimants: Vec<Address>,
}

/// Atomic journal entry persisted inside `XCRWAL01`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WalRecord {
    /// Publishes a hybrid account's full key bundle (`docs/QUANTUM_READINESS.md` D4), recorded the
    /// first time the account spends. Applied only if it matches the commitment in the account's
    /// stored `PublicKey`; never replaces a bundle already on record.
    PublishKeyBundle {
        address: Address,
        bundle: HybridKeyBundle,
    },
    UpsertPocket {
        address: Address,
        public_key: PublicKey,
        state: PocketState,
    },
    RecordFastFinality {
        tx_id: Hash32,
        sender: Address,
        new_nonce: u64,
        new_balance: Amount,
        new_daily_spent: Amount,
        day_index: u64,
        recipient_stealth: Address,
        stealth_amount: Amount,
        fee_worker: Amount,
        fee_burned: Amount,
        nullifier: Option<Hash32>,
    },
    RecordEpochSettlement {
        epoch: EpochId,
        minted_emission: Amount,
        worker_fees: Amount,
        burned_fees: Amount,
        payouts: Vec<(Address, Amount)>,
    },
    UpsertVault {
        owner: Address,
        timelock_ms: u64,
        balance: Amount,
        guardian_threshold: u8,
        pq_guardian_root: Hash32,
    },
    ClaimStealthUtxo {
        tx_id: Hash32,
        one_time_address: Address,
        claimant_pocket: Address,
        new_pocket_balance: Amount,
        fee_burned: Amount,
        claim_nullifier: Hash32,
    },
    UpsertHtlc {
        htlc: StoredHtlc,
        pocket_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    UpsertPayChan {
        channel: StoredPayChannel,
        pocket_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    SettleCheck {
        check_id: Hash32,
        pocket_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    UpsertScriptVault {
        vault: StoredScriptVault,
        pocket_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    UpsertSessionState {
        tx_id: Hash32,
        state: StoredSessionState,
        pocket_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    UpsertToken {
        tx_id: Hash32,
        asset: Option<StoredToken>,
        balance_updates: Vec<(Address, Hash32, u64)>,
        pocket_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    UpsertGroupPledge {
        tx_id: Hash32,
        group_pledge: StoredGroupPledge,
        pocket_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    UpsertOrderBook {
        tx_id: Hash32,
        order_updates: Vec<StoredOrder>,
        asset_updates: Vec<(Address, Hash32, u64)>,
        pocket_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    UpsertHandle {
        tx_id: Hash32,
        handle: StoredOnchainHandle,
        pocket_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    UpsertLaneOrBundle {
        tx_id: Hash32,
        lane_update: Option<(Address, u32, u64)>,
        order_updates: Vec<StoredOrder>,
        asset_updates: Vec<(Address, Hash32, u64)>,
        pocket_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    UpsertDeedOrEndorsement {
        tx_id: Hash32,
        deed: Option<StoredDeed>,
        endorsement: Option<StoredEndorsement>,
        pocket_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    UpsertGovOrShield {
        tx_id: Hash32,
        poll: Option<StoredPoll>,
        delegate_update: Option<(Address, Address)>,
        shield: Option<StoredDepositFilter>,
        pocket_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    UpsertLiquidityPool {
        tx_id: Hash32,
        pool: Option<StoredLiquidityPool>,
        lp_updates: Vec<(Address, Hash32, u64)>,
        order_updates: Vec<StoredOrder>,
        asset_updates: Vec<(Address, Hash32, u64)>,
        pocket_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    UpsertPriceOrFreeTransfer {
        tx_id: Hash32,
        oracle_report: Option<(String, Address, u64, u64)>,
        free_slot: Option<(Address, u64, u8)>,
        pocket_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    UpsertHeldGiftOrBurn {
        tx_id: Hash32,
        held_payment: Option<StoredHeldPayment>,
        drop_entry: Option<StoredDrop>,
        auto_onboard_pocket: Option<(Address, PublicKey, PocketState)>,
        asset_supply_update: Option<(Hash32, u64)>,
        asset_updates: Vec<(Address, Hash32, u64)>,
        pocket_updates: Vec<(Address, Amount)>,
        total_burned_delta: Amount,
    },
    UpsertRestrictedKey {
        tx_id: Hash32,
        proxy_bind: Option<(Address, PublicKey, u8)>,
        poll: Option<StoredPoll>,
        order_updates: Vec<StoredOrder>,
        asset_updates: Vec<(Address, Hash32, u64)>,
        pocket_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    /// A quantum-safe (STARK) shielded pool transaction (`docs/QUANTUM_READINESS.md` item 14), or a
    /// compaction chunk of the pool's state. `nullifiers` are already keyed with
    /// [`pq_nullifier_key`]; `notes` are encoded encrypted notes; `roots` are new valid anchors.
    UpsertPqPool {
        tx_id: Hash32,
        nullifiers: Vec<Hash32>,
        notes: Vec<Vec<u8>>,
        roots: Vec<Hash32>,
        /// The note tree's frontier after this record (empty: unchanged).
        frontier: Vec<u8>,
        new_pool_balance: Amount,
        pocket_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    /// Marks nullifiers spent and changes nothing else. Catch-up import uses it for spent
    /// nullifiers that no imported payment record carries (private-pool spends, for example),
    /// which were otherwise dropped from the rewritten log.
    RecordSpentNullifiers { nullifiers: Vec<Hash32> },
    /// An offline allowance after a change (opened, a payment handed in, closed), with the
    /// balance changes that came with it (`offline_allowances`, tag 36).
    UpsertOfflineAllowance {
        tx_id: Hash32,
        allowance: StoredOfflineAllowance,
        auto_onboard_pocket: Option<(Address, PublicKey, PocketState)>,
        pocket_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    /// An account's registered vault guardian key (tag 32, `guardian_and_family`).
    UpsertGuardianKey {
        tx_id: Hash32,
        key: StoredGuardianKey,
    },
    /// An owner's change to a limited key's cap and end date (tag 33).
    UpsertLimitedKeyLimits {
        tx_id: Hash32,
        limits: StoredLimitedKeyLimits,
    },
    /// A note of one limited-key payment, for its owner to see (tag 34). Not part of the state
    /// root.
    LimitedKeySpendNote(StoredLimitedKeySpend),
    /// A cancellable send created, cancelled or settled ([`StoredCancellableSend`]).
    UpsertCancellableSend {
        tx_id: Hash32,
        send: StoredCancellableSend,
        pocket_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    /// Heartbeat Legacy Split state created, updated, claimed, or finalized (`TAG_UPSERT_LEGACY_STATE = 45`).
    UpsertLegacyState {
        owner: Address,
        state: StoredLegacyState,
    },
    /// Full `Savings Vault` transition including `next_withdrawal_id`, queued `pending`
    /// withdrawals, optional `tx_id`, `Pocket` balance updates, and burned fee (`TAG_UPSERT_VAULT_STATE = 46`).
    UpsertVaultState {
        tx_id: Option<Hash32>,
        owner: Address,
        vault: VaultState,
        pocket_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    /// Dormant pockets moved to the cold archive, one revived from it, or the archive's whole
    /// state for compaction and sync (`TAG_ARCHIVE = 47`, `archival`).
    Archive(ArchiveRecord),
}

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

    pub fn encode_frame_into(&self, seq: u64, buf: &mut Vec<u8>) {
        let frame_start = buf.len();
        buf.reserve(29 + self.payload_size_hint());
        buf.extend_from_slice(&seq.to_le_bytes());
        buf.extend_from_slice(&[0u8; 5]); // placeholder: 4B payload_len + 1B tag
        let payload_start = buf.len();
        let tag = self.encode_payload_into(buf);
        let payload_len =
            u32::try_from(buf.len() - payload_start).expect("WAL frame payload exceeds u32::MAX");
        buf[frame_start + 8..frame_start + 12].copy_from_slice(&payload_len.to_le_bytes());
        buf[frame_start + 12] = tag;
        let mac = record_mac_16(seq, tag, &buf[payload_start..]);
        buf.extend_from_slice(&mac);
    }

    /// `tag ‖ payload`, for carrying a record outside the WAL (catch-up sync).
    pub fn to_tagged_bytes(&self) -> Vec<u8> {
        let mut out = vec![0u8];
        out[0] = self.encode_payload_into(&mut out);
        // Debug builds (and so every test run) check that the hand-written encoder and
        // decoder agree: anything the decoder accepts must come back unchanged
        // (`docs/CODE_EFFICIENCY_AND_QUALITY.md` §5.2). Deliberately invalid values, which
        // tests encode to check they are refused, are skipped.
        #[cfg(debug_assertions)]
        if let Some(back) = Self::from_tagged_bytes(&out) {
            assert_eq!(&back, self, "WalRecord encoder and decoder disagree");
        }
        out
    }

    /// Parses [`WalRecord::to_tagged_bytes`].
    pub fn from_tagged_bytes(bytes: &[u8]) -> Option<Self> {
        Self::decode(*bytes.first()?, &bytes[1..])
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

    fn decode(tag: u8, bytes: &[u8]) -> Option<Self> {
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

#[inline]
pub(crate) const fn encoded_var_count_len(len: usize) -> usize {
    if len < 0xFF { 1 } else { 5 }
}

#[inline]
pub(crate) fn encode_var_count(out: &mut Vec<u8>, len: usize) {
    if len < 0xFF {
        out.push(len as u8);
    } else {
        out.push(0xFF);
        let n = u32::try_from(len).unwrap_or(u32::MAX);
        out.extend_from_slice(&n.to_le_bytes());
    }
}

#[inline]
pub(crate) fn decode_var_count(
    bytes: &[u8],
    pos: &mut usize,
    item_bytes: usize,
    max_items: usize,
) -> Option<usize> {
    let first = *bytes.get(*pos)?;
    *pos += 1;
    let count = if first < 0xFF {
        first as usize
    } else {
        let end = pos.checked_add(4)?;
        let raw = u32::from_le_bytes(bytes.get(*pos..end)?.try_into().ok()?) as usize;
        if raw < 0xFF {
            return None;
        }
        *pos = end;
        raw
    };
    let needed = count.checked_mul(item_bytes)?;
    let rem = bytes.len().checked_sub(*pos)?;
    if count > max_items || needed > rem {
        return None;
    }
    Some(count)
}

fn encode_book_orders(out: &mut Vec<u8>, orders: &[StoredOrder]) {
    encode_var_count(out, orders.len());
    for o in orders {
        out.extend_from_slice(o.order_id.as_bytes());
        out.extend_from_slice(&o.seq_priority.to_le_bytes());
        out.extend_from_slice(o.maker.as_bytes());
        out.extend_from_slice(o.asset_id.as_bytes());
        out.push(o.is_sell_asset as u8);
        out.extend_from_slice(&o.remaining_units.to_le_bytes());
        out.extend_from_slice(&o.price_bits_per_unit.to_le_bytes());
        out.extend_from_slice(&o.escrowed_xcr.bits().to_le_bytes());
        out.push(o.closed as u8);
    }
}

fn decode_book_orders(bytes: &[u8], pos: &mut usize) -> Option<Vec<StoredOrder>> {
    let count = decode_var_count(bytes, pos, 130, MAX_WAL_COLLECTION_ITEMS)?;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let order_id = Hash32::from_bytes(bytes[*pos..*pos + 32].try_into().ok()?);
        *pos += 32;
        let seq_priority = read_u64(bytes, *pos)?;
        *pos += 8;
        let maker = Address::from_bytes(bytes[*pos..*pos + 32].try_into().ok()?);
        *pos += 32;
        let asset_id = Hash32::from_bytes(bytes[*pos..*pos + 32].try_into().ok()?);
        *pos += 32;
        let is_sell_asset = bytes[*pos] != 0;
        *pos += 1;
        let remaining_units = read_u64(bytes, *pos)?;
        *pos += 8;
        let price_bits_per_unit = read_u64(bytes, *pos)?;
        *pos += 8;
        let escrowed_xcr = Amount::from_bits(read_u64(bytes, *pos)?);
        *pos += 8;
        let closed = bytes[*pos] != 0;
        *pos += 1;
        if !closed && remaining_units > 0 && price_bits_per_unit == 0 {
            return None;
        }
        if !closed && !is_sell_asset && remaining_units.checked_mul(price_bits_per_unit).is_none() {
            return None;
        }
        out.push(StoredOrder {
            order_id,
            seq_priority,
            maker,
            asset_id,
            is_sell_asset,
            remaining_units,
            price_bits_per_unit,
            escrowed_xcr,
            closed,
        });
    }
    Some(out)
}

fn encode_asset_updates(out: &mut Vec<u8>, updates: &[(Address, Hash32, u64)]) {
    encode_var_count(out, updates.len());
    for (owner, aid, units) in updates {
        out.extend_from_slice(owner.as_bytes());
        out.extend_from_slice(aid.as_bytes());
        out.extend_from_slice(&units.to_le_bytes());
    }
}

fn decode_asset_updates(bytes: &[u8], pos: &mut usize) -> Option<Vec<(Address, Hash32, u64)>> {
    let count = decode_var_count(bytes, pos, 72, MAX_WAL_COLLECTION_ITEMS)?;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let owner = Address::from_bytes(bytes[*pos..*pos + 32].try_into().ok()?);
        let aid = Hash32::from_bytes(bytes[*pos + 32..*pos + 64].try_into().ok()?);
        let units = read_u64(bytes, *pos + 64)?;
        out.push((owner, aid, units));
        *pos += 72;
    }
    Some(out)
}

fn encode_pocket_updates(out: &mut Vec<u8>, updates: &[(Address, Amount)]) {
    encode_var_count(out, updates.len());
    for (addr, bal) in updates {
        out.extend_from_slice(addr.as_bytes());
        out.extend_from_slice(&bal.bits().to_le_bytes());
    }
}

fn decode_pocket_updates(bytes: &[u8], pos: &mut usize) -> Option<Vec<(Address, Amount)>> {
    let count = decode_var_count(bytes, pos, 40, MAX_WAL_COLLECTION_ITEMS)?;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let addr = Address::from_bytes(bytes[*pos..*pos + 32].try_into().ok()?);
        let bal = Amount::from_bits(read_u64(bytes, *pos + 32)?);
        out.push((addr, bal));
        *pos += 40;
    }
    Some(out)
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

#[inline]
fn decode_utf8_str(bytes: &[u8], offset: usize, len: usize) -> Option<String> {
    std::str::from_utf8(bytes.get(offset..offset + len)?)
        .ok()
        .map(str::to_owned)
}

fn read_exact_or_torn(reader: &mut impl Read, mut dst: &mut [u8]) -> io::Result<bool> {
    while !dst.is_empty() {
        match reader.read(dst) {
            Ok(0) => return Ok(false),
            Ok(n) => dst = &mut dst[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

fn record_mac_16(seq: u64, tag: u8, payload: &[u8]) -> [u8; 16] {
    let h = domain_hash(
        "XCR.STORAGE.WAL_MAC.V1",
        &[&seq.to_le_bytes(), &[tag], payload],
    );
    let mut out = [0u8; 16];
    out.copy_from_slice(&h.0[..16]);
    out
}

const MAX_WAL_PAYLOAD_LEN: usize = 16 * 1024 * 1024;

/// Whether WAL record `tag` belonged to a kind of record that has been removed. Its number stays
/// reserved and is never given to a new record (`docs/UPGRADES.md` §8).
#[must_use]
pub const fn is_retired_wal_tag(tag: u8) -> bool {
    tag == TAG_RETIRED_SHIELDED_POOL
}

/// Whether this build has a decoder for WAL record `tag`. Tags are assigned in sequence, so this
/// is the range from the first tag to the newest one, less the retired ones; extend it when a tag
/// is added.
pub(crate) const fn is_known_wal_tag(tag: u8) -> bool {
    (matches!(tag, TAG_UPSERT_POCKET..=TAG_RECORD_SPENT_NULLIFIERS) && !is_retired_wal_tag(tag))
        || matches!(tag, 32..=34)
        || tag == offline_allowances::TAG_UPSERT_OFFLINE_ALLOWANCE
        || tag == TAG_UPSERT_CANCELLABLE_SEND
        || tag == TAG_UPSERT_LEGACY_STATE
        || tag == TAG_UPSERT_VAULT_STATE
        || tag == TAG_ARCHIVE
}

/// The error for a WAL frame whose MAC verifies but which this build cannot decode. Such a frame
/// was written whole, so it is never treated as a torn tail.
fn undecodable_wal_frame(wal_path: &Path, offset: u64, seq: u64, tag: u8) -> io::Error {
    let msg = if is_retired_wal_tag(tag) {
        format!(
            "WAL {} holds a record of a retired kind (seq {seq}, tag {tag}, byte offset {offset}): \
             the original RingCT shielded pool, which this version of Credits no longer has. The \
             practice network restarted without it, so this node's data folder must be reset: \
             validators run `XCR_RESET=1 scripts/redeploy-testnet-node.sh`; on other nodes, move \
             the data folder aside and start again. The file has been left untouched",
            wal_path.display()
        )
    } else if is_known_wal_tag(tag) {
        format!(
            "WAL {} holds an intact record (seq {seq}, tag {tag}, byte offset {offset}) whose \
             MAC verifies but whose payload does not decode; the file has been left untouched. \
             It may have been written by a newer version of Credits that changed this record, \
             in which case upgrade this node; otherwise the WAL is damaged",
            wal_path.display()
        )
    } else {
        format!(
            "WAL {} holds a record with unknown tag {tag} (seq {seq}, byte offset {offset}): it \
             was written by a newer version of Credits. Upgrade this node to that version or \
             later; the file has been left untouched",
            wal_path.display()
        )
    };
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StateRootCacheKey {
    latest_epoch: u64,
    circulating_supply_bits: u64,
    total_burned_bits: u64,
    tree_root: Hash32,
}

/// The error an append returns while [`PersistentLedger::check_only`] is running.
#[derive(Debug)]
struct CheckOnlyStop;

impl std::fmt::Display for CheckOnlyStop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the ledger is only being checked: nothing may be appended")
    }
}

impl std::error::Error for CheckOnlyStop {}

/// Whether `error` is an append refused because the ledger was only being checked
/// ([`PersistentLedger::check_only`]).
pub fn is_check_only_stop(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.is::<CheckOnlyStop>())
}

/// Crash-safe WAL-backed materialized state store for a Credits node.
pub struct PersistentLedger {
    wal_path: PathBuf,
    wal_file: File,
    write_buf: Vec<u8>,
    next_seq: u64,
    unflushed_count: usize,
    /// Set while a caller only wants to know whether an operation would change the ledger
    /// ([`Self::check_only`]): appends are refused, and counted.
    check_only_records: Option<usize>,
    /// The frames of the group being built ([`Self::begin_group`]), not yet written.
    group: Option<Vec<u8>>,
    /// The time last given to [`Self::prune_closed_contracts`].
    pruned_at_unix: u64,
    pub(crate) state_tree: RadixMerkleSet,
    cached_state_root: OnceLock<(StateRootCacheKey, Hash32)>,
    pockets_total_bits: u128,
    stealth_utxos_total_bits: u128,
    locked_contracts_total_bits: u128,
    open_script_vaults_count: u32,
    pub max_order_seq: u64,
    pub latest_epoch: EpochId,
    pub circulating_supply: Amount,
    pub total_burned: Amount,
    pub pockets: BTreeMap<Address, StoredPocket>,
    /// Published hybrid key bundles (D4), keyed by account. Each one hashes to the commitment in
    /// that account's `PublicKey`, so the state root already covers it.
    pub key_bundles: BTreeMap<Address, HybridKeyBundle>,
    pub stealth_utxos: BTreeMap<Address, Amount>,
    pub miner_balances: BTreeMap<Address, Amount>,
    pub vaults: BTreeMap<Address, VaultState>,
    pub htlcs: BTreeMap<Hash32, StoredHtlc>,
    pub pay_channels: BTreeMap<Hash32, StoredPayChannel>,
    pub script_vaults: BTreeMap<Hash32, StoredScriptVault>,
    pub session_states: BTreeMap<Hash32, StoredSessionState>,
    pub tokens: BTreeMap<Hash32, StoredToken>,
    pub asset_balances: BTreeMap<(Address, Hash32), u64>,
    pub group_pledges: BTreeMap<Hash32, StoredGroupPledge>,
    pub book_orders: BTreeMap<Hash32, StoredOrder>,
    pub handles: BTreeMap<String, StoredOnchainHandle>,
    pub lane_nonces: BTreeMap<(Address, u32), u64>,
    pub deeds: BTreeMap<Hash32, StoredDeed>,
    pub endorsements: BTreeMap<Hash32, StoredEndorsement>,
    pub polls: BTreeMap<Hash32, StoredPoll>,
    pub poll_delegations: BTreeMap<Address, Address>,
    pub deposit_filters: BTreeMap<Address, StoredDepositFilter>,
    /// Quantum-safe pool: encoded encrypted notes in tree order.
    pub pq_pool_notes: Vec<Vec<u8>>,
    /// Every note-tree root the pool has had (valid spend anchors).
    pub pq_pool_roots: BTreeSet<Hash32>,
    /// Total value held by the quantum-safe pool (the turnstile).
    pub pq_pool_balance: Amount,
    /// The note tree's current frontier (encoded `xcr_stark::pool::NoteFrontier`).
    pub pq_pool_frontier: Vec<u8>,
    pub liquidity_pools: BTreeMap<Hash32, StoredLiquidityPool>,
    pub amm_lp_shares: BTreeMap<(Address, Hash32), u64>,
    pub price_feeds: BTreeMap<String, BTreeMap<Address, (u64, u64)>>,
    pub free_transfers_used_today: BTreeMap<(Address, u64), u8>,
    pub held_payments: BTreeMap<Hash32, StoredHeldPayment>,
    pub drops: BTreeMap<Hash32, StoredDrop>,
    /// Offline allowances, open and recently closed (`offline_allowances`).
    pub offline_allowances: BTreeMap<Hash32, StoredOfflineAllowance>,
    /// Cancellable sends: pending ones, and closed ones until they are pruned.
    pub cancellable_sends: BTreeMap<Hash32, StoredCancellableSend>,
    /// Protocol-native Heartbeat Legacy Split states, keyed by owner account.
    pub legacy_states: BTreeMap<Address, StoredLegacyState>,
    pub(crate) finalized_legacy_owners: BTreeSet<Address>,
    /// Addresses with archived pockets not yet revived, each with its nonce floor (`archival`).
    pub(crate) archived_stubs: BTreeMap<Address, ArchivedPocketStub>,
    /// Archive roots that still have pockets to revive, with how many.
    pub(crate) archive_roots: BTreeMap<Hash32, u32>,
    archived_total_bits: u128,
    pub role_proxies: BTreeMap<(Address, Address), (PublicKey, u8)>,
    /// Registered vault guardian keys, by account (`guardian_and_family`).
    pub guardian_keys: BTreeMap<Address, StoredGuardianKey>,
    /// Owners' changes to limited keys' caps and end dates, by key.
    pub limited_key_limits: BTreeMap<Hash32, StoredLimitedKeyLimits>,
    /// Each limited key's latest payments, newest first (a query index, not state).
    pub limited_key_spends: BTreeMap<Hash32, std::collections::VecDeque<StoredLimitedKeySpend>>,
    pub spent_nullifiers: BTreeSet<Hash32>,
    pub finalized_txs: BTreeSet<Hash32>,
}

impl PersistentLedger {
    /// Opens or creates a WAL file at `wal_path`, replaying all verified frames and automatically
    /// truncating any trailing torn write at EOF.
    ///
    /// # Errors
    ///
    /// Besides I/O errors and a bad header, this returns [`io::ErrorKind::InvalidData`] when a
    /// frame's MAC verifies but this build cannot decode it: either its tag is unknown (the WAL
    /// was written by a newer version of Credits) or its payload does not parse. Such a frame was
    /// written whole, so the file is left exactly as it is rather than truncated.
    pub fn open(wal_path: impl AsRef<Path>) -> io::Result<Self> {
        let wal_path = wal_path.as_ref().to_path_buf();
        if let Some(parent) = wal_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        if wal_path.exists() {
            let _ = wal_scrub::verify_and_heal_wal_file(&wal_path);
        }

        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&wal_path)?;

        let file_len = file.metadata()?.len();
        file.seek(SeekFrom::Start(0))?;

        let mut ledger = Self {
            wal_path,
            wal_file: file,
            write_buf: Vec::with_capacity(512),
            next_seq: 1,
            unflushed_count: 0,
            check_only_records: None,
            group: None,
            pruned_at_unix: 0,
            state_tree: RadixMerkleSet::new(),
            cached_state_root: OnceLock::new(),
            pockets_total_bits: 0,
            stealth_utxos_total_bits: 0,
            locked_contracts_total_bits: 0,
            open_script_vaults_count: 0,
            max_order_seq: 0,
            latest_epoch: EpochId(0),
            circulating_supply: Amount::ZERO,
            total_burned: Amount::ZERO,
            pockets: BTreeMap::new(),
            key_bundles: BTreeMap::new(),
            stealth_utxos: BTreeMap::new(),
            miner_balances: BTreeMap::new(),
            vaults: BTreeMap::new(),
            htlcs: BTreeMap::new(),
            pay_channels: BTreeMap::new(),
            script_vaults: BTreeMap::new(),
            session_states: BTreeMap::new(),
            tokens: BTreeMap::new(),
            asset_balances: BTreeMap::new(),
            group_pledges: BTreeMap::new(),
            book_orders: BTreeMap::new(),
            handles: BTreeMap::new(),
            lane_nonces: BTreeMap::new(),
            deeds: BTreeMap::new(),
            endorsements: BTreeMap::new(),
            polls: BTreeMap::new(),
            poll_delegations: BTreeMap::new(),
            deposit_filters: BTreeMap::new(),
            pq_pool_notes: Vec::new(),
            pq_pool_roots: BTreeSet::new(),
            pq_pool_balance: Amount::ZERO,
            pq_pool_frontier: Vec::new(),
            liquidity_pools: BTreeMap::new(),
            amm_lp_shares: BTreeMap::new(),
            price_feeds: BTreeMap::new(),
            free_transfers_used_today: BTreeMap::new(),
            held_payments: BTreeMap::new(),
            drops: BTreeMap::new(),
            offline_allowances: BTreeMap::new(),
            cancellable_sends: BTreeMap::new(),
            legacy_states: BTreeMap::new(),
            finalized_legacy_owners: BTreeSet::new(),
            archived_stubs: BTreeMap::new(),
            archive_roots: BTreeMap::new(),
            archived_total_bits: 0,
            role_proxies: BTreeMap::new(),
            guardian_keys: BTreeMap::new(),
            limited_key_limits: BTreeMap::new(),
            limited_key_spends: BTreeMap::new(),
            spent_nullifiers: BTreeSet::new(),
            finalized_txs: BTreeSet::new(),
        };

        if file_len == 0 {
            ledger.wal_file.write_all(&WAL_MAGIC)?;
            ledger.wal_file.sync_data()?;
            return Ok(ledger);
        }

        if file_len < WAL_MAGIC.len() as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid XCRWAL01 header magic",
            ));
        }

        let mut valid_offset = 8u64;
        {
            let mut replay_file = ledger.wal_file.try_clone()?;
            replay_file.seek(SeekFrom::Start(0))?;
            let mut reader = BufReader::with_capacity(64 * 1024, &mut replay_file);
            let mut magic = [0u8; 8];
            if !read_exact_or_torn(&mut reader, &mut magic)? || magic != WAL_MAGIC {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid XCRWAL01 header magic",
                ));
            }

            let mut hdr = [0u8; 13];
            let mut mac = [0u8; 16];
            let mut payload_buf: Vec<u8> = Vec::with_capacity(512);

            while valid_offset < file_len {
                // Frame header: 8B seq + 4B len + 1B tag = 13B, plus payload, plus 16B MAC.
                if valid_offset.saturating_add(29) > file_len {
                    break; // Torn trailing frame header -> truncate cleanly
                }
                if !read_exact_or_torn(&mut reader, &mut hdr)? {
                    break;
                }
                let seq = u64::from_le_bytes(hdr[0..8].try_into().unwrap());
                let payload_len = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as usize;
                let tag = hdr[12];
                if payload_len > MAX_WAL_PAYLOAD_LEN {
                    break; // Untrusted / corrupted length -> truncate cleanly
                }
                let frame_len = 13u64 + (payload_len as u64) + 16u64;
                if valid_offset.saturating_add(frame_len) > file_len {
                    break; // Torn trailing payload -> truncate cleanly
                }
                payload_buf.resize(payload_len, 0);
                if !read_exact_or_torn(&mut reader, &mut payload_buf)? {
                    break;
                }
                if !read_exact_or_torn(&mut reader, &mut mac)? {
                    break;
                }
                if mac != record_mac_16(seq, tag, &payload_buf) {
                    break; // Corrupted trailing write -> truncate cleanly
                }
                // The MAC verifies, so this frame was written whole: it is not a torn tail and
                // must never be cut off. A record this build cannot read stops the node instead.
                let Some(record) = WalRecord::decode(tag, &payload_buf) else {
                    return Err(undecodable_wal_frame(
                        &ledger.wal_path,
                        valid_offset,
                        seq,
                        tag,
                    ));
                };
                ledger.apply_in_memory(record, false);
                ledger.next_seq = seq + 1;
                valid_offset += frame_len;
            }
        }

        ledger.recompute_state_tree();

        if valid_offset < file_len {
            ledger.wal_file.set_len(valid_offset)?;
        }
        ledger.wal_file.seek(SeekFrom::End(0))?;
        ledger.wal_file.sync_data()?;
        Ok(ledger)
    }

    /// Runs `operation` against the ledger without letting it change anything. The first
    /// record the operation tries to append stops it: the append fails with an error that
    /// [`is_check_only_stop`] recognises, which the operation is expected to pass up. Returns
    /// what the operation returned and whether it tried to append.
    ///
    /// Stopping at the first append matters: an operation that carried on would read the
    /// ledger back expecting to find what it had just written.
    pub fn check_only<T>(&mut self, operation: impl FnOnce(&mut Self) -> T) -> (T, bool) {
        let outer = self.check_only_records.replace(0);
        let out = operation(self);
        let stopped = self.check_only_records.take().unwrap_or(0);
        self.check_only_records = outer.map(|n| n + stopped);
        (out, stopped > 0)
    }

    /// Refuses an append while [`Self::check_only`] is running.
    fn stop_if_check_only(&mut self) -> io::Result<()> {
        match self.check_only_records.as_mut() {
            Some(stopped) => {
                *stopped += 1;
                Err(io::Error::other(CheckOnlyStop))
            }
            None => Ok(()),
        }
    }

    /// Starts a group: until [`Self::commit_group`], appended records change the ledger in
    /// memory at once but are written to the WAL together, in one write and one `fsync`. A
    /// node applies a seal this way (the operations it runs, what falls due, the payouts), so
    /// a seal costs one `fsync` however much it does, and a node that stops part-way through
    /// has written none of it.
    pub fn begin_group(&mut self) {
        debug_assert!(self.group.is_none(), "a group is already open");
        self.group.get_or_insert_with(Vec::new);
    }

    /// Writes the open group's records to the WAL and waits for them to reach the disk.
    pub fn commit_group(&mut self) -> io::Result<()> {
        let Some(frames) = self.group.take() else {
            return Ok(());
        };
        if frames.is_empty() {
            return Ok(());
        }
        self.wal_file.write_all(&frames)?;
        self.wal_file.sync_data()?;
        self.unflushed_count = 0;
        Ok(())
    }

    /// Appends `record` to the open group, if there is one. Returns its sequence number.
    fn append_to_group(&mut self, record: &WalRecord) -> Option<u64> {
        let frames = self.group.as_mut()?;
        let seq = self.next_seq;
        record.encode_frame_into(seq, frames);
        Some(seq)
    }

    /// Appends `record` to the WAL, waits for it to reach the disk (`fsync`), and updates the
    /// materialized state.
    pub fn append(&mut self, record: WalRecord) -> io::Result<u64> {
        self.stop_if_check_only()?;
        if let Some(seq) = self.append_to_group(&record) {
            self.apply_in_memory(record, true);
            self.next_seq += 1;
            return Ok(seq);
        }
        let seq = self.next_seq;
        self.write_buf.clear();
        record.encode_frame_into(seq, &mut self.write_buf);

        self.wal_file.write_all(&self.write_buf)?;
        self.wal_file.sync_data()?;
        self.unflushed_count = 0;

        self.apply_in_memory(record, true);
        self.next_seq += 1;
        Ok(seq)
    }

    /// Appends `record` to the OS kernel WAL buffer (`~5 us`) and updates materialized state
    /// immediately; pair with periodic `flush_wal()` for high-throughput group-commit `fsync`.
    pub fn append_nosync(&mut self, record: WalRecord) -> io::Result<u64> {
        self.stop_if_check_only()?;
        if let Some(seq) = self.append_to_group(&record) {
            self.apply_in_memory(record, true);
            self.next_seq += 1;
            return Ok(seq);
        }
        let seq = self.next_seq;
        self.write_buf.clear();
        record.encode_frame_into(seq, &mut self.write_buf);

        self.wal_file.write_all(&self.write_buf)?;
        self.unflushed_count += 1;

        self.apply_in_memory(record, true);
        self.next_seq += 1;
        Ok(seq)
    }

    /// Issues a single hardware `sync_data()` (`fsync`) if any group-commit records are buffered.
    pub fn flush_wal(&mut self) -> io::Result<()> {
        if self.unflushed_count > 0 {
            self.wal_file.sync_data()?;
            self.unflushed_count = 0;
        }
        Ok(())
    }

    /// Appends a batch of WAL records in a single buffered write + single `sync_data()` (`fsync`).
    pub fn append_batch(&mut self, records: Vec<WalRecord>) -> io::Result<()> {
        if records.is_empty() {
            return Ok(());
        }
        self.stop_if_check_only()?;
        if self.group.is_some() {
            for record in records {
                self.append_to_group(&record);
                self.apply_in_memory(record, true);
                self.next_seq += 1;
            }
            return Ok(());
        }
        self.write_buf.clear();
        let total_hint: usize = records.iter().map(|r| 29 + r.payload_size_hint()).sum();
        self.write_buf.reserve(total_hint);
        let mut seq = self.next_seq;
        for rec in &records {
            rec.encode_frame_into(seq, &mut self.write_buf);
            seq += 1;
        }
        self.wal_file.write_all(&self.write_buf)?;
        self.wal_file.sync_data()?;
        self.unflushed_count = 0;
        for rec in records {
            self.apply_in_memory(rec, true);
        }
        self.next_seq = seq;
        Ok(())
    }

    /// Atomically imports a verified catch-up snapshot streamed via `<1,200B` WAN sync chunks and
    /// persists it to `XCRWAL01` with a single `sync_all()`.
    #[allow(clippy::too_many_arguments)]
    pub fn import_synced_state(
        &mut self,
        latest_epoch: EpochId,
        circulating_supply: Amount,
        total_burned: Amount,
        pockets: BTreeMap<Address, StoredPocket>,
        stealth_utxos: BTreeMap<Address, Amount>,
        spent_nullifiers: BTreeSet<Hash32>,
        finalized_txs: BTreeSet<Hash32>,
    ) -> io::Result<()> {
        // Keep only key bundles that still match an imported account, and re-record them in the
        // rewritten WAL so they survive a restart.
        let retained_bundles: BTreeMap<Address, HybridKeyBundle> = self
            .key_bundles
            .iter()
            .filter(|(addr, bundle)| {
                pockets
                    .get(addr)
                    .is_some_and(|p| key_bundle_matches(&p.public_key, bundle))
            })
            .map(|(&addr, bundle)| (addr, bundle.clone()))
            .collect();
        let tmp_path = self.wal_path.with_extension("wal.sync.tmp");
        {
            let mut tmp = BufWriter::with_capacity(64 * 1024, File::create(&tmp_path)?);
            tmp.write_all(&WAL_MAGIC)?;
            let mut seq = 1u64;

            let minted_total = circulating_supply
                .checked_add(total_burned)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "synced circulating_supply + total_burned overflows Amount",
                    )
                })?;
            let epoch_rec = WalRecord::RecordEpochSettlement {
                epoch: latest_epoch,
                minted_emission: minted_total,
                worker_fees: Amount::ZERO,
                burned_fees: total_burned,
                payouts: Vec::new(),
            };
            write_buffered_frame(&mut tmp, &mut self.write_buf, seq, &epoch_rec)?;
            seq += 1;

            for (&address, stored) in &pockets {
                let rec = WalRecord::UpsertPocket {
                    address,
                    public_key: stored.public_key,
                    state: stored.state.clone(),
                };
                write_buffered_frame(&mut tmp, &mut self.write_buf, seq, &rec)?;
                seq += 1;
            }
            for (&address, bundle) in &retained_bundles {
                let rec = WalRecord::PublishKeyBundle {
                    address,
                    bundle: bundle.clone(),
                };
                write_buffered_frame(&mut tmp, &mut self.write_buf, seq, &rec)?;
                seq += 1;
            }

            let mut null_iter = spent_nullifiers.iter().copied();
            let mut tx_iter = finalized_txs.iter().copied();
            for (&recipient_stealth, &stealth_amount) in &stealth_utxos {
                let tx_id = tx_iter.next().unwrap_or_else(|| {
                    domain_hash("XCR.SYNC.UTXO_TX.V1", &[recipient_stealth.as_bytes()])
                });
                let rec = WalRecord::RecordFastFinality {
                    tx_id,
                    sender: Address::from_bytes([0u8; 32]),
                    new_nonce: 0,
                    new_balance: Amount::ZERO,
                    new_daily_spent: Amount::ZERO,
                    day_index: 0,
                    recipient_stealth,
                    stealth_amount,
                    fee_worker: Amount::ZERO,
                    fee_burned: Amount::ZERO,
                    nullifier: null_iter.next(),
                };
                write_buffered_frame(&mut tmp, &mut self.write_buf, seq, &rec)?;
                seq += 1;
            }
            for tx_id in tx_iter {
                let rec = WalRecord::RecordFastFinality {
                    tx_id,
                    sender: Address::from_bytes([0u8; 32]),
                    new_nonce: 0,
                    new_balance: Amount::ZERO,
                    new_daily_spent: Amount::ZERO,
                    day_index: 0,
                    recipient_stealth: Address::from_bytes([0u8; 32]),
                    stealth_amount: Amount::ZERO,
                    fee_worker: Amount::ZERO,
                    fee_burned: Amount::ZERO,
                    nullifier: null_iter.next(),
                };
                write_buffered_frame(&mut tmp, &mut self.write_buf, seq, &rec)?;
                seq += 1;
            }
            // Nullifiers left over once every payment record carries one (private-pool spends
            // and other contract nullifiers have no payment record of their own).
            let leftover: Vec<Hash32> = null_iter.collect();
            for chunk in leftover.chunks(MAX_NULLIFIERS_PER_RECORD) {
                let rec = WalRecord::RecordSpentNullifiers {
                    nullifiers: chunk.to_vec(),
                };
                write_buffered_frame(&mut tmp, &mut self.write_buf, seq, &rec)?;
                seq += 1;
            }
            tmp.flush()?;
            tmp.into_inner().map_err(|e| e.into_error())?.sync_all()?;
            self.next_seq = seq;
        }
        fs::rename(&tmp_path, &self.wal_path)?;
        // Reload from the file just written, so memory holds exactly what the log holds. The
        // rewritten log has no reward tallies or contract records (the caller appends the
        // peer's), and keeping the old in-memory copies let them drift from the disk: a joiner
        // that synced twice counted its tallies twice in memory and lost them on restart.
        let wal_path = self.wal_path.clone();
        *self = Self::open(wal_path)?;
        debug_assert_eq!(self.latest_epoch, latest_epoch);
        debug_assert_eq!(self.circulating_supply, circulating_supply);
        Ok(())
    }

    /// Atomically replaces this ledger's WAL with a pre-verified staging WAL (`staged_path`) and
    /// reloads in-memory state from it.
    pub fn adopt_staged_wal(&mut self, staged_path: &Path) -> io::Result<()> {
        fs::rename(staged_path, &self.wal_path)?;
        let wal_path = self.wal_path.clone();
        *self = Self::open(wal_path)?;
        Ok(())
    }

    /// Evicts settled/expired contract records (`closed orders`, `closed PayChans`, `spent
    /// ScriptVaults`, `finalized GroupPledges`, `0-unit AssetBalances`, and `settled HTLCs` past
    /// `htlc_preimage_grace_secs`) from hot RAM while preserving the exact 256-bit
    /// `state_merkle_root()` so validator memory remains strictly `O(currently open contracts)`.
    pub fn prune_closed_contracts(
        &mut self,
        now_unix: u64,
        htlc_preimage_grace_secs: u64,
    ) -> usize {
        self.pruned_at_unix = self.pruned_at_unix.max(now_unix);
        let mut evicted = 0usize;

        let before = self.htlcs.len();
        self.htlcs.retain(|_, h| {
            h.status == 0 || now_unix < h.expiry_unix.saturating_add(htlc_preimage_grace_secs)
        });
        evicted += before - self.htlcs.len();

        let before = self.pay_channels.len();
        // A closed channel or pledge stays a month past its end date: wallets can still show
        // how it ended, and its id cannot be opened again in that time.
        const CLOSED_KEPT_SECS: u64 = 30 * 86_400;
        self.pay_channels.retain(|_, ch| {
            !ch.closed || now_unix < ch.expiry_unix.saturating_add(CLOSED_KEPT_SECS)
        });
        evicted += before - self.pay_channels.len();

        let before = self.script_vaults.len();
        self.script_vaults.retain(|_, sv| !sv.spent);
        evicted += before - self.script_vaults.len();

        let before = self.asset_balances.len();
        self.asset_balances.retain(|_, &mut u| u > 0);
        evicted += before - self.asset_balances.len();

        let before = self.group_pledges.len();
        self.group_pledges.retain(|_, c| {
            c.status == 0 || now_unix < c.deadline_unix.saturating_add(CLOSED_KEPT_SECS)
        });
        evicted += before - self.group_pledges.len();

        let before = self.book_orders.len();
        let mut pruned_dex_escrow = 0u128;
        self.book_orders.retain(|_, o| {
            let keep = !o.closed && o.remaining_units > 0;
            if !keep && !o.closed {
                pruned_dex_escrow += o.escrowed_xcr.bits() as u128;
            }
            keep
        });
        self.locked_contracts_total_bits -= pruned_dex_escrow;
        let dex_evicted = before - self.book_orders.len();
        if dex_evicted > 0 {
            self.max_order_seq = self
                .book_orders
                .values()
                .map(|o| o.seq_priority)
                .max()
                .unwrap_or(0);
        }
        evicted += dex_evicted;

        let before = self.amm_lp_shares.len();
        self.amm_lp_shares.retain(|_, &mut s| s > 0);
        evicted += before - self.amm_lp_shares.len();

        let cur_day = now_unix / 86_400;
        let before = self.free_transfers_used_today.len();
        self.free_transfers_used_today
            .retain(|&(_, day), _| day >= cur_day);
        evicted += before - self.free_transfers_used_today.len();

        let before = self.held_payments.len();
        self.held_payments.retain(|_, c| !c.closed);
        evicted += before - self.held_payments.len();

        let before = self.drops.len();
        self.drops.retain(|_, rp| rp.remaining_claims > 0);
        evicted += before - self.drops.len();

        // Closed allowances stay a month for wallets checking on their payments.
        evicted += self.prune_offline_allowances(now_unix, 30 * 86_400);
        let before = self.cancellable_sends.len();
        self.cancellable_sends.retain(|_, s| s.is_pending());
        evicted += before - self.cancellable_sends.len();

        evicted
    }

    /// Atomically compacts the WAL into a minimal lossless checkpoint snapshot (`<wal>.tmp` -> rename)
    /// preserving the exact 256-bit `state_merkle_root()`, stealth UTXO set, nullifier set, and
    /// active open contracts while discarding all historical closed/settled contract frames.
    /// Every contract's state as WAL records (vaults, HTLCs, payment channels, script vaults,
    /// and, anchored to the already-spent transaction id `anchor`, sessions, assets, group_pledges,
    /// order book, handles, lanes, deeds, polls, the shielded pool, liquidity pools, prices, held payments
    /// and proxies). Applying them to a ledger that already has the accounts and nullifiers
    /// rebuilds the contract state exactly. WAL compaction writes them, and catch-up sync sends
    /// them to late-joining peers, so the two can't drift apart.
    pub fn contract_snapshot_records(&self, anchor: Option<Hash32>) -> Vec<WalRecord> {
        let mut out = Vec::new();
        for (&owner, vault) in &self.vaults {
            if vault.pending.is_empty() && vault.next_withdrawal_id == 1 {
                out.push(WalRecord::UpsertVault {
                    owner,
                    timelock_ms: vault.timelock_ms,
                    balance: vault.balance,
                    guardian_threshold: vault.guardian_threshold,
                    pq_guardian_root: vault.pq_guardian_root,
                });
            } else {
                out.push(WalRecord::UpsertVaultState {
                    tx_id: None,
                    owner,
                    vault: vault.clone(),
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                });
            }
        }
        for htlc in self.htlcs.values() {
            let rec = WalRecord::UpsertHtlc {
                htlc: htlc.clone(),
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            };
            out.push(rec);
        }
        for ch in self.pay_channels.values().filter(|c| !c.closed) {
            let rec = WalRecord::UpsertPayChan {
                channel: ch.clone(),
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            };
            out.push(rec);
        }
        for sv in self.script_vaults.values().filter(|v| !v.spent) {
            let rec = WalRecord::UpsertScriptVault {
                vault: sv.clone(),
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            };
            out.push(rec);
        }
        if let Some(anchor_tx) = anchor {
            for st in self.session_states.values() {
                let rec = WalRecord::UpsertSessionState {
                    tx_id: anchor_tx,
                    state: st.clone(),
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                };
                out.push(rec);
            }
            for a in self.tokens.values() {
                let rec = WalRecord::UpsertToken {
                    tx_id: anchor_tx,
                    asset: Some(a.clone()),
                    balance_updates: Vec::new(),
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                };
                out.push(rec);
            }
            let live_asset_bals: Vec<(Address, Hash32, u64)> = self
                .asset_balances
                .iter()
                .filter(|&(_, &u)| u > 0)
                .map(|(&(o, aid), &u)| (o, aid, u))
                .collect();
            for chunk in live_asset_bals.chunks(32) {
                let rec = WalRecord::UpsertToken {
                    tx_id: anchor_tx,
                    asset: None,
                    balance_updates: chunk.to_vec(),
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                };
                out.push(rec);
            }
            for c in self.group_pledges.values().filter(|c| c.status == 0) {
                let rec = WalRecord::UpsertGroupPledge {
                    tx_id: anchor_tx,
                    group_pledge: c.clone(),
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                };
                out.push(rec);
            }
            let live_orders: Vec<StoredOrder> = self
                .book_orders
                .values()
                .filter(|o| !o.closed && o.remaining_units > 0)
                .cloned()
                .collect();
            for chunk in live_orders.chunks(32) {
                let rec = WalRecord::UpsertOrderBook {
                    tx_id: anchor_tx,
                    order_updates: chunk.to_vec(),
                    asset_updates: Vec::new(),
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                };
                out.push(rec);
            }
            for h in self.handles.values() {
                let rec = WalRecord::UpsertHandle {
                    tx_id: anchor_tx,
                    handle: h.clone(),
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                };
                out.push(rec);
            }
            for (&(owner, lid), &lseq) in &self.lane_nonces {
                let rec = WalRecord::UpsertLaneOrBundle {
                    tx_id: anchor_tx,
                    lane_update: Some((owner, lid, lseq)),
                    order_updates: Vec::new(),
                    asset_updates: Vec::new(),
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                };
                out.push(rec);
            }
            for art in self.deeds.values() {
                let rec = WalRecord::UpsertDeedOrEndorsement {
                    tx_id: anchor_tx,
                    deed: Some(art.clone()),
                    endorsement: None,
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                };
                out.push(rec);
            }
            for att in self.endorsements.values() {
                let rec = WalRecord::UpsertDeedOrEndorsement {
                    tx_id: anchor_tx,
                    deed: None,
                    endorsement: Some(att.clone()),
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                };
                out.push(rec);
            }
            for prop in self.polls.values() {
                let rec = WalRecord::UpsertGovOrShield {
                    tx_id: anchor_tx,
                    poll: Some(prop.clone()),
                    delegate_update: None,
                    shield: None,
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                };
                out.push(rec);
            }
            for (&del, &delegate) in &self.poll_delegations {
                let rec = WalRecord::UpsertGovOrShield {
                    tx_id: anchor_tx,
                    poll: None,
                    delegate_update: Some((del, delegate)),
                    shield: None,
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                };
                out.push(rec);
            }
            for sh in self.deposit_filters.values() {
                let rec = WalRecord::UpsertGovOrShield {
                    tx_id: anchor_tx,
                    poll: None,
                    delegate_update: None,
                    shield: Some(sh.clone()),
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                };
                out.push(rec);
            }
            if !self.pq_pool_notes.is_empty()
                || !self.pq_pool_balance.is_zero()
                || !self.pq_pool_frontier.is_empty()
                || !self.pq_pool_roots.is_empty()
            {
                let roots: Vec<Hash32> = self.pq_pool_roots.iter().copied().collect();
                let note_chunks: Vec<&[Vec<u8>]> = self.pq_pool_notes.chunks(16).collect();
                let root_chunks: Vec<&[Hash32]> = roots.chunks(1024).collect();
                let records = note_chunks.len().max(root_chunks.len()).max(1);
                for i in 0..records {
                    let rec = WalRecord::UpsertPqPool {
                        tx_id: anchor_tx,
                        nullifiers: Vec::new(),
                        notes: note_chunks.get(i).map_or(Vec::new(), |c| c.to_vec()),
                        roots: root_chunks.get(i).map_or(Vec::new(), |c| c.to_vec()),
                        frontier: self.pq_pool_frontier.clone(),
                        new_pool_balance: self.pq_pool_balance,
                        pocket_updates: Vec::new(),
                        fee_burned: Amount::ZERO,
                    };
                    out.push(rec);
                }
            }
            for pool in self.liquidity_pools.values() {
                if pool.total_lp_shares > 0 || !pool.reserve_xcr.is_zero() || pool.reserve_asset > 0
                {
                    let rec = WalRecord::UpsertLiquidityPool {
                        tx_id: anchor_tx,
                        pool: Some(pool.clone()),
                        lp_updates: Vec::new(),
                        order_updates: Vec::new(),
                        asset_updates: Vec::new(),
                        pocket_updates: Vec::new(),
                        fee_burned: Amount::ZERO,
                    };
                    out.push(rec);
                }
            }
            let live_lp: Vec<(Address, Hash32, u64)> = self
                .amm_lp_shares
                .iter()
                .filter(|&(_, &s)| s > 0)
                .map(|(&(o, aid), &s)| (o, aid, s))
                .collect();
            for chunk in live_lp.chunks(32) {
                let rec = WalRecord::UpsertLiquidityPool {
                    tx_id: anchor_tx,
                    pool: None,
                    lp_updates: chunk.to_vec(),
                    order_updates: Vec::new(),
                    asset_updates: Vec::new(),
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                };
                out.push(rec);
            }
            for (feed, reps) in &self.price_feeds {
                for (&rep, &(price, ts)) in reps {
                    let rec = WalRecord::UpsertPriceOrFreeTransfer {
                        tx_id: anchor_tx,
                        oracle_report: Some((feed.clone(), rep, price, ts)),
                        free_slot: None,
                        pocket_updates: Vec::new(),
                        fee_burned: Amount::ZERO,
                    };
                    out.push(rec);
                }
            }
            for (&(snd, day), &used) in &self.free_transfers_used_today {
                let rec = WalRecord::UpsertPriceOrFreeTransfer {
                    tx_id: anchor_tx,
                    oracle_report: None,
                    free_slot: Some((snd, day, used)),
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                };
                out.push(rec);
            }
            for cl in self.held_payments.values().filter(|c| !c.closed) {
                let rec = WalRecord::UpsertHeldGiftOrBurn {
                    tx_id: anchor_tx,
                    held_payment: Some(cl.clone()),
                    drop_entry: None,
                    auto_onboard_pocket: None,
                    asset_supply_update: None,
                    asset_updates: Vec::new(),
                    pocket_updates: Vec::new(),
                    total_burned_delta: Amount::ZERO,
                };
                out.push(rec);
            }
            self.offline_allowance_snapshot(anchor_tx, &mut out);
            for rp in self.drops.values().filter(|r| r.remaining_claims > 0) {
                let rec = WalRecord::UpsertHeldGiftOrBurn {
                    tx_id: anchor_tx,
                    held_payment: None,
                    drop_entry: Some(rp.clone()),
                    auto_onboard_pocket: None,
                    asset_supply_update: None,
                    asset_updates: Vec::new(),
                    pocket_updates: Vec::new(),
                    total_burned_delta: Amount::ZERO,
                };
                out.push(rec);
            }
            for (&(owner, _), &(pk, role)) in &self.role_proxies {
                if role > 0 {
                    let rec = WalRecord::UpsertRestrictedKey {
                        tx_id: anchor_tx,
                        proxy_bind: Some((owner, pk, role)),
                        poll: None,
                        order_updates: Vec::new(),
                        asset_updates: Vec::new(),
                        pocket_updates: Vec::new(),
                        fee_burned: Amount::ZERO,
                    };
                    out.push(rec);
                }
            }
            out.extend(self.cancellable_send_snapshot(anchor_tx));
        }
        self.push_guardian_and_family_snapshot(anchor, &mut out);
        self.push_legacy_snapshot(&mut out);
        self.push_archive_snapshot(&mut out);

        out
    }

    pub fn compact_checkpoint(&mut self) -> io::Result<()> {
        debug_assert!(self.group.is_none(), "compaction inside a group");
        // Closed contracts go at the time the node last pruned them, which is a seal's time:
        // the node's own clock must not decide what the ledger holds.
        let _ = self.prune_closed_contracts(self.pruned_at_unix, 3_600);

        let anchor_tx = self
            .finalized_txs
            .iter()
            .find(|tx| self.spent_nullifiers.contains(tx))
            .copied()
            .or_else(|| self.spent_nullifiers.iter().next().copied());
        let tmp_path = self.wal_path.with_extension("wal.tmp");
        {
            let mut tmp = BufWriter::with_capacity(64 * 1024, File::create(&tmp_path)?);
            tmp.write_all(&WAL_MAGIC)?;
            let mut seq = 1u64;

            if self.latest_epoch.0 > 0
                || !self.circulating_supply.is_zero()
                || !self.total_burned.is_zero()
                || !self.miner_balances.is_empty()
            {
                let payouts: Vec<(Address, Amount)> = self
                    .miner_balances
                    .iter()
                    .map(|(&a, &amt)| (a, amt))
                    .collect();
                let rec = WalRecord::RecordEpochSettlement {
                    epoch: self.latest_epoch,
                    minted_emission: self.circulating_supply.saturating_add(self.total_burned),
                    worker_fees: Amount::ZERO,
                    burned_fees: self.total_burned,
                    payouts,
                };
                write_buffered_frame(&mut tmp, &mut self.write_buf, seq, &rec)?;
                seq += 1;
            }

            let mut utxo_iter = self.stealth_utxos.iter().map(|(&a, &amt)| (a, amt));
            let mut null_iter = self.spent_nullifiers.iter().copied();
            let mut tx_iter = self.finalized_txs.iter().copied();
            let mut synth_idx = 0u64;
            loop {
                let next_utxo = utxo_iter.next();
                let next_tx = tx_iter.next();
                if next_utxo.is_none() && next_tx.is_none() {
                    break;
                }
                let (recipient_stealth, stealth_amount) =
                    next_utxo.unwrap_or((Address::from_bytes([0u8; 32]), Amount::ZERO));
                let tx_id = next_tx.unwrap_or_else(|| {
                    synth_idx += 1;
                    domain_hash(
                        "XCR.COMPACT.SYNTH_TX.V1",
                        &[recipient_stealth.as_bytes(), &synth_idx.to_le_bytes()],
                    )
                });
                let rec = WalRecord::RecordFastFinality {
                    tx_id,
                    sender: Address::from_bytes([0u8; 32]),
                    new_nonce: 0,
                    new_balance: Amount::ZERO,
                    new_daily_spent: Amount::ZERO,
                    day_index: 0,
                    recipient_stealth,
                    stealth_amount,
                    fee_worker: Amount::ZERO,
                    fee_burned: Amount::ZERO,
                    nullifier: null_iter.next(),
                };
                write_buffered_frame(&mut tmp, &mut self.write_buf, seq, &rec)?;
                seq += 1;
            }
            let leftover_nullifiers: Vec<Hash32> = null_iter.collect();
            for chunk in leftover_nullifiers.chunks(MAX_NULLIFIERS_PER_RECORD) {
                let rec = WalRecord::RecordSpentNullifiers {
                    nullifiers: chunk.to_vec(),
                };
                write_buffered_frame(&mut tmp, &mut self.write_buf, seq, &rec)?;
                seq += 1;
            }

            for (&address, stored) in &self.pockets {
                let rec = WalRecord::UpsertPocket {
                    address,
                    public_key: stored.public_key,
                    state: stored.state.clone(),
                };
                write_buffered_frame(&mut tmp, &mut self.write_buf, seq, &rec)?;
                seq += 1;
            }
            for (&address, bundle) in &self.key_bundles {
                let rec = WalRecord::PublishKeyBundle {
                    address,
                    bundle: bundle.clone(),
                };
                write_buffered_frame(&mut tmp, &mut self.write_buf, seq, &rec)?;
                seq += 1;
            }
            for rec in self.contract_snapshot_records(anchor_tx) {
                write_buffered_frame(&mut tmp, &mut self.write_buf, seq, &rec)?;
                seq += 1;
            }

            tmp.flush()?;
            tmp.into_inner().map_err(|e| e.into_error())?.sync_all()?;
            self.next_seq = seq;
        }
        fs::rename(&tmp_path, &self.wal_path)?;
        let _ = wal_scrub::write_wal_parity_sidecar(&self.wal_path);
        self.wal_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.wal_path)?;
        self.wal_file.seek(SeekFrom::End(0))?;
        self.unflushed_count = 0;
        Ok(())
    }

    #[inline]
    pub(crate) fn mark_state_dirty(&mut self) {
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
    fn compute_state_merkle_root(&self) -> Hash32 {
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

    /// Returns the live count of unspent `CredScript` smart vaults in `O(1)`.
    #[inline]
    pub const fn open_script_vaults_count(&self) -> u32 {
        self.open_script_vaults_count
    }

    /// Takes `address` out of hot `pockets`, keeping the totals and (with `update_acc`) the
    /// state tree in step. Only archiving removes a pocket ([`Self::archive_pockets`]).
    pub(crate) fn remove_pocket_mem(
        &mut self,
        address: &Address,
        update_acc: bool,
    ) -> Option<StoredPocket> {
        let old = self.pockets.remove(address)?;
        self.pockets_total_bits -= old.state.balance.bits() as u128;
        if update_acc {
            self.state_tree.remove(&pocket_leaf_hash(
                address,
                old.state.balance,
                old.state.nonce,
            ));
        }
        Some(old)
    }

    fn recompute_state_tree(&mut self) {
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
            + self.legacy_states.len();
        let mut tree = RadixMerkleSet::with_capacity(approx_leaves);
        let mut pockets_bits = 0u128;
        let mut stealth_bits = 0u128;
        let mut locked_bits = self.pq_pool_balance.bits() as u128;
        let mut open_sv_count = 0u32;
        let mut max_order_seq = 0u64;

        for (addr, sp) in &self.pockets {
            pockets_bits += sp.state.balance.bits() as u128;
            tree.insert(pocket_leaf_hash(addr, sp.state.balance, sp.state.nonce));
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
        for (&(owner, del), &(pk, role)) in &self.role_proxies {
            if role > 0 {
                tree.insert(restricted_key_leaf_hash(&owner, &del, &pk, role));
            }
        }
        locked_bits += self.offline_allowances_into_tree(&mut tree);
        self.add_guardian_and_family_leaves(&mut tree);
        self.add_legacy_leaves(&mut tree);
        locked_bits += cancellable_sends::accumulate(&self.cancellable_sends, &mut tree);
        self.archived_total_bits = self.add_archive_leaves(&mut tree);
        self.state_tree = tree;
        self.pockets_total_bits = pockets_bits;
        self.stealth_utxos_total_bits = stealth_bits;
        self.locked_contracts_total_bits = locked_bits;
        self.open_script_vaults_count = open_sv_count;
        self.max_order_seq = max_order_seq;
    }

    /// Enforces a recipient's opt-in `DepositFilter` (`min_deposit` and sender allowlist).
    pub fn check_deposit_filter_allowed(
        &self,
        sender: &Address,
        recipient: &Address,
        amount: Amount,
    ) -> Result<(), &'static str> {
        if sender == recipient {
            return Ok(());
        }
        let Some(sh) = self.deposit_filters.get(recipient) else {
            return Ok(());
        };
        if sh.allowlist.contains(sender) {
            return Ok(());
        }
        if sh.strict_allowlist_only {
            return Err(xcr_types::DEPOSIT_FILTER_NOT_APPROVED);
        }
        if amount < sh.min_deposit {
            return Err(xcr_types::DEPOSIT_FILTER_BELOW_MINIMUM);
        }
        Ok(())
    }

    /// Computes exact 128-bit sum of all live user-held and contract-locked `XCR` bits for
    /// Delta-conservation check across every transaction (`O(1)`).
    #[inline]
    pub const fn total_live_accounted_bits(&self) -> u128 {
        self.pockets_total_bits
            + self.stealth_utxos_total_bits
            + self.locked_contracts_total_bits
            + self.archived_total_bits
    }

    /// Produces a live supply check: supply and contract conservation breakdown (`O(1)`).
    #[inline]
    pub fn supply_check_report(&self) -> SupplyCheckReport {
        SupplyCheckReport {
            pockets_total: Amount::from_bits(self.pockets_total_bits.min(u64::MAX as u128) as u64),
            stealth_utxos_total: Amount::from_bits(
                self.stealth_utxos_total_bits.min(u64::MAX as u128) as u64,
            ),
            locked_contracts_total: Amount::from_bits(
                self.locked_contracts_total_bits.min(u64::MAX as u128) as u64,
            ),
            archived_pockets_total: Amount::from_bits(
                self.archived_total_bits.min(u64::MAX as u128) as u64,
            ),
            circulating_supply: self.circulating_supply,
            total_burned: self.total_burned,
            delta_conservation_verified: true,
        }
    }

    /// The only place a pocket enters hot state. An address with archived pockets awaiting
    /// revival never gets a pocket below its archived nonce floor here, whoever creates it and
    /// for whatever reason (a payment in, a reward, a registration): starting it at `0` would
    /// let every payment its owner signed before the archive be replayed (`archival`).
    pub(crate) fn upsert_pocket_mem(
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
        let new_bal = stored.state.balance;
        let new_nonce = stored.state.nonce;
        let old = self.pockets.insert(address, stored);
        if let Some(ref old) = old {
            self.pockets_total_bits = self.pockets_total_bits - (old.state.balance.bits() as u128)
                + (new_bal.bits() as u128);
        } else {
            self.pockets_total_bits += new_bal.bits() as u128;
        }
        if update_acc {
            let old_h = old
                .as_ref()
                .map(|o| pocket_leaf_hash(&address, o.state.balance, o.state.nonce));
            let new_h = pocket_leaf_hash(&address, new_bal, new_nonce);
            self.state_tree.replace(old_h.as_ref(), Some(new_h));
        }
    }

    /// Updates a `Savings Vault` (`balance` + queued `pending` withdrawals) in memory while
    /// maintaining `locked_contracts_total_bits` and the [`RadixMerkleSet`] state commitment.
    pub fn set_vault_state(&mut self, owner: Address, vault: VaultState) {
        self.mark_state_dirty();
        self.upsert_vault_mem(owner, vault, true);
    }

    fn upsert_vault_mem(&mut self, owner: Address, vault: VaultState, update_acc: bool) {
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

    fn add_stealth_utxo_mem(&mut self, addr: Address, delta: Amount, update_acc: bool) {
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

    fn remove_stealth_utxo_mem(&mut self, addr: &Address, update_acc: bool) {
        if let Some(old_amt) = self.stealth_utxos.remove(addr) {
            self.stealth_utxos_total_bits -= old_amt.bits() as u128;
            if update_acc && !old_amt.is_zero() {
                self.state_tree.remove(&utxo_leaf_hash(addr, old_amt));
            }
        }
    }

    pub(crate) fn insert_nullifier_mem(&mut self, n: Hash32, update_acc: bool) {
        if self.spent_nullifiers.insert(n) && update_acc {
            self.state_tree.insert(null_leaf_hash(&n));
        }
    }

    /// `true` if `bundle` may be recorded for `address`: the account exists, is a hybrid account
    /// whose commitment `bundle` hashes to, and has no bundle on record yet.
    pub fn key_bundle_fits(&self, address: &Address, bundle: &HybridKeyBundle) -> bool {
        !self.key_bundles.contains_key(address)
            && self
                .pockets
                .get(address)
                .is_some_and(|p| key_bundle_matches(&p.public_key, bundle))
    }

    fn apply_in_memory(&mut self, record: WalRecord, update_acc: bool) {
        self.mark_state_dirty();
        match record {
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
            } => {
                if let Some(sp) = self.pockets.get_mut(&sender) {
                    let old_bal = sp.state.balance;
                    let old_nonce = sp.state.nonce;
                    sp.state.nonce = new_nonce;
                    sp.state.balance = new_balance;
                    sp.state.daily_spent = new_daily_spent;
                    sp.state.current_day = day_index;
                    self.pockets_total_bits = self.pockets_total_bits - (old_bal.bits() as u128)
                        + (new_balance.bits() as u128);
                    if update_acc {
                        let old_h = pocket_leaf_hash(&sender, old_bal, old_nonce);
                        let new_h = pocket_leaf_hash(&sender, sp.state.balance, sp.state.nonce);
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
                    self.touch_legacy_activity_mem(&sender, update_acc);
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
                    let nonce = sp.state.nonce;
                    sp.state.balance = new_pocket_balance;
                    self.pockets_total_bits = self.pockets_total_bits - (old_bal.bits() as u128)
                        + (new_pocket_balance.bits() as u128);
                    if update_acc {
                        let old_h = pocket_leaf_hash(&claimant_pocket, old_bal, nonce);
                        let new_h = pocket_leaf_hash(&claimant_pocket, new_pocket_balance, nonce);
                        self.state_tree.replace(Some(&old_h), Some(new_h));
                    }
                }
                self.circulating_supply = self
                    .circulating_supply
                    .checked_sub(fee_burned)
                    .unwrap_or(Amount::ZERO);
                self.total_burned = self.total_burned.saturating_add(fee_burned);
                self.insert_nullifier_mem(claim_nullifier, update_acc);
                self.touch_legacy_activity_mem(&claimant_pocket, update_acc);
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
            } => {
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
            WalRecord::UpsertLegacyState { owner, state } => {
                self.apply_legacy_state_mem(owner, state, update_acc);
            }
            WalRecord::Archive(rec) => self.apply_archive_mem(rec, update_acc),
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
            WalRecord::UpsertRestrictedKey {
                tx_id,
                proxy_bind,
                poll,
                order_updates,
                asset_updates,
                pocket_updates,
                fee_burned,
            } => {
                if let Some((owner, pk, role)) = proxy_bind {
                    let del = pk.to_address();
                    if role == 0 {
                        if let Some((old_pk, old_r)) = self.role_proxies.remove(&(owner, del))
                            && update_acc
                            && old_r > 0
                        {
                            self.state_tree
                                .remove(&restricted_key_leaf_hash(&owner, &del, &old_pk, old_r));
                        }
                    } else {
                        let old = self.role_proxies.insert((owner, del), (pk, role));
                        if update_acc {
                            let old_h = old.filter(|&(_, r)| r > 0).map(|(old_pk, r)| {
                                restricted_key_leaf_hash(&owner, &del, &old_pk, r)
                            });
                            let new_h = restricted_key_leaf_hash(&owner, &del, &pk, role);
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

    fn apply_dex_and_asset_updates(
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

    fn apply_pocket_and_burn_updates(
        &mut self,
        pocket_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
        update_acc: bool,
    ) {
        for (addr, new_bal) in pocket_updates {
            if let Some(sp) = self.pockets.get_mut(&addr) {
                let old_bal = sp.state.balance;
                let nonce = sp.state.nonce;
                sp.state.balance = new_bal;
                self.pockets_total_bits =
                    self.pockets_total_bits - (old_bal.bits() as u128) + (new_bal.bits() as u128);
                if update_acc {
                    let old_p = pocket_leaf_hash(&addr, old_bal, nonce);
                    let new_p = pocket_leaf_hash(&addr, new_bal, nonce);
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

#[inline]
fn script_vault_leaf_hash(sv: &StoredScriptVault) -> Hash32 {
    domain_hash(
        "XCR.STATE.SCRIPT_VAULT.V1",
        &[
            sv.vault_id.as_bytes(),
            sv.depositor.as_bytes(),
            &sv.amount.bits().to_le_bytes(),
            sv.script_hash.as_bytes(),
        ],
    )
}

#[inline]
fn session_state_leaf_hash(s: &StoredSessionState) -> Hash32 {
    domain_hash(
        "XCR.STATE.SESSION_STATE.V1",
        &[
            s.session_id.as_bytes(),
            &s.cumulative_spent.bits().to_le_bytes(),
            &[u8::from(s.revoked)],
        ],
    )
}

#[inline]
fn token_leaf_hash(t: &StoredToken) -> Hash32 {
    let ticker_len = u32::try_from(t.ticker.len()).unwrap_or(u32::MAX);
    domain_hash(
        "XCR.STATE.TOKEN_DEF.V1",
        &[
            t.asset_id.as_bytes(),
            t.issuer.as_bytes(),
            &ticker_len.to_le_bytes(),
            t.ticker.as_bytes(),
            &t.total_supply.to_le_bytes(),
            &[t.decimals],
        ],
    )
}

#[inline]
fn asset_bal_leaf_hash(owner: &Address, asset_id: &Hash32, units: u64) -> Hash32 {
    domain_hash(
        "XCR.STATE.TOKEN_BAL.V1",
        &[owner.as_bytes(), asset_id.as_bytes(), &units.to_le_bytes()],
    )
}

fn group_pledge_leaf_hash(c: &StoredGroupPledge) -> Hash32 {
    let title_len = u32::try_from(c.title.len()).unwrap_or(u32::MAX);
    let pledge_count = u32::try_from(c.pledges.len()).unwrap_or(u32::MAX);
    let mut pledges_buf = Vec::with_capacity(4 + c.pledges.len() * 40);
    pledges_buf.extend_from_slice(&pledge_count.to_le_bytes());
    for (addr, amt) in &c.pledges {
        pledges_buf.extend_from_slice(addr.as_bytes());
        pledges_buf.extend_from_slice(&amt.bits().to_le_bytes());
    }
    domain_hash(
        "XCR.STATE.GROUP_PLEDGE.V1",
        &[
            c.group_pledge_id.as_bytes(),
            c.creator.as_bytes(),
            c.beneficiary.as_bytes(),
            &title_len.to_le_bytes(),
            c.title.as_bytes(),
            &c.goal_amount.bits().to_le_bytes(),
            &c.deadline_unix.to_le_bytes(),
            &pledges_buf,
        ],
    )
}

#[inline]
fn order_leaf_hash(o: &StoredOrder) -> Hash32 {
    domain_hash(
        "XCR.STATE.ORDER.V1",
        &[
            o.order_id.as_bytes(),
            &o.seq_priority.to_le_bytes(),
            o.maker.as_bytes(),
            o.asset_id.as_bytes(),
            &[u8::from(o.is_sell_asset)],
            &o.remaining_units.to_le_bytes(),
            &o.price_bits_per_unit.to_le_bytes(),
            &o.escrowed_xcr.bits().to_le_bytes(),
        ],
    )
}

#[inline]
fn handle_leaf_hash(h: &StoredOnchainHandle) -> Hash32 {
    let name_len = u32::try_from(h.name.len()).unwrap_or(u32::MAX);
    let uri_len = u32::try_from(h.stealth_uri.len()).unwrap_or(u32::MAX);
    domain_hash(
        "XCR.STATE.HANDLE.V1",
        &[
            &name_len.to_le_bytes(),
            h.name.as_bytes(),
            h.owner.as_bytes(),
            &[h.owner_pubkey.scheme as u8],
            h.owner_pubkey.merkle_root.as_bytes(),
            &uri_len.to_le_bytes(),
            h.stealth_uri.as_bytes(),
            &h.registered_epoch.to_le_bytes(),
        ],
    )
}

#[inline]
fn lane_leaf_hash(owner: &Address, lane_id: u32, seq: u64) -> Hash32 {
    domain_hash(
        "XCR.STATE.LANE.V1",
        &[owner.as_bytes(), &lane_id.to_le_bytes(), &seq.to_le_bytes()],
    )
}

#[inline]
fn deed_leaf_hash(d: &StoredDeed) -> Hash32 {
    let col_len = u32::try_from(d.collection.len()).unwrap_or(u32::MAX);
    let title_len = u32::try_from(d.title.len()).unwrap_or(u32::MAX);
    domain_hash(
        "XCR.STATE.DEED.V1",
        &[
            d.deed_id.as_bytes(),
            d.issuer.as_bytes(),
            d.owner.as_bytes(),
            &col_len.to_le_bytes(),
            d.collection.as_bytes(),
            &title_len.to_le_bytes(),
            d.title.as_bytes(),
            d.content_hash.as_bytes(),
        ],
    )
}

#[inline]
fn endorsement_leaf_hash(e: &StoredEndorsement) -> Hash32 {
    let schema_len = u32::try_from(e.schema.len()).unwrap_or(u32::MAX);
    domain_hash(
        "XCR.STATE.ENDORSEMENT.V1",
        &[
            e.endorsement_id.as_bytes(),
            e.endorser.as_bytes(),
            e.subject.as_bytes(),
            &schema_len.to_le_bytes(),
            e.schema.as_bytes(),
            e.claim_commitment.as_bytes(),
            &e.expiry_unix.to_le_bytes(),
            &[u8::from(e.revoked)],
        ],
    )
}

fn poll_leaf_hash(p: &StoredPoll) -> Hash32 {
    let title_len = u32::try_from(p.title.len()).unwrap_or(u32::MAX);
    let key_len = u32::try_from(p.param_key.len()).unwrap_or(u32::MAX);
    let vote_count = u32::try_from(p.votes.len()).unwrap_or(u32::MAX);
    let mut votes_buf = Vec::with_capacity(4 + p.votes.len() * 33);
    votes_buf.extend_from_slice(&vote_count.to_le_bytes());
    for (voter, choice) in &p.votes {
        votes_buf.extend_from_slice(voter.as_bytes());
        votes_buf.push(*choice);
    }
    domain_hash(
        "XCR.STATE.POLL.V1",
        &[
            p.poll_id.as_bytes(),
            p.proposer.as_bytes(),
            &title_len.to_le_bytes(),
            p.title.as_bytes(),
            &key_len.to_le_bytes(),
            p.param_key.as_bytes(),
            &p.param_value.to_le_bytes(),
            &p.deadline_unix.to_le_bytes(),
            &votes_buf,
        ],
    )
}

#[inline]
fn delegate_leaf_hash(delegator: &Address, delegate: &Address) -> Hash32 {
    domain_hash(
        "XCR.STATE.POLL_DELEGATE.V1",
        &[delegator.as_bytes(), delegate.as_bytes()],
    )
}

fn shield_leaf_hash(sh: &StoredDepositFilter) -> Hash32 {
    let count = u32::try_from(sh.allowlist.len()).unwrap_or(u32::MAX);
    let mut allow_buf = Vec::with_capacity(4 + sh.allowlist.len() * 32);
    allow_buf.extend_from_slice(&count.to_le_bytes());
    for addr in &sh.allowlist {
        allow_buf.extend_from_slice(addr.as_bytes());
    }
    domain_hash(
        "XCR.STATE.SHIELD.V1",
        &[
            sh.owner.as_bytes(),
            &sh.min_deposit.bits().to_le_bytes(),
            &[u8::from(sh.strict_allowlist_only)],
            &allow_buf,
        ],
    )
}

/// The key a quantum-safe pool nullifier is stored under in `spent_nullifiers` (its own
/// domain, so it can never collide with a transaction id).
pub fn pq_nullifier_key(nf: &[u8; 32]) -> Hash32 {
    domain_hash("XCR.POOL.NULLIFIER.KEY.V1", &[nf])
}

fn pq_note_leaf_hash(idx: u64, note: &[u8]) -> Hash32 {
    domain_hash("XCR.STATE.PQ_NOTE.V2", &[&idx.to_le_bytes(), note])
}

#[inline]
fn pq_root_leaf_hash(root: &Hash32) -> Hash32 {
    domain_hash("XCR.STATE.PQ_ROOT.V1", &[root.as_bytes()])
}

#[inline]
fn pq_frontier_leaf_hash(frontier: &[u8]) -> Hash32 {
    domain_hash("XCR.STATE.PQ_FRONTIER.V1", &[frontier])
}

fn pq_bal_leaf_hash(bal: Amount) -> Hash32 {
    domain_hash("XCR.STATE.PQ_BAL.V1", &[&bal.bits().to_le_bytes()])
}

#[inline]
fn amm_pool_leaf_hash(p: &StoredLiquidityPool) -> Hash32 {
    domain_hash(
        "XCR.STATE.LIQUIDITY_POOL.V1",
        &[
            p.asset_id.as_bytes(),
            &p.reserve_xcr.bits().to_le_bytes(),
            &p.reserve_asset.to_le_bytes(),
            &p.total_lp_shares.to_le_bytes(),
        ],
    )
}

#[inline]
fn amm_lp_leaf_hash(owner: &Address, asset_id: &Hash32, shares: u64) -> Hash32 {
    domain_hash(
        "XCR.STATE.POOL_LP.V1",
        &[owner.as_bytes(), asset_id.as_bytes(), &shares.to_le_bytes()],
    )
}

#[inline]
fn price_feed_leaf_hash(feed: &str, reporter: &Address, price: u64, ts: u64) -> Hash32 {
    domain_hash(
        "XCR.STATE.PRICE_FEED.V1",
        &[
            feed.as_bytes(),
            reporter.as_bytes(),
            &price.to_le_bytes(),
            &ts.to_le_bytes(),
        ],
    )
}

#[inline]
fn held_payment_leaf_hash(cl: &StoredHeldPayment) -> Hash32 {
    domain_hash(
        "XCR.STATE.HELD_PAYMENT.V1",
        &[
            cl.claim_id.as_bytes(),
            cl.sender.as_bytes(),
            cl.recipient.as_bytes(),
            &cl.amount.bits().to_le_bytes(),
            &cl.expiry_unix.to_le_bytes(),
        ],
    )
}

fn drop_leaf_hash(rp: &StoredDrop) -> Hash32 {
    let count = u32::try_from(rp.claimants.len()).unwrap_or(u32::MAX);
    let mut claimants_buf = Vec::with_capacity(4 + rp.claimants.len() * 32);
    claimants_buf.extend_from_slice(&count.to_le_bytes());
    for addr in &rp.claimants {
        claimants_buf.extend_from_slice(addr.as_bytes());
    }
    domain_hash(
        "XCR.STATE.DROP.V1",
        &[
            rp.drop_id.as_bytes(),
            rp.creator.as_bytes(),
            &rp.each_amount.bits().to_le_bytes(),
            &rp.remaining_claims.to_le_bytes(),
            rp.secret_hash.as_bytes(),
            &rp.expiry_unix.to_le_bytes(),
            &claimants_buf,
        ],
    )
}

#[inline]
fn restricted_key_leaf_hash(
    owner: &Address,
    delegate: &Address,
    pk: &PublicKey,
    role: u8,
) -> Hash32 {
    domain_hash(
        "XCR.STATE.RESTRICTED_KEY.V1",
        &[
            owner.as_bytes(),
            delegate.as_bytes(),
            &[pk.scheme as u8],
            pk.merkle_root.as_bytes(),
            &[role],
        ],
    )
}

#[inline]
fn htlc_leaf_hash(h: &StoredHtlc) -> Hash32 {
    domain_hash(
        "XCR.STATE.HTLC_LEAF.V1",
        &[
            h.escrow_id.as_bytes(),
            h.sender.as_bytes(),
            h.recipient.as_bytes(),
            &h.amount.bits().to_le_bytes(),
            h.hashlock.as_bytes(),
            &h.expiry_unix.to_le_bytes(),
        ],
    )
}

#[inline]
fn paychan_leaf_hash(ch: &StoredPayChannel) -> Hash32 {
    domain_hash(
        "XCR.STATE.PAYCHAN_LEAF.V1",
        &[
            ch.channel_id.as_bytes(),
            ch.payer.as_bytes(),
            &[ch.payer_pubkey.scheme as u8],
            ch.payer_pubkey.merkle_root.as_bytes(),
            ch.payee.as_bytes(),
            &ch.deposit.bits().to_le_bytes(),
            &ch.expiry_unix.to_le_bytes(),
            &ch.settled_amount.bits().to_le_bytes(),
        ],
    )
}

#[inline]
fn pocket_leaf_hash(addr: &Address, balance: Amount, nonce: u64) -> Hash32 {
    domain_hash(
        "XCR.STATE.POCKET_LEAF.V2",
        &[
            addr.as_bytes(),
            &balance.bits().to_le_bytes(),
            &nonce.to_le_bytes(),
        ],
    )
}

#[inline]
fn utxo_leaf_hash(addr: &Address, amount: Amount) -> Hash32 {
    domain_hash(
        "XCR.STATE.UTXO_LEAF.V2",
        &[addr.as_bytes(), &amount.bits().to_le_bytes()],
    )
}

#[inline]
fn null_leaf_hash(n: &Hash32) -> Hash32 {
    domain_hash("XCR.STATE.NULL_LEAF.V2", &[n.as_bytes()])
}

#[inline]
fn vault_locked_bits(v: &VaultState) -> u128 {
    let pending_bits: u128 = v.pending.iter().map(|w| w.amount.bits() as u128).sum();
    (v.balance.bits() as u128) + pending_bits
}

fn vault_leaf_hash(owner: &Address, v: &VaultState) -> Hash32 {
    let mut pending_buf = Vec::with_capacity(v.pending.len() * 56);
    for w in &v.pending {
        pending_buf.extend_from_slice(&w.id.to_le_bytes());
        pending_buf.extend_from_slice(w.destination.as_bytes());
        pending_buf.extend_from_slice(&w.amount.bits().to_le_bytes());
        pending_buf.extend_from_slice(&w.unlock_at_ms.to_le_bytes());
    }
    domain_hash(
        "XCR.STATE.VAULT_LEAF.V1",
        &[
            owner.as_bytes(),
            &v.balance.bits().to_le_bytes(),
            &v.timelock_ms.to_le_bytes(),
            &[v.guardian_threshold],
            v.pq_guardian_root.as_bytes(),
            &v.next_withdrawal_id.to_le_bytes(),
            &pending_buf,
        ],
    )
}

fn write_buffered_frame<W: Write>(
    writer: &mut W,
    buf: &mut Vec<u8>,
    seq: u64,
    rec: &WalRecord,
) -> io::Result<()> {
    buf.clear();
    rec.encode_frame_into(seq, buf);
    writer.write_all(buf)
}

/// `true` if `bundle` is the key material committed to by the hybrid account key `public_key`.
fn key_bundle_matches(public_key: &PublicKey, bundle: &HybridKeyBundle) -> bool {
    public_key.scheme == SignatureScheme::HybridSchnorr25519MlDsa65
        && bundle.commitment() == public_key.merkle_root
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use xcr_crypto::Keypair;

    /// A catch-up import keeps every spent nullifier, even when there are more of them than
    /// payment records to carry them (private-pool spends have none), and keeps them after a
    /// restart: losing one would let a restarted joiner accept a double spend.
    #[test]
    fn catch_up_import_keeps_every_spent_nullifier() {
        let mut dir = env::temp_dir();
        dir.push(format!("xcr_wal_import_nf_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let wal_path = dir.join("credit.wal");
        let mut ledger = PersistentLedger::open(&wal_path).unwrap();
        // Tallies from before the import must not survive it in memory only.
        ledger
            .append(WalRecord::RecordEpochSettlement {
                epoch: EpochId(1),
                minted_emission: Amount::from_bits(10),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: vec![(Address::from_bytes([9; 32]), Amount::from_bits(10))],
            })
            .unwrap();
        let nullifiers: BTreeSet<Hash32> = (0..2_100u32)
            .map(|i| domain_hash("TEST.NF", &[&i.to_le_bytes()]))
            .collect();
        let txs: BTreeSet<Hash32> = [Hash32::from_bytes([1; 32])].into();
        ledger
            .import_synced_state(
                EpochId(4),
                Amount::from_credits(100).unwrap(),
                Amount::from_bits(5),
                BTreeMap::new(),
                BTreeMap::new(),
                nullifiers.clone(),
                txs.clone(),
            )
            .unwrap();
        assert_eq!(ledger.spent_nullifiers, nullifiers);
        assert_eq!(ledger.finalized_txs, txs);
        assert!(
            ledger.miner_balances.is_empty(),
            "memory matches the rewritten log"
        );
        let root = ledger.state_merkle_root();
        drop(ledger);
        let reopened = PersistentLedger::open(&wal_path).unwrap();
        assert_eq!(reopened.spent_nullifiers, nullifiers);
        assert_eq!(reopened.state_merkle_root(), root);

        let rec = WalRecord::RecordSpentNullifiers {
            nullifiers: nullifiers.iter().take(3).copied().collect(),
        };
        assert_eq!(
            WalRecord::from_tagged_bytes(&rec.to_tagged_bytes()),
            Some(rec)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn quantum_safe_pool_state_survives_replay_and_compaction() {
        let mut dir = env::temp_dir();
        dir.push(format!("xcr_wal_pq_pool_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let wal_path = dir.join("credit.wal");
        let kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x71; 32]);
        let nf = pq_nullifier_key(&[0x42; 32]);
        let notes: Vec<Vec<u8>> = (0..20u8).map(|i| vec![i; 1700]).collect();
        let roots: Vec<Hash32> = (0..20u8).map(|i| Hash32::from_bytes([i; 32])).collect();
        let snapshot = |l: &PersistentLedger| {
            (
                l.pq_pool_notes.clone(),
                l.pq_pool_roots.clone(),
                l.pq_pool_balance,
                l.spent_nullifiers.contains(&nf),
                l.pq_pool_frontier.clone(),
                l.state_merkle_root(),
            )
        };
        let before;
        {
            let mut ledger = PersistentLedger::open(&wal_path).unwrap();
            ledger
                .append(WalRecord::UpsertPocket {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    state: PocketState::new(Amount::from_credits(50).unwrap(), Amount::ZERO),
                })
                .unwrap();
            let root0 = ledger.state_merkle_root();
            // A deposit of 30 credits creating 20 notes, then a spend publishing a nullifier.
            ledger
                .append(WalRecord::UpsertPqPool {
                    tx_id: Hash32::from_bytes([1; 32]),
                    nullifiers: Vec::new(),
                    notes: notes.clone(),
                    roots: roots[..19].to_vec(),
                    frontier: vec![0xF1; 40],
                    new_pool_balance: Amount::from_credits(30).unwrap(),
                    pocket_updates: vec![(kp.address(), Amount::from_credits(20).unwrap())],
                    fee_burned: Amount::ZERO,
                })
                .unwrap();
            ledger
                .append(WalRecord::UpsertPqPool {
                    tx_id: Hash32::from_bytes([2; 32]),
                    nullifiers: vec![nf],
                    notes: Vec::new(),
                    roots: roots[19..].to_vec(),
                    frontier: Vec::new(),
                    new_pool_balance: Amount::from_credits(29).unwrap(),
                    pocket_updates: Vec::new(),
                    fee_burned: Amount::from_credits(1).unwrap(),
                })
                .unwrap();
            assert_ne!(ledger.state_merkle_root(), root0);
            assert_eq!(ledger.pq_pool_notes.len(), 20);
            assert!(
                ledger
                    .spent_nullifiers
                    .contains(&Hash32::from_bytes([2; 32]))
            );
            before = snapshot(&ledger);
        }
        // Replayed from the WAL...
        let mut ledger = PersistentLedger::open(&wal_path).unwrap();
        assert_eq!(snapshot(&ledger), before);
        // ...and rebuilt from a compacted WAL.
        ledger.compact_checkpoint().unwrap();
        assert_eq!(snapshot(&ledger), before);
        drop(ledger);
        let ledger = PersistentLedger::open(&wal_path).unwrap();
        assert_eq!(snapshot(&ledger), before);
        assert_eq!(ledger.pq_pool_roots.len(), 20);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hybrid_key_bundles_persist_survive_compaction_and_reject_mismatches() {
        let mut dir = env::temp_dir();
        dir.push(format!("xcr_wal_key_bundle_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let wal_path = dir.join("credit.wal");

        let alice = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x61; 32]);
        let bob = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x62; 32]);
        let pocket = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x63; 32]);
        let alice_bundle = alice.hybrid_key_bundle().unwrap().clone();
        let bob_bundle = bob.hybrid_key_bundle().unwrap().clone();
        let state = PocketState::new(Amount::from_credits(5).unwrap(), Amount::ZERO);

        let root_before;
        {
            let mut ledger = PersistentLedger::open(&wal_path).unwrap();
            // No account yet: a bundle can't be recorded.
            assert!(!ledger.key_bundle_fits(&alice.address(), &alice_bundle));
            for kp in [&alice, &pocket] {
                ledger
                    .append(WalRecord::UpsertPocket {
                        address: kp.address(),
                        public_key: kp.public_key(),
                        state: state.clone(),
                    })
                    .unwrap();
            }
            root_before = ledger.state_merkle_root();

            // Mismatched bundles are ignored even if they reach the WAL.
            assert!(!ledger.key_bundle_fits(&alice.address(), &bob_bundle));
            assert!(!ledger.key_bundle_fits(&pocket.address(), &alice_bundle));
            ledger
                .append(WalRecord::PublishKeyBundle {
                    address: alice.address(),
                    bundle: bob_bundle.clone(),
                })
                .unwrap();
            ledger
                .append(WalRecord::PublishKeyBundle {
                    address: pocket.address(),
                    bundle: alice_bundle.clone(),
                })
                .unwrap();
            assert!(ledger.key_bundles.is_empty());

            assert!(ledger.key_bundle_fits(&alice.address(), &alice_bundle));
            ledger
                .append(WalRecord::PublishKeyBundle {
                    address: alice.address(),
                    bundle: alice_bundle.clone(),
                })
                .unwrap();
            assert_eq!(
                ledger.key_bundles.get(&alice.address()),
                Some(&alice_bundle)
            );
            // Once recorded it is never replaced, and a second publish isn't needed.
            assert!(!ledger.key_bundle_fits(&alice.address(), &alice_bundle));
            // The bundle is already committed to by the account key: the state root is unchanged.
            assert_eq!(ledger.state_merkle_root(), root_before);
        }

        // Replayed from the WAL after a restart.
        {
            let mut ledger = PersistentLedger::open(&wal_path).unwrap();
            assert_eq!(ledger.key_bundles.len(), 1);
            assert_eq!(
                ledger.key_bundles.get(&alice.address()),
                Some(&alice_bundle)
            );
            ledger.compact_checkpoint().unwrap();
        }

        // ...and still there after compaction rewrote the WAL.
        let ledger = PersistentLedger::open(&wal_path).unwrap();
        assert_eq!(ledger.key_bundles.len(), 1);
        assert_eq!(
            ledger.key_bundles.get(&alice.address()),
            Some(&alice_bundle)
        );
        assert_eq!(ledger.state_merkle_root(), root_before);

        // Record encoding round-trips.
        let rec = WalRecord::PublishKeyBundle {
            address: alice.address(),
            bundle: alice_bundle,
        };
        let mut payload = Vec::new();
        let tag = rec.encode_payload_into(&mut payload);
        assert_eq!(payload.len(), rec.payload_size_hint());
        assert_eq!(WalRecord::decode(tag, &payload), Some(rec));
        assert_eq!(WalRecord::decode(tag, &payload[..payload.len() - 1]), None);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_persists_replays_and_recovers_from_torn_crash_write() {
        let mut dir = env::temp_dir();
        dir.push(format!("xcr_wal_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let wal_path = dir.join("credit.wal");

        let kp = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x21; 32]);
        let addr = kp.address();
        let expected_root;

        {
            let mut ledger = PersistentLedger::open(&wal_path).unwrap();
            ledger
                .append(WalRecord::RecordEpochSettlement {
                    epoch: EpochId(0),
                    minted_emission: Amount::from_credits(100).unwrap(),
                    worker_fees: Amount::ZERO,
                    burned_fees: Amount::ZERO,
                    payouts: vec![(addr, Amount::from_credits(100).unwrap())],
                })
                .unwrap();
            ledger
                .append(WalRecord::UpsertPocket {
                    address: addr,
                    public_key: kp.public_key(),
                    state: PocketState::new(
                        Amount::from_credits(80).unwrap(),
                        Amount::from_credits(25).unwrap(),
                    ),
                })
                .unwrap();
            ledger
                .append(WalRecord::RecordFastFinality {
                    tx_id: Hash32::from_bytes([0x99; 32]),
                    sender: addr,
                    new_nonce: 1,
                    new_balance: Amount::from_credits(75).unwrap(),
                    new_daily_spent: Amount::from_credits(5).unwrap(),
                    day_index: 1,
                    recipient_stealth: Address::from_bytes([0xaa; 32]),
                    stealth_amount: Amount::from_bits(4_999_500),
                    fee_worker: Amount::from_bits(350),
                    fee_burned: Amount::from_bits(150),
                    nullifier: Some(Hash32::from_bytes([0x77; 32])),
                })
                .unwrap();
            expected_root = ledger.state_merkle_root();
        }

        // Simulate power-loss torn write by appending 11 garbage bytes at EOF:
        {
            let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
            f.write_all(b"TORN_CRASH!").unwrap();
        }

        // Reopen: must truncate torn tail and reconstruct identical state + Merkle root!
        let recovered = PersistentLedger::open(&wal_path).unwrap();
        assert_eq!(recovered.state_merkle_root(), expected_root);
        assert_eq!(
            recovered.pockets[&addr].state.balance,
            Amount::from_credits(75).unwrap()
        );
        assert!(
            recovered
                .spent_nullifiers
                .contains(&Hash32::from_bytes([0x77; 32]))
        );

        let _ = fs::remove_dir_all(&dir);
    }

    /// Writes a small WAL at `wal_path` and returns its next sequence number and state root.
    fn write_small_wal(wal_path: &Path) -> (u64, Hash32) {
        let kp = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x5a; 32]);
        let mut ledger = PersistentLedger::open(wal_path).unwrap();
        ledger
            .append(WalRecord::RecordEpochSettlement {
                epoch: EpochId(0),
                minted_emission: Amount::from_credits(100).unwrap(),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: vec![(kp.address(), Amount::from_credits(100).unwrap())],
            })
            .unwrap();
        ledger
            .append(WalRecord::UpsertPocket {
                address: kp.address(),
                public_key: kp.public_key(),
                state: PocketState::new(
                    Amount::from_credits(80).unwrap(),
                    Amount::from_credits(25).unwrap(),
                ),
            })
            .unwrap();
        (ledger.next_seq, ledger.state_merkle_root())
    }

    /// One complete WAL frame with a correct MAC, whatever its tag and payload.
    fn raw_wal_frame(seq: u64, tag: u8, payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(29 + payload.len());
        frame.extend_from_slice(&seq.to_le_bytes());
        frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        frame.push(tag);
        frame.extend_from_slice(payload);
        frame.extend_from_slice(&record_mac_16(seq, tag, payload));
        frame
    }

    fn small_settlement(epoch: u64) -> WalRecord {
        WalRecord::RecordEpochSettlement {
            epoch: EpochId(epoch),
            minted_emission: Amount::from_credits(1).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        }
    }

    fn append_raw(wal_path: &Path, bytes: &[u8]) {
        let mut f = OpenOptions::new().append(true).open(wal_path).unwrap();
        f.write_all(bytes).unwrap();
    }

    #[test]
    fn wal_record_from_newer_version_fails_loudly_and_is_never_truncated() {
        let dir = env::temp_dir().join(format!("xcr_wal_newer_tag_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let wal_path = dir.join("credit.wal");
        let (next_seq, _) = write_small_wal(&wal_path);

        // A whole frame a newer build wrote, with a tag this build does not know, followed by
        // another valid frame: replay must stop with an error, not cut either of them off.
        assert!(!is_known_wal_tag(250));
        append_raw(&wal_path, &raw_wal_frame(next_seq, 250, b"from the future"));
        let mut tail = Vec::new();
        small_settlement(1).encode_frame_into(next_seq + 1, &mut tail);
        append_raw(&wal_path, &tail);
        let before = fs::read(&wal_path).unwrap();

        for _ in 0..2 {
            let err = PersistentLedger::open(&wal_path)
                .err()
                .expect("open must fail");
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            let msg = err.to_string();
            assert!(msg.contains("unknown tag 250"), "{msg}");
            assert!(msg.contains("newer version of Credits"), "{msg}");
            assert!(msg.contains("Upgrade this node"), "{msg}");
            assert_eq!(
                fs::read(&wal_path).unwrap(),
                before,
                "WAL must be untouched"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_record_of_the_retired_original_pool_says_to_reset_the_data_folder() {
        let dir = env::temp_dir().join(format!("xcr_wal_retired_tag_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let wal_path = dir.join("credit.wal");
        let (next_seq, _) = write_small_wal(&wal_path);

        // An `UpsertShieldedPool` frame that a build from before the pool's removal wrote.
        assert!(is_retired_wal_tag(TAG_RETIRED_SHIELDED_POOL));
        assert!(!is_known_wal_tag(TAG_RETIRED_SHIELDED_POOL));
        let mut payload = vec![0x17; 32];
        payload.extend_from_slice(&[0, 0]);
        payload.extend_from_slice(&[0; 16]);
        payload.extend_from_slice(&0u32.to_le_bytes());
        append_raw(
            &wal_path,
            &raw_wal_frame(next_seq, TAG_RETIRED_SHIELDED_POOL, &payload),
        );
        let before = fs::read(&wal_path).unwrap();

        let err = PersistentLedger::open(&wal_path)
            .err()
            .expect("open must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let msg = err.to_string();
        assert!(msg.contains("retired kind"), "{msg}");
        assert!(msg.contains("tag 18"), "{msg}");
        assert!(msg.contains("data folder must be reset"), "{msg}");
        assert!(!msg.contains("newer version"), "{msg}");
        assert_eq!(
            fs::read(&wal_path).unwrap(),
            before,
            "WAL must be untouched"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_known_tag_that_fails_to_decode_is_not_treated_as_a_torn_tail() {
        let dir = env::temp_dir().join(format!("xcr_wal_bad_payload_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let wal_path = dir.join("credit.wal");
        let (next_seq, _) = write_small_wal(&wal_path);

        // Known tag, correct MAC, payload the decoder refuses.
        append_raw(
            &wal_path,
            &raw_wal_frame(next_seq, TAG_UPSERT_POCKET, &[1, 2, 3]),
        );
        let before = fs::read(&wal_path).unwrap();

        let err = PersistentLedger::open(&wal_path)
            .err()
            .expect("open must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let msg = err.to_string();
        assert!(msg.contains(&format!("tag {TAG_UPSERT_POCKET}")), "{msg}");
        assert!(msg.contains("does not decode"), "{msg}");
        assert_eq!(
            fs::read(&wal_path).unwrap(),
            before,
            "WAL must be untouched"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_torn_or_corrupt_tail_is_still_truncated() {
        let dir = env::temp_dir().join(format!("xcr_wal_torn_tail_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let wal_path = dir.join("credit.wal");
        let (next_seq, root) = write_small_wal(&wal_path);
        let good_len = fs::metadata(&wal_path).unwrap().len();

        let mut frame = Vec::new();
        small_settlement(1).encode_frame_into(next_seq, &mut frame);
        // An unknown tag whose MAC does not verify is corruption, not a newer record.
        let mut bad_mac = raw_wal_frame(next_seq, 250, b"garbled");
        *bad_mac.last_mut().unwrap() ^= 0xff;
        // A frame claiming an impossible length.
        let mut bad_len = frame.clone();
        bad_len[8..12].copy_from_slice(&u32::MAX.to_le_bytes());

        let tails: [&[u8]; 4] = [
            &frame[..frame.len() - 1], // payload/MAC cut short by a crash
            &frame[..20],              // header cut short
            &bad_mac,
            &bad_len,
        ];
        for tail in tails {
            append_raw(&wal_path, tail);
            assert!(fs::metadata(&wal_path).unwrap().len() > good_len);
            let ledger = PersistentLedger::open(&wal_path).unwrap();
            assert_eq!(ledger.state_merkle_root(), root);
            assert_eq!(ledger.next_seq, next_seq);
            drop(ledger);
            assert_eq!(fs::metadata(&wal_path).unwrap().len(), good_len);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_compact_checkpoint_preserves_exact_state_root_and_shrinks_file() {
        let mut dir = env::temp_dir();
        dir.push(format!("xcr_wal_compact_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let wal_path = dir.join("credit.wal");

        let kp = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x42; 32]);
        let addr = kp.address();
        let stealth_dest = Address::from_bytes([0xbb; 32]);

        let mut ledger = PersistentLedger::open(&wal_path).unwrap();
        for ep in 0..40u64 {
            ledger
                .append_nosync(WalRecord::RecordEpochSettlement {
                    epoch: EpochId(ep),
                    minted_emission: Amount::from_credits(100).unwrap(),
                    worker_fees: Amount::ZERO,
                    burned_fees: Amount::ZERO,
                    payouts: vec![(addr, Amount::from_credits(100).unwrap())],
                })
                .unwrap();
            let mut st = PocketState::new(
                Amount::from_credits((ep + 1) * 100).unwrap(),
                Amount::from_credits(250).unwrap(),
            );
            st.nonce = ep;
            ledger
                .append_nosync(WalRecord::UpsertPocket {
                    address: addr,
                    public_key: kp.public_key(),
                    state: st,
                })
                .unwrap();
        }
        for i in 0..25u64 {
            let tx_id = domain_hash("XCR.TEST.TX", &[&i.to_le_bytes()]);
            let nullifier = if i % 2 == 0 {
                Some(domain_hash("XCR.TEST.NULL", &[&i.to_le_bytes()]))
            } else {
                None
            };
            ledger
                .append_nosync(WalRecord::RecordFastFinality {
                    tx_id,
                    sender: addr,
                    new_nonce: 40 + i + 1,
                    new_balance: Amount::from_credits(3_900).unwrap(),
                    new_daily_spent: Amount::from_credits(1).unwrap(),
                    day_index: 1,
                    recipient_stealth: stealth_dest,
                    stealth_amount: Amount::from_bits(10_000),
                    fee_worker: Amount::from_bits(350),
                    fee_burned: Amount::from_bits(150),
                    nullifier,
                })
                .unwrap();
        }
        ledger.flush_wal().unwrap();

        let before_bytes = fs::metadata(&wal_path).unwrap().len();
        let before_root = ledger.state_merkle_root();
        let before_supply = ledger.circulating_supply;
        let before_burned = ledger.total_burned;
        let before_tx_count = ledger.finalized_txs.len();

        ledger.compact_checkpoint().unwrap();
        let after_bytes = fs::metadata(&wal_path).unwrap().len();
        assert!(
            after_bytes < before_bytes,
            "expected compacted WAL ({after_bytes} B) < uncompacted WAL ({before_bytes} B)"
        );

        drop(ledger);
        let reopened = PersistentLedger::open(&wal_path).unwrap();
        assert_eq!(reopened.state_merkle_root(), before_root);
        assert_eq!(reopened.circulating_supply, before_supply);
        assert_eq!(reopened.total_burned, before_burned);
        assert_eq!(reopened.finalized_txs.len(), before_tx_count);
        assert_eq!(reopened.latest_epoch, EpochId(39));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn closed_htlcs_book_orders_and_group_pledges_prune_with_identical_state_root() {
        let mut dir = env::temp_dir();
        dir.push(format!("xcr_wal_prune_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let wal_path = dir.join("prune.wal");

        let kp = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x44; 32]);
        let addr = kp.address();
        let mut ledger = PersistentLedger::open(&wal_path).unwrap();
        ledger
            .append(WalRecord::UpsertPocket {
                address: addr,
                public_key: kp.public_key(),
                state: PocketState::new(
                    Amount::from_credits(100).unwrap(),
                    Amount::from_credits(100).unwrap(),
                ),
            })
            .unwrap();

        // Add 1 settled HTLC, 1 closed DEX order, 1 open DEX order, and 1 finalized GroupPledge:
        let h_id = Hash32::from_bytes([0x11; 32]);
        ledger
            .append(WalRecord::UpsertHtlc {
                htlc: StoredHtlc {
                    escrow_id: h_id,
                    sender: addr,
                    recipient: addr,
                    amount: Amount::from_credits(5).unwrap(),
                    hashlock: Hash32::from_bytes([0x22; 32]),
                    expiry_unix: 1_000,
                    status: 1,
                    revealed_preimage: Some([0x33; 32]),
                },
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })
            .unwrap();

        let closed_ord = StoredOrder {
            order_id: Hash32::from_bytes([0x44; 32]),
            seq_priority: 1,
            maker: addr,
            asset_id: Hash32::from_bytes([0x55; 32]),
            is_sell_asset: false,
            remaining_units: 0,
            price_bits_per_unit: 10_000,
            escrowed_xcr: Amount::ZERO,
            closed: true,
        };
        let open_ord = StoredOrder {
            order_id: Hash32::from_bytes([0x66; 32]),
            seq_priority: 2,
            maker: addr,
            asset_id: Hash32::from_bytes([0x55; 32]),
            is_sell_asset: false,
            remaining_units: 25,
            price_bits_per_unit: 10_000,
            escrowed_xcr: Amount::from_bits(250_000),
            closed: false,
        };
        ledger
            .append(WalRecord::UpsertOrderBook {
                tx_id: Hash32::from_bytes([0x77; 32]),
                order_updates: vec![closed_ord, open_ord],
                asset_updates: vec![(addr, Hash32::from_bytes([0x55; 32]), 0)],
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })
            .unwrap();

        ledger
            .append(WalRecord::UpsertGroupPledge {
                tx_id: Hash32::from_bytes([0x88; 32]),
                group_pledge: StoredGroupPledge {
                    group_pledge_id: Hash32::from_bytes([0x99; 32]),
                    creator: addr,
                    beneficiary: addr,
                    title: "Settled Demo".to_owned(),
                    goal_amount: Amount::from_credits(10).unwrap(),
                    deadline_unix: 1_000,
                    status: 1,
                    pledges: vec![(addr, Amount::from_credits(10).unwrap())],
                },
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })
            .unwrap();

        let root_before = ledger.state_merkle_root();
        // A closed pledge is kept for a month past its deadline, then goes.
        assert_eq!(ledger.prune_closed_contracts(5_000, 3_600), 3);
        assert_eq!(ledger.group_pledges.len(), 1);
        assert_eq!(ledger.prune_closed_contracts(1_000 + 31 * 86_400, 3_600), 1);
        let evicted = 4;
        assert_eq!(evicted, 4); // settled HTLC + closed order + 0-unit token + settled group pledge
        assert!(ledger.htlcs.is_empty());
        assert!(ledger.group_pledges.is_empty());
        assert_eq!(ledger.book_orders.len(), 1);
        assert_eq!(ledger.state_merkle_root(), root_before);

        ledger.compact_checkpoint().unwrap();
        drop(ledger);
        let reopened = PersistentLedger::open(&wal_path).unwrap();
        assert_eq!(reopened.state_merkle_root(), root_before);
        assert!(reopened.htlcs.is_empty());
        assert!(reopened.group_pledges.is_empty());
        assert_eq!(reopened.book_orders.len(), 1);

        let _ = fs::remove_dir_all(&dir);
    }

    fn full_scan_audit(ledger: &PersistentLedger) -> (u128, SupplyCheckReport, u32, u64) {
        let pockets_u128: u128 = ledger
            .pockets
            .values()
            .map(|p| p.state.balance.bits() as u128)
            .sum();
        let stealth_u128: u128 = ledger
            .stealth_utxos
            .values()
            .map(|a| a.bits() as u128)
            .sum();
        let htlc_u128: u128 = ledger
            .htlcs
            .values()
            .filter(|h| h.status == 0)
            .map(|h| h.amount.bits() as u128)
            .sum();
        let chan_u128: u128 = ledger
            .pay_channels
            .values()
            .filter(|c| !c.closed)
            .map(|c| c.deposit.bits() as u128)
            .sum();
        let sv_u128: u128 = ledger
            .script_vaults
            .values()
            .filter(|v| !v.spent)
            .map(|v| v.amount.bits() as u128)
            .sum();
        let camp_u128: u128 = ledger
            .group_pledges
            .values()
            .filter(|c| c.status == 0)
            .flat_map(|c| c.pledges.iter().map(|(_, a)| a.bits() as u128))
            .sum();
        let dex_u128: u128 = ledger
            .book_orders
            .values()
            .filter(|o| !o.closed)
            .map(|o| o.escrowed_xcr.bits() as u128)
            .sum();
        let amm_u128: u128 = ledger
            .liquidity_pools
            .values()
            .map(|p| p.reserve_xcr.bits() as u128)
            .sum();
        let held_payment_u128: u128 = ledger
            .held_payments
            .values()
            .filter(|c| !c.closed)
            .map(|c| c.amount.bits() as u128)
            .sum();
        let drop_u128: u128 = ledger
            .drops
            .values()
            .filter(|rp| rp.remaining_claims > 0)
            .map(|rp| (rp.each_amount.bits() as u128) * (rp.remaining_claims as u128))
            .sum();

        let vault_u128: u128 = ledger.vaults.values().map(vault_locked_bits).sum();
        let pq_u128: u128 = ledger.pq_pool_balance.bits() as u128;
        let allow_u128: u128 = ledger
            .offline_allowances
            .values()
            .map(|a| a.locked().bits() as u128)
            .sum();
        let cs_u128: u128 = ledger
            .cancellable_sends
            .values()
            .filter(|s| s.is_pending())
            .map(|s| s.amount.bits() as u128)
            .sum();

        let locked_u128 = vault_u128
            + pq_u128
            + allow_u128
            + cs_u128
            + htlc_u128
            + chan_u128
            + sv_u128
            + camp_u128
            + dex_u128
            + amm_u128
            + held_payment_u128
            + drop_u128;
        let archived_u128: u128 = ledger
            .archived_stubs
            .values()
            .map(|s| s.archived_bits as u128)
            .sum();
        let total = pockets_u128 + stealth_u128 + locked_u128 + archived_u128;
        let report = SupplyCheckReport {
            pockets_total: Amount::from_bits(pockets_u128 as u64),
            stealth_utxos_total: Amount::from_bits(stealth_u128 as u64),
            locked_contracts_total: Amount::from_bits(locked_u128 as u64),
            archived_pockets_total: Amount::from_bits(archived_u128 as u64),
            circulating_supply: ledger.circulating_supply,
            total_burned: ledger.total_burned,
            delta_conservation_verified: true,
        };
        let open_sv = ledger.script_vaults.values().filter(|v| !v.spent).count() as u32;
        let max_seq = ledger
            .book_orders
            .values()
            .map(|o| o.seq_priority)
            .max()
            .unwrap_or(0);
        (total, report, open_sv, max_seq)
    }

    fn assert_incremental_matches_full_scan(ledger: &PersistentLedger) {
        let (exp_total, exp_report, exp_sv, exp_seq) = full_scan_audit(ledger);
        assert_eq!(ledger.total_live_accounted_bits(), exp_total);
        assert_eq!(ledger.supply_check_report(), exp_report);
        assert_eq!(ledger.open_script_vaults_count(), exp_sv);
        assert_eq!(ledger.max_order_seq, exp_seq);
        assert_eq!(
            ledger.state_merkle_root(),
            ledger.compute_state_merkle_root()
        );
    }

    #[test]
    fn incremental_o1_totals_and_cached_root_match_full_scans_across_mutations() {
        let mut dir = env::temp_dir();
        dir.push(format!("xcr_wal_incremental_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let wal_path = dir.join("inc.wal");

        let kp_a = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x61; 32]);
        let kp_b = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x62; 32]);
        let addr_a = kp_a.address();
        let addr_b = kp_b.address();
        let stealth_addr = Address::from_bytes([0xcc; 32]);

        let mut ledger = PersistentLedger::open(&wal_path).unwrap();
        assert_incremental_matches_full_scan(&ledger);

        ledger
            .append(WalRecord::RecordEpochSettlement {
                epoch: EpochId(1),
                minted_emission: Amount::from_credits(200).unwrap(),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: vec![(addr_a, Amount::from_credits(200).unwrap())],
            })
            .unwrap();
        ledger
            .append(WalRecord::UpsertPocket {
                address: addr_a,
                public_key: kp_a.public_key(),
                state: PocketState::new(
                    Amount::from_credits(150).unwrap(),
                    Amount::from_credits(100).unwrap(),
                ),
            })
            .unwrap();
        ledger
            .append(WalRecord::UpsertPocket {
                address: addr_b,
                public_key: kp_b.public_key(),
                state: PocketState::new(
                    Amount::from_credits(50).unwrap(),
                    Amount::from_credits(100).unwrap(),
                ),
            })
            .unwrap();
        assert_incremental_matches_full_scan(&ledger);

        // Fast finality + second stealth UTXO to same address (exercises `.entry(addr)` occupied path) + claim:
        for i in 1..=2u64 {
            ledger
                .append_nosync(WalRecord::RecordFastFinality {
                    tx_id: Hash32::from_bytes([i as u8; 32]),
                    sender: addr_a,
                    new_nonce: i,
                    new_balance: Amount::from_credits(150 - i * 5).unwrap(),
                    new_daily_spent: Amount::from_credits(i * 5).unwrap(),
                    day_index: 1,
                    recipient_stealth: stealth_addr,
                    stealth_amount: Amount::from_bits(4_999_500),
                    fee_worker: Amount::from_bits(350),
                    fee_burned: Amount::from_bits(150),
                    nullifier: None,
                })
                .unwrap();
            assert_incremental_matches_full_scan(&ledger);
        }
        ledger
            .append_nosync(WalRecord::ClaimStealthUtxo {
                tx_id: Hash32::from_bytes([0x03; 32]),
                one_time_address: stealth_addr,
                claimant_pocket: addr_b,
                new_pocket_balance: Amount::from_bits(50_000_000 + 9_998_500),
                fee_burned: Amount::from_bits(500),
                claim_nullifier: Hash32::from_bytes([0x04; 32]),
            })
            .unwrap();
        assert_incremental_matches_full_scan(&ledger);

        // ScriptVault open -> spend, HTLC open -> claim, PayChan open -> close, DEX orders, AMM, HeldPayment, drop:
        let sv_id = Hash32::from_bytes([0x10; 32]);
        ledger
            .append_nosync(WalRecord::UpsertScriptVault {
                vault: StoredScriptVault {
                    vault_id: sv_id,
                    depositor: addr_a,
                    script_hash: Hash32::from_bytes([0x11; 32]),
                    amount: Amount::from_credits(10).unwrap(),
                    spent: false,
                },
                pocket_updates: vec![(addr_a, Amount::from_credits(130).unwrap())],
                fee_burned: Amount::ZERO,
            })
            .unwrap();
        assert_eq!(ledger.open_script_vaults_count(), 1);
        assert_incremental_matches_full_scan(&ledger);

        ledger
            .append_nosync(WalRecord::UpsertOrderBook {
                tx_id: Hash32::from_bytes([0x12; 32]),
                order_updates: vec![
                    StoredOrder {
                        order_id: Hash32::from_bytes([0x13; 32]),
                        seq_priority: 7,
                        maker: addr_a,
                        asset_id: Hash32::from_bytes([0x14; 32]),
                        is_sell_asset: false,
                        remaining_units: 10,
                        price_bits_per_unit: 5_000,
                        escrowed_xcr: Amount::from_bits(50_000),
                        closed: false,
                    },
                    StoredOrder {
                        order_id: Hash32::from_bytes([0x15; 32]),
                        seq_priority: 12,
                        maker: addr_a,
                        asset_id: Hash32::from_bytes([0x14; 32]),
                        is_sell_asset: false,
                        remaining_units: 0,
                        price_bits_per_unit: 5_000,
                        escrowed_xcr: Amount::ZERO,
                        closed: true,
                    },
                ],
                asset_updates: Vec::new(),
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })
            .unwrap();
        assert_eq!(ledger.max_order_seq, 12);
        assert_incremental_matches_full_scan(&ledger);

        ledger
            .append_nosync(WalRecord::UpsertLiquidityPool {
                tx_id: Hash32::from_bytes([0x16; 32]),
                pool: Some(StoredLiquidityPool {
                    asset_id: Hash32::from_bytes([0x14; 32]),
                    reserve_xcr: Amount::from_credits(4).unwrap(),
                    reserve_asset: 100,
                    total_lp_shares: 200,
                }),
                lp_updates: Vec::new(),
                order_updates: Vec::new(),
                asset_updates: Vec::new(),
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })
            .unwrap();
        ledger
            .append_nosync(WalRecord::UpsertHeldGiftOrBurn {
                tx_id: Hash32::from_bytes([0x18; 32]),
                held_payment: Some(StoredHeldPayment {
                    claim_id: Hash32::from_bytes([0x19; 32]),
                    sender: addr_a,
                    recipient: addr_b,
                    amount: Amount::from_credits(2).unwrap(),
                    expiry_unix: 9_999,
                    closed: false,
                }),
                drop_entry: Some(StoredDrop {
                    drop_id: Hash32::from_bytes([0x1a; 32]),
                    creator: addr_a,
                    each_amount: Amount::from_credits(1).unwrap(),
                    remaining_claims: 3,
                    secret_hash: Hash32::from_bytes([0x1b; 32]),
                    expiry_unix: 9_999,
                    claimants: Vec::new(),
                }),
                auto_onboard_pocket: None,
                asset_supply_update: None,
                asset_updates: Vec::new(),
                pocket_updates: Vec::new(),
                total_burned_delta: Amount::ZERO,
            })
            .unwrap();
        ledger.flush_wal().unwrap();
        assert_incremental_matches_full_scan(&ledger);

        // Spend ScriptVault, archive Pocket B, prune closed DEX order, compact & reopen:
        ledger
            .append(WalRecord::UpsertScriptVault {
                vault: StoredScriptVault {
                    vault_id: sv_id,
                    depositor: addr_a,
                    script_hash: Hash32::from_bytes([0x11; 32]),
                    amount: Amount::from_credits(10).unwrap(),
                    spent: true,
                },
                pocket_updates: vec![(addr_a, Amount::from_credits(140).unwrap())],
                fee_burned: Amount::ZERO,
            })
            .unwrap();
        assert_eq!(ledger.open_script_vaults_count(), 0);
        assert_incremental_matches_full_scan(&ledger);

        // Archiving moves Pocket B's balance from the hot total to the archived one: the sum
        // the supply check sees doesn't change.
        let before_archive = ledger.total_live_accounted_bits();
        let batch = ledger
            .archive_pockets(&[addr_b], EpochId(1), false)
            .unwrap()
            .unwrap();
        assert!(!ledger.pockets.contains_key(&addr_b));
        assert!(batch.tree.prove(&addr_b).is_some());
        assert_eq!(ledger.total_live_accounted_bits(), before_archive);
        assert_incremental_matches_full_scan(&ledger);

        let _ = ledger.prune_closed_contracts(5_000, 3_600);
        assert_eq!(ledger.max_order_seq, 7);
        assert_incremental_matches_full_scan(&ledger);

        // Verify direct `pub` field mutation never returns a stale cached `state_merkle_root()`:
        let r1 = ledger.state_merkle_root();
        ledger.latest_epoch = EpochId(99);
        let r2 = ledger.state_merkle_root();
        assert_ne!(r1, r2);
        assert_eq!(r2, ledger.compute_state_merkle_root());
        ledger.latest_epoch = EpochId(1);
        assert_eq!(ledger.state_merkle_root(), r1);

        ledger.compact_checkpoint().unwrap();
        drop(ledger);
        let reopened = PersistentLedger::open(&wal_path).unwrap();
        assert_eq!(reopened.state_merkle_root(), r1);
        assert_incremental_matches_full_scan(&reopened);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn vault_state_balance_and_pending_withdrawals_commit_to_state_root_and_supply_check() {
        let dir = env::temp_dir().join(format!("xcr_wal_vault_tree_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let wal_path = dir.join("vault.wal");

        let owner = Address::from_bytes([0x51; 32]);
        let dest = Address::from_bytes([0x52; 32]);
        let guardian_root = Hash32::from_bytes([0x77; 32]);

        let mut ledger = PersistentLedger::open(&wal_path).unwrap();
        let root_empty = ledger.state_merkle_root();

        ledger
            .append(WalRecord::UpsertVault {
                owner,
                timelock_ms: 86_400_000,
                balance: Amount::from_credits(500).unwrap(),
                guardian_threshold: 2,
                pq_guardian_root: guardian_root,
            })
            .unwrap();

        let root_vault_500 = ledger.state_merkle_root();
        assert_ne!(root_vault_500, root_empty);
        assert_eq!(
            ledger.supply_check_report().locked_contracts_total,
            Amount::from_credits(500).unwrap()
        );
        assert_incremental_matches_full_scan(&ledger);

        // Updating Vault balance updates both `state_merkle_root()` and `SupplyCheckReport`:
        ledger
            .append(WalRecord::UpsertVault {
                owner,
                timelock_ms: 86_400_000,
                balance: Amount::from_credits(350).unwrap(),
                guardian_threshold: 2,
                pq_guardian_root: guardian_root,
            })
            .unwrap();
        let root_vault_350 = ledger.state_merkle_root();
        assert_ne!(root_vault_350, root_vault_500);
        assert_eq!(
            ledger.supply_check_report().locked_contracts_total,
            Amount::from_credits(350).unwrap()
        );

        // Replay from WAL and after `compact_checkpoint()`:
        drop(ledger);
        let mut reopened = PersistentLedger::open(&wal_path).unwrap();
        assert_eq!(reopened.state_merkle_root(), root_vault_350);
        assert_eq!(
            reopened.supply_check_report().locked_contracts_total,
            Amount::from_credits(350).unwrap()
        );
        reopened.compact_checkpoint().unwrap();
        assert_eq!(reopened.state_merkle_root(), root_vault_350);

        // Queuing a pending time-locked withdrawal keeps total locked XCR conserved (`200 + 150 = 350`)
        // while changing `state_merkle_root()` to commit to the pending withdrawal!
        let mut vault_with_pending = reopened.vaults.get(&owner).unwrap().clone();
        vault_with_pending
            .queue_withdrawal(dest, Amount::from_credits(150).unwrap(), 1_000)
            .unwrap();
        assert_eq!(
            vault_with_pending.balance,
            Amount::from_credits(200).unwrap()
        );
        reopened
            .append(WalRecord::UpsertVaultState {
                tx_id: Some(Hash32::from_bytes([0x88; 32])),
                owner,
                vault: vault_with_pending.clone(),
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })
            .unwrap();
        let root_with_pending = reopened.state_merkle_root();
        assert_ne!(root_with_pending, root_vault_350);
        assert_eq!(
            reopened.supply_check_report().locked_contracts_total,
            Amount::from_credits(350).unwrap()
        );
        assert_incremental_matches_full_scan(&reopened);

        // Full recomputation, WAL replay, and `compact_checkpoint()` preserve pending withdrawals:
        reopened.recompute_state_tree();
        assert_eq!(reopened.state_merkle_root(), root_with_pending);
        reopened.compact_checkpoint().unwrap();
        drop(reopened);

        let after_compact = PersistentLedger::open(&wal_path).unwrap();
        assert_eq!(after_compact.state_merkle_root(), root_with_pending);
        assert_eq!(after_compact.vaults.get(&owner), Some(&vault_with_pending));
        assert_eq!(
            after_compact.supply_check_report().locked_contracts_total,
            Amount::from_credits(350).unwrap()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn compact_checkpoint_preserves_exact_finalized_txs_with_3000_extra_nullifiers() {
        let dir = env::temp_dir().join(format!("xcr_wal_compact_3000nf_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let wal_path = dir.join("compact_nf.wal");

        let kp = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x73; 32]);
        let addr = kp.address();

        let mut ledger = PersistentLedger::open(&wal_path).unwrap();
        ledger
            .append(WalRecord::RecordEpochSettlement {
                epoch: EpochId(7),
                minted_emission: Amount::from_credits(500).unwrap(),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: Vec::new(),
            })
            .unwrap();
        ledger
            .append(WalRecord::UpsertPocket {
                address: addr,
                public_key: kp.public_key(),
                state: PocketState::new(
                    Amount::from_credits(500).unwrap(),
                    Amount::from_credits(200).unwrap(),
                ),
            })
            .unwrap();

        // Record 5 real fast-finality transactions + 1 anchored contract (`UpsertHandle`):
        for i in 0..5u64 {
            let tx_id = domain_hash("XCR.TEST.REAL_TX", &[&i.to_le_bytes()]);
            let nf = domain_hash("XCR.TEST.TX_NF", &[&i.to_le_bytes()]);
            ledger
                .append_nosync(WalRecord::RecordFastFinality {
                    tx_id,
                    sender: addr,
                    new_nonce: i + 1,
                    new_balance: Amount::from_credits(500 - (i + 1) * 2).unwrap(),
                    new_daily_spent: Amount::from_credits((i + 1) * 2).unwrap(),
                    day_index: 1,
                    recipient_stealth: Address::from_bytes([(i as u8) + 1; 32]),
                    stealth_amount: Amount::from_credits(2).unwrap(),
                    fee_worker: Amount::ZERO,
                    fee_burned: Amount::ZERO,
                    nullifier: Some(nf),
                })
                .unwrap();
        }
        let handle_tx = domain_hash("XCR.TEST.HANDLE_TX", &[b"alice"]);
        ledger
            .append_nosync(WalRecord::UpsertHandle {
                tx_id: handle_tx,
                handle: StoredOnchainHandle {
                    name: "alice".to_owned(),
                    owner: addr,
                    owner_pubkey: kp.public_key(),
                    stealth_uri: "xcrstealth2_demo".to_owned(),
                    registered_epoch: 7,
                },
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })
            .unwrap();

        // Append 3,000 extra spent nullifiers across multiple `MAX_NULLIFIERS_PER_RECORD` chunks
        // (with low byte `0x00..` so some sort BEFORE every real `tx_id` in `BTreeSet`!):
        let extra_nullifiers: Vec<Hash32> = (0..3_000u32)
            .map(|i| {
                let mut h = domain_hash("XCR.TEST.EXTRA_NF", &[&i.to_le_bytes()]);
                if i == 0 {
                    h.0[0] = 0x00;
                    h.0[1] = 0x00;
                }
                h
            })
            .collect();
        for chunk in extra_nullifiers.chunks(MAX_NULLIFIERS_PER_RECORD) {
            ledger
                .append_nosync(WalRecord::RecordSpentNullifiers {
                    nullifiers: chunk.to_vec(),
                })
                .unwrap();
        }
        ledger.flush_wal().unwrap();

        assert_eq!(ledger.finalized_txs.len(), 6);
        assert_eq!(ledger.spent_nullifiers.len(), 3_006);

        let before_txs = ledger.finalized_txs.clone();
        let before_nullifiers = ledger.spent_nullifiers.clone();
        let before_root = ledger.state_merkle_root();

        ledger.compact_checkpoint().unwrap();

        // In-memory state immediately after compaction:
        assert_eq!(ledger.finalized_txs, before_txs);
        assert_eq!(ledger.spent_nullifiers, before_nullifiers);
        assert_eq!(ledger.state_merkle_root(), before_root);

        // Reopened state replayed from the compacted WAL:
        drop(ledger);
        let reopened = PersistentLedger::open(&wal_path).unwrap();
        assert_eq!(reopened.finalized_txs, before_txs);
        assert_eq!(reopened.spent_nullifiers, before_nullifiers);
        assert_eq!(reopened.state_merkle_root(), before_root);

        let _ = fs::remove_dir_all(&dir);
    }

    fn pocket_record(seed: u8, credits: u64) -> (Address, WalRecord) {
        let kp = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [seed; 32]);
        (
            kp.address(),
            WalRecord::UpsertPocket {
                address: kp.address(),
                public_key: kp.public_key(),
                state: PocketState::new(Amount::from_credits(credits).unwrap(), Amount::ZERO),
            },
        )
    }

    #[test]
    fn a_group_reaches_the_wal_all_at_once_when_it_is_committed() {
        let dir = env::temp_dir().join(format!("xcr_wal_group_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let wal = dir.join("credit.wal");
        let (a, record_a) = pocket_record(0x91, 10);
        let (b, record_b) = pocket_record(0x92, 20);
        let (c, record_c) = pocket_record(0x93, 30);

        let mut ledger = PersistentLedger::open(&wal).unwrap();
        ledger.append(record_a).unwrap();
        ledger.begin_group();
        ledger.append(record_b.clone()).unwrap();
        ledger.append_batch(vec![record_c.clone()]).unwrap();
        // The records count in memory at once...
        assert!(ledger.pockets.contains_key(&b) && ledger.pockets.contains_key(&c));
        // ...but a node that stops before the commit has written none of them.
        let on_disk = PersistentLedger::open(&wal).unwrap();
        assert!(on_disk.pockets.contains_key(&a));
        assert!(!on_disk.pockets.contains_key(&b) && !on_disk.pockets.contains_key(&c));
        drop(on_disk);

        ledger.commit_group().unwrap();
        let root = ledger.state_merkle_root();
        // Records appended after the group follow it in the WAL as usual.
        let (d, record_d) = pocket_record(0x94, 40);
        ledger.append_nosync(record_d).unwrap();
        ledger.flush_wal().unwrap();
        let after = ledger.state_merkle_root();
        drop(ledger);
        let reopened = PersistentLedger::open(&wal).unwrap();
        assert!(reopened.pockets.contains_key(&b) && reopened.pockets.contains_key(&c));
        assert!(reopened.pockets.contains_key(&d));
        assert_ne!(root, after);
        assert_eq!(reopened.state_merkle_root(), after);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn checking_an_operation_changes_nothing_and_stops_it_at_its_first_write() {
        let dir = env::temp_dir().join(format!("xcr_wal_check_only_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let wal = dir.join("credit.wal");
        let (a, record_a) = pocket_record(0xA1, 10);
        let (b, record_b) = pocket_record(0xA2, 20);
        let mut ledger = PersistentLedger::open(&wal).unwrap();
        ledger.append(record_a).unwrap();
        let root = ledger.state_merkle_root();

        // An operation that only reads is not stopped.
        let (found, stopped) = ledger.check_only(|l| l.pockets.contains_key(&a));
        assert!(found && !stopped);

        // One that writes is stopped at the write, and the ledger is as it was.
        let mut reached_the_end = false;
        let (outcome, stopped) = ledger.check_only(|l| -> io::Result<()> {
            l.append_nosync(record_b.clone())?;
            reached_the_end = true;
            Ok(())
        });
        assert!(stopped && !reached_the_end);
        assert!(is_check_only_stop(&outcome.unwrap_err()));
        assert!(!is_check_only_stop(&io::Error::other("disk full")));
        assert!(!ledger.pockets.contains_key(&b));
        assert_eq!(ledger.state_merkle_root(), root);

        // Afterwards the ledger takes records again.
        ledger.append(record_b).unwrap();
        drop(ledger);
        assert!(
            PersistentLedger::open(&wal)
                .unwrap()
                .pockets
                .contains_key(&b)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ledger_state_merkle_root_is_order_independent_across_record_permutations() {
        let dir = env::temp_dir().join(format!("xcr_wal_order_indep_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        let kp1 = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x81; 32]);
        let kp2 = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x82; 32]);
        let kp3 = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x83; 32]);

        let records = vec![
            WalRecord::UpsertPocket {
                address: kp1.address(),
                public_key: kp1.public_key(),
                state: PocketState::new(Amount::from_credits(10).unwrap(), Amount::ZERO),
            },
            WalRecord::UpsertPocket {
                address: kp2.address(),
                public_key: kp2.public_key(),
                state: PocketState::new(Amount::from_credits(20).unwrap(), Amount::ZERO),
            },
            WalRecord::UpsertPocket {
                address: kp3.address(),
                public_key: kp3.public_key(),
                state: PocketState::new(Amount::from_credits(30).unwrap(), Amount::ZERO),
            },
            WalRecord::UpsertVault {
                owner: kp1.address(),
                timelock_ms: 60_000,
                balance: Amount::from_credits(100).unwrap(),
                guardian_threshold: 1,
                pq_guardian_root: Hash32::from_bytes([0xAA; 32]),
            },
            WalRecord::UpsertLegacyState {
                owner: kp2.address(),
                state: StoredLegacyState::new(None, 42),
            },
            WalRecord::RecordSpentNullifiers {
                nullifiers: vec![
                    Hash32::from_bytes([0x11; 32]),
                    Hash32::from_bytes([0x22; 32]),
                ],
            },
        ];

        let mut l_fwd = PersistentLedger::open(dir.join("fwd.wal")).unwrap();
        for rec in &records {
            l_fwd.append_nosync(rec.clone()).unwrap();
        }

        let mut l_rev = PersistentLedger::open(dir.join("rev.wal")).unwrap();
        for rec in records.iter().rev() {
            l_rev.append_nosync(rec.clone()).unwrap();
        }

        assert_eq!(l_fwd.state_merkle_root(), l_rev.state_merkle_root());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_large_orders_and_pocket_updates_replay_and_preserve_state_root() {
        let dir = env::temp_dir().join(format!("xcr_wal_str01_large_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let wal_path = dir.join("large_updates.wal");

        let accounts: Vec<(Address, PublicKey)> = (0..320u32)
            .map(|i| {
                let pk = PublicKey {
                    scheme: SignatureScheme::PocketSchnorr25519,
                    merkle_root: domain_hash("XCR.TEST.STR01.PK", &[&i.to_le_bytes()]),
                };
                (pk.to_address(), pk)
            })
            .collect();

        let asset_id = domain_hash("XCR.TEST.STR01.ASSET", &[b"DEMO"]);
        let mut ledger = PersistentLedger::open(&wal_path).unwrap();

        ledger
            .append_nosync(WalRecord::RecordEpochSettlement {
                epoch: EpochId(12),
                minted_emission: Amount::from_credits(1_000_000).unwrap(),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: Vec::new(),
            })
            .unwrap();

        for &(addr, pk) in &accounts {
            ledger
                .append_nosync(WalRecord::UpsertPocket {
                    address: addr,
                    public_key: pk,
                    state: PocketState::new(
                        Amount::from_credits(1_000).unwrap(),
                        Amount::from_credits(500).unwrap(),
                    ),
                })
                .unwrap();
        }

        // Verify 1-byte backward-compatible count for `< 0xFF` (`120` orders) vs 5-byte `0xFF`
        // escape for `>= 0xFF` (`310` pocket updates), plus exact `payload_size_hint()` match.
        let orders_120: Vec<StoredOrder> = (0..120u64)
            .map(|i| StoredOrder {
                order_id: domain_hash("XCR.TEST.STR01.ORD_A", &[&i.to_le_bytes()]),
                seq_priority: i + 1,
                maker: accounts[i as usize].0,
                asset_id,
                is_sell_asset: i % 2 == 0,
                remaining_units: 50 + i,
                price_bits_per_unit: 1_000 + i * 10,
                escrowed_xcr: if i % 2 == 0 {
                    Amount::ZERO
                } else {
                    Amount::from_bits(50_000 + i * 100)
                },
                closed: false,
            })
            .collect();

        let asset_updates_150: Vec<(Address, Hash32, u64)> = (0..150usize)
            .map(|i| (accounts[i].0, asset_id, 10_000 + i as u64))
            .collect();

        let pocket_updates_310: Vec<(Address, Amount)> = (0..310usize)
            .map(|i| {
                (
                    accounts[i].0,
                    Amount::from_bits(900_000_000 + (i as u64) * 1_000),
                )
            })
            .collect();

        let order_rec = WalRecord::UpsertOrderBook {
            tx_id: domain_hash("XCR.TEST.STR01.TX", &[&1u64.to_le_bytes()]),
            order_updates: orders_120,
            asset_updates: asset_updates_150,
            pocket_updates: pocket_updates_310.clone(),
            fee_burned: Amount::from_bits(250),
        };
        let mut raw_payload = Vec::new();
        let tag = order_rec.encode_payload_into(&mut raw_payload);
        assert_eq!(raw_payload.len(), order_rec.payload_size_hint());
        // Byte 32 is the 1-byte order count (`120 < 0xFF`), preserving legacy WAL wire format:
        assert_eq!(raw_payload[32], 120u8);
        assert_eq!(
            WalRecord::decode(tag, &raw_payload),
            Some(order_rec.clone())
        );

        // Non-canonical `0xFF` escape (`0xFF` followed by `< 255`) must be rejected:
        let mut non_canonical = Vec::new();
        non_canonical.push(0xFF);
        non_canonical.extend_from_slice(&42u32.to_le_bytes());
        let mut pos = 0usize;
        assert!(decode_var_count(&non_canonical, &mut pos, 40, MAX_WAL_COLLECTION_ITEMS).is_none());

        ledger.append_nosync(order_rec).unwrap();

        // Also test `>= 255` orders (`260` orders) + `260` LP share updates + `305` pledge refunds:
        let orders_260: Vec<StoredOrder> = (0..260u64)
            .map(|i| StoredOrder {
                order_id: domain_hash("XCR.TEST.STR01.ORD_B", &[&i.to_le_bytes()]),
                seq_priority: 200 + i,
                maker: accounts[i as usize].0,
                asset_id,
                is_sell_asset: true,
                remaining_units: 10 + i,
                price_bits_per_unit: 2_000 + i,
                escrowed_xcr: Amount::ZERO,
                closed: false,
            })
            .collect();
        let lp_updates_260: Vec<(Address, Hash32, u64)> = (0..260usize)
            .map(|i| (accounts[i].0, asset_id, 500 + i as u64))
            .collect();
        let lp_rec = WalRecord::UpsertLiquidityPool {
            tx_id: domain_hash("XCR.TEST.STR01.TX", &[&2u64.to_le_bytes()]),
            pool: Some(StoredLiquidityPool {
                asset_id,
                reserve_xcr: Amount::from_credits(500).unwrap(),
                reserve_asset: 25_000,
                total_lp_shares: 100_000,
            }),
            lp_updates: lp_updates_260,
            order_updates: orders_260,
            asset_updates: Vec::new(),
            pocket_updates: pocket_updates_310,
            fee_burned: Amount::from_bits(100),
        };
        let mut lp_payload = Vec::new();
        let lp_tag = lp_rec.encode_payload_into(&mut lp_payload);
        assert_eq!(lp_payload.len(), lp_rec.payload_size_hint());
        assert_eq!(WalRecord::decode(lp_tag, &lp_payload), Some(lp_rec.clone()));
        ledger.append_nosync(lp_rec).unwrap();

        let refund_updates_305: Vec<(Address, Amount)> = (0..305usize)
            .map(|i| {
                (
                    accounts[i].0,
                    Amount::from_bits(950_000_000 + (i as u64) * 500),
                )
            })
            .collect();
        let pledge_rec = WalRecord::UpsertGroupPledge {
            tx_id: domain_hash("XCR.TEST.STR01.TX", &[&3u64.to_le_bytes()]),
            group_pledge: StoredGroupPledge {
                group_pledge_id: domain_hash("XCR.TEST.STR01.PLEDGE", &[b"P1"]),
                creator: accounts[0].0,
                beneficiary: accounts[1].0,
                title: "Community Hardware Pool".to_owned(),
                goal_amount: Amount::from_credits(50_000).unwrap(),
                deadline_unix: 1_900_000_000,
                status: 2, // Refunded across 305 backers
                pledges: (0..305usize)
                    .map(|i| (accounts[i].0, Amount::from_credits(10).unwrap()))
                    .collect(),
            },
            pocket_updates: refund_updates_305,
            fee_burned: Amount::ZERO,
        };
        let mut pledge_payload = Vec::new();
        let pledge_tag = pledge_rec.encode_payload_into(&mut pledge_payload);
        assert_eq!(pledge_payload.len(), pledge_rec.payload_size_hint());
        assert_eq!(
            WalRecord::decode(pledge_tag, &pledge_payload),
            Some(pledge_rec.clone())
        );
        ledger.append(pledge_rec).unwrap();

        assert_eq!(ledger.book_orders.len(), 380);
        assert_eq!(ledger.pockets.len(), 320);
        assert_incremental_matches_full_scan(&ledger);

        let expected_root = ledger.state_merkle_root();
        let expected_orders = ledger.book_orders.clone();
        let expected_pockets = ledger.pockets.clone();
        let expected_assets = ledger.asset_balances.clone();
        let expected_lp = ledger.amm_lp_shares.clone();
        let expected_pledges = ledger.group_pledges.clone();

        drop(ledger);

        let mut reopened = PersistentLedger::open(&wal_path).unwrap();
        assert_eq!(reopened.state_merkle_root(), expected_root);
        assert_eq!(reopened.book_orders, expected_orders);
        assert_eq!(reopened.pockets, expected_pockets);
        assert_eq!(reopened.asset_balances, expected_assets);
        assert_eq!(reopened.amm_lp_shares, expected_lp);
        assert_eq!(reopened.group_pledges, expected_pledges);
        assert_incremental_matches_full_scan(&reopened);

        reopened.compact_checkpoint().unwrap();
        assert_eq!(reopened.state_merkle_root(), expected_root);
        drop(reopened);

        let after_compact = PersistentLedger::open(&wal_path).unwrap();
        assert_eq!(after_compact.state_merkle_root(), expected_root);
        assert_eq!(after_compact.book_orders, expected_orders);
        assert_eq!(after_compact.pockets, expected_pockets);
        assert_eq!(after_compact.asset_balances, expected_assets);
        assert_eq!(after_compact.amm_lp_shares, expected_lp);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn state_merkle_root_commits_to_tokens_orders_htlcs_allowances_and_never_stales() {
        use crate::offline_allowances::CLAIM_PAID;

        let dir = env::temp_dir().join(format!("xcr_wal_str02_merkle_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let wal_path = dir.join("merkle_coverage.wal");

        let kp_alice = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x91; 32]);
        let kp_bob = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x92; 32]);
        let alice = kp_alice.address();
        let bob = kp_bob.address();

        let mut ledger = PersistentLedger::open(&wal_path).unwrap();
        ledger
            .append(WalRecord::RecordEpochSettlement {
                epoch: EpochId(1),
                minted_emission: Amount::from_credits(1_000).unwrap(),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: Vec::new(),
            })
            .unwrap();
        ledger
            .append(WalRecord::UpsertPocket {
                address: alice,
                public_key: kp_alice.public_key(),
                state: PocketState::new(
                    Amount::from_credits(800).unwrap(),
                    Amount::from_credits(200).unwrap(),
                ),
            })
            .unwrap();
        ledger
            .append(WalRecord::UpsertPocket {
                address: bob,
                public_key: kp_bob.public_key(),
                state: PocketState::new(
                    Amount::from_credits(200).unwrap(),
                    Amount::from_credits(200).unwrap(),
                ),
            })
            .unwrap();

        let mut prev_root = ledger.state_merkle_root();

        // 1. Token definition & supply mutation sensitivity (even with zero balance_updates):
        let asset_id = domain_hash("XCR.TEST.STR02.TOKEN", &[b"GOLD"]);
        ledger
            .append(WalRecord::UpsertToken {
                tx_id: domain_hash("XCR.TEST.STR02.TX", &[&1u64.to_le_bytes()]),
                asset: Some(StoredToken {
                    asset_id,
                    issuer: alice,
                    ticker: "GOLD".to_owned(),
                    total_supply: 1_000_000,
                    decimals: 6,
                }),
                balance_updates: Vec::new(),
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })
            .unwrap();
        let root_after_token = ledger.state_merkle_root();
        assert_ne!(root_after_token, prev_root);
        prev_root = root_after_token;

        //Compare two ledgers differing ONLY in token total_supply (`UpsertHeldGiftOrBurn`):
        let mut ledger_alt = PersistentLedger::open(dir.join("alt_tok.wal")).unwrap();
        for rec in [
            WalRecord::RecordEpochSettlement {
                epoch: EpochId(1),
                minted_emission: Amount::from_credits(1_000).unwrap(),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: Vec::new(),
            },
            WalRecord::UpsertPocket {
                address: alice,
                public_key: kp_alice.public_key(),
                state: PocketState::new(
                    Amount::from_credits(800).unwrap(),
                    Amount::from_credits(200).unwrap(),
                ),
            },
            WalRecord::UpsertPocket {
                address: bob,
                public_key: kp_bob.public_key(),
                state: PocketState::new(
                    Amount::from_credits(200).unwrap(),
                    Amount::from_credits(200).unwrap(),
                ),
            },
            WalRecord::UpsertToken {
                tx_id: domain_hash("XCR.TEST.STR02.TX", &[&1u64.to_le_bytes()]),
                asset: Some(StoredToken {
                    asset_id,
                    issuer: alice,
                    ticker: "GOLD".to_owned(),
                    total_supply: 999_999,
                    decimals: 6,
                }),
                balance_updates: Vec::new(),
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
        ] {
            ledger_alt.append_nosync(rec).unwrap();
        }
        assert_ne!(ledger.state_merkle_root(), ledger_alt.state_merkle_root());

        ledger
            .append(WalRecord::UpsertHeldGiftOrBurn {
                tx_id: domain_hash("XCR.TEST.STR02.TX", &[&2u64.to_le_bytes()]),
                held_payment: None,
                drop_entry: None,
                auto_onboard_pocket: None,
                asset_supply_update: Some((asset_id, 950_000)),
                asset_updates: Vec::new(),
                pocket_updates: Vec::new(),
                total_burned_delta: Amount::ZERO,
            })
            .unwrap();
        let root_after_supply_burn = ledger.state_merkle_root();
        assert_ne!(root_after_supply_burn, prev_root);
        prev_root = root_after_supply_burn;

        // 2. DEX book order open -> price/unit mutation -> cancel sensitivity:
        let order_id = domain_hash("XCR.TEST.STR02.ORD", &[&1u64.to_le_bytes()]);
        ledger
            .append(WalRecord::UpsertOrderBook {
                tx_id: domain_hash("XCR.TEST.STR02.TX", &[&3u64.to_le_bytes()]),
                order_updates: vec![StoredOrder {
                    order_id,
                    seq_priority: 1,
                    maker: alice,
                    asset_id,
                    is_sell_asset: false,
                    remaining_units: 100,
                    price_bits_per_unit: 5_000,
                    escrowed_xcr: Amount::from_bits(500_000),
                    closed: false,
                }],
                asset_updates: Vec::new(),
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })
            .unwrap();
        let root_after_order = ledger.state_merkle_root();
        assert_ne!(root_after_order, prev_root);
        prev_root = root_after_order;

        // Partial fill mutating `remaining_units` & `escrowed_xcr`:
        ledger
            .append(WalRecord::UpsertOrderBook {
                tx_id: domain_hash("XCR.TEST.STR02.TX", &[&4u64.to_le_bytes()]),
                order_updates: vec![StoredOrder {
                    order_id,
                    seq_priority: 1,
                    maker: alice,
                    asset_id,
                    is_sell_asset: false,
                    remaining_units: 40,
                    price_bits_per_unit: 5_000,
                    escrowed_xcr: Amount::from_bits(200_000),
                    closed: false,
                }],
                asset_updates: Vec::new(),
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })
            .unwrap();
        let root_after_partial_order = ledger.state_merkle_root();
        assert_ne!(root_after_partial_order, prev_root);
        prev_root = root_after_partial_order;

        // 3. HTLC open -> expiry change -> claim sensitivity (note `UpsertHtlc` adds no nullifier,
        //    so root changes come purely from the HTLC leaf itself!):
        let escrow_id = domain_hash("XCR.TEST.STR02.HTLC", &[&1u64.to_le_bytes()]);
        let mut htlc = StoredHtlc {
            escrow_id,
            sender: alice,
            recipient: bob,
            amount: Amount::from_credits(5).unwrap(),
            hashlock: domain_hash("XCR.TEST.STR02.HL", &[b"secret"]),
            expiry_unix: 1_900_000_000,
            status: 0,
            revealed_preimage: None,
        };
        ledger
            .append(WalRecord::UpsertHtlc {
                htlc: htlc.clone(),
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })
            .unwrap();
        let root_htlc_open = ledger.state_merkle_root();
        assert_ne!(root_htlc_open, prev_root);

        htlc.expiry_unix = 1_900_000_600;
        ledger
            .append(WalRecord::UpsertHtlc {
                htlc: htlc.clone(),
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })
            .unwrap();
        let root_htlc_extended = ledger.state_merkle_root();
        assert_ne!(root_htlc_extended, root_htlc_open);

        htlc.status = 1;
        htlc.revealed_preimage = Some([0x55; 32]);
        ledger
            .append(WalRecord::UpsertHtlc {
                htlc,
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })
            .unwrap();
        let root_htlc_claimed = ledger.state_merkle_root();
        assert_ne!(root_htlc_claimed, root_htlc_extended);
        prev_root = root_htlc_claimed;

        // 4. Offline allowance open -> claim recorded -> close sensitivity (using an already-spent
        //    `tx_id` so nullifiers do not change and ONLY the allowance leaf changes!):
        let anchor_tx = domain_hash("XCR.TEST.STR02.TX", &[&1u64.to_le_bytes()]);
        assert!(ledger.spent_nullifiers.contains(&anchor_tx));
        let mut allowance = StoredOfflineAllowance {
            allowance_id: domain_hash("XCR.TEST.STR02.ALLOW", &[&1u64.to_le_bytes()]),
            owner: alice,
            owner_pubkey: kp_alice.public_key(),
            amount: Amount::from_credits(25).unwrap(),
            pay_until_unix: 1_900_000_000,
            claims_until_unix: 1_900_086_400,
            paid_out: Amount::ZERO,
            double_spent: false,
            closed: false,
            claims: Vec::new(),
        };
        ledger
            .append(WalRecord::UpsertOfflineAllowance {
                tx_id: anchor_tx,
                allowance: allowance.clone(),
                auto_onboard_pocket: None,
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })
            .unwrap();
        let root_allow_open = ledger.state_merkle_root();
        assert_ne!(root_allow_open, prev_root);

        assert!(allowance.insert_claim(StoredOfflineClaim {
            payment_id: domain_hash("XCR.TEST.STR02.CLAIM", &[&1u64.to_le_bytes()]),
            recipient: bob,
            counter: 1,
            slice_start: Amount::ZERO,
            amount: Amount::from_credits(5).unwrap(),
            status: CLAIM_PAID,
            paid: Amount::from_credits(5).unwrap(),
        }));
        allowance.paid_out = Amount::from_credits(5).unwrap();
        ledger
            .append(WalRecord::UpsertOfflineAllowance {
                tx_id: anchor_tx,
                allowance: allowance.clone(),
                auto_onboard_pocket: None,
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })
            .unwrap();
        let root_allow_claimed = ledger.state_merkle_root();
        assert_ne!(root_allow_claimed, root_allow_open);

        // 5. Session state, deposit filter allowlist, PayChan settled_amount, and PQ frontier
        //    (all anchored to `anchor_tx` so root changes prove direct leaf sensitivity!):
        ledger
            .append(WalRecord::UpsertSessionState {
                tx_id: anchor_tx,
                state: StoredSessionState {
                    session_id: domain_hash("XCR.TEST.STR02.SESS", &[&1u64.to_le_bytes()]),
                    cumulative_spent: Amount::from_credits(3).unwrap(),
                    revoked: false,
                },
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })
            .unwrap();
        let root_session = ledger.state_merkle_root();
        assert_ne!(root_session, root_allow_claimed);

        ledger
            .append(WalRecord::UpsertGovOrShield {
                tx_id: anchor_tx,
                poll: None,
                delegate_update: None,
                shield: Some(StoredDepositFilter {
                    owner: alice,
                    min_deposit: Amount::from_credits(1).unwrap(),
                    strict_allowlist_only: true,
                    allowlist: vec![bob],
                }),
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })
            .unwrap();
        let root_shield_1 = ledger.state_merkle_root();
        assert_ne!(root_shield_1, root_session);

        ledger
            .append(WalRecord::UpsertGovOrShield {
                tx_id: anchor_tx,
                poll: None,
                delegate_update: None,
                shield: Some(StoredDepositFilter {
                    owner: alice,
                    min_deposit: Amount::from_credits(1).unwrap(),
                    strict_allowlist_only: true,
                    allowlist: Vec::new(),
                }),
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })
            .unwrap();
        let root_shield_2 = ledger.state_merkle_root();
        assert_ne!(root_shield_2, root_shield_1);

        ledger
            .append(WalRecord::UpsertPqPool {
                tx_id: anchor_tx,
                nullifiers: Vec::new(),
                notes: Vec::new(),
                roots: vec![domain_hash("XCR.TEST.STR02.PQROOT", &[b"r1"])],
                frontier: vec![0xAA; 32],
                new_pool_balance: Amount::ZERO,
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })
            .unwrap();
        let root_pq_1 = ledger.state_merkle_root();
        assert_ne!(root_pq_1, root_shield_2);

        ledger
            .append(WalRecord::UpsertPqPool {
                tx_id: anchor_tx,
                nullifiers: Vec::new(),
                notes: Vec::new(),
                roots: Vec::new(),
                frontier: vec![0xBB; 32],
                new_pool_balance: Amount::ZERO,
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })
            .unwrap();
        let root_pq_2 = ledger.state_merkle_root();
        assert_ne!(root_pq_2, root_pq_1);

        // Pocket Merkle inclusion proof inside `state_tree` stays 100% valid alongside contract leaves:
        let alice_leaf = pocket_leaf_hash(
            &alice,
            ledger.pockets[&alice].state.balance,
            ledger.pockets[&alice].state.nonce,
        );
        let proof = ledger.state_tree.prove(&alice_leaf).unwrap();
        assert!(proof.verify(&alice_leaf, &ledger.state_tree.root()));

        // Reopen and compact_checkpoint produce the exact same root:
        assert_incremental_matches_full_scan(&ledger);
        drop(ledger);
        let mut reopened = PersistentLedger::open(&wal_path).unwrap();
        assert_eq!(reopened.state_merkle_root(), root_pq_2);
        reopened.compact_checkpoint().unwrap();
        assert_eq!(reopened.state_merkle_root(), root_pq_2);
        drop(reopened);

        let mut after_compact = PersistentLedger::open(&wal_path).unwrap();
        assert_eq!(after_compact.state_merkle_root(), root_pq_2);

        // `import_synced_state` must immediately invalidate/refresh `cached_state_root`:
        after_compact
            .import_synced_state(
                EpochId(5),
                Amount::from_credits(50).unwrap(),
                Amount::ZERO,
                BTreeMap::new(),
                BTreeMap::new(),
                BTreeSet::new(),
                BTreeSet::new(),
            )
            .unwrap();
        let synced_root = after_compact.state_merkle_root();
        assert_ne!(synced_root, root_pq_2);
        assert_eq!(synced_root, after_compact.compute_state_merkle_root());

        let _ = fs::remove_dir_all(&dir);
    }
}
