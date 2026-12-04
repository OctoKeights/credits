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

//! The write-ahead log record: every state change a node persists, with its tag numbers
//! and its frame.

use xcr_crypto::{HybridKeyBundle, PublicKey};
use xcr_types::{Address, Amount, EpochId, Hash32, PocketState, VaultState};

use crate::archival::ArchiveRecord;
use crate::cancel_copilots::StoredCopilot;
use crate::cancellable_sends::StoredCancellableSend;
use crate::guardian_and_family::{
    StoredGuardianKey, StoredLimitedKeyLimits, StoredLimitedKeySpend,
};
use crate::legacy_splits::StoredLegacyState;
use crate::milestone_pledges::StoredMilestonePledge;
use crate::offline_allowances::StoredOfflineAllowance;
use crate::records::{
    StoredDeed, StoredDepositFilter, StoredDrop, StoredEndorsement, StoredGroupPledge,
    StoredHeldPayment, StoredHtlc, StoredLiquidityPool, StoredOnchainHandle, StoredOrder,
    StoredPayChannel, StoredPoll, StoredScriptVault, StoredSessionState, StoredToken,
};
use crate::trade_keys::StoredTradeKey;

/// 8-byte binary header identifying a Credits v1 Write-Ahead Log.
pub const WAL_MAGIC: [u8; 8] = *b"XCRWAL01";

pub const TAG_UPSERT_POCKET: u8 = 1;
pub const TAG_RECORD_FAST_FINALITY: u8 = 2;
pub const TAG_RECORD_EPOCH_SETTLEMENT: u8 = 3;
pub const TAG_UPSERT_VAULT: u8 = 4;
pub const TAG_CLAIM_STEALTH_UTXO: u8 = 5;
pub const TAG_UPSERT_HTLC: u8 = 6;
pub const TAG_UPSERT_PAYCHAN: u8 = 7;
pub const TAG_SETTLE_CHECK: u8 = 8;
pub const TAG_UPSERT_SCRIPT_VAULT: u8 = 9;
pub const TAG_UPSERT_SESSION_STATE: u8 = 10;
pub const TAG_UPSERT_TOKEN: u8 = 11;
pub const TAG_UPSERT_GROUP_PLEDGE: u8 = 12;
pub const TAG_UPSERT_ORDER_BOOK: u8 = 13;
pub const TAG_UPSERT_HANDLE: u8 = 14;
pub const TAG_UPSERT_LANE_OR_BUNDLE: u8 = 15;
pub const TAG_UPSERT_DEED_OR_ENDORSEMENT: u8 = 16;
pub const TAG_UPSERT_GOV_OR_SHIELD: u8 = 17;
/// Retired: was `UpsertShieldedPool`, the original RingCT shielded pool, removed before mainnet
/// genesis. Never reused (`docs/UPGRADES.md` §8); a WAL holding one is refused
/// ([`is_retired_wal_tag`]).
pub const TAG_RETIRED_SHIELDED_POOL: u8 = 18;
pub const TAG_UPSERT_LIQUIDITY_POOL: u8 = 19;
pub const TAG_UPSERT_PRICE_OR_FREE_TRANSFER: u8 = 20;
pub const TAG_UPSERT_HELD_GIFT_OR_BURN: u8 = 21;
pub const TAG_UPSERT_RESTRICTED_KEY: u8 = 22;
pub const TAG_PUBLISH_KEY_BUNDLE: u8 = 23;
pub const TAG_UPSERT_PQ_POOL: u8 = 24;
pub const TAG_RECORD_SPENT_NULLIFIERS: u8 = 25;
// Phase 2 features take tags from their own blocks, so branches never collide.
pub const TAG_UPSERT_CANCELLABLE_SEND: u8 = 44;
/// WAL record tag for [`WalRecord::UpsertVaultState`] (full `VaultState` including `pending` withdrawals).
pub const TAG_UPSERT_VAULT_STATE: u8 = 46;
pub const TAG_KEEP_STEALTH_REMAINDER: u8 = 48;
/// WAL record tag for [`WalRecord::UpsertTradeKey`] (`trade_keys`).
pub const TAG_UPSERT_TRADE_KEY: u8 = 49;
/// WAL record tag for [`WalRecord::OpenSeal`].
pub const TAG_OPEN_SEAL: u8 = 54;
/// WAL record tag for [`WalRecord::ReleaseHandle`].
pub const TAG_RELEASE_HANDLE: u8 = 55;
// `TAG_UPSERT_ESTATE_ESCROW = 56` is in `legacy_splits`.
// `TAG_SET_KEY_RECORD = 57` is in `key_records`.
/// WAL record tag for [`WalRecord::SetPqPoolFastState`].
pub const TAG_SET_PQ_POOL_FAST_STATE: u8 = 61;
/// WAL record tag for [`WalRecord::SetSignalTally`].
pub const TAG_SET_SIGNAL_TALLY: u8 = 62;
/// Most signalled deployments one [`WalRecord::SetSignalTally`] may carry.
pub const MAX_SIGNAL_TALLY_ROWS: usize = 64;
/// Most anchors [`WalRecord::SetPqPoolFastState`] may carry.
pub const MAX_PQ_POOL_ANCHORS: usize = 64;
/// Most frozen rows (a nullifier and one competing spend) [`WalRecord::SetPqPoolFastState`]
/// may carry.
pub const MAX_PQ_POOL_FROZEN_ROWS: usize = 8_192;
// A new tag goes after the last one; extend `is_known_wal_tag` to cover it.
/// Most nullifiers in one `RecordSpentNullifiers` record (64 KiB).
pub const MAX_NULLIFIERS_PER_RECORD: usize = 2_048;
/// Largest encoded note in a pool record.
pub const MAX_PQ_NOTE_BYTES: usize = 4096;
/// Maximum items decoded for variable-length WAL update slices (`orders`, `assets`, `pockets`, etc.).
pub const MAX_WAL_COLLECTION_ITEMS: usize = 65_536;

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
        /// The epoch the payment was certified in. The payment shows its sender alive at
        /// that epoch, whenever a node applies it.
        epoch: EpochId,
    },
    /// Starts applying a seal: the operations and payouts recorded after it, up to the next
    /// one, run at this seal's epoch and time (`TAG_OPEN_SEAL = 54`). A Pocket an operation
    /// spends from is charged against its daily limit on the seal's day, and shown alive at the
    /// seal's epoch, whatever the node's own clock says (`docs/CONSENSUS_PONC.md` §4.2.4).
    OpenSeal { epoch: EpochId, time_unix: u64 },
    /// What the seal of `epoch` shows for the release handover (`release_handover`, tag 59):
    /// the fees it settled and each share author's verified weight, one entry per author.
    /// Written only on a network whose rules record the handover.
    RecordSealCompute {
        epoch: EpochId,
        settled_fees: Amount,
        authors: Vec<(Address, u64)>,
    },
    /// The release handover state, as compaction and catch-up sync carry it (tag 60): the
    /// summary, and part of the day's compute (`ReleaseHandoverState::snapshot_records`).
    RestoreReleaseHandover {
        summary: crate::release_handover::HandoverSummary,
        day_compute: Vec<(Address, u64)>,
    },
    /// The pool fast path's state after a seal (`TAG_SET_PQ_POOL_FAST_STATE = 61`,
    /// `docs/CONSENSUS_PONC.md` §4.3.1): it replaces [`crate::PqPoolFastState`] whole.
    SetPqPoolFastState {
        /// The note-tree root after each of the last seals, oldest first.
        anchors: Vec<Hash32>,
        /// `(nullifier key, epoch frozen in, competing transaction id)`, sorted.
        frozen: Vec<(Hash32, EpochId, Hash32)>,
    },
    /// The upgrade-signalling tally after a seal (`TAG_SET_SIGNAL_TALLY = 62`,
    /// `docs/UPGRADES.md` §3). It replaces [`crate::SignalTallyState`] whole. Written only once
    /// a signalling window has begun, so a release with no signalled deployment leaves the
    /// ledger unchanged. `rows` is `(version, yes weight, total weight, activation epoch if
    /// locked in, basis points if the window failed)`.
    SetSignalTally {
        last_epoch: Option<EpochId>,
        rows: Vec<(u16, u128, u128, Option<u64>, Option<u64>)>,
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
    /// What is left in a stealth output after a claim that took only part of it
    /// (`TAG_KEEP_STEALTH_REMAINDER = 48`). A claim empties the output; when a seal reserved
    /// less than the output held, this record puts the difference back.
    KeepStealthRemainder {
        one_time_address: Address,
        amount: Amount,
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
        /// A payee with no Pocket is given one here, holding what the cheque pays, in the same
        /// record that takes the drawer's money: cashing a cheque is one record, whole or not
        /// at all.
        auto_onboard_pocket: Option<(Address, PublicKey, PocketState)>,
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
    /// Returns `@name.xcr` to the open namespace: released by its owner (who pays the fee in
    /// `pocket_updates`), or freed at a seal because its wallet was empty and dormant
    /// (`docs/LONG_TERM_SUSTAINABILITY.md` #9).
    ReleaseHandle {
        tx_id: Hash32,
        name: String,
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
        /// `(owner, key, role, bind id)`: the bind id is the id of the bind that puts the key
        /// in force, the bind generation each use of the key signs.
        proxy_bind: Option<(Address, PublicKey, u8, Hash32)>,
        poll: Option<StoredPoll>,
        order_updates: Vec<StoredOrder>,
        asset_updates: Vec<(Address, Hash32, u64)>,
        pocket_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    /// A trade-only restricted key bound with its limits, or an order it placed
    /// (`TAG_UPSERT_TRADE_KEY = 49`, `trade_keys`). `key` is the key with its band and its
    /// daily usage after the change; an order's record also carries the order and what it
    /// moved. The key is recorded as bound in the trade-only role.
    UpsertTradeKey {
        tx_id: Hash32,
        key: StoredTradeKey,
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
    /// An owner's co-pilot record after a registration, with the fee the owner paid for it
    /// (`cancel_copilots`, tag 51).
    UpsertCopilot {
        tx_id: Hash32,
        copilot: StoredCopilot,
        pocket_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    /// A milestone pledge after a change: created, joined, a tranche released, a veto cast or
    /// withdrawn, or a refund paid (`milestone_pledges`, tag 53). `pledge` is the whole pledge
    /// after the change.
    UpsertMilestonePledge {
        tx_id: Hash32,
        pledge: StoredMilestonePledge,
        pocket_updates: Vec<(Address, Amount)>,
        fee_burned: Amount,
    },
    UpsertLegacyState {
        owner: Address,
        state: StoredLegacyState,
    },
    /// A distributed estate's heirs' claim window: opened when the estate is first paid out,
    /// updated as it pays into heirs' stealth outputs, and closed when unclaimed shares go to
    /// the heirs who claimed (`TAG_UPSERT_ESTATE_ESCROW = 56`, `docs/LONG_TERM_SUSTAINABILITY.md`
    /// #19).
    UpsertEstateEscrow {
        owner: Address,
        escrow: crate::legacy_splits::CascadingEstateEscrow,
    },
    /// An account's key record: set by a key change or an escape-key registration, and by
    /// compaction and catch-up sync (no `tx_id`). Applying it also gives the account's Pocket
    /// the record's key and commitment, drops a key bundle that is not the active key's, and
    /// rewrites the key named by the account's handles (`key_records`,
    /// `TAG_SET_KEY_RECORD = 57`, `docs/KEY_ROTATION_PLAN.md`). Written only once a signalled
    /// upgrade has switched key rotation on.
    SetKeyRecord {
        tx_id: Option<Hash32>,
        address: Address,
        record: xcr_contracts::key_rotation::KeyRecord,
        fee_burned: Amount,
        pocket_updates: Vec<(Address, Amount)>,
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
    /// `tag ‖ payload`, for carrying a record outside the WAL (catch-up sync).
    pub fn to_tagged_bytes(&self) -> Vec<u8> {
        let mut out = vec![0u8];
        out[0] = self.encode_payload_into(&mut out);
        // Debug builds (and so every test run) check that the encoder and decoder
        // agree: anything the decoder accepts must come back unchanged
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
}

impl WalRecord {
    /// The Pocket balances this record sets outright, each as `(address, new balance)`.
    pub fn pocket_updates(&self) -> &[(Address, Amount)] {
        match self {
            Self::UpsertHtlc { pocket_updates, .. }
            | Self::UpsertPayChan { pocket_updates, .. }
            | Self::SettleCheck { pocket_updates, .. }
            | Self::UpsertScriptVault { pocket_updates, .. }
            | Self::UpsertSessionState { pocket_updates, .. }
            | Self::UpsertToken { pocket_updates, .. }
            | Self::UpsertGroupPledge { pocket_updates, .. }
            | Self::UpsertOrderBook { pocket_updates, .. }
            | Self::UpsertHandle { pocket_updates, .. }
            | Self::ReleaseHandle { pocket_updates, .. }
            | Self::UpsertLaneOrBundle { pocket_updates, .. }
            | Self::UpsertDeedOrEndorsement { pocket_updates, .. }
            | Self::UpsertGovOrShield { pocket_updates, .. }
            | Self::UpsertLiquidityPool { pocket_updates, .. }
            | Self::UpsertPriceOrFreeTransfer { pocket_updates, .. }
            | Self::UpsertHeldGiftOrBurn { pocket_updates, .. }
            | Self::UpsertRestrictedKey { pocket_updates, .. }
            | Self::UpsertTradeKey { pocket_updates, .. }
            | Self::UpsertPqPool { pocket_updates, .. }
            | Self::UpsertOfflineAllowance { pocket_updates, .. }
            | Self::UpsertCancellableSend { pocket_updates, .. }
            | Self::UpsertCopilot { pocket_updates, .. }
            | Self::UpsertMilestonePledge { pocket_updates, .. }
            | Self::UpsertVaultState { pocket_updates, .. }
            | Self::SetKeyRecord { pocket_updates, .. } => pocket_updates,
            _ => &[],
        }
    }
}
