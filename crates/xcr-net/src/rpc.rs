// SPDX-License-Identifier: Apache-2.0

//! Binary Client <-> Daemon RPC Codec over `UdpQuicEndpoint` (`XQ01` + `XCR1` framing).

use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use xcr_crypto::{
    HYBRID_SIGNATURE_WITH_KEY_BYTES, PublicKey, STEALTH_KEM_CT_BYTES, STEALTH_META_ADDRESS_BYTES,
    SignatureScheme,
};
use xcr_types::{Address, Amount, EpochId, Hash32, Transaction, TransactionKind};

use crate::{ChannelTag, UdpQuicEndpoint};

mod offline_wire;
pub use offline_wire::{MAX_OFFLINE_ALLOWANCE_QUERY, OfflineAllowanceWire, OfflineClaimWire};

/// Requests sent from `xcr-cli` (or wallet SDKs) to a running `xcr-node daemon`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeRpcRequest {
    GetStatus,
    RegisterPocket {
        address: Address,
        public_key: PublicKey,
        grant_from_miner: Amount,
        daily_limit: Amount,
    },
    GetPocket {
        address: Address,
    },
    SubmitBulletproofFastPay {
        tx: Transaction,
        value_commitment: [u8; 32],
        bulletproof_672: Vec<u8>,
    },
    GetLightAccountProof {
        address: Address,
    },
    ShutdownDaemon,
    UnlockMainnetGenesis {
        btc_block_hash_hex: String,
        public_headline: String,
    },
    AnnounceStealthOutput {
        one_time_address: Address,
        ephemeral_pub: [u8; 32],
        view_tag: u8,
        /// ML-KEM-768 ciphertext of the hybrid stealth output (`docs/QUANTUM_READINESS.md` item 9).
        kem_ciphertext: Vec<u8>,
    },
    GetStealthOutputs,
    ClaimStealthUtxo {
        one_time_address: Address,
        claimant_pocket: Address,
        claimant_pubkey: PublicKey,
        spend_pub: [u8; 32],
        kdf: [u8; 32],
        /// Hybrid spend-key signature with its key bundle (5,359 bytes).
        claim_signature: Vec<u8>,
    },
    GetNetworkTelemetry,
    AnnounceStealthOutputV2 {
        one_time_address: Address,
        ephemeral_pub: [u8; 32],
        view_tag: u8,
        encrypted_memo: Vec<u8>,
        kem_ciphertext: Vec<u8>,
    },
    GetStealthOutputsV2,
    /// The next page of unclaimed stealth outputs: those after `after`, in address order.
    /// `GetStealthOutputsV2` returns the first page.
    GetStealthOutputsAfter {
        after: Address,
    },
    /// Publishes a hybrid stealth address to the node's content-addressed directory, so payers
    /// can fetch it from its short code (`xcrsid1_`). Needs no signature: the id is its hash.
    PublishStealthAddress {
        meta_bytes: Vec<u8>,
    },
    /// Fetches a published stealth address by its short-code id.
    LookupStealthAddress {
        id: Hash32,
    },
    /// Submits a quantum-safe shielded pool transaction (an encoded `xcr_stark::pool_tx::PoolTx`).
    PqPoolTransact {
        tx_bytes: Vec<u8>,
    },
    /// Lists the quantum-safe pool's encrypted notes from `start_index` (one page).
    GetPqPoolNotes {
        start_index: u32,
    },
    /// Asks which of these pool nullifiers are already spent.
    CheckPqNullifiers {
        nullifiers: Vec<[u8; 32]>,
    },
    InspectQuery {
        query: String,
    },
    LockHtlc {
        escrow_id: Hash32,
        sender: Address,
        sender_pubkey: PublicKey,
        recipient: Address,
        amount: Amount,
        fee: Amount,
        hashlock: Hash32,
        expiry_unix: u64,
        salt: [u8; 16],
        sig65: Vec<u8>,
    },
    ClaimHtlc {
        escrow_id: Hash32,
        preimage: [u8; 32],
    },
    RefundHtlc {
        escrow_id: Hash32,
    },
    GetHtlcs,
    /// Looks up a single HTLC escrow by `escrow_id` in `O(1)` (read-only). Answered with
    /// [`NodeRpcResponse::HtlcList`] holding at most one record.
    GetHtlcById {
        escrow_id: Hash32,
    },
    OpenPayChannel {
        channel_id: Hash32,
        payer: Address,
        payer_pubkey: PublicKey,
        payee: Address,
        deposit: Amount,
        fee: Amount,
        expiry_unix: u64,
        salt: [u8; 16],
        sig65: Vec<u8>,
    },
    ClosePayChannel {
        channel_id: Hash32,
        cumulative_amount: Amount,
        voucher_sig65: Vec<u8>,
    },
    GetPayChannels,
    CashOrCancelCheck {
        is_cancel: bool,
        check_bytes: Vec<u8>,
        check_id: Hash32,
        actor_pubkey: PublicKey,
        actual_amount: Amount,
        actor_sig65: Vec<u8>,
    },
    PostSwapOffer {
        offer_bytes: Vec<u8>,
    },
    GetSwapOffers,
    LockScriptVault {
        vault_id: Hash32,
        depositor: Address,
        depositor_pubkey: PublicKey,
        script_hash: Hash32,
        amount: Amount,
        fee: Amount,
        salt: [u8; 16],
        sig65: Vec<u8>,
    },
    SpendScriptVault {
        vault_id: Hash32,
        script_bytes: Vec<u8>,
        witness_bytes: Vec<u8>,
        payouts: Vec<(Address, Amount)>,
    },
    ExecuteLimitedKey {
        is_revoke: bool,
        grant_bytes: Vec<u8>,
        session_id: Hash32,
        spend_id: Hash32,
        recipient: Address,
        amount: Amount,
        fee: Amount,
        spend_salt: [u8; 16],
        actor_pubkey: PublicKey,
        actor_sig65: Vec<u8>,
        sponsor: Option<(Address, PublicKey, Vec<u8>)>,
    },
    IssueToken {
        asset_id: Hash32,
        issuer: Address,
        issuer_pubkey: PublicKey,
        ticker: String,
        total_supply: u64,
        decimals: u8,
        fee: Amount,
        salt: [u8; 16],
        sig65: Vec<u8>,
    },
    SendToken {
        xfer_id: Hash32,
        asset_id: Hash32,
        sender: Address,
        sender_pubkey: PublicKey,
        recipient: Address,
        units: u64,
        fee: Amount,
        salt: [u8; 16],
        sig65: Vec<u8>,
    },
    GetTokenBalances {
        owner: Option<Address>,
    },
    CreateGroupPledge {
        group_pledge_id: Hash32,
        creator: Address,
        creator_pubkey: PublicKey,
        beneficiary: Address,
        title: String,
        goal_amount: Amount,
        deadline_unix: u64,
        salt: [u8; 16],
        sig65: Vec<u8>,
    },
    JoinGroupPledge {
        pledge_id: Hash32,
        group_pledge_id: Hash32,
        backer: Address,
        backer_pubkey: PublicKey,
        amount: Amount,
        fee: Amount,
        salt: [u8; 16],
        sig65: Vec<u8>,
    },
    FinalizeGroupPledge {
        group_pledge_id: Hash32,
    },
    GetSupplyAndContractsSummary,
    PlaceOrder {
        order_id: Hash32,
        maker: Address,
        maker_pubkey: PublicKey,
        asset_id: Hash32,
        is_sell_asset: bool,
        asset_units: u64,
        price_bits_per_unit: u64,
        immediate_or_cancel: bool,
        fee: Amount,
        salt: [u8; 16],
        sig65: Vec<u8>,
    },
    CancelOrder {
        order_id: Hash32,
        maker: Address,
        maker_pubkey: PublicKey,
        sig65: Vec<u8>,
    },
    ConvertingPayment {
        tx_id: Hash32,
        payer: Address,
        payer_pubkey: PublicKey,
        recipient: Address,
        in_asset_id: Hash32,
        max_in_units: u64,
        out_asset_id: Option<Hash32>,
        min_out_amount_or_units: u64,
        fee: Amount,
        salt: [u8; 16],
        sig65: Vec<u8>,
    },
    TokenFeeTransfer {
        xfer_id: Hash32,
        asset_id: Hash32,
        sender: Address,
        sender_pubkey: PublicKey,
        recipient: Address,
        units: u64,
        fee_token_units: u64,
        salt: [u8; 16],
        sig65: Vec<u8>,
    },
    GetOrderBook {
        asset_id: Option<Hash32>,
    },
    RegisterOrTransferHandle {
        is_transfer: bool,
        tx_id: Hash32,
        normalized_name: String,
        actor: Address,
        actor_pubkey: PublicKey,
        target_owner: Address,
        stealth_uri: String,
        fee: Amount,
        salt: [u8; 16],
        sig65: Vec<u8>,
    },
    ResolveHandle {
        name: String,
    },
    ParallelLanePay {
        tx_id: Hash32,
        sender: Address,
        sender_pubkey: PublicKey,
        recipient: Address,
        lane_id: u32,
        lane_seq: u64,
        amount: Amount,
        fee: Amount,
        sig65: Vec<u8>,
    },
    GetDeedsAndEndorsements {
        owner_or_subject: Option<Address>,
        lane_id: u32,
    },
    ExecuteBundle {
        batch_id: Hash32,
        sender: Address,
        sender_pubkey: PublicKey,
        ops_bytes: Vec<u8>,
        max_xcr_debit: Amount,
        fee: Amount,
        salt: [u8; 16],
        sig65: Vec<u8>,
    },
    IssueOrTransferDeed {
        is_transfer: bool,
        tx_id: Hash32,
        deed_id: Hash32,
        actor: Address,
        actor_pubkey: PublicKey,
        recipient: Address,
        collection: String,
        title: String,
        content_hash: Hash32,
        fee: Amount,
        salt: [u8; 16],
        sig65: Vec<u8>,
    },
    IssueOrRevokeEndorsement {
        is_revoke: bool,
        tx_id: Hash32,
        endorsement_id: Hash32,
        endorser: Address,
        endorser_pubkey: PublicKey,
        subject: Address,
        schema: String,
        claim_commitment: Hash32,
        expiry_unix: u64,
        fee: Amount,
        salt: [u8; 16],
        sig65: Vec<u8>,
    },
    PollAction {
        /// `0 = CreateProposal`, `1 = DelegateVote`, `2 = CastVote`.
        kind: u8,
        tx_id: Hash32,
        actor: Address,
        actor_pubkey: PublicKey,
        target_id: Hash32,
        title: String,
        param_key: String,
        param_value: u64,
        deadline_unix: u64,
        choice: u8,
        salt: [u8; 16],
        sig65: Vec<u8>,
    },
    SetDepositFilter {
        tx_id: Hash32,
        owner: Address,
        owner_pubkey: PublicKey,
        min_deposit: Amount,
        strict_allowlist_only: bool,
        allowlist: Vec<Address>,
        salt: [u8; 16],
        sig65: Vec<u8>,
    },
    GetPollSummary,
    /// Looks up one deed or one endorsement by its id (read-only). Answered with
    /// [`NodeRpcResponse::LaneAndDeedSnapshot`] holding at most one of each.
    LookupDeedOrEndorsement {
        id: Hash32,
    },
    /// Reads an account's deposit filter (read-only). Answered with
    /// [`NodeRpcResponse::DepositFilterRecord`].
    GetDepositFilter {
        owner: Address,
    },
    PoolLiquidity {
        is_remove: bool,
        tx_id: Hash32,
        provider: Address,
        provider_pubkey: PublicKey,
        asset_id: Hash32,
        xcr_amount: Amount,
        asset_units_or_lp_shares: u64,
        fee: Amount,
        salt: [u8; 16],
        sig65: Vec<u8>,
    },
    BestPriceSwap {
        tx_id: Hash32,
        trader: Address,
        trader_pubkey: PublicKey,
        asset_id: Hash32,
        is_buy_asset: bool,
        amount_in_bits_or_units: u64,
        min_out_units_or_bits: u64,
        fee: Amount,
        salt: [u8; 16],
        sig65: Vec<u8>,
    },
    GetPoolsAndPrices,
    SubmitPriceReport {
        tx_id: Hash32,
        reporter: Address,
        reporter_pubkey: PublicKey,
        feed_id: String,
        price_micros: u64,
        timestamp_unix: u64,
        sig65: Vec<u8>,
    },
    LocalCurrencyPayment {
        tx_id: Hash32,
        payer: Address,
        payer_pubkey: PublicKey,
        recipient: Address,
        feed_id: String,
        fiat_cents: u64,
        max_xcr_spend: Amount,
        fee: Amount,
        salt: [u8; 16],
        sig65: Vec<u8>,
    },
    FreeDailyTransfer {
        tx_id: Hash32,
        sender: Address,
        sender_pubkey: PublicKey,
        recipient: Address,
        utc_day: u64,
        slot_index: u8,
        amount: Amount,
        sig65: Vec<u8>,
    },
    CreateHeldPayment {
        claim_id: Hash32,
        sender: Address,
        sender_pubkey: PublicKey,
        recipient: Address,
        amount: Amount,
        expiry_unix: u64,
        fee: Amount,
        salt: [u8; 16],
        sig65: Vec<u8>,
    },
    ClaimOrReclaimHeldPayment {
        claim_id: Hash32,
        actor: Address,
        actor_pubkey: PublicKey,
        sig65: Vec<u8>,
    },
    CreateDrop {
        drop_id: Hash32,
        creator: Address,
        creator_pubkey: PublicKey,
        each_amount: Amount,
        max_claims: u16,
        secret_hash: Hash32,
        expiry_unix: u64,
        fee: Amount,
        sig65: Vec<u8>,
    },
    ClaimOrReclaimDrop {
        drop_id: Hash32,
        actor: Address,
        actor_pubkey: PublicKey,
        drop_secret: [u8; 32],
    },
    BurnWithReceipt {
        burn_id: Hash32,
        burner: Address,
        burner_pubkey: PublicKey,
        asset_id: Option<Hash32>,
        amount_bits_or_units: u64,
        memo: String,
        fee: Amount,
        salt: [u8; 16],
        sig65: Vec<u8>,
    },
    BindOrUseRestrictedKey {
        is_execute: bool,
        tx_id: Hash32,
        owner: Address,
        actor_pubkey: PublicKey,
        proxy_pubkey: PublicKey,
        role: u8,
        target_id: Hash32,
        vote_choice_or_side: u8,
        units: u64,
        price_bits: u64,
        fee: Amount,
        salt: [u8; 16],
        sig65: Vec<u8>,
    },
    /// How much of each limited key has been spent and whether it was revoked (read-only).
    GetLimitedKeyStates {
        session_ids: Vec<Hash32>,
    },
    /// Sets aside an offline allowance (`docs/OFFLINE.md`). The owner signs `allowance_id`, which
    /// commits to every term.
    OpenOfflineAllowance {
        allowance_id: Hash32,
        owner: Address,
        owner_pubkey: PublicKey,
        amount: Amount,
        pay_until_unix: u64,
        fee: Amount,
        salt: [u8; 16],
        sig65: Vec<u8>,
    },
    /// Hands in a payment signed offline against an allowance (an encoded
    /// `xcr_sdk::offline_allowance::OfflinePayment`). Anyone may hand it in: it can only pay its
    /// recipient. `recipient_pubkey` lets the network open an account for a recipient who has
    /// none yet.
    ClaimOfflinePayment {
        payment_bytes: Vec<u8>,
        recipient_pubkey: Option<PublicKey>,
    },
    /// Closes an allowance after its claim window: pays what it still owes and returns the rest
    /// to its owner. Anyone may ask.
    CloseOfflineAllowance {
        allowance_id: Hash32,
    },
    /// Where these allowances and their payments stand (read-only).
    GetOfflineAllowances {
        allowance_ids: Vec<Hash32>,
    },
    /// The allowances `owner` has open, and any that closed recently (read-only, at most
    /// `MAX_OFFLINE_ALLOWANCE_QUERY`, newest last-day first). A wallet restored from its backup
    /// words finds its allowances this way.
    ListOfflineAllowances {
        owner: Address,
    },
    /// Registers a fresh vault guardian key, signed by the account's hybrid key (tag 120,
    /// `docs/QUANTUM_READINESS.md` item 12).
    RegisterGuardianKey(crate::rpc_family_guardian::GuardianRegistrationWire),
    /// Reads an account's guardian key record (read-only, tag 121). Answered with
    /// [`NodeRpcResponse::GuardianKeyRecord`].
    GetGuardianKey {
        owner: Address,
    },
    /// Changes a limited key's spending cap and end date, signed by its owner (tag 122). Family
    /// Pockets use it to raise or lower a child's cap without a new key.
    AdjustLimitedKey(crate::rpc_family_guardian::LimitedKeyAdjustWire),
    /// What the network knows about one limited key, with its latest payments (read-only, tag
    /// 123). Answered with [`NodeRpcResponse::FamilyPocketRecord`].
    GetFamilyPocket {
        session_id: Hash32,
    },
    /// Up to `limit` peers this node knows on its network and run, for a wallet's introductions
    /// (read-only). The answer is a varied sample: a few peers per network range, shuffled, and only
    /// public addresses when the asker is on the public internet. Answered with
    /// [`NodeRpcResponse::Peers`].
    GetPeers {
        limit: u16,
    },
    /// The current epoch's earn-only mining job, for wallets that mine without running a node,
    /// such as phones (read-only). Answered with [`NodeRpcResponse::MiningJob`].
    GetMiningJob,
    /// One nonce of earn-only work a wallet found. The node recomputes the share itself, so a
    /// wallet can't claim more weight than its work gives, and pays rewards only to
    /// `author_pubkey` (`xcr_ponc::WorkProof::EarnOnlyCpu`). Answered with a `ContractReceipt`.
    SubmitEarnOnlyShare {
        epoch: EpochId,
        nonce: u64,
        signal_bits: u32,
        author_pubkey: PublicKey,
    },
    /// Sends `amount` to `recipient` with a cancel window: the sender may cancel until
    /// `cancel_until_unix`, and the payment settles by itself a grace period later
    /// (`xcr_sdk::cancellable_sends`). `send_id` is the signed id.
    CreateCancellableSend {
        send_id: Hash32,
        sender: Address,
        sender_pubkey: PublicKey,
        recipient: Address,
        amount: Amount,
        cancel_until_unix: u64,
        fee: Amount,
        salt: [u8; 16],
        sig: Vec<u8>,
    },
    /// The sender cancels a cancellable send inside its window. Only the sender's signature
    /// over the cancel id counts.
    CancelCancellableSend {
        send_id: Hash32,
        sender: Address,
        sender_pubkey: PublicKey,
        sig: Vec<u8>,
    },
    /// Pending cancellable sends from or to `address` (read-only), answered with
    /// [`NodeRpcResponse::CancellableSends`].
    GetCancellableSends {
        address: Address,
    },
    /// Asks for the result of a contract operation this client sent and was told is pending
    /// ([`NodeRpcResponse::ContractPending`]). Answered with the operation's own answer once
    /// the seal that lists it has been applied, and with `ContractPending` until then
    /// (`tag 153`).
    GetContractReceipt {
        op_id: Hash32,
    },
    /// Wraps an inner request with an 8-byte stateless return-routability cookie (`tag 175`).
    WithCookie {
        cookie: [u8; 8],
        inner: Box<NodeRpcRequest>,
    },
    /// Deposits XCR from `Pocket` into on-chain 24-hour `Savings Vault` (`tag 180`).
    VaultDeposit(crate::rpc_vault_and_legacy::VaultDepositWire),
    /// Queues a time-locked withdrawal from on-chain `Savings Vault` (`tag 181`).
    VaultQueueWithdrawal(crate::rpc_vault_and_legacy::VaultQueueWire),
    /// Immediately cancels a queued Vault withdrawal using hybrid key or WOTS+ Guardian (`tag 182`).
    VaultEmergencyCancel(crate::rpc_vault_and_legacy::VaultCancelWire),
    /// Reads an account's on-chain `VaultState` and queued withdrawals (`tag 183`).
    GetVaultState {
        owner: Address,
    },
    /// Sets, updates, or clears an account's multi-recipient `LegacySplitPolicy` (`tag 184`).
    SetLegacySplitPolicy(crate::rpc_vault_and_legacy::LegacySetPolicyWire),
    /// Zero-fee signed check-in resetting `last_active_epoch` (`tag 185`).
    HeartbeatPing(crate::rpc_vault_and_legacy::HeartbeatPingWire),
    /// Starts the 30-day live-owner veto window once `inactivity_epochs` has elapsed (`tag 186`).
    BeginLegacyClaim {
        target_owner: Address,
    },
    /// Owner or WOTS+ Guardian 1-tap veto cancelling an active legacy claim (`tag 187`).
    CancelLegacyClaim(crate::rpc_vault_and_legacy::LegacyCancelClaimWire),
    /// Executes atomic basis-point percentage distribution once `grace_epochs` completes (`tag 188`).
    FinalizeLegacyDistribution {
        target_owner: Address,
    },
    /// Queries either `owner`'s own metadata status (`Some(owner)`) or a page of **strictly
    /// finalized** legacy distributions (`None`) so wallets never scan living policies (`tag 189`).
    GetLegacyStatus {
        owner: Option<Address>,
        finalized_start_index: u32,
    },
    /// Unlocks Mainnet Epoch 0 with a Bitcoin header chain (`tag 190`): the consecutive 80-byte
    /// headers from the block after the release's pinned checkpoint up to at least the sixth
    /// confirmation of the first block of 2027 (`xcr_consensus::btc_genesis`). On the wire: a
    /// `u16` header count (`7..=576`) and the headers. The earlier 160-byte header pair is gone.
    UnlockGenesisWithHeaders {
        headers: Vec<[u8; 80]>,
    },
    /// Streams a `32 KiB` Merkle-verified `xcr-node` binary chunk into the node's P2P release
    /// swarm store and broadcasts `AnnounceNodeRelease` (`tag 191`).
    SeedNodeReleaseChunk(crate::rpc_node_update::SeedNodeReleaseChunkWire),
    /// Queries live P2P self-update, canary wave, and Phase B signalling status (`tag 192`).
    GetNodeUpdateStatus,
    /// Authenticates a loopback operator command with `<data_dir>/admin.cookie` (`tag 193`).
    WithAdminToken {
        token: [u8; 32],
        inner: Box<NodeRpcRequest>,
    },
}

/// `(send_id, sender, recipient, amount, cancel_until_unix)` of a pending cancellable send.
pub type CancellableSendWireRecord = (Hash32, Address, Address, Amount, u64);

/// Request tags that belonged to the original RingCT shielded pool, removed before mainnet
/// genesis: 50 `ShieldDeposit`, 51 `ShieldRingTransfer` and 52 `GetShieldedNotes`. They are
/// retired, never reused (`docs/UPGRADES.md` §8), so an old wallet's request is refused.
pub const RETIRED_REQUEST_TAGS: [u8; 3] = [50, 51, 52];
/// Response tags retired with the original pool: 24 `ShieldedPoolSnapshot`.
pub const RETIRED_RESPONSE_TAGS: [u8; 1] = [24];

/// `(asset_id, ticker, reserve_xcr, reserve_asset, total_lp_shares)`.
pub type LiquidityPoolWireRecord = (Hash32, String, Amount, u64, u64);

/// `(feed_id, median_micros, reporter_count, latest_timestamp_unix)`.
pub type PriceFeedWireRecord = (String, u64, u32, u64);

/// `(order_id, maker, asset_id, is_sell_asset, remaining_units, price_bits_per_unit, escrowed_xcr)`.
pub type OrderWireRecord = (Hash32, Address, Hash32, bool, u64, u64, Amount);

/// `(deed_id, issuer, owner, collection, title, content_hash)`.
pub type DeedWireRecord = (Hash32, Address, Address, String, String, Hash32);

/// `(endorsement_id, endorser, subject, schema, claim_commitment, expiry_unix, revoked)`.
pub type EndorsementWireRecord = (Hash32, Address, Address, String, Hash32, u64, bool);

/// `(poll_id, title, param_key, param_value, yes_bits, no_bits, abstain_bits, deadline_unix)`.
pub type PollWireRecord = (Hash32, String, String, u64, u64, u64, u64, u64);

/// `(asset_id, ticker, total_supply, decimals, owner_balance)`.
pub type AssetWireRecord = (Hash32, String, u64, u8, u64);

/// `(group_pledge_id, title, total_pledged, goal_amount, deadline_unix, status)`.
pub type GroupPledgeWireRecord = (Hash32, String, Amount, Amount, u64, u8);

/// Wire tuple for an HTLC record: `(escrow_id, sender, recipient, amount, hashlock, expiry_unix, status, revealed_preimage)`.
pub type HtlcWireRecord = (
    Hash32,
    Address,
    Address,
    Amount,
    Hash32,
    u64,
    u8,
    Option<[u8; 32]>,
);

/// Wire tuple for a PayChan record: `(channel_id, payer, payer_pubkey, payee, deposit, expiry_unix, closed, settled_amount)`.
pub type PayChanWireRecord = (
    Hash32,
    Address,
    PublicKey,
    Address,
    Amount,
    u64,
    bool,
    Amount,
);

/// V2 stealth output record carrying `(one_time_address, amount, ephemeral_pub, view_tag, encrypted_memo, kem_ciphertext)`.
/// Stealth output record `(one_time_address, amount, ephemeral_pub, view_tag, kem_ciphertext)`.
pub type StealthOutputRecord = (Address, Amount, [u8; 32], u8, Vec<u8>);

pub type StealthOutputRecordV2 = (Address, Amount, [u8; 32], u8, Vec<u8>, Vec<u8>);

/// Responses returned by `xcr-node daemon` in 1 UDP round-trip.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeRpcResponse {
    Status {
        epoch: EpochId,
        circulating_supply: Amount,
        total_burned: Amount,
        finalized_tx_count: u64,
        state_root: Hash32,
        validator_address: Address,
    },
    PocketInfo {
        found: bool,
        balance: Amount,
        nonce: u64,
        daily_limit: Amount,
    },
    FastPayReceipt {
        accepted: bool,
        tx_id: Hash32,
        finality_latency_ms: u16,
        fee_worker: Amount,
        fee_burned: Amount,
        new_state_root: Hash32,
        message: String,
    },
    LightAccountProof {
        found: bool,
        authenticated_root: Hash32,
        balance: Amount,
        nonce: u64,
        inclusion_proof_bytes: Vec<u8>,
    },
    AckShutdown,
    Error(String),
    GenesisUnlocked {
        unlocked: bool,
        active_epoch: EpochId,
        epoch0_seed: Hash32,
        message: String,
    },
    AckStealthAnnounce,
    StealthOutputs {
        outputs: Vec<StealthOutputRecord>,
    },
    StealthClaimReceipt {
        accepted: bool,
        claimed_amount: Amount,
        fee_burned: Amount,
        new_pocket_balance: Amount,
        new_state_root: Hash32,
        message: String,
    },
    NetworkTelemetry {
        epoch: EpochId,
        circulating_supply: Amount,
        total_burned: Amount,
        finalized_tx_count: u64,
        state_root: Hash32,
        validator_address: Address,
        /// Distinct peers heard from in the last few minutes.
        connected_peers: u32,
        active_miners: u32,
        /// Distinct peers heard from in the last 24 hours. Older nodes don't send it; it then
        /// decodes as `connected_peers`.
        peers_seen_24h: u32,
    },
    StealthOutputsV2 {
        outputs: Vec<StealthOutputRecordV2>,
    },
    /// The short-code id a stealth address was published under.
    StealthAddressPublished {
        id: Hash32,
    },
    /// A stealth address lookup: the full address, or empty if this node doesn't have it (yet).
    StealthAddressLookup {
        id: Hash32,
        meta_bytes: Vec<u8>,
    },
    /// One page of the quantum-safe pool's encrypted notes, with the pool's current state.
    PqPoolNotes {
        total_notes: u32,
        start_index: u32,
        pool_balance: Amount,
        root: [u8; 32],
        notes: Vec<Vec<u8>>,
    },
    /// For each queried nullifier, whether it is spent.
    PqNullifierStatus {
        spent: Vec<bool>,
    },
    InspectResult {
        kind: u8,
        target_hex: String,
        address: Address,
        balance: Amount,
        nonce: u64,
        epoch: EpochId,
        authenticated_root: Hash32,
        inclusion_proof_bytes: Vec<u8>,
    },
    ContractReceipt {
        accepted: bool,
        contract_id: Hash32,
        amount: Amount,
        new_state_root: Hash32,
        message: String,
    },
    HtlcList {
        escrows: Vec<HtlcWireRecord>,
    },
    PayChannelList {
        channels: Vec<PayChanWireRecord>,
    },
    SwapOfferList {
        offers: Vec<Vec<u8>>,
    },
    AssetPortfolio {
        assets: Vec<AssetWireRecord>,
    },
    SupplyAndContractsSummary {
        pockets_total: Amount,
        stealth_utxos_total: Amount,
        locked_contracts_total: Amount,
        circulating_supply: Amount,
        total_burned: Amount,
        delta_conserved: bool,
        open_script_vaults: u32,
        group_pledges: Vec<GroupPledgeWireRecord>,
    },
    OrderBookSnapshot {
        orders: Vec<OrderWireRecord>,
    },
    HandleResolution {
        found: bool,
        normalized_name: String,
        owner: Address,
        stealth_uri: String,
        registered_epoch: u64,
    },
    LaneAndDeedSnapshot {
        next_lane_seq: u64,
        deeds: Vec<DeedWireRecord>,
        endorsements: Vec<EndorsementWireRecord>,
    },
    PollSnapshot {
        polls: Vec<PollWireRecord>,
        total_delegates: u32,
    },
    PoolsAndPricesSnapshot {
        pools: Vec<LiquidityPoolWireRecord>,
        feeds: Vec<PriceFeedWireRecord>,
    },
    /// One `(session_id, spent so far, revoked)` row per queried limited key, in query order.
    /// A key the network has never seen reports nothing spent and not revoked.
    LimitedKeyStates {
        states: Vec<(Hash32, Amount, bool)>,
    },
    /// Peers for a wallet's introductions (`GetPeers`): addresses where nodes answer both the
    /// peer protocol and wallet requests.
    Peers {
        peers: Vec<SocketAddr>,
    },
    /// The work a wallet mines on this epoch (`GetMiningJob`). `mining_open` is false while the
    /// node isn't accepting shares (before genesis, or while it catches up).
    MiningJob {
        epoch: EpochId,
        epoch_seed: Hash32,
        min_cpu_zero_bits: u32,
        scratchpad_words: u32,
        rounds: u32,
        ms_left_in_epoch: u32,
        mining_open: bool,
    },
    /// An account's deposit filter. `active` is false when it has none, or has cleared it.
    DepositFilterRecord {
        owner: Address,
        active: bool,
        min_deposit: Amount,
        strict_allowlist_only: bool,
        allowlist: Vec<Address>,
    },
    /// One record per queried offline allowance, in query order.
    OfflineAllowanceStates {
        states: Vec<OfflineAllowanceWire>,
    },
    /// An account's guardian key record (tag 75).
    GuardianKeyRecord(crate::rpc_family_guardian::GuardianKeyWire),
    /// One limited key's state, owner changes and latest payments (tag 76).
    FamilyPocketRecord(crate::rpc_family_guardian::FamilyPocketWire),
    /// Pending cancellable sends from or to the queried address, at most
    /// [`MAX_CANCELLABLE_SENDS_REPLY`], with the node's clock and the grace after each deadline
    /// before the send settles, so a wallet can show "cancellable for 12 min".
    CancellableSends {
        now_unix: u64,
        settle_grace_secs: u64,
        sends: Vec<CancellableSendWireRecord>,
    },
    /// 9-byte stateless anti-amplification challenge (`tag 105`); `rpc_call` echoes it automatically.
    RetryWithCookie {
        cookie: [u8; 8],
    },
    /// The node holds this contract operation and has passed it on, but no seal has run it yet
    /// (`tag 106`). Contract operations run only where a certified epoch seal lists them, in
    /// the seal's order and at the seal's time, so every node gets the same result. Sending the
    /// same request again returns this until the operation has run, and its receipt after
    /// that. [`rpc_call`] and [`PersistentRpcChannel::call`] do that by themselves.
    ContractPending {
        /// The operation's id: `contract_op_id` of the encoded request.
        op_id: Hash32,
        /// When it is worth asking again.
        retry_after_ms: u32,
    },
    /// On-chain `VaultState` snapshot (`tag 110`).
    VaultInfo(crate::rpc_vault_and_legacy::VaultInfoWire),
    /// Metadata-only Heartbeat Legacy Split status for the account owner (`tag 111`).
    LegacyOwnerStatus(crate::rpc_vault_and_legacy::LegacyOwnerStatusWire),
    /// Page of **strictly finalized** legacy distributions (`tag 112`).
    FinalizedLegacyPage {
        total_finalized: u32,
        start_index: u32,
        entries: Vec<crate::rpc_vault_and_legacy::FinalizedLegacyEntryWire>,
    },
    /// Live P2P self-update, canary wave, and Phase B signalling status (`tag 113`).
    NodeUpdateStatus(crate::rpc_node_update::NodeUpdateStatusWire),
}

impl NodeRpcRequest {
    pub fn encoded_size_hint(&self) -> usize {
        match self {
            Self::GetStatus
            | Self::ShutdownDaemon
            | Self::GetStealthOutputs
            | Self::GetNetworkTelemetry
            | Self::GetStealthOutputsV2
            | Self::GetHtlcs
            | Self::GetPayChannels
            | Self::GetSwapOffers
            | Self::GetSupplyAndContractsSummary
            | Self::GetPollSummary
            | Self::GetPoolsAndPrices => 1,
            Self::GetStealthOutputsAfter { .. } => 33,
            Self::RegisterPocket { .. } => 82,
            Self::GetPocket { .. }
            | Self::GetLightAccountProof { .. }
            | Self::RefundHtlc { .. }
            | Self::GetHtlcById { .. }
            | Self::FinalizeGroupPledge { .. } => 33,
            Self::SubmitBulletproofFastPay {
                tx,
                bulletproof_672,
                ..
            } => {
                let null_extra = match &tx.kind {
                    TransactionKind::FastTransfer {
                        innocence_nullifier: Some(_),
                        ..
                    } => 32,
                    _ => 0,
                };
                195 + null_extra + tx.signature_bytes.len() + bulletproof_672.len()
            }
            Self::UnlockMainnetGenesis {
                btc_block_hash_hex,
                public_headline,
            } => 9 + btc_block_hash_hex.len() + public_headline.len(),
            Self::AnnounceStealthOutput { kem_ciphertext, .. } => 70 + kem_ciphertext.len(),
            Self::ClaimStealthUtxo {
                claim_signature, ..
            } => 166 + claim_signature.len(),
            Self::AnnounceStealthOutputV2 {
                encrypted_memo,
                kem_ciphertext,
                ..
            } => 74 + encrypted_memo.len() + kem_ciphertext.len(),
            Self::InspectQuery { query } => 5 + query.len(),
            Self::LockHtlc { .. } => 267,
            Self::ClaimHtlc { .. } => 65,
            Self::OpenPayChannel { .. } | Self::CreateHeldPayment { .. } => 235,
            Self::ClosePayChannel { .. } => 106,
            Self::CashOrCancelCheck { check_bytes, .. } => 144 + check_bytes.len(),
            Self::PostSwapOffer { offer_bytes } => 5 + offer_bytes.len(),
            Self::LockScriptVault { .. } | Self::JoinGroupPledge { .. } => 227,
            Self::SpendScriptVault {
                script_bytes,
                witness_bytes,
                payouts,
                ..
            } => 42 + script_bytes.len() + witness_bytes.len() + payouts.len() * 40,
            Self::ExecuteLimitedKey {
                grant_bytes,
                sponsor,
                ..
            } => 233 + grant_bytes.len() + if sponsor.is_some() { 130 } else { 0 },
            Self::IssueToken { ticker, .. } => 200 + ticker.len(),
            Self::SendToken { .. } | Self::TokenFeeTransfer { .. } => 259,
            Self::GetTokenBalances { owner } => 2 + if owner.is_some() { 32 } else { 0 },
            Self::CreateGroupPledge { title, .. } => 231 + title.len(),
            Self::PlaceOrder { .. } => 237,
            Self::CancelOrder { .. } | Self::ClaimOrReclaimHeldPayment { .. } => 163,
            Self::ConvertingPayment { out_asset_id, .. } => {
                268 + if out_asset_id.is_some() { 32 } else { 0 }
            }
            Self::GetOrderBook { asset_id } => 2 + if asset_id.is_some() { 32 } else { 0 },
            Self::RegisterOrTransferHandle {
                normalized_name,
                stealth_uri,
                ..
            } => 228 + normalized_name.len() + stealth_uri.len(),
            Self::ResolveHandle { name } => 5 + name.len(),
            Self::PublishStealthAddress { meta_bytes } => 5 + meta_bytes.len(),
            Self::LookupStealthAddress { .. } => 33,
            Self::PqPoolTransact { tx_bytes } => 5 + tx_bytes.len(),
            Self::GetPqPoolNotes { .. } => 5,
            Self::CheckPqNullifiers { nullifiers } => 2 + 32 * nullifiers.len(),
            Self::ParallelLanePay { .. } => 223,
            Self::GetDeedsAndEndorsements {
                owner_or_subject, ..
            } => 6 + if owner_or_subject.is_some() { 32 } else { 0 },
            Self::ExecuteBundle { ops_bytes, .. } => 199 + ops_bytes.len(),
            Self::IssueOrTransferDeed {
                collection, title, ..
            } => 292 + collection.len() + title.len(),
            Self::IssueOrRevokeEndorsement { schema, .. } => 296 + schema.len(),
            Self::PollAction {
                title, param_key, ..
            } => 237 + title.len() + param_key.len(),
            Self::SetDepositFilter { allowlist, .. } => 189 + allowlist.len() * 32,
            Self::PoolLiquidity { .. } | Self::BestPriceSwap { .. } => 236,
            Self::SubmitPriceReport { feed_id, .. } => 183 + feed_id.len(),
            Self::LocalCurrencyPayment { feed_id, .. } => 239 + feed_id.len(),
            Self::FreeDailyTransfer { .. } => 212,
            Self::CreateDrop { .. } => 221,
            Self::ClaimOrReclaimDrop { .. } => 130,
            Self::BurnWithReceipt { asset_id, memo, .. } => {
                200 + if asset_id.is_some() { 32 } else { 0 } + memo.len()
            }
            Self::BindOrUseRestrictedKey { .. } => 271,
            Self::GetLimitedKeyStates { session_ids } => 2 + 32 * session_ids.len(),
            Self::GetPeers { .. } => 3,
            Self::GetMiningJob => 1,
            Self::SubmitEarnOnlyShare { .. } => 1 + 8 + 8 + 4 + 33,
            Self::LookupDeedOrEndorsement { .. } | Self::GetDepositFilter { .. } => 33,
            Self::OpenOfflineAllowance { .. }
            | Self::ClaimOfflinePayment { .. }
            | Self::CloseOfflineAllowance { .. }
            | Self::GetOfflineAllowances { .. }
            | Self::ListOfflineAllowances { .. } => offline_wire::request_size_hint(self),
            Self::RegisterGuardianKey(_)
            | Self::GetGuardianKey { .. }
            | Self::AdjustLimitedKey(_)
            | Self::GetFamilyPocket { .. } => crate::rpc_family_guardian::request_size_hint(self),
            Self::CreateCancellableSend { sig, .. } => 186 + sig.len(),
            Self::CancelCancellableSend { sig, .. } => 102 + sig.len(),
            Self::GetCancellableSends { .. } => 33,
            Self::GetContractReceipt { .. } => 33,
            Self::WithCookie { .. }
            | Self::VaultDeposit(_)
            | Self::VaultQueueWithdrawal(_)
            | Self::VaultEmergencyCancel(_)
            | Self::GetVaultState { .. }
            | Self::SetLegacySplitPolicy(_)
            | Self::HeartbeatPing(_)
            | Self::BeginLegacyClaim { .. }
            | Self::CancelLegacyClaim(_)
            | Self::FinalizeLegacyDistribution { .. }
            | Self::GetLegacyStatus { .. }
            | Self::UnlockGenesisWithHeaders { .. } => {
                crate::rpc_vault_and_legacy::request_size_hint(self)
            }
            Self::SeedNodeReleaseChunk(_) | Self::GetNodeUpdateStatus => {
                crate::rpc_node_update::request_size_hint(self)
            }
            Self::WithAdminToken { inner, .. } => 1 + 32 + 4 + inner.encoded_size_hint(),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_size_hint());
        self.encode_into(&mut out);
        // Debug builds (and so every test run) check that the hand-written encoder and
        // decoder agree: anything the decoder accepts must come back unchanged
        // (`docs/CODE_EFFICIENCY_AND_QUALITY.md` §5.2). Deliberately invalid values, which
        // tests encode to check they are refused, are skipped.
        #[cfg(debug_assertions)]
        if let Some(back) = Self::decode(&out) {
            assert_eq!(&back, self, "wire message encoder and decoder disagree");
        }
        out
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.reserve(self.encoded_size_hint());
        match self {
            Self::GetStatus => out.push(1),
            Self::RegisterPocket {
                address,
                public_key,
                grant_from_miner,
                daily_limit,
            } => {
                out.push(2);
                out.extend_from_slice(address.as_bytes());
                out.push(public_key.scheme as u8);
                out.extend_from_slice(public_key.merkle_root.as_bytes());
                out.extend_from_slice(&grant_from_miner.bits().to_le_bytes());
                out.extend_from_slice(&daily_limit.bits().to_le_bytes());
            }
            Self::GetPocket { address } => {
                out.push(3);
                out.extend_from_slice(address.as_bytes());
            }
            Self::SubmitBulletproofFastPay {
                tx,
                value_commitment,
                bulletproof_672,
            } => {
                let TransactionKind::FastTransfer {
                    from,
                    to_stealth,
                    stealth_view_tag,
                    amount,
                    fee,
                    nonce,
                    commitment,
                    innocence_nullifier,
                } = &tx.kind
                else {
                    panic!("SubmitBulletproofFastPay requires FastTransfer");
                };
                out.push(4);
                out.extend_from_slice(tx.id.as_bytes());
                out.extend_from_slice(from.as_bytes());
                out.extend_from_slice(to_stealth.as_bytes());
                out.push(*stealth_view_tag);
                out.extend_from_slice(&amount.bits().to_le_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(&nonce.to_le_bytes());
                out.extend_from_slice(commitment.as_bytes());
                match innocence_nullifier {
                    Some(n) => {
                        out.push(1);
                        out.extend_from_slice(n.as_bytes());
                    }
                    None => out.push(0),
                }
                push_bytes(out, &tx.signature_bytes);
                out.extend_from_slice(value_commitment);
                push_bytes(out, bulletproof_672);
            }
            Self::ShutdownDaemon => out.push(5),
            Self::GetLightAccountProof { address } => {
                out.push(6);
                out.extend_from_slice(address.as_bytes());
            }
            Self::UnlockMainnetGenesis {
                btc_block_hash_hex,
                public_headline,
            } => {
                out.push(7);
                push_bytes(out, btc_block_hash_hex.as_bytes());
                push_bytes(out, public_headline.as_bytes());
            }
            Self::AnnounceStealthOutput {
                one_time_address,
                ephemeral_pub,
                view_tag,
                kem_ciphertext,
            } => {
                out.push(8);
                out.extend_from_slice(one_time_address.as_bytes());
                out.extend_from_slice(ephemeral_pub);
                out.push(*view_tag);
                push_bytes(out, kem_ciphertext);
            }
            Self::GetStealthOutputs => out.push(9),
            Self::ClaimStealthUtxo {
                one_time_address,
                claimant_pocket,
                claimant_pubkey,
                spend_pub,
                kdf,
                claim_signature,
            } => {
                out.push(10);
                out.extend_from_slice(one_time_address.as_bytes());
                out.extend_from_slice(claimant_pocket.as_bytes());
                out.push(claimant_pubkey.scheme as u8);
                out.extend_from_slice(claimant_pubkey.merkle_root.as_bytes());
                out.extend_from_slice(spend_pub);
                out.extend_from_slice(kdf);
                push_bytes(out, claim_signature);
            }
            Self::GetNetworkTelemetry => out.push(11),
            Self::AnnounceStealthOutputV2 {
                one_time_address,
                ephemeral_pub,
                view_tag,
                encrypted_memo,
                kem_ciphertext,
            } => {
                out.push(12);
                out.extend_from_slice(one_time_address.as_bytes());
                out.extend_from_slice(ephemeral_pub);
                out.push(*view_tag);
                push_bytes(out, encrypted_memo);
                push_bytes(out, kem_ciphertext);
            }
            Self::GetStealthOutputsV2 => out.push(13),
            Self::GetStealthOutputsAfter { after } => {
                out.push(70);
                out.extend_from_slice(after.as_bytes());
            }
            Self::InspectQuery { query } => {
                out.push(14);
                push_bytes(out, query.as_bytes());
            }
            Self::LockHtlc {
                escrow_id,
                sender,
                sender_pubkey,
                recipient,
                amount,
                fee,
                hashlock,
                expiry_unix,
                salt,
                sig65,
            } => {
                out.push(15);
                out.extend_from_slice(escrow_id.as_bytes());
                out.extend_from_slice(sender.as_bytes());
                out.push(sender_pubkey.scheme as u8);
                out.extend_from_slice(sender_pubkey.merkle_root.as_bytes());
                out.extend_from_slice(recipient.as_bytes());
                out.extend_from_slice(&amount.bits().to_le_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(hashlock.as_bytes());
                out.extend_from_slice(&expiry_unix.to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::ClaimHtlc {
                escrow_id,
                preimage,
            } => {
                out.push(16);
                out.extend_from_slice(escrow_id.as_bytes());
                out.extend_from_slice(preimage);
            }
            Self::RefundHtlc { escrow_id } => {
                out.push(17);
                out.extend_from_slice(escrow_id.as_bytes());
            }
            Self::GetHtlcs => out.push(18),
            Self::GetHtlcById { escrow_id } => {
                out.push(92);
                out.extend_from_slice(escrow_id.as_bytes());
            }
            Self::OpenPayChannel {
                channel_id,
                payer,
                payer_pubkey,
                payee,
                deposit,
                fee,
                expiry_unix,
                salt,
                sig65,
            } => {
                out.push(19);
                out.extend_from_slice(channel_id.as_bytes());
                out.extend_from_slice(payer.as_bytes());
                out.push(payer_pubkey.scheme as u8);
                out.extend_from_slice(payer_pubkey.merkle_root.as_bytes());
                out.extend_from_slice(payee.as_bytes());
                out.extend_from_slice(&deposit.bits().to_le_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(&expiry_unix.to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::ClosePayChannel {
                channel_id,
                cumulative_amount,
                voucher_sig65,
            } => {
                out.push(20);
                out.extend_from_slice(channel_id.as_bytes());
                out.extend_from_slice(&cumulative_amount.bits().to_le_bytes());
                push_bytes(out, voucher_sig65);
            }
            Self::GetPayChannels => out.push(21),
            Self::CashOrCancelCheck {
                is_cancel,
                check_bytes,
                check_id,
                actor_pubkey,
                actual_amount,
                actor_sig65,
            } => {
                out.push(22);
                out.push(*is_cancel as u8);
                push_bytes(out, check_bytes);
                out.extend_from_slice(check_id.as_bytes());
                out.push(actor_pubkey.scheme as u8);
                out.extend_from_slice(actor_pubkey.merkle_root.as_bytes());
                out.extend_from_slice(&actual_amount.bits().to_le_bytes());
                push_bytes(out, actor_sig65);
            }
            Self::PostSwapOffer { offer_bytes } => {
                out.push(23);
                push_bytes(out, offer_bytes);
            }
            Self::GetSwapOffers => out.push(24),
            Self::LockScriptVault {
                vault_id,
                depositor,
                depositor_pubkey,
                script_hash,
                amount,
                fee,
                salt,
                sig65,
            } => {
                out.push(25);
                out.extend_from_slice(vault_id.as_bytes());
                out.extend_from_slice(depositor.as_bytes());
                out.push(depositor_pubkey.scheme as u8);
                out.extend_from_slice(depositor_pubkey.merkle_root.as_bytes());
                out.extend_from_slice(script_hash.as_bytes());
                out.extend_from_slice(&amount.bits().to_le_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::SpendScriptVault {
                vault_id,
                script_bytes,
                witness_bytes,
                payouts,
            } => {
                out.push(26);
                out.extend_from_slice(vault_id.as_bytes());
                push_bytes(out, script_bytes);
                push_bytes(out, witness_bytes);
                out.push(payouts.len() as u8);
                for (a, amt) in payouts {
                    out.extend_from_slice(a.as_bytes());
                    out.extend_from_slice(&amt.bits().to_le_bytes());
                }
            }
            Self::ExecuteLimitedKey {
                is_revoke,
                grant_bytes,
                session_id,
                spend_id,
                recipient,
                amount,
                fee,
                spend_salt,
                actor_pubkey,
                actor_sig65,
                sponsor,
            } => {
                out.push(27);
                out.push(*is_revoke as u8);
                push_bytes(out, grant_bytes);
                out.extend_from_slice(session_id.as_bytes());
                out.extend_from_slice(spend_id.as_bytes());
                out.extend_from_slice(recipient.as_bytes());
                out.extend_from_slice(&amount.bits().to_le_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(spend_salt);
                out.push(actor_pubkey.scheme as u8);
                out.extend_from_slice(actor_pubkey.merkle_root.as_bytes());
                push_bytes(out, actor_sig65);
                match sponsor {
                    Some((sp_addr, sp_pk, sp_sig)) => {
                        out.push(1);
                        out.extend_from_slice(sp_addr.as_bytes());
                        out.push(sp_pk.scheme as u8);
                        out.extend_from_slice(sp_pk.merkle_root.as_bytes());
                        push_bytes(out, sp_sig);
                    }
                    None => out.push(0),
                }
            }
            Self::IssueToken {
                asset_id,
                issuer,
                issuer_pubkey,
                ticker,
                total_supply,
                decimals,
                fee,
                salt,
                sig65,
            } => {
                out.push(28);
                out.extend_from_slice(asset_id.as_bytes());
                out.extend_from_slice(issuer.as_bytes());
                out.push(issuer_pubkey.scheme as u8);
                out.extend_from_slice(issuer_pubkey.merkle_root.as_bytes());
                push_bytes(out, ticker.as_bytes());
                out.extend_from_slice(&total_supply.to_le_bytes());
                out.push(*decimals);
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::SendToken {
                xfer_id,
                asset_id,
                sender,
                sender_pubkey,
                recipient,
                units,
                fee,
                salt,
                sig65,
            } => {
                out.push(29);
                out.extend_from_slice(xfer_id.as_bytes());
                out.extend_from_slice(asset_id.as_bytes());
                out.extend_from_slice(sender.as_bytes());
                out.push(sender_pubkey.scheme as u8);
                out.extend_from_slice(sender_pubkey.merkle_root.as_bytes());
                out.extend_from_slice(recipient.as_bytes());
                out.extend_from_slice(&units.to_le_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::GetTokenBalances { owner } => {
                out.push(30);
                match owner {
                    Some(a) => {
                        out.push(1);
                        out.extend_from_slice(a.as_bytes());
                    }
                    None => out.push(0),
                }
            }
            Self::CreateGroupPledge {
                group_pledge_id,
                creator,
                creator_pubkey,
                beneficiary,
                title,
                goal_amount,
                deadline_unix,
                salt,
                sig65,
            } => {
                out.push(31);
                out.extend_from_slice(group_pledge_id.as_bytes());
                out.extend_from_slice(creator.as_bytes());
                out.push(creator_pubkey.scheme as u8);
                out.extend_from_slice(creator_pubkey.merkle_root.as_bytes());
                out.extend_from_slice(beneficiary.as_bytes());
                push_bytes(out, title.as_bytes());
                out.extend_from_slice(&goal_amount.bits().to_le_bytes());
                out.extend_from_slice(&deadline_unix.to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::JoinGroupPledge {
                pledge_id,
                group_pledge_id,
                backer,
                backer_pubkey,
                amount,
                fee,
                salt,
                sig65,
            } => {
                out.push(32);
                out.extend_from_slice(pledge_id.as_bytes());
                out.extend_from_slice(group_pledge_id.as_bytes());
                out.extend_from_slice(backer.as_bytes());
                out.push(backer_pubkey.scheme as u8);
                out.extend_from_slice(backer_pubkey.merkle_root.as_bytes());
                out.extend_from_slice(&amount.bits().to_le_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::FinalizeGroupPledge { group_pledge_id } => {
                out.push(33);
                out.extend_from_slice(group_pledge_id.as_bytes());
            }
            Self::GetSupplyAndContractsSummary => out.push(34),
            Self::PlaceOrder {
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
            } => {
                out.push(35);
                out.extend_from_slice(order_id.as_bytes());
                out.extend_from_slice(maker.as_bytes());
                push_pubkey(out, maker_pubkey);
                out.extend_from_slice(asset_id.as_bytes());
                out.push(*is_sell_asset as u8);
                out.extend_from_slice(&asset_units.to_le_bytes());
                out.extend_from_slice(&price_bits_per_unit.to_le_bytes());
                out.push(*immediate_or_cancel as u8);
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::CancelOrder {
                order_id,
                maker,
                maker_pubkey,
                sig65,
            } => {
                out.push(36);
                out.extend_from_slice(order_id.as_bytes());
                out.extend_from_slice(maker.as_bytes());
                push_pubkey(out, maker_pubkey);
                push_bytes(out, sig65);
            }
            Self::ConvertingPayment {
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
            } => {
                out.push(37);
                out.extend_from_slice(tx_id.as_bytes());
                out.extend_from_slice(payer.as_bytes());
                push_pubkey(out, payer_pubkey);
                out.extend_from_slice(recipient.as_bytes());
                out.extend_from_slice(in_asset_id.as_bytes());
                out.extend_from_slice(&max_in_units.to_le_bytes());
                match out_asset_id {
                    Some(aid) => {
                        out.push(1);
                        out.extend_from_slice(aid.as_bytes());
                    }
                    None => out.push(0),
                }
                out.extend_from_slice(&min_out_amount_or_units.to_le_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::TokenFeeTransfer {
                xfer_id,
                asset_id,
                sender,
                sender_pubkey,
                recipient,
                units,
                fee_token_units,
                salt,
                sig65,
            } => {
                out.push(38);
                out.extend_from_slice(xfer_id.as_bytes());
                out.extend_from_slice(asset_id.as_bytes());
                out.extend_from_slice(sender.as_bytes());
                push_pubkey(out, sender_pubkey);
                out.extend_from_slice(recipient.as_bytes());
                out.extend_from_slice(&units.to_le_bytes());
                out.extend_from_slice(&fee_token_units.to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::GetOrderBook { asset_id } => {
                out.push(39);
                match asset_id {
                    Some(aid) => {
                        out.push(1);
                        out.extend_from_slice(aid.as_bytes());
                    }
                    None => out.push(0),
                }
            }
            Self::RegisterOrTransferHandle {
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
            } => {
                out.push(40);
                out.push(*is_transfer as u8);
                out.extend_from_slice(tx_id.as_bytes());
                push_bytes(out, normalized_name.as_bytes());
                out.extend_from_slice(actor.as_bytes());
                push_pubkey(out, actor_pubkey);
                out.extend_from_slice(target_owner.as_bytes());
                push_bytes(out, stealth_uri.as_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::ResolveHandle { name } => {
                out.push(41);
                push_bytes(out, name.as_bytes());
            }
            Self::PublishStealthAddress { meta_bytes } => {
                out.push(65);
                push_bytes(out, meta_bytes);
            }
            Self::LookupStealthAddress { id } => {
                out.push(66);
                out.extend_from_slice(id.as_bytes());
            }
            Self::PqPoolTransact { tx_bytes } => {
                out.push(67);
                push_bytes(out, tx_bytes);
            }
            Self::GetPqPoolNotes { start_index } => {
                out.push(68);
                out.extend_from_slice(&start_index.to_le_bytes());
            }
            Self::CheckPqNullifiers { nullifiers } => {
                out.push(69);
                out.push(nullifiers.len() as u8);
                nullifiers.iter().for_each(|n| out.extend_from_slice(n));
            }
            Self::ParallelLanePay {
                tx_id,
                sender,
                sender_pubkey,
                recipient,
                lane_id,
                lane_seq,
                amount,
                fee,
                sig65,
            } => {
                out.push(42);
                out.extend_from_slice(tx_id.as_bytes());
                out.extend_from_slice(sender.as_bytes());
                push_pubkey(out, sender_pubkey);
                out.extend_from_slice(recipient.as_bytes());
                out.extend_from_slice(&lane_id.to_le_bytes());
                out.extend_from_slice(&lane_seq.to_le_bytes());
                out.extend_from_slice(&amount.bits().to_le_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                push_bytes(out, sig65);
            }
            Self::GetDeedsAndEndorsements {
                owner_or_subject,
                lane_id,
            } => {
                out.push(43);
                match owner_or_subject {
                    Some(a) => {
                        out.push(1);
                        out.extend_from_slice(a.as_bytes());
                    }
                    None => out.push(0),
                }
                out.extend_from_slice(&lane_id.to_le_bytes());
            }
            Self::ExecuteBundle {
                batch_id,
                sender,
                sender_pubkey,
                ops_bytes,
                max_xcr_debit,
                fee,
                salt,
                sig65,
            } => {
                out.push(44);
                out.extend_from_slice(batch_id.as_bytes());
                out.extend_from_slice(sender.as_bytes());
                push_pubkey(out, sender_pubkey);
                push_bytes(out, ops_bytes);
                out.extend_from_slice(&max_xcr_debit.bits().to_le_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::IssueOrTransferDeed {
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
            } => {
                out.push(45);
                out.push(*is_transfer as u8);
                out.extend_from_slice(tx_id.as_bytes());
                out.extend_from_slice(deed_id.as_bytes());
                out.extend_from_slice(actor.as_bytes());
                push_pubkey(out, actor_pubkey);
                out.extend_from_slice(recipient.as_bytes());
                push_bytes(out, collection.as_bytes());
                push_bytes(out, title.as_bytes());
                out.extend_from_slice(content_hash.as_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::IssueOrRevokeEndorsement {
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
            } => {
                out.push(46);
                out.push(*is_revoke as u8);
                out.extend_from_slice(tx_id.as_bytes());
                out.extend_from_slice(endorsement_id.as_bytes());
                out.extend_from_slice(endorser.as_bytes());
                push_pubkey(out, endorser_pubkey);
                out.extend_from_slice(subject.as_bytes());
                push_bytes(out, schema.as_bytes());
                out.extend_from_slice(claim_commitment.as_bytes());
                out.extend_from_slice(&expiry_unix.to_le_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::PollAction {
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
            } => {
                out.push(47);
                out.push(*kind);
                out.extend_from_slice(tx_id.as_bytes());
                out.extend_from_slice(actor.as_bytes());
                push_pubkey(out, actor_pubkey);
                out.extend_from_slice(target_id.as_bytes());
                push_bytes(out, title.as_bytes());
                push_bytes(out, param_key.as_bytes());
                out.extend_from_slice(&param_value.to_le_bytes());
                out.extend_from_slice(&deadline_unix.to_le_bytes());
                out.push(*choice);
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::SetDepositFilter {
                tx_id,
                owner,
                owner_pubkey,
                min_deposit,
                strict_allowlist_only,
                allowlist,
                salt,
                sig65,
            } => {
                out.push(48);
                out.extend_from_slice(tx_id.as_bytes());
                out.extend_from_slice(owner.as_bytes());
                push_pubkey(out, owner_pubkey);
                out.extend_from_slice(&min_deposit.bits().to_le_bytes());
                out.push(*strict_allowlist_only as u8);
                out.push(allowlist.len() as u8);
                for a in allowlist {
                    out.extend_from_slice(a.as_bytes());
                }
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::GetPollSummary => out.push(49),
            // Tags 50, 51 and 52 are retired (`RETIRED_REQUEST_TAGS`).
            Self::PoolLiquidity {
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
            } => {
                out.push(53);
                out.push(*is_remove as u8);
                out.extend_from_slice(tx_id.as_bytes());
                out.extend_from_slice(provider.as_bytes());
                push_pubkey(out, provider_pubkey);
                out.extend_from_slice(asset_id.as_bytes());
                out.extend_from_slice(&xcr_amount.bits().to_le_bytes());
                out.extend_from_slice(&asset_units_or_lp_shares.to_le_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::BestPriceSwap {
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
            } => {
                out.push(54);
                out.extend_from_slice(tx_id.as_bytes());
                out.extend_from_slice(trader.as_bytes());
                push_pubkey(out, trader_pubkey);
                out.extend_from_slice(asset_id.as_bytes());
                out.push(*is_buy_asset as u8);
                out.extend_from_slice(&amount_in_bits_or_units.to_le_bytes());
                out.extend_from_slice(&min_out_units_or_bits.to_le_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::GetPoolsAndPrices => out.push(55),
            Self::SubmitPriceReport {
                tx_id,
                reporter,
                reporter_pubkey,
                feed_id,
                price_micros,
                timestamp_unix,
                sig65,
            } => {
                out.push(56);
                out.extend_from_slice(tx_id.as_bytes());
                out.extend_from_slice(reporter.as_bytes());
                push_pubkey(out, reporter_pubkey);
                push_bytes(out, feed_id.as_bytes());
                out.extend_from_slice(&price_micros.to_le_bytes());
                out.extend_from_slice(&timestamp_unix.to_le_bytes());
                push_bytes(out, sig65);
            }
            Self::LocalCurrencyPayment {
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
            } => {
                out.push(57);
                out.extend_from_slice(tx_id.as_bytes());
                out.extend_from_slice(payer.as_bytes());
                push_pubkey(out, payer_pubkey);
                out.extend_from_slice(recipient.as_bytes());
                push_bytes(out, feed_id.as_bytes());
                out.extend_from_slice(&fiat_cents.to_le_bytes());
                out.extend_from_slice(&max_xcr_spend.bits().to_le_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::FreeDailyTransfer {
                tx_id,
                sender,
                sender_pubkey,
                recipient,
                utc_day,
                slot_index,
                amount,
                sig65,
            } => {
                out.push(58);
                out.extend_from_slice(tx_id.as_bytes());
                out.extend_from_slice(sender.as_bytes());
                push_pubkey(out, sender_pubkey);
                out.extend_from_slice(recipient.as_bytes());
                out.extend_from_slice(&utc_day.to_le_bytes());
                out.push(*slot_index);
                out.extend_from_slice(&amount.bits().to_le_bytes());
                push_bytes(out, sig65);
            }
            Self::CreateHeldPayment {
                claim_id,
                sender,
                sender_pubkey,
                recipient,
                amount,
                expiry_unix,
                fee,
                salt,
                sig65,
            } => {
                out.push(59);
                out.extend_from_slice(claim_id.as_bytes());
                out.extend_from_slice(sender.as_bytes());
                push_pubkey(out, sender_pubkey);
                out.extend_from_slice(recipient.as_bytes());
                out.extend_from_slice(&amount.bits().to_le_bytes());
                out.extend_from_slice(&expiry_unix.to_le_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::ClaimOrReclaimHeldPayment {
                claim_id,
                actor,
                actor_pubkey,
                sig65,
            } => {
                out.push(60);
                out.extend_from_slice(claim_id.as_bytes());
                out.extend_from_slice(actor.as_bytes());
                push_pubkey(out, actor_pubkey);
                push_bytes(out, sig65);
            }
            Self::CreateDrop {
                drop_id,
                creator,
                creator_pubkey,
                each_amount,
                max_claims,
                secret_hash,
                expiry_unix,
                fee,
                sig65,
            } => {
                out.push(61);
                out.extend_from_slice(drop_id.as_bytes());
                out.extend_from_slice(creator.as_bytes());
                push_pubkey(out, creator_pubkey);
                out.extend_from_slice(&each_amount.bits().to_le_bytes());
                out.extend_from_slice(&max_claims.to_le_bytes());
                out.extend_from_slice(secret_hash.as_bytes());
                out.extend_from_slice(&expiry_unix.to_le_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                push_bytes(out, sig65);
            }
            Self::ClaimOrReclaimDrop {
                drop_id,
                actor,
                actor_pubkey,
                drop_secret,
            } => {
                out.push(62);
                out.extend_from_slice(drop_id.as_bytes());
                out.extend_from_slice(actor.as_bytes());
                push_pubkey(out, actor_pubkey);
                out.extend_from_slice(drop_secret);
            }
            Self::BurnWithReceipt {
                burn_id,
                burner,
                burner_pubkey,
                asset_id,
                amount_bits_or_units,
                memo,
                fee,
                salt,
                sig65,
            } => {
                out.push(63);
                out.extend_from_slice(burn_id.as_bytes());
                out.extend_from_slice(burner.as_bytes());
                push_pubkey(out, burner_pubkey);
                match asset_id {
                    Some(aid) => {
                        out.push(1);
                        out.extend_from_slice(aid.as_bytes());
                    }
                    None => out.push(0),
                }
                out.extend_from_slice(&amount_bits_or_units.to_le_bytes());
                push_bytes(out, memo.as_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::BindOrUseRestrictedKey {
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
            } => {
                out.push(64);
                out.push(*is_execute as u8);
                out.extend_from_slice(tx_id.as_bytes());
                out.extend_from_slice(owner.as_bytes());
                push_pubkey(out, actor_pubkey);
                push_pubkey(out, proxy_pubkey);
                out.push(*role);
                out.extend_from_slice(target_id.as_bytes());
                out.push(*vote_choice_or_side);
                out.extend_from_slice(&units.to_le_bytes());
                out.extend_from_slice(&price_bits.to_le_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::GetLimitedKeyStates { session_ids } => {
                out.push(101);
                out.push(session_ids.len() as u8);
                session_ids
                    .iter()
                    .for_each(|id| out.extend_from_slice(id.as_bytes()));
            }
            Self::GetPeers { limit } => {
                out.push(170);
                out.extend_from_slice(&limit.to_le_bytes());
            }
            Self::GetMiningJob => out.push(160),
            Self::SubmitEarnOnlyShare {
                epoch,
                nonce,
                signal_bits,
                author_pubkey,
            } => {
                out.push(161);
                out.extend_from_slice(&epoch.0.to_le_bytes());
                out.extend_from_slice(&nonce.to_le_bytes());
                out.extend_from_slice(&signal_bits.to_le_bytes());
                push_pubkey(out, author_pubkey);
            }
            Self::LookupDeedOrEndorsement { id } => {
                out.push(90);
                out.extend_from_slice(id.as_bytes());
            }
            Self::GetDepositFilter { owner } => {
                out.push(91);
                out.extend_from_slice(owner.as_bytes());
            }
            Self::OpenOfflineAllowance { .. }
            | Self::ClaimOfflinePayment { .. }
            | Self::CloseOfflineAllowance { .. }
            | Self::GetOfflineAllowances { .. }
            | Self::ListOfflineAllowances { .. } => offline_wire::encode_request(self, out),
            Self::RegisterGuardianKey(_)
            | Self::GetGuardianKey { .. }
            | Self::AdjustLimitedKey(_)
            | Self::GetFamilyPocket { .. } => crate::rpc_family_guardian::encode_request(self, out),
            Self::CreateCancellableSend {
                send_id,
                sender,
                sender_pubkey,
                recipient,
                amount,
                cancel_until_unix,
                fee,
                salt,
                sig,
            } => {
                out.push(150);
                out.extend_from_slice(send_id.as_bytes());
                out.extend_from_slice(sender.as_bytes());
                push_pubkey(out, sender_pubkey);
                out.extend_from_slice(recipient.as_bytes());
                out.extend_from_slice(&amount.bits().to_le_bytes());
                out.extend_from_slice(&cancel_until_unix.to_le_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig);
            }
            Self::CancelCancellableSend {
                send_id,
                sender,
                sender_pubkey,
                sig,
            } => {
                out.push(151);
                out.extend_from_slice(send_id.as_bytes());
                out.extend_from_slice(sender.as_bytes());
                push_pubkey(out, sender_pubkey);
                push_bytes(out, sig);
            }
            Self::GetCancellableSends { address } => {
                out.push(152);
                out.extend_from_slice(address.as_bytes());
            }
            Self::GetContractReceipt { op_id } => {
                out.push(153);
                out.extend_from_slice(op_id.as_bytes());
            }
            Self::WithCookie { .. }
            | Self::VaultDeposit(_)
            | Self::VaultQueueWithdrawal(_)
            | Self::VaultEmergencyCancel(_)
            | Self::GetVaultState { .. }
            | Self::SetLegacySplitPolicy(_)
            | Self::HeartbeatPing(_)
            | Self::BeginLegacyClaim { .. }
            | Self::CancelLegacyClaim(_)
            | Self::FinalizeLegacyDistribution { .. }
            | Self::GetLegacyStatus { .. }
            | Self::UnlockGenesisWithHeaders { .. } => {
                crate::rpc_vault_and_legacy::encode_request(self, out)
            }
            Self::SeedNodeReleaseChunk(_) | Self::GetNodeUpdateStatus => {
                crate::rpc_node_update::encode_request(self, out)
            }
            Self::WithAdminToken { token, inner } => {
                out.push(193);
                out.extend_from_slice(token);
                let inner_bytes = inner.encode();
                push_bytes(out, &inner_bytes);
            }
        }
    }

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

impl NodeRpcResponse {
    pub fn encoded_size_hint(&self) -> usize {
        match self {
            Self::Status { .. } => 97,
            Self::PocketInfo { .. } => 26,
            Self::FastPayReceipt { message, .. } => 88 + message.len(),
            Self::AckShutdown | Self::AckStealthAnnounce => 1,
            Self::Error(msg) => 5 + msg.len(),
            Self::LightAccountProof {
                inclusion_proof_bytes,
                ..
            } => 54 + inclusion_proof_bytes.len(),
            Self::GenesisUnlocked { message, .. } => 46 + message.len(),
            Self::StealthOutputs { outputs } => {
                5 + outputs.iter().map(|o| 77 + o.4.len()).sum::<usize>()
            }
            Self::StealthClaimReceipt { message, .. } => 62 + message.len(),
            Self::NetworkTelemetry { .. } => 109,
            Self::StealthOutputsV2 { outputs } => {
                5 + outputs
                    .iter()
                    .map(|o| 81 + o.4.len() + o.5.len())
                    .sum::<usize>()
            }
            Self::InspectResult {
                target_hex,
                inclusion_proof_bytes,
                ..
            } => 98 + target_hex.len() + inclusion_proof_bytes.len(),
            Self::ContractReceipt { message, .. } => 78 + message.len(),
            Self::HtlcList { escrows } => {
                5 + escrows
                    .iter()
                    .map(|e| 146 + if e.7.is_some() { 32 } else { 0 })
                    .sum::<usize>()
            }
            Self::PayChannelList { channels } => 5 + channels.len() * 154,
            Self::SwapOfferList { offers } => 5 + offers.iter().map(|r| 4 + r.len()).sum::<usize>(),
            Self::AssetPortfolio { assets } => {
                5 + assets.iter().map(|a| 53 + a.1.len()).sum::<usize>()
            }
            Self::SupplyAndContractsSummary { group_pledges, .. } => {
                50 + group_pledges.iter().map(|c| 61 + c.1.len()).sum::<usize>()
            }
            Self::OrderBookSnapshot { orders } => 5 + orders.len() * 121,
            Self::StealthAddressPublished { .. } => 33,
            Self::StealthAddressLookup { meta_bytes, .. } => 37 + meta_bytes.len(),
            Self::PqPoolNotes { notes, .. } => {
                1 + 4 + 4 + 8 + 32 + 2 + notes.iter().map(|n| 2 + n.len()).sum::<usize>()
            }
            Self::PqNullifierStatus { spent } => 2 + spent.len(),
            Self::HandleResolution {
                normalized_name,
                stealth_uri,
                ..
            } => 50 + normalized_name.len() + stealth_uri.len(),
            Self::LaneAndDeedSnapshot {
                deeds,
                endorsements,
                ..
            } => {
                17 + deeds
                    .iter()
                    .map(|a| 136 + a.3.len() + a.4.len())
                    .sum::<usize>()
                    + endorsements.iter().map(|t| 141 + t.3.len()).sum::<usize>()
            }
            Self::PollSnapshot { polls, .. } => {
                9 + polls
                    .iter()
                    .map(|p| 80 + p.1.len() + p.2.len())
                    .sum::<usize>()
            }
            Self::PoolsAndPricesSnapshot { pools, feeds } => {
                9 + pools.iter().map(|p| 60 + p.1.len()).sum::<usize>()
                    + feeds.iter().map(|f| 24 + f.0.len()).sum::<usize>()
            }
            Self::LimitedKeyStates { states } => 2 + 41 * states.len(),
            Self::Peers { peers } => 3 + 19 * peers.len(),
            Self::MiningJob { .. } => 1 + 8 + 32 + 4 * 4 + 1,
            Self::DepositFilterRecord { allowlist, .. } => 45 + allowlist.len() * 32,
            Self::OfflineAllowanceStates { states } => offline_wire::states_size_hint(states),
            Self::GuardianKeyRecord(_) | Self::FamilyPocketRecord(_) => {
                crate::rpc_family_guardian::response_size_hint(self)
            }
            Self::CancellableSends { sends, .. } => 18 + sends.len() * 112,
            Self::RetryWithCookie { .. }
            | Self::ContractPending { .. }
            | Self::VaultInfo(_)
            | Self::LegacyOwnerStatus(_)
            | Self::FinalizedLegacyPage { .. } => {
                crate::rpc_vault_and_legacy::response_size_hint(self)
            }
            Self::NodeUpdateStatus(_) => crate::rpc_node_update::response_size_hint(self),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_size_hint());
        self.encode_into(&mut out);
        // Debug builds (and so every test run) check that the hand-written encoder and
        // decoder agree: anything the decoder accepts must come back unchanged
        // (`docs/CODE_EFFICIENCY_AND_QUALITY.md` §5.2). Deliberately invalid values, which
        // tests encode to check they are refused, are skipped.
        #[cfg(debug_assertions)]
        if let Some(back) = Self::decode(&out) {
            assert_eq!(&back, self, "wire message encoder and decoder disagree");
        }
        out
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.reserve(self.encoded_size_hint());
        match self {
            Self::Status {
                epoch,
                circulating_supply,
                total_burned,
                finalized_tx_count,
                state_root,
                validator_address,
            } => {
                out.push(1);
                out.extend_from_slice(&epoch.0.to_le_bytes());
                out.extend_from_slice(&circulating_supply.bits().to_le_bytes());
                out.extend_from_slice(&total_burned.bits().to_le_bytes());
                out.extend_from_slice(&finalized_tx_count.to_le_bytes());
                out.extend_from_slice(state_root.as_bytes());
                out.extend_from_slice(validator_address.as_bytes());
            }
            Self::PocketInfo {
                found,
                balance,
                nonce,
                daily_limit,
            } => {
                out.push(2);
                out.push(*found as u8);
                out.extend_from_slice(&balance.bits().to_le_bytes());
                out.extend_from_slice(&nonce.to_le_bytes());
                out.extend_from_slice(&daily_limit.bits().to_le_bytes());
            }
            Self::FastPayReceipt {
                accepted,
                tx_id,
                finality_latency_ms,
                fee_worker,
                fee_burned,
                new_state_root,
                message,
            } => {
                out.push(3);
                out.push(*accepted as u8);
                out.extend_from_slice(tx_id.as_bytes());
                out.extend_from_slice(&finality_latency_ms.to_le_bytes());
                out.extend_from_slice(&fee_worker.bits().to_le_bytes());
                out.extend_from_slice(&fee_burned.bits().to_le_bytes());
                out.extend_from_slice(new_state_root.as_bytes());
                push_bytes(out, message.as_bytes());
            }
            Self::AckShutdown => out.push(4),
            Self::Error(msg) => {
                out.push(5);
                push_bytes(out, msg.as_bytes());
            }
            Self::LightAccountProof {
                found,
                authenticated_root,
                balance,
                nonce,
                inclusion_proof_bytes,
            } => {
                out.push(6);
                out.push(*found as u8);
                out.extend_from_slice(authenticated_root.as_bytes());
                out.extend_from_slice(&balance.bits().to_le_bytes());
                out.extend_from_slice(&nonce.to_le_bytes());
                push_bytes(out, inclusion_proof_bytes);
            }
            Self::GenesisUnlocked {
                unlocked,
                active_epoch,
                epoch0_seed,
                message,
            } => {
                out.push(7);
                out.push(*unlocked as u8);
                out.extend_from_slice(&active_epoch.0.to_le_bytes());
                out.extend_from_slice(epoch0_seed.as_bytes());
                push_bytes(out, message.as_bytes());
            }
            Self::AckStealthAnnounce => out.push(8),
            Self::StealthOutputs { outputs } => {
                out.push(9);
                out.extend_from_slice(&(outputs.len() as u32).to_le_bytes());
                for (addr, amt, eph, vt, kem_ct) in outputs {
                    out.extend_from_slice(addr.as_bytes());
                    out.extend_from_slice(&amt.bits().to_le_bytes());
                    out.extend_from_slice(eph);
                    out.push(*vt);
                    push_bytes(out, kem_ct);
                }
            }
            Self::StealthClaimReceipt {
                accepted,
                claimed_amount,
                fee_burned,
                new_pocket_balance,
                new_state_root,
                message,
            } => {
                out.push(10);
                out.push(*accepted as u8);
                out.extend_from_slice(&claimed_amount.bits().to_le_bytes());
                out.extend_from_slice(&fee_burned.bits().to_le_bytes());
                out.extend_from_slice(&new_pocket_balance.bits().to_le_bytes());
                out.extend_from_slice(new_state_root.as_bytes());
                push_bytes(out, message.as_bytes());
            }
            Self::NetworkTelemetry {
                epoch,
                circulating_supply,
                total_burned,
                finalized_tx_count,
                state_root,
                validator_address,
                connected_peers,
                active_miners,
                peers_seen_24h,
            } => {
                out.push(11);
                out.extend_from_slice(&epoch.0.to_le_bytes());
                out.extend_from_slice(&circulating_supply.bits().to_le_bytes());
                out.extend_from_slice(&total_burned.bits().to_le_bytes());
                out.extend_from_slice(&finalized_tx_count.to_le_bytes());
                out.extend_from_slice(state_root.as_bytes());
                out.extend_from_slice(validator_address.as_bytes());
                out.extend_from_slice(&connected_peers.to_le_bytes());
                out.extend_from_slice(&active_miners.to_le_bytes());
                out.extend_from_slice(&peers_seen_24h.to_le_bytes());
            }
            Self::StealthOutputsV2 { outputs } => {
                out.push(12);
                out.extend_from_slice(&(outputs.len() as u32).to_le_bytes());
                for (addr, amt, eph, vt, memo, kem_ct) in outputs {
                    out.extend_from_slice(addr.as_bytes());
                    out.extend_from_slice(&amt.bits().to_le_bytes());
                    out.extend_from_slice(eph);
                    out.push(*vt);
                    push_bytes(out, memo);
                    push_bytes(out, kem_ct);
                }
            }
            Self::InspectResult {
                kind,
                target_hex,
                address,
                balance,
                nonce,
                epoch,
                authenticated_root,
                inclusion_proof_bytes,
            } => {
                out.push(13);
                out.push(*kind);
                push_bytes(out, target_hex.as_bytes());
                out.extend_from_slice(address.as_bytes());
                out.extend_from_slice(&balance.bits().to_le_bytes());
                out.extend_from_slice(&nonce.to_le_bytes());
                out.extend_from_slice(&epoch.0.to_le_bytes());
                out.extend_from_slice(authenticated_root.as_bytes());
                push_bytes(out, inclusion_proof_bytes);
            }
            Self::ContractReceipt {
                accepted,
                contract_id,
                amount,
                new_state_root,
                message,
            } => {
                out.push(14);
                out.push(*accepted as u8);
                out.extend_from_slice(contract_id.as_bytes());
                out.extend_from_slice(&amount.bits().to_le_bytes());
                out.extend_from_slice(new_state_root.as_bytes());
                push_bytes(out, message.as_bytes());
            }
            Self::HtlcList { escrows } => {
                out.push(15);
                out.extend_from_slice(&(escrows.len() as u32).to_le_bytes());
                for (id, snd, rcv, amt, hl, exp, st, pre) in escrows {
                    out.extend_from_slice(id.as_bytes());
                    out.extend_from_slice(snd.as_bytes());
                    out.extend_from_slice(rcv.as_bytes());
                    out.extend_from_slice(&amt.bits().to_le_bytes());
                    out.extend_from_slice(hl.as_bytes());
                    out.extend_from_slice(&exp.to_le_bytes());
                    out.push(*st);
                    match pre {
                        Some(p) => {
                            out.push(1);
                            out.extend_from_slice(p);
                        }
                        None => out.push(0),
                    }
                }
            }
            Self::PayChannelList { channels } => {
                out.push(16);
                out.extend_from_slice(&(channels.len() as u32).to_le_bytes());
                for (cid, payer, pk, payee, dep, exp, closed, settled) in channels {
                    out.extend_from_slice(cid.as_bytes());
                    out.extend_from_slice(payer.as_bytes());
                    out.push(pk.scheme as u8);
                    out.extend_from_slice(pk.merkle_root.as_bytes());
                    out.extend_from_slice(payee.as_bytes());
                    out.extend_from_slice(&dep.bits().to_le_bytes());
                    out.extend_from_slice(&exp.to_le_bytes());
                    out.push(*closed as u8);
                    out.extend_from_slice(&settled.bits().to_le_bytes());
                }
            }
            Self::SwapOfferList { offers } => {
                out.push(17);
                out.extend_from_slice(&(offers.len() as u32).to_le_bytes());
                for raw in offers {
                    push_bytes(out, raw);
                }
            }
            Self::AssetPortfolio { assets } => {
                out.push(18);
                out.extend_from_slice(&(assets.len() as u32).to_le_bytes());
                for (aid, ticker, sup, dec, bal) in assets {
                    out.extend_from_slice(aid.as_bytes());
                    push_bytes(out, ticker.as_bytes());
                    out.extend_from_slice(&sup.to_le_bytes());
                    out.push(*dec);
                    out.extend_from_slice(&bal.to_le_bytes());
                }
            }
            Self::SupplyAndContractsSummary {
                pockets_total,
                stealth_utxos_total,
                locked_contracts_total,
                circulating_supply,
                total_burned,
                delta_conserved,
                open_script_vaults,
                group_pledges,
            } => {
                out.push(19);
                out.extend_from_slice(&pockets_total.bits().to_le_bytes());
                out.extend_from_slice(&stealth_utxos_total.bits().to_le_bytes());
                out.extend_from_slice(&locked_contracts_total.bits().to_le_bytes());
                out.extend_from_slice(&circulating_supply.bits().to_le_bytes());
                out.extend_from_slice(&total_burned.bits().to_le_bytes());
                out.push(*delta_conserved as u8);
                out.extend_from_slice(&open_script_vaults.to_le_bytes());
                out.extend_from_slice(&(group_pledges.len() as u32).to_le_bytes());
                for (cid, title, pledged, goal, dl, st) in group_pledges {
                    out.extend_from_slice(cid.as_bytes());
                    push_bytes(out, title.as_bytes());
                    out.extend_from_slice(&pledged.bits().to_le_bytes());
                    out.extend_from_slice(&goal.bits().to_le_bytes());
                    out.extend_from_slice(&dl.to_le_bytes());
                    out.push(*st);
                }
            }
            Self::OrderBookSnapshot { orders } => {
                out.push(20);
                out.extend_from_slice(&(orders.len() as u32).to_le_bytes());
                for (oid, maker, aid, is_sell, rem, price, esc) in orders {
                    out.extend_from_slice(oid.as_bytes());
                    out.extend_from_slice(maker.as_bytes());
                    out.extend_from_slice(aid.as_bytes());
                    out.push(*is_sell as u8);
                    out.extend_from_slice(&rem.to_le_bytes());
                    out.extend_from_slice(&price.to_le_bytes());
                    out.extend_from_slice(&esc.bits().to_le_bytes());
                }
            }
            Self::StealthAddressPublished { id } => {
                out.push(26);
                out.extend_from_slice(id.as_bytes());
            }
            Self::StealthAddressLookup { id, meta_bytes } => {
                out.push(27);
                out.extend_from_slice(id.as_bytes());
                push_bytes(out, meta_bytes);
            }
            Self::PqPoolNotes {
                total_notes,
                start_index,
                pool_balance,
                root,
                notes,
            } => {
                out.push(28);
                out.extend_from_slice(&total_notes.to_le_bytes());
                out.extend_from_slice(&start_index.to_le_bytes());
                out.extend_from_slice(&pool_balance.bits().to_le_bytes());
                out.extend_from_slice(root);
                out.extend_from_slice(&(notes.len() as u16).to_le_bytes());
                for n in notes {
                    out.extend_from_slice(&(n.len() as u16).to_le_bytes());
                    out.extend_from_slice(n);
                }
            }
            Self::PqNullifierStatus { spent } => {
                out.push(29);
                out.push(spent.len() as u8);
                spent.iter().for_each(|&s| out.push(u8::from(s)));
            }
            Self::HandleResolution {
                found,
                normalized_name,
                owner,
                stealth_uri,
                registered_epoch,
            } => {
                out.push(21);
                out.push(*found as u8);
                push_bytes(out, normalized_name.as_bytes());
                out.extend_from_slice(owner.as_bytes());
                push_bytes(out, stealth_uri.as_bytes());
                out.extend_from_slice(&registered_epoch.to_le_bytes());
            }
            Self::LaneAndDeedSnapshot {
                next_lane_seq,
                deeds,
                endorsements,
            } => {
                out.push(22);
                out.extend_from_slice(&next_lane_seq.to_le_bytes());
                out.extend_from_slice(&(deeds.len() as u32).to_le_bytes());
                for (aid, iss, own, col, title, chash) in deeds {
                    out.extend_from_slice(aid.as_bytes());
                    out.extend_from_slice(iss.as_bytes());
                    out.extend_from_slice(own.as_bytes());
                    push_bytes(out, col.as_bytes());
                    push_bytes(out, title.as_bytes());
                    out.extend_from_slice(chash.as_bytes());
                }
                out.extend_from_slice(&(endorsements.len() as u32).to_le_bytes());
                for (att_id, endorser, subj, schema, comm, exp, rev) in endorsements {
                    out.extend_from_slice(att_id.as_bytes());
                    out.extend_from_slice(endorser.as_bytes());
                    out.extend_from_slice(subj.as_bytes());
                    push_bytes(out, schema.as_bytes());
                    out.extend_from_slice(comm.as_bytes());
                    out.extend_from_slice(&exp.to_le_bytes());
                    out.push(*rev as u8);
                }
            }
            Self::PollSnapshot {
                polls,
                total_delegates,
            } => {
                out.push(23);
                out.extend_from_slice(&total_delegates.to_le_bytes());
                out.extend_from_slice(&(polls.len() as u32).to_le_bytes());
                for (pid, title, pkey, pval, yes_b, no_b, abs_b, dl) in polls {
                    out.extend_from_slice(pid.as_bytes());
                    push_bytes(out, title.as_bytes());
                    push_bytes(out, pkey.as_bytes());
                    out.extend_from_slice(&pval.to_le_bytes());
                    out.extend_from_slice(&yes_b.to_le_bytes());
                    out.extend_from_slice(&no_b.to_le_bytes());
                    out.extend_from_slice(&abs_b.to_le_bytes());
                    out.extend_from_slice(&dl.to_le_bytes());
                }
            }
            // Tag 24 is retired (`RETIRED_RESPONSE_TAGS`).
            Self::PoolsAndPricesSnapshot { pools, feeds } => {
                out.push(25);
                out.extend_from_slice(&(pools.len() as u32).to_le_bytes());
                for (aid, ticker, rxcr, rasset, lp) in pools {
                    out.extend_from_slice(aid.as_bytes());
                    push_bytes(out, ticker.as_bytes());
                    out.extend_from_slice(&rxcr.bits().to_le_bytes());
                    out.extend_from_slice(&rasset.to_le_bytes());
                    out.extend_from_slice(&lp.to_le_bytes());
                }
                out.extend_from_slice(&(feeds.len() as u32).to_le_bytes());
                for (fid, med, cnt, ts) in feeds {
                    push_bytes(out, fid.as_bytes());
                    out.extend_from_slice(&med.to_le_bytes());
                    out.extend_from_slice(&cnt.to_le_bytes());
                    out.extend_from_slice(&ts.to_le_bytes());
                }
            }
            Self::OfflineAllowanceStates { states } => offline_wire::encode_states(states, out),
            Self::LimitedKeyStates { states } => {
                out.push(61);
                out.push(states.len() as u8);
                for (id, spent, revoked) in states {
                    out.extend_from_slice(id.as_bytes());
                    out.extend_from_slice(&spent.bits().to_le_bytes());
                    out.push(u8::from(*revoked));
                }
            }
            Self::Peers { peers } => {
                out.push(100);
                let n = peers.len().min(MAX_PEERS_IN_REPLY);
                out.extend_from_slice(&(n as u16).to_le_bytes());
                for p in &peers[..n] {
                    crate::dht::encode_socket_addr(p, out);
                }
            }
            Self::MiningJob {
                epoch,
                epoch_seed,
                min_cpu_zero_bits,
                scratchpad_words,
                rounds,
                ms_left_in_epoch,
                mining_open,
            } => {
                out.push(95);
                out.extend_from_slice(&epoch.0.to_le_bytes());
                out.extend_from_slice(epoch_seed.as_bytes());
                out.extend_from_slice(&min_cpu_zero_bits.to_le_bytes());
                out.extend_from_slice(&scratchpad_words.to_le_bytes());
                out.extend_from_slice(&rounds.to_le_bytes());
                out.extend_from_slice(&ms_left_in_epoch.to_le_bytes());
                out.push(u8::from(*mining_open));
            }
            Self::DepositFilterRecord {
                owner,
                active,
                min_deposit,
                strict_allowlist_only,
                allowlist,
            } => {
                out.push(40);
                out.extend_from_slice(owner.as_bytes());
                out.push(*active as u8);
                out.extend_from_slice(&min_deposit.bits().to_le_bytes());
                out.push(*strict_allowlist_only as u8);
                out.push(allowlist.len() as u8);
                for a in allowlist {
                    out.extend_from_slice(a.as_bytes());
                }
            }
            Self::GuardianKeyRecord(_) | Self::FamilyPocketRecord(_) => {
                crate::rpc_family_guardian::encode_response(self, out)
            }
            Self::CancellableSends {
                now_unix,
                settle_grace_secs,
                sends,
            } => {
                out.push(90);
                out.extend_from_slice(&now_unix.to_le_bytes());
                out.extend_from_slice(&settle_grace_secs.to_le_bytes());
                out.push(sends.len() as u8);
                for (id, from, to, amount, until) in sends {
                    out.extend_from_slice(id.as_bytes());
                    out.extend_from_slice(from.as_bytes());
                    out.extend_from_slice(to.as_bytes());
                    out.extend_from_slice(&amount.bits().to_le_bytes());
                    out.extend_from_slice(&until.to_le_bytes());
                }
            }
            Self::RetryWithCookie { .. }
            | Self::ContractPending { .. }
            | Self::VaultInfo(_)
            | Self::LegacyOwnerStatus(_)
            | Self::FinalizedLegacyPage { .. } => {
                crate::rpc_vault_and_legacy::encode_response(self, out)
            }
            Self::NodeUpdateStatus(_) => crate::rpc_node_update::encode_response(self, out),
        }
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let &tag = bytes.first()?;
        let mut pos = 1usize;
        match tag {
            1 => {
                let epoch = EpochId(take_u64(bytes, &mut pos)?);
                let circulating_supply = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let total_burned = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let finalized_tx_count = take_u64(bytes, &mut pos)?;
                let state_root = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let validator_address = Address::from_bytes(take32(bytes, &mut pos)?);
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::Status {
                    epoch,
                    circulating_supply,
                    total_burned,
                    finalized_tx_count,
                    state_root,
                    validator_address,
                })
            }
            2 => {
                let found = *bytes.get(pos)? != 0;
                pos += 1;
                let balance = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let nonce = take_u64(bytes, &mut pos)?;
                let daily_limit = Amount::from_bits(take_u64(bytes, &mut pos)?);
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::PocketInfo {
                    found,
                    balance,
                    nonce,
                    daily_limit,
                })
            }
            3 => {
                let accepted = *bytes.get(pos)? != 0;
                pos += 1;
                let tx_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let finality_latency_ms =
                    u16::from_le_bytes(bytes.get(pos..pos + 2)?.try_into().ok()?);
                pos += 2;
                let fee_worker = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let fee_burned = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let new_state_root = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let message = take_str_bounded(bytes, &mut pos, 65_535)?;
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::FastPayReceipt {
                    accepted,
                    tx_id,
                    finality_latency_ms,
                    fee_worker,
                    fee_burned,
                    new_state_root,
                    message,
                })
            }
            4 if bytes.len() == 1 => Some(Self::AckShutdown),
            5 => {
                let msg = take_str_bounded(bytes, &mut pos, 65_535)?;
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::Error(msg))
            }
            6 => {
                let found = *bytes.get(pos)? != 0;
                pos += 1;
                let authenticated_root = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let balance = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let nonce = take_u64(bytes, &mut pos)?;
                let inclusion_proof_bytes = take_bytes_bounded(bytes, &mut pos, 65_535)?;
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::LightAccountProof {
                    found,
                    authenticated_root,
                    balance,
                    nonce,
                    inclusion_proof_bytes,
                })
            }
            7 => {
                let unlocked = *bytes.get(pos)? != 0;
                pos += 1;
                let active_epoch = EpochId(take_u64(bytes, &mut pos)?);
                let epoch0_seed = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let message = take_str_bounded(bytes, &mut pos, 65_535)?;
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::GenesisUnlocked {
                    unlocked,
                    active_epoch,
                    epoch0_seed,
                    message,
                })
            }
            8 if bytes.len() == 1 => Some(Self::AckStealthAnnounce),
            9 => {
                let count_slice = bytes.get(pos..pos + 4)?;
                pos += 4;
                let count = u32::from_le_bytes(count_slice.try_into().ok()?) as usize;
                if count > 64 {
                    return None;
                }
                let mut outputs = Vec::with_capacity(count);
                for _ in 0..count {
                    let addr = Address::from_bytes(take32(bytes, &mut pos)?);
                    let amt = Amount::from_bits(take_u64(bytes, &mut pos)?);
                    let eph = take32(bytes, &mut pos)?;
                    let vt = *bytes.get(pos)?;
                    pos += 1;
                    let kem_ct = take_kem_ciphertext(bytes, &mut pos)?;
                    outputs.push((addr, amt, eph, vt, kem_ct));
                }
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::StealthOutputs { outputs })
            }
            10 => {
                let accepted = *bytes.get(pos)? != 0;
                pos += 1;
                let claimed_amount = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let fee_burned = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let new_pocket_balance = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let new_state_root = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let message = take_str_bounded(bytes, &mut pos, 65_535)?;
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::StealthClaimReceipt {
                    accepted,
                    claimed_amount,
                    fee_burned,
                    new_pocket_balance,
                    new_state_root,
                    message,
                })
            }
            11 => {
                let epoch = EpochId(take_u64(bytes, &mut pos)?);
                let circulating_supply = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let total_burned = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let finalized_tx_count = take_u64(bytes, &mut pos)?;
                let state_root = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let validator_address = Address::from_bytes(take32(bytes, &mut pos)?);
                let cp_slice = bytes.get(pos..pos + 4)?;
                pos += 4;
                let am_slice = bytes.get(pos..pos + 4)?;
                pos += 4;
                let connected_peers = u32::from_le_bytes(cp_slice.try_into().ok()?);
                let active_miners = u32::from_le_bytes(am_slice.try_into().ok()?);
                // Added later: absent from older nodes' replies.
                let peers_seen_24h = if pos == bytes.len() {
                    connected_peers
                } else {
                    let s = bytes.get(pos..pos + 4)?;
                    pos += 4;
                    u32::from_le_bytes(s.try_into().ok()?)
                };
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::NetworkTelemetry {
                    epoch,
                    circulating_supply,
                    total_burned,
                    finalized_tx_count,
                    state_root,
                    validator_address,
                    connected_peers,
                    active_miners,
                    peers_seen_24h,
                })
            }
            12 => {
                let count_slice = bytes.get(pos..pos + 4)?;
                pos += 4;
                let count = u32::from_le_bytes(count_slice.try_into().ok()?) as usize;
                if count > 64 {
                    return None;
                }
                let mut outputs = Vec::with_capacity(count);
                for _ in 0..count {
                    let addr = Address::from_bytes(take32(bytes, &mut pos)?);
                    let amt = Amount::from_bits(take_u64(bytes, &mut pos)?);
                    let eph = take32(bytes, &mut pos)?;
                    let vt = *bytes.get(pos)?;
                    pos += 1;
                    let memo = take_bytes_bounded(bytes, &mut pos, 80)?;
                    let kem_ct = take_kem_ciphertext(bytes, &mut pos)?;
                    outputs.push((addr, amt, eph, vt, memo, kem_ct));
                }
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::StealthOutputsV2 { outputs })
            }
            13 => {
                let kind = *bytes.get(pos)?;
                pos += 1;
                let target_hex = take_str_bounded(bytes, &mut pos, 160)?;
                let address = Address::from_bytes(take32(bytes, &mut pos)?);
                let balance = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let nonce = take_u64(bytes, &mut pos)?;
                let epoch = EpochId(take_u64(bytes, &mut pos)?);
                let authenticated_root = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let inclusion_proof_bytes = take_bytes_bounded(bytes, &mut pos, 1024)?;
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::InspectResult {
                    kind,
                    target_hex,
                    address,
                    balance,
                    nonce,
                    epoch,
                    authenticated_root,
                    inclusion_proof_bytes,
                })
            }
            14 => {
                let accepted = *bytes.get(pos)? != 0;
                pos += 1;
                let contract_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let amount = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let new_state_root = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let message = take_str_bounded(bytes, &mut pos, 65_535)?;
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::ContractReceipt {
                    accepted,
                    contract_id,
                    amount,
                    new_state_root,
                    message,
                })
            }
            15 => {
                let count_s = bytes.get(pos..pos + 4)?;
                pos += 4;
                let count = u32::from_le_bytes(count_s.try_into().ok()?) as usize;
                if count > 64 {
                    return None;
                }
                let mut escrows = Vec::with_capacity(count);
                for _ in 0..count {
                    let id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                    let snd = Address::from_bytes(take32(bytes, &mut pos)?);
                    let rcv = Address::from_bytes(take32(bytes, &mut pos)?);
                    let amt = Amount::from_bits(take_u64(bytes, &mut pos)?);
                    let hl = Hash32::from_bytes(take32(bytes, &mut pos)?);
                    let exp = take_u64(bytes, &mut pos)?;
                    let st = *bytes.get(pos)?;
                    pos += 1;
                    let has_pre = *bytes.get(pos)?;
                    pos += 1;
                    let pre = if has_pre == 1 {
                        Some(take32(bytes, &mut pos)?)
                    } else if has_pre == 0 {
                        None
                    } else {
                        return None;
                    };
                    escrows.push((id, snd, rcv, amt, hl, exp, st, pre));
                }
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::HtlcList { escrows })
            }
            16 => {
                let count_s = bytes.get(pos..pos + 4)?;
                pos += 4;
                let count = u32::from_le_bytes(count_s.try_into().ok()?) as usize;
                if count > 64 {
                    return None;
                }
                let mut channels = Vec::with_capacity(count);
                for _ in 0..count {
                    let cid = Hash32::from_bytes(take32(bytes, &mut pos)?);
                    let payer = Address::from_bytes(take32(bytes, &mut pos)?);
                    let scheme = SignatureScheme::from_u8(*bytes.get(pos)?)?;
                    pos += 1;
                    let merkle_root = Hash32::from_bytes(take32(bytes, &mut pos)?);
                    let payee = Address::from_bytes(take32(bytes, &mut pos)?);
                    let dep = Amount::from_bits(take_u64(bytes, &mut pos)?);
                    let exp = take_u64(bytes, &mut pos)?;
                    let closed = *bytes.get(pos)? != 0;
                    pos += 1;
                    let settled = Amount::from_bits(take_u64(bytes, &mut pos)?);
                    channels.push((
                        cid,
                        payer,
                        PublicKey {
                            scheme,
                            merkle_root,
                        },
                        payee,
                        dep,
                        exp,
                        closed,
                        settled,
                    ));
                }
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::PayChannelList { channels })
            }
            17 => {
                let count_s = bytes.get(pos..pos + 4)?;
                pos += 4;
                let count = u32::from_le_bytes(count_s.try_into().ok()?) as usize;
                if count > 64 {
                    return None;
                }
                let mut offers = Vec::with_capacity(count);
                for _ in 0..count {
                    let raw = take_bytes_bounded(bytes, &mut pos, 360)?;
                    offers.push(raw);
                }
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::SwapOfferList { offers })
            }
            18 => {
                let count_s = bytes.get(pos..pos + 4)?;
                pos += 4;
                let count = u32::from_le_bytes(count_s.try_into().ok()?) as usize;
                if count > 64 {
                    return None;
                }
                let mut assets = Vec::with_capacity(count);
                for _ in 0..count {
                    let aid = Hash32::from_bytes(take32(bytes, &mut pos)?);
                    let ticker = take_str_bounded(bytes, &mut pos, 65_535)?;
                    let sup = take_u64(bytes, &mut pos)?;
                    let dec = *bytes.get(pos)?;
                    pos += 1;
                    let bal = take_u64(bytes, &mut pos)?;
                    assets.push((aid, ticker, sup, dec, bal));
                }
                (pos == bytes.len()).then_some(Self::AssetPortfolio { assets })
            }
            19 => {
                let pockets_total = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let stealth_utxos_total = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let locked_contracts_total = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let circulating_supply = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let total_burned = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let delta_conserved = *bytes.get(pos)? != 0;
                pos += 1;
                let sv_s = bytes.get(pos..pos + 4)?;
                pos += 4;
                let open_script_vaults = u32::from_le_bytes(sv_s.try_into().ok()?);
                let count_s = bytes.get(pos..pos + 4)?;
                pos += 4;
                let count = u32::from_le_bytes(count_s.try_into().ok()?) as usize;
                if count > 64 {
                    return None;
                }
                let mut group_pledges = Vec::with_capacity(count);
                for _ in 0..count {
                    let cid = Hash32::from_bytes(take32(bytes, &mut pos)?);
                    let title = take_str_bounded(bytes, &mut pos, 65_535)?;
                    let pledged = Amount::from_bits(take_u64(bytes, &mut pos)?);
                    let goal = Amount::from_bits(take_u64(bytes, &mut pos)?);
                    let dl = take_u64(bytes, &mut pos)?;
                    let st = *bytes.get(pos)?;
                    pos += 1;
                    group_pledges.push((cid, title, pledged, goal, dl, st));
                }
                (pos == bytes.len()).then_some(Self::SupplyAndContractsSummary {
                    pockets_total,
                    stealth_utxos_total,
                    locked_contracts_total,
                    circulating_supply,
                    total_burned,
                    delta_conserved,
                    open_script_vaults,
                    group_pledges,
                })
            }
            20 => {
                let count = u32::from_le_bytes(bytes.get(pos..pos + 4)?.try_into().ok()?) as usize;
                pos += 4;
                if count > 64 {
                    return None;
                }
                let mut orders = Vec::with_capacity(count);
                for _ in 0..count {
                    let oid = Hash32::from_bytes(take32(bytes, &mut pos)?);
                    let maker = Address::from_bytes(take32(bytes, &mut pos)?);
                    let aid = Hash32::from_bytes(take32(bytes, &mut pos)?);
                    let is_sell = *bytes.get(pos)? != 0;
                    pos += 1;
                    let rem = take_u64(bytes, &mut pos)?;
                    let price = take_u64(bytes, &mut pos)?;
                    let esc = Amount::from_bits(take_u64(bytes, &mut pos)?);
                    orders.push((oid, maker, aid, is_sell, rem, price, esc));
                }
                (pos == bytes.len()).then_some(Self::OrderBookSnapshot { orders })
            }
            21 => {
                let found = *bytes.get(pos)? != 0;
                pos += 1;
                let normalized_name = take_str_bounded(bytes, &mut pos, 65_535)?;
                let owner = Address::from_bytes(take32(bytes, &mut pos)?);
                let stealth_uri = take_str_bounded(bytes, &mut pos, 65_535)?;
                let registered_epoch = take_u64(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::HandleResolution {
                    found,
                    normalized_name,
                    owner,
                    stealth_uri,
                    registered_epoch,
                })
            }
            22 => {
                let next_lane_seq = take_u64(bytes, &mut pos)?;
                let ac = u32::from_le_bytes(bytes.get(pos..pos + 4)?.try_into().ok()?) as usize;
                pos += 4;
                if ac > 64 {
                    return None;
                }
                let mut deeds = Vec::with_capacity(ac);
                for _ in 0..ac {
                    let aid = Hash32::from_bytes(take32(bytes, &mut pos)?);
                    let iss = Address::from_bytes(take32(bytes, &mut pos)?);
                    let own = Address::from_bytes(take32(bytes, &mut pos)?);
                    let col = take_str_bounded(bytes, &mut pos, 65_535)?;
                    let title = take_str_bounded(bytes, &mut pos, 65_535)?;
                    let chash = Hash32::from_bytes(take32(bytes, &mut pos)?);
                    deeds.push((aid, iss, own, col, title, chash));
                }
                let tc = u32::from_le_bytes(bytes.get(pos..pos + 4)?.try_into().ok()?) as usize;
                pos += 4;
                if tc > 64 {
                    return None;
                }
                let mut endorsements = Vec::with_capacity(tc);
                for _ in 0..tc {
                    let att_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                    let endorser = Address::from_bytes(take32(bytes, &mut pos)?);
                    let subj = Address::from_bytes(take32(bytes, &mut pos)?);
                    let schema = take_str_bounded(bytes, &mut pos, 65_535)?;
                    let comm = Hash32::from_bytes(take32(bytes, &mut pos)?);
                    let exp = take_u64(bytes, &mut pos)?;
                    let rev = *bytes.get(pos)? != 0;
                    pos += 1;
                    endorsements.push((att_id, endorser, subj, schema, comm, exp, rev));
                }
                (pos == bytes.len()).then_some(Self::LaneAndDeedSnapshot {
                    next_lane_seq,
                    deeds,
                    endorsements,
                })
            }
            23 => {
                let total_delegates = u32::from_le_bytes(bytes.get(pos..pos + 4)?.try_into().ok()?);
                pos += 4;
                let pc = u32::from_le_bytes(bytes.get(pos..pos + 4)?.try_into().ok()?) as usize;
                pos += 4;
                if pc > 64 {
                    return None;
                }
                let mut polls = Vec::with_capacity(pc);
                for _ in 0..pc {
                    let pid = Hash32::from_bytes(take32(bytes, &mut pos)?);
                    let title = take_str_bounded(bytes, &mut pos, 65_535)?;
                    let pkey = take_str_bounded(bytes, &mut pos, 65_535)?;
                    let pval = take_u64(bytes, &mut pos)?;
                    let yes_b = take_u64(bytes, &mut pos)?;
                    let no_b = take_u64(bytes, &mut pos)?;
                    let abs_b = take_u64(bytes, &mut pos)?;
                    let dl = take_u64(bytes, &mut pos)?;
                    polls.push((pid, title, pkey, pval, yes_b, no_b, abs_b, dl));
                }
                (pos == bytes.len()).then_some(Self::PollSnapshot {
                    polls,
                    total_delegates,
                })
            }
            // 24 is retired (`RETIRED_RESPONSE_TAGS`) and decodes as unknown.
            26 => {
                let id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                (pos == bytes.len()).then_some(Self::StealthAddressPublished { id })
            }
            27 => {
                let id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let meta_bytes = take_bytes_bounded(bytes, &mut pos, STEALTH_META_ADDRESS_BYTES)?;
                (pos == bytes.len()).then_some(Self::StealthAddressLookup { id, meta_bytes })
            }
            28 => {
                let u32_at = |pos: &mut usize| -> Option<u32> {
                    let v = u32::from_le_bytes(bytes.get(*pos..*pos + 4)?.try_into().ok()?);
                    *pos += 4;
                    Some(v)
                };
                let total_notes = u32_at(&mut pos)?;
                let start_index = u32_at(&mut pos)?;
                let pool_balance = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let root = take32(bytes, &mut pos)?;
                let n = u16::from_le_bytes(bytes.get(pos..pos + 2)?.try_into().ok()?) as usize;
                pos += 2;
                if n > PQ_POOL_NOTES_PER_PAGE {
                    return None;
                }
                let mut notes = Vec::with_capacity(n);
                for _ in 0..n {
                    let len =
                        u16::from_le_bytes(bytes.get(pos..pos + 2)?.try_into().ok()?) as usize;
                    pos += 2;
                    if len > MAX_PQ_NOTE_WIRE_BYTES {
                        return None;
                    }
                    notes.push(bytes.get(pos..pos + len)?.to_vec());
                    pos += len;
                }
                (pos == bytes.len()).then_some(Self::PqPoolNotes {
                    total_notes,
                    start_index,
                    pool_balance,
                    root,
                    notes,
                })
            }
            29 => {
                let n = *bytes.get(pos)? as usize;
                pos += 1;
                if n > MAX_PQ_NULLIFIER_QUERY {
                    return None;
                }
                let spent = bytes
                    .get(pos..pos + n)?
                    .iter()
                    .map(|&b| match b {
                        0 => Some(false),
                        1 => Some(true),
                        _ => None,
                    })
                    .collect::<Option<Vec<_>>>()?;
                pos += n;
                (pos == bytes.len()).then_some(Self::PqNullifierStatus { spent })
            }
            25 => {
                let pc = u32::from_le_bytes(bytes.get(pos..pos + 4)?.try_into().ok()?) as usize;
                pos += 4;
                if pc > 64 {
                    return None;
                }
                let mut pools = Vec::with_capacity(pc);
                for _ in 0..pc {
                    let aid = Hash32::from_bytes(take32(bytes, &mut pos)?);
                    let ticker = take_str_bounded(bytes, &mut pos, 65_535)?;
                    let rxcr = Amount::from_bits(take_u64(bytes, &mut pos)?);
                    let rasset = take_u64(bytes, &mut pos)?;
                    let lp = take_u64(bytes, &mut pos)?;
                    pools.push((aid, ticker, rxcr, rasset, lp));
                }
                let fc = u32::from_le_bytes(bytes.get(pos..pos + 4)?.try_into().ok()?) as usize;
                pos += 4;
                if fc > 64 {
                    return None;
                }
                let mut feeds = Vec::with_capacity(fc);
                for _ in 0..fc {
                    let fid = take_str_bounded(bytes, &mut pos, 65_535)?;
                    let med = take_u64(bytes, &mut pos)?;
                    let cnt = u32::from_le_bytes(bytes.get(pos..pos + 4)?.try_into().ok()?);
                    pos += 4;
                    let ts = take_u64(bytes, &mut pos)?;
                    feeds.push((fid, med, cnt, ts));
                }
                (pos == bytes.len()).then_some(Self::PoolsAndPricesSnapshot { pools, feeds })
            }
            61 => {
                let n = *bytes.get(pos)? as usize;
                pos += 1;
                if n > MAX_LIMITED_KEY_QUERY {
                    return None;
                }
                let mut states = Vec::with_capacity(n);
                for _ in 0..n {
                    let id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                    let spent = Amount::from_bits(take_u64(bytes, &mut pos)?);
                    let revoked = match *bytes.get(pos)? {
                        0 => false,
                        1 => true,
                        _ => return None,
                    };
                    pos += 1;
                    states.push((id, spent, revoked));
                }
                (pos == bytes.len()).then_some(Self::LimitedKeyStates { states })
            }
            80 => offline_wire::decode_states(bytes),
            95 => {
                let epoch = EpochId(take_u64(bytes, &mut pos)?);
                let epoch_seed = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let min_cpu_zero_bits = take_u32(bytes, &mut pos)?;
                let scratchpad_words = take_u32(bytes, &mut pos)?;
                let rounds = take_u32(bytes, &mut pos)?;
                let ms_left_in_epoch = take_u32(bytes, &mut pos)?;
                let mining_open = match *bytes.get(pos)? {
                    0 => false,
                    1 => true,
                    _ => return None,
                };
                pos += 1;
                (pos == bytes.len()).then_some(Self::MiningJob {
                    epoch,
                    epoch_seed,
                    min_cpu_zero_bits,
                    scratchpad_words,
                    rounds,
                    ms_left_in_epoch,
                    mining_open,
                })
            }
            100 => {
                let n = u16::from_le_bytes(bytes.get(pos..pos + 2)?.try_into().ok()?) as usize;
                pos += 2;
                if n > MAX_PEERS_IN_REPLY {
                    return None;
                }
                let mut peers = Vec::with_capacity(n);
                for _ in 0..n {
                    peers.push(crate::dht::decode_socket_addr(bytes, &mut pos)?);
                }
                (pos == bytes.len()).then_some(Self::Peers { peers })
            }
            40 => {
                let owner = Address::from_bytes(take32(bytes, &mut pos)?);
                let active = match *bytes.get(pos)? {
                    0 => false,
                    1 => true,
                    _ => return None,
                };
                pos += 1;
                let min_deposit = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let strict_allowlist_only = match *bytes.get(pos)? {
                    0 => false,
                    1 => true,
                    _ => return None,
                };
                pos += 1;
                let n = *bytes.get(pos)? as usize;
                pos += 1;
                // The node keeps at most 16 (`sign_deposit_filter`).
                if n > 16 {
                    return None;
                }
                let mut allowlist = Vec::with_capacity(n);
                for _ in 0..n {
                    allowlist.push(Address::from_bytes(take32(bytes, &mut pos)?));
                }
                (pos == bytes.len()).then_some(Self::DepositFilterRecord {
                    owner,
                    active,
                    min_deposit,
                    strict_allowlist_only,
                    allowlist,
                })
            }
            75 | 76 => crate::rpc_family_guardian::decode_response(tag, bytes),
            90 => {
                let now_unix = take_u64(bytes, &mut pos)?;
                let settle_grace_secs = take_u64(bytes, &mut pos)?;
                let n = *bytes.get(pos)? as usize;
                pos += 1;
                if n > MAX_CANCELLABLE_SENDS_REPLY {
                    return None;
                }
                let mut sends = Vec::with_capacity(n);
                for _ in 0..n {
                    let id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                    let from = Address::from_bytes(take32(bytes, &mut pos)?);
                    let to = Address::from_bytes(take32(bytes, &mut pos)?);
                    let amount = Amount::from_bits(take_u64(bytes, &mut pos)?);
                    let until = take_u64(bytes, &mut pos)?;
                    sends.push((id, from, to, amount, until));
                }
                (pos == bytes.len()).then_some(Self::CancellableSends {
                    now_unix,
                    settle_grace_secs,
                    sends,
                })
            }
            105 | 106 | 110..=112 => crate::rpc_vault_and_legacy::decode_response(tag, bytes),
            113 => crate::rpc_node_update::decode_response(tag, bytes),
            _ => None,
        }
    }
}

/// Persistent reusable UDP RPC channel avoiding per-request kernel socket `bind`/`close` syscalls
/// and matching transaction receipts by `tx.id` so late retry datagrams never cross streams.
pub struct PersistentRpcChannel {
    ep: UdpQuicEndpoint,
    node_addr: SocketAddr,
    payload_buf: Vec<u8>,
}

impl PersistentRpcChannel {
    pub fn connect(node_addr: SocketAddr) -> io::Result<Self> {
        let local_bind: SocketAddr = match node_addr {
            SocketAddr::V4(v4) if v4.ip().is_loopback() => "127.0.0.1:0".parse().unwrap(),
            SocketAddr::V4(_) => "0.0.0.0:0".parse().unwrap(),
            SocketAddr::V6(v6) if v6.ip().is_loopback() => "[::1]:0".parse().unwrap(),
            SocketAddr::V6(_) => "[::]:0".parse().unwrap(),
        };
        let attempt_timeout = if node_addr.ip().is_loopback() {
            Duration::from_millis(600)
        } else {
            Duration::from_millis(1_800)
        };
        let ep = UdpQuicEndpoint::bind(local_bind, 0xc11e_0002, attempt_timeout)?;
        Ok(Self {
            ep,
            node_addr,
            payload_buf: Vec::with_capacity(512),
        })
    }

    pub fn call(
        &mut self,
        request: &NodeRpcRequest,
        timeout: Duration,
    ) -> io::Result<NodeRpcResponse> {
        self.payload_buf.clear();
        request.encode_into(&mut self.payload_buf);
        let started = Instant::now();
        let mut deadline = started + timeout;
        let mut pending: Option<NodeRpcResponse> = None;
        let mut need_send = true;
        loop {
            if need_send {
                self.ep.send_1rtt_raw(
                    self.node_addr,
                    ChannelTag::ClientRpcRequest,
                    &self.payload_buf,
                )?;
            }
            match self.ep.recv_packet() {
                Ok((src, pkt)) => {
                    if src.port() != self.node_addr.port()
                        || (!self.node_addr.ip().is_unspecified()
                            && src.ip() != self.node_addr.ip())
                    {
                        need_send = false;
                        continue;
                    }
                    let Some(resp_frame) = pkt.frame else {
                        need_send = false;
                        continue;
                    };
                    if resp_frame.channel != ChannelTag::ClientRpcResponse {
                        need_send = false;
                        continue;
                    }
                    let Some(decoded) = NodeRpcResponse::decode(&resp_frame.payload) else {
                        need_send = false;
                        continue;
                    };
                    if let NodeRpcResponse::RetryWithCookie { cookie } = decoded {
                        let wrapped = NodeRpcRequest::WithCookie {
                            cookie,
                            inner: Box::new(request.clone()),
                        };
                        self.payload_buf.clear();
                        wrapped.encode_into(&mut self.payload_buf);
                        need_send = true;
                        continue;
                    }
                    if let NodeRpcResponse::ContractPending {
                        op_id,
                        retry_after_ms,
                    } = decoded
                    {
                        if op_id != contract_op_id(&request.encode()) {
                            // A late answer to an earlier request on this socket.
                            need_send = false;
                            continue;
                        }
                        // The operation waits for the next seal: ask for its result until it
                        // has run.
                        deadline = deadline.max(started + CONTRACT_SEAL_PATIENCE);
                        if Instant::now() >= deadline {
                            return Ok(decoded);
                        }
                        pending = Some(decoded);
                        std::thread::sleep(contract_retry_delay(retry_after_ms));
                        self.payload_buf.clear();
                        NodeRpcRequest::GetContractReceipt { op_id }
                            .encode_into(&mut self.payload_buf);
                        need_send = true;
                        continue;
                    }
                    // Discard any late duplicate receipt from an earlier transaction on this persistent socket:
                    if let (
                        NodeRpcRequest::SubmitBulletproofFastPay { tx, .. },
                        NodeRpcResponse::FastPayReceipt { tx_id, .. },
                    ) = (request, &decoded)
                        && tx.id != *tx_id
                    {
                        need_send = false;
                        continue;
                    }
                    return Ok(decoded);
                }
                Err(e)
                    if (e.kind() == io::ErrorKind::TimedOut
                        || e.kind() == io::ErrorKind::WouldBlock)
                        && Instant::now() < deadline =>
                {
                    need_send = true;
                    continue;
                }
                Err(e) => return pending.ok_or(e),
            }
        }
    }
}

/// How long a client keeps asking for the receipt of a contract operation that is waiting for
/// a seal, however short the timeout it was called with: two Mainnet epochs and some slack.
pub const CONTRACT_SEAL_PATIENCE: Duration = Duration::from_secs(150);

/// The id of a contract operation: a hash of the encoded request, exactly as it is gossiped and
/// listed in a seal.
pub fn contract_op_id(encoded_rpc: &[u8]) -> Hash32 {
    xcr_crypto::domain_hash("XCR.CONTRACT.OP.V1", &[encoded_rpc])
}

fn contract_retry_delay(retry_after_ms: u32) -> Duration {
    Duration::from_millis(u64::from(retry_after_ms).clamp(20, 1_000))
}

/// Sends a 1-RTT UDP RPC request to `node_addr` with automatic idempotent packet-loss retry.
/// Unclaimed stealth outputs a node lists per page.
pub const STEALTH_OUTPUTS_PER_PAGE: usize = 64;

/// Every unclaimed stealth output `node` knows, fetched a page at a time. Nodes used to list
/// only the first 32, so a payment that sorted later could never be found by its recipient
/// (`docs/CODE_EFFICIENCY_AND_QUALITY.md` §4.4). A node from before paging returns one short
/// page, which ends the loop.
pub fn fetch_all_stealth_outputs(
    node: SocketAddr,
    timeout: Duration,
) -> io::Result<Vec<StealthOutputRecordV2>> {
    let mut all = Vec::new();
    let mut req = NodeRpcRequest::GetStealthOutputsV2;
    loop {
        let NodeRpcResponse::StealthOutputsV2 { outputs } = rpc_call(node, &req, timeout)? else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected stealth output listing reply",
            ));
        };
        let after = (outputs.len() >= STEALTH_OUTPUTS_PER_PAGE)
            .then(|| outputs.last().map(|o| o.0))
            .flatten();
        all.extend(outputs);
        match after {
            Some(after) => req = NodeRpcRequest::GetStealthOutputsAfter { after },
            None => return Ok(all),
        }
    }
}

pub fn rpc_call(
    node_addr: SocketAddr,
    request: &NodeRpcRequest,
    timeout: Duration,
) -> io::Result<NodeRpcResponse> {
    let local_bind: SocketAddr = match node_addr {
        SocketAddr::V4(v4) if v4.ip().is_loopback() => "127.0.0.1:0".parse().unwrap(),
        SocketAddr::V4(_) => "0.0.0.0:0".parse().unwrap(),
        SocketAddr::V6(v6) if v6.ip().is_loopback() => "[::1]:0".parse().unwrap(),
        SocketAddr::V6(_) => "[::]:0".parse().unwrap(),
    };
    let attempt_timeout = if node_addr.ip().is_loopback() {
        timeout.min(Duration::from_millis(600))
    } else {
        timeout.min(Duration::from_millis(1_800))
    };
    let mut ep = UdpQuicEndpoint::bind(local_bind, 0xc11e_0001, attempt_timeout)?;
    let mut payload = request.encode();
    let op_id = contract_op_id(&payload);
    let started = Instant::now();
    let mut deadline = started + timeout;
    let mut pending: Option<NodeRpcResponse> = None;
    loop {
        ep.send_1rtt_raw(node_addr, ChannelTag::ClientRpcRequest, &payload)?;
        match ep.recv_packet() {
            Ok((src, pkt)) => {
                if src.port() != node_addr.port()
                    || (!node_addr.ip().is_unspecified() && src.ip() != node_addr.ip())
                {
                    continue;
                }
                let Some(resp_frame) = pkt.frame else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "missing RPC response frame",
                    ));
                };
                if resp_frame.channel != ChannelTag::ClientRpcResponse {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected channel tag on RPC reply",
                    ));
                }
                let decoded = NodeRpcResponse::decode(&resp_frame.payload).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "malformed RPC reply payload")
                })?;
                if let NodeRpcResponse::RetryWithCookie { cookie } = decoded {
                    payload = NodeRpcRequest::WithCookie {
                        cookie,
                        inner: Box::new(request.clone()),
                    }
                    .encode();
                    continue;
                }
                if let NodeRpcResponse::ContractPending {
                    op_id: pending_id,
                    retry_after_ms,
                } = decoded
                {
                    if pending_id != op_id {
                        continue;
                    }
                    // The operation waits for the next seal: ask for its result until it has
                    // run.
                    deadline = deadline.max(started + CONTRACT_SEAL_PATIENCE);
                    if Instant::now() >= deadline {
                        return Ok(decoded);
                    }
                    pending = Some(decoded);
                    std::thread::sleep(contract_retry_delay(retry_after_ms));
                    payload = NodeRpcRequest::GetContractReceipt { op_id }.encode();
                    continue;
                }
                return Ok(decoded);
            }
            Err(e)
                if (e.kind() == io::ErrorKind::TimedOut
                    || e.kind() == io::ErrorKind::WouldBlock)
                    && Instant::now() < deadline =>
            {
                continue;
            }
            Err(e) => return pending.ok_or(e),
        }
    }
}

/// Account signatures are length-prefixed: 65 bytes for Schnorr keys, 3,375 or 5,359 bytes for
/// hybrid Schnorr + ML-DSA-65 keys (`docs/QUANTUM_READINESS.md` item 6).
fn take_account_sig(bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
    take_bytes_bounded(bytes, pos, HYBRID_SIGNATURE_WITH_KEY_BYTES)
}

/// A stealth output's ML-KEM-768 ciphertext: exactly `STEALTH_KEM_CT_BYTES`.
fn take_kem_ciphertext(bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
    take_bytes_bounded(bytes, pos, STEALTH_KEM_CT_BYTES)
        .filter(|ct| ct.len() == STEALTH_KEM_CT_BYTES)
}

/// Largest quantum-safe pool transaction carried by RPC (a 53 KB proof plus notes and a
/// deposit signature fit comfortably).
pub const MAX_PQ_POOL_TX_BYTES: usize = 100 * 1024;
/// Notes per `PqPoolNotes` page (about 1.6 KB each, so a page stays near 40 KB).
pub const PQ_POOL_NOTES_PER_PAGE: usize = 64;
/// Most bytes of notes in one page (a note is about 1.2 KB). Pages are fragmented by the
/// transport, which carries up to 128 KiB.
pub const PQ_POOL_PAGE_BYTES: usize = 96 * 1024;
/// Largest encrypted note on the wire.
pub const MAX_PQ_NOTE_WIRE_BYTES: usize = 4096;
/// Most nullifiers per `CheckPqNullifiers` query.
pub const MAX_PQ_NULLIFIER_QUERY: usize = 64;
/// Most limited keys per `GetLimitedKeyStates` query.
pub const MAX_LIMITED_KEY_QUERY: usize = 64;
/// Most pending cancellable sends in one `CancellableSends` reply.
pub const MAX_CANCELLABLE_SENDS_REPLY: usize = 64;
/// Most peers one [`NodeRpcResponse::Peers`] carries: enough for a wallet's introductions, small
/// enough for one datagram.
pub const MAX_PEERS_IN_REPLY: usize = 32;
/// Largest encoded limited-key grant: 230 bytes of fields plus the owner's signature, which is
/// up to 5,359 bytes for a hybrid account. (This was 360, which only fit Schnorr owners, so
/// every spend or revoke of a key issued by a hybrid wallet was refused as malformed.)
pub const MAX_LIMITED_KEY_GRANT_BYTES: usize = 230 + HYBRID_SIGNATURE_WITH_KEY_BYTES;

fn push_bytes(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
}

fn push_pubkey(out: &mut Vec<u8>, pk: &PublicKey) {
    out.push(pk.scheme as u8);
    out.extend_from_slice(pk.merkle_root.as_bytes());
}

fn take_pubkey(bytes: &[u8], pos: &mut usize) -> Option<PublicKey> {
    let scheme = SignatureScheme::from_u8(*bytes.get(*pos)?)?;
    *pos += 1;
    let merkle_root = Hash32::from_bytes(take32(bytes, pos)?);
    Some(PublicKey {
        scheme,
        merkle_root,
    })
}

fn take32(bytes: &[u8], pos: &mut usize) -> Option<[u8; 32]> {
    let slice = bytes.get(*pos..*pos + 32)?;
    *pos += 32;
    slice.try_into().ok()
}

fn take_u64(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let slice = bytes.get(*pos..*pos + 8)?;
    *pos += 8;
    Some(u64::from_le_bytes(slice.try_into().ok()?))
}

fn take_u32(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let slice = bytes.get(*pos..*pos + 4)?;
    *pos += 4;
    Some(u32::from_le_bytes(slice.try_into().ok()?))
}

fn take_bytes_bounded(bytes: &[u8], pos: &mut usize, max_len: usize) -> Option<Vec<u8>> {
    let len_slice = bytes.get(*pos..*pos + 4)?;
    *pos += 4;
    let len = u32::from_le_bytes(len_slice.try_into().ok()?) as usize;
    if len > max_len {
        return None;
    }
    let end = pos.checked_add(len)?;
    let data = bytes.get(*pos..end)?.to_vec();
    *pos = end;
    Some(data)
}

fn take_str_bounded(bytes: &[u8], pos: &mut usize, max_len: usize) -> Option<String> {
    let len_slice = bytes.get(*pos..*pos + 4)?;
    *pos += 4;
    let len = u32::from_le_bytes(len_slice.try_into().ok()?) as usize;
    if len > max_len {
        return None;
    }
    let end = pos.checked_add(len)?;
    let s = std::str::from_utf8(bytes.get(*pos..end)?).ok()?.to_owned();
    *pos = end;
    Some(s)
}

#[cfg(test)]
mod telemetry_wire_tests {
    use super::*;

    fn sample() -> NodeRpcResponse {
        NodeRpcResponse::NetworkTelemetry {
            epoch: EpochId(2331),
            circulating_supply: Amount::from_bits(233_099_688_684),
            total_burned: Amount::from_bits(311_316),
            finalized_tx_count: 687,
            state_root: Hash32([7; 32]),
            validator_address: Address([9; 32]),
            connected_peers: 4,
            active_miners: 8,
            peers_seen_24h: 11,
        }
    }

    fn counts(r: &NodeRpcResponse) -> (u32, u32, u32) {
        match r {
            NodeRpcResponse::NetworkTelemetry {
                connected_peers,
                active_miners,
                peers_seen_24h,
                ..
            } => (*connected_peers, *active_miners, *peers_seen_24h),
            other => panic!("decoded as {other:?}"),
        }
    }

    #[test]
    fn telemetry_carries_both_peer_counts() {
        let bytes = sample().encode();
        assert_eq!(
            counts(&NodeRpcResponse::decode(&bytes).unwrap()),
            (4, 8, 11)
        );
    }

    #[test]
    fn telemetry_from_an_older_node_still_decodes() {
        // Older nodes end the reply after `active_miners`.
        let bytes = sample().encode();
        let old = &bytes[..bytes.len() - 4];
        assert_eq!(counts(&NodeRpcResponse::decode(old).unwrap()), (4, 8, 4));
        // Anything else stays malformed.
        assert!(NodeRpcResponse::decode(&bytes[..bytes.len() - 2]).is_none());
    }
}

#[cfg(test)]
mod earn_only_mining_wire_tests {
    use super::*;

    #[test]
    fn mining_job_and_share_submission_round_trip() {
        let req = NodeRpcRequest::GetMiningJob;
        let bytes = req.encode();
        assert_eq!(bytes, vec![160]);
        assert_eq!(bytes.len(), req.encoded_size_hint());
        assert_eq!(NodeRpcRequest::decode(&bytes), Some(req));

        let pk = PublicKey {
            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: Hash32([9; 32]),
        };
        let req = NodeRpcRequest::SubmitEarnOnlyShare {
            epoch: EpochId(1_440),
            nonce: 0xdead_beef,
            signal_bits: 0,
            author_pubkey: pk,
        };
        let bytes = req.encode();
        assert_eq!(bytes[0], 161);
        assert_eq!(bytes.len(), req.encoded_size_hint());
        assert_eq!(NodeRpcRequest::decode(&bytes), Some(req));
        // Trailing bytes are refused, as for every request.
        let mut long = bytes.clone();
        long.push(0);
        assert!(NodeRpcRequest::decode(&long).is_none());

        let resp = NodeRpcResponse::MiningJob {
            epoch: EpochId(1_440),
            epoch_seed: Hash32([3; 32]),
            min_cpu_zero_bits: 8,
            scratchpad_words: 262_144,
            rounds: 4_096,
            ms_left_in_epoch: 41_000,
            mining_open: true,
        };
        let bytes = resp.encode();
        assert_eq!(bytes[0], 95);
        assert_eq!(bytes.len(), resp.encoded_size_hint());
        assert_eq!(NodeRpcResponse::decode(&bytes), Some(resp));
        let mut bad = bytes.clone();
        *bad.last_mut().unwrap() = 2;
        assert!(NodeRpcResponse::decode(&bad).is_none());
    }
}

#[cfg(test)]
mod limited_key_state_wire_tests {
    use super::*;

    #[test]
    fn limited_key_state_query_and_reply_round_trip() {
        let ids = vec![Hash32([1; 32]), Hash32([2; 32])];
        let req = NodeRpcRequest::GetLimitedKeyStates {
            session_ids: ids.clone(),
        };
        let bytes = req.encode();
        assert_eq!(bytes[0], 101);
        assert_eq!(NodeRpcRequest::decode(&bytes), Some(req));

        let resp = NodeRpcResponse::LimitedKeyStates {
            states: vec![
                (ids[0], Amount::from_bits(1_500_000), false),
                (ids[1], Amount::ZERO, true),
            ],
        };
        let bytes = resp.encode();
        assert_eq!(bytes[0], 61);
        assert_eq!(NodeRpcResponse::decode(&bytes), Some(resp));
        // A revoked flag other than 0 or 1 is malformed.
        let mut bad = bytes.clone();
        *bad.last_mut().unwrap() = 2;
        assert!(NodeRpcResponse::decode(&bad).is_none());

        // Queries are bounded.
        let mut big = vec![101u8, (MAX_LIMITED_KEY_QUERY + 1) as u8];
        big.extend(std::iter::repeat_n(0u8, 32 * (MAX_LIMITED_KEY_QUERY + 1)));
        assert!(NodeRpcRequest::decode(&big).is_none());
    }
}

#[cfg(test)]
mod limited_key_grant_size_tests {
    use super::*;

    fn spend_with_grant_len(len: usize) -> NodeRpcRequest {
        NodeRpcRequest::ExecuteLimitedKey {
            is_revoke: false,
            grant_bytes: vec![7; len],
            session_id: Hash32([1; 32]),
            spend_id: Hash32([2; 32]),
            recipient: Address([3; 32]),
            amount: Amount::from_bits(1_000_000),
            fee: Amount::from_bits(500),
            spend_salt: [4; 16],
            actor_pubkey: PublicKey {
                scheme: SignatureScheme::PocketSchnorr25519,
                merkle_root: Hash32([5; 32]),
            },
            actor_sig65: vec![6; 65],
            sponsor: None,
        }
    }

    #[test]
    fn a_grant_signed_by_a_hybrid_wallet_fits_on_the_wire() {
        let req = spend_with_grant_len(MAX_LIMITED_KEY_GRANT_BYTES);
        assert_eq!(NodeRpcRequest::decode(&req.encode()), Some(req));
        let too_big = spend_with_grant_len(MAX_LIMITED_KEY_GRANT_BYTES + 1);
        let mut out = Vec::new();
        too_big.encode_into(&mut out);
        assert!(NodeRpcRequest::decode(&out).is_none());
    }
}

#[cfg(test)]
mod cancellable_send_wire_tests {
    use super::*;

    #[test]
    fn cancellable_send_requests_and_reply_round_trip_on_their_own_tags() {
        let kp = xcr_crypto::Keypair::from_seed(
            xcr_crypto::SignatureScheme::PocketSchnorr25519,
            [3; 32],
        );
        let pk = kp.public_key();
        let create = NodeRpcRequest::CreateCancellableSend {
            send_id: Hash32([1; 32]),
            sender: pk.to_address(),
            sender_pubkey: pk,
            recipient: Address::from_bytes([2; 32]),
            amount: Amount::from_bits(250_000_000),
            cancel_until_unix: 1_900_000_000,
            fee: Amount::from_bits(10),
            salt: [4; 16],
            sig: vec![5; 65],
        };
        let cancel = NodeRpcRequest::CancelCancellableSend {
            send_id: Hash32([1; 32]),
            sender: pk.to_address(),
            sender_pubkey: pk,
            sig: vec![6; 65],
        };
        let list = NodeRpcRequest::GetCancellableSends {
            address: Address::from_bytes([2; 32]),
        };
        for (req, tag) in [(create, 150u8), (cancel, 151), (list, 152)] {
            let bytes = req.encode();
            assert_eq!(bytes[0], tag);
            assert_eq!(NodeRpcRequest::decode(&bytes), Some(req));
            assert!(NodeRpcRequest::decode(&bytes[..bytes.len() - 1]).is_none());
        }

        let reply = NodeRpcResponse::CancellableSends {
            now_unix: 1_899_999_000,
            settle_grace_secs: 300,
            sends: vec![(
                Hash32([1; 32]),
                Address::from_bytes([7; 32]),
                Address::from_bytes([2; 32]),
                Amount::from_bits(250_000_000),
                1_900_000_000,
            )],
        };
        let bytes = reply.encode();
        assert_eq!(bytes[0], 90);
        assert_eq!(NodeRpcResponse::decode(&bytes), Some(reply));

        // Replies are bounded.
        let mut big = vec![90u8];
        big.extend_from_slice(&[0; 16]);
        big.push((MAX_CANCELLABLE_SENDS_REPLY + 1) as u8);
        big.extend(std::iter::repeat_n(
            0u8,
            112 * (MAX_CANCELLABLE_SENDS_REPLY + 1),
        ));
        assert!(NodeRpcResponse::decode(&big).is_none());
    }
}

#[cfg(test)]
mod retired_tag_tests {
    use super::*;

    /// The original RingCT pool's tags stay unused: a frame an old wallet or node sends with one
    /// of them is refused like any unknown message, never read as something else.
    #[test]
    fn retired_original_pool_tags_are_refused() {
        for tag in RETIRED_REQUEST_TAGS {
            let mut frame = vec![tag];
            frame.extend_from_slice(&[0u8; 400]);
            assert_eq!(NodeRpcRequest::decode(&frame), None, "request tag {tag}");
            assert_eq!(NodeRpcRequest::decode(&[tag]), None, "request tag {tag}");
        }
        for tag in RETIRED_RESPONSE_TAGS {
            let mut frame = vec![tag];
            frame.extend_from_slice(&[0u8; 64]);
            assert_eq!(NodeRpcResponse::decode(&frame), None, "response tag {tag}");
        }
    }
}

#[cfg(test)]
mod htlc_by_id_wire_tests {
    use super::*;

    #[test]
    fn get_htlc_by_id_round_trips_and_rejects_malformed_lengths() {
        let req = NodeRpcRequest::GetHtlcById {
            escrow_id: Hash32::from_bytes([0xa5; 32]),
        };
        let bytes = req.encode();
        assert_eq!(bytes[0], 92);
        assert_eq!(bytes.len(), 33);
        assert_eq!(bytes.len(), req.encoded_size_hint());
        assert_eq!(NodeRpcRequest::decode(&bytes), Some(req.clone()));
        assert!(NodeRpcRequest::decode(&bytes[..bytes.len() - 1]).is_none());
        let mut padded = bytes;
        padded.push(0);
        assert!(NodeRpcRequest::decode(&padded).is_none());

        let wrapped = NodeRpcRequest::WithCookie {
            cookie: [1, 2, 3, 4, 5, 6, 7, 8],
            inner: Box::new(req),
        };
        assert_eq!(NodeRpcRequest::decode(&wrapped.encode()), Some(wrapped));
    }
}
