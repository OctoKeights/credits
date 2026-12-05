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

//! Binary Client <-> Daemon RPC codec: every request and reply a node and a wallet exchange.
//! The client that sends them over UDP is `xcr_net::rpc`.

use std::net::SocketAddr;

use xcr_crypto::PublicKey;
use xcr_types::{Address, Amount, EpochId, Hash32, Transaction};

pub(crate) mod fields;
mod offline_wire;
mod request_special;
mod request_table;
mod response_special;
mod response_table;
#[cfg(test)]
mod tests;
mod wire;
#[cfg(any(test, feature = "release-suite"))]
mod wire_tests;

#[cfg(any(test, feature = "release-suite"))]
#[allow(dead_code)]
pub(crate) fn check_pinned_vectors() -> Result<usize, String> {
    wire_tests::check_pinned_vectors()
}

pub use offline_wire::{MAX_OFFLINE_ALLOWANCE_QUERY, OfflineAllowanceWire, OfflineClaimWire};
pub use wire::*;

/// Unclaimed stealth outputs a node lists per page.
pub const STEALTH_OUTPUTS_PER_PAGE: usize = 64;

/// The id of a contract operation: a hash of the encoded request, exactly as it is gossiped and
/// listed in a seal.
pub fn contract_op_id(encoded_rpc: &[u8]) -> Hash32 {
    xcr_crypto::domain_hash("XCR.CONTRACT.OP.V1", &[encoded_rpc])
}

/// Requests sent from `xcr-cli` (or wallet SDKs) to a running `xcr-node daemon`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeRpcRequest {
    GetStatus,
    /// Opens the Pocket of `public_key`, signed by that key over the address, the daily limit,
    /// the starting grant and the network (`xcr_contracts::pocket_registration`).
    RegisterPocket {
        address: Address,
        public_key: PublicKey,
        grant_from_miner: Amount,
        daily_limit: Amount,
        signature: Vec<u8>,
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
    /// Asks where a pool spend stands (`docs/CONSENSUS_PONC.md` §4.3.1). Answered with
    /// [`NodeRpcResponse::PoolSpendStatus`].
    GetPoolSpendStatus {
        tx_id: Hash32,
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
        /// Paid by the creator, at least the network's minimum.
        fee: Amount,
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
    /// The owner gives `@name.xcr` back to the open namespace
    /// (`xcr_contracts::onchain_names::handle_release_digest`).
    ReleaseHandle {
        tx_id: Hash32,
        normalized_name: String,
        owner: Address,
        owner_pubkey: PublicKey,
        fee: Amount,
        salt: [u8; 16],
        sig65: Vec<u8>,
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
        /// Hash of the claim public key the drop secret derives
        /// (`held_payments_and_drops::drop_claim_key_root`).
        claim_key_root: Hash32,
        expiry_unix: u64,
        fee: Amount,
        sig65: Vec<u8>,
    },
    /// One share of a drop for `claimant`, signed over (drop, claimant, chain) by the claim key
    /// the link's secret derives and by the claimant. The secret never leaves the claimant's
    /// device.
    ClaimDrop {
        drop_id: Hash32,
        claimant: Address,
        claimant_pubkey: PublicKey,
        claimant_sig: Vec<u8>,
        claim_pubkey: PublicKey,
        claim_sig: Vec<u8>,
    },
    /// The creator takes back an expired drop's unclaimed shares, signed by the creator.
    ReclaimDrop {
        drop_id: Hash32,
        creator: Address,
        creator_pubkey: PublicKey,
        sig65: Vec<u8>,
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
    /// A lane payment that no seal runs before `not_before_unix` (`tag 194`). `tx_id` is
    /// `xcr_contracts::lanes_and_bundles::parallel_lane_pay_v2_digest`, which commits to that
    /// time. A payment sent too early is refused and can be sent again later.
    ParallelLanePayV2 {
        tx_id: Hash32,
        sender: Address,
        sender_pubkey: PublicKey,
        recipient: Address,
        lane_id: u32,
        lane_seq: u64,
        amount: Amount,
        fee: Amount,
        not_before_unix: u64,
        sig65: Vec<u8>,
    },
    /// The owner moves payment lane `lane_id` forward to `new_seq` without paying anyone
    /// (`tag 195`): every payment signed on that lane with a lower sequence number can then
    /// never be made. `tx_id` is `xcr_contracts::lanes_and_bundles::lane_advance_digest`.
    LaneAdvance {
        tx_id: Hash32,
        sender: Address,
        sender_pubkey: PublicKey,
        lane_id: u32,
        new_seq: u64,
        fee: Amount,
        sig65: Vec<u8>,
    },
    /// The owner binds `proxy_pubkey` as a trade-only restricted key with its limits
    /// (`tag 196`). `band_bytes` is an encoded `xcr_contracts::restricted_keys::TradeKeyBand`
    /// and `tx_id` is `trade_key_bind_digest`, which commits to it.
    BindTradeKey {
        tx_id: Hash32,
        owner: Address,
        owner_pubkey: PublicKey,
        proxy_pubkey: PublicKey,
        band_bytes: Vec<u8>,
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
    /// Retired: asked for a mining job for a phone or other wallet without a node. Phones don't
    /// mine; mining is only for nodes. Kept so tag 160 is never reused: every node answers it
    /// with [`NodeRpcResponse::Error`].
    GetMiningJob,
    /// Retired: handed in a phone's earn-only work (`xcr_ponc::WorkProof::EarnOnlyCpu`), which no
    /// network accepts. Kept so tag 161 is never reused: every node answers it with
    /// [`NodeRpcResponse::Error`].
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
    /// Owner or WOTS+ Guardian 1-tap veto cancelling an active legacy claim (`tag 187`).
    /// (Beginning a claim and finalizing a distribution, tags 186 and 188, are retired: every
    /// node does both at the epoch seal.)
    CancelLegacyClaim(crate::rpc_vault_and_legacy::LegacyCancelClaimWire),
    /// A page of **strictly finalized** legacy distributions from `start_index`, so wallets
    /// never scan living plans (`tag 209`).
    GetFinalizedLegacies {
        start_index: u32,
    },
    /// The status of the sender's own Legacy Split plan, signed by the owner over
    /// `(network, epoch, owner)` (`tag 210`). It replaces tag 189, which answered anyone who
    /// named an address.
    GetOwnLegacyStatus(crate::rpc_vault_and_legacy::LegacyStatusQueryWire),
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
    /// Closes a payment channel with the payer's latest sub-bit voucher
    /// (`xcr_sdk::SubBitPayChanVoucher`, `tag 201`). `cumulative_pico_xcr_le` is the voucher's
    /// running total in pico-XCR as 16 little-endian bytes. The payee is paid the total rounded
    /// down to whole bits and never more than the channel holds
    /// (`ChannelCloseProof::settle_amount_bits`). [`Self::ClosePayChannel`] is the same close
    /// with a whole-bit voucher.
    ClosePayChannelSubBit {
        channel_id: Hash32,
        cumulative_pico_xcr_le: [u8; 16],
        voucher_sig: Vec<u8>,
    },
    /// The restricted key `delegate` bound to `owner` (`tag 74`), answered with
    /// [`NodeRpcResponse::RestrictedKeyInfo`]: its role, its band, what it used today and the
    /// id of its bind, which every use of the key signs.
    GetRestrictedKey {
        owner: Address,
        delegate: Address,
    },
    /// The milestone pledges the node holds that `address` created, receives or backs
    /// (`tag 75`), answered with [`NodeRpcResponse::MilestonePledgeList`].
    ListMilestonePledges {
        address: Address,
    },
    /// What happened to a plain or metered cheque on chain (`tag 73`): answered with
    /// [`NodeRpcResponse::CheckStatus`].
    GetCheckStatus {
        check_id: Hash32,
    },
    /// The payer takes back what a channel still holds, signed over
    /// `paychan_reclaim_digest` (`tag 72`), only `PAYCHAN_RECLAIM_GRACE_SECS` after its expiry.
    ReclaimPayChannel {
        channel_id: Hash32,
        sig65: Vec<u8>,
    },
    /// The owner registers, replaces or removes (`copilot: None`) the co-pilot of their
    /// cancellable sends (`xcr_sdk::cancel_copilot`, `tag 202`). `tx_id` is the signed id.
    /// Removing or replacing a co-pilot in force takes effect only after the network's longest
    /// cancel window.
    RegisterCopilot {
        tx_id: Hash32,
        owner: Address,
        owner_pubkey: PublicKey,
        copilot: Option<PublicKey>,
        effective_from_unix: u64,
        fee: Amount,
        salt: [u8; 16],
        sig: Vec<u8>,
    },
    /// The sender's co-pilot cancels a cancellable send inside its window (`tag 203`). Only the
    /// key stored on the send as the sender's co-pilot when it was made counts, and the money
    /// goes back to the sender and nowhere else.
    CopilotCancelSend {
        send_id: Hash32,
        sender: Address,
        copilot_pubkey: PublicKey,
        sig: Vec<u8>,
    },
    /// An owner's registered co-pilot (read-only, `tag 204`), answered with
    /// [`NodeRpcResponse::CopilotStatus`].
    GetCopilot {
        owner: Address,
    },
    /// Cashes or cancels a metered cheque (`xcr_sdk::metered_checks`, `tag 205`).
    ///
    /// To cash, the payee sends the cheque, the amount to take, the running total of the latest
    /// reading the payer's meter key signed (`reading_amount`, `reading_sig`) and their own
    /// signature over the cheque, the amount and that total. The amount may not be above the
    /// reading nor above the cheque's ceiling. To cancel, the drawer signs the cancel digest;
    /// the amounts are zero and `reading_sig` is empty. A cheque is cashed or cancelled once.
    /// The plain cheque's request, [`Self::CashOrCancelCheck`], refuses a metered cheque.
    CashOrCancelMeteredCheck {
        is_cancel: bool,
        check_bytes: Vec<u8>,
        check_id: Hash32,
        actor_pubkey: PublicKey,
        actual_amount: Amount,
        reading_amount: Amount,
        reading_sig: Vec<u8>,
        actor_sig: Vec<u8>,
    },
    /// Opens a milestone pledge (`xcr_sdk::milestone_pledges`, `tag 206`): a group pledge whose
    /// pot is released to the beneficiary in the 2 to 4 `tranches` the creator signs, each a
    /// `(share in basis points, unlock time)`. The shares sum to 10,000; the first tranche has
    /// unlock time 0 and is released when the pledge is funded. Backers join it with
    /// [`Self::JoinGroupPledge`]. It settles by itself at each seal: tranches are paid as they
    /// fall due, and a pledge that misses its goal by the deadline is refunded.
    CreateMilestonePledge {
        group_pledge_id: Hash32,
        creator: Address,
        creator_pubkey: PublicKey,
        beneficiary: Address,
        title: String,
        goal_amount: Amount,
        deadline_unix: u64,
        tranches: Vec<(u16, u64)>,
        /// Paid by the creator, at least the network's minimum.
        fee: Amount,
        salt: [u8; 16],
        sig65: Vec<u8>,
    },
    /// A backer vetoes the unreleased tranches of a funded milestone pledge, or withdraws
    /// their veto (`withdraw`, `tag 207`). `veto_id` is the signed id. Once the backers who
    /// vetoed have pledged strictly more than half of the pot, every tranche not yet released
    /// is cancelled and the unreleased money is refunded to all backers pro rata. The backer
    /// pays `fee`.
    VetoGroupPledge {
        veto_id: Hash32,
        group_pledge_id: Hash32,
        backer: Address,
        backer_pubkey: PublicKey,
        withdraw: bool,
        fee: Amount,
        salt: [u8; 16],
        sig65: Vec<u8>,
    },
    /// A milestone pledge with its schedule and vetoes (read-only, `tag 208`), answered with
    /// [`NodeRpcResponse::MilestonePledgeStatus`]. With `backer`, the answer also says what
    /// that backer pledged and what a veto would refund them.
    GetMilestonePledge {
        group_pledge_id: Hash32,
        backer: Option<Address>,
    },
    /// Changes an account's key without changing its address (tag 213,
    /// `docs/KEY_ROTATION_PLAN.md`). Refused until a signalled upgrade switches key rotation
    /// on.
    RotateAccountKey(crate::rpc_key_rotation::KeyRotationWire),
    /// Registers an account's hash-only escape key, once (tag 214). Refused until a signalled
    /// upgrade switches key rotation on.
    RegisterEscapeKey(crate::rpc_key_rotation::EscapeKeyRegistrationWire),
    /// Reads an account's key record (read-only, tag 215). Answered with
    /// [`NodeRpcResponse::KeyRecordInfo`].
    GetKeyRecord {
        account: Address,
    },
}

/// `(send_id, sender, recipient, amount, cancel_until_unix)` of a pending cancellable send.
pub type CancellableSendWireRecord = (Hash32, Address, Address, Amount, u64);

/// Request tags that belonged to the original RingCT shielded pool, removed before mainnet
/// genesis: 50 `ShieldDeposit`, 51 `ShieldRingTransfer` and 52 `GetShieldedNotes`. They are
/// retired, never reused (`docs/UPGRADES.md` §8), so an old wallet's request is refused.
///
/// 186 `BeginLegacyClaim` and 188 `FinalizeLegacyDistribution` were unsigned and free, and
/// did nothing the epoch seal doesn't do on every node; 189 `GetLegacyStatus` told anyone the
/// state of any living plan. They are retired too (XCR-12).
pub const RETIRED_REQUEST_TAGS: [u8; 6] = [50, 51, 52, 186, 188, 189];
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
    /// A Pocket's leaf in the node's light-client state tree, with its proof. The leaf holds the
    /// Pocket's daily limit, what it has spent and the day it was spent on, so a wallet checks
    /// those too (`xcr_zk::StateLeaf`).
    LightAccountProof {
        found: bool,
        authenticated_root: Hash32,
        balance: Amount,
        nonce: u64,
        daily_limit: Amount,
        daily_spent: Amount,
        current_day: u64,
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
    /// Where a pool spend stands: `state` is one of the `POOL_SPEND_*` values. For a final or
    /// settled spend, `epoch` is the epoch its certificate (or the seal that applied it) belongs
    /// to and `notes` are its encrypted outputs, which the recipient decrypts with its incoming
    /// viewing key.
    PoolSpendStatus {
        tx_id: Hash32,
        state: u8,
        epoch: u64,
        notes: Vec<Vec<u8>>,
    },
    InspectResult {
        kind: u8,
        target_hex: String,
        address: Address,
        balance: Amount,
        nonce: u64,
        daily_limit: Amount,
        daily_spent: Amount,
        current_day: u64,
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
        owner_since_epoch: u64,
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
    /// Retired with `GetMiningJob`: the work a phone was to mine. No node sends it any more. Kept
    /// so tag 95 is never reused.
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
    /// An owner's co-pilot for cancellable sends (`tag 121`): the key in force by the node's
    /// clock (`in_force`), the stored key (`current`), and a change in waiting with the time
    /// it takes effect (`pending`; an inner `None` means the co-pilot is being removed).
    /// `change_delay_secs` is how long removing or replacing a co-pilot waits.
    CopilotStatus {
        now_unix: u64,
        change_delay_secs: u64,
        in_force: Option<PublicKey>,
        current: Option<PublicKey>,
        pending: Option<(Option<PublicKey>, u64)>,
    },
    /// A restricted key (`tag 124`). `found` is false, and the rest empty, when no key is in
    /// force for that owner and delegate. `role` is 1 poll-only or 2 trade-only. `bind_id` is
    /// the id of the bind in force (the key's bind generation): every vote or order the key
    /// signs commits to it. A trade-only key bound with limits has `band_bytes` (an encoded
    /// `TradeKeyBand`, empty otherwise) and its use on day `day` (seal time / 86,400):
    /// `units_today` units and `fee_bits_today` bits of fees in orders placed that day.
    RestrictedKeyInfo {
        found: bool,
        role: u8,
        proxy_pubkey: Option<PublicKey>,
        bind_id: Hash32,
        band_bytes: Vec<u8>,
        day: u64,
        units_today: u64,
        fee_bits_today: u64,
    },
    /// The milestone pledges an address takes part in (`tag 125`): `(id, title, status,
    /// relation)`, where `status` is as in [`NodeRpcResponse::MilestonePledgeStatus`] and
    /// `relation` has bit 1 set if the address created the pledge, bit 2 if it is the
    /// beneficiary and bit 4 if it backs it. At most [`MAX_MILESTONE_PLEDGE_LIST`], open and
    /// funded pledges first; `truncated` says more were left out.
    MilestonePledgeList {
        pledges: Vec<(Hash32, String, u8, u8)>,
        truncated: bool,
    },
    /// What happened to a cheque (`tag 123`): `status` is 0 neither cashed nor cancelled,
    /// 1 cashed, 2 cancelled by its drawer (`xcr_contracts::checks::CHECK_STATUS_*`).
    CheckStatus {
        check_id: Hash32,
        status: u8,
    },
    /// A milestone pledge (`tag 122`). `found` is false, and the rest empty, when the node
    /// holds no such pledge. `status` is 0 open, 1 funded, 2 refunded below its goal,
    /// 3 vetoed, 4 completed. `tranches` are `(share in basis points, unlock time, amount)`,
    /// the amounts worked out on what is pledged so far; the first `released_tranches` of them
    /// have been paid, `released_amount` in total. `held_amount` is what the protocol still
    /// holds. `veto_weight` is what the backers who vetoed pledged; a veto passes once twice
    /// that is more than `total_pledged`. `veto_refund` is what a veto passing now would send
    /// back to the backers in total. The `backer_*` fields answer for the backer the request
    /// named: what they pledged, whether their veto stands, their share of `veto_refund`, and
    /// a refund decided for them that is still held because their Pocket could not take it.
    MilestonePledgeStatus {
        found: bool,
        title: String,
        creator: Address,
        beneficiary: Address,
        goal_amount: Amount,
        deadline_unix: u64,
        status: u8,
        tranches: Vec<(u16, u64, Amount)>,
        released_tranches: u8,
        total_pledged: Amount,
        released_amount: Amount,
        held_amount: Amount,
        backer_count: u16,
        veto_count: u16,
        veto_weight: Amount,
        veto_refund: Amount,
        backer_pledged: Amount,
        backer_vetoed: bool,
        backer_refund: Amount,
        backer_owed: Amount,
    },
    /// An account's key record (tag 126): `None` for an account that has never changed its key
    /// nor registered an escape key, whose key is the one that hashes to its address.
    KeyRecordInfo {
        account: Address,
        record: Option<xcr_contracts::key_rotation::KeyRecord>,
    },
}
