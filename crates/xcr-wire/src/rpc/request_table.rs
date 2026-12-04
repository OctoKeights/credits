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

//! Every node RPC request: its tag and the layout of its fields, one line each.
//!
//! This table is the wire format. Tags are never reused: 50, 51, 52, 186, 188 and 189 are retired
//! (`RETIRED_REQUEST_TAGS`) and decode as unknown. To add a request, add its variant to
//! [`NodeRpcRequest`] and one line here with a new tag.

use xcr_crypto::STEALTH_META_ADDRESS_BYTES;

use super::NodeRpcRequest;
use super::fields::CookieInner;
use super::offline_wire::{MAX_OFFLINE_ALLOWANCE_QUERY, MAX_OFFLINE_PAYMENT_WIRE_BYTES};
use super::wire::{
    MAX_LIMITED_KEY_GRANT_BYTES, MAX_LIMITED_KEY_QUERY, MAX_PQ_NULLIFIER_QUERY,
    MAX_PQ_POOL_TX_BYTES,
};
use xcr_codec::wire_table;
use xcr_contracts::checks::DigitalCheck;
use xcr_contracts::metered_checks::MeteredCheck;
use xcr_contracts::restricted_keys::TradeKeyBand;
use xcr_contracts::wire::{
    Addr, Amt, Bytes, Epoch, ExactBytes, Flag, Hash, Kem, List8, NonEmptyBytes, Opt, Pubkey, Raw,
    Sig, Str, U8, U16, U32, U64,
};

use crate::p2p::BtcHeaders;
use crate::rpc_family_guardian::{GuardianRegistration, LimitedKeyAdjust};
use crate::rpc_key_rotation::{EscapeRegistration, KeyRotation};
use crate::rpc_node_update::SeedChunk;
use crate::rpc_vault_and_legacy::{
    CancelClaim, Deposit, EmergencyCancel, Heartbeat, QueueWithdrawal, SetPolicy, StatusQuery,
};

/// The most bytes an encoded metered cheque takes.
const METERED_CHECK_BYTES: usize = MeteredCheck::MAX_RAW_LEN;
/// A plain cheque with the largest drawer signature there is. It was 300 bytes, which only a
/// cheque from a curve-only key fits: one from an ordinary (hybrid) account could not be sent.
const PLAIN_CHECK_BYTES: usize = DigitalCheck::MAX_RAW_LEN;
/// Bytes of an encoded trade-only key band.
const TRADE_KEY_BAND_BYTES: usize = TradeKeyBand::ENCODED_LEN;

wire_table! {
    NodeRpcRequest, delegates(encode_request, decode_request, request_size_hint);
    1 => GetStatus,
    2 => RegisterPocket {
        address: Addr, public_key: Pubkey, grant_from_miner: Amt, daily_limit: Amt,
        signature: Sig,
    },
    3 => GetPocket { address: Addr },
    5 => ShutdownDaemon,
    6 => GetLightAccountProof { address: Addr },
    7 => UnlockMainnetGenesis { btc_block_hash_hex: Str(256), public_headline: Str(512) },
    8 => AnnounceStealthOutput {
        one_time_address: Addr, ephemeral_pub: Raw, view_tag: U8, kem_ciphertext: Kem,
    },
    9 => GetStealthOutputs,
    10 => ClaimStealthUtxo {
        one_time_address: Addr, claimant_pocket: Addr, claimant_pubkey: Pubkey, spend_pub: Raw,
        kdf: Raw, claim_signature: Sig,
    },
    11 => GetNetworkTelemetry,
    12 => AnnounceStealthOutputV2 {
        one_time_address: Addr, ephemeral_pub: Raw, view_tag: U8, encrypted_memo: Bytes(80),
        kem_ciphertext: Kem,
    },
    13 => GetStealthOutputsV2,
    14 => InspectQuery { query: Str(160) },
    15 => LockHtlc {
        escrow_id: Hash, sender: Addr, sender_pubkey: Pubkey, recipient: Addr, amount: Amt,
        fee: Amt, hashlock: Hash, expiry_unix: U64, salt: Raw, sig65: Sig,
    },
    16 => ClaimHtlc { escrow_id: Hash, preimage: Raw },
    17 => RefundHtlc { escrow_id: Hash },
    18 => GetHtlcs,
    19 => OpenPayChannel {
        channel_id: Hash, payer: Addr, payer_pubkey: Pubkey, payee: Addr, deposit: Amt, fee: Amt,
        expiry_unix: U64, salt: Raw, sig65: Sig,
    },
    20 => ClosePayChannel { channel_id: Hash, cumulative_amount: Amt, voucher_sig65: Sig },
    21 => GetPayChannels,
    22 => CashOrCancelCheck {
        is_cancel: Flag, check_bytes: Bytes(PLAIN_CHECK_BYTES), check_id: Hash, actor_pubkey: Pubkey,
        actual_amount: Amt, actor_sig65: Sig,
    },
    23 => PostSwapOffer { offer_bytes: NonEmptyBytes(360) },
    24 => GetSwapOffers,
    25 => LockScriptVault {
        vault_id: Hash, depositor: Addr, depositor_pubkey: Pubkey, script_hash: Hash, amount: Amt,
        fee: Amt, salt: Raw, sig65: Sig,
    },
    26 => SpendScriptVault {
        vault_id: Hash, script_bytes: Bytes(1024), witness_bytes: Bytes(65_535),
        payouts: List8(1..=16, (Addr, Amt)),
    },
    27 => ExecuteLimitedKey {
        is_revoke: Flag, grant_bytes: Bytes(MAX_LIMITED_KEY_GRANT_BYTES), session_id: Hash,
        spend_id: Hash, recipient: Addr, amount: Amt, fee: Amt, spend_salt: Raw,
        actor_pubkey: Pubkey, actor_sig65: Sig, sponsor: Opt((Addr, Pubkey, Sig)),
    },
    28 => IssueToken {
        asset_id: Hash, issuer: Addr, issuer_pubkey: Pubkey, ticker: Str(12), total_supply: U64,
        decimals: U8, fee: Amt, salt: Raw, sig65: Sig,
    },
    29 => SendToken {
        xfer_id: Hash, asset_id: Hash, sender: Addr, sender_pubkey: Pubkey, recipient: Addr,
        units: U64, fee: Amt, salt: Raw, sig65: Sig,
    },
    30 => GetTokenBalances { owner: Opt(Addr) },
    31 => CreateGroupPledge {
        group_pledge_id: Hash, creator: Addr, creator_pubkey: Pubkey, beneficiary: Addr,
        title: Str(48), goal_amount: Amt, deadline_unix: U64, fee: Amt, salt: Raw, sig65: Sig,
    },
    32 => JoinGroupPledge {
        pledge_id: Hash, group_pledge_id: Hash, backer: Addr, backer_pubkey: Pubkey, amount: Amt,
        fee: Amt, salt: Raw, sig65: Sig,
    },
    33 => FinalizeGroupPledge { group_pledge_id: Hash },
    34 => GetSupplyAndContractsSummary,
    35 => PlaceOrder {
        order_id: Hash, maker: Addr, maker_pubkey: Pubkey, asset_id: Hash, is_sell_asset: Flag,
        asset_units: U64, price_bits_per_unit: U64, immediate_or_cancel: Flag, fee: Amt, salt: Raw,
        sig65: Sig,
    },
    36 => CancelOrder { order_id: Hash, maker: Addr, maker_pubkey: Pubkey, sig65: Sig },
    37 => ConvertingPayment {
        tx_id: Hash, payer: Addr, payer_pubkey: Pubkey, recipient: Addr, in_asset_id: Hash,
        max_in_units: U64, out_asset_id: Opt(Hash), min_out_amount_or_units: U64, fee: Amt,
        salt: Raw, sig65: Sig,
    },
    38 => TokenFeeTransfer {
        xfer_id: Hash, asset_id: Hash, sender: Addr, sender_pubkey: Pubkey, recipient: Addr,
        units: U64, fee_token_units: U64, salt: Raw, sig65: Sig,
    },
    39 => GetOrderBook { asset_id: Opt(Hash) },
    40 => RegisterOrTransferHandle {
        is_transfer: Flag, tx_id: Hash, normalized_name: Str(24), actor: Addr, actor_pubkey: Pubkey,
        target_owner: Addr, stealth_uri: Str(xcr_crypto::STEALTH_URI_MAX_LEN), fee: Amt, salt: Raw,
        sig65: Sig,
    },
    41 => ResolveHandle { name: Str(40) },
    42 => ParallelLanePay {
        tx_id: Hash, sender: Addr, sender_pubkey: Pubkey, recipient: Addr, lane_id: U32,
        lane_seq: U64, amount: Amt, fee: Amt, sig65: Sig,
    },
    43 => GetDeedsAndEndorsements { owner_or_subject: Opt(Addr), lane_id: U32 },
    44 => ExecuteBundle {
        batch_id: Hash, sender: Addr, sender_pubkey: Pubkey, ops_bytes: NonEmptyBytes(1400),
        max_xcr_debit: Amt, fee: Amt, salt: Raw, sig65: Sig,
    },
    45 => IssueOrTransferDeed {
        is_transfer: Flag, tx_id: Hash, deed_id: Hash, actor: Addr, actor_pubkey: Pubkey,
        recipient: Addr, collection: Str(24), title: Str(48), content_hash: Hash, fee: Amt,
        salt: Raw, sig65: Sig,
    },
    46 => IssueOrRevokeEndorsement {
        is_revoke: Flag, tx_id: Hash, endorsement_id: Hash, endorser: Addr, endorser_pubkey: Pubkey,
        subject: Addr, schema: Str(32), claim_commitment: Hash, expiry_unix: U64, fee: Amt,
        salt: Raw, sig65: Sig,
    },
    47 => PollAction {
        kind: U8, tx_id: Hash, actor: Addr, actor_pubkey: Pubkey, target_id: Hash, title: Str(48),
        param_key: Str(40), param_value: U64, deadline_unix: U64, choice: U8, salt: Raw, sig65: Sig,
    },
    48 => SetDepositFilter {
        tx_id: Hash, owner: Addr, owner_pubkey: Pubkey, min_deposit: Amt,
        strict_allowlist_only: Flag, allowlist: List8(0..=16, Addr), salt: Raw, sig65: Sig,
    },
    49 => GetPollSummary,
    53 => PoolLiquidity {
        is_remove: Flag, tx_id: Hash, provider: Addr, provider_pubkey: Pubkey, asset_id: Hash,
        xcr_amount: Amt, asset_units_or_lp_shares: U64, fee: Amt, salt: Raw, sig65: Sig,
    },
    54 => BestPriceSwap {
        tx_id: Hash, trader: Addr, trader_pubkey: Pubkey, asset_id: Hash, is_buy_asset: Flag,
        amount_in_bits_or_units: U64, min_out_units_or_bits: U64, fee: Amt, salt: Raw, sig65: Sig,
    },
    55 => GetPoolsAndPrices,
    56 => SubmitPriceReport {
        tx_id: Hash, reporter: Addr, reporter_pubkey: Pubkey, feed_id: Str(24), price_micros: U64,
        timestamp_unix: U64, sig65: Sig,
    },
    57 => LocalCurrencyPayment {
        tx_id: Hash, payer: Addr, payer_pubkey: Pubkey, recipient: Addr, feed_id: Str(24),
        fiat_cents: U64, max_xcr_spend: Amt, fee: Amt, salt: Raw, sig65: Sig,
    },
    58 => FreeDailyTransfer {
        tx_id: Hash, sender: Addr, sender_pubkey: Pubkey, recipient: Addr, utc_day: U64,
        slot_index: U8, amount: Amt, sig65: Sig,
    },
    59 => CreateHeldPayment {
        claim_id: Hash, sender: Addr, sender_pubkey: Pubkey, recipient: Addr, amount: Amt,
        expiry_unix: U64, fee: Amt, salt: Raw, sig65: Sig,
    },
    60 => ClaimOrReclaimHeldPayment {
        claim_id: Hash, actor: Addr, actor_pubkey: Pubkey, sig65: Sig,
    },
    61 => CreateDrop {
        drop_id: Hash, creator: Addr, creator_pubkey: Pubkey, each_amount: Amt, max_claims: U16,
        claim_key_root: Hash, expiry_unix: U64, fee: Amt, sig65: Sig,
    },
    62 => ClaimDrop {
        drop_id: Hash, claimant: Addr, claimant_pubkey: Pubkey, claimant_sig: Sig,
        claim_pubkey: Pubkey, claim_sig: Sig,
    },
    63 => BurnWithReceipt {
        burn_id: Hash, burner: Addr, burner_pubkey: Pubkey, asset_id: Opt(Hash),
        amount_bits_or_units: U64, memo: Str(64), fee: Amt, salt: Raw, sig65: Sig,
    },
    64 => BindOrUseRestrictedKey {
        is_execute: Flag, tx_id: Hash, owner: Addr, actor_pubkey: Pubkey, proxy_pubkey: Pubkey,
        role: U8, target_id: Hash, vote_choice_or_side: U8, units: U64, price_bits: U64, fee: Amt,
        salt: Raw, sig65: Sig,
    },
    65 => PublishStealthAddress { meta_bytes: ExactBytes(STEALTH_META_ADDRESS_BYTES) },
    66 => LookupStealthAddress { id: Hash },
    67 => PqPoolTransact { tx_bytes: Bytes(MAX_PQ_POOL_TX_BYTES) },
    68 => GetPqPoolNotes { start_index: U32 },
    69 => CheckPqNullifiers { nullifiers: List8(0..=MAX_PQ_NULLIFIER_QUERY, Raw) },
    70 => GetStealthOutputsAfter { after: Addr },
    71 => ReclaimDrop { drop_id: Hash, creator: Addr, creator_pubkey: Pubkey, sig65: Sig },
    72 => ReclaimPayChannel { channel_id: Hash, sig65: Sig },
    73 => GetCheckStatus { check_id: Hash },
    74 => GetRestrictedKey { owner: Addr, delegate: Addr },
    75 => ListMilestonePledges { address: Addr },
    90 => LookupDeedOrEndorsement { id: Hash },
    91 => GetDepositFilter { owner: Addr },
    92 => GetHtlcById { escrow_id: Hash },
    101 => GetLimitedKeyStates { session_ids: List8(0..=MAX_LIMITED_KEY_QUERY, Hash) },
    150 => CreateCancellableSend {
        send_id: Hash, sender: Addr, sender_pubkey: Pubkey, recipient: Addr, amount: Amt,
        cancel_until_unix: U64, fee: Amt, salt: Raw, sig: Sig,
    },
    151 => CancelCancellableSend { send_id: Hash, sender: Addr, sender_pubkey: Pubkey, sig: Sig },
    152 => GetCancellableSends { address: Addr },
    153 => GetContractReceipt { op_id: Hash },
    // Retired with phone mining: every node refuses 160 and 161. Kept so the tags aren't reused.
    160 => GetMiningJob,
    161 => SubmitEarnOnlyShare {
        epoch: Epoch, nonce: U64, signal_bits: U32, author_pubkey: Pubkey,
    },
    170 => GetPeers { limit: U16 },
    194 => ParallelLanePayV2 {
        tx_id: Hash, sender: Addr, sender_pubkey: Pubkey, recipient: Addr, lane_id: U32,
        lane_seq: U64, amount: Amt, fee: Amt, not_before_unix: U64, sig65: Sig,
    },
    195 => LaneAdvance {
        tx_id: Hash, sender: Addr, sender_pubkey: Pubkey, lane_id: U32, new_seq: U64, fee: Amt,
        sig65: Sig,
    },
    196 => BindTradeKey {
        tx_id: Hash, owner: Addr, owner_pubkey: Pubkey, proxy_pubkey: Pubkey,
        band_bytes: ExactBytes(TRADE_KEY_BAND_BYTES), fee: Amt, salt: Raw, sig65: Sig,
    },
    4 | 193 => [SubmitBulletproofFastPay, WithAdminToken] via super::request_special,
    // Offline allowances (records in `offline_wire.rs`).
    130 => OpenOfflineAllowance {
        allowance_id: Hash, owner: Addr, owner_pubkey: Pubkey, amount: Amt, pay_until_unix: U64,
        fee: Amt, salt: Raw, sig65: Sig,
    },
    131 => ClaimOfflinePayment {
        payment_bytes: Bytes(MAX_OFFLINE_PAYMENT_WIRE_BYTES), recipient_pubkey: Opt(Pubkey),
    },
    132 => CloseOfflineAllowance { allowance_id: Hash },
    133 => GetOfflineAllowances { allowance_ids: List8(0..=MAX_OFFLINE_ALLOWANCE_QUERY, Hash) },
    134 => ListOfflineAllowances { owner: Addr },
    // Guardian keys and Family Pockets (records in `rpc_family_guardian.rs`).
    120 => RegisterGuardianKey(registration: GuardianRegistration),
    121 => GetGuardianKey { owner: Addr },
    122 => AdjustLimitedKey(adjust: LimitedKeyAdjust),
    123 => GetFamilyPocket { session_id: Hash },
    // Retry cookies, vaults, legacy splits and the genesis header proof (records in
    // `rpc_vault_and_legacy.rs`).
    175 => WithCookie { cookie: Raw, inner: CookieInner },
    180 => VaultDeposit(deposit: Deposit),
    181 => VaultQueueWithdrawal(withdrawal: QueueWithdrawal),
    182 => VaultEmergencyCancel(cancel: EmergencyCancel),
    183 => GetVaultState { owner: Addr },
    184 => SetLegacySplitPolicy(request: SetPolicy),
    185 => HeartbeatPing(ping: Heartbeat),
    187 => CancelLegacyClaim(cancel: CancelClaim),
    190 => UnlockGenesisWithHeaders { headers: BtcHeaders },
    // Node releases and self-update (records in `rpc_node_update.rs`).
    191 => SeedNodeReleaseChunk(chunk: SeedChunk),
    192 => GetNodeUpdateStatus,
    201 => ClosePayChannelSubBit {
        channel_id: Hash, cumulative_pico_xcr_le: Raw, voucher_sig: Sig,
    },
    202 => RegisterCopilot {
        tx_id: Hash, owner: Addr, owner_pubkey: Pubkey, copilot: Opt(Pubkey),
        effective_from_unix: U64, fee: Amt, salt: Raw, sig: Sig,
    },
    203 => CopilotCancelSend { send_id: Hash, sender: Addr, copilot_pubkey: Pubkey, sig: Sig },
    204 => GetCopilot { owner: Addr },
    205 => CashOrCancelMeteredCheck {
        is_cancel: Flag, check_bytes: Bytes(METERED_CHECK_BYTES), check_id: Hash,
        actor_pubkey: Pubkey, actual_amount: Amt, reading_amount: Amt, reading_sig: Sig,
        actor_sig: Sig,
    },
    206 => CreateMilestonePledge {
        group_pledge_id: Hash, creator: Addr, creator_pubkey: Pubkey, beneficiary: Addr,
        title: Str(48), goal_amount: Amt, deadline_unix: U64, tranches: List8(2..=4, (U16, U64)),
        fee: Amt, salt: Raw, sig65: Sig,
    },
    207 => VetoGroupPledge {
        veto_id: Hash, group_pledge_id: Hash, backer: Addr, backer_pubkey: Pubkey,
        withdraw: Flag, fee: Amt, salt: Raw, sig65: Sig,
    },
    208 => GetMilestonePledge { group_pledge_id: Hash, backer: Opt(Addr) },
    // Legacy Split status (XCR-12): finalized plans for anyone, a living plan for its owner only.
    209 => GetFinalizedLegacies { start_index: U32 },
    210 => GetOwnLegacyStatus(query: StatusQuery),
    // Handle release (docs/LONG_TERM_SUSTAINABILITY.md #9).
    212 => ReleaseHandle {
        tx_id: Hash, normalized_name: Str(24), owner: Addr, owner_pubkey: Pubkey, fee: Amt,
        salt: Raw, sig65: Sig,
    },
    // Key rotation (docs/KEY_ROTATION_PLAN.md): refused until a signalled upgrade.
    213 => RotateAccountKey(rotation: KeyRotation),
    214 => RegisterEscapeKey(registration: EscapeRegistration),
    215 => GetKeyRecord { account: Addr },
    // Private payments (`docs/CONSENSUS_PONC.md` §4.3.1): where a pool spend stands.
    230 => GetPoolSpendStatus { tx_id: Hash },
}

impl NodeRpcRequest {
    /// Encoded length: exact for table messages, an estimate for the hand-written ones.
    pub fn encoded_size_hint(&self) -> usize {
        size_hint(self)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_size_hint());
        self.encode_into(&mut out);
        // Debug builds (and so every test run) check that anything the decoder accepts comes
        // back unchanged (`docs/CODE_EFFICIENCY_AND_QUALITY.md` §5.2). Deliberately invalid
        // values, which tests encode to check they are refused, are skipped.
        #[cfg(debug_assertions)]
        if let Some(back) = Self::decode(&out) {
            assert_eq!(&back, self, "wire message encoder and decoder disagree");
        }
        out
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        encode_into(self, out);
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        decode(bytes)
    }
}
