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

//! Every node RPC response: its tag and the layout of its fields, one line each.
//!
//! This table is the wire format. Tags are never reused: 24 is retired
//! (`RETIRED_RESPONSE_TAGS`) and decodes as unknown. To add a response, add its variant to
//! [`NodeRpcResponse`] and one line here with a new tag.

use xcr_crypto::STEALTH_META_ADDRESS_BYTES;

use super::NodeRpcResponse;
use super::offline_wire::{Allowance, MAX_OFFLINE_ALLOWANCE_QUERY};
use super::wire::{
    MAX_CANCELLABLE_SENDS_REPLY, MAX_LIMITED_KEY_QUERY, MAX_MILESTONE_PLEDGE_LIST,
    MAX_PQ_NOTE_WIRE_BYTES, MAX_PQ_NULLIFIER_QUERY, PQ_POOL_NOTES_PER_PAGE,
};
use xcr_codec::wire_table;
use xcr_contracts::restricted_keys::TradeKeyBand;
use xcr_contracts::wire::{
    Addr, Amt, Bytes, Bytes16, Epoch, Flag, Flag01, Hash, Kem, List8, List16, List32, Opt, Pubkey,
    Raw, Str, U8, U16, U32, U64,
};

use crate::rpc_family_guardian::{FamilyPocket, GuardianKey};
use crate::rpc_key_rotation::KeyRec;
use crate::rpc_node_update::UpdateStatus;
use crate::rpc_vault_and_legacy::{FinalizedEntry, MAX_FINALIZED_LEGACY_PAGE, OwnerStatus, Vault};

wire_table! {
    NodeRpcResponse, delegates(encode_response, decode_response, response_size_hint);
    1 => Status {
        epoch: Epoch, circulating_supply: Amt, total_burned: Amt, finalized_tx_count: U64,
        state_root: Hash, validator_address: Addr,
    },
    2 => PocketInfo { found: Flag, balance: Amt, nonce: U64, daily_limit: Amt },
    3 => FastPayReceipt {
        accepted: Flag, tx_id: Hash, finality_latency_ms: U16, fee_worker: Amt, fee_burned: Amt,
        new_state_root: Hash, message: Str(65_535),
    },
    4 => AckShutdown,
    5 => Error(message: Str(65_535)),
    6 => LightAccountProof {
        found: Flag, authenticated_root: Hash, balance: Amt, nonce: U64, daily_limit: Amt,
        daily_spent: Amt, current_day: U64, inclusion_proof_bytes: Bytes(65_535),
    },
    7 => GenesisUnlocked {
        unlocked: Flag, active_epoch: Epoch, epoch0_seed: Hash, message: Str(65_535),
    },
    8 => AckStealthAnnounce,
    9 => StealthOutputs { outputs: List32(0..=64, (Addr, Amt, Raw, U8, Kem)) },
    10 => StealthClaimReceipt {
        accepted: Flag, claimed_amount: Amt, fee_burned: Amt, new_pocket_balance: Amt,
        new_state_root: Hash, message: Str(65_535),
    },
    12 => StealthOutputsV2 { outputs: List32(0..=64, (Addr, Amt, Raw, U8, Bytes(80), Kem)) },
    13 => InspectResult {
        kind: U8, target_hex: Str(160), address: Addr, balance: Amt, nonce: U64,
        daily_limit: Amt, daily_spent: Amt, current_day: U64, epoch: Epoch,
        authenticated_root: Hash, inclusion_proof_bytes: Bytes(1024),
    },
    14 => ContractReceipt {
        accepted: Flag, contract_id: Hash, amount: Amt, new_state_root: Hash, message: Str(65_535),
    },
    15 => HtlcList { escrows: List32(0..=64, (Hash, Addr, Addr, Amt, Hash, U64, U8, Opt(Raw))) },
    16 => PayChannelList {
        channels: List32(0..=64, (Hash, Addr, Pubkey, Addr, Amt, U64, Flag, Amt)),
    },
    17 => SwapOfferList { offers: List32(0..=64, Bytes(360)) },
    18 => AssetPortfolio { assets: List32(0..=64, (Hash, Str(65_535), U64, U8, U64)) },
    19 => SupplyAndContractsSummary {
        pockets_total: Amt, stealth_utxos_total: Amt, locked_contracts_total: Amt,
        circulating_supply: Amt, total_burned: Amt, delta_conserved: Flag, open_script_vaults: U32,
        group_pledges: List32(0..=64, (Hash, Str(65_535), Amt, Amt, U64, U8)),
    },
    20 => OrderBookSnapshot { orders: List32(0..=64, (Hash, Addr, Hash, Flag, U64, U64, Amt)) },
    21 => HandleResolution {
        found: Flag, normalized_name: Str(65_535), owner: Addr, stealth_uri: Str(65_535),
        owner_since_epoch: U64,
    },
    22 => LaneAndDeedSnapshot {
        next_lane_seq: U64,
        deeds: List32(0..=64, (Hash, Addr, Addr, Str(65_535), Str(65_535), Hash)),
        endorsements: List32(0..=64, (Hash, Addr, Addr, Str(65_535), Hash, U64, Flag)),
    },
    23 => PollSnapshot {
        total_delegates: U32,
        polls: List32(0..=64, (Hash, Str(65_535), Str(65_535), U64, U64, U64, U64, U64)),
    },
    25 => PoolsAndPricesSnapshot {
        pools: List32(0..=64, (Hash, Str(65_535), Amt, U64, U64)),
        feeds: List32(0..=64, (Str(65_535), U64, U32, U64)),
    },
    26 => StealthAddressPublished { id: Hash },
    27 => StealthAddressLookup { id: Hash, meta_bytes: Bytes(STEALTH_META_ADDRESS_BYTES) },
    28 => PqPoolNotes {
        total_notes: U32, start_index: U32, pool_balance: Amt, root: Raw,
        notes: List16(0..=PQ_POOL_NOTES_PER_PAGE, Bytes16(MAX_PQ_NOTE_WIRE_BYTES)),
    },
    29 => PqNullifierStatus { spent: List8(0..=MAX_PQ_NULLIFIER_QUERY, Flag01) },
    140 => PoolSpendStatus {
        tx_id: Hash, state: U8, epoch: U64,
        notes: List16(0..=2, Bytes16(MAX_PQ_NOTE_WIRE_BYTES)),
    },
    40 => DepositFilterRecord {
        owner: Addr, active: Flag01, min_deposit: Amt, strict_allowlist_only: Flag01,
        allowlist: List8(0..=16, Addr),
    },
    61 => LimitedKeyStates { states: List8(0..=MAX_LIMITED_KEY_QUERY, (Hash, Amt, Flag01)) },
    90 => CancellableSends {
        now_unix: U64, settle_grace_secs: U64,
        sends: List8(0..=MAX_CANCELLABLE_SENDS_REPLY, (Hash, Addr, Addr, Amt, U64)),
    },
    // Retired with phone mining: no node sends it. Kept so the tag isn't reused.
    95 => MiningJob {
        epoch: Epoch, epoch_seed: Hash, min_cpu_zero_bits: U32, scratchpad_words: U32, rounds: U32,
        ms_left_in_epoch: U32, mining_open: Flag01,
    },
    11 | 100 => [NetworkTelemetry, Peers] via super::response_special,
    // Offline allowances (records in `offline_wire.rs`).
    80 => OfflineAllowanceStates { states: List8(0..=MAX_OFFLINE_ALLOWANCE_QUERY, Allowance) },
    // Guardian keys and Family Pockets (records in `rpc_family_guardian.rs`).
    75 => GuardianKeyRecord(record: GuardianKey),
    76 => FamilyPocketRecord(record: FamilyPocket),
    // Retry cookies, pending contract operations, vaults and legacy splits (records in
    // `rpc_vault_and_legacy.rs`).
    105 => RetryWithCookie { cookie: Raw },
    106 => ContractPending { op_id: Hash, retry_after_ms: U32 },
    110 => VaultInfo(vault: Vault),
    111 => LegacyOwnerStatus(status: OwnerStatus),
    112 => FinalizedLegacyPage {
        total_finalized: U32, start_index: U32,
        entries: List8(0..=MAX_FINALIZED_LEGACY_PAGE, FinalizedEntry),
    },
    // Node releases and self-update (records in `rpc_node_update.rs`).
    113 => NodeUpdateStatus(status: UpdateStatus),
    121 => CopilotStatus {
        now_unix: U64, change_delay_secs: U64, in_force: Opt(Pubkey), current: Opt(Pubkey),
        pending: Opt((Opt(Pubkey), U64)),
    },
    123 => CheckStatus { check_id: Hash, status: U8 },
    125 => MilestonePledgeList {
        pledges: List32(0..=MAX_MILESTONE_PLEDGE_LIST, (Hash, Str(48), U8, U8)), truncated: Flag,
    },
    124 => RestrictedKeyInfo {
        found: Flag, role: U8, proxy_pubkey: Opt(Pubkey), bind_id: Hash,
        band_bytes: Bytes(TradeKeyBand::ENCODED_LEN), day: U64, units_today: U64,
        fee_bits_today: U64,
    },
    122 => MilestonePledgeStatus {
        found: Flag, title: Str(48), creator: Addr, beneficiary: Addr, goal_amount: Amt,
        deadline_unix: U64, status: U8, tranches: List8(0..=4, (U16, U64, Amt)),
        released_tranches: U8, total_pledged: Amt, released_amount: Amt, held_amount: Amt,
        backer_count: U16, veto_count: U16, veto_weight: Amt, veto_refund: Amt,
        backer_pledged: Amt, backer_vetoed: Flag, backer_refund: Amt, backer_owed: Amt,
    },
    126 => KeyRecordInfo { account: Addr, record: Opt(KeyRec) },
}

impl NodeRpcResponse {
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
