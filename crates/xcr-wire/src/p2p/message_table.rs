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

//! Every P2P message: its tag and the layout of its fields, one line each.
//!
//! This table is the wire format between nodes. Tags are never reused. Retired, and decoded
//! as unknown: 6 (`GossipPocketUpsert`) and 18 (`GossipStealthClaim`), which created or
//! credited a Pocket on arrival; 12 (`EpochSeal`) and 28 (`CertifiedEpochSeal`), seals that
//! carried no committee decision; 20 (`GossipContractRpc`), 29 (`ContractVoteRequest`) and 30
//! (`CertifiedContractCommit`), which made a node run a contract operation when the message
//! reached it. An operation now runs only where a certified seal lists it (`ContractOp`).
//!
//! To add a message, add its variant to [`P2pMessage`] and one line here with a new tag.

use xcr_codec::wire_table;
use xcr_contracts::wire::{
    Addr, Amt, Bundle, Bytes, Epoch, ExactBytes, Hash, Kem, List32, NonEmptyBytes, Pubkey, Raw,
    Str, U8, U32, U64, Unique32,
};
use xcr_crypto::HYBRID_SIGNATURE_WITH_KEY_BYTES;

use super::fields::{
    BtcHeaders, FastTx, FramedItem, GossipPayload, HandoverCert, HandoverVoteCodec, NonEmptyStr,
    PacketBounded, PacketBoundedBytes, Peer, Proof, Proposal, QuorumCert, Reserves, SealCert,
    SealShares, Share, SockAddr, Vote,
};
use super::*;
use crate::rpc_node_update::{
    MAX_RELEASE_CHUNK_WIRE_BYTES, MAX_RELEASE_MANIFEST_WIRE_BYTES, MAX_RELEASE_MERKLE_PROOF_LEN,
};

wire_table! {
    P2pMessage, delegates(encode_special, decode_special, special_size_hint);
    1 => DiscoverPing { target: Addr },
    2 => DiscoverPong { observed_caller_addr: SockAddr, closest_peers: PacketBounded(Peer, 20) },
    3 => RequestHolePunch { target_peer: Addr },
    4 => HolePunchRendezvous { peer: Peer },
    5 => GossipShare { share: Share, author_pubkey: Pubkey, reward_pubkey: Pubkey },
    7 => QuorumVoteRequest {
        request_id: U64, tx: FastTx, value_commitment: Raw,
        bulletproof_672: PacketBoundedBytes(672),
    },
    8 => QuorumVoteReply {
        request_id: U64, tx_id: Hash, validator: Addr, epoch: Epoch, proof: Proof,
        vote_signature: PacketBoundedBytes(HYBRID_SIGNATURE_WITH_KEY_BYTES),
    },
    9 => FinalityCommit { tx: FastTx, fee_worker: Amt, fee_burned: Amt, certificate: QuorumCert },
    10 => SyncChunkRequest { snapshot_id: U64, page: U32 },
    11 => SyncChunkResponse {
        snapshot_id: U64, page: U32, total_pages: U32,
        items: List32(0..=MAX_SYNC_PAGE_ITEMS, FramedItem),
    } if page < total_pages,
    13 => CommitSummary { recent_tx_ids: List32(0..=64, Hash) },
    14 => RequestCommits { missing_tx_ids: List32(0..=64, Hash) },
    15 => RequestSenderCommits { sender: Addr, from_nonce: U64 },
    16 => AnnounceGenesisBeacon {
        btc_block_hash_hex: Str(256), public_headline: Str(512), timestamp_unix: U64,
    },
    17 => GossipStealthOutput {
        one_time_address: Addr, ephemeral_pub: Raw, view_tag: U8, kem_ciphertext: Kem,
    },
    19 => GossipStealthOutputV2 {
        one_time_address: Addr, ephemeral_pub: Raw, view_tag: U8, encrypted_memo: Bytes(80),
        kem_ciphertext: Kem,
    },
    21 => ValidatorKeyBundle { bundle: Bundle },
    22 => GossipStealthAddress { meta_bytes: ExactBytes(STEALTH_META_ADDRESS_BYTES) },
    23 => RequestStealthAddress { id: Hash },
    24 => ReliableGossip { id: U64, payload: GossipPayload },
    25 => GossipAck { id: U64 },
    27 => AnnounceGenesisProof { headers: BtcHeaders },
    31 => AnnounceNodeRelease { manifest_text: NonEmptyStr(MAX_RELEASE_MANIFEST_WIRE_BYTES) },
    32 => RequestReleaseChunk { build_number: U64, target: NonEmptyStr(32), chunk_index: U32 },
    33 => ReleaseChunkData {
        build_number: U64, target: NonEmptyStr(32), chunk_index: U32, total_chunks: U32,
        chunk_bytes: NonEmptyBytes(MAX_RELEASE_CHUNK_WIRE_BYTES),
        merkle_proof: List32(0..=MAX_RELEASE_MERKLE_PROOF_LEN, Hash),
    } if chunk_index < total_chunks,
    34 => RequestGenesisProof,
    40 => SealProposal {
        proposal: Proposal, time_unix: U64, settled_fees: Amt, shares: SealShares,
        ops: Unique32(0..=MAX_SEAL_OPS, Hash), reserves: Reserves,
        next_epoch_seed: Hash, next_committee_root: Hash, endurance_after: Amt,
    },
    41 => SealVote { vote: Vote },
    42 => SealCommit { certificate: SealCert },
    43 => RequestSeal { epoch: Epoch, seal_id: Hash },
    45 => ContractOp { encoded_rpc: NonEmptyBytes(MAX_GOSSIPED_CONTRACT_RPC_BYTES) },
    46 => RequestContractOps { ids: Unique32(1..=MAX_REQUESTED_CONTRACT_OPS, Hash) },
    47 => RequestStealthFunding {
        one_time_addresses: Unique32(1..=MAX_REQUESTED_STEALTH_FUNDING, Addr),
    },
    48 => SealHandoverVote { vote: HandoverVoteCodec },
    49 => SealHandover { certificate: HandoverCert },
    50 => SealLinkProof { link: FramedItem },
    60 => PoolSpendVoteRequest {
        request_id: U64, tx_bytes: NonEmptyBytes(crate::rpc::MAX_PQ_POOL_TX_BYTES),
    },
    61 => PoolSpendCommit { tx_id: Hash, certificate: QuorumCert },
    62 => SealPoolSpends {
        spends: Unique32(0..=MAX_SEAL_POOL_SPENDS, Hash),
        releases: Unique32(0..=MAX_SEAL_POOL_RELEASES, Hash),
    },
    63 => RequestSealPoolSpends { digest: Hash },
    64 => RequestPoolSpends { ids: Unique32(1..=MAX_REQUESTED_POOL_SPENDS, Hash) },
    26 | 44 => [Hello, GenesisSeal] via super::message_special,
}

impl P2pMessage {
    /// Exact encoded length.
    pub fn encoded_size_hint(&self) -> usize {
        size_hint(self)
    }

    pub fn encode(&self) -> Vec<u8> {
        let out = self.encode_unchecked();
        // Debug builds (and so every test run) check that anything the decoder accepts comes
        // back unchanged (`docs/CODE_EFFICIENCY_AND_QUALITY.md` §5.2). Deliberately invalid
        // values, which tests encode to check they are refused, are skipped.
        #[cfg(debug_assertions)]
        if let Some(back) = Self::decode(&out) {
            assert_eq!(&back, self, "P2pMessage encoder and decoder disagree");
        }
        out
    }

    pub(super) fn encode_unchecked(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_size_hint());
        encode_into(self, &mut out);
        out
    }

    /// Reads a message that must be all of `bytes`; `None` for anything else, an unknown or
    /// retired tag included.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        decode(bytes)
    }
}
