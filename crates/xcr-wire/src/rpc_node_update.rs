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

//! Wire format for **P2P Swarm Node Release Seeding & Self-Update Telemetry**
//! (`NodeRpcRequest` tags `191..=192`; `NodeRpcResponse` tag `113`): the records these messages
//! carry and the layout of each. The messages themselves are lines of `rpc/request_table.rs`
//! and `rpc/response_table.rs`.

use xcr_codec::struct_codec;
use xcr_contracts::wire::{Hash, List32, NonEmptyBytes, Str, U16, U32, U64};
use xcr_types::Hash32;

pub const MAX_RELEASE_CHUNK_WIRE_BYTES: usize = 32 * 1024;
pub const MAX_SEED_RELEASE_CHUNK_CAP_BYTES: usize = 65_536;
/// Largest release manifest text on the wire. A manifest carries one hybrid signature and, for a
/// `k`-of-`n` release policy, `k` more, each about `10.5 KiB` as hex; `88 KiB` holds a 6-signature
/// policy and still leaves room for a full chunk in the same packet.
pub const MAX_RELEASE_MANIFEST_WIRE_BYTES: usize = 88 * 1024;
pub const MAX_RELEASE_MERKLE_PROOF_LEN: usize = 16;
const MAX_TRANSPORT_PAYLOAD: usize = crate::MAX_FRAGMENTED_PACKET_BYTES;

const _: () = assert!(MAX_RELEASE_CHUNK_WIRE_BYTES <= MAX_SEED_RELEASE_CHUNK_CAP_BYTES);
// The largest manifest and a full chunk with its proof must fit in one packet.
const _: () = assert!(
    MAX_RELEASE_MANIFEST_WIRE_BYTES
        + MAX_RELEASE_CHUNK_WIRE_BYTES
        + 32 * MAX_RELEASE_MERKLE_PROOF_LEN
        + 1024
        <= MAX_TRANSPORT_PAYLOAD
);

/// Streams one `32 KiB` Merkle-authenticated binary chunk (plus `manifest_text` on chunk `0`) into
/// a running `xcr-node` so it can verify, cache, and immediately seed the release across the
/// encrypted P2P swarm without relying on GitHub or any central CDN.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedNodeReleaseChunkWire {
    pub manifest_text: String,
    pub target: String,
    pub chunk_index: u32,
    pub total_chunks: u32,
    pub chunk_bytes: Vec<u8>,
    pub merkle_proof: Vec<Hash32>,
}

/// Live self-update, canary rollout, and Phase B compute-signalling snapshot reported by a node.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeUpdateStatusWire {
    pub current_version: String,
    pub current_build: u64,
    pub protocol_version: u16,
    pub max_known_version: u16,
    pub auto_update_mode: String,
    pub latest_seen_build: u64,
    pub staged_ready_build: u64,
    pub canary_wave: String,
    pub rollout_unlock_epoch: u64,
    pub active_epoch: u64,
    pub peers_ahead_count: u32,
    pub total_peers: u32,
    pub signalled_summary: String,
}

/// A chunk names a position inside its release: at least one chunk, and an index below the
/// count.
fn chunk_is_in_range(chunk: &SeedNodeReleaseChunkWire) -> bool {
    chunk.chunk_index < chunk.total_chunks
}

struct_codec! {
    /// One chunk of a release with its Merkle proof. The chunk is never empty. With every
    /// field at its maximum the request still fits in one packet (asserted above).
    pub(crate) SeedChunk for SeedNodeReleaseChunkWire {
        manifest_text: Str(MAX_RELEASE_MANIFEST_WIRE_BYTES), target: Str(32), chunk_index: U32,
        total_chunks: U32, chunk_bytes: NonEmptyBytes(MAX_RELEASE_CHUNK_WIRE_BYTES),
        merkle_proof: List32(0..=MAX_RELEASE_MERKLE_PROOF_LEN, Hash),
    } accept chunk_is_in_range
}

struct_codec! {
    /// A node's self-update status.
    pub(crate) UpdateStatus for NodeUpdateStatusWire {
        current_version: Str(128), current_build: U64, protocol_version: U16,
        max_known_version: U16, auto_update_mode: Str(64), latest_seen_build: U64,
        staged_ready_build: U64, canary_wave: Str(64), rollout_unlock_epoch: U64,
        active_epoch: U64, peers_ahead_count: U32, total_peers: U32,
        signalled_summary: Str(2_048),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::{NodeRpcRequest, NodeRpcResponse};

    #[test]
    fn node_update_rpc_wire_round_trips() {
        let reqs = vec![
            NodeRpcRequest::SeedNodeReleaseChunk(SeedNodeReleaseChunkWire {
                manifest_text: "format=XCR_NODE_RELEASE_V1\n".to_owned(),
                target: "linux-x86_64".to_owned(),
                chunk_index: 0,
                total_chunks: 3,
                chunk_bytes: vec![0x42; 1_024],
                merkle_proof: vec![
                    Hash32::from_bytes([0x11; 32]),
                    Hash32::from_bytes([0x22; 32]),
                ],
            }),
            NodeRpcRequest::GetNodeUpdateStatus,
        ];
        for r in reqs {
            let enc = r.encode();
            assert_eq!(NodeRpcRequest::decode(&enc), Some(r));
        }

        let resp = NodeRpcResponse::NodeUpdateStatus(NodeUpdateStatusWire {
            current_version: "0.4.120.abcdef0".to_owned(),
            current_build: 120,
            protocol_version: 1,
            max_known_version: 2,
            auto_update_mode: "canary".to_owned(),
            latest_seen_build: 121,
            staged_ready_build: 121,
            canary_wave: "early-9%".to_owned(),
            rollout_unlock_epoch: 45,
            active_epoch: 42,
            peers_ahead_count: 3,
            total_peers: 8,
            signalled_summary: "v2(bit 0): locked-in -> epoch 100".to_owned(),
        });
        let enc = resp.encode();
        assert_eq!(NodeRpcResponse::decode(&enc), Some(resp));

        // Oversized chunks (> 32 KiB and > 65_536) and forged `u32::MAX` length headers are rejected:
        for bad_len in [
            MAX_RELEASE_CHUNK_WIRE_BYTES + 1,
            MAX_SEED_RELEASE_CHUNK_CAP_BYTES + 1,
        ] {
            let mut out = Vec::new();
            let bad = NodeRpcRequest::SeedNodeReleaseChunk(SeedNodeReleaseChunkWire {
                manifest_text: String::new(),
                target: "linux-x86_64".to_owned(),
                chunk_index: 0,
                total_chunks: 1,
                chunk_bytes: vec![0xab; bad_len],
                merkle_proof: Vec::new(),
            });
            bad.encode_into(&mut out);
            assert!(NodeRpcRequest::decode(&out).is_none());
        }

        let mut overflow_pkt = vec![191u8];
        overflow_pkt.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(NodeRpcRequest::decode(&overflow_pkt).is_none());
    }
}
