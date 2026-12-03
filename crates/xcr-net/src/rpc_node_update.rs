// SPDX-License-Identifier: Apache-2.0

//! Wire format for **P2P Swarm Node Release Seeding & Self-Update Telemetry**
//! (`NodeRpcRequest` tags `191..=192`; `NodeRpcResponse` tag `113`).

use xcr_types::Hash32;

use crate::rpc::{NodeRpcRequest, NodeRpcResponse};

pub(crate) const TAG_SEED_NODE_RELEASE_CHUNK: u8 = 191;
pub(crate) const TAG_GET_NODE_UPDATE_STATUS: u8 = 192;
pub(crate) const TAG_NODE_UPDATE_STATUS: u8 = 113;

pub const MAX_RELEASE_CHUNK_WIRE_BYTES: usize = 32 * 1024;
pub const MAX_SEED_RELEASE_CHUNK_CAP_BYTES: usize = 65_536;
/// Largest release manifest text on the wire. A manifest carries one hybrid signature and, for a
/// `k`-of-`n` release policy, `k` more, each about `10.5 KiB` as hex; `88 KiB` holds a 6-signature
/// policy and still leaves room for a full chunk in the same packet.
pub const MAX_RELEASE_MANIFEST_WIRE_BYTES: usize = 88 * 1024;
pub const MAX_RELEASE_MERKLE_PROOF_LEN: usize = 16;
const MAX_TRANSPORT_PAYLOAD: usize = crate::transport::MAX_FRAGMENTED_PACKET_BYTES;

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

#[inline]
fn push_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u32).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

#[inline]
fn push_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    out.extend_from_slice(b);
}

#[inline]
fn take_u16(bytes: &[u8], pos: &mut usize) -> Option<u16> {
    let end = pos.checked_add(2)?;
    let s = bytes.get(*pos..end)?;
    *pos = end;
    Some(u16::from_le_bytes(s.try_into().ok()?))
}

#[inline]
fn take_u32(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let end = pos.checked_add(4)?;
    let s = bytes.get(*pos..end)?;
    *pos = end;
    Some(u32::from_le_bytes(s.try_into().ok()?))
}

#[inline]
fn take_u64(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let end = pos.checked_add(8)?;
    let s = bytes.get(*pos..end)?;
    *pos = end;
    Some(u64::from_le_bytes(s.try_into().ok()?))
}

#[inline]
fn take_bytes_bounded(bytes: &[u8], pos: &mut usize, max_len: usize) -> Option<Vec<u8>> {
    let len = take_u32(bytes, pos)? as usize;
    if len > max_len {
        return None;
    }
    let end = pos.checked_add(len)?;
    let s = bytes.get(*pos..end)?;
    *pos = end;
    Some(s.to_vec())
}

#[inline]
fn take_str_bounded(bytes: &[u8], pos: &mut usize, max_len: usize) -> Option<String> {
    let raw = take_bytes_bounded(bytes, pos, max_len)?;
    String::from_utf8(raw).ok()
}

pub(crate) fn request_size_hint(req: &NodeRpcRequest) -> usize {
    match req {
        NodeRpcRequest::SeedNodeReleaseChunk(w) => {
            let total = 1usize
                .checked_add(4)
                .and_then(|t| t.checked_add(w.manifest_text.len()))
                .and_then(|t| t.checked_add(4))
                .and_then(|t| t.checked_add(w.target.len()))
                .and_then(|t| t.checked_add(8))
                .and_then(|t| t.checked_add(4))
                .and_then(|t| t.checked_add(w.chunk_bytes.len()))
                .and_then(|t| t.checked_add(4))
                .and_then(|t| {
                    w.merkle_proof
                        .len()
                        .checked_mul(32)
                        .and_then(|p| t.checked_add(p))
                });
            total.unwrap_or(MAX_TRANSPORT_PAYLOAD)
        }
        NodeRpcRequest::GetNodeUpdateStatus => 1,
        _ => 0,
    }
}

pub(crate) fn encode_request(req: &NodeRpcRequest, out: &mut Vec<u8>) {
    match req {
        NodeRpcRequest::SeedNodeReleaseChunk(w) => {
            out.push(TAG_SEED_NODE_RELEASE_CHUNK);
            push_str(out, &w.manifest_text);
            push_str(out, &w.target);
            out.extend_from_slice(&w.chunk_index.to_le_bytes());
            out.extend_from_slice(&w.total_chunks.to_le_bytes());
            push_bytes(out, &w.chunk_bytes);
            out.extend_from_slice(&(w.merkle_proof.len() as u32).to_le_bytes());
            for h in &w.merkle_proof {
                out.extend_from_slice(h.as_bytes());
            }
        }
        NodeRpcRequest::GetNodeUpdateStatus => out.push(TAG_GET_NODE_UPDATE_STATUS),
        _ => unreachable!("non-node-update request routed to rpc_node_update"),
    }
}

pub(crate) fn decode_request(tag: u8, bytes: &[u8]) -> Option<NodeRpcRequest> {
    if bytes.len() > MAX_TRANSPORT_PAYLOAD {
        return None;
    }
    let mut pos = 1usize;
    let req = match tag {
        TAG_SEED_NODE_RELEASE_CHUNK => {
            let manifest_text = take_str_bounded(bytes, &mut pos, MAX_RELEASE_MANIFEST_WIRE_BYTES)?;
            let target = take_str_bounded(bytes, &mut pos, 32)?;
            let chunk_index = take_u32(bytes, &mut pos)?;
            let total_chunks = take_u32(bytes, &mut pos)?;
            if total_chunks == 0 || chunk_index >= total_chunks {
                return None;
            }
            let chunk_cap = MAX_RELEASE_CHUNK_WIRE_BYTES.min(MAX_SEED_RELEASE_CHUNK_CAP_BYTES);
            let chunk_bytes = take_bytes_bounded(bytes, &mut pos, chunk_cap)?;
            if chunk_bytes.is_empty() || chunk_bytes.len() > MAX_SEED_RELEASE_CHUNK_CAP_BYTES {
                return None;
            }
            let proof_len = take_u32(bytes, &mut pos)? as usize;
            if proof_len > MAX_RELEASE_MERKLE_PROOF_LEN {
                return None;
            }
            let proof_bytes = proof_len.checked_mul(32)?;
            let total = 1usize
                .checked_add(4)?
                .checked_add(manifest_text.len())?
                .checked_add(4)?
                .checked_add(target.len())?
                .checked_add(8)?
                .checked_add(4)?
                .checked_add(chunk_bytes.len())?
                .checked_add(4)?
                .checked_add(proof_bytes)?;
            if total > MAX_TRANSPORT_PAYLOAD {
                return None;
            }
            let rem = bytes.get(pos..)?;
            if proof_len > rem.len() / 32 {
                return None;
            }
            let mut merkle_proof = Vec::with_capacity(proof_len.min(rem.len() / 32));
            for _ in 0..proof_len {
                let end = pos.checked_add(32)?;
                let arr: [u8; 32] = bytes.get(pos..end)?.try_into().ok()?;
                pos = end;
                merkle_proof.push(Hash32::from_bytes(arr));
            }
            NodeRpcRequest::SeedNodeReleaseChunk(SeedNodeReleaseChunkWire {
                manifest_text,
                target,
                chunk_index,
                total_chunks,
                chunk_bytes,
                merkle_proof,
            })
        }
        TAG_GET_NODE_UPDATE_STATUS => NodeRpcRequest::GetNodeUpdateStatus,
        _ => return None,
    };
    (pos == bytes.len()).then_some(req)
}

pub(crate) fn response_size_hint(resp: &NodeRpcResponse) -> usize {
    match resp {
        NodeRpcResponse::NodeUpdateStatus(s) => {
            1 + 4
                + s.current_version.len()
                + 8
                + 2
                + 2
                + 4
                + s.auto_update_mode.len()
                + 8
                + 8
                + 4
                + s.canary_wave.len()
                + 8
                + 8
                + 4
                + 4
                + 4
                + s.signalled_summary.len()
        }
        _ => 0,
    }
}

pub(crate) fn encode_response(resp: &NodeRpcResponse, out: &mut Vec<u8>) {
    match resp {
        NodeRpcResponse::NodeUpdateStatus(s) => {
            out.push(TAG_NODE_UPDATE_STATUS);
            push_str(out, &s.current_version);
            out.extend_from_slice(&s.current_build.to_le_bytes());
            out.extend_from_slice(&s.protocol_version.to_le_bytes());
            out.extend_from_slice(&s.max_known_version.to_le_bytes());
            push_str(out, &s.auto_update_mode);
            out.extend_from_slice(&s.latest_seen_build.to_le_bytes());
            out.extend_from_slice(&s.staged_ready_build.to_le_bytes());
            push_str(out, &s.canary_wave);
            out.extend_from_slice(&s.rollout_unlock_epoch.to_le_bytes());
            out.extend_from_slice(&s.active_epoch.to_le_bytes());
            out.extend_from_slice(&s.peers_ahead_count.to_le_bytes());
            out.extend_from_slice(&s.total_peers.to_le_bytes());
            push_str(out, &s.signalled_summary);
        }
        _ => unreachable!("non-node-update response routed to rpc_node_update"),
    }
}

pub(crate) fn decode_response(tag: u8, bytes: &[u8]) -> Option<NodeRpcResponse> {
    let mut pos = 1usize;
    let resp = match tag {
        TAG_NODE_UPDATE_STATUS => {
            let current_version = take_str_bounded(bytes, &mut pos, 128)?;
            let current_build = take_u64(bytes, &mut pos)?;
            let protocol_version = take_u16(bytes, &mut pos)?;
            let max_known_version = take_u16(bytes, &mut pos)?;
            let auto_update_mode = take_str_bounded(bytes, &mut pos, 64)?;
            let latest_seen_build = take_u64(bytes, &mut pos)?;
            let staged_ready_build = take_u64(bytes, &mut pos)?;
            let canary_wave = take_str_bounded(bytes, &mut pos, 64)?;
            let rollout_unlock_epoch = take_u64(bytes, &mut pos)?;
            let active_epoch = take_u64(bytes, &mut pos)?;
            let peers_ahead_count = take_u32(bytes, &mut pos)?;
            let total_peers = take_u32(bytes, &mut pos)?;
            let signalled_summary = take_str_bounded(bytes, &mut pos, 2_048)?;
            NodeRpcResponse::NodeUpdateStatus(NodeUpdateStatusWire {
                current_version,
                current_build,
                protocol_version,
                max_known_version,
                auto_update_mode,
                latest_seen_build,
                staged_ready_build,
                canary_wave,
                rollout_unlock_epoch,
                active_epoch,
                peers_ahead_count,
                total_peers,
                signalled_summary,
            })
        }
        _ => return None,
    };
    (pos == bytes.len()).then_some(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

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

        let mut overflow_pkt = vec![TAG_SEED_NODE_RELEASE_CHUNK];
        overflow_pkt.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(NodeRpcRequest::decode(&overflow_pkt).is_none());
    }
}
