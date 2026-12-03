// SPDX-License-Identifier: Apache-2.0

//! The hand-written node-update codec as it was before the tables, kept for the comparison
//! in `old_codecs.rs`.

use xcr_types::Hash32;

use crate::rpc::{NodeRpcRequest, NodeRpcResponse};
use crate::rpc_node_update::*;

const TAG_SEED_NODE_RELEASE_CHUNK: u8 = 191;
const TAG_GET_NODE_UPDATE_STATUS: u8 = 192;
const TAG_NODE_UPDATE_STATUS: u8 = 113;
const MAX_TRANSPORT_PAYLOAD: usize = crate::transport::MAX_FRAGMENTED_PACKET_BYTES;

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
