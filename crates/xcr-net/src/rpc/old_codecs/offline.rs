// SPDX-License-Identifier: Apache-2.0

//! The hand-written offline allowance codec as it was before the tables, with the readers
//! and writers it used from `rpc/wire.rs`, kept for the comparison in `old_codecs.rs`.

use xcr_crypto::{HYBRID_SIGNATURE_WITH_KEY_BYTES, PublicKey, SignatureScheme};
use xcr_types::{Address, Amount, Hash32};

use crate::rpc::offline_wire::MAX_OFFLINE_PAYMENT_WIRE_BYTES;
use crate::rpc::{
    MAX_OFFLINE_ALLOWANCE_QUERY, NodeRpcRequest, NodeRpcResponse, OfflineAllowanceWire,
    OfflineClaimWire,
};

const MAX_CLAIMS_ON_WIRE: usize = 255;

pub(crate) fn request_size_hint(req: &NodeRpcRequest) -> usize {
    match req {
        NodeRpcRequest::OpenOfflineAllowance { sig65, .. } => 1 + 145 + 4 + sig65.len(),
        NodeRpcRequest::ClaimOfflinePayment { payment_bytes, .. } => 39 + payment_bytes.len(),
        NodeRpcRequest::CloseOfflineAllowance { .. } => 33,
        NodeRpcRequest::GetOfflineAllowances { allowance_ids } => 2 + 32 * allowance_ids.len(),
        NodeRpcRequest::ListOfflineAllowances { .. } => 33,
        _ => 0,
    }
}

pub(crate) fn encode_request(req: &NodeRpcRequest, out: &mut Vec<u8>) {
    match req {
        NodeRpcRequest::OpenOfflineAllowance {
            allowance_id,
            owner,
            owner_pubkey,
            amount,
            pay_until_unix,
            fee,
            salt,
            sig65,
        } => {
            out.push(130);
            out.extend_from_slice(allowance_id.as_bytes());
            out.extend_from_slice(owner.as_bytes());
            push_pubkey(out, owner_pubkey);
            out.extend_from_slice(&amount.bits().to_le_bytes());
            out.extend_from_slice(&pay_until_unix.to_le_bytes());
            out.extend_from_slice(&fee.bits().to_le_bytes());
            out.extend_from_slice(salt);
            push_bytes(out, sig65);
        }
        NodeRpcRequest::ClaimOfflinePayment {
            payment_bytes,
            recipient_pubkey,
        } => {
            out.push(131);
            push_bytes(out, payment_bytes);
            match recipient_pubkey {
                Some(pk) => {
                    out.push(1);
                    push_pubkey(out, pk);
                }
                None => out.push(0),
            }
        }
        NodeRpcRequest::CloseOfflineAllowance { allowance_id } => {
            out.push(132);
            out.extend_from_slice(allowance_id.as_bytes());
        }
        NodeRpcRequest::GetOfflineAllowances { allowance_ids } => {
            out.push(133);
            out.push(allowance_ids.len() as u8);
            for id in allowance_ids {
                out.extend_from_slice(id.as_bytes());
            }
        }
        NodeRpcRequest::ListOfflineAllowances { owner } => {
            out.push(134);
            out.extend_from_slice(owner.as_bytes());
        }
        _ => {}
    }
}

pub(crate) fn decode_request(tag: u8, bytes: &[u8]) -> Option<NodeRpcRequest> {
    let mut pos = 1usize;
    let req = match tag {
        130 => {
            let allowance_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
            let owner = Address::from_bytes(take32(bytes, &mut pos)?);
            let owner_pubkey = take_pubkey(bytes, &mut pos)?;
            let amount = Amount::from_bits(take_u64(bytes, &mut pos)?);
            let pay_until_unix = take_u64(bytes, &mut pos)?;
            let fee = Amount::from_bits(take_u64(bytes, &mut pos)?);
            let salt: [u8; 16] = bytes.get(pos..pos + 16)?.try_into().ok()?;
            pos += 16;
            let sig65 = take_account_sig(bytes, &mut pos)?;
            NodeRpcRequest::OpenOfflineAllowance {
                allowance_id,
                owner,
                owner_pubkey,
                amount,
                pay_until_unix,
                fee,
                salt,
                sig65,
            }
        }
        131 => {
            let payment_bytes =
                take_bytes_bounded(bytes, &mut pos, MAX_OFFLINE_PAYMENT_WIRE_BYTES)?;
            let recipient_pubkey = match *bytes.get(pos)? {
                0 => {
                    pos += 1;
                    None
                }
                1 => {
                    pos += 1;
                    Some(take_pubkey(bytes, &mut pos)?)
                }
                _ => return None,
            };
            NodeRpcRequest::ClaimOfflinePayment {
                payment_bytes,
                recipient_pubkey,
            }
        }
        132 => NodeRpcRequest::CloseOfflineAllowance {
            allowance_id: Hash32::from_bytes(take32(bytes, &mut pos)?),
        },
        133 => {
            let n = *bytes.get(pos)? as usize;
            pos += 1;
            if n > MAX_OFFLINE_ALLOWANCE_QUERY {
                return None;
            }
            let allowance_ids = (0..n)
                .map(|_| take32(bytes, &mut pos).map(Hash32::from_bytes))
                .collect::<Option<Vec<_>>>()?;
            NodeRpcRequest::GetOfflineAllowances { allowance_ids }
        }
        134 => NodeRpcRequest::ListOfflineAllowances {
            owner: Address::from_bytes(take32(bytes, &mut pos)?),
        },
        _ => return None,
    };
    (pos == bytes.len()).then_some(req)
}

pub(crate) fn response_size_hint(resp: &NodeRpcResponse) -> usize {
    match resp {
        NodeRpcResponse::OfflineAllowanceStates { states } => states_size_hint(states),
        _ => 0,
    }
}

pub(crate) fn encode_response(resp: &NodeRpcResponse, out: &mut Vec<u8>) {
    if let NodeRpcResponse::OfflineAllowanceStates { states } = resp {
        encode_states(states, out);
    }
}

pub(crate) fn decode_response(_tag: u8, bytes: &[u8]) -> Option<NodeRpcResponse> {
    decode_states(bytes)
}

pub(crate) fn states_size_hint(states: &[OfflineAllowanceWire]) -> usize {
    2 + states
        .iter()
        .map(|s| 108 + s.claims.len() * 85)
        .sum::<usize>()
}

pub(crate) fn encode_states(states: &[OfflineAllowanceWire], out: &mut Vec<u8>) {
    out.push(80);
    out.push(states.len() as u8);
    for s in states {
        out.extend_from_slice(s.allowance_id.as_bytes());
        let flags = u8::from(s.found) | u8::from(s.double_spent) << 1 | u8::from(s.closed) << 2;
        out.push(flags);
        out.extend_from_slice(s.owner.as_bytes());
        out.extend_from_slice(&s.amount.bits().to_le_bytes());
        out.extend_from_slice(&s.paid_out.bits().to_le_bytes());
        out.extend_from_slice(&s.pay_until_unix.to_le_bytes());
        out.extend_from_slice(&s.claims_until_unix.to_le_bytes());
        out.push(s.claims.len().min(MAX_CLAIMS_ON_WIRE) as u8);
        for c in s.claims.iter().take(MAX_CLAIMS_ON_WIRE) {
            out.extend_from_slice(c.payment_id.as_bytes());
            out.extend_from_slice(c.recipient.as_bytes());
            out.extend_from_slice(&c.counter.to_le_bytes());
            out.extend_from_slice(&c.amount.bits().to_le_bytes());
            out.push(c.status);
            out.extend_from_slice(&c.paid.bits().to_le_bytes());
        }
    }
}

pub(crate) fn decode_states(bytes: &[u8]) -> Option<NodeRpcResponse> {
    let mut pos = 1usize;
    let n = *bytes.get(pos)? as usize;
    pos += 1;
    if n > MAX_OFFLINE_ALLOWANCE_QUERY {
        return None;
    }
    let mut states = Vec::with_capacity(n);
    for _ in 0..n {
        let allowance_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
        let flags = *bytes.get(pos)?;
        pos += 1;
        if flags > 7 {
            return None;
        }
        let owner = Address::from_bytes(take32(bytes, &mut pos)?);
        let amount = Amount::from_bits(take_u64(bytes, &mut pos)?);
        let paid_out = Amount::from_bits(take_u64(bytes, &mut pos)?);
        let pay_until_unix = take_u64(bytes, &mut pos)?;
        let claims_until_unix = take_u64(bytes, &mut pos)?;
        let count = *bytes.get(pos)? as usize;
        pos += 1;
        let mut claims = Vec::with_capacity(count);
        for _ in 0..count {
            let payment_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
            let recipient = Address::from_bytes(take32(bytes, &mut pos)?);
            let counter = u32::from_le_bytes(bytes.get(pos..pos + 4)?.try_into().ok()?);
            pos += 4;
            let amount = Amount::from_bits(take_u64(bytes, &mut pos)?);
            let status = *bytes.get(pos)?;
            pos += 1;
            if status > 2 {
                return None;
            }
            let paid = Amount::from_bits(take_u64(bytes, &mut pos)?);
            claims.push(OfflineClaimWire {
                payment_id,
                recipient,
                counter,
                amount,
                status,
                paid,
            });
        }
        states.push(OfflineAllowanceWire {
            allowance_id,
            found: flags & 1 != 0,
            owner,
            amount,
            paid_out,
            pay_until_unix,
            claims_until_unix,
            double_spent: flags & 2 != 0,
            closed: flags & 4 != 0,
            claims,
        });
    }
    (pos == bytes.len()).then_some(NodeRpcResponse::OfflineAllowanceStates { states })
}

/// hybrid Schnorr + ML-DSA-65 keys (`docs/QUANTUM_READINESS.md` item 6).
pub(crate) fn take_account_sig(bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
    take_bytes_bounded(bytes, pos, HYBRID_SIGNATURE_WITH_KEY_BYTES)
}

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
