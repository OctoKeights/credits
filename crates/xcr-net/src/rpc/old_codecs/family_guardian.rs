// SPDX-License-Identifier: Apache-2.0

//! The hand-written Family Pockets and guardian key codec as it was before the tables, kept
//! for the comparison in `old_codecs.rs`.

use xcr_crypto::{HYBRID_SIGNATURE_WITH_KEY_BYTES, PublicKey, SignatureScheme};
use xcr_types::{Address, Amount, Hash32};

use crate::rpc::{MAX_LIMITED_KEY_GRANT_BYTES, NodeRpcRequest, NodeRpcResponse};
use crate::rpc_family_guardian::*;

const TAG_REGISTER_GUARDIAN_KEY: u8 = 120;
const TAG_GET_GUARDIAN_KEY: u8 = 121;
const TAG_ADJUST_LIMITED_KEY: u8 = 122;
const TAG_GET_FAMILY_POCKET: u8 = 123;
const TAG_GUARDIAN_KEY_RECORD: u8 = 75;
const TAG_FAMILY_POCKET_RECORD: u8 = 76;

pub(crate) fn request_size_hint(req: &NodeRpcRequest) -> usize {
    match req {
        NodeRpcRequest::RegisterGuardianKey(r) => 150 + r.sig.len(),
        NodeRpcRequest::AdjustLimitedKey(a) => 98 + a.grant_bytes.len() + a.sig.len(),
        NodeRpcRequest::GetGuardianKey { .. } | NodeRpcRequest::GetFamilyPocket { .. } => 33,
        _ => 0,
    }
}

pub(crate) fn response_size_hint(resp: &NodeRpcResponse) -> usize {
    match resp {
        NodeRpcResponse::GuardianKeyRecord(_) => 110,
        NodeRpcResponse::FamilyPocketRecord(f) => 64 + f.recent.len() * 88,
        _ => 0,
    }
}

pub(crate) fn encode_request(req: &NodeRpcRequest, out: &mut Vec<u8>) {
    match req {
        NodeRpcRequest::RegisterGuardianKey(r) => {
            out.push(TAG_REGISTER_GUARDIAN_KEY);
            out.extend_from_slice(r.tx_id.as_bytes());
            out.extend_from_slice(r.owner.as_bytes());
            push_pubkey(out, &r.owner_pubkey);
            out.extend_from_slice(&r.generation.to_le_bytes());
            out.extend_from_slice(r.new_root.as_bytes());
            out.extend_from_slice(&r.active_from_unix.to_le_bytes());
            push_bytes(out, &r.sig);
        }
        NodeRpcRequest::GetGuardianKey { owner } => {
            out.push(TAG_GET_GUARDIAN_KEY);
            out.extend_from_slice(owner.as_bytes());
        }
        NodeRpcRequest::AdjustLimitedKey(a) => {
            out.push(TAG_ADJUST_LIMITED_KEY);
            out.extend_from_slice(a.tx_id.as_bytes());
            push_bytes(out, &a.grant_bytes);
            out.extend_from_slice(&a.version.to_le_bytes());
            out.extend_from_slice(&a.max_spend.bits().to_le_bytes());
            out.extend_from_slice(&a.expiry_unix.to_le_bytes());
            push_pubkey(out, &a.owner_pubkey);
            push_bytes(out, &a.sig);
        }
        NodeRpcRequest::GetFamilyPocket { session_id } => {
            out.push(TAG_GET_FAMILY_POCKET);
            out.extend_from_slice(session_id.as_bytes());
        }
        _ => {}
    }
}

pub(crate) fn decode_request(tag: u8, bytes: &[u8]) -> Option<NodeRpcRequest> {
    let mut pos = 1usize;
    let req = match tag {
        TAG_REGISTER_GUARDIAN_KEY => {
            NodeRpcRequest::RegisterGuardianKey(GuardianRegistrationWire {
                tx_id: Hash32::from_bytes(take32(bytes, &mut pos)?),
                owner: Address::from_bytes(take32(bytes, &mut pos)?),
                owner_pubkey: take_pubkey(bytes, &mut pos)?,
                generation: take_u32(bytes, &mut pos)?,
                new_root: Hash32::from_bytes(take32(bytes, &mut pos)?),
                active_from_unix: take_u64(bytes, &mut pos)?,
                sig: take_bytes(bytes, &mut pos, HYBRID_SIGNATURE_WITH_KEY_BYTES)?,
            })
        }
        TAG_GET_GUARDIAN_KEY => NodeRpcRequest::GetGuardianKey {
            owner: Address::from_bytes(take32(bytes, &mut pos)?),
        },
        TAG_ADJUST_LIMITED_KEY => NodeRpcRequest::AdjustLimitedKey(LimitedKeyAdjustWire {
            tx_id: Hash32::from_bytes(take32(bytes, &mut pos)?),
            grant_bytes: take_bytes(bytes, &mut pos, MAX_LIMITED_KEY_GRANT_BYTES)?,
            version: take_u32(bytes, &mut pos)?,
            max_spend: Amount::from_bits(take_u64(bytes, &mut pos)?),
            expiry_unix: take_u64(bytes, &mut pos)?,
            owner_pubkey: take_pubkey(bytes, &mut pos)?,
            sig: take_bytes(bytes, &mut pos, HYBRID_SIGNATURE_WITH_KEY_BYTES)?,
        }),
        TAG_GET_FAMILY_POCKET => NodeRpcRequest::GetFamilyPocket {
            session_id: Hash32::from_bytes(take32(bytes, &mut pos)?),
        },
        _ => return None,
    };
    (pos == bytes.len()).then_some(req)
}

pub(crate) fn encode_response(resp: &NodeRpcResponse, out: &mut Vec<u8>) {
    match resp {
        NodeRpcResponse::GuardianKeyRecord(g) => {
            out.push(TAG_GUARDIAN_KEY_RECORD);
            out.extend_from_slice(g.owner.as_bytes());
            out.push(u8::from(g.registered));
            out.extend_from_slice(&g.generation.to_le_bytes());
            out.extend_from_slice(g.root.as_bytes());
            out.extend_from_slice(&g.active_from_unix.to_le_bytes());
            out.extend_from_slice(g.previous_root.as_bytes());
        }
        NodeRpcResponse::FamilyPocketRecord(f) => {
            out.push(TAG_FAMILY_POCKET_RECORD);
            out.extend_from_slice(f.session_id.as_bytes());
            out.extend_from_slice(&f.spent.bits().to_le_bytes());
            out.push(u8::from(f.revoked));
            match f.limits {
                Some((max, expiry, version)) => {
                    out.push(1);
                    out.extend_from_slice(&max.bits().to_le_bytes());
                    out.extend_from_slice(&expiry.to_le_bytes());
                    out.extend_from_slice(&version.to_le_bytes());
                }
                None => out.push(0),
            }
            out.push(f.recent.len() as u8);
            for (id, to, amount, fee, unix) in &f.recent {
                out.extend_from_slice(id.as_bytes());
                out.extend_from_slice(to.as_bytes());
                out.extend_from_slice(&amount.bits().to_le_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(&unix.to_le_bytes());
            }
        }
        _ => {}
    }
}

pub(crate) fn decode_response(tag: u8, bytes: &[u8]) -> Option<NodeRpcResponse> {
    let mut pos = 1usize;
    let resp = match tag {
        TAG_GUARDIAN_KEY_RECORD => NodeRpcResponse::GuardianKeyRecord(GuardianKeyWire {
            owner: Address::from_bytes(take32(bytes, &mut pos)?),
            registered: take_bool(bytes, &mut pos)?,
            generation: take_u32(bytes, &mut pos)?,
            root: Hash32::from_bytes(take32(bytes, &mut pos)?),
            active_from_unix: take_u64(bytes, &mut pos)?,
            previous_root: Hash32::from_bytes(take32(bytes, &mut pos)?),
        }),
        TAG_FAMILY_POCKET_RECORD => {
            let session_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
            let spent = Amount::from_bits(take_u64(bytes, &mut pos)?);
            let revoked = take_bool(bytes, &mut pos)?;
            let limits = if take_bool(bytes, &mut pos)? {
                Some((
                    Amount::from_bits(take_u64(bytes, &mut pos)?),
                    take_u64(bytes, &mut pos)?,
                    take_u32(bytes, &mut pos)?,
                ))
            } else {
                None
            };
            let n = *bytes.get(pos)? as usize;
            pos += 1;
            if n > MAX_FAMILY_POCKET_SPENDS {
                return None;
            }
            let mut recent = Vec::with_capacity(n);
            for _ in 0..n {
                recent.push((
                    Hash32::from_bytes(take32(bytes, &mut pos)?),
                    Address::from_bytes(take32(bytes, &mut pos)?),
                    Amount::from_bits(take_u64(bytes, &mut pos)?),
                    Amount::from_bits(take_u64(bytes, &mut pos)?),
                    take_u64(bytes, &mut pos)?,
                ));
            }
            NodeRpcResponse::FamilyPocketRecord(FamilyPocketWire {
                session_id,
                spent,
                revoked,
                limits,
                recent,
            })
        }
        _ => return None,
    };
    (pos == bytes.len()).then_some(resp)
}

fn push_bytes(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
}

fn push_pubkey(out: &mut Vec<u8>, pk: &PublicKey) {
    out.push(pk.scheme as u8);
    out.extend_from_slice(pk.merkle_root.as_bytes());
}

fn take32(bytes: &[u8], pos: &mut usize) -> Option<[u8; 32]> {
    let slice = bytes.get(*pos..*pos + 32)?;
    *pos += 32;
    slice.try_into().ok()
}

fn take_u32(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let slice = bytes.get(*pos..*pos + 4)?;
    *pos += 4;
    Some(u32::from_le_bytes(slice.try_into().ok()?))
}

fn take_u64(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let slice = bytes.get(*pos..*pos + 8)?;
    *pos += 8;
    Some(u64::from_le_bytes(slice.try_into().ok()?))
}

fn take_bool(bytes: &[u8], pos: &mut usize) -> Option<bool> {
    let v = match *bytes.get(*pos)? {
        0 => false,
        1 => true,
        _ => return None,
    };
    *pos += 1;
    Some(v)
}

fn take_pubkey(bytes: &[u8], pos: &mut usize) -> Option<PublicKey> {
    let scheme = SignatureScheme::from_u8(*bytes.get(*pos)?)?;
    *pos += 1;
    Some(PublicKey {
        scheme,
        merkle_root: Hash32::from_bytes(take32(bytes, pos)?),
    })
}

fn take_bytes(bytes: &[u8], pos: &mut usize, max_len: usize) -> Option<Vec<u8>> {
    let len = take_u32(bytes, pos)? as usize;
    if len > max_len {
        return None;
    }
    let end = pos.checked_add(len)?;
    let data = bytes.get(*pos..end)?.to_vec();
    *pos = end;
    Some(data)
}
