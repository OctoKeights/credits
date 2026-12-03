// SPDX-License-Identifier: Apache-2.0

//! Wire format of the Family Pockets and guardian key messages (`NodeRpcRequest` tags 120-123,
//! `NodeRpcResponse` tags 75-76). Kept apart from `rpc.rs` so the codec for these features is
//! in one place; `rpc.rs` only dispatches here.

use xcr_crypto::{HYBRID_SIGNATURE_WITH_KEY_BYTES, PublicKey, SignatureScheme};
use xcr_types::{Address, Amount, Hash32};

use crate::rpc::{MAX_LIMITED_KEY_GRANT_BYTES, NodeRpcRequest, NodeRpcResponse};

/// Request tags.
pub(crate) const TAG_REGISTER_GUARDIAN_KEY: u8 = 120;
pub(crate) const TAG_GET_GUARDIAN_KEY: u8 = 121;
pub(crate) const TAG_ADJUST_LIMITED_KEY: u8 = 122;
pub(crate) const TAG_GET_FAMILY_POCKET: u8 = 123;
/// Response tags.
pub(crate) const TAG_GUARDIAN_KEY_RECORD: u8 = 75;
pub(crate) const TAG_FAMILY_POCKET_RECORD: u8 = 76;

/// Most recent spends a [`FamilyPocketWire`] reply carries.
pub const MAX_FAMILY_POCKET_SPENDS: usize = 32;

/// Registers a fresh vault guardian key for `owner`, signed by the account's hybrid key
/// (`xcr_sdk::guardian_keys`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardianRegistrationWire {
    pub tx_id: Hash32,
    pub owner: Address,
    pub owner_pubkey: PublicKey,
    pub generation: u32,
    pub new_root: Hash32,
    pub active_from_unix: u64,
    pub sig: Vec<u8>,
}

/// Changes an existing limited key's spending cap and end date, signed by the key's owner.
/// `version` must be higher than any earlier change, so an old change can't be replayed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LimitedKeyAdjustWire {
    pub tx_id: Hash32,
    /// The key's public grant (`LimitedKeyGrant::public_grant().to_bytes()`), which names its
    /// owner.
    pub grant_bytes: Vec<u8>,
    pub version: u32,
    pub max_spend: Amount,
    pub expiry_unix: u64,
    pub owner_pubkey: PublicKey,
    pub sig: Vec<u8>,
}

/// An account's guardian key record. `registered` is false (and the rest zero) when it has none.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GuardianKeyWire {
    pub owner: Address,
    pub registered: bool,
    pub generation: u32,
    pub root: Hash32,
    pub active_from_unix: u64,
    pub previous_root: Hash32,
}

/// One payment made with a limited key: `(spend_id, recipient, amount, fee, unix)`.
pub type LimitedKeySpendWire = (Hash32, Address, Amount, Amount, u64);

/// What the network knows about one limited key: spent so far, revoked, any owner change to
/// its cap and end date `(max_spend, expiry_unix, version)`, and its latest payments, newest
/// first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FamilyPocketWire {
    pub session_id: Hash32,
    pub spent: Amount,
    pub revoked: bool,
    pub limits: Option<(Amount, u64, u32)>,
    pub recent: Vec<LimitedKeySpendWire>,
}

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

#[cfg(test)]
mod tests {
    use super::*;

    fn pk(b: u8) -> PublicKey {
        PublicKey {
            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: Hash32([b; 32]),
        }
    }

    #[test]
    fn family_and_guardian_messages_round_trip() {
        let reqs = [
            NodeRpcRequest::RegisterGuardianKey(GuardianRegistrationWire {
                tx_id: Hash32([1; 32]),
                owner: Address::from_bytes([2; 32]),
                owner_pubkey: pk(3),
                generation: 7,
                new_root: Hash32([4; 32]),
                active_from_unix: 1_900_000_000,
                sig: vec![5; 200],
            }),
            NodeRpcRequest::GetGuardianKey {
                owner: Address::from_bytes([6; 32]),
            },
            NodeRpcRequest::AdjustLimitedKey(LimitedKeyAdjustWire {
                tx_id: Hash32([7; 32]),
                grant_bytes: vec![8; 300],
                version: 2,
                max_spend: Amount::from_bits(30_000_000),
                expiry_unix: 1_900_086_400,
                owner_pubkey: pk(9),
                sig: vec![10; 100],
            }),
            NodeRpcRequest::GetFamilyPocket {
                session_id: Hash32([11; 32]),
            },
        ];
        for (req, tag) in reqs.into_iter().zip(120u8..) {
            let bytes = req.encode();
            assert_eq!(bytes[0], tag);
            assert_eq!(NodeRpcRequest::decode(&bytes), Some(req));
            // Truncated or padded messages are malformed.
            assert!(NodeRpcRequest::decode(&bytes[..bytes.len() - 1]).is_none());
            let mut long = bytes.clone();
            long.push(0);
            assert!(NodeRpcRequest::decode(&long).is_none());
        }

        let resps = [
            NodeRpcResponse::GuardianKeyRecord(GuardianKeyWire {
                owner: Address::from_bytes([1; 32]),
                registered: true,
                generation: 3,
                root: Hash32([2; 32]),
                active_from_unix: 1_900_000_000,
                previous_root: Hash32([3; 32]),
            }),
            NodeRpcResponse::FamilyPocketRecord(FamilyPocketWire {
                session_id: Hash32([4; 32]),
                spent: Amount::from_bits(1_000_500),
                revoked: false,
                limits: Some((Amount::from_bits(20_000_000), 1_900_000_000, 1)),
                recent: vec![(
                    Hash32([5; 32]),
                    Address::from_bytes([6; 32]),
                    Amount::from_bits(1_000_000),
                    Amount::from_bits(500),
                    1_899_999_000,
                )],
            }),
            NodeRpcResponse::FamilyPocketRecord(FamilyPocketWire::default()),
        ];
        for resp in resps {
            let bytes = resp.encode();
            assert_eq!(NodeRpcResponse::decode(&bytes), Some(resp));
            assert!(NodeRpcResponse::decode(&bytes[..bytes.len() - 1]).is_none());
        }
    }

    #[test]
    fn oversized_parts_are_refused() {
        let mut big = vec![TAG_ADJUST_LIMITED_KEY];
        big.extend_from_slice(&[0; 32]);
        big.extend_from_slice(&((MAX_LIMITED_KEY_GRANT_BYTES + 1) as u32).to_le_bytes());
        big.extend(std::iter::repeat_n(0u8, MAX_LIMITED_KEY_GRANT_BYTES + 1));
        assert!(NodeRpcRequest::decode(&big).is_none());

        let mut many = vec![TAG_FAMILY_POCKET_RECORD];
        many.extend_from_slice(&[0; 32 + 8 + 1]);
        many.push(0);
        many.push((MAX_FAMILY_POCKET_SPENDS + 1) as u8);
        many.extend(std::iter::repeat_n(
            0u8,
            88 * (MAX_FAMILY_POCKET_SPENDS + 1),
        ));
        assert!(NodeRpcResponse::decode(&many).is_none());
    }
}
