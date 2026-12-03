// SPDX-License-Identifier: Apache-2.0

//! Wire format of the offline allowance messages (`docs/OFFLINE.md`).
//!
//! Request tags 130-133, response tag 80. A node without them refuses the bytes as a malformed
//! request, which is what `docs/UPGRADES.md` §8 asks of an older node.

use xcr_crypto::HYBRID_SIGNATURE_WITH_KEY_BYTES;
use xcr_types::{Address, Amount, Hash32};

use super::{
    NodeRpcRequest, push_bytes, push_pubkey, take_account_sig, take_bytes_bounded, take_pubkey,
    take_u64, take32,
};

/// Most allowances per `GetOfflineAllowances` query. An allowance with every payment it can
/// record is about 17 KB on the wire, so four stay well inside one 128 KiB reply.
pub const MAX_OFFLINE_ALLOWANCE_QUERY: usize = 4;

/// Largest offline payment carried by `ClaimOfflinePayment`: 167 bytes of fields plus a hybrid
/// signature with its key bundle.
pub const MAX_OFFLINE_PAYMENT_WIRE_BYTES: usize = 167 + HYBRID_SIGNATURE_WITH_KEY_BYTES;

/// Most payments listed for one allowance (the network records at most 200).
const MAX_CLAIMS_ON_WIRE: usize = 255;

/// One payment the network recorded against an allowance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfflineClaimWire {
    pub payment_id: Hash32,
    pub recipient: Address,
    pub counter: u32,
    pub amount: Amount,
    /// `0` held until the allowance closes (it conflicted with another payment), `1` paid in
    /// full when it was handed in, `2` settled when the allowance closed (see `paid`).
    pub status: u8,
    /// What the recipient has received for it.
    pub paid: Amount,
}

/// An offline allowance as the network holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfflineAllowanceWire {
    pub allowance_id: Hash32,
    /// `false` when the network has never seen it (or forgot it long after it closed); every
    /// other field is then zero.
    pub found: bool,
    pub owner: Address,
    pub amount: Amount,
    pub paid_out: Amount,
    pub pay_until_unix: u64,
    pub claims_until_unix: u64,
    /// The owner signed conflicting payments: what's left pays those held payments at close.
    pub double_spent: bool,
    pub closed: bool,
    pub claims: Vec<OfflineClaimWire>,
}

impl OfflineAllowanceWire {
    /// The record for an allowance the network doesn't know.
    pub fn not_found(allowance_id: Hash32) -> Self {
        Self {
            allowance_id,
            found: false,
            owner: Address::from_bytes([0; 32]),
            amount: Amount::ZERO,
            paid_out: Amount::ZERO,
            pay_until_unix: 0,
            claims_until_unix: 0,
            double_spent: false,
            closed: false,
            claims: Vec::new(),
        }
    }
}

pub(super) fn request_size_hint(req: &NodeRpcRequest) -> usize {
    match req {
        NodeRpcRequest::OpenOfflineAllowance { sig65, .. } => 1 + 145 + 4 + sig65.len(),
        NodeRpcRequest::ClaimOfflinePayment { payment_bytes, .. } => 39 + payment_bytes.len(),
        NodeRpcRequest::CloseOfflineAllowance { .. } => 33,
        NodeRpcRequest::GetOfflineAllowances { allowance_ids } => 2 + 32 * allowance_ids.len(),
        NodeRpcRequest::ListOfflineAllowances { .. } => 33,
        _ => 0,
    }
}

pub(super) fn encode_request(req: &NodeRpcRequest, out: &mut Vec<u8>) {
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

pub(super) fn decode_request(tag: u8, bytes: &[u8]) -> Option<NodeRpcRequest> {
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

pub(super) fn response_size_hint(resp: &super::NodeRpcResponse) -> usize {
    match resp {
        super::NodeRpcResponse::OfflineAllowanceStates { states } => states_size_hint(states),
        _ => 0,
    }
}

pub(super) fn encode_response(resp: &super::NodeRpcResponse, out: &mut Vec<u8>) {
    if let super::NodeRpcResponse::OfflineAllowanceStates { states } = resp {
        encode_states(states, out);
    }
}

pub(super) fn decode_response(_tag: u8, bytes: &[u8]) -> Option<super::NodeRpcResponse> {
    decode_states(bytes)
}

pub(super) fn states_size_hint(states: &[OfflineAllowanceWire]) -> usize {
    2 + states
        .iter()
        .map(|s| 108 + s.claims.len() * 85)
        .sum::<usize>()
}

pub(super) fn encode_states(states: &[OfflineAllowanceWire], out: &mut Vec<u8>) {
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

pub(super) fn decode_states(bytes: &[u8]) -> Option<super::NodeRpcResponse> {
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
    (pos == bytes.len()).then_some(super::NodeRpcResponse::OfflineAllowanceStates { states })
}

#[cfg(test)]
mod tests {
    use super::super::NodeRpcResponse;
    use super::*;
    use xcr_crypto::{PublicKey, SignatureScheme};

    fn pk(b: u8) -> PublicKey {
        PublicKey {
            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: Hash32::from_bytes([b; 32]),
        }
    }

    #[test]
    fn requests_round_trip() {
        let reqs = [
            NodeRpcRequest::OpenOfflineAllowance {
                allowance_id: Hash32::from_bytes([1; 32]),
                owner: Address::from_bytes([2; 32]),
                owner_pubkey: pk(3),
                amount: Amount::from_bits(20_000_000),
                pay_until_unix: 1_900_000_000,
                fee: Amount::from_bits(10),
                salt: [4; 16],
                sig65: vec![5; HYBRID_SIGNATURE_WITH_KEY_BYTES],
            },
            NodeRpcRequest::ClaimOfflinePayment {
                payment_bytes: vec![6; MAX_OFFLINE_PAYMENT_WIRE_BYTES],
                recipient_pubkey: Some(pk(7)),
            },
            NodeRpcRequest::ClaimOfflinePayment {
                payment_bytes: vec![6; 300],
                recipient_pubkey: None,
            },
            NodeRpcRequest::CloseOfflineAllowance {
                allowance_id: Hash32::from_bytes([8; 32]),
            },
            NodeRpcRequest::GetOfflineAllowances {
                allowance_ids: vec![Hash32::from_bytes([9; 32]); MAX_OFFLINE_ALLOWANCE_QUERY],
            },
            NodeRpcRequest::ListOfflineAllowances {
                owner: Address::from_bytes([10; 32]),
            },
        ];
        for r in reqs {
            let bytes = r.encode();
            assert_eq!(NodeRpcRequest::decode(&bytes), Some(r));
        }
        // Too many allowances, or an over-long payment, are refused.
        let mut big = vec![133u8, (MAX_OFFLINE_ALLOWANCE_QUERY + 1) as u8];
        big.extend(std::iter::repeat_n(
            0u8,
            32 * (MAX_OFFLINE_ALLOWANCE_QUERY + 1),
        ));
        assert_eq!(NodeRpcRequest::decode(&big), None);
        let mut long = vec![131u8];
        long.extend_from_slice(&((MAX_OFFLINE_PAYMENT_WIRE_BYTES + 1) as u32).to_le_bytes());
        long.extend(std::iter::repeat_n(0u8, MAX_OFFLINE_PAYMENT_WIRE_BYTES + 2));
        assert_eq!(NodeRpcRequest::decode(&long), None);
    }

    #[test]
    fn states_round_trip() {
        let resp = NodeRpcResponse::OfflineAllowanceStates {
            states: vec![
                OfflineAllowanceWire {
                    allowance_id: Hash32::from_bytes([1; 32]),
                    found: true,
                    owner: Address::from_bytes([2; 32]),
                    amount: Amount::from_bits(20),
                    paid_out: Amount::from_bits(5),
                    pay_until_unix: 10,
                    claims_until_unix: 20,
                    double_spent: true,
                    closed: false,
                    claims: vec![OfflineClaimWire {
                        payment_id: Hash32::from_bytes([3; 32]),
                        recipient: Address::from_bytes([4; 32]),
                        counter: 1,
                        amount: Amount::from_bits(5),
                        status: 1,
                        paid: Amount::from_bits(5),
                    }],
                },
                OfflineAllowanceWire::not_found(Hash32::from_bytes([9; 32])),
            ],
        };
        let bytes = resp.encode();
        assert_eq!(NodeRpcResponse::decode(&bytes), Some(resp));
    }
}
