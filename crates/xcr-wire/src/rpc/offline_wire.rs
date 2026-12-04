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

//! The records carried by the offline allowance messages (`docs/OFFLINE.md`) and the layout
//! of each. The messages themselves are lines of `request_table.rs` and `response_table.rs`.
//!
//! Request tags 130-134, response tag 80. A node without them refuses the bytes as a malformed
//! request, which is what `docs/UPGRADES.md` §8 asks of an older node.

use xcr_codec::struct_codec;
use xcr_contracts::wire::{Addr, Amt, Codec, Hash, Sampler, U8, U32, U64};
use xcr_crypto::HYBRID_SIGNATURE_WITH_KEY_BYTES;
use xcr_types::{Address, Amount, Hash32};

use super::fields::AtMost;

/// Most allowances per `GetOfflineAllowances` query. An allowance with every payment it can
/// record is about 17 KB on the wire, so four stay well inside one 128 KiB reply.
pub const MAX_OFFLINE_ALLOWANCE_QUERY: usize = 4;

/// Largest offline payment carried by `ClaimOfflinePayment`: 167 bytes of fields plus a hybrid
/// signature with its key bundle.
pub const MAX_OFFLINE_PAYMENT_WIRE_BYTES: usize = 167 + HYBRID_SIGNATURE_WITH_KEY_BYTES;

/// Most payments listed for one allowance (the network records at most 200). Their count is
/// one byte, so any more are left out when the record is sent.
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

struct_codec! {
    /// One recorded payment. Its status is 0, 1 or 2.
    pub(crate) Claim for OfflineClaimWire {
        payment_id: Hash, recipient: Addr, counter: U32, amount: Amt, status: AtMost(2),
        paid: Amt,
    }
}

/// An allowance record. `found`, `double_spent` and `closed` share one byte (bits 0, 1 and
/// 2; a byte above 7 is refused), which comes after the id. The payments have a one-byte
/// count; only the first [`MAX_CLAIMS_ON_WIRE`] are written.
pub(crate) struct Allowance;
impl Codec<OfflineAllowanceWire> for Allowance {
    fn put(&self, value: &OfflineAllowanceWire, out: &mut Vec<u8>) {
        Hash.put(&value.allowance_id, out);
        let flags =
            u8::from(value.found) | u8::from(value.double_spent) << 1 | u8::from(value.closed) << 2;
        out.push(flags);
        Addr.put(&value.owner, out);
        Amt.put(&value.amount, out);
        Amt.put(&value.paid_out, out);
        U64.put(&value.pay_until_unix, out);
        U64.put(&value.claims_until_unix, out);
        let sent = value.claims.len().min(MAX_CLAIMS_ON_WIRE);
        out.push(sent as u8);
        for claim in &value.claims[..sent] {
            Claim.put(claim, out);
        }
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<OfflineAllowanceWire> {
        let allowance_id = Hash.take(bytes, pos)?;
        let flags = AtMost(7).take(bytes, pos)?;
        let owner = Addr.take(bytes, pos)?;
        let amount = Amt.take(bytes, pos)?;
        let paid_out = Amt.take(bytes, pos)?;
        let pay_until_unix = U64.take(bytes, pos)?;
        let claims_until_unix = U64.take(bytes, pos)?;
        let count = usize::from(U8.take(bytes, pos)?);
        let mut claims = Vec::with_capacity(count);
        for _ in 0..count {
            claims.push(Claim.take(bytes, pos)?);
        }
        Some(OfflineAllowanceWire {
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
        })
    }
    fn len(&self, value: &OfflineAllowanceWire) -> usize {
        98 + 85 * value.claims.len().min(MAX_CLAIMS_ON_WIRE)
    }
    fn sample(&self, s: &mut Sampler) -> OfflineAllowanceWire {
        let allowance_id = Hash.sample(s);
        let flags = AtMost(7).sample(s);
        OfflineAllowanceWire {
            allowance_id,
            found: flags & 1 != 0,
            owner: Addr.sample(s),
            amount: Amt.sample(s),
            paid_out: Amt.sample(s),
            pay_until_unix: s.next(),
            claims_until_unix: s.next(),
            double_spent: flags & 2 != 0,
            closed: flags & 4 != 0,
            claims: (0..s.count(0, MAX_CLAIMS_ON_WIRE))
                .map(|_| Claim.sample(s))
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{NodeRpcRequest, NodeRpcResponse};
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

    #[test]
    fn states_cut_long_payment_lists_and_refuse_bad_flags_and_statuses() {
        let state = |claims: usize, status: u8| OfflineAllowanceWire {
            found: true,
            claims: vec![
                OfflineClaimWire {
                    payment_id: Hash32::from_bytes([3; 32]),
                    recipient: Address::from_bytes([4; 32]),
                    counter: 1,
                    amount: Amount::from_bits(5),
                    status,
                    paid: Amount::from_bits(5),
                };
                claims
            ],
            ..OfflineAllowanceWire::not_found(Hash32::from_bytes([1; 32]))
        };
        let sent = |states: Vec<OfflineAllowanceWire>| {
            let mut raw = Vec::new();
            NodeRpcResponse::OfflineAllowanceStates { states }.encode_into(&mut raw);
            raw
        };
        let decoded = |raw: &[u8]| match NodeRpcResponse::decode(raw) {
            Some(NodeRpcResponse::OfflineAllowanceStates { states }) => Some(states),
            _ => None,
        };

        // The count of payments is one byte: the first 255 are sent, the rest left out.
        let full = sent(vec![state(MAX_CLAIMS_ON_WIRE, 2)]);
        assert_eq!(full.len(), 2 + 98 + 85 * MAX_CLAIMS_ON_WIRE);
        assert_eq!(sent(vec![state(300, 2)]), full);
        assert_eq!(decoded(&full), Some(vec![state(MAX_CLAIMS_ON_WIRE, 2)]));

        // A status above 2, a flags byte above 7 and a fifth allowance are refused.
        assert_eq!(decoded(&sent(vec![state(1, 3)])), None);
        let mut bad_flags = sent(vec![state(1, 1)]);
        assert_eq!(bad_flags[2 + 32], 1);
        bad_flags[2 + 32] = 8;
        assert_eq!(decoded(&bad_flags), None);
        let five = vec![state(0, 0); MAX_OFFLINE_ALLOWANCE_QUERY + 1];
        assert_eq!(decoded(&sent(five)), None);
    }
}
