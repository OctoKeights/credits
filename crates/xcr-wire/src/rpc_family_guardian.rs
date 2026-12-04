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

//! The records carried by the Family Pockets and guardian key messages (`NodeRpcRequest` tags
//! 120-123, `NodeRpcResponse` tags 75-76) and the layout of each. The messages themselves are
//! lines of `rpc/request_table.rs` and `rpc/response_table.rs`.

use xcr_codec::struct_codec;
use xcr_contracts::wire::{Addr, Amt, Bytes, Flag01, Hash, List8, Opt, Pubkey, Sig, U32, U64};
use xcr_crypto::PublicKey;
use xcr_types::{Address, Amount, Hash32};

use crate::rpc::MAX_LIMITED_KEY_GRANT_BYTES;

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

struct_codec! {
    /// A guardian key registration.
    pub(crate) GuardianRegistration for GuardianRegistrationWire {
        tx_id: Hash, owner: Addr, owner_pubkey: Pubkey, generation: U32, new_root: Hash,
        active_from_unix: U64, sig: Sig,
    }
}

struct_codec! {
    /// A change to a limited key's cap and end date.
    pub(crate) LimitedKeyAdjust for LimitedKeyAdjustWire {
        tx_id: Hash, grant_bytes: Bytes(MAX_LIMITED_KEY_GRANT_BYTES), version: U32, max_spend: Amt,
        expiry_unix: U64, owner_pubkey: Pubkey, sig: Sig,
    }
}

struct_codec! {
    /// An account's guardian key record.
    pub(crate) GuardianKey for GuardianKeyWire {
        owner: Addr, registered: Flag01, generation: U32, root: Hash, active_from_unix: U64,
        previous_root: Hash,
    }
}

struct_codec! {
    /// One limited key's state and its latest payments, at most [`MAX_FAMILY_POCKET_SPENDS`].
    pub(crate) FamilyPocket for FamilyPocketWire {
        session_id: Hash, spent: Amt, revoked: Flag01, limits: Opt((Amt, U64, U32)),
        recent: List8(0..=MAX_FAMILY_POCKET_SPENDS, (Hash, Addr, Amt, Amt, U64)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::{NodeRpcRequest, NodeRpcResponse};
    use xcr_crypto::SignatureScheme;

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
        let mut big = vec![122u8];
        big.extend_from_slice(&[0; 32]);
        big.extend_from_slice(&((MAX_LIMITED_KEY_GRANT_BYTES + 1) as u32).to_le_bytes());
        big.extend(std::iter::repeat_n(0u8, MAX_LIMITED_KEY_GRANT_BYTES + 1));
        assert!(NodeRpcRequest::decode(&big).is_none());

        let mut many = vec![76u8];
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
