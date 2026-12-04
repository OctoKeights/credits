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

//! **Payment lanes and bundles.**
//!
//! 1. **Payment lanes (`lane_id: u32, lane_seq: u64`):** Allows 50+ store POS registers
//!    or backend workers sharing one merchant `Spending Pocket` to sign and settle payments
//!    concurrently out-of-order without colliding on a single sequential `nonce: u64`.
//! 2. **Composable `Bundle` with Post-Condition Guards:** Bundles `2..=16` heterogeneous
//!    actions (`TransferXcr`, `TransferAsset`, `BuyToken`, `SellToken`) into one all-or-nothing
//!    WAL frame guarded by caller-signed `max_xcr_debit` and `min_asset_out` assertions.

use xcr_crypto::{PublicKey, chain_domain_hash};
use xcr_types::{Address, Amount, ChainDomain, Hash32};

#[allow(clippy::too_many_arguments)]
pub fn parallel_lane_pay_digest(
    chain: &ChainDomain,
    sender: &Address,
    recipient: &Address,
    lane_id: u32,
    lane_seq: u64,
    amount: Amount,
    fee: Amount,
) -> Hash32 {
    chain_domain_hash(
        "XCR.LANE.PAY.V3",
        chain,
        &[
            sender.as_bytes(),
            recipient.as_bytes(),
            &lane_id.to_le_bytes(),
            &lane_seq.to_le_bytes(),
            &amount.bits().to_le_bytes(),
            &fee.bits().to_le_bytes(),
        ],
    )
}

pub fn sign_parallel_lane_pay(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    recipient: &Address,
    lane_id: u32,
    lane_seq: u64,
    amount: Amount,
    fee: Amount,
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    if lane_id == 0 || lane_id > 10_000 || amount.is_zero() {
        return Err("lane_id must be 1..=10000 and amount > 0");
    }
    let mut kp = crate::keys::pocket_keypair(master_seed);
    let sender = kp.address();
    let tx_id = parallel_lane_pay_digest(chain, &sender, recipient, lane_id, lane_seq, amount, fee);
    let sig65 = crate::keys::sign_self_contained(&mut kp, tx_id.as_bytes());
    Ok((sender, kp.public_key(), tx_id, sig65))
}

/// The highest lane id a Pocket may use (lanes are numbered `1..=MAX_LANE_ID`).
pub const MAX_LANE_ID: u32 = 10_000;

/// The highest sequence number a lane can be advanced to ([`check_lane_advance`]). Payments move
/// a lane one step at a time, so no lane that stops here can ever count up to `u64::MAX`.
pub const MAX_LANE_ADVANCE_SEQ: u64 = 1 << 62;

/// What the sender signs for a lane payment that cannot be made before a given time. It is also
/// the payment's id.
///
/// It differs from [`parallel_lane_pay_digest`] in its domain and in committing to
/// `not_before_unix`. A payment with `not_before_unix == 0` is allowed (it can be made at once)
/// and is still a different digest from the same payment signed the old way, so a signature for
/// one is never a signature for the other.
#[allow(clippy::too_many_arguments)]
pub fn parallel_lane_pay_v2_digest(
    chain: &ChainDomain,
    sender: &Address,
    recipient: &Address,
    lane_id: u32,
    lane_seq: u64,
    amount: Amount,
    fee: Amount,
    not_before_unix: u64,
) -> Hash32 {
    chain_domain_hash(
        "XCR.LANE.PAY.V4",
        chain,
        &[
            sender.as_bytes(),
            recipient.as_bytes(),
            &lane_id.to_le_bytes(),
            &lane_seq.to_le_bytes(),
            &amount.bits().to_le_bytes(),
            &fee.bits().to_le_bytes(),
            &not_before_unix.to_le_bytes(),
        ],
    )
}

/// Signs a lane payment that no node accepts before `not_before_unix`:
/// `(sender, pubkey, tx_id, signature)`.
#[allow(clippy::too_many_arguments)]
pub fn sign_parallel_lane_pay_v2(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    recipient: &Address,
    lane_id: u32,
    lane_seq: u64,
    amount: Amount,
    fee: Amount,
    not_before_unix: u64,
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    if lane_id == 0 || lane_id > MAX_LANE_ID || amount.is_zero() {
        return Err("lane_id must be 1..=10000 and amount > 0");
    }
    if next_lane_seq(lane_seq).is_none() {
        return Err("lane_seq is past the end of the lane");
    }
    let mut kp = crate::keys::pocket_keypair(master_seed);
    let sender = kp.address();
    let tx_id = parallel_lane_pay_v2_digest(
        chain,
        &sender,
        recipient,
        lane_id,
        lane_seq,
        amount,
        fee,
        not_before_unix,
    );
    let sig65 = crate::keys::sign_self_contained(&mut kp, tx_id.as_bytes());
    Ok((sender, kp.public_key(), tx_id, sig65))
}

/// Why a lane payment is refused for its time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LanePayTimeError {
    /// The seal that would run the payment is dated before the payment's earliest time.
    TooEarly {
        not_before_unix: u64,
        seal_time_unix: u64,
    },
}

impl core::fmt::Display for LanePayTimeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TooEarly {
                not_before_unix,
                seal_time_unix,
            } => write!(
                f,
                "this payment can't be made yet: it is valid from {not_before_unix} and the \
                 network's time is {seal_time_unix} ({} s to go)",
                not_before_unix.saturating_sub(*seal_time_unix)
            ),
        }
    }
}

/// Whether a lane payment signed with `not_before_unix` may run in a seal dated
/// `seal_time_unix`: it may from the first seal dated at or after `not_before_unix`.
///
/// `seal_time_unix` is the time the seal carries (`docs/CONSENSUS_PONC.md` §4.2.1), the same on
/// every node. A node's own clock must never be passed here.
pub const fn check_lane_pay_not_before(
    not_before_unix: u64,
    seal_time_unix: u64,
) -> Result<(), LanePayTimeError> {
    if seal_time_unix >= not_before_unix {
        Ok(())
    } else {
        Err(LanePayTimeError::TooEarly {
            not_before_unix,
            seal_time_unix,
        })
    }
}

/// The sequence number a lane expects after a payment at `lane_seq`, or `None` when the lane
/// has no number left.
pub const fn next_lane_seq(lane_seq: u64) -> Option<u64> {
    lane_seq.checked_add(1)
}

/// What the Pocket's owner signs to move a lane forward to `new_seq` without paying anyone. It
/// is also the operation's id.
///
/// Every payment already signed on that lane with a sequence number below `new_seq` can then
/// never be made: a lane's number only goes up. This is how a schedule of pre-signed payments
/// is cancelled with one signature.
pub fn lane_advance_digest(
    chain: &ChainDomain,
    sender: &Address,
    lane_id: u32,
    new_seq: u64,
    fee: Amount,
) -> Hash32 {
    chain_domain_hash(
        "XCR.LANE.ADVANCE.V2",
        chain,
        &[
            sender.as_bytes(),
            &lane_id.to_le_bytes(),
            &new_seq.to_le_bytes(),
            &fee.bits().to_le_bytes(),
        ],
    )
}

/// Signs moving lane `lane_id` forward to `new_seq`: `(sender, pubkey, tx_id, signature)`.
pub fn sign_lane_advance(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    lane_id: u32,
    new_seq: u64,
    fee: Amount,
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    if lane_id == 0 || lane_id > MAX_LANE_ID {
        return Err("lane_id must be 1..=10000");
    }
    if new_seq == 0 || new_seq > MAX_LANE_ADVANCE_SEQ {
        return Err("a lane can only be moved forward, and no further than 2^62");
    }
    let mut kp = crate::keys::pocket_keypair(master_seed);
    let sender = kp.address();
    let tx_id = lane_advance_digest(chain, &sender, lane_id, new_seq, fee);
    let sig65 = crate::keys::sign_self_contained(&mut kp, tx_id.as_bytes());
    Ok((sender, kp.public_key(), tx_id, sig65))
}

/// Why moving a lane forward is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LaneAdvanceError {
    /// Lanes are numbered `1..=MAX_LANE_ID`.
    BadLane { lane_id: u32 },
    /// The lane already expects `current_seq`, which is at or past `new_seq`.
    NotForward { current_seq: u64, new_seq: u64 },
    /// `new_seq` is above [`MAX_LANE_ADVANCE_SEQ`].
    TooFar { new_seq: u64 },
}

impl core::fmt::Display for LaneAdvanceError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::BadLane { lane_id } => {
                write!(
                    f,
                    "payment lane {lane_id} doesn't exist (lanes are 1 to 10000)"
                )
            }
            Self::NotForward {
                current_seq,
                new_seq,
            } => write!(
                f,
                "a payment lane can only move forward: it is at {current_seq}, asked for {new_seq}"
            ),
            Self::TooFar { new_seq } => {
                write!(f, "a payment lane can't be moved as far as {new_seq}")
            }
        }
    }
}

/// Whether lane `lane_id`, which now expects `current_seq` (0 for a lane never used), may be
/// moved forward to `new_seq`. On `Ok` the handler stores `new_seq` as the lane's next number.
pub const fn check_lane_advance(
    lane_id: u32,
    current_seq: u64,
    new_seq: u64,
) -> Result<(), LaneAdvanceError> {
    if lane_id == 0 || lane_id > MAX_LANE_ID {
        return Err(LaneAdvanceError::BadLane { lane_id });
    }
    if new_seq <= current_seq {
        return Err(LaneAdvanceError::NotForward {
            current_seq,
            new_seq,
        });
    }
    if new_seq > MAX_LANE_ADVANCE_SEQ {
        return Err(LaneAdvanceError::TooFar { new_seq });
    }
    Ok(())
}

/// Single step inside an all-or-nothing composable `Bundle`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BundleOp {
    TransferXcr {
        to: Address,
        amount: Amount,
    },
    TransferAsset {
        asset_id: Hash32,
        to: Address,
        units: u64,
    },
    BuyToken {
        asset_id: Hash32,
        units: u64,
        max_price_bits: u64,
    },
    SellToken {
        asset_id: Hash32,
        units: u64,
        min_price_bits: u64,
    },
}

impl BundleOp {
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::TransferXcr { to, amount } => {
                out.push(1);
                out.extend_from_slice(to.as_bytes());
                out.extend_from_slice(&amount.bits().to_le_bytes());
            }
            Self::TransferAsset {
                asset_id,
                to,
                units,
            } => {
                out.push(2);
                out.extend_from_slice(asset_id.as_bytes());
                out.extend_from_slice(to.as_bytes());
                out.extend_from_slice(&units.to_le_bytes());
            }
            Self::BuyToken {
                asset_id,
                units,
                max_price_bits,
            } => {
                out.push(3);
                out.extend_from_slice(asset_id.as_bytes());
                out.extend_from_slice(&units.to_le_bytes());
                out.extend_from_slice(&max_price_bits.to_le_bytes());
            }
            Self::SellToken {
                asset_id,
                units,
                min_price_bits,
            } => {
                out.push(4);
                out.extend_from_slice(asset_id.as_bytes());
                out.extend_from_slice(&units.to_le_bytes());
                out.extend_from_slice(&min_price_bits.to_le_bytes());
            }
        }
    }

    pub fn decode_at(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let tag = *bytes.get(*pos)?;
        *pos += 1;
        match tag {
            1 => {
                let to = Address::from_bytes(bytes.get(*pos..*pos + 32)?.try_into().ok()?);
                *pos += 32;
                let amt = u64::from_le_bytes(bytes.get(*pos..*pos + 8)?.try_into().ok()?);
                *pos += 8;
                Some(Self::TransferXcr {
                    to,
                    amount: Amount::from_bits(amt),
                })
            }
            2 => {
                let aid = Hash32::from_bytes(bytes.get(*pos..*pos + 32)?.try_into().ok()?);
                *pos += 32;
                let to = Address::from_bytes(bytes.get(*pos..*pos + 32)?.try_into().ok()?);
                *pos += 32;
                let units = u64::from_le_bytes(bytes.get(*pos..*pos + 8)?.try_into().ok()?);
                *pos += 8;
                Some(Self::TransferAsset {
                    asset_id: aid,
                    to,
                    units,
                })
            }
            3 => {
                let aid = Hash32::from_bytes(bytes.get(*pos..*pos + 32)?.try_into().ok()?);
                *pos += 32;
                let units = u64::from_le_bytes(bytes.get(*pos..*pos + 8)?.try_into().ok()?);
                *pos += 8;
                let mp = u64::from_le_bytes(bytes.get(*pos..*pos + 8)?.try_into().ok()?);
                *pos += 8;
                Some(Self::BuyToken {
                    asset_id: aid,
                    units,
                    max_price_bits: mp,
                })
            }
            4 => {
                let aid = Hash32::from_bytes(bytes.get(*pos..*pos + 32)?.try_into().ok()?);
                *pos += 32;
                let units = u64::from_le_bytes(bytes.get(*pos..*pos + 8)?.try_into().ok()?);
                *pos += 8;
                let mp = u64::from_le_bytes(bytes.get(*pos..*pos + 8)?.try_into().ok()?);
                *pos += 8;
                Some(Self::SellToken {
                    asset_id: aid,
                    units,
                    min_price_bits: mp,
                })
            }
            _ => None,
        }
    }
}

pub fn encode_bundle_ops(ops: &[BundleOp]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + ops.len() * 48);
    out.push(ops.len() as u8);
    for op in ops {
        op.encode_into(&mut out);
    }
    out
}

pub fn decode_bundle_ops(bytes: &[u8]) -> Option<Vec<BundleOp>> {
    let count = *bytes.first()? as usize;
    if !(1..=16).contains(&count) {
        return None;
    }
    let mut pos = 1usize;
    let mut ops = Vec::with_capacity(count);
    for _ in 0..count {
        ops.push(BundleOp::decode_at(bytes, &mut pos)?);
    }
    (pos == bytes.len()).then_some(ops)
}

pub fn bundle_digest(
    chain: &ChainDomain,
    sender: &Address,
    ops_bytes: &[u8],
    max_xcr_debit: Amount,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.BUNDLE.V2",
        chain,
        &[
            sender.as_bytes(),
            ops_bytes,
            &max_xcr_debit.bits().to_le_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

pub type SignedBundle = (Address, PublicKey, Vec<u8>, Hash32, Vec<u8>);

pub fn sign_bundle(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    ops: &[BundleOp],
    max_xcr_debit: Amount,
    fee: Amount,
    salt: [u8; 16],
) -> Result<SignedBundle, &'static str> {
    if ops.is_empty() || ops.len() > 16 {
        return Err("Bundle requires 1..=16 operations");
    }
    let ops_bytes = encode_bundle_ops(ops);
    let mut kp = crate::keys::pocket_keypair(master_seed);
    let sender = kp.address();
    let batch_id = bundle_digest(chain, &sender, &ops_bytes, max_xcr_debit, fee, &salt);
    let sig65 = crate::keys::sign_self_contained(&mut kp, batch_id.as_bytes());
    Ok((sender, kp.public_key(), ops_bytes, batch_id, sig65))
}

/// Checks an account's own signature `sig65` over `digest`: `pubkey` may act for `sender` and
/// signed it.
///
/// Stateless: valid if the account has not rotated its key. A node checks through the
/// ledger with [`verify_bundle_or_lane_sig_in`] (`docs/KEY_ROTATION_PLAN.md` §4, problem 1).
pub fn verify_bundle_or_lane_sig(
    pubkey: &PublicKey,
    sender: &Address,
    digest: &Hash32,
    sig65: &[u8],
) -> bool {
    verify_bundle_or_lane_sig_in(
        &crate::key_rotation::NotRotated,
        pubkey,
        sender,
        digest,
        sig65,
    )
}

/// [`verify_bundle_or_lane_sig`] as the ledger `keys` says: `pubkey` must be the key that may act for
/// `sender` now ([`crate::key_rotation::authorised_spend_key`]).
pub fn verify_bundle_or_lane_sig_in(
    keys: &dyn crate::key_rotation::AccountKeys,
    pubkey: &PublicKey,
    sender: &Address,
    digest: &Hash32,
    sig65: &[u8],
) -> bool {
    crate::key_rotation::verify_account_sig_in(keys, sender, pubkey, digest, sig65)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parallel_lane_and_bundle_codec_roundtrip() {
        let r1 = Address::from_bytes([0x10; 32]);
        let r2 = Address::from_bytes([0x20; 32]);
        let (snd, pk, lid, lsig) = sign_parallel_lane_pay(
            &crate::TEST_CHAIN,
            &[0x42; 32],
            &r1,
            7,
            0,
            Amount::from_credits(2).unwrap(),
            Amount::from_bits(500),
        )
        .unwrap();
        assert!(verify_bundle_or_lane_sig(&pk, &snd, &lid, &lsig));

        let ops = vec![
            BundleOp::TransferXcr {
                to: r1,
                amount: Amount::from_credits(1).unwrap(),
            },
            BundleOp::TransferAsset {
                asset_id: Hash32::from_bytes([0xAA; 32]),
                to: r2,
                units: 25,
            },
        ];
        let (bsnd, bpk, raw, bid, bsig) = sign_bundle(
            &crate::TEST_CHAIN,
            &[0x42; 32],
            &ops,
            Amount::from_credits(2).unwrap(),
            Amount::from_bits(500),
            [5u8; 16],
        )
        .unwrap();
        assert_eq!(decode_bundle_ops(&raw).unwrap(), ops);
        assert!(verify_bundle_or_lane_sig(&bpk, &bsnd, &bid, &bsig));
    }

    #[test]
    fn v2_lane_payment_never_aliases_v1_and_binds_every_field() {
        let s = Address::from_bytes([1; 32]);
        let r = Address::from_bytes([2; 32]);
        let a = Amount::from_bits(1_000);
        let f = Amount::from_bits(500);
        let v1 = parallel_lane_pay_digest(&crate::TEST_CHAIN, &s, &r, 7, 3, a, f);
        let v2 = parallel_lane_pay_v2_digest(&crate::TEST_CHAIN, &s, &r, 7, 3, a, f, 0);
        // "No restriction" in V2 is still its own digest.
        assert_ne!(v1, v2);
        let base =
            parallel_lane_pay_v2_digest(&crate::TEST_CHAIN, &s, &r, 7, 3, a, f, 1_900_000_000);
        for other in [
            v1,
            v2,
            parallel_lane_pay_v2_digest(&crate::TEST_CHAIN, &r, &s, 7, 3, a, f, 1_900_000_000),
            parallel_lane_pay_v2_digest(&crate::TEST_CHAIN, &s, &s, 7, 3, a, f, 1_900_000_000),
            parallel_lane_pay_v2_digest(&crate::TEST_CHAIN, &s, &r, 8, 3, a, f, 1_900_000_000),
            parallel_lane_pay_v2_digest(&crate::TEST_CHAIN, &s, &r, 7, 4, a, f, 1_900_000_000),
            parallel_lane_pay_v2_digest(&crate::TEST_CHAIN, &s, &r, 7, 3, f, a, 1_900_000_000),
            parallel_lane_pay_v2_digest(
                &crate::TEST_CHAIN,
                &s,
                &r,
                7,
                3,
                a,
                Amount::from_bits(501),
                1_900_000_000,
            ),
            parallel_lane_pay_v2_digest(&crate::TEST_CHAIN, &s, &r, 7, 3, a, f, 1_900_000_001),
            parallel_lane_pay_v2_digest(&crate::TEST_CHAIN, &s, &r, 7, 3, a, f, 1_899_999_999),
            // The time moved into the sequence field, and back.
            parallel_lane_pay_v2_digest(&crate::TEST_CHAIN, &s, &r, 7, 1_900_000_000, a, f, 3),
            lane_advance_digest(&crate::TEST_CHAIN, &s, 7, 3, f),
        ] {
            assert_ne!(other, base);
        }
    }

    #[test]
    fn v2_signature_does_not_verify_as_v1_or_at_another_time() {
        let seed = [0x42; 32];
        let r = Address::from_bytes([2; 32]);
        let a = Amount::from_bits(1_000);
        let f = Amount::from_bits(500);
        let (snd, pk, id, sig) =
            sign_parallel_lane_pay_v2(&crate::TEST_CHAIN, &seed, &r, 7, 0, a, f, 1_900_000_000)
                .unwrap();
        assert_eq!(
            id,
            parallel_lane_pay_v2_digest(&crate::TEST_CHAIN, &snd, &r, 7, 0, a, f, 1_900_000_000)
        );
        assert!(verify_bundle_or_lane_sig(&pk, &snd, &id, &sig));
        // The holder cannot present it as an ordinary lane payment (no waiting)...
        let v1 = parallel_lane_pay_digest(&crate::TEST_CHAIN, &snd, &r, 7, 0, a, f);
        assert!(!verify_bundle_or_lane_sig(&pk, &snd, &v1, &sig));
        // ...nor bring the time forward, nor drop it to zero.
        for t in [0, 1, 1_899_999_999, 1_900_000_001] {
            let moved = parallel_lane_pay_v2_digest(&crate::TEST_CHAIN, &snd, &r, 7, 0, a, f, t);
            assert!(!verify_bundle_or_lane_sig(&pk, &snd, &moved, &sig));
        }
        // And an ordinary lane payment's signature is not a V2 one with time 0.
        let (_, _, id1, sig1) =
            sign_parallel_lane_pay(&crate::TEST_CHAIN, &seed, &r, 7, 0, a, f).unwrap();
        let as_v2 = parallel_lane_pay_v2_digest(&crate::TEST_CHAIN, &snd, &r, 7, 0, a, f, 0);
        assert_ne!(id1, as_v2);
        assert!(!verify_bundle_or_lane_sig(&pk, &snd, &as_v2, &sig1));
        // Someone else's key never verifies for this sender.
        let other = crate::keys::pocket_keypair(&[0x43; 32]).public_key();
        assert!(!verify_bundle_or_lane_sig(&other, &snd, &id, &sig));
    }

    #[test]
    fn v2_signing_refuses_bad_lanes_amounts_and_the_last_sequence() {
        let seed = [0x42; 32];
        let r = Address::from_bytes([2; 32]);
        let a = Amount::from_bits(1);
        let f = Amount::from_bits(500);
        assert!(sign_parallel_lane_pay_v2(&crate::TEST_CHAIN, &seed, &r, 0, 0, a, f, 5).is_err());
        assert!(
            sign_parallel_lane_pay_v2(&crate::TEST_CHAIN, &seed, &r, MAX_LANE_ID + 1, 0, a, f, 5)
                .is_err()
        );
        assert!(
            sign_parallel_lane_pay_v2(&crate::TEST_CHAIN, &seed, &r, 1, 0, Amount::ZERO, f, 5)
                .is_err()
        );
        assert!(
            sign_parallel_lane_pay_v2(&crate::TEST_CHAIN, &seed, &r, 1, u64::MAX, a, f, 5).is_err()
        );
        assert!(
            sign_parallel_lane_pay_v2(
                &crate::TEST_CHAIN,
                &seed,
                &r,
                MAX_LANE_ID,
                u64::MAX - 1,
                a,
                f,
                0
            )
            .is_ok()
        );
    }

    #[test]
    fn not_before_compares_only_with_the_seal_time() {
        assert_eq!(check_lane_pay_not_before(0, 0), Ok(()));
        assert_eq!(check_lane_pay_not_before(0, u64::MAX), Ok(()));
        assert_eq!(check_lane_pay_not_before(100, 100), Ok(()));
        assert_eq!(check_lane_pay_not_before(100, 101), Ok(()));
        assert_eq!(check_lane_pay_not_before(u64::MAX, u64::MAX), Ok(()));
        let early = check_lane_pay_not_before(100, 99).unwrap_err();
        assert_eq!(
            early,
            LanePayTimeError::TooEarly {
                not_before_unix: 100,
                seal_time_unix: 99
            }
        );
        assert!(early.to_string().contains("1 s to go"));
        // A time nobody will ever reach is refused, without overflow.
        assert!(check_lane_pay_not_before(u64::MAX, u64::MAX - 1).is_err());
        assert!(check_lane_pay_not_before(u64::MAX, 0).is_err());
        assert_eq!(next_lane_seq(0), Some(1));
        assert_eq!(next_lane_seq(u64::MAX), None);
    }

    #[test]
    fn a_lane_only_moves_forward_and_never_near_the_end() {
        assert_eq!(check_lane_advance(1, 0, 1), Ok(()));
        assert_eq!(check_lane_advance(MAX_LANE_ID, 5, 17), Ok(()));
        assert_eq!(check_lane_advance(1, 5, MAX_LANE_ADVANCE_SEQ), Ok(()));
        assert_eq!(
            check_lane_advance(0, 0, 1),
            Err(LaneAdvanceError::BadLane { lane_id: 0 })
        );
        assert!(check_lane_advance(MAX_LANE_ID + 1, 0, 1).is_err());
        // Staying put or going back would bring cancelled payments back to life.
        assert_eq!(
            check_lane_advance(1, 5, 5),
            Err(LaneAdvanceError::NotForward {
                current_seq: 5,
                new_seq: 5
            })
        );
        assert!(check_lane_advance(1, 5, 4).is_err());
        assert!(check_lane_advance(1, 0, 0).is_err());
        assert_eq!(
            check_lane_advance(1, 5, MAX_LANE_ADVANCE_SEQ + 1),
            Err(LaneAdvanceError::TooFar {
                new_seq: MAX_LANE_ADVANCE_SEQ + 1
            })
        );
        assert!(check_lane_advance(1, 5, u64::MAX).is_err());
        assert!(check_lane_advance(1, u64::MAX, u64::MAX).is_err());

        let seed = [0x42; 32];
        let f = Amount::from_bits(500);
        let (snd, pk, id, sig) = sign_lane_advance(&crate::TEST_CHAIN, &seed, 9, 12, f).unwrap();
        assert_eq!(id, lane_advance_digest(&crate::TEST_CHAIN, &snd, 9, 12, f));
        assert!(verify_bundle_or_lane_sig(&pk, &snd, &id, &sig));
        for other in [
            lane_advance_digest(&crate::TEST_CHAIN, &snd, 9, 13, f),
            lane_advance_digest(&crate::TEST_CHAIN, &snd, 10, 12, f),
            lane_advance_digest(&crate::TEST_CHAIN, &snd, 9, 12, Amount::from_bits(501)),
            lane_advance_digest(&crate::TEST_CHAIN, &Address::from_bytes([9; 32]), 9, 12, f),
        ] {
            assert_ne!(other, id);
            assert!(!verify_bundle_or_lane_sig(&pk, &snd, &other, &sig));
        }
        assert!(sign_lane_advance(&crate::TEST_CHAIN, &seed, 0, 12, f).is_err());
        assert!(sign_lane_advance(&crate::TEST_CHAIN, &seed, 9, 0, f).is_err());
        assert!(
            sign_lane_advance(&crate::TEST_CHAIN, &seed, 9, MAX_LANE_ADVANCE_SEQ + 1, f).is_err()
        );
    }
}
