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

//! **k-of-n multisig wallets** over the air-gapped cold-transfer flow (`docs/QUANTUM_READINESS.md`
//! item 10). Replaces FROST, which split one Schnorr key and was not quantum-safe.
//!
//! 1. The members exchange their hybrid pocket public keys and build a [`MultisigPolicy`]
//!    (`xcrmsig1_`). Its account key and address follow from the policy alone.
//! 2. The online watch-only wallet prepares an `xcrunsigned2_` transfer from that address
//!    ([`crate::cold_sign::ColdTransferRequest`]).
//! 3. Each member checks who it pays and signs it on their own device with
//!    [`multisig_sign_cold_request`] (or [`multisig_sign_cold_transfer`] for the bare transfer),
//!    producing a share (`xcrshare1_`), a full hybrid signature of about 5.4 KB.
//! 4. Anyone holding `k` shares runs [`multisig_combine_cold_transfer`] to get the
//!    `xcrsigned2_` reply, which the watch-only wallet attaches as usual (as QR parts if it
//!    crosses an air gap: 19 for a 2-of-3 account, see [`crate::cold_sign`]).
//!
//! No member ever holds the others' secrets, and there is no dealer. Every member signature is a
//! full hybrid signature; a Schnorr-only key can't be a member, sign a share or be read from one.

use xcr_crypto::{MultisigPolicy, Signature};
use xcr_types::{ChainDomain, Hash32};

use crate::cold_sign::{
    ColdReview, ColdSignError, ColdSignRequest, SignedColdTransfer, UnsignedColdTransfer,
};
use crate::handles::LocalHandleBook;
use crate::hex::{hex_decode, hex_encode};

/// Prefix of a shared multisig policy.
pub const POLICY_PREFIX: &str = "xcrmsig1_";

/// `xcrmsig1_<hex policy bytes>`.
pub fn policy_to_uri(policy: &MultisigPolicy) -> String {
    format!("{POLICY_PREFIX}{}", hex_encode(&policy.to_bytes()))
}

/// Parses an `xcrmsig1_` policy (canonical encoding only).
pub fn policy_from_uri(uri: &str) -> Option<MultisigPolicy> {
    let raw = hex_decode(uri.trim().strip_prefix(POLICY_PREFIX)?)?;
    let (policy, used) = MultisigPolicy::from_bytes_prefix(&raw)?;
    (used == raw.len()).then_some(policy)
}

/// One member's signature over one cold transfer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultisigShare {
    pub tx_id: Hash32,
    pub member_index: u8,
    pub signature: Signature,
}

impl MultisigShare {
    pub const PREFIX: &'static str = "xcrshare1_";

    /// `xcrshare1_<hex: tx_id (32) ‖ member index (1) ‖ hybrid signature>`.
    pub fn to_uri(&self) -> String {
        let sig = self.signature.to_bytes();
        let mut raw = Vec::with_capacity(33 + sig.len());
        raw.extend_from_slice(self.tx_id.as_bytes());
        raw.push(self.member_index);
        raw.extend_from_slice(&sig);
        format!("{}{}", Self::PREFIX, hex_encode(&raw))
    }

    pub fn from_uri(uri: &str) -> Option<Self> {
        let raw = hex_decode(uri.trim().strip_prefix(Self::PREFIX)?)?;
        if raw.len() <= 33 || raw.len() > 33 + xcr_crypto::HYBRID_SIGNATURE_WITH_KEY_BYTES {
            return None;
        }
        let signature = Signature::from_bytes(&raw[33..])?;
        matches!(signature, Signature::Hybrid { .. }).then_some(Self {
            tx_id: Hash32::from_bytes(raw[..32].try_into().ok()?),
            member_index: raw[32],
            signature,
        })
    }
}

/// Signs `unsigned`, for the network `chain`, as one member of `policy`, using that member's wallet master seed.
pub fn multisig_sign_cold_transfer(
    chain: &ChainDomain,
    policy: &MultisigPolicy,
    member_master_seed: &[u8; 32],
    unsigned: &UnsignedColdTransfer,
) -> Result<MultisigShare, &'static str> {
    if unsigned.from != policy.account_public_key().to_address() {
        return Err("the transfer is not from this multisig account");
    }
    let mut kp = crate::wallet_keys::pocket_keypair(member_master_seed);
    let tx_id = unsigned.signing_digest(chain);
    let (member_index, signature) = policy
        .sign_share(&mut kp, tx_id.as_bytes())
        .ok_or("this wallet is not a member of the multisig policy")?;
    Ok(MultisigShare {
        tx_id,
        member_index,
        signature,
    })
}

/// Checks a cold request the way a single-key cold wallet does ([`ColdSignRequest::review`]:
/// an `xcrunsigned2_` request must pay the recipient it names) and signs its transfer as one
/// member of `policy`. Returns the review for the member's screen with the share.
pub fn multisig_sign_cold_request(
    chain: &ChainDomain,
    policy: &MultisigPolicy,
    member_master_seed: &[u8; 32],
    request: &ColdSignRequest,
    contacts: Option<&LocalHandleBook>,
) -> Result<(ColdReview, MultisigShare), &'static str> {
    let unsigned = request
        .transfer()
        .ok_or("a claim request is signed by the wallet that received the payments, not by a multisig member")?;
    let review = request
        .review(member_master_seed, contacts)
        .map_err(ColdSignError::message)?;
    let share = multisig_sign_cold_transfer(chain, policy, member_master_seed, unsigned)?;
    Ok((review, share))
}

/// Combines at least `threshold` members' shares into the `xcrsigned2_` reply for `unsigned`.
/// Shares for other transfers, from non-members, invalid or duplicated, are ignored.
pub fn multisig_combine_cold_transfer(
    chain: &ChainDomain,
    policy: &MultisigPolicy,
    unsigned: &UnsignedColdTransfer,
    shares: &[MultisigShare],
) -> Result<SignedColdTransfer, &'static str> {
    if unsigned.from != policy.account_public_key().to_address() {
        return Err("the transfer is not from this multisig account");
    }
    let tx_id = unsigned.signing_digest(chain);
    let usable: Vec<(u8, Signature)> = shares
        .iter()
        .filter(|s| s.tx_id == tx_id)
        .map(|s| (s.member_index, s.signature.clone()))
        .collect();
    let combined = policy
        .combine(&usable, tx_id.as_bytes())
        .ok_or("not enough valid member signatures for the threshold")?;
    SignedColdTransfer::new(tx_id, combined)
        .map_err(|_| "the combined signature is not a multisig of hybrid signatures")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cold_sign::{ColdReplyCollector, ColdReplyProgress};
    use crate::wallet_keys::pocket_keypair;
    use xcr_types::{Address, Amount};

    fn unsigned_from(from: Address) -> UnsignedColdTransfer {
        UnsignedColdTransfer {
            from,
            to_stealth: Address::from_bytes([0x55; 32]),
            stealth_view_tag: 0x2A,
            amount: Amount::from_chips(1_250).unwrap(),
            fee: Amount::from_bits(500),
            nonce: 1,
            value_commitment: [0x33; 32],
        }
    }

    #[test]
    fn two_of_three_cold_transfer_round_trips_through_uris() {
        let seeds = [[0xA1; 32], [0xA2; 32], [0xA3; 32]];
        let members = seeds
            .iter()
            .map(|s| pocket_keypair(s).public_key())
            .collect();
        let policy = MultisigPolicy::new(2, members).unwrap();
        let policy = policy_from_uri(&policy_to_uri(&policy)).unwrap();
        let account = policy.account_public_key();
        let unsigned = unsigned_from(account.to_address());

        let share_a =
            multisig_sign_cold_transfer(&crate::TEST_CHAIN, &policy, &seeds[0], &unsigned).unwrap();
        let share_c =
            multisig_sign_cold_transfer(&crate::TEST_CHAIN, &policy, &seeds[2], &unsigned).unwrap();
        let share_a = MultisigShare::from_uri(&share_a.to_uri()).unwrap();
        let share_c = MultisigShare::from_uri(&share_c.to_uri()).unwrap();

        // One share is not enough.
        assert!(
            multisig_combine_cold_transfer(
                &crate::TEST_CHAIN,
                &policy,
                &unsigned,
                std::slice::from_ref(&share_a)
            )
            .is_err()
        );
        // The same member twice is not enough either.
        assert!(
            multisig_combine_cold_transfer(
                &crate::TEST_CHAIN,
                &policy,
                &unsigned,
                &[share_a.clone(), share_a.clone()]
            )
            .is_err()
        );

        let signed = multisig_combine_cold_transfer(
            &crate::TEST_CHAIN,
            &policy,
            &unsigned,
            &[share_c, share_a],
        )
        .unwrap();
        let signed = SignedColdTransfer::from_uri(&signed.to_uri()).unwrap();
        let tx = unsigned
            .attach_verified_signature(&crate::TEST_CHAIN, &signed, &account)
            .expect("the combined signature verifies against the multisig account");
        assert_eq!(tx.id, unsigned.signing_digest(&crate::TEST_CHAIN));

        // Across an air gap the reply travels as QR parts, read in any order.
        let parts = signed.to_qr_parts();
        assert_eq!(parts.len(), 19);
        assert!(
            signed
                .to_qr_codes()
                .unwrap()
                .iter()
                .all(|c| c.version() <= 20)
        );
        let mut collector =
            ColdReplyCollector::new(crate::TEST_CHAIN, unsigned.clone(), account).unwrap();
        let mut scanned = None;
        for part in parts.iter().rev().chain(parts.iter()) {
            if let ColdReplyProgress::Complete(t) = collector.add(part).unwrap() {
                scanned = Some(*t);
                break;
            }
        }
        assert_eq!(scanned, Some(tx.clone()));

        // A node checks it by the same rule as any account's spend, with no stored state.
        let sig = Signature::from_bytes(&tx.signature_bytes).unwrap();
        assert_eq!(
            xcr_crypto::verify_account_spend(&account, tx.id.as_bytes(), &sig, None),
            Ok(None)
        );
        // A member's key is not the account's key.
        assert!(
            unsigned
                .attach_verified_signature(
                    &crate::TEST_CHAIN,
                    &signed,
                    &pocket_keypair(&seeds[0]).public_key()
                )
                .is_err()
        );
    }

    #[test]
    fn schnorr_only_keys_and_signatures_have_no_way_in() {
        use crate::cold_sign::ColdSignError;
        use crate::wallet_keys::legacy_pocket_keypair;

        let seeds = [[0xC1; 32], [0xC2; 32]];
        let hybrid: Vec<_> = seeds
            .iter()
            .map(|s| pocket_keypair(s).public_key())
            .collect();
        let policy = MultisigPolicy::new(2, hybrid.clone()).unwrap();
        let unsigned = unsigned_from(policy.account_public_key().to_address());
        let tx_id = unsigned.signing_digest(&crate::TEST_CHAIN);

        // A Schnorr-only key can't be a member of a policy.
        let mut classical = legacy_pocket_keypair(&seeds[1]);
        assert!(MultisigPolicy::new(2, vec![hybrid[0], classical.public_key()]).is_none());
        assert!(MultisigPolicy::new(1, vec![classical.public_key()]).is_none());

        // A Schnorr-only signature can't be read as a member's share...
        let schnorr = classical.sign(tx_id.as_bytes());
        let mut raw = tx_id.as_bytes().to_vec();
        raw.push(1);
        raw.extend_from_slice(&schnorr.to_bytes());
        assert!(MultisigShare::from_uri(&format!("xcrshare1_{}", hex_encode(&raw))).is_none());
        // ...and one handed straight to the combiner doesn't count towards the threshold.
        let a =
            multisig_sign_cold_transfer(&crate::TEST_CHAIN, &policy, &seeds[0], &unsigned).unwrap();
        let forged = MultisigShare {
            tx_id,
            member_index: 1 - a.member_index,
            signature: schnorr.clone(),
        };
        assert!(
            multisig_combine_cold_transfer(
                &crate::TEST_CHAIN,
                &policy,
                &unsigned,
                &[a.clone(), forged]
            )
            .is_err()
        );

        // A multisig signature holding a Schnorr-only share can't be put in a reply.
        let lesser = Signature::Multisig {
            policy: policy.clone(),
            shares: vec![
                (a.member_index, a.signature.clone()),
                (1 - a.member_index, schnorr),
            ],
        };
        assert_eq!(
            SignedColdTransfer::new(tx_id, lesser),
            Err(ColdSignError::SignatureNotHybrid)
        );
        // Nor can one with no shares at all.
        let empty = Signature::Multisig {
            policy,
            shares: Vec::new(),
        };
        assert_eq!(
            SignedColdTransfer::new(tx_id, empty),
            Err(ColdSignError::SignatureNotHybrid)
        );
    }

    #[test]
    fn outsiders_and_other_transfers_are_refused() {
        let seeds = [[0xB1; 32], [0xB2; 32]];
        let members = seeds
            .iter()
            .map(|s| pocket_keypair(s).public_key())
            .collect();
        let policy = MultisigPolicy::new(2, members).unwrap();
        let unsigned = unsigned_from(policy.account_public_key().to_address());

        assert!(
            multisig_sign_cold_transfer(&crate::TEST_CHAIN, &policy, &[0xB9; 32], &unsigned)
                .is_err()
        );
        assert!(
            multisig_sign_cold_transfer(
                &crate::TEST_CHAIN,
                &policy,
                &seeds[0],
                &unsigned_from(Address::from_bytes([1; 32]))
            )
            .is_err()
        );

        // A share signed for a different transfer does not count.
        let mut other = unsigned.clone();
        other.nonce = 2;
        let a =
            multisig_sign_cold_transfer(&crate::TEST_CHAIN, &policy, &seeds[0], &unsigned).unwrap();
        let b_other =
            multisig_sign_cold_transfer(&crate::TEST_CHAIN, &policy, &seeds[1], &other).unwrap();
        assert!(
            multisig_combine_cold_transfer(&crate::TEST_CHAIN, &policy, &unsigned, &[a, b_other])
                .is_err()
        );
    }
}
