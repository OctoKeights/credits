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

//! **Pre-Authorized "Up-To-Max" Digital Checks** (`xcrcheck1_`).
//!
//! Solves hotel check-ins, EV charging, gas pumps, and B2B invoice pre-authorizations without
//! locking or moving coins upfront:
//! - Funds remain **100% inside the drawer's `Spending Pocket`** until cashed.
//! - Authorizes a specific `payee` to claim **any `actual_amount <= max_amount`** once before `expiry_unix`.
//! - Drawer can revoke an uncashed check in `1-RTT` (`~200 ms`) via [`sign_check_cancel`].

use xcr_crypto::{PublicKey, Signature, SignatureScheme, chain_domain_hash};
use xcr_types::{Address, Amount, ChainDomain, Hash32};

use xcr_codec::hex::{hex_decode, hex_encode};

/// Signed pre-authorized digital check (`xcrcheck1_<hex>`): a 161-byte body followed by the
/// drawer's signature (65 bytes for Schnorr keys, 5,359 for hybrid keys, which embed their key
/// bundle so the check verifies offline).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DigitalCheck {
    pub check_id: Hash32,
    pub drawer: Address,
    pub drawer_pubkey: PublicKey,
    pub payee: Address,
    pub max_amount: Amount,
    pub expiry_unix: u64,
    pub salt: [u8; 16],
    pub drawer_sig65: Vec<u8>,
}

impl DigitalCheck {
    pub const PREFIX: &'static str = "xcrcheck1_";
    /// Length of the fixed body before the drawer signature.
    pub const BODY_LEN: usize = 32 + 32 + 1 + 32 + 32 + 8 + 8 + 16; // 161 bytes
    /// Largest encoded check (hybrid drawer signature with embedded key bundle).
    pub const MAX_RAW_LEN: usize = Self::BODY_LEN + xcr_crypto::HYBRID_SIGNATURE_WITH_KEY_BYTES;

    pub fn compute_id(
        chain: &ChainDomain,
        drawer: &Address,
        drawer_pubkey: &PublicKey,
        payee: &Address,
        max_amount: Amount,
        expiry_unix: u64,
        salt: &[u8; 16],
    ) -> Hash32 {
        chain_domain_hash(
            "XCR.CHECK.ID.V2",
            chain,
            &[
                drawer.as_bytes(),
                &[drawer_pubkey.scheme as u8],
                drawer_pubkey.merkle_root.as_bytes(),
                payee.as_bytes(),
                &max_amount.bits().to_le_bytes(),
                &expiry_unix.to_le_bytes(),
                salt,
            ],
        )
    }

    /// Issues and signs an "up-to-`max_amount`" `DigitalCheck` without moving funds yet.
    pub fn issue(
        chain: &ChainDomain,
        drawer_master_seed: &[u8; 32],
        payee: Address,
        max_amount: Amount,
        expiry_unix: u64,
        salt: [u8; 16],
    ) -> Result<Self, &'static str> {
        if max_amount.is_zero() {
            return Err("check max_amount must be > 0");
        }
        let mut kp = crate::keys::pocket_keypair(drawer_master_seed);
        let drawer = kp.address();
        let drawer_pubkey = kp.public_key();
        let check_id = Self::compute_id(
            chain,
            &drawer,
            &drawer_pubkey,
            &payee,
            max_amount,
            expiry_unix,
            &salt,
        );
        let drawer_sig65 = crate::keys::sign_self_contained(&mut kp, check_id.as_bytes());
        Ok(Self {
            check_id,
            drawer,
            drawer_pubkey,
            payee,
            max_amount,
            expiry_unix,
            salt,
            drawer_sig65,
        })
    }

    /// Verifies drawer identity and the drawer's signature over `check_id`.
    ///
    ///
    /// Stateless: valid if the account has not rotated its key (`docs/KEY_ROTATION_PLAN.md` §4,
    /// problem 1). A node checks through the ledger with the `_in` form.
    pub fn verify(&self, chain: &ChainDomain) -> bool {
        self.verify_in(&crate::key_rotation::NotRotated, chain)
    }

    /// The same check as the ledger `keys` says: the key must be the one that may act for the account now.
    pub fn verify_in(
        &self,
        keys: &dyn crate::key_rotation::AccountKeys,
        chain: &ChainDomain,
    ) -> bool {
        if self.max_amount.is_zero()
            || !crate::key_rotation::may_act(keys, &self.drawer, &self.drawer_pubkey)
        {
            return false;
        }
        let expected_id = Self::compute_id(
            chain,
            &self.drawer,
            &self.drawer_pubkey,
            &self.payee,
            self.max_amount,
            self.expiry_unix,
            &self.salt,
        );
        if expected_id != self.check_id {
            return false;
        }
        let Some(sig) = Signature::from_bytes(&self.drawer_sig65) else {
            return false;
        };
        self.drawer_pubkey.verify(self.check_id.as_bytes(), &sig)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut raw = vec![0u8; Self::BODY_LEN];
        raw[0..32].copy_from_slice(self.check_id.as_bytes());
        raw[32..64].copy_from_slice(self.drawer.as_bytes());
        raw[64] = self.drawer_pubkey.scheme as u8;
        raw[65..97].copy_from_slice(self.drawer_pubkey.merkle_root.as_bytes());
        raw[97..129].copy_from_slice(self.payee.as_bytes());
        raw[129..137].copy_from_slice(&self.max_amount.bits().to_le_bytes());
        raw[137..145].copy_from_slice(&self.expiry_unix.to_le_bytes());
        raw[145..161].copy_from_slice(&self.salt);
        raw.extend_from_slice(&self.drawer_sig65);
        raw
    }

    /// Stateless: valid if the account has not rotated its key (`docs/KEY_ROTATION_PLAN.md` §4,
    /// problem 1). A node checks through the ledger with the `_in` form.
    pub fn from_bytes(chain: &ChainDomain, raw: &[u8]) -> Option<Self> {
        Self::from_bytes_in(&crate::key_rotation::NotRotated, chain, raw)
    }

    /// [`Self::from_bytes`], checking the drawer's key as the ledger `keys` says.
    pub fn from_bytes_in(
        keys: &dyn crate::key_rotation::AccountKeys,
        chain: &ChainDomain,
        raw: &[u8],
    ) -> Option<Self> {
        if raw.len() <= Self::BODY_LEN || raw.len() > Self::MAX_RAW_LEN {
            return None;
        }
        let check_id = Hash32::from_bytes(raw[0..32].try_into().ok()?);
        let drawer = Address::from_bytes(raw[32..64].try_into().ok()?);
        let scheme = SignatureScheme::from_u8(raw[64])?;
        let merkle_root = Hash32::from_bytes(raw[65..97].try_into().ok()?);
        let payee = Address::from_bytes(raw[97..129].try_into().ok()?);
        let max_amount = Amount::from_bits(u64::from_le_bytes(raw[129..137].try_into().ok()?));
        let expiry_unix = u64::from_le_bytes(raw[137..145].try_into().ok()?);
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&raw[145..161]);
        let drawer_sig65 = raw[Self::BODY_LEN..].to_vec();
        let chk = Self {
            check_id,
            drawer,
            drawer_pubkey: PublicKey {
                scheme,
                merkle_root,
            },
            payee,
            max_amount,
            expiry_unix,
            salt,
            drawer_sig65,
        };
        chk.verify_in(keys, chain).then_some(chk)
    }

    pub fn to_uri(&self) -> String {
        format!("{}{}", Self::PREFIX, hex_encode(&self.to_bytes()))
    }

    pub fn from_uri(chain: &ChainDomain, uri: &str) -> Option<Self> {
        let hex_part = uri.trim().strip_prefix(Self::PREFIX)?;
        let raw = hex_decode(hex_part)?;
        Self::from_bytes(chain, &raw)
    }
}

/// Digest signed by `payee` when cashing `actual_amount <= check.max_amount`.
#[inline]
pub fn check_cash_digest(chain: &ChainDomain, check_id: &Hash32, actual_amount: Amount) -> Hash32 {
    chain_domain_hash(
        "XCR.CHECK.CASH.V2",
        chain,
        &[check_id.as_bytes(), &actual_amount.bits().to_le_bytes()],
    )
}

/// Digest signed by `drawer` to cancel an uncashed `check_id` on-chain in 1-RTT.
#[inline]
pub fn check_cancel_digest(chain: &ChainDomain, check_id: &Hash32) -> Hash32 {
    chain_domain_hash("XCR.CHECK.CANCEL.V2", chain, &[check_id.as_bytes()])
}

/// Signs a `CashCheck` claim as `payee` for `actual_amount <= check.max_amount`.
pub fn sign_check_cash(
    chain: &ChainDomain,
    payee_master_seed: &[u8; 32],
    check: &DigitalCheck,
    actual_amount: Amount,
) -> Result<(PublicKey, Vec<u8>), &'static str> {
    if actual_amount.is_zero() || actual_amount > check.max_amount {
        return Err("actual_amount must be > 0 and <= check.max_amount");
    }
    let mut kp = crate::keys::pocket_keypair(payee_master_seed);
    if kp.address() != check.payee {
        return Err("wallet Pocket address does not match check payee");
    }
    let digest = check_cash_digest(chain, &check.check_id, actual_amount);
    let sig_vec = crate::keys::sign_self_contained(&mut kp, digest.as_bytes());
    let sig65 = sig_vec;
    Ok((kp.public_key(), sig65))
}

/// Signs a 1-RTT `CancelCheck` revocation as `drawer`.
pub fn sign_check_cancel(
    chain: &ChainDomain,
    drawer_master_seed: &[u8; 32],
    check_id: &Hash32,
) -> (Address, PublicKey, Vec<u8>) {
    let mut kp = crate::keys::pocket_keypair(drawer_master_seed);
    let digest = check_cancel_digest(chain, check_id);
    let sig_vec = crate::keys::sign_self_contained(&mut kp, digest.as_bytes());
    let sig65 = sig_vec;
    (kp.address(), kp.public_key(), sig65)
}

/// A cheque (plain or metered) neither cashed nor cancelled on chain.
pub const CHECK_STATUS_OPEN: u8 = 0;
/// The payee cashed the cheque.
pub const CHECK_STATUS_CASHED: u8 = 1;
/// The drawer cancelled the cheque.
pub const CHECK_STATUS_CANCELLED: u8 = 2;

/// The second spent id a cancel records beside the cheque's own id, so the chain tells a
/// cancelled cheque from a cashed one (both put the cheque's id among the spent ids). It is
/// not a signing digest and is the same on every network.
pub fn check_cancelled_marker(check_id: &Hash32) -> Hash32 {
    xcr_crypto::domain_hash("XCR.CHECK.CANCELLED.V1", &[check_id.as_bytes()])
}

/// What happened to the cheque `check_id`, given which ids are spent on chain.
pub fn check_status(is_spent: impl Fn(&Hash32) -> bool, check_id: &Hash32) -> u8 {
    if !is_spent(check_id) {
        CHECK_STATUS_OPEN
    } else if is_spent(&check_cancelled_marker(check_id)) {
        CHECK_STATUS_CANCELLED
    } else {
        CHECK_STATUS_CASHED
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digital_check_up_to_max_issue_cash_and_cancel_verify() {
        let alice = [0x12; 32];
        let bob = [0x34; 32];
        let bob_pocket = crate::keys::pocket_keypair(&bob).address();

        let chk = DigitalCheck::issue(
            &crate::TEST_CHAIN,
            &alice,
            bob_pocket,
            Amount::from_credits(50).unwrap(),
            1_900_000_000,
            [9u8; 16],
        )
        .unwrap();
        let parsed = DigitalCheck::from_uri(&crate::TEST_CHAIN, &chk.to_uri()).unwrap();
        assert_eq!(parsed, chk);

        // Bob can cash 42.50 XCR (<= 50.00 XCR max), but NOT 51.00 XCR!
        let (bob_pk, cash_sig) = sign_check_cash(
            &crate::TEST_CHAIN,
            &bob,
            &parsed,
            Amount::from_chips(4_250).unwrap(),
        )
        .unwrap();
        assert!(
            bob_pk.verify(
                check_cash_digest(
                    &crate::TEST_CHAIN,
                    &parsed.check_id,
                    Amount::from_chips(4_250).unwrap()
                )
                .as_bytes(),
                &Signature::from_bytes(&cash_sig).unwrap()
            )
        );
        assert!(
            sign_check_cash(
                &crate::TEST_CHAIN,
                &bob,
                &parsed,
                Amount::from_credits(51).unwrap()
            )
            .is_err()
        );
    }

    #[test]
    fn a_cancel_marker_tells_cancelled_from_cashed() {
        let id = Hash32::from_bytes([3; 32]);
        let marker = check_cancelled_marker(&id);
        assert_ne!(marker, id);
        assert_eq!(check_status(|_| false, &id), CHECK_STATUS_OPEN);
        assert_eq!(check_status(|h| *h == id, &id), CHECK_STATUS_CASHED);
        assert_eq!(
            check_status(|h| *h == id || *h == marker, &id),
            CHECK_STATUS_CANCELLED
        );
        // A marker alone (never written without the id) does not make a cheque spent.
        assert_eq!(check_status(|h| *h == marker, &id), CHECK_STATUS_OPEN);
    }
}
