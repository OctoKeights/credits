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

//! **Metered cheques** (`xcrmeter1_`): a ceiling the payee can only cash up to what a second
//! key has signed.
//!
//! A plain cheque ([`crate::checks`]) lets its payee take any amount up to the ceiling. That
//! suits a fuel pump, a car charger or a hotel only if the payer trusts the payee not to take
//! the whole ceiling. A metered cheque adds a second key, the **meter key**: a fresh key that
//! lives on the payer's own device for this one cheque. While the service runs, the payer's
//! device signs **readings**, each a running total ("so far I owe 12.40"). The payee keeps the
//! latest reading and can cash at most that total, and never more than the ceiling.
//!
//! The rules, all decided by [`check_metered_cash`]:
//!
//! 1. The cheque is signed by the drawer, whose key hashes to the drawer's address.
//! 2. The seal that runs the cash is dated at or before the cheque's expiry.
//! 3. The cash is signed by the payee, whose key hashes to the payee's address.
//! 4. The reading is signed by the cheque's meter key and names this cheque.
//! 5. The amount taken is above zero, at most the reading's total and at most the ceiling.
//!
//! A metered cheque's id is hashed under its own domain, so its bytes are never a valid plain
//! cheque and a plain cheque's bytes are never a valid metered cheque. The payee's and the
//! drawer's signatures are over digests of their own domains too, so a signature made for one
//! kind of cheque is worth nothing for the other.
//!
//! **What a metered cheque does not do.** Nothing is locked: the money stays in the drawer's
//! Pocket until the cheque is cashed, so the cheque can bounce like any cheque if the Pocket is
//! empty by then or the drawer cancelled it first. The payee decides how much service to give
//! against that risk. The payer's device must be present to sign readings; if it stops signing,
//! the payee can cash the last total it holds and no more. A cheque is cashed once: the payee
//! cashes when the service is over, not after every reading.

use xcr_codec::hex::{hex_decode, hex_encode};
use xcr_crypto::{Keypair, PublicKey, Signature, SignatureScheme, chain_domain_hash, domain_hash};
use xcr_types::{Address, Amount, ChainDomain, Hash32};

use crate::keys::ACCOUNT_SCHEME;

/// Domain of a metered cheque's id, which the drawer signs.
const CHECK_ID_DOMAIN: &str = "XCR.CHECK.METERED.V2";
/// Domain of a reading, which the meter key signs.
const READING_DOMAIN: &str = "XCR.CHECK.METER_READING.V2";
/// Domain of the digest the payee signs to cash.
const CASH_DOMAIN: &str = "XCR.CHECK.METERED_CASH.V2";
/// Domain of the digest the drawer signs to cancel.
const CANCEL_DOMAIN: &str = "XCR.CHECK.METERED_CANCEL.V2";
/// Domain that turns a meter secret into the meter key's seed.
const METER_KEY_DOMAIN: &str = "XCR.CHECK.METER_KEY.V1";

/// Why a metered cheque, a reading, a cash or a cancel is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MeteredCheckError {
    /// The ceiling is zero.
    ZeroCeiling,
    /// The drawer's key does not hash to the drawer's address.
    DrawerKeyMismatch,
    /// The id is not the hash of the cheque's fields.
    IdMismatch,
    /// The drawer's signature over the cheque is missing or wrong.
    BadDrawerSignature,
    /// The meter key is the payee's own key, so the payee could sign their own readings.
    MeterKeyIsPayee,
    /// The seal is dated after the cheque's expiry.
    Expired { expiry_unix: u64 },
    /// The key that signed the cash does not hash to the payee's address.
    NotThePayee,
    /// The payee's signature over the cash is missing or wrong.
    BadPayeeSignature,
    /// The reading names another cheque.
    ReadingForAnotherCheque,
    /// The reading is not signed by this cheque's meter key.
    BadReadingSignature,
    /// The amount to take is zero.
    ZeroAmount,
    /// The amount to take is above the reading's running total.
    AboveReading { reading: Amount },
    /// The amount to take is above the cheque's ceiling.
    AboveCeiling { ceiling: Amount },
    /// A new reading is below the last one signed.
    ReadingWentDown { last: Amount },
    /// The key that signed the cancel does not hash to the drawer's address.
    NotTheDrawer,
    /// The drawer's signature over the cancel is missing or wrong.
    BadCancelSignature,
}

impl core::fmt::Display for MeteredCheckError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::ZeroCeiling => write!(f, "a metered cheque needs a ceiling above zero"),
            Self::DrawerKeyMismatch => write!(
                f,
                "the key on the metered cheque is not the key of the Pocket it draws on"
            ),
            Self::IdMismatch => write!(
                f,
                "the metered cheque's id does not match its contents (it was changed, or it is \
                 not a metered cheque)"
            ),
            Self::BadDrawerSignature => write!(
                f,
                "the metered cheque is not signed by the owner of the Pocket it draws on"
            ),
            Self::MeterKeyIsPayee => write!(
                f,
                "the meter key must not be the payee's own key: the payee could then sign their \
                 own readings"
            ),
            Self::Expired { expiry_unix } => write!(
                f,
                "the metered cheque has expired (it was good until unix time {expiry_unix})"
            ),
            Self::NotThePayee => {
                write!(f, "only the payee named on the metered cheque can cash it")
            }
            Self::BadPayeeSignature => write!(
                f,
                "the payee's signature does not cover this cheque, this amount and this reading"
            ),
            Self::ReadingForAnotherCheque => {
                write!(f, "the meter reading belongs to another cheque")
            }
            Self::BadReadingSignature => write!(
                f,
                "the meter reading is not signed by this cheque's meter key"
            ),
            Self::ZeroAmount => write!(f, "the amount to cash must be above zero"),
            Self::AboveReading { reading } => write!(
                f,
                "the amount is above the latest meter reading ({})",
                reading.format_symbolic()
            ),
            Self::AboveCeiling { ceiling } => write!(
                f,
                "the amount is above the cheque's ceiling ({})",
                ceiling.format_symbolic()
            ),
            Self::ReadingWentDown { last } => write!(
                f,
                "a reading is a running total and cannot go down: the last one signed was {}",
                last.format_symbolic()
            ),
            Self::NotTheDrawer => write!(
                f,
                "only the owner of the Pocket a metered cheque draws on can cancel it"
            ),
            Self::BadCancelSignature => write!(
                f,
                "the cancel is not signed by the owner of the Pocket the cheque draws on"
            ),
        }
    }
}

impl core::error::Error for MeteredCheckError {}

/// The meter keypair for a 32-byte secret the payer's device made for one cheque. The secret
/// reaches this function as an argument: this crate has no random generator.
pub fn meter_keypair(meter_secret: &[u8; 32]) -> Keypair {
    Keypair::from_seed(
        ACCOUNT_SCHEME,
        domain_hash(METER_KEY_DOMAIN, &[meter_secret]).0,
    )
}

/// A signed metered cheque (`xcrmeter1_<hex>`): a 194-byte body followed by the drawer's
/// signature, which carries its own key bundle so the cheque verifies with no chain state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeteredCheck {
    pub check_id: Hash32,
    pub drawer: Address,
    pub drawer_pubkey: PublicKey,
    pub payee: Address,
    /// The ceiling: the most the payee can ever take.
    pub max_amount: Amount,
    /// The last moment a seal may cash the cheque.
    pub expiry_unix: u64,
    /// The key whose readings limit what the payee may take.
    pub meter_pubkey: PublicKey,
    pub salt: [u8; 16],
    pub drawer_sig: Vec<u8>,
}

impl MeteredCheck {
    pub const PREFIX: &'static str = "xcrmeter1_";
    /// Length of the fixed body before the drawer's signature.
    pub const BODY_LEN: usize = 32 + 32 + 33 + 32 + 8 + 8 + 33 + 16; // 194 bytes
    /// Largest encoded cheque (a hybrid drawer signature with its key bundle).
    pub const MAX_RAW_LEN: usize = Self::BODY_LEN + xcr_crypto::HYBRID_SIGNATURE_WITH_KEY_BYTES;

    /// The cheque's id: a hash of every field under the metered cheque's own domain.
    #[allow(clippy::too_many_arguments)]
    pub fn compute_id(
        chain: &ChainDomain,
        drawer: &Address,
        drawer_pubkey: &PublicKey,
        payee: &Address,
        max_amount: Amount,
        expiry_unix: u64,
        meter_pubkey: &PublicKey,
        salt: &[u8; 16],
    ) -> Hash32 {
        chain_domain_hash(
            CHECK_ID_DOMAIN,
            chain,
            &[
                drawer.as_bytes(),
                &[drawer_pubkey.scheme as u8],
                drawer_pubkey.merkle_root.as_bytes(),
                payee.as_bytes(),
                &max_amount.bits().to_le_bytes(),
                &expiry_unix.to_le_bytes(),
                &[meter_pubkey.scheme as u8],
                meter_pubkey.merkle_root.as_bytes(),
                salt,
            ],
        )
    }

    /// Writes and signs a metered cheque. No money moves and none is locked.
    pub fn issue(
        chain: &ChainDomain,
        drawer_master_seed: &[u8; 32],
        payee: Address,
        max_amount: Amount,
        expiry_unix: u64,
        meter_pubkey: PublicKey,
        salt: [u8; 16],
    ) -> Result<Self, MeteredCheckError> {
        if max_amount.is_zero() {
            return Err(MeteredCheckError::ZeroCeiling);
        }
        if meter_pubkey.to_address() == payee {
            return Err(MeteredCheckError::MeterKeyIsPayee);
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
            &meter_pubkey,
            &salt,
        );
        let drawer_sig = crate::keys::sign_self_contained(&mut kp, check_id.as_bytes());
        Ok(Self {
            check_id,
            drawer,
            drawer_pubkey,
            payee,
            max_amount,
            expiry_unix,
            meter_pubkey,
            salt,
            drawer_sig,
        })
    }

    /// Checks the cheque by itself: a ceiling above zero, the drawer's key, the id and the
    /// drawer's signature over the id.
    ///
    ///
    ///
    ///
    /// Stateless: valid if the account has not rotated its key (`docs/KEY_ROTATION_PLAN.md` §4,
    /// problem 1). A node checks through the ledger with the `_in` form.
    pub fn verify(&self, chain: &ChainDomain) -> Result<(), MeteredCheckError> {
        self.verify_in(&crate::key_rotation::NotRotated, chain)
    }

    /// The same check as the ledger `keys` says: the key must be the one that may act for the account now.
    pub fn verify_in(
        &self,
        keys: &dyn crate::key_rotation::AccountKeys,
        chain: &ChainDomain,
    ) -> Result<(), MeteredCheckError> {
        if self.max_amount.is_zero() {
            return Err(MeteredCheckError::ZeroCeiling);
        }
        if !crate::key_rotation::may_act(keys, &self.drawer, &self.drawer_pubkey) {
            return Err(MeteredCheckError::DrawerKeyMismatch);
        }
        let expected_id = Self::compute_id(
            chain,
            &self.drawer,
            &self.drawer_pubkey,
            &self.payee,
            self.max_amount,
            self.expiry_unix,
            &self.meter_pubkey,
            &self.salt,
        );
        if expected_id != self.check_id {
            return Err(MeteredCheckError::IdMismatch);
        }
        let signed = Signature::from_bytes(&self.drawer_sig)
            .is_some_and(|sig| self.drawer_pubkey.verify(self.check_id.as_bytes(), &sig));
        if !signed {
            return Err(MeteredCheckError::BadDrawerSignature);
        }
        Ok(())
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut raw = Vec::with_capacity(Self::BODY_LEN + self.drawer_sig.len());
        raw.extend_from_slice(self.check_id.as_bytes());
        raw.extend_from_slice(self.drawer.as_bytes());
        raw.push(self.drawer_pubkey.scheme as u8);
        raw.extend_from_slice(self.drawer_pubkey.merkle_root.as_bytes());
        raw.extend_from_slice(self.payee.as_bytes());
        raw.extend_from_slice(&self.max_amount.bits().to_le_bytes());
        raw.extend_from_slice(&self.expiry_unix.to_le_bytes());
        raw.push(self.meter_pubkey.scheme as u8);
        raw.extend_from_slice(self.meter_pubkey.merkle_root.as_bytes());
        raw.extend_from_slice(&self.salt);
        raw.extend_from_slice(&self.drawer_sig);
        raw
    }

    /// Reads the layout of [`Self::to_bytes`] without checking anything it says. A caller that
    /// uses this must run [`Self::verify`] (or [`check_metered_cash`], which does) before it
    /// trusts the result.
    pub fn decode_unverified(raw: &[u8]) -> Option<Self> {
        if raw.len() <= Self::BODY_LEN || raw.len() > Self::MAX_RAW_LEN {
            return None;
        }
        let hash_at = |at: usize| -> Option<[u8; 32]> { raw.get(at..at + 32)?.try_into().ok() };
        let u64_at = |at: usize| -> Option<u64> {
            Some(u64::from_le_bytes(raw.get(at..at + 8)?.try_into().ok()?))
        };
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&raw[178..194]);
        Some(Self {
            check_id: Hash32::from_bytes(hash_at(0)?),
            drawer: Address::from_bytes(hash_at(32)?),
            drawer_pubkey: PublicKey {
                scheme: SignatureScheme::from_u8(raw[64])?,
                merkle_root: Hash32::from_bytes(hash_at(65)?),
            },
            payee: Address::from_bytes(hash_at(97)?),
            max_amount: Amount::from_bits(u64_at(129)?),
            expiry_unix: u64_at(137)?,
            meter_pubkey: PublicKey {
                scheme: SignatureScheme::from_u8(raw[145])?,
                merkle_root: Hash32::from_bytes(hash_at(146)?),
            },
            salt,
            drawer_sig: raw[Self::BODY_LEN..].to_vec(),
        })
    }

    /// Reads and verifies a cheque.
    ///
    ///
    ///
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
        Self::decode_unverified(raw).filter(|chk| chk.verify_in(keys, chain).is_ok())
    }

    pub fn to_uri(&self) -> String {
        format!("{}{}", Self::PREFIX, hex_encode(&self.to_bytes()))
    }

    pub fn from_uri(chain: &ChainDomain, uri: &str) -> Option<Self> {
        let raw = hex_decode(uri.trim().strip_prefix(Self::PREFIX)?)?;
        Self::from_bytes(chain, &raw)
    }
}

/// The digest the meter key signs for a reading: this cheque, and the running total so far.
#[inline]
pub fn meter_reading_digest(
    chain: &ChainDomain,
    check_id: &Hash32,
    cumulative_amount: Amount,
) -> Hash32 {
    chain_domain_hash(
        READING_DOMAIN,
        chain,
        &[check_id.as_bytes(), &cumulative_amount.bits().to_le_bytes()],
    )
}

/// The digest the payee signs to cash: this cheque, the amount taken, and the running total of
/// the reading the cash relies on.
#[inline]
pub fn metered_cash_digest(
    chain: &ChainDomain,
    check_id: &Hash32,
    amount_taken: Amount,
    reading_cumulative_amount: Amount,
) -> Hash32 {
    chain_domain_hash(
        CASH_DOMAIN,
        chain,
        &[
            check_id.as_bytes(),
            &amount_taken.bits().to_le_bytes(),
            &reading_cumulative_amount.bits().to_le_bytes(),
        ],
    )
}

/// The digest the drawer signs to cancel a metered cheque that has not been cashed.
#[inline]
pub fn metered_cancel_digest(chain: &ChainDomain, check_id: &Hash32) -> Hash32 {
    chain_domain_hash(CANCEL_DOMAIN, chain, &[check_id.as_bytes()])
}

/// A reading (`xcrreading1_<hex>`): the meter key's signature on a running total for one
/// cheque. Readings only go up; the payee keeps the latest and may drop the others.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeterReading {
    pub check_id: Hash32,
    /// Everything owed so far, not the step since the last reading.
    pub cumulative_amount: Amount,
    pub meter_sig: Vec<u8>,
}

impl MeterReading {
    pub const PREFIX: &'static str = "xcrreading1_";
    /// Length of the fixed body before the meter key's signature.
    pub const BODY_LEN: usize = 32 + 8;
    /// Largest encoded reading (a hybrid signature with its key bundle).
    pub const MAX_RAW_LEN: usize = Self::BODY_LEN + xcr_crypto::HYBRID_SIGNATURE_WITH_KEY_BYTES;

    /// Signs the next reading with the meter key of `meter_secret`. `last_signed` is the total
    /// of the last reading this device signed for the cheque, if any: a lower total is refused,
    /// and so is one above the cheque's ceiling, which could never be cashed.
    pub fn sign(
        chain: &ChainDomain,
        meter_secret: &[u8; 32],
        check: &MeteredCheck,
        cumulative_amount: Amount,
        last_signed: Option<Amount>,
    ) -> Result<Self, MeteredCheckError> {
        if cumulative_amount.is_zero() {
            return Err(MeteredCheckError::ZeroAmount);
        }
        if let Some(last) = last_signed
            && cumulative_amount < last
        {
            return Err(MeteredCheckError::ReadingWentDown { last });
        }
        if cumulative_amount > check.max_amount {
            return Err(MeteredCheckError::AboveCeiling {
                ceiling: check.max_amount,
            });
        }
        let mut kp = meter_keypair(meter_secret);
        if kp.public_key() != check.meter_pubkey {
            return Err(MeteredCheckError::BadReadingSignature);
        }
        let digest = meter_reading_digest(chain, &check.check_id, cumulative_amount);
        Ok(Self {
            check_id: check.check_id,
            cumulative_amount,
            meter_sig: crate::keys::sign_self_contained(&mut kp, digest.as_bytes()),
        })
    }

    /// Whether this reading is for `check` and signed by its meter key.
    pub fn verify_for(
        &self,
        chain: &ChainDomain,
        check: &MeteredCheck,
    ) -> Result<(), MeteredCheckError> {
        if self.check_id != check.check_id {
            return Err(MeteredCheckError::ReadingForAnotherCheque);
        }
        let digest = meter_reading_digest(chain, &self.check_id, self.cumulative_amount);
        let signed = Signature::from_bytes(&self.meter_sig)
            .is_some_and(|sig| check.meter_pubkey.verify(digest.as_bytes(), &sig));
        if !signed {
            return Err(MeteredCheckError::BadReadingSignature);
        }
        Ok(())
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut raw = Vec::with_capacity(Self::BODY_LEN + self.meter_sig.len());
        raw.extend_from_slice(self.check_id.as_bytes());
        raw.extend_from_slice(&self.cumulative_amount.bits().to_le_bytes());
        raw.extend_from_slice(&self.meter_sig);
        raw
    }

    /// Reads the layout of [`Self::to_bytes`]. The signature is checked against a cheque by
    /// [`Self::verify_for`].
    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        if raw.len() <= Self::BODY_LEN || raw.len() > Self::MAX_RAW_LEN {
            return None;
        }
        Some(Self {
            check_id: Hash32::from_bytes(raw[0..32].try_into().ok()?),
            cumulative_amount: Amount::from_bits(u64::from_le_bytes(raw[32..40].try_into().ok()?)),
            meter_sig: raw[Self::BODY_LEN..].to_vec(),
        })
    }

    pub fn to_uri(&self) -> String {
        format!("{}{}", Self::PREFIX, hex_encode(&self.to_bytes()))
    }

    pub fn from_uri(uri: &str) -> Option<Self> {
        let raw = hex_decode(uri.trim().strip_prefix(Self::PREFIX)?)?;
        Self::from_bytes(&raw)
    }
}

/// A payee's request to cash a metered cheque, as a node receives it.
#[derive(Clone, Copy, Debug)]
pub struct MeteredCash<'a> {
    pub check: &'a MeteredCheck,
    /// The reading the cash relies on: normally the latest the payee holds.
    pub reading: &'a MeterReading,
    /// The amount the payee takes.
    pub amount: Amount,
    pub payee_pubkey: &'a PublicKey,
    /// The payee's signature over [`metered_cash_digest`].
    pub payee_sig: &'a [u8],
}

/// Decides a cash at `seal_time_unix`, the time of the seal that runs it, and returns the
/// amount the payee may be paid.
///
/// It does not look at the ledger. The caller still has to check that the cheque was not
/// cashed or cancelled before, and that the drawer's Pocket holds the amount and the fee.
///
///
/// Stateless: valid if the account has not rotated its key (`docs/KEY_ROTATION_PLAN.md` §4,
/// problem 1). A node checks through the ledger with the `_in` form.
pub fn check_metered_cash(
    chain: &ChainDomain,
    cash: &MeteredCash<'_>,
    seal_time_unix: u64,
) -> Result<Amount, MeteredCheckError> {
    check_metered_cash_in(
        &crate::key_rotation::NotRotated,
        chain,
        cash,
        seal_time_unix,
    )
}

/// The same check as the ledger `keys` says: the key must be the one that may act for the account now.
pub fn check_metered_cash_in(
    keys: &dyn crate::key_rotation::AccountKeys,
    chain: &ChainDomain,
    cash: &MeteredCash<'_>,
    seal_time_unix: u64,
) -> Result<Amount, MeteredCheckError> {
    let MeteredCash {
        check,
        reading,
        amount,
        payee_pubkey,
        payee_sig,
    } = *cash;
    check.verify_in(keys, chain)?;
    if seal_time_unix > check.expiry_unix {
        return Err(MeteredCheckError::Expired {
            expiry_unix: check.expiry_unix,
        });
    }
    if !crate::key_rotation::may_act(keys, &check.payee, payee_pubkey) {
        return Err(MeteredCheckError::NotThePayee);
    }
    // The cheap limits come before the two remaining signature checks.
    if reading.check_id != check.check_id {
        return Err(MeteredCheckError::ReadingForAnotherCheque);
    }
    if amount.is_zero() {
        return Err(MeteredCheckError::ZeroAmount);
    }
    if amount > reading.cumulative_amount {
        return Err(MeteredCheckError::AboveReading {
            reading: reading.cumulative_amount,
        });
    }
    if amount > check.max_amount {
        return Err(MeteredCheckError::AboveCeiling {
            ceiling: check.max_amount,
        });
    }
    reading.verify_for(chain, check)?;
    let digest = metered_cash_digest(chain, &check.check_id, amount, reading.cumulative_amount);
    let signed = Signature::from_bytes(payee_sig)
        .is_some_and(|sig| payee_pubkey.verify(digest.as_bytes(), &sig));
    if !signed {
        return Err(MeteredCheckError::BadPayeeSignature);
    }
    Ok(amount)
}

/// Decides a cancel: the cheque is genuine and the cancel is signed by its drawer. A cancel is
/// allowed at any time, including after expiry.
///
/// Stateless: valid if the account has not rotated its key (`docs/KEY_ROTATION_PLAN.md` §4,
/// problem 1). A node checks through the ledger with the `_in` form.
pub fn check_metered_cancel(
    chain: &ChainDomain,
    check: &MeteredCheck,
    drawer_pubkey: &PublicKey,
    drawer_sig: &[u8],
) -> Result<(), MeteredCheckError> {
    check_metered_cancel_in(
        &crate::key_rotation::NotRotated,
        chain,
        check,
        drawer_pubkey,
        drawer_sig,
    )
}

/// The same check as the ledger `keys` says: the key must be the one that may act for the account now.
pub fn check_metered_cancel_in(
    keys: &dyn crate::key_rotation::AccountKeys,
    chain: &ChainDomain,
    check: &MeteredCheck,
    drawer_pubkey: &PublicKey,
    drawer_sig: &[u8],
) -> Result<(), MeteredCheckError> {
    check.verify_in(keys, chain)?;
    if !crate::key_rotation::may_act(keys, &check.drawer, drawer_pubkey) {
        return Err(MeteredCheckError::NotTheDrawer);
    }
    let digest = metered_cancel_digest(chain, &check.check_id);
    let signed = Signature::from_bytes(drawer_sig)
        .is_some_and(|sig| drawer_pubkey.verify(digest.as_bytes(), &sig));
    if !signed {
        return Err(MeteredCheckError::BadCancelSignature);
    }
    Ok(())
}

/// Signs a cash as the payee: `amount` against `reading`. Refuses what a node would refuse for
/// the amount, so a payee learns it before sending anything.
pub fn sign_metered_cash(
    chain: &ChainDomain,
    payee_master_seed: &[u8; 32],
    check: &MeteredCheck,
    reading: &MeterReading,
    amount: Amount,
) -> Result<(PublicKey, Vec<u8>), MeteredCheckError> {
    let mut kp = crate::keys::pocket_keypair(payee_master_seed);
    if kp.address() != check.payee {
        return Err(MeteredCheckError::NotThePayee);
    }
    reading.verify_for(chain, check)?;
    if amount.is_zero() {
        return Err(MeteredCheckError::ZeroAmount);
    }
    if amount > reading.cumulative_amount {
        return Err(MeteredCheckError::AboveReading {
            reading: reading.cumulative_amount,
        });
    }
    if amount > check.max_amount {
        return Err(MeteredCheckError::AboveCeiling {
            ceiling: check.max_amount,
        });
    }
    let digest = metered_cash_digest(chain, &check.check_id, amount, reading.cumulative_amount);
    let sig = crate::keys::sign_self_contained(&mut kp, digest.as_bytes());
    Ok((kp.public_key(), sig))
}

/// Signs a cancel as the drawer. Returns the drawer's key and the signature.
pub fn sign_metered_cancel(
    chain: &ChainDomain,
    drawer_master_seed: &[u8; 32],
    check_id: &Hash32,
) -> (PublicKey, Vec<u8>) {
    let mut kp = crate::keys::pocket_keypair(drawer_master_seed);
    let digest = metered_cancel_digest(chain, check_id);
    let sig = crate::keys::sign_self_contained(&mut kp, digest.as_bytes());
    (kp.public_key(), sig)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::{DigitalCheck, check_cancel_digest, check_cash_digest, sign_check_cash};

    const ALICE: [u8; 32] = [0x12; 32];
    const BOB: [u8; 32] = [0x34; 32];
    const MALLORY: [u8; 32] = [0x56; 32];
    const METER: [u8; 32] = [0x78; 32];
    const OTHER_METER: [u8; 32] = [0x79; 32];
    const EXPIRY: u64 = 1_900_000_000;

    fn xcr(credits: u64) -> Amount {
        Amount::from_credits(credits).unwrap()
    }

    fn bob_address() -> Address {
        crate::keys::pocket_keypair(&BOB).address()
    }

    /// Alice's cheque to Bob, up to 300 XCR, metered by `METER`.
    fn cheque_with_salt(salt: u8) -> MeteredCheck {
        MeteredCheck::issue(
            &crate::TEST_CHAIN,
            &ALICE,
            bob_address(),
            xcr(300),
            EXPIRY,
            meter_keypair(&METER).public_key(),
            [salt; 16],
        )
        .unwrap()
    }

    fn cheque() -> MeteredCheck {
        cheque_with_salt(9)
    }

    fn reading(check: &MeteredCheck, credits: u64) -> MeterReading {
        MeterReading::sign(&crate::TEST_CHAIN, &METER, check, xcr(credits), None).unwrap()
    }

    /// Bob's cash of `amount` against `reading`, signed without the wallet-side checks so that
    /// refusals are the rule's own.
    fn decide(
        check: &MeteredCheck,
        reading: &MeterReading,
        amount: Amount,
        signer: &[u8; 32],
        seal_time: u64,
    ) -> Result<Amount, MeteredCheckError> {
        let mut kp = crate::keys::pocket_keypair(signer);
        let digest = metered_cash_digest(
            &crate::TEST_CHAIN,
            &check.check_id,
            amount,
            reading.cumulative_amount,
        );
        let sig = crate::keys::sign_self_contained(&mut kp, digest.as_bytes());
        check_metered_cash(
            &crate::TEST_CHAIN,
            &MeteredCash {
                check,
                reading,
                amount,
                payee_pubkey: &kp.public_key(),
                payee_sig: &sig,
            },
            seal_time,
        )
    }

    #[test]
    fn a_cash_within_the_reading_is_accepted() {
        let chk = cheque();
        let r = reading(&chk, 40);
        assert_eq!(decide(&chk, &r, xcr(40), &BOB, EXPIRY), Ok(xcr(40)));
        // Less than the reading is fine too, and so is the wallet's own signing helper.
        assert_eq!(decide(&chk, &r, xcr(1), &BOB, 0), Ok(xcr(1)));
        let (pk, sig) = sign_metered_cash(&crate::TEST_CHAIN, &BOB, &chk, &r, xcr(25)).unwrap();
        let cash = MeteredCash {
            check: &chk,
            reading: &r,
            amount: xcr(25),
            payee_pubkey: &pk,
            payee_sig: &sig,
        };
        assert_eq!(
            check_metered_cash(&crate::TEST_CHAIN, &cash, 1_700_000_000),
            Ok(xcr(25))
        );
    }

    #[test]
    fn a_cheque_and_a_reading_survive_their_text_forms() {
        let chk = cheque();
        let uri = chk.to_uri();
        assert!(uri.starts_with("xcrmeter1_"));
        assert_eq!(
            MeteredCheck::from_uri(&crate::TEST_CHAIN, &uri),
            Some(chk.clone())
        );
        assert_eq!(chk.to_bytes().len(), MeteredCheck::MAX_RAW_LEN);
        let r = reading(&chk, 12);
        let uri = r.to_uri();
        assert!(uri.starts_with("xcrreading1_"));
        let back = MeterReading::from_uri(&uri).unwrap();
        assert_eq!(back, r);
        assert_eq!(back.verify_for(&crate::TEST_CHAIN, &chk), Ok(()));
        assert_eq!(MeterReading::from_uri("xcrreading1_00"), None);
        assert_eq!(
            MeteredCheck::from_uri(&crate::TEST_CHAIN, "xcrmeter1_00"),
            None
        );
    }

    #[test]
    fn more_than_the_reading_is_refused() {
        let chk = cheque();
        let r = reading(&chk, 40);
        let over = Amount::from_bits(xcr(40).bits() + 1);
        assert_eq!(
            decide(&chk, &r, over, &BOB, 0),
            Err(MeteredCheckError::AboveReading { reading: xcr(40) })
        );
        assert_eq!(
            sign_metered_cash(&crate::TEST_CHAIN, &BOB, &chk, &r, over),
            Err(MeteredCheckError::AboveReading { reading: xcr(40) })
        );
    }

    #[test]
    fn more_than_the_ceiling_is_refused_even_with_a_reading_for_it() {
        let chk = cheque();
        // A meter key that signs past the ceiling does not raise the ceiling.
        let mut kp = meter_keypair(&METER);
        let digest = meter_reading_digest(&crate::TEST_CHAIN, &chk.check_id, xcr(500));
        let r = MeterReading {
            check_id: chk.check_id,
            cumulative_amount: xcr(500),
            meter_sig: crate::keys::sign_self_contained(&mut kp, digest.as_bytes()),
        };
        assert_eq!(r.verify_for(&crate::TEST_CHAIN, &chk), Ok(()));
        assert_eq!(
            decide(&chk, &r, xcr(301), &BOB, 0),
            Err(MeteredCheckError::AboveCeiling { ceiling: xcr(300) })
        );
        assert_eq!(decide(&chk, &r, xcr(300), &BOB, 0), Ok(xcr(300)));
        // The meter's own signing helper will not sign past the ceiling at all.
        assert_eq!(
            MeterReading::sign(&crate::TEST_CHAIN, &METER, &chk, xcr(301), None),
            Err(MeteredCheckError::AboveCeiling { ceiling: xcr(300) })
        );
    }

    #[test]
    fn a_zero_amount_is_refused() {
        let chk = cheque();
        let r = reading(&chk, 40);
        assert_eq!(
            decide(&chk, &r, Amount::ZERO, &BOB, 0),
            Err(MeteredCheckError::ZeroAmount)
        );
    }

    #[test]
    fn a_reading_signed_by_another_key_is_refused() {
        let chk = cheque();
        let mut kp = meter_keypair(&OTHER_METER);
        let digest = meter_reading_digest(&crate::TEST_CHAIN, &chk.check_id, xcr(40));
        let forged = MeterReading {
            check_id: chk.check_id,
            cumulative_amount: xcr(40),
            meter_sig: crate::keys::sign_self_contained(&mut kp, digest.as_bytes()),
        };
        assert_eq!(
            decide(&chk, &forged, xcr(40), &BOB, 0),
            Err(MeteredCheckError::BadReadingSignature)
        );
        // The payee signing a reading with their own account key does not work either.
        let mut bob = crate::keys::pocket_keypair(&BOB);
        let by_payee = MeterReading {
            meter_sig: crate::keys::sign_self_contained(&mut bob, digest.as_bytes()),
            ..forged.clone()
        };
        assert_eq!(
            decide(&chk, &by_payee, xcr(40), &BOB, 0),
            Err(MeteredCheckError::BadReadingSignature)
        );
        // Nor does a genuine reading with its total raised afterwards.
        let mut raised = reading(&chk, 40);
        raised.cumulative_amount = xcr(41);
        assert_eq!(
            decide(&chk, &raised, xcr(41), &BOB, 0),
            Err(MeteredCheckError::BadReadingSignature)
        );
        // Nor an empty signature.
        let unsigned = MeterReading {
            meter_sig: Vec::new(),
            ..forged
        };
        assert_eq!(
            decide(&chk, &unsigned, xcr(40), &BOB, 0),
            Err(MeteredCheckError::BadReadingSignature)
        );
        // The meter's signing helper refuses a secret that is not this cheque's meter.
        assert_eq!(
            MeterReading::sign(&crate::TEST_CHAIN, &OTHER_METER, &chk, xcr(40), None),
            Err(MeteredCheckError::BadReadingSignature)
        );
    }

    #[test]
    fn a_reading_for_another_cheque_is_refused() {
        let chk = cheque();
        // Same drawer, payee, ceiling and meter key: only the salt differs.
        let other = cheque_with_salt(10);
        let r = reading(&other, 200);
        assert_eq!(
            decide(&chk, &r, xcr(200), &BOB, 0),
            Err(MeteredCheckError::ReadingForAnotherCheque)
        );
        // Relabelling it for this cheque breaks the meter's signature.
        let relabelled = MeterReading {
            check_id: chk.check_id,
            ..r
        };
        assert_eq!(
            decide(&chk, &relabelled, xcr(200), &BOB, 0),
            Err(MeteredCheckError::BadReadingSignature)
        );
    }

    #[test]
    fn an_expired_cheque_is_refused() {
        let chk = cheque();
        let r = reading(&chk, 40);
        assert_eq!(decide(&chk, &r, xcr(40), &BOB, EXPIRY), Ok(xcr(40)));
        assert_eq!(
            decide(&chk, &r, xcr(40), &BOB, EXPIRY + 1),
            Err(MeteredCheckError::Expired {
                expiry_unix: EXPIRY
            })
        );
    }

    #[test]
    fn only_the_payee_can_cash() {
        let chk = cheque();
        let r = reading(&chk, 40);
        assert_eq!(
            decide(&chk, &r, xcr(40), &MALLORY, 0),
            Err(MeteredCheckError::NotThePayee)
        );
        // The drawer cannot cash their own cheque to Bob either.
        assert_eq!(
            decide(&chk, &r, xcr(40), &ALICE, 0),
            Err(MeteredCheckError::NotThePayee)
        );
        assert_eq!(
            sign_metered_cash(&crate::TEST_CHAIN, &MALLORY, &chk, &r, xcr(40)),
            Err(MeteredCheckError::NotThePayee)
        );
    }

    #[test]
    fn the_payee_signature_binds_the_amount_and_the_reading() {
        let chk = cheque();
        let r40 = reading(&chk, 40);
        let r90 = reading(&chk, 90);
        let (pk, sig) = sign_metered_cash(&crate::TEST_CHAIN, &BOB, &chk, &r40, xcr(30)).unwrap();
        let cash = |reading, amount, payee_sig| MeteredCash {
            check: &chk,
            reading,
            amount,
            payee_pubkey: &pk,
            payee_sig,
        };
        assert_eq!(
            check_metered_cash(&crate::TEST_CHAIN, &cash(&r40, xcr(30), &sig), 0),
            Ok(xcr(30))
        );
        // Another amount, or another reading, needs another signature.
        assert_eq!(
            check_metered_cash(&crate::TEST_CHAIN, &cash(&r40, xcr(31), &sig), 0),
            Err(MeteredCheckError::BadPayeeSignature)
        );
        assert_eq!(
            check_metered_cash(&crate::TEST_CHAIN, &cash(&r90, xcr(30), &sig), 0),
            Err(MeteredCheckError::BadPayeeSignature)
        );
        assert_eq!(
            check_metered_cash(&crate::TEST_CHAIN, &cash(&r40, xcr(30), &[]), 0),
            Err(MeteredCheckError::BadPayeeSignature)
        );
    }

    #[test]
    fn a_changed_or_forged_cheque_is_refused() {
        let chk = cheque();
        let r = reading(&chk, 40);
        // A raised ceiling changes the id.
        let mut raised = chk.clone();
        raised.max_amount = xcr(3_000);
        assert_eq!(
            raised.verify(&crate::TEST_CHAIN),
            Err(MeteredCheckError::IdMismatch)
        );
        assert_eq!(
            decide(&raised, &r, xcr(40), &BOB, 0),
            Err(MeteredCheckError::IdMismatch)
        );
        // Swapping the meter key for the payee's own changes the id too.
        let mut swapped = chk.clone();
        swapped.meter_pubkey = crate::keys::pocket_keypair(&BOB).public_key();
        assert_eq!(
            swapped.verify(&crate::TEST_CHAIN),
            Err(MeteredCheckError::IdMismatch)
        );
        // Recomputing the id does not help without the drawer's signature over it.
        swapped.check_id = MeteredCheck::compute_id(
            &crate::TEST_CHAIN,
            &swapped.drawer,
            &swapped.drawer_pubkey,
            &swapped.payee,
            swapped.max_amount,
            swapped.expiry_unix,
            &swapped.meter_pubkey,
            &swapped.salt,
        );
        assert_eq!(
            swapped.verify(&crate::TEST_CHAIN),
            Err(MeteredCheckError::BadDrawerSignature)
        );
        // A cheque that names Alice's Pocket under Mallory's key.
        let mut stolen = MeteredCheck::issue(
            &crate::TEST_CHAIN,
            &MALLORY,
            bob_address(),
            xcr(300),
            EXPIRY,
            meter_keypair(&METER).public_key(),
            [9; 16],
        )
        .unwrap();
        stolen.drawer = chk.drawer;
        assert_eq!(
            stolen.verify(&crate::TEST_CHAIN),
            Err(MeteredCheckError::DrawerKeyMismatch)
        );
        assert_eq!(
            MeteredCheck::from_bytes(&crate::TEST_CHAIN, &stolen.to_bytes()),
            None
        );
        // A zero ceiling, and a meter key that is the payee's own, are refused when writing.
        let meter = meter_keypair(&METER).public_key();
        assert_eq!(
            MeteredCheck::issue(
                &crate::TEST_CHAIN,
                &ALICE,
                bob_address(),
                Amount::ZERO,
                EXPIRY,
                meter,
                [9; 16]
            ),
            Err(MeteredCheckError::ZeroCeiling)
        );
        let bob_key = crate::keys::pocket_keypair(&BOB).public_key();
        assert_eq!(
            MeteredCheck::issue(
                &crate::TEST_CHAIN,
                &ALICE,
                bob_address(),
                xcr(1),
                EXPIRY,
                bob_key,
                [9; 16]
            ),
            Err(MeteredCheckError::MeterKeyIsPayee)
        );
    }

    #[test]
    fn a_metered_cheque_is_never_a_plain_cheque_nor_the_reverse() {
        let metered = cheque();
        let plain = DigitalCheck::issue(
            &crate::TEST_CHAIN,
            &ALICE,
            bob_address(),
            xcr(300),
            EXPIRY,
            [9; 16],
        )
        .unwrap();
        assert!(plain.verify(&crate::TEST_CHAIN));
        assert_eq!(
            DigitalCheck::from_bytes(&crate::TEST_CHAIN, &metered.to_bytes()),
            None
        );
        assert_eq!(
            MeteredCheck::from_bytes(&crate::TEST_CHAIN, &plain.to_bytes()),
            None
        );
        assert_eq!(MeteredCheck::decode_unverified(&plain.to_bytes()), None);
        // The drawer's signature on a plain cheque, moved onto a metered cheque with the same
        // terms, does not verify: the two ids come from different domains.
        let mut grafted = metered.clone();
        grafted.drawer_sig = plain.drawer_sig65.clone();
        assert_eq!(
            grafted.verify(&crate::TEST_CHAIN),
            Err(MeteredCheckError::BadDrawerSignature)
        );
        assert_ne!(metered.check_id, plain.check_id);
        // The payee's and the drawer's digests differ from the plain cheque's for the same id.
        let id = metered.check_id;
        assert_ne!(
            metered_cash_digest(&crate::TEST_CHAIN, &id, xcr(5), xcr(5)),
            check_cash_digest(&crate::TEST_CHAIN, &id, xcr(5))
        );
        assert_ne!(
            metered_cancel_digest(&crate::TEST_CHAIN, &id),
            check_cancel_digest(&crate::TEST_CHAIN, &id)
        );
        assert_ne!(
            meter_reading_digest(&crate::TEST_CHAIN, &id, xcr(5)),
            check_cash_digest(&crate::TEST_CHAIN, &id, xcr(5))
        );
        // A plain cash signature for the metered cheque's id is not a metered cash.
        let lookalike = DigitalCheck {
            check_id: id,
            ..plain
        };
        let (pk, plain_sig) =
            sign_check_cash(&crate::TEST_CHAIN, &BOB, &lookalike, xcr(40)).unwrap();
        let r = reading(&metered, 40);
        let cash = MeteredCash {
            check: &metered,
            reading: &r,
            amount: xcr(40),
            payee_pubkey: &pk,
            payee_sig: &plain_sig,
        };
        assert_eq!(
            check_metered_cash(&crate::TEST_CHAIN, &cash, 0),
            Err(MeteredCheckError::BadPayeeSignature)
        );
    }

    #[test]
    fn readings_only_go_up() {
        let chk = cheque();
        assert!(MeterReading::sign(&crate::TEST_CHAIN, &METER, &chk, xcr(10), None).is_ok());
        assert!(
            MeterReading::sign(&crate::TEST_CHAIN, &METER, &chk, xcr(10), Some(xcr(10))).is_ok()
        );
        assert!(
            MeterReading::sign(&crate::TEST_CHAIN, &METER, &chk, xcr(11), Some(xcr(10))).is_ok()
        );
        assert_eq!(
            MeterReading::sign(&crate::TEST_CHAIN, &METER, &chk, xcr(9), Some(xcr(10))),
            Err(MeteredCheckError::ReadingWentDown { last: xcr(10) })
        );
        assert_eq!(
            MeterReading::sign(&crate::TEST_CHAIN, &METER, &chk, Amount::ZERO, None),
            Err(MeteredCheckError::ZeroAmount)
        );
    }

    #[test]
    fn only_the_drawer_can_cancel() {
        let chk = cheque();
        let (pk, sig) = sign_metered_cancel(&crate::TEST_CHAIN, &ALICE, &chk.check_id);
        assert_eq!(
            check_metered_cancel(&crate::TEST_CHAIN, &chk, &pk, &sig),
            Ok(())
        );
        let (bob_pk, bob_sig) = sign_metered_cancel(&crate::TEST_CHAIN, &BOB, &chk.check_id);
        assert_eq!(
            check_metered_cancel(&crate::TEST_CHAIN, &chk, &bob_pk, &bob_sig),
            Err(MeteredCheckError::NotTheDrawer)
        );
        // Alice's cancel of another cheque does not cancel this one.
        let other = cheque_with_salt(10);
        let (_, other_sig) = sign_metered_cancel(&crate::TEST_CHAIN, &ALICE, &other.check_id);
        assert_eq!(
            check_metered_cancel(&crate::TEST_CHAIN, &chk, &pk, &other_sig),
            Err(MeteredCheckError::BadCancelSignature)
        );
        // A cancel of a cheque that was tampered with is refused for the cheque.
        let mut raised = chk.clone();
        raised.max_amount = xcr(3_000);
        assert_eq!(
            check_metered_cancel(&crate::TEST_CHAIN, &raised, &pk, &sig),
            Err(MeteredCheckError::IdMismatch)
        );
    }

    #[test]
    fn every_refusal_reads_as_a_sentence() {
        let all = [
            MeteredCheckError::ZeroCeiling,
            MeteredCheckError::DrawerKeyMismatch,
            MeteredCheckError::IdMismatch,
            MeteredCheckError::BadDrawerSignature,
            MeteredCheckError::MeterKeyIsPayee,
            MeteredCheckError::Expired { expiry_unix: 7 },
            MeteredCheckError::NotThePayee,
            MeteredCheckError::BadPayeeSignature,
            MeteredCheckError::ReadingForAnotherCheque,
            MeteredCheckError::BadReadingSignature,
            MeteredCheckError::ZeroAmount,
            MeteredCheckError::AboveReading { reading: xcr(1) },
            MeteredCheckError::AboveCeiling { ceiling: xcr(1) },
            MeteredCheckError::ReadingWentDown { last: xcr(1) },
            MeteredCheckError::NotTheDrawer,
            MeteredCheckError::BadCancelSignature,
        ];
        let mut seen = std::collections::BTreeSet::new();
        for e in all {
            let text = e.to_string();
            assert!(text.len() > 20 && !text.contains('\u{2014}'), "{text}");
            assert!(seen.insert(text), "two refusals read the same");
        }
    }
}
