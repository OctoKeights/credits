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

//! **Offline allowances: paying in person with no internet.**
//!
//! While online, a payer sets aside an **offline allowance**: a small amount locked on-chain
//! that only offline payments can spend ([`OfflineAllowanceTerms`]). Later, with no network at
//! all, the payer's phone signs an [`OfflinePayment`] against it and shows it to the other
//! phone as a QR code. Whoever comes online first hands it to the network, which pays it out of
//! the allowance. Seven days after the allowance's last day ([`OFFLINE_CLAIM_WINDOW_SECS`]),
//! whatever is left goes back to the payer.
//!
//! Each payment names one **slice** of the allowance, `[slice_start, slice_start + amount)`,
//! and a **counter** that only goes up. An honest wallet takes the slices in order, so its
//! payments never overlap and all of them settle, in any order. Two payments that share a
//! counter or overlap are proof that the payer signed the same money twice (`docs/OFFLINE.md`).
//!
//! [`check_offline_payment`] is everything a receiver can check with no network. It can't tell
//! whether the allowance was really funded, or whether the payer already gave the same slice to
//! someone else: those are the risks of accepting money offline, and the reason allowances are
//! small and capped by the network.

use xcr_crypto::{PublicKey, Signature, SignatureScheme, chain_domain_hash};
use xcr_types::{Address, Amount, ChainDomain, Hash32};

use xcr_codec::base64url::{b64url_decode, b64url_encode};

/// How long after the allowance's last day (`pay_until_unix`) the network still accepts its
/// payments: a receiver has at least this long to get online.
pub const OFFLINE_CLAIM_WINDOW_SECS: u64 = 7 * 86_400;

/// Wait after the claim window before an allowance can be closed, so a payment handed in at the
/// last moment reaches every node first.
pub const OFFLINE_CLOSE_DELAY_SECS: u64 = 3_600;

/// Shortest and longest time an allowance may be used for offline payments.
pub const MIN_OFFLINE_PAY_WINDOW_SECS: u64 = 3_600;
pub const MAX_OFFLINE_PAY_WINDOW_SECS: u64 = 30 * 86_400;

/// Most payments one allowance can make (the counter runs from 1 to this).
pub const MAX_OFFLINE_PAYMENTS: u32 = 100;

/// Most payments the network records against one allowance, counting conflicting ones.
pub const MAX_OFFLINE_CLAIM_RECORDS: usize = 200;

/// How far a phone's clock may be off before the receiver's checks say so.
pub const OFFLINE_CLOCK_SLACK_SECS: u64 = 600;

/// Prefix of an offline payment's text.
pub const OFFLINE_PAYMENT_PREFIX: &str = "xcroffline1_";

/// Largest encoded offline payment (a hybrid signature with its key bundle).
pub const MAX_OFFLINE_PAYMENT_BYTES: usize = OfflineAllowanceTerms::ENCODED_LEN
    + 4
    + 8
    + 8
    + 32
    + 8
    + 2
    + xcr_crypto::HYBRID_SIGNATURE_WITH_KEY_BYTES;

/// The terms of an offline allowance, fixed when it is set aside. They travel inside every
/// payment, so a receiver sees what the payer locked without asking the network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OfflineAllowanceTerms {
    pub owner: Address,
    pub owner_pubkey: PublicKey,
    /// The most this allowance can ever pay out.
    pub amount: Amount,
    /// Last moment the payer's wallet signs payments and receivers accept them.
    pub pay_until_unix: u64,
    /// The network fee paid to set it aside.
    pub fee: Amount,
    pub salt: [u8; 16],
}

impl OfflineAllowanceTerms {
    pub const ENCODED_LEN: usize = 32 + 33 + 8 + 8 + 8 + 16;

    /// The allowance's id: a commitment to every term.
    pub fn id(&self, chain: &ChainDomain) -> Hash32 {
        chain_domain_hash(
            "XCR.OFFLINE.ALLOWANCE.V2",
            chain,
            &[
                self.owner.as_bytes(),
                &[self.owner_pubkey.scheme as u8],
                self.owner_pubkey.merkle_root.as_bytes(),
                &self.amount.bits().to_le_bytes(),
                &self.pay_until_unix.to_le_bytes(),
                &self.fee.bits().to_le_bytes(),
                &self.salt,
            ],
        )
    }

    /// Until when the network accepts this allowance's payments.
    pub const fn claims_until_unix(&self) -> u64 {
        self.pay_until_unix
            .saturating_add(OFFLINE_CLAIM_WINDOW_SECS)
    }

    /// From when anyone may close it, returning what's left to the payer.
    pub const fn closes_from_unix(&self) -> u64 {
        self.claims_until_unix()
            .saturating_add(OFFLINE_CLOSE_DELAY_SECS)
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.owner.as_bytes());
        out.push(self.owner_pubkey.scheme as u8);
        out.extend_from_slice(self.owner_pubkey.merkle_root.as_bytes());
        out.extend_from_slice(&self.amount.bits().to_le_bytes());
        out.extend_from_slice(&self.pay_until_unix.to_le_bytes());
        out.extend_from_slice(&self.fee.bits().to_le_bytes());
        out.extend_from_slice(&self.salt);
    }

    pub fn decode_at(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let b = bytes.get(*pos..*pos + Self::ENCODED_LEN)?;
        *pos += Self::ENCODED_LEN;
        Some(Self {
            owner: Address::from_bytes(b[0..32].try_into().ok()?),
            owner_pubkey: PublicKey {
                scheme: SignatureScheme::from_u8(b[32])?,
                merkle_root: Hash32::from_bytes(b[33..65].try_into().ok()?),
            },
            amount: Amount::from_bits(u64::from_le_bytes(b[65..73].try_into().ok()?)),
            pay_until_unix: u64::from_le_bytes(b[73..81].try_into().ok()?),
            fee: Amount::from_bits(u64::from_le_bytes(b[81..89].try_into().ok()?)),
            salt: b[89..105].try_into().ok()?,
        })
    }
}

/// Builds and signs the terms of a new allowance from this wallet. The owner signs the id.
pub fn sign_allowance_open(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    amount: Amount,
    pay_until_unix: u64,
    fee: Amount,
    salt: [u8; 16],
) -> (OfflineAllowanceTerms, Vec<u8>) {
    let mut kp = crate::keys::pocket_keypair(master_seed);
    let terms = OfflineAllowanceTerms {
        owner: kp.address(),
        owner_pubkey: kp.public_key(),
        amount,
        pay_until_unix,
        fee,
        salt,
    };
    let sig = crate::keys::sign_self_contained(&mut kp, terms.id(chain).as_bytes());
    (terms, sig)
}

/// Whether `sig` is the owner's signature on these terms.
///
///
/// Stateless: valid if the account has not rotated its key (`docs/KEY_ROTATION_PLAN.md` §4,
/// problem 1). A node checks through the ledger with the `_in` form.
pub fn verify_allowance_open(
    chain: &ChainDomain,
    terms: &OfflineAllowanceTerms,
    sig: &[u8],
) -> bool {
    verify_allowance_open_in(&crate::key_rotation::NotRotated, chain, terms, sig)
}

/// The same check as the ledger `keys` says: the key must be the one that may act for the account now.
pub fn verify_allowance_open_in(
    keys: &dyn crate::key_rotation::AccountKeys,
    chain: &ChainDomain,
    terms: &OfflineAllowanceTerms,
    sig: &[u8],
) -> bool {
    verify_owner_sig(keys, terms, &terms.id(chain), sig)
}

fn verify_owner_sig(
    keys: &dyn crate::key_rotation::AccountKeys,
    terms: &OfflineAllowanceTerms,
    digest: &Hash32,
    sig: &[u8],
) -> bool {
    crate::key_rotation::may_act(keys, &terms.owner, &terms.owner_pubkey)
        && Signature::from_bytes(sig)
            .is_some_and(|s| terms.owner_pubkey.verify(digest.as_bytes(), &s))
}

/// One payment signed offline against an allowance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfflinePayment {
    pub terms: OfflineAllowanceTerms,
    /// 1, 2, 3… in the order the payer's wallet made them.
    pub counter: u32,
    /// Where this payment's slice of the allowance starts: everything the wallet paid from the
    /// allowance before it.
    pub slice_start: Amount,
    pub amount: Amount,
    pub recipient: Address,
    /// When the payer's phone signed it, by its own clock (shown, never trusted).
    pub made_unix: u64,
    /// The owner's signature on [`OfflinePayment::payment_id`], with its key bundle so it
    /// checks with no network.
    pub sig: Vec<u8>,
}

impl OfflinePayment {
    pub fn allowance_id(&self, chain: &ChainDomain) -> Hash32 {
        self.terms.id(chain)
    }

    /// The payment's id, which the owner signs. It commits to the allowance's terms too.
    pub fn payment_id(&self, chain: &ChainDomain) -> Hash32 {
        offline_payment_digest(
            chain,
            &self.allowance_id(chain),
            self.counter,
            self.slice_start,
            self.amount,
            &self.recipient,
            self.made_unix,
        )
    }

    /// End of the slice, `None` on overflow.
    pub fn slice_end(&self) -> Option<Amount> {
        self.slice_start.checked_add(self.amount)
    }

    /// The slice fits inside the allowance and the counter is in range.
    pub fn is_within_allowance(&self) -> bool {
        !self.amount.is_zero()
            && (1..=MAX_OFFLINE_PAYMENTS).contains(&self.counter)
            && self.slice_end().is_some_and(|end| end <= self.terms.amount)
    }

    /// Whether the owner signed this payment.
    ///
    /// Stateless: valid if the account has not rotated its key (`docs/KEY_ROTATION_PLAN.md` §4,
    /// problem 1). A node checks through the ledger with the `_in` form.
    pub fn verify_signature(&self, chain: &ChainDomain) -> bool {
        self.verify_signature_in(&crate::key_rotation::NotRotated, chain)
    }

    /// The same check as the ledger `keys` says: the key must be the one that may act for the account now.
    pub fn verify_signature_in(
        &self,
        keys: &dyn crate::key_rotation::AccountKeys,
        chain: &ChainDomain,
    ) -> bool {
        verify_owner_sig(keys, &self.terms, &self.payment_id(chain), &self.sig)
    }

    /// Two different payments from one allowance conflict when they share a counter or their
    /// slices overlap: the payer signed the same money twice.
    pub fn conflicts_with(&self, chain: &ChainDomain, other: &Self) -> bool {
        if self.payment_id(chain) == other.payment_id(chain) {
            return false;
        }
        slices_conflict(
            (self.counter, self.slice_start, self.amount),
            (other.counter, other.slice_start, other.amount),
        )
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(MAX_OFFLINE_PAYMENT_BYTES);
        self.terms.encode_into(&mut out);
        out.extend_from_slice(&self.counter.to_le_bytes());
        out.extend_from_slice(&self.slice_start.bits().to_le_bytes());
        out.extend_from_slice(&self.amount.bits().to_le_bytes());
        out.extend_from_slice(self.recipient.as_bytes());
        out.extend_from_slice(&self.made_unix.to_le_bytes());
        out.extend_from_slice(&(self.sig.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.sig);
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_OFFLINE_PAYMENT_BYTES {
            return None;
        }
        let mut pos = 0usize;
        let terms = OfflineAllowanceTerms::decode_at(bytes, &mut pos)?;
        let b = bytes.get(pos..pos + 62)?;
        pos += 62;
        let counter = u32::from_le_bytes(b[0..4].try_into().ok()?);
        let slice_start = Amount::from_bits(u64::from_le_bytes(b[4..12].try_into().ok()?));
        let amount = Amount::from_bits(u64::from_le_bytes(b[12..20].try_into().ok()?));
        let recipient = Address::from_bytes(b[20..52].try_into().ok()?);
        let made_unix = u64::from_le_bytes(b[52..60].try_into().ok()?);
        let sig_len = u16::from_le_bytes(b[60..62].try_into().ok()?) as usize;
        let sig = bytes.get(pos..pos + sig_len)?.to_vec();
        (pos + sig_len == bytes.len() && !sig.is_empty()).then_some(Self {
            terms,
            counter,
            slice_start,
            amount,
            recipient,
            made_unix,
            sig,
        })
    }

    /// `xcroffline1_<url-safe base64>`: about 7,400 characters, shown as a sequence of QR codes
    /// ([`crate::text_parts`]).
    pub fn to_text(&self) -> String {
        let mut s = String::from(OFFLINE_PAYMENT_PREFIX);
        s.push_str(&b64url_encode(&self.encode()));
        s
    }

    pub fn from_text(text: &str) -> Option<Self> {
        let body = text.trim().strip_prefix(OFFLINE_PAYMENT_PREFIX)?;
        Self::decode(&b64url_decode(body)?)
    }
}

/// What the owner signs for one offline payment.
pub fn offline_payment_digest(
    chain: &ChainDomain,
    allowance_id: &Hash32,
    counter: u32,
    slice_start: Amount,
    amount: Amount,
    recipient: &Address,
    made_unix: u64,
) -> Hash32 {
    chain_domain_hash(
        "XCR.OFFLINE.PAYMENT.V2",
        chain,
        &[
            allowance_id.as_bytes(),
            &counter.to_le_bytes(),
            &slice_start.bits().to_le_bytes(),
            &amount.bits().to_le_bytes(),
            recipient.as_bytes(),
            &made_unix.to_le_bytes(),
        ],
    )
}

/// `(counter, slice_start, amount)` of two different payments: do they conflict?
pub fn slices_conflict(a: (u32, Amount, Amount), b: (u32, Amount, Amount)) -> bool {
    if a.0 == b.0 {
        return true;
    }
    let (a_start, a_end) = (a.1.bits(), a.1.bits().saturating_add(a.2.bits()));
    let (b_start, b_end) = (b.1.bits(), b.1.bits().saturating_add(b.2.bits()));
    a_start < b_end && b_start < a_end
}

/// Signs the next payment from an allowance this wallet owns. The caller supplies the counter and
/// slice start from its own record of the allowance and must save the new position **before**
/// showing the payment, so a crash can never make the wallet sign the same slice twice.
#[allow(clippy::too_many_arguments)]
pub fn sign_offline_payment(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    terms: &OfflineAllowanceTerms,
    counter: u32,
    slice_start: Amount,
    amount: Amount,
    recipient: &Address,
    made_unix: u64,
) -> Result<OfflinePayment, &'static str> {
    let mut kp = crate::keys::pocket_keypair(master_seed);
    if kp.address() != terms.owner {
        return Err("this allowance belongs to another wallet");
    }
    let mut p = OfflinePayment {
        terms: *terms,
        counter,
        slice_start,
        amount,
        recipient: *recipient,
        made_unix,
        sig: Vec::new(),
    };
    if !p.is_within_allowance() {
        return Err("not enough left in this allowance");
    }
    p.sig = crate::keys::sign_self_contained(&mut kp, p.payment_id(chain).as_bytes());
    Ok(p)
}

/// Why a receiver's phone turns an offline payment down.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OfflineRefusal {
    /// The signature doesn't match the payer's key: forged or damaged.
    BadSignature,
    /// It pays someone else.
    NotForYou,
    /// Zero, past the end of the allowance, or a counter out of range.
    OutsideAllowance,
    /// The allowance is bigger than the network allows, so the network would refuse it.
    AllowanceTooLarge { cap: Amount },
    /// More than this phone accepts offline from one payment.
    AboveYourLimit { limit: Amount },
    /// The allowance's last day has passed.
    PayWindowClosed,
    /// This phone already holds this exact payment.
    AlreadyReceived,
    /// It overlaps a payment this phone already holds from the same allowance: the payer is
    /// trying to pay you twice with the same money.
    ConflictsWithEarlier,
}

impl OfflineRefusal {
    /// A sentence for the receiver.
    pub fn message(&self) -> String {
        match self {
            Self::BadSignature => {
                "The payer's signature doesn't check out. Don't accept it.".to_owned()
            }
            Self::NotForYou => "This payment is to a different wallet.".to_owned(),
            Self::OutsideAllowance => {
                "This payment is bigger than what's left in the payer's allowance.".to_owned()
            }
            Self::AllowanceTooLarge { cap } => format!(
                "The payer's allowance is over the network's limit of {}, so it can't be real.",
                cap.format_symbolic()
            ),
            Self::AboveYourLimit { limit } => format!(
                "You accept up to {} per offline payment. Ask the payer to pay online, or change \
                 your limit.",
                limit.format_symbolic()
            ),
            Self::PayWindowClosed => {
                "The payer's offline allowance has run out of time. Ask them to pay online."
                    .to_owned()
            }
            Self::AlreadyReceived => "You already have this payment.".to_owned(),
            Self::ConflictsWithEarlier => "This reuses money the same payer already gave you \
                 offline. Don't accept it."
                .to_owned(),
        }
    }
}

/// Everything a receiver can check with no network: the payer's signature, that it pays this
/// wallet, that it fits inside an allowance the network would accept, that the allowance is
/// still in its paying window, that it's within this phone's own offline limit, and that it
/// doesn't reuse money from a payment this phone already holds from the same allowance.
///
/// What it **can't** check is whether the allowance was funded on-chain, or whether the payer
/// already gave the same slice to someone else. The network pays every payment in full as long
/// as the payer funded the allowance and signed no more than it holds in total.
pub fn check_offline_payment(
    chain: &ChainDomain,
    p: &OfflinePayment,
    me: &Address,
    now_unix: u64,
    network_cap: Amount,
    my_limit: Option<Amount>,
    already_held: &[OfflinePayment],
) -> Result<(), OfflineRefusal> {
    if !p.verify_signature(chain) {
        return Err(OfflineRefusal::BadSignature);
    }
    if p.recipient != *me {
        return Err(OfflineRefusal::NotForYou);
    }
    if p.terms.amount > network_cap {
        return Err(OfflineRefusal::AllowanceTooLarge { cap: network_cap });
    }
    if !p.is_within_allowance() {
        return Err(OfflineRefusal::OutsideAllowance);
    }
    if let Some(limit) = my_limit
        && p.amount > limit
    {
        return Err(OfflineRefusal::AboveYourLimit { limit });
    }
    if now_unix
        > p.terms
            .pay_until_unix
            .saturating_add(OFFLINE_CLOCK_SLACK_SECS)
    {
        return Err(OfflineRefusal::PayWindowClosed);
    }
    let id = p.payment_id(chain);
    let aid = p.allowance_id(chain);
    for h in already_held.iter().filter(|h| h.allowance_id(chain) == aid) {
        if h.payment_id(chain) == id {
            return Err(OfflineRefusal::AlreadyReceived);
        }
        if p.conflicts_with(chain, h) {
            return Err(OfflineRefusal::ConflictsWithEarlier);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CAP: Amount = Amount::from_bits(100 * xcr_types::BITS_PER_CREDIT);

    fn credits(n: u64) -> Amount {
        Amount::from_credits(n).unwrap()
    }

    fn allowance(seed: &[u8; 32]) -> OfflineAllowanceTerms {
        let (terms, sig) = sign_allowance_open(
            &crate::TEST_CHAIN,
            seed,
            credits(20),
            2_000_000,
            Amount::from_bits(10),
            [7; 16],
        );
        assert!(verify_allowance_open(&crate::TEST_CHAIN, &terms, &sig));
        let mut other = terms;
        other.amount = credits(21);
        assert!(
            !verify_allowance_open(&crate::TEST_CHAIN, &other, &sig),
            "the id commits to the amount"
        );
        terms
    }

    #[test]
    fn payment_round_trips_and_verifies_offline() {
        let payer = [0x11; 32];
        let shop = crate::keys::pocket_keypair(&[0x22; 32]).address();
        let terms = allowance(&payer);
        let p = sign_offline_payment(
            &crate::TEST_CHAIN,
            &payer,
            &terms,
            1,
            Amount::ZERO,
            credits(5),
            &shop,
            1_999_000,
        )
        .unwrap();
        let text = p.to_text();
        assert!(text.starts_with(OFFLINE_PAYMENT_PREFIX));
        assert!(text.len() < 7_500, "{}", text.len());
        let back = OfflinePayment::from_text(&text).unwrap();
        assert_eq!(back, p);
        assert!(back.verify_signature(&crate::TEST_CHAIN));
        assert_eq!(
            check_offline_payment(&crate::TEST_CHAIN, &back, &shop, 1_999_100, CAP, None, &[]),
            Ok(())
        );

        // Any change in transit breaks the signature.
        let mut tampered = back.clone();
        tampered.amount = credits(6);
        assert_eq!(
            check_offline_payment(
                &crate::TEST_CHAIN,
                &tampered,
                &shop,
                1_999_100,
                CAP,
                None,
                &[]
            ),
            Err(OfflineRefusal::BadSignature)
        );
        let mut redirected = back.clone();
        redirected.recipient = Address::from_bytes([9; 32]);
        assert_eq!(
            check_offline_payment(
                &crate::TEST_CHAIN,
                &redirected,
                &redirected.recipient,
                1_999_100,
                CAP,
                None,
                &[]
            ),
            Err(OfflineRefusal::BadSignature)
        );
        let mut bigger = back.clone();
        bigger.terms.amount = credits(90);
        assert_eq!(
            check_offline_payment(
                &crate::TEST_CHAIN,
                &bigger,
                &shop,
                1_999_100,
                CAP,
                None,
                &[]
            ),
            Err(OfflineRefusal::BadSignature)
        );
    }

    #[test]
    fn receiver_checks_what_it_can_offline() {
        let payer = [0x11; 32];
        let me = crate::keys::pocket_keypair(&[0x22; 32]).address();
        let terms = allowance(&payer);
        let pay = |counter, start, amt| {
            sign_offline_payment(
                &crate::TEST_CHAIN,
                &payer,
                &terms,
                counter,
                credits(start),
                credits(amt),
                &me,
                1_999_000,
            )
            .unwrap()
        };
        let first = pay(1, 0, 5);
        let now = 1_999_100;
        assert_eq!(
            check_offline_payment(
                &crate::TEST_CHAIN,
                &first,
                &Address::from_bytes([3; 32]),
                now,
                CAP,
                None,
                &[]
            ),
            Err(OfflineRefusal::NotForYou)
        );
        assert_eq!(
            check_offline_payment(&crate::TEST_CHAIN, &first, &me, now, credits(10), None, &[]),
            Err(OfflineRefusal::AllowanceTooLarge { cap: credits(10) })
        );
        assert_eq!(
            check_offline_payment(
                &crate::TEST_CHAIN,
                &first,
                &me,
                now,
                CAP,
                Some(credits(4)),
                &[]
            ),
            Err(OfflineRefusal::AboveYourLimit { limit: credits(4) })
        );
        assert_eq!(
            check_offline_payment(
                &crate::TEST_CHAIN,
                &first,
                &me,
                2_000_000 + OFFLINE_CLOCK_SLACK_SECS + 1,
                CAP,
                None,
                &[]
            ),
            Err(OfflineRefusal::PayWindowClosed)
        );
        let held = vec![first.clone()];
        assert_eq!(
            check_offline_payment(&crate::TEST_CHAIN, &first, &me, now, CAP, None, &held),
            Err(OfflineRefusal::AlreadyReceived)
        );
        // The next slice is fine; reusing the first slice or its counter is not.
        assert_eq!(
            check_offline_payment(
                &crate::TEST_CHAIN,
                &pay(2, 5, 3),
                &me,
                now,
                CAP,
                None,
                &held
            ),
            Ok(())
        );
        assert_eq!(
            check_offline_payment(
                &crate::TEST_CHAIN,
                &pay(2, 4, 3),
                &me,
                now,
                CAP,
                None,
                &held
            ),
            Err(OfflineRefusal::ConflictsWithEarlier)
        );
        assert_eq!(
            check_offline_payment(
                &crate::TEST_CHAIN,
                &pay(1, 10, 3),
                &me,
                now,
                CAP,
                None,
                &held
            ),
            Err(OfflineRefusal::ConflictsWithEarlier)
        );
        // The wallet itself refuses to sign past the end of the allowance.
        assert!(
            sign_offline_payment(
                &crate::TEST_CHAIN,
                &payer,
                &terms,
                3,
                credits(18),
                credits(3),
                &me,
                0
            )
            .is_err()
        );
        assert!(
            sign_offline_payment(
                &crate::TEST_CHAIN,
                &payer,
                &terms,
                0,
                credits(0),
                credits(1),
                &me,
                0
            )
            .is_err()
        );
        assert!(
            sign_offline_payment(
                &crate::TEST_CHAIN,
                &[0x99; 32],
                &terms,
                1,
                credits(0),
                credits(1),
                &me,
                0
            )
            .is_err()
        );
    }

    #[test]
    fn conflicts_are_shared_counters_or_overlapping_slices() {
        let c = |n| Amount::from_bits(n);
        assert!(slices_conflict((1, c(0), c(5)), (1, c(10), c(5))));
        assert!(slices_conflict((1, c(0), c(5)), (2, c(4), c(5))));
        assert!(!slices_conflict((1, c(0), c(5)), (2, c(5), c(5))));
        assert!(!slices_conflict((3, c(10), c(1)), (2, c(0), c(10))));
    }
}
