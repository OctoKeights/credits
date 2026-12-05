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

//! **Family Pockets**: a child's or teen's wallet spends on its own key, within a cap and an end
//! date set by a parent, and asks the parent to approve anything larger.
//!
//! Built on limited keys ([`crate::limited_keys`]), which the network already enforces:
//!
//! 1. **Joining.** The child's app makes its own key and shows a join code
//!    ([`FamilyJoinCode`], `xcrfamilyjoin1_…`) with the key, a name and the child's own address.
//!    The child's key never leaves the child's device.
//! 2. **Setting up.** The parent's app signs a limited key grant for the child's key
//!    ([`issue_family_grant`]): the cap is the most the child may spend on its own, in total,
//!    network fees included; the end date is when it stops. The money stays in the parent's
//!    wallet until the child spends it. The grant is public (`xcrlimitkey1_…` without a secret),
//!    and the child's app imports it.
//! 3. **Spending.** The child pays anyone with its own key ([`sign_family_spend`]). The network
//!    refuses anything past the cap or the end date.
//! 4. **Changing the cap or end date.** The parent signs a change ([`sign_limited_key_adjust`],
//!    sent as `AdjustLimitedKey`): the child keeps the same key, nothing to re-share. Each change
//!    names a higher version, so an old one can't be replayed.
//! 5. **Anything larger.** The child signs a request ([`FamilyAsk`], `xcrfamilyask1_…`) and the
//!    parent approves it by paying from the parent's own wallet. Both sign: the child's key the
//!    request, the parent's key the payment.
//! 6. **Seeing the spending.** The network keeps each limited key's latest payments, so the
//!    parent's app lists what the child spent, where, and when (`GetFamilyPocket`).
//! 7. **Ending it.** The parent revokes the key (the limited key revoke). Nothing more can be
//!    spent, at once.
//!
//! A child's key is a hybrid Schnorr + ML-DSA-65 key like every account key, so a Family Pocket
//! is quantum-safe from the start.

use xcr_crypto::{Keypair, PublicKey, Signature, domain_hash};
use xcr_types::ChainDomain;
use xcr_types::{Address, Amount, Hash32};

use crate::hex::{hex_decode, hex_encode};
pub use crate::limited_keys::{
    LimitedKeyAdjustment, limited_key_adjust_digest, sign_limited_key_adjust,
    verify_limited_key_adjust_sig,
};
use crate::limited_keys::{LimitedKeyGrant, limited_key_spend_digest};
use crate::wallet_keys::{ACCOUNT_SCHEME, sign_self_contained};

/// Longest name in a join code, in bytes.
pub const MAX_FAMILY_NAME_BYTES: usize = 32;
/// Longest note on a request to a parent, in bytes.
pub const MAX_ASK_NOTE_BYTES: usize = 80;

/// The child's Family Pocket key: rebuilt from the child's wallet seed and 32 bytes of
/// randomness the child's device keeps. Holds no secret itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChildKey {
    pub entropy: [u8; 32],
}

impl ChildKey {
    /// A new key for this device.
    pub fn create() -> Self {
        Self {
            entropy: xcr_crypto::os_random_32(),
        }
    }

    pub fn keypair(&self, child_seed: &[u8; 32]) -> Keypair {
        Keypair::from_seed(
            ACCOUNT_SCHEME,
            domain_hash("XCR.FAMILY.CHILD_KEY.V1", &[child_seed, &self.entropy]).0,
        )
    }

    pub fn public_key(&self, child_seed: &[u8; 32]) -> PublicKey {
        self.keypair(child_seed).public_key()
    }
}

/// A short code to compare on both phones before setting up, so the parent knows the join code
/// came from the child: four groups of four characters.
pub fn key_fingerprint(key: &PublicKey) -> String {
    let h = domain_hash(
        "XCR.FAMILY.FINGERPRINT.V1",
        &[&[key.scheme as u8], key.merkle_root.as_bytes()],
    );
    let hex = h.to_hex().to_uppercase();
    [&hex[0..4], &hex[4..8], &hex[8..12], &hex[12..16]].join("-")
}

/// What the child's app shows the parent: the child's name, Family Pocket key and own address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FamilyJoinCode {
    pub name: String,
    pub child_key: PublicKey,
    pub child_address: Address,
}

impl FamilyJoinCode {
    pub const PREFIX: &'static str = "xcrfamilyjoin1_";

    pub fn to_code(&self) -> String {
        let mut out = Vec::with_capacity(1 + self.name.len() + 33 + 32);
        out.push(self.name.len() as u8);
        out.extend_from_slice(self.name.as_bytes());
        out.push(self.child_key.scheme as u8);
        out.extend_from_slice(self.child_key.merkle_root.as_bytes());
        out.extend_from_slice(self.child_address.as_bytes());
        format!("{}{}", Self::PREFIX, hex_encode(&out))
    }

    pub fn parse(code: &str) -> Option<Self> {
        let raw = hex_decode(code.trim().strip_prefix(Self::PREFIX)?)?;
        let n = *raw.first()? as usize;
        if n > MAX_FAMILY_NAME_BYTES || raw.len() != 1 + n + 33 + 32 {
            return None;
        }
        let name = std::str::from_utf8(&raw[1..1 + n]).ok()?.to_owned();
        let scheme = xcr_crypto::SignatureScheme::from_u8(raw[1 + n])?;
        if scheme != ACCOUNT_SCHEME {
            return None;
        }
        let root = Hash32::from_bytes(raw[2 + n..34 + n].try_into().ok()?);
        let child_address = Address::from_bytes(raw[34 + n..].try_into().ok()?);
        Some(Self {
            name,
            child_key: PublicKey {
                scheme,
                merkle_root: root,
            },
            child_address,
        })
    }
}

/// Cuts `name` to [`MAX_FAMILY_NAME_BYTES`] on a character boundary.
pub fn clip_name(name: &str, max: usize) -> String {
    let mut out = String::new();
    for c in name.trim().chars() {
        if out.len() + c.len_utf8() > max {
            break;
        }
        out.push(c);
    }
    out
}

/// The parent signs a limited key for the child's key: any recipient, up to `cap` in total
/// (fees included), until `expiry_unix`. The returned grant holds no secret.
pub fn issue_family_grant(
    chain: &ChainDomain,
    parent_seed: &[u8; 32],
    child_key: &PublicKey,
    cap: Amount,
    expiry_unix: u64,
    entropy: [u8; 32],
) -> Result<LimitedKeyGrant, &'static str> {
    if cap.is_zero() {
        return Err("the cap must be more than zero");
    }
    let mut owner_kp = crate::wallet_keys::pocket_keypair(parent_seed);
    let owner = owner_kp.address();
    let owner_pubkey = owner_kp.public_key();
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&domain_hash("XCR.FAMILY.GRANT_SALT.V1", &[&entropy]).0[..16]);
    let session_id = LimitedKeyGrant::compute_id(
        chain,
        &owner,
        &owner_pubkey,
        child_key,
        cap,
        None,
        expiry_unix,
        &salt,
    );
    let owner_sig65 = sign_self_contained(&mut owner_kp, session_id.as_bytes());
    Ok(LimitedKeyGrant {
        session_id,
        owner,
        owner_pubkey,
        session_pubkey: *child_key,
        max_spend: cap,
        allowed_recipient: None,
        expiry_unix,
        salt,
        owner_sig65,
        session_secret: None,
    })
}

/// The child signs a payment from the Family Pocket. Returns `(spend_id, signature)` for
/// `ExecuteLimitedKey`.
pub fn sign_family_spend(
    chain: &ChainDomain,
    child_seed: &[u8; 32],
    key: &ChildKey,
    grant: &LimitedKeyGrant,
    recipient: Address,
    amount: Amount,
    spend_salt: [u8; 16],
) -> Result<(Hash32, Vec<u8>), &'static str> {
    let mut kp = key.keypair(child_seed);
    if kp.public_key() != grant.session_pubkey {
        return Err("this Family Pocket belongs to another key");
    }
    let spend_id =
        limited_key_spend_digest(chain, &grant.session_id, &recipient, amount, &spend_salt);
    let sig = sign_self_contained(&mut kp, spend_id.as_bytes());
    Ok((spend_id, sig))
}

/// Longest recipient text in a request: a private `address/private:` address fits.
pub const MAX_ASK_RECIPIENT_BYTES: usize = 4_096;

/// A child's signed request for the parent to pay something larger than the Family Pocket
/// allows. `recipient` is what the child typed (an @handle, an `address:` address or a private
/// `address/private:` address); the parent's app pays it the way it pays anyone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FamilyAsk {
    pub session_id: Hash32,
    pub recipient: String,
    pub amount: Amount,
    pub note: String,
    pub salt: [u8; 16],
    pub sig: Vec<u8>,
}

impl FamilyAsk {
    pub const PREFIX: &'static str = "xcrfamilyask1_";

    /// The request's id: what the child's key signs, and what the parent's app remembers so it
    /// never pays the same request twice.
    pub fn digest(
        session_id: &Hash32,
        recipient: &str,
        amount: Amount,
        note: &str,
        salt: &[u8; 16],
    ) -> Hash32 {
        domain_hash(
            "XCR.FAMILY.ASK.V1",
            &[
                session_id.as_bytes(),
                &(recipient.len() as u16).to_le_bytes(),
                recipient.as_bytes(),
                &amount.bits().to_le_bytes(),
                &[note.len() as u8],
                note.as_bytes(),
                salt,
            ],
        )
    }

    pub fn id(&self) -> Hash32 {
        Self::digest(
            &self.session_id,
            &self.recipient,
            self.amount,
            &self.note,
            &self.salt,
        )
    }

    /// The child signs a request.
    pub fn sign(
        child_seed: &[u8; 32],
        key: &ChildKey,
        session_id: Hash32,
        recipient: &str,
        amount: Amount,
        note: &str,
        salt: [u8; 16],
    ) -> Result<Self, &'static str> {
        let recipient = recipient.trim();
        if amount.is_zero() {
            return Err("ask for more than zero");
        }
        if recipient.is_empty() || recipient.len() > MAX_ASK_RECIPIENT_BYTES {
            return Err("say who the payment is for");
        }
        let note = clip_name(note, MAX_ASK_NOTE_BYTES);
        let id = Self::digest(&session_id, recipient, amount, &note, &salt);
        let mut kp = key.keypair(child_seed);
        let sig = sign_self_contained(&mut kp, id.as_bytes());
        Ok(Self {
            session_id,
            recipient: recipient.to_owned(),
            amount,
            note,
            salt,
            sig,
        })
    }

    /// True if the request was signed by the Family Pocket key `child_key`.
    pub fn verify(&self, child_key: &PublicKey) -> bool {
        Signature::from_bytes(&self.sig).is_some_and(|s| child_key.verify(self.id().as_bytes(), &s))
    }

    pub fn to_code(&self) -> String {
        let mut out = Vec::with_capacity(
            32 + 2 + self.recipient.len() + 8 + 1 + self.note.len() + 16 + 2 + self.sig.len(),
        );
        out.extend_from_slice(self.session_id.as_bytes());
        out.extend_from_slice(&(self.recipient.len() as u16).to_le_bytes());
        out.extend_from_slice(self.recipient.as_bytes());
        out.extend_from_slice(&self.amount.bits().to_le_bytes());
        out.push(self.note.len() as u8);
        out.extend_from_slice(self.note.as_bytes());
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&(self.sig.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.sig);
        format!("{}{}", Self::PREFIX, hex_encode(&out))
    }

    pub fn parse(code: &str) -> Option<Self> {
        let raw = hex_decode(code.trim().strip_prefix(Self::PREFIX)?)?;
        let session_id = Hash32::from_bytes(raw.get(0..32)?.try_into().ok()?);
        let r_len = u16::from_le_bytes(raw.get(32..34)?.try_into().ok()?) as usize;
        if r_len == 0 || r_len > MAX_ASK_RECIPIENT_BYTES {
            return None;
        }
        let recipient = std::str::from_utf8(raw.get(34..34 + r_len)?)
            .ok()?
            .to_owned();
        let mut pos = 34 + r_len;
        let amount = Amount::from_bits(u64::from_le_bytes(raw.get(pos..pos + 8)?.try_into().ok()?));
        pos += 8;
        let n = *raw.get(pos)? as usize;
        pos += 1;
        if n > MAX_ASK_NOTE_BYTES {
            return None;
        }
        let note = std::str::from_utf8(raw.get(pos..pos + n)?).ok()?.to_owned();
        pos += n;
        let salt: [u8; 16] = raw.get(pos..pos + 16)?.try_into().ok()?;
        pos += 16;
        let sig_len = u16::from_le_bytes(raw.get(pos..pos + 2)?.try_into().ok()?) as usize;
        pos += 2;
        if sig_len > xcr_crypto::HYBRID_SIGNATURE_WITH_KEY_BYTES {
            return None;
        }
        let sig = raw.get(pos..pos + sig_len)?.to_vec();
        if pos + sig_len != raw.len() || amount.is_zero() {
            return None;
        }
        Some(Self {
            session_id,
            recipient,
            amount,
            note,
            salt,
            sig,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xcr(n: u64) -> Amount {
        Amount::from_credits(n).unwrap()
    }

    #[test]
    fn join_grant_spend_and_ask_fit_together() {
        let parent = [0x71; 32];
        let child = [0x72; 32];
        let key = ChildKey::create();
        let child_pk = key.public_key(&child);
        let child_addr = crate::wallet_keys::pocket_keypair(&child).address();

        let join = FamilyJoinCode {
            name: clip_name(
                "  Maya the very long named child of the family ",
                MAX_FAMILY_NAME_BYTES,
            ),
            child_key: child_pk,
            child_address: child_addr,
        };
        assert!(join.name.len() <= MAX_FAMILY_NAME_BYTES);
        let parsed = FamilyJoinCode::parse(&join.to_code()).unwrap();
        assert_eq!(parsed, join);
        assert_eq!(
            key_fingerprint(&parsed.child_key),
            key_fingerprint(&child_pk)
        );
        assert_eq!(key_fingerprint(&child_pk).len(), 19);

        let grant = issue_family_grant(
            &crate::TEST_CHAIN,
            &parent,
            &parsed.child_key,
            xcr(20),
            1_900_000_000,
            [3; 32],
        )
        .unwrap();
        assert!(grant.verify_grant(&crate::TEST_CHAIN));
        let public = LimitedKeyGrant::from_uri(&crate::TEST_CHAIN, &grant.to_uri()).unwrap();
        assert_eq!(public.session_pubkey, child_pk);
        assert!(public.session_secret.is_none());

        let shop = Address::from_bytes([9; 32]);
        let (spend_id, sig) = sign_family_spend(
            &crate::TEST_CHAIN,
            &child,
            &key,
            &public,
            shop,
            xcr(2),
            [1; 16],
        )
        .unwrap();
        assert!(child_pk.verify(spend_id.as_bytes(), &Signature::from_bytes(&sig).unwrap()));
        // Another device's key can't spend from this pocket.
        assert!(
            sign_family_spend(
                &crate::TEST_CHAIN,
                &child,
                &ChildKey::create(),
                &public,
                shop,
                xcr(2),
                [1; 16]
            )
            .is_err()
        );

        let adj = sign_limited_key_adjust(
            &crate::TEST_CHAIN,
            &parent,
            &public,
            1,
            xcr(30),
            1_900_086_400,
        );
        assert!(verify_limited_key_adjust_sig(
            &public,
            &adj.owner_pubkey,
            &adj.tx_id,
            &adj.sig
        ));
        // The child can't raise its own cap.
        let forged = sign_limited_key_adjust(
            &crate::TEST_CHAIN,
            &child,
            &public,
            1,
            xcr(1_000),
            1_900_086_400,
        );
        assert!(!verify_limited_key_adjust_sig(
            &public,
            &forged.owner_pubkey,
            &forged.tx_id,
            &forged.sig
        ));

        let ask = FamilyAsk::sign(
            &child,
            &key,
            public.session_id,
            "@bikeshop",
            xcr(45),
            "Bike helmet",
            [4; 16],
        )
        .unwrap();
        let back = FamilyAsk::parse(&ask.to_code()).unwrap();
        assert_eq!(back, ask);
        assert!(back.verify(&child_pk));
        let mut tampered = back.clone();
        tampered.amount = xcr(450);
        assert!(!tampered.verify(&child_pk));
    }

    #[test]
    fn bad_codes_are_refused() {
        assert!(FamilyJoinCode::parse("xcrfamilyjoin1_zz").is_none());
        assert!(FamilyJoinCode::parse("xcrlimitkey1_00").is_none());
        assert!(FamilyAsk::parse("xcrfamilyask1_00").is_none());
        // A Schnorr-only key isn't accepted for a Family Pocket.
        let join = FamilyJoinCode {
            name: "A".into(),
            child_key: PublicKey {
                scheme: xcr_crypto::SignatureScheme::PocketSchnorr25519,
                merkle_root: Hash32([1; 32]),
            },
            child_address: Address::from_bytes([2; 32]),
        };
        assert!(FamilyJoinCode::parse(&join.to_code()).is_none());
    }
}
