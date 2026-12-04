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

//! **Limited keys (`xcrlimitkey1_`) and covered fees.**
//!
//! 1. **Limited keys:** give an app, a script or an agent its own signing key (`session_pubkey`)
//!    with a spending cap, one allowed recipient and an expiry, all enforced by consensus
//!    (`max_spend`, `allowed_recipient`, `expiry_unix`). Your Pocket key never reaches the app,
//!    and you can revoke the limited key in one round trip. Unless someone covers it, each
//!    payment's network fee counts toward the cap too, so the key can never cost the owner
//!    more than `max_spend`.
//! 2. **Covered fees:** a merchant or onboarding helper co-signs and pays the `0.0005 XCR`
//!    network fee, so a new user can pay without holding XCR for fees. Wallets use this through
//!    `checkout::FeeCoverRequest`.

use xcr_crypto::{Keypair, PublicKey, Signature, SignatureScheme, chain_domain_hash, domain_hash};
use xcr_types::{Address, Amount, ChainDomain, Hash32};

use xcr_codec::hex::{hex_decode, hex_encode};

/// Owner-signed delegation grant bundled with the ephemeral `session_secret` (`xcrlimitkey1_<hex>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LimitedKeyGrant {
    pub session_id: Hash32,
    pub owner: Address,
    pub owner_pubkey: PublicKey,
    pub session_pubkey: PublicKey,
    pub max_spend: Amount,
    pub allowed_recipient: Option<Address>,
    pub expiry_unix: u64,
    pub salt: [u8; 16],
    pub owner_sig65: Vec<u8>,
    /// Optional 32-byte session secret included when exporting `xcrlimitkey1_` to the authorized app.
    pub session_secret: Option<[u8; 32]>,
}

impl LimitedKeyGrant {
    pub const PREFIX: &'static str = "xcrlimitkey1_";

    #[allow(clippy::too_many_arguments)]
    pub fn compute_id(
        chain: &ChainDomain,
        owner: &Address,
        owner_pubkey: &PublicKey,
        session_pubkey: &PublicKey,
        max_spend: Amount,
        allowed_recipient: Option<&Address>,
        expiry_unix: u64,
        salt: &[u8; 16],
    ) -> Hash32 {
        let mut rcpt_buf = [0u8; 33];
        if let Some(r) = allowed_recipient {
            rcpt_buf[0] = 1;
            rcpt_buf[1..33].copy_from_slice(r.as_bytes());
        }
        chain_domain_hash(
            "XCR.LIMITED_KEY.GRANT_ID.V2",
            chain,
            &[
                owner.as_bytes(),
                &[owner_pubkey.scheme as u8],
                owner_pubkey.merkle_root.as_bytes(),
                &[session_pubkey.scheme as u8],
                session_pubkey.merkle_root.as_bytes(),
                &max_spend.bits().to_le_bytes(),
                &rcpt_buf,
                &expiry_unix.to_le_bytes(),
                salt,
            ],
        )
    }

    /// Mints and owner-signs a fresh `LimitedKeyGrant` bounded by `max_spend` and `expiry_unix`.
    pub fn issue(
        chain: &ChainDomain,
        owner_master_seed: &[u8; 32],
        max_spend: Amount,
        allowed_recipient: Option<Address>,
        expiry_unix: u64,
        entropy: [u8; 32],
    ) -> Result<Self, &'static str> {
        if max_spend.is_zero() {
            return Err("limited key max_spend must be > 0");
        }
        let mut owner_kp = crate::keys::pocket_keypair(owner_master_seed);
        let owner = owner_kp.address();
        let owner_pubkey = owner_kp.public_key();

        let session_secret =
            domain_hash("XCR.LIMITED_KEY.EPH_SK.V1", &[&entropy, owner.as_bytes()]).0;
        let session_kp = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, session_secret);
        let session_pubkey = session_kp.public_key();

        // The salt is published in the grant, so derive it independently instead of exposing
        // half of the entropy that the session secret key is derived from.
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&domain_hash("XCR.LIMITED_KEY.SALT.V1", &[&entropy]).0[..16]);

        let session_id = Self::compute_id(
            chain,
            &owner,
            &owner_pubkey,
            &session_pubkey,
            max_spend,
            allowed_recipient.as_ref(),
            expiry_unix,
            &salt,
        );
        let sig_vec = crate::keys::sign_self_contained(&mut owner_kp, session_id.as_bytes());
        let owner_sig65 = sig_vec;
        Ok(Self {
            session_id,
            owner,
            owner_pubkey,
            session_pubkey,
            max_spend,
            allowed_recipient,
            expiry_unix,
            salt,
            owner_sig65,
            session_secret: Some(session_secret),
        })
    }

    /// Public-only certificate stripped of `session_secret` for network transmission.
    pub fn public_grant(&self) -> Self {
        let mut c = self.clone();
        c.session_secret = None;
        c
    }

    /// Verifies owner authorization over `session_id`.
    ///
    ///
    ///
    /// Stateless: valid if the account has not rotated its key (`docs/KEY_ROTATION_PLAN.md` §4,
    /// problem 1). A node checks through the ledger with the `_in` form.
    pub fn verify_grant(&self, chain: &ChainDomain) -> bool {
        self.verify_grant_in(&crate::key_rotation::NotRotated, chain)
    }

    /// The same check as the ledger `keys` says: the key must be the one that may act for the account now.
    pub fn verify_grant_in(
        &self,
        keys: &dyn crate::key_rotation::AccountKeys,
        chain: &ChainDomain,
    ) -> bool {
        if self.max_spend.is_zero()
            || !crate::key_rotation::may_act(keys, &self.owner, &self.owner_pubkey)
        {
            return false;
        }
        let expected = Self::compute_id(
            chain,
            &self.owner,
            &self.owner_pubkey,
            &self.session_pubkey,
            self.max_spend,
            self.allowed_recipient.as_ref(),
            self.expiry_unix,
            &self.salt,
        );
        if expected != self.session_id {
            return false;
        }
        let Some(sig) = Signature::from_bytes(&self.owner_sig65) else {
            return false;
        };
        self.owner_pubkey.verify(self.session_id.as_bytes(), &sig)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(264);
        out.extend_from_slice(self.session_id.as_bytes());
        out.extend_from_slice(self.owner.as_bytes());
        out.push(self.owner_pubkey.scheme as u8);
        out.extend_from_slice(self.owner_pubkey.merkle_root.as_bytes());
        out.push(self.session_pubkey.scheme as u8);
        out.extend_from_slice(self.session_pubkey.merkle_root.as_bytes());
        out.extend_from_slice(&self.max_spend.bits().to_le_bytes());
        match self.allowed_recipient {
            Some(r) => {
                out.push(1);
                out.extend_from_slice(r.as_bytes());
            }
            None => out.push(0),
        }
        out.extend_from_slice(&self.expiry_unix.to_le_bytes());
        out.extend_from_slice(&self.salt);
        // Length-prefixed: 65 bytes for Schnorr owners, up to 5,359 for hybrid owners.
        out.extend_from_slice(&(self.owner_sig65.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.owner_sig65);
        match self.session_secret {
            Some(sk) => {
                out.push(1);
                out.extend_from_slice(&sk);
            }
            None => out.push(0),
        }
        out
    }

    /// Stateless: valid if the account has not rotated its key (`docs/KEY_ROTATION_PLAN.md` §4,
    /// problem 1). A node checks through the ledger with the `_in` form.
    pub fn from_bytes(chain: &ChainDomain, raw: &[u8]) -> Option<Self> {
        Self::from_bytes_in(&crate::key_rotation::NotRotated, chain, raw)
    }

    /// [`Self::from_bytes`], checking the owner's key as the ledger `keys` says.
    pub fn from_bytes_in(
        keys: &dyn crate::key_rotation::AccountKeys,
        chain: &ChainDomain,
        raw: &[u8],
    ) -> Option<Self> {
        if raw.len() < 32 + 32 + 33 + 33 + 8 + 1 + 8 + 16 + 2 + 65 + 1 {
            return None;
        }
        let session_id = Hash32::from_bytes(raw[0..32].try_into().ok()?);
        let owner = Address::from_bytes(raw[32..64].try_into().ok()?);
        let o_scheme = SignatureScheme::from_u8(raw[64])?;
        let o_root = Hash32::from_bytes(raw[65..97].try_into().ok()?);
        let s_scheme = SignatureScheme::from_u8(raw[97])?;
        let s_root = Hash32::from_bytes(raw[98..130].try_into().ok()?);
        let max_spend = Amount::from_bits(u64::from_le_bytes(raw[130..138].try_into().ok()?));
        let mut pos = 138usize;
        let has_rcpt = *raw.get(pos)?;
        pos += 1;
        let allowed_recipient = if has_rcpt == 1 {
            let a = Address::from_bytes(raw.get(pos..pos + 32)?.try_into().ok()?);
            pos += 32;
            Some(a)
        } else if has_rcpt == 0 {
            None
        } else {
            return None;
        };
        let expiry_unix = u64::from_le_bytes(raw.get(pos..pos + 8)?.try_into().ok()?);
        pos += 8;
        let salt: [u8; 16] = raw.get(pos..pos + 16)?.try_into().ok()?;
        pos += 16;
        let sig_len = u16::from_le_bytes(raw.get(pos..pos + 2)?.try_into().ok()?) as usize;
        pos += 2;
        if sig_len > xcr_crypto::HYBRID_SIGNATURE_WITH_KEY_BYTES {
            return None;
        }
        let owner_sig65 = raw.get(pos..pos + sig_len)?.to_vec();
        pos += sig_len;
        let has_sk = *raw.get(pos)?;
        pos += 1;
        let session_secret = if has_sk == 1 {
            let sk: [u8; 32] = raw.get(pos..pos + 32)?.try_into().ok()?;
            pos += 32;
            Some(sk)
        } else if has_sk == 0 {
            None
        } else {
            return None;
        };
        if pos != raw.len() {
            return None;
        }
        let g = Self {
            session_id,
            owner,
            owner_pubkey: PublicKey {
                scheme: o_scheme,
                merkle_root: o_root,
            },
            session_pubkey: PublicKey {
                scheme: s_scheme,
                merkle_root: s_root,
            },
            max_spend,
            allowed_recipient,
            expiry_unix,
            salt,
            owner_sig65,
            session_secret,
        };
        g.verify_grant_in(keys, chain).then_some(g)
    }

    pub fn to_uri(&self) -> String {
        format!("{}{}", Self::PREFIX, hex_encode(&self.to_bytes()))
    }

    pub fn from_uri(chain: &ChainDomain, uri: &str) -> Option<Self> {
        let hex_part = uri.trim().strip_prefix(Self::PREFIX)?;
        Self::from_bytes(chain, &hex_decode(hex_part)?)
    }

    /// Signs a spend order using ONLY the delegated `session_secret` (master seed not required!).
    pub fn sign_session_spend(
        &self,
        chain: &ChainDomain,
        recipient: Address,
        amount: Amount,
        spend_salt: [u8; 16],
    ) -> Result<(Hash32, Vec<u8>), &'static str> {
        let Some(sk) = self.session_secret else {
            return Err("LimitedKeyGrant does not contain private session_secret");
        };
        if let Some(allowed) = self.allowed_recipient
            && allowed != recipient
        {
            return Err("recipient violates limited key allowed_recipient policy");
        }
        let mut kp = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, sk);
        if kp.public_key() != self.session_pubkey {
            return Err("session_secret does not match session_pubkey");
        }
        let spend_id =
            limited_key_spend_digest(chain, &self.session_id, &recipient, amount, &spend_salt);
        let sig_vec = crate::keys::sign_self_contained(&mut kp, spend_id.as_bytes());
        let sig65 = sig_vec;
        Ok((spend_id, sig65))
    }
}

pub fn limited_key_spend_digest(
    chain: &ChainDomain,
    session_id: &Hash32,
    recipient: &Address,
    amount: Amount,
    spend_salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.LIMITED_KEY.SPEND.V2",
        chain,
        &[
            session_id.as_bytes(),
            recipient.as_bytes(),
            &amount.bits().to_le_bytes(),
            spend_salt,
        ],
    )
}

pub fn limited_key_revoke_digest(chain: &ChainDomain, session_id: &Hash32) -> Hash32 {
    chain_domain_hash("XCR.LIMITED_KEY.REVOKE.V2", chain, &[session_id.as_bytes()])
}

/// Digest signed by whoever covers the `fee` for `spend_id`.
pub fn covered_fee_digest(chain: &ChainDomain, spend_id: &Hash32, fee: Amount) -> Hash32 {
    chain_domain_hash(
        "XCR.COVERED_FEE.V2",
        chain,
        &[spend_id.as_bytes(), &fee.bits().to_le_bytes()],
    )
}

pub fn sign_covered_fee(
    chain: &ChainDomain,
    sponsor_master_seed: &[u8; 32],
    spend_id: &Hash32,
    fee: Amount,
) -> (Address, PublicKey, Vec<u8>) {
    let mut kp = crate::keys::pocket_keypair(sponsor_master_seed);
    let msg = covered_fee_digest(chain, spend_id, fee);
    let sig_vec = crate::keys::sign_self_contained(&mut kp, msg.as_bytes());
    let sig65 = sig_vec;
    (kp.address(), kp.public_key(), sig65)
}

pub fn sign_limited_key_revoke(
    chain: &ChainDomain,
    owner_master_seed: &[u8; 32],
    session_id: &Hash32,
) -> (Address, PublicKey, Vec<u8>) {
    let mut kp = crate::keys::pocket_keypair(owner_master_seed);
    let msg = limited_key_revoke_digest(chain, session_id);
    let sig_vec = crate::keys::sign_self_contained(&mut kp, msg.as_bytes());
    let sig65 = sig_vec;
    (kp.address(), kp.public_key(), sig65)
}

/// What the owner signs to change a limited key's cap and end date. Also the change's id.
pub fn limited_key_adjust_digest(
    chain: &ChainDomain,
    session_id: &Hash32,
    version: u32,
    max_spend: Amount,
    expiry_unix: u64,
) -> Hash32 {
    chain_domain_hash(
        "XCR.LIMITED_KEY.ADJUST.V2",
        chain,
        &[
            session_id.as_bytes(),
            &version.to_le_bytes(),
            &max_spend.bits().to_le_bytes(),
            &expiry_unix.to_le_bytes(),
        ],
    )
}

/// An owner's signed change to a limited key's cap and end date.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LimitedKeyAdjustment {
    pub tx_id: Hash32,
    pub owner_pubkey: PublicKey,
    pub sig: Vec<u8>,
}

/// Signs a change to `grant`'s cap and end date with the owner's account key.
pub fn sign_limited_key_adjust(
    chain: &ChainDomain,
    owner_seed: &[u8; 32],
    grant: &LimitedKeyGrant,
    version: u32,
    max_spend: Amount,
    expiry_unix: u64,
) -> LimitedKeyAdjustment {
    let mut kp = crate::keys::pocket_keypair(owner_seed);
    let tx_id =
        limited_key_adjust_digest(chain, &grant.session_id, version, max_spend, expiry_unix);
    let sig = crate::keys::sign_self_contained(&mut kp, tx_id.as_bytes());
    LimitedKeyAdjustment {
        tx_id,
        owner_pubkey: kp.public_key(),
        sig,
    }
}

/// Checks a change's signature: it must come from the key's owner.
///
/// Stateless: valid if the account has not rotated its key (`docs/KEY_ROTATION_PLAN.md` §4,
/// problem 1). A node checks through the ledger with the `_in` form.
pub fn verify_limited_key_adjust_sig(
    grant: &LimitedKeyGrant,
    owner_pubkey: &PublicKey,
    tx_id: &Hash32,
    sig: &[u8],
) -> bool {
    verify_limited_key_adjust_sig_in(
        &crate::key_rotation::NotRotated,
        grant,
        owner_pubkey,
        tx_id,
        sig,
    )
}

/// The same check as the ledger `keys` says: the key must be the one that may act for the account now.
pub fn verify_limited_key_adjust_sig_in(
    keys: &dyn crate::key_rotation::AccountKeys,
    grant: &LimitedKeyGrant,
    owner_pubkey: &PublicKey,
    tx_id: &Hash32,
    sig: &[u8],
) -> bool {
    crate::key_rotation::may_act(keys, &grant.owner, owner_pubkey)
        && Signature::from_bytes(sig).is_some_and(|s| owner_pubkey.verify(tx_id.as_bytes(), &s))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoped_limited_key_enforces_recipient_and_supports_covered_fees() {
        let alice = [0x41; 32];
        let merchant = [0x52; 32];
        let game_server = Address::from_bytes([0x88; 32]);
        let wrong_dest = Address::from_bytes([0x99; 32]);

        let grant = LimitedKeyGrant::issue(
            &crate::TEST_CHAIN,
            &alice,
            Amount::from_credits(5).unwrap(),
            Some(game_server),
            1_900_000_000,
            [7u8; 32],
        )
        .unwrap();
        let parsed = LimitedKeyGrant::from_uri(&crate::TEST_CHAIN, &grant.to_uri()).unwrap();
        assert_eq!(parsed, grant);

        // App can sign for allowed `game_server`, but NOT `wrong_dest`!
        assert!(
            parsed
                .sign_session_spend(
                    &crate::TEST_CHAIN,
                    wrong_dest,
                    Amount::from_chips(50).unwrap(),
                    [1u8; 16]
                )
                .is_err()
        );
        let (spend_id, sp_sig) = parsed
            .sign_session_spend(
                &crate::TEST_CHAIN,
                game_server,
                Amount::from_chips(50).unwrap(),
                [1u8; 16],
            )
            .unwrap();
        assert!(parsed.session_pubkey.verify(
            spend_id.as_bytes(),
            &Signature::from_bytes(&sp_sig).unwrap()
        ));

        // The covered-fee signature verifies:
        let fee = Amount::from_bits(500);
        let (_, sponsor_pk, sponsor_sig) =
            sign_covered_fee(&crate::TEST_CHAIN, &merchant, &spend_id, fee);
        assert!(sponsor_pk.verify(
            covered_fee_digest(&crate::TEST_CHAIN, &spend_id, fee).as_bytes(),
            &Signature::from_bytes(&sponsor_sig).unwrap()
        ));
    }
}
