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

//! **Held payments, drops and burn receipts.**
//!
//! 1. **`HeldPayment`:** holds `XCR` on-chain for a `recipient_address` that may not be
//!    registered yet. If nobody claims it, the network returns it to the sender at the first
//!    epoch seal at or after `expiry_unix`; nobody has to ask. Claiming
//!    creates and funds the recipient's `Spending Pocket` in one round trip.
//! 2. **Drop (`xcrdrop1_`):** funds `N` (`1..=100`) equal shares. The secret in the link
//!    derives a claim keypair; the drop commits to its public key, and each claim is that key's
//!    signature over (drop, claimant, chain), so a claim seen in transit cannot be redirected.
//!    One claim per Pocket, none after expiry; after expiry only the creator's signed reclaim
//!    takes back the unclaimed shares.
//! 3. **`BurnReceipt`:** burns `XCR` or a token's supply on-chain, with a fixed `burn_memo` and a
//!    receipt id anyone can check.

use xcr_crypto::{Keypair, PublicKey, Signature, chain_domain_hash, domain_hash};
use xcr_types::{Address, Amount, ChainDomain, Hash32};

use xcr_codec::hex::{hex_decode_array, hex_encode_into};

pub fn held_payment_create_digest(
    chain: &ChainDomain,
    sender: &Address,
    recipient_address: &Address,
    amount: Amount,
    expiry_unix: u64,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.HELD_PAYMENT.CREATE.V2",
        chain,
        &[
            sender.as_bytes(),
            recipient_address.as_bytes(),
            &amount.bits().to_le_bytes(),
            &expiry_unix.to_le_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

pub fn sign_held_payment_create(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    recipient_address: &Address,
    amount: Amount,
    expiry_unix: u64,
    fee: Amount,
    salt: [u8; 16],
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    if amount.is_zero() {
        return Err("held payment amount must be > 0");
    }
    let mut kp = crate::keys::pocket_keypair(master_seed);
    let sender = kp.address();
    let id = held_payment_create_digest(
        chain,
        &sender,
        recipient_address,
        amount,
        expiry_unix,
        fee,
        &salt,
    );
    let sig65 = crate::keys::sign_self_contained(&mut kp, id.as_bytes());
    Ok((sender, kp.public_key(), id, sig65))
}

pub fn held_payment_claim_digest(
    chain: &ChainDomain,
    claim_id: &Hash32,
    actor: &Address,
) -> Hash32 {
    chain_domain_hash(
        "XCR.HELD_PAYMENT.CLAIM.V2",
        chain,
        &[claim_id.as_bytes(), actor.as_bytes()],
    )
}

pub fn sign_held_payment_claim(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    claim_id: &Hash32,
) -> (Address, PublicKey, Hash32, Vec<u8>) {
    let mut kp = crate::keys::pocket_keypair(master_seed);
    let actor = kp.address();
    let digest = held_payment_claim_digest(chain, claim_id, &actor);
    let sig65 = crate::keys::sign_self_contained(&mut kp, digest.as_bytes());
    (actor, kp.public_key(), digest, sig65)
}

/// Shareable viral Red-Packet link (`xcrdrop1_<128-hex>` = `drop_id || drop_secret`).
pub fn encode_drop_uri(drop_id: &Hash32, drop_secret: &[u8; 32]) -> String {
    let mut s = String::with_capacity(9 + 128);
    s.push_str("xcrdrop1_");
    hex_encode_into(&mut s, drop_id.as_bytes());
    hex_encode_into(&mut s, drop_secret);
    s
}

pub fn decode_drop_uri(uri: &str) -> Option<(Hash32, [u8; 32])> {
    let hex_part = uri.trim().strip_prefix("xcrdrop1_")?;
    let raw = hex_decode_array::<64>(hex_part)?;
    let drop_id = Hash32::from_bytes(raw[0..32].try_into().ok()?);
    let secret: [u8; 32] = raw[32..64].try_into().ok()?;
    Some((drop_id, secret))
}

/// Seed of the key a drop's link holds: the drop secret derives a full account-scheme keypair,
/// and a claim is a signature by that key, never the secret itself. A claim seen on the wire can
/// therefore not be copied and redirected to another Pocket.
fn drop_claim_seed(drop_secret: &[u8; 32]) -> [u8; 32] {
    domain_hash("XCR.DROP.CLAIM_KEY.V1", &[drop_secret]).0
}

/// The keypair the drop secret derives (hybrid Schnorr + ML-DSA-65, like every account key).
pub fn drop_claim_keypair(drop_secret: &[u8; 32]) -> Keypair {
    Keypair::from_seed(crate::keys::ACCOUNT_SCHEME, drop_claim_seed(drop_secret))
}

/// What `CreateDrop` commits to: the hash of the claim key's public key.
pub fn drop_claim_key_root(claim_pubkey: &PublicKey) -> Hash32 {
    Hash32::from_bytes(*claim_pubkey.to_address().as_bytes())
}

/// The claim key root a drop secret commits to.
pub fn drop_claim_key_root_of_secret(drop_secret: &[u8; 32]) -> Hash32 {
    drop_claim_key_root(&drop_claim_keypair(drop_secret).public_key())
}

pub fn drop_create_digest(
    chain: &ChainDomain,
    creator: &Address,
    each_amount: Amount,
    max_claims: u16,
    claim_key_root: &Hash32,
    expiry_unix: u64,
    fee: Amount,
) -> Hash32 {
    chain_domain_hash(
        "XCR.DROP.CREATE.V3",
        chain,
        &[
            creator.as_bytes(),
            &each_amount.bits().to_le_bytes(),
            &max_claims.to_le_bytes(),
            claim_key_root.as_bytes(),
            &expiry_unix.to_le_bytes(),
            &fee.bits().to_le_bytes(),
        ],
    )
}

pub fn sign_drop_create(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    each_amount: Amount,
    max_claims: u16,
    drop_secret: [u8; 32],
    expiry_unix: u64,
    fee: Amount,
) -> Result<SignedDrop, &'static str> {
    if each_amount.is_zero() || !(1..=100).contains(&max_claims) {
        return Err("each_amount must be > 0 and max_claims in 1..=100");
    }
    let mut kp = crate::keys::pocket_keypair(master_seed);
    let creator = kp.address();
    let root = drop_claim_key_root_of_secret(&drop_secret);
    let drop_id = drop_create_digest(
        chain,
        &creator,
        each_amount,
        max_claims,
        &root,
        expiry_unix,
        fee,
    );
    let sig65 = crate::keys::sign_self_contained(&mut kp, drop_id.as_bytes());
    let uri = encode_drop_uri(&drop_id, &drop_secret);
    Ok((creator, kp.public_key(), drop_id, root, uri, sig65))
}

/// What the drop's claim key signs to pay one share to `claimant` on this chain.
pub fn drop_claim_digest(chain: &ChainDomain, drop_id: &Hash32, claimant: &Address) -> Hash32 {
    chain_domain_hash(
        "XCR.DROP.CLAIM.V2",
        chain,
        &[drop_id.as_bytes(), claimant.as_bytes()],
    )
}

/// A signed claim of one share of a drop: the claim key the link's secret derives and the
/// claimant's own Pocket key both sign [`drop_claim_digest`].
pub struct SignedDropClaim {
    pub claimant: Address,
    pub claimant_pubkey: PublicKey,
    pub claimant_sig: Vec<u8>,
    pub claim_pubkey: PublicKey,
    pub claim_sig: Vec<u8>,
}

/// Signs a claim of one share of `drop_id` for the wallet of `master_seed`: the link's claim
/// key signs it (so the share can only go to this Pocket) and so does the claimant (so a
/// Pocket the claim opens is opened by its owner).
pub fn sign_drop_claim(
    chain: &ChainDomain,
    drop_secret: &[u8; 32],
    drop_id: &Hash32,
    master_seed: &[u8; 32],
) -> SignedDropClaim {
    let mut owner = crate::keys::pocket_keypair(master_seed);
    let claimant = owner.address();
    let digest = drop_claim_digest(chain, drop_id, &claimant);
    let mut kp = drop_claim_keypair(drop_secret);
    SignedDropClaim {
        claimant,
        claimant_pubkey: owner.public_key(),
        claimant_sig: crate::keys::sign_self_contained(&mut owner, digest.as_bytes()),
        claim_pubkey: kp.public_key(),
        claim_sig: crate::keys::sign_self_contained(&mut kp, digest.as_bytes()),
    }
}

/// Checks a drop claim: `claim_pubkey` must be the key the drop committed to, and it and the
/// claimant's own key must both have signed this drop and this claimant on this chain.
#[allow(clippy::too_many_arguments)]
pub fn verify_drop_claim(
    chain: &ChainDomain,
    claim_key_root: &Hash32,
    drop_id: &Hash32,
    claimant: &Address,
    claimant_pubkey: &PublicKey,
    claimant_sig: &[u8],
    claim_pubkey: &PublicKey,
    claim_sig: &[u8],
) -> bool {
    let digest = drop_claim_digest(chain, drop_id, claimant);
    drop_claim_key_root(claim_pubkey) == *claim_key_root
        && Signature::from_bytes(claim_sig)
            .is_some_and(|s| claim_pubkey.verify(digest.as_bytes(), &s))
        && crate::keys::verify_pocket_sig(claimant_pubkey, claimant, &digest, claimant_sig)
}

/// What a drop's creator signs to take back the unclaimed shares after expiry.
pub fn drop_reclaim_digest(chain: &ChainDomain, drop_id: &Hash32, creator: &Address) -> Hash32 {
    chain_domain_hash(
        "XCR.DROP.RECLAIM.V1",
        chain,
        &[drop_id.as_bytes(), creator.as_bytes()],
    )
}

/// The creator's signed reclaim of an expired drop: `(creator, creator_pubkey, sig)`.
pub fn sign_drop_reclaim(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    drop_id: &Hash32,
) -> (Address, PublicKey, Vec<u8>) {
    let mut kp = crate::keys::pocket_keypair(master_seed);
    let creator = kp.address();
    let digest = drop_reclaim_digest(chain, drop_id, &creator);
    let sig = crate::keys::sign_self_contained(&mut kp, digest.as_bytes());
    (creator, kp.public_key(), sig)
}

pub fn burn_receipt_digest(
    burner: &Address,
    asset_id: Option<&Hash32>,
    amount_bits_or_units: u64,
    memo: &str,
    salt: &[u8; 16],
) -> Hash32 {
    let mut aid_tag = [0u8; 33];
    if let Some(a) = asset_id {
        aid_tag[0] = 1;
        aid_tag[1..33].copy_from_slice(a.as_bytes());
    }
    domain_hash(
        "XCR.BURN_RECEIPT.V1",
        &[
            burner.as_bytes(),
            &aid_tag,
            &amount_bits_or_units.to_le_bytes(),
            memo.as_bytes(),
            salt,
        ],
    )
}

pub fn burn_receipt_signing_digest(chain: &ChainDomain, burn_id: &Hash32, fee: Amount) -> Hash32 {
    chain_domain_hash(
        "XCR.BURN_RECEIPT.FEE_SIGN.V3",
        chain,
        &[burn_id.as_bytes(), &fee.bits().to_le_bytes()],
    )
}

pub fn sign_burn_receipt_with_fee(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    asset_id: Option<&Hash32>,
    amount_bits_or_units: u64,
    memo: &str,
    fee: Amount,
    salt: [u8; 16],
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    if amount_bits_or_units == 0 || memo.len() > 48 {
        return Err("burn amount must be > 0 and memo <= 48 bytes");
    }
    let mut kp = crate::keys::pocket_keypair(master_seed);
    let burner = kp.address();
    let burn_id = burn_receipt_digest(&burner, asset_id, amount_bits_or_units, memo, &salt);
    let sign_msg = burn_receipt_signing_digest(chain, &burn_id, fee);
    let sig65 = crate::keys::sign_self_contained(&mut kp, sign_msg.as_bytes());
    Ok((burner, kp.public_key(), burn_id, sig65))
}

pub fn sign_burn_receipt(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    asset_id: Option<&Hash32>,
    amount_bits_or_units: u64,
    memo: &str,
    salt: [u8; 16],
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    sign_burn_receipt_with_fee(
        chain,
        master_seed,
        asset_id,
        amount_bits_or_units,
        memo,
        Amount::from_bits(xcr_types::MIN_BASE_FEE_BITS),
        salt,
    )
}

pub type SignedDrop = (Address, PublicKey, Hash32, Hash32, String, Vec<u8>);

/// Prefix of a shareable burn receipt.
pub const BURN_RECEIPT_PREFIX: &str = "xcrburn1_";

/// Everything a burn's id is made from, so anyone holding it can recompute the id and ask any
/// node whether that burn is on chain. The node records a burn only after checking the burner's
/// signature over [`burn_receipt_signing_digest`]: the id, the fee, and this network's chain
/// and genesis. A recorded id proves the burner destroyed exactly this amount with exactly
/// this memo on that network. Shared as `xcrburn1_<hex>`; the wallet that burned keeps one per burn.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BurnReceipt {
    pub burner: Address,
    /// `None` burns XCR (`amount` in bits); `Some` burns that token's units.
    pub asset_id: Option<Hash32>,
    pub amount: u64,
    pub memo: String,
    pub salt: [u8; 16],
}

impl BurnReceipt {
    /// The burn's id, as the node records it.
    pub fn burn_id(&self) -> Hash32 {
        burn_receipt_digest(
            &self.burner,
            self.asset_id.as_ref(),
            self.amount,
            &self.memo,
            &self.salt,
        )
    }

    /// `xcrburn1_` + hex of `burner(32) | tag(1) [| asset(32)] | amount(8 LE) | salt(16) | memo`.
    pub fn to_uri(&self) -> String {
        let mut raw = Vec::with_capacity(32 + 33 + 8 + 16 + self.memo.len());
        raw.extend_from_slice(self.burner.as_bytes());
        match &self.asset_id {
            Some(a) => {
                raw.push(1);
                raw.extend_from_slice(a.as_bytes());
            }
            None => raw.push(0),
        }
        raw.extend_from_slice(&self.amount.to_le_bytes());
        raw.extend_from_slice(&self.salt);
        raw.extend_from_slice(self.memo.as_bytes());
        let mut s = String::with_capacity(BURN_RECEIPT_PREFIX.len() + raw.len() * 2);
        s.push_str(BURN_RECEIPT_PREFIX);
        hex_encode_into(&mut s, &raw);
        s
    }

    pub fn from_uri(uri: &str) -> Option<Self> {
        let raw = xcr_codec::hex::hex_decode(uri.trim().strip_prefix(BURN_RECEIPT_PREFIX)?)?;
        let burner = Address::from_bytes(raw.get(0..32)?.try_into().ok()?);
        let (asset_id, rest) = match *raw.get(32)? {
            0 => (None, raw.get(33..)?),
            1 => (
                Some(Hash32::from_bytes(raw.get(33..65)?.try_into().ok()?)),
                raw.get(65..)?,
            ),
            _ => return None,
        };
        let amount = u64::from_le_bytes(rest.get(0..8)?.try_into().ok()?);
        let salt: [u8; 16] = rest.get(8..24)?.try_into().ok()?;
        let memo = std::str::from_utf8(rest.get(24..)?).ok()?.to_owned();
        (amount > 0 && memo.len() <= 48).then_some(Self {
            burner,
            asset_id,
            amount,
            memo,
            salt,
        })
    }
}

/// Checks an account's own signature `sig65` over `digest`: `pubkey` may act for `actor` and
/// signed it.
///
/// Stateless: valid if the account has not rotated its key. A node checks through the
/// ledger with [`verify_gift_or_burn_sig_in`] (`docs/KEY_ROTATION_PLAN.md` §4, problem 1).
pub fn verify_gift_or_burn_sig(
    pubkey: &PublicKey,
    actor: &Address,
    digest: &Hash32,
    sig65: &[u8],
) -> bool {
    verify_gift_or_burn_sig_in(
        &crate::key_rotation::NotRotated,
        pubkey,
        actor,
        digest,
        sig65,
    )
}

/// [`verify_gift_or_burn_sig`] as the ledger `keys` says: `pubkey` must be the key that may act for
/// `actor` now ([`crate::key_rotation::authorised_spend_key`]).
pub fn verify_gift_or_burn_sig_in(
    keys: &dyn crate::key_rotation::AccountKeys,
    pubkey: &PublicKey,
    actor: &Address,
    digest: &Hash32,
    sig65: &[u8],
) -> bool {
    crate::key_rotation::verify_account_sig_in(keys, actor, pubkey, digest, sig65)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn held_payment_drop_uri_and_burn_receipt_roundtrip() {
        let (_, pk, drop_id, _, uri, sig) = sign_drop_create(
            &crate::TEST_CHAIN,
            &[0x33; 32],
            Amount::from_credits(1).unwrap(),
            5,
            [0x77; 32],
            1_900_000_000,
            Amount::from_bits(500),
        )
        .unwrap();
        let (parsed_id, parsed_sec) = decode_drop_uri(&uri).unwrap();
        assert_eq!(parsed_id, drop_id);
        assert_eq!(parsed_sec, [0x77; 32]);
        assert!(verify_gift_or_burn_sig(
            &pk,
            &pk.to_address(),
            &drop_id,
            &sig
        ));

        let (b_addr, b_pk, burn_id, b_sig) = sign_burn_receipt(
            &crate::TEST_CHAIN,
            &[0x44; 32],
            None,
            2_000_000,
            "Community Burn #1",
            [1u8; 16],
        )
        .unwrap();
        let burn_msg = burn_receipt_signing_digest(
            &crate::TEST_CHAIN,
            &burn_id,
            Amount::from_bits(xcr_types::MIN_BASE_FEE_BITS),
        );
        assert!(verify_gift_or_burn_sig(&b_pk, &b_addr, &burn_msg, &b_sig));
    }

    #[test]
    fn drop_claim_binds_the_claimant_and_the_chain() {
        let secret = [0x5c; 32];
        let (_, _, drop_id, root, _, _) = sign_drop_create(
            &crate::TEST_CHAIN,
            &[0x33; 32],
            Amount::from_credits(1).unwrap(),
            2,
            secret,
            1_900_000_000,
            Amount::from_bits(500),
        )
        .unwrap();
        assert_eq!(root, drop_claim_key_root_of_secret(&secret));
        let check = |chain: &ChainDomain, c: &SignedDropClaim, claimant: &Address| {
            verify_drop_claim(
                chain,
                &root,
                &drop_id,
                claimant,
                &c.claimant_pubkey,
                &c.claimant_sig,
                &c.claim_pubkey,
                &c.claim_sig,
            )
        };
        let bob = sign_drop_claim(&crate::TEST_CHAIN, &secret, &drop_id, &[0xb0; 32]);
        assert!(check(&crate::TEST_CHAIN, &bob, &bob.claimant));
        // Copied and retargeted to Mallory, with Mallory's own signature: refused.
        let mallory = sign_drop_claim(&crate::TEST_CHAIN, &[0x01; 32], &drop_id, &[0x66; 32]);
        let stolen = SignedDropClaim {
            claim_pubkey: bob.claim_pubkey,
            claim_sig: bob.claim_sig.clone(),
            ..mallory
        };
        assert!(!check(&crate::TEST_CHAIN, &stolen, &stolen.claimant));
        // Another chain: refused.
        let mut other = crate::TEST_CHAIN;
        other.genesis_hash = Hash32::from_bytes([0xee; 32]);
        assert!(!check(&other, &bob, &bob.claimant));
        // A key the drop did not commit to: refused even with valid signatures.
        let wrong = sign_drop_claim(&crate::TEST_CHAIN, &[0x5d; 32], &drop_id, &[0xb0; 32]);
        assert!(!check(&crate::TEST_CHAIN, &wrong, &wrong.claimant));
    }

    #[test]
    fn burn_receipt_round_trips_and_recomputes_the_id() {
        let (burner, _, burn_id, _) = sign_burn_receipt(
            &crate::TEST_CHAIN,
            &[0x44; 32],
            None,
            2_000_000,
            "for the commons",
            [9u8; 16],
        )
        .unwrap();
        let r = BurnReceipt {
            burner,
            asset_id: None,
            amount: 2_000_000,
            memo: "for the commons".into(),
            salt: [9u8; 16],
        };
        assert_eq!(r.burn_id(), burn_id);
        assert_eq!(BurnReceipt::from_uri(&r.to_uri()), Some(r.clone()));

        let token = BurnReceipt {
            asset_id: Some(Hash32([7u8; 32])),
            memo: String::new(),
            ..r.clone()
        };
        let back = BurnReceipt::from_uri(&token.to_uri()).unwrap();
        assert_eq!(back, token);
        assert_ne!(back.burn_id(), r.burn_id(), "the token is part of the id");

        // Changing any field gives a different id, so a doctored receipt doesn't match the chain.
        let doctored = BurnReceipt {
            amount: 3_000_000,
            ..r.clone()
        };
        assert_ne!(doctored.burn_id(), burn_id);
        assert!(BurnReceipt::from_uri("xcrburn1_zz").is_none());
        assert!(BurnReceipt::from_uri(&r.to_uri()[..40]).is_none());
    }
}
