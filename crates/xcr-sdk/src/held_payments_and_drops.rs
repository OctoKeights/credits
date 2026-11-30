//! **Held payments, drops and burn receipts.**
//!
//! 1. **`HeldPayment`:** holds `XCR` on-chain for a `recipient_address` that may not be
//!    registered yet, and refunds the sender after `expiry_unix` if nobody claims it. Claiming
//!    creates and funds the recipient's `Spending Pocket` in one round trip.
//! 2. **Drop (`xcrdrop1_`):** funds `N` (`1..=100`) equal shares, claimed with a secret in
//!    the link (one claim per Pocket, removed once empty).
//! 3. **`BurnReceipt`:** burns `XCR` or a token's supply on-chain, with a fixed `burn_memo` and a
//!    receipt id anyone can check.

use xcr_crypto::{PublicKey, Signature, domain_hash};
use xcr_types::{Address, Amount, Hash32};

use crate::hex::{hex_decode_array, hex_encode_into};

pub fn held_payment_create_digest(
    sender: &Address,
    recipient_address: &Address,
    amount: Amount,
    expiry_unix: u64,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    domain_hash(
        "XCR.HELD_PAYMENT.CREATE.V1",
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
    let mut kp = crate::wallet_keys::pocket_keypair(master_seed);
    let sender = kp.address();
    let id =
        held_payment_create_digest(&sender, recipient_address, amount, expiry_unix, fee, &salt);
    let sig65 = crate::wallet_keys::sign_self_contained(&mut kp, id.as_bytes());
    Ok((sender, kp.public_key(), id, sig65))
}

pub fn held_payment_claim_digest(claim_id: &Hash32, actor: &Address) -> Hash32 {
    domain_hash(
        "XCR.HELD_PAYMENT.CLAIM.V1",
        &[claim_id.as_bytes(), actor.as_bytes()],
    )
}

pub fn sign_held_payment_claim(
    master_seed: &[u8; 32],
    claim_id: &Hash32,
) -> (Address, PublicKey, Hash32, Vec<u8>) {
    let mut kp = crate::wallet_keys::pocket_keypair(master_seed);
    let actor = kp.address();
    let digest = held_payment_claim_digest(claim_id, &actor);
    let sig65 = crate::wallet_keys::sign_self_contained(&mut kp, digest.as_bytes());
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

pub fn drop_secret_hash(drop_secret: &[u8; 32]) -> Hash32 {
    domain_hash("XCR.DROP.SECRET_HASH.V1", &[drop_secret])
}

pub fn drop_create_digest(
    creator: &Address,
    each_amount: Amount,
    max_claims: u16,
    secret_hash: &Hash32,
    expiry_unix: u64,
    fee: Amount,
) -> Hash32 {
    domain_hash(
        "XCR.DROP.CREATE.V1",
        &[
            creator.as_bytes(),
            &each_amount.bits().to_le_bytes(),
            &max_claims.to_le_bytes(),
            secret_hash.as_bytes(),
            &expiry_unix.to_le_bytes(),
            &fee.bits().to_le_bytes(),
        ],
    )
}

pub fn sign_drop_create(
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
    let mut kp = crate::wallet_keys::pocket_keypair(master_seed);
    let creator = kp.address();
    let shash = drop_secret_hash(&drop_secret);
    let drop_id = drop_create_digest(&creator, each_amount, max_claims, &shash, expiry_unix, fee);
    let sig65 = crate::wallet_keys::sign_self_contained(&mut kp, drop_id.as_bytes());
    let uri = encode_drop_uri(&drop_id, &drop_secret);
    Ok((creator, kp.public_key(), drop_id, shash, uri, sig65))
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

pub fn sign_burn_receipt(
    master_seed: &[u8; 32],
    asset_id: Option<&Hash32>,
    amount_bits_or_units: u64,
    memo: &str,
    salt: [u8; 16],
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    if amount_bits_or_units == 0 || memo.len() > 48 {
        return Err("burn amount must be > 0 and memo <= 48 bytes");
    }
    let mut kp = crate::wallet_keys::pocket_keypair(master_seed);
    let burner = kp.address();
    let burn_id = burn_receipt_digest(&burner, asset_id, amount_bits_or_units, memo, &salt);
    let sig65 = crate::wallet_keys::sign_self_contained(&mut kp, burn_id.as_bytes());
    Ok((burner, kp.public_key(), burn_id, sig65))
}

pub type SignedDrop = (Address, PublicKey, Hash32, Hash32, String, Vec<u8>);

pub fn verify_gift_or_burn_sig(
    pubkey: &PublicKey,
    actor: &Address,
    digest: &Hash32,
    sig65: &[u8],
) -> bool {
    pubkey.to_address() == *actor
        && Signature::from_bytes(sig65).is_some_and(|s| pubkey.verify(digest.as_bytes(), &s))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn held_payment_drop_uri_and_burn_receipt_roundtrip() {
        let (_, pk, drop_id, _, uri, sig) = sign_drop_create(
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

        let (b_addr, b_pk, burn_id, b_sig) =
            sign_burn_receipt(&[0x44; 32], None, 2_000_000, "Community Burn #1", [1u8; 16])
                .unwrap();
        assert!(verify_gift_or_burn_sig(&b_pk, &b_addr, &burn_id, &b_sig));
    }
}
