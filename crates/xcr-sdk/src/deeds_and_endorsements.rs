//! **Deeds and endorsements.**
//!
//! 1. **`Deed`:** a unique, one-of-a-kind bearer item (an event seat, a warranty, a licence, a
//!    bill of lading) with an immutable `content_hash`. Only the holder can move it: there is no
//!    "approve someone else to move it" permission for a drainer to abuse.
//! 2. **`Endorsement`:** an issuer's signed claim about a subject, kept on-chain as a commitment
//!    `(endorser, subject, schema, claim_commitment, expiry_unix, revoked)` storing **zero PII**
//!    on-chain while allowing instant cryptographic verification and `1-RTT` revocation.

use xcr_crypto::{PublicKey, Signature, domain_hash};
use xcr_types::{Address, Amount, Hash32};

#[allow(clippy::too_many_arguments)]
pub fn deed_issue_digest(
    issuer: &Address,
    recipient: &Address,
    collection: &str,
    title: &str,
    content_hash: &Hash32,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    domain_hash(
        "XCR.DEED.ISSUE.V1",
        &[
            issuer.as_bytes(),
            recipient.as_bytes(),
            collection.as_bytes(),
            title.as_bytes(),
            content_hash.as_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

pub fn sign_deed_issue(
    master_seed: &[u8; 32],
    recipient: &Address,
    collection: &str,
    title: &str,
    content_hash: Hash32,
    fee: Amount,
    salt: [u8; 16],
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    if !(1..=24).contains(&collection.trim().len()) || !(1..=48).contains(&title.trim().len()) {
        return Err("collection must be 1..=24 bytes and title 1..=48 bytes");
    }
    let mut kp = crate::wallet_keys::pocket_keypair(master_seed);
    let issuer = kp.address();
    let aid = deed_issue_digest(
        &issuer,
        recipient,
        collection.trim(),
        title.trim(),
        &content_hash,
        fee,
        &salt,
    );
    let sig65 = crate::wallet_keys::sign_self_contained(&mut kp, aid.as_bytes());
    Ok((issuer, kp.public_key(), aid, sig65))
}

pub fn deed_transfer_digest(
    deed_id: &Hash32,
    sender: &Address,
    recipient: &Address,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    domain_hash(
        "XCR.DEED.TRANSFER.V1",
        &[
            deed_id.as_bytes(),
            sender.as_bytes(),
            recipient.as_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

pub fn sign_deed_transfer(
    master_seed: &[u8; 32],
    deed_id: &Hash32,
    recipient: &Address,
    fee: Amount,
    salt: [u8; 16],
) -> (Address, PublicKey, Hash32, Vec<u8>) {
    let mut kp = crate::wallet_keys::pocket_keypair(master_seed);
    let sender = kp.address();
    let xid = deed_transfer_digest(deed_id, &sender, recipient, fee, &salt);
    let sig65 = crate::wallet_keys::sign_self_contained(&mut kp, xid.as_bytes());
    (sender, kp.public_key(), xid, sig65)
}

/// Computes a zero-PII salted SHA-256 commitment to an off-chain credential or compliance statement.
pub fn compute_claim_commitment(raw_claim: &str, claim_salt: &[u8; 16]) -> Hash32 {
    domain_hash("XCR.ENDORSE.CLAIM.V1", &[raw_claim.as_bytes(), claim_salt])
}

#[allow(clippy::too_many_arguments)]
pub fn endorsement_issue_digest(
    endorser: &Address,
    subject: &Address,
    schema: &str,
    claim_commitment: &Hash32,
    expiry_unix: u64,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    domain_hash(
        "XCR.ENDORSE.ISSUE.V1",
        &[
            endorser.as_bytes(),
            subject.as_bytes(),
            schema.as_bytes(),
            claim_commitment.as_bytes(),
            &expiry_unix.to_le_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

pub fn sign_endorsement_issue(
    endorser_seed: &[u8; 32],
    subject: &Address,
    schema: &str,
    claim_commitment: Hash32,
    expiry_unix: u64,
    fee: Amount,
    salt: [u8; 16],
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    if !(1..=32).contains(&schema.trim().len()) {
        return Err("schema must be 1..=32 bytes");
    }
    let mut kp = crate::wallet_keys::pocket_keypair(endorser_seed);
    let endorser = kp.address();
    let att_id = endorsement_issue_digest(
        &endorser,
        subject,
        schema.trim(),
        &claim_commitment,
        expiry_unix,
        fee,
        &salt,
    );
    let sig65 = crate::wallet_keys::sign_self_contained(&mut kp, att_id.as_bytes());
    Ok((endorser, kp.public_key(), att_id, sig65))
}

pub fn endorsement_revoke_digest(endorser: &Address, endorsement_id: &Hash32) -> Hash32 {
    domain_hash(
        "XCR.ENDORSE.REVOKE.V1",
        &[endorser.as_bytes(), endorsement_id.as_bytes()],
    )
}

pub fn sign_endorsement_revoke(
    endorser_seed: &[u8; 32],
    endorsement_id: &Hash32,
) -> (Address, PublicKey, Hash32, Vec<u8>) {
    let mut kp = crate::wallet_keys::pocket_keypair(endorser_seed);
    let endorser = kp.address();
    let rev_id = endorsement_revoke_digest(&endorser, endorsement_id);
    let sig65 = crate::wallet_keys::sign_self_contained(&mut kp, rev_id.as_bytes());
    (endorser, kp.public_key(), rev_id, sig65)
}

pub fn verify_deed_or_endorsement_sig(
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
    fn unique_deed_and_endorsement_verify() {
        let rcpt = Address::from_bytes([0x99; 32]);
        let content = domain_hash("TEST.DEED", &[b"Seat Row A #12"]);
        let (iss, pk, aid, sig) = sign_deed_issue(
            &[0x12; 32],
            &rcpt,
            "DEVCON-VIP",
            "Row A Seat 12",
            content,
            Amount::from_bits(500),
            [3u8; 16],
        )
        .unwrap();
        assert!(verify_deed_or_endorsement_sig(&pk, &iss, &aid, &sig));

        let comm = compute_claim_commitment("ISO-27001-AUDITED", &[7u8; 16]);
        let (att, apk, att_id, asig) = sign_endorsement_issue(
            &[0x34; 32],
            &rcpt,
            "AUDIT-PASS-V1",
            comm,
            1_900_000_000,
            Amount::from_bits(500),
            [4u8; 16],
        )
        .unwrap();
        assert!(verify_deed_or_endorsement_sig(&apk, &att, &att_id, &asig));
    }
}
