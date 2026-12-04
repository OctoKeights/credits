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

//! **Deeds and endorsements.**
//!
//! 1. **`Deed`:** a unique, one-of-a-kind bearer item (an event seat, a warranty, a licence, a
//!    bill of lading) with an immutable `content_hash`. Only the holder can move it: there is no
//!    "approve someone else to move it" permission for a drainer to abuse.
//! 2. **`Endorsement`:** an issuer's signed claim about a subject, kept on-chain as a commitment
//!    `(endorser, subject, schema, claim_commitment, expiry_unix, revoked)` storing **zero PII**
//!    on-chain while allowing instant cryptographic verification and `1-RTT` revocation.

use xcr_crypto::{PublicKey, chain_domain_hash, domain_hash};
use xcr_types::{Address, Amount, ChainDomain, Hash32};

#[allow(clippy::too_many_arguments)]
pub fn deed_issue_digest(
    chain: &ChainDomain,
    issuer: &Address,
    recipient: &Address,
    collection: &str,
    title: &str,
    content_hash: &Hash32,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.DEED.ISSUE.V2",
        chain,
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

#[allow(clippy::too_many_arguments)]
pub fn sign_deed_issue(
    chain: &ChainDomain,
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
    let mut kp = crate::keys::pocket_keypair(master_seed);
    let issuer = kp.address();
    let aid = deed_issue_digest(
        chain,
        &issuer,
        recipient,
        collection.trim(),
        title.trim(),
        &content_hash,
        fee,
        &salt,
    );
    let sig65 = crate::keys::sign_self_contained(&mut kp, aid.as_bytes());
    Ok((issuer, kp.public_key(), aid, sig65))
}

pub fn deed_transfer_digest(
    chain: &ChainDomain,
    deed_id: &Hash32,
    sender: &Address,
    recipient: &Address,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.DEED.TRANSFER.V2",
        chain,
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
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    deed_id: &Hash32,
    recipient: &Address,
    fee: Amount,
    salt: [u8; 16],
) -> (Address, PublicKey, Hash32, Vec<u8>) {
    let mut kp = crate::keys::pocket_keypair(master_seed);
    let sender = kp.address();
    let xid = deed_transfer_digest(chain, deed_id, &sender, recipient, fee, &salt);
    let sig65 = crate::keys::sign_self_contained(&mut kp, xid.as_bytes());
    (sender, kp.public_key(), xid, sig65)
}

/// Computes a zero-PII salted SHA-256 commitment to an off-chain credential or compliance statement.
pub fn compute_claim_commitment(raw_claim: &str, claim_salt: &[u8; 16]) -> Hash32 {
    domain_hash("XCR.ENDORSE.CLAIM.V1", &[raw_claim.as_bytes(), claim_salt])
}

#[allow(clippy::too_many_arguments)]
pub fn endorsement_issue_digest(
    chain: &ChainDomain,
    endorser: &Address,
    subject: &Address,
    schema: &str,
    claim_commitment: &Hash32,
    expiry_unix: u64,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.ENDORSE.ISSUE.V2",
        chain,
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

#[allow(clippy::too_many_arguments)]
pub fn sign_endorsement_issue(
    chain: &ChainDomain,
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
    let mut kp = crate::keys::pocket_keypair(endorser_seed);
    let endorser = kp.address();
    let att_id = endorsement_issue_digest(
        chain,
        &endorser,
        subject,
        schema.trim(),
        &claim_commitment,
        expiry_unix,
        fee,
        &salt,
    );
    let sig65 = crate::keys::sign_self_contained(&mut kp, att_id.as_bytes());
    Ok((endorser, kp.public_key(), att_id, sig65))
}

pub fn endorsement_revoke_digest(
    chain: &ChainDomain,
    endorser: &Address,
    endorsement_id: &Hash32,
) -> Hash32 {
    chain_domain_hash(
        "XCR.ENDORSE.REVOKE.V2",
        chain,
        &[endorser.as_bytes(), endorsement_id.as_bytes()],
    )
}

pub fn sign_endorsement_revoke(
    chain: &ChainDomain,
    endorser_seed: &[u8; 32],
    endorsement_id: &Hash32,
) -> (Address, PublicKey, Hash32, Vec<u8>) {
    let mut kp = crate::keys::pocket_keypair(endorser_seed);
    let endorser = kp.address();
    let rev_id = endorsement_revoke_digest(chain, &endorser, endorsement_id);
    let sig65 = crate::keys::sign_self_contained(&mut kp, rev_id.as_bytes());
    (endorser, kp.public_key(), rev_id, sig65)
}

/// Checks an account's own signature `sig65` over `digest`: `pubkey` may act for `actor` and
/// signed it.
///
/// Stateless: valid if the account has not rotated its key. A node checks through the
/// ledger with [`verify_deed_or_endorsement_sig_in`] (`docs/KEY_ROTATION_PLAN.md` §4, problem 1).
pub fn verify_deed_or_endorsement_sig(
    pubkey: &PublicKey,
    actor: &Address,
    digest: &Hash32,
    sig65: &[u8],
) -> bool {
    verify_deed_or_endorsement_sig_in(
        &crate::key_rotation::NotRotated,
        pubkey,
        actor,
        digest,
        sig65,
    )
}

/// [`verify_deed_or_endorsement_sig`] as the ledger `keys` says: `pubkey` must be the key that may act for
/// `actor` now ([`crate::key_rotation::authorised_spend_key`]).
pub fn verify_deed_or_endorsement_sig_in(
    keys: &dyn crate::key_rotation::AccountKeys,
    pubkey: &PublicKey,
    actor: &Address,
    digest: &Hash32,
    sig65: &[u8],
) -> bool {
    crate::key_rotation::verify_account_sig_in(keys, actor, pubkey, digest, sig65)
}

/// The fixed content hash of a deed made from a text description (a seat, a serial number,
/// the terms of a warranty). Anyone holding the same text can check it against the deed.
pub fn deed_content_hash(content: &str) -> Hash32 {
    domain_hash("XCR.DEED.CONTENT.V1", &[content.as_bytes()])
}

// ---------------------------------------------------------------------------------------------
// Endorsement proofs: what an endorser hands the subject, and what the subject shows others.
// Only a commitment is on-chain; the claim text and its salt travel in this proof, off-chain.
// ---------------------------------------------------------------------------------------------

/// How an endorsement proof starts.
pub const ENDORSEMENT_PROOF_PREFIX: &str = "xcrclaim1_";
/// The longest claim text a proof carries, in bytes.
pub const MAX_CLAIM_BYTES: usize = 512;

/// The off-chain half of an endorsement: which endorsement, and the claim text and salt that
/// open its on-chain commitment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndorsementProof {
    pub endorsement_id: Hash32,
    pub claim_salt: [u8; 16],
    pub claim: String,
}

impl EndorsementProof {
    /// `xcrclaim1_` + id (64 hex) + salt (32 hex) + claim (hex of its UTF-8 bytes).
    pub fn to_text(&self) -> String {
        let mut s = String::with_capacity(10 + 64 + 32 + self.claim.len() * 2);
        s.push_str(ENDORSEMENT_PROOF_PREFIX);
        s.push_str(&self.endorsement_id.to_hex());
        xcr_types::hex_encode_into(&mut s, &self.claim_salt);
        xcr_types::hex_encode_into(&mut s, self.claim.as_bytes());
        s
    }

    /// Reads a proof, ignoring surrounding whitespace.
    pub fn parse(text: &str) -> Result<Self, &'static str> {
        let body = text
            .trim()
            .strip_prefix(ENDORSEMENT_PROOF_PREFIX)
            .ok_or("That isn't an endorsement proof. Proofs start with xcrclaim1_.")?;
        let bad = "This endorsement proof is damaged. Ask for it to be sent again.";
        if body.len() < 96 || !body.is_ascii() {
            return Err(bad);
        }
        let id = xcr_types::decode_hex_array::<32>(&body[..64]).ok_or(bad)?;
        let claim_salt = xcr_types::decode_hex_array::<16>(&body[64..96]).ok_or(bad)?;
        let claim_bytes = xcr_types::decode_hex_vec(&body[96..]).ok_or(bad)?;
        if claim_bytes.len() > MAX_CLAIM_BYTES {
            return Err(bad);
        }
        let claim = String::from_utf8(claim_bytes).map_err(|_| bad)?;
        Ok(Self {
            endorsement_id: Hash32::from_bytes(id),
            claim_salt,
            claim,
        })
    }

    /// The commitment this proof opens.
    pub fn commitment(&self) -> Hash32 {
        compute_claim_commitment(&self.claim, &self.claim_salt)
    }
}

/// What checking a proof against the endorsement on-chain found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndorsementVerdict {
    /// The claim matches, and the endorsement is neither revoked nor expired.
    Valid,
    /// The endorser has withdrawn it.
    Revoked,
    /// Its end date has passed.
    Expired,
    /// The claim text doesn't match what the endorser committed to.
    ClaimMismatch,
}

impl EndorsementVerdict {
    /// A plain sentence for the person checking.
    pub fn describe(self) -> &'static str {
        match self {
            Self::Valid => {
                "Valid: the claim matches what the endorser signed, and it's still in force."
            }
            Self::Revoked => "Revoked: the endorser has withdrawn this endorsement.",
            Self::Expired => "Expired: this endorsement's end date has passed.",
            Self::ClaimMismatch => {
                "Doesn't match: this claim text isn't what the endorser signed. Don't rely on it."
            }
        }
    }
}

/// Checks `proof` against the endorsement's on-chain `claim_commitment`, `expiry_unix` (0 means
/// no end date) and `revoked` flag.
pub fn check_endorsement_proof(
    proof: &EndorsementProof,
    claim_commitment: &Hash32,
    expiry_unix: u64,
    revoked: bool,
    now_unix: u64,
) -> EndorsementVerdict {
    if proof.commitment() != *claim_commitment {
        EndorsementVerdict::ClaimMismatch
    } else if revoked {
        EndorsementVerdict::Revoked
    } else if expiry_unix != 0 && now_unix >= expiry_unix {
        EndorsementVerdict::Expired
    } else {
        EndorsementVerdict::Valid
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endorsement_proof_round_trips_and_checks() {
        let p = EndorsementProof {
            endorsement_id: Hash32::from_bytes([7; 32]),
            claim_salt: [9; 16],
            claim: "Passed the 2026 safety audit, Ünit 4".into(),
        };
        let text = p.to_text();
        assert!(text.starts_with(ENDORSEMENT_PROOF_PREFIX));
        assert_eq!(
            EndorsementProof::parse(&format!("  {text}\n")),
            Ok(p.clone())
        );
        assert!(EndorsementProof::parse("xcrclaim1_zz").is_err());
        assert!(EndorsementProof::parse("hello").is_err());

        let comm = p.commitment();
        let now = 1_000;
        assert_eq!(
            check_endorsement_proof(&p, &comm, 0, false, now),
            EndorsementVerdict::Valid
        );
        assert_eq!(
            check_endorsement_proof(&p, &comm, 2_000, false, now),
            EndorsementVerdict::Valid
        );
        assert_eq!(
            check_endorsement_proof(&p, &comm, 999, false, now),
            EndorsementVerdict::Expired
        );
        assert_eq!(
            check_endorsement_proof(&p, &comm, 0, true, now),
            EndorsementVerdict::Revoked
        );
        let mut forged = p.clone();
        forged.claim.push('!');
        assert_eq!(
            check_endorsement_proof(&forged, &comm, 0, false, now),
            EndorsementVerdict::ClaimMismatch
        );
    }

    #[test]
    fn unique_deed_and_endorsement_verify() {
        let rcpt = Address::from_bytes([0x99; 32]);
        let content = domain_hash("TEST.DEED", &[b"Seat Row A #12"]);
        let (iss, pk, aid, sig) = sign_deed_issue(
            &crate::TEST_CHAIN,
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
            &crate::TEST_CHAIN,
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
