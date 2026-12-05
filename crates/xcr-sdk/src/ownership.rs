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

//! Proof that a wallet controls an address (`xcrown1_…`), for exchanges that must check a
//! self-hosted wallet before sending to it (the travel rule; see `docs/FINANCIAL_REGULATION.md`).
//!
//! The exchange picks a challenge (its name and a fresh nonce, say). The wallet signs
//! `XCR.ADDRESS_OWNERSHIP.V2 (network, genesis, address, challenge)` with its hybrid
//! Schnorr + ML-DSA-65 pocket key and embeds the key bundle, so the proof checks from the
//! address alone, offline, with no node. The domain tag keeps a proof from ever being valid
//! as a transaction or any other signature, and the network and genesis keep a practice
//! network proof from being valid on mainnet.
//!
//! A proof shows control of the key at signing time and nothing else: no balance, no history.

use xcr_crypto::{
    HYBRID_SIGNATURE_WITH_KEY_BYTES, Keypair, PublicKey, Signature, SignatureScheme,
    chain_domain_hash,
};
use xcr_types::{Address, ChainDomain};

use crate::hex::{hex_decode, hex_encode};

/// Text prefix of an encoded proof.
pub const OWNERSHIP_PROOF_PREFIX: &str = "xcrown1_";
/// Domain tag of the signed message.
pub const OWNERSHIP_TAG: &str = "XCR.ADDRESS_OWNERSHIP.V2";
/// Longest challenge accepted, in bytes.
pub const MAX_CHALLENGE_BYTES: usize = 512;

const VERSION: u8 = 1;

/// Why a proof couldn't be made or didn't check out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnershipError {
    EmptyChallenge,
    ChallengeTooLong,
    /// Only hybrid (quantum-safe) accounts can make self-contained proofs.
    NotHybridAccount,
    Malformed,
    /// The proof was made for a different challenge.
    WrongChallenge,
    /// The signature doesn't match the address in the proof.
    BadSignature,
}

impl std::fmt::Display for OwnershipError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::EmptyChallenge => "Enter the challenge text the exchange gave you.",
            Self::ChallengeTooLong => "That challenge is too long (512 bytes at most).",
            Self::NotHybridAccount => "This account can't sign ownership proofs.",
            Self::Malformed => "That isn't an xcrown1_ ownership proof, or it's incomplete.",
            Self::WrongChallenge => "This proof was made for a different challenge.",
            Self::BadSignature => "The proof's signature doesn't match its address.",
        })
    }
}

impl std::error::Error for OwnershipError {}

/// The message a proof signs. Surrounding whitespace in the challenge is ignored, so a stray
/// space or newline from copy and paste doesn't break a proof.
fn message(chain: &ChainDomain, address: &Address, challenge: &str) -> [u8; 32] {
    chain_domain_hash(
        OWNERSHIP_TAG,
        chain,
        &[address.as_bytes(), challenge.trim().as_bytes()],
    )
    .0
}

fn check_challenge(challenge: &str) -> Result<&str, OwnershipError> {
    let c = challenge.trim();
    if c.is_empty() {
        Err(OwnershipError::EmptyChallenge)
    } else if c.len() > MAX_CHALLENGE_BYTES {
        Err(OwnershipError::ChallengeTooLong)
    } else {
        Ok(c)
    }
}

/// Signs an ownership proof for `kp`'s address.
pub fn prove_ownership(
    chain: &ChainDomain,
    kp: &mut Keypair,
    challenge: &str,
) -> Result<String, OwnershipError> {
    let c = check_challenge(challenge)?;
    let address = kp.address();
    let sig = kp
        .sign_publishing_key_bundle(&message(chain, &address, c))
        .ok_or(OwnershipError::NotHybridAccount)?
        .to_bytes();
    // version ‖ address (32) ‖ challenge length (u16 LE) ‖ challenge ‖ signature
    let mut raw = Vec::with_capacity(1 + 32 + 2 + c.len() + sig.len());
    raw.push(VERSION);
    raw.extend_from_slice(address.as_bytes());
    raw.extend_from_slice(&(c.len() as u16).to_le_bytes());
    raw.extend_from_slice(c.as_bytes());
    raw.extend_from_slice(&sig);
    Ok(format!("{OWNERSHIP_PROOF_PREFIX}{}", hex_encode(&raw)))
}

/// Signs an ownership proof for the wallet's pocket address.
pub fn prove_pocket_ownership(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    challenge: &str,
) -> Result<String, OwnershipError> {
    prove_ownership(
        chain,
        &mut crate::wallet_keys::pocket_keypair(master_seed),
        challenge,
    )
}

/// What a valid proof shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedOwnership {
    pub address: Address,
    pub challenge: String,
}

/// Checks a proof's signature and returns the address and challenge it was made for. Use
/// [`verify_ownership`] when you issued the challenge yourself.
pub fn read_ownership_proof(
    chain: &ChainDomain,
    proof: &str,
) -> Result<VerifiedOwnership, OwnershipError> {
    let hex = proof
        .trim()
        .strip_prefix(OWNERSHIP_PROOF_PREFIX)
        .ok_or(OwnershipError::Malformed)?;
    let raw = hex_decode(hex).ok_or(OwnershipError::Malformed)?;
    if raw.len() < 35 || raw[0] != VERSION {
        return Err(OwnershipError::Malformed);
    }
    let mut addr = [0u8; 32];
    addr.copy_from_slice(&raw[1..33]);
    let address = Address(addr);
    let clen = u16::from_le_bytes([raw[33], raw[34]]) as usize;
    let rest = &raw[35..];
    if clen > MAX_CHALLENGE_BYTES || rest.len() < clen {
        return Err(OwnershipError::Malformed);
    }
    let challenge = std::str::from_utf8(&rest[..clen])
        .map_err(|_| OwnershipError::Malformed)?
        .to_string();
    let sig_bytes = &rest[clen..];
    if sig_bytes.len() > HYBRID_SIGNATURE_WITH_KEY_BYTES {
        return Err(OwnershipError::Malformed);
    }
    let sig = Signature::from_bytes(sig_bytes).ok_or(OwnershipError::Malformed)?;
    let Signature::Hybrid {
        key_bundle: Some(bundle),
        ..
    } = &sig
    else {
        return Err(OwnershipError::Malformed);
    };
    let key = PublicKey {
        scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
        merkle_root: bundle.commitment(),
    };
    if key.to_address() != address || !key.verify(&message(chain, &address, &challenge), &sig) {
        return Err(OwnershipError::BadSignature);
    }
    Ok(VerifiedOwnership { address, challenge })
}

/// Checks a proof against the challenge you issued and returns the address it proves.
pub fn verify_ownership(
    chain: &ChainDomain,
    proof: &str,
    challenge: &str,
) -> Result<Address, OwnershipError> {
    let v = read_ownership_proof(chain, proof)?;
    if v.challenge != challenge.trim() {
        return Err(OwnershipError::WrongChallenge);
    }
    Ok(v.address)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet_keys::{legacy_pocket_keypair, pocket_keypair};

    const SEED: [u8; 32] = [9u8; 32];

    #[test]
    fn a_proof_verifies_against_its_challenge_and_names_the_pocket() {
        let proof =
            prove_pocket_ownership(&crate::TEST_CHAIN, &SEED, "ExampleX withdrawal 7f3a").unwrap();
        assert!(proof.starts_with(OWNERSHIP_PROOF_PREFIX));
        assert_eq!(
            verify_ownership(&crate::TEST_CHAIN, &proof, "ExampleX withdrawal 7f3a"),
            Ok(pocket_keypair(&SEED).address())
        );
        // Copy-and-paste whitespace on either side doesn't matter.
        assert_eq!(
            verify_ownership(
                &crate::TEST_CHAIN,
                &format!("  {proof}\n"),
                " ExampleX withdrawal 7f3a\n"
            ),
            Ok(pocket_keypair(&SEED).address())
        );
    }

    #[test]
    fn a_proof_for_another_challenge_is_refused() {
        let proof = prove_pocket_ownership(&crate::TEST_CHAIN, &SEED, "nonce 1").unwrap();
        assert_eq!(
            verify_ownership(&crate::TEST_CHAIN, &proof, "nonce 2"),
            Err(OwnershipError::WrongChallenge)
        );
    }

    #[test]
    fn tampering_is_caught() {
        let proof = prove_pocket_ownership(&crate::TEST_CHAIN, &SEED, "nonce 1").unwrap();
        let hex = proof.strip_prefix(OWNERSHIP_PROOF_PREFIX).unwrap();
        let mut raw = hex_decode(hex).unwrap();

        // Claim someone else's address.
        let mut other = raw.clone();
        other[1..33].copy_from_slice(pocket_keypair(&[1u8; 32]).address().as_bytes());
        let forged = format!("{OWNERSHIP_PROOF_PREFIX}{}", hex_encode(&other));
        assert_eq!(
            read_ownership_proof(&crate::TEST_CHAIN, &forged),
            Err(OwnershipError::BadSignature)
        );

        // Rewrite the challenge (same length) without re-signing.
        raw[35] ^= 1;
        let forged = format!("{OWNERSHIP_PROOF_PREFIX}{}", hex_encode(&raw));
        assert_eq!(
            read_ownership_proof(&crate::TEST_CHAIN, &forged),
            Err(OwnershipError::BadSignature)
        );

        // Truncated or not a proof at all.
        assert_eq!(
            read_ownership_proof(&crate::TEST_CHAIN, &proof[..proof.len() / 2]),
            Err(OwnershipError::Malformed)
        );
        assert_eq!(
            read_ownership_proof(&crate::TEST_CHAIN, "address:abcdef012345"),
            Err(OwnershipError::Malformed)
        );
    }

    #[test]
    fn challenges_must_be_present_and_short() {
        assert_eq!(
            prove_pocket_ownership(&crate::TEST_CHAIN, &SEED, "  \n"),
            Err(OwnershipError::EmptyChallenge)
        );
        assert_eq!(
            prove_pocket_ownership(
                &crate::TEST_CHAIN,
                &SEED,
                &"a".repeat(MAX_CHALLENGE_BYTES + 1)
            ),
            Err(OwnershipError::ChallengeTooLong)
        );
    }

    #[test]
    fn legacy_schnorr_accounts_cannot_prove() {
        assert_eq!(
            prove_ownership(
                &crate::TEST_CHAIN,
                &mut legacy_pocket_keypair(&SEED),
                "nonce"
            ),
            Err(OwnershipError::NotHybridAccount)
        );
    }
}
