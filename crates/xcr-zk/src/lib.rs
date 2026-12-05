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

//! Confidential Commitments, **Curve25519 Pedersen Range Proofs**, and **Opt-In Encrypted
//! ISO-20022 Commercial Receipts**.
//!
//! - Layer-1 transfers remain private and unfreezable by default.
//! - Confidential outputs carry homomorphic Curve25519 `PedersenCommitment`s + AOS zero-knowledge
//!   range proofs (`RangeProof64`) proving exact balance conservation without revealing amounts.
//! - Proofs of Innocence (clean fund provenance, checked at the edge) are zero-knowledge STARKs
//!   bound to the shielded-pool notes a payment spends: `xcr_stark::pool_innocence`.

#![forbid(unsafe_code)]

pub mod bulletproof;
pub mod light_client;
pub mod range_proof;

#[cfg(test)]
pub(crate) mod torsion_vectors;

pub use bulletproof::{BulletproofRange64, InnerProductProof};
pub use light_client::{
    AuthenticatedStateTree, EpochStateHeader, StateInclusionProof, StateLeaf, SuccinctEpochProof,
};
pub use range_proof::{BitOrProof, ConfidentialTransferProof, PedersenCommitment, RangeProof64};

use xcr_crypto::domain_hash;
use xcr_types::{Amount, Hash32};

/// Blinded confidential note commitment hiding an `Amount` on-chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlindedCommitment(pub Hash32);

impl BlindedCommitment {
    pub fn commit(amount: Amount, blinding_factor: &[u8; 32]) -> Self {
        Self(domain_hash(
            "XCR.ZK.COMMIT.V1",
            &[&amount.bits().to_le_bytes(), blinding_factor],
        ))
    }

    pub fn verify_opening(&self, amount: Amount, blinding_factor: &[u8; 32]) -> bool {
        Self::commit(amount, blinding_factor) == *self
    }
}

/// Structured commercial / point-of-sale invoice metadata aligned with ISO 20022 (`remt` / `pacs`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Iso20022Memo {
    pub message_id: String,
    pub purpose_code: [u8; 4], // e.g., *b"GDDS" (Goods), *b"SALA" (Salary)
    pub jurisdiction: String,
    pub invoice_ref: String,
    pub tax_amount: Amount,
}

impl Iso20022Memo {
    pub fn serialize(&self) -> Vec<u8> {
        let cap = 24 + self.message_id.len() + self.jurisdiction.len() + self.invoice_ref.len();
        let mut out = Vec::with_capacity(cap);
        push_lp_str(&mut out, &self.message_id);
        out.extend_from_slice(&self.purpose_code);
        push_lp_str(&mut out, &self.jurisdiction);
        push_lp_str(&mut out, &self.invoice_ref);
        out.extend_from_slice(&self.tax_amount.bits().to_le_bytes());
        out
    }

    pub fn deserialize(bytes: &[u8]) -> Option<Self> {
        let mut pos = 0usize;
        let message_id = read_lp_str(bytes, &mut pos)?;
        if pos + 4 > bytes.len() {
            return None;
        }
        let purpose_code: [u8; 4] = bytes[pos..pos + 4].try_into().ok()?;
        pos += 4;
        let jurisdiction = read_lp_str(bytes, &mut pos)?;
        let invoice_ref = read_lp_str(bytes, &mut pos)?;
        if pos + 8 != bytes.len() {
            return None;
        }
        let tax_bits = u64::from_le_bytes(bytes[pos..pos + 8].try_into().ok()?);
        Some(Self {
            message_id,
            purpose_code,
            jurisdiction,
            invoice_ref,
            tax_amount: Amount::from_bits(tax_bits),
        })
    }
}

/// End-to-end encrypted ISO-20022 commercial receipt readable strictly via `view_key`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedIso20022Receipt {
    pub nonce: [u8; 16],
    pub ciphertext: Vec<u8>,
    pub auth_tag: Hash32,
}

impl EncryptedIso20022Receipt {
    pub fn encrypt(memo: &Iso20022Memo, view_key: &[u8; 32], nonce: [u8; 16]) -> Self {
        let plain = memo.serialize();
        let ciphertext = xor_keystream(&plain, view_key, &nonce);
        let auth_tag = domain_hash("XCR.ISO20022.MAC.V1", &[view_key, &nonce, &ciphertext]);
        Self {
            nonce,
            ciphertext,
            auth_tag,
        }
    }

    pub fn decrypt(&self, view_key: &[u8; 32]) -> Option<Iso20022Memo> {
        let expected_tag = domain_hash(
            "XCR.ISO20022.MAC.V1",
            &[view_key, &self.nonce, &self.ciphertext],
        );
        if expected_tag != self.auth_tag {
            return None;
        }
        let plain = xor_keystream(&self.ciphertext, view_key, &self.nonce);
        Iso20022Memo::deserialize(&plain)
    }
}

fn xor_keystream(input: &[u8], key: &[u8; 32], nonce: &[u8; 16]) -> Vec<u8> {
    let mut out = vec![0u8; input.len()];
    for (block_idx, chunk) in input.chunks(32).enumerate() {
        let ctr = (block_idx as u64).to_le_bytes();
        let stream = domain_hash("XCR.ISO20022.ENC.V1", &[key, nonce, &ctr]).0;
        let base = block_idx * 32;
        for (i, &b) in chunk.iter().enumerate() {
            out[base + i] = b ^ stream[i];
        }
    }
    out
}

fn push_lp_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn read_lp_str(bytes: &[u8], pos: &mut usize) -> Option<String> {
    if *pos + 4 > bytes.len() {
        return None;
    }
    let len = u32::from_le_bytes(bytes[*pos..*pos + 4].try_into().ok()?) as usize;
    *pos += 4;
    if *pos + len > bytes.len() {
        return None;
    }
    let s = core::str::from_utf8(&bytes[*pos..*pos + len])
        .ok()?
        .to_owned();
    *pos += len;
    Some(s)
}

mod release_probe;

pub use release_probe::release_probe;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_iso20022_receipt_opens_only_with_its_view_key() {
        let memo = Iso20022Memo {
            message_id: "PACS-2026-0001".to_owned(),
            purpose_code: *b"GDDS",
            jurisdiction: "AU".to_owned(),
            invoice_ref: "INV-8841".to_owned(),
            tax_amount: Amount::from_chips(250).unwrap(),
        };
        let view_key = [0x55; 32];
        let wrong_key = [0x66; 32];
        let receipt = EncryptedIso20022Receipt::encrypt(&memo, &view_key, [0x12; 16]);
        assert_eq!(receipt.decrypt(&view_key).unwrap(), memo);
        assert!(receipt.decrypt(&wrong_key).is_none());
    }
}
