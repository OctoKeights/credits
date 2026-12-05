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

//! `xcrunsigned2_`: a cold transfer request the offline device checks before it signs.
//!
//! An `xcrunsigned1_` request names only the one-time address the payment goes to, which nobody
//! can tell apart from any other: the offline device signs whatever the online device prepared.
//! A [`ColdTransferRequest`] also carries what that address was made from (the recipient's
//! private address and the 32 bytes of randomness the online device drew), the amount, fee and
//! note, so the offline device works the output out again itself
//! ([`derive_cold_payment_output`]: the one-time address, its view tag and the amount's value
//! commitment) and refuses the request if any of it differs from what it would sign.
//!
//! What is signed is unchanged: the same [`UnsignedColdTransfer`] and the same signing digest as
//! an `xcrunsigned1_` request for the same transfer, so nodes, replies and multisig shares are
//! exactly as before.

use xcr_crypto::{
    MAX_STEALTH_MEMO_BYTES, STEALTH_META_ADDRESS_BYTES, Scalar, StealthMetaAddress, StealthOutput,
    derive_stealth_output_with_memo_key, domain_hash,
};
use xcr_types::{Address, Amount, ChainDomain};
use xcr_zk::PedersenCommitment;

use super::{ColdSignError, SignedColdTransfer, UnsignedColdTransfer};
use crate::text_parts::{QR_PART_CHARS, b64url_decode, b64url_encode, split_into_parts};

/// Everything a cold transfer's output is made from, worked out the same way by the online
/// device that prepares it and the offline device that checks it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColdPaymentOutput {
    /// The on-chain output header: one-time address, view tag, and what the recipient opens it
    /// with (the ephemeral key and the ML-KEM ciphertext, announced after the payment).
    pub stealth_output: StealthOutput,
    /// The output's claim witness.
    pub kdf: [u8; 32],
    /// The key the note to the recipient is sealed with, separate from `kdf` so claiming the
    /// payment never reveals the note.
    pub memo_key: [u8; 32],
    /// Blinding of the amount's value commitment.
    pub gamma: Scalar,
    /// `amount·B + gamma·H`: the commitment the range proof is for.
    pub value_commitment: [u8; 32],
    /// Seed of the range proof's own randomness (online device only).
    pub bulletproof_seed: [u8; 32],
}

/// Works out the output of a cold transfer of `amount` to `recipient` from the transfer's
/// `entropy` and the account's `nonce`. `None` if the recipient's keys are invalid.
pub fn derive_cold_payment_output(
    recipient: &StealthMetaAddress,
    entropy: &[u8; 32],
    amount: Amount,
    nonce: u64,
) -> Option<ColdPaymentOutput> {
    let (stealth_output, kdf, memo_key) = derive_stealth_output_with_memo_key(recipient, entropy)?;
    let nonce_le = nonce.to_le_bytes();
    // From the memo key, never from `kdf`, which the recipient publishes when claiming (XCR-07).
    let gamma = Scalar::hash_from_parts("XCR.COLD.GAMMA.V2", &[&memo_key, &nonce_le]);
    let bulletproof_seed = domain_hash("XCR.COLD.BP.V2", &[&memo_key, &nonce_le]).0;
    let value_commitment = PedersenCommitment::commit(amount, gamma).to_bytes();
    Some(ColdPaymentOutput {
        stealth_output,
        kdf,
        memo_key,
        gamma,
        value_commitment,
        bulletproof_seed,
    })
}

/// `memo` as the recipient will read it: trimmed, and cut to [`MAX_STEALTH_MEMO_BYTES`] at a
/// character boundary, exactly as [`xcr_crypto::seal_stealth_memo`] seals it.
pub fn cold_memo(memo: &str) -> String {
    let trimmed = memo.trim();
    let mut end = trimmed.len().min(MAX_STEALTH_MEMO_BYTES);
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].to_owned()
}

/// A cold transfer with everything the offline device needs to check who it pays
/// (`xcrunsigned2_<url-safe base64>`).
///
/// Body: the 121 bytes of the `xcrunsigned1_` transfer, the 32-byte entropy, a recipient kind
/// (`1`: a private address), the recipient's 1,248-byte private address, then the note's length
/// (one byte, at most 64) and its UTF-8 bytes. A request is 1,403 to 1,467 bytes, 1,884 to 1,969
/// characters: three QR codes ([`Self::to_qr_parts`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColdTransferRequest {
    /// The transfer as it is signed: exactly what an `xcrunsigned1_` request carries.
    pub transfer: UnsignedColdTransfer,
    /// Who it pays: their private address.
    pub recipient: StealthMetaAddress,
    /// The randomness the online device drew for this payment's one-time address.
    pub entropy: [u8; 32],
    /// The note sent to the recipient with the payment (at most 64 bytes, possibly empty).
    pub memo: String,
}

impl ColdTransferRequest {
    pub const PREFIX: &'static str = "xcrunsigned2_";
    /// Recipient kind byte for a private (`address/private:`) address, the only kind a
    /// `FastTransfer` pays. Other values are reserved and refused.
    pub const RECIPIENT_PRIVATE: u8 = 1;
    /// Shortest body: no note.
    pub const MIN_RAW_LEN: usize =
        UnsignedColdTransfer::RAW_LEN + 32 + 1 + STEALTH_META_ADDRESS_BYTES + 1;
    /// Longest body: a 64-byte note.
    pub const MAX_RAW_LEN: usize = Self::MIN_RAW_LEN + MAX_STEALTH_MEMO_BYTES;

    /// The online device's side: builds the request for a transfer of `amount` (plus `fee`) from
    /// `from` at `nonce` to `recipient`, and the output it pays, which the online device needs
    /// for the range proof and the announcement.
    pub fn prepare(
        from: Address,
        nonce: u64,
        recipient: StealthMetaAddress,
        amount: Amount,
        fee: Amount,
        memo: &str,
        entropy: [u8; 32],
    ) -> Result<(Self, ColdPaymentOutput), ColdSignError> {
        amount
            .checked_add(fee)
            .ok_or(ColdSignError::AmountOverflow)?;
        let output = derive_cold_payment_output(&recipient, &entropy, amount, nonce)
            .ok_or(ColdSignError::RecipientMismatch)?;
        let transfer = UnsignedColdTransfer {
            from,
            to_stealth: output.stealth_output.one_time_address,
            stealth_view_tag: output.stealth_output.view_tag,
            amount,
            fee,
            nonce,
            value_commitment: output.value_commitment,
        };
        let request = Self {
            transfer,
            recipient,
            entropy,
            memo: cold_memo(memo),
        };
        Ok((request, output))
    }

    /// Works the output out again from the recipient, entropy, amount and nonce, and refuses
    /// the request unless it is the output the transfer names: the same one-time address and
    /// view tag ([`ColdSignError::RecipientMismatch`]) and the same value commitment
    /// ([`ColdSignError::AmountMismatch`]).
    pub fn check(&self) -> Result<ColdPaymentOutput, ColdSignError> {
        let t = &self.transfer;
        t.amount
            .checked_add(t.fee)
            .ok_or(ColdSignError::AmountOverflow)?;
        if self.memo != cold_memo(&self.memo) {
            return Err(ColdSignError::NotARequest);
        }
        let output = derive_cold_payment_output(&self.recipient, &self.entropy, t.amount, t.nonce)
            .ok_or(ColdSignError::RecipientMismatch)?;
        if output.stealth_output.one_time_address != t.to_stealth
            || output.stealth_output.view_tag != t.stealth_view_tag
        {
            return Err(ColdSignError::RecipientMismatch);
        }
        if output.value_commitment != t.value_commitment {
            return Err(ColdSignError::AmountMismatch);
        }
        Ok(output)
    }

    /// Checks the request ([`Self::check`]) and signs its transfer
    /// ([`UnsignedColdTransfer::sign_offline`]).
    pub fn sign_offline(
        &self,
        chain: &ChainDomain,
        master_seed: &[u8; 32],
    ) -> Result<SignedColdTransfer, ColdSignError> {
        self.check()?;
        self.transfer.sign_offline(chain, master_seed)
    }

    /// `xcrunsigned2_<url-safe base64 body>`.
    pub fn to_uri(&self) -> String {
        let memo = self.memo.as_bytes();
        let memo_len = memo.len().min(MAX_STEALTH_MEMO_BYTES);
        let mut raw = Vec::with_capacity(Self::MIN_RAW_LEN + memo_len);
        raw.extend_from_slice(&self.transfer.to_bytes());
        raw.extend_from_slice(&self.entropy);
        raw.push(Self::RECIPIENT_PRIVATE);
        raw.extend_from_slice(&self.recipient.to_bytes());
        raw.push(memo_len as u8);
        raw.extend_from_slice(&memo[..memo_len]);
        format!("{}{}", Self::PREFIX, b64url_encode(&raw))
    }

    /// Reads a whole `xcrunsigned2_` request. Only its form is checked here; what it pays is
    /// checked by [`Self::check`].
    pub fn from_uri(uri: &str) -> Result<Self, ColdSignError> {
        let body = uri
            .trim()
            .strip_prefix(Self::PREFIX)
            .ok_or(ColdSignError::NotARequest)?;
        let raw = b64url_decode(body).ok_or(ColdSignError::NotARequest)?;
        if raw.len() < Self::MIN_RAW_LEN || raw.len() > Self::MAX_RAW_LEN {
            return Err(ColdSignError::NotARequest);
        }
        let (v1, rest) = raw.split_at(UnsignedColdTransfer::RAW_LEN);
        let transfer = UnsignedColdTransfer::from_bytes(v1).ok_or(ColdSignError::NotARequest)?;
        let (entropy, rest) = rest.split_at(32);
        let (kind, rest) = rest.split_at(1);
        if kind[0] != Self::RECIPIENT_PRIVATE {
            return Err(ColdSignError::NotARequest);
        }
        let (meta, rest) = rest.split_at(STEALTH_META_ADDRESS_BYTES);
        let recipient = StealthMetaAddress::from_bytes(meta).ok_or(ColdSignError::NotARequest)?;
        let (memo_len, memo) = rest.split_at(1);
        if usize::from(memo_len[0]) != memo.len() {
            return Err(ColdSignError::NotARequest);
        }
        let memo = String::from_utf8(memo.to_vec()).map_err(|_| ColdSignError::NotARequest)?;
        Ok(Self {
            transfer,
            recipient,
            entropy: entropy.try_into().map_err(|_| ColdSignError::NotARequest)?,
            memo,
        })
    }

    /// The request as numbered `xcrpart1_` parts to show as QR codes one after another (three).
    /// The offline device reads them in any order with a [`super::ColdRequestCollector`].
    pub fn to_qr_parts(&self) -> Vec<String> {
        // At most 1,969 ASCII characters: always within the parts one code may have.
        split_into_parts(&self.to_uri(), QR_PART_CHARS).unwrap_or_default()
    }
}
