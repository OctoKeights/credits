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

//! **Air-gapped cold signing** (`xcrunsigned2_` request, `xcrsigned2_` reply).
//!
//! Turns any offline phone, Raspberry Pi, or spare laptop (with Wi-Fi/Bluetooth permanently off)
//! into a cold wallet:
//! 1. **Online watch-only device:** prepares a [`ColdTransferRequest`] (`xcrunsigned2_`, three
//!    QR codes) alongside the public Bulletproof bundle. It holds no private key.
//! 2. **Air-gapped device:** scans the request ([`ColdRequestCollector`]), works out from the
//!    recipient's private address where the payment really goes and refuses it if that isn't the
//!    transfer it would sign, shows the owner who it pays, the amount, fee and total
//!    ([`ColdSignRequest::review`], [`ColdReview`]), and signs the transaction id with its hybrid
//!    Schnorr + ML-DSA-65 key ([`ColdSignRequest::sign_offline`]). The reply
//!    ([`SignedColdTransfer`]) carries the whole signature and its key bundle, 5,391 bytes, so it
//!    is shown as [`SignedColdTransfer::SINGLE_KEY_QR_PARTS`] QR codes one after another
//!    ([`SignedColdTransfer::to_qr_parts`], [`crate::text_parts`]).
//! 3. **Online watch-only device:** scans the codes in any order with a [`ColdReplyCollector`],
//!    which joins them, checks that the reply answers this exact transfer and that both halves
//!    of the signature verify, and hands back the transaction to broadcast.
//!
//! The older request, an [`UnsignedColdTransfer`] (`xcrunsigned1_`, 121 bytes, one QR code),
//! names only the one-time address the payment goes to. It is still read and signed, for
//! watch-only wallets that haven't been updated, but the review says
//! [`RECIPIENT_NOT_CHECKED`]. Both requests sign the same transfer with the same digest.
//!
//! Private payments sent to a cold wallet are claimed the same way: see
//! [`ColdClaimRequest`] (`xcrclaimreq1_`, `xcrclaimsig1_`).
//!
//! **Only quantum-safe signatures cross the air gap.** A reply holds a hybrid signature with its
//! key bundle, or a multisig of such signatures ([`crate::multisig`]), and nothing else: a
//! Schnorr-only signature can't be put in a reply, read from one, or attached to a transfer, on
//! any network. The earlier `xcrsigned1_` reply could hold a signature of any scheme, so it is
//! retired and refused by name ([`ColdSignError::RetiredReplyFormat`]).

use core::fmt;

use xcr_consensus::tx_signing_digest;
use xcr_crypto::{
    HYBRID_SIGNATURE_WITH_KEY_BYTES, MAX_MULTISIG_SIGNATURE_BYTES, PublicKey, Signature,
    domain_hash, verify_account_spend,
};
use xcr_types::ChainDomain;
use xcr_types::{Address, Amount, Hash32, Transaction, TransactionKind};

use crate::hex::{hex_decode, hex_encode};
use crate::qr::{QrCode, QrError};
use crate::text_parts::{
    MAX_PARTS, PartCollector, PartProgress, QR_PART_CHARS, b64url_decode, b64url_encode,
    parse_part, split_into_parts,
};

/// Why a cold-signing step was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColdSignError {
    /// An `xcrsigned1_` reply. That format could carry a Schnorr-only signature, so it is no
    /// longer read at all.
    RetiredReplyFormat,
    /// Not an `xcrsigned2_` reply, or one that is cut short or damaged.
    NotAReply,
    /// The signature is not a hybrid signature with its key bundle, nor a multisig of them.
    SignatureNotHybrid,
    /// The account key is not a hybrid key or a multisig of hybrid keys.
    AccountNotQuantumSafe,
    /// The signing wallet does not own the transfer's `from` Pocket.
    WrongWallet,
    /// The account key does not hash to the transfer's `from` Pocket.
    WrongAccountKey,
    /// The reply answers a different transfer.
    DifferentTransfer,
    /// The signature does not verify for this account and transfer.
    InvalidSignature,
    /// Not a cold-signing request this device reads, or one that is cut short or damaged.
    NotARequest,
    /// The one-time address or view tag is not the one the named recipient's private address
    /// makes: the transfer would pay someone else.
    RecipientMismatch,
    /// The value commitment is not the one the amount makes.
    AmountMismatch,
    /// The amount and fee, or the claimed amounts, add up to more than an amount can hold.
    AmountOverflow,
    /// A claim request names a payment this wallet's stealth keys did not receive.
    NotYourPayment,
    /// A claim request would sweep payments into a Pocket that isn't this wallet's own.
    ClaimToAnotherPocket,
    /// A claim request or reply with no payment, or more than [`MAX_COLD_CLAIMS`].
    TooManyClaims,
    /// The claim reply answers a different claim request.
    DifferentClaimRequest,
}

impl ColdSignError {
    /// What went wrong, in words for the owner.
    pub const fn message(self) -> &'static str {
        match self {
            Self::RetiredReplyFormat => {
                "`xcrsigned1_` replies are no longer accepted: sign the transfer again with a current wallet to get an `xcrsigned2_` reply"
            }
            Self::NotAReply => "not a complete `xcrsigned2_` cold-signing reply",
            Self::SignatureNotHybrid => {
                "the reply must carry a hybrid (Schnorr + ML-DSA-65) signature with its key bundle, or a multisig of them"
            }
            Self::AccountNotQuantumSafe => {
                "cold signing needs a hybrid (Schnorr + ML-DSA-65) or hybrid multisig account key"
            }
            Self::WrongWallet => "this wallet does not own the transfer's `from` Pocket",
            Self::WrongAccountKey => "the account key does not match the transfer's `from` Pocket",
            Self::DifferentTransfer => "the reply answers a different transfer",
            Self::InvalidSignature => "the reply's signature does not verify for this account",
            Self::NotARequest => {
                "not a complete cold-signing request (`xcrunsigned2_`, `xcrunsigned1_` or `xcrclaimreq1_`)"
            }
            Self::RecipientMismatch => {
                "the request does not pay the recipient it names: its one-time address isn't the one their private address makes, so it was changed and is refused"
            }
            Self::AmountMismatch => {
                "the request's value commitment doesn't match its amount, so it was changed and is refused"
            }
            Self::AmountOverflow => "the amounts add up to more than an amount can hold",
            Self::NotYourPayment => {
                "the claim request names a payment that wasn't sent to this wallet"
            }
            Self::ClaimToAnotherPocket => {
                "the claim request would move the payments into a Pocket that isn't this wallet's own, so it is refused"
            }
            Self::TooManyClaims => "a claim request holds between 1 and 8 payments",
            Self::DifferentClaimRequest => "the reply answers a different claim request",
        }
    }
}

impl fmt::Display for ColdSignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for ColdSignError {}

/// The one rule for which accounts may be cold-signed for: a hybrid key or a multisig of hybrid
/// keys, on every network.
pub fn require_quantum_safe_account(account_key: &PublicKey) -> Result<(), ColdSignError> {
    if account_key.scheme.is_quantum_safe_account() {
        Ok(())
    } else {
        Err(ColdSignError::AccountNotQuantumSafe)
    }
}

/// `true` for a hybrid signature that carries its key bundle.
fn is_self_contained_hybrid(signature: &Signature) -> bool {
    matches!(
        signature,
        Signature::Hybrid {
            key_bundle: Some(_),
            ..
        }
    )
}

mod checked;
mod claims;
mod signer;

// In reading order, one group each: the developer site lists the module's items in this order,
// and rustfmt sorts `use` lines that touch.
pub use checked::*;

pub use signer::*;

pub use claims::*;

/// Compact `121-byte` unsigned FastTransfer request (`255` ASCII chars as `xcrunsigned1_<242-hex>`).
///
/// It names only the one-time address it pays, so an offline device can't check the recipient:
/// prefer a [`ColdTransferRequest`] (`xcrunsigned2_`), which signs the same transfer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsignedColdTransfer {
    pub from: Address,
    pub to_stealth: Address,
    pub stealth_view_tag: u8,
    pub amount: Amount,
    pub fee: Amount,
    pub nonce: u64,
    pub value_commitment: [u8; 32],
}

/// The air-gapped device's reply: the id of the transfer it signed and the account's signature
/// over it (`xcrsigned2_<url-safe base64: tx_id (32) ‖ signature>`).
///
/// The signature is always a hybrid signature with its key bundle (5,359 bytes), or a multisig
/// of them; [`Self::new`] and [`Self::from_uri`] refuse anything else, so no other kind can
/// reach a watch-only wallet through a reply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedColdTransfer {
    tx_id: Hash32,
    signature: Signature,
}

impl UnsignedColdTransfer {
    pub const PREFIX: &'static str = "xcrunsigned1_";
    pub const RAW_LEN: usize = 121;

    pub fn to_transaction_kind(&self) -> TransactionKind {
        let commitment = domain_hash("XCR.CLI.COMMIT_TAG.V1", &[&self.value_commitment]);
        TransactionKind::FastTransfer {
            from: self.from,
            to_stealth: self.to_stealth,
            stealth_view_tag: self.stealth_view_tag,
            amount: self.amount,
            fee: self.fee,
            nonce: self.nonce,
            commitment,
            innocence_nullifier: None,
        }
    }

    /// The digest the cold device signs: this transfer on the network `chain`.
    pub fn signing_digest(&self, chain: &ChainDomain) -> Hash32 {
        tx_signing_digest(chain, &self.to_transaction_kind())
    }

    /// The 121-byte body of an `xcrunsigned1_` request.
    pub fn to_bytes(&self) -> [u8; Self::RAW_LEN] {
        let mut raw = [0u8; Self::RAW_LEN];
        raw[0..32].copy_from_slice(self.from.as_bytes());
        raw[32..64].copy_from_slice(self.to_stealth.as_bytes());
        raw[64] = self.stealth_view_tag;
        raw[65..73].copy_from_slice(&self.amount.bits().to_le_bytes());
        raw[73..81].copy_from_slice(&self.fee.bits().to_le_bytes());
        raw[81..89].copy_from_slice(&self.nonce.to_le_bytes());
        raw[89..121].copy_from_slice(&self.value_commitment);
        raw
    }

    /// Reads [`Self::to_bytes`].
    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        if raw.len() != Self::RAW_LEN {
            return None;
        }
        let mut from = [0u8; 32];
        from.copy_from_slice(&raw[0..32]);
        let mut to_stealth = [0u8; 32];
        to_stealth.copy_from_slice(&raw[32..64]);
        let stealth_view_tag = raw[64];
        let amount = Amount::from_bits(u64::from_le_bytes(raw[65..73].try_into().ok()?));
        let fee = Amount::from_bits(u64::from_le_bytes(raw[73..81].try_into().ok()?));
        let nonce = u64::from_le_bytes(raw[81..89].try_into().ok()?);
        let mut value_commitment = [0u8; 32];
        value_commitment.copy_from_slice(&raw[89..121]);
        Some(Self {
            from: Address::from_bytes(from),
            to_stealth: Address::from_bytes(to_stealth),
            stealth_view_tag,
            amount,
            fee,
            nonce,
            value_commitment,
        })
    }

    pub fn to_uri(&self) -> String {
        format!("{}{}", Self::PREFIX, hex_encode(&self.to_bytes()))
    }

    pub fn from_uri(uri: &str) -> Option<Self> {
        let hex_part = uri.trim().strip_prefix(Self::PREFIX)?;
        Self::from_bytes(&hex_decode(hex_part)?)
    }

    pub fn to_qr_code(&self) -> Result<QrCode, QrError> {
        QrCode::encode_str(&self.to_uri())
    }

    /// Signs this transfer on the air-gapped device with the wallet's hybrid pocket key (zero
    /// network I/O). The signature carries the key bundle, so the watch-only device checks both
    /// halves with no chain state and a node accepts it whether or not this is the account's
    /// first spend. There is no fallback to any other kind of signature.
    pub fn sign_offline(
        &self,
        chain: &ChainDomain,
        master_seed: &[u8; 32],
    ) -> Result<SignedColdTransfer, ColdSignError> {
        let mut kp = crate::wallet_keys::pocket_keypair(master_seed);
        if kp.address() != self.from {
            return Err(ColdSignError::WrongWallet);
        }
        let tx_id = self.signing_digest(chain);
        let signature = kp
            .sign_publishing_key_bundle(tx_id.as_bytes())
            .ok_or(ColdSignError::SignatureNotHybrid)?;
        SignedColdTransfer::new(tx_id, signature)
    }

    /// Turns this transfer and the air-gapped device's reply into the transaction to broadcast.
    ///
    /// `account_key` must be a hybrid or hybrid multisig key that hashes to `from`, the reply
    /// must name this exact transfer, and its signature must pass
    /// [`xcr_crypto::verify_account_spend`], the rule every node applies, as for an account
    /// whose key bundle isn't on chain yet (the strictest case: both halves are checked against
    /// the bundle the signature carries).
    pub fn attach_verified_signature(
        &self,
        chain: &ChainDomain,
        signed: &SignedColdTransfer,
        account_key: &PublicKey,
    ) -> Result<Transaction, ColdSignError> {
        require_quantum_safe_account(account_key)?;
        if account_key.to_address() != self.from {
            return Err(ColdSignError::WrongAccountKey);
        }
        let expected_id = self.signing_digest(chain);
        if signed.tx_id != expected_id {
            return Err(ColdSignError::DifferentTransfer);
        }
        verify_account_spend(account_key, expected_id.as_bytes(), &signed.signature, None)
            .map_err(|_| ColdSignError::InvalidSignature)?;
        Ok(Transaction {
            id: expected_id,
            kind: self.to_transaction_kind(),
            signature_bytes: signed.signature.to_bytes(),
        })
    }
}

/// Characters of an `xcrsigned2_` reply whose decoded body is `raw_len` bytes.
const fn reply_chars(raw_len: usize) -> usize {
    SignedColdTransfer::PREFIX.len() + (raw_len * 4).div_ceil(3)
}

impl SignedColdTransfer {
    pub const PREFIX: &'static str = "xcrsigned2_";
    /// Prefix of the retired reply format, which is refused wherever a reply is read.
    pub const RETIRED_PREFIX: &'static str = "xcrsigned1_";
    /// Decoded length of a single-key reply: `tx_id` (32) and a hybrid signature with its key
    /// bundle (5,359). Every single-key reply is exactly this long, first spend or not.
    pub const SINGLE_KEY_RAW_LEN: usize = 32 + HYBRID_SIGNATURE_WITH_KEY_BYTES;
    /// Longest decoded reply: `tx_id` and the largest multisig signature (eight members).
    pub const MAX_RAW_LEN: usize = 32 + MAX_MULTISIG_SIGNATURE_BYTES;
    /// QR codes a single-key reply is shown as (`9`).
    pub const SINGLE_KEY_QR_PARTS: usize =
        reply_chars(Self::SINGLE_KEY_RAW_LEN).div_ceil(QR_PART_CHARS);
    /// QR codes the longest reply is shown as (`73`, an 8-of-8 multisig).
    pub const MAX_QR_PARTS: usize = reply_chars(Self::MAX_RAW_LEN).div_ceil(QR_PART_CHARS);

    /// Pairs a transfer id with the account's signature over it. Refuses any signature that is
    /// not a hybrid signature with its key bundle or a multisig of such signatures.
    pub fn new(tx_id: Hash32, signature: Signature) -> Result<Self, ColdSignError> {
        let quantum_safe = match &signature {
            Signature::Hybrid { .. } => is_self_contained_hybrid(&signature),
            Signature::Multisig { shares, .. } => {
                !shares.is_empty() && shares.iter().all(|(_, s)| is_self_contained_hybrid(s))
            }
            Signature::FastSchnorr { .. } | Signature::PqWots { .. } => false,
        };
        if quantum_safe {
            Ok(Self { tx_id, signature })
        } else {
            Err(ColdSignError::SignatureNotHybrid)
        }
    }

    /// Id (signing digest) of the transfer this reply signs.
    pub const fn tx_id(&self) -> Hash32 {
        self.tx_id
    }

    /// The account's signature over [`Self::tx_id`].
    pub const fn signature(&self) -> &Signature {
        &self.signature
    }

    /// `xcrsigned2_<url-safe base64: tx_id (32) ‖ signature>`: 7,199 characters for a
    /// single-key reply.
    pub fn to_uri(&self) -> String {
        let sig = self.signature.to_bytes();
        let mut raw = Vec::with_capacity(32 + sig.len());
        raw.extend_from_slice(self.tx_id.as_bytes());
        raw.extend_from_slice(&sig);
        format!("{}{}", Self::PREFIX, b64url_encode(&raw))
    }

    /// Reads a whole `xcrsigned2_` reply. An `xcrsigned1_` reply is refused by name, whatever it
    /// holds.
    pub fn from_uri(uri: &str) -> Result<Self, ColdSignError> {
        let uri = uri.trim();
        if uri.starts_with(Self::RETIRED_PREFIX) {
            return Err(ColdSignError::RetiredReplyFormat);
        }
        let body = uri
            .strip_prefix(Self::PREFIX)
            .ok_or(ColdSignError::NotAReply)?;
        let raw = b64url_decode(body).ok_or(ColdSignError::NotAReply)?;
        if raw.len() <= 32 || raw.len() > Self::MAX_RAW_LEN {
            return Err(ColdSignError::NotAReply);
        }
        let mut tx_id = [0u8; 32];
        tx_id.copy_from_slice(&raw[..32]);
        let signature = Signature::from_bytes(&raw[32..]).ok_or(ColdSignError::NotAReply)?;
        Self::new(Hash32::from_bytes(tx_id), signature)
    }

    /// The reply as numbered `xcrpart1_` parts of at most [`QR_PART_CHARS`] characters of code
    /// each, to show as QR codes one after another ([`crate::text_parts`]). The watch-only
    /// device reads them in any order with a [`ColdReplyCollector`].
    pub fn to_qr_parts(&self) -> Vec<String> {
        // `MAX_QR_PARTS <= MAX_PARTS` is checked at compile time below, and the reply is ASCII.
        split_into_parts(&self.to_uri(), QR_PART_CHARS).unwrap_or_default()
    }

    /// [`Self::to_qr_parts`] as QR codes (each about Version 20).
    pub fn to_qr_codes(&self) -> Result<Vec<QrCode>, QrError> {
        self.to_qr_parts()
            .iter()
            .map(|part| QrCode::encode_str(part))
            .collect()
    }
}

// Even the longest reply splits into fewer parts than one code may have.
const _: () = assert!(SignedColdTransfer::MAX_QR_PARTS <= MAX_PARTS);

/// Where collecting a reply stands after one more scan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ColdReplyProgress {
    /// Still collecting: `have` of `count` parts so far (`0` of `0` before the first).
    Partial { have: usize, count: usize },
    /// Every part arrived, the reply answers this transfer and its signature verifies: the
    /// transaction to broadcast.
    Complete(Box<Transaction>),
}

/// The watch-only device's side of the air gap: collects the QR parts of the reply to **one**
/// prepared transfer and turns them into the signed transaction.
///
/// Parts may arrive in any order and any number of times. A reply is only ever returned whole
/// and checked: its parts must join into the code they were split from
/// ([`crate::text_parts::PartCollector`], which starts over if a part of another code arrives),
/// that code must be an `xcrsigned2_` reply naming this transfer, and its signature must verify
/// for the account ([`UnsignedColdTransfer::attach_verified_signature`]). The first part of a
/// reply starts with the transfer id, so a reply to a different transfer is refused as soon as
/// that part is read.
///
/// The part checks catch accidents (a stray code in view, a misread, two replies on screen).
/// What makes a reply valid is the last step alone: the signature check on the joined whole.
#[derive(Clone, Debug)]
pub struct ColdReplyCollector {
    chain: ChainDomain,
    unsigned: UnsignedColdTransfer,
    account_key: PublicKey,
    /// How every reply to this transfer starts: the prefix and the transfer id's leading
    /// base64 characters.
    expected_head: String,
    parts: PartCollector,
}

/// Leading characters of a reply fixed by its transfer id alone: the prefix and the 42 base64
/// characters that encode only `tx_id` bits (the 43rd also holds signature bits).
const REPLY_HEAD_CHARS: usize = SignedColdTransfer::PREFIX.len() + 42;

impl ColdReplyCollector {
    /// Starts collecting the reply to `unsigned`, signed for the network `chain`, which spends
    /// from the account `account_key`. Refuses an account key that is not hybrid or hybrid multisig, or isn't this transfer's
    /// `from`.
    pub fn new(
        chain: ChainDomain,
        unsigned: UnsignedColdTransfer,
        account_key: PublicKey,
    ) -> Result<Self, ColdSignError> {
        require_quantum_safe_account(&account_key)?;
        if account_key.to_address() != unsigned.from {
            return Err(ColdSignError::WrongAccountKey);
        }
        let mut expected_head = format!(
            "{}{}",
            SignedColdTransfer::PREFIX,
            b64url_encode(unsigned.signing_digest(&chain).as_bytes())
        );
        expected_head.truncate(REPLY_HEAD_CHARS);
        Ok(Self {
            chain,
            unsigned,
            account_key,
            expected_head,
            parts: PartCollector::new(),
        })
    }

    /// Parts collected so far and how many the reply has (`(0, 0)` before the first).
    pub fn progress(&self) -> (usize, usize) {
        self.parts.progress()
    }

    /// Forgets the parts collected so far.
    pub fn reset(&mut self) {
        self.parts.reset();
    }

    /// Adds one scanned QR code, or pasted text holding several parts or the whole reply. On
    /// any error the parts collected so far are dropped, so scanning can simply start again.
    pub fn add(&mut self, scanned: &str) -> Result<ColdReplyProgress, ColdSignError> {
        let result = self.add_inner(scanned);
        if result.is_err() {
            self.parts.reset();
        }
        result
    }

    fn add_inner(&mut self, scanned: &str) -> Result<ColdReplyProgress, ColdSignError> {
        for part in scanned.split_whitespace().filter_map(parse_part) {
            if part.index == 1 {
                self.check_head(&part.text)?;
            }
        }
        match self.parts.add(scanned) {
            PartProgress::Partial { have, count } => Ok(ColdReplyProgress::Partial { have, count }),
            PartProgress::Whole(code) | PartProgress::Complete(code) => {
                let signed = SignedColdTransfer::from_uri(&code)?;
                let tx = self.unsigned.attach_verified_signature(
                    &self.chain,
                    &signed,
                    &self.account_key,
                )?;
                Ok(ColdReplyProgress::Complete(Box::new(tx)))
            }
        }
    }

    /// Checks the start of a reply (its first part) against this transfer.
    fn check_head(&self, start: &str) -> Result<(), ColdSignError> {
        let n = start.len().min(self.expected_head.len());
        let (start, expected) = (&start.as_bytes()[..n], &self.expected_head.as_bytes()[..n]);
        if start == expected {
            return Ok(());
        }
        let retired = SignedColdTransfer::RETIRED_PREFIX.as_bytes();
        let current = SignedColdTransfer::PREFIX.as_bytes();
        Err(if start.starts_with(retired) {
            ColdSignError::RetiredReplyFormat
        } else if start.starts_with(current) {
            ColdSignError::DifferentTransfer
        } else {
            ColdSignError::NotAReply
        })
    }
}

#[cfg(test)]
mod checked_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet_keys::{legacy_pocket_keypair, pocket_keypair};
    use xcr_crypto::{HYBRID_SIGNATURE_BYTES, Keypair, SignatureScheme};

    const COLD_SEED: [u8; 32] = [0x81; 32];

    fn unsigned_from(from: Address, nonce: u64) -> UnsignedColdTransfer {
        UnsignedColdTransfer {
            from,
            to_stealth: Address::from_bytes([0x55; 32]),
            stealth_view_tag: 0x2A,
            amount: Amount::from_chips(1_250).unwrap(),
            fee: Amount::from_bits(500),
            nonce,
            value_commitment: [0x33; 32],
        }
    }

    fn cold_account() -> (Keypair, UnsignedColdTransfer) {
        let kp = pocket_keypair(&COLD_SEED);
        let unsigned = unsigned_from(kp.address(), 7);
        (kp, unsigned)
    }

    /// What a watch-only device's camera does: reads the codes in the order given.
    fn scan(
        collector: &mut ColdReplyCollector,
        codes: &[&String],
    ) -> Result<Option<Transaction>, ColdSignError> {
        for code in codes {
            if let ColdReplyProgress::Complete(tx) = collector.add(code)? {
                return Ok(Some(*tx));
            }
        }
        Ok(None)
    }

    /// Replaces the id in a part's header, as someone trying to pass it off as a part of
    /// another code would.
    fn with_part_id(part: &str, id_from: &str) -> String {
        let id = &id_from["xcrpart1_".len().."xcrpart1_".len() + 8];
        format!("xcrpart1_{id}{}", &part["xcrpart1_".len() + 8..])
    }

    #[test]
    fn request_fits_one_qr_and_reply_is_hybrid_in_nine_qr_parts() {
        let (kp, unsigned) = cold_account();
        let u_uri = unsigned.to_uri();
        assert_eq!(u_uri.len(), 255); // Within the 271-byte Version 10 QR limit.
        assert!(unsigned.to_qr_code().is_ok());

        let parsed_u = UnsignedColdTransfer::from_uri(&u_uri).unwrap();
        let signed = parsed_u
            .sign_offline(&crate::TEST_CHAIN, &COLD_SEED)
            .unwrap();
        assert_eq!(signed.tx_id(), unsigned.signing_digest(&crate::TEST_CHAIN));
        // Both halves and the key bundle: never a bare or Schnorr-only signature.
        assert!(is_self_contained_hybrid(signed.signature()));
        assert_eq!(
            signed.signature().to_bytes().len(),
            HYBRID_SIGNATURE_WITH_KEY_BYTES
        );

        let s_uri = signed.to_uri();
        assert!(s_uri.starts_with("xcrsigned2_"));
        assert_eq!(s_uri.len(), 7_199);
        assert_eq!(SignedColdTransfer::from_uri(&s_uri).unwrap(), signed);

        // The worst case for one key is every case: the bundle always travels.
        assert_eq!(SignedColdTransfer::SINGLE_KEY_QR_PARTS, 9);
        let parts = signed.to_qr_parts();
        assert_eq!(parts.len(), SignedColdTransfer::SINGLE_KEY_QR_PARTS);
        let codes = signed.to_qr_codes().unwrap();
        assert_eq!(codes.len(), parts.len());
        // Each part is a code a phone reads off a screen (Version 20 holds 858 bytes).
        assert!(parts.iter().all(|p| p.len() <= 858));
        assert!(codes.iter().all(|c| c.version() <= 20));

        let mut collector =
            ColdReplyCollector::new(crate::TEST_CHAIN, unsigned.clone(), kp.public_key()).unwrap();
        let tx = scan(&mut collector, &parts.iter().collect::<Vec<_>>())
            .unwrap()
            .expect("all parts were scanned");
        assert_eq!(tx.id, unsigned.signing_digest(&crate::TEST_CHAIN));
        assert_eq!(tx.kind, unsigned.to_transaction_kind());
        assert_eq!(tx.signature_bytes.len(), HYBRID_SIGNATURE_WITH_KEY_BYTES);
    }

    #[test]
    fn longest_multisig_reply_still_splits_into_parts() {
        assert_eq!(SignedColdTransfer::MAX_RAW_LEN, 43_196);
        // Within the parts one code may have (checked at compile time too).
        assert_eq!(SignedColdTransfer::MAX_QR_PARTS, 73);
        assert_eq!(MAX_PARTS, 250);
    }

    #[test]
    fn a_reply_signed_for_another_network_or_genesis_is_refused() {
        let (kp, unsigned) = cold_account();
        let signed = unsigned
            .sign_offline(&crate::TEST_CHAIN, &COLD_SEED)
            .unwrap();
        assert!(
            unsigned
                .attach_verified_signature(&crate::TEST_CHAIN, &signed, &kp.public_key())
                .is_ok()
        );
        let other_network = ChainDomain::new("xcr-other-network", crate::TEST_CHAIN.genesis_hash);
        let other_genesis = ChainDomain::new(crate::TEST_CHAIN.chain_id, Hash32([0x5e; 32]));
        for chain in [other_network, other_genesis] {
            assert_ne!(unsigned.signing_digest(&chain), signed.tx_id());
            assert_eq!(
                unsigned.attach_verified_signature(&chain, &signed, &kp.public_key()),
                Err(ColdSignError::DifferentTransfer)
            );
            let mut c = ColdReplyCollector::new(chain, unsigned.clone(), kp.public_key()).unwrap();
            assert_eq!(
                c.add(&signed.to_qr_parts()[0]),
                Err(ColdSignError::DifferentTransfer)
            );
        }
    }

    #[test]
    fn parts_join_in_any_order_with_repeats() {
        let (kp, unsigned) = cold_account();
        let signed = unsigned
            .sign_offline(&crate::TEST_CHAIN, &COLD_SEED)
            .unwrap();
        let parts = signed.to_qr_parts();
        let n = parts.len();

        // Backwards, forwards, and a shuffled pass in which every part is seen twice or more.
        let backwards: Vec<&String> = parts.iter().rev().collect();
        let stride: Vec<&String> = (0..3 * n).map(|i| &parts[(i * 4 + 5) % n]).collect();
        let mut with_repeats: Vec<&String> = Vec::new();
        for p in &parts {
            with_repeats.extend([p, p, &parts[0]]);
        }
        for order in [backwards, stride, with_repeats] {
            let mut c =
                ColdReplyCollector::new(crate::TEST_CHAIN, unsigned.clone(), kp.public_key())
                    .unwrap();
            let tx = scan(&mut c, &order).unwrap().expect("every part was seen");
            assert_eq!(tx.signature_bytes, signed.signature().to_bytes());
            // A finished collector is empty again.
            assert_eq!(c.progress(), (0, 0));
        }

        // Progress counts distinct parts only.
        let mut c =
            ColdReplyCollector::new(crate::TEST_CHAIN, unsigned.clone(), kp.public_key()).unwrap();
        for _ in 0..3 {
            assert_eq!(
                c.add(&parts[2]).unwrap(),
                ColdReplyProgress::Partial { have: 1, count: n }
            );
        }
        // Parts pasted together as text, or the whole reply pasted, work too.
        let pasted = parts.join("\n");
        assert!(matches!(
            c.add(&pasted).unwrap(),
            ColdReplyProgress::Complete(_)
        ));
        assert!(matches!(
            c.add(&signed.to_uri()).unwrap(),
            ColdReplyProgress::Complete(_)
        ));
    }

    #[test]
    fn a_missing_part_never_completes() {
        let (kp, unsigned) = cold_account();
        let parts = unsigned
            .sign_offline(&crate::TEST_CHAIN, &COLD_SEED)
            .unwrap()
            .to_qr_parts();
        for missing in 0..parts.len() {
            let mut c =
                ColdReplyCollector::new(crate::TEST_CHAIN, unsigned.clone(), kp.public_key())
                    .unwrap();
            let seen: Vec<&String> = parts
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != missing)
                .map(|(_, p)| p)
                .chain(parts.iter().filter(|p| **p != parts[missing]))
                .collect();
            assert_eq!(scan(&mut c, &seen).unwrap(), None, "part {missing} missing");
            assert_eq!(c.progress(), (parts.len() - 1, parts.len()));
        }
        // A reply cut short is not a reply.
        let uri = unsigned
            .sign_offline(&crate::TEST_CHAIN, &COLD_SEED)
            .unwrap()
            .to_uri();
        assert_eq!(
            SignedColdTransfer::from_uri(&uri[..uri.len() - 4]),
            Err(ColdSignError::NotAReply)
        );
        assert_eq!(
            SignedColdTransfer::from_uri(&uri[..SignedColdTransfer::PREFIX.len() + 40]),
            Err(ColdSignError::NotAReply)
        );
    }

    #[test]
    fn a_corrupt_part_never_yields_a_transaction() {
        let (kp, unsigned) = cold_account();
        let signed = unsigned
            .sign_offline(&crate::TEST_CHAIN, &COLD_SEED)
            .unwrap();
        let parts = signed.to_qr_parts();
        for damaged in 0..parts.len() {
            // Change one character of the code carried by this part.
            let mut bad = parts.clone();
            let at = bad[damaged].len() - 7;
            let old = bad[damaged].as_bytes()[at];
            let new = if old == b'A' { "B" } else { "A" };
            bad[damaged].replace_range(at..=at, new);

            let mut c =
                ColdReplyCollector::new(crate::TEST_CHAIN, unsigned.clone(), kp.public_key())
                    .unwrap();
            let outcome = scan(&mut c, &bad.iter().collect::<Vec<_>>());
            assert!(
                !matches!(outcome, Ok(Some(_))),
                "damaged part {damaged} produced a transaction"
            );
            // The good parts scanned afterwards still complete the reply.
            let tx = scan(&mut c, &parts.iter().collect::<Vec<_>>()).unwrap();
            assert!(tx.is_some());
        }

        // The same damage in a pasted whole reply gets past no part check, so the signature
        // check must refuse it: in the Schnorr half, the ML-DSA half and the key bundle alike.
        let uri = signed.to_uri();
        for at in [60, 100, 3_000, 4_553, 5_000, 7_190] {
            let mut bad = uri.clone();
            let new = if bad.as_bytes()[at] == b'A' { "B" } else { "A" };
            bad.replace_range(at..=at, new);
            let mut c =
                ColdReplyCollector::new(crate::TEST_CHAIN, unsigned.clone(), kp.public_key())
                    .unwrap();
            let err = c.add(&bad).unwrap_err();
            assert!(
                matches!(
                    err,
                    ColdSignError::InvalidSignature | ColdSignError::NotAReply
                ),
                "char {at}: {err}"
            );
        }
    }

    #[test]
    fn parts_of_two_replies_never_mix_into_one() {
        let (kp, unsigned) = cold_account();
        // Two replies to the same transfer (signing is randomized, so they differ), and one to
        // a different transfer from the same account.
        let a = unsigned
            .sign_offline(&crate::TEST_CHAIN, &COLD_SEED)
            .unwrap();
        let b = unsigned
            .sign_offline(&crate::TEST_CHAIN, &COLD_SEED)
            .unwrap();
        assert_ne!(a, b);
        let other = unsigned_from(kp.address(), 8);
        let c_other = other.sign_offline(&crate::TEST_CHAIN, &COLD_SEED).unwrap();
        let (pa, pb, pc) = (a.to_qr_parts(), b.to_qr_parts(), c_other.to_qr_parts());
        let n = pa.len();

        for swapped in 0..n {
            // 1. A part of reply B shown in place of A's: the collector starts over on it, so
            //    a mix of the two is never joined.
            let mut c =
                ColdReplyCollector::new(crate::TEST_CHAIN, unsigned.clone(), kp.public_key())
                    .unwrap();
            let mixed: Vec<&String> = (0..n)
                .map(|i| if i == swapped { &pb[i] } else { &pa[i] })
                .collect();
            assert_eq!(scan(&mut c, &mixed).unwrap(), None, "part {swapped}");

            // 2. The same part relabelled with A's id, so the collector does join them: the
            //    joined text is not the code A's id names, and nothing comes out.
            //    (The last parts hold only the key bundle, the same in every reply from this
            //    account, so relabelling one of those changes nothing: skip them.)
            let relabelled = with_part_id(&pb[swapped], &pa[0]);
            if relabelled == pa[swapped] {
                assert!(swapped >= 5, "part {swapped} holds signature bytes");
                continue;
            }
            let mut c =
                ColdReplyCollector::new(crate::TEST_CHAIN, unsigned.clone(), kp.public_key())
                    .unwrap();
            let mixed: Vec<&String> = (0..n)
                .map(|i| if i == swapped { &relabelled } else { &pa[i] })
                .collect();
            assert_eq!(
                scan(&mut c, &mixed).unwrap(),
                None,
                "relabelled part {swapped}"
            );
        }

        // 3. Parts of a reply to another transfer: refused at its first part, before anything
        //    is joined, and refused again as a whole.
        let mut c =
            ColdReplyCollector::new(crate::TEST_CHAIN, unsigned.clone(), kp.public_key()).unwrap();
        c.add(&pa[3]).unwrap();
        assert_eq!(c.add(&pc[0]), Err(ColdSignError::DifferentTransfer));
        assert_eq!(c.progress(), (0, 0));
        let relabelled_first = with_part_id(&pc[0], &pa[0]);
        assert_eq!(
            c.add(&relabelled_first),
            Err(ColdSignError::DifferentTransfer)
        );
        assert_eq!(
            c.add(&c_other.to_uri()),
            Err(ColdSignError::DifferentTransfer)
        );
        assert_eq!(
            unsigned.attach_verified_signature(&crate::TEST_CHAIN, &c_other, &kp.public_key()),
            Err(ColdSignError::DifferentTransfer)
        );

        // 4. Splicing by hand, with no part check in the way: the other transfer's signature
        //    under this transfer's id does not verify.
        let spliced = SignedColdTransfer::new(a.tx_id(), c_other.signature().clone()).unwrap();
        assert_eq!(
            unsigned.attach_verified_signature(&crate::TEST_CHAIN, &spliced, &kp.public_key()),
            Err(ColdSignError::InvalidSignature)
        );
        assert_eq!(
            c.add(&spliced.to_uri()),
            Err(ColdSignError::InvalidSignature)
        );

        // Both real replies still work after all that.
        for parts in [&pa, &pb] {
            assert!(
                scan(&mut c, &parts.iter().collect::<Vec<_>>())
                    .unwrap()
                    .is_some()
            );
        }
    }

    #[test]
    fn a_schnorr_only_reply_is_refused_everywhere() {
        // The account an attacker would want: one whose key is Schnorr-only.
        let mut classical = legacy_pocket_keypair(&COLD_SEED);
        assert_eq!(
            classical.public_key().scheme,
            SignatureScheme::PocketSchnorr25519
        );
        let unsigned = unsigned_from(classical.address(), 7);
        let tx_id = unsigned.signing_digest(&crate::TEST_CHAIN);
        let schnorr = classical.sign(tx_id.as_bytes());
        // It is a perfectly valid signature for that key, which is exactly the danger.
        assert!(classical.public_key().verify(tx_id.as_bytes(), &schnorr));
        assert_eq!(schnorr.to_bytes().len(), 65);

        // 1. The cold wallet never signs for that account.
        assert_eq!(
            unsigned.sign_offline(&crate::TEST_CHAIN, &COLD_SEED),
            Err(ColdSignError::WrongWallet)
        );
        // 2. It can't be put in a reply.
        assert_eq!(
            SignedColdTransfer::new(tx_id, schnorr.clone()),
            Err(ColdSignError::SignatureNotHybrid)
        );
        // 3. It can't be read from a reply, in the current format...
        let mut raw = tx_id.as_bytes().to_vec();
        raw.extend_from_slice(&schnorr.to_bytes());
        let as_v2 = format!("xcrsigned2_{}", b64url_encode(&raw));
        assert_eq!(
            SignedColdTransfer::from_uri(&as_v2),
            Err(ColdSignError::SignatureNotHybrid)
        );
        // ...or in the retired single-QR one, exactly as older wallets wrote it.
        let as_v1 = format!("xcrsigned1_{}", hex_encode(&raw));
        assert_eq!(as_v1.len(), 205);
        assert_eq!(
            SignedColdTransfer::from_uri(&as_v1),
            Err(ColdSignError::RetiredReplyFormat)
        );
        // 4. A watch-only wallet won't collect a reply for that account at all.
        assert_eq!(
            ColdReplyCollector::new(crate::TEST_CHAIN, unsigned.clone(), classical.public_key())
                .unwrap_err(),
            ColdSignError::AccountNotQuantumSafe
        );
        // 5. Nor attach any reply to a transfer from it, even a well-formed hybrid one.
        let hybrid_unsigned = cold_account().1;
        let hybrid_reply = hybrid_unsigned
            .sign_offline(&crate::TEST_CHAIN, &COLD_SEED)
            .unwrap();
        assert_eq!(
            unsigned.attach_verified_signature(
                &crate::TEST_CHAIN,
                &hybrid_reply,
                &classical.public_key()
            ),
            Err(ColdSignError::AccountNotQuantumSafe)
        );

        // The same goes for the other non-hybrid account schemes.
        for scheme in [SignatureScheme::Ed25519, SignatureScheme::WotsPlusMerkle] {
            let key = PublicKey {
                scheme,
                merkle_root: Hash32::from_bytes([7; 32]),
            };
            assert_eq!(
                require_quantum_safe_account(&key),
                Err(ColdSignError::AccountNotQuantumSafe)
            );
        }
    }

    #[test]
    fn a_hybrid_account_takes_no_lesser_signature() {
        let (mut kp, unsigned) = cold_account();
        let tx_id = unsigned.signing_digest(&crate::TEST_CHAIN);
        let key = kp.public_key();
        let mut collector =
            ColdReplyCollector::new(crate::TEST_CHAIN, unsigned.clone(), key).unwrap();

        // The retired format is refused by name even when it holds this account's real hybrid
        // signature: there is no old format to fall back to.
        let good = unsigned
            .sign_offline(&crate::TEST_CHAIN, &COLD_SEED)
            .unwrap();
        let mut raw = tx_id.as_bytes().to_vec();
        raw.extend_from_slice(&good.signature().to_bytes());
        let as_v1 = format!("xcrsigned1_{}", hex_encode(&raw));
        assert_eq!(
            SignedColdTransfer::from_uri(&as_v1),
            Err(ColdSignError::RetiredReplyFormat)
        );
        assert_eq!(
            collector.add(&as_v1),
            Err(ColdSignError::RetiredReplyFormat)
        );
        let v1_parts = split_into_parts(&as_v1, QR_PART_CHARS).unwrap();
        assert_eq!(
            collector.add(&v1_parts[0]),
            Err(ColdSignError::RetiredReplyFormat)
        );

        // A Schnorr-only signature by the hybrid key's own Schnorr half, relabelled as a
        // Schnorr-scheme signature: not a reply.
        let Signature::Hybrid { sig64, .. } = good.signature().clone() else {
            panic!("cold replies are hybrid");
        };
        let lone_schnorr = Signature::FastSchnorr {
            scheme: SignatureScheme::PocketSchnorr25519,
            sig64,
        };
        assert_eq!(
            SignedColdTransfer::new(tx_id, lone_schnorr),
            Err(ColdSignError::SignatureNotHybrid)
        );

        // A hybrid signature without its key bundle (3,375 bytes) is not self-contained.
        let bare = kp.sign(tx_id.as_bytes());
        assert_eq!(bare.to_bytes().len(), HYBRID_SIGNATURE_BYTES);
        assert_eq!(
            SignedColdTransfer::new(tx_id, bare),
            Err(ColdSignError::SignatureNotHybrid)
        );

        // Breaking either half alone breaks the reply.
        let Signature::Hybrid {
            sig64,
            ml_dsa_sig,
            key_bundle,
        } = good.signature().clone()
        else {
            panic!("cold replies are hybrid");
        };
        let mut bad_schnorr = sig64;
        bad_schnorr[5] ^= 1;
        let mut bad_ml_dsa = ml_dsa_sig.clone();
        bad_ml_dsa[100] ^= 1;
        for (s, m) in [(bad_schnorr, ml_dsa_sig.clone()), (sig64, bad_ml_dsa)] {
            let half_broken = SignedColdTransfer::new(
                tx_id,
                Signature::Hybrid {
                    sig64: s,
                    ml_dsa_sig: m,
                    key_bundle: key_bundle.clone(),
                },
            )
            .unwrap();
            assert_eq!(
                unsigned.attach_verified_signature(&crate::TEST_CHAIN, &half_broken, &key),
                Err(ColdSignError::InvalidSignature)
            );
        }

        // Another wallet's hybrid signature over the same transfer id doesn't verify either.
        let mut stranger = pocket_keypair(&[0x99; 32]);
        let foreign = SignedColdTransfer::new(
            tx_id,
            stranger
                .sign_publishing_key_bundle(tx_id.as_bytes())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            unsigned.attach_verified_signature(&crate::TEST_CHAIN, &foreign, &key),
            Err(ColdSignError::InvalidSignature)
        );
        // And a key that isn't this transfer's account is refused before any signature check.
        assert_eq!(
            unsigned.attach_verified_signature(&crate::TEST_CHAIN, &good, &stranger.public_key()),
            Err(ColdSignError::WrongAccountKey)
        );
        assert_eq!(
            ColdReplyCollector::new(crate::TEST_CHAIN, unsigned.clone(), stranger.public_key())
                .unwrap_err(),
            ColdSignError::WrongAccountKey
        );
        // Text that is no reply at all.
        assert_eq!(
            collector.add("address:hello"),
            Err(ColdSignError::NotAReply)
        );
        assert_eq!(
            collector.add(&unsigned.to_uri()),
            Err(ColdSignError::NotAReply)
        );
    }

    #[test]
    fn the_transaction_passes_the_check_a_node_makes() {
        let (kp, unsigned) = cold_account();
        let key = kp.public_key();
        let signed = unsigned
            .sign_offline(&crate::TEST_CHAIN, &COLD_SEED)
            .unwrap();
        let mut collector =
            ColdReplyCollector::new(crate::TEST_CHAIN, unsigned.clone(), key).unwrap();
        let tx = scan(
            &mut collector,
            &signed.to_qr_parts().iter().collect::<Vec<_>>(),
        )
        .unwrap()
        .unwrap();

        // What a node does with a submitted transfer (`check_fast_transfer_signature`): decode
        // the signature bytes, recompute the id from the transfer itself, then
        // `verify_account_spend` against the account's registered key.
        let sig = Signature::from_bytes(&tx.signature_bytes).unwrap();
        let digest = tx_signing_digest(&crate::TEST_CHAIN, &tx.kind);
        assert_eq!(tx.id, digest);

        // First spend: no key bundle on chain yet. The node accepts and records the bundle.
        let published = verify_account_spend(&key, digest.as_bytes(), &sig, None)
            .expect("a first spend is accepted")
            .expect("and publishes the key bundle")
            .clone();
        assert_eq!(published.commitment(), key.merkle_root);
        // Later spends: the bundle is on chain, and the one in the signature matches it.
        assert_eq!(
            verify_account_spend(&key, digest.as_bytes(), &sig, Some(&published)),
            Ok(None)
        );

        // A node holding a different account's bundle, or checking a different transfer,
        // refuses the same bytes.
        let stranger = pocket_keypair(&[0x99; 32]);
        assert!(
            verify_account_spend(&key, digest.as_bytes(), &sig, stranger.hybrid_key_bundle())
                .is_err()
        );
        let other_digest = unsigned_from(kp.address(), 8).signing_digest(&crate::TEST_CHAIN);
        assert!(verify_account_spend(&key, other_digest.as_bytes(), &sig, None).is_err());
    }
}
