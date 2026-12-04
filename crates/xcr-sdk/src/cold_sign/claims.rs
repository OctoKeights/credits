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

//! **Claiming private payments for a cold wallet** (`xcrclaimreq1_` request, `xcrclaimsig1_`
//! reply).
//!
//! A private payment lands on a one-time address that only the recipient's stealth spend key
//! can sweep into their Pocket, and that key comes from the seed, which a cold wallet keeps
//! offline. So claiming crosses the air gap too:
//!
//! 1. **Once, on the offline device:** export the wallet's view key ([`view_key_to_uri`],
//!    `xcrview1_`) to the online device. It finds and reads the wallet's private payments but
//!    can't claim or spend anything. It does show which payments are yours, so keep it private.
//! 2. **Online:** scan the network's unclaimed outputs with it and put the ones that are yours
//!    in a [`ColdClaimRequest`]: each one-time address, its claim witness (`kdf`) and amount,
//!    and the Pocket to claim into (one QR code for one payment, two for eight).
//! 3. **Offline:** [`ColdClaimRequest::sign_offline`] refuses a request that claims into any
//!    Pocket but this wallet's own, or a payment that isn't this wallet's, and otherwise signs
//!    each claim with the stealth spend key ([`SignedColdClaims`], hybrid signatures of 5,359
//!    bytes each, shown as QR parts).
//! 4. **Online:** a [`ColdClaimReplyCollector`] joins the parts, checks every signature the way
//!    a node does ([`xcr_crypto::verify_stealth_claim`]), and hands back the claims to send.
//!
//! A claim moves money only into the Pocket it names, which the offline device checked is its
//! own, so the amounts the online device reports can't redirect anything: they are shown for
//! information.

use xcr_crypto::{
    HYBRID_SIGNATURE_WITH_KEY_BYTES, StealthViewKey, domain_hash, one_time_address_for,
    verify_stealth_claim,
};
use xcr_types::{Address, Amount, ChainDomain, Hash32};

use super::ColdSignError;
use crate::hex::{hex_decode, hex_encode};
use crate::text_parts::{
    MAX_PARTS, PartCollector, PartProgress, QR_PART_CHARS, b64url_decode, b64url_encode,
    parse_part, split_into_parts,
};

/// Prefix of an exported view key.
pub const VIEW_KEY_PREFIX: &str = "xcrview1_";

/// Most payments one claim request may hold. The reply holds a 5,359-byte signature for each,
/// so eight make a reply of 72 QR codes; claim more in further rounds.
pub const MAX_COLD_CLAIMS: usize = 8;

/// `xcrview1_<256 hex>`: the wallet's stealth view key, for the online device (265 characters,
/// one QR code).
pub fn view_key_to_uri(view_key: &StealthViewKey) -> String {
    format!("{VIEW_KEY_PREFIX}{}", hex_encode(&view_key.to_bytes()))
}

/// Reads an `xcrview1_` view key.
pub fn view_key_from_uri(uri: &str) -> Option<StealthViewKey> {
    StealthViewKey::from_bytes(&hex_decode(uri.trim().strip_prefix(VIEW_KEY_PREFIX)?)?)
}

/// One private payment to claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ColdClaim {
    pub one_time_address: Address,
    /// The claim witness the view key found for it.
    pub kdf: [u8; 32],
    /// What the online device's node says the output holds.
    pub amount: Amount,
}

/// Bytes of one claim in a request.
const CLAIM_BYTES: usize = 32 + 32 + 8;

/// The online device's request to claim up to [`MAX_COLD_CLAIMS`] private payments into
/// `claimant` (`xcrclaimreq1_<url-safe base64: claimant (32) ‖ count (1) ‖ count × (one-time
/// address (32) ‖ kdf (32) ‖ amount (8))>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColdClaimRequest {
    claimant: Address,
    claims: Vec<ColdClaim>,
}

impl ColdClaimRequest {
    pub const PREFIX: &'static str = "xcrclaimreq1_";

    /// A request to claim `claims` (one to [`MAX_COLD_CLAIMS`], no address twice) into
    /// `claimant`.
    pub fn new(claimant: Address, claims: Vec<ColdClaim>) -> Result<Self, ColdSignError> {
        if claims.is_empty() || claims.len() > MAX_COLD_CLAIMS {
            return Err(ColdSignError::TooManyClaims);
        }
        for (i, c) in claims.iter().enumerate() {
            if claims[..i]
                .iter()
                .any(|d| d.one_time_address == c.one_time_address)
            {
                return Err(ColdSignError::NotARequest);
            }
        }
        Ok(Self { claimant, claims })
    }

    /// The Pocket the payments go to.
    pub const fn claimant(&self) -> Address {
        self.claimant
    }

    /// The payments to claim.
    pub fn claims(&self) -> &[ColdClaim] {
        &self.claims
    }

    /// What the payments hold together, as the online device reports it. `None` on overflow.
    pub fn total(&self) -> Option<Amount> {
        self.claims
            .iter()
            .try_fold(Amount::ZERO, |sum, c| sum.checked_add(c.amount))
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut raw = Vec::with_capacity(33 + CLAIM_BYTES * self.claims.len());
        raw.extend_from_slice(self.claimant.as_bytes());
        raw.push(self.claims.len() as u8);
        for c in &self.claims {
            raw.extend_from_slice(c.one_time_address.as_bytes());
            raw.extend_from_slice(&c.kdf);
            raw.extend_from_slice(&c.amount.bits().to_le_bytes());
        }
        raw
    }

    /// The id a reply names: a hash of the whole request.
    pub fn id(&self) -> Hash32 {
        domain_hash("XCR.COLD.CLAIM_REQUEST.V1", &[&self.to_bytes()])
    }

    pub fn to_uri(&self) -> String {
        format!("{}{}", Self::PREFIX, b64url_encode(&self.to_bytes()))
    }

    pub fn from_uri(uri: &str) -> Result<Self, ColdSignError> {
        let body = uri
            .trim()
            .strip_prefix(Self::PREFIX)
            .ok_or(ColdSignError::NotARequest)?;
        let raw = b64url_decode(body).ok_or(ColdSignError::NotARequest)?;
        if raw.len() < 33 {
            return Err(ColdSignError::NotARequest);
        }
        let count = usize::from(raw[32]);
        if raw.len() != 33 + CLAIM_BYTES * count {
            return Err(ColdSignError::NotARequest);
        }
        let claimant = Address::from_bytes(
            raw[..32]
                .try_into()
                .map_err(|_| ColdSignError::NotARequest)?,
        );
        let claims = raw[33..]
            .as_chunks::<CLAIM_BYTES>()
            .0
            .iter()
            .map(|c| ColdClaim {
                one_time_address: Address::from_bytes(c[..32].try_into().unwrap_or_default()),
                kdf: c[32..64].try_into().unwrap_or_default(),
                amount: Amount::from_bits(u64::from_le_bytes(
                    c[64..72].try_into().unwrap_or_default(),
                )),
            })
            .collect();
        Self::new(claimant, claims)
    }

    /// The request as `xcrpart1_` QR parts (a single code when it fits one).
    pub fn to_qr_parts(&self) -> Vec<String> {
        split_into_parts(&self.to_uri(), QR_PART_CHARS).unwrap_or_default()
    }

    /// The offline device's check: the payments go into this wallet's own Pocket
    /// ([`ColdSignError::ClaimToAnotherPocket`]), and each one-time address is this wallet's,
    /// made from its own spend key and the witness given ([`ColdSignError::NotYourPayment`]).
    pub fn check(&self, master_seed: &[u8; 32]) -> Result<(), ColdSignError> {
        if crate::wallet_keys::pocket_keypair(master_seed).address() != self.claimant {
            return Err(ColdSignError::ClaimToAnotherPocket);
        }
        let spend_pub = crate::wallet_keys::stealth_view_key(master_seed).spend_pub();
        self.check_spend_pub(&spend_pub)
    }

    fn check_spend_pub(&self, spend_pub: &[u8; 32]) -> Result<(), ColdSignError> {
        if self
            .claims
            .iter()
            .all(|c| one_time_address_for(spend_pub, &c.kdf) == c.one_time_address)
        {
            Ok(())
        } else {
            Err(ColdSignError::NotYourPayment)
        }
    }

    /// Checks the request ([`Self::check`]) and signs each claim, for the network `chain`, with
    /// the wallet's stealth spend key (zero network I/O).
    pub fn sign_offline(
        &self,
        chain: &ChainDomain,
        master_seed: &[u8; 32],
    ) -> Result<SignedColdClaims, ColdSignError> {
        self.check(master_seed)?;
        let stealth = crate::wallet_keys::stealth_keypair(master_seed);
        let signatures = self
            .claims
            .iter()
            .map(|c| stealth.sign_claim(chain, &c.one_time_address, &self.claimant))
            .collect();
        SignedColdClaims::new(self.id(), signatures)
    }
}

/// The offline device's reply to a [`ColdClaimRequest`]: the request's id and one hybrid claim
/// signature (with its key bundle) per payment, in the request's order
/// (`xcrclaimsig1_<url-safe base64: request id (32) ‖ count (1) ‖ signatures>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedColdClaims {
    request_id: Hash32,
    signatures: Vec<Vec<u8>>,
}

impl SignedColdClaims {
    pub const PREFIX: &'static str = "xcrclaimsig1_";
    /// Longest decoded reply: eight claims.
    pub const MAX_RAW_LEN: usize = 33 + MAX_COLD_CLAIMS * HYBRID_SIGNATURE_WITH_KEY_BYTES;
    /// QR codes the longest reply is shown as.
    pub const MAX_QR_PARTS: usize =
        (Self::PREFIX.len() + (Self::MAX_RAW_LEN * 4).div_ceil(3)).div_ceil(QR_PART_CHARS);

    /// Pairs a request id with its signatures: one to [`MAX_COLD_CLAIMS`], each a hybrid
    /// signature with its key bundle.
    pub fn new(request_id: Hash32, signatures: Vec<Vec<u8>>) -> Result<Self, ColdSignError> {
        if signatures.is_empty() || signatures.len() > MAX_COLD_CLAIMS {
            return Err(ColdSignError::TooManyClaims);
        }
        if signatures
            .iter()
            .any(|s| s.len() != HYBRID_SIGNATURE_WITH_KEY_BYTES)
        {
            return Err(ColdSignError::SignatureNotHybrid);
        }
        Ok(Self {
            request_id,
            signatures,
        })
    }

    /// Id of the request this reply answers.
    pub const fn request_id(&self) -> Hash32 {
        self.request_id
    }

    /// One claim signature per payment, in the request's order.
    pub fn signatures(&self) -> &[Vec<u8>] {
        &self.signatures
    }

    pub fn to_uri(&self) -> String {
        let mut raw =
            Vec::with_capacity(33 + self.signatures.len() * HYBRID_SIGNATURE_WITH_KEY_BYTES);
        raw.extend_from_slice(self.request_id.as_bytes());
        raw.push(self.signatures.len() as u8);
        for s in &self.signatures {
            raw.extend_from_slice(s);
        }
        format!("{}{}", Self::PREFIX, b64url_encode(&raw))
    }

    pub fn from_uri(uri: &str) -> Result<Self, ColdSignError> {
        let body = uri
            .trim()
            .strip_prefix(Self::PREFIX)
            .ok_or(ColdSignError::NotAReply)?;
        let raw = b64url_decode(body).ok_or(ColdSignError::NotAReply)?;
        if raw.len() < 33 || raw.len() > Self::MAX_RAW_LEN {
            return Err(ColdSignError::NotAReply);
        }
        let count = usize::from(raw[32]);
        if raw.len() != 33 + count * HYBRID_SIGNATURE_WITH_KEY_BYTES {
            return Err(ColdSignError::NotAReply);
        }
        let request_id =
            Hash32::from_bytes(raw[..32].try_into().map_err(|_| ColdSignError::NotAReply)?);
        let signatures = raw[33..]
            .as_chunks::<HYBRID_SIGNATURE_WITH_KEY_BYTES>()
            .0
            .iter()
            .map(|c| c.to_vec())
            .collect();
        Self::new(request_id, signatures)
    }

    /// The reply as `xcrpart1_` QR parts, read in any order by a [`ColdClaimReplyCollector`].
    pub fn to_qr_parts(&self) -> Vec<String> {
        split_into_parts(&self.to_uri(), QR_PART_CHARS).unwrap_or_default()
    }
}

const _: () = assert!(SignedColdClaims::MAX_QR_PARTS <= MAX_PARTS);

/// One claim, signed and checked: ready to send to a node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedColdClaim {
    pub claim: ColdClaim,
    /// The hybrid claim signature by the wallet's stealth spend key.
    pub signature: Vec<u8>,
}

/// Where collecting a claim reply stands after one more scan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ColdClaimReplyProgress {
    /// Still collecting: `have` of `count` parts so far.
    Partial { have: usize, count: usize },
    /// The whole reply, every signature checked.
    Complete(Vec<VerifiedColdClaim>),
}

/// The online device's side: collects the QR parts of the reply to **one** claim request and
/// checks every signature as a node would.
#[derive(Clone, Debug)]
pub struct ColdClaimReplyCollector {
    chain: ChainDomain,
    request: ColdClaimRequest,
    spend_pub: [u8; 32],
    expected_head: String,
    parts: PartCollector,
}

impl ColdClaimReplyCollector {
    /// Starts collecting the reply to `request`, whose payments the stealth spend key committed
    /// to by `spend_pub` (from the wallet's view key) must sign for the network `chain`.
    /// Refuses a request with a payment that key can't claim.
    pub fn new(
        chain: ChainDomain,
        request: ColdClaimRequest,
        spend_pub: [u8; 32],
    ) -> Result<Self, ColdSignError> {
        request.check_spend_pub(&spend_pub)?;
        let mut expected_head = format!(
            "{}{}",
            SignedColdClaims::PREFIX,
            b64url_encode(request.id().as_bytes())
        );
        expected_head.truncate(SignedColdClaims::PREFIX.len() + 42);
        Ok(Self {
            chain,
            request,
            spend_pub,
            expected_head,
            parts: PartCollector::new(),
        })
    }

    /// Parts collected so far and how many the reply has.
    pub fn progress(&self) -> (usize, usize) {
        self.parts.progress()
    }

    /// Adds one scanned QR code, or pasted text holding several parts or the whole reply. On
    /// any error the parts collected so far are dropped.
    pub fn add(&mut self, scanned: &str) -> Result<ColdClaimReplyProgress, ColdSignError> {
        let result = self.add_inner(scanned);
        if result.is_err() {
            self.parts.reset();
        }
        result
    }

    fn add_inner(&mut self, scanned: &str) -> Result<ColdClaimReplyProgress, ColdSignError> {
        for part in scanned.split_whitespace().filter_map(parse_part) {
            if part.index == 1 {
                self.check_head(&part.text)?;
            }
        }
        match self.parts.add(scanned) {
            PartProgress::Partial { have, count } => {
                Ok(ColdClaimReplyProgress::Partial { have, count })
            }
            PartProgress::Whole(code) | PartProgress::Complete(code) => {
                let signed = SignedColdClaims::from_uri(&code)?;
                self.verify(&signed).map(ColdClaimReplyProgress::Complete)
            }
        }
    }

    fn check_head(&self, start: &str) -> Result<(), ColdSignError> {
        let n = start.len().min(self.expected_head.len());
        if start.as_bytes()[..n] == self.expected_head.as_bytes()[..n] {
            Ok(())
        } else if start.starts_with(SignedColdClaims::PREFIX) {
            Err(ColdSignError::DifferentClaimRequest)
        } else {
            Err(ColdSignError::NotAReply)
        }
    }

    /// Checks a whole reply against the request: it names this request, holds one signature
    /// per payment, and each signature is a valid claim of that payment into the request's
    /// Pocket by the wallet's spend key.
    pub fn verify(
        &self,
        signed: &SignedColdClaims,
    ) -> Result<Vec<VerifiedColdClaim>, ColdSignError> {
        if signed.request_id != self.request.id()
            || signed.signatures.len() != self.request.claims.len()
        {
            return Err(ColdSignError::DifferentClaimRequest);
        }
        self.request
            .claims
            .iter()
            .zip(&signed.signatures)
            .map(|(claim, signature)| {
                if verify_stealth_claim(
                    &self.chain,
                    &claim.one_time_address,
                    &self.request.claimant,
                    &self.spend_pub,
                    &claim.kdf,
                    signature,
                ) {
                    Ok(VerifiedColdClaim {
                        claim: *claim,
                        signature: signature.clone(),
                    })
                } else {
                    Err(ColdSignError::InvalidSignature)
                }
            })
            .collect()
    }
}
