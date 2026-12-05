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

//! The offline device's side: reading whatever request was scanned, showing the owner what it
//! does in plain words ([`ColdReview`]), and signing it.

use xcr_crypto::StealthMetaAddress;
use xcr_types::{Address, Amount, ChainDomain};

use super::{
    ColdClaimRequest, ColdSignError, ColdTransferRequest, SignedColdClaims, SignedColdTransfer,
    UnsignedColdTransfer,
};
use crate::handles::LocalHandleBook;
use crate::text_parts::{PartCollector, PartProgress};

/// What the review screen says about a request whose recipient the offline device couldn't
/// check (an `xcrunsigned1_` request).
pub const RECIPIENT_NOT_CHECKED: &str = "Recipient not checked: this request names only a one-time address, so this device can't tell who it pays. Only sign it if you prepared it yourself, just now, on a device you trust.";

/// Any request an offline device can be shown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ColdSignRequest {
    /// `xcrunsigned2_`: a transfer whose recipient the device checks.
    Transfer(Box<ColdTransferRequest>),
    /// `xcrunsigned1_`: a transfer naming only a one-time address. Still signed, with
    /// [`RECIPIENT_NOT_CHECKED`] on the review screen.
    UncheckedTransfer(UnsignedColdTransfer),
    /// `xcrclaimreq1_`: private payments to claim into this wallet's Pocket.
    Claim(ColdClaimRequest),
}

impl ColdSignRequest {
    /// Reads one whole request of any kind.
    pub fn from_uri(uri: &str) -> Result<Self, ColdSignError> {
        let uri = uri.trim();
        if uri.starts_with(ColdTransferRequest::PREFIX) {
            ColdTransferRequest::from_uri(uri).map(|r| Self::Transfer(Box::new(r)))
        } else if uri.starts_with(UnsignedColdTransfer::PREFIX) {
            UnsignedColdTransfer::from_uri(uri)
                .map(Self::UncheckedTransfer)
                .ok_or(ColdSignError::NotARequest)
        } else if uri.starts_with(ColdClaimRequest::PREFIX) {
            ColdClaimRequest::from_uri(uri).map(Self::Claim)
        } else {
            Err(ColdSignError::NotARequest)
        }
    }

    /// The request as text, the way it was read.
    pub fn to_uri(&self) -> String {
        match self {
            Self::Transfer(r) => r.to_uri(),
            Self::UncheckedTransfer(u) => u.to_uri(),
            Self::Claim(c) => c.to_uri(),
        }
    }

    /// The transfer a transfer request signs (`None` for a claim).
    pub fn transfer(&self) -> Option<&UnsignedColdTransfer> {
        match self {
            Self::Transfer(r) => Some(&r.transfer),
            Self::UncheckedTransfer(u) => Some(u),
            Self::Claim(_) => None,
        }
    }

    /// Checks the request as far as this device can and describes it for the owner's review.
    ///
    /// A checked transfer is refused here if its output isn't the one its recipient, amount and
    /// entropy make; a claim if it claims into another Pocket or a payment that isn't this
    /// wallet's. `contacts` (this device's own saved contacts) put a name to a recipient the
    /// owner saved earlier. Whether this wallet may sign the transfer at all (its `from`) is
    /// checked when signing, since a multisig member signs for an account that isn't its own
    /// Pocket.
    pub fn review(
        &self,
        master_seed: &[u8; 32],
        contacts: Option<&LocalHandleBook>,
    ) -> Result<ColdReview, ColdSignError> {
        match self {
            Self::Transfer(r) => {
                r.check()?;
                transfer_review(
                    &r.transfer,
                    ColdReviewRecipient::private(&r.recipient, contacts),
                    (!r.memo.is_empty()).then(|| r.memo.clone()),
                )
            }
            Self::UncheckedTransfer(u) => transfer_review(
                u,
                ColdReviewRecipient::Unchecked {
                    one_time_address: u.to_stealth,
                },
                None,
            ),
            Self::Claim(c) => {
                c.check(master_seed)?;
                Ok(ColdReview {
                    from: None,
                    recipient: ColdReviewRecipient::OwnPocket {
                        pocket: c.claimant(),
                    },
                    amount: c.total().ok_or(ColdSignError::AmountOverflow)?,
                    fee: Amount::ZERO,
                    total: c.total().ok_or(ColdSignError::AmountOverflow)?,
                    memo: None,
                    nonce: None,
                    claims: c.claims().len(),
                })
            }
        }
    }

    /// Reviews ([`Self::review`]) and signs the request with this wallet's keys: a transfer with
    /// its hybrid pocket key, a claim with its stealth spend key.
    pub fn sign_offline(
        &self,
        chain: &ChainDomain,
        master_seed: &[u8; 32],
        contacts: Option<&LocalHandleBook>,
    ) -> Result<(ColdReview, ColdSignature), ColdSignError> {
        let review = self.review(master_seed, contacts)?;
        let signature = match self {
            Self::Transfer(r) => {
                ColdSignature::Transfer(r.transfer.sign_offline(chain, master_seed)?)
            }
            Self::UncheckedTransfer(u) => {
                ColdSignature::Transfer(u.sign_offline(chain, master_seed)?)
            }
            Self::Claim(c) => ColdSignature::Claims(c.sign_offline(chain, master_seed)?),
        };
        Ok((review, signature))
    }
}

fn transfer_review(
    t: &UnsignedColdTransfer,
    recipient: ColdReviewRecipient,
    memo: Option<String>,
) -> Result<ColdReview, ColdSignError> {
    Ok(ColdReview {
        from: Some(t.from),
        recipient,
        amount: t.amount,
        fee: t.fee,
        total: t
            .amount
            .checked_add(t.fee)
            .ok_or(ColdSignError::AmountOverflow)?,
        memo,
        nonce: Some(t.nonce),
        claims: 0,
    })
}

/// What the offline device signed: a reply for the online device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ColdSignature {
    /// `xcrsigned2_`.
    Transfer(SignedColdTransfer),
    /// `xcrclaimsig1_`.
    Claims(SignedColdClaims),
}

impl ColdSignature {
    /// The whole reply as one piece of text.
    pub fn to_uri(&self) -> String {
        match self {
            Self::Transfer(s) => s.to_uri(),
            Self::Claims(s) => s.to_uri(),
        }
    }

    /// The reply as `xcrpart1_` QR parts to show one after another.
    pub fn to_qr_parts(&self) -> Vec<String> {
        match self {
            Self::Transfer(s) => s.to_qr_parts(),
            Self::Claims(s) => s.to_qr_parts(),
        }
    }
}

/// Who a reviewed request pays.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ColdReviewRecipient {
    /// A private address, checked: the payment's one-time address is made from it.
    Private {
        /// The name the owner saved this address under on this device, if any.
        contact: Option<String>,
        /// Its short code (`xcrsid1_` and 64 hex), which the recipient's own app shows.
        short_code: String,
        /// The whole private address (`address/private:...`).
        private_address: String,
    },
    /// Only a one-time address: who it belongs to was not checked.
    Unchecked { one_time_address: Address },
    /// This wallet's own Pocket (claims).
    OwnPocket { pocket: Address },
}

impl ColdReviewRecipient {
    fn private(meta: &StealthMetaAddress, contacts: Option<&LocalHandleBook>) -> Self {
        let private_address = meta.to_uri();
        let contact = contacts.and_then(|book| {
            book.entries()
                .iter()
                .find(|(_, uri)| uri.trim() == private_address)
                .map(|(name, _)| name.clone())
        });
        Self::Private {
            contact,
            short_code: meta.short_code(),
            private_address,
        }
    }
}

/// A plain-language summary of a request for the offline device's review screen, built only
/// from what the device checked itself (and the amounts a claim request reports).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColdReview {
    /// The account a transfer spends from (`None` for a claim).
    pub from: Option<Address>,
    pub recipient: ColdReviewRecipient,
    /// What the recipient gets (for a claim: what the payments hold, as reported).
    pub amount: Amount,
    /// The network fee on top.
    pub fee: Amount,
    /// What leaves the account: `amount + fee` (for a claim, what arrives).
    pub total: Amount,
    /// The note to the recipient, if any. It is sealed and sent by the online device alongside
    /// the payment, not signed.
    pub memo: Option<String>,
    /// The transfer's account nonce (`None` for a claim).
    pub nonce: Option<u64>,
    /// Payments a claim request claims (`0` for a transfer).
    pub claims: usize,
}

impl ColdReview {
    /// `true` when the device checked who the request pays (every request but an
    /// `xcrunsigned1_` one).
    pub fn recipient_checked(&self) -> bool {
        !matches!(self.recipient, ColdReviewRecipient::Unchecked { .. })
    }

    /// The warning to show above everything else, if any.
    pub fn warning(&self) -> Option<&'static str> {
        (!self.recipient_checked()).then_some(RECIPIENT_NOT_CHECKED)
    }

    /// The recipient as the owner would recognise them.
    pub fn recipient_line(&self) -> String {
        match &self.recipient {
            ColdReviewRecipient::Private {
                contact: Some(name),
                short_code,
                ..
            } => format!("{name} (saved on this device), private address {short_code}"),
            ColdReviewRecipient::Private {
                contact: None,
                short_code,
                ..
            } => format!(
                "the private address {short_code}, which isn't saved on this device: check it against the code the recipient's app shows"
            ),
            ColdReviewRecipient::Unchecked { one_time_address } => {
                format!("one-time address {one_time_address} (recipient not checked)")
            }
            ColdReviewRecipient::OwnPocket { pocket } => {
                format!("this wallet's own Pocket {pocket}")
            }
        }
    }

    /// The review screen, one line each.
    pub fn lines(&self) -> Vec<String> {
        let mut lines = Vec::with_capacity(8);
        if let Some(w) = self.warning() {
            lines.push(w.to_owned());
        }
        if self.claims > 0 {
            let payments = if self.claims == 1 {
                "1 private payment".to_owned()
            } else {
                format!("{} private payments", self.claims)
            };
            lines.push(format!("Claim {payments} into {}", self.recipient_line()));
            lines.push(format!(
                "Amount: {} (as the online device reports it; it can only go to your own Pocket)",
                self.amount
            ));
            lines.push("Fee: the network keeps a tiny claim fee from each payment".to_owned());
            return lines;
        }
        lines.push(format!("Pay: {}", self.recipient_line()));
        lines.push(format!("Amount: {}", self.amount));
        lines.push(format!("Fee: {}", self.fee));
        lines.push(format!("Total leaving your account: {}", self.total));
        if let Some(memo) = &self.memo {
            lines.push(format!("Note to the recipient: {memo}"));
        }
        if let Some(from) = self.from {
            lines.push(format!("From: {from}"));
        }
        if self.recipient_checked() {
            lines.push(
                "Recipient checked: this device worked out where the payment goes from the private address above."
                    .to_owned(),
            );
        }
        lines
    }
}

/// Where reading a request stands after one more scan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ColdRequestProgress {
    /// Still collecting: `have` of `count` parts so far.
    Partial { have: usize, count: usize },
    /// The whole request.
    Complete(ColdSignRequest),
}

/// The offline device's camera: collects the QR parts of one request (an `xcrunsigned2_` request
/// is three codes), in any order and with repeats, or takes a whole request pasted or scanned
/// as one code.
#[derive(Clone, Debug, Default)]
pub struct ColdRequestCollector {
    parts: PartCollector,
}

impl ColdRequestCollector {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parts collected so far and how many the request has (`(0, 0)` before the first).
    pub fn progress(&self) -> (usize, usize) {
        self.parts.progress()
    }

    /// Forgets the parts collected so far.
    pub fn reset(&mut self) {
        self.parts.reset();
    }

    /// Adds one scanned code, or pasted text holding several parts (separated by white space
    /// or commas) or a whole request. On an error the parts collected so far are dropped.
    pub fn add(&mut self, scanned: &str) -> Result<ColdRequestProgress, ColdSignError> {
        let result = match self.parts.add(&scanned.replace(',', " ")) {
            PartProgress::Partial { have, count } => {
                Ok(ColdRequestProgress::Partial { have, count })
            }
            PartProgress::Whole(code) | PartProgress::Complete(code) => {
                ColdSignRequest::from_uri(&code).map(ColdRequestProgress::Complete)
            }
        };
        if result.is_err() {
            self.parts.reset();
        }
        result
    }
}
