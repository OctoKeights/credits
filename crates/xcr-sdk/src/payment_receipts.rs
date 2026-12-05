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

//! **Payment receipts that travel wallet to shop, never on chain.**
//!
//! A [`PaymentReceipt`] says what a payment was for and can carry, all optional:
//!
//! - the shop's ISO 20022 invoice details ([`Iso20022Memo`]);
//! - **travel-rule data** ([`TravelRuleData`]): the IVMS101 originator and beneficiary fields an
//!   exchange must collect for a transfer from a self-hosted wallet;
//! - a **one-time return address** ([`ReturnAddress`]) the shop can refund to, so the customer
//!   never hands over an address they use again.
//!
//! The wallet seals the receipt to the recipient's private address (`address/private:…`) with the
//! same hybrid X25519 + ML-KEM exchange private payments use, then ChaCha20-Poly1305. Only the
//! holder of that address's scanning key can open it. The sealed text (`xcrreceipt1_…`) goes
//! straight to the shop (posted to the `receipt=` address in its payment link, or copied by
//! hand). Nothing in it is ever sent to a node.
//!
//! A receipt also carries evidence of the payment it describes ([`PaymentEvidence`]), so a shop
//! can tell a real receipt from an invented one before it refunds anything.

use std::fmt;

use xcr_crypto::{
    StealthKeypair, StealthMetaAddress, StealthOutput, derive_stealth_output,
    derive_stealth_output_with_memo_key, domain_hash, seal_stealth_memo,
};
use xcr_types::{Address, Amount, ChainDomain, Hash32, TransactionKind};
use xcr_zk::Iso20022Memo;

use crate::checkout::link_param;
use crate::hex::{hex_decode, hex_encode};
use crate::payment_uri::url_encode;

/// Text form of a sealed receipt.
pub const RECEIPT_PREFIX: &str = "xcrreceipt1_";
/// Longest invoice reference a receipt carries.
pub const MAX_RECEIPT_INVOICE_BYTES: usize = 64;
/// Longest single travel-rule field (IVMS101 caps names at 100 characters).
pub const MAX_TRAVEL_FIELD_BYTES: usize = 100;
/// Largest sealed receipt a shop accepts.
pub const MAX_SEALED_RECEIPT_BYTES: usize = 8_192;

const VERSION: u8 = 1;

/// IVMS101 national identifier types.
pub const NATIONAL_ID_TYPES: [(&str, &str); 9] = [
    ("CCPT", "Passport"),
    ("IDCD", "Identity card"),
    ("DRLC", "Driving licence"),
    ("SOCS", "Social security number"),
    ("TXID", "Tax number"),
    ("ARNU", "Alien registration number"),
    ("RAID", "Registration authority id"),
    ("LEIX", "Legal Entity Identifier"),
    ("MISC", "Other"),
];

/// Why a receipt can't be made, read or trusted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReceiptError {
    Malformed,
    /// Sealed to a different address, or tampered with.
    NotForThisWallet,
    /// A field is missing or too long; the text says which.
    Invalid(String),
    /// The payment the receipt describes wasn't made to this wallet.
    NotPaidToYou,
}

impl fmt::Display for ReceiptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => {
                f.write_str("That isn't a receipt (xcrreceipt1_…), or it's damaged.")
            }
            Self::NotForThisWallet => {
                f.write_str("That receipt is for another wallet, or it was changed on the way.")
            }
            Self::Invalid(m) => f.write_str(m),
            Self::NotPaidToYou => {
                f.write_str("The payment this receipt describes wasn't made to this wallet.")
            }
        }
    }
}

impl std::error::Error for ReceiptError {}

// ---------------------------------------------------------------------------------------------
// Travel rule (IVMS101)
// ---------------------------------------------------------------------------------------------

/// One party to a transfer, in IVMS101's terms. Empty strings are fields left out.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TravelRuleParty {
    /// A company or other legal person, rather than a natural person.
    pub legal_person: bool,
    /// Family name, or a legal person's registered name (IVMS101 `primaryIdentifier`).
    pub primary_name: String,
    /// Given names (`secondaryIdentifier`); empty for a legal person.
    pub secondary_name: String,
    /// The account the funds leave or reach: a wallet address or an exchange account number.
    pub account: String,
    pub street: String,
    pub town: String,
    pub postcode: String,
    /// ISO 3166 two-letter country code.
    pub country: String,
    /// One of [`NATIONAL_ID_TYPES`], with `national_id`.
    pub national_id_type: String,
    pub national_id: String,
    /// `YYYY-MM-DD`.
    pub date_of_birth: String,
    pub place_of_birth: String,
    /// The party's customer number at their exchange, if they have one.
    pub customer_id: String,
}

impl TravelRuleParty {
    fn fields(&self) -> [&String; 12] {
        [
            &self.primary_name,
            &self.secondary_name,
            &self.account,
            &self.street,
            &self.town,
            &self.postcode,
            &self.country,
            &self.national_id_type,
            &self.national_id,
            &self.date_of_birth,
            &self.place_of_birth,
            &self.customer_id,
        ]
    }

    fn fields_mut(&mut self) -> [&mut String; 12] {
        [
            &mut self.primary_name,
            &mut self.secondary_name,
            &mut self.account,
            &mut self.street,
            &mut self.town,
            &mut self.postcode,
            &mut self.country,
            &mut self.national_id_type,
            &mut self.national_id,
            &mut self.date_of_birth,
            &mut self.place_of_birth,
            &mut self.customer_id,
        ]
    }

    /// The name as one line: "Given Family", or the legal name.
    pub fn display_name(&self) -> String {
        let p = self.primary_name.trim();
        let s = self.secondary_name.trim();
        if self.legal_person || s.is_empty() {
            p.to_owned()
        } else {
            format!("{s} {p}")
        }
    }

    pub fn has_address(&self) -> bool {
        !self.town.trim().is_empty() && !self.country.trim().is_empty()
    }

    fn check_common(&self, who: &str) -> Result<(), ReceiptError> {
        for f in self.fields() {
            if f.len() > MAX_TRAVEL_FIELD_BYTES || !json_safe(f) {
                return Err(ReceiptError::Invalid(format!(
                    "The {who}'s details: each field must be one line of at most {MAX_TRAVEL_FIELD_BYTES} characters, without quotes."
                )));
            }
        }
        if self.primary_name.trim().is_empty() {
            return Err(ReceiptError::Invalid(format!("Enter the {who}'s name.")));
        }
        if self.account.trim().is_empty() {
            return Err(ReceiptError::Invalid(format!(
                "Enter the {who}'s account or address."
            )));
        }
        let c = self.country.trim();
        if !c.is_empty() && !(c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase())) {
            return Err(ReceiptError::Invalid(format!(
                "The {who}'s country must be a two-letter code such as GB or AU."
            )));
        }
        let t = self.national_id_type.trim();
        if !self.national_id.trim().is_empty()
            && !NATIONAL_ID_TYPES.iter().any(|(code, _)| *code == t)
        {
            return Err(ReceiptError::Invalid(format!(
                "Choose what kind of id the {who}'s id number is."
            )));
        }
        let d = self.date_of_birth.trim();
        if !d.is_empty() && !is_iso_date(d) {
            return Err(ReceiptError::Invalid(format!(
                "The {who}'s date of birth must look like 1990-04-30."
            )));
        }
        Ok(())
    }

    /// Trims every field and upper-cases the country code.
    pub fn tidy(&mut self) {
        for f in self.fields_mut() {
            let t = f.trim().to_owned();
            *f = t;
        }
        self.country = self.country.to_ascii_uppercase();
        self.national_id_type = self.national_id_type.to_ascii_uppercase();
    }

    fn write(&self, out: &mut Vec<u8>) {
        out.push(u8::from(self.legal_person));
        for f in self.fields() {
            push_str8(out, f);
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, ReceiptError> {
        let legal_person = match r.u8()? {
            0 => false,
            1 => true,
            _ => return Err(ReceiptError::Malformed),
        };
        let mut p = Self {
            legal_person,
            ..Self::default()
        };
        for f in p.fields_mut() {
            *f = r.str8()?;
        }
        Ok(p)
    }

    fn ivms_person_json(&self) -> String {
        let mut parts = Vec::new();
        if self.legal_person {
            parts.push(format!(
                r#""name":{{"nameIdentifier":[{{"legalPersonName":"{}","legalPersonNameIdentifierType":"LEGL"}}]}}"#,
                self.primary_name.trim()
            ));
        } else {
            parts.push(format!(
                r#""name":{{"nameIdentifier":[{{"primaryIdentifier":"{}","secondaryIdentifier":"{}","nameIdentifierType":"LEGL"}}]}}"#,
                self.primary_name.trim(),
                self.secondary_name.trim()
            ));
        }
        if self.has_address() {
            parts.push(format!(
                r#""geographicAddress":[{{"addressType":"{}","streetName":"{}","postCode":"{}","townName":"{}","country":"{}"}}]"#,
                if self.legal_person { "BIZZ" } else { "HOME" },
                self.street.trim(),
                self.postcode.trim(),
                self.town.trim(),
                self.country.trim()
            ));
        }
        if !self.national_id.trim().is_empty() {
            parts.push(format!(
                r#""nationalIdentification":{{"nationalIdentifier":"{}","nationalIdentifierType":"{}"}}"#,
                self.national_id.trim(),
                self.national_id_type.trim()
            ));
        }
        if !self.customer_id.trim().is_empty() {
            parts.push(format!(
                r#""customerIdentification":"{}""#,
                self.customer_id.trim()
            ));
        }
        if !self.legal_person && !self.date_of_birth.trim().is_empty() {
            parts.push(format!(
                r#""dateAndPlaceOfBirth":{{"dateOfBirth":"{}","placeOfBirth":"{}"}}"#,
                self.date_of_birth.trim(),
                self.place_of_birth.trim()
            ));
        }
        if !self.country.trim().is_empty() {
            parts.push(format!(
                r#""{}":"{}""#,
                if self.legal_person {
                    "countryOfRegistration"
                } else {
                    "countryOfResidence"
                },
                self.country.trim()
            ));
        }
        format!(
            r#"{{"{}":{{{}}}}}"#,
            if self.legal_person {
                "legalPerson"
            } else {
                "naturalPerson"
            },
            parts.join(",")
        )
    }
}

/// One line with no quotes, backslashes or control characters, so it can go into JSON as is.
fn json_safe(s: &str) -> bool {
    !s.chars().any(|c| c.is_control() || c == '"' || c == '\\')
}

fn is_iso_date(d: &str) -> bool {
    let b = d.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
        && matches!(d[5..7].parse::<u8>(), Ok(1..=12))
        && matches!(d[8..10].parse::<u8>(), Ok(1..=31))
}

/// The travel-rule fields for one transfer: who sends, who receives, and through which
/// exchanges (empty for a self-hosted wallet).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TravelRuleData {
    pub originator: TravelRuleParty,
    pub beneficiary: TravelRuleParty,
    /// The sender's exchange; empty when sending from a self-hosted wallet.
    pub originating_vasp: String,
    /// The exchange receiving the transfer.
    pub beneficiary_vasp: String,
}

impl TravelRuleData {
    /// Checks the fields an exchange needs (FATF Recommendation 16): the originator's name and
    /// account, plus one of their address, national id, customer number, or date and place of
    /// birth; and the beneficiary's name and account.
    pub fn check(&self) -> Result<(), ReceiptError> {
        self.originator.check_common("sender")?;
        self.beneficiary.check_common("recipient")?;
        let o = &self.originator;
        let identified = o.has_address()
            || !o.national_id.trim().is_empty()
            || !o.customer_id.trim().is_empty()
            || (!o.date_of_birth.trim().is_empty() && !o.place_of_birth.trim().is_empty());
        if !identified {
            return Err(ReceiptError::Invalid(
                "Add the sender's address (town and country), an id number, or date and place of birth."
                    .into(),
            ));
        }
        for v in [&self.originating_vasp, &self.beneficiary_vasp] {
            if v.len() > MAX_TRAVEL_FIELD_BYTES || !json_safe(v) {
                return Err(ReceiptError::Invalid(
                    "Exchange names must be one line of at most 100 characters.".into(),
                ));
            }
        }
        Ok(())
    }

    pub fn tidy(&mut self) {
        self.originator.tidy();
        self.beneficiary.tidy();
        self.originating_vasp = self.originating_vasp.trim().to_owned();
        self.beneficiary_vasp = self.beneficiary_vasp.trim().to_owned();
    }

    /// The fields as IVMS101 JSON, for an exchange's compliance system.
    pub fn to_ivms101_json(&self) -> String {
        let vasp = |name: &str| {
            if name.trim().is_empty() {
                String::from("null")
            } else {
                format!(
                    r#"{{"legalPerson":{{"name":{{"nameIdentifier":[{{"legalPersonName":"{}","legalPersonNameIdentifierType":"LEGL"}}]}}}}}}"#,
                    name.trim()
                )
            }
        };
        format!(
            r#"{{"originator":{{"originatorPersons":[{}],"accountNumber":["{}"]}},"beneficiary":{{"beneficiaryPersons":[{}],"accountNumber":["{}"]}},"originatingVASP":{},"beneficiaryVASP":{}}}"#,
            self.originator.ivms_person_json(),
            self.originator.account.trim(),
            self.beneficiary.ivms_person_json(),
            self.beneficiary.account.trim(),
            vasp(&self.originating_vasp),
            vasp(&self.beneficiary_vasp),
        )
    }

    fn write(&self, out: &mut Vec<u8>) {
        self.originator.write(out);
        self.beneficiary.write(out);
        push_str8(out, &self.originating_vasp);
        push_str8(out, &self.beneficiary_vasp);
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, ReceiptError> {
        Ok(Self {
            originator: TravelRuleParty::read(r)?,
            beneficiary: TravelRuleParty::read(r)?,
            originating_vasp: r.str8()?,
            beneficiary_vasp: r.str8()?,
        })
    }
}

/// Saves a party's details (the wallet keeps the sender's own, to fill the form next time).
pub fn party_to_bytes(p: &TravelRuleParty) -> Vec<u8> {
    let mut out = vec![VERSION];
    p.write(&mut out);
    out
}

pub fn party_from_bytes(raw: &[u8]) -> Option<TravelRuleParty> {
    let mut r = Reader::new(raw);
    if r.u8().ok()? != VERSION {
        return None;
    }
    let p = TravelRuleParty::read(&mut r).ok()?;
    r.end().ok()?;
    Some(p)
}

// ---------------------------------------------------------------------------------------------
// Return addresses
// ---------------------------------------------------------------------------------------------

/// Where a shop can send a refund: a private payment output the customer's wallet made out to
/// itself ahead of time. The shop pays it like any private payment and the customer's wallet
/// finds it with its ordinary scan. The shop never learns an address the customer uses again,
/// and on chain the refund looks like any other private payment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReturnAddress {
    pub output: StealthOutput,
    /// A note for the customer's history, sealed so only the customer can read it.
    pub sealed_memo: Vec<u8>,
}

impl ReturnAddress {
    /// Makes a one-time return address for the wallet whose private address is `own`.
    pub fn new(own: &StealthMetaAddress, entropy: [u8; 32], note: &str) -> Option<Self> {
        let eph = domain_hash("XCR.REFUND.RETURN_ADDRESS.V1", &[&entropy]).0;
        let (output, _kdf, memo_key) = derive_stealth_output_with_memo_key(own, &eph)?;
        Some(Self {
            output,
            sealed_memo: seal_stealth_memo(&memo_key, note),
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        write_output(out, &self.output);
        push_bytes16(out, &self.sealed_memo);
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, ReceiptError> {
        let output = read_output(r)?;
        let sealed_memo = r.bytes16()?;
        if sealed_memo.len() > xcr_crypto::MAX_STEALTH_MEMO_BYTES + 16 {
            return Err(ReceiptError::Malformed);
        }
        Ok(Self {
            output,
            sealed_memo,
        })
    }
}

fn write_output(out: &mut Vec<u8>, o: &StealthOutput) {
    out.extend_from_slice(o.one_time_address.as_bytes());
    out.extend_from_slice(&o.ephemeral_pub);
    out.push(o.view_tag);
    push_bytes16(out, &o.kem_ciphertext);
}

fn read_output(r: &mut Reader<'_>) -> Result<StealthOutput, ReceiptError> {
    let one_time_address = Address(r.array::<32>()?);
    let ephemeral_pub = r.array::<32>()?;
    let view_tag = r.u8()?;
    let kem_ciphertext = r.bytes16()?;
    if kem_ciphertext.len() > 2_048 {
        return Err(ReceiptError::Malformed);
    }
    Ok(StealthOutput {
        ephemeral_pub,
        kem_ciphertext,
        view_tag,
        one_time_address,
    })
}

// ---------------------------------------------------------------------------------------------
// Receipts
// ---------------------------------------------------------------------------------------------

/// The payment a receipt is for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PaymentEvidence {
    /// A private payment: the transfer exactly as signed, and the output it paid. The
    /// recipient recomputes the transaction id, checks the output opens with its own scanning
    /// key, and asks a node whether that transaction is final.
    Private {
        from: Address,
        amount: Amount,
        fee: Amount,
        nonce: u64,
        commitment: Hash32,
        output: StealthOutput,
    },
    /// A transfer to a public pocket (an exchange's deposit pocket). The exchange matches it
    /// against the deposit it saw.
    Public {
        tx_id: Hash32,
        from: Address,
        to: Address,
        amount: Amount,
    },
}

impl PaymentEvidence {
    /// The private payment's transfer, as the network finalised it.
    fn private_kind(&self) -> Option<TransactionKind> {
        match self {
            Self::Private {
                from,
                amount,
                fee,
                nonce,
                commitment,
                output,
            } => Some(TransactionKind::FastTransfer {
                from: *from,
                to_stealth: output.one_time_address,
                stealth_view_tag: output.view_tag,
                amount: *amount,
                fee: *fee,
                nonce: *nonce,
                commitment: *commitment,
                innocence_nullifier: None,
            }),
            Self::Public { .. } => None,
        }
    }

    /// The payment's transaction id on the network `chain`.
    pub fn tx_id(&self, chain: &ChainDomain) -> Hash32 {
        match self {
            Self::Public { tx_id, .. } => *tx_id,
            Self::Private { .. } => {
                xcr_consensus::tx_signing_digest(chain, &self.private_kind().expect("private"))
            }
        }
    }

    pub fn amount(&self) -> Amount {
        match self {
            Self::Private { amount, .. } | Self::Public { amount, .. } => *amount,
        }
    }

    pub fn payer(&self) -> Address {
        match self {
            Self::Private { from, .. } | Self::Public { from, .. } => *from,
        }
    }

    pub fn is_private(&self) -> bool {
        matches!(self, Self::Private { .. })
    }

    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Self::Private {
                from,
                amount,
                fee,
                nonce,
                commitment,
                output,
            } => {
                out.push(1);
                out.extend_from_slice(from.as_bytes());
                out.extend_from_slice(&amount.bits().to_le_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(&nonce.to_le_bytes());
                out.extend_from_slice(commitment.as_bytes());
                write_output(out, output);
            }
            Self::Public {
                tx_id,
                from,
                to,
                amount,
            } => {
                out.push(2);
                out.extend_from_slice(tx_id.as_bytes());
                out.extend_from_slice(from.as_bytes());
                out.extend_from_slice(to.as_bytes());
                out.extend_from_slice(&amount.bits().to_le_bytes());
            }
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, ReceiptError> {
        match r.u8()? {
            1 => Ok(Self::Private {
                from: Address(r.array::<32>()?),
                amount: Amount::from_bits(r.u64()?),
                fee: Amount::from_bits(r.u64()?),
                nonce: r.u64()?,
                commitment: Hash32(r.array::<32>()?),
                output: read_output(r)?,
            }),
            2 => Ok(Self::Public {
                tx_id: Hash32(r.array::<32>()?),
                from: Address(r.array::<32>()?),
                to: Address(r.array::<32>()?),
                amount: Amount::from_bits(r.u64()?),
            }),
            _ => Err(ReceiptError::Malformed),
        }
    }
}

/// A receipt, as the customer's wallet writes it and the shop reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentReceipt {
    pub created_unix: u64,
    /// The shop's invoice or order reference.
    pub invoice: String,
    pub payment: PaymentEvidence,
    pub iso20022: Option<Iso20022Memo>,
    pub travel_rule: Option<TravelRuleData>,
    pub return_address: Option<ReturnAddress>,
}

impl PaymentReceipt {
    /// One receipt per payment: its id is the payment's transaction id on the network `chain`.
    pub fn id(&self, chain: &ChainDomain) -> Hash32 {
        self.payment.tx_id(chain)
    }

    pub fn check(&self) -> Result<(), ReceiptError> {
        if self.invoice.len() > MAX_RECEIPT_INVOICE_BYTES || self.invoice.contains(['\n', '\r']) {
            return Err(ReceiptError::Invalid(format!(
                "The invoice reference must be one line of at most {MAX_RECEIPT_INVOICE_BYTES} characters."
            )));
        }
        if let Some(t) = &self.travel_rule {
            t.check()?;
        }
        Ok(())
    }

    /// For a private payment, checks it was made to `recipient` and returns its transaction id on
    /// the network `chain`,
    /// for the caller to confirm with a node. Public transfers are matched by the exchange.
    pub fn check_paid_to(
        &self,
        chain: &ChainDomain,
        recipient: &StealthKeypair,
    ) -> Result<Hash32, ReceiptError> {
        match &self.payment {
            PaymentEvidence::Private { output, .. } => {
                if recipient.scan_and_open(output).is_none() {
                    return Err(ReceiptError::NotPaidToYou);
                }
                Ok(self.id(chain))
            }
            PaymentEvidence::Public { tx_id, .. } => Ok(*tx_id),
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![VERSION];
        out.extend_from_slice(&self.created_unix.to_le_bytes());
        push_str8(&mut out, &self.invoice);
        self.payment.write(&mut out);
        match &self.iso20022 {
            Some(m) => {
                out.push(1);
                push_bytes16(&mut out, &m.serialize());
            }
            None => out.push(0),
        }
        match &self.travel_rule {
            Some(t) => {
                out.push(1);
                t.write(&mut out);
            }
            None => out.push(0),
        }
        match &self.return_address {
            Some(a) => {
                out.push(1);
                a.write(&mut out);
            }
            None => out.push(0),
        }
        out
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, ReceiptError> {
        let mut r = Reader::new(raw);
        if r.u8()? != VERSION {
            return Err(ReceiptError::Malformed);
        }
        let created_unix = r.u64()?;
        let invoice = r.str8()?;
        let payment = PaymentEvidence::read(&mut r)?;
        let iso20022 = match r.u8()? {
            0 => None,
            1 => Some(Iso20022Memo::deserialize(&r.bytes16()?).ok_or(ReceiptError::Malformed)?),
            _ => return Err(ReceiptError::Malformed),
        };
        let travel_rule = match r.u8()? {
            0 => None,
            1 => Some(TravelRuleData::read(&mut r)?),
            _ => return Err(ReceiptError::Malformed),
        };
        let return_address = match r.u8()? {
            0 => None,
            1 => Some(ReturnAddress::read(&mut r)?),
            _ => return Err(ReceiptError::Malformed),
        };
        r.end()?;
        Ok(Self {
            created_unix,
            invoice,
            payment,
            iso20022,
            travel_rule,
            return_address,
        })
    }

    /// Seals the receipt so only the holder of `to`'s scanning key can read it.
    pub fn seal(&self, to: &StealthMetaAddress, entropy: [u8; 32]) -> Result<String, ReceiptError> {
        self.check()?;
        let eph = domain_hash("XCR.RECEIPT.EPHEMERAL.V1", &[&entropy]).0;
        let (envelope, kdf) = derive_stealth_output(to, &eph).ok_or_else(|| {
            ReceiptError::Invalid("The shop's private address has an invalid key.".into())
        })?;
        let mut header = vec![VERSION];
        write_output(&mut header, &envelope);
        let mut body = self.to_bytes();
        let (key, nonce) = envelope_key(&kdf);
        let tag = xcr_crypto::chacha20poly1305::seal_in_place(&key, &nonce, &header, &mut body);
        let mut raw = header;
        raw.extend_from_slice(&(body.len() as u32).to_le_bytes());
        raw.extend_from_slice(&body);
        raw.extend_from_slice(&tag);
        Ok(format!("{RECEIPT_PREFIX}{}", hex_encode(&raw)))
    }

    /// Opens a sealed receipt with the recipient's stealth keys.
    pub fn open(code: &str, recipient: &StealthKeypair) -> Result<Self, ReceiptError> {
        let hex = code
            .trim()
            .strip_prefix(RECEIPT_PREFIX)
            .ok_or(ReceiptError::Malformed)?;
        if hex.len() > MAX_SEALED_RECEIPT_BYTES * 2 {
            return Err(ReceiptError::Malformed);
        }
        let raw = hex_decode(hex).ok_or(ReceiptError::Malformed)?;
        let mut r = Reader::new(&raw);
        if r.u8()? != VERSION {
            return Err(ReceiptError::Malformed);
        }
        let envelope = read_output(&mut r)?;
        let header_len = r.pos;
        let n = r.u32()? as usize;
        let mut body = r.take(n)?.to_vec();
        let tag = r.array::<16>()?;
        r.end()?;
        let kdf = recipient
            .scan_and_open(&envelope)
            .ok_or(ReceiptError::NotForThisWallet)?;
        let (key, nonce) = envelope_key(&kdf);
        if !xcr_crypto::chacha20poly1305::open_in_place(
            &key,
            &nonce,
            &raw[..header_len],
            &mut body,
            &tag,
        ) {
            return Err(ReceiptError::NotForThisWallet);
        }
        let receipt = Self::from_bytes(&body)?;
        receipt.check()?;
        Ok(receipt)
    }
}

fn envelope_key(kdf: &[u8; 32]) -> ([u8; 32], [u8; 12]) {
    let key = domain_hash("XCR.RECEIPT.KEY.V1", &[kdf]).0;
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&domain_hash("XCR.RECEIPT.NONCE.V1", &[kdf]).0[..12]);
    (key, nonce)
}

// ---------------------------------------------------------------------------------------------
// Payment-link parameters
// ---------------------------------------------------------------------------------------------

/// Where a shop's payment link asks the wallet to post its receipt (`receipt=`).
pub fn receipt_url(link: &str) -> Option<String> {
    link_param(link, "receipt").filter(|u| u.starts_with("http://") || u.starts_with("https://"))
}

/// The private address to seal a receipt to, when the link pays a public pocket (`rkey=`): a
/// full `address/private:` address or a published short code (`xcrsid1_`).
pub fn receipt_key(link: &str) -> Option<String> {
    link_param(link, "rkey")
}

/// Whether the link asks for travel-rule details (`tr=1`): an exchange's deposit link does.
pub fn asks_travel_rule(link: &str) -> bool {
    link_param(link, "tr").is_some_and(|v| v == "1")
}

/// The name an exchange gives itself in its link (`vasp=`), for the beneficiary exchange field.
pub fn link_vasp_name(link: &str) -> Option<String> {
    link_param(link, "vasp")
}

/// Adds receipt parameters to a payment link: where to post it, optionally the key to seal it
/// to, and whether travel-rule details are needed.
pub fn with_receipt(link: &str, receipt_url: &str, key: Option<&str>, travel_rule: bool) -> String {
    let mut out = link.to_owned();
    let mut add = |k: &str, v: &str| {
        let sep = if out.contains('?') { '&' } else { '?' };
        out = format!("{out}{sep}{k}={}", url_encode(v));
    };
    add("receipt", receipt_url);
    if let Some(k) = key {
        add("rkey", k);
    }
    if travel_rule {
        add("tr", "1");
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Wallet-private files
// ---------------------------------------------------------------------------------------------

/// Encrypts `plain` for this wallet only (receipt books, the saved travel-rule profile): the
/// key comes from the seed and `purpose`, so nothing on disk is readable without the seed.
pub fn seal_for_wallet(seed: &[u8; 32], purpose: &str, plain: &[u8], entropy: [u8; 32]) -> Vec<u8> {
    let key = domain_hash("XCR.WALLET_FILE.KEY.V1", &[seed, purpose.as_bytes()]).0;
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&entropy[..12]);
    let mut body = plain.to_vec();
    let tag =
        xcr_crypto::chacha20poly1305::seal_in_place(&key, &nonce, purpose.as_bytes(), &mut body);
    let mut out = Vec::with_capacity(28 + body.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&body);
    out.extend_from_slice(&tag);
    out
}

/// Opens what [`seal_for_wallet`] wrote, or `None` if it isn't this wallet's or was changed.
pub fn open_for_wallet(seed: &[u8; 32], purpose: &str, sealed: &[u8]) -> Option<Vec<u8>> {
    if sealed.len() < 28 {
        return None;
    }
    let key = domain_hash("XCR.WALLET_FILE.KEY.V1", &[seed, purpose.as_bytes()]).0;
    let nonce: [u8; 12] = sealed[..12].try_into().ok()?;
    let tag: [u8; 16] = sealed[sealed.len() - 16..].try_into().ok()?;
    let mut body = sealed[12..sealed.len() - 16].to_vec();
    xcr_crypto::chacha20poly1305::open_in_place(&key, &nonce, purpose.as_bytes(), &mut body, &tag)
        .then_some(body)
}

// ---------------------------------------------------------------------------------------------
// Encoding helpers
// ---------------------------------------------------------------------------------------------

fn push_str8(out: &mut Vec<u8>, s: &str) {
    let mut end = s.len().min(255);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    out.push(end as u8);
    out.extend_from_slice(&s.as_bytes()[..end]);
}

fn push_bytes16(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u16).to_le_bytes());
    out.extend_from_slice(b);
}

struct Reader<'a> {
    raw: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(raw: &'a [u8]) -> Self {
        Self { raw, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], ReceiptError> {
        let end = self.pos.checked_add(n).ok_or(ReceiptError::Malformed)?;
        let s = self.raw.get(self.pos..end).ok_or(ReceiptError::Malformed)?;
        self.pos = end;
        Ok(s)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], ReceiptError> {
        Ok(self.take(N)?.try_into().expect("length checked"))
    }
    fn u8(&mut self) -> Result<u8, ReceiptError> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, ReceiptError> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    fn u64(&mut self) -> Result<u64, ReceiptError> {
        Ok(u64::from_le_bytes(self.array()?))
    }
    fn str8(&mut self) -> Result<String, ReceiptError> {
        let n = self.u8()? as usize;
        String::from_utf8(self.take(n)?.to_vec()).map_err(|_| ReceiptError::Malformed)
    }
    fn bytes16(&mut self) -> Result<Vec<u8>, ReceiptError> {
        let n = u16::from_le_bytes(self.array()?) as usize;
        Ok(self.take(n)?.to_vec())
    }
    fn end(&self) -> Result<(), ReceiptError> {
        (self.pos == self.raw.len())
            .then_some(())
            .ok_or(ReceiptError::Malformed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::open_stealth_memo;

    fn alice() -> TravelRuleParty {
        TravelRuleParty {
            primary_name: "Citizen".into(),
            secondary_name: "Alice".into(),
            account: "address:3f9a2c".into(),
            town: "Melbourne".into(),
            country: "AU".into(),
            date_of_birth: "1990-04-30".into(),
            place_of_birth: "Hobart".into(),
            ..TravelRuleParty::default()
        }
    }

    fn exchange_party() -> TravelRuleParty {
        TravelRuleParty {
            primary_name: "Citizen".into(),
            secondary_name: "Alice".into(),
            account: "EX-88213".into(),
            customer_id: "88213".into(),
            ..TravelRuleParty::default()
        }
    }

    fn receipt(shop: &StealthMetaAddress, customer: &StealthMetaAddress) -> PaymentReceipt {
        let (output, _) = derive_stealth_output(shop, &[9; 32]).unwrap();
        PaymentReceipt {
            created_unix: 1_800_000_000,
            invoice: "POS-17".into(),
            payment: PaymentEvidence::Private {
                from: Address([1; 32]),
                amount: Amount::from_credits(12).unwrap(),
                fee: Amount::from_bits(1_000),
                nonce: 4,
                commitment: Hash32([2; 32]),
                output,
            },
            iso20022: Some(Iso20022Memo {
                message_id: "MSG-1".into(),
                purpose_code: *b"GDDS",
                jurisdiction: "AU".into(),
                invoice_ref: "POS-17".into(),
                tax_amount: Amount::from_chips(109).unwrap(),
            }),
            travel_rule: Some(TravelRuleData {
                originator: alice(),
                beneficiary: exchange_party(),
                originating_vasp: String::new(),
                beneficiary_vasp: "Example Exchange Pty Ltd".into(),
            }),
            return_address: ReturnAddress::new(customer, [3; 32], "Refund: POS-17"),
        }
    }

    #[test]
    fn only_the_shop_opens_a_receipt_and_it_proves_the_payment_was_to_the_shop() {
        let shop = StealthKeypair::from_seed(&[0x51; 32]);
        let other = StealthKeypair::from_seed(&[0x52; 32]);
        let customer = StealthKeypair::from_seed(&[0x53; 32]);
        let r = receipt(&shop.meta_address(), &customer.meta_address());
        let code = r.seal(&shop.meta_address(), [4; 32]).unwrap();
        assert!(code.starts_with(RECEIPT_PREFIX));
        assert!(code.len() / 2 < MAX_SEALED_RECEIPT_BYTES);
        // No personal data travels in the clear.
        assert!(!code.contains(&hex_encode(b"Citizen")));

        let opened = PaymentReceipt::open(&code, &shop).unwrap();
        assert_eq!(opened, r);
        assert_eq!(
            opened.check_paid_to(&crate::TEST_CHAIN, &shop).unwrap(),
            r.id(&crate::TEST_CHAIN)
        );
        assert_eq!(
            PaymentReceipt::open(&code, &other),
            Err(ReceiptError::NotForThisWallet)
        );

        // A receipt for a payment to someone else is refused even if sealed to the shop.
        let elsewhere = receipt(&other.meta_address(), &customer.meta_address());
        let code2 = elsewhere.seal(&shop.meta_address(), [5; 32]).unwrap();
        let opened2 = PaymentReceipt::open(&code2, &shop).unwrap();
        assert_eq!(
            opened2.check_paid_to(&crate::TEST_CHAIN, &shop),
            Err(ReceiptError::NotPaidToYou)
        );

        // Tampering is caught.
        let mut bad = code.clone();
        let last = bad.pop().unwrap();
        bad.push(if last == '0' { '1' } else { '0' });
        assert!(PaymentReceipt::open(&bad, &shop).is_err());
    }

    #[test]
    fn the_return_address_is_found_by_the_customers_ordinary_scan() {
        let shop = StealthKeypair::from_seed(&[0x61; 32]);
        let customer = StealthKeypair::from_seed(&[0x62; 32]);
        let r = receipt(&shop.meta_address(), &customer.meta_address());
        let ra = r.return_address.unwrap();
        let (kdf, memo_key) = customer
            .scan_and_open_with_memo_key(&ra.output)
            .expect("customer's own output");
        // Sealed under the memo key, never under the `kdf` a claim publishes.
        assert_eq!(open_stealth_memo(&kdf, &ra.sealed_memo), None);
        assert_eq!(
            open_stealth_memo(&memo_key, &ra.sealed_memo).as_deref(),
            Some("Refund: POS-17")
        );
        assert!(shop.scan_and_open(&ra.output).is_none());
        // Two return addresses from one wallet share nothing visible.
        let a = ReturnAddress::new(&customer.meta_address(), [1; 32], "").unwrap();
        let b = ReturnAddress::new(&customer.meta_address(), [2; 32], "").unwrap();
        assert_ne!(a.output.one_time_address, b.output.one_time_address);
        assert_ne!(a.output.ephemeral_pub, b.output.ephemeral_pub);
    }

    #[test]
    fn travel_rule_fields_are_checked_and_exported_as_ivms101() {
        let mut t = TravelRuleData {
            originator: alice(),
            beneficiary: exchange_party(),
            originating_vasp: String::new(),
            beneficiary_vasp: "Example Exchange".into(),
        };
        t.check().unwrap();
        let json = t.to_ivms101_json();
        assert!(json.contains(r#""primaryIdentifier":"Citizen","secondaryIdentifier":"Alice""#));
        assert!(json.contains(r#""townName":"Melbourne","country":"AU""#));
        assert!(json.contains(r#""dateOfBirth":"1990-04-30""#));
        assert!(json.contains(r#""originatingVASP":null"#));
        assert!(json.contains(r#""customerIdentification":"88213""#));

        // The originator must be identifiable beyond a name.
        let mut bare = t.clone();
        bare.originator.town.clear();
        bare.originator.date_of_birth.clear();
        assert!(bare.check().is_err());
        bare.originator.national_id = "PA1234567".into();
        assert!(bare.check().is_err(), "an id number needs its type");
        bare.originator.national_id_type = "CCPT".into();
        bare.check().unwrap();

        t.originator.country = "au ".into();
        t.tidy();
        assert_eq!(t.originator.country, "AU");
        t.originator.date_of_birth = "30/04/1990".into();
        assert!(t.check().is_err());
        t.originator.date_of_birth = "1990-04-30".into();
        t.beneficiary.primary_name = "Quote\"d".into();
        assert!(t.check().is_err());

        let saved = party_to_bytes(&alice());
        assert_eq!(party_from_bytes(&saved), Some(alice()));
    }

    #[test]
    fn link_parameters_and_wallet_files_round_trip() {
        let link = with_receipt(
            "xcr:abcd?amount=5",
            "http://shop:8080/api/receipt",
            Some("xcrsid1_xyz"),
            true,
        );
        assert_eq!(
            receipt_url(&link).as_deref(),
            Some("http://shop:8080/api/receipt")
        );
        assert_eq!(receipt_key(&link).as_deref(), Some("xcrsid1_xyz"));
        assert!(asks_travel_rule(&link));
        assert!(!asks_travel_rule("xcr:abcd?amount=5"));

        let sealed = seal_for_wallet(&[7; 32], "test", b"hello", [1; 32]);
        assert_eq!(
            open_for_wallet(&[7; 32], "test", &sealed).as_deref(),
            Some(&b"hello"[..])
        );
        assert!(open_for_wallet(&[8; 32], "test", &sealed).is_none());
        assert!(open_for_wallet(&[7; 32], "other", &sealed).is_none());
    }
}
