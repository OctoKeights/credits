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

//! The files a shop keeps: its travel-rule profile and its book of receipts.

use super::*;

pub(super) const TRAVEL_PROFILE_PURPOSE: &str = "XCR.TRAVEL_RULE.PROFILE.V1";
pub(super) const RECEIPT_BOOK_PURPOSE: &str = "XCR.RECEIPTS.BOOK.V1";

pub(super) fn wallet_tag(seed: &[u8; 32]) -> String {
    xcr_sdk::pocket_keypair(seed).address().short_hex()
}

/// Where the apps keep a wallet's own travel-rule details.
pub fn travel_profile_path(dir: &Path, seed: &[u8; 32]) -> PathBuf {
    dir.join(format!("travel-rule-{}.xcr", wallet_tag(seed)))
}

/// Where the apps keep a wallet's receipt book on one network.
pub fn receipt_book_path(dir: &Path, seed: &[u8; 32], network: &str) -> PathBuf {
    dir.join(format!("receipts-{network}-{}.xcr", wallet_tag(seed)))
}

pub fn load_travel_profile(dir: &Path, seed: &[u8; 32]) -> Option<TravelRuleParty> {
    let raw = fs::read(travel_profile_path(dir, seed)).ok()?;
    party_from_bytes(&open_for_wallet(seed, TRAVEL_PROFILE_PURPOSE, &raw)?)
}

pub(super) fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    xcr_durable_fs::write_synced(&tmp, bytes)?;
    xcr_durable_fs::rename_durably(&tmp, path)
}

/// One receipt a shop holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptRecord {
    pub receipt: PaymentReceipt,
    pub received_unix: u64,
    pub confirmed: bool,
    pub refunded: Amount,
    pub refund_tx: Option<Hash32>,
}

impl ReceiptRecord {
    pub fn row(&self) -> ReceiptRow {
        let r = &self.receipt;
        let (travel_rule, ivms101_json) = match &r.travel_rule {
            Some(t) => (
                format!(
                    "{} to {}",
                    t.originator.display_name(),
                    if t.beneficiary_vasp.is_empty() {
                        t.beneficiary.display_name()
                    } else {
                        t.beneficiary_vasp.clone()
                    }
                ),
                t.to_ivms101_json(),
            ),
            None => (String::new(), String::new()),
        };
        ReceiptRow {
            id: r.id(&crate::cli_chain()),
            invoice: r.invoice.clone(),
            amount: r.payment.amount(),
            received_unix: self.received_unix,
            payer: r.payment.payer().short_hex(),
            confirmed: self.confirmed,
            can_refund: r.return_address.is_some() && self.refunded.is_zero(),
            refunded: self.refunded,
            travel_rule,
            ivms101_json,
        }
    }
}

/// A shop's receipts, encrypted on disk with its wallet seed.
#[derive(Clone, Debug, Default)]
pub struct ReceiptBook {
    pub records: Vec<ReceiptRecord>,
}

impl ReceiptBook {
    pub fn load(path: &Path, seed: &[u8; 32]) -> Self {
        let Ok(raw) = fs::read(path) else {
            return Self::default();
        };
        let Some(plain) = open_for_wallet(seed, RECEIPT_BOOK_PURPOSE, &raw) else {
            return Self::default();
        };
        let mut records = Vec::new();
        let mut pos = 0usize;
        let take = |pos: &mut usize, n: usize| -> Option<&[u8]> {
            let s = plain.get(*pos..pos.checked_add(n)?)?;
            *pos += n;
            Some(s)
        };
        while pos < plain.len() {
            let Some(rec) = (|| {
                let n = u32::from_le_bytes(take(&mut pos, 4)?.try_into().ok()?) as usize;
                let receipt = PaymentReceipt::from_bytes(take(&mut pos, n)?).ok()?;
                let received_unix = u64::from_le_bytes(take(&mut pos, 8)?.try_into().ok()?);
                let confirmed = take(&mut pos, 1)?[0] == 1;
                let refunded =
                    Amount::from_bits(u64::from_le_bytes(take(&mut pos, 8)?.try_into().ok()?));
                let refund_tx = match take(&mut pos, 1)?[0] {
                    1 => Some(Hash32(take(&mut pos, 32)?.try_into().ok()?)),
                    _ => None,
                };
                Some(ReceiptRecord {
                    receipt,
                    received_unix,
                    confirmed,
                    refunded,
                    refund_tx,
                })
            })() else {
                break;
            };
            records.push(rec);
        }
        Self { records }
    }

    pub fn save(&self, path: &Path, seed: &[u8; 32]) -> io::Result<()> {
        let mut plain = Vec::new();
        for r in &self.records {
            let b = r.receipt.to_bytes();
            plain.extend_from_slice(&(b.len() as u32).to_le_bytes());
            plain.extend_from_slice(&b);
            plain.extend_from_slice(&r.received_unix.to_le_bytes());
            plain.push(u8::from(r.confirmed));
            plain.extend_from_slice(&r.refunded.bits().to_le_bytes());
            match r.refund_tx {
                Some(h) => {
                    plain.push(1);
                    plain.extend_from_slice(h.as_bytes());
                }
                None => plain.push(0),
            }
        }
        let sealed = seal_for_wallet(
            seed,
            RECEIPT_BOOK_PURPOSE,
            &plain,
            xcr_crypto::os_random_32(),
        );
        write_private(path, &sealed)
    }

    /// Newest first.
    pub fn rows(&self) -> Vec<ReceiptRow> {
        let mut rows: Vec<ReceiptRow> = self.records.iter().map(ReceiptRecord::row).collect();
        rows.sort_by_key(|r| std::cmp::Reverse(r.received_unix));
        rows
    }

    pub fn find(&self, id: &Hash32) -> Option<&ReceiptRecord> {
        self.records
            .iter()
            .find(|r| r.receipt.id(&crate::cli_chain()) == *id)
    }

    /// The newest receipt for an invoice reference.
    pub fn find_invoice(&self, invoice: &str) -> Option<&ReceiptRecord> {
        self.records
            .iter()
            .filter(|r| !invoice.is_empty() && r.receipt.invoice == invoice)
            .max_by_key(|r| r.received_unix)
    }
}
