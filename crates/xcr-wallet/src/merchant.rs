// SPDX-License-Identifier: Apache-2.0

//! Wallet-side logic for payment receipts, travel-rule details, private refunds and proof of
//! reserves, shared by Credits Desktop, Credits Mobile, `xcr-cli` and `xcr-gateway`.
//!
//! The apps keep a [`MerchantView`] in their UI snapshot, call [`run`] with a
//! [`MerchantAction`] on their command thread (it talks to a node), store the updated view back
//! and show the returned message. Money-moving actions reach [`run`] only after the app's
//! review sheet.
//!
//! - **Receipts.** [`pay_with_receipt`] pays a shop or exchange and hands it a sealed receipt
//!   (`xcrreceipt1_…`): posted to the `receipt=` address in its payment link, or shown for the
//!   customer to copy. A receipt can carry IVMS101 travel-rule details and a one-time return
//!   address for refunds. None of it goes on chain.
//! - **Refunds.** A shop keeps receipts in an encrypted [`ReceiptBook`]; [`refund_receipt`]
//!   pays the return address. The customer's wallet finds the refund with its ordinary scan.
//! - **Reserves.** [`build_reserves`] makes a report for an exchange; [`check_reserves`] is the
//!   check anyone (and each customer, with their entry) runs.

use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::node_rpc::rpc_call;
use xcr_crypto::{
    Scalar, StealthMetaAddress, StealthOutput, derive_stealth_output, domain_hash,
    encrypt_stealth_memo,
};
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::checkout::{http_request, http_request_limited, json_bool_field, json_string_field};
use xcr_sdk::payment_receipts::{
    PaymentEvidence, PaymentReceipt, ReturnAddress, TravelRuleData, TravelRuleParty,
    asks_travel_rule, link_vasp_name, open_for_wallet, party_from_bytes, party_to_bytes,
    receipt_key, receipt_url, seal_for_wallet,
};
use xcr_sdk::reserves::{
    RESERVES_REPORT_PREFIX, ReservesEntry, ReservesReport, check_entry, commit_liabilities,
    parse_liabilities_csv, verify_reserves,
};
use xcr_sdk::{PaymentRequestUri, Recipient, hex_decode, parse_recipient};
use xcr_types::{Address, Amount, Hash32, MIN_BASE_FEE_BITS, Transaction, TransactionKind};
use xcr_zk::BulletproofRange64;

use crate::{cli_free_transfer_with_seed, cli_resolve_pocket_address, lookup_onchain_handle};

const RPC_TIMEOUT: Duration = Duration::from_secs(8);
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
/// Largest reserves report the apps fetch over HTTP.
pub const MAX_RESERVES_FETCH_BYTES: usize = 64 * 1024 * 1024;

fn fee() -> Amount {
    Amount::from_bits(MIN_BASE_FEE_BITS)
}

// ---------------------------------------------------------------------------------------------
// App actions
// ---------------------------------------------------------------------------------------------

/// What the wallet knows when it runs an action.
pub struct MerchantCtx<'a> {
    pub seed: Option<[u8; 32]>,
    pub node: SocketAddr,
    /// The app's data folder: the receipt book and saved travel-rule details live here.
    pub dir: &'a Path,
    /// `"practice"` or `"mainnet"`.
    pub network: &'a str,
    pub now_unix: u64,
}

/// One action from the apps' receipts, refunds and reserves screens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MerchantAction {
    /// Pay `to` (an address or a shop's `xcr:` link) and give the shop a receipt, with
    /// travel-rule details and a one-time return address when asked.
    PayWithReceipt {
        to: String,
        amount: Amount,
        memo: String,
        travel_rule: Option<Box<TravelRuleData>>,
        return_address: bool,
    },
    /// Forget the receipt text once it has been shared.
    DismissReceiptCode,
    /// Remember the sender's own travel-rule details (encrypted, on this device only).
    SaveTravelProfile(Box<TravelRuleParty>),
    /// Forget the saved details.
    ForgetTravelProfile,
    /// Read the saved details and the shop's receipt book.
    Refresh,
    /// A shop takes a receipt a customer handed over (`xcrreceipt1_…`).
    AcceptReceipt {
        code: String,
    },
    /// A shop refunds a receipt's payment to its return address.
    Refund {
        receipt: Hash32,
        amount: Amount,
    },
    /// Check an exchange's proof of reserves (an `http://` address, a file, or the report
    /// itself), and, with `entry`, that this customer's balance is in it. An entry is checked
    /// against what the customer knows themselves: `customer_id` (how the exchange knows them)
    /// and `expected_balance` (the least they are owed), both required with an entry.
    CheckReserves {
        report: String,
        entry: String,
        customer_id: String,
        expected_balance: Option<Amount>,
    },
    DismissReserves,
}

impl MerchantAction {
    pub fn busy_label(&self) -> Option<&'static str> {
        match self {
            Self::PayWithReceipt { .. } => Some("Paying…"),
            Self::AcceptReceipt { .. } => Some("Checking the receipt…"),
            Self::Refund { .. } => Some("Refunding…"),
            Self::CheckReserves { .. } => Some("Checking the reserves…"),
            Self::DismissReceiptCode
            | Self::SaveTravelProfile(_)
            | Self::ForgetTravelProfile
            | Self::Refresh
            | Self::DismissReserves => None,
        }
    }

    /// Housekeeping the app runs by itself: a failure is not worth a message.
    pub fn is_background(&self) -> bool {
        matches!(
            self,
            Self::Refresh | Self::DismissReceiptCode | Self::DismissReserves
        )
    }
}

/// A receipt in the shop's book, as the screens show it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptRow {
    pub id: Hash32,
    pub invoice: String,
    pub amount: Amount,
    pub received_unix: u64,
    pub payer: String,
    /// A private payment the network confirmed was made to this wallet. Public transfers are
    /// matched against deposits by the shop.
    pub confirmed: bool,
    pub can_refund: bool,
    pub refunded: Amount,
    /// "Alice Citizen to Example Exchange", or empty without travel-rule details.
    pub travel_rule: String,
    /// The travel-rule details as IVMS101 JSON, for the shop's compliance system.
    pub ivms101_json: String,
}

/// Result of a reserves check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReservesCheck {
    pub ok: bool,
    pub label: String,
    pub as_of_unix: u64,
    pub entries: usize,
    pub asset_total: Amount,
    pub asset_total_now: Amount,
    pub addresses: Vec<String>,
    /// This customer's balance as the report counts it, when an entry was checked.
    pub your_balance: Option<Amount>,
    pub message: String,
}

/// What the screens show. Plain data, cloned into each UI snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MerchantView {
    pub travel_profile: Option<TravelRuleParty>,
    /// The last receipt, when it couldn't be posted to the shop: share it by hand.
    pub receipt_code: String,
    pub receipts: Vec<ReceiptRow>,
    pub reserves: Option<ReservesCheck>,
}

/// Runs `action`, updating `view`. Returns the message to show.
pub fn run(
    action: MerchantAction,
    ctx: &MerchantCtx<'_>,
    view: &mut MerchantView,
) -> Result<String, String> {
    match action {
        MerchantAction::PayWithReceipt {
            to,
            amount,
            memo,
            travel_rule,
            return_address,
        } => {
            let seed = need_seed(ctx)?;
            let paid = pay_with_receipt(
                &seed,
                &PayWithReceipt {
                    to: &to,
                    amount,
                    memo: &memo,
                    travel_rule: travel_rule.map(|t| *t),
                    return_address,
                },
                ctx.now_unix,
                ctx.node,
            )?;
            view.receipt_code = if paid.posted {
                String::new()
            } else {
                paid.receipt_code.clone()
            };
            Ok(paid.message)
        }
        MerchantAction::DismissReceiptCode => {
            view.receipt_code.clear();
            Ok(String::new())
        }
        MerchantAction::SaveTravelProfile(mut party) => {
            let seed = need_seed(ctx)?;
            party.tidy();
            let path = travel_profile_path(ctx.dir, &seed);
            let sealed = seal_for_wallet(
                &seed,
                TRAVEL_PROFILE_PURPOSE,
                &party_to_bytes(&party),
                xcr_crypto::os_random_32(),
            );
            write_private(&path, &sealed).map_err(|e| e.to_string())?;
            view.travel_profile = Some(*party);
            Ok(String::from(
                "Saved on this device, encrypted with your wallet. It's only sent when you add it to a receipt.",
            ))
        }
        MerchantAction::ForgetTravelProfile => {
            let seed = need_seed(ctx)?;
            let _ = fs::remove_file(travel_profile_path(ctx.dir, &seed));
            view.travel_profile = None;
            Ok(String::from("Forgotten."))
        }
        MerchantAction::Refresh => {
            let seed = need_seed(ctx)?;
            view.travel_profile = load_travel_profile(ctx.dir, &seed);
            let book = ReceiptBook::load(&receipt_book_path(ctx.dir, &seed, ctx.network), &seed);
            view.receipts = book.rows();
            Ok(String::new())
        }
        MerchantAction::AcceptReceipt { code } => {
            let seed = need_seed(ctx)?;
            let path = receipt_book_path(ctx.dir, &seed, ctx.network);
            let row = accept_receipt(&seed, &code, &path, ctx.now_unix, ctx.node)?;
            view.receipts = ReceiptBook::load(&path, &seed).rows();
            Ok(accepted_message(&row))
        }
        MerchantAction::Refund { receipt, amount } => {
            let seed = need_seed(ctx)?;
            let path = receipt_book_path(ctx.dir, &seed, ctx.network);
            let msg = refund_receipt(&seed, &path, &receipt, amount, ctx.now_unix, ctx.node)?;
            view.receipts = ReceiptBook::load(&path, &seed).rows();
            Ok(msg)
        }
        MerchantAction::CheckReserves {
            report,
            entry,
            customer_id,
            expected_balance,
        } => {
            let check = check_reserves(&report, &entry, &customer_id, expected_balance, ctx.node)?;
            let msg = check.message.clone();
            let ok = check.ok;
            view.reserves = Some(check);
            if ok { Ok(msg) } else { Err(msg) }
        }
        MerchantAction::DismissReserves => {
            view.reserves = None;
            Ok(String::new())
        }
    }
}

fn need_seed(ctx: &MerchantCtx<'_>) -> Result<[u8; 32], String> {
    ctx.seed
        .ok_or_else(|| String::from("Unlock your wallet first."))
}

fn net_err(e: &io::Error) -> String {
    use std::io::ErrorKind::*;
    match e.kind() {
        TimedOut | WouldBlock | ConnectionRefused | ConnectionReset | ConnectionAborted
        | NotConnected => {
            String::from("Couldn't reach the network. Check your connection and try again.")
        }
        _ => e.to_string(),
    }
}

/// What a shop sees after taking a receipt.
pub fn accepted_message(row: &ReceiptRow) -> String {
    let mut msg = format!(
        "Receipt for {}{} saved.",
        row.amount.format_display(),
        if row.invoice.is_empty() {
            String::new()
        } else {
            format!(" ({})", row.invoice)
        }
    );
    if !row.travel_rule.is_empty() {
        msg.push_str(" It has travel-rule details.");
    }
    if row.can_refund {
        msg.push_str(" It can be refunded privately.");
    }
    if !row.confirmed {
        msg.push_str(" Match it against the deposit you received.");
    }
    msg
}

// ---------------------------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------------------------

const TRAVEL_PROFILE_PURPOSE: &str = "XCR.TRAVEL_RULE.PROFILE.V1";
const RECEIPT_BOOK_PURPOSE: &str = "XCR.RECEIPTS.BOOK.V1";

fn wallet_tag(seed: &[u8; 32]) -> String {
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

fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, path)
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
            id: r.id(),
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
        self.records.iter().find(|r| r.receipt.id() == *id)
    }

    /// The newest receipt for an invoice reference.
    pub fn find_invoice(&self, invoice: &str) -> Option<&ReceiptRecord> {
        self.records
            .iter()
            .filter(|r| !invoice.is_empty() && r.receipt.invoice == invoice)
            .max_by_key(|r| r.received_unix)
    }
}

// ---------------------------------------------------------------------------------------------
// Paying with a receipt
// ---------------------------------------------------------------------------------------------

/// A payment with a receipt.
pub struct PayWithReceipt<'a> {
    /// An address, `@handle`, or the shop's `xcr:` link (its amount and invoice win).
    pub to: &'a str,
    pub amount: Amount,
    pub memo: &'a str,
    pub travel_rule: Option<TravelRuleData>,
    /// Add a one-time return address so the shop can refund without a long-term address.
    pub return_address: bool,
}

/// What happened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaidWithReceipt {
    pub message: String,
    pub tx_id: Hash32,
    pub amount: Amount,
    pub receipt_code: String,
    /// The shop took the receipt; nothing more to do.
    pub posted: bool,
}

/// What a link or address asks for, read before paying so the app can show the right form.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReceiptLink {
    pub recipient: String,
    pub amount: Option<Amount>,
    pub invoice: String,
    pub memo: String,
    /// Where the receipt is posted, if the link says.
    pub post_to: Option<String>,
    /// The payee asks for travel-rule details.
    pub wants_travel_rule: bool,
    /// The exchange's name, from the link.
    pub vasp: String,
    /// The payee is a public pocket (an exchange's deposit pocket).
    pub public_pocket: bool,
}

/// Reads a payment link (or a bare address) for its receipt parameters.
pub fn read_receipt_link(to: &str) -> Result<ReceiptLink, String> {
    let t = to.trim();
    let parsed = parse_recipient(t).map_err(|e| e.to_string())?;
    let (invoice, memo) = match PaymentRequestUri::parse(t) {
        Some(req) => (
            req.invoice.unwrap_or_default(),
            req.memo.unwrap_or_default(),
        ),
        None => (String::new(), String::new()),
    };
    Ok(ReceiptLink {
        recipient: parsed.recipient.as_str().to_owned(),
        amount: parsed.amount,
        invoice,
        memo,
        post_to: receipt_url(t),
        wants_travel_rule: asks_travel_rule(t),
        vasp: link_vasp_name(t).unwrap_or_default(),
        public_pocket: matches!(parsed.recipient, Recipient::Pocket(_)),
    })
}

/// Pays `p.to` and hands over a sealed receipt. The payment is made first; if the shop can't be
/// reached afterwards the receipt is returned to share by hand, and the payment stands.
pub fn pay_with_receipt(
    seed: &[u8; 32],
    p: &PayWithReceipt<'_>,
    now_unix: u64,
    node: SocketAddr,
) -> Result<PaidWithReceipt, String> {
    let link = read_receipt_link(p.to)?;
    let amount = link.amount.filter(|a| !a.is_zero()).unwrap_or(p.amount);
    if amount.is_zero() {
        return Err(String::from("Enter an amount."));
    }
    let mut travel_rule = p.travel_rule.clone();
    if let Some(t) = travel_rule.as_mut() {
        t.tidy();
        if t.beneficiary_vasp.is_empty() {
            t.beneficiary_vasp = link.vasp.clone();
        }
        t.check().map_err(|e| e.to_string())?;
    } else if link.wants_travel_rule {
        return Err(String::from(
            "This exchange asks for travel-rule details. Fill them in before paying.",
        ));
    }
    let note = if p.memo.trim().is_empty() {
        match (link.invoice.is_empty(), link.memo.is_empty()) {
            (false, false) => format!("{}: {}", link.invoice, link.memo),
            (false, true) => link.invoice.clone(),
            _ => link.memo.clone(),
        }
    } else {
        p.memo.trim().to_owned()
    };

    // Work out who the receipt is sealed to before any money moves.
    let me = xcr_sdk::pocket_keypair(seed).address();
    let explicit_key = receipt_key(p.to)
        .map(|k| resolve_meta(&k, node))
        .transpose()?;
    let (payee_meta, pocket) = if link.public_pocket {
        if let Some(why) =
            crate::deposit_filter::check_before_paying(&me, &link.recipient, amount, node)
        {
            return Err(why);
        }
        let pocket = cli_resolve_pocket_address(&link.recipient, node).map_err(|e| net_err(&e))?;
        (None, Some(pocket))
    } else {
        (Some(resolve_meta(&link.recipient, node)?), None)
    };
    let seal_to = explicit_key
        .or_else(|| payee_meta.clone())
        .ok_or_else(|| {
            String::from(
                "This is a public address with no key to seal a receipt to. Ask the exchange for its deposit link (it includes one).",
            )
        })?;

    let return_address = if p.return_address {
        let own = xcr_sdk::stealth_keypair(seed).meta_address();
        let label = if link.invoice.is_empty() {
            String::from("Refund")
        } else {
            format!("Refund: {}", link.invoice)
        };
        Some(
            ReturnAddress::new(&own, xcr_crypto::os_random_32(), &label)
                .ok_or("Couldn't make a return address.")?,
        )
    } else {
        None
    };

    let payment = match (payee_meta, pocket) {
        (Some(meta), _) => pay_private(seed, &meta, amount, &note, node)?,
        (None, Some(to)) => pay_public(seed, &to, &link.recipient, amount, now_unix, node)?,
        (None, None) => unreachable!("one of the two is set"),
    };
    let receipt = PaymentReceipt {
        created_unix: now_unix,
        invoice: link.invoice.chars().take(64).collect(),
        payment,
        iso20022: None,
        travel_rule,
        return_address,
    };
    let tx_id = receipt.id();
    let code = receipt
        .seal(&seal_to, xcr_crypto::os_random_32())
        .map_err(|e| e.to_string())?;

    let shown = amount.format_display();
    let Some(url) = link.post_to else {
        return Ok(PaidWithReceipt {
            message: format!("Paid {shown}. Copy the receipt and send it to the shop."),
            tx_id,
            amount,
            receipt_code: code,
            posted: false,
        });
    };
    match http_request("POST", &url, Some(&code), HTTP_TIMEOUT) {
        Ok((200, body)) if json_bool_field(&body, "accepted") == Some(true) => {
            Ok(PaidWithReceipt {
                message: format!("Paid {shown}. The shop has your receipt."),
                tx_id,
                amount,
                receipt_code: code,
                posted: true,
            })
        }
        Ok((_, body)) => Ok(PaidWithReceipt {
            message: format!(
                "Paid {shown}, but the shop didn't take the receipt ({}). Copy it and send it to them.",
                json_string_field(&body, "error")
                    .unwrap_or_else(|| String::from("no reason given"))
            ),
            tx_id,
            amount,
            receipt_code: code,
            posted: false,
        }),
        Err(e) => Ok(PaidWithReceipt {
            message: format!(
                "Paid {shown}, but the shop couldn't be reached ({e}). Copy the receipt and send it to them."
            ),
            tx_id,
            amount,
            receipt_code: code,
            posted: false,
        }),
    }
}

/// Resolves a private address, short code or `@handle` to the address it names.
fn resolve_meta(text: &str, node: SocketAddr) -> Result<StealthMetaAddress, String> {
    let mut lookup = |name: &str| lookup_onchain_handle(name, node);
    xcr_sdk::resolve_stealth_target(text.trim(), None, &mut lookup)
        .map(|t| t.meta)
        .map_err(|e| match e {
            xcr_sdk::ResolveError::Lookup(_, e) => net_err(&e),
            other => other.to_string(),
        })
}

/// Pays `meta` privately and returns the evidence a receipt carries.
fn pay_private(
    seed: &[u8; 32],
    meta: &StealthMetaAddress,
    amount: Amount,
    note: &str,
    node: SocketAddr,
) -> Result<PaymentEvidence, String> {
    let private_address = meta.to_uri();
    let shield_to = crate::co_pilot::ShieldTo {
        text: None,
        private: Some(&private_address),
        address: None,
    };
    crate::co_pilot::gate(seed, &shield_to, amount).map_err(|e| e.to_string())?;
    let eph = domain_hash(
        "XCR.RECEIPT.PAYMENT_EPHEMERAL.V1",
        &[seed, &xcr_crypto::os_random_32()],
    )
    .0;
    let (output, shared) = derive_stealth_output(meta, &eph)
        .ok_or("The recipient's private address has an invalid key.")?;
    let sealed_memo = encrypt_stealth_memo(&shared, note);
    let evidence = submit_private(seed, &output, sealed_memo, amount, node)?;
    crate::co_pilot::remember_paid(seed, &shield_to);
    Ok(evidence)
}

/// Sends a private payment of `amount` to a ready-made output and announces it with
/// `sealed_memo`, so the output's owner finds it with their ordinary scan.
fn submit_private(
    seed: &[u8; 32],
    output: &StealthOutput,
    sealed_memo: Vec<u8>,
    amount: Amount,
    node: SocketAddr,
) -> Result<PaymentEvidence, String> {
    let mut kp = xcr_sdk::pocket_keypair(seed);
    let from = kp.address();
    let nonce = match rpc_call(
        node,
        &NodeRpcRequest::GetPocket { address: from },
        RPC_TIMEOUT,
    ) {
        Ok(NodeRpcResponse::PocketInfo {
            found: true,
            nonce,
            balance,
            ..
        }) => {
            if balance < amount.saturating_add(fee()) {
                return Err(format!(
                    "Not enough in your wallet: this needs {} plus the {} fee.",
                    amount.format_display(),
                    fee().format_display()
                ));
            }
            nonce
        }
        Ok(_) => {
            return Err(String::from(
                "This wallet isn't registered on the network yet.",
            ));
        }
        Err(e) => return Err(net_err(&e)),
    };
    let entropy = xcr_crypto::os_random_32();
    let gamma = Scalar::hash_from_parts("XCR.RECEIPT.BP_GAMMA.V1", &[&entropy]);
    let bp_seed = domain_hash("XCR.RECEIPT.BP_SEED.V1", &[&entropy]).0;
    let (v_commit, proof) = BulletproofRange64::prove(amount, gamma, 64, &bp_seed)
        .ok_or("Couldn't make the payment's range proof.")?;
    let commitment = domain_hash("XCR.CLI.COMMIT_TAG.V1", &[&v_commit.to_bytes()]);
    let kind = TransactionKind::FastTransfer {
        from,
        to_stealth: output.one_time_address,
        stealth_view_tag: output.view_tag,
        amount,
        fee: fee(),
        nonce,
        commitment,
        innocence_nullifier: None,
    };
    let (id, sig) = xcr_sdk::sign_fast_transfer(&mut kp, &kind);
    let resp = rpc_call(
        node,
        &NodeRpcRequest::SubmitBulletproofFastPay {
            tx: Transaction {
                id,
                kind,
                signature_bytes: sig,
            },
            value_commitment: v_commit.to_bytes(),
            bulletproof_672: proof.to_bytes(),
        },
        RPC_TIMEOUT,
    )
    .map_err(|e| net_err(&e))?;
    match resp {
        NodeRpcResponse::FastPayReceipt { accepted: true, .. } => {}
        NodeRpcResponse::FastPayReceipt { message, .. } => {
            return Err(format!("The network refused the payment: {message}"));
        }
        other => return Err(format!("Unexpected reply from the network: {other:?}")),
    }
    let _ = rpc_call(
        node,
        &NodeRpcRequest::AnnounceStealthOutputV2 {
            one_time_address: output.one_time_address,
            ephemeral_pub: output.ephemeral_pub,
            view_tag: output.view_tag,
            encrypted_memo: sealed_memo,
            kem_ciphertext: output.kem_ciphertext.clone(),
        },
        Duration::from_millis(2_500),
    );
    Ok(PaymentEvidence::Private {
        from,
        amount,
        fee: fee(),
        nonce,
        commitment,
        output: output.clone(),
    })
}

/// Pays a public pocket with the day's fee-free transfer.
fn pay_public(
    seed: &[u8; 32],
    to: &Address,
    to_text: &str,
    amount: Amount,
    now_unix: u64,
    node: SocketAddr,
) -> Result<PaymentEvidence, String> {
    match cli_free_transfer_with_seed(seed, to_text, amount, now_unix, node) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted: true,
            contract_id,
            ..
        }) => Ok(PaymentEvidence::Public {
            tx_id: contract_id,
            from: xcr_sdk::pocket_keypair(seed).address(),
            to: *to,
            amount,
        }),
        Ok(NodeRpcResponse::ContractReceipt { message, .. }) => Err(format!(
            "The network refused the transfer: {message}. Paying an exchange's public address uses the day's fee-free transfers; try again tomorrow, or ask for its private address."
        )),
        Ok(other) => Err(format!("Unexpected reply from the network: {other:?}")),
        Err(e) => Err(net_err(&e)),
    }
}

// ---------------------------------------------------------------------------------------------
// Shop side: taking receipts and refunding
// ---------------------------------------------------------------------------------------------

/// Whether a transaction is final, by id.
fn is_final(tx_id: &Hash32, node: SocketAddr) -> Result<bool, String> {
    match rpc_call(
        node,
        &NodeRpcRequest::InspectQuery {
            query: tx_id.to_hex(),
        },
        RPC_TIMEOUT,
    ) {
        Ok(NodeRpcResponse::InspectResult {
            kind: 2,
            target_hex,
            ..
        }) => Ok(target_hex == tx_id.to_hex()),
        Ok(_) => Ok(false),
        Err(e) => Err(net_err(&e)),
    }
}

/// Opens a receipt with this wallet's keys, checks the payment it describes, and saves it in
/// the book at `book_path`. A private payment must be to this wallet and final on the network;
/// a public transfer must be to this wallet's pocket (the shop matches it to the deposit).
pub fn accept_receipt(
    seed: &[u8; 32],
    code: &str,
    book_path: &Path,
    now_unix: u64,
    node: SocketAddr,
) -> Result<ReceiptRow, String> {
    let keys = xcr_sdk::stealth_keypair(seed);
    let receipt = PaymentReceipt::open(code, &keys).map_err(|e| e.to_string())?;
    let tx_id = receipt.check_paid_to(&keys).map_err(|e| e.to_string())?;
    let confirmed = match &receipt.payment {
        PaymentEvidence::Private { .. } => {
            // A just-sent payment may still be settling; give it a moment.
            let mut final_now = false;
            for attempt in 0..6 {
                if attempt > 0 {
                    std::thread::sleep(Duration::from_millis(500));
                }
                if is_final(&tx_id, node)? {
                    final_now = true;
                    break;
                }
            }
            if !final_now {
                return Err(String::from(
                    "The network doesn't show this payment as final yet. Try again in a minute.",
                ));
            }
            true
        }
        PaymentEvidence::Public { to, .. } => {
            if *to != xcr_sdk::pocket_keypair(seed).address() {
                return Err(String::from(
                    "The transfer this receipt describes wasn't to this wallet.",
                ));
            }
            false
        }
    };
    let mut book = ReceiptBook::load(book_path, seed);
    if let Some(existing) = book.find(&tx_id) {
        return Ok(existing.row());
    }
    let record = ReceiptRecord {
        receipt,
        received_unix: now_unix,
        confirmed,
        refunded: Amount::ZERO,
        refund_tx: None,
    };
    let row = record.row();
    book.records.push(record);
    book.save(book_path, seed)
        .map_err(|e| format!("Couldn't save the receipt: {e}"))?;
    Ok(row)
}

/// Refunds up to the paid amount to a receipt's one-time return address. Each receipt can be
/// refunded once: the return address is a single private output.
pub fn refund_receipt(
    seed: &[u8; 32],
    book_path: &Path,
    receipt_id: &Hash32,
    amount: Amount,
    _now_unix: u64,
    node: SocketAddr,
) -> Result<String, String> {
    let mut book = ReceiptBook::load(book_path, seed);
    let idx = book
        .records
        .iter()
        .position(|r| r.receipt.id() == *receipt_id)
        .ok_or("That receipt isn't in this wallet's book.")?;
    let rec = &book.records[idx];
    let ra = rec
        .receipt
        .return_address
        .clone()
        .ok_or("The customer didn't include a return address, so this can't be refunded privately. Ask them for one.")?;
    if !rec.refunded.is_zero() {
        return Err(format!(
            "Already refunded {}. A return address takes one refund.",
            rec.refunded.format_display()
        ));
    }
    let paid = rec.receipt.payment.amount();
    if amount.is_zero() || amount > paid {
        return Err(format!(
            "Refund between 0 and the {} paid.",
            paid.format_display()
        ));
    }
    let evidence = submit_private(seed, &ra.output, ra.sealed_memo.clone(), amount, node)?;
    let rec = &mut book.records[idx];
    rec.refunded = amount;
    rec.refund_tx = Some(evidence.tx_id());
    book.save(book_path, seed)
        .map_err(|e| format!("Refunded, but couldn't update the receipt book: {e}"))?;
    Ok(format!(
        "Refunded {} privately. The customer's wallet will find it.",
        amount.format_display()
    ))
}

// ---------------------------------------------------------------------------------------------
// Proof of reserves
// ---------------------------------------------------------------------------------------------

fn pocket_balance(address: &Address, node: SocketAddr) -> Result<Amount, String> {
    match rpc_call(
        node,
        &NodeRpcRequest::GetPocket { address: *address },
        RPC_TIMEOUT,
    ) {
        Ok(NodeRpcResponse::PocketInfo {
            found: true,
            balance,
            ..
        }) => Ok(balance),
        Ok(NodeRpcResponse::PocketInfo { found: false, .. }) => Ok(Amount::ZERO),
        Ok(other) => Err(format!("unexpected reply {other:?}")),
        Err(e) => Err(net_err(&e)),
    }
}

/// A report and the entries to hand each customer.
pub struct BuiltReserves {
    pub report: ReservesReport,
    /// `(customer id, entry code)`, in the order the liabilities were listed.
    pub entries: Vec<(String, String)>,
    pub liabilities_total: Amount,
    pub assets_total: Amount,
}

/// Builds a reserves report from a liabilities list (`customer id,balance` lines) and the
/// wallets holding the reserves, reading their balances from `node`.
pub fn build_reserves(
    label: &str,
    liabilities_csv: &str,
    wallets: &[[u8; 32]],
    pad_to: usize,
    now_unix: u64,
    node: SocketAddr,
) -> Result<BuiltReserves, String> {
    let liabilities = parse_liabilities_csv(liabilities_csv).map_err(|e| e.to_string())?;
    let set = commit_liabilities(
        label,
        now_unix,
        &liabilities,
        pad_to,
        xcr_crypto::os_random_32(),
    )
    .map_err(|e| e.to_string())?;
    let mut funded = Vec::with_capacity(wallets.len());
    for seed in wallets {
        let addr = xcr_sdk::pocket_keypair(seed).address();
        funded.push((*seed, pocket_balance(&addr, node)?));
    }
    let report = ReservesReport::build(&set, &funded, xcr_crypto::os_random_32())
        .map_err(|e| e.to_string())?;
    let assets_total = report.asset_total().unwrap_or(Amount::ZERO);
    Ok(BuiltReserves {
        entries: set
            .entries
            .iter()
            .map(|e| (e.customer_id.clone(), e.to_code()))
            .collect(),
        liabilities_total: set.total,
        assets_total,
        report,
    })
}

/// Reads a report from an `http://` address, a file, or the text itself.
pub fn load_reserves_report(source: &str) -> Result<ReservesReport, String> {
    let s = source.trim();
    let text = if s.starts_with(RESERVES_REPORT_PREFIX) {
        s.to_owned()
    } else if s.starts_with("http://") || s.starts_with("https://") {
        match http_request_limited(
            "GET",
            s,
            None,
            Duration::from_secs(30),
            MAX_RESERVES_FETCH_BYTES,
        ) {
            Ok((200, body)) => body,
            Ok((code, _)) => return Err(format!("The exchange's server answered {code}.")),
            Err(e) => return Err(format!("Couldn't fetch the report: {e}")),
        }
    } else if !s.is_empty() && Path::new(s).is_file() {
        fs::read_to_string(s).map_err(|e| format!("Couldn't read {s}: {e}"))?
    } else {
        return Err(String::from(
            "Paste the exchange's reserves address (http://…), a report file, or the report itself (xcrreserves1_…).",
        ));
    };
    ReservesReport::from_text(&text).map_err(|e| e.to_string())
}

/// Checks a report, reading the pockets' balances from `node`, and with `entry` (an
/// `xcrreserve1_` code) that this customer's balance is in it.
///
/// An entry is only ever checked against what the customer says about themselves:
/// `customer_id` is how the exchange knows them (their account email or number) and
/// `expected_balance` the least they are owed. Both are required with an entry, so one entry
/// can't be handed to many customers ([`xcr_sdk::reserves::check_entry`]).
pub fn check_reserves(
    report: &str,
    entry: &str,
    customer_id: &str,
    expected_balance: Option<Amount>,
    node: SocketAddr,
) -> Result<ReservesCheck, String> {
    let report = load_reserves_report(report)?;
    let entry = match entry.trim() {
        "" => None,
        e => {
            let entry = ReservesEntry::from_code(e).map_err(|e| e.to_string())?;
            let id = customer_id.trim();
            let (false, Some(expected)) = (id.is_empty(), expected_balance) else {
                return Err(String::from(
                    "To check your own balance, also give your customer id at the exchange and the balance you expect. The entry alone doesn't show it was made for you.",
                ));
            };
            Some((entry, id.to_owned(), expected))
        }
    };
    let fail = |message: String| ReservesCheck {
        ok: false,
        label: report.label.clone(),
        as_of_unix: report.as_of_unix,
        entries: report.leaves.len(),
        asset_total: report.asset_total().unwrap_or(Amount::ZERO),
        asset_total_now: Amount::ZERO,
        addresses: report
            .assets
            .iter()
            .map(|a| a.address.short_hex())
            .collect(),
        your_balance: None,
        message,
    };
    let summary = match verify_reserves(&report, &mut |a| pocket_balance(a, node)) {
        Ok(s) => s,
        Err(e) => return Ok(fail(e.to_string())),
    };
    if let Some((e, id, expected)) = &entry
        && let Err(err) = check_entry(&report, e, id, *expected)
    {
        return Ok(fail(err.to_string()));
    }
    let mut message = format!(
        "{} holds at least what it owes its customers: {} in {} pocket{}, covering all {} entries.",
        summary.label,
        summary.asset_total.format_display(),
        summary.addresses.len(),
        if summary.addresses.len() == 1 {
            ""
        } else {
            "s"
        },
        summary.entries
    );
    if let Some((e, id, _)) = &entry {
        message.push_str(&format!(
            " Your balance of {} is counted for {id}.",
            e.balance.format_display()
        ));
    } else {
        message.push_str(
            " Add your entry, your customer id and the balance you expect to check your own balance is counted.",
        );
    }
    Ok(ReservesCheck {
        ok: true,
        label: summary.label,
        as_of_unix: summary.as_of_unix,
        entries: summary.entries,
        asset_total: summary.asset_total,
        asset_total_now: summary.asset_total_now,
        addresses: summary.addresses.iter().map(|a| a.short_hex()).collect(),
        your_balance: entry.map(|(e, _, _)| e.balance),
        message,
    })
}

/// Reads a receipt id typed or pasted as hex.
pub fn parse_receipt_id(text: &str) -> Option<Hash32> {
    let raw = hex_decode(text.trim())?;
    Some(Hash32(raw.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_book_round_trips_encrypted() {
        let dir = std::env::temp_dir().join(format!("xcr_receipt_book_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let seed = [0x44; 32];
        let path = receipt_book_path(&dir, &seed, "practice");
        let shop = xcr_sdk::stealth_keypair(&[0x45; 32]);
        let customer = xcr_sdk::stealth_keypair(&seed);
        let (output, _) = derive_stealth_output(&shop.meta_address(), &[1; 32]).unwrap();
        let receipt = PaymentReceipt {
            created_unix: 5,
            invoice: "INV-1".into(),
            payment: PaymentEvidence::Private {
                from: Address([3; 32]),
                amount: Amount::from_credits(2).unwrap(),
                fee: fee(),
                nonce: 1,
                commitment: Hash32([4; 32]),
                output,
            },
            iso20022: None,
            travel_rule: None,
            return_address: ReturnAddress::new(&customer.meta_address(), [2; 32], "Refund"),
        };
        let mut book = ReceiptBook::default();
        book.records.push(ReceiptRecord {
            receipt: receipt.clone(),
            received_unix: 9,
            confirmed: true,
            refunded: Amount::ZERO,
            refund_tx: None,
        });
        book.save(&path, &seed).unwrap();
        let raw = fs::read(&path).unwrap();
        assert!(!raw.windows(5).any(|w| w == b"INV-1"));
        let back = ReceiptBook::load(&path, &seed);
        assert_eq!(back.records, book.records);
        let rows = back.rows();
        assert!(rows[0].can_refund);
        assert_eq!(back.find_invoice("INV-1").unwrap().receipt, receipt);
        assert!(ReceiptBook::load(&path, &[0x99; 32]).records.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn links_say_where_receipts_go_and_what_they_need() {
        let meta = xcr_sdk::stealth_keypair(&[1; 32]).meta_address().to_uri();
        let link = xcr_sdk::payment_receipts::with_receipt(
            &format!("xcr:{meta}?amount=4&invoice=POS-9"),
            "http://127.0.0.1:1/api/receipt",
            None,
            false,
        );
        let l = read_receipt_link(&link).unwrap();
        assert_eq!(l.invoice, "POS-9");
        assert_eq!(l.amount, Amount::from_credits(4));
        assert_eq!(l.post_to.as_deref(), Some("http://127.0.0.1:1/api/receipt"));
        assert!(!l.public_pocket && !l.wants_travel_rule);

        let deposit = xcr_sdk::payment_receipts::with_receipt(
            &format!("xcr:{}?vasp=Example%20Exchange", "ab".repeat(32)),
            "http://127.0.0.1:1/api/receipt",
            Some("xcrsid1_abc"),
            true,
        );
        let d = read_receipt_link(&deposit).unwrap();
        assert!(d.public_pocket && d.wants_travel_rule);
        assert_eq!(d.vasp, "Example Exchange");
    }
}
