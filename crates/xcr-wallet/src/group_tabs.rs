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

//! **Group tabs** for every wallet: `xcr-cli`, Credits Desktop and Credits Mobile.
//!
//! Friends share a group, record who paid for what as co-signed IOUs, and settle up at the end.
//! Everything except the final payments happens between the members' own devices, by passing
//! codes to each other (a message, a QR code, a file); no server and no node is involved until
//! someone pays. The rules, codes and arithmetic are in [`xcr_sdk::group_tabs`]; this module
//! keeps each wallet's copy of its groups in a file sealed with the wallet's seed, next to the
//! wallet, and sends the settlement payments.
//!
//! - [`create_group`] starts a group; [`join_group`] joins one from its invitation code, or
//!   takes in an updated roster. A joiner passes their own [`invite_code`] back so the others
//!   learn of them.
//! - [`add_expense`] records something this wallet paid for, signed by it, and returns the code
//!   to send to the others.
//! - [`import_codes`] takes in whatever the others send: rosters, entries, countersignatures,
//!   whole or as `xcrpart1_` parts, in any order. With `sign` it also countersigns every entry
//!   this wallet owes a share of, and returns the countersignatures to send back.
//! - [`view_tab`] shows every member's balance, the payments that would settle them, and what is
//!   still waiting for a signature. [`export_tab`] writes the roster and every entry out, so any
//!   member can bring another up to date.
//! - [`settle_tab`] pays what this wallet owes, as one all-or-nothing Bundle (each member pays
//!   their own; see [`xcr_sdk::group_tabs`] for why one Bundle can't carry several payers), and
//!   records each payment as an entry for its recipient to confirm.
//!
//! A payment is written to the book before it is sent and checked against the chain afterwards,
//! so a crash or a lost reply can't make this wallet pay the same debt twice: until the
//! recipient confirms a payment that reached the chain, [`settle_tab`] sends nothing more.

use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use crate::node_rpc::rpc_call;
use xcr_net::NodeRpcRequest;
use xcr_sdk::group_tabs::{
    Balance, Countersignature, Expense, ExpenseKind, GROUP_EXPENSE_PREFIX, GROUP_INVITE_PREFIX,
    GROUP_SIGNATURE_PREFIX, Group, GroupTab, GroupTabBook, Recorded, SettlementBundle,
    SettlementPlan, SettlementTransfer, SignedExpense, Split, TabError, join_code_parts,
    settlement_bundles,
};
use xcr_sdk::{parse_decimal_xcr, pocket_keypair, random_salt16};
use xcr_types::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};

use crate::DEFAULT_RPC_TIMEOUT;
use crate::community::{is_on_chain, receipt_result};

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

fn refused(e: TabError) -> io::Error {
    invalid(e.to_string())
}

/// The fee of one settlement Bundle: the same as an ordinary payment.
pub fn settlement_fee() -> Amount {
    Amount::from_bits(MIN_BASE_FEE_BITS)
}

/// Where a wallet's group tabs are kept on this run's network: next to the wallet file.
pub fn group_tab_book_path(wallet_path: &Path) -> PathBuf {
    crate::cli_sidecar_path(wallet_path, "grouptabs")
}

/// The text of a `--code` argument: the code itself, or the contents of a file when written as
/// `@path` (entry codes carry signatures of about 5 KB each, which is more than a command line
/// comfortably holds).
pub fn read_code_argument(arg: &str) -> io::Result<String> {
    match arg.trim().strip_prefix('@') {
        Some(path) => fs::read_to_string(path),
        None => Ok(arg.trim().to_owned()),
    }
}

fn tab_of<'a>(book: &'a GroupTabBook, group: &str) -> io::Result<&'a GroupTab> {
    let id = book.resolve(group).map_err(refused)?;
    book.tab(&id).ok_or_else(|| refused(TabError::NoSuchGroup))
}

/// Starts a group with this wallet as its creator and only member, and saves it.
pub fn create_group(
    book_path: &Path,
    seed: &[u8; 32],
    name: &str,
    my_name: &str,
    now_unix: u64,
) -> io::Result<Group> {
    let mut book = GroupTabBook::load(book_path, seed)?;
    let me = pocket_keypair(seed).address();
    let salt = random_salt16("XCR.GROUP_TAB.SALT.V1");
    let group = Group::create(name, me, my_name, now_unix, salt).map_err(refused)?;
    book.add_group(&group).map_err(refused)?;
    book.save(book_path, seed)?;
    Ok(group)
}

/// Joins the group an invitation code is for, as `my_name`, or takes in the code's newer roster
/// if this wallet is in the group already. Returns the group as this device now knows it and
/// how many members were new to it. Pass [`Group::to_invite`] of the result back to the others,
/// so that they learn of this wallet.
pub fn join_group(
    book_path: &Path,
    seed: &[u8; 32],
    invite: &str,
    my_name: &str,
) -> io::Result<(Group, usize)> {
    let mut book = GroupTabBook::load(book_path, seed)?;
    let code = join_code_parts(invite)
        .into_iter()
        .find(|c| c.starts_with(GROUP_INVITE_PREFIX))
        .ok_or_else(|| refused(TabError::BadCode))?;
    let invited = Group::from_invite(&code).map_err(refused)?;
    let known = book.tab(&invited.id).is_some();
    let mut added = book.add_group(&invited).map_err(refused)?;
    if !known {
        // The members of a group new to this device aren't news about a group it had.
        added = 0;
    }
    let me = pocket_keypair(seed).address();
    let tab = book
        .tab_mut(&invited.id)
        .ok_or_else(|| refused(TabError::NoSuchGroup))?;
    if !tab.group.is_member(&me) {
        tab.group.add_member(me, my_name).map_err(refused)?;
    }
    let group = tab.group.clone();
    book.save(book_path, seed)?;
    Ok((group, added))
}

/// The invitation code of a group on this device, carrying every member it knows.
pub fn invite_code(book_path: &Path, seed: &[u8; 32], group: &str) -> io::Result<String> {
    let book = GroupTabBook::load(book_path, seed)?;
    Ok(tab_of(&book, group)?.group.to_invite())
}

/// Reads how an expense is split:
///
/// - empty or `all`: equally among every member of the group;
/// - `name,name,...`: equally among the members listed (list the payer to give them a share);
/// - `name:amount,name:amount,...`: each listed member's share in XCR, which must add up to the
///   whole amount.
///
/// A member is named as the group knows them, or by full address.
pub fn parse_split(group: &Group, spec: &str) -> io::Result<Split> {
    let spec = spec.trim();
    if spec.is_empty() || spec.eq_ignore_ascii_case("all") {
        return Ok(Split::Equal(
            group.members().iter().map(|m| m.address).collect(),
        ));
    }
    let items: Vec<&str> = spec
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if items.iter().any(|i| i.contains(':')) {
        let mut shares = Vec::with_capacity(items.len());
        for item in items {
            let (who, amount) = item
                .rsplit_once(':')
                .ok_or_else(|| invalid(format!("`{item}` needs a share, as in name:1.50")))?;
            let amount = parse_decimal_xcr(amount.trim())
                .ok_or_else(|| invalid(format!("`{amount}` isn't an amount of XCR")))?;
            shares.push((group.resolve_member(who).map_err(refused)?, amount));
        }
        Ok(Split::Exact(shares))
    } else {
        let mut members = Vec::with_capacity(items.len());
        for item in items {
            members.push(group.resolve_member(item).map_err(refused)?);
        }
        Ok(Split::Equal(members))
    }
}

/// Records an expense this wallet paid for, signs it as the payer and saves it. It counts once
/// everyone who owes a share has countersigned: send them [`SignedExpense::to_code`].
pub fn add_expense(
    book_path: &Path,
    seed: &[u8; 32],
    group: &str,
    amount: Amount,
    split: &str,
    memo: &str,
    now_unix: u64,
) -> io::Result<SignedExpense> {
    let mut book = GroupTabBook::load(book_path, seed)?;
    let id = book.resolve(group).map_err(refused)?;
    let tab = book
        .tab_mut(&id)
        .ok_or_else(|| refused(TabError::NoSuchGroup))?;
    let me = pocket_keypair(seed).address();
    if !tab.group.is_member(&me) {
        return Err(refused(TabError::NotAMember(me)));
    }
    let split = parse_split(&tab.group, split)?;
    let seq = tab.next_seq(&me).map_err(refused)?;
    let expense = Expense::new(id, me, seq, amount, split, memo, now_unix).map_err(refused)?;
    let mut entry = SignedExpense::new(expense);
    entry.sign(seed).map_err(refused)?;
    tab.record(&entry).map_err(refused)?;
    book.save(book_path, seed)?;
    Ok(entry)
}

/// What one imported code did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Imported {
    /// A roster for a group on this device, with this many members new to it.
    Roster {
        group: Hash32,
        name: String,
        new_members: usize,
    },
    /// An entry. `countersignature` is this wallet's signature on it, made just now, to send
    /// back to whoever sent the entry.
    Entry {
        group: Hash32,
        entry: Hash32,
        recorded: Recorded,
        complete: bool,
        countersignature: Option<Countersignature>,
        /// A payment to this wallet that it did not confirm because its Bundle was not found
        /// on chain (or no node was asked): sign it again once the payment has arrived.
        awaiting_payment: bool,
    },
    /// Another member's countersignature on an entry this device has.
    Signature {
        group: Hash32,
        entry: Hash32,
        recorded: Recorded,
        complete: bool,
    },
}

fn import_one(
    book: &mut GroupTabBook,
    seed: &[u8; 32],
    code: &str,
    sign: bool,
    node_addr: Option<SocketAddr>,
) -> Result<Imported, TabError> {
    if code.starts_with(GROUP_INVITE_PREFIX) {
        let roster = Group::from_invite(code)?;
        let tab = book.tab_mut(&roster.id).ok_or(TabError::NoSuchGroup)?;
        return Ok(Imported::Roster {
            group: roster.id,
            name: roster.name.clone(),
            new_members: tab.group.merge(&roster)?,
        });
    }
    if code.starts_with(GROUP_EXPENSE_PREFIX) {
        let entry = SignedExpense::from_code(code)?;
        let group = entry.expense.group_id;
        let me = pocket_keypair(seed).address();
        // A payment to this wallet: its Bundle, as the payer signed it, must pay this wallet
        // exactly what the entry says, or the entry is refused. It is confirmed only once that
        // Bundle is on chain (a Bundle is all-or-nothing, so then the payment was made).
        let paid_to_me = matches!(entry.expense.kind, ExpenseKind::Settlement { .. })
            && entry.expense.payer != me
            && entry
                .expense
                .debtors()
                .is_ok_and(|d| d.iter().any(|(a, _)| *a == me));
        let bundle_id = if paid_to_me {
            Some(entry.expense.check_settlement_bundle(&crate::cli_chain())?)
        } else {
            None
        };
        let tab = book.tab_mut(&group).ok_or(TabError::NoSuchGroup)?;
        let mut recorded = tab.record(&entry)?;
        let id = entry.id();
        let mut countersignature = None;
        let wants_me = tab
            .entry(&id)
            .is_some_and(|e| e.missing_signers().is_ok_and(|m| m.contains(&me)));
        let payment_seen = match (bundle_id, node_addr) {
            (None, _) => true,
            (Some(bundle_id), Some(node)) => is_on_chain(&bundle_id, node).unwrap_or(false),
            (Some(_), None) => false,
        };
        let awaiting_payment = sign && wants_me && !payment_seen;
        if sign && wants_me && payment_seen {
            let c = Countersignature::sign(seed, &entry.expense)?;
            tab.countersign(&c)?;
            if recorded == Recorded::Unchanged {
                recorded = Recorded::MoreSignatures(1);
            }
            countersignature = Some(c);
        }
        return Ok(Imported::Entry {
            group,
            entry: id,
            recorded,
            complete: tab.entry(&id).is_some_and(SignedExpense::is_complete),
            countersignature,
            awaiting_payment,
        });
    }
    if code.starts_with(GROUP_SIGNATURE_PREFIX) {
        let c = Countersignature::from_code(code)?;
        let tab = book.tab_mut(&c.group_id).ok_or(TabError::NoSuchGroup)?;
        let recorded = tab.countersign(&c)?;
        return Ok(Imported::Signature {
            group: c.group_id,
            entry: c.entry_id,
            recorded,
            complete: tab
                .entry(&c.entry_id)
                .is_some_and(SignedExpense::is_complete),
        });
    }
    Err(TabError::BadCode)
}

/// Takes in group tab codes from `text`: rosters, entries and countersignatures, whole or as
/// `xcrpart1_` parts, separated by whitespace, in any order (rosters are read first, then
/// entries, then signatures, so one paste or one [`export_tab`] file brings a device up to
/// date). With `sign`, every entry this wallet owes a share of and hasn't signed is
/// countersigned, except a payment to this wallet whose Bundle `node_addr` does not show on
/// chain (or with no node): that one waits ([`Imported::Entry::awaiting_payment`]). A payment
/// to this wallet whose Bundle does not pay it what the entry says is refused. Each code's
/// result is returned in the order the codes were read; one refused code doesn't stop the
/// rest, and everything accepted is saved.
pub fn import_codes(
    book_path: &Path,
    seed: &[u8; 32],
    text: &str,
    sign: bool,
    node_addr: Option<SocketAddr>,
) -> io::Result<Vec<Result<Imported, TabError>>> {
    let mut book = GroupTabBook::load(book_path, seed)?;
    let mut codes = join_code_parts(text);
    if codes.is_empty() {
        return Err(refused(TabError::BadCode));
    }
    let rank = |c: &String| {
        if c.starts_with(GROUP_INVITE_PREFIX) {
            0
        } else if c.starts_with(GROUP_EXPENSE_PREFIX) {
            1
        } else {
            2
        }
    };
    codes.sort_by_key(rank);
    let results: Vec<Result<Imported, TabError>> = codes
        .iter()
        .map(|code| import_one(&mut book, seed, code, sign, node_addr))
        .collect();
    if results.iter().any(Result::is_ok) {
        book.save(book_path, seed)?;
    }
    Ok(results)
}

/// The roster and every entry of a group as codes, one per line: what another member's
/// [`import_codes`] needs to catch up with this device.
pub fn export_tab(book_path: &Path, seed: &[u8; 32], group: &str) -> io::Result<String> {
    let book = GroupTabBook::load(book_path, seed)?;
    let tab = tab_of(&book, group)?;
    let mut out = tab.group.to_invite();
    out.push('\n');
    for e in tab.entries() {
        out.push_str(&e.to_code());
        out.push('\n');
    }
    Ok(out)
}

/// One line describing an entry: "Maya paid 12.00 XCR, split between 3: dinner".
pub fn describe_entry(group: &Group, entry: &SignedExpense) -> String {
    let e = &entry.expense;
    let payer = group.label(&e.payer);
    let amount = e.amount.format_display();
    let mut line = match (&e.kind, &e.split) {
        (ExpenseKind::Settlement { .. }, Split::Exact(list)) if list.len() == 1 => {
            format!(
                "{payer} paid {} {amount} to settle up",
                group.label(&list[0].0)
            )
        }
        (_, Split::Equal(list)) => {
            format!(
                "{payer} paid {amount}, split equally between {}",
                list.len()
            )
        }
        (_, Split::Exact(list)) => {
            format!("{payer} paid {amount}, shared by {}", list.len())
        }
    };
    if !e.memo.is_empty() && matches!(e.kind, ExpenseKind::Expense) {
        line.push_str(": ");
        line.push_str(&e.memo);
    }
    line
}

/// [`describe_entry`] of an entry this device has, complete or not.
pub fn entry_summary(
    book_path: &Path,
    seed: &[u8; 32],
    group_id: &Hash32,
    entry_id: &Hash32,
) -> Option<String> {
    let book = GroupTabBook::load(book_path, seed).ok()?;
    let tab = book.tab(group_id)?;
    Some(describe_entry(&tab.group, tab.entry(entry_id)?))
}

/// An entry still waiting for signatures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingEntry {
    pub entry: SignedExpense,
    /// [`describe_entry`] of it.
    pub summary: String,
    /// Who still has to sign.
    pub missing: Vec<Address>,
    /// Whether this wallet is one of them.
    pub waits_for_me: bool,
}

/// A group's tab as this device sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TabView {
    pub group: Group,
    /// This wallet's address.
    pub me: Address,
    /// Fully signed entries, which the balances count.
    pub entries: usize,
    /// Every member's net position, in ascending address order: positive if they are owed.
    pub balances: Vec<Balance>,
    /// The payments that would settle those balances.
    pub plan: SettlementPlan,
    /// This wallet's own part of the plan: the Bundles [`settle_tab`] would send.
    pub my_bundles: Vec<SettlementBundle>,
    /// Entries that don't count yet.
    pub pending: Vec<PendingEntry>,
}

impl TabView {
    /// This wallet's net position, in bits.
    pub fn my_balance(&self) -> i128 {
        self.balances
            .iter()
            .find(|b| b.member == self.me)
            .map_or(0, |b| b.net_bits)
    }
}

fn pending_of(tab: &GroupTab, me: &Address) -> Vec<PendingEntry> {
    tab.pending()
        .into_iter()
        .map(|e| {
            let missing = e.missing_signers().unwrap_or_default();
            PendingEntry {
                summary: describe_entry(&tab.group, e),
                waits_for_me: missing.contains(me),
                missing,
                entry: e.clone(),
            }
        })
        .collect()
}

/// Balances, the settlement plan and pending entries for one group.
pub fn view_tab(book_path: &Path, seed: &[u8; 32], group: &str) -> io::Result<TabView> {
    let book = GroupTabBook::load(book_path, seed)?;
    let tab = tab_of(&book, group)?;
    let me = pocket_keypair(seed).address();
    let ledger = tab.ledger().map_err(refused)?;
    let plan = ledger.settlement().map_err(refused)?;
    let my_bundles = settlement_bundles(&plan.transfers)
        .map_err(refused)?
        .into_iter()
        .filter(|b| b.payer == me)
        .collect();
    Ok(TabView {
        group: tab.group.clone(),
        me,
        entries: ledger.len(),
        balances: ledger.balances(),
        plan,
        my_bundles,
        pending: pending_of(tab, &me),
    })
}

/// Every group on this device: its roster and this wallet's net position in it.
pub fn list_tabs(book_path: &Path, seed: &[u8; 32]) -> io::Result<Vec<(Group, i128)>> {
    let book = GroupTabBook::load(book_path, seed)?;
    let me = pocket_keypair(seed).address();
    book.tabs
        .iter()
        .map(|tab| {
            let ledger = tab.ledger().map_err(refused)?;
            Ok((tab.group.clone(), ledger.balance_of(&me)))
        })
        .collect()
}

/// One settlement Bundle this wallet sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaidBundle {
    pub bundle_id: Hash32,
    pub transfers: Vec<SettlementTransfer>,
    /// What left the wallet, fee included.
    pub debited: Amount,
    /// The entries recording each payment, signed by this wallet, for the recipients to
    /// countersign.
    pub records: Vec<SignedExpense>,
}

/// What [`settle_tab`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettleOutcome {
    /// This wallet owes nothing in this group.
    NothingOwed,
    /// Earlier payments reached the chain but their recipients haven't confirmed them yet.
    /// Nothing was sent; send these entries to the recipients again.
    AwaitingConfirmation(Vec<SignedExpense>),
    /// The payments were made.
    Paid(Vec<PaidBundle>),
}

fn settlement_bundle_id(entry: &SignedExpense) -> Option<Hash32> {
    match &entry.expense.kind {
        ExpenseKind::Settlement { bundle_id, .. } => Some(*bundle_id),
        ExpenseKind::Expense => None,
    }
}

/// Pays everything this wallet owes in a group: one all-or-nothing Bundle with a payment to each
/// member the settlement plan has it pay (more than one Bundle only if it owes more than 16
/// people). Each recipient's pocket must exist on chain.
///
/// Each payment is recorded as a settlement entry signed by this wallet, written to the book
/// before the Bundle is sent. The debt leaves the balances once the recipient countersigns that
/// entry. Until then a second call sends nothing: if the earlier Bundle is on chain it returns
/// [`SettleOutcome::AwaitingConfirmation`]; if it never got there (the node refused it, or the
/// device stopped first) the unsent record is dropped and the payment is made afresh.
pub fn settle_tab(
    book_path: &Path,
    seed: &[u8; 32],
    group: &str,
    node_addr: SocketAddr,
    now_unix: u64,
) -> io::Result<SettleOutcome> {
    let mut book = GroupTabBook::load(book_path, seed)?;
    let group_id = book.resolve(group).map_err(refused)?;
    let me = pocket_keypair(seed).address();

    // First settle what earlier calls left behind: payments this wallet recorded that the
    // recipient hasn't confirmed.
    let mine: Vec<SignedExpense> = tab_of(&book, group)?
        .pending()
        .into_iter()
        .filter(|e| e.expense.payer == me && settlement_bundle_id(e).is_some())
        .cloned()
        .collect();
    let mut awaiting = Vec::new();
    let mut dropped = false;
    for entry in mine {
        let on_chain = match settlement_bundle_id(&entry) {
            Some(bundle_id) => is_on_chain(&bundle_id, node_addr)?,
            None => false,
        };
        if on_chain {
            awaiting.push(entry);
        } else if let Some(tab) = book.tab_mut(&group_id) {
            dropped |= tab.discard_pending(&entry.id());
        }
    }
    if dropped {
        book.save(book_path, seed)?;
    }
    if !awaiting.is_empty() {
        return Ok(SettleOutcome::AwaitingConfirmation(awaiting));
    }

    let tab = tab_of(&book, group)?;
    let ledger = tab.ledger().map_err(refused)?;
    let state_id = ledger.state_id();
    let plan = ledger.settlement().map_err(refused)?;
    let bundles: Vec<SettlementBundle> = settlement_bundles(&plan.transfers)
        .map_err(refused)?
        .into_iter()
        .filter(|b| b.payer == me)
        .collect();
    if bundles.is_empty() {
        return Ok(SettleOutcome::NothingOwed);
    }

    let fee = settlement_fee();
    let mut paid = Vec::with_capacity(bundles.len());
    for bundle in bundles {
        // Settling pays the tab's other members: the new-recipient shield judges each one.
        for transfer in &bundle.transfers {
            crate::co_pilot::gate(
                seed,
                &crate::co_pilot::ShieldTo::address(transfer.to),
                transfer.amount,
            )?;
        }
        let salt = bundle.salt(&group_id, &state_id);
        let max_xcr_debit = bundle.max_xcr_debit(fee).map_err(refused)?;
        let terms = bundle.terms(fee, salt).map_err(refused)?;
        let (sender, sender_pubkey, ops_bytes, batch_id, sig65) = bundle
            .sign(&crate::cli_chain(), seed, fee, salt)
            .map_err(refused)?;

        // Write the payments down before sending them.
        let tab = book
            .tab_mut(&group_id)
            .ok_or_else(|| refused(TabError::NoSuchGroup))?;
        let mut records = Vec::with_capacity(bundle.transfers.len());
        for transfer in &bundle.transfers {
            let seq = tab.next_seq(&me).map_err(refused)?;
            let expense =
                Expense::settlement(group_id, transfer, seq, batch_id, terms.clone(), now_unix)
                    .map_err(refused)?;
            let mut record = SignedExpense::new(expense);
            record.sign(seed).map_err(refused)?;
            tab.record(&record).map_err(refused)?;
            records.push(record);
        }
        book.save(book_path, seed)?;

        // The Bundle's id follows from the ledger state, so finding it on chain means an
        // earlier call paid exactly this and stopped before saying so.
        let debited = if is_on_chain(&batch_id, node_addr)? {
            max_xcr_debit
        } else {
            let reply = rpc_call(
                node_addr,
                &NodeRpcRequest::ExecuteBundle {
                    batch_id,
                    sender,
                    sender_pubkey,
                    ops_bytes,
                    max_xcr_debit,
                    fee,
                    salt,
                    sig65,
                },
                DEFAULT_RPC_TIMEOUT,
            );
            match reply {
                // No answer: the payment may or may not have been made. The records stay, and
                // the next call looks the Bundle up before doing anything else.
                Err(e) => {
                    return Err(io::Error::new(
                        e.kind(),
                        format!(
                            "no answer from the node, so the payment may or may not have gone through; run settle again to check ({e})"
                        ),
                    ));
                }
                reply => match receipt_result(reply) {
                    Ok((debited, _)) => debited,
                    Err(why) => {
                        // Refused: nothing was paid, so nothing is recorded.
                        if let Some(tab) = book.tab_mut(&group_id) {
                            for record in &records {
                                tab.discard_pending(&record.id());
                            }
                        }
                        book.save(book_path, seed)?;
                        return Err(io::Error::other(format!(
                            "the node refused the payment: {why}"
                        )));
                    }
                },
            }
        };
        paid.push(PaidBundle {
            bundle_id: batch_id,
            transfers: bundle.transfers,
            debited,
            records,
        });
    }
    Ok(SettleOutcome::Paid(paid))
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_sdk::group_tabs::{SettlementMethod, code_parts};
    use xcr_sdk::text_parts::QR_PART_CHARS;

    struct Device {
        seed: [u8; 32],
        book: PathBuf,
    }

    impl Device {
        fn new(dir: &Path, n: u8) -> Self {
            Self {
                seed: [n; 32],
                book: dir.join(format!("wallet{n}.grouptabs")),
            }
        }

        fn address(&self) -> Address {
            pocket_keypair(&self.seed).address()
        }

        fn import(&self, text: &str, sign: bool) -> Vec<Result<Imported, TabError>> {
            import_codes(&self.book, &self.seed, text, sign, None).unwrap()
        }

        fn view(&self) -> TabView {
            view_tab(&self.book, &self.seed, "").unwrap()
        }
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("xcr_wallet_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn xcr(text: &str) -> Amount {
        parse_decimal_xcr(text).unwrap()
    }

    #[test]
    fn three_devices_share_a_tab_by_passing_codes() {
        let dir = temp_dir("group_tabs");
        let (alice, bob, carol) = (
            Device::new(&dir, 1),
            Device::new(&dir, 2),
            Device::new(&dir, 3),
        );

        // Alice starts the group; Bob and Carol join from her code and pass theirs back.
        let group = create_group(&alice.book, &alice.seed, "Lisbon", "Alice", 1_000).unwrap();
        let invite = invite_code(&alice.book, &alice.seed, "lisbon").unwrap();
        assert_eq!(invite, group.to_invite());
        let (at_bob, _) = join_group(&bob.book, &bob.seed, &invite, "Bob").unwrap();
        assert_eq!(at_bob.members().len(), 2);
        let (at_carol, _) =
            join_group(&carol.book, &carol.seed, &at_bob.to_invite(), "Carol").unwrap();
        assert_eq!(at_carol.members().len(), 3);
        let roster = at_carol.to_invite();
        assert!(matches!(
            alice.import(&roster, false)[0],
            Ok(Imported::Roster { new_members: 2, .. })
        ));
        // Joining again with a newer code only takes in the roster.
        let (at_bob, added) = join_group(&bob.book, &bob.seed, &roster, "Robert").unwrap();
        assert_eq!(added, 1);
        assert_eq!(at_bob.member_name(&bob.address()), Some("Bob"));
        assert_eq!(at_bob, at_carol);
        // A roster for a group this device isn't in is refused by import.
        let other = Group::create("Other", alice.address(), "Alice", 5, [1; 16]).unwrap();
        assert_eq!(
            bob.import(&other.to_invite(), false)[0],
            Err(TabError::NoSuchGroup)
        );

        // Alice pays 90 XCR for dinner, split three ways. Nobody owes anything until Bob and
        // Carol have signed.
        let dinner = add_expense(
            &alice.book,
            &alice.seed,
            "",
            xcr("90"),
            "all",
            "dinner",
            2_000,
        )
        .unwrap();
        assert_eq!(alice.view().my_balance(), 0);
        assert_eq!(alice.view().pending.len(), 1);
        assert!(!alice.view().pending[0].waits_for_me);

        // Bob gets the entry as QR-sized parts, in a jumbled order, and countersigns.
        let mut parts = code_parts(&dinner.to_code(), QR_PART_CHARS).unwrap();
        assert!(parts.len() > 1);
        parts.rotate_left(1);
        let at_bob = bob.import(&parts.join("\n"), true);
        let Ok(Imported::Entry {
            countersignature: Some(from_bob),
            complete: false,
            recorded: Recorded::New,
            ..
        }) = &at_bob[0]
        else {
            panic!("{at_bob:?}");
        };
        // Carol looks first without signing, then signs.
        let looked = carol.import(&dinner.to_code(), false);
        assert!(matches!(
            looked[0],
            Ok(Imported::Entry {
                countersignature: None,
                ..
            })
        ));
        assert!(carol.view().pending[0].waits_for_me);
        let at_carol = carol.import(&dinner.to_code(), true);
        let Ok(Imported::Entry {
            countersignature: Some(from_carol),
            recorded: Recorded::MoreSignatures(1),
            ..
        }) = &at_carol[0]
        else {
            panic!("{at_carol:?}");
        };

        // Alice takes both signatures in one paste; the entry is now complete on her device.
        let both = format!("{}\n{}", from_bob.to_code(), from_carol.to_code());
        let merged = alice.import(&both, false);
        assert!(matches!(
            merged[1],
            Ok(Imported::Signature { complete: true, .. })
        ));
        assert_eq!(alice.view().my_balance(), 60_000_000);
        assert!(alice.view().pending.is_empty());

        // Bob pays 30 XCR for a taxi for himself and Carol only, by exact shares.
        let taxi = add_expense(
            &bob.book,
            &bob.seed,
            "Lisbon",
            xcr("30"),
            "bob:10, Carol:20",
            "taxi",
            3_000,
        )
        .unwrap();
        let signed = carol.import(&taxi.to_code(), true);
        let Ok(Imported::Entry {
            countersignature: Some(c),
            complete: true,
            ..
        }) = &signed[0]
        else {
            panic!("{signed:?}");
        };
        bob.import(&c.to_code(), false);

        // Each device exports what it has; importing everyone's export brings all three to the
        // same ledger, whatever order the files arrive in.
        let exports: Vec<String> = [&alice, &bob, &carol]
            .iter()
            .map(|d| export_tab(&d.book, &d.seed, "").unwrap())
            .collect();
        for device in [&carol, &alice, &bob] {
            for export in exports.iter().rev() {
                assert!(device.import(export, false).iter().all(Result::is_ok));
            }
        }
        let view = alice.view();
        assert_eq!(view.entries, 2);
        assert_eq!(bob.view().balances, view.balances);
        assert_eq!(carol.view().balances, view.balances);
        assert_eq!(bob.view().plan, view.plan);
        assert_eq!(view.balances.iter().map(|b| b.net_bits).sum::<i128>(), 0);
        // Alice is owed 60; Bob owes 30 and is owed 20; Carol owes 30 and 20.
        assert_eq!(view.my_balance(), 60_000_000);
        assert_eq!(bob.view().my_balance(), -10_000_000);
        assert_eq!(carol.view().my_balance(), -50_000_000);
        assert_eq!(view.plan.method, SettlementMethod::Exact);
        assert_eq!(view.plan.transfers.len(), 2);
        assert!(view.my_bundles.is_empty());
        assert_eq!(carol.view().my_bundles.len(), 1);
        assert_eq!(
            carol.view().my_bundles[0].total().unwrap(),
            xcr("50"),
            "one Bundle carries everything Carol owes"
        );
        let listed = list_tabs(&bob.book, &bob.seed).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].1, -10_000_000);
        assert_eq!(
            describe_entry(&view.group, &taxi),
            format!("Bob paid {}, shared by 2: taxi", xcr("30").format_display())
        );

        // What can't be recorded.
        let refuse = |split: &str, amount: &str| {
            add_expense(&alice.book, &alice.seed, "", xcr(amount), split, "", 9)
                .unwrap_err()
                .to_string()
        };
        assert_eq!(
            refuse("bob:1,carol:1", "3"),
            TabError::SharesDoNotSum.to_string()
        );
        assert_eq!(refuse("alice", "3"), TabError::NoDebtor.to_string());
        assert_eq!(refuse("dave", "3"), TabError::UnknownMember.to_string());
        assert_eq!(refuse("bob:lots", "3"), "`lots` isn't an amount of XCR");
        assert!(
            add_expense(&alice.book, &alice.seed, "Porto", xcr("3"), "", "", 9).is_err(),
            "no such group"
        );
        // An outsider's wallet can't open Alice's book, and junk isn't a code.
        assert!(view_tab(&alice.book, &[9; 32], "").is_err());
        assert!(import_codes(&alice.book, &alice.seed, "  ", false, None).is_err());
        assert_eq!(alice.import("hello", false)[0], Err(TabError::BadCode));
        // A code handed over as a file.
        let file = dir.join("taxi.txt");
        fs::write(&file, taxi.to_code()).unwrap();
        let from_file = read_code_argument(&format!("@{}", file.display())).unwrap();
        assert_eq!(from_file, taxi.to_code());
        assert_eq!(read_code_argument(" abc ").unwrap(), "abc");
        let _ = fs::remove_dir_all(&dir);
    }

    /// A payment entry is confirmed only for what its Bundle pays: one whose Bundle pays the
    /// recipient less than the entry says (or pays someone else) is refused, and one with no
    /// node to find its Bundle on chain is recorded but not signed (R4).
    #[test]
    fn a_payment_is_confirmed_only_for_what_its_bundle_pays() {
        let dir = temp_dir("group_tab_payment");
        let (alice, bob) = (Device::new(&dir, 1), Device::new(&dir, 2));
        let group = create_group(&alice.book, &alice.seed, "Trip", "Alice", 1_000).unwrap();
        let (at_bob, _) = join_group(&bob.book, &bob.seed, &group.to_invite(), "Bob").unwrap();
        alice.import(&at_bob.to_invite(), false);

        let chain = crate::cli_chain();
        let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
        let owed = xcr("5");
        let entry = |paid: Amount, seq: u64| {
            let bundle = SettlementBundle {
                payer: bob.address(),
                part: 0,
                transfers: vec![SettlementTransfer {
                    from: bob.address(),
                    to: alice.address(),
                    amount: paid,
                }],
            };
            let salt = [seq as u8; 16];
            let (.., bundle_id, _) = bundle.sign(&chain, &bob.seed, fee, salt).unwrap();
            let transfer = SettlementTransfer {
                from: bob.address(),
                to: alice.address(),
                amount: owed,
            };
            let terms = bundle.terms(fee, salt).unwrap();
            let e = Expense::settlement(group.id, &transfer, seq, bundle_id, terms, 2_000).unwrap();
            let mut signed = SignedExpense::new(e);
            signed.sign(&bob.seed).unwrap();
            signed.to_code()
        };
        // The Bundle pays 1 XCR, the entry claims 5.
        assert_eq!(
            alice.import(&entry(xcr("1"), 0), true)[0],
            Err(TabError::SettlementBundleMismatch)
        );
        // The Bundle pays the 5, but no node was asked whether it is on chain.
        assert!(matches!(
            alice.import(&entry(owed, 1), true)[0],
            Ok(Imported::Entry {
                countersignature: None,
                awaiting_payment: true,
                ..
            })
        ));
        let _ = fs::remove_dir_all(&dir);
    }
}
