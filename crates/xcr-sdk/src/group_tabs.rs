// SPDX-License-Identifier: Apache-2.0

//! **Group tabs**: splitting shared costs among friends with no server.
//!
//! A group of friends records who paid for what as co-signed IOUs, online or offline, and at the
//! end settles every net balance with as few payments as possible. Nothing here touches the
//! chain except the final payments, which are ordinary [`BundleOp::TransferXcr`] steps in the
//! existing all-or-nothing Bundle. No consensus rule and no existing signing digest changes.
//!
//! # The pieces
//!
//! - **[`Group`]** and its invitation code (`xcrgroup1_`): the group's id, name, creator and the
//!   members the inviter knows. The id is a hash of the creator, name, creation time and a salt,
//!   so a code whose name or creator was altered no longer matches its id. Joining needs nobody's
//!   permission: a joiner adds themselves and passes the code back, and rosters merge as a union.
//!   That is safe because membership grants nothing by itself: nobody can be made to owe anything
//!   without their own signature on the entry.
//! - **[`Expense`]**: one entry: who paid, how much (integer bits), how it is split (equally or
//!   by explicit shares that must sum exactly), a memo, the payer's own sequence number in this
//!   group and a time supplied by the caller. Its id is its digest under the domain
//!   `XCR.GROUP_TAB.EXPENSE.V1`.
//! - **[`SignedExpense`]** (`xcrgroupiou1_`): the entry with signatures. The payer signs, and
//!   every member who owes a share countersigns the same digest. An entry counts only when all
//!   of them have signed. A debtor can return just their signature as a short
//!   [`Countersignature`] code (`xcrgroupsig1_`).
//! - **[`TabLedger`]**: folds fully signed entries into one net balance per member. The balances
//!   always sum to exactly zero, and the result doesn't depend on the order entries arrive in.
//! - **[`settle_balances`]**: turns net balances into a short list of payments.
//! - **[`settlement_bundles`]**: turns those payments into Bundles to sign and send.
//! - **[`GroupTabBook`]**: what one device keeps, sealed with the wallet's seed.
//!
//! Every code is url-safe base64 after its prefix. Quantum-safe signatures are about 5.4 KB
//! each, so entry codes are long; [`code_parts`] splits any of them with the existing
//! `xcrpart1_` parts ([`crate::text_parts`]) and [`join_code_parts`] joins them again.
//!
//! # Indivisible remainders
//!
//! An equal split of `amount` among `n` participants gives everyone `amount / n` bits. The
//! `amount % n` bits left over go one each to that many participants, taken in ascending address
//! order starting at position `seq % n` and wrapping round. Rotating by the entry's sequence
//! number keeps the extra bit from always landing on the same member; the shares still sum to
//! exactly `amount`, and every device computes the same ones.
//!
//! # How few payments
//!
//! Settling `m` members with non-zero balances takes `m - g` payments, where `g` is the largest
//! number of groups the members can be divided into such that each group's balances sum to zero.
//! Finding `g` is NP-hard in general. [`settle_balances`] finds it exactly for up to
//! [`EXACT_SETTLEMENT_MAX_MEMBERS`] members with non-zero balances, by dynamic programming over
//! all `2^m` subsets (65,536 at the bound, about 1.2 MB of working memory). Above that it uses a
//! deterministic greedy pairing (largest debtor pays largest creditor) over the whole group,
//! which always settles in at most `m - 1` payments but may use more than the minimum. The plan
//! says which method produced it ([`SettlementMethod`]). Both are deterministic: the same
//! balances give the same payments on every device, whatever order they are passed in.
//!
//! # What a Bundle can and cannot do here
//!
//! A Bundle has exactly one sender. Every step in it spends from that sender, one signature
//! covers the whole Bundle, and it holds at most 16 steps. So a Bundle can express "this one
//! member pays everyone they owe, all or nothing", and it cannot express several members each
//! paying in one atomic transaction: there is no step that spends from a second account and no
//! place for a second signature. [`settlement_bundles`] therefore builds **one Bundle per
//! paying member** (and splits a member's payments into further Bundles of 16 if they owe more
//! than 16 people, which needs a group of at least 18). Each member's own payments are atomic;
//! the settlement as a whole is not. If one member doesn't pay, the others' payments still
//! stand, the unpaid debt simply stays in the ledger, and nobody else is affected. A tab with a
//! single debtor does settle in one atomic Bundle.
//!
//! The node also requires each recipient's pocket to exist on chain and applies the recipient's
//! deposit filter, as for any Bundle.
//!
//! A payment is recorded back into the tab as a [`ExpenseKind::Settlement`] entry naming the
//! Bundle's id, signed by the payer and countersigned by the recipient once they see the money.
//! The Bundle's salt comes from the ledger's state ([`SettlementBundle::salt`]), so settling the
//! same state twice produces the same Bundle id, which the node refuses as already finalised.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io;
use std::path::Path;

use xcr_crypto::{HYBRID_SIGNATURE_WITH_KEY_BYTES, PublicKey, SignatureScheme, domain_hash};
use xcr_types::{Address, Amount, Hash32};

use crate::bundle_plans::MAX_BUNDLE_STEPS;
use crate::lanes_and_bundles::{BundleOp, SignedBundle, sign_bundle};
use crate::text_parts::{
    PART_PREFIX, PartCollector, PartProgress, b64url_decode, b64url_encode, split_into_parts,
};
use crate::wallet_keys::{pocket_keypair, sign_self_contained, verify_pocket_sig};

/// Prefix of a group invitation code.
pub const GROUP_INVITE_PREFIX: &str = "xcrgroup1_";
/// Prefix of an expense entry with its signatures so far.
pub const GROUP_EXPENSE_PREFIX: &str = "xcrgroupiou1_";
/// Prefix of one member's countersignature on an entry.
pub const GROUP_SIGNATURE_PREFIX: &str = "xcrgroupsig1_";

/// Most members one group holds.
pub const MAX_GROUP_MEMBERS: usize = 32;
/// Longest group name, in bytes of UTF-8.
pub const MAX_GROUP_NAME_BYTES: usize = 48;
/// Longest member name, in bytes of UTF-8.
pub const MAX_MEMBER_NAME_BYTES: usize = 32;
/// Longest memo on an entry, in bytes of UTF-8.
pub const MAX_EXPENSE_MEMO_BYTES: usize = 140;
/// Most entries one device keeps for one group.
pub const MAX_GROUP_ENTRIES: usize = 10_000;
/// Most members with a non-zero balance for which [`settle_balances`] finds the fewest
/// payments exactly. Above this it falls back to greedy pairing.
pub const EXACT_SETTLEMENT_MAX_MEMBERS: usize = 16;

const GROUP_ID_DOMAIN: &str = "XCR.GROUP_TAB.GROUP.V1";
const EXPENSE_DOMAIN: &str = "XCR.GROUP_TAB.EXPENSE.V1";
const STATE_DOMAIN: &str = "XCR.GROUP_TAB.STATE.V1";
const BUNDLE_SALT_DOMAIN: &str = "XCR.GROUP_TAB.BUNDLE_SALT.V1";
const BOOK_MAGIC: &[u8; 8] = b"XCRGTAB1";
const BOOK_PURPOSE: &str = "group-tabs";
const FORMAT_VERSION: u8 = 1;

/// Why a group, entry, ledger or settlement was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TabError {
    /// The text isn't a well-formed code of the expected kind.
    BadCode,
    /// A group or member name is empty, too long or has control characters.
    BadName,
    /// The memo is too long or has control characters.
    BadMemo,
    /// The group already has [`MAX_GROUP_MEMBERS`] members.
    TooManyMembers,
    /// The device already keeps [`MAX_GROUP_ENTRIES`] entries for this group.
    TooManyEntries,
    /// The entry or roster belongs to a different group.
    WrongGroup,
    /// No group on this device matches.
    NoSuchGroup,
    /// More than one group on this device matches.
    AmbiguousGroup,
    /// The address isn't a member of the group.
    NotAMember(Address),
    /// No member has this name or address.
    UnknownMember,
    /// More than one member has this name.
    AmbiguousMember,
    /// The amount is zero.
    ZeroAmount,
    /// A split with nobody in it, or with more people than a group holds.
    BadSplit,
    /// The same member appears twice in a split.
    DuplicateParticipant,
    /// An explicit share of zero, or an equal split of fewer bits than people.
    ZeroShare,
    /// Explicit shares that don't add up to the amount.
    SharesDoNotSum,
    /// Nobody but the payer shares the cost, so nobody owes anything.
    NoDebtor,
    /// A settlement entry that isn't one payment to one other member.
    BadSettlement,
    /// A signature from someone who is neither the payer nor a debtor of the entry.
    WrongSigner(Address),
    /// A signature that doesn't verify for its signer.
    BadSignature(Address),
    /// Two signatures from the same signer.
    DuplicateSignature(Address),
    /// The payer or a debtor hasn't signed yet.
    MissingSignature(Address),
    /// The wallet is neither the payer nor a debtor of the entry.
    NotAParty,
    /// The wallet isn't the member who pays this Bundle.
    NotThePayer,
    /// The ledger already has this entry.
    DuplicateEntry,
    /// The payer already used this sequence number for a different entry.
    SequenceReused { payer: Address, seq: u64 },
    /// The countersignature is for an entry this device doesn't have.
    UnknownEntry,
    /// A sum doesn't fit: amounts too large to add or to pay.
    Overflow,
    /// Balances that don't sum to zero.
    Unbalanced,
    /// A payment of nothing, or from a member to themselves.
    BadTransfer,
    /// The saved group tabs are damaged or belong to another wallet.
    BadBook,
}

impl fmt::Display for TabError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadCode => write!(f, "That code is incomplete or isn't a group tab code"),
            Self::BadName => write!(f, "A name must be 1 to 48 characters with no line breaks"),
            Self::BadMemo => write!(
                f,
                "A memo holds up to {MAX_EXPENSE_MEMO_BYTES} characters with no line breaks"
            ),
            Self::TooManyMembers => write!(f, "A group holds up to {MAX_GROUP_MEMBERS} members"),
            Self::TooManyEntries => {
                write!(f, "A group holds up to {MAX_GROUP_ENTRIES} entries")
            }
            Self::WrongGroup => write!(f, "That belongs to a different group"),
            Self::NoSuchGroup => write!(f, "No group with that name or id on this device"),
            Self::AmbiguousGroup => write!(f, "More than one group matches; use the group's id"),
            Self::NotAMember(a) => write!(
                f,
                "{a} isn't in this group yet; import their invitation code first"
            ),
            Self::UnknownMember => write!(f, "No member with that name or address"),
            Self::AmbiguousMember => {
                write!(f, "More than one member has that name; use their address")
            }
            Self::ZeroAmount => write!(f, "The amount can't be zero"),
            Self::BadSplit => write!(f, "A split needs between 1 and {MAX_GROUP_MEMBERS} people"),
            Self::DuplicateParticipant => write!(f, "A member is listed twice"),
            Self::ZeroShare => write!(f, "Everyone in a split must owe at least one bit"),
            Self::SharesDoNotSum => write!(f, "The shares don't add up to the amount"),
            Self::NoDebtor => write!(f, "Someone other than the payer must share the cost"),
            Self::BadSettlement => {
                write!(f, "A settlement is one payment to one other member")
            }
            Self::WrongSigner(a) => write!(f, "{a} signed but isn't part of this entry"),
            Self::BadSignature(a) => write!(f, "The signature from {a} doesn't match the entry"),
            Self::DuplicateSignature(a) => write!(f, "{a} signed twice"),
            Self::MissingSignature(a) => write!(f, "{a} hasn't signed yet"),
            Self::NotAParty => write!(f, "This wallet neither paid nor owes for this entry"),
            Self::NotThePayer => write!(f, "This wallet isn't the one that makes this payment"),
            Self::DuplicateEntry => write!(f, "That entry is already in the ledger"),
            Self::SequenceReused { payer, seq } => write!(
                f,
                "{payer} already recorded a different entry with number {seq}"
            ),
            Self::UnknownEntry => write!(f, "That signature is for an entry this device lacks"),
            Self::Overflow => write!(f, "The amounts are too large to add up"),
            Self::Unbalanced => write!(f, "The balances don't sum to zero"),
            Self::BadTransfer => write!(f, "A payment needs an amount and two different members"),
            Self::BadBook => write!(
                f,
                "The saved group tabs are damaged or belong to another wallet"
            ),
        }
    }
}

impl std::error::Error for TabError {}

// ---------------------------------------------------------------------------------------------
// Encoding helpers
// ---------------------------------------------------------------------------------------------

/// A name or memo as stored: trimmed, non-empty unless `allow_empty`, at most `max` bytes and
/// free of control characters (so it stays on one line wherever it's shown).
fn clean_text(text: &str, max: usize, allow_empty: bool) -> Option<String> {
    let t = text.trim();
    let ok = t.len() <= max && (allow_empty || !t.is_empty()) && !t.chars().any(char::is_control);
    ok.then(|| t.to_owned())
}

/// Whether `text` is already in the form [`clean_text`] returns.
fn is_clean(text: &str, max: usize, allow_empty: bool) -> bool {
    clean_text(text, max, allow_empty).as_deref() == Some(text)
}

fn put_str8(out: &mut Vec<u8>, s: &str) {
    // Every caller has checked the length against a limit below 256.
    out.push(s.len() as u8);
    out.extend_from_slice(s.as_bytes());
}

fn put_bytes16(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u16).to_le_bytes());
    out.extend_from_slice(b);
}

fn put_bytes32(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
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

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let out = self.raw.get(self.pos..end)?;
        self.pos = end;
        Some(out)
    }

    fn arr<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.arr()?))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.arr()?))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.arr()?))
    }

    fn address(&mut self) -> Option<Address> {
        Some(Address::from_bytes(self.arr()?))
    }

    fn hash(&mut self) -> Option<Hash32> {
        Some(Hash32::from_bytes(self.arr()?))
    }

    fn str8(&mut self) -> Option<String> {
        let n = usize::from(self.u8()?);
        String::from_utf8(self.take(n)?.to_vec()).ok()
    }

    fn bytes16(&mut self) -> Option<&'a [u8]> {
        let n = usize::from(self.u16()?);
        self.take(n)
    }

    fn bytes32(&mut self) -> Option<&'a [u8]> {
        let n = usize::try_from(self.u32()?).ok()?;
        self.take(n)
    }

    fn done(&self) -> bool {
        self.pos == self.raw.len()
    }
}

fn code_body<'a>(code: &'a str, prefix: &str) -> Result<Vec<u8>, TabError> {
    let body: &'a str = code.trim().strip_prefix(prefix).ok_or(TabError::BadCode)?;
    b64url_decode(body).ok_or(TabError::BadCode)
}

/// Splits a long group tab code into numbered `xcrpart1_` parts of at most `part_chars`
/// characters of code each ([`crate::text_parts::QR_PART_CHARS`] for QR codes,
/// [`crate::text_parts::SMS_PART_CHARS`] for text messages). `None` if it would take more than
/// [`crate::text_parts::MAX_PARTS`] parts.
pub fn code_parts(code: &str, part_chars: usize) -> Option<Vec<String>> {
    split_into_parts(code, part_chars)
}

/// Reads pasted or scanned text holding whole codes, `xcrpart1_` parts of codes, or both,
/// separated by whitespace, and returns the whole codes in the order they completed. Parts of
/// a code that never completes are left out.
pub fn join_code_parts(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut collector = PartCollector::new();
    for piece in text.split_whitespace() {
        if !piece.starts_with(PART_PREFIX) {
            out.push(piece.to_owned());
        } else if let PartProgress::Complete(code) = collector.add(piece) {
            out.push(code);
            collector.reset();
        }
    }
    out
}

/// Reads an address as full hex, with or without `xcr1_`.
fn parse_address(text: &str) -> Option<Address> {
    let t = text.trim();
    let raw = t.strip_prefix("xcr1_").unwrap_or(t);
    crate::hex::hex_decode_array::<32>(raw).map(Address::from_bytes)
}

// ---------------------------------------------------------------------------------------------
// Groups and invitations
// ---------------------------------------------------------------------------------------------

/// One member of a group: their pocket address and the name the group knows them by.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupMember {
    pub address: Address,
    pub name: String,
}

/// A group of friends sharing a tab, as one device knows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    /// [`Group::compute_id`] of the four fields below.
    pub id: Hash32,
    pub name: String,
    pub creator: Address,
    pub created_unix: u64,
    pub salt: [u8; 16],
    /// In ascending address order, the creator among them.
    members: Vec<GroupMember>,
}

impl Group {
    /// The id of a group: a hash of who created it, its name, when, and a salt. Nothing else
    /// has this id, and an invitation whose name or creator was changed no longer matches it.
    pub fn compute_id(name: &str, creator: &Address, created_unix: u64, salt: &[u8; 16]) -> Hash32 {
        domain_hash(
            GROUP_ID_DOMAIN,
            &[
                creator.as_bytes(),
                name.as_bytes(),
                &created_unix.to_le_bytes(),
                salt,
            ],
        )
    }

    /// Starts a group with its creator as the only member. `salt` should be fresh randomness.
    pub fn create(
        name: &str,
        creator: Address,
        creator_name: &str,
        created_unix: u64,
        salt: [u8; 16],
    ) -> Result<Self, TabError> {
        let name = clean_text(name, MAX_GROUP_NAME_BYTES, false).ok_or(TabError::BadName)?;
        let creator_name =
            clean_text(creator_name, MAX_MEMBER_NAME_BYTES, false).ok_or(TabError::BadName)?;
        Ok(Self {
            id: Self::compute_id(&name, &creator, created_unix, &salt),
            name,
            creator,
            created_unix,
            salt,
            members: vec![GroupMember {
                address: creator,
                name: creator_name,
            }],
        })
    }

    /// The members, in ascending address order.
    pub fn members(&self) -> &[GroupMember] {
        &self.members
    }

    pub fn is_member(&self, address: &Address) -> bool {
        self.members
            .binary_search_by_key(address, |m| m.address)
            .is_ok()
    }

    /// The name the group knows `address` by.
    pub fn member_name(&self, address: &Address) -> Option<&str> {
        self.members
            .binary_search_by_key(address, |m| m.address)
            .ok()
            .map(|i| self.members[i].name.as_str())
    }

    /// A member's name, or their short address if they aren't in the roster.
    pub fn label(&self, address: &Address) -> String {
        self.member_name(address)
            .map_or_else(|| address.short_hex(), str::to_owned)
    }

    /// Finds a member by full address (hex, with or without `xcr1_`) or by name, ignoring case.
    pub fn resolve_member(&self, text: &str) -> Result<Address, TabError> {
        if let Some(address) = parse_address(text) {
            return if self.is_member(&address) {
                Ok(address)
            } else {
                Err(TabError::NotAMember(address))
            };
        }
        let wanted = text.trim().to_lowercase();
        let mut found = self
            .members
            .iter()
            .filter(|m| m.name.to_lowercase() == wanted);
        match (found.next(), found.next()) {
            (Some(m), None) => Ok(m.address),
            (Some(_), Some(_)) => Err(TabError::AmbiguousMember),
            _ => Err(TabError::UnknownMember),
        }
    }

    /// Adds a member. `Ok(false)` if they were already in the group (their name is kept).
    pub fn add_member(&mut self, address: Address, name: &str) -> Result<bool, TabError> {
        let name = clean_text(name, MAX_MEMBER_NAME_BYTES, false).ok_or(TabError::BadName)?;
        match self.members.binary_search_by_key(&address, |m| m.address) {
            Ok(_) => Ok(false),
            Err(_) if self.members.len() >= MAX_GROUP_MEMBERS => Err(TabError::TooManyMembers),
            Err(at) => {
                self.members.insert(at, GroupMember { address, name });
                Ok(true)
            }
        }
    }

    /// Takes in the members another device knows for the same group, and returns how many were
    /// new. Rosters only grow, so merging in any order ends with the same members everywhere.
    pub fn merge(&mut self, other: &Group) -> Result<usize, TabError> {
        if other.id != self.id {
            return Err(TabError::WrongGroup);
        }
        let mut merged = self.clone();
        let mut added = 0;
        for m in &other.members {
            if merged.add_member(m.address, &m.name)? {
                added += 1;
            }
        }
        *self = merged;
        Ok(added)
    }

    fn check(&self) -> Result<(), TabError> {
        if !is_clean(&self.name, MAX_GROUP_NAME_BYTES, false)
            || self
                .members
                .iter()
                .any(|m| !is_clean(&m.name, MAX_MEMBER_NAME_BYTES, false))
        {
            return Err(TabError::BadName);
        }
        if self.members.len() > MAX_GROUP_MEMBERS {
            return Err(TabError::TooManyMembers);
        }
        let sorted = self.members.windows(2).all(|w| w[0].address < w[1].address);
        if !sorted
            || !self.is_member(&self.creator)
            || self.id != Self::compute_id(&self.name, &self.creator, self.created_unix, &self.salt)
        {
            return Err(TabError::BadCode);
        }
        Ok(())
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128 + self.members.len() * 64);
        out.push(FORMAT_VERSION);
        out.extend_from_slice(self.id.as_bytes());
        out.extend_from_slice(self.creator.as_bytes());
        out.extend_from_slice(&self.created_unix.to_le_bytes());
        out.extend_from_slice(&self.salt);
        put_str8(&mut out, &self.name);
        out.push(self.members.len() as u8);
        for m in &self.members {
            out.extend_from_slice(m.address.as_bytes());
            put_str8(&mut out, &m.name);
        }
        out
    }

    fn decode(raw: &[u8]) -> Result<Self, TabError> {
        let read = || -> Option<Self> {
            let mut r = Reader::new(raw);
            if r.u8()? != FORMAT_VERSION {
                return None;
            }
            let id = r.hash()?;
            let creator = r.address()?;
            let created_unix = r.u64()?;
            let salt = r.arr::<16>()?;
            let name = r.str8()?;
            let count = usize::from(r.u8()?);
            if count > MAX_GROUP_MEMBERS {
                return None;
            }
            let mut members = Vec::with_capacity(count);
            for _ in 0..count {
                members.push(GroupMember {
                    address: r.address()?,
                    name: r.str8()?,
                });
            }
            r.done().then_some(Self {
                id,
                name,
                creator,
                created_unix,
                salt,
                members,
            })
        };
        let group = read().ok_or(TabError::BadCode)?;
        group.check()?;
        Ok(group)
    }

    /// The invitation code: everything a joiner needs, including the members known so far.
    pub fn to_invite(&self) -> String {
        format!("{GROUP_INVITE_PREFIX}{}", b64url_encode(&self.encode()))
    }

    /// Reads an invitation code, checking that its id matches its name and creator.
    pub fn from_invite(code: &str) -> Result<Self, TabError> {
        Self::decode(&code_body(code, GROUP_INVITE_PREFIX)?)
    }
}

// ---------------------------------------------------------------------------------------------
// Expenses
// ---------------------------------------------------------------------------------------------

/// What an entry records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExpenseKind {
    /// A shared cost one member paid for.
    Expense,
    /// A payment from one member to another that settles what was owed, made on chain in the
    /// Bundle with this id.
    Settlement { bundle_id: Hash32 },
}

/// How an entry's amount is divided.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Split {
    /// Equally among these members (the payer too, if they are listed). See the module docs
    /// for where the bits left over go.
    Equal(Vec<Address>),
    /// Each listed member's share, which must sum to the amount exactly.
    Exact(Vec<(Address, Amount)>),
}

impl Split {
    fn sort(&mut self) {
        match self {
            Self::Equal(v) => v.sort(),
            Self::Exact(v) => v.sort(),
        }
    }

    fn addresses(&self) -> Vec<Address> {
        match self {
            Self::Equal(v) => v.clone(),
            Self::Exact(v) => v.iter().map(|(a, _)| *a).collect(),
        }
    }
}

/// One entry in a group's tab, before signatures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expense {
    pub group_id: Hash32,
    pub kind: ExpenseKind,
    /// Who paid.
    pub payer: Address,
    /// The payer's own entry number in this group; a payer never reuses one.
    pub seq: u64,
    /// The whole amount paid.
    pub amount: Amount,
    pub split: Split,
    pub memo: String,
    /// When it happened, as the device that made the entry says. Not checked against any clock.
    pub at_unix: u64,
}

impl Expense {
    /// Builds a shared-cost entry, putting the split into its canonical (address) order and
    /// checking it.
    pub fn new(
        group_id: Hash32,
        payer: Address,
        seq: u64,
        amount: Amount,
        mut split: Split,
        memo: &str,
        at_unix: u64,
    ) -> Result<Self, TabError> {
        split.sort();
        let e = Self {
            group_id,
            kind: ExpenseKind::Expense,
            payer,
            seq,
            amount,
            split,
            memo: clean_text(memo, MAX_EXPENSE_MEMO_BYTES, true).ok_or(TabError::BadMemo)?,
            at_unix,
        };
        e.validate()?;
        Ok(e)
    }

    /// Builds the entry that records `transfer` as paid on chain in the Bundle `bundle_id`. The
    /// one who paid signs it; the one who was paid countersigns once the money has arrived.
    pub fn settlement(
        group_id: Hash32,
        transfer: &SettlementTransfer,
        seq: u64,
        bundle_id: Hash32,
        at_unix: u64,
    ) -> Result<Self, TabError> {
        let e = Self {
            group_id,
            kind: ExpenseKind::Settlement { bundle_id },
            payer: transfer.from,
            seq,
            amount: transfer.amount,
            split: Split::Exact(vec![(transfer.to, transfer.amount)]),
            memo: String::from("Settled up"),
            at_unix,
        };
        e.validate()?;
        Ok(e)
    }

    /// Checks the entry by itself: amounts, split and memo. Membership is checked against a
    /// group by [`SignedExpense::verify`].
    pub fn validate(&self) -> Result<(), TabError> {
        self.shares().map(|_| ())
    }

    /// Every participant's share of the amount, in ascending address order. The shares sum to
    /// the amount exactly.
    pub fn shares(&self) -> Result<Vec<(Address, Amount)>, TabError> {
        if self.amount.is_zero() {
            return Err(TabError::ZeroAmount);
        }
        if !is_clean(&self.memo, MAX_EXPENSE_MEMO_BYTES, true) {
            return Err(TabError::BadMemo);
        }
        let who = self.split.addresses();
        if who.is_empty() || who.len() > MAX_GROUP_MEMBERS {
            return Err(TabError::BadSplit);
        }
        for w in who.windows(2) {
            if w[0] == w[1] {
                return Err(TabError::DuplicateParticipant);
            }
            if w[0] > w[1] {
                // Only reachable for a hand-built entry: `new` and decoding both sort or reject.
                return Err(TabError::BadSplit);
            }
        }
        if who.iter().all(|a| *a == self.payer) {
            return Err(TabError::NoDebtor);
        }
        let shares = match &self.split {
            Split::Equal(_) => {
                let n = who.len() as u64;
                let total = self.amount.bits();
                if total < n {
                    return Err(TabError::ZeroShare);
                }
                let (each, extra) = (total / n, total % n);
                let start = self.seq % n;
                who.iter()
                    .enumerate()
                    .map(|(i, a)| {
                        // Position of `i` counting round from `start`; the first `extra`
                        // positions carry one more bit.
                        let offset = (i as u64 + n - start) % n;
                        (*a, Amount::from_bits(each + u64::from(offset < extra)))
                    })
                    .collect()
            }
            Split::Exact(list) => {
                let mut sum = Amount::ZERO;
                for (_, share) in list {
                    if share.is_zero() {
                        return Err(TabError::ZeroShare);
                    }
                    sum = sum.checked_add(*share).ok_or(TabError::Overflow)?;
                }
                if sum != self.amount {
                    return Err(TabError::SharesDoNotSum);
                }
                list.clone()
            }
        };
        if matches!(self.kind, ExpenseKind::Settlement { .. })
            && !(matches!(self.split, Split::Exact(_)) && shares.len() == 1)
        {
            return Err(TabError::BadSettlement);
        }
        Ok(shares)
    }

    /// The shares of everyone but the payer: what each of them owes the payer for this entry.
    pub fn debtors(&self) -> Result<Vec<(Address, Amount)>, TabError> {
        let mut shares = self.shares()?;
        shares.retain(|(a, _)| *a != self.payer);
        Ok(shares)
    }

    /// Everyone who must sign for the entry to count: the payer and each debtor, in ascending
    /// address order.
    pub fn required_signers(&self) -> Result<Vec<Address>, TabError> {
        let mut signers: BTreeSet<Address> = self.debtors()?.into_iter().map(|(a, _)| a).collect();
        signers.insert(self.payer);
        Ok(signers.into_iter().collect())
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.push(FORMAT_VERSION);
        out.extend_from_slice(self.group_id.as_bytes());
        match &self.kind {
            ExpenseKind::Expense => out.push(0),
            ExpenseKind::Settlement { bundle_id } => {
                out.push(1);
                out.extend_from_slice(bundle_id.as_bytes());
            }
        }
        out.extend_from_slice(self.payer.as_bytes());
        out.extend_from_slice(&self.seq.to_le_bytes());
        out.extend_from_slice(&self.amount.bits().to_le_bytes());
        match &self.split {
            Split::Equal(list) => {
                out.push(0);
                out.push(list.len() as u8);
                for a in list {
                    out.extend_from_slice(a.as_bytes());
                }
            }
            Split::Exact(list) => {
                out.push(1);
                out.push(list.len() as u8);
                for (a, share) in list {
                    out.extend_from_slice(a.as_bytes());
                    out.extend_from_slice(&share.bits().to_le_bytes());
                }
            }
        }
        put_str8(&mut out, &self.memo);
        out.extend_from_slice(&self.at_unix.to_le_bytes());
        out
    }

    fn decode(raw: &[u8]) -> Result<Self, TabError> {
        let read = || -> Option<Self> {
            let mut r = Reader::new(raw);
            if r.u8()? != FORMAT_VERSION {
                return None;
            }
            let group_id = r.hash()?;
            let kind = match r.u8()? {
                0 => ExpenseKind::Expense,
                1 => ExpenseKind::Settlement {
                    bundle_id: r.hash()?,
                },
                _ => return None,
            };
            let payer = r.address()?;
            let seq = r.u64()?;
            let amount = Amount::from_bits(r.u64()?);
            let tag = r.u8()?;
            let count = usize::from(r.u8()?);
            if count > MAX_GROUP_MEMBERS {
                return None;
            }
            let split = match tag {
                0 => {
                    let mut list = Vec::with_capacity(count);
                    for _ in 0..count {
                        list.push(r.address()?);
                    }
                    Split::Equal(list)
                }
                1 => {
                    let mut list = Vec::with_capacity(count);
                    for _ in 0..count {
                        list.push((r.address()?, Amount::from_bits(r.u64()?)));
                    }
                    Split::Exact(list)
                }
                _ => return None,
            };
            let memo = r.str8()?;
            let at_unix = r.u64()?;
            r.done().then_some(Self {
                group_id,
                kind,
                payer,
                seq,
                amount,
                split,
                memo,
                at_unix,
            })
        };
        let e = read().ok_or(TabError::BadCode)?;
        // One entry has one encoding, so the digest of what was read is the digest that was
        // signed: an unsorted split or an untrimmed memo is refused rather than normalised.
        e.validate()?;
        Ok(e)
    }

    /// The digest the payer and every debtor sign, and the entry's id.
    pub fn digest(&self) -> Hash32 {
        domain_hash(EXPENSE_DOMAIN, &[&self.encode()])
    }

    /// The entry's id: its [`digest`](Self::digest).
    pub fn id(&self) -> Hash32 {
        self.digest()
    }
}

// ---------------------------------------------------------------------------------------------
// Signatures
// ---------------------------------------------------------------------------------------------

/// One member's signature on an entry's digest. It verifies from the public key alone, with no
/// chain state, so it can be checked offline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpenseSignature {
    pub pubkey: PublicKey,
    pub sig: Vec<u8>,
}

impl ExpenseSignature {
    /// The address that signed.
    pub fn signer(&self) -> Address {
        self.pubkey.to_address()
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        out.push(self.pubkey.scheme as u8);
        out.extend_from_slice(self.pubkey.merkle_root.as_bytes());
        put_bytes16(out, &self.sig);
    }

    fn decode_from(r: &mut Reader<'_>) -> Option<Self> {
        let scheme = SignatureScheme::from_u8(r.u8()?)?;
        let merkle_root = r.hash()?;
        let sig = r.bytes16()?;
        (!sig.is_empty() && sig.len() <= HYBRID_SIGNATURE_WITH_KEY_BYTES).then(|| Self {
            pubkey: PublicKey {
                scheme,
                merkle_root,
            },
            sig: sig.to_vec(),
        })
    }
}

/// Signs `expense` with the wallet's pocket key. The wallet must be its payer or one of its
/// debtors.
pub fn sign_expense(seed: &[u8; 32], expense: &Expense) -> Result<ExpenseSignature, TabError> {
    let mut kp = pocket_keypair(seed);
    if !expense.required_signers()?.contains(&kp.address()) {
        return Err(TabError::NotAParty);
    }
    let sig = sign_self_contained(&mut kp, expense.digest().as_bytes());
    Ok(ExpenseSignature {
        pubkey: kp.public_key(),
        sig,
    })
}

/// An entry with the signatures collected so far.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedExpense {
    pub expense: Expense,
    /// In ascending signer order, at most one per signer.
    signatures: Vec<ExpenseSignature>,
}

impl SignedExpense {
    /// The entry with no signatures yet.
    pub fn new(expense: Expense) -> Self {
        Self {
            expense,
            signatures: Vec::new(),
        }
    }

    pub fn id(&self) -> Hash32 {
        self.expense.id()
    }

    pub fn signatures(&self) -> &[ExpenseSignature] {
        &self.signatures
    }

    /// Checks one signature against this entry and returns who signed.
    fn check_signature(&self, s: &ExpenseSignature) -> Result<Address, TabError> {
        let signer = s.signer();
        if !self.expense.required_signers()?.contains(&signer) {
            return Err(TabError::WrongSigner(signer));
        }
        if s.sig.len() > HYBRID_SIGNATURE_WITH_KEY_BYTES
            || !verify_pocket_sig(&s.pubkey, &signer, &self.expense.digest(), &s.sig)
        {
            return Err(TabError::BadSignature(signer));
        }
        Ok(signer)
    }

    /// Adds a signature after checking it. `Ok(false)` if that signer had already signed.
    pub fn add_signature(&mut self, s: ExpenseSignature) -> Result<bool, TabError> {
        let signer = self.check_signature(&s)?;
        match self
            .signatures
            .binary_search_by_key(&signer, ExpenseSignature::signer)
        {
            Ok(_) => Ok(false),
            Err(at) => {
                self.signatures.insert(at, s);
                Ok(true)
            }
        }
    }

    /// Signs with the wallet's pocket key and adds the signature.
    pub fn sign(&mut self, seed: &[u8; 32]) -> Result<bool, TabError> {
        let s = sign_expense(seed, &self.expense)?;
        self.add_signature(s)
    }

    /// Takes in the signatures another copy of the same entry has, and returns how many were
    /// new.
    pub fn merge(&mut self, other: &SignedExpense) -> Result<usize, TabError> {
        if other.id() != self.id() {
            return Err(TabError::WrongGroup);
        }
        let mut merged = self.clone();
        let mut added = 0;
        for s in &other.signatures {
            if merged.add_signature(s.clone())? {
                added += 1;
            }
        }
        *self = merged;
        Ok(added)
    }

    /// Who still has to sign, in ascending address order.
    pub fn missing_signers(&self) -> Result<Vec<Address>, TabError> {
        let have: BTreeSet<Address> = self
            .signatures
            .iter()
            .map(ExpenseSignature::signer)
            .collect();
        let mut need = self.expense.required_signers()?;
        need.retain(|a| !have.contains(a));
        Ok(need)
    }

    /// Whether the payer and every debtor have signed.
    pub fn is_complete(&self) -> bool {
        self.missing_signers().is_ok_and(|m| m.is_empty())
    }

    /// Checks everything except that all signatures are present: the entry is for `group`, is
    /// well-formed, names only members, and every signature on it is from the payer or a debtor,
    /// is valid, and appears once.
    pub fn verify_partial(&self, group: &Group) -> Result<(), TabError> {
        if self.expense.group_id != group.id {
            return Err(TabError::WrongGroup);
        }
        self.expense.validate()?;
        if !group.is_member(&self.expense.payer) {
            return Err(TabError::NotAMember(self.expense.payer));
        }
        if let Some(stranger) = self
            .expense
            .split
            .addresses()
            .into_iter()
            .find(|a| !group.is_member(a))
        {
            return Err(TabError::NotAMember(stranger));
        }
        let mut seen = BTreeSet::new();
        for s in &self.signatures {
            let signer = self.check_signature(s)?;
            if !seen.insert(signer) {
                return Err(TabError::DuplicateSignature(signer));
            }
        }
        Ok(())
    }

    /// Checks the entry in full: [`verify_partial`](Self::verify_partial), and the payer and
    /// every debtor have signed.
    pub fn verify(&self, group: &Group) -> Result<(), TabError> {
        self.verify_partial(group)?;
        match self.missing_signers()?.first() {
            Some(missing) => Err(TabError::MissingSignature(*missing)),
            None => Ok(()),
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_bytes16(&mut out, &self.expense.encode());
        out.push(self.signatures.len() as u8);
        for s in &self.signatures {
            s.encode_into(&mut out);
        }
        out
    }

    fn decode(raw: &[u8]) -> Result<Self, TabError> {
        let mut r = Reader::new(raw);
        let expense = Expense::decode(r.bytes16().ok_or(TabError::BadCode)?)?;
        let count = usize::from(r.u8().ok_or(TabError::BadCode)?);
        if count > MAX_GROUP_MEMBERS {
            return Err(TabError::BadCode);
        }
        let mut signatures = Vec::with_capacity(count);
        for _ in 0..count {
            signatures.push(ExpenseSignature::decode_from(&mut r).ok_or(TabError::BadCode)?);
        }
        if !r.done() {
            return Err(TabError::BadCode);
        }
        signatures.sort_by_key(ExpenseSignature::signer);
        Ok(Self {
            expense,
            signatures,
        })
    }

    /// The entry and its signatures so far as one code. What it decodes to is checked with
    /// [`verify`](Self::verify) or [`verify_partial`](Self::verify_partial) before use.
    pub fn to_code(&self) -> String {
        format!("{GROUP_EXPENSE_PREFIX}{}", b64url_encode(&self.encode()))
    }

    pub fn from_code(code: &str) -> Result<Self, TabError> {
        Self::decode(&code_body(code, GROUP_EXPENSE_PREFIX)?)
    }
}

/// One member's signature on one entry, as a code short enough to send back by itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Countersignature {
    pub group_id: Hash32,
    pub entry_id: Hash32,
    pub signature: ExpenseSignature,
}

impl Countersignature {
    /// Signs `expense` with the wallet's pocket key.
    pub fn sign(seed: &[u8; 32], expense: &Expense) -> Result<Self, TabError> {
        Ok(Self {
            group_id: expense.group_id,
            entry_id: expense.id(),
            signature: sign_expense(seed, expense)?,
        })
    }

    pub fn to_code(&self) -> String {
        let mut raw = Vec::with_capacity(100 + self.signature.sig.len());
        raw.push(FORMAT_VERSION);
        raw.extend_from_slice(self.group_id.as_bytes());
        raw.extend_from_slice(self.entry_id.as_bytes());
        self.signature.encode_into(&mut raw);
        format!("{GROUP_SIGNATURE_PREFIX}{}", b64url_encode(&raw))
    }

    pub fn from_code(code: &str) -> Result<Self, TabError> {
        let raw = code_body(code, GROUP_SIGNATURE_PREFIX)?;
        let read = || -> Option<Self> {
            let mut r = Reader::new(&raw);
            if r.u8()? != FORMAT_VERSION {
                return None;
            }
            let group_id = r.hash()?;
            let entry_id = r.hash()?;
            let signature = ExpenseSignature::decode_from(&mut r)?;
            r.done().then_some(Self {
                group_id,
                entry_id,
                signature,
            })
        };
        read().ok_or(TabError::BadCode)
    }
}

// ---------------------------------------------------------------------------------------------
// Ledger
// ---------------------------------------------------------------------------------------------

/// One member's net position: positive if the group owes them, negative if they owe the group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Balance {
    pub member: Address,
    pub net_bits: i128,
}

/// A group's fully signed entries folded into net balances.
///
/// Entries may be applied in any order: the balances depend only on which entries are in the
/// ledger. They always sum to exactly zero, because each entry takes from its debtors exactly
/// what it gives its payer.
#[derive(Clone, Debug)]
pub struct TabLedger {
    group: Group,
    entry_ids: BTreeSet<Hash32>,
    sequences: BTreeSet<(Address, u64)>,
    net: BTreeMap<Address, i128>,
}

impl TabLedger {
    pub fn new(group: Group) -> Self {
        Self {
            group,
            entry_ids: BTreeSet::new(),
            sequences: BTreeSet::new(),
            net: BTreeMap::new(),
        }
    }

    /// Folds `entries` into a new ledger, stopping at the first one that is refused.
    pub fn fold<'a>(
        group: Group,
        entries: impl IntoIterator<Item = &'a SignedExpense>,
    ) -> Result<Self, TabError> {
        let mut ledger = Self::new(group);
        for e in entries {
            ledger.apply(e)?;
        }
        Ok(ledger)
    }

    pub fn group(&self) -> &Group {
        &self.group
    }

    /// How many entries are in the ledger.
    pub fn len(&self) -> usize {
        self.entry_ids.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entry_ids.is_empty()
    }

    pub fn contains(&self, entry_id: &Hash32) -> bool {
        self.entry_ids.contains(entry_id)
    }

    /// Verifies `entry` in full and adds it. Refused, leaving the ledger unchanged, if it isn't
    /// for this group, names a non-member, lacks or has a bad signature, is already in the
    /// ledger, reuses its payer's sequence number, or would overflow a balance.
    pub fn apply(&mut self, entry: &SignedExpense) -> Result<(), TabError> {
        entry.verify(&self.group)?;
        let e = &entry.expense;
        let id = e.id();
        if self.entry_ids.contains(&id) {
            return Err(TabError::DuplicateEntry);
        }
        if self.sequences.contains(&(e.payer, e.seq)) {
            return Err(TabError::SequenceReused {
                payer: e.payer,
                seq: e.seq,
            });
        }
        // Work out every new balance first, so a refusal part-way changes nothing.
        let mut changed: Vec<(Address, i128)> = Vec::new();
        let mut owed_to_payer: i128 = 0;
        for (debtor, share) in e.debtors()? {
            let share = i128::from(share.bits());
            let now = self.net.get(&debtor).copied().unwrap_or(0);
            changed.push((debtor, now.checked_sub(share).ok_or(TabError::Overflow)?));
            owed_to_payer = owed_to_payer.checked_add(share).ok_or(TabError::Overflow)?;
        }
        let now = self.net.get(&e.payer).copied().unwrap_or(0);
        changed.push((
            e.payer,
            now.checked_add(owed_to_payer).ok_or(TabError::Overflow)?,
        ));
        for (member, net) in changed {
            self.net.insert(member, net);
        }
        self.entry_ids.insert(id);
        self.sequences.insert((e.payer, e.seq));
        Ok(())
    }

    /// One member's net position, in bits: positive if they are owed, negative if they owe.
    pub fn balance_of(&self, member: &Address) -> i128 {
        self.net.get(member).copied().unwrap_or(0)
    }

    /// Every member's net position, in ascending address order. Sums to zero.
    pub fn balances(&self) -> Vec<Balance> {
        self.group
            .members()
            .iter()
            .map(|m| Balance {
                member: m.address,
                net_bits: self.balance_of(&m.address),
            })
            .collect()
    }

    /// A hash of which entries are in the ledger. Two devices with the same entries get the
    /// same value, whatever order they applied them in.
    pub fn state_id(&self) -> Hash32 {
        let mut ids = Vec::with_capacity(self.entry_ids.len() * 32);
        for id in &self.entry_ids {
            ids.extend_from_slice(id.as_bytes());
        }
        domain_hash(STATE_DOMAIN, &[self.group.id.as_bytes(), &ids])
    }

    /// The payments that settle this ledger's balances ([`settle_balances`]).
    pub fn settlement(&self) -> Result<SettlementPlan, TabError> {
        settle_balances(&self.balances())
    }
}

// ---------------------------------------------------------------------------------------------
// Settlement
// ---------------------------------------------------------------------------------------------

/// One payment that settles part of a tab.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettlementTransfer {
    pub from: Address,
    pub to: Address,
    pub amount: Amount,
}

/// How a settlement was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettlementMethod {
    /// The fewest payments possible, found by exhaustive search.
    Exact,
    /// Greedy pairing, for groups too large to search: at most one payment fewer than the
    /// number of members with a non-zero balance, but not always the fewest possible.
    Greedy,
}

/// The payments that bring every balance to zero.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettlementPlan {
    /// In ascending order of payer, then recipient.
    pub transfers: Vec<SettlementTransfer>,
    pub method: SettlementMethod,
}

/// Turns net balances into payments that bring every one of them to zero.
///
/// With up to [`EXACT_SETTLEMENT_MAX_MEMBERS`] non-zero balances the plan has the fewest
/// payments possible; above that it is a greedy plan (see the module docs). The result is the
/// same for the same balances in any order. Refused if a member is listed twice, the balances
/// don't sum to zero, or one is too large to pay.
pub fn settle_balances(balances: &[Balance]) -> Result<SettlementPlan, TabError> {
    let mut seen = BTreeSet::new();
    let mut total: i128 = 0;
    let mut open: Vec<(Address, i128)> = Vec::new();
    for b in balances {
        if !seen.insert(b.member) {
            return Err(TabError::DuplicateParticipant);
        }
        total = total.checked_add(b.net_bits).ok_or(TabError::Overflow)?;
        if b.net_bits != 0 {
            if b.net_bits.unsigned_abs() > u128::from(u64::MAX) {
                return Err(TabError::Overflow);
            }
            open.push((b.member, b.net_bits));
        }
    }
    if total != 0 {
        return Err(TabError::Unbalanced);
    }
    open.sort_by_key(|(a, _)| *a);

    let (groups, method) = if open.len() <= EXACT_SETTLEMENT_MAX_MEMBERS {
        let values: Vec<i128> = open.iter().map(|(_, v)| *v).collect();
        (zero_sum_partition(&values), SettlementMethod::Exact)
    } else {
        (vec![(0..open.len()).collect()], SettlementMethod::Greedy)
    };
    let mut transfers = Vec::new();
    for group in groups {
        let members: Vec<(Address, i128)> = group.iter().map(|i| open[*i]).collect();
        greedy_transfers(&members, &mut transfers);
    }
    transfers.sort_by_key(|t| (t.from, t.to));
    Ok(SettlementPlan { transfers, method })
}

/// Divides `values` (non-zero, summing to zero, at most [`EXACT_SETTLEMENT_MAX_MEMBERS`] of
/// them) into the largest possible number of groups that each sum to zero, and returns each
/// group's indices.
///
/// `best[mask]` is the most zero-sum sets met while removing the members of `mask` one at a
/// time, ending at the empty set and counting `mask` itself. A division into `g` zero-sum groups
/// gives such a removal order with `g` zero-sum sets (remove one group after another), and the
/// members removed between two consecutive zero-sum sets sum to zero, so the largest count for
/// the full set is the largest `g`. Ties are broken by the lowest index, which makes the result
/// depend only on the values.
fn zero_sum_partition(values: &[i128]) -> Vec<Vec<usize>> {
    let n = values.len();
    if n == 0 {
        return Vec::new();
    }
    let full = (1usize << n) - 1;
    // Each value fits in 65 bits and there are at most 16, so these sums cannot overflow.
    let mut sum = vec![0i128; full + 1];
    let mut best = vec![0u8; full + 1];
    for mask in 1..=full {
        let low = mask.trailing_zeros() as usize;
        sum[mask] = sum[mask & (mask - 1)] + values[low];
        let mut most = 0u8;
        let mut rest = mask;
        while rest != 0 {
            most = most.max(best[mask & !(rest & rest.wrapping_neg())]);
            rest &= rest - 1;
        }
        best[mask] = most + u8::from(sum[mask] == 0);
    }
    let mut groups: Vec<Vec<usize>> = Vec::new();
    let mut mask = full;
    while mask != 0 {
        let closes = sum[mask] == 0;
        if closes || groups.is_empty() {
            groups.push(Vec::new());
        }
        let want = best[mask] - u8::from(closes);
        let i = (0..n)
            .find(|i| mask & (1 << i) != 0 && best[mask & !(1 << i)] == want)
            .unwrap_or(mask.trailing_zeros() as usize);
        if let Some(group) = groups.last_mut() {
            group.push(i);
        }
        mask &= !(1 << i);
    }
    for group in &mut groups {
        group.sort_unstable();
    }
    groups.sort();
    groups
}

/// Settles `members` (balances summing to zero) by having the largest debtor pay the largest
/// creditor until nothing is owed. Every payment clears at least one member and the last clears
/// two, so `k` members take at most `k - 1` payments. Ties go to the lower address.
fn greedy_transfers(members: &[(Address, i128)], out: &mut Vec<SettlementTransfer>) {
    // Callers have checked that every balance fits in 64 bits.
    let side = |negative: bool| -> Vec<(Address, u64)> {
        members
            .iter()
            .filter(|(_, v)| *v != 0 && (*v < 0) == negative)
            .map(|(a, v)| (*a, u64::try_from(v.unsigned_abs()).unwrap_or(u64::MAX)))
            .collect()
    };
    let largest = |list: &[(Address, u64)]| -> Option<usize> {
        let mut pick: Option<usize> = None;
        for (i, (address, amount)) in list.iter().enumerate() {
            if *amount == 0 {
                continue;
            }
            let better = pick.is_none_or(|p| {
                let (best_address, best_amount) = list[p];
                *amount > best_amount || (*amount == best_amount && *address < best_address)
            });
            if better {
                pick = Some(i);
            }
        }
        pick
    };
    let mut debtors = side(true);
    let mut creditors = side(false);
    while let (Some(d), Some(c)) = (largest(&debtors), largest(&creditors)) {
        let pay = debtors[d].1.min(creditors[c].1);
        out.push(SettlementTransfer {
            from: debtors[d].0,
            to: creditors[c].0,
            amount: Amount::from_bits(pay),
        });
        debtors[d].1 -= pay;
        creditors[c].1 -= pay;
    }
}

// ---------------------------------------------------------------------------------------------
// Bundles
// ---------------------------------------------------------------------------------------------

/// One member's settlement payments as one all-or-nothing Bundle for that member to sign.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettlementBundle {
    /// The member who signs and pays.
    pub payer: Address,
    /// 0 for the payer's first Bundle; higher only if they pay more than 16 people.
    pub part: u32,
    /// The payments, in ascending recipient order: 1 to 16 of them, all from `payer`.
    pub transfers: Vec<SettlementTransfer>,
}

impl SettlementBundle {
    /// The Bundle's steps: one `TransferXcr` per payment.
    pub fn ops(&self) -> Vec<BundleOp> {
        self.transfers
            .iter()
            .map(|t| BundleOp::TransferXcr {
                to: t.to,
                amount: t.amount,
            })
            .collect()
    }

    /// What the payments add up to, without the fee.
    pub fn total(&self) -> Result<Amount, TabError> {
        self.transfers.iter().try_fold(Amount::ZERO, |sum, t| {
            sum.checked_add(t.amount).ok_or(TabError::Overflow)
        })
    }

    /// The most the Bundle may take from the payer, fee included: the `max_xcr_debit` to sign.
    pub fn max_xcr_debit(&self, fee: Amount) -> Result<Amount, TabError> {
        self.total()?.checked_add(fee).ok_or(TabError::Overflow)
    }

    /// The Bundle's salt, from the group, the ledger state being settled
    /// ([`TabLedger::state_id`]), the payer and the part. The same settlement therefore always
    /// signs to the same Bundle id, and the node refuses an id it has already finalised: paying
    /// the same state twice by mistake fails instead of paying double.
    pub fn salt(&self, group_id: &Hash32, state_id: &Hash32) -> [u8; 16] {
        let h = domain_hash(
            BUNDLE_SALT_DOMAIN,
            &[
                group_id.as_bytes(),
                state_id.as_bytes(),
                self.payer.as_bytes(),
                &self.part.to_le_bytes(),
            ],
        );
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h.as_bytes()[..16]);
        salt
    }

    /// Signs the Bundle with the payer's wallet. Refused if `seed` is another member's.
    pub fn sign(
        &self,
        seed: &[u8; 32],
        fee: Amount,
        salt: [u8; 16],
    ) -> Result<SignedBundle, TabError> {
        if pocket_keypair(seed).address() != self.payer {
            return Err(TabError::NotThePayer);
        }
        let max_xcr_debit = self.max_xcr_debit(fee)?;
        sign_bundle(seed, &self.ops(), max_xcr_debit, fee, salt).map_err(|_| TabError::BadTransfer)
    }
}

/// Groups settlement payments into Bundles: one per paying member, in ascending payer order,
/// with a member's payments in ascending recipient order and split into further Bundles of
/// [`MAX_BUNDLE_STEPS`] if there are more. Payments between the same two members are added
/// together. See the module docs for what this can and cannot make atomic.
pub fn settlement_bundles(
    transfers: &[SettlementTransfer],
) -> Result<Vec<SettlementBundle>, TabError> {
    let mut by_pair: BTreeMap<(Address, Address), Amount> = BTreeMap::new();
    for t in transfers {
        if t.amount.is_zero() || t.from == t.to {
            return Err(TabError::BadTransfer);
        }
        let sum = by_pair.entry((t.from, t.to)).or_insert(Amount::ZERO);
        *sum = sum.checked_add(t.amount).ok_or(TabError::Overflow)?;
    }
    let mut by_payer: BTreeMap<Address, Vec<SettlementTransfer>> = BTreeMap::new();
    for ((from, to), amount) in by_pair {
        by_payer
            .entry(from)
            .or_default()
            .push(SettlementTransfer { from, to, amount });
    }
    let mut bundles = Vec::new();
    for (payer, list) in by_payer {
        for (part, chunk) in list.chunks(MAX_BUNDLE_STEPS).enumerate() {
            let bundle = SettlementBundle {
                payer,
                part: u32::try_from(part).map_err(|_| TabError::Overflow)?,
                transfers: chunk.to_vec(),
            };
            bundle.total()?;
            bundles.push(bundle);
        }
    }
    Ok(bundles)
}

// ---------------------------------------------------------------------------------------------
// What one device keeps
// ---------------------------------------------------------------------------------------------

/// What recording an entry or a signature changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recorded {
    /// The entry was new to this device.
    New,
    /// The entry was known; this many signatures were new.
    MoreSignatures(usize),
    /// Nothing new.
    Unchanged,
}

/// One group on one device: its roster and every entry the device has seen, fully signed or
/// still waiting for signatures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupTab {
    pub group: Group,
    /// In order of time, then id.
    entries: Vec<SignedExpense>,
}

impl GroupTab {
    pub fn new(group: Group) -> Self {
        Self {
            group,
            entries: Vec::new(),
        }
    }

    /// Every entry, in order of time, then id.
    pub fn entries(&self) -> &[SignedExpense] {
        &self.entries
    }

    pub fn entry(&self, id: &Hash32) -> Option<&SignedExpense> {
        self.entries.iter().find(|e| e.id() == *id)
    }

    /// Entries still waiting for a signature. They don't count towards any balance.
    pub fn pending(&self) -> Vec<&SignedExpense> {
        self.entries.iter().filter(|e| !e.is_complete()).collect()
    }

    /// Records an entry, or the signatures a known entry has gained. The entry is checked
    /// against the roster and its signatures verified first; it need not be complete.
    pub fn record(&mut self, entry: &SignedExpense) -> Result<Recorded, TabError> {
        entry.verify_partial(&self.group)?;
        let id = entry.id();
        if let Some(known) = self.entries.iter_mut().find(|e| e.id() == id) {
            return Ok(match known.merge(entry)? {
                0 => Recorded::Unchanged,
                n => Recorded::MoreSignatures(n),
            });
        }
        let e = &entry.expense;
        if self
            .entries
            .iter()
            .any(|k| k.expense.payer == e.payer && k.expense.seq == e.seq)
        {
            return Err(TabError::SequenceReused {
                payer: e.payer,
                seq: e.seq,
            });
        }
        if self.entries.len() >= MAX_GROUP_ENTRIES {
            return Err(TabError::TooManyEntries);
        }
        let key = (e.at_unix, id);
        let at = self
            .entries
            .partition_point(|k| (k.expense.at_unix, k.id()) < key);
        self.entries.insert(at, entry.clone());
        Ok(Recorded::New)
    }

    /// Adds a member's countersignature to the entry it names.
    pub fn countersign(&mut self, c: &Countersignature) -> Result<Recorded, TabError> {
        if c.group_id != self.group.id {
            return Err(TabError::WrongGroup);
        }
        let known = self
            .entries
            .iter_mut()
            .find(|e| e.id() == c.entry_id)
            .ok_or(TabError::UnknownEntry)?;
        Ok(if known.add_signature(c.signature.clone())? {
            Recorded::MoreSignatures(1)
        } else {
            Recorded::Unchanged
        })
    }

    /// Forgets an entry that never gathered all its signatures. A fully signed entry is an
    /// agreement between its signers and is never removed. Returns whether one was removed.
    pub fn discard_pending(&mut self, id: &Hash32) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.id() != *id || e.is_complete());
        self.entries.len() != before
    }

    /// The next unused sequence number for `payer`, counting entries still waiting for
    /// signatures.
    pub fn next_seq(&self, payer: &Address) -> Result<u64, TabError> {
        match self
            .entries
            .iter()
            .filter(|e| e.expense.payer == *payer)
            .map(|e| e.expense.seq)
            .max()
        {
            Some(last) => last.checked_add(1).ok_or(TabError::Overflow),
            None => Ok(0),
        }
    }

    /// The ledger of this group's fully signed entries.
    pub fn ledger(&self) -> Result<TabLedger, TabError> {
        TabLedger::fold(
            self.group.clone(),
            self.entries.iter().filter(|e| e.is_complete()),
        )
    }
}

/// Every group tab on one device.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GroupTabBook {
    pub tabs: Vec<GroupTab>,
}

impl GroupTabBook {
    pub fn tab(&self, group_id: &Hash32) -> Option<&GroupTab> {
        self.tabs.iter().find(|t| t.group.id == *group_id)
    }

    pub fn tab_mut(&mut self, group_id: &Hash32) -> Option<&mut GroupTab> {
        self.tabs.iter_mut().find(|t| t.group.id == *group_id)
    }

    /// Finds a group by name (ignoring case) or by the first characters of its id in hex (at
    /// least four). Empty text finds the only group, if there is exactly one.
    pub fn resolve(&self, text: &str) -> Result<Hash32, TabError> {
        let wanted = text.trim().to_lowercase();
        let mut found = self.tabs.iter().filter(|t| {
            wanted.is_empty()
                || t.group.name.to_lowercase() == wanted
                || (wanted.len() >= 4 && t.group.id.to_hex().starts_with(&wanted))
        });
        match (found.next(), found.next()) {
            (Some(t), None) => Ok(t.group.id),
            (Some(_), Some(_)) => Err(TabError::AmbiguousGroup),
            _ => Err(TabError::NoSuchGroup),
        }
    }

    /// Adds a group, or merges its roster into the copy already here. Returns how many members
    /// were new to this device.
    pub fn add_group(&mut self, group: &Group) -> Result<usize, TabError> {
        group.check()?;
        match self.tab_mut(&group.id) {
            Some(tab) => tab.group.merge(group),
            None => {
                self.tabs.push(GroupTab::new(group.clone()));
                Ok(group.members().len())
            }
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(BOOK_MAGIC);
        out.extend_from_slice(&(self.tabs.len() as u32).to_le_bytes());
        for tab in &self.tabs {
            put_bytes32(&mut out, &tab.group.encode());
            out.extend_from_slice(&(tab.entries.len() as u32).to_le_bytes());
            for e in &tab.entries {
                put_bytes32(&mut out, &e.encode());
            }
        }
        out
    }

    fn decode(raw: &[u8]) -> Result<Self, TabError> {
        let mut r = Reader::new(raw);
        if r.take(BOOK_MAGIC.len()) != Some(BOOK_MAGIC.as_slice()) {
            return Err(TabError::BadBook);
        }
        let tab_count = r.u32().ok_or(TabError::BadBook)?;
        let mut tabs: Vec<GroupTab> = Vec::new();
        for _ in 0..tab_count {
            let group = Group::decode(r.bytes32().ok_or(TabError::BadBook)?)
                .map_err(|_| TabError::BadBook)?;
            if tabs.iter().any(|t| t.group.id == group.id) {
                return Err(TabError::BadBook);
            }
            let entry_count = r.u32().ok_or(TabError::BadBook)?;
            let mut entries = Vec::new();
            for _ in 0..entry_count {
                let e = SignedExpense::decode(r.bytes32().ok_or(TabError::BadBook)?)
                    .map_err(|_| TabError::BadBook)?;
                if e.expense.group_id != group.id {
                    return Err(TabError::BadBook);
                }
                entries.push(e);
            }
            tabs.push(GroupTab { group, entries });
        }
        if !r.done() {
            return Err(TabError::BadBook);
        }
        Ok(Self { tabs })
    }

    /// Seals the book with a key from the wallet's `seed`. `entropy` is fresh randomness.
    pub fn seal(&self, seed: &[u8; 32], entropy: [u8; 32]) -> Vec<u8> {
        crate::payment_receipts::seal_for_wallet(seed, BOOK_PURPOSE, &self.encode(), entropy)
    }

    /// Opens a sealed book. Refused if it was changed or `seed` is another wallet's.
    pub fn open(sealed: &[u8], seed: &[u8; 32]) -> Result<Self, TabError> {
        let plain = crate::payment_receipts::open_for_wallet(seed, BOOK_PURPOSE, sealed)
            .ok_or(TabError::BadBook)?;
        Self::decode(&plain)
    }

    /// Reads the book at `path`: empty if there is no file yet, an error if the file is there
    /// but can't be opened (so a damaged book is never silently replaced by an empty one).
    pub fn load(path: &Path, seed: &[u8; 32]) -> io::Result<Self> {
        match fs::read(path) {
            Ok(raw) => Self::open(&raw, seed)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e),
        }
    }

    /// Seals and saves the book through a temporary file.
    pub fn save(&self, path: &Path, seed: &[u8; 32]) -> io::Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(".tmp");
        let tmp = std::path::PathBuf::from(tmp);
        fs::write(&tmp, self.seal(seed, xcr_crypto::os_random_32()))?;
        fs::rename(&tmp, path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lanes_and_bundles::{bundle_digest, decode_bundle_ops, verify_bundle_or_lane_sig};
    use crate::text_parts::QR_PART_CHARS;

    fn seed(n: u8) -> [u8; 32] {
        [n; 32]
    }

    fn addr_of(n: u8) -> Address {
        pocket_keypair(&seed(n)).address()
    }

    fn bits(n: u64) -> Amount {
        Amount::from_bits(n)
    }

    /// A group of the wallets with seeds `1..=n`, created by wallet 1.
    fn group_of(n: u8) -> Group {
        let mut g = Group::create(
            "Lisbon trip",
            addr_of(1),
            "member 1",
            1_800_000_000,
            [7; 16],
        )
        .unwrap();
        for i in 2..=n {
            assert!(g.add_member(addr_of(i), &format!("member {i}")).unwrap());
        }
        g
    }

    /// An entry signed by everyone who has to sign it.
    fn signed(g: &Group, payer: u8, seq: u64, amount: u64, split: Split, n: u8) -> SignedExpense {
        let e = Expense::new(
            g.id,
            addr_of(payer),
            seq,
            bits(amount),
            split,
            "dinner",
            100 + seq,
        )
        .unwrap();
        let mut s = SignedExpense::new(e);
        for i in 1..=n {
            if s.missing_signers().unwrap().contains(&addr_of(i)) {
                assert!(s.sign(&seed(i)).unwrap());
            }
        }
        s
    }

    fn equal(members: &[u8]) -> Split {
        Split::Equal(members.iter().map(|m| addr_of(*m)).collect())
    }

    fn fake(n: u8) -> Address {
        Address::from_bytes([n; 32])
    }

    fn bal(list: &[(u8, i128)]) -> Vec<Balance> {
        list.iter()
            .map(|(a, v)| Balance {
                member: fake(*a),
                net_bits: *v,
            })
            .collect()
    }

    /// Applies `plan` to `balances` and checks that everyone ends at zero.
    fn assert_settles(balances: &[Balance], plan: &SettlementPlan) {
        let mut net: BTreeMap<Address, i128> =
            balances.iter().map(|b| (b.member, b.net_bits)).collect();
        for t in &plan.transfers {
            assert!(!t.amount.is_zero() && t.from != t.to);
            *net.get_mut(&t.from).unwrap() += i128::from(t.amount.bits());
            *net.get_mut(&t.to).unwrap() -= i128::from(t.amount.bits());
        }
        assert!(net.values().all(|v| *v == 0), "{net:?}");
    }

    #[test]
    fn invitation_round_trips_and_its_id_binds_name_and_creator() {
        let g = group_of(3);
        let code = g.to_invite();
        assert!(code.starts_with(GROUP_INVITE_PREFIX));
        assert_eq!(Group::from_invite(&format!("  {code}\n")).unwrap(), g);
        assert_eq!(
            g.id,
            Group::compute_id("Lisbon trip", &addr_of(1), 1_800_000_000, &[7; 16])
        );
        assert!(g.members().windows(2).all(|w| w[0].address < w[1].address));

        // A code with the name, creator, time or salt changed no longer matches its id.
        let mut renamed = g.clone();
        renamed.name = String::from("Lisbon trap");
        assert_eq!(
            Group::from_invite(&renamed.to_invite()),
            Err(TabError::BadCode)
        );
        let mut stolen = g.clone();
        stolen.creator = addr_of(2);
        assert_eq!(
            Group::from_invite(&stolen.to_invite()),
            Err(TabError::BadCode)
        );
        let mut later = g.clone();
        later.created_unix += 1;
        assert_eq!(
            Group::from_invite(&later.to_invite()),
            Err(TabError::BadCode)
        );

        // Other kinds of code, cut-off codes and trailing bytes are refused.
        assert_eq!(
            Group::from_invite("xcrgroupiou1_AAAA"),
            Err(TabError::BadCode)
        );
        assert_eq!(
            Group::from_invite(&code[..code.len() - 9]),
            Err(TabError::BadCode)
        );
        let mut raw = g.encode();
        raw.push(0);
        let padded = format!("{GROUP_INVITE_PREFIX}{}", b64url_encode(&raw));
        assert_eq!(Group::from_invite(&padded), Err(TabError::BadCode));
    }

    #[test]
    fn group_names_and_size_are_limited() {
        let a = addr_of(1);
        assert_eq!(
            Group::create("", a, "me", 0, [0; 16]),
            Err(TabError::BadName)
        );
        assert_eq!(
            Group::create("a\nb", a, "me", 0, [0; 16]),
            Err(TabError::BadName)
        );
        assert_eq!(
            Group::create(&"x".repeat(49), a, "me", 0, [0; 16]),
            Err(TabError::BadName)
        );
        assert_eq!(
            Group::create("ok", a, " ", 0, [0; 16]),
            Err(TabError::BadName)
        );
        let mut g = Group::create("  Flat 4  ", a, "me", 0, [0; 16]).unwrap();
        assert_eq!(g.name, "Flat 4");
        for i in 0..(MAX_GROUP_MEMBERS as u8 - 1) {
            assert!(g.add_member(fake(i), "friend").unwrap());
        }
        assert_eq!(
            g.add_member(fake(200), "one more"),
            Err(TabError::TooManyMembers)
        );
        // Someone already in the group is not added twice and keeps their name.
        assert!(!g.add_member(a, "other name").unwrap());
        assert_eq!(g.member_name(&a), Some("me"));
        assert_eq!(Group::from_invite(&g.to_invite()).unwrap(), g);
    }

    #[test]
    fn rosters_merge_as_a_union_in_any_order() {
        let base = group_of(1);
        let mut on_bob = base.clone();
        on_bob.add_member(addr_of(2), "bob").unwrap();
        let mut on_carol = base.clone();
        on_carol.add_member(addr_of(3), "carol").unwrap();

        let mut one = on_bob.clone();
        assert_eq!(one.merge(&on_carol).unwrap(), 1);
        let mut other = on_carol.clone();
        assert_eq!(other.merge(&on_bob).unwrap(), 1);
        assert_eq!(one, other);
        assert_eq!(one.members().len(), 3);
        assert_eq!(one.merge(&on_carol).unwrap(), 0);

        let stranger = Group::create("Other", addr_of(1), "me", 5, [1; 16]).unwrap();
        assert_eq!(one.merge(&stranger), Err(TabError::WrongGroup));
    }

    #[test]
    fn members_are_found_by_name_or_address() {
        let mut g = group_of(2);
        g.add_member(addr_of(3), "Sam").unwrap();
        g.add_member(addr_of(4), "sam").unwrap();
        assert_eq!(g.resolve_member("MEMBER 2"), Ok(addr_of(2)));
        assert_eq!(g.resolve_member("sam"), Err(TabError::AmbiguousMember));
        assert_eq!(g.resolve_member("nobody"), Err(TabError::UnknownMember));
        let hex = crate::hex::hex_encode(addr_of(3).as_bytes());
        assert_eq!(g.resolve_member(&hex), Ok(addr_of(3)));
        assert_eq!(g.resolve_member(&format!("xcr1_{hex}")), Ok(addr_of(3)));
        let outsider = crate::hex::hex_encode(fake(9).as_bytes());
        assert_eq!(
            g.resolve_member(&outsider),
            Err(TabError::NotAMember(fake(9)))
        );
    }

    #[test]
    fn equal_split_shares_sum_exactly_and_the_remainder_rotates() {
        let g = group_of(3);
        let mut order = [addr_of(1), addr_of(2), addr_of(3)];
        order.sort();
        let shares_at = |seq: u64, amount: u64| -> Vec<u64> {
            let e = Expense::new(
                g.id,
                addr_of(1),
                seq,
                bits(amount),
                equal(&[3, 1, 2]),
                "",
                0,
            )
            .unwrap();
            let shares = e.shares().unwrap();
            // Always in ascending address order, whatever order the split was given in.
            assert_eq!(shares.iter().map(|(a, _)| *a).collect::<Vec<_>>(), order);
            assert_eq!(shares.iter().map(|(_, s)| s.bits()).sum::<u64>(), amount);
            shares.iter().map(|(_, s)| s.bits()).collect()
        };
        // 100 / 3 = 33 remainder 1: the extra bit starts at position seq % 3.
        assert_eq!(shares_at(0, 100), [34, 33, 33]);
        assert_eq!(shares_at(1, 100), [33, 34, 33]);
        assert_eq!(shares_at(2, 100), [33, 33, 34]);
        assert_eq!(shares_at(3, 100), [34, 33, 33]);
        // 101 / 3 = 33 remainder 2: two extra bits, wrapping round.
        assert_eq!(shares_at(0, 101), [34, 34, 33]);
        assert_eq!(shares_at(2, 101), [34, 33, 34]);
        // No remainder: nothing to assign.
        assert_eq!(shares_at(1, 99), [33, 33, 33]);
        assert_eq!(shares_at(u64::MAX, u64::MAX), [u64::MAX / 3; 3]);
        // Fewer bits than people can't be shared by everyone.
        assert_eq!(
            Expense::new(g.id, addr_of(1), 0, bits(2), equal(&[1, 2, 3]), "", 0),
            Err(TabError::ZeroShare)
        );
    }

    #[test]
    fn malformed_expenses_are_refused() {
        let g = group_of(3);
        let (a, b, c) = (addr_of(1), addr_of(2), addr_of(3));
        let new = |amount: u64, split: Split| Expense::new(g.id, a, 0, bits(amount), split, "", 0);
        assert_eq!(new(0, equal(&[1, 2])), Err(TabError::ZeroAmount));
        assert_eq!(new(10, Split::Equal(vec![])), Err(TabError::BadSplit));
        assert_eq!(new(10, equal(&[1])), Err(TabError::NoDebtor));
        assert_eq!(new(10, equal(&[2, 2])), Err(TabError::DuplicateParticipant));
        let exact = |list: &[(Address, u64)]| {
            Split::Exact(list.iter().map(|(m, s)| (*m, bits(*s))).collect())
        };
        assert!(new(10, exact(&[(b, 4), (c, 6)])).is_ok());
        assert_eq!(
            new(10, exact(&[(b, 4), (c, 5)])),
            Err(TabError::SharesDoNotSum)
        );
        assert_eq!(
            new(10, exact(&[(b, 4), (c, 7)])),
            Err(TabError::SharesDoNotSum)
        );
        assert_eq!(new(10, exact(&[(b, 10), (c, 0)])), Err(TabError::ZeroShare));
        assert_eq!(
            new(10, exact(&[(b, 5), (b, 5)])),
            Err(TabError::DuplicateParticipant)
        );
        // Shares whose sum doesn't fit in 64 bits are refused, not wrapped round.
        assert_eq!(
            new(10, exact(&[(b, u64::MAX), (c, 11)])),
            Err(TabError::Overflow)
        );
        assert_eq!(
            Expense::new(g.id, a, 0, bits(10), equal(&[1, 2]), &"m".repeat(141), 0),
            Err(TabError::BadMemo)
        );
        assert_eq!(
            Expense::new(g.id, a, 0, bits(10), equal(&[1, 2]), "two\nlines", 0),
            Err(TabError::BadMemo)
        );
        // A settlement is exactly one payment to one other member.
        let pay = SettlementTransfer {
            from: a,
            to: b,
            amount: bits(5),
        };
        let mut s = Expense::settlement(g.id, &pay, 0, Hash32::from_bytes([9; 32]), 0).unwrap();
        assert_eq!(s.debtors().unwrap(), vec![(b, bits(5))]);
        s.split = Split::Equal(vec![b]);
        assert_eq!(s.validate(), Err(TabError::BadSettlement));
        let to_self = SettlementTransfer { to: a, ..pay };
        assert_eq!(
            Expense::settlement(g.id, &to_self, 0, Hash32::ZERO, 0),
            Err(TabError::NoDebtor)
        );
    }

    #[test]
    fn the_digest_covers_every_field_and_is_domain_separated() {
        let g = group_of(3);
        let base =
            Expense::new(g.id, addr_of(1), 4, bits(90), equal(&[1, 2, 3]), "taxi", 55).unwrap();
        let mut variants = vec![base.clone(); 8];
        variants[0].group_id = Hash32::from_bytes([1; 32]);
        variants[1].payer = addr_of(2);
        variants[2].seq = 5;
        variants[3].amount = bits(91);
        variants[4].split = equal(&[1, 2]);
        variants[4].split.sort();
        variants[5].memo = String::from("bus");
        variants[6].at_unix = 56;
        variants[7].kind = ExpenseKind::Settlement {
            bundle_id: Hash32::ZERO,
        };
        let mut digests: BTreeSet<Hash32> = variants.iter().map(Expense::digest).collect();
        digests.insert(base.digest());
        assert_eq!(digests.len(), 9);
        // The same shares written as an explicit split are a different entry.
        let exact = Expense::new(
            g.id,
            addr_of(1),
            4,
            bits(90),
            Split::Exact(base.shares().unwrap()),
            "taxi",
            55,
        )
        .unwrap();
        assert_ne!(exact.digest(), base.digest());
        assert_eq!(
            base.digest(),
            domain_hash(EXPENSE_DOMAIN, &[&base.encode()])
        );
        assert_ne!(
            base.digest(),
            domain_hash("XCR.BUNDLE.V1", &[&base.encode()])
        );
    }

    #[test]
    fn an_entry_needs_the_payer_and_every_debtor_and_nobody_else() {
        let g = group_of(4);
        let e = Expense::new(g.id, addr_of(1), 0, bits(90), equal(&[1, 2, 3]), "", 0).unwrap();
        let mut need = vec![addr_of(1), addr_of(2), addr_of(3)];
        need.sort();
        assert_eq!(e.required_signers().unwrap(), need);

        let mut s = SignedExpense::new(e.clone());
        assert_eq!(s.verify(&g), Err(TabError::MissingSignature(need[0])));
        assert!(s.sign(&seed(1)).unwrap());
        assert!(!s.sign(&seed(1)).unwrap(), "signing twice adds nothing");
        assert!(s.verify_partial(&g).is_ok());
        assert!(!s.is_complete());
        assert!(s.sign(&seed(2)).unwrap());
        assert_eq!(s.missing_signers().unwrap(), vec![addr_of(3)]);
        assert_eq!(s.verify(&g), Err(TabError::MissingSignature(addr_of(3))));

        // A member who isn't part of the entry can't sign it, and neither can a stranger.
        assert_eq!(s.sign(&seed(4)), Err(TabError::NotAParty));
        assert_eq!(sign_expense(&seed(9), &e), Err(TabError::NotAParty));
        // A signature from them made over the right digest is still refused.
        let mut outsider_kp = pocket_keypair(&seed(4));
        let outsider = ExpenseSignature {
            pubkey: outsider_kp.public_key(),
            sig: sign_self_contained(&mut outsider_kp, e.digest().as_bytes()),
        };
        assert_eq!(
            s.add_signature(outsider.clone()),
            Err(TabError::WrongSigner(addr_of(4)))
        );
        let mut forced = s.clone();
        forced.signatures.push(outsider);
        assert_eq!(
            forced.verify_partial(&g),
            Err(TabError::WrongSigner(addr_of(4)))
        );

        // Carol's signature on a different entry doesn't count for this one.
        let other = Expense::new(g.id, addr_of(1), 1, bits(90), equal(&[1, 2, 3]), "", 0).unwrap();
        let wrong = sign_expense(&seed(3), &other).unwrap();
        assert_eq!(
            s.add_signature(wrong.clone()),
            Err(TabError::BadSignature(addr_of(3)))
        );
        let mut forced = s.clone();
        forced.signatures.push(wrong);
        assert_eq!(forced.verify(&g), Err(TabError::BadSignature(addr_of(3))));

        // The same signature twice is refused when an entry is checked.
        let mut doubled = s.clone();
        doubled.signatures.push(s.signatures[0].clone());
        assert_eq!(
            doubled.verify_partial(&g),
            Err(TabError::DuplicateSignature(s.signatures[0].signer()))
        );

        assert!(s.sign(&seed(3)).unwrap());
        assert!(s.is_complete());
        assert_eq!(s.verify(&g), Ok(()));

        // Changing anything after signing breaks every signature.
        let mut altered = s.clone();
        altered.expense.amount = bits(900);
        assert!(matches!(altered.verify(&g), Err(TabError::BadSignature(_))));

        // The same entry is refused for another group, and for a roster missing a participant.
        let elsewhere = Group::create("Other", addr_of(1), "me", 1, [2; 16]).unwrap();
        assert_eq!(s.verify(&elsewhere), Err(TabError::WrongGroup));
        let small = group_of(2);
        assert_eq!(small.id, g.id);
        assert_eq!(s.verify(&small), Err(TabError::NotAMember(addr_of(3))));
        // A payer who isn't a member is refused too.
        let from_outside =
            Expense::new(g.id, addr_of(9), 0, bits(10), equal(&[1, 2]), "", 0).unwrap();
        assert_eq!(
            SignedExpense::new(from_outside).verify_partial(&g),
            Err(TabError::NotAMember(addr_of(9)))
        );
    }

    #[test]
    fn entry_and_signature_codes_round_trip_and_split_into_parts() {
        let g = group_of(3);
        let e = Expense::new(
            g.id,
            addr_of(1),
            0,
            bits(90),
            equal(&[1, 2, 3]),
            "caf\u{e9}",
            7,
        )
        .unwrap();
        let mut at_payer = SignedExpense::new(e.clone());
        at_payer.sign(&seed(1)).unwrap();

        // The payer sends the entry; each debtor checks it and sends back a countersignature.
        let code = at_payer.to_code();
        assert!(code.starts_with(GROUP_EXPENSE_PREFIX));
        let at_bob = SignedExpense::from_code(&code).unwrap();
        assert_eq!(at_bob, at_payer);
        assert!(at_bob.verify_partial(&g).is_ok());
        let from_bob = Countersignature::sign(&seed(2), &at_bob.expense).unwrap();
        let bob_code = from_bob.to_code();
        assert!(bob_code.starts_with(GROUP_SIGNATURE_PREFIX));
        assert!(bob_code.len() < code.len());
        let back = Countersignature::from_code(&bob_code).unwrap();
        assert_eq!(back, from_bob);
        assert_eq!(back.entry_id, e.id());
        assert!(at_payer.add_signature(back.signature).unwrap());

        // Or a debtor signs their copy and sends the whole entry back to be merged.
        let mut at_carol = SignedExpense::from_code(&code).unwrap();
        at_carol.sign(&seed(3)).unwrap();
        assert_eq!(at_payer.merge(&at_carol).unwrap(), 1);
        assert_eq!(at_payer.merge(&at_carol).unwrap(), 0);
        assert_eq!(at_payer.verify(&g), Ok(()));
        let full = at_payer.to_code();
        assert_eq!(SignedExpense::from_code(&full).unwrap(), at_payer);

        // Long codes travel as `xcrpart1_` parts and join again in any order.
        let mut parts = code_parts(&full, QR_PART_CHARS).unwrap();
        assert!(parts.len() > 1);
        assert!(parts.iter().all(|p| p.starts_with(PART_PREFIX)));
        parts.reverse();
        let invite = g.to_invite();
        let pasted = format!("{invite}\n{}\n{bob_code}", parts.join("\n"));
        assert_eq!(
            join_code_parts(&pasted),
            vec![invite, full.clone(), bob_code.clone()]
        );
        // A code missing a part never completes.
        assert!(join_code_parts(&parts[1..].join(" ")).is_empty());

        // Damaged codes are refused.
        assert_eq!(SignedExpense::from_code(&bob_code), Err(TabError::BadCode));
        assert_eq!(
            SignedExpense::from_code(&full[..full.len() - 5]),
            Err(TabError::BadCode)
        );
        assert_eq!(Countersignature::from_code(&full), Err(TabError::BadCode));
        // An entry written with its split out of order is refused rather than re-sorted, so
        // one entry has exactly one encoding and one id.
        let mut unsorted = e.clone();
        if let Split::Equal(list) = &mut unsorted.split {
            list.reverse();
        }
        let mut raw = Vec::new();
        put_bytes16(&mut raw, &unsorted.encode());
        raw.push(0);
        let bad = format!("{GROUP_EXPENSE_PREFIX}{}", b64url_encode(&raw));
        assert_eq!(SignedExpense::from_code(&bad), Err(TabError::BadSplit));
    }

    #[test]
    fn ledger_balances_sum_to_zero_whatever_the_order() {
        let g = group_of(4);
        let (a, b, c, d) = (addr_of(1), addr_of(2), addr_of(3), addr_of(4));
        let entries = vec![
            // Alice pays 100 for Alice, Bob and Carol: 34/33/33 in address order from seq 0.
            signed(&g, 1, 0, 100, equal(&[1, 2, 3]), 4),
            // Bob pays 61 for Carol (40) and Dan (21).
            signed(
                &g,
                2,
                0,
                61,
                Split::Exact(vec![(c, bits(40)), (d, bits(21))]),
                4,
            ),
            // Carol pays 7 for everyone: 1 each and 3 left over.
            signed(&g, 3, 0, 7, equal(&[1, 2, 3, 4]), 4),
        ];
        let ledger = TabLedger::fold(g.clone(), &entries).unwrap();
        assert_eq!(ledger.len(), 3);

        // Work the expected balances out from the shares.
        let mut expect: BTreeMap<Address, i128> = [a, b, c, d].iter().map(|m| (*m, 0)).collect();
        for e in &entries {
            for (who, share) in e.expense.debtors().unwrap() {
                *expect.get_mut(&who).unwrap() -= i128::from(share.bits());
                *expect.get_mut(&e.expense.payer).unwrap() += i128::from(share.bits());
            }
        }
        let balances = ledger.balances();
        assert_eq!(balances.len(), 4);
        for bal in &balances {
            assert_eq!(bal.net_bits, expect[&bal.member]);
        }
        assert_eq!(balances.iter().map(|b| b.net_bits).sum::<i128>(), 0);
        assert!(balances.windows(2).all(|w| w[0].member < w[1].member));
        // Alice is owed what Bob and Carol owe her for the first entry, less her share of the
        // third.
        let first = entries[0].expense.debtors().unwrap();
        let third = entries[2].expense.shares().unwrap();
        let owed: i128 = first.iter().map(|(_, s)| i128::from(s.bits())).sum();
        let owes = i128::from(third.iter().find(|(m, _)| *m == a).unwrap().1.bits());
        assert_eq!(ledger.balance_of(&a), owed - owes);

        // Any order of the same entries gives the same balances and the same state id.
        let orders = [[2, 1, 0], [1, 0, 2], [0, 2, 1]];
        for order in orders {
            let shuffled: Vec<&SignedExpense> = order.iter().map(|i| &entries[*i]).collect();
            let other = TabLedger::fold(g.clone(), shuffled).unwrap();
            assert_eq!(other.balances(), balances);
            assert_eq!(other.state_id(), ledger.state_id());
        }
        let fewer = TabLedger::fold(g.clone(), &entries[..2]).unwrap();
        assert_ne!(fewer.state_id(), ledger.state_id());
        assert_eq!(fewer.balances().iter().map(|b| b.net_bits).sum::<i128>(), 0);

        // Settling the ledger brings everyone to zero.
        let plan = ledger.settlement().unwrap();
        assert_eq!(plan.method, SettlementMethod::Exact);
        assert_settles(&balances, &plan);
    }

    #[test]
    fn ledger_refuses_duplicates_reused_numbers_unsigned_and_foreign_entries() {
        let g = group_of(3);
        let first = signed(&g, 1, 0, 90, equal(&[1, 2, 3]), 3);
        let mut ledger = TabLedger::new(g.clone());
        ledger.apply(&first).unwrap();
        let before = ledger.balances();

        assert_eq!(ledger.apply(&first), Err(TabError::DuplicateEntry));
        // The same payer and number with different content is a different entry and is refused.
        let clash = signed(&g, 1, 0, 60, equal(&[1, 2]), 3);
        assert_eq!(
            ledger.apply(&clash),
            Err(TabError::SequenceReused {
                payer: addr_of(1),
                seq: 0
            })
        );
        // Another payer may use the same number.
        ledger
            .apply(&signed(&g, 2, 0, 30, equal(&[1, 2]), 3))
            .unwrap();
        let after_two = ledger.balances();
        assert_ne!(after_two, before);

        // Missing a debtor's signature.
        let e = Expense::new(g.id, addr_of(1), 1, bits(30), equal(&[2, 3]), "", 0).unwrap();
        let mut partial = SignedExpense::new(e);
        partial.sign(&seed(1)).unwrap();
        partial.sign(&seed(2)).unwrap();
        assert_eq!(
            ledger.apply(&partial),
            Err(TabError::MissingSignature(addr_of(3)))
        );
        // Signed by everyone it names, but one of them isn't in the group.
        let wide = group_of(4);
        let with_dan = signed(&wide, 1, 2, 30, equal(&[2, 4]), 4);
        assert_eq!(
            ledger.apply(&with_dan),
            Err(TabError::NotAMember(addr_of(4)))
        );
        // For another group.
        let other = Group::create("Other", addr_of(1), "member 1", 9, [3; 16]).unwrap();
        let mut other = other;
        other.add_member(addr_of(2), "member 2").unwrap();
        let foreign = signed(&other, 1, 5, 30, equal(&[1, 2]), 2);
        assert_eq!(ledger.apply(&foreign), Err(TabError::WrongGroup));

        // Every refusal left the ledger as it was.
        assert_eq!(ledger.balances(), after_two);
        assert_eq!(ledger.len(), 2);
    }

    #[test]
    fn balances_too_large_to_pay_are_refused_not_wrapped() {
        let g = group_of(2);
        let mut ledger = TabLedger::new(g.clone());
        let all = Split::Exact(vec![(addr_of(2), bits(u64::MAX))]);
        ledger
            .apply(&signed(&g, 1, 0, u64::MAX, all.clone(), 2))
            .unwrap();
        ledger.apply(&signed(&g, 1, 1, u64::MAX, all, 2)).unwrap();
        // The ledger itself holds the sum without wrapping, and still sums to zero.
        let owed = 2 * i128::from(u64::MAX);
        assert_eq!(ledger.balance_of(&addr_of(1)), owed);
        assert_eq!(ledger.balance_of(&addr_of(2)), -owed);
        // But no payment can carry more than 64 bits' worth.
        assert_eq!(ledger.settlement(), Err(TabError::Overflow));

        assert_eq!(
            settle_balances(&bal(&[(1, i128::MAX), (2, i128::MAX)])),
            Err(TabError::Overflow)
        );
        let edge = i128::from(u64::MAX);
        let plan = settle_balances(&bal(&[(1, edge), (2, -edge)])).unwrap();
        assert_eq!(plan.transfers[0].amount, bits(u64::MAX));
        // A Bundle whose payments don't fit in one total is refused.
        let two = [
            SettlementTransfer {
                from: fake(1),
                to: fake(2),
                amount: bits(u64::MAX),
            },
            SettlementTransfer {
                from: fake(1),
                to: fake(3),
                amount: bits(1),
            },
        ];
        assert_eq!(settlement_bundles(&two), Err(TabError::Overflow));
        let one = settlement_bundles(&two[..1]).unwrap();
        assert_eq!(one[0].max_xcr_debit(bits(10)), Err(TabError::Overflow));
    }

    #[test]
    fn settlement_inputs_are_checked() {
        assert_eq!(settle_balances(&[]).unwrap().transfers, vec![]);
        assert_eq!(
            settle_balances(&bal(&[(1, 0), (2, 0)])).unwrap().transfers,
            vec![]
        );
        assert_eq!(
            settle_balances(&bal(&[(1, 5), (2, -4)])),
            Err(TabError::Unbalanced)
        );
        assert_eq!(
            settle_balances(&bal(&[(1, 5), (1, -5)])),
            Err(TabError::DuplicateParticipant)
        );
        let plan = settle_balances(&bal(&[(1, 5), (2, -5), (3, 0)])).unwrap();
        assert_eq!(
            plan.transfers,
            vec![SettlementTransfer {
                from: fake(2),
                to: fake(1),
                amount: bits(5)
            }]
        );
    }

    #[test]
    fn exact_settlement_beats_greedy_when_balances_pair_up() {
        // 7 owes 7 and {6, 4} owe 10: three payments. Greedy pairs the largest debtor (7) with
        // the largest creditor (10) first and needs four.
        let balances = bal(&[(1, 10), (2, 7), (3, -7), (4, -6), (5, -4)]);
        let plan = settle_balances(&balances).unwrap();
        assert_eq!(plan.method, SettlementMethod::Exact);
        assert_eq!(plan.transfers.len(), 3);
        assert_settles(&balances, &plan);
        let pay = |from: u8, to: u8, amount: u64| SettlementTransfer {
            from: fake(from),
            to: fake(to),
            amount: bits(amount),
        };
        assert_eq!(
            plan.transfers,
            vec![pay(3, 2, 7), pay(4, 1, 6), pay(5, 1, 4)]
        );

        let members: Vec<(Address, i128)> =
            balances.iter().map(|b| (b.member, b.net_bits)).collect();
        let mut greedy = Vec::new();
        greedy_transfers(&members, &mut greedy);
        assert_eq!(greedy.len(), 4);
    }

    /// The largest number of zero-sum groups `values` divide into, by trying every way of
    /// choosing the group that holds the first remaining member. Independent of the solver.
    fn most_zero_sum_groups(values: &[i128]) -> usize {
        fn go(values: &[i128], left: u32) -> Option<usize> {
            if left == 0 {
                return Some(0);
            }
            let first = left.trailing_zeros();
            let others = left & !(1 << first);
            let mut best = None;
            // Every subset of the others, joined with the first.
            let mut sub = others;
            loop {
                let group = sub | (1 << first);
                let sum: i128 = (0..values.len())
                    .filter(|i| group & (1 << i) != 0)
                    .map(|i| values[i])
                    .sum();
                if sum == 0
                    && let Some(rest) = go(values, left & !group)
                {
                    best = best.max(Some(rest + 1));
                }
                if sub == 0 {
                    break;
                }
                sub = (sub - 1) & others;
            }
            best
        }
        go(values, (1u32 << values.len()) - 1).unwrap()
    }

    #[test]
    fn exact_settlement_uses_the_fewest_payments_possible() {
        // A fixed pseudo-random sequence, so the cases are the same on every run.
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for case in 0..300 {
            let n = 2 + (next() % 8) as usize;
            // Small values, so that subsets summing to zero are common.
            let mut values: Vec<i128> = (0..n - 1).map(|_| i128::from(next() % 9) - 4).collect();
            values.push(-values.iter().sum::<i128>());
            let balances: Vec<Balance> = values
                .iter()
                .enumerate()
                .map(|(i, v)| Balance {
                    member: fake(i as u8 + 1),
                    net_bits: *v,
                })
                .collect();
            let plan = settle_balances(&balances).unwrap();
            assert_eq!(plan.method, SettlementMethod::Exact);
            assert_settles(&balances, &plan);

            let open: Vec<i128> = values.iter().copied().filter(|v| *v != 0).collect();
            let fewest = open.len() - most_zero_sum_groups(&open);
            assert_eq!(plan.transfers.len(), fewest, "case {case}: {values:?}");

            // The same balances in another order give the same plan.
            let mut reversed = balances.clone();
            reversed.reverse();
            assert_eq!(settle_balances(&reversed).unwrap(), plan);
            reversed.rotate_left(n / 2);
            assert_eq!(settle_balances(&reversed).unwrap(), plan);
        }
    }

    #[test]
    fn exact_settlement_runs_at_its_bound_and_greedy_takes_over_above_it() {
        // Sixteen members: eight pairs that cancel, hidden among each other.
        let mut at_bound = Vec::new();
        for i in 0..8u8 {
            at_bound.push((i + 1, i128::from(i) * 3 + 10));
            at_bound.push((i + 20, -(i128::from(i) * 3 + 10)));
        }
        let balances = bal(&at_bound);
        assert_eq!(balances.len(), EXACT_SETTLEMENT_MAX_MEMBERS);
        let plan = settle_balances(&balances).unwrap();
        assert_eq!(plan.method, SettlementMethod::Exact);
        assert_eq!(plan.transfers.len(), 8);
        assert_settles(&balances, &plan);

        // One more pair and the search is no longer attempted.
        at_bound.push((100, 5));
        at_bound.push((101, -5));
        // Members with nothing owed don't count towards the bound.
        at_bound.push((102, 0));
        let balances = bal(&at_bound);
        let plan = settle_balances(&balances).unwrap();
        assert_eq!(plan.method, SettlementMethod::Greedy);
        assert!(plan.transfers.len() <= 17);
        assert_settles(&balances, &plan);
        let mut shuffled = balances.clone();
        shuffled.reverse();
        shuffled.rotate_left(5);
        assert_eq!(settle_balances(&shuffled).unwrap(), plan);

        // A full group of 32 with uneven balances still settles within m - 1 payments.
        let mut wide: Vec<(u8, i128)> = (1..=31u8).map(|i| (i, i128::from(i) * 7 - 100)).collect();
        wide.push((32, -wide.iter().map(|(_, v)| *v).sum::<i128>()));
        let balances = bal(&wide);
        let plan = settle_balances(&balances).unwrap();
        assert_eq!(plan.method, SettlementMethod::Greedy);
        assert!(plan.transfers.len() <= 31);
        assert_settles(&balances, &plan);
    }

    #[test]
    fn bundles_are_one_per_payer_and_at_most_sixteen_steps() {
        // Wallets 2 and 3 owe wallet 1; wallet 3 also owes wallet 4.
        let pay = |from: u8, to: Address, amount: u64| SettlementTransfer {
            from: addr_of(from),
            to,
            amount: bits(amount),
        };
        let transfers = vec![
            pay(3, addr_of(4), 5),
            pay(2, addr_of(1), 30),
            pay(3, addr_of(1), 20),
        ];
        let bundles = settlement_bundles(&transfers).unwrap();
        assert_eq!(bundles.len(), 2);
        assert!(bundles[0].payer < bundles[1].payer);
        // The same payments in another order give the same bundles.
        let mut reordered = transfers.clone();
        reordered.reverse();
        assert_eq!(settlement_bundles(&reordered).unwrap(), bundles);

        let carol = bundles.iter().find(|b| b.payer == addr_of(3)).unwrap();
        assert_eq!(carol.part, 0);
        assert_eq!(carol.transfers.len(), 2);
        assert!(carol.transfers[0].to < carol.transfers[1].to);
        assert_eq!(carol.total().unwrap(), bits(25));
        let fee = bits(10);
        assert_eq!(carol.max_xcr_debit(fee).unwrap(), bits(35));

        // The salt depends on the group, the ledger state, the payer and the part, and on
        // nothing else: the same settlement always signs to the same Bundle id.
        let (group_id, state) = (Hash32::from_bytes([1; 32]), Hash32::from_bytes([2; 32]));
        let salt = carol.salt(&group_id, &state);
        assert_eq!(salt, carol.salt(&group_id, &state));
        assert_ne!(salt, carol.salt(&group_id, &Hash32::from_bytes([3; 32])));
        assert_ne!(salt, carol.salt(&state, &state));
        let bob = bundles.iter().find(|b| b.payer == addr_of(2)).unwrap();
        assert_ne!(salt, bob.salt(&group_id, &state));

        // Only the payer's wallet signs it, and what it signs is an ordinary Bundle.
        assert_eq!(carol.sign(&seed(2), fee, salt), Err(TabError::NotThePayer));
        let (sender, pubkey, ops_bytes, batch_id, sig) = carol.sign(&seed(3), fee, salt).unwrap();
        assert_eq!(sender, addr_of(3));
        assert_eq!(decode_bundle_ops(&ops_bytes).unwrap(), carol.ops());
        assert_eq!(
            batch_id,
            bundle_digest(&sender, &ops_bytes, bits(35), fee, &salt)
        );
        assert!(verify_bundle_or_lane_sig(&pubkey, &sender, &batch_id, &sig));
        let (.., again, _) = carol.sign(&seed(3), fee, salt).unwrap();
        assert_eq!(again, batch_id);

        // Twenty recipients: sixteen in the first Bundle and four in the second.
        let many: Vec<SettlementTransfer> = (1..=20u8)
            .rev()
            .map(|i| pay(2, fake(i), u64::from(i)))
            .collect();
        let split = settlement_bundles(&many).unwrap();
        assert_eq!(split.len(), 2);
        assert_eq!(
            (split[0].part, split[0].transfers.len()),
            (0, MAX_BUNDLE_STEPS)
        );
        assert_eq!((split[1].part, split[1].transfers.len()), (1, 4));
        assert_eq!(split[0].transfers[0].to, fake(1));
        assert_eq!(split[1].transfers[3].to, fake(20));
        assert_ne!(
            split[0].salt(&group_id, &state),
            split[1].salt(&group_id, &state)
        );
        assert!(decode_bundle_ops(&crate::encode_bundle_ops(&split[0].ops())).is_some());

        // Two payments between the same pair become one step; empty ones are refused.
        let twice = [pay(2, addr_of(1), 3), pay(2, addr_of(1), 4)];
        let merged = settlement_bundles(&twice).unwrap();
        assert_eq!(merged[0].transfers, vec![pay(2, addr_of(1), 7)]);
        assert_eq!(
            settlement_bundles(&[pay(2, addr_of(1), 0)]),
            Err(TabError::BadTransfer)
        );
        assert_eq!(
            settlement_bundles(&[pay(2, addr_of(2), 1)]),
            Err(TabError::BadTransfer)
        );
        assert_eq!(settlement_bundles(&[]).unwrap(), vec![]);
    }

    #[test]
    fn a_tab_from_first_expense_to_recorded_settlement() {
        let g = group_of(3);
        let (a, b, c) = (addr_of(1), addr_of(2), addr_of(3));
        let mut tab = GroupTab::new(g.clone());
        assert_eq!(tab.next_seq(&a).unwrap(), 0);

        // Alice pays 90 for all three; it counts only once Bob and Carol have signed.
        let e = Expense::new(g.id, a, 0, bits(90), equal(&[1, 2, 3]), "dinner", 10).unwrap();
        let mut entry = SignedExpense::new(e);
        entry.sign(&seed(1)).unwrap();
        assert_eq!(tab.record(&entry).unwrap(), Recorded::New);
        assert_eq!(tab.record(&entry).unwrap(), Recorded::Unchanged);
        assert_eq!(tab.pending().len(), 1);
        assert!(tab.ledger().unwrap().is_empty());
        assert_eq!(tab.next_seq(&a).unwrap(), 1);

        let from_bob = Countersignature::sign(&seed(2), &entry.expense).unwrap();
        assert_eq!(
            tab.countersign(&from_bob).unwrap(),
            Recorded::MoreSignatures(1)
        );
        assert_eq!(tab.countersign(&from_bob).unwrap(), Recorded::Unchanged);
        let mut carols = entry.clone();
        carols.sign(&seed(3)).unwrap();
        assert_eq!(tab.record(&carols).unwrap(), Recorded::MoreSignatures(1));
        assert!(tab.pending().is_empty());

        // A countersignature for an entry this device lacks, or for another group, is refused.
        let unknown = Expense::new(g.id, a, 9, bits(30), equal(&[2, 3]), "", 0).unwrap();
        let stray = Countersignature::sign(&seed(2), &unknown).unwrap();
        assert_eq!(tab.countersign(&stray), Err(TabError::UnknownEntry));
        let mut elsewhere = stray.clone();
        elsewhere.group_id = Hash32::ZERO;
        assert_eq!(tab.countersign(&elsewhere), Err(TabError::WrongGroup));
        // So is a second entry under a number the payer already used.
        let mut reuse =
            SignedExpense::new(Expense::new(g.id, a, 0, bits(50), equal(&[1, 2]), "", 11).unwrap());
        reuse.sign(&seed(1)).unwrap();
        assert_eq!(
            tab.record(&reuse),
            Err(TabError::SequenceReused { payer: a, seq: 0 })
        );

        let ledger = tab.ledger().unwrap();
        assert_eq!(ledger.balance_of(&a), 60);
        assert_eq!(ledger.balance_of(&b), -30);
        assert_eq!(ledger.balance_of(&c), -30);
        let plan = ledger.settlement().unwrap();
        assert_eq!(plan.transfers.len(), 2);
        let bundles = settlement_bundles(&plan.transfers).unwrap();
        assert_eq!(bundles.len(), 2, "two payers, so two Bundles");

        // Bob pays on chain, then records it; it counts once Alice confirms.
        let bobs = bundles.iter().find(|x| x.payer == b).unwrap();
        let salt = bobs.salt(&g.id, &ledger.state_id());
        let (.., bundle_id, _) = bobs.sign(&seed(2), bits(10), salt).unwrap();
        let paid = Expense::settlement(
            g.id,
            &bobs.transfers[0],
            tab.next_seq(&b).unwrap(),
            bundle_id,
            20,
        )
        .unwrap();
        assert_eq!(paid.kind, ExpenseKind::Settlement { bundle_id });
        let mut paid = SignedExpense::new(paid);
        paid.sign(&seed(2)).unwrap();
        tab.record(&paid).unwrap();
        assert_eq!(
            tab.ledger().unwrap().balance_of(&b),
            -30,
            "not confirmed yet"
        );
        // A pending entry can be dropped; a complete one can't.
        let mut scratch = tab.clone();
        assert!(scratch.discard_pending(&paid.id()));
        assert!(!scratch.discard_pending(&entry.id()));
        assert_eq!(scratch.entries().len(), 1);

        let from_alice = Countersignature::sign(&seed(1), &paid.expense).unwrap();
        tab.countersign(&from_alice).unwrap();
        let ledger = tab.ledger().unwrap();
        assert_eq!(ledger.balance_of(&b), 0);
        assert_eq!(ledger.balance_of(&a), 30);
        assert_eq!(ledger.balance_of(&c), -30);
        let rest = ledger.settlement().unwrap();
        assert_eq!(
            rest.transfers,
            vec![SettlementTransfer {
                from: c,
                to: a,
                amount: bits(30)
            }]
        );
        // The state changed, so Carol's Bundle gets a different salt than it had before.
        let carols = &settlement_bundles(&rest.transfers).unwrap()[0];
        assert_ne!(carols.salt(&g.id, &ledger.state_id()), salt);
    }

    #[test]
    fn the_book_is_sealed_to_its_wallet_and_finds_groups() {
        let g = group_of(3);
        let mut book = GroupTabBook::default();
        assert_eq!(book.resolve(""), Err(TabError::NoSuchGroup));
        assert_eq!(book.add_group(&g).unwrap(), 3);
        assert_eq!(book.resolve(""), Ok(g.id));
        let mut wider = g.clone();
        wider.add_member(addr_of(4), "member 4").unwrap();
        assert_eq!(book.add_group(&wider).unwrap(), 1);
        assert_eq!(book.tab(&g.id).unwrap().group.members().len(), 4);

        let other = Group::create("Flat", addr_of(1), "me", 3, [9; 16]).unwrap();
        book.add_group(&other).unwrap();
        assert_eq!(book.resolve(""), Err(TabError::AmbiguousGroup));
        assert_eq!(book.resolve("lisbon TRIP"), Ok(g.id));
        assert_eq!(book.resolve(&other.id.to_hex()[..8]), Ok(other.id));
        assert_eq!(
            book.resolve(&other.id.to_hex()[..3]),
            Err(TabError::NoSuchGroup)
        );
        assert_eq!(book.resolve("nope"), Err(TabError::NoSuchGroup));

        let complete = signed(&wider, 1, 0, 90, equal(&[1, 2, 3]), 3);
        let mut pending = SignedExpense::new(
            Expense::new(g.id, addr_of(2), 0, bits(40), equal(&[2, 4]), "", 50).unwrap(),
        );
        pending.sign(&seed(2)).unwrap();
        let tab = book.tab_mut(&g.id).unwrap();
        tab.record(&pending).unwrap();
        tab.record(&complete).unwrap();
        // Kept in order of time whatever order they were recorded in.
        assert_eq!(tab.entries()[0].id(), pending.id());

        let sealed = book.seal(&seed(1), [5; 32]);
        assert_eq!(GroupTabBook::open(&sealed, &seed(1)).unwrap(), book);
        assert_eq!(
            GroupTabBook::open(&sealed, &seed(2)),
            Err(TabError::BadBook)
        );
        let mut damaged = sealed.clone();
        damaged[40] ^= 1;
        assert_eq!(
            GroupTabBook::open(&damaged, &seed(1)),
            Err(TabError::BadBook)
        );
        assert!(!sealed.windows(11).any(|w| w == b"Lisbon trip"));

        let dir = std::env::temp_dir().join(format!("xcr_group_tabs_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("wallet.grouptabs");
        assert_eq!(
            GroupTabBook::load(&path, &seed(1)).unwrap(),
            GroupTabBook::default()
        );
        book.save(&path, &seed(1)).unwrap();
        assert_eq!(GroupTabBook::load(&path, &seed(1)).unwrap(), book);
        // A book that is there but can't be opened is an error, never an empty book.
        assert!(GroupTabBook::load(&path, &seed(2)).is_err());
        fs::write(&path, b"junk").unwrap();
        assert!(GroupTabBook::load(&path, &seed(1)).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
