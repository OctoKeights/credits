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
//! Bundle's id and carrying its terms ([`BundleTerms`]), signed by the payer and countersigned
//! by the recipient once they see the money. Before countersigning, the recipient's wallet
//! checks with [`Expense::check_settlement_bundle`] that the terms hash to the named id and pay
//! it exactly the entry's amount, and asks a node that the Bundle is on chain: a Bundle is
//! all-or-nothing, so one on chain made every payment it lists.
//! The Bundle's salt comes from the ledger's state ([`SettlementBundle::salt`]), so settling the
//! same state twice produces the same Bundle id, which the node refuses as already finalised.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io;
use std::path::Path;

use xcr_crypto::{HYBRID_SIGNATURE_WITH_KEY_BYTES, PublicKey, SignatureScheme, domain_hash};
use xcr_types::{Address, Amount, ChainDomain, Hash32};

use crate::bundle_plans::MAX_BUNDLE_STEPS;
use crate::lanes_and_bundles::{
    BundleOp, SignedBundle, bundle_digest, decode_bundle_ops, encode_bundle_ops, sign_bundle,
};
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
const FORMAT_VERSION: u8 = 2;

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
    /// A settlement entry whose Bundle, as its payer signed it, doesn't have the id the entry
    /// names, or doesn't pay the recipient exactly the entry's amount.
    SettlementBundleMismatch,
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
            Self::SettlementBundleMismatch => write!(
                f,
                "That payment's Bundle doesn't pay you the amount the entry says"
            ),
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

mod book;
mod bundles;
mod expense;
mod group;
mod ledger;
mod settlement;
mod signatures;
mod text_codes;

// In reading order, one group each: the developer site lists the module's items in this order,
// and rustfmt sorts `use` lines that touch.
pub use text_codes::*;

pub use group::*;

pub use expense::*;

pub use signatures::*;

pub use ledger::*;

pub use settlement::*;

pub use bundles::*;

pub use book::*;

#[cfg(test)]
mod tests;
