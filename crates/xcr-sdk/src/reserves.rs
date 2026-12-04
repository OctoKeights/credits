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

//! **Private proof of reserves.** A shop or exchange that holds XCR for its customers shows it
//! holds at least what it owes them, without showing any customer's balance or who they are.
//!
//! A report ([`ReservesReport`], `xcrreserves1_…`) has two halves:
//!
//! - **What it owes.** Each customer's balance is hidden in a Pedersen commitment, with a
//!   Bulletproof that it lies in `[0, 2^64)`, so no entry can be negative and cancel out a real
//!   debt. The commitments are the leaves of a Merkle sum tree: each node hashes its children
//!   and adds their commitments, so the root commits to the total owed without revealing it.
//!   A leaf names its customer only by a salted tag, so it says nothing about who they are.
//! - **What it holds.** A list of public pockets, each with an ownership proof (`xcrown1_`)
//!   signed over a challenge that names this report's liability root and asset total, so a
//!   proof can't be lifted from another report. Their balances are on chain for anyone to read.
//!
//! A last Bulletproof shows that assets minus liabilities is not negative, still without
//! revealing the total owed. Each customer gets an entry ([`ReservesEntry`], `xcrreserve1_…`)
//! that opens their own leaf, so they can check their balance was counted as it should be.
//!
//! Anyone can run [`verify_reserves`]; a customer also runs [`check_entry`]. Neither needs
//! anything from the shop beyond the report, plus a node to read the pockets' balances.

use std::fmt;
use xcr_types::ChainDomain;

use xcr_crypto::{EdwardsPoint, Scalar, domain_hash};
use xcr_types::{Address, Amount, Hash32};
use xcr_zk::{BulletproofRange64, PedersenCommitment};

use crate::hex::{hex_decode, hex_encode};
use crate::ownership::{prove_pocket_ownership, verify_ownership};

/// Text form of a report.
pub const RESERVES_REPORT_PREFIX: &str = "xcrreserves1_";
/// Text form of one customer's entry.
pub const RESERVES_ENTRY_PREFIX: &str = "xcrreserve1_";
/// Most customers (leaves) a report may list.
pub const MAX_RESERVES_LEAVES: usize = 200_000;
/// Most pockets a report may count as assets.
pub const MAX_RESERVES_ADDRESSES: usize = 64;
/// Longest report label (the shop's name).
pub const MAX_RESERVES_LABEL_BYTES: usize = 64;
/// Longest customer id the shop may use.
pub const MAX_CUSTOMER_ID_BYTES: usize = 128;

const VERSION: u8 = 1;
const PROOF_BYTES: usize = BulletproofRange64::SERIALIZED_SIZE_64BIT;
const BITS: usize = 64;
const MAX_OWNERSHIP_PROOF_CHARS: usize = 32_768;

/// Why a report can't be built, read or trusted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReservesError {
    /// The text isn't a report or entry, or is damaged.
    Malformed,
    /// A limit was exceeded or an input is unusable; the text says which.
    Invalid(String),
    /// The shop holds less than it owes, so no proof is possible.
    Short { assets: Amount, liabilities: Amount },
    /// A customer's balance proof doesn't check out.
    BadLiabilityProof(usize),
    /// A pocket's ownership proof doesn't check out.
    BadOwnershipProof(Address),
    /// A pocket now holds less than the report counted for it.
    BalanceMoved {
        address: Address,
        counted: Amount,
        now: Amount,
    },
    /// The balance of a pocket couldn't be read.
    Lookup(String),
    /// The proof that assets cover liabilities doesn't check out.
    BadSurplusProof,
    /// The entry isn't for this report.
    EntryForAnotherReport,
    /// The entry's leaf isn't in the report as the entry says.
    EntryNotIncluded,
    /// The entry opens a leaf made for a different customer id.
    EntryForAnotherCustomer,
    /// The entry's balance is less than the customer says they are owed.
    EntryBalanceTooLow { counted: Amount, expected: Amount },
    /// Two leaves carry the same customer tag.
    DuplicateEntry(usize),
}

impl fmt::Display for ReservesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => f.write_str("That isn't a reserves report or entry, or it's damaged."),
            Self::Invalid(m) => f.write_str(m),
            Self::Short {
                assets,
                liabilities,
            } => write!(
                f,
                "The pockets hold {} but customers are owed {}, so there's nothing to prove.",
                assets.format_display(),
                liabilities.format_display()
            ),
            Self::BadLiabilityProof(i) => write!(
                f,
                "Customer entry {} has a broken balance proof. Don't trust this report.",
                i + 1
            ),
            Self::BadOwnershipProof(a) => write!(
                f,
                "The ownership proof for {} doesn't check out. Don't trust this report.",
                a.short_hex()
            ),
            Self::BalanceMoved {
                address,
                counted,
                now,
            } => write!(
                f,
                "{} held {} when the report was made but holds {} now. Ask for a fresh report.",
                address.short_hex(),
                counted.format_display(),
                now.format_display()
            ),
            Self::Lookup(m) => write!(f, "Couldn't read a pocket's balance: {m}"),
            Self::BadSurplusProof => f.write_str(
                "The proof that the pockets cover what customers are owed doesn't check out. Don't trust this report.",
            ),
            Self::EntryForAnotherReport => {
                f.write_str("That entry is for a different report from this shop.")
            }
            Self::EntryNotIncluded => f.write_str(
                "Your balance isn't in this report as your entry says. Contact the shop, and don't rely on this report.",
            ),
            Self::EntryForAnotherCustomer => f.write_str(
                "That entry was made for a different customer id, not yours. Contact the shop, and don't rely on this report.",
            ),
            Self::EntryBalanceTooLow { counted, expected } => write!(
                f,
                "The report counts {} for you but you expected at least {}. Contact the shop, and don't rely on this report.",
                counted.format_display(),
                expected.format_display()
            ),
            Self::DuplicateEntry(i) => write!(
                f,
                "Customer entry {} appears twice in the report. Don't trust this report.",
                i + 1
            ),
        }
    }
}

impl std::error::Error for ReservesError {}

/// One customer's balance, as the shop's books have it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Liability {
    pub customer_id: String,
    pub balance: Amount,
}

/// A customer's hidden balance in the report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiabilityLeaf {
    /// Salted tag naming the customer: only someone holding their entry can match it.
    pub tag: Hash32,
    /// Pedersen commitment to the balance.
    pub commitment: [u8; 32],
    /// Bulletproof that the committed balance is in `[0, 2^64)`.
    pub range_proof: Vec<u8>,
}

impl LiabilityLeaf {
    fn hash(&self) -> Hash32 {
        domain_hash(
            "XCR.RESERVES.LEAF.V1",
            &[self.tag.as_bytes(), &self.commitment],
        )
    }
}

/// A pocket counted as assets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetClaim {
    pub address: Address,
    /// Its balance when the report was made.
    pub balance: Amount,
    /// `xcrown1_` proof over [`ReservesReport::challenge`].
    pub ownership_proof: String,
}

/// A proof-of-reserves report, safe to publish.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReservesReport {
    pub label: String,
    pub as_of_unix: u64,
    pub leaves: Vec<LiabilityLeaf>,
    pub assets: Vec<AssetClaim>,
    /// Bulletproof that `assets − liabilities` is in `[0, 2^64)`.
    pub surplus_proof: Vec<u8>,
}

/// What a valid report shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReservesSummary {
    pub label: String,
    pub as_of_unix: u64,
    /// Leaves in the report: customers plus any padding the shop added to hide the count.
    pub entries: usize,
    /// What the pockets held when the report was made.
    pub asset_total: Amount,
    /// What they hold now, as the node reported.
    pub asset_total_now: Amount,
    pub addresses: Vec<Address>,
    pub liabilities_root: Hash32,
}

/// Opens one customer's leaf. Hand it to that customer only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReservesEntry {
    pub label: String,
    pub as_of_unix: u64,
    pub index: u32,
    pub customer_id: String,
    pub salt: [u8; 16],
    pub balance: Amount,
    pub blinding: Scalar,
}

/// The liability half of a report, before the pockets sign it.
#[derive(Clone, Debug)]
pub struct LiabilitySet {
    pub label: String,
    pub as_of_unix: u64,
    pub leaves: Vec<LiabilityLeaf>,
    /// One per real customer, in the order the shop listed them.
    pub entries: Vec<ReservesEntry>,
    pub total: Amount,
    blinding_sum: Scalar,
}

fn customer_tag(label: &str, as_of_unix: u64, salt: &[u8; 16], customer_id: &str) -> Hash32 {
    domain_hash(
        "XCR.RESERVES.CUSTOMER.V1",
        &[
            label.as_bytes(),
            &as_of_unix.to_le_bytes(),
            salt,
            customer_id.as_bytes(),
        ],
    )
}

fn check_label(label: &str) -> Result<&str, ReservesError> {
    let l = label.trim();
    if l.is_empty() || l.len() > MAX_RESERVES_LABEL_BYTES || l.contains(['\n', '\r']) {
        return Err(ReservesError::Invalid(format!(
            "Give the report a name of 1 to {MAX_RESERVES_LABEL_BYTES} characters on one line."
        )));
    }
    Ok(l)
}

impl ReservesEntry {
    pub fn tag(&self) -> Hash32 {
        customer_tag(&self.label, self.as_of_unix, &self.salt, &self.customer_id)
    }

    pub fn commitment(&self) -> [u8; 32] {
        PedersenCommitment::commit(self.balance, self.blinding).to_bytes()
    }

    pub fn to_code(&self) -> String {
        let mut raw = vec![VERSION];
        push_str8(&mut raw, &self.label);
        raw.extend_from_slice(&self.as_of_unix.to_le_bytes());
        raw.extend_from_slice(&self.index.to_le_bytes());
        push_str8(&mut raw, &self.customer_id);
        raw.extend_from_slice(&self.salt);
        raw.extend_from_slice(&self.balance.bits().to_le_bytes());
        raw.extend_from_slice(self.blinding.as_bytes());
        format!("{RESERVES_ENTRY_PREFIX}{}", hex_encode(&raw))
    }

    pub fn from_code(code: &str) -> Result<Self, ReservesError> {
        let raw = code
            .trim()
            .strip_prefix(RESERVES_ENTRY_PREFIX)
            .and_then(hex_decode)
            .ok_or(ReservesError::Malformed)?;
        let mut r = Reader::new(&raw);
        if r.u8()? != VERSION {
            return Err(ReservesError::Malformed);
        }
        let label = r.str8()?;
        let as_of_unix = r.u64()?;
        let index = r.u32()?;
        let customer_id = r.str8()?;
        let salt = r.array::<16>()?;
        let balance = Amount::from_bits(r.u64()?);
        let blinding =
            Scalar::from_canonical_bytes(&r.array::<32>()?).ok_or(ReservesError::Malformed)?;
        r.end()?;
        Ok(Self {
            label,
            as_of_unix,
            index,
            customer_id,
            salt,
            balance,
            blinding,
        })
    }
}

/// Hides every customer's balance and builds the Merkle sum tree's leaves. Leaves are shuffled
/// so their order says nothing about the customers. `pad_to` adds zero-balance leaves until
/// there are at least that many, so the report doesn't show exactly how many customers there are.
pub fn commit_liabilities(
    label: &str,
    as_of_unix: u64,
    liabilities: &[Liability],
    pad_to: usize,
    entropy: [u8; 32],
) -> Result<LiabilitySet, ReservesError> {
    let label = check_label(label)?.to_owned();
    let count = liabilities.len().max(pad_to);
    if liabilities.is_empty() {
        return Err(ReservesError::Invalid(
            "List at least one customer balance.".into(),
        ));
    }
    if count > MAX_RESERVES_LEAVES {
        return Err(ReservesError::Invalid(format!(
            "A report can list at most {MAX_RESERVES_LEAVES} entries."
        )));
    }
    let mut seen = std::collections::HashSet::new();
    let mut total = Amount::ZERO;
    for l in liabilities {
        let id = l.customer_id.trim();
        if id.is_empty() || id.len() > MAX_CUSTOMER_ID_BYTES {
            return Err(ReservesError::Invalid(format!(
                "Customer ids must be 1 to {MAX_CUSTOMER_ID_BYTES} characters."
            )));
        }
        if !seen.insert(id) {
            return Err(ReservesError::Invalid(format!(
                "Customer {id} is listed twice. Add their balances together first."
            )));
        }
        total = total
            .checked_add(l.balance)
            .ok_or_else(|| ReservesError::Invalid("The balances add up to too much.".into()))?;
    }

    // A shuffled slot for each leaf: slot i holds input `order[i]` (inputs past the real
    // customers are padding).
    let mut order: Vec<(Hash32, usize)> = (0..count)
        .map(|i| {
            (
                domain_hash(
                    "XCR.RESERVES.ORDER.V1",
                    &[&entropy, &(i as u64).to_le_bytes()],
                ),
                i,
            )
        })
        .collect();
    order.sort_unstable();

    let mut leaves = Vec::with_capacity(count);
    let mut entries: Vec<Option<ReservesEntry>> = vec![None; liabilities.len()];
    let mut blinding_sum = Scalar::ZERO;
    for (slot, &(_, input)) in order.iter().enumerate() {
        let i = (input as u64).to_le_bytes();
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&domain_hash("XCR.RESERVES.SALT.V1", &[&entropy, &i]).0[..16]);
        let blinding = Scalar::hash_from_parts("XCR.RESERVES.BLIND.V1", &[&entropy, &i]);
        let (customer_id, balance) = match liabilities.get(input) {
            Some(l) => (l.customer_id.trim().to_owned(), l.balance),
            None => (format!("padding-{}", hex_encode(&salt)), Amount::ZERO),
        };
        let proof_seed = domain_hash("XCR.RESERVES.PROOF_SEED.V1", &[&entropy, &i]).0;
        let (commitment, proof) =
            BulletproofRange64::prove(balance, blinding, BITS, &proof_seed)
                .ok_or_else(|| ReservesError::Invalid("Couldn't make a balance proof.".into()))?;
        let entry = ReservesEntry {
            label: label.clone(),
            as_of_unix,
            index: slot as u32,
            customer_id,
            salt,
            balance,
            blinding,
        };
        leaves.push(LiabilityLeaf {
            tag: entry.tag(),
            commitment: commitment.to_bytes(),
            range_proof: proof.to_bytes(),
        });
        blinding_sum = blinding_sum + blinding;
        if input < liabilities.len() {
            entries[input] = Some(entry);
        }
    }
    Ok(LiabilitySet {
        label,
        as_of_unix,
        leaves,
        entries: entries
            .into_iter()
            .map(|e| e.expect("every input has a slot"))
            .collect(),
        total,
        blinding_sum,
    })
}

/// Root of the Merkle sum tree over `leaves`: the hash the pockets sign, and the commitment to
/// the total owed. `None` if a commitment isn't the canonical encoding of a prime-order-subgroup
/// point (XCR-20: a torsion pair `C1 + T`, `C2 - T` would otherwise cancel in the sum).
pub fn liabilities_root(leaves: &[LiabilityLeaf]) -> Option<(Hash32, EdwardsPoint)> {
    if leaves.is_empty() {
        return None;
    }
    let mut level: Vec<(Hash32, EdwardsPoint)> = Vec::with_capacity(leaves.len());
    for l in leaves {
        level.push((
            l.hash(),
            EdwardsPoint::from_bytes_torsion_free(&l.commitment)?,
        ));
    }
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            match pair {
                [(lh, lc), (rh, rc)] => {
                    let sum = *lc + *rc;
                    let h = domain_hash(
                        "XCR.RESERVES.NODE.V1",
                        &[lh.as_bytes(), rh.as_bytes(), &sum.to_bytes()],
                    );
                    next.push((h, sum));
                }
                [single] => next.push(*single),
                _ => unreachable!("chunks of two"),
            }
        }
        level = next;
    }
    let (top, sum) = level[0];
    let root = domain_hash(
        "XCR.RESERVES.ROOT.V1",
        &[
            &(leaves.len() as u64).to_le_bytes(),
            top.as_bytes(),
            &sum.to_bytes(),
        ],
    );
    Some((root, sum))
}

impl ReservesReport {
    /// The text each pocket signs. It names the report, its liability root and the asset total,
    /// so an ownership proof only ever vouches for this one report.
    pub fn challenge(label: &str, as_of_unix: u64, root: &Hash32, asset_total: Amount) -> String {
        format!(
            "Credits proof of reserves\nreport: {}\nas of: {}\nliabilities: {}\nassets: {}",
            label.trim(),
            as_of_unix,
            root.to_hex(),
            asset_total.bits()
        )
    }

    /// Signs the asset side with each wallet seed and proves the surplus. `wallets` pairs a
    /// seed with its pocket's current balance. Fails with [`ReservesError::Short`] when the
    /// pockets hold less than customers are owed.
    pub fn build(
        chain: &ChainDomain,
        set: &LiabilitySet,
        wallets: &[([u8; 32], Amount)],
        entropy: [u8; 32],
    ) -> Result<Self, ReservesError> {
        if wallets.is_empty() || wallets.len() > MAX_RESERVES_ADDRESSES {
            return Err(ReservesError::Invalid(format!(
                "Count 1 to {MAX_RESERVES_ADDRESSES} pockets as assets."
            )));
        }
        let (root, _) = liabilities_root(&set.leaves).ok_or(ReservesError::Malformed)?;
        let mut asset_total = Amount::ZERO;
        for (_, b) in wallets {
            asset_total = asset_total
                .checked_add(*b)
                .ok_or_else(|| ReservesError::Invalid("The pockets add up to too much.".into()))?;
        }
        let surplus = asset_total
            .checked_sub(set.total)
            .ok_or(ReservesError::Short {
                assets: asset_total,
                liabilities: set.total,
            })?;
        let challenge = Self::challenge(&set.label, set.as_of_unix, &root, asset_total);
        let mut assets = Vec::with_capacity(wallets.len());
        for (seed, balance) in wallets {
            let address = crate::wallet_keys::pocket_keypair(seed).address();
            if assets.iter().any(|a: &AssetClaim| a.address == address) {
                return Err(ReservesError::Invalid(
                    "The same pocket is listed twice.".into(),
                ));
            }
            let ownership_proof = prove_pocket_ownership(chain, seed, &challenge)
                .map_err(|e| ReservesError::Invalid(e.to_string()))?;
            assets.push(AssetClaim {
                address,
                balance: *balance,
                ownership_proof,
            });
        }
        let proof_seed = domain_hash("XCR.RESERVES.SURPLUS_SEED.V1", &[&entropy]).0;
        let (_, surplus_proof) =
            BulletproofRange64::prove(surplus, -set.blinding_sum, BITS, &proof_seed)
                .ok_or(ReservesError::BadSurplusProof)?;
        Ok(Self {
            label: set.label.clone(),
            as_of_unix: set.as_of_unix,
            leaves: set.leaves.clone(),
            assets,
            surplus_proof: surplus_proof.to_bytes(),
        })
    }

    /// What the report counts as held.
    pub fn asset_total(&self) -> Option<Amount> {
        self.assets
            .iter()
            .try_fold(Amount::ZERO, |t, a| t.checked_add(a.balance))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut raw = Vec::with_capacity(16 + self.leaves.len() * (64 + PROOF_BYTES));
        raw.push(VERSION);
        push_str8(&mut raw, &self.label);
        raw.extend_from_slice(&self.as_of_unix.to_le_bytes());
        raw.extend_from_slice(&(self.leaves.len() as u32).to_le_bytes());
        for l in &self.leaves {
            raw.extend_from_slice(l.tag.as_bytes());
            raw.extend_from_slice(&l.commitment);
            raw.extend_from_slice(&l.range_proof);
        }
        raw.push(self.assets.len() as u8);
        for a in &self.assets {
            raw.extend_from_slice(a.address.as_bytes());
            raw.extend_from_slice(&a.balance.bits().to_le_bytes());
            raw.extend_from_slice(&(a.ownership_proof.len() as u32).to_le_bytes());
            raw.extend_from_slice(a.ownership_proof.as_bytes());
        }
        raw.extend_from_slice(&self.surplus_proof);
        raw
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, ReservesError> {
        let mut r = Reader::new(raw);
        if r.u8()? != VERSION {
            return Err(ReservesError::Malformed);
        }
        let label = r.str8()?;
        let as_of_unix = r.u64()?;
        let n = r.u32()? as usize;
        if n == 0 || n > MAX_RESERVES_LEAVES {
            return Err(ReservesError::Malformed);
        }
        let mut leaves = Vec::with_capacity(n.min(raw.len() / (64 + PROOF_BYTES)));
        for _ in 0..n {
            leaves.push(LiabilityLeaf {
                tag: Hash32(r.array::<32>()?),
                commitment: r.array::<32>()?,
                range_proof: r.take(PROOF_BYTES)?.to_vec(),
            });
        }
        let m = r.u8()? as usize;
        if m == 0 || m > MAX_RESERVES_ADDRESSES {
            return Err(ReservesError::Malformed);
        }
        let mut assets = Vec::with_capacity(m);
        for _ in 0..m {
            let address = Address(r.array::<32>()?);
            let balance = Amount::from_bits(r.u64()?);
            let len = r.u32()? as usize;
            if len > MAX_OWNERSHIP_PROOF_CHARS {
                return Err(ReservesError::Malformed);
            }
            let ownership_proof =
                String::from_utf8(r.take(len)?.to_vec()).map_err(|_| ReservesError::Malformed)?;
            assets.push(AssetClaim {
                address,
                balance,
                ownership_proof,
            });
        }
        let surplus_proof = r.take(PROOF_BYTES)?.to_vec();
        r.end()?;
        Ok(Self {
            label,
            as_of_unix,
            leaves,
            assets,
            surplus_proof,
        })
    }

    pub fn to_text(&self) -> String {
        format!("{RESERVES_REPORT_PREFIX}{}", hex_encode(&self.to_bytes()))
    }

    pub fn from_text(text: &str) -> Result<Self, ReservesError> {
        let raw = text
            .trim()
            .strip_prefix(RESERVES_REPORT_PREFIX)
            .and_then(hex_decode)
            .ok_or(ReservesError::Malformed)?;
        Self::from_bytes(&raw)
    }
}

/// Checks a whole report: every customer balance is a valid non-negative amount, the tree adds
/// up, each pocket's owner signed this report, each pocket still holds at least what was
/// counted (read through `balance_now`), and the pockets cover the hidden total owed.
pub fn verify_reserves(
    chain: &ChainDomain,
    report: &ReservesReport,
    balance_now: &mut dyn FnMut(&Address) -> Result<Amount, String>,
) -> Result<ReservesSummary, ReservesError> {
    check_label(&report.label)?;
    if report.leaves.is_empty() || report.leaves.len() > MAX_RESERVES_LEAVES {
        return Err(ReservesError::Malformed);
    }
    if report.assets.is_empty() || report.assets.len() > MAX_RESERVES_ADDRESSES {
        return Err(ReservesError::Malformed);
    }

    // Every leaf names a different customer tag, so no leaf can stand in for another.
    let mut tags = std::collections::HashSet::with_capacity(report.leaves.len());
    for (i, l) in report.leaves.iter().enumerate() {
        if !tags.insert(l.tag) {
            return Err(ReservesError::DuplicateEntry(i));
        }
    }

    // Every customer balance is in range. Checked in batches; a failed batch is rechecked one
    // by one to name the broken entry.
    let mut parsed = Vec::with_capacity(report.leaves.len());
    for (i, l) in report.leaves.iter().enumerate() {
        let c = PedersenCommitment::from_bytes(&l.commitment)
            .ok_or(ReservesError::BadLiabilityProof(i))?;
        let p = BulletproofRange64::from_bytes(&l.range_proof, BITS)
            .ok_or(ReservesError::BadLiabilityProof(i))?;
        parsed.push((c, p));
    }
    let batch_entropy = xcr_crypto::os_random_32();
    for (chunk_no, chunk) in parsed.chunks(64).enumerate() {
        let items: Vec<(&PedersenCommitment, &BulletproofRange64)> =
            chunk.iter().map(|(c, p)| (c, p)).collect();
        if !BulletproofRange64::verify_batch(&items, BITS, &batch_entropy) {
            let bad = chunk
                .iter()
                .position(|(c, p)| !p.verify(c, BITS))
                .unwrap_or(0);
            return Err(ReservesError::BadLiabilityProof(chunk_no * 64 + bad));
        }
    }
    let (root, liabilities) = liabilities_root(&report.leaves).ok_or(ReservesError::Malformed)?;

    // Each pocket counts once. Every ownership proof in a report signs the same challenge, so
    // without this a pocket listed ten times with one proof would count ten times.
    let mut distinct = std::collections::BTreeSet::new();
    for a in &report.assets {
        if !distinct.insert(a.address) {
            return Err(ReservesError::Invalid(
                "The report counts the same pocket twice. Don't trust it.".into(),
            ));
        }
    }

    // The pockets: owned, signed for this report, and still funded.
    let asset_total = report.asset_total().ok_or(ReservesError::Malformed)?;
    let challenge = ReservesReport::challenge(&report.label, report.as_of_unix, &root, asset_total);
    let mut addresses = Vec::with_capacity(report.assets.len());
    let mut asset_total_now = Amount::ZERO;
    for a in &report.assets {
        match verify_ownership(chain, &a.ownership_proof, &challenge) {
            Ok(addr) if addr == a.address => {}
            _ => return Err(ReservesError::BadOwnershipProof(a.address)),
        }
        let now = balance_now(&a.address).map_err(ReservesError::Lookup)?;
        if now < a.balance {
            return Err(ReservesError::BalanceMoved {
                address: a.address,
                counted: a.balance,
                now,
            });
        }
        asset_total_now = asset_total_now.saturating_add(now);
        addresses.push(a.address);
    }

    // assets·B − Σ C_i commits to assets − liabilities; its proof shows that is not negative.
    let surplus_commit = PedersenCommitment(
        EdwardsPoint::commit_pedersen_ct(asset_total.bits(), &Scalar::ZERO) - liabilities,
    );
    let surplus = BulletproofRange64::from_bytes(&report.surplus_proof, BITS)
        .ok_or(ReservesError::BadSurplusProof)?;
    if !surplus.verify(&surplus_commit, BITS) {
        return Err(ReservesError::BadSurplusProof);
    }

    Ok(ReservesSummary {
        label: report.label.clone(),
        as_of_unix: report.as_of_unix,
        entries: report.leaves.len(),
        asset_total,
        asset_total_now,
        addresses,
        liabilities_root: root,
    })
}

/// Checks that this customer's own balance is in the report.
///
/// `expected_customer_id` is the id the customer knows themselves by at the shop (their account
/// email or number), and `expected_min_balance` is the least the customer says they are owed.
/// Both come from the customer, never from the entry: the leaf's tag is recomputed from
/// `expected_customer_id`, so an entry made for anyone else doesn't match, and the entry's
/// balance must reach `expected_min_balance`. Without this a shop could count one balance once
/// and hand the same entry to many customers.
///
/// Run it with [`verify_reserves`], which checks the report as a whole.
pub fn check_entry(
    report: &ReservesReport,
    entry: &ReservesEntry,
    expected_customer_id: &str,
    expected_min_balance: Amount,
) -> Result<(), ReservesError> {
    if entry.label != report.label || entry.as_of_unix != report.as_of_unix {
        return Err(ReservesError::EntryForAnotherReport);
    }
    let expected_id = expected_customer_id.trim();
    if expected_id.is_empty() || entry.customer_id != expected_id {
        return Err(ReservesError::EntryForAnotherCustomer);
    }
    let leaf = report
        .leaves
        .get(entry.index as usize)
        .ok_or(ReservesError::EntryNotIncluded)?;
    let expected_tag = customer_tag(&report.label, report.as_of_unix, &entry.salt, expected_id);
    if leaf.tag != expected_tag || leaf.commitment != entry.commitment() {
        return Err(ReservesError::EntryNotIncluded);
    }
    if entry.balance < expected_min_balance {
        return Err(ReservesError::EntryBalanceTooLow {
            counted: entry.balance,
            expected: expected_min_balance,
        });
    }
    Ok(())
}

/// Reads a liabilities list: one `customer id,balance` per line (balance in XCR, e.g. `12.5`).
/// Blank lines, `#` comments and a `customer,balance` header are skipped.
pub fn parse_liabilities_csv(text: &str) -> Result<Vec<Liability>, ReservesError> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let (id, bal) = t.rsplit_once(',').ok_or_else(|| {
            ReservesError::Invalid(format!("Line {}: expected `customer id,balance`.", n + 1))
        })?;
        let id = id.trim().trim_matches('"');
        let bal = bal.trim().trim_matches('"');
        if out.is_empty() && bal.eq_ignore_ascii_case("balance") {
            continue;
        }
        let balance = crate::payment_uri::parse_decimal_xcr(bal).ok_or_else(|| {
            ReservesError::Invalid(format!("Line {}: `{bal}` isn't an XCR amount.", n + 1))
        })?;
        out.push(Liability {
            customer_id: id.to_owned(),
            balance,
        });
    }
    Ok(out)
}

fn push_str8(out: &mut Vec<u8>, s: &str) {
    let b = &s.as_bytes()[..s.len().min(255)];
    out.push(b.len() as u8);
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
    fn take(&mut self, n: usize) -> Result<&'a [u8], ReservesError> {
        let end = self.pos.checked_add(n).ok_or(ReservesError::Malformed)?;
        let s = self
            .raw
            .get(self.pos..end)
            .ok_or(ReservesError::Malformed)?;
        self.pos = end;
        Ok(s)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], ReservesError> {
        Ok(self.take(N)?.try_into().expect("length checked"))
    }
    fn u8(&mut self) -> Result<u8, ReservesError> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, ReservesError> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    fn u64(&mut self) -> Result<u64, ReservesError> {
        Ok(u64::from_le_bytes(self.array()?))
    }
    fn str8(&mut self) -> Result<String, ReservesError> {
        let n = self.u8()? as usize;
        String::from_utf8(self.take(n)?.to_vec()).map_err(|_| ReservesError::Malformed)
    }
    fn end(&self) -> Result<(), ReservesError> {
        (self.pos == self.raw.len())
            .then_some(())
            .ok_or(ReservesError::Malformed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xcr(n: u64) -> Amount {
        Amount::from_credits(n).unwrap()
    }

    fn books() -> Vec<Liability> {
        vec![
            Liability {
                customer_id: "alice@example".into(),
                balance: xcr(40),
            },
            Liability {
                customer_id: "bob@example".into(),
                balance: xcr(25),
            },
            Liability {
                customer_id: "carol@example".into(),
                balance: Amount::from_chips(150).unwrap(),
            },
        ]
    }

    const HOT: [u8; 32] = [0x21; 32];
    const COLD: [u8; 32] = [0x22; 32];

    fn report(pad: usize, hot: Amount, cold: Amount) -> (ReservesReport, LiabilitySet) {
        let set =
            commit_liabilities("Example Exchange", 1_800_000_000, &books(), pad, [7; 32]).unwrap();
        let r = ReservesReport::build(
            &crate::TEST_CHAIN,
            &set,
            &[(HOT, hot), (COLD, cold)],
            [8; 32],
        )
        .unwrap();
        (r, set)
    }

    fn chain(r: &ReservesReport) -> impl FnMut(&Address) -> Result<Amount, String> + '_ {
        move |a| {
            Ok(r.assets
                .iter()
                .find(|x| x.address == *a)
                .map(|x| x.balance)
                .unwrap_or(Amount::ZERO))
        }
    }

    #[test]
    fn a_solvent_shop_proves_reserves_and_each_customer_finds_their_balance() {
        let (r, set) = report(5, xcr(50), xcr(20));
        assert_eq!(r.leaves.len(), 5);
        let text = r.to_text();
        let back = ReservesReport::from_text(&text).unwrap();
        assert_eq!(back, r);
        let s = verify_reserves(&crate::TEST_CHAIN, &back, &mut chain(&r)).unwrap();
        assert_eq!(s.asset_total, xcr(70));
        assert_eq!(s.entries, 5);
        assert_eq!(s.addresses.len(), 2);

        for (e, l) in set.entries.iter().zip(books()) {
            let e2 = ReservesEntry::from_code(&e.to_code()).unwrap();
            assert_eq!(&e2, e);
            check_entry(&back, &e2, &l.customer_id, l.balance).unwrap();
        }
        // A customer whose balance was understated finds out.
        let mut lowered = set.entries[0].clone();
        lowered.balance = xcr(1);
        assert_eq!(
            check_entry(&back, &lowered, "alice@example", xcr(1)),
            Err(ReservesError::EntryNotIncluded)
        );
    }

    /// XCR-19: one leaf can't be handed to many customers, and a leaf can't appear twice.
    #[test]
    fn one_leaf_cannot_stand_in_for_many_customers() {
        let (r, set) = report(0, xcr(50), xcr(20));
        let alice = &set.entries[0];
        check_entry(&r, alice, "alice@example", xcr(40)).unwrap();
        // Surrounding whitespace in what the customer typed doesn't matter.
        check_entry(&r, alice, "  alice@example\n", xcr(40)).unwrap();

        // Bob is handed Alice's entry: it opens a real leaf, but not one made for Bob.
        assert_eq!(
            check_entry(&r, alice, "bob@example", xcr(25)),
            Err(ReservesError::EntryForAnotherCustomer)
        );
        // Relabelling the entry as Bob's doesn't help: the tag is bound to the customer id.
        let mut relabelled = alice.clone();
        relabelled.customer_id = "bob@example".into();
        assert_eq!(
            check_entry(&r, &relabelled, "bob@example", xcr(25)),
            Err(ReservesError::EntryNotIncluded)
        );
        // A customer owed more than the leaf counts is told so.
        assert_eq!(
            check_entry(&r, alice, "alice@example", xcr(41)),
            Err(ReservesError::EntryBalanceTooLow {
                counted: xcr(40),
                expected: xcr(41),
            })
        );
        // The customer must say who they are.
        assert_eq!(
            check_entry(&r, alice, "  ", Amount::ZERO),
            Err(ReservesError::EntryForAnotherCustomer)
        );

        // A report that lists the same customer tag twice is refused as a whole.
        let mut doubled = r.clone();
        let copy = doubled.leaves[0].clone();
        doubled.leaves.push(copy);
        assert_eq!(
            verify_reserves(&crate::TEST_CHAIN, &doubled, &mut chain(&r)),
            Err(ReservesError::DuplicateEntry(doubled.leaves.len() - 1))
        );
    }

    /// XCR-19: a shop holding 50 lists that pocket twice, signs the doubled total with the
    /// pocket's own key, and proves a surplus against it. Every signature and proof is genuine;
    /// only the duplicate check stands between it and a report claiming 100.
    #[test]
    fn a_pocket_cannot_be_counted_twice() {
        let owed = vec![Liability {
            customer_id: "alice@example".into(),
            balance: xcr(90),
        }];
        let set = commit_liabilities("Thin Exchange", 1_800_000_000, &owed, 0, [3; 32]).unwrap();
        let (root, _) = liabilities_root(&set.leaves).unwrap();
        let claimed_total = xcr(100);
        let challenge = ReservesReport::challenge(&set.label, set.as_of_unix, &root, claimed_total);
        let claim = AssetClaim {
            address: crate::wallet_keys::pocket_keypair(&HOT).address(),
            balance: xcr(50),
            ownership_proof: prove_pocket_ownership(&crate::TEST_CHAIN, &HOT, &challenge).unwrap(),
        };
        let surplus = claimed_total.checked_sub(set.total).unwrap();
        let (_, surplus_proof) =
            BulletproofRange64::prove(surplus, -set.blinding_sum, BITS, &[4; 32]).unwrap();
        let doubled = ReservesReport {
            label: set.label.clone(),
            as_of_unix: set.as_of_unix,
            leaves: set.leaves.clone(),
            assets: vec![claim.clone(), claim],
            surplus_proof: surplus_proof.to_bytes(),
        };
        let err = verify_reserves(&crate::TEST_CHAIN, &doubled, &mut |_| Ok(xcr(50))).unwrap_err();
        assert!(
            matches!(&err, ReservesError::Invalid(m) if m.contains("same pocket twice")),
            "{err}"
        );
        // It survives the text form too.
        let back = ReservesReport::from_text(&doubled.to_text()).unwrap();
        assert!(verify_reserves(&crate::TEST_CHAIN, &back, &mut |_| Ok(xcr(50))).is_err());
    }

    #[test]
    fn an_exact_match_is_enough_but_a_shortfall_cannot_be_proven() {
        let set = commit_liabilities("Shop", 1, &books(), 0, [1; 32]).unwrap();
        let owed = set.total;
        let exact =
            ReservesReport::build(&crate::TEST_CHAIN, &set, &[(HOT, owed)], [2; 32]).unwrap();
        verify_reserves(&crate::TEST_CHAIN, &exact, &mut chain(&exact)).unwrap();
        let short = owed.checked_sub(Amount::from_bits(1)).unwrap();
        assert!(matches!(
            ReservesReport::build(&crate::TEST_CHAIN, &set, &[(HOT, short)], [2; 32]),
            Err(ReservesError::Short { .. })
        ));
    }

    #[test]
    fn tampering_and_moved_funds_are_caught() {
        let (r, set) = report(0, xcr(50), xcr(20));

        // Overstating a pocket's balance breaks its signature over the challenge.
        let mut inflated = r.clone();
        inflated.assets[0].balance = xcr(500);
        let err =
            verify_reserves(&crate::TEST_CHAIN, &inflated, &mut chain(&inflated)).unwrap_err();
        assert!(matches!(err, ReservesError::BadOwnershipProof(_)), "{err}");

        // Dropping a customer changes the root the pockets signed.
        let mut dropped = r.clone();
        dropped.leaves.pop();
        let err = verify_reserves(&crate::TEST_CHAIN, &dropped, &mut chain(&r)).unwrap_err();
        assert!(matches!(err, ReservesError::BadOwnershipProof(_)), "{err}");

        // Swapping in a smaller hidden balance breaks that leaf's range proof binding.
        let mut swapped = r.clone();
        let fake = PedersenCommitment::commit(Amount::ZERO, set.entries[0].blinding).to_bytes();
        let idx = set.entries[0].index as usize;
        swapped.leaves[idx].commitment = fake;
        assert!(verify_reserves(&crate::TEST_CHAIN, &swapped, &mut chain(&r)).is_err());

        // Funds moved out after the report was made.
        let err = verify_reserves(&crate::TEST_CHAIN, &r, &mut |_| Ok(xcr(1))).unwrap_err();
        assert!(matches!(err, ReservesError::BalanceMoved { .. }), "{err}");

        // An entry from another report is told apart.
        let other = commit_liabilities("Other", 1_800_000_000, &books(), 0, [7; 32]).unwrap();
        assert_eq!(
            check_entry(&r, &other.entries[0], "alice@example", xcr(40)),
            Err(ReservesError::EntryForAnotherReport)
        );
    }

    /// XCR-20: a torsion pair `C1 + T`, `C2 + T` (`2T == O`) keeps the liability sum but
    /// changes two leaf encodings; the root refuses to build and the report fails to verify.
    #[test]
    fn torsion_pair_in_liability_leaves_is_refused() {
        let (r, _set) = report(0, xcr(50), xcr(20));
        assert!(r.leaves.len() >= 2);
        let mut t2_bytes = [0xffu8; 32];
        t2_bytes[0] = 0xec;
        t2_bytes[31] = 0x7f;
        let t2 = EdwardsPoint::from_bytes(&t2_bytes).unwrap();
        let mut forged = r.clone();
        for leaf in forged.leaves.iter_mut().take(2) {
            leaf.commitment = (EdwardsPoint::from_bytes(&leaf.commitment).unwrap() + t2).to_bytes();
        }
        assert!(liabilities_root(&r.leaves).is_some());
        assert!(liabilities_root(&forged.leaves).is_none());
        assert!(verify_reserves(&crate::TEST_CHAIN, &forged, &mut chain(&r)).is_err());
    }

    #[test]
    fn liabilities_csv_is_read_with_or_without_a_header() {
        let l =
            parse_liabilities_csv("customer,balance\n# note\nalice, 1.5\n\n\"b,c\",2\n").unwrap();
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].balance, Amount::from_chips(150).unwrap());
        assert_eq!(l[1].customer_id, "b,c");
        assert!(parse_liabilities_csv("alice;1").is_err());
        assert!(
            commit_liabilities(
                "x",
                0,
                &l.iter()
                    .cloned()
                    .chain(l.iter().cloned())
                    .collect::<Vec<_>>(),
                0,
                [0; 32]
            )
            .is_err()
        );
    }
}
