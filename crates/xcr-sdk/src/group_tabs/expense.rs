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

//! One expense: who paid, how much, and how it is split.

use super::*;

/// What an entry records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExpenseKind {
    /// A shared cost one member paid for.
    Expense,
    /// A payment from one member to another that settles what was owed, made on chain in the
    /// Bundle with this id, signed with these terms.
    Settlement {
        bundle_id: Hash32,
        terms: BundleTerms,
    },
}

/// The terms of the Bundle a settlement was paid in, as its payer signed them: with the payer's
/// address they give the Bundle's id ([`bundle_digest`]), so the recipient can see what the
/// Bundle paid them without trusting the entry's word for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleTerms {
    /// The Bundle's steps, encoded as signed ([`encode_bundle_ops`]).
    pub ops_bytes: Vec<u8>,
    pub max_xcr_debit: Amount,
    pub fee: Amount,
    pub salt: [u8; 16],
}

/// Longest encoded step list a Bundle can have: 16 steps of at most 48 bytes, and the count.
const MAX_BUNDLE_OPS_BYTES: usize = 1 + 16 * 48;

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
    pub(super) fn sort(&mut self) {
        match self {
            Self::Equal(v) => v.sort(),
            Self::Exact(v) => v.sort(),
        }
    }

    pub(super) fn addresses(&self) -> Vec<Address> {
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
        terms: BundleTerms,
        at_unix: u64,
    ) -> Result<Self, TabError> {
        let e = Self {
            group_id,
            kind: ExpenseKind::Settlement { bundle_id, terms },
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

    /// For a settlement entry, checks that its Bundle terms, signed by the payer on `chain`,
    /// have the id the entry names and pay the recipient exactly the entry's amount (in one
    /// step, as [`settlement_bundles`] adds payments between two members together). Returns
    /// the Bundle's id, which the caller must still find on chain before the recipient
    /// confirms the payment.
    pub fn check_settlement_bundle(&self, chain: &ChainDomain) -> Result<Hash32, TabError> {
        let ExpenseKind::Settlement { bundle_id, terms } = &self.kind else {
            return Err(TabError::BadSettlement);
        };
        let [(to, amount)] = self.debtors()?[..] else {
            return Err(TabError::BadSettlement);
        };
        let id = bundle_digest(
            chain,
            &self.payer,
            &terms.ops_bytes,
            terms.max_xcr_debit,
            terms.fee,
            &terms.salt,
        );
        if id != *bundle_id {
            return Err(TabError::SettlementBundleMismatch);
        }
        let ops = decode_bundle_ops(&terms.ops_bytes).ok_or(TabError::SettlementBundleMismatch)?;
        let mut to_recipient = ops.iter().filter_map(|op| match op {
            BundleOp::TransferXcr { to: t, amount } if *t == to => Some(*amount),
            _ => None,
        });
        match (to_recipient.next(), to_recipient.next()) {
            (Some(paid), None) if paid == amount => Ok(id),
            _ => Err(TabError::SettlementBundleMismatch),
        }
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

    pub(super) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.push(FORMAT_VERSION);
        out.extend_from_slice(self.group_id.as_bytes());
        match &self.kind {
            ExpenseKind::Expense => out.push(0),
            ExpenseKind::Settlement { bundle_id, terms } => {
                out.push(1);
                out.extend_from_slice(bundle_id.as_bytes());
                put_bytes16(&mut out, &terms.ops_bytes);
                out.extend_from_slice(&terms.max_xcr_debit.bits().to_le_bytes());
                out.extend_from_slice(&terms.fee.bits().to_le_bytes());
                out.extend_from_slice(&terms.salt);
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

    pub(super) fn decode(raw: &[u8]) -> Result<Self, TabError> {
        let read = || -> Option<Self> {
            let mut r = Reader::new(raw);
            if r.u8()? != FORMAT_VERSION {
                return None;
            }
            let group_id = r.hash()?;
            let kind = match r.u8()? {
                0 => ExpenseKind::Expense,
                1 => {
                    let bundle_id = r.hash()?;
                    let ops = r.bytes16()?;
                    if ops.len() > MAX_BUNDLE_OPS_BYTES {
                        return None;
                    }
                    ExpenseKind::Settlement {
                        bundle_id,
                        terms: BundleTerms {
                            ops_bytes: ops.to_vec(),
                            max_xcr_debit: Amount::from_bits(r.u64()?),
                            fee: Amount::from_bits(r.u64()?),
                            salt: r.arr()?,
                        },
                    }
                }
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
