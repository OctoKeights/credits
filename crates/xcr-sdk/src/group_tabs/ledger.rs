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

//! Who owes what: the balances that the accepted expenses add up to.

use super::*;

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
    pub(super) group: Group,
    pub(super) entry_ids: BTreeSet<Hash32>,
    pub(super) sequences: BTreeSet<(Address, u64)>,
    pub(super) net: BTreeMap<Address, i128>,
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
