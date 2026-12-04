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

//! **What a contract operation may spend from a Pocket**, enforced by the ledger itself.
//!
//! Every contract record that lowers a Pocket's balance is a spend from that Pocket. The ledger
//! charges each one against the Pocket's daily limit, on the day of the seal the operation runs
//! in, and counts it as a sign of the owner's life at that seal's epoch (Heartbeat Legacy
//! Splits). It does so for every handler alike: a handler builds its record with the balances
//! it computes, and the ledger refuses the record if it would take more than the Pocket may
//! still spend today. No handler can forget the limit, and none needs its own copy of it.
//!
//! The seal's day and epoch come from the [`WalRecord::OpenSeal`] record a node writes before
//! a seal's operations, so a node replaying its log, or one applying the same seal at another
//! moment of its own clock, charges exactly the same day and refreshes exactly the same epoch.
//!
//! One spend is not charged: moving money from a Pocket into its owner's own Safety Vault
//! ([`WalRecord::UpsertVaultState`] lowering the vault owner's own Pocket). A Pocket whose daily
//! limit has fallen below what it must move can always rescue its money into its own vault
//! (`docs/LONG_TERM_SUSTAINABILITY.md` #25), and an estate being distributed is cleared the same
//! way.
//!
//! Instant payments are not contract records: each carries its own new daily spend, day and
//! certified epoch ([`WalRecord::RecordFastFinality`]).

use xcr_types::{AccountError, Address, Amount, EpochId, PocketState};

use crate::ledger_state::LedgerState;
use crate::records::StoredPocket;
use crate::state_leaves::pocket_leaf_hash;
use crate::wal_record::WalRecord;

/// The seal whose operations are being applied: its epoch and its UTC day (its time divided by
/// 86,400). Set by [`WalRecord::OpenSeal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealClock {
    pub epoch: EpochId,
    pub day: u64,
}

impl SealClock {
    pub const fn at(epoch: EpochId, time_unix: u64) -> Self {
        Self {
            epoch,
            day: time_unix / 86_400,
        }
    }
}

/// The error an append returns when a record would take more from a Pocket than its daily
/// limit still allows today.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DailyLimitExceeded {
    pub address: Address,
    pub remaining_today: Amount,
    pub requested: Amount,
}

impl std::fmt::Display for DailyLimitExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Pocket {} may spend {} more today; this needs {}",
            self.address.short_hex(),
            self.remaining_today.format_symbolic(),
            self.requested.format_symbolic()
        )
    }
}

impl std::error::Error for DailyLimitExceeded {}

/// The error an append returns when a free transfer names another day than the seal it runs
/// in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreeTransferOffSealDay {
    pub sender: Address,
    pub day: u64,
    pub seal_day: u64,
}

impl std::fmt::Display for FreeTransferOffSealDay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "a free transfer for day {} cannot run in a seal of day {}: sign it again for that day",
            self.day, self.seal_day
        )
    }
}

impl std::error::Error for FreeTransferOffSealDay {}

/// What `record` takes from each Pocket it spends from: every Pocket whose balance it lowers,
/// with how much, except a Pocket moving money into its owner's own vault.
pub fn contract_debits(
    pockets: &std::collections::BTreeMap<Address, StoredPocket>,
    record: &WalRecord,
) -> Vec<(Address, Amount)> {
    let own_vault = match record {
        WalRecord::UpsertVaultState { owner, .. } => Some(*owner),
        _ => None,
    };
    record
        .pocket_updates()
        .iter()
        .filter(|(address, _)| own_vault != Some(*address))
        .filter_map(|(address, new_balance)| {
            let held = pockets.get(address)?.state.balance;
            held.checked_sub(*new_balance)
                .filter(|taken| !taken.is_zero())
                .map(|taken| (*address, taken))
        })
        .collect()
}

impl LedgerState {
    /// The seal whose operations are being applied, if any (see [`SealClock`]).
    pub const fn seal_clock(&self) -> Option<SealClock> {
        self.seal_clock
    }

    /// The day a spend from `state` is charged to: the seal's, or the Pocket's own current day
    /// when no seal is being applied.
    fn spending_day(&self, state: &PocketState) -> u64 {
        self.seal_clock.map_or(state.current_day, |clock| clock.day)
    }

    /// How `address`'s Pocket would stand after spending `amount` now: the one rule for every
    /// contract spend ([`PocketState::debit_contract`] on the seal's day). Handlers may call it
    /// to word a refusal; the ledger applies it to every record whatever the handler did.
    pub fn contract_debit_preview(
        &self,
        address: &Address,
        amount: Amount,
    ) -> Result<PocketState, AccountError> {
        let Some(pocket) = self.pockets.get(address) else {
            return Err(AccountError::InsufficientBalance {
                available: Amount::ZERO,
                requested: amount,
            });
        };
        let mut next = pocket.state.clone();
        next.debit_contract(amount, self.spending_day(&pocket.state))?;
        Ok(next)
    }

    /// Refuses `record` if it takes more from a Pocket than the Pocket's daily limit still
    /// allows on the seal's day.
    pub fn refuse_over_daily_limit(&self, record: &WalRecord) -> Result<(), DailyLimitExceeded> {
        for (address, taken) in contract_debits(&self.pockets, record) {
            if let Err(AccountError::DailyPocketLimitExceeded {
                remaining_today,
                requested,
            }) = self.contract_debit_preview(&address, taken)
            {
                return Err(DailyLimitExceeded {
                    address,
                    remaining_today,
                    requested,
                });
            }
        }
        Ok(())
    }

    /// Refuses a free transfer whose day is not the day of the seal it runs in. Each sender has
    /// three free transfers a day, counted per signed day; a handler that took any day near
    /// the seal's let a sender use the slots of yesterday, today and tomorrow on one day (nine
    /// in all). Outside a seal nothing is checked: a record read back from the log or a state
    /// imported by sync was checked when it was first written.
    pub fn refuse_free_transfer_off_seal_day(
        &self,
        record: &WalRecord,
    ) -> Result<(), FreeTransferOffSealDay> {
        if let (
            Some(clock),
            WalRecord::UpsertPriceOrFreeTransfer {
                free_slot: Some((sender, day, _)),
                ..
            },
        ) = (self.seal_clock, record)
            && *day != clock.day
        {
            return Err(FreeTransferOffSealDay {
                sender: *sender,
                day: *day,
                seal_day: clock.day,
            });
        }
        Ok(())
    }

    /// Charges what `record` takes from each Pocket to that Pocket's daily spend, after the
    /// record itself has set the new balances, and counts it as a sign of life at the seal's
    /// epoch. `debits` is [`contract_debits`] of the record, taken before it was applied.
    pub fn charge_contract_debits(&mut self, debits: Vec<(Address, Amount)>, update_acc: bool) {
        for (address, taken) in debits {
            let Some(pocket) = self.pockets.get(&address) else {
                continue;
            };
            let day = self.spending_day(&pocket.state);
            let old_leaf = pocket_leaf_hash(&address, &pocket.state);
            let Some(pocket) = self.pockets.get_mut(&address) else {
                continue;
            };
            let state = &mut pocket.state;
            if day > state.current_day {
                state.current_day = day;
                state.daily_spent = Amount::ZERO;
            }
            // Checked when the record was appended; a record read back from the log was too.
            state.daily_spent = state.daily_spent.saturating_add(taken);
            let new_leaf = pocket_leaf_hash(&address, state);
            if update_acc && new_leaf != old_leaf {
                self.state_tree.replace(Some(&old_leaf), Some(new_leaf));
            }
            if let Some(clock) = self.seal_clock {
                self.touch_legacy_activity_mem(&address, clock.epoch.0, update_acc);
            }
        }
    }
}
