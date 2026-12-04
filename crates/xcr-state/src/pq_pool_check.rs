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

//! **The shielded pool never creates money**, checked by the ledger itself (E18).
//!
//! A shielded-pool record (`WalRecord::UpsertPqPool`) moves value between the pool and Pockets
//! and burns part of a fee. The node's pool handler already refuses any transaction that would
//! take the pool below zero or whose public amounts do not add up; this is the ledger's own,
//! independent check of the same rule, applied when a record is appended *and* when the WAL is
//! read back at start-up:
//!
//! `pool_after + sum(pockets_after) + fee_burned <= pool_before + sum(pockets_before)`
//!
//! over the Pockets the record updates. A deposit moves value from a Pocket into the pool, a
//! withdrawal the other way, and the fee leaves both (part burned now, the rest paid out by the
//! seal), so the total can only fall. A legacy sweep leaves the pool here and is credited to the
//! heirs by the records that follow.
//!
//! A record anchored to an already-spent transaction id is a *restatement* of the pool written
//! by WAL compaction or sent by catch-up sync (`contract_snapshot_records`): it sets the pool's
//! state on a ledger that is being rebuilt, and may therefore set any balance, but it must not
//! move a Pocket's balance or burn anything.

use std::collections::BTreeMap;
use xcr_types::{Address, Amount};

use crate::ledger_state::LedgerState;
use crate::wal_record::WalRecord;

/// Why a shielded-pool record was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqPoolNotConserved {
    pub before_bits: u128,
    pub after_bits: u128,
    pub fee_burned: Amount,
}

impl std::fmt::Display for PqPoolNotConserved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "shielded pool record creates money: pool and Pockets held {} bits before and {} \
             after, with {} burned",
            self.before_bits,
            self.after_bits,
            self.fee_burned.bits()
        )
    }
}

impl std::error::Error for PqPoolNotConserved {}

/// Why a shielded-pool record was refused ([`LedgerState::check_pq_pool_record`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PqPoolRecordRefused {
    /// A record restated for a spent transaction moves Pocket balances or burns a fee.
    RestatedWithChanges,
    /// The record would create money.
    NotConserved(PqPoolNotConserved),
}

impl std::fmt::Display for PqPoolRecordRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RestatedWithChanges => {
                f.write_str("a restated shielded pool record moves Pocket balances or burns a fee")
            }
            Self::NotConserved(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for PqPoolRecordRefused {}

impl LedgerState {
    /// Refuses a shielded-pool record that would create money (see the module docs). Other
    /// records pass.
    pub fn check_pq_pool_record(&self, record: &WalRecord) -> Result<(), PqPoolRecordRefused> {
        let WalRecord::UpsertPqPool {
            tx_id,
            new_pool_balance,
            pocket_updates,
            fee_burned,
            ..
        } = record
        else {
            return Ok(());
        };
        if self.spent_nullifiers.contains(tx_id) {
            if pocket_updates.is_empty() && fee_burned.is_zero() {
                return Ok(());
            }
            return Err(PqPoolRecordRefused::RestatedWithChanges);
        }
        // Updates to Pockets the ledger does not hold are not applied; the last update to a
        // Pocket is the one that stands.
        let mut after: BTreeMap<Address, Amount> = BTreeMap::new();
        for (address, balance) in pocket_updates {
            if self.pockets.contains_key(address) {
                after.insert(*address, *balance);
            }
        }
        let pockets_before: u128 = after
            .keys()
            .map(|a| u128::from(self.pockets[a].state.balance.bits()))
            .sum();
        let pockets_after: u128 = after.values().map(|b| u128::from(b.bits())).sum();
        let before_bits = u128::from(self.pq_pool_balance.bits()) + pockets_before;
        let after_bits = u128::from(new_pool_balance.bits()) + pockets_after;
        if after_bits + u128::from(fee_burned.bits()) > before_bits {
            return Err(PqPoolRecordRefused::NotConserved(PqPoolNotConserved {
                before_bits,
                after_bits,
                fee_burned: *fee_burned,
            }));
        }
        Ok(())
    }
}
