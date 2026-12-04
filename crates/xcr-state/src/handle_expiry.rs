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

//! **When the network frees an `@name.xcr` handle** (`docs/LONG_TERM_SUSTAINABILITY.md` #9).
//!
//! A handle stays with its wallet until the owner releases it. The network frees it only when
//! the wallet holding it has no XCR, in its Pocket or its Savings Vault, **and** has shown no
//! signed activity for the rule table's dormancy period plus its grace period. A wallet with
//! funds, cold storage included, keeps its handle indefinitely without renewing.
//!
//! "Signed activity" is read from state every node already agrees on, so no new record is
//! needed to keep it:
//! - the day of the Pocket's latest spend (`PocketState::current_day`): every payment and
//!   every contract operation that charges the Pocket, fees included, sets it to the day of
//!   the seal it ran in or the payment was certified in;
//! - the epoch the owner took the handle (`StoredOnchainHandle::owner_since_epoch`);
//! - the owner's legacy-plan liveness (`StoredLegacyState::last_active_epoch`), which also
//!   counts heartbeats.
//!
//! Receiving money is not activity, but it gives the wallet a balance, which keeps the handle
//! on its own. A payment that empties the wallet is itself activity, certified at a known epoch,
//! so nodes that have applied it and nodes that have not yet both keep the handle.

use xcr_types::Address;

use crate::LedgerState;

/// Seconds in a nominal epoch, for comparing a Pocket's last spending day with epoch counts.
const EPOCH_SECS: u64 = 60;

impl LedgerState {
    /// Whether `owner` holds any XCR in its Pocket or Savings Vault (queued withdrawals
    /// included).
    pub fn wallet_holds_xcr(&self, owner: &Address) -> bool {
        self.pockets
            .get(owner)
            .is_some_and(|p| !p.state.balance.is_zero())
            || self.vaults.get(owner).is_some_and(|v| {
                !v.balance.is_zero() || v.pending.iter().any(|w| !w.amount.is_zero())
            })
    }

    /// Whether the handle `name` is due to be freed at a seal of `epoch` carrying
    /// `seal_time_unix`: its wallet holds no XCR and has shown no signed activity for
    /// `inactive_epochs` (dormancy plus grace). `false` for a handle that does not exist.
    pub fn handle_is_abandoned(
        &self,
        name: &str,
        epoch: u64,
        seal_time_unix: u64,
        inactive_epochs: u64,
    ) -> bool {
        let Some(handle) = self.handles.get(name) else {
            return false;
        };
        let owner = handle.owner;
        if self.wallet_holds_xcr(&owner) {
            return false;
        }
        let last_active_epoch = self
            .legacy_states
            .get(&owner)
            .map_or(0, |l| l.last_active_epoch)
            .max(handle.owner_since_epoch);
        if epoch < last_active_epoch.saturating_add(inactive_epochs) {
            return false;
        }
        // The Pocket's latest spend happened at the latest at the end of its day.
        let last_spend_ends_unix = self.pockets.get(&owner).map_or(0, |p| {
            p.state.current_day.saturating_add(1).saturating_mul(86_400)
        });
        seal_time_unix
            >= last_spend_ends_unix.saturating_add(inactive_epochs.saturating_mul(EPOCH_SECS))
    }

    /// Every handle due to be freed at a seal of `epoch` carrying `seal_time_unix`
    /// ([`Self::handle_is_abandoned`]), in name order.
    pub fn abandoned_handles(
        &self,
        epoch: u64,
        seal_time_unix: u64,
        inactive_epochs: u64,
    ) -> Vec<String> {
        self.handles
            .values()
            .filter(|h| epoch >= h.owner_since_epoch.saturating_add(inactive_epochs))
            .filter(|h| self.handle_is_abandoned(&h.name, epoch, seal_time_unix, inactive_epochs))
            .map(|h| h.name.clone())
            .collect()
    }
}
