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

//! Ledger operations that check a rule (`xcr_state`) and then log what it gives.

use std::io;

use xcr_crypto::HybridKeyBundle;
use xcr_state::SealClock;
use xcr_types::{Address, EpochId, Hash32};

use crate::ledger::PersistentLedger;
use xcr_state::archival::{ArchiveInclusionProof, ArchivedBatch, ArchivedPocketLeaf, RevivalError};
use xcr_state::legacy_splits::StoredLegacyState;
use xcr_state::wal_record::WalRecord;

impl PersistentLedger {
    /// Runs `check` as if a seal of `epoch` at `time_unix` had been opened, without writing
    /// anything: how a node asks what an operation would do at the next seal. The seal clock
    /// is put back afterwards.
    pub fn with_seal_clock<T>(
        &mut self,
        epoch: EpochId,
        time_unix: u64,
        check: impl FnOnce(&mut Self) -> T,
    ) -> T {
        let before = self
            .state
            .seal_clock
            .replace(SealClock::at(epoch, time_unix));
        let out = check(self);
        self.state.seal_clock = before;
        out
    }

    /// Compacts the hot pockets of `addresses` into one dormant archive tree, durably
    /// ([`xcr_state::LedgerState::archive_plan`]). `None` if none of them had a hot pocket.
    pub fn archive_pockets(
        &mut self,
        addresses: &[Address],
        current_epoch: EpochId,
        evict_key_bundles: bool,
    ) -> io::Result<Option<ArchivedBatch>> {
        let Some((record, batch)) = self
            .archive_plan(addresses, current_epoch, evict_key_bundles)
            .map_err(|why| io::Error::new(io::ErrorKind::InvalidInput, why))?
        else {
            return Ok(None);
        };
        self.append(record)?;
        Ok(Some(batch))
    }

    /// Wakes an archived pocket, durably ([`xcr_state::LedgerState::revival_record`]), and
    /// publishes `key_bundle` with it when it fits the revived pocket's key.
    pub fn revive_archived_pocket(
        &mut self,
        archive_root: Hash32,
        leaf: &ArchivedPocketLeaf,
        proof: &ArchiveInclusionProof,
        key_bundle: Option<HybridKeyBundle>,
    ) -> Result<(), RevivalError> {
        let record = self.revival_record(archive_root, leaf, proof, key_bundle.as_ref())?;
        let io_err = |e: io::Error| RevivalError::StorageIo(e.to_string());
        self.append(record).map_err(io_err)?;
        if let Some(bundle) = key_bundle
            && self.key_bundle_fits(&leaf.address, &bundle)
        {
            self.append(WalRecord::PublishKeyBundle {
                address: leaf.address,
                bundle,
            })
            .map_err(io_err)?;
        }
        Ok(())
    }

    /// Durably upserts `state` for `owner` via [`WalRecord::UpsertLegacyState`].
    pub fn upsert_legacy_state(
        &mut self,
        owner: Address,
        state: StoredLegacyState,
    ) -> io::Result<u64> {
        self.append(WalRecord::UpsertLegacyState { owner, state })
    }

    /// Durably records a standalone heartbeat for `owner` at `epoch`
    /// ([`xcr_state::LedgerState::legacy_heartbeat_record`]). Returns whether one was recorded.
    pub fn record_legacy_heartbeat(&mut self, owner: &Address, epoch: u64) -> io::Result<bool> {
        let Some(record) = self.legacy_heartbeat_record(owner, epoch) else {
            return Ok(false);
        };
        self.append(record)?;
        Ok(true)
    }
}
