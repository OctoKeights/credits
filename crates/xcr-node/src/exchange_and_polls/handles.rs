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

//! Freeing the handles of abandoned wallets at a seal (`docs/LONG_TERM_SUSTAINABILITY.md` #9).
//! The handle requests themselves (register, transfer, release, resolve) are sealed operations
//! in `xcr-ops/src/handles.rs`.

use super::*;

/// How often, in epochs, a seal looks for handles to free: once a day. A handle is freed at the
/// first such seal after its wallet's dormancy and grace periods have both run out.
pub const HANDLE_SWEEP_EVERY_EPOCHS: u64 = 1_440;

/// Frees the handles of abandoned wallets ([`PersistentLedger::abandoned_handles`]) at the seal
/// that moves the network to `next_epoch`, at the seal's own time. Called by every node applying
/// the seal, so all free the same handles; it does nothing before the rule table turns handle
/// expiry on. Returns the names freed.
pub fn release_abandoned_handles_at_epoch(
    rules: &ProtocolRules,
    ledger: &mut PersistentLedger,
    next_epoch: u64,
    seal_time_unix: u64,
) -> io::Result<Vec<String>> {
    if !rules.handle_expiry.is_on() || !next_epoch.is_multiple_of(HANDLE_SWEEP_EVERY_EPOCHS) {
        return Ok(Vec::new());
    }
    let due = ledger.abandoned_handles(
        next_epoch,
        seal_time_unix,
        rules.handle_expiry.total_epochs(),
    );
    for name in &due {
        let tx_id = xcr_crypto::domain_hash(
            "XCR.HANDLE.FREED.V1",
            &[name.as_bytes(), &next_epoch.to_le_bytes()],
        );
        ledger.append_nosync(WalRecord::ReleaseHandle {
            tx_id,
            name: name.clone(),
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })?;
    }
    Ok(due)
}
