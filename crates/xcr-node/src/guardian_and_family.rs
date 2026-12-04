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

//! Guardian key registrations and Family Pockets (RPC tags 120-123).
//!
//! The requests are sealed operations (`xcr_ops::guardian_and_family`), run through the
//! node's contract dispatch. The read-only answers and limits they use are re-exported here
//! for the rest of the node.

pub use xcr_ops::guardian_and_family::{
    MAX_LIMITED_KEY_LIFETIME_SECS, family_pocket_record, guardian_key_record, to_record,
};
pub use xcr_ops::limited_keys::effective_limits;

#[cfg(test)]
use xcr_contracts::guardian_keys::{GuardianRecord, guardian_register_digest};
#[cfg(test)]
use xcr_contracts::limited_keys::LimitedKeyGrant;
#[cfg(test)]
use xcr_net::{
    FamilyPocketWire, GuardianKeyWire, GuardianRegistrationWire, LimitedKeyAdjustWire,
    NodeRpcRequest, NodeRpcResponse,
};
#[cfg(test)]
use xcr_storage::{PersistentLedger, WalRecord};
#[cfg(test)]
use xcr_types::{Address, Amount, Hash32};

#[cfg(test)]
fn now_unix() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
#[path = "guardian_and_family_tests.rs"]
mod tests;
