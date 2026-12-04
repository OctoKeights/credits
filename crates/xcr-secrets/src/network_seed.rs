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

//! The seed a wallet or node uses on one network.

use xcr_consensus::NetworkProfile;
use xcr_crypto::domain_hash;

/// Domain tag for a wallet's seed on one network.
pub const NETWORK_SEED_TAG: &str = "XCR.WALLET.NETWORK_SEED.V1";

/// The seed a wallet uses on `network`: every key it signs or receives with there comes from
/// this, never from the master seed directly. So one recovery phrase gives different keys and
/// addresses on mainnet, the practice network and a local devnet, and a payment signed on one
/// network can never be replayed on another (signed messages don't name the network; the keys
/// that sign them do).
///
/// Apps pass this seed to every key derivation and SDK call that takes a "master seed". Only
/// the recovery phrase, backups, wallet-file encryption and the release key use the master seed
/// itself, so the one phrase still restores the wallet on every network.
pub fn network_seed(master_seed: &[u8; 32], network: NetworkProfile) -> [u8; 32] {
    domain_hash(
        NETWORK_SEED_TAG,
        &[network.chain_id().as_bytes(), master_seed],
    )
    .0
}
