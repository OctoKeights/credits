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
/// itself, so the one phrase still restores the wallet on every network. The apps' optional
/// wallet for other chains (`xcr-ui`'s `xcr-multichain`) also starts from the master seed, but
/// through BIP-32 / SLIP-0010 (HMAC-SHA512 under "Bitcoin seed" / "ed25519 seed"), a different
/// function from the tagged SHA-256 here, so neither set of keys can be derived from the other.
pub fn network_seed(master_seed: &[u8; 32], network: NetworkProfile) -> [u8; 32] {
    domain_hash(
        NETWORK_SEED_TAG,
        &[network.chain_id().as_bytes(), master_seed],
    )
    .0
}
