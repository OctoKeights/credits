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

//! Layer-1 contract rules (`xcr-contracts`).
//!
//! What every node must agree on about a contract operation, and nothing else: its types, the
//! exact bytes that are signed, how a signature is checked, and the arithmetic of its limits.
//! Validators and wallets both build on this crate, so a wallet signs exactly what a node
//! verifies.
//!
//! The crate cannot reach the operating system. It depends only on `xcr-types`, `xcr-crypto`
//! and `xcr-codec`, and `tests/firewall.rs` fails the build if any source file here names a
//! file, socket, process, thread, environment, clock or randomness API. Time and randomness
//! reach these functions as arguments.
//!
//! Every digest here is pinned byte for byte by `xcr-sdk/tests/signing_digest_vectors.rs`.
//! Changing one is a protocol change that every node must adopt together.
//!
//! Every digest that is signed, and every id that is signed in place of a digest, takes the
//! network's [`xcr_types::ChainDomain`] first and hashes it in (`xcr_crypto::chain_domain_hash`):
//! a signature made for one network, or for an earlier run of the same network, verifies on no
//! other. There is no way to compute one of them without a network.

pub mod cancel_copilot;
pub mod cancellable_sends;
pub mod checks;
pub mod credscript;
pub mod deeds_and_endorsements;
pub mod free_transfers;
pub mod group_pledges;
pub mod guardian_keys;
pub mod held_payments_and_drops;
pub mod htlc_offers;
pub mod key_rotation;
pub mod keys;
pub mod lanes_and_bundles;
pub mod legacy_and_vault;
pub mod limited_keys;
pub mod liquidity_pools;
pub mod metered_checks;
pub mod milestone_pledges;
pub mod offline_allowance;
pub mod onchain_names;
pub mod order_book;
pub mod paychan;
pub mod pocket_registration;
pub mod polls_and_deposit_filter;
pub mod price_feeds;
pub mod restricted_keys;
pub mod tokens;
pub mod wire;

mod release_probe;
pub use release_probe::release_probe;

/// The network the contract unit tests sign for.
#[cfg(test)]
pub(crate) const TEST_CHAIN: xcr_types::ChainDomain =
    xcr_types::ChainDomain::new("xcr-contracts-test", xcr_types::Hash32([0x3c; 32]));
