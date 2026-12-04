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

//! Local secrets of a Credits node or wallet (`xcr-secrets`).
//!
//! - [`zeroizing_seed`]: a 32-byte secret wiped from memory on drop.
//! - [`passphrase`]: a wallet passphrase wiped from memory on drop.
//! - [`seed_version`]: making a master seed, and telling a current one from a guessable old one.
//! - [`network_seed`]: the seed used on one network, derived from the master seed.
//! - [`admin_cookie`]: the token that lets the local operator control a running node.
//!
//! Both the node and the wallet SDK need these, so they live below both.

pub mod admin_cookie;
pub mod network_seed;
pub mod passphrase;
pub mod seed_version;
pub mod zeroizing_seed;

pub use admin_cookie::{
    ADMIN_COOKIE_ENV, ADMIN_COOKIE_FILE, load_or_create_admin_token, read_admin_token,
    register_local_admin_token, resolve_admin_token_for_node, set_explicit_admin_cookie_path,
};
pub use network_seed::{NETWORK_SEED_TAG, network_seed};
pub use passphrase::ZeroizingPassphrase;
pub use seed_version::{MOVE_TO_NEW_WALLET_MEMO, SEED_MARK, is_current_seed, new_master_seed};
pub use zeroizing_seed::ZeroizingSeed;
