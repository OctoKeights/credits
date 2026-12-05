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

//! Wallet library (`xcr-wallet`) speaking `NodeRpcRequest` over UDP: what the desktop and
//! mobile apps, the gateway and `xcr-cli` all use to hold a wallet and talk to a node.
//!
//! Manages local sovereign seed files, syncs account nonces from a running `xcr-node daemon`,
//! generates compact **672-byte 64-bit Logarithmic Bulletproofs (`BulletproofRange64`)**, and
//! submits 1-RTT `FastTransfer` payments.

pub mod backup;
pub mod bitcoin_swaps;
pub mod cancellable;
pub mod cash_links;
pub mod co_pilot;
pub mod cold_signing;
pub mod community;
pub mod copilot_chain;
pub mod deeds_and_endorsements;
pub mod deeds_and_polls;
pub mod deposit_filter;
pub mod duress_pin;
pub mod escrow;
pub mod estate_seal;
pub mod family;
pub mod group_tabs;
pub mod guardian;
pub mod held_payments_and_drops;
mod helpers;
pub mod invoices_and_vouchers;
pub mod key_change;
pub mod lanes_and_bundles;
pub mod merchant;
pub mod metered_checks;
pub mod milestone_pledges;
pub mod multisig_accounts;
pub mod names;
pub mod node_rpc;
pub mod offline;
pub mod ownership_panel;
pub mod payments;
pub mod payouts_and_subscriptions;
pub mod pools_and_prices;
pub mod pq_wallet;
pub mod presigned_and_restricted;
pub mod private_default;
pub mod safe_send;
pub mod script_vaults_and_tokens;
pub mod silent_sos;
pub mod stealth;
pub mod swaps;
pub mod trading;
pub mod transfers;
pub mod vault_and_legacy_cli;
pub mod wallet_file;
pub mod wallet_safety;

mod release_probe;
pub use release_probe::release_probe;

/// Compile-time source corpus of `xcr-wallet` modules whose text is shown in Desktop and
/// Mobile UIs, allowing `xcr-ui` font-glyph tests to verify glyph coverage across repositories
/// without relative `../../` file paths. `const` emits zero bytes into release binaries.
#[doc(hidden)]
pub const CLI_UI_MESSAGE_SOURCES: &[(&str, &str)] = &[
    ("community.rs", include_str!("community.rs")),
    ("cancellable.rs", include_str!("cancellable.rs")),
    ("offline.rs", include_str!("offline.rs")),
    ("offline/view.rs", include_str!("offline/view.rs")),
    ("offline/book.rs", include_str!("offline/book.rs")),
    ("offline/actions.rs", include_str!("offline/actions.rs")),
    ("offline/payments.rs", include_str!("offline/payments.rs")),
    ("offline/network.rs", include_str!("offline/network.rs")),
    ("offline/relay.rs", include_str!("offline/relay.rs")),
    ("wallet_safety.rs", include_str!("wallet_safety.rs")),
    ("merchant.rs", include_str!("merchant.rs")),
    ("merchant/actions.rs", include_str!("merchant/actions.rs")),
    ("merchant/files.rs", include_str!("merchant/files.rs")),
    ("merchant/paying.rs", include_str!("merchant/paying.rs")),
    ("merchant/shop.rs", include_str!("merchant/shop.rs")),
    ("merchant/reserves.rs", include_str!("merchant/reserves.rs")),
    ("group_tabs.rs", include_str!("group_tabs.rs")),
    ("silent_sos.rs", include_str!("silent_sos.rs")),
    ("private_default.rs", include_str!("private_default.rs")),
    ("cold_signing.rs", include_str!("cold_signing.rs")),
    (
        "cold_signing/claims.rs",
        include_str!("cold_signing/claims.rs"),
    ),
    ("key_change.rs", include_str!("key_change.rs")),
];

pub use backup::*;
pub use bitcoin_swaps::*;
pub use cold_signing::*;
pub use deeds_and_polls::*;
pub use escrow::*;
pub use held_payments_and_drops::*;
pub use invoices_and_vouchers::*;
pub use lanes_and_bundles::*;
pub use metered_checks::*;
pub use milestone_pledges::*;
pub use multisig_accounts::*;
pub use names::*;
pub use node_rpc::*;
pub use payouts_and_subscriptions::*;
pub use pools_and_prices::*;
pub use presigned_and_restricted::*;
pub use safe_send::*;
pub use script_vaults_and_tokens::*;
pub use stealth::*;
pub use trading::*;
pub use transfers::*;
pub use wallet_file::*;
