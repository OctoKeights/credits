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

//! Core deterministic types, fixed-point `XCR` arithmetic, `Pocket & Vault` state
//! machines, 4-dot `CredchipStatus`, and phased monetary primitives for Credits (`XCR`).
//!
//! Layer 1 deliberately omits any `freeze` or `blacklist` fields on accounts so bearer
//! sovereignty is enforced structurally at the type level.

#![forbid(unsafe_code)]

use core::fmt;

include!(concat!(env!("OUT_DIR"), "/version_meta.rs"));

/// Release series version (`MAJOR.MINOR`, e.g. `"0.4"`).
pub const SEMVER_VERSION: &str = env!("XCR_SEMVER_VERSION");

/// Short 7-character lowercase Git commit SHA embedded at compile time (e.g. `"fe2b71f"`).
pub const GIT_SHORT_SHA: &str = env!("XCR_COMPUTED_GIT_SHA");

/// Canonical dot-separated artifact version (`MAJOR.MINOR.BUILD.SHA`, e.g. `"0.4.113.fe2b71f"`).
pub const FULL_VERSION: &str = env!("XCR_FULL_VERSION");

/// Official supranational-style ticker for Credits (`ISO 4217` `X`-prefix convention).
pub const TICKER: &str = "XCR";

/// Plain-text Unicode symbol fallback (`∀` — "For All", matching the Double-Bar V geometry).
pub const SYMBOL_FALLBACK: char = '∀';

/// Base integer precision: `1 Credit (XCR) = 1,000,000 bits` (6 decimal places).
pub const BITS_PER_CREDIT: u64 = 1_000_000;

/// Everyday sub-unit: `1 Chip (Centicredit) = 0.01 XCR = 10,000 bits`.
pub const BITS_PER_CHIP: u64 = 10_000;

/// Minimum protocol transfer fee (`10 bits = 0.000010 XCR`).
pub const MIN_BASE_FEE_BITS: u64 = 10;

/// How a node's refusal starts when a payment is turned away by the recipient's own deposit
/// filter, so wallets can recognise it and tell the sender plainly. Reply text only; nothing
/// on-chain depends on it.
pub const DEPOSIT_FILTER_REFUSAL: &str = "refused by the recipient's deposit filter";
/// The node's refusal when the amount is below the recipient's minimum deposit.
pub const DEPOSIT_FILTER_BELOW_MINIMUM: &str =
    "refused by the recipient's deposit filter: the amount is below their minimum deposit";
/// The node's refusal when the recipient only accepts senders they've approved.
pub const DEPOSIT_FILTER_NOT_APPROVED: &str = "refused by the recipient's deposit filter: they only accept payments from senders they've approved";

/// Worker share of transaction fees (`70%` paid immediately to active epoch workers).
pub const FEE_WORKER_SHARE_BPS: u64 = 7_000;

/// Closed-loop Security Endurance Pool share (`15%` recycled smoothly over a 1-year half-life).
pub const FEE_ENDURANCE_SHARE_BPS: u64 = 1_500;

/// Exponential per-epoch drip divisor for `SecurityEndurancePool` (`525,600` 1-min epochs = 1 year).
pub const ENDURANCE_EPOCH_DRIP_DIVISOR: u64 = 525_600;

mod accounts;
mod amount;
mod chain_domain;
mod commitment;
mod fees;
mod hex;
mod ids;
mod legacy_policy;
mod transactions;

pub use accounts::*;
pub use amount::*;
pub use chain_domain::*;
pub use commitment::*;
pub use fees::*;
pub use hex::*;
pub use ids::*;
pub use legacy_policy::*;
pub use transactions::*;

#[cfg(test)]
mod tests;

mod release_probe;

pub use release_probe::release_probe;
