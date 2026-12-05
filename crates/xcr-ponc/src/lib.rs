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

#![forbid(unsafe_code)]
//! Fair-Launch **Proof of Network Compute (PoNC)** & **Protocol-Native Share-DAG**.
//!
//! - **Genesis Supply = `0.000000 XCR`** (zero premine, zero insider allocation).
//! - **CPU-First Egalitarian VM:** Memory-hard scratchpad execution tuned to consumer laptop CPUs.
//! - **Useful Server Scale-Out:** Dedicated servers earn higher weighted shares by producing
//!   verified recursive ZK epoch state proofs and serving QUIC relay traffic.
//! - **Pool-Free Rewards:** Solo nodes insert lower-difficulty shares directly into the on-chain
//!   Epoch Share-DAG and receive deterministic proportional payouts every epoch.

pub mod difficulty;
pub mod epoch_dag;
pub mod share;
pub mod vm;
pub mod weights;

use xcr_types::BITS_PER_CREDIT;

pub use difficulty::*;
pub use epoch_dag::*;
pub use share::*;
pub use vm::*;
pub use weights::*;

/// Initial Epoch 0 bootstrap issuance (`100.000000 XCR` per epoch across all Share-DAG workers).
pub const INITIAL_EPOCH_EMISSION_BITS: u64 = 100 * BITS_PER_CREDIT;

/// Perpetual tail emission: `5.000000 XCR` per epoch (2.628 M XCR a year). That is about 2.1% of
/// supply in year 10, falling slowly as supply grows (about 1% near year 60), before fee burns.
pub const TAIL_EPOCH_EMISSION_BITS: u64 = 5 * BITS_PER_CREDIT;

mod release_probe;

pub use release_probe::release_probe;

#[cfg(test)]
mod tests;
