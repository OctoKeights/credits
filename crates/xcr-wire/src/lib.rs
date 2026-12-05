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

//! Every message Credits nodes and wallets exchange, byte for byte (`xcr-wire`).
//!
//! This crate is part of the rules layer (`docs/UPGRADES.md` §10): a node that encodes or
//! decodes one of these messages differently can no longer talk to the rest of the network, so a
//! change here is a network upgrade. The bytes of every message are pinned by
//! `tests/vectors/{rpc_wire,p2p_wire}.txt`.
//!
//! It holds formats only. Sockets, the encrypted transport, the DHT and the RPC client that
//! send these messages live in `xcr-net`, which re-exports everything here under its old paths.

#![forbid(unsafe_code)]
// `wire_table!` takes one step per message; the request table has over a hundred.
#![recursion_limit = "512"]

pub mod frame;
pub mod p2p;
pub mod peer;
mod release_probe;
#[cfg(any(test, feature = "release-suite"))]
mod release_suite;
pub mod rpc;
pub mod rpc_family_guardian;
pub mod rpc_key_rotation;
pub mod rpc_node_update;
pub mod rpc_vault_and_legacy;
#[cfg(any(test, feature = "release-suite"))]
mod wire_test_kit;

#[cfg(feature = "release-suite")]
pub use release_suite::check_pinned_messages;

pub use release_probe::release_probe;

pub use frame::{ChannelTag, RelayReceipt, WIRE_MAGIC, WIRE_VERSION, WireFrame};

/// Largest packet that may be sent at all (fragmented when above one datagram). Sized for the
/// largest finality commit: a quorum certificate of hybrid votes (about 51 KB) carrying a k-of-n
/// multisig spend (up to about 43 KB, `docs/QUANTUM_READINESS.md` item 10). Message limits here
/// are checked against it, so it is part of the wire format; the transport in `xcr-net` enforces
/// it.
pub const MAX_FRAGMENTED_PACKET_BYTES: usize = 128 * 1024;
