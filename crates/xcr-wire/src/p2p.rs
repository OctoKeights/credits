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

//! Stage-1 **Encrypted P2P Mesh Wire Protocol (`P2pHandshakePacket`, `SyncItem` & `P2pMessage`)**.
//!
//! Carries Kademlia DHT peer exchange, STUN external address reflection, UDP hole-punching
//! rendezvous signals, continuous multi-epoch PoNC Share-DAG gossip, certified epoch seals,
//! 1-RTT distributed validator quorum votes, finality broadcasts, and **`<= 1,200-byte` MTU-safe
//! paged WAN state sync (`SyncChunkRequest` / `SyncChunkResponse`)** inside AEAD `SessionCipher`s.

use std::net::SocketAddr;

use xcr_consensus::{
    BITCOIN_HEADER_BYTES, HandoverCertificate, HandoverSignature, HandoverVote, InclusionProof,
    MAX_GENESIS_CHAIN_HEADERS, MIN_GENESIS_CHAIN_HEADERS, QuorumCertificate, SealCertificate,
    SealProposal, SealVote,
};
use xcr_crypto::{
    HandshakeAuth, HandshakeInit, HandshakeResp, HybridKeyBundle, PublicKey,
    STEALTH_META_ADDRESS_BYTES,
};
use xcr_ponc::{ComputeShare, WorkProof};
use xcr_types::{Address, Amount, EpochId, Hash32, PocketState, Transaction, TransactionKind};

use crate::peer::{PeerDescriptor, decode_socket_addr, encode_socket_addr};

mod fields;
mod handshake;
mod message;
mod message_special;
mod message_table;
mod seal_limits;
mod sync_item;
mod sync_item_table;
mod wire;
#[cfg(any(test, feature = "release-suite"))]
mod wire_tests;

#[cfg(any(test, feature = "release-suite"))]
#[allow(dead_code)]
pub(crate) fn check_pinned_vectors() -> Result<usize, String> {
    wire_tests::check_pinned_vectors()
}

pub(crate) use fields::BtcHeaders;
pub use handshake::*;
pub use message::*;
pub use seal_limits::*;
pub use sync_item::*;
pub use wire::*;

#[cfg(test)]
mod tests;
