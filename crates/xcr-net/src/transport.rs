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

//! Real OS `std::net::UdpSocket` datagram transport (`XQ02`).
//!
//! Every packet is one `XCR1` [`WireFrame`](crate::WireFrame) behind a small header (magic,
//! packet type, connection id, packet number). There is one packet type, the 1-RTT datagram:
//! delivery is best effort and whatever must arrive is retried above the transport (gossip
//! acknowledgements, sync cursors, RPC retries), inside the session's AEAD where a peer has one.
//! A packet larger than one datagram ([`MAX_DATAGRAM_BYTES`]) is split into fragments.
//!
//! The transport once also had reliable frames with acknowledgements and selective ACKs. Nothing
//! sent them, while every node still answered them, so they are gone and their packet types no
//! longer parse (`XQ01` is retired).

use std::time::Duration;

mod endpoint;
mod fragments;
mod packet;
mod retry_cookie;
mod session;

pub use endpoint::*;
pub use fragments::*;
pub use packet::*;
pub use retry_cookie::*;

/// 4-byte transport header magic (`"XQ02"`). `"XQ01"`, the header with acknowledgement fields,
/// is retired.
pub const QUIC_UDP_MAGIC: [u8; 4] = *b"XQ02";

/// The one packet type: an unacknowledged 1-RTT datagram carrying one frame.
const FLAG_DATAGRAM_1RTT: u8 = 0x01;

const HEADER_LEN: usize = 21; // 4 magic + 1 packet type + 8 conn_id + 8 pkt_num

/// Maximum peer sessions tracked concurrently by [`UdpQuicEndpoint`] before the oldest idle one
/// is evicted (an unauthenticated one first).
pub const MAX_TRACKED_PEERS: usize = 4_096;

/// Rotation window (`60s`) for [`StatelessCookieGuard`] return-routability secrets.
pub const COOKIE_ROTATION_WINDOW: Duration = Duration::from_secs(60);

#[cfg(test)]
mod tests;
