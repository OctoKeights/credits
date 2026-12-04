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

//! The `XQ02` packet header and its encoding.

use crate::WireFrame;
use crate::transport::{FLAG_DATAGRAM_1RTT, HEADER_LEN, QUIC_UDP_MAGIC};

#[inline]
pub(crate) fn write_quic_header(out: &mut Vec<u8>, connection_id: u64, packet_number: u64) {
    out.extend_from_slice(&QUIC_UDP_MAGIC);
    out.push(FLAG_DATAGRAM_1RTT);
    out.extend_from_slice(&connection_id.to_le_bytes());
    out.extend_from_slice(&packet_number.to_le_bytes());
}

/// Decoded UDP transport packet: one frame behind the `XQ02` header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuicPacket {
    pub connection_id: u64,
    pub packet_number: u64,
    pub frame: WireFrame,
}

impl QuicPacket {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + 18 + self.frame.payload.len());
        write_quic_header(&mut out, self.connection_id, self.packet_number);
        WireFrame::encode_raw_into(self.frame.channel, &self.frame.payload, &mut out);
        out
    }

    /// Parses one packet. Any packet type but the 1-RTT datagram (the retired reliable,
    /// acknowledgement-only and selective-ACK types among them) is refused.
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < HEADER_LEN || raw[0..4] != QUIC_UDP_MAGIC || raw[4] != FLAG_DATAGRAM_1RTT {
            return None;
        }
        Some(Self {
            connection_id: u64::from_le_bytes(raw[5..13].try_into().ok()?),
            packet_number: u64::from_le_bytes(raw[13..21].try_into().ok()?),
            frame: WireFrame::decode(&raw[HEADER_LEN..])?,
        })
    }
}
