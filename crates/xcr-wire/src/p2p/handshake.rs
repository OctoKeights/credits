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

//! The unencrypted handshake packets that open a session, and their bytes.

use super::*;

/// Unencrypted outer control packets carried on `ChannelTag::P2pHandshake`.
///
/// The four handshake flights (`xcr_crypto::aead`, handshake version 2) each have a tag of
/// their own. Tags `1` and `2` were the two flights of handshake version 1, and tag `4` was
/// flight 1 without a return-routability cookie; they are retired and never parsed, so a peer
/// that still sends them gets no answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum P2pHandshakePacket {
    /// Flight 1: the initiator's network and fresh keys, behind the 8-byte return-routability
    /// cookie the responder's transport handed this source address (`XQR1`). The responder
    /// checks the cookie before it spends any key-exchange work on the flight.
    Init {
        cookie: [u8; 8],
        init: HandshakeInit,
    },
    /// Flight 2: the responder's fresh key and ML-KEM ciphertext.
    Resp(HandshakeResp),
    /// Flight 3: the initiator's hybrid identity proof.
    InitiatorAuth(HandshakeAuth),
    /// Flight 4: the responder's hybrid identity proof.
    ResponderAuth(HandshakeAuth),
    /// Simultaneous outbound NAT pinhole opener sent prior to `Init`.
    HolePunchProbe { sender: Address },
}

impl P2pHandshakePacket {
    /// Tags of retired flights, which are never parsed or sent again: version 1's two flights
    /// and flight 1 without a cookie.
    pub const RETIRED_TAGS: [u8; 3] = [1, 2, 4];

    pub fn encode(&self) -> Vec<u8> {
        let (tag, raw) = match self {
            Self::HolePunchProbe { sender } => (3, sender.as_bytes().to_vec()),
            Self::Init { cookie, init } => (8, [&cookie[..], &init.to_bytes()].concat()),
            Self::Resp(resp) => (5, resp.to_bytes()),
            Self::InitiatorAuth(auth) => (6, auth.to_bytes()),
            Self::ResponderAuth(auth) => (7, auth.to_bytes()),
        };
        let mut out = Vec::with_capacity(1 + raw.len());
        out.push(tag);
        out.extend_from_slice(&raw);
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let &tag = bytes.first()?;
        let body = &bytes[1..];
        match tag {
            3 if body.len() == 32 => Some(Self::HolePunchProbe {
                sender: Address::from_bytes(body.try_into().ok()?),
            }),
            8 if body.len() > 8 => Some(Self::Init {
                cookie: body[..8].try_into().ok()?,
                init: HandshakeInit::from_bytes(&body[8..])?,
            }),
            5 => Some(Self::Resp(HandshakeResp::from_bytes(body)?)),
            6 => Some(Self::InitiatorAuth(HandshakeAuth::from_bytes(body)?)),
            7 => Some(Self::ResponderAuth(HandshakeAuth::from_bytes(body)?)),
            _ => None,
        }
    }
}
