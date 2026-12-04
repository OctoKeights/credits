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

//! The two messages whose layout is not a plain list of fields: `Hello`, which later releases
//! may make longer, and `GenesisSeal`, which carries a field that must be zero.

use xcr_contracts::wire::{Amt, Codec, Hash, U16, U64};

use super::fields::SealShares;
use super::*;

const HELLO_TAG: u8 = 26;
const GENESIS_SEAL_TAG: u8 = 44;

pub(super) fn special_size_hint(message: &P2pMessage) -> usize {
    match message {
        P2pMessage::Hello { .. } => 1 + 32 + 2 + 2 + 8 + 8,
        P2pMessage::GenesisSeal { shares, .. } => 1 + 8 + 8 + SealShares.len(shares),
        _ => 0,
    }
}

pub(super) fn encode_special(message: &P2pMessage, out: &mut Vec<u8>) {
    match message {
        P2pMessage::Hello {
            chain_id_hash,
            protocol_version,
            max_known_version,
            build_number,
            feature_bits,
        } => {
            out.push(HELLO_TAG);
            Hash.put(chain_id_hash, out);
            U16.put(protocol_version, out);
            U16.put(max_known_version, out);
            U64.put(build_number, out);
            U64.put(feature_bits, out);
        }
        // The layout of a seal's contents, with the fees an Epoch 0 seal cannot settle.
        P2pMessage::GenesisSeal { time_unix, shares } => {
            out.push(GENESIS_SEAL_TAG);
            U64.put(time_unix, out);
            Amt.put(&Amount::ZERO, out);
            SealShares.put(shares, out);
        }
        _ => unreachable!("only Hello and GenesisSeal are written by hand"),
    }
}

/// `bytes` starts at the tag and runs to the end of the packet.
pub(super) fn decode_special(tag: u8, bytes: &[u8]) -> Option<P2pMessage> {
    let pos = &mut 1usize;
    match tag {
        // Fields a later release appends are ignored (see `P2pMessage::Hello`).
        HELLO_TAG => Some(P2pMessage::Hello {
            chain_id_hash: Hash.take(bytes, pos)?,
            protocol_version: U16.take(bytes, pos)?,
            max_known_version: U16.take(bytes, pos)?,
            build_number: U64.take(bytes, pos)?,
            feature_bits: U64.take(bytes, pos)?,
        }),
        GENESIS_SEAL_TAG => {
            let time_unix = U64.take(bytes, pos)?;
            let settled_fees = Amt.take(bytes, pos)?;
            let shares = SealShares.take(bytes, pos)?;
            (settled_fees.is_zero() && *pos == bytes.len())
                .then_some(P2pMessage::GenesisSeal { time_unix, shares })
        }
        _ => None,
    }
}
