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

//! The two responses whose layout is not a plain list of fields: network telemetry, whose last
//! field older nodes do not send, and the peer list, which is cut to its maximum when sent.

use super::NodeRpcResponse;
use super::wire::MAX_PEERS_IN_REPLY;
use xcr_contracts::wire::{Addr, Amt, Codec, Epoch, Hash, U16, U32, U64};

const TELEMETRY_TAG: u8 = 11;
const PEERS_TAG: u8 = 100;

pub(crate) fn response_size_hint(resp: &NodeRpcResponse) -> usize {
    match resp {
        NodeRpcResponse::NetworkTelemetry { .. } => 109,
        NodeRpcResponse::Peers { peers } => 3 + 19 * peers.len(),
        _ => 0,
    }
}

pub(crate) fn encode_response(resp: &NodeRpcResponse, out: &mut Vec<u8>) {
    match resp {
        NodeRpcResponse::NetworkTelemetry {
            epoch,
            circulating_supply,
            total_burned,
            finalized_tx_count,
            state_root,
            validator_address,
            connected_peers,
            active_miners,
            peers_seen_24h,
        } => {
            out.push(TELEMETRY_TAG);
            Epoch.put(epoch, out);
            Amt.put(circulating_supply, out);
            Amt.put(total_burned, out);
            U64.put(finalized_tx_count, out);
            Hash.put(state_root, out);
            Addr.put(validator_address, out);
            U32.put(connected_peers, out);
            U32.put(active_miners, out);
            U32.put(peers_seen_24h, out);
        }
        NodeRpcResponse::Peers { peers } => {
            out.push(PEERS_TAG);
            let n = peers.len().min(MAX_PEERS_IN_REPLY);
            U16.put(&(n as u16), out);
            for peer in &peers[..n] {
                crate::peer::encode_socket_addr(peer, out);
            }
        }
        _ => {}
    }
}

pub(crate) fn decode_response(tag: u8, bytes: &[u8]) -> Option<NodeRpcResponse> {
    let mut pos = 1usize;
    let pos = &mut pos;
    let response = match tag {
        TELEMETRY_TAG => {
            let epoch = Epoch.take(bytes, pos)?;
            let circulating_supply = Amt.take(bytes, pos)?;
            let total_burned = Amt.take(bytes, pos)?;
            let finalized_tx_count = U64.take(bytes, pos)?;
            let state_root = Hash.take(bytes, pos)?;
            let validator_address = Addr.take(bytes, pos)?;
            let connected_peers = U32.take(bytes, pos)?;
            let active_miners = U32.take(bytes, pos)?;
            // Added later: absent from older nodes' replies.
            let peers_seen_24h = if *pos == bytes.len() {
                connected_peers
            } else {
                U32.take(bytes, pos)?
            };
            NodeRpcResponse::NetworkTelemetry {
                epoch,
                circulating_supply,
                total_burned,
                finalized_tx_count,
                state_root,
                validator_address,
                connected_peers,
                active_miners,
                peers_seen_24h,
            }
        }
        PEERS_TAG => {
            let n = U16.take(bytes, pos)? as usize;
            if n > MAX_PEERS_IN_REPLY {
                return None;
            }
            let mut peers = Vec::with_capacity(n);
            for _ in 0..n {
                peers.push(crate::peer::decode_socket_addr(bytes, pos)?);
            }
            NodeRpcResponse::Peers { peers }
        }
        _ => return None,
    };
    (*pos == bytes.len()).then_some(response)
}
