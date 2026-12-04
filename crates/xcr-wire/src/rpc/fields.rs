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

//! Field codecs for RPC messages, beside the general ones in `xcr_contracts::wire`. The
//! codecs of the wire record structs are next to the structs, in the module of their topic.

use xcr_contracts::wire::{Addr, Bytes, Codec, SampleMode, Sampler, U8};

use super::NodeRpcRequest;
use super::wire::MAX_PQ_POOL_TX_BYTES;

/// A byte that may be at most the given value: a status or a small count.
pub(crate) struct AtMost(pub u8);
impl Codec<u8> for AtMost {
    fn put(&self, value: &u8, out: &mut Vec<u8>) {
        out.push(*value);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<u8> {
        U8.take(bytes, pos).filter(|v| *v <= self.0)
    }
    fn len(&self, _: &u8) -> usize {
        1
    }
    fn sample(&self, s: &mut Sampler) -> u8 {
        (s.next() % (u64::from(self.0) + 1)) as u8
    }
}

/// Tag of [`NodeRpcRequest::WithCookie`].
const WITH_COOKIE_TAG: u8 = 175;
/// Largest request a cookie wraps.
const MAX_COOKIE_INNER_BYTES: usize = 112 * 1024;

/// The request a cookie wraps: its encoded bytes with a `u32` length. It may be any request
/// except another `WithCookie`.
pub(crate) struct CookieInner;
impl Codec<Box<NodeRpcRequest>> for CookieInner {
    fn put(&self, value: &Box<NodeRpcRequest>, out: &mut Vec<u8>) {
        Bytes(MAX_COOKIE_INNER_BYTES).put(&value.encode(), out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Box<NodeRpcRequest>> {
        let inner = Bytes(MAX_COOKIE_INNER_BYTES).take(bytes, pos)?;
        if inner.first() == Some(&WITH_COOKIE_TAG) {
            return None;
        }
        NodeRpcRequest::decode(&inner).map(Box::new)
    }
    fn len(&self, value: &Box<NodeRpcRequest>) -> usize {
        4 + value.encoded_size_hint()
    }
    fn sample(&self, s: &mut Sampler) -> Box<NodeRpcRequest> {
        Box::new(match s.mode {
            SampleMode::Smallest => NodeRpcRequest::GetStatus,
            SampleMode::Typical => NodeRpcRequest::GetPocket {
                address: Addr.sample(s),
            },
            SampleMode::Largest => NodeRpcRequest::PqPoolTransact {
                tx_bytes: s.bytes(MAX_PQ_POOL_TX_BYTES),
            },
        })
    }
}
