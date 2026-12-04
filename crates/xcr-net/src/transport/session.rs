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

//! Per-peer session state: the packet number and whether the peer is authenticated or protected.

use std::time::Instant;

pub(crate) struct PeerSession {
    pub(super) next_1rtt_seq: u64,
    pub(super) established: bool,
    /// Never evicted to make room for another peer: a long-standing peer the node keeps as an
    /// anchor ([`super::UdpQuicEndpoint::set_peer_protected`]).
    pub(super) protected: bool,
    pub(super) last_active: Instant,
    /// The return-routability cookie this peer handed us, and when: echoed in every fragment we
    /// send it, and readable through [`super::UdpQuicEndpoint::peer_cookie`].
    pub(super) send_cookie: Option<([u8; 8], Instant)>,
    /// When we last asked this peer for a cookie, so a dialler can't flood it with requests.
    pub(super) cookie_requested: Option<Instant>,
}

impl PeerSession {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            next_1rtt_seq: 0,
            established: false,
            protected: false,
            last_active: now,
            send_cookie: None,
            cookie_requested: None,
        }
    }
}
