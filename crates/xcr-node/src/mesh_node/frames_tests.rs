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

//! Tests for [`super::frames`]: a packet no session opens never costs a peer its session and
//! never makes a node send to an address it does not know.

use super::frames::should_rehandshake;
use super::*;

/// A spoofed packet carries any source address: the node answers it only toward a peer it
/// knows, whose session has gone silent, and not twice within [`REHANDSHAKE_EVERY`].
#[test]
fn an_unreadable_packet_prompts_a_handshake_only_toward_a_known_silent_peer() {
    let now = Instant::now();
    let long_ago = now - REHANDSHAKE_SILENCE - REHANDSHAKE_EVERY;
    let just_now = now - Duration::from_millis(100);

    // A peer that kept a session this node lost (a restart), known from before: handshake.
    assert!(should_rehandshake(now, 64, true, None, None));
    // Its session went silent long ago: handshake again.
    assert!(should_rehandshake(now, 64, true, Some(long_ago), None));

    // An address the node does not know: nothing is sent, whatever the packet.
    assert!(!should_rehandshake(now, 1_200, false, None, None));
    // A live session: a packet it cannot open is someone else's, and changes nothing.
    assert!(!should_rehandshake(now, 64, true, Some(just_now), None));
    // At most one handshake per address per REHANDSHAKE_EVERY.
    assert!(!should_rehandshake(now, 64, true, None, Some(just_now)));
    assert!(should_rehandshake(now, 64, true, None, Some(long_ago)));
    // Too short to be an encrypted frame.
    assert!(!should_rehandshake(now, 23, true, None, None));
}
