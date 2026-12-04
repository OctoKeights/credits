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

//! Size limits of the fields RPC messages are built from.

use xcr_crypto::HYBRID_SIGNATURE_WITH_KEY_BYTES;

/// Largest quantum-safe pool transaction carried by RPC (a 53 KB proof plus notes and a
/// deposit signature fit comfortably).
pub const MAX_PQ_POOL_TX_BYTES: usize = 100 * 1024;
/// [`crate::rpc::NodeRpcResponse::PoolSpendStatus`] states: the node has never heard of the spend.
pub const POOL_SPEND_UNKNOWN: u8 = 0;
/// The committee is voting on it; it is not final yet.
pub const POOL_SPEND_VOTING: u8 = 1;
/// A quorum certified it: it is final, and the next seal places its outputs in the note tree.
pub const POOL_SPEND_FINAL: u8 = 2;
/// A seal applied it: its outputs are in the note tree and can be spent.
pub const POOL_SPEND_SETTLED: u8 = 3;
/// Its sender also signed a conflicting spend of the same note; it waits for a certificate.
pub const POOL_SPEND_FROZEN: u8 = 4;
/// It was refused, or a seal listed it and it failed its checks there.
pub const POOL_SPEND_REFUSED: u8 = 5;

/// Notes per `PqPoolNotes` page (about 1.6 KB each, so a page stays near 40 KB).
pub const PQ_POOL_NOTES_PER_PAGE: usize = 64;
/// Most bytes of notes in one page (a note is about 1.2 KB). Pages are fragmented by the
/// transport, which carries up to 128 KiB.
pub const PQ_POOL_PAGE_BYTES: usize = 96 * 1024;
/// Largest encrypted note on the wire.
pub const MAX_PQ_NOTE_WIRE_BYTES: usize = 4096;
/// Most nullifiers per `CheckPqNullifiers` query.
pub const MAX_PQ_NULLIFIER_QUERY: usize = 64;
/// Most limited keys per `GetLimitedKeyStates` query.
pub const MAX_LIMITED_KEY_QUERY: usize = 64;
/// Most pending cancellable sends in one `CancellableSends` reply.
pub const MAX_CANCELLABLE_SENDS_REPLY: usize = 64;
/// Most milestone pledges in one `MilestonePledgeList` reply.
pub const MAX_MILESTONE_PLEDGE_LIST: usize = 64;
/// Most peers one [`NodeRpcResponse::Peers`] carries: enough for a wallet's introductions, small
/// enough for one datagram.
pub const MAX_PEERS_IN_REPLY: usize = 32;
/// Largest encoded limited-key grant: 230 bytes of fields plus the owner's signature, which is
/// up to 5,359 bytes for a hybrid account. (This was 360, which only fit Schnorr owners, so
/// every spend or revoke of a key issued by a hybrid wallet was refused as malformed.)
pub const MAX_LIMITED_KEY_GRANT_BYTES: usize = 230 + HYBRID_SIGNATURE_WITH_KEY_BYTES;
