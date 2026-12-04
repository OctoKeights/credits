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

//! Release manifests for Credits nodes and apps (`xcr-release`).
//!
//! - [`release_authority`]: who may sign a release.
//! - [`desktop_update`]: the signed manifest an app checks before it installs an update.
//! - [`node_update`]: the node release manifest, its chunk tree and the staged roll-out.
//!
//! A node checks every release it downloads against these rules, and so does every app. The
//! rules are not consensus: two nodes that disagree about a release still agree about the ledger.
//! Nothing here touches the file system or the network.

pub mod desktop_update;
pub mod node_update;
pub mod release_authority;

pub use desktop_update::{
    DesktopUpdateManifest, ReleaseProtocol, UPDATE_MANIFEST_FORMAT, decode_hex_32, decode_hex_64,
    derive_hybrid_release_keypair, derive_release_signing_keypair,
};
pub use node_update::{
    BinaryChunkTree, CanaryWave, ComputeAttestedRelease, FOUNDER_RELEASE_KEY_SUNSET_EPOCHS,
    MAX_NODE_RELEASE_BINARY_BYTES, MAX_NODE_RELEASE_MANIFEST_BYTES, NODE_RELEASE_CHUNK_BYTES,
    NODE_RELEASE_MANIFEST_FORMAT, NodeBinaryArtifact, NodeReleaseManifest, PlatformTarget,
    REPRODUCIBLE_BUILD_SUPERMAJORITY_BPS, ReproducibleBuildAttestation, chunk_leaf_hash,
    verify_binary_chunk, verify_release_authority_at_epoch,
};
pub use release_authority::{
    MAX_RELEASE_POLICY_THRESHOLD, OFFICIAL_RELEASE_AUTHORITY_KEY_HEX,
    OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX, ReleaseAuthority,
};
