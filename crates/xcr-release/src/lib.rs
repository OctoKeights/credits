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
//! - [`release_succession`]: how a release policy hands over to a replacement it signed.
//! - [`release_handover`]: how releases pass from the keyholders to the network.
//! - [`build_hash`]: a release file's SHA-256 as built, before any Authenticode signature, which
//!   independent builders reproduce and sign (`docs/REPRODUCIBLE_BUILDS.md`).
//! - [`archive_manifest`]: the signed list of a release's download archives, which the install
//!   scripts check (through the `xcr-release-verify` program) before they unpack anything.
//! - [`desktop_update`]: the signed manifest an app checks before it installs an update.
//! - [`node_update`]: the node release manifest, its chunk tree and the staged roll-out.
//!
//! A node checks every release it downloads against these rules, and so does every app. The
//! rules are not consensus: two nodes that disagree about a release still agree about the ledger.
//! Nothing in the library touches the file system or the network; the `xcr-release-verify`
//! program reads its files and hands the bytes to [`archive_manifest`].

pub mod archive_manifest;
pub mod build_hash;
pub mod desktop_update;
pub mod node_update;
pub mod release_authority;
pub mod release_handover;
pub mod release_succession;

pub use archive_manifest::{
    ARCHIVE_MANIFEST_FORMAT, ArchiveCheckError, ArchiveExpectation, MAX_RELEASE_ARCHIVES,
    ReleaseArchive, ReleaseArchiveManifest,
};
pub use build_hash::{UnsignedFormError, build_sha256, unsigned_form};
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
pub use release_handover::{
    MAX_RELEASE_SIGNAL_BYTES, MAX_TRACKED_RELEASE_BUILDS, Phase2Measurement, RELEASE_SIGNAL_FORMAT,
    ReleaseAuthorityPhase, ReleaseBuildSignal, ReleaseHandoverRules, ReleaseSignalTally,
    SealedComputeWindow, SignalRefused,
};
pub use release_succession::{
    MAX_RELEASE_POLICY_CHAIN, MAX_RELEASE_POLICY_ROTATION_BYTES, MIN_RELEASE_POLICY_THRESHOLD,
    RELEASE_POLICY_ROTATION_FORMAT, ReleaseAuthorityChain, ReleasePolicyRotation, RotationRefused,
};
