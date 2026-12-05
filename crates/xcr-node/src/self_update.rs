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

//! **P2P Merkle-Swarm Node Self-Updater (`NodeSwarmUpdater`)** with **`1% -> 10% -> 100%` Canary
//! Health Waves**, **Pre-Flight `--self-check` Verification**, **Boot-Health Watchdog Rollback**,
//! and **Testnet `PRACTICE_NETWORK_RUN` Auto-Migration**.
//!
//! Designed for `100,000+` everyday home & server operators:
//! 1. **Zero GitHub / CDN Single Point of Failure:** Releases propagate as post-quantum signed
//!    [`NodeReleaseManifest`]s over P2P (`AnnounceNodeRelease`) and `32 KiB` Merkle-verified
//!    chunks (`RequestReleaseChunk` / `ReleaseChunkData`). A node relays verified chunks to
//!    neighbors even before its own download finishes (pipelined BitTorrent swarm).
//! 2. **Consensus Sovereignty:** Installing a binary never changes consensus rules on its own;
//!    protocol rules still activate strictly via `RuleSchedule` (`>= 85%` compute signalling +
//!    grace period, `docs/UPGRADES.md` §3).
//! 3. **Safe Fleet Rollouts:** Deterministic per-node rollout slots (`1%` canary -> `9%` early ->
//!    `90%` smooth wave) prevent simultaneous network-wide reboots and halt rollouts if epoch
//!    sealing stalls.
//! 4. **Pre-Flight + Watchdog Rollback:** Every staged binary must pass `<bin> --self-check` in a
//!    subprocess before swapping `<exe>` -> `<exe>.prev`, and `update_boot_guard.txt` reverts to
//!    `<exe>.prev` automatically if the new binary crashes twice before reaching a healthy mesh loop.
//! 5. **Who May Publish (`docs/UPGRADES.md` §11):** the release keys decide when an update can
//!    be sent. There is no second phase. While the compute vote is too small or too concentrated
//!    to mean a network, the keys and the shadow run are enough and compute cannot veto. Once
//!    the window is full and no author holds more than 15%, a node installs only after 85% have
//!    signalled for a real rebuild and the grace period has passed (`handover`, `shadow`).

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_consensus::{NetworkProfile, RuleSchedule, SignalledDeploymentStatus};
use xcr_crypto::{Keypair, Scalar, SignatureScheme};
use xcr_net::{NodeUpdateStatusWire, P2pMessage, SeedNodeReleaseChunkWire};
use xcr_ponc::{ComputeShare, PoncVmConfig};
use xcr_release::{
    BinaryChunkTree, CanaryWave, NODE_RELEASE_CHUNK_BYTES, NodeBinaryArtifact, NodeReleaseManifest,
    PlatformTarget, ReleaseAuthority, ReleaseAuthorityChain, ReleaseAuthorityPhase,
    ReleaseHandoverRules, ReleaseSignalTally, SealedComputeWindow, verify_binary_chunk,
};
use xcr_types::{Address, Amount, EpochId, Hash32};
use xcr_zk::BulletproofRange64;

/// Max concurrent `32 KiB` chunks requested in flight across P2P peers (`3 * 33 KiB = 99 KiB`),
/// sized below Linux's default `net.core.rmem_default = 212992` (`~106 KiB` after `sk_buff`
/// accounting) so pipelined chunk bursts never tail-drop in kernel UDP receive buffers.
const MAX_IN_FLIGHT_SWARM_CHUNKS: usize = 3;
/// Retry a chunk from a different peer if unanswered after `600ms`.
const CHUNK_REQUEST_TIMEOUT: Duration = Duration::from_millis(600);
/// Boot-health marker written right before swapping `<exe>` and cleared once `READY` is reached.
const BOOT_GUARD_FILE: &str = "update_boot_guard.txt";

mod binary_swap;
mod component_probes;
pub mod constitution;
mod handover;
pub mod health;
mod https_fallback;
mod release_suite;
mod rollout;
mod safeguards;
mod self_check;
mod settings;
pub mod shadow;
mod swarm;
mod swarm_chunks;
mod trial;

pub use binary_swap::*;
pub use handover::is_release_side_document;
pub use release_suite::run_release_suite;
pub use self_check::*;
pub use settings::*;
pub use swarm::*;

#[cfg(test)]
mod notice_tests;
#[cfg(test)]
mod release_authority_attack_tests;
#[cfg(test)]
mod tests;
