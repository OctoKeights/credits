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

//! How the mesh node seals an epoch.
//!
//! Every epoch after the first is sealed only by its committee. One member proposes a seal
//! (the time the epoch closes, the contract operations it runs, the fees it settles and the
//! shares it pays); the members vote on
//! it in two steps ([`xcr_consensus::SealEngine`]); and a node applies a seal only when it holds
//! precommits for it from members with more than two thirds of the committee's weight. There is
//! no other way to close an epoch: a committee that cannot reach that quorum waits, and nobody
//! outside the committee can seal in its place.
//!
//! Epoch 0 is the exception, because no committee exists before it. It is valid by work alone:
//! a seal for it must carry shares from at least the configured number of distinct authors.
//!
//! What a member checks before it votes for a proposed seal:
//!
//! - the proposal is signed by the member whose turn it is, and names exactly these contents;
//! - every share verifies for this epoch and its seed, and pays the key its miner chose;
//! - the seal's time is not earlier than the previous seal's and, when first proposed, is close
//!   to the member's own clock;
//! - the seal credits every author the member has itself known about for a while with at least
//!   the work it knows of, so a proposer cannot leave miners out to tilt the rewards or the
//!   next committee (an author may be left out only when the seal had no room for it);
//! - the fees it settles are fees the member has itself seen paid;
//! - the member holds every contract operation the seal lists, so the committee never decides
//!   on a seal whose operations nobody can produce;
//! - the Pockets and stealth outputs the seal reserves for those operations stand on the
//!   member's own ledger exactly as the seal says, and the member has voted for no payment from
//!   those Pockets that it has not seen applied (`payment_guards`).

use super::*;
use xcr_consensus::{
    SealAction, SealCertificate, SealEngine, SealProposal, SealSafetyState, SealStep, SealTimeouts,
    SealVote, SealVoteKind, seal_proposal_message, seal_vote_message,
};
#[cfg(test)]
use xcr_net::MAX_SEAL_SHARES_WIRE_BYTES;

#[cfg(test)]
use xcr_kernel::seal::SEAL_TIME_MAX_BEHIND_SECS;
use xcr_kernel::seal::{SEAL_TIME_MAX_AHEAD_SECS, SealShares};
pub(crate) use xcr_kernel::seal::{seal_body_digest, seal_header_id};

/// Where a validator keeps what it has voted for in the epoch being sealed.
const SEAL_VOTES_FILE: &str = "seal_votes.bin";
/// The longest a validator waits before it insists that work it knows of is in a seal.
const KNOWN_WORK_GRACE_MAX: Duration = Duration::from_secs(2);
/// At Epoch 0, how long each author in turn has to seal before the next one may.
const GENESIS_TURN_STAGGER_SECS: u64 = 12;
/// Decided seals kept for peers that missed them.
const DECIDED_SEALS_KEPT: usize = 8;
/// Proposed seals a node keeps the contents of in one epoch.
const MAX_SEAL_BODIES: usize = 32;
/// Proposals a validator holds at once while it waits to see the fees they settle.
const MAX_AWAITING_FEES: usize = 16;
/// How long a node that has fallen behind asks for the seals it missed before it syncs.
const CATCH_UP_PATIENCE: Duration = Duration::from_secs(3);
/// The shortest gap between two requests to one peer for the seal this node is missing.
const CATCH_UP_REQUEST_EVERY: Duration = Duration::from_millis(500);
/// Peers a node remembers asking for a missed seal.
const CATCH_UP_ASKED_KEPT: usize = 64;
/// The shortest gap between two answers to one peer's requests for a seal.
const SEAL_REPLY_EVERY: Duration = Duration::from_millis(200);

/// The round timeouts for an epoch of length `epoch_interval`. They only matter when a round
/// fails (a proposer is offline, say): a round that goes well moves on as soon as the votes are
/// in.
fn seal_timeouts(epoch_interval: Duration) -> SealTimeouts {
    let ms = epoch_interval.as_millis().min(u128::from(u64::MAX)) as u64;
    let vote_ms = (ms / 60).clamp(150, 1_000);
    SealTimeouts {
        propose_ms: (ms / 20).clamp(400, 3_000),
        prevote_ms: vote_ms,
        precommit_ms: vote_ms,
        round_delta_ms: vote_ms / 2,
    }
}

mod catch_up;
mod driving;
mod genesis;
mod judging;
mod known_work;
mod messages;
mod own_votes;

/// The grace a seal gives gossip, for the release suite. A short epoch uses a quarter of
/// itself. A long epoch stops at the cap, so a quiet author is not credited hours late.
pub(super) fn release_known_work_grace() -> (u64, u64) {
    (
        known_work::known_work_grace(std::time::Duration::from_secs(4)).as_secs(),
        known_work::known_work_grace(std::time::Duration::from_secs(3_600)).as_secs(),
    )
}

pub(in crate::mesh_node) use judging::{SealPlace, epoch_interval_ms, header_of};
use judging::{Verdict, *};
use known_work::*;

/// The agreement on the active epoch's seal.
struct SealRound {
    engine: SealEngine,
    /// Whether this node has begun voting (its own epoch timer has run out).
    started: bool,
    bodies: BTreeMap<Hash32, SealBody>,
    /// Seals whose shares did not verify.
    rejected: BTreeSet<Hash32>,
    /// Proposals held until this node has seen the fees they settle, holds the contract
    /// operations they list, and has applied the payments their reserves count.
    awaiting_fees: Vec<SealProposal>,
    /// Proposals (round and seal) already checked and passed on to peers.
    relayed: BTreeSet<(u32, Hash32)>,
    timers: Vec<(Instant, u32, SealStep)>,
    /// While datagrams are waiting unread, a due timer is held until this instant instead of
    /// firing. The packet read happens after this pass, so firing immediately would time out a
    /// round whose votes are already in the socket (`CLAIM-NET-07`).
    timeout_hold_until: Option<Instant>,
    last_gossip: Instant,
    /// The committee's decision, held until the seal it names, and every contract operation
    /// that seal lists, has arrived.
    certificate: Option<SealCertificate>,
    /// Decided seals this node has already reported it cannot run.
    complained: BTreeSet<Hash32>,
}

/// A seal this node applied, kept for peers that missed it.
struct DecidedSeal {
    epoch: EpochId,
    seal_id: Hash32,
    body: P2pMessage,
    commit: Option<P2pMessage>,
}

/// Everything the node keeps about sealing: the vote on the active epoch's seal, the work it
/// expects that seal to credit, and the last few seals for peers that missed them.
pub(crate) struct SealAgreement {
    round: Option<SealRound>,
    known_work: KnownWork,
    /// The time carried by the last seal this node applied (0 if it has applied none).
    pub(crate) last_seal_time_unix: u64,
    decided: VecDeque<DecidedSeal>,
    behind_since: Option<Instant>,
    /// When each peer was last asked for the seal this node is missing.
    catch_up_asked: BTreeMap<SocketAddr, Instant>,
    /// Proof, checked against this node's own chain of seals, that the network has sealed an
    /// epoch this node has not: the epoch and the peer that proved it. A node syncs the whole
    /// state only with such proof (a share from a later epoch proves nothing).
    proven_behind: Option<(EpochId, SocketAddr)>,
    last_reply: BTreeMap<SocketAddr, Instant>,
}

impl SealAgreement {
    pub(crate) fn new(last_seal_time_unix: u64) -> Self {
        Self {
            round: None,
            known_work: KnownWork::default(),
            last_seal_time_unix,
            decided: VecDeque::new(),
            behind_since: None,
            catch_up_asked: BTreeMap::new(),
            proven_behind: None,
            last_reply: BTreeMap::new(),
        }
    }

    /// Forgets the vote in progress after the node adopted a peer's state by sync.
    pub(crate) fn reset_after_sync(&mut self, seal_time_unix: u64) {
        self.round = None;
        self.last_seal_time_unix = seal_time_unix;
        self.behind_since = None;
        self.catch_up_asked.clear();
        self.proven_behind = None;
    }

    fn remember(&mut self, seal: DecidedSeal) {
        self.decided.push_back(seal);
        while self.decided.len() > DECIDED_SEALS_KEPT {
            self.decided.pop_front();
        }
    }
}

impl NodeState {
    /// The epoch length that bounds how far the active epoch's seal may move consensus time,
    /// where the rules turn that on (`ProtocolRules::seal_time_cap`, §4.2.5).
    pub(in crate::mesh_node) fn seal_time_cap_epoch(&self) -> Option<Duration> {
        self.rules
            .rules_at(self.active_epoch)
            .seal_time_cap
            .then_some(self.cfg.epoch_interval)
    }

    /// Where a seal for the active epoch sits: its epoch and seed, the seal before it (the last
    /// one this node applied) and the Security Endurance Pool before it.
    pub(in crate::mesh_node) fn seal_place(&self) -> SealPlace<'_> {
        SealPlace {
            rules: &self.rules,
            epoch: self.active_epoch,
            epoch_seed: self.active_epoch_seed,
            prev_seal_id: self.seal_chain.last_seal_id(&self.chain),
            endurance: self.endurance_pool,
            supply: supply_before_seal(&self.ledger),
        }
    }
}

/// Writes `state` so that it is on disk before the vote it records is sent.
fn save_seal_safety_state(data_dir: &Path, state: &SealSafetyState) -> io::Result<()> {
    let tmp = data_dir.join(format!("{SEAL_VOTES_FILE}.tmp"));
    let mut file = fs::File::create(&tmp)?;
    file.write_all(&state.encode())?;
    file.sync_all()?;
    drop(file);
    xcr_durable_fs::rename_durably(&tmp, &data_dir.join(SEAL_VOTES_FILE))
}

fn load_seal_safety_state(data_dir: &Path) -> Option<SealSafetyState> {
    SealSafetyState::decode(&fs::read(data_dir.join(SEAL_VOTES_FILE)).ok()?)
}

#[cfg(test)]
mod tests;
