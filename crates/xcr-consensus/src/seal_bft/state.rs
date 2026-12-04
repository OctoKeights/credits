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

//! Timeouts, the actions the engine asks its host to take, and the votes a validator must
//! remember across a restart.

use super::*;

/// Base timeouts for the three steps of a round. Each later round waits `round_delta_ms`
/// longer, so validators on a slow network eventually overlap in the same round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealTimeouts {
    pub propose_ms: u64,
    pub prevote_ms: u64,
    pub precommit_ms: u64,
    pub round_delta_ms: u64,
}

impl Default for SealTimeouts {
    fn default() -> Self {
        Self {
            propose_ms: 3_000,
            prevote_ms: 1_000,
            precommit_ms: 1_000,
            round_delta_ms: 500,
        }
    }
}

impl SealTimeouts {
    /// The timeout for `step` in `round`, capped at [`MAX_SEAL_TIMEOUT_MS`].
    pub fn for_step(&self, step: SealStep, round: u32) -> u64 {
        let base = match step {
            SealStep::Propose => self.propose_ms,
            SealStep::Prevote => self.prevote_ms,
            SealStep::Precommit | SealStep::Decided => self.precommit_ms,
        };
        base.saturating_add(self.round_delta_ms.saturating_mul(u64::from(round)))
            .clamp(1, MAX_SEAL_TIMEOUT_MS)
    }
}

/// What the host must do after feeding the engine an event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SealAction {
    /// This validator is the round's proposer. With `seal_id: None` the host builds a new seal
    /// candidate; with `Some` it re-proposes that seal, which it has already validated. Either
    /// way it signs a [`SealProposal`] with these fields, gossips it and feeds it back through
    /// [`SealEngine::on_proposal`].
    Propose {
        round: u32,
        valid_round: Option<u32>,
        seal_id: Option<Hash32>,
    },
    /// Sign this vote, persist [`SealEngine::safety_state`], gossip the vote and feed it back
    /// through [`SealEngine::on_vote`].
    Vote {
        round: u32,
        kind: SealVoteKind,
        seal_id: Option<Hash32>,
    },
    /// Call [`SealEngine::on_timeout`] with this round and step after `after_ms`.
    ScheduleTimeout {
        round: u32,
        step: SealStep,
        after_ms: u64,
    },
    /// The committee decided this seal. The engine takes no further part in the epoch.
    Decided(SealCertificate),
    /// A committee member signed conflicting messages.
    Equivocation(SealEquivocation),
}

/// The part of a validator's state that must survive a restart: what it is locked on and every
/// vote it has signed in this epoch.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SealSafetyState {
    pub epoch: EpochId,
    pub locked: Option<(u32, Hash32)>,
    pub signed: BTreeMap<(u32, SealVoteKind), Option<Hash32>>,
}

impl SealSafetyState {
    /// `epoch (8) ‖ locked (1) ‖ locked round (4) ‖ locked id (32) ‖ count (4) ‖ votes`, each
    /// `round (4) ‖ kind (1) ‖ has seal id (1) ‖ seal id (32)`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(49 + self.signed.len() * 38);
        out.extend_from_slice(&self.epoch.0.to_le_bytes());
        let zero = Hash32::from_bytes([0u8; 32]);
        let (flag, round, id) = match &self.locked {
            Some((round, id)) => (1u8, *round, id),
            None => (0u8, 0, &zero),
        };
        out.push(flag);
        out.extend_from_slice(&round.to_le_bytes());
        out.extend_from_slice(id.as_bytes());
        out.extend_from_slice(&(self.signed.len() as u32).to_le_bytes());
        for ((round, kind), id) in &self.signed {
            out.extend_from_slice(&round.to_le_bytes());
            out.push(*kind as u8);
            encode_optional_id(id.as_ref(), &mut out);
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut pos = 0usize;
        let epoch = EpochId(take_u64(bytes, &mut pos)?);
        let is_locked = take_flag(bytes, &mut pos)?;
        let locked_round = take_u32(bytes, &mut pos)?;
        let locked_id = Hash32::from_bytes(take_array::<32>(bytes, &mut pos)?);
        let count = take_u32(bytes, &mut pos)? as usize;
        if count > MAX_SAFETY_STATE_VOTES {
            return None;
        }
        let mut signed = BTreeMap::new();
        for _ in 0..count {
            let round = take_u32(bytes, &mut pos)?;
            let kind = SealVoteKind::from_u8(take_array::<1>(bytes, &mut pos)?[0])?;
            let id = decode_optional_id(bytes, &mut pos)?;
            if signed.insert((round, kind), id).is_some() {
                return None;
            }
        }
        if pos != bytes.len() {
            return None;
        }
        Some(Self {
            epoch,
            locked: is_locked.then_some((locked_round, locked_id)),
            signed,
        })
    }
}
