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

//! Handovers between checkpoint seals: signing this node's own, gathering the committee's into
//! a certificate, and passing both on (`xcr_kernel::seal_chain`, `docs/CONSENSUS_PONC.md`
//! §4.2.3).
//!
//! When a node applies a checkpoint seal, every member of the committee that the previous
//! checkpoint seal elected signs a handover to it. Every node gathers the handovers it hears;
//! once members holding a quorum of that committee's weight have signed, it records the
//! certificate in its chain of seals and passes it on. From then on joiners skip the seals
//! between the two checkpoints, and the node no longer keeps them.

use super::*;
use xcr_consensus::{HandoverCertificate, HandoverVote, seal_handover_message};
use xcr_kernel::seal_chain::{checkpoint_interval, is_checkpoint};

/// Checkpoints whose handovers a node gathers at once.
const HANDOVERS_GATHERED: usize = 4;

/// The handovers this node has heard and not yet made into a certificate, by the checkpoint
/// they hand over to.
#[derive(Default)]
pub(super) struct HandoverGossip {
    votes: BTreeMap<u64, BTreeMap<Address, HandoverVote>>,
    /// When this node last sent its own handover or asked for a certificate.
    last_sent: Option<Instant>,
    /// How many times it asked a peer for a certificate (the peers are asked in turn).
    asked: usize,
}

impl NodeState {
    /// The committee the seal `from` elected, with every key bundle this node knows.
    fn elected_with_bundles(&self, from: &SealLink) -> QuorumCommittee {
        let mut committee = from.elected_committee();
        for member in committee.members_missing_key_bundles() {
            if let Some(bundle) = self
                .validator_bundles
                .get(&member)
                .or_else(|| self.seal_chain.bundles.get(&member))
            {
                committee.attach_key_bundle(bundle);
            }
        }
        committee
    }

    /// Moves the earliest checkpoint seal this node holds without a handover towards one: a
    /// member of the committee the checkpoint before it elected signs and sends its own
    /// handover, again at intervals until the certificate forms, so members that were briefly
    /// cut off still hear it; a node that missed a certificate the others formed long ago asks
    /// a peer for it.
    pub(super) fn tend_handovers(&mut self) -> io::Result<()> {
        let again_after = (self.cfg.epoch_interval * 2).max(Duration::from_secs(1));
        if self
            .handovers
            .last_sent
            .is_some_and(|at| at.elapsed() < again_after)
        {
            return Ok(());
        }
        let Some((from, to)) = self
            .seal_chain
            .checkpoint_awaiting_handover()
            .map(|(from, to)| (from.clone(), to.clone()))
        else {
            return Ok(());
        };
        self.handovers.last_sent = Some(Instant::now());
        let (from_seal_id, to_seal_id) = (from.seal_id(&self.chain), to.seal_id(&self.chain));
        let behind_it = self.seal_chain.last().map_or(0, |last| {
            last.header.epoch.0.saturating_sub(to.header.epoch.0)
        });
        if behind_it >= 2
            && let Some(&peer) = self
                .sessions
                .iter()
                .filter(|(_, p)| p.hello.is_some())
                .map(|(addr, _)| addr)
                .nth(self.handovers.asked % self.sessions.len().max(1))
        {
            self.handovers.asked = self.handovers.asked.wrapping_add(1);
            let _ = send_encrypted(
                &mut self.endpoint,
                &mut self.sessions,
                peer,
                &P2pMessage::RequestSeal {
                    epoch: to.header.epoch,
                    seal_id: to_seal_id,
                },
            );
        }
        if !from
            .next_committee
            .iter()
            .any(|(member, _, _)| *member == self.local_address)
        {
            return Ok(());
        }
        let message = seal_handover_message(
            &self.chain,
            from.header.epoch,
            &from_seal_id,
            to.header.epoch,
            &to_seal_id,
        );
        let vote = HandoverVote {
            from_epoch: from.header.epoch,
            from_seal_id,
            to_epoch: to.header.epoch,
            to_seal_id,
            validator: self.local_address,
            signature: self.sign_seal_message(&message),
        };
        broadcast_encrypted(
            &mut self.endpoint,
            &mut self.sessions,
            None,
            &P2pMessage::SealHandoverVote { vote: vote.clone() },
        );
        self.take_handover_vote(vote)?;
        Ok(())
    }

    /// Takes one member's handover: `true` if it is new, for two checkpoint seals this node
    /// holds, and signed by a member of the committee the earlier one elected. Records the
    /// certificate once the handovers reach a quorum, and passes it on.
    fn take_handover_vote(&mut self, vote: HandoverVote) -> io::Result<bool> {
        let interval = checkpoint_interval(self.cfg.network);
        let (Some(from), Some(to)) = (
            self.seal_chain.get(vote.from_epoch).cloned(),
            self.seal_chain.get(vote.to_epoch),
        ) else {
            return Ok(false);
        };
        if !is_checkpoint(self.cfg.network, vote.to_epoch)
            || vote.from_epoch.0.checked_add(interval) != Some(vote.to_epoch.0)
            || self.seal_chain.handover(vote.to_epoch).is_some()
            || from.seal_id(&self.chain) != vote.from_seal_id
            || to.seal_id(&self.chain) != vote.to_seal_id
        {
            return Ok(false);
        }
        let committee = self.elected_with_bundles(&from);
        if vote.verify(&self.chain, &committee).is_none() {
            return Ok(false);
        }
        let to_epoch = vote.to_epoch.0;
        let votes = self.handovers.votes.entry(to_epoch).or_default();
        if votes.contains_key(&vote.validator) {
            return Ok(false);
        }
        votes.insert(vote.validator, vote);
        let gathered: Vec<HandoverVote> = votes.values().cloned().collect();
        while self.handovers.votes.len() > HANDOVERS_GATHERED {
            self.handovers.votes.pop_first();
        }
        if let Some(certificate) =
            HandoverCertificate::from_votes(&self.chain, &committee, &gathered)
            && self
                .seal_chain
                .add_handover(&self.chain, certificate.clone())?
        {
            self.handovers.votes.remove(&to_epoch);
            broadcast_encrypted(
                &mut self.endpoint,
                &mut self.sessions,
                None,
                &P2pMessage::SealHandover { certificate },
            );
        }
        Ok(true)
    }

    pub(super) fn on_seal_handover_vote(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::SealHandoverVote { vote } = msg else {
            unreachable!("dispatched by message type")
        };
        if !self.standby_locked && self.take_handover_vote(vote.clone())? {
            broadcast_encrypted(
                &mut self.endpoint,
                &mut self.sessions,
                Some(src),
                &P2pMessage::SealHandoverVote { vote },
            );
        }
        Ok(Flow::Continue)
    }

    pub(super) fn on_seal_handover(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::SealHandover { certificate } = msg else {
            unreachable!("dispatched by message type")
        };
        if self.standby_locked || self.seal_chain.handover(certificate.to_epoch).is_some() {
            return Ok(Flow::Continue);
        }
        let Some(from) = self.seal_chain.get(certificate.from_epoch).cloned() else {
            return Ok(Flow::Continue);
        };
        let committee = self.elected_with_bundles(&from);
        if certificate.verify(&self.chain, &committee)
            && self
                .seal_chain
                .add_handover(&self.chain, certificate.clone())?
        {
            self.handovers.votes.remove(&certificate.to_epoch.0);
            broadcast_encrypted(
                &mut self.endpoint,
                &mut self.sessions,
                Some(src),
                &P2pMessage::SealHandover { certificate },
            );
        }
        Ok(Flow::Continue)
    }
}
