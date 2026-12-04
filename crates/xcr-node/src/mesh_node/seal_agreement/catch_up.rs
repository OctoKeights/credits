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

//! Seals for peers that missed them, and asking for the ones this node missed.

use super::*;
use xcr_kernel::seal_chain::{ChainTip, check_seal_link};

impl NodeState {
    /// A peer asks for a seal it missed: the decision and what was decided, if this node still
    /// keeps them.
    pub(in crate::mesh_node) fn on_request_seal(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::RequestSeal { epoch, seal_id } = msg else {
            unreachable!("dispatched by message type")
        };
        let now = Instant::now();
        self.seal
            .last_reply
            .retain(|_, at| now.saturating_duration_since(*at) < SEAL_REPLY_EVERY);
        if self.standby_locked || self.seal.last_reply.contains_key(&src) {
            return Ok(Flow::Continue);
        }
        let any = seal_id == Hash32::from_bytes([0u8; 32]);
        let mut replies = Vec::new();
        if let Some(seal) = self
            .seal
            .decided
            .iter()
            .find(|seal| seal.epoch == epoch && (any || seal.seal_id == seal_id))
        {
            // The decision first, so the peer knows which contents to keep.
            replies.extend(seal.commit.clone());
            replies.push(seal.body.clone());
            // A node still in Epoch 0 takes a peer's Epoch 0 seal only if it was made while the
            // node itself was in Epoch 0 and credits the work it knows of. One that started
            // after the seal was made, or that the seal leaves out, syncs instead, through the
            // chain of certified seals.
            if epoch == EpochId(0)
                && epoch < self.active_epoch
                && let Some(link) = self.seal_chain.proof_of(epoch)
            {
                replies.push(P2pMessage::SealLinkProof {
                    link: seal_chain_store::link_item(&link),
                });
            }
        } else if let Some(certificate) = self
            .seal_chain
            .handover(epoch)
            .filter(|handover| handover.to_seal_id == seal_id)
        {
            // A checkpoint seal's handover, for a node that missed it.
            replies.push(P2pMessage::SealHandover {
                certificate: certificate.clone(),
            });
        } else if any
            && epoch < self.active_epoch
            && let Some(link) = self.seal_chain.proof_of(epoch)
        {
            // The seal is no longer kept whole: prove instead that it was decided, so the peer
            // may sync the whole state.
            replies.push(P2pMessage::SealLinkProof {
                link: seal_chain_store::link_item(&link),
            });
        } else if epoch == self.active_epoch
            && let Some(body) = self
                .seal
                .round
                .as_ref()
                .and_then(|state| state.bodies.get(&seal_id))
        {
            replies.push(body.message());
        }
        if !replies.is_empty() {
            self.seal.last_reply.insert(src, now);
        }
        for reply in &replies {
            let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, src, reply);
        }
        Ok(Flow::Continue)
    }

    /// Asks `peer` for the seal of this node's active epoch, which the peer has moved past, at
    /// most every [`CATCH_UP_REQUEST_EVERY`] per peer.
    pub(super) fn request_missed_seal(&mut self, peer: SocketAddr) {
        let now = Instant::now();
        let asked = &mut self.seal.catch_up_asked;
        asked.retain(|_, at| now.saturating_duration_since(*at) < CATCH_UP_REQUEST_EVERY);
        if asked.contains_key(&peer) || asked.len() >= CATCH_UP_ASKED_KEPT {
            return;
        }
        asked.insert(peer, now);
        let _ = send_encrypted(
            &mut self.endpoint,
            &mut self.sessions,
            peer,
            &P2pMessage::RequestSeal {
                epoch: self.active_epoch,
                seal_id: Hash32::from_bytes([0u8; 32]),
            },
        );
    }

    /// `peer` claims work for `their_epoch`, later than this node's. That claim proves nothing
    /// (a share's work cannot be checked without its epoch's seed), so the node first asks the
    /// peer for the seal it is missing, which it can check for itself.
    ///
    /// Once a peer has proven that the network sealed this node's epoch, with a certificate or
    /// a link of its chain of seals that checks against this node's own
    /// ([`Self::on_seal_link_proof`]), the node syncs the whole state when the gap is too wide
    /// for the decided seals peers keep, or applying them has not worked for a while: from
    /// `peer`, or from the prover if `peer` was set aside.
    pub(in crate::mesh_node) fn catch_up_with(&mut self, peer: SocketAddr, their_epoch: EpochId) {
        let since = *self.seal.behind_since.get_or_insert_with(Instant::now);
        self.request_missed_seal(peer);
        let proven = self
            .seal
            .proven_behind
            .filter(|(epoch, _)| *epoch >= self.active_epoch);
        let Some((proven, prover)) = proven else {
            return;
        };
        let gap = their_epoch
            .max(proven)
            .0
            .saturating_sub(self.active_epoch.0);
        let can_check_seals = match &self.committee {
            Some(committee) => committee.epoch == self.active_epoch,
            None => self.active_epoch == EpochId(0),
        };
        if can_check_seals
            && gap <= DECIDED_SEALS_KEPT as u64
            && since.elapsed() < CATCH_UP_PATIENCE
        {
            return;
        }
        if !self.start_catch_up_sync(peer) {
            self.start_catch_up_sync(prover);
        }
    }

    /// Starts syncing the whole state from `peer`, unless a sync is under way or `peer` was
    /// recently set aside. Returns whether it started.
    pub(super) fn start_catch_up_sync(&mut self, peer: SocketAddr) -> bool {
        if self.wan_sync.peer.is_some()
            || self
                .failed_sync_peers
                .get(&peer)
                .is_some_and(|t| t.elapsed() < Duration::from_secs(120))
        {
            return false;
        }
        self.wan_sync.begin(peer);
        let _ = send_encrypted(
            &mut self.endpoint,
            &mut self.sessions,
            peer,
            &P2pMessage::SyncChunkRequest {
                snapshot_id: 0,
                page: 0,
            },
        );
        true
    }

    /// Notes that `peer` sent a certificate for this node's active epoch that verifies against
    /// its committee: proof that the network has sealed it.
    pub(in crate::mesh_node) fn note_proven_behind(&mut self, epoch: EpochId, peer: SocketAddr) {
        if epoch >= self.active_epoch
            && self
                .seal
                .proven_behind
                .is_none_or(|(known, _)| known < self.active_epoch || epoch > known)
        {
            self.seal.proven_behind = Some((epoch, peer));
        }
    }

    /// A peer proves, with one link of its chain of seals, that a seal this node lacks was
    /// decided (its answer to [`P2pMessage::RequestSeal`] for a seal it no longer keeps whole).
    /// The link must check against this node's own chain: its last seal, or for a handover its
    /// last checkpoint. Then the gap is too wide for decided seals, and the node syncs from that
    /// peer.
    pub(in crate::mesh_node) fn on_seal_link_proof(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::SealLinkProof { link } = msg else {
            unreachable!("dispatched by message type")
        };
        if self.standby_locked || self.wan_sync.peer.is_some() {
            return Ok(Flow::Continue);
        }
        let Some(link) = seal_chain_store::item_link(link) else {
            return Ok(Flow::Continue);
        };
        if link.header.epoch < self.active_epoch {
            return Ok(Flow::Continue);
        }
        let tip = if link.header.epoch == EpochId(0) {
            Some(ChainTip::genesis(self.epoch0_seed))
        } else {
            self.seal_chain.tip_before(&link)
        };
        let Some(tip) = tip else {
            return Ok(Flow::Continue);
        };
        let mut bundles = self.seal_chain.bundles.clone();
        for (address, bundle) in &self.validator_bundles {
            bundles.entry(*address).or_insert_with(|| bundle.clone());
        }
        if check_seal_link(
            &self.chain,
            &self.rules,
            self.cfg.min_quorum_peers,
            &tip,
            &link,
            &bundles,
        )
        .is_ok()
        {
            self.note_proven_behind(link.header.epoch, src);
            self.start_catch_up_sync(src);
        } else if link.header.epoch > EpochId(0) {
            // It does not follow this node's own seals: if those are only an Epoch 0 that no
            // certificate has followed, the network may have gone on from another one.
            self.on_rival_genesis_seal(src, &link.proof);
        }
        Ok(Flow::Continue)
    }
}
