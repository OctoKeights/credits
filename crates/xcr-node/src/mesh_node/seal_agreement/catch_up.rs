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
        } else if let Some(certificate) = self
            .seal_chain
            .handover(epoch)
            .filter(|handover| handover.to_seal_id == seal_id)
        {
            // A checkpoint seal's handover, for a node that missed it.
            replies.push(P2pMessage::SealHandover {
                certificate: certificate.clone(),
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

    /// Asks `peer` for the seal of this node's active epoch, which the peer has moved past.
    pub(super) fn request_missed_seal(&mut self, peer: SocketAddr) {
        let now = Instant::now();
        if self.seal.last_catch_up_request.is_some_and(|(epoch, at)| {
            epoch == self.active_epoch && now.saturating_duration_since(at) < CATCH_UP_REQUEST_EVERY
        }) {
            return;
        }
        self.seal.last_catch_up_request = Some((self.active_epoch, now));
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

    /// `peer` holds real work for `their_epoch`, later than this node's. The node first asks
    /// for the seals it missed, which it can check for itself. Only if it is too far behind for
    /// that, or nobody answers, does it sync the whole state from the peer.
    pub(in crate::mesh_node) fn catch_up_with(&mut self, peer: SocketAddr, their_epoch: EpochId) {
        let since = *self.seal.behind_since.get_or_insert_with(Instant::now);
        let gap = their_epoch.0.saturating_sub(self.active_epoch.0);
        let can_check_seals = match &self.committee {
            Some(committee) => committee.epoch == self.active_epoch,
            None => self.active_epoch == EpochId(0),
        };
        if can_check_seals
            && gap <= DECIDED_SEALS_KEPT as u64
            && since.elapsed() < CATCH_UP_PATIENCE
        {
            self.request_missed_seal(peer);
            return;
        }
        if self
            .failed_sync_peers
            .get(&peer)
            .is_some_and(|t| t.elapsed() < Duration::from_secs(120))
        {
            return;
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
    }
}
