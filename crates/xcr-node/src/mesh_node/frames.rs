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

//! Routing a decrypted mesh frame to its handler.

use super::*;

/// Whether a packet of `payload_len` bytes from an address that no session opens may make this
/// node handshake with that address again: only an address it already knows (`known`), whose
/// session (if any, last heard at `last_heard`) has been silent for [`REHANDSHAKE_SILENCE`],
/// and that it has not handshaken with this way within [`REHANDSHAKE_EVERY`] (`asked_at`).
pub(super) fn should_rehandshake(
    now: Instant,
    payload_len: usize,
    known: bool,
    last_heard: Option<Instant>,
    asked_at: Option<Instant>,
) -> bool {
    payload_len >= 24
        && known
        && last_heard.is_none_or(|at| now.saturating_duration_since(at) >= REHANDSHAKE_SILENCE)
        && asked_at.is_none_or(|at| now.saturating_duration_since(at) >= REHANDSHAKE_EVERY)
}

impl NodeState {
    /// An encrypted packet from `src` that no session of this node opens. Its source address
    /// proves nothing (UDP), so it must neither cost the peer behind that address its session
    /// nor make this node send anything to an address it does not already know: a cookie
    /// request is padded to 1,200 bytes, and answering a 24-byte packet with one would turn
    /// the node into an amplifier against any address an attacker writes into a packet.
    ///
    /// The packet may still be genuine: a peer that kept a session this node lost (a restart)
    /// keeps sending under it. So this node starts a new handshake (the session in place is
    /// replaced only once the new one completes), but only toward a peer it already knows,
    /// only if it has heard nothing it could open from that address for
    /// [`REHANDSHAKE_SILENCE`], and at most once per [`REHANDSHAKE_EVERY`] per address.
    pub(super) fn rehandshake_after_unreadable_frame(
        &mut self,
        src: SocketAddr,
        frame: &WireFrame,
    ) {
        let now = Instant::now();
        let last_heard = self.sessions.get(&src).map(|peer| peer.last_heard);
        let asked_at = self.rehandshake_at.get(&src).copied();
        if !should_rehandshake(
            now,
            frame.payload.len(),
            self.known_targets.contains(&src),
            last_heard,
            asked_at,
        ) || self.pending_handshakes.contains_key(&src)
            || self.pending_handshakes.len() >= 64
        {
            return;
        }
        self.rehandshake_at
            .retain(|_, at| now.saturating_duration_since(*at) < REHANDSHAKE_EVERY);
        self.rehandshake_at.insert(src, now);
        let _ = initiate_handshake(
            &mut self.endpoint,
            &self.identity,
            self.inbound_handshakes.network_id(),
            src,
            &mut self.pending_handshakes,
            &mut self.handshake_counter,
        );
    }

    /// An encrypted packet from a peer: decrypt it and handle the message inside.
    pub(super) fn on_mesh_frame(&mut self, src: SocketAddr, frame: WireFrame) -> io::Result<Flow> {
        {
            let Some(plaintext) = self.sessions.get_mut(&src).and_then(|peer| {
                let plain = peer.cipher.open(&frame.payload)?;
                peer.last_heard = Instant::now();
                self.peers_seen.insert(peer.address, peer.last_heard);
                Some(plain)
            }) else {
                self.rehandshake_after_unreadable_frame(src, &frame);
                return Ok(Flow::Continue);
            };
            let Some(msg) = P2pMessage::decode(&plaintext) else {
                return Ok(Flow::Continue);
            };
            // Nothing but `Hello` counts from a peer until it has said which network and run it's
            // on: a node still on an earlier run of the practice network shares the handshake, not
            // the chain. Its reliable gossip isn't acknowledged either, so it is sent again later.
            if !matches!(msg, P2pMessage::Hello { .. })
                && !self.sessions.get(&src).is_some_and(|p| p.hello.is_some())
            {
                return Ok(Flow::Continue);
            }
            let msg = match msg {
                P2pMessage::ReliableGossip { id, payload } => {
                    let _ = send_encrypted(
                        &mut self.endpoint,
                        &mut self.sessions,
                        src,
                        &P2pMessage::GossipAck { id },
                    );
                    if !self.gossip_outbox.first_delivery(src, id) {
                        return Ok(Flow::Continue);
                    }
                    match P2pMessage::decode(&payload) {
                        Some(P2pMessage::ReliableGossip { .. } | P2pMessage::GossipAck { .. })
                        | None => return Ok(Flow::Continue),
                        Some(inner) => inner,
                    }
                }
                P2pMessage::GossipAck { id } => {
                    self.gossip_outbox.acked(src, id);
                    return Ok(Flow::Continue);
                }
                other => other,
            };

            match msg {
                // Unwrapped above.
                P2pMessage::ReliableGossip { .. } | P2pMessage::GossipAck { .. } => {}
                msg @ P2pMessage::Hello { .. } => return self.on_hello(src, msg),
                P2pMessage::DiscoverPing { target } => {
                    let closest = self.dht.closest_peers(&target, 16);
                    let pong = P2pMessage::DiscoverPong {
                        observed_caller_addr: src,
                        closest_peers: closest,
                    };
                    let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, src, &pong);
                }
                msg @ P2pMessage::DiscoverPong { .. } => return self.on_discover_pong(src, msg),
                msg @ P2pMessage::RequestHolePunch { .. } => {
                    return self.on_request_hole_punch(src, msg);
                }
                msg @ P2pMessage::HolePunchRendezvous { .. } => {
                    return self.on_hole_punch_rendezvous(src, msg);
                }
                msg @ P2pMessage::GossipShare { .. } => return self.on_gossip_share(src, msg),
                msg @ P2pMessage::SealProposal { .. } => return self.on_seal_proposal(src, msg),
                msg @ P2pMessage::SealVote { .. } => return self.on_seal_vote(src, msg),
                msg @ P2pMessage::SealCommit { .. } => return self.on_seal_commit(src, msg),
                msg @ P2pMessage::RequestSeal { .. } => return self.on_request_seal(src, msg),
                msg @ P2pMessage::GenesisSeal { .. } => return self.on_genesis_seal(src, msg),
                msg @ P2pMessage::SealHandoverVote { .. } => {
                    return self.on_seal_handover_vote(src, msg);
                }
                msg @ P2pMessage::SealHandover { .. } => return self.on_seal_handover(src, msg),
                msg @ P2pMessage::SealLinkProof { .. } => {
                    return self.on_seal_link_proof(src, msg);
                }
                msg @ P2pMessage::PoolSpendVoteRequest { .. } => {
                    return self.on_pool_spend_vote_request(src, msg);
                }
                msg @ P2pMessage::PoolSpendCommit { .. } => {
                    return self.on_pool_spend_commit(src, msg);
                }
                msg @ P2pMessage::SealPoolSpends { .. } => {
                    return self.on_seal_pool_spends(src, msg);
                }
                msg @ P2pMessage::RequestSealPoolSpends { .. } => {
                    return self.on_request_seal_pool_spends(src, msg);
                }
                msg @ P2pMessage::RequestPoolSpends { .. } => {
                    return self.on_request_pool_spends(src, msg);
                }
                msg @ P2pMessage::QuorumVoteRequest { .. } => {
                    return self.on_quorum_vote_request(src, msg);
                }
                msg @ P2pMessage::QuorumVoteReply { .. } => {
                    return self.on_quorum_vote_reply(src, msg);
                }
                msg @ P2pMessage::GossipStealthAddress { .. } => {
                    return self.on_gossip_stealth_address(src, msg);
                }
                P2pMessage::RequestStealthAddress { id } => {
                    if let Some(meta_bytes) = self.stealth_directory.get(&id) {
                        let _ = send_encrypted(
                            &mut self.endpoint,
                            &mut self.sessions,
                            src,
                            &P2pMessage::GossipStealthAddress {
                                meta_bytes: meta_bytes.clone(),
                            },
                        );
                    }
                }
                msg @ P2pMessage::ValidatorKeyBundle { .. } => {
                    return self.on_validator_key_bundle(src, msg);
                }
                msg @ P2pMessage::FinalityCommit { .. } => {
                    return self.on_finality_commit(src, msg);
                }
                msg @ P2pMessage::SyncChunkRequest { .. } => {
                    return self.on_sync_chunk_request(src, msg);
                }
                msg @ P2pMessage::SyncChunkResponse { .. } => {
                    return self.on_sync_chunk_response(src, msg);
                }
                msg @ P2pMessage::CommitSummary { .. } => return self.on_commit_summary(src, msg),
                msg @ P2pMessage::RequestCommits { .. } => {
                    return self.on_request_commits(src, msg);
                }
                msg @ P2pMessage::RequestSenderCommits { .. } => {
                    return self.on_request_sender_commits(src, msg);
                }
                msg @ P2pMessage::AnnounceGenesisBeacon { .. } => {
                    return self.on_announce_genesis_beacon(src, msg);
                }
                msg @ P2pMessage::GossipStealthOutput { .. } => {
                    return self.on_gossip_stealth_output(src, msg);
                }
                msg @ P2pMessage::GossipStealthOutputV2 { .. } => {
                    return self.on_gossip_stealth_output_v2(src, msg);
                }
                msg @ P2pMessage::RequestStealthFunding { .. } => {
                    return self.on_request_stealth_funding(src, msg);
                }
                msg @ P2pMessage::ContractOp { .. } => {
                    return self.on_contract_op(src, msg);
                }
                msg @ P2pMessage::RequestContractOps { .. } => {
                    return self.on_request_contract_ops(src, msg);
                }
                msg @ P2pMessage::AnnounceGenesisProof { .. } => {
                    return self.on_announce_genesis_proof(src, msg);
                }
                P2pMessage::RequestGenesisProof => self.on_request_genesis_proof(src),
                P2pMessage::AnnounceNodeRelease { manifest_text } => {
                    // A manifest, a replacement release policy or a build signal.
                    if let Ok(true) = self
                        .swarm_updater
                        .ingest_release_document(&manifest_text, self.active_epoch.0)
                    {
                        broadcast_reliable(
                            &mut self.endpoint,
                            &mut self.sessions,
                            &mut self.gossip_outbox,
                            Some(src),
                            &P2pMessage::AnnounceNodeRelease { manifest_text },
                        );
                    }
                    let connected: Vec<(SocketAddr, u64)> = self
                        .sessions
                        .iter()
                        .filter_map(|(&addr, p)| p.hello.map(|(_, _, b)| (addr, b)))
                        .collect();
                    for (peer_addr, req_msg) in self.swarm_updater.poll_swarm_requests(&connected) {
                        let _ = send_encrypted(
                            &mut self.endpoint,
                            &mut self.sessions,
                            peer_addr,
                            &req_msg,
                        );
                    }
                }
                P2pMessage::RequestReleaseChunk {
                    build_number,
                    target,
                    chunk_index,
                } => {
                    if let Some(reply) =
                        self.swarm_updater
                            .serve_chunk(build_number, &target, chunk_index)
                    {
                        let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, src, &reply);
                    }
                }
                P2pMessage::ReleaseChunkData {
                    build_number,
                    target,
                    chunk_index,
                    total_chunks,
                    chunk_bytes,
                    merkle_proof,
                } => {
                    let _ = self.swarm_updater.ingest_p2p_chunk(
                        build_number,
                        &target,
                        chunk_index,
                        total_chunks,
                        chunk_bytes,
                        merkle_proof,
                    );
                    let connected: Vec<(SocketAddr, u64)> = self
                        .sessions
                        .iter()
                        .filter_map(|(&addr, p)| p.hello.map(|(_, _, b)| (addr, b)))
                        .collect();
                    for (peer_addr, req_msg) in self.swarm_updater.poll_swarm_requests(&connected) {
                        let _ = send_encrypted(
                            &mut self.endpoint,
                            &mut self.sessions,
                            peer_addr,
                            &req_msg,
                        );
                    }
                }
            }
        }
        Ok(Flow::Continue)
    }
}
