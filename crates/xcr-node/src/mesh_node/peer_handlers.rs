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

//! Peer discovery and session setup: gossip of peers, handshakes, hello, version checks and hole punching.

use super::*;

impl NodeState {
    /// Exchange LAN/DHT peers and re-gossip this epoch's shares every second.
    pub(super) fn gossip_peers(&mut self) -> io::Result<()> {
        if self.last_peer_gossip.elapsed() >= Duration::from_millis(1_000) {
            if let Some(ref lan) = self.lan_beacon {
                let _ = lan.send_beacon();
                for desc in lan.poll_discovered_peers() {
                    if desc.address != self.local_address
                        && desc.socket_addr != self.actual_bind
                        && self.known_targets.len() < MAX_KNOWN_TARGETS
                    {
                        self.known_targets
                            .insert(xcr_net::canonical_peer_addr(desc.socket_addr));
                    }
                }
            }
            if !self.sessions.is_empty() {
                self.last_peer_gossip = Instant::now();
                broadcast_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    None,
                    &P2pMessage::DiscoverPing {
                        target: self.local_address,
                    },
                );
                self.ask_for_genesis_proof();
                for sh in self.share_dag.shares() {
                    if let Some(&(val_pk, rew_pk)) = self.share_meta.get(&sh.author) {
                        broadcast_encrypted(
                            &mut self.endpoint,
                            &mut self.sessions,
                            None,
                            &P2pMessage::GossipShare {
                                share: sh.clone(),
                                author_pubkey: val_pk,
                                reward_pubkey: rew_pk,
                            },
                        );
                    }
                }
            } else {
                self.last_peer_gossip = Instant::now();
            }
        }

        Ok(())
    }

    /// A handshake packet: start, answer or complete an encrypted session.
    pub(super) fn on_handshake(&mut self, src: SocketAddr, frame: WireFrame) -> io::Result<Flow> {
        {
            let Some(hs) = P2pHandshakePacket::decode(&frame.payload) else {
                if HolePunchPlan::verify_probe_payload(&frame.payload, &self.local_address, None)
                    .is_some()
                    && self.known_targets.len() < MAX_KNOWN_TARGETS
                {
                    self.known_targets.insert(src);
                }
                return Ok(Flow::Continue);
            };
            match hs {
                P2pHandshakePacket::HolePunchProbe { .. } => {
                    if self.known_targets.len() < MAX_KNOWN_TARGETS {
                        self.known_targets.insert(src);
                    }
                }
                // Flight 1: a node wants a session. Answer with fresh keys; who it is comes
                // later, and until then it is only a source address with no session. Nothing
                // is spent on it unless it echoes the cookie this address was handed: a sender
                // with a forged address never sees one.
                P2pHandshakePacket::Init {
                    cookie,
                    init: init_msg,
                } => {
                    if !self.endpoint.verify_cookie(src, &cookie) {
                        return Ok(Flow::Continue);
                    }
                    // Both dialled at once: the side with the smaller fresh key stays the
                    // initiator, and so does a side that has already sent its proof.
                    if let Some((ours, _)) = self.pending_handshakes.get(&src) {
                        if ours.answered() || *ours.ephemeral_pub() <= init_msg.ephemeral_pub {
                            return Ok(Flow::Continue);
                        }
                        self.pending_handshakes.remove(&src);
                    }
                    self.handshake_counter = self.handshake_counter.wrapping_add(1);
                    let ent = domain_hash(
                        "XCR.MESH.HS_RESP.V1",
                        &[
                            &self.handshake_counter.to_le_bytes(),
                            &xcr_crypto::os_random_32(),
                        ],
                    )
                    .0;
                    if let Some(resp_msg) = self.inbound_handshakes.on_init(
                        &self.identity,
                        src,
                        &init_msg,
                        &ent,
                        Instant::now(),
                    ) {
                        let reply_payload = P2pHandshakePacket::Resp(resp_msg).encode();
                        let _ = self.endpoint.send_1rtt_raw(
                            src,
                            ChannelTag::P2pHandshake,
                            &reply_payload,
                        );
                    }
                }
                // Flight 2: the answer to a handshake we started. Prove who we are.
                P2pHandshakePacket::Resp(resp_msg) => {
                    if let Some((init_state, started)) = self.pending_handshakes.get_mut(&src)
                        && let Some(auth) = init_state.answer(&self.identity, &resp_msg)
                    {
                        *started = Instant::now();
                        let payload = P2pHandshakePacket::InitiatorAuth(auth).encode();
                        let _ =
                            self.endpoint
                                .send_1rtt_raw(src, ChannelTag::P2pHandshake, &payload);
                    }
                }
                // Flight 3: the initiator's proof. Only now is it a peer with a session.
                P2pHandshakePacket::InitiatorAuth(auth) => {
                    if let Some((cipher, reply, remote)) =
                        self.inbound_handshakes
                            .on_auth(&self.identity, src, &auth, Instant::now())
                    {
                        let remote_addr = remote.address();
                        if remote_addr != self.local_address {
                            self.pending_handshakes.remove(&src);
                            // Into the routing table and the dial list only once it says
                            // `Hello` ([`Self::on_hello`]).
                            self.sessions.insert(
                                src,
                                EstablishedPeer {
                                    address: remote_addr,
                                    static_x25519: remote.static_pub,
                                    cipher,
                                    last_heard: Instant::now(),
                                    hello: None,
                                    hello_sent: false,
                                    hello_sent_at: Instant::now(),
                                    since: Instant::now(),
                                    outbound: false,
                                },
                            );
                            self.endpoint.mark_peer_authenticated(src);
                            self.peers_seen.insert(remote_addr, Instant::now());
                            // New session: we owe this peer our validator bundle again.
                            self.bundle_sent_to.remove(&src);
                            let reply_payload = P2pHandshakePacket::ResponderAuth(reply).encode();
                            let _ = self.endpoint.send_1rtt_raw(
                                src,
                                ChannelTag::P2pHandshake,
                                &reply_payload,
                            );
                        }
                    }
                }
                // Flight 4: the responder's proof, which completes a handshake we started.
                P2pHandshakePacket::ResponderAuth(auth) => {
                    let finished = self
                        .pending_handshakes
                        .get(&src)
                        .map(|(init_state, _)| init_state.finish(&self.identity, &auth));
                    // A flight that isn't for our handshake changes nothing: the real one
                    // can still arrive.
                    if !matches!(finished, Some(Err(HandshakeAuthError::NotForThisHandshake))) {
                        self.pending_handshakes.remove(&src);
                    }
                    if let Some(Ok((cipher, remote))) = finished
                        && remote.address() != self.local_address
                    {
                        let remote_addr = remote.address();
                        self.inbound_handshakes.forget(&src);
                        self.sessions.insert(
                            src,
                            EstablishedPeer {
                                address: remote_addr,
                                static_x25519: remote.static_pub,
                                cipher,
                                last_heard: Instant::now(),
                                hello: None,
                                hello_sent: false,
                                hello_sent_at: Instant::now(),
                                since: Instant::now(),
                                outbound: true,
                            },
                        );
                        self.endpoint.mark_peer_authenticated(src);
                        self.peers_seen.insert(remote_addr, Instant::now());
                        // Announce our network, run and protocol version first: the responder
                        // takes nothing else from us until it has, and answers with its own.
                        self.send_hello(src);
                        let _ = send_encrypted(
                            &mut self.endpoint,
                            &mut self.sessions,
                            src,
                            &P2pMessage::DiscoverPing {
                                target: self.local_address,
                            },
                        );
                        // Share our hybrid validator bundle; the responder answers with its own.
                        let _ = send_encrypted(
                            &mut self.endpoint,
                            &mut self.sessions,
                            src,
                            &P2pMessage::ValidatorKeyBundle {
                                bundle: self.identity.validator_key_bundle().clone(),
                            },
                        );
                        self.bundle_sent_to.insert(src);
                        // Catch-up sync starts once this peer has said `Hello` (`on_hello`).
                    }
                }
            }
        }
        Ok(Flow::Continue)
    }

    /// Sends our `Hello` on the session with `src`, once per session.
    pub(super) fn send_hello(&mut self, src: SocketAddr) {
        let Some(peer) = self.sessions.get_mut(&src) else {
            return;
        };
        if std::mem::replace(&mut peer.hello_sent, true) {
            return;
        }
        peer.hello_sent_at = Instant::now();
        let hello = P2pMessage::Hello {
            chain_id_hash: hello_chain_id_hash(self.cfg.network.chain_id(), self.cfg.network.run()),
            protocol_version: self.rules.rules_at(self.active_epoch).version,
            max_known_version: self.rules.max_known_version(),
            build_number: xcr_types::BUILD_NUMBER,
            feature_bits: 0,
        };
        let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, src, &hello);
        // The replacement release policies first, so the peer can check a manifest signed by
        // the current policy.
        for manifest_text in self.swarm_updater.authority_chain_texts() {
            let _ = send_encrypted(
                &mut self.endpoint,
                &mut self.sessions,
                src,
                &P2pMessage::AnnounceNodeRelease { manifest_text },
            );
        }
        if let Some(manifest_text) = self.swarm_updater.latest_manifest_text() {
            let _ = send_encrypted(
                &mut self.endpoint,
                &mut self.sessions,
                src,
                &P2pMessage::AnnounceNodeRelease { manifest_text },
            );
        }
    }

    /// A peer's protocol version: refuse another network, record it, and answer with ours.
    pub(super) fn on_hello(&mut self, src: SocketAddr, msg: P2pMessage) -> io::Result<Flow> {
        let P2pMessage::Hello {
            chain_id_hash,
            protocol_version,
            max_known_version,
            build_number,
            ..
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        if chain_id_hash != hello_chain_id_hash(self.cfg.network.chain_id(), self.cfg.network.run())
        {
            eprintln!(
                "[upgrade] {src} is on a different network (chain id mismatch); disconnecting"
            );
            self.sessions.remove(&src);
            self.known_targets.remove(&src);
            return Ok(Flow::Continue);
        }
        let Some(peer) = self.sessions.get_mut(&src) else {
            return Ok(Flow::Continue);
        };
        let first = peer.hello.is_none();
        peer.hello = Some((protocol_version, max_known_version, build_number));
        if first {
            // Ours may have been lost on the way: answer its first `Hello` with ours again.
            peer.hello_sent = false;
        }
        // Same network and run: now it may be found, dialled again and synced from.
        let descriptor = PeerDescriptor {
            address: peer.address,
            static_x25519: peer.static_x25519,
            socket_addr: src,
        };
        self.dht.upsert_peer(descriptor);
        self.known_targets.insert(src);
        self.hello_backoff.remove(&src);
        self.send_hello(src);
        if self.awaiting_initial_sync && self.wan_sync.peer.is_none() {
            self.wan_sync.begin(src);
            let _ = send_encrypted(
                &mut self.endpoint,
                &mut self.sessions,
                src,
                &P2pMessage::SyncChunkRequest {
                    snapshot_id: 0,
                    page: 0,
                },
            );
        }
        Ok(Flow::Continue)
    }

    /// Warns the operator, at most every 10 minutes, when a third or more of the peers that
    /// announced a version know a newer protocol than this release: an upgrade is scheduled
    /// that this node will not follow.
    pub(super) fn check_peer_versions(&mut self) {
        if self
            .last_upgrade_warning
            .is_some_and(|t| t.elapsed() < Duration::from_secs(600))
        {
            return;
        }
        let ours = self.rules.max_known_version();
        let announced: Vec<(u16, u16, u64)> =
            self.sessions.values().filter_map(|p| p.hello).collect();
        let newer: Vec<&(u16, u16, u64)> =
            announced.iter().filter(|(_, max, _)| *max > ours).collect();
        if newer.is_empty() || newer.len() * 3 < announced.len() {
            return;
        }
        let highest = newer.iter().map(|(_, max, _)| *max).max().unwrap_or(ours);
        let newest_build = newer.iter().map(|(_, _, b)| *b).max().unwrap_or(0);
        eprintln!(
            "[upgrade] UPGRADE REQUIRED: {} of {} peers run protocol version {highest} (build {newest_build}); this node knows up to version {ours} (build {}). Update before the upgrade activates or this node will stop following the network. See docs/UPGRADES.md.",
            newer.len(),
            announced.len(),
            xcr_types::BUILD_NUMBER,
        );
        self.last_upgrade_warning = Some(Instant::now());
    }

    pub(super) fn on_discover_pong(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::DiscoverPong {
            observed_caller_addr,
            closest_peers,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        {
            let _ = self
                .nat_detector
                .record_observation(src, observed_caller_addr);
            for peer_desc in closest_peers {
                if peer_desc.address != self.local_address
                    && peer_desc.socket_addr != self.actual_bind
                {
                    // A suggestion to dial, not yet a peer: it enters the routing table (and is
                    // passed on to others) only once it says `Hello` itself.
                    if self.known_targets.len() < MAX_KNOWN_TARGETS {
                        self.known_targets
                            .insert(xcr_net::canonical_peer_addr(peer_desc.socket_addr));
                    }
                }
            }
        }
        Ok(Flow::Continue)
    }

    pub(super) fn on_request_hole_punch(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::RequestHolePunch { target_peer } = msg else {
            unreachable!("dispatched by message type")
        };
        {
            if let Some(target_desc) = self.dht.get_peer(&target_peer)
                && let Some(caller_session) = self.sessions.get(&src)
            {
                let caller_desc = PeerDescriptor {
                    address: caller_session.address,
                    static_x25519: caller_session.static_x25519,
                    socket_addr: src,
                };
                let target_sock = target_desc.socket_addr;
                let _ = send_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    src,
                    &P2pMessage::HolePunchRendezvous { peer: target_desc },
                );
                let _ = send_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    target_sock,
                    &P2pMessage::HolePunchRendezvous { peer: caller_desc },
                );
            }
        }
        Ok(Flow::Continue)
    }

    pub(super) fn on_hole_punch_rendezvous(
        &mut self,
        _src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::HolePunchRendezvous { peer } = msg else {
            unreachable!("dispatched by message type")
        };
        {
            if peer.address != self.local_address && peer.socket_addr != self.actual_bind {
                self.dht.upsert_peer(peer);
                self.known_targets.insert(peer.socket_addr);
                let probe_payload = P2pHandshakePacket::HolePunchProbe {
                    sender: self.local_address,
                }
                .encode();
                let _ = self.endpoint.send_1rtt_raw(
                    peer.socket_addr,
                    ChannelTag::P2pHandshake,
                    &probe_payload,
                );
            }
        }
        Ok(Flow::Continue)
    }
}
