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

//! Client RPC: routing a request to its handler, and the status, peers, Pocket and shutdown handlers.

use super::*;

/// The answer to the retired wallet-mining requests (`GetMiningJob`, `SubmitEarnOnlyShare`).
pub(super) const NO_WALLET_MINING: &str =
    "phones and wallets don't mine: mining is only for nodes (Credits Desktop or xcr-node)";

pub(super) fn send_rpc_reply(
    endpoint: &mut UdpQuicEndpoint,
    peer: SocketAddr,
    response: &NodeRpcResponse,
) -> io::Result<u64> {
    let payload = response.encode();
    endpoint.send_1rtt_raw(peer, ChannelTag::ClientRpcResponse, &payload)
}

impl NodeState {
    /// Runs a contract request against the ledger at `now_unix` and returns the answer and
    /// whether anything changed. For an operation, `now_unix` is the time of the seal that
    /// lists it.
    pub(super) fn execute_unified_contract_rpc(
        &mut self,
        req: &NodeRpcRequest,
        now_unix: u64,
    ) -> io::Result<(NodeRpcResponse, bool)> {
        let rules_now = *self.rules.rules_at(self.active_epoch);
        let (resp, mutated, new_anns) = run_contract_request(
            &self.chain,
            req,
            &mut self.ledger,
            &mut self.stealth_announcements,
            Some(&self.cfg.data_dir),
            &mut self.unsettled_fee_bits,
            &mut self.swap_offers,
            self.active_epoch,
            &rules_now,
            self.cfg.network,
            self.sealed_stealth.as_mut(),
            now_unix,
        )?;
        if mutated
            && let NodeRpcRequest::ClaimStealthUtxo {
                one_time_address, ..
            } = req
            && !self.ledger.stealth_utxos.contains_key(one_time_address)
        {
            self.stealth_memos.remove(one_time_address);
        }
        for (addr, (eph, vt, kem_ct)) in new_anns {
            broadcast_reliable(
                &mut self.endpoint,
                &mut self.sessions,
                &mut self.gossip_outbox,
                None,
                &P2pMessage::GossipStealthOutput {
                    one_time_address: addr,
                    ephemeral_pub: eph,
                    view_tag: vt,
                    kem_ciphertext: kem_ct,
                },
            );
        }
        Ok((resp, mutated))
    }

    /// A request from a wallet or other client.
    pub(super) fn on_client_rpc(&mut self, src: SocketAddr, frame: WireFrame) -> io::Result<Flow> {
        {
            let Some(outer_req) = NodeRpcRequest::decode(&frame.payload) else {
                let _ = send_rpc_reply(
                    &mut self.endpoint,
                    src,
                    &NodeRpcResponse::Error("malformed RPC request".to_owned()),
                );
                return Ok(Flow::Continue);
            };
            let (admin_verified, cookie_verified, req) = match outer_req {
                NodeRpcRequest::WithAdminToken { token, inner } => (
                    xcr_crypto::ct_eq_slice(&token, self.admin_token.as_bytes()),
                    false,
                    *inner,
                ),
                NodeRpcRequest::WithCookie { cookie, inner } => {
                    (false, self.endpoint.verify_cookie(src, &cookie), *inner)
                }
                other => (false, false, other),
            };
            // Stateless anti-amplification guard: non-loopback UDP requests that can produce large
            // multi-packet replies must echo a valid 8-byte HMAC cookie (`RetryWithCookie`).
            let needs_cookie = !src.ip().is_loopback()
                && matches!(
                    &req,
                    NodeRpcRequest::GetPqPoolNotes { .. }
                        | NodeRpcRequest::GetStealthOutputs
                        | NodeRpcRequest::GetStealthOutputsV2
                        | NodeRpcRequest::GetStealthOutputsAfter { .. }
                        | NodeRpcRequest::GetLightAccountProof { .. }
                        | NodeRpcRequest::InspectQuery { .. }
                        | NodeRpcRequest::GetFinalizedLegacies { .. }
                        | NodeRpcRequest::ListOfflineAllowances { .. }
                        | NodeRpcRequest::GetOfflineAllowances { .. }
                        | NodeRpcRequest::GetLimitedKeyStates { .. }
                        | NodeRpcRequest::GetHtlcs
                        | NodeRpcRequest::GetPayChannels
                        | NodeRpcRequest::GetSwapOffers
                        | NodeRpcRequest::GetOrderBook { .. }
                        | NodeRpcRequest::GetPoolsAndPrices
                        | NodeRpcRequest::GetPollSummary
                        | NodeRpcRequest::GetSupplyAndContractsSummary
                );
            if needs_cookie && !cookie_verified {
                let cookie = self.endpoint.cookie_for(src);
                let _ = send_rpc_reply(
                    &mut self.endpoint,
                    src,
                    &NodeRpcResponse::RetryWithCookie { cookie },
                );
                return Ok(Flow::Continue);
            }
            match req {
                NodeRpcRequest::GetStatus => {
                    let resp = NodeRpcResponse::Status {
                        epoch: self.active_epoch,
                        circulating_supply: self.ledger.circulating_supply,
                        total_burned: self.ledger.total_burned,
                        finalized_tx_count: self.ledger.finalized_txs.len() as u64,
                        state_root: self.ledger.state_merkle_root(),
                        validator_address: self.local_address,
                    };
                    let _ = send_rpc_reply(&mut self.endpoint, src, &resp);
                }
                req @ NodeRpcRequest::GetNetworkTelemetry => {
                    return self.rpc_get_network_telemetry(src, req);
                }
                NodeRpcRequest::GetPeers { limit } => return self.rpc_get_peers(src, limit),
                // Phones don't mine: only a node's own shares count, so no node hands out work
                // or takes it from a wallet. The tags stay reserved.
                NodeRpcRequest::GetMiningJob | NodeRpcRequest::SubmitEarnOnlyShare { .. } => {
                    let _ = send_rpc_reply(
                        &mut self.endpoint,
                        src,
                        &NodeRpcResponse::Error(NO_WALLET_MINING.to_owned()),
                    );
                }
                req @ NodeRpcRequest::RegisterPocket { .. } => {
                    return self.rpc_register_pocket(src, req);
                }
                req @ NodeRpcRequest::GetPocket { .. } => return self.rpc_get_pocket(src, req),
                NodeRpcRequest::PqPoolTransact { ref tx_bytes }
                    if self.takes_fast_pool_spend(tx_bytes) =>
                {
                    return self.rpc_pool_spend(src, tx_bytes);
                }
                NodeRpcRequest::GetPoolSpendStatus { tx_id } => {
                    self.rpc_pool_spend_status(src, tx_id);
                }
                req @ NodeRpcRequest::SubmitBulletproofFastPay { .. } => {
                    return self.rpc_submit_bulletproof_fast_pay(src, req);
                }
                NodeRpcRequest::GetLightAccountProof { address } => {
                    let resp = build_light_account_proof(&self.ledger, &address);
                    let _ = send_rpc_reply(&mut self.endpoint, src, &resp);
                }
                req @ NodeRpcRequest::ShutdownDaemon => {
                    return self.rpc_shutdown_daemon(src, admin_verified, req);
                }
                req @ NodeRpcRequest::UnlockMainnetGenesis { .. } => {
                    return self.rpc_unlock_mainnet_genesis(src, admin_verified, req);
                }
                req @ NodeRpcRequest::UnlockGenesisWithHeaders { .. } => {
                    return self.rpc_unlock_genesis_with_headers(src, admin_verified, req);
                }
                NodeRpcRequest::SeedNodeReleaseChunk(wire) => {
                    if !src.ip().is_loopback() || !admin_verified {
                        let _ = send_rpc_reply(
                            &mut self.endpoint,
                            src,
                            &NodeRpcResponse::ContractReceipt {
                                accepted: false,
                                contract_id: Hash32::ZERO,
                                amount: Amount::ZERO,
                                new_state_root: self.ledger.state_merkle_root(),
                                message:
                                    "SeedNodeReleaseChunk requires loopback and valid admin.cookie"
                                        .to_owned(),
                            },
                        );
                        return Ok(Flow::Continue);
                    }
                    // A replacement release policy or a build signal comes alone, with no chunk.
                    if crate::self_update::is_release_side_document(&wire.manifest_text) {
                        let text = wire.manifest_text;
                        let (accepted, message) = match self
                            .swarm_updater
                            .ingest_release_document(&text, self.active_epoch.0)
                        {
                            Ok(added) => {
                                if added {
                                    broadcast_reliable(
                                        &mut self.endpoint,
                                        &mut self.sessions,
                                        &mut self.gossip_outbox,
                                        None,
                                        &P2pMessage::AnnounceNodeRelease {
                                            manifest_text: text,
                                        },
                                    );
                                }
                                (true, "release document accepted".to_owned())
                            }
                            Err(why) => (false, why),
                        };
                        let _ = send_rpc_reply(
                            &mut self.endpoint,
                            src,
                            &NodeRpcResponse::ContractReceipt {
                                accepted,
                                contract_id: Hash32::ZERO,
                                amount: Amount::ZERO,
                                new_state_root: self.ledger.state_merkle_root(),
                                message,
                            },
                        );
                        return Ok(Flow::Continue);
                    }
                    let resp = match self
                        .swarm_updater
                        .ingest_rpc_seed_chunk(&wire, self.active_epoch.0)
                    {
                        Ok((newly_announced, completed, msg)) => {
                            if (newly_announced || completed)
                                && let Some(manifest_text) =
                                    self.swarm_updater.latest_manifest_text()
                            {
                                broadcast_reliable(
                                    &mut self.endpoint,
                                    &mut self.sessions,
                                    &mut self.gossip_outbox,
                                    None,
                                    &P2pMessage::AnnounceNodeRelease { manifest_text },
                                );
                            }
                            NodeRpcResponse::ContractReceipt {
                                accepted: true,
                                contract_id: Hash32::ZERO,
                                amount: Amount::ZERO,
                                new_state_root: self.ledger.state_merkle_root(),
                                message: msg,
                            }
                        }
                        Err(why) => NodeRpcResponse::ContractReceipt {
                            accepted: false,
                            contract_id: Hash32::ZERO,
                            amount: Amount::ZERO,
                            new_state_root: self.ledger.state_merkle_root(),
                            message: why,
                        },
                    };
                    let _ = send_rpc_reply(&mut self.endpoint, src, &resp);
                }
                NodeRpcRequest::GetNodeUpdateStatus => {
                    let peer_hellos: Vec<(u16, u16, u64)> =
                        self.sessions.values().filter_map(|p| p.hello).collect();
                    let status = self.swarm_updater.status_snapshot(
                        self.active_epoch,
                        &self.rules,
                        &peer_hellos,
                    );
                    let _ = send_rpc_reply(
                        &mut self.endpoint,
                        src,
                        &NodeRpcResponse::NodeUpdateStatus(status),
                    );
                }
                req @ NodeRpcRequest::AnnounceStealthOutput { .. } => {
                    return self.rpc_announce_stealth_output(src, req);
                }
                req @ NodeRpcRequest::GetStealthOutputs => {
                    return self.rpc_get_stealth_outputs(src, req);
                }
                req @ NodeRpcRequest::AnnounceStealthOutputV2 { .. } => {
                    return self.rpc_announce_stealth_output_v2(src, req);
                }
                req @ NodeRpcRequest::PublishStealthAddress { .. } => {
                    return self.rpc_publish_stealth_address(src, req);
                }
                req @ NodeRpcRequest::LookupStealthAddress { .. } => {
                    return self.rpc_lookup_stealth_address(src, req);
                }
                req @ (NodeRpcRequest::GetStealthOutputsV2
                | NodeRpcRequest::GetStealthOutputsAfter { .. }) => {
                    return self.rpc_get_stealth_outputs_v2(src, req);
                }
                NodeRpcRequest::InspectQuery { query } => {
                    let resp = crate::handle_inspect_query(&self.ledger, self.active_epoch, &query);
                    let _ = send_rpc_reply(&mut self.endpoint, src, &resp);
                }
                NodeRpcRequest::ListOfflineAllowances { owner } => {
                    let ids = xcr_ops::offline_allowance::allowances_of(&self.ledger, &owner);
                    let resp = xcr_ops::offline_allowance::states(&self.ledger, &ids);
                    let _ = send_rpc_reply(&mut self.endpoint, src, &resp);
                }
                NodeRpcRequest::GetOfflineAllowances { allowance_ids } => {
                    let resp = xcr_ops::offline_allowance::states(&self.ledger, &allowance_ids);
                    let _ = send_rpc_reply(&mut self.endpoint, src, &resp);
                }
                NodeRpcRequest::GetLimitedKeyStates { session_ids } => {
                    let resp = crate::contracts::limited_key_states(&self.ledger, &session_ids);
                    let _ = send_rpc_reply(&mut self.endpoint, src, &resp);
                }
                NodeRpcRequest::GetContractReceipt { op_id } => {
                    self.rpc_contract_receipt(src, op_id);
                }
                NodeRpcRequest::GetCancellableSends { address } => {
                    let resp = crate::cancellable_sends::cancellable_sends_reply(
                        &self.ledger,
                        &address,
                        self.rules.rules_at(self.active_epoch),
                        crate::cancellable_sends::unix_now_secs(),
                    );
                    let _ = send_rpc_reply(&mut self.endpoint, src, &resp);
                }
                NodeRpcRequest::GetCopilot { owner } => {
                    let resp = crate::cancel_copilot::copilot_status_reply(
                        &self.ledger,
                        &owner,
                        self.rules.rules_at(self.active_epoch),
                        crate::cancellable_sends::unix_now_secs(),
                    );
                    let _ = send_rpc_reply(&mut self.endpoint, src, &resp);
                }
                req @ NodeRpcRequest::ClaimStealthUtxo { .. } => {
                    return self.rpc_claim_stealth_utxo(src, req);
                }
                NodeRpcRequest::WithCookie { .. } | NodeRpcRequest::WithAdminToken { .. } => {
                    let _ = send_rpc_reply(
                        &mut self.endpoint,
                        src,
                        &NodeRpcResponse::Error(
                            "nested WithCookie or WithAdminToken is not allowed".to_owned(),
                        ),
                    );
                }
                // Everything else is a contract request.
                req => return self.rpc_contract_request(src, req),
            }
        }
        Ok(Flow::Continue)
    }

    pub(super) fn rpc_get_network_telemetry(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::GetNetworkTelemetry = req else {
            unreachable!("dispatched by message type")
        };
        {
            let active_miners = self
                .committee
                .as_ref()
                .map(|c| c.members().len())
                .unwrap_or(0)
                .max(self.share_dag.shares().len())
                .max(1) as u32;
            let resp = NodeRpcResponse::NetworkTelemetry {
                epoch: self.active_epoch,
                circulating_supply: self.ledger.circulating_supply,
                total_burned: self.ledger.total_burned,
                finalized_tx_count: self.ledger.finalized_txs.len() as u64,
                state_root: self.ledger.state_merkle_root(),
                validator_address: self.local_address,
                connected_peers: peers_heard_within(&self.sessions, PEER_ONLINE_WINDOW),
                active_miners,
                peers_seen_24h: self.peers_seen.len() as u32,
            };
            let _ = send_rpc_reply(&mut self.endpoint, src, &resp);
        }
        Ok(Flow::Continue)
    }

    /// Peers on this network and run (they said `Hello`), most recently heard first: the ones in
    /// session now, then the rest of the routing table.
    pub(super) fn peers_worth_saving(&self) -> Vec<SocketAddr> {
        let mut live: Vec<(Instant, SocketAddr)> = self
            .sessions
            .iter()
            .filter(|(_, p)| p.hello.is_some())
            .map(|(a, p)| (p.last_heard, *a))
            .collect();
        live.sort_by_key(|(heard, _)| std::cmp::Reverse(*heard));
        let mut out: Vec<SocketAddr> = live.into_iter().map(|(_, a)| a).collect();
        for p in self.dht.all_peers() {
            if !out.contains(&p.socket_addr) {
                out.push(p.socket_addr);
            }
        }
        out.retain(|a| *a != self.actual_bind);
        out.truncate(SAVED_PEERS_MAX);
        out
    }

    /// A wallet asks for introductions: a varied sample of the peers this node knows on its
    /// network and run. Someone on the public internet gets public addresses only, at most
    /// [`PEERS_PER_RANGE`] from any network range; someone on this machine or network (a test
    /// network, a home node) gets any.
    pub(super) fn rpc_get_peers(&mut self, src: SocketAddr, limit: u16) -> io::Result<Flow> {
        let candidates = self.peers_worth_saving();
        let asker_public = xcr_net::is_public_ip(&src.ip());
        let candidates: Vec<SocketAddr> = candidates
            .into_iter()
            .filter(|a| *a != src && (!asker_public || xcr_net::is_public_ip(&a.ip())))
            .collect();
        let peers = xcr_net::varied_sample(
            &candidates,
            usize::from(limit).min(xcr_net::rpc::MAX_PEERS_IN_REPLY),
            asker_public.then_some(PEERS_PER_RANGE),
            &xcr_crypto::os_random_32(),
        );
        let _ = send_rpc_reply(&mut self.endpoint, src, &NodeRpcResponse::Peers { peers });
        Ok(Flow::Continue)
    }

    /// A new account. Creating a Pocket is a contract operation: it takes effect at the next
    /// seal, on every node at once, so every node agrees which Pockets exist when it runs the
    /// operations that pay into them.
    pub(super) fn rpc_register_pocket(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        if self.standby_locked {
            let _ = send_rpc_reply(
                &mut self.endpoint,
                src,
                &NodeRpcResponse::Error(
                    "Mainnet locked in Genesis Standby until 2027-01-01T00:00:00Z".to_owned(),
                ),
            );
            return Ok(Flow::Continue);
        }
        if !src.ip().is_loopback() && !pocket_registration_allowed(src.ip(), Instant::now()) {
            let _ = send_rpc_reply(
                &mut self.endpoint,
                src,
                &NodeRpcResponse::Error(
                    "too many Pocket registrations from this IP; try again in a minute".to_owned(),
                ),
            );
            return Ok(Flow::Continue);
        }
        self.submit_contract_op(src, &req)
    }

    pub(super) fn rpc_get_pocket(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::GetPocket { address } = req else {
            unreachable!("dispatched by message type")
        };
        {
            let resp = match self.ledger.pockets.get(&address) {
                Some(sp) => NodeRpcResponse::PocketInfo {
                    found: true,
                    balance: sp.state.balance,
                    nonce: sp.state.nonce,
                    daily_limit: sp.state.daily_limit,
                },
                None => NodeRpcResponse::PocketInfo {
                    found: false,
                    balance: Amount::ZERO,
                    nonce: 0,
                    daily_limit: Amount::ZERO,
                },
            };
            let _ = send_rpc_reply(&mut self.endpoint, src, &resp);
        }
        Ok(Flow::Continue)
    }

    pub(super) fn rpc_shutdown_daemon(
        &mut self,
        src: SocketAddr,
        admin_verified: bool,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::ShutdownDaemon = req else {
            unreachable!("dispatched by message type")
        };
        {
            if !src.ip().is_loopback() || !admin_verified {
                let _ = send_rpc_reply(
                    &mut self.endpoint,
                    src,
                    &NodeRpcResponse::Error(
                        "shutdown RPC requires loopback and valid admin.cookie".to_owned(),
                    ),
                );
                return Ok(Flow::Continue);
            }
            self.ledger.flush_wal()?;
            self.seal_snapshot_writer.finish();
            self.epoch_state_writer.finish(EpochStateSnapshot::capture(
                self.active_epoch,
                self.active_epoch_seed,
                &self.endurance_pool,
                self.unsettled_fee_bits,
                &self.committee,
                &self.validator_bundles,
            ));
            let _ = send_rpc_reply(&mut self.endpoint, src, &NodeRpcResponse::AckShutdown);
            Ok(Flow::Stop)
        }
    }

    /// A contract request from a client. A query is answered from the ledger as it stands. An
    /// operation is never run here: it is held for the committee's next seal, which gives it
    /// its place in the one order every node runs (`contract_ops`).
    pub(super) fn rpc_contract_request(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        if !is_contract_request(&req) {
            let _ = send_rpc_reply(
                &mut self.endpoint,
                src,
                &NodeRpcResponse::Error("this node does not handle that request".to_owned()),
            );
            return Ok(Flow::Continue);
        }
        if is_contract_query(&req) {
            let (resp, _) = self.execute_unified_contract_rpc(&req, current_unix_secs())?;
            let _ = send_rpc_reply(&mut self.endpoint, src, &resp);
            return Ok(Flow::Continue);
        }
        if self.standby_locked {
            let _ = send_rpc_reply(
                &mut self.endpoint,
                src,
                &NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    contract_id: Hash32::ZERO,
                    amount: Amount::ZERO,
                    new_state_root: self.ledger.state_merkle_root(),
                    message: "Mainnet locked in Genesis Standby until 2027-01-01T00:00:00Z"
                        .to_owned(),
                },
            );
            return Ok(Flow::Continue);
        }
        self.submit_contract_op(src, &req)
    }
}
