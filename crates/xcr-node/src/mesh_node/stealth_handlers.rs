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

//! Stealth outputs and addresses: gossip from peers and the client RPCs.

use super::*;

impl NodeState {
    pub(super) fn on_gossip_stealth_address(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::GossipStealthAddress { meta_bytes } = msg else {
            unreachable!("dispatched by message type")
        };
        {
            if let Some((_, true)) =
                accept_stealth_address(&mut self.stealth_directory, &self.cfg.data_dir, &meta_bytes)
            {
                broadcast_reliable(
                    &mut self.endpoint,
                    &mut self.sessions,
                    &mut self.gossip_outbox,
                    Some(src),
                    &P2pMessage::GossipStealthAddress { meta_bytes },
                );
            }
        }
        Ok(Flow::Continue)
    }

    pub(super) fn on_gossip_stealth_output(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::GossipStealthOutput {
            one_time_address,
            ephemeral_pub,
            view_tag,
            kem_ciphertext,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        {
            if self.stealth_announcements.len() < 32_768
                && !self.stealth_announcements.contains_key(&one_time_address)
            {
                self.stealth_announcements.insert(
                    one_time_address,
                    (ephemeral_pub, view_tag, kem_ciphertext.clone()),
                );
                append_stealth_announcement(
                    &self.cfg.data_dir,
                    &one_time_address,
                    &ephemeral_pub,
                    view_tag,
                    &kem_ciphertext,
                );
                broadcast_reliable(
                    &mut self.endpoint,
                    &mut self.sessions,
                    &mut self.gossip_outbox,
                    Some(src),
                    &P2pMessage::GossipStealthOutput {
                        one_time_address,
                        ephemeral_pub,
                        view_tag,
                        kem_ciphertext,
                    },
                );
            }
        }
        Ok(Flow::Continue)
    }

    pub(super) fn on_gossip_stealth_output_v2(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::GossipStealthOutputV2 {
            one_time_address,
            ephemeral_pub,
            view_tag,
            encrypted_memo,
            kem_ciphertext,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        {
            if self.stealth_announcements.len() < 32_768
                && !self.stealth_announcements.contains_key(&one_time_address)
            {
                self.stealth_announcements.insert(
                    one_time_address,
                    (ephemeral_pub, view_tag, kem_ciphertext.clone()),
                );
                append_stealth_announcement(
                    &self.cfg.data_dir,
                    &one_time_address,
                    &ephemeral_pub,
                    view_tag,
                    &kem_ciphertext,
                );
                if !encrypted_memo.is_empty() && encrypted_memo.len() <= 80 {
                    append_stealth_memo(&self.cfg.data_dir, &one_time_address, &encrypted_memo);
                    self.stealth_memos
                        .insert(one_time_address, encrypted_memo.clone());
                }
                broadcast_reliable(
                    &mut self.endpoint,
                    &mut self.sessions,
                    &mut self.gossip_outbox,
                    Some(src),
                    &P2pMessage::GossipStealthOutputV2 {
                        one_time_address,
                        ephemeral_pub,
                        view_tag,
                        encrypted_memo,
                        kem_ciphertext,
                    },
                );
            }
        }
        Ok(Flow::Continue)
    }

    pub(super) fn rpc_announce_stealth_output(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::AnnounceStealthOutput {
            one_time_address,
            ephemeral_pub,
            view_tag,
            kem_ciphertext,
        } = req
        else {
            unreachable!("dispatched by message type")
        };
        {
            let has_funded_utxo = self
                .ledger
                .stealth_utxos
                .get(&one_time_address)
                .is_some_and(|a| !a.is_zero());
            if has_funded_utxo
                && self.stealth_announcements.len() < 32_768
                && !self.stealth_announcements.contains_key(&one_time_address)
            {
                self.stealth_announcements.insert(
                    one_time_address,
                    (ephemeral_pub, view_tag, kem_ciphertext.clone()),
                );
                append_stealth_announcement(
                    &self.cfg.data_dir,
                    &one_time_address,
                    &ephemeral_pub,
                    view_tag,
                    &kem_ciphertext,
                );
                broadcast_reliable(
                    &mut self.endpoint,
                    &mut self.sessions,
                    &mut self.gossip_outbox,
                    None,
                    &P2pMessage::GossipStealthOutput {
                        one_time_address,
                        ephemeral_pub,
                        view_tag,
                        kem_ciphertext,
                    },
                );
            }
            let _ = send_rpc_reply(
                &mut self.endpoint,
                src,
                &NodeRpcResponse::AckStealthAnnounce,
            );
        }
        Ok(Flow::Continue)
    }

    pub(super) fn rpc_get_stealth_outputs(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::GetStealthOutputs = req else {
            unreachable!("dispatched by message type")
        };
        {
            let mut outputs = Vec::new();
            for (&addr, &amt) in &self.ledger.stealth_utxos {
                if !amt.is_zero()
                    && let Some((eph, vt, kem_ct)) = self.stealth_announcements.get(&addr)
                {
                    outputs.push((addr, amt, *eph, *vt, kem_ct.clone()));
                    if outputs.len() >= 32 {
                        break;
                    }
                }
            }
            let _ = send_rpc_reply(
                &mut self.endpoint,
                src,
                &NodeRpcResponse::StealthOutputs { outputs },
            );
        }
        Ok(Flow::Continue)
    }

    pub(super) fn rpc_announce_stealth_output_v2(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::AnnounceStealthOutputV2 {
            one_time_address,
            ephemeral_pub,
            view_tag,
            encrypted_memo,
            kem_ciphertext,
        } = req
        else {
            unreachable!("dispatched by message type")
        };
        {
            let has_funded_utxo = self
                .ledger
                .stealth_utxos
                .get(&one_time_address)
                .is_some_and(|a| !a.is_zero());
            if has_funded_utxo
                && self.stealth_announcements.len() < 32_768
                && !self.stealth_announcements.contains_key(&one_time_address)
            {
                self.stealth_announcements.insert(
                    one_time_address,
                    (ephemeral_pub, view_tag, kem_ciphertext.clone()),
                );
                append_stealth_announcement(
                    &self.cfg.data_dir,
                    &one_time_address,
                    &ephemeral_pub,
                    view_tag,
                    &kem_ciphertext,
                );
                if !encrypted_memo.is_empty() && encrypted_memo.len() <= 80 {
                    append_stealth_memo(&self.cfg.data_dir, &one_time_address, &encrypted_memo);
                    self.stealth_memos
                        .insert(one_time_address, encrypted_memo.clone());
                }
                broadcast_reliable(
                    &mut self.endpoint,
                    &mut self.sessions,
                    &mut self.gossip_outbox,
                    None,
                    &P2pMessage::GossipStealthOutputV2 {
                        one_time_address,
                        ephemeral_pub,
                        view_tag,
                        encrypted_memo: encrypted_memo.clone(),
                        kem_ciphertext: kem_ciphertext.clone(),
                    },
                );
                if encrypted_memo.is_empty() {
                    broadcast_reliable(
                        &mut self.endpoint,
                        &mut self.sessions,
                        &mut self.gossip_outbox,
                        None,
                        &P2pMessage::GossipStealthOutput {
                            one_time_address,
                            ephemeral_pub,
                            view_tag,
                            kem_ciphertext,
                        },
                    );
                }
            }
            let _ = send_rpc_reply(
                &mut self.endpoint,
                src,
                &NodeRpcResponse::AckStealthAnnounce,
            );
        }
        Ok(Flow::Continue)
    }

    pub(super) fn rpc_publish_stealth_address(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::PublishStealthAddress { meta_bytes } = req else {
            unreachable!("dispatched by message type")
        };
        {
            let resp = match accept_stealth_address(
                &mut self.stealth_directory,
                &self.cfg.data_dir,
                &meta_bytes,
            ) {
                Some((id, newly_added)) => {
                    if newly_added {
                        broadcast_reliable(
                            &mut self.endpoint,
                            &mut self.sessions,
                            &mut self.gossip_outbox,
                            None,
                            &P2pMessage::GossipStealthAddress { meta_bytes },
                        );
                    }
                    NodeRpcResponse::StealthAddressPublished { id }
                }
                None => NodeRpcResponse::Error(
                    "not a valid stealth address, or the directory is full".to_owned(),
                ),
            };
            let _ = send_rpc_reply(&mut self.endpoint, src, &resp);
        }
        Ok(Flow::Continue)
    }

    pub(super) fn rpc_lookup_stealth_address(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::LookupStealthAddress { id } = req else {
            unreachable!("dispatched by message type")
        };
        {
            let meta_bytes = self.stealth_directory.get(&id).cloned().unwrap_or_default();
            if meta_bytes.is_empty() {
                // Not here yet: ask peers (at most every 5 s per id); the wallet retries.
                self.stealth_id_requests
                    .retain(|_, t| t.elapsed() < Duration::from_secs(5));
                if !self.stealth_id_requests.contains_key(&id)
                    && self.stealth_id_requests.len() < 1_024
                {
                    self.stealth_id_requests.insert(id, Instant::now());
                    broadcast_encrypted(
                        &mut self.endpoint,
                        &mut self.sessions,
                        None,
                        &P2pMessage::RequestStealthAddress { id },
                    );
                }
            }
            let _ = send_rpc_reply(
                &mut self.endpoint,
                src,
                &NodeRpcResponse::StealthAddressLookup { id, meta_bytes },
            );
        }
        Ok(Flow::Continue)
    }

    pub(super) fn rpc_get_stealth_outputs_v2(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let req @ (NodeRpcRequest::GetStealthOutputsV2
        | NodeRpcRequest::GetStealthOutputsAfter { .. }) = req
        else {
            unreachable!("dispatched by message type")
        };
        {
            let after = match req {
                NodeRpcRequest::GetStealthOutputsAfter { after } => Some(after),
                _ => None,
            };
            let outputs = stealth_output_page(
                &self.ledger,
                &self.stealth_announcements,
                &self.stealth_memos,
                after,
            );
            let _ = send_rpc_reply(
                &mut self.endpoint,
                src,
                &NodeRpcResponse::StealthOutputsV2 { outputs },
            );
        }
        Ok(Flow::Continue)
    }

    /// A claim of a stealth output into a Pocket. It credits a Pocket, so it is a contract
    /// operation and takes effect at the next seal.
    pub(super) fn rpc_claim_stealth_utxo(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        if self.standby_locked {
            let _ = send_rpc_reply(
                &mut self.endpoint,
                src,
                &NodeRpcResponse::StealthClaimReceipt {
                    accepted: false,
                    claimed_amount: Amount::ZERO,
                    fee_burned: Amount::ZERO,
                    new_pocket_balance: Amount::ZERO,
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
