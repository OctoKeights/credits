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

//! Epoch 0 unlock: the Bitcoin genesis proof, asking peers for it and the unlock RPCs.

use super::*;

/// A node in genesis standby asks one peer for the genesis proof this often.
pub(super) const GENESIS_PROOF_ASK_INTERVAL: Duration = Duration::from_secs(5);
/// An unlocked node sends the genesis proof to the same asking peer at most this often.
pub(super) const GENESIS_PROOF_SERVE_INTERVAL: Duration = Duration::from_secs(10);

impl NodeState {
    /// Starts `Epoch 0` from a verified genesis beacon and keeps the proof behind it.
    pub(super) fn unlock_epoch0(&mut self, b: &VerifiableGenesisBeacon, unlock: GenesisUnlock) {
        self.active_epoch = EpochId(0);
        self.active_epoch_seed = b.derive_epoch0_seed();
        self.epoch0_seed = self.active_epoch_seed;
        self.share_dag = new_share_dag(&self.rules, self.active_epoch, self.active_epoch_seed);
        self.share_meta.clear();
        self.has_mined_current_epoch = false;
        self.epoch_started_at = Instant::now();
        self.standby_locked = false;
        // A note for the operator. Nothing reads it back: only the header chain unlocks a node.
        let _ = fs::write(
            &self.beacon_file,
            format!("{}\n{}\n", b.external_randomness_hex, b.public_headline),
        );
        let _ = fs::write(&self.genesis_headers_file, unlock.proof.to_bytes());
        println!(
            "[GENESIS] Mainnet Epoch 0 unlocked: {} (seed {})",
            b.public_headline, self.active_epoch_seed
        );
        self.genesis_proof = Some(unlock);
    }

    /// Hands this node a genesis proof, from a peer (`heard_from`), the operator or the node's
    /// own Bitcoin fetcher. The proof is verified against the checkpoint compiled into this
    /// release and nothing else. A node in standby then starts `Epoch 0` and passes the proof
    /// on; a node that has already started keeps its seed whatever the proof says.
    pub(super) fn apply_genesis_proof(
        &mut self,
        proof: &BitcoinGenesisChainProof,
        heard_from: Option<SocketAddr>,
    ) -> Result<GenesisProofVerdict, &'static str> {
        let verdict = judge_genesis_proof(
            self.standby_locked,
            self.genesis_proof.as_ref(),
            proof,
            |p| VerifiableGenesisBeacon::from_mainnet_bitcoin_chain(current_unix_secs(), p),
        )?;
        if let GenesisProofVerdict::Unlock { beacon, unlock, .. } = &verdict {
            self.unlock_epoch0(beacon, unlock.clone());
            broadcast_reliable(
                &mut self.endpoint,
                &mut self.sessions,
                &mut self.gossip_outbox,
                heard_from,
                &P2pMessage::AnnounceGenesisProof {
                    headers: unlock.proof.headers.clone(),
                },
            );
        }
        Ok(verdict)
    }

    pub(super) fn on_announce_genesis_proof(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::AnnounceGenesisProof { headers } = msg else {
            unreachable!("dispatched by message type")
        };
        // Once out of standby there is nothing a proof could change, so it is not even checked.
        if self.standby_locked {
            let _ = self.apply_genesis_proof(&BitcoinGenesisChainProof { headers }, Some(src));
        }
        Ok(Flow::Continue)
    }

    /// A peer in standby asks for the genesis proof: send it, at most once per
    /// [`GENESIS_PROOF_SERVE_INTERVAL`] to the same peer.
    pub(super) fn on_request_genesis_proof(&mut self, src: SocketAddr) {
        let Some(unlock) = &self.genesis_proof else {
            return;
        };
        let now = Instant::now();
        self.genesis_proof_served
            .retain(|_, at| now.saturating_duration_since(*at) < GENESIS_PROOF_SERVE_INTERVAL);
        if self.genesis_proof_served.contains_key(&src) {
            return;
        }
        self.genesis_proof_served.insert(src, now);
        let _ = send_encrypted(
            &mut self.endpoint,
            &mut self.sessions,
            src,
            &P2pMessage::AnnounceGenesisProof {
                headers: unlock.proof.headers.clone(),
            },
        );
    }

    /// While in standby after the genesis time, asks one peer at a time, in turn, for the
    /// genesis proof. The proof is some tens of kilobytes, so unlocked nodes send it when asked
    /// and once when they unlock, not on a timer.
    pub(super) fn ask_for_genesis_proof(&mut self) {
        if !self.standby_locked
            || current_unix_secs() < MAINNET_GENESIS_UNIX
            || self.genesis_proof_asked.0.elapsed() < GENESIS_PROOF_ASK_INTERVAL
        {
            return;
        }
        let peers: Vec<SocketAddr> = self
            .sessions
            .iter()
            .filter(|(_, peer)| peer.hello.is_some())
            .map(|(&addr, _)| addr)
            .collect();
        if peers.is_empty() {
            return;
        }
        let turn = self.genesis_proof_asked.1;
        self.genesis_proof_asked = (Instant::now(), turn.wrapping_add(1));
        let _ = send_encrypted(
            &mut self.endpoint,
            &mut self.sessions,
            peers[turn % peers.len()],
            &P2pMessage::RequestGenesisProof,
        );
    }

    /// Retired: a bare Bitcoin block hash proves nothing, so it never unlocks `Epoch 0` on any
    /// network. Only a header chain does (`on_announce_genesis_proof`).
    pub(super) fn on_announce_genesis_beacon(
        &mut self,
        _src: SocketAddr,
        _msg: P2pMessage,
    ) -> io::Result<Flow> {
        Ok(Flow::Continue)
    }

    /// `UnlockMainnetGenesis` carries a bare Bitcoin block hash, which proves nothing. It is
    /// answered, and always refused, on every network; `Epoch 0` is unlocked only by
    /// `UnlockGenesisWithHeaders`.
    pub(super) fn rpc_unlock_mainnet_genesis(
        &mut self,
        src: SocketAddr,
        admin_verified: bool,
        _req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        if !src.ip().is_loopback() || !admin_verified {
            let _ = send_rpc_reply(
                &mut self.endpoint,
                src,
                &NodeRpcResponse::Error(
                    "UnlockMainnetGenesis requires loopback and valid admin.cookie".to_owned(),
                ),
            );
            return Ok(Flow::Continue);
        }
        let _ = send_rpc_reply(
            &mut self.endpoint,
            src,
            &NodeRpcResponse::GenesisUnlocked {
                unlocked: false,
                active_epoch: self.active_epoch,
                epoch0_seed: self.active_epoch_seed,
                message: "a Bitcoin block hash alone cannot unlock Epoch 0; Mainnet requires the Bitcoin header chain from the pinned checkpoint (unlock-genesis-headers)"
                    .to_owned(),
            },
        );
        Ok(Flow::Continue)
    }

    pub(super) fn rpc_unlock_genesis_with_headers(
        &mut self,
        src: SocketAddr,
        admin_verified: bool,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::UnlockGenesisWithHeaders { headers } = req else {
            unreachable!("dispatched by message type")
        };
        if !src.ip().is_loopback() || !admin_verified {
            let _ = send_rpc_reply(
                &mut self.endpoint,
                src,
                &NodeRpcResponse::Error(
                    "UnlockGenesisWithHeaders requires loopback and valid admin.cookie".to_owned(),
                ),
            );
            return Ok(Flow::Continue);
        }
        let (unlocked, message) =
            match self.apply_genesis_proof(&BitcoinGenesisChainProof { headers }, None) {
                Ok(GenesisProofVerdict::Unlock { crossing, .. }) => (
                    true,
                    format!(
                        "Epoch 0 unlocked from Bitcoin block {} (height {}), verified from the pinned checkpoint with {GENESIS_CROSSING_CONFIRMATIONS} confirmations",
                        crossing.block_hash.to_hex(),
                        crossing.height
                    ),
                ),
                Ok(GenesisProofVerdict::AlreadyUnlocked { same_block: true }) => (
                    true,
                    "Epoch 0 was already unlocked; the proof is valid and nothing changed"
                        .to_owned(),
                ),
                Ok(GenesisProofVerdict::AlreadyUnlocked { same_block: false }) => (
                    false,
                    "this node already unlocked Epoch 0 from a different Bitcoin block; the proof was ignored and nothing changed"
                        .to_owned(),
                ),
                Err(why) => (false, why.to_owned()),
            };
        let _ = send_rpc_reply(
            &mut self.endpoint,
            src,
            &NodeRpcResponse::GenesisUnlocked {
                unlocked,
                active_epoch: self.active_epoch,
                epoch0_seed: self.active_epoch_seed,
                message,
            },
        );
        Ok(Flow::Continue)
    }
}
